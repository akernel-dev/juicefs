/*
 * JuiceFS, Copyright 2020 Juicedata, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//nolint:errcheck
package meta

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	aclAPI "github.com/juicedata/juicefs/pkg/acl"
	dto "github.com/prometheus/client_model/go"
	"xorm.io/xorm"
	xormlog "xorm.io/xorm/log"
)

func TestSQLACLTransactionRollback(t *testing.T) {
	for _, retry := range []bool{true, false} {
		t.Run(fmt.Sprintf("retry=%v", retry), func(t *testing.T) {
			raw, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "acl.db"), testConfig())
			if err != nil {
				t.Fatal(err)
			}
			m := raw.(*dbMeta)
			t.Cleanup(func() { _ = m.Shutdown() })
			format := testFormat()
			format.EnableACL = true
			if err := m.Init(format, true); err != nil {
				t.Fatal(err)
			}
			ctx := Background()
			var inode Ino
			if st := m.Create(ctx, RootInode, "child", 0666, 022, 0, &inode, nil); st != 0 {
				t.Fatal(st)
			}
			rule := &aclAPI.Rule{Owner: 6, Group: 5, Mask: 4, Other: 0, NamedUsers: []aclAPI.Entry{{Id: 1001, Perm: 4}}}
			attempts := 0
			var id uint32
			setACL := func(s *xorm.Session) error {
				attempts++
				var err error
				id, err = m.insertACL(s, rule)
				if err != nil {
					return err
				}
				if m.aclCache.GetId(rule) != aclAPI.None {
					t.Error("uncommitted ACL is visible to other transactions")
				}
				if _, err := s.Cols("access_acl_id").Update(&node{AccessACLId: id}, &node{Inode: inode}); err != nil {
					return err
				}
				if attempts == 1 {
					if retry {
						return errBusy
					}
					return syscall.EIO
				}
				return nil
			}
			err = m.txn(setACL, inode)
			if !retry {
				if err != syscall.EIO {
					t.Fatalf("first transaction: %v", err)
				}
				err = m.txn(setACL, inode)
			}
			if err != nil || attempts != 2 {
				t.Fatalf("transaction: %v, attempts: %d", err, attempts)
			}
			if m.aclCache.GetId(rule) != id {
				t.Fatal("committed ACL was not cached")
			}
			m.aclCache.Clear()
			var attr Attr
			if st := m.GetAttr(ctx, inode, &attr); st != 0 || attr.AccessACL != id {
				t.Fatalf("getattr: %s, ACL: %d, want %d", st, attr.AccessACL, id)
			}
			var got aclAPI.Rule
			if st := m.GetFacl(ctx, inode, aclAPI.TypeAccess, &got); st != 0 {
				t.Fatalf("getfacl after rollback and cache clear: %s", st)
			}
			if !got.IsEqual(rule) {
				t.Fatalf("ACL: %s, want %s", &got, rule)
			}
		})
	}
}

func TestSQLACLCacheMissingRecord(t *testing.T) {
	raw, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "acl.db"), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	m := raw.(*dbMeta)
	t.Cleanup(func() { _ = m.Shutdown() })
	if err := m.Init(testFormat(), true); err != nil {
		t.Fatal(err)
	}
	rule := &aclAPI.Rule{Owner: 6, Group: 5, Mask: 4, Other: 0, NamedUsers: []aclAPI.Entry{{Id: 1001, Perm: 4}}}
	// ACL IDs can commit out of order across concurrent transactions.
	val := newSQLAcl(rule)
	val.Id = 2
	if _, err := m.db.Insert(val); err != nil {
		t.Fatal(err)
	}
	m.aclCache.Put(val.Id, rule)
	if err := m.txn(m.tryLoadMissACLs); err != nil {
		t.Fatal(err)
	}
	if m.aclCache.Get(1) != nil {
		t.Error("missing ACL was cached before it committed")
	}
	val = newSQLAcl(rule)
	val.Id = 1
	if _, err := m.db.Insert(val); err != nil {
		t.Fatal(err)
	}
	if err := m.txn(func(s *xorm.Session) error {
		got, err := m.getACL(s, 1)
		if err == nil && !got.IsEqual(rule) {
			t.Errorf("ACL: %s, want %s", got, rule)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSQLQueryBatch(t *testing.T) {
	queryErr := errors.New("query failed")
	for _, threads := range []int{1, 4} {
		for _, wantErr := range []error{nil, queryErr} {
			t.Run(fmt.Sprintf("threads=%d/error=%v", threads, wantErr), func(t *testing.T) {
				var completed atomic.Int64
				err := sqlQueryBatch(Background(), &DumpOption{Threads: threads}, 3*uint64(sqlDumpBatchSize), func(ctx context.Context, start, end uint64) (int, error) {
					completed.Add(1)
					if start == 3*uint64(sqlDumpBatchSize) {
						return 7, wantErr
					}
					return 7, nil
				})
				if !errors.Is(err, wantErr) {
					t.Fatalf("query error: got %v, want %v", err, wantErr)
				}
				if got := completed.Load(); got != 4 {
					t.Fatalf("completed queries: got %d, want 4", got)
				}
			})
		}
	}
}

func TestSQLiteClient(t *testing.T) {
	m, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "jfs-unit-test.db"), testConfig())
	if err != nil || m.Name() != "sqlite3" {
		t.Fatalf("create meta: %s", err)
	}
	testMeta(t, m)
}

func TestSQLiteRenameOverRelinkedHardlink(t *testing.T) {
	m, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "jfs-rename-relink.db"), testConfig())
	if err != nil || m.Name() != "sqlite3" {
		t.Fatalf("create meta: %s", err)
	}
	if err := m.Reset(); err != nil {
		t.Fatalf("reset meta: %s", err)
	}
	testRenameOverRelinkedHardlink(t, m)
}

type commitOnSQLiteBusyLogger struct {
	xormlog.ContextLogger
	commit    func() error
	committed bool
	commitErr error
}

func (l *commitOnSQLiteBusyLogger) AfterSQL(ctx xormlog.LogContext) {
	l.ContextLogger.AfterSQL(ctx)
	if !l.committed && ctx.Err != nil && strings.Contains(strings.ToLower(ctx.Err.Error()), "locked") {
		l.committed = true
		l.commitErr = l.commit()
	}
}

func TestSQLiteBatchUnlinkRetryDiscardsFailedAttemptDeletes(t *testing.T) {
	metaClient, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "jfs-batch-unlink-retry.db")+"?_timeout=1", testConfig())
	if err != nil {
		t.Fatalf("create meta: %s", err)
	}
	m := metaClient.(*dbMeta)
	t.Cleanup(func() { _ = m.Shutdown() })
	if err := m.Reset(); err != nil {
		t.Fatalf("reset meta: %s", err)
	}
	if err := m.Init(testFormat(), true); err != nil {
		t.Fatalf("init meta: %s", err)
	}

	ctx := Background()
	var inode Ino
	var attr Attr
	if st := m.Mknod(ctx, RootInode, "victim", TypeFile, 0644, 022, 0, "", &inode, &attr); st != 0 {
		t.Fatalf("mknod victim: %s", st)
	}
	m.sid = 1
	m.of.Open(inode, &attr)
	t.Cleanup(func() { m.of.Close(inode) })

	writer := m.db.NewSession()
	t.Cleanup(func() { _ = writer.Close() })
	if err := writer.Begin(); err != nil {
		t.Fatalf("begin concurrent writer: %s", err)
	}
	t.Cleanup(func() { _ = writer.Rollback() })
	if _, err := writer.Insert(&edge{Parent: RootInode, Name: []byte("survivor"), Inode: inode, Type: TypeFile}); err != nil {
		t.Fatalf("insert concurrent hardlink: %s", err)
	}
	if n, err := writer.Cols("nlink").Update(&node{Nlink: 2}, &node{Inode: inode}); err != nil || n != 1 {
		t.Fatalf("update concurrent hardlink nlink: rows=%d err=%v", n, err)
	}

	retryLogger := &commitOnSQLiteBusyLogger{
		ContextLogger: m.db.Logger(),
		commit:        writer.Commit,
	}
	m.db.SetLogger(retryLogger)
	m.db.ShowSQL(true)

	delta := dirStat{}
	entry := &Entry{Inode: inode, Name: []byte("victim"), Attr: &attr}
	if st := m.doBatchUnlink(ctx, RootInode, []*Entry{entry}, &delta, true); st != 0 {
		t.Fatalf("batch unlink after retry: %s", st)
	}
	if !retryLogger.committed {
		t.Fatal("expected SQLite BUSY retry was not triggered")
	}
	if retryLogger.commitErr != nil {
		t.Fatalf("commit concurrent hardlink: %s", retryLogger.commitErr)
	}

	var survivor Ino
	var survivorAttr Attr
	if st := m.Lookup(ctx, RootInode, "survivor", &survivor, &survivorAttr, false); st != 0 {
		t.Fatalf("lookup surviving hardlink: %s", st)
	}
	if survivor != inode || survivorAttr.Nlink != 1 {
		t.Fatalf("surviving hardlink: inode=%d nlink=%d, want inode=%d nlink=1", survivor, survivorAttr.Nlink, inode)
	}

	m.Lock()
	removed := m.removedFiles[inode]
	m.Unlock()
	if removed {
		t.Fatalf("live inode %d retained delete state from failed transaction attempt", inode)
	}
}

func TestSQLiteRenameRetryResetsTarget(t *testing.T) {
	metaClient, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "jfs-rename-retry.db")+"?_timeout=1", testConfig())
	if err != nil {
		t.Fatalf("create meta: %s", err)
	}
	m := metaClient.(*dbMeta)
	t.Cleanup(func() { _ = m.Shutdown() })
	if err := m.Reset(); err != nil {
		t.Fatalf("reset meta: %s", err)
	}
	if err := m.Init(testFormat(), true); err != nil {
		t.Fatalf("init meta: %s", err)
	}

	ctx := Background()
	var dir, src, dst Ino
	var attr Attr
	if st := m.Mkdir(ctx, RootInode, "dir", 0755, 022, 0, &dir, &attr); st != 0 {
		t.Fatalf("mkdir dir: %s", st)
	}
	if st := m.Mknod(ctx, dir, "a", TypeFile, 0644, 022, 0, "", &src, &attr); st != 0 {
		t.Fatalf("mknod a: %s", st)
	}
	if st := m.Mknod(ctx, dir, "c", TypeFile, 0644, 022, 0, "", &dst, &attr); st != 0 {
		t.Fatalf("mknod c: %s", st)
	}
	m.dirStatsLock.Lock()
	m.dirStats = make(map[Ino]dirStat)
	m.dirStatsLock.Unlock()

	// The first rename attempt chooses c as the target, then hits SQLITE_BUSY.
	// Its retry sees c renamed to d by this transaction and replaces nothing.
	writer := m.db.NewSession()
	t.Cleanup(func() { _ = writer.Close() })
	if err := writer.Begin(); err != nil {
		t.Fatalf("begin concurrent writer: %s", err)
	}
	t.Cleanup(func() { _ = writer.Rollback() })
	if n, err := writer.Cols("name").Update(&edge{Name: []byte("d")}, &edge{Parent: dir, Name: []byte("c")}); err != nil || n != 1 {
		t.Fatalf("rename c to d concurrently: rows=%d err=%v", n, err)
	}

	retryLogger := &commitOnSQLiteBusyLogger{
		ContextLogger: m.db.Logger(),
		commit:        writer.Commit,
	}
	m.db.SetLogger(retryLogger)
	m.db.ShowSQL(true)

	var inode Ino
	if st := m.Rename(ctx, dir, "a", dir, "c", 0, &inode, &attr); st != 0 {
		t.Fatalf("rename a to c after retry: %s", st)
	}
	if !retryLogger.committed {
		t.Fatal("expected SQLite BUSY retry was not triggered")
	}
	if retryLogger.commitErr != nil {
		t.Fatalf("commit concurrent rename: %s", retryLogger.commitErr)
	}

	var got Ino
	if st := m.Lookup(ctx, dir, "d", &got, &attr, false); st != 0 || got != dst {
		t.Fatalf("lookup d: inode=%d st=%s, want %d", got, st, dst)
	}
	m.dirStatsLock.Lock()
	stat := m.dirStats[dir]
	m.dirStatsLock.Unlock()
	if stat != (dirStat{}) {
		t.Fatalf("dir stat changed by %+v although rename replaced nothing", stat)
	}
}

func TestSQLiteUnlinkRetryResetsTrash(t *testing.T) {
	metaClient, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "jfs-unlink-trash-retry.db")+"?_timeout=1", testConfig())
	if err != nil {
		t.Fatalf("create meta: %s", err)
	}
	m := metaClient.(*dbMeta)
	t.Cleanup(func() { _ = m.Shutdown() })
	if err := m.Reset(); err != nil {
		t.Fatalf("reset meta: %s", err)
	}
	format := testFormat()
	format.TrashDays = 1
	if err := m.Init(format, true); err != nil {
		t.Fatalf("init meta: %s", err)
	}

	ctx := Background()
	var trash Ino
	if st := m.checkTrash(RootInode, &trash); st != 0 {
		t.Fatalf("check trash: %s", st)
	}

	var inode Ino
	var attr Attr
	if st := m.Mknod(ctx, RootInode, "victim", TypeFile, 0644, 022, 0, "", &inode, &attr); st != 0 {
		t.Fatalf("mknod victim: %s", st)
	}
	saved := node{Inode: inode}
	if ok, err := m.db.Get(&saved); err != nil || !ok {
		t.Fatalf("get victim node: ok=%t err=%v", ok, err)
	}
	if n, err := m.db.Delete(&node{Inode: inode}); err != nil || n != 1 {
		t.Fatalf("delete victim node: rows=%d err=%v", n, err)
	}

	// The first unlink attempt sees the missing node and disables trash, then
	// hits SQLITE_BUSY. Its retry sees the node restored by this transaction.
	writer := m.db.NewSession()
	t.Cleanup(func() { _ = writer.Close() })
	if err := writer.Begin(); err != nil {
		t.Fatalf("begin concurrent writer: %s", err)
	}
	t.Cleanup(func() { _ = writer.Rollback() })
	if _, err := writer.Insert(&saved); err != nil {
		t.Fatalf("restore victim node: %s", err)
	}

	retryLogger := &commitOnSQLiteBusyLogger{
		ContextLogger: m.db.Logger(),
		commit:        writer.Commit,
	}
	m.db.SetLogger(retryLogger)
	m.db.ShowSQL(true)

	if st := m.Unlink(ctx, RootInode, "victim"); st != 0 {
		t.Fatalf("unlink after retry: %s", st)
	}
	if !retryLogger.committed {
		t.Fatal("expected SQLite BUSY retry was not triggered")
	}
	if retryLogger.commitErr != nil {
		t.Fatalf("commit concurrent node restore: %s", retryLogger.commitErr)
	}

	var got Ino
	var gotAttr Attr
	trashName := m.trashEntry(RootInode, inode, "victim")
	if st := m.Lookup(ctx, trash, trashName, &got, &gotAttr, false); st != 0 {
		t.Fatalf("lookup victim in trash: %s", st)
	}
	if got != inode {
		t.Fatalf("victim in trash: inode=%d, want %d", got, inode)
	}
}

func TestSQLiteBatchUpdateChunkRefs(t *testing.T) {
	metaClient, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "jfs-batch-chunk-refs.db"), testConfig())
	if err != nil {
		t.Fatalf("create meta: %s", err)
	}
	m := metaClient.(*dbMeta)
	t.Cleanup(func() { _ = m.Shutdown() })
	if err := m.Reset(); err != nil {
		t.Fatalf("reset meta: %s", err)
	}
	if err := m.Init(testFormat(), true); err != nil {
		t.Fatalf("init meta: %s", err)
	}

	ctx := Background()
	var srcDir, dstDir Ino
	if st := m.Mkdir(ctx, RootInode, "src_refs", 0777, 022, 0, &srcDir, nil); st != 0 {
		t.Fatalf("mkdir src_refs: %s", st)
	}
	if st := m.Mkdir(ctx, RootInode, "dst_refs", 0777, 022, 0, &dstDir, nil); st != 0 {
		t.Fatalf("mkdir dst_refs: %s", st)
	}

	var srcFile Ino
	if st := m.Mknod(ctx, srcDir, "file", TypeFile, 0644, 022, 0, "", &srcFile, nil); st != 0 {
		t.Fatalf("mknod file: %s", st)
	}
	var slice1, slice2 uint64
	if st := m.NewSlice(ctx, &slice1); st != 0 {
		t.Fatalf("new slice1: %s", st)
	}
	if st := m.NewSlice(ctx, &slice2); st != 0 {
		t.Fatalf("new slice2: %s", st)
	}
	const sliceSize = uint32(4096)
	if st := m.Write(ctx, srcFile, 0, 0, Slice{Id: slice1, Size: sliceSize, Len: sliceSize}, time.Now()); st != 0 {
		t.Fatalf("write slice1: %s", st)
	}
	if st := m.Write(ctx, srcFile, 0, sliceSize, Slice{Id: slice2, Size: sliceSize, Len: sliceSize}, time.Now()); st != 0 {
		t.Fatalf("write slice2: %s", st)
	}
	if got := sqlSliceRefCount(t, m, slice1, sliceSize); got != 1 {
		t.Fatalf("slice1 refs before clone: got %d, want 1", got)
	}
	if got := sqlSliceRefCount(t, m, slice2, sliceSize); got != 1 {
		t.Fatalf("slice2 refs before clone: got %d, want 1", got)
	}

	var entries []*Entry
	if st := m.Readdir(ctx, srcDir, 1, &entries); st != 0 {
		t.Fatalf("readdir src_refs: %s", st)
	}
	var batchEntries []*Entry
	for _, e := range entries {
		name := string(e.Name)
		if name != "." && name != ".." {
			batchEntries = append(batchEntries, e)
		}
	}
	var cloned uint64
	if st := m.getBase().BatchClone(ctx, srcDir, dstDir, batchEntries, CLONE_MODE_PRESERVE_ATTR, 022, &cloned); st != 0 {
		t.Fatalf("batch clone: %s", st)
	}
	if cloned != 1 {
		t.Fatalf("batch clone count: got %d, want 1", cloned)
	}
	if got := sqlSliceRefCount(t, m, slice1, sliceSize); got != 2 {
		t.Fatalf("slice1 refs after clone: got %d, want 2", got)
	}
	if got := sqlSliceRefCount(t, m, slice2, sliceSize); got != 2 {
		t.Fatalf("slice2 refs after clone: got %d, want 2", got)
	}

	var dstFile Ino
	var dstAttr Attr
	if st := m.Lookup(ctx, dstDir, "file", &dstFile, &dstAttr, false); st != 0 {
		t.Fatalf("lookup cloned file: %s", st)
	}
	m.OnMsg(DeleteSlice, func(args ...interface{}) error {
		t.Fatalf("slice %d should still have a reference", args[0].(uint64))
		return nil
	})
	if err := m.deleteChunk(dstFile, 0); err != nil {
		t.Fatalf("delete cloned chunk: %s", err)
	}
	if got := sqlSliceRefCount(t, m, slice1, sliceSize); got != 1 {
		t.Fatalf("slice1 refs after deleting clone chunk: got %d, want 1", got)
	}
	if got := sqlSliceRefCount(t, m, slice2, sliceSize); got != 1 {
		t.Fatalf("slice2 refs after deleting clone chunk: got %d, want 1", got)
	}
}

func sqlSliceRefCount(t *testing.T, m *dbMeta, id uint64, size uint32) int {
	t.Helper()
	ref := sliceRef{Id: id}
	ok, err := m.db.Get(&ref)
	if err != nil {
		t.Fatalf("get slice ref %d: %s", id, err)
	}
	if !ok {
		return 0
	}
	if ref.Size != size {
		t.Fatalf("slice ref %d size: got %d, want %d", id, ref.Size, size)
	}
	return ref.Refs
}

type insertCountingLogger struct {
	xormlog.ContextLogger
	table  *regexp.Regexp
	mu     sync.Mutex
	counts map[string]int
}

func (l *insertCountingLogger) BeforeSQL(xormlog.LogContext) {}

func (l *insertCountingLogger) AfterSQL(ctx xormlog.LogContext) {
	if m := l.table.FindStringSubmatch(ctx.SQL); m != nil && ctx.Err == nil {
		l.mu.Lock()
		l.counts[m[1]]++
		l.mu.Unlock()
	}
}

func (l *insertCountingLogger) IsShowSQL() bool { return true }

func TestSQLiteBatchCloneMultiRowInsert(t *testing.T) {
	metaClient, err := newSQLMeta("sqlite3", path.Join(t.TempDir(), "jfs-batch-clone-insert.db"), testConfig())
	if err != nil {
		t.Fatalf("create meta: %s", err)
	}
	m := metaClient.(*dbMeta)
	t.Cleanup(func() { _ = m.Shutdown() })
	if err := m.Reset(); err != nil {
		t.Fatalf("reset meta: %s", err)
	}
	if err := m.Init(testFormat(), true); err != nil {
		t.Fatalf("init meta: %s", err)
	}

	ctx := Background()
	var srcDir, dstDir Ino
	if st := m.Mkdir(ctx, RootInode, "src_insert", 0777, 022, 0, &srcDir, nil); st != 0 {
		t.Fatalf("mkdir src_insert: %s", st)
	}
	if st := m.Mkdir(ctx, RootInode, "dst_insert", 0777, 022, 0, &dstDir, nil); st != 0 {
		t.Fatalf("mkdir dst_insert: %s", st)
	}

	// Enough rows for several multi-row statements per table.
	batch := min(200, m.getTxnBatchNum())
	files, symlinks := 3*batch+7, batch+1
	const sliceSize = uint32(4096)
	slices := make(map[string]uint64, files)
	xattrs := make(map[string]bool)
	for i := 0; i < files; i++ {
		name := fmt.Sprintf("f%d", i)
		var ino Ino
		if st := m.Mknod(ctx, srcDir, name, TypeFile, 0644, 022, 0, "", &ino, nil); st != 0 {
			t.Fatalf("mknod %s: %s", name, st)
		}
		var id uint64
		if st := m.NewSlice(ctx, &id); st != 0 {
			t.Fatalf("new slice: %s", st)
		}
		if st := m.Write(ctx, ino, 0, 0, Slice{Id: id, Size: sliceSize, Len: sliceSize}, time.Now()); st != 0 {
			t.Fatalf("write %s: %s", name, st)
		}
		slices[name] = id
		if i%3 == 0 {
			if st := m.SetXattr(ctx, ino, "user.name", []byte(name), XattrCreateOrReplace); st != 0 {
				t.Fatalf("setxattr %s: %s", name, st)
			}
			xattrs[name] = true
		}
	}
	for i := 0; i < symlinks; i++ {
		var ino Ino
		if st := m.Symlink(ctx, srcDir, fmt.Sprintf("s%d", i), fmt.Sprintf("/target/%d", i), &ino, nil); st != 0 {
			t.Fatalf("symlink s%d: %s", i, st)
		}
	}

	var entries []*Entry
	if st := m.Readdir(ctx, srcDir, 1, &entries); st != 0 {
		t.Fatalf("readdir src_insert: %s", st)
	}
	var batchEntries []*Entry
	for _, e := range entries {
		if name := string(e.Name); name != "." && name != ".." {
			batchEntries = append(batchEntries, e)
		}
	}

	counter := &insertCountingLogger{
		ContextLogger: m.db.Logger(),
		table:         regexp.MustCompile(`(?i)^\s*INSERT\s+INTO\s+\W?` + regexp.QuoteMeta(m.tablePrefix) + `(\w+)`),
		counts:        make(map[string]int),
	}
	m.db.SetLogger(counter)
	var cloned uint64
	st := m.getBase().BatchClone(ctx, srcDir, dstDir, batchEntries, CLONE_MODE_PRESERVE_ATTR, 022, &cloned)
	m.db.SetLogger(counter.ContextLogger)
	if st != 0 {
		t.Fatalf("batch clone: %s", st)
	}
	if int(cloned) != files+symlinks {
		t.Fatalf("batch clone count: got %d, want %d", cloned, files+symlinks)
	}
	for table, rows := range map[string]int{
		"node":    files + symlinks,
		"edge":    files + symlinks,
		"chunk":   files,
		"symlink": symlinks,
		"xattr":   len(xattrs),
	} {
		if got, want := counter.counts[table], (rows+batch-1)/batch; got != want {
			t.Fatalf("INSERT statements for %d %s rows: got %d, want %d", rows, table, got, want)
		}
	}

	var cloneEntries []*Entry
	if st := m.Readdir(ctx, dstDir, 1, &cloneEntries); st != 0 {
		t.Fatalf("readdir dst_insert: %s", st)
	}
	var seen int
	for _, e := range cloneEntries {
		name := string(e.Name)
		if name == "." || name == ".." {
			continue
		}
		seen++
		if e.Attr.Typ == TypeSymlink {
			var target []byte
			if st := m.ReadLink(ctx, e.Inode, &target); st != 0 || string(target) != "/target/"+name[1:] {
				t.Fatalf("readlink cloned %s: %s %q", name, st, target)
			}
			continue
		}
		var got []Slice
		if st := m.Read(ctx, e.Inode, 0, &got); st != 0 || len(got) != 1 || got[0].Id != slices[name] {
			t.Fatalf("read cloned %s: %s %+v", name, st, got)
		}
		if refs := sqlSliceRefCount(t, m, slices[name], sliceSize); refs != 2 {
			t.Fatalf("refs of slice in %s: got %d, want 2", name, refs)
		}
		var value []byte
		st := m.GetXattr(ctx, e.Inode, "user.name", &value)
		if xattrs[name] && (st != 0 || string(value) != name) {
			t.Fatalf("getxattr cloned %s: %s %q", name, st, value)
		} else if !xattrs[name] && st != ENOATTR {
			t.Fatalf("getxattr cloned %s: got %s, want ENOATTR", name, st)
		}
	}
	if seen != files+symlinks {
		t.Fatalf("cloned entries: got %d, want %d", seen, files+symlinks)
	}
}

func TestMySQLClient(t *testing.T) { //skip mutate
	m, err := newSQLMeta("mysql", "root:@/dev", testConfig())
	if err != nil || m.Name() != "mysql" {
		t.Fatalf("create meta: %s", err)
	}
	testMeta(t, m)
}

func TestMySQLRetryDialError(t *testing.T) { //skip mutate
	var failDials atomic.Int32
	mysql.RegisterDialContext("jfs-flaky-tcp", func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		if failDials.Add(-1) >= 0 {
			addr = "127.0.0.1:1" // nothing listens here: a real "connect: connection refused" dial error
		}
		return d.DialContext(ctx, "tcp", addr)
	})
	m, err := newSQLMeta("mysql", "root:@jfs-flaky-tcp(127.0.0.1:3306)/dev", testConfig())
	if err != nil {
		t.Fatalf("create meta: %s", err)
	}
	t.Cleanup(func() { _ = m.Shutdown() })
	if err := m.Reset(); err != nil {
		t.Fatalf("reset meta: %s", err)
	}
	if err := m.Init(testFormat(), true); err != nil {
		t.Fatalf("init meta: %s", err)
	}
	ctx := Background()
	var inode Ino
	var attr Attr
	if st := m.Create(ctx, RootInode, "f", 0644, 022, 0, &inode, &attr); st != 0 {
		t.Fatalf("create: %s", st)
	}
	t.Cleanup(func() { m.Close(ctx, inode) })

	m.(*dbMeta).db.DB().SetMaxIdleConns(0) // every statement opens a new connection
	failDials.Store(3)
	if st := m.Write(ctx, inode, 0, 0, Slice{Id: 1, Size: 100, Len: 100}, time.Now()); st != 0 {
		t.Fatalf("write during a short connect outage: %s", st)
	}
	if failDials.Load() >= 0 {
		t.Fatalf("dial failures were not injected")
	}
	dnsErr := &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "Temporary failure in name resolution", Name: "db", IsTemporary: true}}
	if !m.(*dbMeta).shouldRetry(dnsErr) {
		t.Fatalf("DNS lookup failure should be retried")
	}
	// an established connection may have executed the statement already
	if m.(*dbMeta).shouldRetry(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}) {
		t.Fatalf("read error on an established connection should not be retried")
	}
}

func TestPostgreSQLClient(t *testing.T) { //skip mutate
	if os.Getenv("SKIP_NON_CORE") == "true" {
		t.Skipf("skip non-core test")
	}
	m, err := newSQLMeta("postgres", "localhost:5432/test?sslmode=disable", testConfig())
	if err != nil || m.Name() != "postgres" {
		t.Fatalf("create meta: %s", err)
	}
	testMeta(t, m)
}

func TestPostgreSQLClientWithSearchPath(t *testing.T) { //skip mutate
	_, err := newSQLMeta("postgres", "localhost:5432/test?sslmode=disable&search_path=juicefs,public", testConfig())
	if !strings.Contains(err.Error(), "currently, only one schema is supported in search_path") {
		t.Fatalf("TestPostgreSQLClientWithSearchPath error: %s", err)
	}
}

func TestRecoveryMysqlPwd(t *testing.T) { //skip mutate
	testCase := []struct {
		addr   string
		expect string
	}{
		// no password
		{"root@(localhost:3306)/db1",
			"root@(localhost:3306)/db1",
		},
		// no password
		{"root:@(localhost:3306)/db1",
			"root:@(localhost:3306)/db1",
		},

		{"root::@@(localhost:3306)/db1",
			"root::@@(localhost:3306)/db1",
		},

		{"root:@:@(localhost:3306)/db1",
			"root:@:@(localhost:3306)/db1",
		},

		// no special char
		{"root:password@(localhost:3306)/db1",
			"root:password@(localhost:3306)/db1",
		},

		// set from env @
		{"root:pass%40word@(localhost:3306)/db1",
			"root:pass@word@(localhost:3306)/db1",
		},

		// direct pass special char @
		{"root:pass@word@(localhost:3306)/db1",
			"root:pass@word@(localhost:3306)/db1",
		},

		// set from env |
		{"root:pass%7Cword@(localhost:3306)/db1",
			"root:pass|word@(localhost:3306)/db1",
		},

		// direct pass special char |
		{"root:pass|word@(localhost:3306)/db1",
			"root:pass|word@(localhost:3306)/db1",
		},

		// set from env :
		{"root:pass%3Aword@(localhost:3306)/db1",
			"root:pass:word@(localhost:3306)/db1",
		},

		// direct pass special char :
		{"root:pass:word@(localhost:3306)/db1",
			"root:pass:word@(localhost:3306)/db1",
		},
	}
	for _, tc := range testCase {
		if got := recoveryMysqlPwd(tc.addr); got != tc.expect {
			t.Fatalf("recoveryMysqlPwd error: expect %s but got %s", tc.expect, got)
		}
	}
}

func TestGetCustomConfig(t *testing.T) {
	u := "mysql://root:password@tcp(localhost:3306)/db1?max_open_conns=100&notDefine=str"
	_, after, _ := strings.Cut(u, "?")
	query, err := url.ParseQuery(after)
	if err != nil {
		t.Fatalf("url parse query error: %s", err)
	}
	maxOpenConns, err := extractCustomConfig(&query, "max_open_conns", 1)
	if err != nil {
		t.Fatalf("getCustomConfig error: %s", err)
	}
	if maxOpenConns != 100 {
		t.Fatalf("getCustomConfig error: expect 100 but got %d", maxOpenConns)
	}
	if query.Has("max_open_conns") {
		t.Fatalf("getCustomConfig error: expect not found but found")
	}

	not, err := extractCustomConfig(&query, "notSetKey", "default")
	if err != nil {
		t.Fatalf("getCustomConfig error: %s", err)
	}
	if not != "default" {
		t.Fatalf("getCustomConfig error: expect default but got %s", not)
	}
	if !query.Has("notDefine") {
		t.Fatalf("getCustomConfig error: expect found but not")
	}

}

func batchTestDB(t *testing.T) *dbMeta {
	t.Helper()
	t.Setenv("JFS_EXPERIMENTAL_WRITE_BATCH", "pack")
	engine, addr := "sqlite3", path.Join(t.TempDir(), "batch.db")
	if dsn := os.Getenv("JFS_BATCH_TEST_POSTGRES"); dsn != "" {
		base, query, _ := strings.Cut(dsn, "?")
		q, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		q.Set("table_prefix", q.Get("table_prefix")+strings.ToLower(t.Name()))
		engine, addr = "postgres", base+"?"+q.Encode()
	}
	client, err := newSQLMeta(engine, addr, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	m := client.(*dbMeta)
	t.Cleanup(func() { _ = m.Shutdown() })
	if err := m.Init(testFormat(), false); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSQLSliceBatch(t *testing.T) {
	m := batchTestDB(t)
	ctx := Background()
	var src, dst Ino
	for name, file := range map[string]*Ino{"source": &src, "target": &dst} {
		if st := m.Mknod(ctx, RootInode, name, TypeFile, 0644, 0, 0, "", file, nil); st != 0 {
			t.Fatal(st)
		}
	}
	var a, b uint64
	for _, id := range []*uint64{&a, &b} {
		if st := m.NewSlice(ctx, id); st != 0 {
			t.Fatal(st)
		}
	}
	writes := []SliceWrite{
		{0, Slice{a, 8, 0, 4}},
		{12, Slice{b, 4, 0, 4}},
		{20, Slice{a, 8, 4, 4}}, // non-adjacent references to the same object
	}
	if st := m.WriteBatch(ctx, src, 0, writes, time.Now()); st != 0 {
		t.Fatal(st)
	}
	// A duplicate ID forces failure after appending the mappings. A retry
	// must not leave a second set of mappings or increment existing refs.
	if st := m.WriteBatch(ctx, src, 0, writes, time.Now()); st == 0 {
		t.Fatal("duplicate insert accepted")
	}
	if raw, st := m.doRead(ctx, src, 0); st != 0 || len(raw) != 3 || raw[2].off != 4 || raw[1].pos != 12 {
		t.Fatalf("invalid raw mappings: %v, %v", raw, st)
	}
	check := func(n int) {
		t.Helper()
		if x, y := sqlSliceRefCount(t, m, a, 8), sqlSliceRefCount(t, m, b, 4); x != 2*n || y != n {
			t.Fatalf("expected %d copies, got refs %d and %d", n, x, y)
		}
	}
	check(1)
	var copied, length uint64
	if st := m.CopyFileRange(ctx, src, 0, dst, 0, 24, 0, &copied, &length); st != 0 || copied != 24 || length != 24 {
		t.Fatalf("copy: %v, %d, %d", st, copied, length)
	}
	check(2)
	if err := m.deleteChunk(src, 0); err != nil {
		t.Fatal(err)
	}
	check(1)
	raw, st := m.doRead(ctx, dst, 0)
	read := buildSlice(raw)
	if st != 0 || len(read) != 5 || read[1].Id != 0 || read[2] != writes[1].Slice || read[4] != writes[2].Slice {
		t.Fatalf("read after deletion: %v, %v", read, st)
	}
	m.conf.MaxDeletes = 0 // inspect counts before physical deletion
	if err := m.deleteChunk(dst, 0); err != nil {
		t.Fatal(err)
	}
	check(0)
}

// Exercise the reference delta for repeated IDs, holes, a copy batch
// boundary, and a mapping that spans two destination chunks.
func TestSQLCopyBatch(t *testing.T) {
	m := batchTestDB(t)
	ctx := Background()
	var src, dst Ino
	for name, file := range map[string]*Ino{"src": &src, "dst": &dst} {
		if st := m.Mknod(ctx, RootInode, name, TypeFile, 0644, 0, 0, "", file, nil); st != 0 {
			t.Fatal(st)
		}
	}
	var id uint64
	if st := m.NewSlice(ctx, &id); st != 0 {
		t.Fatal(st)
	}
	const n = 160
	var w []SliceWrite
	for i := uint32(0); i < n; i++ {
		w = append(w, SliceWrite{i * 8, Slice{id, n * 4, i * 4, 4}})
	}
	if st := m.WriteBatch(ctx, src, 0, w, time.Now()); st != 0 {
		t.Fatal(st)
	}
	var copied, length uint64
	const size = n*8 - 4
	if st := m.CopyFileRange(ctx, src, 0, dst, ChunkSize-2, size, 0, &copied, &length); st != 0 || copied != size || length != ChunkSize-2+size {
		t.Fatalf("copy: %v, %d, %d", st, copied, length)
	}
	if got := sqlSliceRefCount(t, m, id, n*4); got != 2*n+1 {
		t.Fatalf("refs=%d", got)
	}
	raw, st := m.doRead(ctx, dst, 1)
	if st != 0 || len(raw) != n*2-1 || raw[0].off != 2 || raw[0].len != 2 || raw[len(raw)-1].off != (n-1)*4 {
		t.Fatalf("incorrect second chunk: %v, %d slices", st, len(raw))
	}
}

// Distinct source inodes can refer to the same objects in opposite order.
// The two halves must not be locked independently at the 256-mapping boundary.
func TestSQLCopyRefOrder(t *testing.T) {
	if os.Getenv("JFS_BATCH_TEST_POSTGRES") == "" {
		t.Skip("requires an isolated PostgreSQL database")
	}
	m := batchTestDB(t)
	ctx := Background()
	file := func(name string) Ino {
		t.Helper()
		var ino Ino
		if st := m.Mknod(ctx, RootInode, name, TypeFile, 0644, 0, 0, "", &ino, nil); st != 0 {
			t.Fatal(st)
		}
		return ino
	}
	const n = 512
	root := file("root")
	writes := make([]SliceWrite, n)
	for i := range writes {
		var id uint64
		if st := m.NewSlice(ctx, &id); st != 0 {
			t.Fatal(st)
		}
		writes[i] = SliceWrite{uint32(i), Slice{id, 1, 0, 1}}
	}
	if st := m.WriteBatch(ctx, root, 0, writes, time.Now()); st != 0 {
		t.Fatal(st)
	}
	copyRange := func(from Ino, in uint64, to Ino, out, size uint64) {
		var copied uint64
		if st := m.CopyFileRange(ctx, from, in, to, out, size, 0, &copied, nil); st != 0 || copied != size {
			t.Errorf("copied %d of %d: %v", copied, size, st)
		}
	}
	var src, dst [4]Ino
	for i := range src {
		src[i], dst[i] = file(fmt.Sprintf("src%d", i)), file(fmt.Sprintf("dst%d", i))
		for j := 0; j < 2; j++ {
			copyRange(root, uint64((i+j)%2)*(n/2), src[i], uint64(j)*(n/2), n/2)
		}
	}
	const rounds = 3
	for range rounds {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range src {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				copyRange(src[i], 0, dst[i], 0, n)
			}()
		}
		close(start)
		wg.Wait()
	}
	// Successful retries would otherwise hide deadlocks.
	var metric dto.Metric
	if err := m.txRestart.WithLabelValues("CopyFileRange").Write(&metric); err != nil {
		t.Fatal(err)
	}
	if retries := metric.GetCounter().GetValue(); retries != 0 {
		t.Errorf("CopyFileRange retried %g times", retries)
	}
	for i, ino := range dst {
		raw, st := m.doRead(ctx, ino, 0)
		if st != 0 || len(raw) != rounds*n {
			t.Fatalf("destination %d: %d mappings, %v", i, len(raw), st)
		}
		for j, r := range raw {
			if r.id != writes[(i*n/2+j)%n].Id || r.pos != uint32(j%n) {
				t.Fatalf("destination %d: incorrect mapping %d", i, j)
			}
		}
	}
	for _, w := range writes {
		if got := sqlSliceRefCount(t, m, w.Id, w.Size); got != 1+len(src)+rounds*len(dst) {
			t.Fatalf("object %d has %d references", w.Id, got)
		}
	}
}
