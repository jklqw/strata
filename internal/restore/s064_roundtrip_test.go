//go:build linux

package restore_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/snapshot"
	"github.com/jklqw/strata/internal/store"
)

type indExtent struct {
	isData bool
	offset int64
	length int64
}

type indEntry struct {
	relPath    string
	kind       string // "file", "dir", "symlink", "whiteout"
	mode       uint32
	uid        uint32
	gid        uint32
	size       int64
	mtimeNs    int64
	nlink      uint64
	inodeID    uint64
	sha256     string
	extents    []indExtent
	linkTarget string
	xattrs     map[string]string
}

// collectIndependentTree walks rootDir completely independently of Strata's scanner/manifest
// packages, opening every directory with os.OpenRoot (O_RDONLY|RESOLVE_BENEATH semantics via os.Root).
func collectIndependentTree(t *testing.T, rootDir string, uidBase uint32) map[string]indEntry {
	t.Helper()
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatalf("os.OpenRoot(%s): %v", rootDir, err)
	}
	defer func() { _ = root.Close() }()

	out := make(map[string]indEntry)

	var walkDir func(relPrefix string, dir *os.File)
	walkDir = func(relPrefix string, dir *os.File) {
		names, rErr := dir.Readdirnames(-1)
		if rErr != nil {
			t.Fatalf("Readdirnames(%q): %v", relPrefix, rErr)
		}
		sort.Strings(names)
		dirFD := int(dir.Fd())
		for _, name := range names {
			if name == "." || name == ".." {
				continue
			}
			rel := name
			if relPrefix != "" {
				rel = relPrefix + "/" + name
			}
			var st unix.Stat_t
			if sErr := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); sErr != nil {
				t.Fatalf("Fstatat(%q): %v", rel, sErr)
			}
			uid := st.Uid
			gid := st.Gid
			if uidBase > 0 && st.Uid >= uidBase && st.Gid >= uidBase {
				uid -= uidBase
				gid -= uidBase
			}
			mtNs := st.Mtim.Sec*1_000_000_000 + st.Mtim.Nsec

			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				subF, oErr := root.OpenFile(rel, os.O_RDONLY, 0)
				if oErr != nil {
					t.Fatalf("root.OpenFile dir %q: %v", rel, oErr)
				}
				xa := readIndXattrs(int(subF.Fd()))
				out[rel] = indEntry{
					relPath: rel,
					kind:    "dir",
					mode:    st.Mode & 0o7777,
					uid:     uid,
					gid:     gid,
					mtimeNs: mtNs,
					nlink:   st.Nlink,
					inodeID: st.Ino,
					xattrs:  xa,
				}
				walkDir(rel, subF)
				_ = subF.Close()

			case unix.S_IFREG:
				subF, oErr := root.OpenFile(rel, os.O_RDONLY, 0)
				if oErr != nil {
					t.Fatalf("root.OpenFile file %q: %v", rel, oErr)
				}
				h := sha256.New()
				if _, cErr := io.Copy(h, subF); cErr != nil {
					_ = subF.Close()
					t.Fatalf("read %q: %v", rel, cErr)
				}
				exts := readIndExtents(int(subF.Fd()), st.Size)
				xa := readIndXattrs(int(subF.Fd()))
				_ = subF.Close()
				out[rel] = indEntry{
					relPath: rel,
					kind:    "file",
					mode:    st.Mode & 0o7777,
					uid:     uid,
					gid:     gid,
					size:    st.Size,
					mtimeNs: mtNs,
					nlink:   st.Nlink,
					inodeID: st.Ino,
					sha256:  hex.EncodeToString(h.Sum(nil)),
					extents: exts,
					xattrs:  xa,
				}

			case unix.S_IFLNK:
				buf := make([]byte, 4096)
				n, lErr := unix.Readlinkat(dirFD, name, buf)
				if lErr != nil {
					t.Fatalf("Readlinkat(%q): %v", rel, lErr)
				}
				out[rel] = indEntry{
					relPath:    rel,
					kind:       "symlink",
					mode:       0o777,
					uid:        uid,
					gid:        gid,
					mtimeNs:    mtNs,
					linkTarget: string(buf[:n]),
				}

			case unix.S_IFCHR:
				out[rel] = indEntry{
					relPath: rel,
					kind:    "whiteout",
					mode:    st.Mode & 0o7777,
					uid:     st.Uid,
					gid:     st.Gid,
					mtimeNs: mtNs,
				}

			default:
				t.Fatalf("unexpected file type %#o at %q", st.Mode&unix.S_IFMT, rel)
			}
		}
	}

	topF, err := root.OpenFile(".", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open root '.': %v", err)
	}
	defer func() { _ = topF.Close() }()
	walkDir("", topF)
	return out
}

func readIndExtents(fd int, fileSize int64) []indExtent {
	if fileSize == 0 {
		return nil
	}
	var out []indExtent
	pos := int64(0)
	for pos < fileSize {
		dOff, err := unix.Seek(fd, pos, unix.SEEK_DATA)
		if err != nil {
			out = append(out, indExtent{isData: false, offset: pos, length: fileSize - pos})
			break
		}
		if dOff > fileSize {
			dOff = fileSize
		}
		if dOff > pos {
			out = append(out, indExtent{isData: false, offset: pos, length: dOff - pos})
		}
		if dOff >= fileSize {
			break
		}
		hOff, err := unix.Seek(fd, dOff, unix.SEEK_HOLE)
		if err != nil {
			hOff = fileSize
		}
		if hOff > fileSize {
			hOff = fileSize
		}
		if hOff > dOff {
			out = append(out, indExtent{isData: true, offset: dOff, length: hOff - dOff})
		}
		pos = hOff
	}
	return out
}

func readIndXattrs(fd int) map[string]string {
	sz, err := unix.Flistxattr(fd, nil)
	if err != nil || sz <= 0 {
		return nil
	}
	buf := make([]byte, sz)
	n, err := unix.Flistxattr(fd, buf)
	if err != nil || n <= 0 {
		return nil
	}
	out := make(map[string]string)
	for _, rawName := range bytes.Split(buf[:n], []byte{0}) {
		if len(rawName) == 0 {
			continue
		}
		name := string(rawName)
		if !strings.HasPrefix(name, "user.") && name != "trusted.overlay.opaque" {
			continue
		}
		vsz, vErr := unix.Fgetxattr(fd, name, nil)
		if vErr != nil {
			continue
		}
		val := make([]byte, vsz)
		vn, vErr := unix.Fgetxattr(fd, name, val)
		if vErr != nil {
			continue
		}
		out[name] = string(val[:vn])
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func compareTreesIndependent(t *testing.T, wantDir, gotDir string, wantUIDBase, gotUIDBase uint32) error {
	t.Helper()
	wantMap := collectIndependentTree(t, wantDir, wantUIDBase)
	gotMap := collectIndependentTree(t, gotDir, gotUIDBase)

	if len(wantMap) != len(gotMap) {
		return fmt.Errorf("entry count mismatch: want=%d got=%d", len(wantMap), len(gotMap))
	}

	// Track hardlink inode equivalence across both trees.
	wantInodeToGroup := make(map[uint64]string)
	gotInodeToGroup := make(map[uint64]string)

	keysList := make([]string, 0, len(wantMap))
	for k := range wantMap {
		keysList = append(keysList, k)
	}
	sort.Strings(keysList)

	for _, rel := range keysList {
		w := wantMap[rel]
		g, ok := gotMap[rel]
		if !ok {
			return fmt.Errorf("missing path %x", []byte(rel))
		}
		if w.kind != g.kind {
			return fmt.Errorf("%q kind mismatch: want=%s got=%s", rel, w.kind, g.kind)
		}
		if w.mode != g.mode || w.uid != g.uid || w.gid != g.gid || w.size != g.size || w.mtimeNs != g.mtimeNs {
			return fmt.Errorf("%q meta mismatch: want=(mode=%o uid=%d gid=%d sz=%d mt=%d) got=(mode=%o uid=%d gid=%d sz=%d mt=%d)",
				rel, w.mode, w.uid, w.gid, w.size, w.mtimeNs, g.mode, g.uid, g.gid, g.size, g.mtimeNs)
		}
		if w.linkTarget != g.linkTarget {
			return fmt.Errorf("%q symlink target mismatch: want=%q got=%q", rel, w.linkTarget, g.linkTarget)
		}
		if w.sha256 != g.sha256 {
			return fmt.Errorf("%q content hash mismatch: want=%s got=%s", rel, w.sha256, g.sha256)
		}
		if w.kind == "file" {
			if w.nlink != g.nlink {
				return fmt.Errorf("%q nlink mismatch: want=%d got=%d", rel, w.nlink, g.nlink)
			}
			wGrp, wHas := wantInodeToGroup[w.inodeID]
			gGrp, gHas := gotInodeToGroup[g.inodeID]
			if wHas != gHas || (wHas && wGrp != gGrp) {
				return fmt.Errorf("%q hardlink inode equivalence mismatch: wantGrp=%q gotGrp=%q", rel, wGrp, gGrp)
			}
			if !wHas {
				wantInodeToGroup[w.inodeID] = rel
				gotInodeToGroup[g.inodeID] = rel
			}
			if len(w.extents) != len(g.extents) {
				return fmt.Errorf("%q sparse extent count mismatch: want=%v got=%v", rel, w.extents, g.extents)
			}
			for i := range w.extents {
				if w.extents[i] != g.extents[i] {
					return fmt.Errorf("%q extent[%d] mismatch: want=%+v got=%+v", rel, i, w.extents[i], g.extents[i])
				}
			}
		}
		if len(w.xattrs) != len(g.xattrs) {
			return fmt.Errorf("%q xattr count mismatch: want=%v got=%v", rel, w.xattrs, g.xattrs)
		}
		for xk, xv := range w.xattrs {
			if gv, ok := g.xattrs[xk]; !ok || gv != xv {
				return fmt.Errorf("%q xattr[%q] mismatch: want=%q got=%q", rel, xk, xv, gv)
			}
		}
	}
	return nil
}

func generateRandomTree(t *testing.T, rng *rand.Rand, dir string, isSystem, privileged bool, uidBase uint32) {
	t.Helper()
	// Special unicode, NFC/NFD, non-UTF-8, deep nesting, sparse, hardlink, symlink, empty, burst files.
	dirs := []string{
		"",
		"sub",
		"sub/deep/n1/n2/n3/n4/n5",
		"caf\xc3\xa9",
		"cafe\xcc\x81",
		string([]byte{'b', 'i', 'n', '_', 0xff, 0xfe}),
	}
	var createdDirs []string
	var createdFiles []string

	setValidMtime := func(p string, isSym bool) {
		var ns int64
		switch rng.Intn(4) {
		case 0:
			ns = 0
		case 1:
			ns = 1700000000_123456789
		case 2:
			ns = 1893456000_987654321
		default:
			ns = time.Date(2025, 6, 15, 8, 30, 0, rng.Intn(1_000_000_000), time.UTC).UnixNano()
		}
		flags := 0
		if isSym {
			flags = unix.AT_SYMLINK_NOFOLLOW
		}
		ts := [2]unix.Timespec{{Nsec: unix.UTIME_OMIT}, unix.NsecToTimespec(ns)}
		_ = unix.UtimesNanoAt(unix.AT_FDCWD, p, ts[:], flags)
	}

	assignOwnershipAndMode := func(p string, baseMode uint32, isDir bool) {
		if privileged && uidBase > 0 {
			uidPool := []uint32{0, 1000, 65534, 65535}
			u := uidPool[rng.Intn(len(uidPool))]
			g := uidPool[rng.Intn(len(uidPool))]
			_ = unix.Lchown(p, int(uidBase+u), int(uidBase+g))
		}
		m := baseMode
		switch rng.Intn(6) {
		case 0:
			if isDir {
				m = 0o1777
			} else {
				m = 0o4755
			}
		case 1:
			if !isDir {
				m = 0o2755
			}
		}
		_ = unix.Chmod(p, m)
	}

	for _, rel := range dirs {
		if rel == "" {
			continue
		}
		parts := strings.Split(rel, "/")
		curRel := ""
		for _, part := range parts {
			if curRel == "" {
				curRel = part
			} else {
				curRel += "/" + part
			}
			full := filepath.Join(dir, curRel)
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			seenDir := false
			for _, existing := range createdDirs {
				if existing == curRel {
					seenDir = true
					break
				}
			}
			if !seenDir {
				createdDirs = append(createdDirs, curRel)
			}
		}
	}

	// Add an opaque dir (trusted.overlay.opaque in privileged system mode, user.xattr unpriv).
	if len(createdDirs) > 0 && rng.Intn(2) == 0 {
		opRel := filepath.Join(createdDirs[0], "opaque_dir")
		opFull := filepath.Join(dir, opRel)
		_ = os.MkdirAll(opFull, 0o755)
		if privileged && isSystem {
			_ = unix.Setxattr(opFull, "trusted.overlay.opaque", []byte("y"), 0)
		}
		_ = unix.Setxattr(opFull, "user.tag", []byte("opaque"), 0)
		createdDirs = append(createdDirs, opRel)
	}

	fileCount := 4 + rng.Intn(12)
	for i := range fileCount {
		parent := createdDirs[rng.Intn(len(createdDirs))]
		if rng.Intn(4) == 0 {
			parent = ""
		}
		name := fmt.Sprintf("f_%d", i)
		if i == 0 {
			name = "empty.bin"
		}
		rel := name
		if parent != "" {
			rel = parent + "/" + name
		}
		full := filepath.Join(dir, rel)
		f, err := os.OpenFile(full, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case i == 0:
			// Empty file.
		case i == 1 && rng.Intn(2) == 0:
			// Sparse file with multi-MiB hole.
			holeSz := int64(256*1024 + rng.Intn(2*1024*1024))
			_ = f.Truncate(holeSz + 4096)
			_, _ = f.WriteAt([]byte("HEAD"), 0)
			_, _ = f.WriteAt([]byte("TAIL"), holeSz+4092)
		case i == 2 && rng.Intn(3) == 0:
			// Larger multi-chunk file (~350 KiB).
			buf := make([]byte, 350*1024)
			for j := range buf {
				buf[j] = byte((j*31 + int(rng.Int31n(251))) & 0xff)
			}
			_, _ = f.Write(buf)
		default:
			sz := rng.Intn(4096) + 1
			buf := make([]byte, sz)
			for j := range buf {
				buf[j] = byte((j + i + rng.Intn(256)) & 0xff)
			}
			_, _ = f.Write(buf)
		}
		_ = f.Close()
		_ = unix.Setxattr(full, "user.seed", []byte(fmt.Sprintf("v-%d", rng.Intn(100))), 0)
		assignOwnershipAndMode(full, 0o644, false)
		setValidMtime(full, false)
		createdFiles = append(createdFiles, rel)
	}

	// Hardlink group across directories.
	if len(createdFiles) >= 1 && len(createdDirs) >= 2 {
		tgt := createdFiles[len(createdFiles)-1]
		hlRel := createdDirs[1] + "/hl_copy"
		if err := os.Link(filepath.Join(dir, tgt), filepath.Join(dir, hlRel)); err == nil {
			createdFiles = append(createdFiles, hlRel)
		}
	}

	// Dangling and looping symlinks.
	symTarget := "nonexistent-target"
	if len(createdFiles) > 0 && rng.Intn(2) == 0 {
		symTarget = filepath.Base(createdFiles[0])
	}
	symA := filepath.Join(dir, "sym_a")
	symB := filepath.Join(dir, "sym_b")
	_ = os.Symlink(symTarget, symA)
	if privileged && uidBase > 0 {
		_ = unix.Lchown(symA, int(uidBase+1000), int(uidBase+1000))
	}
	setValidMtime(symA, true)
	if rng.Intn(2) == 0 {
		_ = os.Symlink("sym_a", symB)
		if privileged && uidBase > 0 {
			_ = unix.Lchown(symB, int(uidBase+1000), int(uidBase+1000))
		}
		setValidMtime(symB, true)
	}

	// Whiteouts in privileged system scope (mknod c 0 0, mode 0644, host 0:0).
	if privileged && isSystem && rng.Intn(2) == 0 {
		wh := filepath.Join(dir, ".wh.deleted_base_file")
		if err := unix.Mknod(wh, unix.S_IFCHR|0o644, 0); err == nil {
			_ = unix.Chown(wh, 0, 0)
			setValidMtime(wh, false)
		}
	}

	// Set directory modes and mtimes deepest-first so files inside don't overwrite them.
	sort.Slice(createdDirs, func(i, j int) bool {
		return len(createdDirs[i]) > len(createdDirs[j])
	})
	for _, rel := range createdDirs {
		full := filepath.Join(dir, rel)
		assignOwnershipAndMode(full, 0o755, true)
		setValidMtime(full, false)
	}
}

func TestS064RoundTripProperty500Seeds(t *testing.T) {
	ctx := context.Background()
	h := newRestoreHarness(t)

	sb := &sandbox.Sandbox{
		ID:            "sbx_prop",
		OwnerID:       "u_prop",
		Name:          "prop",
		Username:      "alice",
		UID:           10000,
		Image:         "ubuntu-24.04@1.0.1",
		State:         sandbox.StateStopped,
		UsernsUIDBase: 0,
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	refDir := filepath.Join(h.baseDir, "ref_copy")
	if err := os.MkdirAll(refDir, 0o755); err != nil {
		t.Fatal(err)
	}

	const totalSeeds = 500
	for seed := int64(1); seed <= totalSeeds; seed++ {
		rng := rand.New(rand.NewSource(seed)) //nolint:gosec // deterministic seeded property test
		scope := manifest.ScopeHome
		subName := "home"
		if seed%2 == 0 {
			scope = manifest.ScopeSystem
			subName = "upper"
		}

		// Reset staging & reference dirs.
		targetDir := filepath.Join(sbDir, subName)
		_ = os.RemoveAll(targetDir)
		_ = os.RemoveAll(refDir)
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			t.Fatal(err)
		}
		generateRandomTree(t, rng, targetDir, scope == manifest.ScopeSystem, false, 0)

		// Capture independent baseline copy before checkpoint+destroy.
		if err := os.Rename(targetDir, refDir); err != nil {
			t.Fatal(err)
		}
		// Copy refDir back into targetDir via cp/walk? Simpler: generate directly into refDir then copy tree?
		// Better: recreate via helper or just snapshot refDir? Wait: generateRandomTree with SAME seed
		// won't copy timestamps if clock varies; instead copy refDir -> targetDir preserving everything!
		if err := copyTreeExact(refDir, targetDir); err != nil {
			t.Fatalf("seed=%d copyTreeExact: %v", seed, err)
		}

		cpRes, err := h.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{
			Scope: string(scope),
			Mode:  snapshot.ModeBestEffort,
		})
		if err != nil {
			t.Fatalf("FAILING_SEED=%d CreateSync: %v", seed, err)
		}

		// Destroy local directory completely before restore.
		_ = os.RemoveAll(targetDir)
		_ = os.MkdirAll(targetDir, 0o755)
		_ = os.WriteFile(filepath.Join(targetDir, "DESTROYED"), []byte("1"), 0o644)

		rj, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cpRes.Checkpoints[0].ID, restore.Request{}, fmt.Sprintf("prop-%d", seed))
		if err != nil {
			t.Fatalf("FAILING_SEED=%d RestoreAsync: %v", seed, err)
		}
		rd := waitJob(t, h.runner, rj.ID)
		if rd.Status != jobs.StatusCompleted {
			t.Fatalf("FAILING_SEED=%d restore failed: %s (%s)", seed, rd.Status, rd.ErrorMsg)
		}

		if cmpErr := compareTreesIndependent(t, refDir, targetDir, 0, 0); cmpErr != nil {
			keepDir, _ := os.MkdirTemp("", fmt.Sprintf("strata-s064-fail-seed%d-*", seed))
			_ = copyTreeExact(refDir, filepath.Join(keepDir, "want"))
			_ = copyTreeExact(targetDir, filepath.Join(keepDir, "got"))
			t.Fatalf("FAILING_SEED=%d (%s) preserved_dir=%s mismatch: %v", seed, scope, keepDir, cmpErr)
		}
	}
}

func copyTreeExact(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	type inodeKey struct {
		dev, ino uint64
	}
	seenInodes := make(map[inodeKey]string)
	var copyDir func(sDir, dDir string) error
	copyDir = func(sDir, dDir string) error {
		entries, err := os.ReadDir(sDir)
		if err != nil {
			return err
		}
		var dirs []string
		for _, ent := range entries {
			name := ent.Name()
			sp := filepath.Join(sDir, name)
			dp := filepath.Join(dDir, name)
			var st unix.Stat_t
			if err := unix.Lstat(sp, &st); err != nil {
				return err
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				if err := os.Mkdir(dp, 0o755); err != nil {
					return err
				}
				_ = copyXattrsPath(sp, dp)
				_ = unix.Chmod(dp, st.Mode&0o7777)
				dirs = append(dirs, name)
			case unix.S_IFREG:
				ik := inodeKey{st.Dev, st.Ino}
				if first, ok := seenInodes[ik]; ok && st.Nlink > 1 {
					if err := os.Link(first, dp); err != nil {
						return err
					}
					continue
				}
				if err := copySparseFile(sp, dp, &st); err != nil {
					return err
				}
				seenInodes[ik] = dp
			case unix.S_IFLNK:
				tgt, err := os.Readlink(sp)
				if err != nil {
					return err
				}
				if err := os.Symlink(tgt, dp); err != nil {
					return err
				}
				ts := [2]unix.Timespec{{Nsec: unix.UTIME_OMIT}, st.Mtim}
				_ = unix.UtimesNanoAt(unix.AT_FDCWD, dp, ts[:], unix.AT_SYMLINK_NOFOLLOW)
			}
		}
		for _, d := range dirs {
			sp := filepath.Join(sDir, d)
			dp := filepath.Join(dDir, d)
			if err := copyDir(sp, dp); err != nil {
				return err
			}
			var st unix.Stat_t
			if unix.Lstat(sp, &st) == nil {
				ts := [2]unix.Timespec{{Nsec: unix.UTIME_OMIT}, st.Mtim}
				_ = unix.UtimesNanoAt(unix.AT_FDCWD, dp, ts[:], 0)
			}
		}
		return nil
	}
	return copyDir(src, dst)
}

func copySparseFile(sp, dp string, st *unix.Stat_t) error {
	sf, err := os.Open(sp)
	if err != nil {
		return err
	}
	defer func() { _ = sf.Close() }()
	df, err := os.OpenFile(dp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = df.Close() }()
	if st.Size > 0 {
		if err := df.Truncate(st.Size); err != nil {
			return err
		}
		sfd := int(sf.Fd())
		pos := int64(0)
		buf := make([]byte, 64*1024)
		for pos < st.Size {
			dOff, err := unix.Seek(sfd, pos, unix.SEEK_DATA)
			if err != nil {
				break
			}
			if dOff >= st.Size {
				break
			}
			hOff, err := unix.Seek(sfd, dOff, unix.SEEK_HOLE)
			if err != nil || hOff > st.Size {
				hOff = st.Size
			}
			rem := hOff - dOff
			curOff := dOff
			for rem > 0 {
				nChunk := min(int64(len(buf)), rem)
				n, rErr := sf.ReadAt(buf[:nChunk], curOff)
				if n > 0 {
					if _, wErr := df.WriteAt(buf[:n], curOff); wErr != nil {
						return wErr
					}
				}
				if rErr != nil && rErr != io.EOF {
					return rErr
				}
				curOff += int64(n)
				rem -= int64(n)
				if n == 0 {
					break
				}
			}
			pos = hOff
		}
	}
	_ = copyXattrsPath(sp, dp)
	if err := unix.Fchmod(int(df.Fd()), st.Mode&0o7777); err != nil {
		return err
	}
	ts := [2]unix.Timespec{{Nsec: unix.UTIME_OMIT}, st.Mtim}
	return unix.UtimesNanoAt(unix.AT_FDCWD, dp, ts[:], 0)
}

func copyXattrsPath(sp, dp string) error {
	fd, err := unix.Open(sp, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	for k, v := range readIndXattrs(fd) {
		_ = unix.Setxattr(dp, k, []byte(v), 0)
	}
	return nil
}

type spyPutBlobStore struct {
	inner blobstore.BlobStore
	mu    sync.Mutex
	puts  int
	bytes int64
}

func (s *spyPutBlobStore) reset() {
	s.mu.Lock()
	s.puts = 0
	s.bytes = 0
	s.mu.Unlock()
}

func (s *spyPutBlobStore) Check(ctx context.Context, ownerID string, ids []string) ([]string, error) {
	return s.inner.Check(ctx, ownerID, ids)
}
func (s *spyPutBlobStore) Get(ctx context.Context, ownerID, id string) (io.ReadCloser, error) {
	return s.inner.Get(ctx, ownerID, id)
}
func (s *spyPutBlobStore) Put(ctx context.Context, ownerID, id string, r io.Reader, size int64) error {
	s.mu.Lock()
	s.puts++
	s.bytes += size
	s.mu.Unlock()
	return s.inner.Put(ctx, ownerID, id, r, size)
}
func (s *spyPutBlobStore) Delete(ctx context.Context, ownerID, id string) error {
	return s.inner.Delete(ctx, ownerID, id)
}
func (s *spyPutBlobStore) List(ctx context.Context, ownerID, prefix, cursor string) ([]string, string, error) {
	return s.inner.List(ctx, ownerID, prefix, cursor)
}
func (s *spyPutBlobStore) Usage(ctx context.Context, ownerID string) (int64, error) {
	return s.inner.Usage(ctx, ownerID)
}

func TestS064IncrementalCheckpointUploadsOnlyChangedChunks(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	masterPath := filepath.Join(base, "master.key")
	if err := os.WriteFile(masterPath, bytes.Repeat([]byte{0x44}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(masterPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kp.Close() })

	lfs, err := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lfs.Close() })
	spy := &spyPutBlobStore{inner: lfs}

	bus := events.NewBus(db, 64)
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: db, Bus: bus, Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	sbs := &memSandboxes{sbs: make(map[string]*sandbox.Sandbox), dir: filepath.Join(base, "sandboxes")}

	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB:          db,
		BlobStore:   spy,
		Keys:        kp,
		Sandboxes:   sbs,
		Images:      fakeImages{},
		Bus:         bus,
		Runner:      runner,
		ChunkConfig: chunker.Config{MinSize: 32 * 1024, AvgSize: 64 * 1024, MaxSize: 128 * 1024},
		Parallelism: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ckptSvc.Close() })

	sb := &sandbox.Sandbox{
		ID: "sbx_inc", OwnerID: "u_inc", Name: "inc", Username: "alice", UID: 10000,
		Image: "ubuntu-24.04@1.0.1", State: sandbox.StateStopped,
	}
	sbDir := sbs.Add(t, db, sb)
	homeDir := filepath.Join(sbDir, "home")

	// Write 4 separate 512 KiB pseudo-random files (2 MiB total -> ~32 data chunks).
	for i := range 4 {
		data := make([]byte, 512*1024)
		rng := rand.New(rand.NewSource(int64(100 + i))) //nolint:gosec // deterministic data
		_, _ = rng.Read(data)
		if err := os.WriteFile(filepath.Join(homeDir, fmt.Sprintf("stable_%d.bin", i)), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	spy.reset()
	_, err = ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Mode: snapshot.ModeBestEffort})
	if err != nil {
		t.Fatal(err)
	}
	firstPuts, firstBytes := spy.puts, spy.bytes
	if firstPuts < 10 {
		t.Fatalf("expected many data+manifest chunks in first checkpoint, got puts=%d", firstPuts)
	}

	// Small edit: append 64 bytes to ONE small file only (leaving 2 MiB untouched).
	if err := os.WriteFile(filepath.Join(homeDir, "delta.txt"), []byte("tiny-64-byte-delta-payload-0123456789abcdef0123456789abcdef"), 0o644); err != nil {
		t.Fatal(err)
	}
	spy.reset()
	res2, err := ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Mode: snapshot.ModeBestEffort})
	if err != nil {
		t.Fatal(err)
	}
	// Second checkpoint must ONLY upload the new delta chunk + manifest root + manifest stream chunk (~3 blobs max),
	// well under 10% of the initial upload bytes!
	if spy.puts > 4 || spy.bytes >= firstBytes/4 {
		t.Fatalf("expected incremental checkpoint to upload only new chunks + manifest (<=4 puts, <<%dB), got puts=%d bytes=%d (res=%+v)",
			firstBytes/4, spy.puts, spy.bytes, res2)
	}
	if res2.ChunksDeduped < 4 || res2.ChunksUploaded > 4 {
		t.Fatalf("expected >=4 deduped chunks and <=4 uploaded chunks, got deduped=%d uploaded=%d", res2.ChunksDeduped, res2.ChunksUploaded)
	}
}

func FuzzS064RoundTrip(f *testing.F) {
	f.Add(int64(1))
	f.Add(int64(42))
	f.Add(int64(999))

	f.Fuzz(func(t *testing.T, seed int64) {
		ctx := context.Background()
		h := newRestoreHarness(t)
		sb := &sandbox.Sandbox{
			ID: "sbx_fuzz", OwnerID: "u_fuzz", Name: "fuzz", Username: "alice", UID: 10000,
			Image: "ubuntu-24.04@1.0.1", State: sandbox.StateStopped,
		}
		sbDir := h.sandboxes.Add(t, h.db, sb)
		targetDir := filepath.Join(sbDir, "home")
		refDir := filepath.Join(h.baseDir, "ref")
		rng := rand.New(rand.NewSource(seed)) //nolint:gosec // fuzz seed
		generateRandomTree(t, rng, targetDir, false, false, 0)
		if err := os.Rename(targetDir, refDir); err != nil {
			t.Fatal(err)
		}
		if err := copyTreeExact(refDir, targetDir); err != nil {
			t.Fatal(err)
		}
		cpRes, err := h.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Mode: snapshot.ModeBestEffort})
		if err != nil {
			t.Fatalf("CreateSync(seed=%d): %v", seed, err)
		}
		_ = os.RemoveAll(targetDir)
		_ = os.MkdirAll(targetDir, 0o755)
		rj, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cpRes.Checkpoints[0].ID, restore.Request{}, "")
		if err != nil {
			t.Fatal(err)
		}
		rd := waitJob(t, h.runner, rj.ID)
		if rd.Status != jobs.StatusCompleted {
			t.Fatalf("restore(seed=%d) failed: %s", seed, rd.ErrorMsg)
		}
		if cmpErr := compareTreesIndependent(t, refDir, targetDir, 0, 0); cmpErr != nil {
			t.Fatalf("seed=%d mismatch: %v", seed, cmpErr)
		}
	})
}

var _ = atomic.Int64{}
