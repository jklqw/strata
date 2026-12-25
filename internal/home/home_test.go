//go:build linux

package home

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/sandbox"
)

type fakeSandboxProvider struct {
	mu       sync.Mutex
	boxes    map[string]*sandbox.Sandbox
	activity map[string]int
}

func newFakeSandboxProvider() *fakeSandboxProvider {
	return &fakeSandboxProvider{
		boxes:    make(map[string]*sandbox.Sandbox),
		activity: make(map[string]int),
	}
}

func (f *fakeSandboxProvider) Add(sb *sandbox.Sandbox) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *sb
	f.boxes[sb.ID] = &cp
}

func (f *fakeSandboxProvider) SetState(id string, st sandbox.State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if sb, ok := f.boxes[id]; ok {
		sb.State = st
	}
}

func (f *fakeSandboxProvider) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sb, ok := f.boxes[id]
	if !ok {
		return nil, sandbox.ErrNotFound
	}
	cp := *sb
	return &cp, nil
}

func (f *fakeSandboxProvider) TouchActivity(_ context.Context, id string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.boxes[id]; !ok {
		return sandbox.ErrNotFound
	}
	f.activity[id]++
	return nil
}

func (f *fakeSandboxProvider) ActivityCount(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.activity[id]
}

type homeTestEnv struct {
	dir     string
	sbID    string
	homeDir string
	prov    *fakeSandboxProvider
	svc     *Service
	mux     *http.ServeMux
}

func setupHomeEnv(t *testing.T, tweak func(*Options)) *homeTestEnv {
	t.Helper()
	dir := t.TempDir()
	sbID := "sb_test01"
	sbDir := filepath.Join(dir, sbID)
	homeDir := filepath.Join(sbDir, "home")
	if err := os.MkdirAll(homeDir, 0o750); err != nil {
		t.Fatal(err)
	}

	prov := newFakeSandboxProvider()
	prov.Add(&sandbox.Sandbox{
		ID:            sbID,
		OwnerID:       "u_alice",
		Name:          "dev",
		Username:      "alice",
		UID:           10000,
		UsernsUIDBase: 200000,
		State:         sandbox.StateRunning,
	})

	opts := Options{
		SandboxesDir:        dir,
		Sandboxes:           prov,
		MaxFileBytes:        512 * 1024,
		DefaultTreePageSize: 50,
		MaxTreePageSize:     100,
		MaxDepth:            16,
		MaxDeleteEntries:    200,
		EventsDebounce:      25 * time.Millisecond,
		EventsMaxWatches:    64,
		EventsQueueSize:     32,
	}
	if tweak != nil {
		tweak(&opts)
	}
	svc, err := NewService(opts)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{})
	RegisterRoutes(mux, svc)

	return &homeTestEnv{
		dir:     dir,
		sbID:    sbID,
		homeDir: homeDir,
		prov:    prov,
		svc:     svc,
		mux:     mux,
	}
}

func TestHomeAPICRUDPreconditionsRangeMoveDeleteAndCold(t *testing.T) {
	env := setupHomeEnv(t, nil)

	// Cold state must return 409 hydrate_required on all Home endpoints.
	env.prov.SetState(env.sbID, sandbox.StateCold)
	for _, tc := range []struct {
		method string
		target string
		body   string
	}{
		{http.MethodGet, "/v1/sandboxes/" + env.sbID + "/home/tree", ""},
		{http.MethodGet, "/v1/sandboxes/" + env.sbID + "/home/files/a.txt", ""},
		{http.MethodPut, "/v1/sandboxes/" + env.sbID + "/home/files/a.txt", "hi"},
		{http.MethodDelete, "/v1/sandboxes/" + env.sbID + "/home/files/a.txt", ""},
		{http.MethodPost, "/v1/sandboxes/" + env.sbID + "/home:move", `{"from":"a","to":"b"}`},
		{http.MethodGet, "/v1/sandboxes/" + env.sbID + "/home/events", ""},
	} {
		req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.target, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		env.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s %s cold status = %d, want 409 (%s)", tc.method, tc.target, rec.Code, rec.Body.String())
		}
		var errResp api.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || errResp.Code != "hydrate_required" {
			t.Fatalf("%s %s cold body = %s, want code=hydrate_required", tc.method, tc.target, rec.Body.String())
		}
	}

	// Stopped-warm sandbox allows Home operations.
	env.prov.SetState(env.sbID, sandbox.StateStopped)

	// PUT If-None-Match:* creates file + intermediate dirs.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/sandboxes/"+env.sbID+"/home/files/proj/hello.txt?mode=0640", strings.NewReader("0123456789abcdef"))
	req.Header.Set("If-None-Match", "*")
	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT create status=%d body=%s", rec.Code, rec.Body.String())
	}
	etag1 := rec.Header().Get("ETag")
	if etag1 == "" {
		t.Fatal("expected non-empty ETag on PUT create")
	}

	// Second create with If-None-Match:* fails with 412.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/sandboxes/"+env.sbID+"/home/files/proj/hello.txt", strings.NewReader("overwrite"))
	req.Header.Set("If-None-Match", "*")
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("PUT If-None-Match:* existing status=%d, want 412", rec.Code)
	}

	// PUT with stale If-Match fails with 412.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/sandboxes/"+env.sbID+"/home/files/proj/hello.txt", strings.NewReader("bad"))
	req.Header.Set("If-Match", `"00000000000000000000000000000000"`)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("PUT stale If-Match status=%d, want 412", rec.Code)
	}

	// Setuid mode must be rejected cleanly.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/sandboxes/"+env.sbID+"/home/files/proj/suid.sh?mode=4755", strings.NewReader("x"))
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT setuid mode status=%d, want 400", rec.Code)
	}

	// GET with If-None-Match returns 304.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/sandboxes/"+env.sbID+"/home/files/proj/hello.txt", nil)
	req.Header.Set("If-None-Match", etag1)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("GET If-None-Match status=%d, want 304", rec.Code)
	}

	// GET with byte Range returns 206.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/sandboxes/"+env.sbID+"/home/files/proj/hello.txt", nil)
	req.Header.Set("Range", "bytes=4-9")
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "456789" {
		t.Fatalf("GET range status=%d body=%q", rec.Code, rec.Body.String())
	}

	// PUT with matching ETag succeeds with 200 and updates ETag.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/sandboxes/"+env.sbID+"/home/files/proj/hello.txt", strings.NewReader("updated"))
	req.Header.Set("If-Match", etag1)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT valid If-Match status=%d body=%s", rec.Code, rec.Body.String())
	}
	etag2 := rec.Header().Get("ETag")
	if etag2 == "" || etag2 == etag1 {
		t.Fatalf("expected updated ETag, got %q (was %q)", etag2, etag1)
	}

	// POST home:move with NOREPLACE conflict, then clean move.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/sandboxes/"+env.sbID+"/home/files/proj/dest.txt", strings.NewReader("existing"))
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT dest.txt status=%d", rec.Code)
	}

	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/sandboxes/"+env.sbID+"/home:move", strings.NewReader(`{"from":"proj/hello.txt","to":"proj/dest.txt","overwrite":false}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST home:move overwrite=false conflict status=%d, want 409 (%s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/sandboxes/"+env.sbID+"/home:move", strings.NewReader(`{"from":"proj/hello.txt","to":"proj/moved.txt"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST home:move status=%d body=%s", rec.Code, rec.Body.String())
	}

	// DELETE non-empty dir without recursive=true -> 409, then recursive=true -> 200.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/v1/sandboxes/"+env.sbID+"/home/files/proj", nil)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE non-empty dir status=%d, want 409", rec.Code)
	}

	req = httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/v1/sandboxes/"+env.sbID+"/home/files/proj?recursive=true", nil)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE recursive=true status=%d body=%s", rec.Code, rec.Body.String())
	}
	if env.prov.ActivityCount(env.sbID) == 0 {
		t.Fatal("expected TouchActivity to be called during Home API operations")
	}
}

func TestHomeAPISizeCapThroughServerMiddleware(t *testing.T) {
	// Verify api.Server's 1 MiB JSON cap does not block streaming Home PUT > 1 MiB,
	// while Home Service enforces its configured MaxFileBytes cap cleanly.
	dir := t.TempDir()
	sbID := "sb_big01"
	if err := os.MkdirAll(filepath.Join(dir, sbID, "home"), 0o750); err != nil {
		t.Fatal(err)
	}
	prov := newFakeSandboxProvider()
	prov.Add(&sandbox.Sandbox{ID: sbID, State: sandbox.StateRunning})

	svc, err := NewService(Options{
		SandboxesDir: dir,
		Sandboxes:    prov,
		MaxFileBytes: 2 << 20, // 2 MiB
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Listen.Unix = filepath.Join(t.TempDir(), "s.sock")
	cfg.Listen.MaxRequestBytes = 256 * 1024 // small JSON body cap (256 KiB)
	gid := uint32(os.Getgid())
	srv, err := api.NewServer(api.ServerOptions{Config: cfg, UnixGIDOverride: &gid})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		RegisterRoutes(mux, svc)
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", cfg.Listen.Unix)
			},
		},
	}

	// 1.2 MiB upload > Listen.MaxRequestBytes (256 KiB) must succeed!
	payload := bytes.Repeat([]byte("A"), 1200*1024)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, "http://unix/v1/sandboxes/"+sbID+"/home/files/big.bin", bytes.NewReader(payload))
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 1.2 MiB status=%d, want 201", resp.StatusCode)
	}

	// 2.5 MiB upload > MaxFileBytes (2 MiB) must return 413 without leaving temp files!
	tooBig := bytes.Repeat([]byte("B"), 2560*1024)
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodPut, "http://unix/v1/sandboxes/"+sbID+"/home/files/toobig.bin", bytes.NewReader(tooBig))
	resp, err = httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT 2.5 MiB status=%d, want 413", resp.StatusCode)
	}
	entries, err := os.ReadDir(filepath.Join(dir, sbID, "home"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if IsTempName(ent.Name()) {
			t.Fatalf("aborted upload left temp file %q behind", ent.Name())
		}
	}
}

func TestHomeSecurityNegativeCasesSpecialFilesSparseAndFilenames(t *testing.T) {
	env := setupHomeEnv(t, func(o *Options) {
		o.MaxFileBytes = 1024 * 1024 // 1 MiB cap for sparse test
		o.MaxDepth = 5
	})

	// Escape outside home via symlink & traversal.
	outsideSecret := filepath.Join(env.dir, "host_secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("TOP_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(env.homeDir, "escape_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(env.homeDir, "linkdir_target"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.dir, filepath.Join(env.homeDir, "dir_escape")); err != nil {
		t.Fatal(err)
	}

	// Traversal attempts
	for _, bad := range []string{"../host_secret.txt", "a/../../etc/passwd", "/etc/passwd", ".strata-tmp-abc"} {
		if _, _, err := env.svc.OpenRead(context.Background(), env.sbID, bad, "", ""); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("OpenRead(%q) err=%v, want ErrInvalidPath", bad, err)
		}
	}

	// Reading symlink directly or traversing through dir symlink must NEVER follow.
	if _, _, err := env.svc.OpenRead(context.Background(), env.sbID, "escape_link", "", ""); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("OpenRead symlink err=%v, want ErrUnsupportedType", err)
	}
	if _, _, err := env.svc.OpenRead(context.Background(), env.sbID, "dir_escape/host_secret.txt", "", ""); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("OpenRead through dir symlink err=%v, want ErrUnsupportedType", err)
	}
	if _, err := env.svc.PutFile(context.Background(), env.sbID, "dir_escape/pwn", strings.NewReader("x"), PutOptions{Mkdirs: true}); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("PutFile through dir symlink err=%v, want ErrUnsupportedType", err)
	}

	// Special files: FIFO & Unix socket must NEVER block/hang daemon GET or PUT!
	fifoPath := filepath.Join(env.homeDir, "hang.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(env.homeDir, "daemon.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	done := make(chan error, 2)
	go func() {
		_, _, err := env.svc.OpenRead(context.Background(), env.sbID, "hang.fifo", "", "")
		done <- err
	}()
	go func() {
		_, _, err := env.svc.OpenRead(context.Background(), env.sbID, "daemon.sock", "", "")
		done <- err
	}()
	for range 2 {
		select {
		case err := <-done:
			if !errors.Is(err, ErrUnsupportedType) {
				t.Fatalf("special file read err=%v, want ErrUnsupportedType", err)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("daemon hung opening FIFO or Unix socket!")
		}
	}

	// Huge sparse file must be rejected on full GET (> MaxFileBytes) yet readable with bounded Range!
	sparsePath := filepath.Join(env.homeDir, "huge.sparse")
	sf, err := os.Create(sparsePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := sf.Truncate(100 << 20); err != nil { // 100 MiB sparse
		_ = sf.Close()
		t.Fatal(err)
	}
	if _, err := sf.WriteAt([]byte("ENDMARK"), (100<<20)-7); err != nil {
		_ = sf.Close()
		t.Fatal(err)
	}
	_ = sf.Close()

	if _, _, err := env.svc.OpenRead(context.Background(), env.sbID, "huge.sparse", "", ""); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("full GET huge sparse file err=%v, want ErrPayloadTooLarge", err)
	}
	rf, _, err := env.svc.OpenRead(context.Background(), env.sbID, "huge.sparse", "bytes=-7", "")
	if err != nil {
		t.Fatalf("ranged GET huge sparse file failed: %v", err)
	}
	data, _ := io.ReadAll(io.NewSectionReader(rf.File, rf.Offset, rf.Length))
	_ = rf.File.Close()
	if string(data) != "ENDMARK" {
		t.Fatalf("sparse suffix data=%q, want ENDMARK", string(data))
	}

	// Hostile filenames: non-UTF8, newline, NFC vs NFD pairs, plus abandoned staging file excluded from tree.
	if err := os.WriteFile(filepath.Join(env.homeDir, "bad\xffname"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.homeDir, "line1\nline2"), []byte("2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.homeDir, "caf\u00e9"), []byte("nfc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.homeDir, "cafe\u0301"), []byte("nfd"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.homeDir, TempPrefix+"crashleftover"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}

	tree, err := env.svc.ListTree(context.Background(), env.sbID, TreeOptions{Limit: 100, Recursive: true})
	if err != nil {
		t.Fatalf("ListTree with hostile filenames failed: %v", err)
	}
	flagsByPath := make(map[string][]string)
	for _, ent := range tree.Entries {
		if IsTempName(ent.Name) {
			t.Fatalf("temp file %q leaked into tree listing", ent.Name)
		}
		flagsByPath[ent.Path] = ent.Flags
		if ent.Path == "escape_link" && ent.SymlinkTarget != outsideSecret {
			t.Fatalf("symlink target=%q, want %q", ent.SymlinkTarget, outsideSecret)
		}
	}
	hasFlag := func(flags []string, want string) bool {
		for _, f := range flags {
			if f == want {
				return true
			}
		}
		return false
	}
	if !hasFlag(flagsByPath["bad\xffname"], "invalid_utf8") {
		t.Fatalf("missing invalid_utf8 flag: %+v", flagsByPath)
	}
	if !hasFlag(flagsByPath["line1\nline2"], "contains_newline") {
		t.Fatalf("missing contains_newline flag: %+v", flagsByPath)
	}
	if !hasFlag(flagsByPath["caf\u00e9"], "nfc_nfd_collision") || !hasFlag(flagsByPath["cafe\u0301"], "nfc_nfd_collision") {
		t.Fatalf("missing nfc_nfd_collision flags: %+v", flagsByPath)
	}
	if !hasFlag(flagsByPath["hang.fifo"], "unsupported_special") || !hasFlag(flagsByPath["daemon.sock"], "unsupported_special") {
		t.Fatalf("missing unsupported_special flags: %+v", flagsByPath)
	}

	// Crash staging cleanup removes .strata-tmp-* safely.
	removed, err := env.svc.CleanupAllTempFiles(context.Background())
	if err != nil || removed != 1 {
		t.Fatalf("CleanupAllTempFiles removed=%d err=%v, want 1, nil", removed, err)
	}
}

func TestHomeTreeDeterministicPaginationAndDeepTreeCap(t *testing.T) {
	env := setupHomeEnv(t, func(o *Options) {
		o.MaxTreePageSize = 20
		o.MaxDepth = 4
	})

	// Create 35 files + nested directory ordering test ("a/1.txt" vs "a-2.txt").
	if err := os.MkdirAll(filepath.Join(env.homeDir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(env.homeDir, "a", "1.txt"), []byte("1"), 0o600)
	_ = os.WriteFile(filepath.Join(env.homeDir, "a-2.txt"), []byte("2"), 0o600)
	for i := range 33 {
		name := fmt.Sprintf("f_%03d.txt", i)
		_ = os.WriteFile(filepath.Join(env.homeDir, name), []byte("x"), 0o600)
	}
	// Exceed MaxDepth=4 cleanly -> flagged truncated instead of crashing/OOM.
	deepPath := filepath.Join(env.homeDir, "d1", "d2", "d3", "d4", "d5", "leaf.txt")
	if err := os.MkdirAll(filepath.Dir(deepPath), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(deepPath, []byte("deep"), 0o600)

	seen := make([]string, 0, 45)
	cursor := ""
	pages := 0
	for {
		pages++
		if pages > 10 {
			t.Fatal("pagination loop did not terminate")
		}
		resp, err := env.svc.ListTree(context.Background(), env.sbID, TreeOptions{
			Cursor:    cursor,
			Limit:     10,
			Recursive: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range resp.Entries {
			seen = append(seen, ent.Path)
		}
		if resp.NextCursor == "" {
			break
		}
		cursor = resp.NextCursor
	}
	// Every entry up to max depth must appear exactly once.
	uniq := make(map[string]int, len(seen))
	for _, p := range seen {
		uniq[p]++
		if uniq[p] > 1 {
			t.Fatalf("duplicate paginated path %q in %v", p, seen)
		}
	}
	if uniq["a/1.txt"] != 1 || uniq["a-2.txt"] != 1 || uniq["f_032.txt"] != 1 {
		t.Fatalf("missing expected paginated paths: count=%d", len(seen))
	}
	if uniq["d1/d2/d3/d4/d5/leaf.txt"] != 0 {
		t.Fatalf("deep path beyond MaxDepth=4 should not have been walked: %v", seen)
	}
}

func TestHomeHostileWriterSymlinkSwapRace(t *testing.T) {
	env := setupHomeEnv(t, nil)

	outside := filepath.Join(env.dir, "host_outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "target.txt"), []byte("OUTSIDE"), 0o600); err != nil {
		t.Fatal(err)
	}
	raceSub := filepath.Join(env.homeDir, "race")
	if err := os.MkdirAll(raceSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(raceSub, "target.txt"), []byte("INSIDE"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		altDir := filepath.Join(env.homeDir, ".swap_dir_real")
		_ = os.MkdirAll(altDir, 0o755)
		_ = os.WriteFile(filepath.Join(altDir, "target.txt"), []byte("INSIDE"), 0o600)
		linkTmp := filepath.Join(env.homeDir, ".swap_link_tmp")

		for i := 0; !stop.Load(); i++ {
			if i%2 == 0 {
				_ = os.RemoveAll(raceSub)
				_ = os.Symlink(outside, linkTmp)
				_ = os.Rename(linkTmp, raceSub)
			} else {
				_ = os.RemoveAll(raceSub)
				_ = os.MkdirAll(raceSub, 0o755)
				_ = os.WriteFile(filepath.Join(raceSub, "target.txt"), []byte("INSIDE"), 0o600)
			}
		}
	}()

	for range 120 {
		rf, _, err := env.svc.OpenRead(context.Background(), env.sbID, "race/target.txt", "", "")
		if err == nil {
			b, _ := io.ReadAll(io.LimitReader(rf.File, 64))
			_ = rf.File.Close()
			if string(b) == "OUTSIDE" {
				stop.Store(true)
				wg.Wait()
				t.Fatal("SECURITY VIOLATION: OpenRead followed swapped symlink outside home!")
			}
			continue
		}
		if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrUnsupportedType) && !errors.Is(err, ErrConflict) {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("unexpected error during symlink swap race: %v", err)
		}
	}
	stop.Store(true)
	wg.Wait()
}

func TestHomeEventsSSEDebounceAndOverflowResync(t *testing.T) {
	env := setupHomeEnv(t, func(o *Options) {
		o.EventsDebounce = 30 * time.Millisecond
		o.EventsQueueSize = 4
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// HTTP SSE end-to-end test via httptest.Server for debounced change batching.
	ts := httptest.NewServer(env.mux)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/sandboxes/"+env.sbID+"/home/events", nil)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status=%d", resp.StatusCode)
	}

	// Burst writes to same file -> debounced change event.
	for i := range 5 {
		if _, err := env.svc.PutFile(context.Background(), env.sbID, "notes.txt", strings.NewReader("v"+strconv.Itoa(i)), PutOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	reader := bufio.NewReader(resp.Body)
	readEvent := func(timeout time.Duration) (string, WatchEvent) {
		deadline := time.Now().Add(timeout)
		var evName, dataLine string
		for time.Now().Before(deadline) {
			line, rErr := reader.ReadString('\n')
			if rErr != nil {
				t.Fatalf("SSE read err: %v", rErr)
			}
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "event:"):
				evName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				dataLine = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			case line == "" && dataLine != "":
				var we WatchEvent
				if err := json.Unmarshal([]byte(dataLine), &we); err != nil {
					t.Fatalf("decode SSE WatchEvent: %v (%s)", err, dataLine)
				}
				return evName, we
			}
		}
		t.Fatal("timed out waiting for SSE event")
		return "", WatchEvent{}
	}

	evName, we := readEvent(2 * time.Second)
	if evName != "change" || len(we.Events) == 0 {
		t.Fatalf("expected debounced change event, got %q %+v", evName, we)
	}

	// Overflow test: queueSize=4, write 20 distinct files inside one debounce batch -> triggers resync_required!
	overflowCh, err := env.svc.WatchEvents(ctx, env.sbID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		_ = os.WriteFile(filepath.Join(env.homeDir, fmt.Sprintf("burst_%02d.txt", i)), []byte("x"), 0o600)
	}
	gotResync := false
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for !gotResync {
		select {
		case ev, ok := <-overflowCh:
			if !ok {
				t.Fatal("watch channel closed before resync_required")
			}
			if ev.Type == "resync_required" {
				gotResync = true
			}
		case <-timer.C:
			t.Fatal("timed out waiting for resync_required on queue overflow")
		}
	}
}

func FuzzValidateRelativePath(f *testing.F) {
	seeds := []string{
		"",
		"foo.txt",
		"dir/sub/file.txt",
		"../secret",
		"a/../../b",
		"/etc/passwd",
		"a\x00b",
		".",
		"./foo",
		"foo/",
		"a//b",
		".strata-tmp-1234",
		strings.Repeat("a/", 80) + "leaf",
		strings.Repeat("x", 300),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		segs, clean, err := ValidateRelativePath(raw, false, 64)
		if err != nil {
			return
		}
		if len(segs) == 0 || len(segs) > 64 {
			t.Fatalf("unexpected segment count %d for %q", len(segs), raw)
		}
		if strings.HasPrefix(clean, "/") || strings.HasSuffix(clean, "/") || strings.ContainsRune(clean, '\x00') {
			t.Fatalf("invalid clean path %q returned for %q", clean, raw)
		}
		for _, seg := range segs {
			if seg == "" || seg == "." || seg == ".." || len(seg) > maxSegmentBytes || IsTempName(seg) || strings.ContainsRune(seg, '/') {
				t.Fatalf("unsafe segment %q accepted for %q", seg, raw)
			}
		}
	})
}

func TestHomeHostileWriterSwapRacesWriteDeleteMove(t *testing.T) {
	env := setupHomeEnv(t, nil)

	outside := filepath.Join(env.dir, "outside_target_dir")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "target.txt")
	if err := os.WriteFile(outsideFile, []byte("DO_NOT_TOUCH"), 0o600); err != nil {
		t.Fatal(err)
	}
	raceSub := filepath.Join(env.homeDir, "race_w")
	if err := os.MkdirAll(raceSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(raceSub, "target.txt"), []byte("seed"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		linkTmp := filepath.Join(env.homeDir, ".race_w_link")
		for i := 0; !stop.Load(); i++ {
			if i%2 == 0 {
				_ = os.RemoveAll(raceSub)
				_ = os.Symlink(outside, linkTmp)
				_ = os.Rename(linkTmp, raceSub)
			} else {
				_ = os.RemoveAll(raceSub)
				_ = os.MkdirAll(raceSub, 0o755)
				_ = os.WriteFile(filepath.Join(raceSub, "target.txt"), []byte("seed"), 0o600)
			}
		}
	}()

	for i := range 90 {
		switch i % 3 {
		case 0:
			_, err := env.svc.PutFile(context.Background(), env.sbID, "race_w/target.txt", strings.NewReader("overwrite"), PutOptions{})
			if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrUnsupportedType) && !errors.Is(err, ErrConflict) {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("unexpected PutFile error during swap race: %v", err)
			}
		case 1:
			_, err := env.svc.Delete(context.Background(), env.sbID, "race_w/target.txt", false)
			if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrUnsupportedType) && !errors.Is(err, ErrConflict) {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("unexpected Delete error during swap race: %v", err)
			}
		default:
			_, err := env.svc.PutFile(context.Background(), env.sbID, "move_src.txt", strings.NewReader("mv"), PutOptions{})
			if err == nil {
				_, mErr := env.svc.Move(context.Background(), env.sbID, MoveRequest{
					From:      "move_src.txt",
					To:        "race_w/target.txt",
					Overwrite: true,
				})
				if mErr != nil && !errors.Is(mErr, ErrNotFound) && !errors.Is(mErr, ErrUnsupportedType) && !errors.Is(mErr, ErrConflict) {
					stop.Store(true)
					wg.Wait()
					t.Fatalf("unexpected Move error during swap race: %v", mErr)
				}
			}
		}
	}
	stop.Store(true)
	wg.Wait()

	gotOutside, err := os.ReadFile(outsideFile)
	if err != nil || string(gotOutside) != "DO_NOT_TOUCH" {
		t.Fatalf("SECURITY VIOLATION: outside file altered during write/delete/move race! got=%q err=%v", string(gotOutside), err)
	}
}

func TestHomeSpecialFilesPutMoveAndHTTP(t *testing.T) {
	env := setupHomeEnv(t, nil)

	fifoPath := filepath.Join(env.homeDir, "hang.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(env.homeDir, "sock.unix")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	// PutFile overwriting FIFO/socket must fail fast without opening/blocking on special file.
	done := make(chan error, 2)
	go func() {
		_, putErr := env.svc.PutFile(context.Background(), env.sbID, "hang.fifo", strings.NewReader("x"), PutOptions{})
		done <- putErr
	}()
	go func() {
		_, putErr := env.svc.PutFile(context.Background(), env.sbID, "sock.unix", strings.NewReader("x"), PutOptions{})
		done <- putErr
	}()
	for range 2 {
		select {
		case pErr := <-done:
			if !errors.Is(pErr, ErrUnsupportedType) {
				t.Fatalf("PutFile on special file err=%v, want ErrUnsupportedType", pErr)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("daemon hung on PutFile targeting FIFO/socket")
		}
	}

	// HTTP GET on FIFO returns 415 immediately.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/sandboxes/"+env.sbID+"/home/files/hang.fifo", nil)
	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("HTTP GET FIFO status=%d, want 415 body=%s", rec.Code, rec.Body.String())
	}

	// Move over a FIFO with overwrite=true replaces the directory entry via renameat2 without opening FIFO.
	if _, err := env.svc.PutFile(context.Background(), env.sbID, "regular.txt", strings.NewReader("safe"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	mvDone := make(chan error, 1)
	go func() {
		_, mvErr := env.svc.Move(context.Background(), env.sbID, MoveRequest{From: "regular.txt", To: "hang.fifo", Overwrite: true})
		mvDone <- mvErr
	}()
	select {
	case mvErr := <-mvDone:
		if mvErr != nil {
			t.Fatalf("Move overwrite FIFO err=%v", mvErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Move targeting FIFO blocked")
	}
}

func TestHomeHardlinksAndFileModifiedDuringRead(t *testing.T) {
	env := setupHomeEnv(t, func(o *Options) {
		o.MaxFileBytes = 16 << 20
	})

	// Hardlink detection + non-mutating atomic PUT replacement + non-UTF8 symlink target.
	orig := filepath.Join(env.homeDir, "hl_a.txt")
	alias := filepath.Join(env.homeDir, "hl_b.txt")
	if err := os.WriteFile(orig, []byte("original-link-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("bad\xfftarget", filepath.Join(env.homeDir, "bad_sym")); err != nil {
		t.Fatal(err)
	}

	tree, err := env.svc.ListTree(context.Background(), env.sbID, TreeOptions{Limit: 50, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	var sawHardlink, sawBadSym bool
	for _, ent := range tree.Entries {
		if ent.Path == "hl_a.txt" {
			sawHardlink = slicesContains(ent.Flags, "hardlink")
		}
		if ent.Path == "bad_sym" {
			sawBadSym = ent.SymlinkTargetBase64 != "" && slicesContains(ent.Flags, "invalid_utf8_target")
		}
	}
	if !sawHardlink || !sawBadSym {
		t.Fatalf("expected hardlink (%v) and invalid_utf8_target (%v) flags, entries=%+v", sawHardlink, sawBadSym, tree.Entries)
	}
	hlRF, _, err := env.svc.OpenRead(context.Background(), env.sbID, "hl_a.txt", "", "")
	if err != nil || !hlRF.Meta.Hardlinks {
		t.Fatalf("expected OpenRead Meta.Hardlinks=true, got rf=%+v err=%v", hlRF, err)
	}
	_ = hlRF.File.Close()

	// PutFile replaces hl_a atomically without altering hardlink alias hl_b.
	if _, err := env.svc.PutFile(context.Background(), env.sbID, "hl_a.txt", strings.NewReader("replaced"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	aliasBytes, err := os.ReadFile(alias)
	if err != nil || string(aliasBytes) != "original-link-data" {
		t.Fatalf("hardlink alias mutated on PutFile: %q err=%v", string(aliasBytes), err)
	}

	// File changing during read over real HTTP/1.1 delivers Trailer X-Strata-File-Modified: true.
	ts := httptest.NewServer(env.mux)
	t.Cleanup(ts.Close)

	streamPath := filepath.Join(env.homeDir, "mutating.bin")
	payload := bytes.Repeat([]byte("A"), 16<<20)
	if err := os.WriteFile(streamPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	// Untouched read reports trailer false.
	reqOK, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/v1/sandboxes/"+env.sbID+"/home/files/mutating.bin", nil)
	if err != nil {
		t.Fatal(err)
	}
	respOK, err := ts.Client().Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respOK.Body)
	_ = respOK.Body.Close()
	if got := respOK.Trailer.Get("X-Strata-File-Modified"); got != "false" {
		t.Fatalf("untouched GET Trailer X-Strata-File-Modified=%q, want false", got)
	}

	// Mutate backing inode while reading chunks slowly -> trailer reports true.
	reqMod, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/v1/sandboxes/"+env.sbID+"/home/files/mutating.bin", nil)
	if err != nil {
		t.Fatal(err)
	}
	respMod, err := ts.Client().Do(reqMod)
	if err != nil {
		t.Fatal(err)
	}
	var mutStop atomic.Bool
	var mutWG sync.WaitGroup
	mutWG.Add(1)
	go func() {
		defer mutWG.Done()
		f, oErr := os.OpenFile(streamPath, os.O_WRONLY, 0)
		if oErr != nil {
			return
		}
		defer func() { _ = f.Close() }()
		for !mutStop.Load() {
			_, _ = f.WriteAt([]byte("MUTATED_MID_STREAM"), 8<<20)
			time.Sleep(1 * time.Millisecond)
		}
	}()
	buf := make([]byte, 4096)
	_, _ = io.ReadFull(respMod.Body, buf)
	time.Sleep(15 * time.Millisecond)
	_, _ = io.Copy(io.Discard, respMod.Body)
	_ = respMod.Body.Close()
	mutStop.Store(true)
	mutWG.Wait()
	if got := respMod.Trailer.Get("X-Strata-File-Modified"); got != "true" {
		t.Fatalf("mutated mid-read Trailer X-Strata-File-Modified=%q, want true", got)
	}

	// Direct unit check on truncation detection as well.
	rf, _, err := env.svc.OpenRead(context.Background(), env.sbID, "mutating.bin", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rf.File.Close() }()
	if !modifiedDuringRead(rf, rf.TotalSize-10) {
		t.Fatal("expected modifiedDuringRead=true on short copy")
	}
}

func TestHomeLargeDirPaginationAndRecursiveDeleteCap(t *testing.T) {
	env := setupHomeEnv(t, func(o *Options) {
		o.MaxTreePageSize = 50
		o.MaxDeleteEntries = 200
	})

	bigDir := filepath.Join(env.homeDir, "hugeflat")
	if err := os.MkdirAll(bigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 250 {
		if err := os.WriteFile(filepath.Join(bigDir, fmt.Sprintf("f_%03d.txt", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cursor := ""
	seen := make(map[string]struct{}, 250)
	pages := 0
	for {
		tree, err := env.svc.ListTree(context.Background(), env.sbID, TreeOptions{
			Prefix: "hugeflat",
			Cursor: cursor,
			Limit:  50,
		})
		if err != nil {
			t.Fatalf("ListTree page %d err=%v", pages, err)
		}
		if len(tree.Entries) > 50 {
			t.Fatalf("page size %d exceeded MaxTreePageSize=50", len(tree.Entries))
		}
		for _, ent := range tree.Entries {
			seen[ent.Path] = struct{}{}
		}
		pages++
		if tree.NextCursor == "" {
			break
		}
		cursor = tree.NextCursor
	}
	if len(seen) != 250 || pages != 5 {
		t.Fatalf("expected 250 entries across 5 pages, got entries=%d pages=%d", len(seen), pages)
	}

	// Recursive delete exceeding MaxDeleteEntries=200 must abort cleanly with ErrPayloadTooLarge.
	if _, err := env.svc.Delete(context.Background(), env.sbID, "hugeflat", true); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("recursive Delete > MaxDeleteEntries err=%v, want ErrPayloadTooLarge", err)
	}
}

type fakeRestoreChecker struct {
	active atomic.Bool
}

func (f *fakeRestoreChecker) HasActiveRestore(_ context.Context, _ string) (bool, error) {
	return f.active.Load(), nil
}

func TestHomeWritersRefuseBlockedStates409(t *testing.T) {
	restoreChk := &fakeRestoreChecker{}
	env := setupHomeEnv(t, func(opts *Options) {
		opts.RestoreChecker = restoreChk
	})
	if err := os.WriteFile(filepath.Join(env.homeDir, "seed.txt"), []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	assert409AllWriters := func(label string) {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/sandboxes/"+env.sbID+"/home/files/blocked.txt", strings.NewReader("nope"))
		rec := httptest.NewRecorder()
		env.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s: PUT status=%d want 409 (%s)", label, rec.Code, rec.Body.String())
		}

		req = httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/v1/sandboxes/"+env.sbID+"/home/files/seed.txt", nil)
		rec = httptest.NewRecorder()
		env.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s: DELETE status=%d want 409 (%s)", label, rec.Code, rec.Body.String())
		}

		req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/sandboxes/"+env.sbID+"/home:move", strings.NewReader(`{"from":"seed.txt","to":"moved.txt"}`))
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		env.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s: POST move status=%d want 409 (%s)", label, rec.Code, rec.Body.String())
		}
	}

	for _, st := range []sandbox.State{sandbox.StateEvicting, sandbox.StateCold, sandbox.StateHydrating, sandbox.State("restoring")} {
		env.prov.SetState(env.sbID, st)
		assert409AllWriters("state=" + string(st))
	}

	env.prov.SetState(env.sbID, sandbox.StateStopped)
	restoreChk.active.Store(true)
	assert409AllWriters("active_restore_run")
	restoreChk.active.Store(false)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/sandboxes/"+env.sbID+"/home/files/allowed.txt", strings.NewReader("ok"))
	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected PUT allowed in stopped state, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func slicesContains(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}
