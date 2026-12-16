package logs_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	stratalog "github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/logs"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

type memSandboxStore struct {
	mu    sync.Mutex
	boxes map[string]*sandbox.Sandbox
}

func newMemSandboxStore() *memSandboxStore {
	return &memSandboxStore{boxes: make(map[string]*sandbox.Sandbox)}
}

func (m *memSandboxStore) put(sb *sandbox.Sandbox) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.boxes[sb.ID] = sb
}

func (m *memSandboxStore) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sb, ok := m.boxes[id]
	if !ok {
		return nil, sandbox.ErrNotFound
	}
	cp := *sb
	return &cp, nil
}

func (m *memSandboxStore) List(_ context.Context, filter sandbox.ListFilter) ([]*sandbox.Sandbox, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*sandbox.Sandbox
	for _, sb := range m.boxes {
		if filter.OwnerID != "" && sb.OwnerID != filter.OwnerID {
			continue
		}
		cp := *sb
		out = append(out, &cp)
	}
	return out, nil
}

func TestRotatingStoreRotationRedactionFloodAndSymlinkSafety(t *testing.T) {
	logDir := filepath.Join(t.TempDir(), "sbx_rot", "logs")
	now := time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := now

	rs := logs.NewRotatingStore(logs.RotatingOptions{
		MaxFileBytes: 400,
		MaxFiles:     3,
		MaxBytesSec:  200,
		BurstBytes:   400,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return curNow
		},
	})

	// 1. Secret redaction + rotation beyond MaxFiles=3.
	lines := []string{
		"boot line 1 ok",
		"Bearer very-secret-jwt-token-9999",
		"password=supersecret_pw_123 user=alice",
		strings.Repeat("A", 140),
		strings.Repeat("B", 140),
		strings.Repeat("C", 140),
	}
	// BurstBytes is 400; advance virtual clock slightly between bursts so all 6 lines fit first phase.
	for i, l := range lines {
		mu.Lock()
		curNow = now.Add(time.Duration(i*2) * time.Second)
		mu.Unlock()
		if err := rs.AppendLines("sbx_rot", logDir, []string{l}); err != nil {
			t.Fatalf("AppendLines[%d]: %v", i, err)
		}
	}

	entries, _, err := rs.ReadEntries(logDir, logs.QueryOptions{})
	if err != nil {
		t.Fatalf("ReadEntries: %v", err)
	}
	// Verify oldest segments were pruned so max file count <= MaxFiles (captured.jsonl, .1, .2).
	if _, err := os.Stat(filepath.Join(logDir, "captured.jsonl.3")); !os.IsNotExist(err) {
		t.Fatalf("expected captured.jsonl.3 to be pruned/absent, stat err=%v", err)
	}
	joined := ""
	for _, e := range entries {
		joined += e.Line + "\n"
	}
	if strings.Contains(joined, "very-secret-jwt-token-9999") || strings.Contains(joined, "supersecret_pw_123") {
		t.Fatalf("captured logs leaked secret:\n%s", joined)
	}

	// 2. Flood protection drops excessive instantaneous burst and emits summary marker on refill.
	mu.Lock()
	curNow = now.Add(60 * time.Second)
	mu.Unlock()
	var floodLines []string
	for i := 0; i < 30; i++ {
		floodLines = append(floodLines, "flood-payload-"+strings.Repeat("X", 60))
	}
	if err := rs.AppendLines("sbx_rot", logDir, floodLines); err != nil {
		t.Fatalf("flood AppendLines: %v", err)
	}
	mu.Lock()
	curNow = now.Add(65 * time.Second)
	mu.Unlock()
	if err := rs.AppendLines("sbx_rot", logDir, []string{"after-flood-recovered"}); err != nil {
		t.Fatalf("recovery AppendLines: %v", err)
	}
	entries2, _, err := rs.ReadEntries(logDir, logs.QueryOptions{Tail: 50, HasTail: true})
	if err != nil {
		t.Fatalf("ReadEntries after flood: %v", err)
	}
	var sawNotice, sawRecovery bool
	for _, e := range entries2 {
		if strings.Contains(e.Line, "console log flood-protected") && strings.Contains(e.Line, "bytes dropped") {
			sawNotice = true
		}
		if e.Line == "after-flood-recovered" {
			sawRecovery = true
		}
	}
	if !sawNotice || !sawRecovery {
		t.Fatalf("expected flood-protection notice and recovery line, got %+v", entries2)
	}

	// 3. Security negative check: symlink inside logDir must be rejected by openat2/NOFOLLOW.
	if runtime.GOOS == "linux" {
		symDir := filepath.Join(t.TempDir(), "sbx_sym", "logs")
		if err := os.MkdirAll(symDir, 0o700); err != nil {
			t.Fatal(err)
		}
		secretTarget := filepath.Join(t.TempDir(), "host_secret.txt")
		if err := os.WriteFile(secretTarget, []byte("HOST_SECRET_DATA\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretTarget, filepath.Join(symDir, "captured.jsonl")); err != nil {
			t.Fatal(err)
		}
		if err := rs.AppendLines("sbx_sym", symDir, []string{"hello"}); err == nil {
			t.Fatal("expected AppendLines to refuse symlink captured.jsonl")
		}
	}
}

func TestLogsServiceHTTPQuerySinceTailAndFollow(t *testing.T) {
	sbDir := t.TempDir()
	st := newMemSandboxStore()
	st.put(&sandbox.Sandbox{
		ID:      "sbx_logtest1",
		OwnerID: "u_owner1",
		Name:    "box1",
		State:   sandbox.StateRunning,
	})

	svc, err := logs.NewService(logs.Options{
		SandboxesDir:   sbDir,
		Sandboxes:      st,
		MaxFileBytes:   16 * 1024,
		MaxFiles:       3,
		MaxBytesPerSec: 128 * 1024,
		BurstBytes:     256 * 1024,
		IngestInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	svc.StartLoop(t.Context())
	defer func() { _ = svc.Close() }()

	logDir := filepath.Join(sbDir, "sbx_logtest1", "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawPath := filepath.Join(logDir, "console.log")
	if err := os.WriteFile(rawPath, []byte("boot line one\nline two token=secret_abc_123\nline three ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	logs.RegisterRoutes(mux, svc)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	doGet := func(target string) (*http.Response, error) {
		req, rErr := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if rErr != nil {
			return nil, rErr
		}
		return http.DefaultClient.Do(req)
	}

	// Tail=2 returns last 2 redacted lines and truncated=true.
	resp, err := doGet(ts.URL + "/v1/sandboxes/sbx_logtest1/logs?tail=2")
	if err != nil {
		t.Fatalf("GET /logs: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var out logs.Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode Response: %v", err)
	}
	if !out.Truncated || len(out.Entries) != 2 {
		t.Fatalf("unexpected logs Response: %+v", out)
	}
	if strings.Contains(out.Entries[0].Line, "secret_abc_123") || !strings.Contains(out.Entries[0].Line, stratalog.RedactedValue) {
		t.Fatalf("expected secret redaction in first entry, got %q", out.Entries[0].Line)
	}
	if out.Entries[1].Line != "line three ok" {
		t.Fatalf("second entry = %q, want line three ok", out.Entries[1].Line)
	}

	// Negative query validation & 404.
	for _, tc := range []struct {
		url  string
		code int
	}{
		{ts.URL + "/v1/sandboxes/sbx_logtest1/logs?tail=999999", http.StatusBadRequest},
		{ts.URL + "/v1/sandboxes/sbx_logtest1/logs?since=-5s", http.StatusBadRequest},
		{ts.URL + "/v1/sandboxes/sbx_logtest1/logs?follow=notabool", http.StatusBadRequest},
		{ts.URL + "/v1/sandboxes/sbx_missing/logs", http.StatusNotFound},
	} {
		r, err := doGet(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != tc.code {
			t.Fatalf("GET %s status=%d, want %d", tc.url, r.StatusCode, tc.code)
		}
	}

	// Since filter in the future returns empty entries slice.
	future := time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339Nano)
	rFut, err := doGet(ts.URL + "/v1/sandboxes/sbx_logtest1/logs?since=" + future)
	if err != nil {
		t.Fatal(err)
	}
	var futOut logs.Response
	_ = json.NewDecoder(rFut.Body).Decode(&futOut)
	_ = rFut.Body.Close()
	if len(futOut.Entries) != 0 {
		t.Fatalf("expected 0 entries for future since, got %d", len(futOut.Entries))
	}

	// Follow=true streams historical + newly appended lines live.
	fCtx, fCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer fCancel()
	fReq, _ := http.NewRequestWithContext(fCtx, http.MethodGet, ts.URL+"/v1/sandboxes/sbx_logtest1/logs?follow=true&tail=1", nil)
	fResp, err := http.DefaultClient.Do(fReq)
	if err != nil {
		t.Fatalf("follow request: %v", err)
	}
	defer func() { _ = fResp.Body.Close() }()

	// Append a live console line after stream is connected.
	go func() {
		time.Sleep(100 * time.Millisecond)
		f, oErr := os.OpenFile(rawPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if oErr == nil {
			_, _ = f.WriteString("live streamed gh_tok ghp_1234567890abcdef123456\n")
			_ = f.Close()
		}
	}()

	sc := bufio.NewScanner(fResp.Body)
	var seenLive bool
	for sc.Scan() {
		var ent logs.LogEntry
		if err := json.Unmarshal(sc.Bytes(), &ent); err != nil {
			t.Fatalf("unmarshal follow line %q: %v", sc.Text(), err)
		}
		if strings.Contains(ent.Line, "ghp_1234567890abcdef123456") {
			t.Fatalf("follow leaked token: %q", ent.Line)
		}
		if strings.Contains(ent.Line, "live streamed gh_tok") {
			seenLive = true
			fCancel()
			break
		}
	}
	if !seenLive {
		t.Fatalf("did not receive live appended follow entry (err=%v)", sc.Err())
	}

	// Stop hook flushes tail partial line without newline safely.
	f, err := os.OpenFile(rawPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("final-partial-without-newline")
	_ = f.Close()
	svc.OnSandboxStop("sbx_logtest1")
	afterStop, err := svc.Query(t.Context(), "sbx_logtest1", logs.QueryOptions{Tail: 5, HasTail: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(afterStop.Entries) == 0 || afterStop.Entries[len(afterStop.Entries)-1].Line != "final-partial-without-newline" {
		t.Fatalf("expected OnSandboxStop to flush partial line, got %+v", afterStop.Entries)
	}
}

func TestAuditStoreRecordsMetadataWithoutSecretValues(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "strata.db")
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Seed sandbox row for FK constraint on exec_audit.sandbox_id.
	if _, err := st.DB().ExecContext(t.Context(), `
		INSERT INTO sandboxes (
			id, owner_id, name, username, uid, image, toolchains_json, state, limits_json, idle_policy_json, env_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, '[]', 'running', '{}', '{}', '{}', 1, 1)
	`, "sbx_aud1", "u_alice", "box", "alice", 10000, "ubuntu-24.04@1.0.1"); err != nil {
		t.Fatalf("seed sandbox row: %v", err)
	}

	aud, err := logs.NewAuditStore(st)
	if err != nil {
		t.Fatalf("NewAuditStore: %v", err)
	}

	unixCtx := api.WithVerifiedIdentity(t.Context(), &api.PeerIdentity{Transport: "unix", HasUnixID: true, UID: 1000, GID: 1000})
	if who := logs.CallerWho(unixCtx); who != "unix:uid=1000,gid=1000" {
		t.Fatalf("CallerWho(unix) = %q, want unix:uid=1000,gid=1000", who)
	}

	ctx := api.WithVerifiedIdentity(t.Context(), &api.PeerIdentity{Transport: "tcp-tls", Subject: "bearer-caller-1"})
	argv0, argc, sha := logs.HashArgv([]string{"/usr/bin/curl", "-H", "Authorization: Bearer TOPSECRET_ARG_99", "--password=MY_RAW_PASS"})
	if argv0 != "/usr/bin/curl" || argc != 4 || len(sha) != 64 {
		t.Fatalf("HashArgv unexpected: argv0=%q argc=%d sha=%q", argv0, argc, sha)
	}

	if err := aud.RecordExecAudit(ctx, logs.AuditEntry{
		Kind:        "exec",
		SandboxID:   "sbx_aud1",
		OwnerID:     "u_alice",
		Who:         logs.CallerWho(ctx),
		Argv0:       argv0,
		Argc:        argc,
		ArgvSHA256:  sha,
		SandboxUser: "10000:10000",
		DurationMS:  42,
		ExitCode:    0,
		CreatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RecordExecAudit exec: %v", err)
	}

	// Negative privacy check: secret-shaped argv0 is redacted before storage.
	sArgv0, sArgc, sSHA := logs.HashArgv([]string{"PASSWORD=VERY_SECRET_INLINE_CMD0"})
	if sArgv0 != stratalog.RedactedValue || sArgc != 1 || len(sSHA) != 64 {
		t.Fatalf("expected secret argv0 redacted, got argv0=%q", sArgv0)
	}
	if err := aud.RecordExecAudit(ctx, logs.AuditEntry{
		Kind:        "terminal",
		SandboxID:   "sbx_aud1",
		OwnerID:     "u_alice",
		Who:         logs.CallerWho(ctx),
		Argv0:       sArgv0,
		Argc:        sArgc,
		ArgvSHA256:  sSHA,
		SandboxUser: "0:0",
		DurationMS:  1200,
		ExitCode:    130,
		CreatedAt:   time.Now().UTC().Add(time.Second),
	}); err != nil {
		t.Fatalf("RecordExecAudit terminal: %v", err)
	}

	rows, err := aud.ListExecAudit(t.Context(), "sbx_aud1", 10)
	if err != nil {
		t.Fatalf("ListExecAudit: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("len(rows) = %d, want 2", len(rows))
	}
	// Newest first -> terminal then exec.
	if rows[0].Kind != "terminal" || rows[0].Argv0 != stratalog.RedactedValue || rows[1].Kind != "exec" || rows[1].Argv0 != "/usr/bin/curl" {
		t.Fatalf("unexpected audit rows: %+v", rows)
	}
	if rows[1].Who != "bearer-caller-1" {
		t.Fatalf("Who = %q, want bearer-caller-1", rows[1].Who)
	}

	// Verify DB contains no leaked secret values anywhere in exec_audit.
	rawBytes, _ := json.Marshal(rows)
	rawStr := string(rawBytes)
	for _, secret := range []string{"TOPSECRET_ARG_99", "MY_RAW_PASS", "VERY_SECRET_INLINE_CMD0"} {
		if strings.Contains(rawStr, secret) {
			t.Fatalf("exec_audit retained raw secret %q: %s", secret, rawStr)
		}
	}
}

func TestLogsFollowSubscribeClosePublishStress(t *testing.T) {
	sbDir := t.TempDir()
	st := newMemSandboxStore()
	st.put(&sandbox.Sandbox{
		ID:      "sbx_logstress",
		OwnerID: "u_owner1",
		Name:    "stress",
		State:   sandbox.StateRunning,
	})
	logDir := filepath.Join(sbDir, "sbx_logstress", "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawPath := filepath.Join(logDir, "console.log")
	if err := os.WriteFile(rawPath, []byte("boot\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc, err := logs.NewService(logs.Options{
		SandboxesDir:   sbDir,
		Sandboxes:      st,
		MaxFileBytes:   64 * 1024,
		MaxFiles:       2,
		MaxBytesPerSec: 1024 * 1024,
		BurstBytes:     2 * 1024 * 1024,
		IngestInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	loopCtx, loopCancel := context.WithCancel(t.Context())
	defer loopCancel()
	svc.StartLoop(loopCtx)

	var wg sync.WaitGroup
	stopAppends := make(chan struct{})

	// Concurrent console log writers.
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				select {
				case <-stopAppends:
					return
				default:
				}
				f, oErr := os.OpenFile(rawPath, os.O_WRONLY|os.O_APPEND, 0o600)
				if oErr == nil {
					_, _ = f.WriteString("stress line\n")
					_ = f.Close()
				}
				if i%10 == 0 {
					_ = id
					time.Sleep(time.Millisecond)
				}
			}
		}(w)
	}

	// Concurrent Follow subscribers starting, consuming briefly, and canceling.
	for s := 0; s < 16; s++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for round := 0; round < 4; round++ {
				fCtx, fCancel := context.WithTimeout(t.Context(), time.Duration(8+(idx+round)%15)*time.Millisecond)
				_ = svc.Follow(fCtx, "sbx_logstress", logs.QueryOptions{Tail: 5, HasTail: true}, func(_ logs.LogEntry) error {
					return nil
				})
				fCancel()
			}
		}(s)
	}

	time.Sleep(35 * time.Millisecond)
	close(stopAppends)
	if err := svc.Close(); err != nil {
		t.Fatalf("svc.Close: %v", err)
	}
	wg.Wait()

	// Follow after Close returns cleanly without blocking or panicking.
	afterCtx, afterCancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer afterCancel()
	if err := svc.Follow(afterCtx, "sbx_logstress", logs.QueryOptions{}, func(_ logs.LogEntry) error {
		return nil
	}); err != nil {
		t.Fatalf("Follow after Close returned err=%v, want nil", err)
	}
}
