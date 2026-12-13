package sandbox_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

func setupSandboxTestEnv(t *testing.T) (*sandbox.Manager, *store.Store, *config.Config, http.Handler) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()

	cfg := config.Default()
	cfg.DataDir = root
	cfg.Limits.Max = config.SandboxLimitsConfig{
		MemoryMB:       4096,
		CPUMillis:      2000,
		CPUBurstMillis: 4000,
		PIDs:           1024,
		DiskMB:         10240,
		NetEgressKBps:  50000,
	}

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	reqRoot := false
	ls, err := layers.NewStore(layers.Options{
		LayersDir:        cfg.LayersDir(),
		TmpDir:           cfg.TmpDir(),
		DB:               st,
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})

	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  cfg.ImagesDir(),
		LayerStore: ls,
		DB:         st,
	})
	if err != nil {
		t.Fatal(err)
	}

	seal := func(name, version string, kind layers.Kind, rel, body string) layers.Meta {
		stg, sErr := ls.NewStage(name)
		if sErr != nil {
			t.Fatal(sErr)
		}
		p := filepath.Join(stg.DiffDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		m, sErr := ls.Seal(ctx, stg, layers.SealInput{Name: name, Version: version, Kind: kind})
		if sErr != nil {
			t.Fatal(sErr)
		}
		return m
	}

	base := seal("ubuntu-24.04", "1.0.0", layers.KindBase, "etc/os-release", "Ubuntu 24.04\n")
	_ = seal("go", "1.27.4", layers.KindToolchain, "opt/strata/toolchains/go/bin/go", "go1.27.4\n")
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name:         "ubuntu-24.04",
		Version:      "1.0.0",
		LayerDigests: []string{base.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	bus := events.NewBus(st, 100)
	mgr, err := sandbox.NewManager(sandbox.Options{
		Config:   cfg,
		DB:       st,
		Registry: reg,
		Bus:      bus,
	})
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{Manager: mgr})
	return mgr, st, cfg, mux
}

func TestSpecValidationNegativeCases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr, _, _, _ := setupSandboxTestEnv(t)

	badUsernames := []string{
		"", "root", "ubuntu", "strata", "systemd-journal", "systemd-network",
		"strata-admin", "strata_svc", "_apt", "daemon", "nobody",
		"Alice", "1alice", "alice.bob", "alice/bob", "../alice",
		strings.Repeat("a", 33),
	}
	for _, u := range badUsernames {
		_, err := mgr.Create(ctx, sandbox.CreateRequest{
			OwnerID:  "u_1",
			Name:     "box1",
			Username: u,
			Image:    "ubuntu-24.04@1.0.0",
		})
		if !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for username %q, got %v", u, err)
		}
	}

	badNames := []string{"", "Box1", "-box", "box_1", "../box", strings.Repeat("b", 64)}
	for _, n := range badNames {
		_, err := mgr.Create(ctx, sandbox.CreateRequest{
			OwnerID:  "u_1",
			Name:     n,
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.0",
		})
		if !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for name %q, got %v", n, err)
		}
	}

	for _, badUID := range []uint32{0, 500, 999, 65534} {
		uid := badUID
		_, err := mgr.Create(ctx, sandbox.CreateRequest{
			OwnerID:  "u_1",
			Name:     "box1",
			Username: "alice",
			UID:      &uid,
			Image:    "ubuntu-24.04@1.0.0",
		})
		if !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for uid=%d, got %v", badUID, err)
		}
	}

	// Swap > 0 must be rejected.
	if _, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_1",
		Name:     "box1",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
		Limits: &sandbox.Limits{
			MemoryMB: 512, CPUMillis: 500, PIDs: 128, DiskMB: 512, SwapMB: 64,
		},
	}); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for swap_mb > 0, got %v", err)
	}

	// Exceeding host maximum memory limit rejected.
	if _, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_1",
		Name:     "box1",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
		Limits: &sandbox.Limits{
			MemoryMB: 8192, CPUMillis: 500, PIDs: 128, DiskMB: 512,
		},
	}); !errors.Is(err, sandbox.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for memory > max, got %v", err)
	}

	// Unknown toolchain and missing image rejected.
	if _, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:    "u_1",
		Name:       "box1",
		Username:   "alice",
		Image:      "ubuntu-24.04@1.0.0",
		Toolchains: []string{"nonexistent"},
	}); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for unknown toolchain, got %v", err)
	}
	if _, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_1",
		Name:     "box1",
		Username: "alice",
		Image:    "ubuntu-99.99@1.0.0",
	}); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for unknown image, got %v", err)
	}
}

func TestCreateLayoutProjIDUIDSoftDeletePurgeAndAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr, st, cfg, mux := setupSandboxTestEnv(t)

	// Create first sandbox via HTTP API (without explicit UID -> starts at 10000).
	reqBody := `{
		"owner_id": "u_alice",
		"name": "dev-box",
		"username": "alice",
		"image": "ubuntu-24.04",
		"toolchains": ["go"],
		"env": {"EDITOR": "vim"}
	}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/sandboxes", strings.NewReader(reqBody))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/sandboxes = %d: %s", rec.Code, rec.Body.String())
	}

	var sb1 sandbox.Sandbox
	if err := json.Unmarshal(rec.Body.Bytes(), &sb1); err != nil {
		t.Fatal(err)
	}
	if sb1.UID != 10000 || sb1.Image != "ubuntu-24.04@1.0.0" || sb1.State != sandbox.StateStopped {
		t.Fatalf("unexpected created sandbox: %+v", sb1)
	}
	if sb1.ProjIDSys == 0 || sb1.ProjIDHome == 0 || sb1.ProjIDSys == sb1.ProjIDHome {
		t.Fatalf("expected distinct reserved dual proj IDs, got sys=%d home=%d", sb1.ProjIDSys, sb1.ProjIDHome)
	}

	// Verify directory layout exists beneath sandboxes/<id>.
	sbDir := filepath.Join(cfg.SandboxesDir(), sb1.ID)
	for _, rel := range []string{"upper", "work", "home", "rootfs", "idmap", "bundle", "etc", "logs", "spec.json", "state.json"} {
		if _, err := os.Stat(filepath.Join(sbDir, rel)); err != nil {
			t.Fatalf("expected %s to exist in sandbox dir: %v", rel, err)
		}
	}

	// Duplicate active (owner_id, name) rejected with 409 Conflict.
	recDup := httptest.NewRecorder()
	mux.ServeHTTP(recDup, httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/sandboxes", strings.NewReader(reqBody)))
	if recDup.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate name, got %d: %s", recDup.Code, recDup.Body.String())
	}

	// PATCH immutable field (username) must return 400 immutable_field.
	recImm := httptest.NewRecorder()
	mux.ServeHTTP(recImm, httptest.NewRequestWithContext(ctx, http.MethodPatch, "/v1/sandboxes/"+sb1.ID, strings.NewReader(`{"username":"bob"}`)))
	if recImm.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on immutable username patch, got %d: %s", recImm.Code, recImm.Body.String())
	}
	var apiErr api.ErrorResponse
	_ = json.Unmarshal(recImm.Body.Bytes(), &apiErr)
	if apiErr.Code != "immutable_field" {
		t.Fatalf("expected code=immutable_field, got %q", apiErr.Code)
	}

	// Valid PATCH updates name and limits cleanly.
	recPatch := httptest.NewRecorder()
	mux.ServeHTTP(recPatch, httptest.NewRequestWithContext(ctx, http.MethodPatch, "/v1/sandboxes/"+sb1.ID, strings.NewReader(`{"name":"dev-box-2","limits":{"memory_mb":2048,"cpu_millis":1000,"pids":256,"disk_mb":4096,"swap_mb":0}}`)))
	if recPatch.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/sandboxes/%s = %d: %s", sb1.ID, recPatch.Code, recPatch.Body.String())
	}

	// Create second sandbox for same owner -> UID must advance monotonically to 10001 and distinct proj IDs.
	sb2, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_alice",
		Name:     "box2",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sb2.UID != 10001 {
		t.Fatalf("second sandbox UID = %d, want 10001", sb2.UID)
	}
	if sb2.ProjIDSys <= sb1.ProjIDHome || sb2.ProjIDHome <= sb2.ProjIDSys {
		t.Fatalf("expected non-overlapping proj IDs: sb1=(%d,%d) sb2=(%d,%d)", sb1.ProjIDSys, sb1.ProjIDHome, sb2.ProjIDSys, sb2.ProjIDHome)
	}

	// Soft-delete rejects running sandbox.
	if _, err := mgr.TransitionState(ctx, sb1.ID, sandbox.StateStopped, sandbox.StateStarting); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.TransitionState(ctx, sb1.ID, sandbox.StateStarting, sandbox.StateRunning); err != nil {
		t.Fatal(err)
	}
	recDelRun := httptest.NewRecorder()
	mux.ServeHTTP(recDelRun, httptest.NewRequestWithContext(ctx, http.MethodDelete, "/v1/sandboxes/"+sb1.ID, nil))
	if recDelRun.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting running sandbox, got %d", recDelRun.Code)
	}
	if _, err := mgr.TransitionState(ctx, sb1.ID, sandbox.StateRunning, sandbox.StateStopping); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.TransitionState(ctx, sb1.ID, sandbox.StateStopping, sandbox.StateStopped); err != nil {
		t.Fatal(err)
	}

	// Soft delete preserves local files and frees name for reuse.
	recSoft := httptest.NewRecorder()
	mux.ServeHTTP(recSoft, httptest.NewRequestWithContext(ctx, http.MethodDelete, "/v1/sandboxes/"+sb1.ID, nil))
	if recSoft.Code != http.StatusOK {
		t.Fatalf("soft DELETE = %d: %s", recSoft.Code, recSoft.Body.String())
	}
	if _, err := os.Stat(filepath.Join(sbDir, "home")); err != nil {
		t.Fatalf("expected home dir preserved on soft delete: %v", err)
	}
	recGetDeleted := httptest.NewRecorder()
	mux.ServeHTTP(recGetDeleted, httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/sandboxes/"+sb1.ID, nil))
	if recGetDeleted.Code != http.StatusNotFound {
		t.Fatalf("expected GET on soft-deleted sandbox to return 404, got %d", recGetDeleted.Code)
	}

	// Reusing freed name "dev-box-2" succeeds after soft delete.
	reusedBody, _ := json.Marshal(sandbox.CreateRequest{
		OwnerID:  "u_alice",
		Name:     "dev-box-2",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	recReuse := httptest.NewRecorder()
	mux.ServeHTTP(recReuse, httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/sandboxes", bytes.NewReader(reusedBody)))
	if recReuse.Code != http.StatusCreated {
		t.Fatalf("reusing soft-deleted name failed: %d: %s", recReuse.Code, recReuse.Body.String())
	}

	// Hard purge (?purge=true) on soft-deleted sandbox removes directory and records audit event.
	recPurge := httptest.NewRecorder()
	mux.ServeHTTP(recPurge, httptest.NewRequestWithContext(ctx, http.MethodDelete, "/v1/sandboxes/"+sb1.ID+"?purge=true", nil))
	if recPurge.Code != http.StatusOK {
		t.Fatalf("purge DELETE = %d: %s", recPurge.Code, recPurge.Body.String())
	}
	if _, err := os.Stat(sbDir); !os.IsNotExist(err) {
		t.Fatalf("expected sandbox dir %s removed on purge, err=%v", sbDir, err)
	}
	var auditCount int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE sandbox_id = ? AND action = 'sandbox.purge'`, sb1.ID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("expected 1 sandbox.purge audit entry, got %d", auditCount)
	}

	// Clean list query filtered by owner returns sb2 and reused box.
	recList := httptest.NewRecorder()
	mux.ServeHTTP(recList, httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/sandboxes?owner=u_alice", nil))
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /v1/sandboxes = %d", recList.Code)
	}
	var listResp sandbox.ListResponse
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Sandboxes) != 2 {
		t.Fatalf("expected 2 active sandboxes for u_alice, got %d", len(listResp.Sandboxes))
	}
}

type stubLimitsApplier struct {
	calls []struct {
		id     string
		limits sandbox.Limits
	}
	err error
}

func (s *stubLimitsApplier) ApplyLimits(_ context.Context, sandboxID string, limits sandbox.Limits) error {
	s.calls = append(s.calls, struct {
		id     string
		limits sandbox.Limits
	}{id: sandboxID, limits: limits})
	return s.err
}

func TestUpdateLiveLimitsApplier(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr, _, _, _ := setupSandboxTestEnv(t)

	applier := &stubLimitsApplier{}
	mgr.SetLimitsApplier(applier)

	sb, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_live",
		Name:     "live-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Stopped sandbox update must NOT call live limits applier.
	lim1 := sandbox.Limits{MemoryMB: 1024, CPUMillis: 500, CPUBurstMillis: 1000, PIDs: 128, DiskMB: 1024}
	if _, err := mgr.Update(ctx, sb.ID, sandbox.UpdateRequest{Limits: &lim1}); err != nil {
		t.Fatalf("Update stopped failed: %v", err)
	}
	if len(applier.calls) != 0 {
		t.Fatalf("expected 0 live limit calls while stopped, got %d", len(applier.calls))
	}

	// Running sandbox update MUST invoke live limits applier.
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateStopped, sandbox.StateStarting); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateStarting, sandbox.StateRunning); err != nil {
		t.Fatal(err)
	}
	lim2 := sandbox.Limits{MemoryMB: 2048, CPUMillis: 1000, CPUBurstMillis: 1500, PIDs: 256, DiskMB: 2048}
	if _, err := mgr.Update(ctx, sb.ID, sandbox.UpdateRequest{Limits: &lim2}); err != nil {
		t.Fatalf("Update running failed: %v", err)
	}
	if len(applier.calls) != 1 || applier.calls[0].id != sb.ID || applier.calls[0].limits.MemoryMB != 2048 {
		t.Fatalf("unexpected live limit calls after running update: %+v", applier.calls)
	}

	// Paused sandbox update MUST invoke live limits applier too.
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateRunning, sandbox.StatePausing); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StatePausing, sandbox.StatePaused); err != nil {
		t.Fatal(err)
	}
	lim3 := sandbox.Limits{MemoryMB: 1536, CPUMillis: 750, CPUBurstMillis: 1000, PIDs: 192, DiskMB: 2048}
	if _, err := mgr.Update(ctx, sb.ID, sandbox.UpdateRequest{Limits: &lim3}); err != nil {
		t.Fatalf("Update paused failed: %v", err)
	}
	if len(applier.calls) != 2 || applier.calls[1].limits.MemoryMB != 1536 {
		t.Fatalf("unexpected live limit calls after paused update: %+v", applier.calls)
	}

	// If ApplyLimits fails, SQLite transaction rolls back so persisted limits remain lim3.
	applier.err = errors.New("cgroup write failure")
	lim4 := sandbox.Limits{MemoryMB: 512, CPUMillis: 250, PIDs: 64, DiskMB: 2048}
	if _, err := mgr.Update(ctx, sb.ID, sandbox.UpdateRequest{Limits: &lim4}); err == nil {
		t.Fatal("expected Update to fail when ApplyLimits errors")
	}
	after, err := mgr.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Limits.MemoryMB != 1536 || after.Limits.PIDs != 192 {
		t.Fatalf("expected DB rollback on ApplyLimits error, got limits=%+v", after.Limits)
	}
}

func TestLifecycleStateMachineAndCASTransitions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr, st, _, _ := setupSandboxTestEnv(t)

	// Pure CanTransition matrix checks per §11.1.
	allowed := [][2]sandbox.State{
		{sandbox.StateCreating, sandbox.StateStopped},
		{sandbox.StateStopped, sandbox.StateStarting},
		{sandbox.StateStarting, sandbox.StateRunning},
		{sandbox.StateRunning, sandbox.StatePausing},
		{sandbox.StatePausing, sandbox.StatePaused},
		{sandbox.StatePaused, sandbox.StateRunning},
		{sandbox.StateRunning, sandbox.StateStopping},
		{sandbox.StatePaused, sandbox.StateStopping},
		{sandbox.StateStopping, sandbox.StateStopped},
		{sandbox.StateStopped, sandbox.StateEvicting},
		{sandbox.StateEvicting, sandbox.StateCold},
		{sandbox.StateCold, sandbox.StateHydrating},
		{sandbox.StateHydrating, sandbox.StateStopped},
		{sandbox.StateStopped, sandbox.StateDeleting},
		{sandbox.StateDeleting, sandbox.StateDeleted},
		{sandbox.StateRunning, sandbox.StateError},
		{sandbox.StateError, sandbox.StateStopped},
	}
	for _, pair := range allowed {
		if !sandbox.CanTransition(pair[0], pair[1]) {
			t.Fatalf("CanTransition(%s, %s) = false, want true", pair[0], pair[1])
		}
	}

	forbidden := [][2]sandbox.State{
		{sandbox.StateStopped, sandbox.StateStopped},
		{sandbox.StateStopped, sandbox.StateRunning},
		{sandbox.StateStopped, sandbox.StatePaused},
		{sandbox.StateStopped, sandbox.StateCold},
		{sandbox.StateCold, sandbox.StateStarting},
		{sandbox.StateCold, sandbox.StateRunning},
		{sandbox.StatePaused, sandbox.StateStarting},
		{sandbox.StateDeleting, sandbox.StateStopped},
		{sandbox.StateDeleted, sandbox.StateStopped},
		{sandbox.StateDeleted, sandbox.StateError},
	}
	for _, pair := range forbidden {
		if sandbox.CanTransition(pair[0], pair[1]) {
			t.Fatalf("CanTransition(%s, %s) = true, want false", pair[0], pair[1])
		}
	}

	sb, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_fsm",
		Name:     "fsm-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Forbidden transition rejected with ErrConflict.
	if _, err := mgr.UpdateState(ctx, sb.ID, sandbox.StatePaused); !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("UpdateState(stopped -> paused) = %v, want ErrConflict", err)
	}

	// Valid CAS transition succeeds and emits EventSandboxStateChanged.
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateStopped, sandbox.StateStarting); err != nil {
		t.Fatalf("TransitionState(stopped -> starting): %v", err)
	}
	// Stale CAS expectation fails with ErrConflict.
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateStopped, sandbox.StateStarting); !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("stale CAS TransitionState = %v, want ErrConflict", err)
	}
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateStarting, sandbox.StateRunning); err != nil {
		t.Fatalf("TransitionState(starting -> running): %v", err)
	}
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateRunning, sandbox.StatePausing); err != nil {
		t.Fatalf("TransitionState(running -> pausing): %v", err)
	}
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StatePausing, sandbox.StatePaused); err != nil {
		t.Fatalf("TransitionState(pausing -> paused): %v", err)
	}
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StatePaused, sandbox.StateRunning); err != nil {
		t.Fatalf("TransitionState(paused -> running): %v", err)
	}

	var evCount int
	if err := st.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM events WHERE sandbox_id = ? AND type = ?`,
		sb.ID, events.EventSandboxStateChanged,
	).Scan(&evCount); err != nil {
		t.Fatal(err)
	}
	// 1 create + 5 state transitions = 6 events.
	if evCount != 6 {
		t.Fatalf("sandbox.state_changed events = %d, want 6", evCount)
	}
}

type fakeIPAM struct {
	mu       sync.Mutex
	nextOct  byte
	assigned map[string]string
	released []string
}

func (f *fakeIPAM) AllocateIP(_ context.Context, sandboxID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.assigned == nil {
		f.assigned = make(map[string]string)
		f.nextOct = 2
	}
	if ip, ok := f.assigned[sandboxID]; ok {
		return ip, nil
	}
	ip := fmt.Sprintf("10.88.0.%d", f.nextOct)
	f.nextOct++
	f.assigned[sandboxID] = ip
	return ip, nil
}

func (f *fakeIPAM) ReleaseIP(_ context.Context, sandboxID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.assigned, sandboxID)
	f.released = append(f.released, sandboxID)
	return nil
}

func TestIPAllocatorWiringCreateSoftDeletePurge(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	st, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ipam := &fakeIPAM{}
	mgr, err := sandbox.NewManager(sandbox.Options{
		Config: cfg,
		DB:     st,
		IPAM:   ipam,
	})
	if err != nil {
		t.Fatal(err)
	}

	sb, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_net",
		Name:     "net-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sb.IPAddr != "10.88.0.2" {
		t.Fatalf("expected allocated IP 10.88.0.2, got %q", sb.IPAddr)
	}

	got, err := mgr.Get(ctx, sb.ID)
	if err != nil || got.IPAddr != "10.88.0.2" {
		t.Fatalf("Get after Create IPAddr = %q (err=%v), want 10.88.0.2", got.IPAddr, err)
	}

	// Soft delete must NOT release the persistent IP.
	if _, err := mgr.Delete(ctx, sb.ID, false); err != nil {
		t.Fatalf("soft Delete: %v", err)
	}
	if len(ipam.released) != 0 {
		t.Fatalf("soft Delete released IP prematurely: %v", ipam.released)
	}

	// Hard purge MUST release the IP after removing disk state.
	if _, err := mgr.Delete(ctx, sb.ID, true); err != nil {
		t.Fatalf("hard Purge: %v", err)
	}
	if len(ipam.released) != 1 || ipam.released[0] != sb.ID {
		t.Fatalf("expected ReleaseIP(%s) on purge, got %v", sb.ID, ipam.released)
	}
}

func TestSandboxCheckpointPolicyCreatePatchAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr, _, _, mux := setupSandboxTestEnv(t)

	sb, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_pol",
		Name:     "pol-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sb.CheckpointPolicy.KeepLastAuto != 5 || sb.CheckpointPolicy.KeepDaily != 0 || sb.CheckpointPolicy.KeepWeekly != 0 {
		t.Fatalf("unexpected default checkpoint_policy: %+v", sb.CheckpointPolicy)
	}

	// PATCH checkpoint_policy via HTTP.
	body := `{"checkpoint_policy":{"keep_last_auto":3,"keep_daily":7,"keep_weekly":4}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodPatch, "/v1/sandboxes/"+sb.ID, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH checkpoint_policy status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated sandbox.Sandbox
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.CheckpointPolicy.KeepLastAuto != 3 || updated.CheckpointPolicy.KeepDaily != 7 || updated.CheckpointPolicy.KeepWeekly != 4 {
		t.Fatalf("unexpected updated checkpoint_policy: %+v", updated.CheckpointPolicy)
	}

	// Negative counts must be rejected with 400.
	badBody := `{"checkpoint_policy":{"keep_last_auto":-1}}`
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequestWithContext(ctx, http.MethodPatch, "/v1/sandboxes/"+sb.ID, strings.NewReader(badBody))
	reqBad.Header.Set("Content-Type", "application/json")
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative keep_last_auto, got %d: %s", recBad.Code, recBad.Body.String())
	}
}
