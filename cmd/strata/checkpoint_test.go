package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func TestCLICheckpointCommandsAgainstFakeServer(t *testing.T) {
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	cp := client.Checkpoint{
		ID:              "ckpt_cli001",
		SandboxID:       "sbx_cli001",
		OwnerID:         "u_cli",
		Seq:             1,
		Scope:           "home",
		Kind:            "manual",
		Label:           "snap1",
		ManifestBlobID:  strings.Repeat("a", 64),
		ManifestSHA256:  strings.Repeat("b", 64),
		TreeSummaryHash: strings.Repeat("c", 64),
		EntryCount:      42,
		BytesRaw:        1048576,
		BytesStored:     524288,
		Status:          "completed",
		CreatedAt:       now,
		CompletedAt:     &now,
	}
	jobRes, _ := json.Marshal(client.CreateCheckpointResult{
		Checkpoints:    []client.Checkpoint{cp},
		ChunksUploaded: 2,
		ChunksDeduped:  1,
		BytesUploaded:  524288,
	})

	restoreRes, _ := json.Marshal(client.RestoreCheckpointResult{
		CheckpointID:    cp.ID,
		SandboxID:       "sbx_cli001",
		Scope:           "home",
		Seq:             1,
		TreeSummaryHash: cp.TreeSummaryHash,
		EntriesRestored: 42,
		BytesRestored:   1048576,
	})

	var gotIdemKey string
	var gotReq client.CreateCheckpointRequest
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes/{id}/checkpoints", func(w http.ResponseWriter, r *http.Request) {
		gotIdemKey = r.Header.Get("Idempotency-Key")
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(client.CheckpointJobResponse{
			JobID: "job_ckpt_1",
			Job: client.Job{
				ID:     "job_ckpt_1",
				Kind:   "checkpoint.create",
				Status: "completed",
				Result: jobRes,
			},
		})
	})
	mux.HandleFunc("GET /v1/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "job_rst_1" {
			_ = json.NewEncoder(w).Encode(client.Job{
				ID:          r.PathValue("id"),
				Kind:        "checkpoint.restore",
				Status:      "completed",
				ProgressPct: 100,
				Result:      restoreRes,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(client.Job{
			ID:          r.PathValue("id"),
			Kind:        "checkpoint.create",
			Status:      "completed",
			ProgressPct: 100,
			Result:      jobRes,
		})
	})
	mux.HandleFunc("GET /v1/sandboxes/{id}/checkpoints", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"checkpoints": []client.Checkpoint{cp}})
	})
	mux.HandleFunc("GET /v1/sandboxes/{id}/checkpoints/{cid}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("cid") != cp.ID {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(client.APIError{Code: "not_found", Message: "checkpoint not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(cp)
	})
	mux.HandleFunc("POST /v1/sandboxes/{id}/checkpoints/{action}", func(w http.ResponseWriter, r *http.Request) {
		raw := r.PathValue("action")
		_, act, _ := strings.Cut(raw, ":")
		switch act {
		case "pin":
			cp.Pinned = true
			_ = json.NewEncoder(w).Encode(cp)
		case "unpin":
			cp.Pinned = false
			_ = json.NewEncoder(w).Encode(cp)
		case "label":
			var req struct {
				Label string `json:"label"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			cp.Label = req.Label
			_ = json.NewEncoder(w).Encode(cp)
		default:
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(client.CheckpointJobResponse{
				JobID: "job_rst_1",
				Job: client.Job{
					ID:     "job_rst_1",
					Kind:   "checkpoint.restore",
					Status: "completed",
					Result: restoreRes,
				},
			})
		}
	})
	mux.HandleFunc("DELETE /v1/sandboxes/{id}/checkpoints/{cid}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.DeleteCheckpointResult{
			Deleted:      true,
			CheckpointID: r.PathValue("cid"),
		})
	})
	mux.HandleFunc("POST /v1/sandboxes/{id}/checkpoints:prune", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.PruneCheckpointsResult{
			PrunedIDs: []string{"ckpt_old"},
			KeptCount: 2,
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		fullArgs := append([]string{"--host", srv.URL, "checkpoint"}, args...)
		code := Run(context.Background(), fullArgs, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	code, out, errOut := runCLI("create", "--scope", "home", "--mode", "consistent", "--label", "snap1", "--idempotency-key", "ik-cli", "sbx_cli001")
	if code != ExitOK {
		t.Fatalf("checkpoint create exited %d: stderr=%s", code, errOut)
	}
	if gotIdemKey != "ik-cli" || gotReq.Scope != "home" || gotReq.Mode != "consistent" || gotReq.Label != "snap1" {
		t.Fatalf("unexpected request: idem=%q req=%+v", gotIdemKey, gotReq)
	}
	if !strings.Contains(out, cp.ID) || !strings.Contains(out, "Uploaded 2 chunks") {
		t.Fatalf("unexpected create output: %s", out)
	}

	code, out, errOut = runCLI("ls", "--scope", "home", "sbx_cli001")
	if code != ExitOK || !strings.Contains(out, cp.ID) {
		t.Fatalf("checkpoint ls failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("inspect", "-o", "json", "sbx_cli001", cp.ID)
	if code != ExitOK || !strings.Contains(out, `"tree_summary_hash"`) {
		t.Fatalf("checkpoint inspect failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, _, _ = runCLI("inspect", "sbx_cli001", "ckpt_missing")
	if code != ExitNotFound {
		t.Fatalf("expected ExitNotFound for missing checkpoint, got %d", code)
	}

	code, out, errOut = runCLI("restore", "--force", "sbx_cli001", cp.ID)
	if code != ExitOK || !strings.Contains(out, "Restored "+cp.ID) {
		t.Fatalf("checkpoint restore failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("pin", "sbx_cli001", cp.ID)
	if code != ExitOK || !strings.Contains(out, "pinned=true") {
		t.Fatalf("checkpoint pin failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("unpin", "sbx_cli001", cp.ID)
	if code != ExitOK || !strings.Contains(out, "pinned=false") {
		t.Fatalf("checkpoint unpin failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("label", "sbx_cli001", cp.ID, "release-v2")
	if code != ExitOK || !strings.Contains(out, `label="release-v2"`) {
		t.Fatalf("checkpoint label failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("rm", "--force", "sbx_cli001", cp.ID)
	if code != ExitOK || !strings.Contains(out, "Deleted checkpoint "+cp.ID) {
		t.Fatalf("checkpoint rm failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("prune", "sbx_cli001")
	if code != ExitOK || !strings.Contains(out, "Pruned 1 checkpoint(s), kept 2") {
		t.Fatalf("checkpoint prune failed: code=%d out=%s err=%s", code, out, errOut)
	}
}
