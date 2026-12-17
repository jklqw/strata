package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jklqw/strata/pkg/client"
)

func TestCLIGCAndUsageAgainstFakeServer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/gc", func(w http.ResponseWriter, r *http.Request) {
		var req client.GCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(client.GCReport{
			RunID:            "gc_cli01",
			DryRun:           req.DryRun,
			Force:            req.Force,
			UnknownPurge:     req.UnknownPurge,
			GraceSeconds:     86400,
			TotalWouldDelete: 3,
			TotalWouldFree:   4096,
			Owners: []client.GCOwnerReport{
				{
					OwnerID:          req.OwnerID,
					ReferencedChunks: 5,
					StoreBlobs:       8,
					WouldDeleteCount: 3,
					WouldFreeBytes:   4096,
				},
			},
		})
	})
	mux.HandleFunc("GET /v1/owners/{owner}/usage", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.OwnerUsage{
			OwnerID:                r.PathValue("owner"),
			SandboxCount:           2,
			HomeBytes:              1024,
			SystemDiffBytes:        2048,
			CheckpointsUniqueBytes: 8192,
			BlobStoreUsageBytes:    8192,
			SharedBaseExcluded:     true,
		})
	})
	mux.HandleFunc("GET /v1/sandboxes/{id}/usage", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.SandboxUsage{
			SandboxID:              r.PathValue("id"),
			OwnerID:                "u_cli",
			HomeBytes:              512,
			SystemDiffBytes:        1024,
			DiskTotalBytes:         1536,
			DiskLimitBytes:         1048576,
			CheckpointsUniqueBytes: 4096,
			CheckpointsCount:       2,
			SharedBaseExcluded:     true,
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), append([]string{"--host", srv.URL}, args...), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	code, out, errOut := runCLI("gc", "--dry-run", "--owner", "u_cli")
	if code != ExitOK || !strings.Contains(out, "would delete 3 chunk(s), would free 4096 bytes") {
		t.Fatalf("strata gc failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, _, errOut = runCLI("gc", "--purge-unknown")
	if code != ExitUsage || !strings.Contains(errOut, "--purge-unknown requires --force") {
		t.Fatalf("expected ExitUsage for --purge-unknown without --force, got code=%d err=%s", code, errOut)
	}

	code, out, errOut = runCLI("gc", "--purge-unknown", "--force", "--owner", "u_cli", "-o", "json")
	if code != ExitOK || !strings.Contains(out, `"unknown_purge":true`) {
		t.Fatalf("strata gc --purge-unknown --force failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("usage", "--owner", "u_cli")
	if code != ExitOK || !strings.Contains(out, "8192") {
		t.Fatalf("strata usage --owner failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("usage", "sbx_cli01")
	if code != ExitOK || !strings.Contains(out, "4096") {
		t.Fatalf("strata usage sbx failed: code=%d out=%s err=%s", code, out, errOut)
	}
}
