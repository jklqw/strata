package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jklqw/strata/pkg/client"
)

func TestDiffCLITableSummaryAndJSON(t *testing.T) {
	var seenQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sandboxes/sbx_d1/diff" {
			http.NotFound(w, r)
			return
		}
		seenQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(client.DiffResponse{
			SandboxID:  "sbx_d1",
			Kind:       "home",
			Against:    "checkpoint:cp_1",
			To:         "now",
			Consistent: false,
			Summary: client.DiffSummary{
				AddedCount:    1,
				AddedBytes:    128,
				TotalChanges:  1,
				NetBytesDelta: 128,
			},
			Items: []client.DiffEntry{
				{Path: "hello.txt", RawPathB64: "aGVsbG8udHh0", Change: "added", ToKind: "file", ToSize: 128, BytesDelta: 128},
			},
		})
	}))
	defer ts.Close()

	var stdout, stderr bytes.Buffer
	code := RunIO(t.Context(), []string{"--host", ts.URL, "diff", "--home", "--against", "checkpoint:cp_1", "--to", "now", "sbx_d1"}, strings.NewReader(""), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("strata diff exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(seenQuery, "kind=home") || !strings.Contains(seenQuery, "against=checkpoint%3Acp_1") {
		t.Fatalf("unexpected query %q", seenQuery)
	}
	if !strings.Contains(stdout.String(), "hello.txt") || !strings.Contains(stdout.String(), "added") {
		t.Fatalf("unexpected diff table output:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = RunIO(t.Context(), []string{"--host", ts.URL, "-o", "json", "diff", "--summary", "sbx_d1"}, strings.NewReader(""), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("strata diff -o json --summary exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(seenQuery, "limit=0") {
		t.Fatalf("expected limit=0 for --summary, got %q", seenQuery)
	}
}
