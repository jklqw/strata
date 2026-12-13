package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func TestHomeClientOperations(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sandboxes/sb_1/home/tree", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("prefix") != "src" || r.URL.Query().Get("limit") != "50" {
			t.Fatalf("unexpected tree query: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(client.HomeTreeResponse{
			Entries: []client.HomeTreeEntry{{
				Path:  "src/app.py",
				Name:  "app.py",
				Type:  "file",
				Size:  12,
				Mode:  "0644",
				MTime: time.Unix(1700000000, 0).UTC(),
				ETag:  `"etag1"`,
			}},
		})
	})
	mux.HandleFunc("PUT /v1/sandboxes/sb_1/home/files/src/app.py", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "*" {
			t.Fatalf("missing If-None-Match: %q", r.Header.Get("If-None-Match"))
		}
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(client.HomeFileMeta{
			Path:    "src/app.py",
			Size:    int64(len(b)),
			Mode:    "0644",
			ETag:    `"etag1"`,
			Created: true,
		})
	})
	mux.HandleFunc("GET /v1/sandboxes/sb_1/home/files/src/app.py", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"etag1"`)
		if r.Header.Get("If-None-Match") == `"etag1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(w, "print('hi')\n")
	})
	mux.HandleFunc("POST /v1/sandboxes/sb_1/home:move", func(w http.ResponseWriter, r *http.Request) {
		var req client.HomeMoveRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(client.HomeMoveResponse{From: req.From, To: req.To})
	})
	mux.HandleFunc("DELETE /v1/sandboxes/sb_1/home/files/src", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("recursive") != "true" {
			t.Fatalf("missing recursive=true: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(client.HomeDeleteResult{Path: "src", Deleted: true, EntriesDeleted: 2})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	cli, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	meta, err := cli.PutHomeFile(ctx, "sb_1", "src/app.py", strings.NewReader("print('hi')\n"), client.HomePutOptions{
		IfNoneMatch: "*",
	})
	if err != nil || meta.ETag != `"etag1"` {
		t.Fatalf("PutHomeFile=%+v err=%v", meta, err)
	}

	var buf bytes.Buffer
	status, etag, err := cli.GetHomeFile(ctx, "sb_1", "src/app.py", &buf, "", "")
	if err != nil || status != http.StatusOK || etag != `"etag1"` || buf.String() != "print('hi')\n" {
		t.Fatalf("GetHomeFile status=%d etag=%q body=%q err=%v", status, etag, buf.String(), err)
	}
	status, _, err = cli.GetHomeFile(ctx, "sb_1", "src/app.py", io.Discard, "", `"etag1"`)
	if err != nil || status != http.StatusNotModified {
		t.Fatalf("GetHomeFile 304 status=%d err=%v", status, err)
	}

	tree, err := cli.ListHomeTree(ctx, "sb_1", client.HomeTreeOptions{Prefix: "src", Limit: 50})
	if err != nil || len(tree.Entries) != 1 || tree.Entries[0].Path != "src/app.py" {
		t.Fatalf("ListHomeTree=%+v err=%v", tree, err)
	}

	mv, err := cli.MoveHomePath(ctx, "sb_1", client.HomeMoveRequest{From: "src/app.py", To: "src/main.py"})
	if err != nil || mv.To != "src/main.py" {
		t.Fatalf("MoveHomePath=%+v err=%v", mv, err)
	}

	del, err := cli.DeleteHomePath(ctx, "sb_1", "src", true)
	if err != nil || !del.Deleted || del.EntriesDeleted != 2 {
		t.Fatalf("DeleteHomePath=%+v err=%v", del, err)
	}
}
