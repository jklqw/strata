package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVendoredAssetsChecksums(t *testing.T) {
	checksumsPath := filepath.Join("..", "..", "third_party", "checksums.sha256")
	f, err := os.Open(checksumsPath)
	if err != nil {
		t.Fatalf("open %s: %v", checksumsPath, err)
	}
	defer func() { _ = f.Close() }()

	vendorDir := filepath.Join("static", "vendor")
	checked := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("malformed checksum line: %q", line)
		}
		wantSum, name := fields[0], fields[1]
		data, err := os.ReadFile(filepath.Join(vendorDir, name))
		if err != nil {
			t.Fatalf("read vendored asset %s: %v", name, err)
		}
		sum := sha256.Sum256(data)
		gotSum := hex.EncodeToString(sum[:])
		if gotSum != wantSum {
			t.Errorf("asset %s SHA-256 mismatch: got %s want %s", name, gotSum, wantSum)
		}
		checked++
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan checksums: %v", err)
	}
	if checked < 3 {
		t.Fatalf("expected at least 3 vendored assets verified, got %d", checked)
	}
}

func TestStaticJSNoDangerousDOMSinks(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("static", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	src := string(raw)
	for _, banned := range []string{".innerHTML", ".outerHTML", "document.write(", "eval(", "new Function("} {
		// Ignore comments mentioning the banned sink name.
		for i, line := range strings.Split(src, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") {
				continue
			}
			if strings.Contains(line, banned) {
				t.Errorf("app.js:%d contains forbidden DOM/JS sink %q: %s", i+1, banned, trimmed)
			}
		}
	}
}

func TestStaticJSEmptyImageStateAndCreateGuard(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("static", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	src := string(raw)
	for _, want := range []string{
		"No images found. Build them with: ./scripts/dev-images.sh",
		"No images found. Build ubuntu-24.04@1.0.1",
		"disabled: !hasImages",
		"No images available",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js missing expected empty-image guard/message %q", want)
		}
	}
}

func TestStaticJSStateGuardsAndErrorMapping(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("static", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	src := string(raw)
	for _, want := range []string{
		"function formatAPIError(",
		"sandbox_conflict:",
		"capacity_exceeded:",
		"quota:",
		"request_id",
		"function nonRunningBanner(",
		"Start sandbox",
		"Hydrate",
		"renderTabPorts",
		"disabled: !isRunning",
		"hook_failed:",
		"Stop one of these:",
		"Save Limits & Idle Policy",
		"OOM Events",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js missing expected UX guard/mapping %q", want)
		}
	}
}
