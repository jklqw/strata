package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestStrataInitPlaceholder(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 {
		t.Fatalf("run(--version) = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "strata-init") || !strings.Contains(out.String(), "placeholder") {
		t.Fatalf("unexpected --version output %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(nil, &out, &errBuf); code != 0 {
		t.Fatalf("run(nil) = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "placeholder") {
		t.Fatalf("unexpected default output %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("run(--bogus) = %d, want 2", code)
	}
}
