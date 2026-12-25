package manifest_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
)

func TestParseUntrustedDpkgStatusHostileInputs(t *testing.T) {
	hugeLine := " " + strings.Repeat("A", 128*1024)
	hostile := strings.Join([]string{
		// Oversized description continuation lines and valid package
		"Package: jq",
		"Status: install ok installed",
		"Architecture: amd64",
		"Version: 1.7.1-3ubuntu1",
		"Description: JSON processor",
		hugeLine,
		"",
		// Invalid package name with flag prefix / spaces / path traversal
		"Package: -rf",
		"Status: install ok installed",
		"Version: 1.0",
		"",
		"Package: ../badpkg",
		"Status: install ok installed",
		"Version: 1.0",
		"",
		// Newline / command injection attempt in version
		"Package: evilpkg",
		"Status: install ok installed",
		"Version: 1.0;rm -rf /",
		"",
		// Invalid UTF-8 bytes inside stanza
		"Package: badutf8",
		"Status: install ok installed",
		"Version: " + string([]byte{'1', '.', '0', 0xff, 0xfe}),
		"",
		// Duplicate package updated to deinstalled
		"Package: removedpkg",
		"Status: install ok installed",
		"Version: 2.0",
		"",
		"Package: removedpkg",
		"Status: deinstall ok config-files",
		"Version: 2.0",
		"",
		// Duplicate upgraded version keeps latest
		"Package: curl",
		"Status: install ok installed",
		"Version: 8.5.0-1",
		"",
		"Package: curl",
		"Status: install ok installed",
		"Version: 8.5.0-2ubuntu10",
	}, "\n")

	pkgs, warns := manifest.ParseUntrustedDpkgStatus([]byte(hostile))
	if len(warns) == 0 {
		t.Fatal("expected warnings for hostile dpkg status lines/stanzas")
	}
	got := make(map[string]manifest.PackageEntry, len(pkgs))
	for _, p := range pkgs {
		got[p.Name] = p
	}
	if len(got) != 2 {
		t.Fatalf("expected exactly 2 valid installed packages (curl, jq), got %+v", got)
	}
	if got["curl"].Version != "8.5.0-2ubuntu10" || got["jq"].Version != "1.7.1-3ubuntu1" {
		t.Fatalf("unexpected parsed versions: %+v", got)
	}
	if _, ok := got["removedpkg"]; ok {
		t.Fatal("removedpkg should not be listed as installed")
	}
}

func TestPackageManifestEncryptedInsideRoot(t *testing.T) {
	ctx := t.Context()
	keyPath := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x42}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = kp.Close() }()

	manKey, _ := kp.GetOwnerKey(ctx, "u_pm", keys.PurposeManifest, 0)
	defer manKey.Zeroize()
	idKey, _ := kp.GetOwnerKey(ctx, "u_pm", keys.PurposeID, 0)
	defer idKey.Zeroize()

	sealer, _ := crypto.NewSealer(crypto.WithCipher(crypto.CipherXChaCha20Poly1305))
	comp, _ := chunker.NewCompressor(3, 16<<20)
	defer func() { _ = comp.Close() }()

	pm := &manifest.PackageManifest{
		ExtractedAt:     time.Now().UTC(),
		ExtractionMode:  "rooted_upper_base_merge",
		Image:           "ubuntu-24.04@1.0.1",
		ImageName:       "ubuntu-24.04",
		ImageVersion:    "1.0.1",
		BaseImageDigest: "sha256:base1",
		ManualPackages:  []string{"jq", "tree"},
		Packages: []manifest.PackageEntry{
			{Name: "jq", Version: "1.7.1", Arch: "amd64", Manual: true},
			{Name: "tree", Version: "2.1.1", Arch: "amd64", Manual: true},
		},
		AptSources: []manifest.ArtifactDigest{
			{Name: "etc/apt/sources.list", SHA256: strings.Repeat("a", 64)},
		},
	}

	w, err := manifest.NewWriter(manifest.WriterConfig{
		SandboxID:       "sbx_pm1",
		OwnerID:         "u_pm",
		Kind:            manifest.ScopeSystem,
		Seq:             1,
		CreatedAt:       time.Now().UTC(),
		BaseImageDigest: "sha256:base1",
		PackageManifest: pm,
		Sealer:          sealer,
		Compressor:      comp,
		ManifestKey:     manKey,
		IDKey:           idKey,
		EmitChunk:       func(_ context.Context, _ string, _ []byte, _ chunker.CompressionCodec, _ int) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if err := w.WriteEntry(ctx, manifest.Entry{Path: []byte("etc"), Kind: manifest.KindDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	root, sealedRoot, rootID, rootSHA, err := w.Finalize(ctx)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if bytes.Contains(sealedRoot, []byte("ubuntu-24.04")) || bytes.Contains(sealedRoot, []byte("tree")) {
		t.Fatal("sealed Root leaked plaintext package manifest tokens")
	}
	opened, _, err := manifest.OpenRoot(sealer, manKey, "u_pm", "sbx_pm1", manifest.ScopeSystem, rootID, rootSHA, sealedRoot)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	if opened.PackageManifest == nil || len(opened.PackageManifest.ManualPackages) != 2 || opened.PackageManifest.Image != root.PackageManifest.Image {
		t.Fatalf("opened PackageManifest mismatch: %+v", opened.PackageManifest)
	}
}
