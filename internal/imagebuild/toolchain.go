package imagebuild

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/layers"
)

const maxToolchainArtifactBytes int64 = 2 << 30 // 2 GiB safety cap per downloaded archive

var (
	// ErrChecksumMismatch is returned when a downloaded or cached toolchain archive does not match its pinned SHA-256.
	ErrChecksumMismatch = errors.New("toolchain artifact SHA-256 checksum mismatch")
	// ErrToolchainViolation is returned when a toolchain install writes outside its isolated paths or escapes via symlinks.
	ErrToolchainViolation = errors.New("toolchain layer path or symlink confinement violation")
)

// BuildToolchain builds (or reuses cached) immutable, non-apt toolchain layer installed strictly
// under /opt/strata/toolchains/<name>/ and activated via /etc/profile.d/strata-<name>.sh.
func (b *Builder) BuildToolchain(ctx context.Context, recipe Recipe, opts BuildOptions) (BuildResult, error) {
	recipe.applyDefaults()
	if err := recipe.Validate(); err != nil {
		return BuildResult{}, err
	}
	if recipe.Kind != layers.KindToolchain || recipe.Toolchain == nil {
		return BuildResult{}, fmt.Errorf("expected toolchain recipe kind, got %q", recipe.Kind)
	}

	expectedTargetDir := "/opt/strata/toolchains/" + recipe.Name
	if filepath.ToSlash(filepath.Clean(recipe.Toolchain.TargetDir)) != expectedTargetDir {
		return BuildResult{}, fmt.Errorf("%w: toolchain target_dir %q must equal %q", ErrToolchainViolation, recipe.Toolchain.TargetDir, expectedTargetDir)
	}
	expectedProfile := "strata-" + recipe.Name + ".sh"
	if recipe.Toolchain.ProfileDName != expectedProfile {
		return BuildResult{}, fmt.Errorf("%w: profile_d_name %q must equal %q", ErrToolchainViolation, recipe.Toolchain.ProfileDName, expectedProfile)
	}

	artifacts, err := matchArtifactsForArch(recipe.Toolchain.Artifacts, recipe.Arch)
	if err != nil {
		return BuildResult{}, err
	}

	report := func(pct int, msg string) {
		if opts.ProgressFn != nil {
			opts.ProgressFn(pct, msg)
		}
	}

	cacheKey, err := recipe.CacheKey()
	if err != nil {
		return BuildResult{}, fmt.Errorf("compute toolchain recipe cache key: %w", err)
	}

	report(5, "checking toolchain build cache")
	if !opts.ForceRebuild {
		if cached, ok := b.lookupCache(ctx, cacheKey); ok {
			report(100, "cache hit")
			return BuildResult{
				Layer:    cached,
				CacheHit: true,
				CacheKey: cacheKey,
			}, nil
		}
	}

	if err := b.checkBuildEnv(); err != nil {
		return BuildResult{}, err
	}

	st, err := b.layerStore.NewStage("toolchain-" + recipe.Name)
	if err != nil {
		return BuildResult{}, err
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = st.Cleanup()
		}
	}()

	downloadsDir := filepath.Join(st.RootDir, "downloads")
	tmpWorkDir := filepath.Join(st.RootDir, "worktmp")
	for _, d := range []string{downloadsDir, tmpWorkDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return BuildResult{}, fmt.Errorf("create staging subdir: %w", err)
		}
	}

	report(15, "acquiring and verifying upstream toolchain artifacts")
	stagedFiles, err := b.acquireToolchainArtifacts(ctx, recipe, artifacts, downloadsDir)
	if err != nil {
		return BuildResult{}, err
	}

	relTargetDir := strings.TrimPrefix(expectedTargetDir, "/")
	absTargetDir := filepath.Join(st.DiffDir, relTargetDir)
	if err := os.MkdirAll(absTargetDir, 0o755); err != nil { // #nosec G301 -- traversable toolchain dir
		return BuildResult{}, fmt.Errorf("create target_dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(st.DiffDir, "etc", "profile.d"), 0o755); err != nil { // #nosec G301 -- profile.d
		return BuildResult{}, fmt.Errorf("create etc/profile.d: %w", err)
	}

	env := []string{
		"PATH=" + defaultBuildPATH(),
		"HOME=" + tmpWorkDir,
		"TMPDIR=" + tmpWorkDir,
		"STRATA_STAGE_ROOT=" + st.DiffDir,
		"STRATA_TARGET_DIR=" + absTargetDir,
		"STRATA_DOWNLOAD_DIR=" + downloadsDir,
		"STRATA_TOOLCHAIN_NAME=" + recipe.Name,
		"STRATA_TOOLCHAIN_VERSION=" + recipe.Version,
		"STRATA_ARCH=" + recipe.Arch,
	}
	for i, fname := range stagedFiles {
		env = append(env, fmt.Sprintf("STRATA_ARCHIVE_%d=%s", i, fname))
	}

	report(45, "installing toolchain into isolated /opt/strata/toolchains subtree")
	for _, cmdStr := range recipe.Toolchain.InstallCommands {
		if _, err := b.runner.Run(ctx, "/bin/sh", env, "-euxc", cmdStr); err != nil {
			return BuildResult{}, fmt.Errorf("toolchain install command failed: %w", err)
		}
	}

	if err := writeToolchainProfileAndMetadata(st.DiffDir, relTargetDir, recipe); err != nil {
		return BuildResult{}, err
	}

	if b.isRootFn() && !b.customRunner {
		if err := chownTreeRoot(st.DiffDir); err != nil {
			return BuildResult{}, fmt.Errorf("normalize root ownership on toolchain layer: %w", err)
		}
	}

	report(75, "verifying strict toolchain path and symlink confinement")
	if err := validateToolchainLayerTree(st.DiffDir, recipe); err != nil {
		return BuildResult{}, err
	}

	report(85, "flushing filesystem cache before sealing")
	b.syncFn()

	sbom := layers.SBOM{
		Format: "strata-toolchain",
		Packages: []layers.Package{
			{
				Name:    recipe.Name,
				Version: recipe.Version,
				Arch:    recipe.Arch,
			},
		},
	}

	report(92, "sealing immutable toolchain layer")
	meta, err := b.layerStore.Seal(ctx, st, layers.SealInput{
		Name:    recipe.Name,
		Version: recipe.Version,
		Kind:    layers.KindToolchain,
		Labels:  recipe.Labels,
		SBOM:    sbom,
	})
	if err != nil {
		return BuildResult{}, fmt.Errorf("seal toolchain layer: %w", err)
	}
	cleanupOnErr = false

	if err := b.saveCache(cacheEntry{
		CacheKey:  cacheKey,
		Digest:    meta.Digest,
		Recipe:    recipe.Name,
		Version:   recipe.Version,
		Arch:      recipe.Arch,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		return BuildResult{}, fmt.Errorf("persist toolchain build cache entry: %w", err)
	}

	report(100, "complete")
	return BuildResult{
		Layer:    meta,
		CacheHit: false,
		CacheKey: cacheKey,
	}, nil
}

func matchArtifactsForArch(artifacts []ToolchainArtifact, arch string) ([]ToolchainArtifact, error) {
	var matched []ToolchainArtifact
	for _, a := range artifacts {
		if a.Arch == arch {
			matched = append(matched, a)
		}
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("no toolchain artifacts defined for architecture %q", arch)
	}
	return matched, nil
}

func (b *Builder) acquireToolchainArtifacts(ctx context.Context, recipe Recipe, artifacts []ToolchainArtifact, downloadsDir string) ([]string, error) {
	stagedNames := make([]string, 0, len(artifacts))
	client := b.toolchainHTTPClient()

	for _, art := range artifacts {
		fname, err := artifactFilename(art)
		if err != nil {
			return nil, err
		}
		cachePath := filepath.Join(b.cacheDir, "toolchains", recipe.Name, recipe.Version, recipe.Arch, art.SHA256[:16]+"-"+fname)
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil { // #nosec G301 -- toolchain artifact cache dir
			return nil, fmt.Errorf("create toolchain cache dir: %w", err)
		}

		needDownload := true
		if _, err := os.Stat(cachePath); err == nil {
			ok, sumErr := verifyFileSHA256(cachePath, art.SHA256)
			if sumErr == nil && ok {
				needDownload = false
			} else {
				_ = os.Remove(cachePath)
			}
		}

		if needDownload {
			if err := downloadVerifiedArtifact(ctx, client, art, cachePath); err != nil {
				return nil, err
			}
		}

		dst := filepath.Join(downloadsDir, fname)
		if err := linkOrCopyFile(cachePath, dst); err != nil {
			return nil, fmt.Errorf("stage artifact %q: %w", fname, err)
		}
		stagedNames = append(stagedNames, fname)
	}

	return stagedNames, nil
}

func (b *Builder) toolchainHTTPClient() *http.Client {
	if b.httpClient != nil {
		cp := *b.httpClient
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = enforceHTTPSRedirect
		}
		return &cp
	}
	var transport http.RoundTripper
	if tr, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.ResponseHeaderTimeout = 30 * time.Second
		transport = cloned
	}
	return &http.Client{
		Timeout:       30 * time.Minute,
		Transport:     transport,
		CheckRedirect: enforceHTTPSRedirect,
	}
}

func enforceHTTPSRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing insecure redirect to non-https URL %q", req.URL.String())
	}
	return nil
}

func artifactFilename(art ToolchainArtifact) (string, error) {
	raw := strings.TrimSpace(art.Filename)
	if raw == "" {
		u, err := url.Parse(art.URL)
		if err != nil {
			return "", fmt.Errorf("parse artifact URL %q: %w", art.URL, err)
		}
		raw = path.Base(u.Path)
	}
	if raw == "" || raw == "." || raw == "/" || strings.ContainsAny(raw, "/\\ \t\r\n") || strings.Contains(raw, "..") {
		return "", fmt.Errorf("invalid toolchain artifact filename %q", raw)
	}
	return raw, nil
}

func downloadVerifiedArtifact(ctx context.Context, client *http.Client, art ToolchainArtifact, destPath string) error {
	if !strings.HasPrefix(art.URL, "https://") {
		return fmt.Errorf("refusing non-https toolchain artifact URL %q", art.URL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, art.URL, nil)
	if err != nil {
		return fmt.Errorf("build request for %s: %w", art.URL, err)
	}
	resp, err := client.Do(req) // #nosec G107 -- URL scheme verified https-only and pinned in signed/repo recipe
	if err != nil {
		return fmt.Errorf("download %s: %w", art.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %s", art.URL, resp.Status)
	}

	tmp, err := os.CreateTemp(filepath.Dir(destPath), ".dl-*")
	if err != nil {
		return fmt.Errorf("create temp download file: %w", err)
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	limited := io.LimitReader(resp.Body, maxToolchainArtifactBytes+1)
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), limited)
	closeErr := tmp.Close()
	if copyErr != nil {
		return fmt.Errorf("read %s: %w", art.URL, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close %s download: %w", art.URL, closeErr)
	}
	if n > maxToolchainArtifactBytes {
		return fmt.Errorf("artifact %s exceeds %d byte cap", art.URL, maxToolchainArtifactBytes)
	}

	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, art.SHA256) {
		return fmt.Errorf("%w for %s: got %s, want %s", ErrChecksumMismatch, art.URL, actual, art.SHA256)
	}

	if err := os.Chmod(tmpName, 0o644); err != nil { // #nosec G302 -- readable cache archive
		return fmt.Errorf("chmod cached download: %w", err)
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return fmt.Errorf("publish cached download: %w", err)
	}
	keep = true
	return nil
}

func verifyFileSHA256(filePath, want string) (bool, error) {
	f, err := os.Open(filepath.Clean(filePath)) // #nosec G304 -- internal cache path
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), want), nil
}

func linkOrCopyFile(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(filepath.Clean(src)) // #nosec G304 -- internal verified cache file
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(filepath.Clean(dst), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- internal stage download path
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func writeToolchainProfileAndMetadata(diffDir, relTargetDir string, recipe Recipe) error {
	root, err := os.OpenRoot(diffDir)
	if err != nil {
		return fmt.Errorf("open toolchain rootfs %q: %w", diffDir, err)
	}
	defer func() { _ = root.Close() }()

	script := strings.TrimSpace(recipe.Toolchain.ProfileDScript)
	if script == "" {
		return errors.New("toolchain profile_d_script must not be empty")
	}
	if err := root.MkdirAll("etc/profile.d", 0o755); err != nil {
		return fmt.Errorf("create etc/profile.d: %w", err)
	}
	profileRel := filepath.ToSlash(filepath.Join("etc/profile.d", recipe.Toolchain.ProfileDName))
	if err := root.WriteFile(profileRel, []byte(script+"\n"), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", profileRel, err)
	}

	versionRel := filepath.ToSlash(filepath.Join(relTargetDir, "STRATA_TOOLCHAIN_VERSION"))
	versionBody := fmt.Sprintf("name=%s\nversion=%s\narch=%s\n", recipe.Name, recipe.Version, recipe.Arch)
	if err := root.WriteFile(versionRel, []byte(versionBody), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", versionRel, err)
	}
	return nil
}

func chownTreeRoot(rootDir string) error {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fs.WalkDir(root.FS(), ".", func(rel string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		return root.Lchown(rel, 0, 0)
	})
}

func validateToolchainLayerTree(diffDir string, recipe Recipe) error {
	targetPrefix := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(recipe.Toolchain.TargetDir)), "/")
	profilePath := "etc/profile.d/" + recipe.Toolchain.ProfileDName

	allowedParents := map[string]struct{}{
		".":                     {},
		"opt":                   {},
		"opt/strata":            {},
		"opt/strata/toolchains": {},
		"etc":                   {},
		"etc/profile.d":         {},
	}

	return filepath.WalkDir(diffDir, func(absPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(diffDir, absPath)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		if _, ok := allowedParents[rel]; ok {
			if d.Type()&os.ModeSymlink != 0 || !d.IsDir() {
				return fmt.Errorf("%w: structural path %q must be a real directory", ErrToolchainViolation, rel)
			}
			return nil
		}

		if rel == profilePath {
			if d.Type()&os.ModeSymlink != 0 || d.IsDir() {
				return fmt.Errorf("%w: %q must be a regular file", ErrToolchainViolation, rel)
			}
			return nil
		}

		if rel == targetPrefix || strings.HasPrefix(rel, targetPrefix+"/") {
			if d.Type()&os.ModeSymlink != 0 {
				linkTarget, err := os.Readlink(absPath)
				if err != nil {
					return err
				}
				var resolved string
				if filepath.IsAbs(linkTarget) {
					resolved = filepath.ToSlash(filepath.Clean(linkTarget))
				} else {
					parentContainer := "/" + path.Dir(rel)
					resolved = path.Clean(path.Join(parentContainer, linkTarget))
				}
				expectedAbsPrefix := "/" + targetPrefix
				if resolved != expectedAbsPrefix && !strings.HasPrefix(resolved, expectedAbsPrefix+"/") {
					return fmt.Errorf("%w: symlink %q -> %q escapes %s", ErrToolchainViolation, rel, linkTarget, expectedAbsPrefix)
				}
			}
			return nil
		}

		return fmt.Errorf("%w: forbidden path %q outside %s and %s (toolchains must not touch dpkg/apt or system files)",
			ErrToolchainViolation, rel, targetPrefix, profilePath)
	})
}
