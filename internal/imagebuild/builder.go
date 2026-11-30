package imagebuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
)

// ErrHostEnvironment is returned when a privileged image build is attempted outside a root Linux build environment.
var ErrHostEnvironment = errors.New("image build requires root privileges on Linux (run inside dev VM or isolated build environment)")

// CommandRunner executes external build commands cleanly so unit tests can inject deterministic mocks.
type CommandRunner interface {
	Run(ctx context.Context, name string, env []string, args ...string) ([]byte, error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, name string, env []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- builder invokes fixed system binaries with validated arguments
	configureCmdGroup(cmd)
	if len(env) > 0 {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s failed: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// BuilderOptions configures an image Builder.
type BuilderOptions struct {
	LayerStore       *layers.Store
	Registry         *images.Registry
	CacheDir         string
	TmpDir           string
	StrataInitBinary string
	Runner           CommandRunner
	HTTPClient       *http.Client

	// Test hooks (nil in production).
	isRootFn     func() bool
	mountBindFn  func(src, dst string) error
	unmountFn    func(target string) error
	isMountedFn  func(target string) (bool, error)
	syncFn       func()
	verifyCapFn  func(path string) (bool, error)
	requireLinux bool
}

// BuildOptions controls a single BuildBase or BuildToolchain invocation.
type BuildOptions struct {
	ForceRebuild     bool
	Register         bool
	StrataInitBinary string
	ProgressFn       func(pct int, stage string)
}

// BuildResult summarizes a completed base or toolchain layer build.
type BuildResult struct {
	Layer    layers.Meta      `json:"layer"`
	Image    *images.Manifest `json:"image,omitempty"`
	CacheHit bool             `json:"cache_hit"`
	CacheKey string           `json:"cache_key"`
	Resumed  bool             `json:"resumed"`
}

type cacheEntry struct {
	CacheKey  string    `json:"cache_key"`
	Digest    string    `json:"digest"`
	Recipe    string    `json:"recipe"`
	Version   string    `json:"version"`
	Arch      string    `json:"arch"`
	CreatedAt time.Time `json:"created_at"`
}

type resumeState struct {
	CacheKey string `json:"cache_key"`
	StageDir string `json:"stage_dir"`
	Step     string `json:"step"`
}

// Builder builds immutable base and toolchain layers from Recipe specifications.
type Builder struct {
	layerStore       *layers.Store
	registry         *images.Registry
	cacheDir         string
	tmpDir           string
	strataInitBinary string
	runner           CommandRunner
	httpClient       *http.Client
	customRunner     bool

	isRootFn     func() bool
	mountBindFn  func(src, dst string) error
	unmountFn    func(target string) error
	isMountedFn  func(target string) (bool, error)
	syncFn       func()
	verifyCapFn  func(path string) (bool, error)
	requireLinux bool
}

// NewBuilder initializes a Builder backed by opts.LayerStore.
func NewBuilder(opts BuilderOptions) (*Builder, error) {
	if opts.LayerStore == nil {
		return nil, errors.New("builder requires a non-nil LayerStore")
	}
	baseDataDir := filepath.Dir(opts.LayerStore.LayersDir())
	cacheDir := strings.TrimSpace(opts.CacheDir)
	if cacheDir == "" {
		cacheDir = filepath.Join(baseDataDir, "cache", "build")
	}
	cacheDir = filepath.Clean(cacheDir)
	for _, sub := range []string{"index", "resume", "apt", "toolchains"} {
		if err := os.MkdirAll(filepath.Join(cacheDir, sub), 0o755); err != nil { // #nosec G301 -- apt cache/partial subdirs need traversable 0755
			return nil, fmt.Errorf("create build cache subdir %s: %w", sub, err)
		}
	}

	tmpDir := strings.TrimSpace(opts.TmpDir)
	if tmpDir == "" {
		tmpDir = filepath.Join(baseDataDir, "tmp")
	}
	tmpDir = filepath.Clean(tmpDir)
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("create build tmp dir %q: %w", tmpDir, err)
	}

	runner := opts.Runner
	customRunner := runner != nil
	if runner == nil {
		runner = execCommandRunner{}
	}

	isRootFn := opts.isRootFn
	if isRootFn == nil {
		isRootFn = defaultIsRoot
	}
	mountBindFn := opts.mountBindFn
	if mountBindFn == nil {
		mountBindFn = defaultMountBind
	}
	unmountFn := opts.unmountFn
	if unmountFn == nil {
		unmountFn = defaultUnmount
	}
	isMountedFn := opts.isMountedFn
	if isMountedFn == nil {
		isMountedFn = isMounted
	}
	syncFn := opts.syncFn
	if syncFn == nil {
		syncFn = syncFS
	}
	verifyCapFn := opts.verifyCapFn
	if verifyCapFn == nil {
		verifyCapFn = hasSecurityCapability
	}
	requireLinux := !customRunner
	if opts.requireLinux {
		requireLinux = true
	}

	return &Builder{
		layerStore:       opts.LayerStore,
		registry:         opts.Registry,
		cacheDir:         cacheDir,
		tmpDir:           tmpDir,
		strataInitBinary: strings.TrimSpace(opts.StrataInitBinary),
		runner:           runner,
		httpClient:       opts.HTTPClient,
		customRunner:     customRunner,
		isRootFn:         isRootFn,
		mountBindFn:      mountBindFn,
		unmountFn:        unmountFn,
		isMountedFn:      isMountedFn,
		syncFn:           syncFn,
		verifyCapFn:      verifyCapFn,
		requireLinux:     requireLinux,
	}, nil
}

// Build dispatches recipe to the appropriate base or toolchain layer builder.
func (b *Builder) Build(ctx context.Context, recipe Recipe, opts BuildOptions) (BuildResult, error) {
	recipe.applyDefaults()
	if err := recipe.Validate(); err != nil {
		return BuildResult{}, err
	}
	switch recipe.Kind {
	case layers.KindBase:
		return b.BuildBase(ctx, recipe, opts)
	case layers.KindToolchain:
		return b.BuildToolchain(ctx, recipe, opts)
	default:
		return BuildResult{}, fmt.Errorf("unsupported recipe kind %q", recipe.Kind)
	}
}

// BuildBase builds (or reuses cached) immutable Ubuntu base rootfs layer from a base Recipe.
// Real builds invoke mmdebstrap with --dpkgopt=force-unsafe-io (fast loopback XFS installs) paired with
// pre-seal syncFS(), bind-mounted persistent apt caches, capability stripping, and deterministic dpkg SBOMs.
func (b *Builder) BuildBase(ctx context.Context, recipe Recipe, opts BuildOptions) (BuildResult, error) {
	recipe.applyDefaults()
	if err := recipe.Validate(); err != nil {
		return BuildResult{}, err
	}
	if recipe.Kind != layers.KindBase || recipe.Base == nil {
		return BuildResult{}, fmt.Errorf("expected base recipe kind, got %q", recipe.Kind)
	}

	report := func(pct int, msg string) {
		if opts.ProgressFn != nil {
			opts.ProgressFn(pct, msg)
		}
	}

	var initBytes []byte
	var extraDigests []string
	if recipe.Base.InstallStrataInit {
		initPath := strings.TrimSpace(opts.StrataInitBinary)
		if initPath == "" {
			initPath = b.strataInitBinary
		}
		if initPath == "" {
			return BuildResult{}, errors.New("recipe requires strata-init binary path (BuilderOptions.StrataInitBinary or BuildOptions.StrataInitBinary)")
		}
		var initHash string
		var err error
		initBytes, initHash, err = readELFAndDigest(initPath)
		if err != nil {
			return BuildResult{}, err
		}
		extraDigests = append(extraDigests, "strata-init:"+initHash)
	}

	cacheKey, err := recipe.CacheKey(extraDigests...)
	if err != nil {
		return BuildResult{}, fmt.Errorf("compute recipe cache key: %w", err)
	}

	report(5, "checking build cache")
	if !opts.ForceRebuild {
		if cached, ok := b.lookupCache(ctx, cacheKey); ok {
			res := BuildResult{
				Layer:    cached,
				CacheHit: true,
				CacheKey: cacheKey,
			}
			if opts.Register && b.registry != nil {
				imgName := recipe.ImageName
				if imgName == "" {
					imgName = recipe.Name
				}
				m, err := b.registry.Register(ctx, images.RegisterInput{
					Name:         imgName,
					Version:      recipe.Version,
					LayerDigests: []string{cached.Digest},
					Labels:       recipe.Labels,
					Overwrite:    false,
				})
				if err != nil {
					return BuildResult{}, fmt.Errorf("register cached base image: %w", err)
				}
				res.Image = &m
			}
			report(100, "cache hit")
			return res, nil
		}
	}

	if err := b.checkBuildEnv(); err != nil {
		return BuildResult{}, err
	}

	st, resumed, err := b.prepareResumeStage(cacheKey, recipe.Name, opts.ForceRebuild)
	if err != nil {
		return BuildResult{}, err
	}
	cleanupOnErr := true
	defer func() {
		// Safety invariant: always detach nested stage/apt mounts before touching stage contents.
		_ = b.ensureStageUnmounted(st.DiffDir)
		if cleanupOnErr {
			// Keep mmdebstrap_done stage on disk for fast resumability unless ForceRebuild or pre-mmdebstrap failure.
			rs, rErr := b.loadResumeState(cacheKey)
			if rErr != nil || rs.Step == "" {
				_ = st.Cleanup()
			}
		}
	}()

	if !resumed {
		report(15, "running mmdebstrap")
		aptCacheDir := filepath.Join(b.cacheDir, "apt", recipe.Base.Suite+"-"+recipe.Arch)
		if err := ensureAPTCacheDir(aptCacheDir); err != nil {
			return BuildResult{}, err
		}
		if err := validateSafeHookPath(aptCacheDir); err != nil {
			return BuildResult{}, fmt.Errorf("unsafe apt cache directory %q: %w", aptCacheDir, err)
		}

		args := buildMmdebstrapArgs(recipe, st.DiffDir, aptCacheDir)
		env := []string{
			"PATH=" + defaultBuildPATH(),
			"DEBIAN_FRONTEND=noninteractive",
			"LC_ALL=C.UTF-8",
			"LANG=C.UTF-8",
		}
		_, runErr := b.runner.Run(ctx, "mmdebstrap", env, args...)
		// Always unmount staged bind/proc/sys/dev mounts before checking errors or modifying staged rootfs.
		if umErr := b.ensureStageUnmounted(st.DiffDir); umErr != nil {
			// Refuse to clean staging tree while a persistent host cache mount is still attached.
			cleanupOnErr = false
			return BuildResult{}, fmt.Errorf("unmount staging mounts after mmdebstrap: %w", umErr)
		}
		if runErr != nil {
			return BuildResult{}, runErr
		}
		if err := b.saveResumeState(resumeState{
			CacheKey: cacheKey,
			StageDir: st.RootDir,
			Step:     "mmdebstrap_done",
		}); err != nil {
			return BuildResult{}, err
		}
	} else {
		report(50, "resuming completed rootfs stage")
	}

	report(65, "configuring rootfs and cleaning build artifacts")
	if err := b.finalizeBaseRootfs(ctx, st.DiffDir, recipe, initBytes); err != nil {
		return BuildResult{}, err
	}

	report(80, "flushing filesystem cache before sealing")
	b.syncFn()

	report(85, "extracting dpkg SBOM")
	sbom, err := ExtractDpkgSBOM(ctx, st.DiffDir)
	if err != nil {
		return BuildResult{}, fmt.Errorf("extract SBOM: %w", err)
	}

	report(92, "sealing immutable base layer")
	meta, err := b.layerStore.Seal(ctx, st, layers.SealInput{
		Name:    recipe.Name,
		Version: recipe.Version,
		Kind:    layers.KindBase,
		Labels:  recipe.Labels,
		SBOM:    sbom,
	})
	if err != nil {
		return BuildResult{}, fmt.Errorf("seal base layer: %w", err)
	}
	cleanupOnErr = false
	_ = os.Remove(b.resumePath(cacheKey))

	if err := b.saveCache(cacheEntry{
		CacheKey:  cacheKey,
		Digest:    meta.Digest,
		Recipe:    recipe.Name,
		Version:   recipe.Version,
		Arch:      recipe.Arch,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		return BuildResult{}, fmt.Errorf("persist build cache entry: %w", err)
	}

	res := BuildResult{
		Layer:    meta,
		CacheHit: false,
		CacheKey: cacheKey,
		Resumed:  resumed,
	}
	if opts.Register && b.registry != nil {
		report(97, "registering image manifest")
		imgName := recipe.ImageName
		if imgName == "" {
			imgName = recipe.Name
		}
		m, err := b.registry.Register(ctx, images.RegisterInput{
			Name:         imgName,
			Version:      recipe.Version,
			LayerDigests: []string{meta.Digest},
			Labels:       recipe.Labels,
			Overwrite:    opts.ForceRebuild,
		})
		if err != nil {
			return BuildResult{}, fmt.Errorf("register base image: %w", err)
		}
		res.Image = &m
	}
	report(100, "complete")
	return res, nil
}

func (b *Builder) checkBuildEnv() error {
	if b.requireLinux && runtime.GOOS != "linux" {
		return ErrHostEnvironment
	}
	if !b.customRunner && !b.isRootFn() {
		return ErrHostEnvironment
	}
	return nil
}

func (b *Builder) prepareResumeStage(cacheKey, recipeName string, force bool) (*layers.Stage, bool, error) {
	resumeFile := b.resumePath(cacheKey)
	if force {
		if rs, err := b.loadResumeState(cacheKey); err == nil && rs.StageDir != "" {
			aptTarget := filepath.Join(rs.StageDir, "diff", "var", "cache", "apt", "archives")
			if umErr := b.ensureUnmounted(aptTarget); umErr == nil {
				_ = (&layers.Stage{RootDir: rs.StageDir, DiffDir: filepath.Join(rs.StageDir, "diff")}).Cleanup()
			}
		}
		_ = os.Remove(resumeFile)
	} else if rs, err := b.loadResumeState(cacheKey); err == nil && rs.Step == "mmdebstrap_done" && rs.StageDir != "" {
		diffDir := filepath.Join(rs.StageDir, "diff")
		if isDirUnder(rs.StageDir, b.tmpDir) {
			if _, stErr := os.Stat(filepath.Join(diffDir, "var", "lib", "dpkg", "status")); stErr == nil {
				aptTarget := filepath.Join(diffDir, "var", "cache", "apt", "archives")
				if umErr := b.ensureUnmounted(aptTarget); umErr != nil {
					return nil, false, umErr
				}
				return &layers.Stage{RootDir: rs.StageDir, DiffDir: diffDir}, true, nil
			}
		}
		_ = os.Remove(resumeFile)
	}

	st, err := b.layerStore.NewStage("base-" + recipeName)
	if err != nil {
		return nil, false, err
	}
	return st, false, nil
}

func (b *Builder) finalizeBaseRootfs(ctx context.Context, diffDir string, recipe Recipe, initBytes []byte) error {
	root, err := os.OpenRoot(diffDir)
	if err != nil {
		return fmt.Errorf("open staged rootfs %q: %w", diffDir, err)
	}
	defer func() { _ = root.Close() }()

	if err := ensureRootDir(root, "home", 0o755); err != nil {
		return err
	}
	if err := cleanChildren(root, "home"); err != nil {
		return fmt.Errorf("ensure empty /home: %w", err)
	}

	if recipe.Base.Locale != "" {
		if err := root.MkdirAll("etc/default", 0o755); err != nil {
			return fmt.Errorf("create etc/default: %w", err)
		}
		localeCfg := fmt.Sprintf("LANG=%s\nLC_ALL=%s\n", recipe.Base.Locale, recipe.Base.Locale)
		if err := root.WriteFile("etc/default/locale", []byte(localeCfg), 0o644); err != nil {
			return fmt.Errorf("write etc/default/locale: %w", err)
		}
	}

	if err := stripTemporaryMmdebstrapDpkgOpt(root); err != nil {
		return err
	}

	for _, relDir := range []string{"var/lib/apt/lists", "var/cache/apt/archives", "tmp", "run"} {
		if err := cleanChildren(root, relDir); err != nil {
			return fmt.Errorf("clean %s: %w", relDir, err)
		}
	}
	if err := root.MkdirAll("var/cache/apt/archives/partial", 0o755); err != nil {
		return fmt.Errorf("recreate apt archives/partial: %w", err)
	}

	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"DEBIAN_FRONTEND=noninteractive",
		"LC_ALL=C.UTF-8",
		"LANG=C.UTF-8",
	}
	for _, cmdStr := range recipe.Base.CustomizeCommands {
		if _, err := b.runner.Run(ctx, "chroot", env, diffDir, "/bin/sh", "-euxc", cmdStr); err != nil {
			return fmt.Errorf("customize command %q: %w", cmdStr, err)
		}
	}

	for _, capTarget := range recipe.Base.StripCaps {
		relTarget := strings.TrimPrefix(filepath.Clean(capTarget), "/")
		// Verify path resolves inside diffDir via os.OpenRoot before running setcap -r.
		if _, statErr := root.Stat(relTarget); statErr != nil {
			return fmt.Errorf("strip_caps target %q missing from rootfs: %w", capTarget, statErr)
		}
		absTarget := filepath.Join(diffDir, relTarget)
		if !isPathInside(absTarget, diffDir) {
			return fmt.Errorf("strip_caps target %q escapes rootfs", capTarget)
		}
		out, runErr := b.runner.Run(ctx, "setcap", env, "-r", absTarget)
		if runErr != nil && !strings.Contains(strings.ToLower(string(out)+runErr.Error()), "no capab") {
			return fmt.Errorf("strip capability from %q: %w", capTarget, runErr)
		}
		stillHasCap, capErr := b.verifyCapFn(absTarget)
		if capErr != nil {
			return fmt.Errorf("verify capability removal on %q: %w", capTarget, capErr)
		}
		if stillHasCap {
			return fmt.Errorf("security.capability still present on %q after setcap -r", capTarget)
		}
	}

	if recipe.Base.InstallStrataInit {
		relInit := strings.TrimPrefix(filepath.Clean(recipe.Base.StrataInitContainer), "/")
		parent := filepath.Dir(relInit)
		if parent != "." && parent != "" {
			if err := root.MkdirAll(parent, 0o755); err != nil {
				return fmt.Errorf("create strata-init parent %q: %w", parent, err)
			}
		}
		_ = root.Remove(relInit)
		if err := root.WriteFile(relInit, initBytes, 0o755); err != nil {
			return fmt.Errorf("install strata-init at %q: %w", relInit, err)
		}
		if err := root.Chmod(relInit, 0o755); err != nil {
			return fmt.Errorf("chmod strata-init: %w", err)
		}
	}

	return nil
}

func buildMmdebstrapArgs(recipe Recipe, diffDir, aptCacheDir string) []string {
	setupHook := fmt.Sprintf(`mkdir -p "$1/var/cache/apt/archives" && mount --bind '%s' "$1/var/cache/apt/archives"`, aptCacheDir)
	args := []string{
		"--mode=root",
		"--arch=" + recipe.Arch,
		"--variant=" + recipe.Base.Variant,
		"--components=" + strings.Join(recipe.Base.Components, ","),
		// Bypass per-file fsync in dpkg during ephemeral staging extract (~15-20s vs 17m46s on loopback XFS).
		// Safe because unsealed stages are discarded on failure and syncFS() flushes cleanly before Seal().
		"--dpkgopt=force-unsafe-io",
		`--aptopt=Acquire::ForceIPv4 "true"`,
		`--aptopt=Acquire::Retries "3"`,
		`--aptopt=Acquire::http::Timeout "30"`,
		"--skip=essential/unlink",
		"--skip=cleanup/apt/cache",
		"--setup-hook=" + setupHook,
	}
	if len(recipe.Base.Packages) > 0 {
		args = append(args, "--include="+strings.Join(recipe.Base.Packages, ","))
	}
	args = append(args, recipe.Base.Suite, diffDir, recipe.Base.Mirror)
	return args
}

func stripTemporaryMmdebstrapDpkgOpt(root *os.Root) error {
	if err := stripOptFile(root, "etc/dpkg/dpkg.cfg.d/99mmdebstrap", "force-unsafe-io"); err != nil {
		return err
	}
	for _, substr := range []string{
		`Acquire::ForceIPv4 "true"`,
		`Acquire::Retries "3"`,
		`Acquire::http::Timeout "30"`,
	} {
		if err := stripOptFile(root, "etc/apt/apt.conf.d/99mmdebstrap", substr); err != nil {
			return err
		}
	}
	return nil
}

func stripOptFile(root *os.Root, relPath, dropSubstring string) error {
	raw, err := root.ReadFile(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", relPath, err)
	}

	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.Contains(trimmed, dropSubstring) {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		if err := root.Remove(relPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove empty %s: %w", relPath, err)
		}
		return nil
	}
	updated := strings.Join(kept, "\n") + "\n"
	return root.WriteFile(relPath, []byte(updated), 0o644)
}

func ensureRootDir(root *os.Root, rel string, mode fs.FileMode) error {
	if err := root.MkdirAll(rel, mode); err != nil {
		return fmt.Errorf("create %s: %w", rel, err)
	}
	return root.Chmod(rel, mode)
}

func cleanChildren(root *os.Root, relDir string) error {
	if _, err := root.Stat(relDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := fs.ReadDir(root.FS(), relDir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		child := filepath.ToSlash(filepath.Join(relDir, ent.Name()))
		if err := root.RemoveAll(child); err != nil {
			return err
		}
	}
	return nil
}

func (b *Builder) ensureStageUnmounted(diffDir string) error {
	aptTarget := filepath.Join(diffDir, "var", "cache", "apt", "archives")
	if err := b.ensureUnmounted(aptTarget); err != nil {
		return err
	}
	if b.customRunner {
		return nil
	}
	mounts, err := listMountsUnder(diffDir)
	if err != nil {
		return err
	}
	for _, mp := range mounts {
		if err := b.unmountFn(mp); err != nil {
			return err
		}
	}
	return nil
}

func (b *Builder) ensureUnmounted(target string) error {
	mounted, err := b.isMountedFn(target)
	if err != nil {
		return err
	}
	if !mounted {
		return nil
	}
	return b.unmountFn(target)
}

func (b *Builder) cachePath(cacheKey string) string {
	return filepath.Join(b.cacheDir, "index", cacheKey+".json")
}

func (b *Builder) resumePath(cacheKey string) string {
	return filepath.Join(b.cacheDir, "resume", cacheKey+".json")
}

func (b *Builder) lookupCache(ctx context.Context, cacheKey string) (layers.Meta, bool) {
	raw, err := os.ReadFile(b.cachePath(cacheKey)) // #nosec G304 -- cacheKey is hex SHA-256
	if err != nil {
		return layers.Meta{}, false
	}
	var ce cacheEntry
	if err := json.Unmarshal(raw, &ce); err != nil {
		return layers.Meta{}, false
	}
	meta, err := b.layerStore.VerifyFast(ctx, ce.Digest)
	if err != nil {
		return layers.Meta{}, false
	}
	return meta, true
}

func (b *Builder) saveCache(entry cacheEntry) error {
	raw, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeAtomicFile(b.cachePath(entry.CacheKey), raw, 0o644)
}

func (b *Builder) loadResumeState(cacheKey string) (resumeState, error) {
	raw, err := os.ReadFile(b.resumePath(cacheKey)) // #nosec G304 -- cacheKey is hex SHA-256
	if err != nil {
		return resumeState{}, err
	}
	var rs resumeState
	if err := json.Unmarshal(raw, &rs); err != nil {
		return resumeState{}, err
	}
	return rs, nil
}

func (b *Builder) saveResumeState(rs resumeState) error {
	raw, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeAtomicFile(b.resumePath(rs.CacheKey), raw, 0o644)
}

func writeAtomicFile(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- index/resume cache parent
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	success = true
	return nil
}

func ensureAPTCacheDir(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "partial"), 0o755); err != nil { // #nosec G301 -- apt partial cache requires 0755 for _apt/root
		return fmt.Errorf("create apt cache dir %q: %w", dir, err)
	}
	return nil
}

func validateSafeHookPath(p string) error {
	clean := filepath.Clean(p)
	if clean == "" || !filepath.IsAbs(clean) || strings.ContainsAny(clean, "'\"`$\\;&|\n\r\t ") {
		return errors.New("path contains unsupported characters for shell hook")
	}
	return nil
}

func defaultBuildPATH() string {
	return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}

func readELFAndDigest(path string) ([]byte, string, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- explicitly configured strata-init binary path
	if err != nil {
		return nil, "", fmt.Errorf("open strata-init binary %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	// Cap at 32 MiB so invalid giant paths are rejected safely.
	data, err := io.ReadAll(io.LimitReader(f, 32<<20+1))
	if err != nil {
		return nil, "", fmt.Errorf("read strata-init binary %q: %w", path, err)
	}
	if len(data) > 32<<20 {
		return nil, "", fmt.Errorf("strata-init binary %q exceeds 32 MiB cap", path)
	}
	if len(data) < 4 || !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return nil, "", fmt.Errorf("strata-init binary %q is not a valid Linux ELF executable", path)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func isDirUnder(candidate, parent string) bool {
	rel, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(candidate))
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isPathInside(candidate, root string) bool {
	cleanRoot := filepath.Clean(root)
	cleanCand := filepath.Clean(candidate)
	if cleanCand == cleanRoot {
		return true
	}
	return strings.HasPrefix(cleanCand, cleanRoot+string(filepath.Separator))
}
