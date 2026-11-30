package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var (
	errUserConflict = errors.New("existing system user/group conflicts with sandbox spec")
	errInvalidEtc   = errors.New("invalid system identity file")
)

type setupOptions struct {
	Username        string
	UID             uint32
	Hostname        string
	EtcDir          string
	HomeDir         string
	VisudoPath      string
	CurrentHostname func() (string, error)
	SetHostname     func(string) error
}

func defaultSetupOptions(username string, uid uint32, hostname string) setupOptions {
	return setupOptions{
		Username:        username,
		UID:             uid,
		Hostname:        hostname,
		EtcDir:          "/etc",
		HomeDir:         "/home",
		VisudoPath:      "/usr/sbin/visudo",
		CurrentHostname: os.Hostname,
		SetHostname:     unixSetHostname,
	}
}

func setupSystem(ctx context.Context, opts setupOptions) error {
	if err := validateUsername(opts.Username); err != nil {
		return err
	}
	if err := validateUID(opts.UID); err != nil {
		return err
	}
	if err := validateHostname(opts.Hostname); err != nil {
		return err
	}
	if opts.EtcDir == "" {
		opts.EtcDir = "/etc"
	}
	if opts.HomeDir == "" {
		opts.HomeDir = "/home"
	}
	if opts.VisudoPath == "" {
		opts.VisudoPath = "/usr/sbin/visudo"
	}
	if opts.CurrentHostname == nil {
		opts.CurrentHostname = os.Hostname
	}
	if opts.SetHostname == nil {
		opts.SetHostname = unixSetHostname
	}

	if opts.Hostname != "" {
		if cur, hErr := opts.CurrentHostname(); hErr != nil || cur != opts.Hostname {
			if err := opts.SetHostname(opts.Hostname); err != nil {
				return fmt.Errorf("set hostname %q: %w", opts.Hostname, err)
			}
		}
	}

	etcFD, err := openRootDir(opts.EtcDir)
	if err != nil {
		return fmt.Errorf("open etc dir: %w", err)
	}
	defer func() { _ = closeFD(etcFD) }()

	if err := ensureGroupEntry(etcFD, opts.Username, opts.UID); err != nil {
		return err
	}
	if err := ensurePasswdEntry(etcFD, opts.Username, opts.UID); err != nil {
		return err
	}
	if err := ensureShadowEntry(etcFD, opts.Username); err != nil {
		return err
	}
	if err := ensureTopLevelDirOwner(opts.HomeDir, opts.Username, opts.UID, opts.UID); err != nil {
		return err
	}
	if err := ensureSudoersDropIn(ctx, etcFD, opts.VisudoPath, opts.Username); err != nil {
		return err
	}
	return nil
}

func ensureGroupEntry(etcFD int, username string, gid uint32) error {
	meta, err := readFileMetaAt(etcFD, "group")
	if err != nil {
		return fmt.Errorf("read /etc/group: %w", err)
	}
	lines := splitPreservingLines(string(meta.data))
	found := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			return fmt.Errorf("%w: malformed /etc/group line %q", errInvalidEtc, line)
		}
		parsedGID, pErr := strconv.ParseUint(fields[2], 10, 32)
		if pErr != nil {
			return fmt.Errorf("%w: invalid gid in /etc/group line %q: %w", errInvalidEtc, line, pErr)
		}
		existingGID := uint32(parsedGID)
		if fields[0] == username {
			if existingGID != gid {
				return fmt.Errorf("%w: group %q has gid %d, spec requires %d", errUserConflict, username, existingGID, gid)
			}
			found = true
		} else if existingGID == gid {
			return fmt.Errorf("%w: gid %d already assigned to group %q", errUserConflict, gid, fields[0])
		}
	}
	if found && meta.exists && meta.mode == 0o644 {
		return nil
	}
	if !found {
		lines = append(lines, fmt.Sprintf("%s:x:%d:", username, gid))
	}
	content := joinTrailingNewline(lines)
	if err := writeFileAtomicAt(etcFD, "group", content, 0o644, 0, 0); err != nil {
		return fmt.Errorf("write /etc/group: %w", err)
	}
	return nil
}

func ensurePasswdEntry(etcFD int, username string, uid uint32) error {
	meta, err := readFileMetaAt(etcFD, "passwd")
	if err != nil {
		return fmt.Errorf("read /etc/passwd: %w", err)
	}
	wantHome := "/home/" + username
	wantShell := "/bin/bash"
	lines := splitPreservingLines(string(meta.data))
	found := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			return fmt.Errorf("%w: malformed /etc/passwd line %q", errInvalidEtc, line)
		}
		parsedUID, uErr := strconv.ParseUint(fields[2], 10, 32)
		if uErr != nil {
			return fmt.Errorf("%w: invalid uid in /etc/passwd line %q: %w", errInvalidEtc, line, uErr)
		}
		parsedGID, gErr := strconv.ParseUint(fields[3], 10, 32)
		if gErr != nil {
			return fmt.Errorf("%w: invalid gid in /etc/passwd line %q: %w", errInvalidEtc, line, gErr)
		}
		existingUID := uint32(parsedUID)
		existingGID := uint32(parsedGID)
		if fields[0] == username {
			if existingUID != uid || existingGID != uid || fields[5] != wantHome || fields[6] != wantShell {
				return fmt.Errorf(
					"%w: user %q exists as uid=%d gid=%d home=%q shell=%q, spec requires uid=%d gid=%d home=%q shell=%q",
					errUserConflict, username, existingUID, existingGID, fields[5], fields[6], uid, uid, wantHome, wantShell,
				)
			}
			found = true
		} else if existingUID == uid {
			return fmt.Errorf("%w: uid %d already assigned to user %q", errUserConflict, uid, fields[0])
		}
	}
	if found && meta.exists && meta.mode == 0o644 {
		return nil
	}
	if !found {
		lines = append(lines, fmt.Sprintf("%s:x:%d:%d:Strata Sandbox User:%s:%s", username, uid, uid, wantHome, wantShell))
	}
	content := joinTrailingNewline(lines)
	if err := writeFileAtomicAt(etcFD, "passwd", content, 0o644, 0, 0); err != nil {
		return fmt.Errorf("write /etc/passwd: %w", err)
	}
	return nil
}

func ensureShadowEntry(etcFD int, username string) error {
	meta, err := readFileMetaAt(etcFD, "shadow")
	if err != nil {
		return fmt.Errorf("read /etc/shadow: %w", err)
	}

	targetMode := uint32(0o600)
	targetGID := 0
	if meta.exists {
		if meta.gid > 0 && (meta.mode&0o040 != 0) {
			targetGID = meta.gid
			targetMode = 0o640
		}
	}

	lines := splitPreservingLines(string(meta.data))
	found := false
	modified := false
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 9 {
			return fmt.Errorf("%w: malformed /etc/shadow line for %q", errInvalidEtc, fields[0])
		}
		if fields[0] == username {
			found = true
			// Never allow empty password hash; lock with "!" if empty or not locked/hashed.
			if fields[1] == "" {
				fields[1] = "!"
				lines[i] = strings.Join(fields, ":")
				modified = true
			}
		}
	}
	if !found {
		lines = append(lines, fmt.Sprintf("%s:!:20000:0:99999:7:::", username))
		modified = true
	}
	if !modified && meta.exists && meta.mode == targetMode {
		return nil
	}
	content := joinTrailingNewline(lines)
	if err := writeFileAtomicAt(etcFD, "shadow", content, targetMode, 0, targetGID); err != nil {
		return fmt.Errorf("write /etc/shadow: %w", err)
	}
	return nil
}

func ensureSudoersDropIn(ctx context.Context, etcFD int, visudoPath, username string) error {
	sudoersFD, err := openDirRooted(etcFD, "sudoers.d", 0o750)
	if err != nil {
		return fmt.Errorf("open /etc/sudoers.d: %w", err)
	}
	defer func() { _ = closeFD(sudoersFD) }()

	ruleLine := fmt.Sprintf("%s ALL=(ALL) NOPASSWD:ALL\n", username)
	content := []byte(ruleLine)
	targetName := "strata-" + username

	existing, err := readFileMetaAt(sudoersFD, targetName)
	if err != nil {
		return fmt.Errorf("read /etc/sudoers.d/%s: %w", targetName, err)
	}
	if existing.exists && existing.mode == 0o440 && bytes.Equal(existing.data, content) {
		return validateSudoersWithVisudo(ctx, visudoPath, username, content)
	}

	if err := writeFileAtomicAtWithCheck(sudoersFD, targetName, content, 0o440, 0, 0, func(_ string) error {
		return validateSudoersWithVisudo(ctx, visudoPath, username, content)
	}); err != nil {
		return fmt.Errorf("write /etc/sudoers.d/%s: %w", targetName, err)
	}
	return nil
}

func validateSudoersWithVisudo(ctx context.Context, visudoPath, username string, content []byte) error {
	want := fmt.Sprintf("%s ALL=(ALL) NOPASSWD:ALL\n", username)
	if string(content) != want {
		return errors.New("unexpected sudoers rule content")
	}
	if visudoPath == "" {
		return nil
	}
	cleanVisudo := filepath.Clean(visudoPath)
	st, err := os.Stat(cleanVisudo)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat visudo %s: %w", cleanVisudo, err)
	}
	if st.IsDir() {
		return fmt.Errorf("visudo path %s is a directory", cleanVisudo)
	}

	vCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(vCtx, cleanVisudo, "-cf", "-") // #nosec G204 -- hardcoded/validated visudo binary, stdin validated
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin = bytes.NewReader(content)
	var errBuf bytes.Buffer
	cmd.Stdout = &errBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("visudo validation failed: %w (%s)", err, strings.TrimSpace(errBuf.String()))
	}
	return nil
}

func splitPreservingLines(raw string) []string {
	if raw == "" {
		return nil
	}
	trimmed := strings.TrimRight(raw, "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func joinTrailingNewline(lines []string) []byte {
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}
