//go:build linux

package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type waitOutcome struct {
	res ExecResult
	err error
}

type crunPTYSession struct {
	driver  *CrunRuncDriver
	id      string
	initPID int
	pidFile string
	tmpDir  string

	cancel func()
	waitCh chan waitOutcome

	waitOnce sync.Once
	waitRes  ExecResult
	waitErr  error

	pidMu   sync.Mutex
	execPID int

	mu     sync.RWMutex
	master *os.File
	closed bool

	closeOnce sync.Once
	closeErr  error
}

// ExecPTY launches an interactive container process attached to a host PTY master via --console-socket.
func (d *CrunRuncDriver) ExecPTY(ctx context.Context, opts PTYOptions) (PTYSession, error) {
	if err := validateContainerID(opts.ContainerID); err != nil {
		return nil, err
	}
	if len(opts.Args) == 0 || strings.TrimSpace(opts.Args[0]) == "" {
		return nil, fmt.Errorf("%w: pty exec args cannot be empty", ErrInvalidConfig)
	}
	for _, envKV := range opts.Env {
		if strings.ContainsRune(envKV, '\x00') || !strings.Contains(envKV, "=") {
			return nil, fmt.Errorf("%w: invalid exec env entry %q", ErrInvalidConfig, envKV)
		}
	}

	cols := opts.Cols
	if cols == 0 {
		cols = 80
	}
	rows := opts.Rows
	if rows == 0 {
		rows = 24
	}

	initPID := 0
	if st, sErr := d.State(ctx, opts.ContainerID); sErr != nil {
		return nil, sErr
	} else if st != nil {
		if st.Status != StatusRunning {
			return nil, fmt.Errorf("%w: container %s is in state %s", ErrTransient, opts.ContainerID, st.Status)
		}
		initPID = st.PID
	}

	tmpDir, err := os.MkdirTemp("", "strata-pty-*")
	if err != nil {
		return nil, fmt.Errorf("create pty temp dir: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	sockPath := filepath.Join(tmpDir, "c.sock")
	pidFile := filepath.Join(tmpDir, "exec.pid")

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen console socket: %w", err)
	}
	_ = os.Chmod(sockPath, 0o600)

	args := []string{
		"--root", d.rootDir,
		"exec",
		"--tty",
		"--console-socket", sockPath,
		"--pid-file", pidFile,
	}
	if strings.TrimSpace(opts.Cwd) != "" {
		args = append(args, "--cwd", opts.Cwd)
	}
	if strings.TrimSpace(opts.User) != "" {
		args = append(args, "--user", opts.User)
	}
	for _, envKV := range opts.Env {
		args = append(args, "--env", envKV)
	}
	args = append(args, opts.ContainerID)
	args = append(args, opts.Args...)

	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	// #nosec G204 G702 -- validated runtime binary with strict argument slice (never shell)
	cmd := exec.CommandContext(sessionCtx, d.binary, args...)
	configureChildProcessGroup(cmd)
	cmd.Cancel = func() error {
		return killProcessGroup(cmd.Process)
	}
	cmd.WaitDelay = defaultCommandWaitDelay

	errTail := newLimitedBuffer(8192)
	cmd.Stdout = errTail
	cmd.Stderr = errTail

	if err := cmd.Start(); err != nil {
		sessionCancel()
		_ = ln.Close()
		return nil, fmt.Errorf("start %s exec --tty %s: %w", d.driver, opts.ContainerID, err)
	}

	rawWaitCh := make(chan waitOutcome, 1)
	go func() {
		wErr := cmd.Wait()
		code := 0
		var outErr error
		if wErr != nil {
			var exitErr *exec.ExitError
			if errors.As(wErr, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				outErr = wErr
			}
		}
		rawWaitCh <- waitOutcome{res: ExecResult{ExitCode: code}, err: outErr}
		close(rawWaitCh)
	}()

	type fdResult struct {
		file *os.File
		err  error
	}
	fdCh := make(chan fdResult, 1)
	go func() {
		f, rErr := acceptConsoleSocket(ln, 10*time.Second)
		fdCh <- fdResult{file: f, err: rErr}
	}()

	var master *os.File
	select {
	case res := <-fdCh:
		_ = ln.Close()
		if res.err != nil {
			sessionCancel()
			select {
			case <-rawWaitCh:
			case <-time.After(time.Second):
			}
			return nil, d.classifyPTYStartErr(opts.ContainerID, res.err, errTail.String())
		}
		master = res.file

	case wo := <-rawWaitCh:
		_ = ln.Close()
		res := <-fdCh
		if res.file != nil {
			_ = res.file.Close()
		}
		sessionCancel()
		errText := strings.TrimSpace(errTail.String())
		if wo.err != nil {
			return nil, d.classifyPTYStartErr(opts.ContainerID, wo.err, errText)
		}
		return nil, d.classifyPTYStartErr(opts.ContainerID, fmt.Errorf("runtime exited early with code %d", wo.res.ExitCode), errText)

	case <-ctx.Done():
		_ = ln.Close()
		sessionCancel()
		res := <-fdCh
		if res.file != nil {
			_ = res.file.Close()
		}
		select {
		case <-rawWaitCh:
		case <-time.After(time.Second):
		}
		return nil, ctx.Err()
	}

	if rErr := setWinsize(master, cols, rows); rErr != nil {
		_ = master.Close()
		sessionCancel()
		select {
		case <-rawWaitCh:
		case <-time.After(time.Second):
		}
		return nil, fmt.Errorf("set initial PTY size: %w", rErr)
	}

	cleanupTmp = false
	sess := &crunPTYSession{
		driver:  d,
		id:      opts.ContainerID,
		initPID: initPID,
		pidFile: pidFile,
		tmpDir:  tmpDir,
		cancel:  sessionCancel,
		waitCh:  rawWaitCh,
		master:  master,
	}
	sess.waitPID(250 * time.Millisecond)
	return sess, nil
}

func (d *CrunRuncDriver) classifyPTYStartErr(containerID string, baseErr error, errText string) error {
	trimmed := strings.TrimSpace(errText)
	if isNotFoundOutput(trimmed) {
		return fmt.Errorf("%w: %s", ErrNotFound, containerID)
	}
	if isTransientExecOutput(trimmed) {
		return fmt.Errorf("%w: %s exec --tty %s: %s", ErrTransient, d.driver, containerID, trimmed)
	}
	if trimmed != "" {
		return fmt.Errorf("%s exec --tty %s: %w: %s", d.driver, containerID, baseErr, trimmed)
	}
	return fmt.Errorf("%s exec --tty %s: %w", d.driver, containerID, baseErr)
}

func acceptConsoleSocket(ln *net.UnixListener, timeout time.Duration) (*os.File, error) {
	if err := ln.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set console socket deadline: %w", err)
	}
	conn, err := ln.AcceptUnix()
	if err != nil {
		return nil, fmt.Errorf("accept console socket: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set console read deadline: %w", err)
	}
	buf := make([]byte, 512)
	oob := make([]byte, unix.CmsgSpace(16))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("read console SCM_RIGHTS: %w", err)
	}
	scms, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse console control message: %w", err)
	}
	var fds []int
	for _, scm := range scms {
		got, pErr := unix.ParseUnixRights(&scm)
		if pErr != nil {
			continue
		}
		fds = append(fds, got...)
	}
	if len(fds) != 1 {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return nil, fmt.Errorf("expected 1 PTY master FD over console socket, got %d", len(fds))
	}
	masterFD := fds[0]
	_ = unix.SetNonblock(masterFD, true)
	return os.NewFile(uintptr(masterFD), "strata-pty-master"), nil
}

func setWinsize(f *os.File, cols, rows uint16) error {
	if f == nil {
		return os.ErrClosed
	}
	ws := &unix.Winsize{
		Col: cols,
		Row: rows,
	}
	return unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, ws)
}

func (s *crunPTYSession) Master() *os.File {
	return s.master
}

func (s *crunPTYSession) InitPID() int {
	return s.initPID
}

func (s *crunPTYSession) PID() int {
	s.pidMu.Lock()
	defer s.pidMu.Unlock()
	if s.execPID > 0 {
		return s.execPID
	}
	s.readPIDLocked()
	return s.execPID
}

func (s *crunPTYSession) waitPID(maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for {
		if s.PID() > 0 || time.Now().After(deadline) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (s *crunPTYSession) readPIDLocked() {
	if s.pidFile == "" {
		return
	}
	// #nosec G304 -- private 0700 temp pidFile created in ExecPTY
	raw, err := os.ReadFile(s.pidFile)
	if err != nil {
		return
	}
	if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid > 0 {
		s.execPID = pid
	}
}

func (s *crunPTYSession) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return fmt.Errorf("%w: cols and rows must be positive", ErrInvalidConfig)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.master == nil {
		return os.ErrClosed
	}
	return setWinsize(s.master, cols, rows)
}

func (s *crunPTYSession) Signal(sig syscall.Signal) error {
	if sig <= 0 {
		return fmt.Errorf("%w: invalid signal %d", ErrInvalidConfig, sig)
	}
	if s.initPID <= 1 {
		if st, err := s.driver.State(context.Background(), s.id); err == nil && st != nil && st.PID > 1 {
			s.initPID = st.PID
		}
	}
	execPID := s.PID()

	s.mu.RLock()
	if s.closed || s.master == nil {
		s.mu.RUnlock()
		return os.ErrClosed
	}
	fgPgid, pgErr := unix.IoctlGetInt(int(s.master.Fd()), unix.TIOCGPGRP)
	s.mu.RUnlock()

	if sig == syscall.SIGHUP {
		if pgErr == nil && fgPgid > 1 && fgPgid != s.initPID && fgPgid != execPID {
			_ = signalProcessVerified(fgPgid, s.initPID, true, sig)
		}
		if execPID > 1 {
			return signalProcessVerified(execPID, s.initPID, false, sig)
		}
		return os.ErrProcessDone
	}

	if pgErr == nil && fgPgid > 1 && fgPgid != s.initPID {
		return signalProcessVerified(fgPgid, s.initPID, true, sig)
	}
	if execPID > 1 {
		return signalProcessVerified(execPID, s.initPID, false, sig)
	}
	return os.ErrProcessDone
}

func (s *crunPTYSession) Wait() (ExecResult, error) {
	s.waitOnce.Do(func() {
		wo := <-s.waitCh
		s.waitRes = wo.res
		s.waitErr = wo.err
	})
	return s.waitRes, s.waitErr
}

func (s *crunPTYSession) Close() error {
	s.closeOnce.Do(func() {
		execPID := s.PID()
		if s.initPID > 1 && execPID > 1 {
			killExecTree(execPID, s.initPID)
		}
		s.cancel()

		s.mu.Lock()
		s.closed = true
		var mErr error
		if s.master != nil {
			mErr = s.master.Close()
		}
		s.mu.Unlock()

		// Reap runtime process cleanly before removing the temp socket/pid dir.
		_, _ = s.waitWithTimeout(2 * time.Second)
		_ = os.RemoveAll(s.tmpDir)
		s.closeErr = mErr
	})
	return s.closeErr
}

func (s *crunPTYSession) waitWithTimeout(d time.Duration) (ExecResult, error) {
	done := make(chan struct{})
	var res ExecResult
	var err error
	go func() {
		res, err = s.Wait()
		close(done)
	}()
	select {
	case <-done:
		return res, err
	case <-time.After(d):
		return ExecResult{}, ErrTimeout
	}
}
