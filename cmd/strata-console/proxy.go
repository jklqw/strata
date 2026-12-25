package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/jklqw/strata/pkg/client"
)

const (
	maxProxyUploadBytes = 64 << 20 // 64 MiB upload cap
	proxyPrefix         = "/console/api/proxy"
)

var allowedProxyMethods = map[string]bool{
	http.MethodGet:    true,
	http.MethodHead:   true,
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: true,
}

var forwardedReqHeaders = []string{
	"Accept",
	"Content-Type",
	"If-Match",
	"If-None-Match",
	"Last-Event-ID",
	"Range",
	"X-Strata-Owner",
	"X-Strata-Mkdir",
	"X-Request-Id",
}

var forwardedRespHeaders = []string{
	"Content-Type",
	"Content-Disposition",
	"ETag",
	"Cache-Control",
	"X-Request-Id",
	"X-Accel-Buffering",
	"X-Strata-Entry-Type",
	"X-Strata-Non-Utf8",
	"X-Strata-Read-Only",
	"X-Strata-Truncated",
}

func sanitizeProxyTargetPath(rawSubpath string) bool {
	if rawSubpath == "" || !strings.HasPrefix(rawSubpath, "/") {
		return false
	}
	// Reject control characters, backslashes, or traversal segments.
	if strings.ContainsAny(rawSubpath, "\x00\r\n\\") {
		return false
	}
	for _, seg := range strings.Split(rawSubpath, "/") {
		if seg == ".." || seg == "." {
			return false
		}
	}
	// Allow only /v1/*, /healthz, /readyz.
	cleaned := path.Clean(rawSubpath)
	return strings.HasPrefix(rawSubpath, "/v1/") || cleaned == "/v1" || cleaned == "/healthz" || cleaned == "/readyz"
}

func (s *consoleServer) handleProxy(w http.ResponseWriter, r *http.Request) {
	if !allowedProxyMethods[r.Method] {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	subpath := strings.TrimPrefix(r.URL.EscapedPath(), proxyPrefix)
	if subpath == "" {
		subpath = strings.TrimPrefix(r.URL.Path, proxyPrefix)
	}
	// Unescape once to check for traversal attempts inside encoded segments.
	decodedCheck, err := url.PathUnescape(subpath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid URL encoding")
		return
	}
	if !sanitizeProxyTargetPath(decodedCheck) {
		writeJSONError(w, http.StatusBadRequest, "disallowed proxy target path")
		return
	}
	if !strings.HasPrefix(subpath, "/v1/") && subpath != "/healthz" && subpath != "/readyz" {
		writeJSONError(w, http.StatusBadRequest, "disallowed proxy target path")
		return
	}

	target := subpath
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	var body io.Reader
	if r.Body != nil {
		if isMutatingMethod(r.Method) {
			r.Body = http.MaxBytesReader(w, r.Body, maxProxyUploadBytes)
		}
		body = r.Body
	}

	outHdr := make(http.Header)
	for _, k := range forwardedReqHeaders {
		for _, v := range r.Header.Values(k) {
			outHdr.Add(k, v)
		}
	}

	start := time.Now()
	resp, err := s.client.DoStream(r.Context(), r.Method, target, outHdr, body)
	if err != nil {
		s.logMutation(r, target, http.StatusBadGateway, start, err)
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds 64 MiB limit")
			return
		}
		writeJSONError(w, http.StatusBadGateway, "daemon request failed: "+err.Error())
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if isMutatingMethod(r.Method) {
		s.logMutation(r, target, resp.StatusCode, start, nil)
	}

	for _, k := range forwardedRespHeaders {
		for _, v := range resp.Header.Values(k) {
			w.Header().Add(k, v)
		}
	}
	if ct := w.Header().Get("Content-Type"); strings.HasPrefix(ct, "text/html") {
		// Never let proxied daemon responses render as HTML in the console origin.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	if cl := resp.Header.Get("Content-Length"); cl != "" && !strings.Contains(resp.Header.Get("Content-Type"), "event-stream") {
		w.Header().Set("Content-Length", cl)
	}
	w.WriteHeader(resp.StatusCode)

	flusher, canFlush := w.(http.Flusher)
	isStreaming := strings.Contains(resp.Header.Get("Content-Type"), "event-stream") ||
		strings.Contains(resp.Header.Get("Content-Type"), "ndjson") ||
		strings.Contains(r.URL.Path, "/exec") ||
		r.URL.Query().Get("follow") == "true" ||
		r.URL.Query().Get("follow") == "1"

	if isStreaming && canFlush {
		buf := make([]byte, 32*1024)
		for {
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				if _, wErr := w.Write(buf[:n]); wErr != nil {
					return
				}
				flusher.Flush()
			}
			if rErr != nil {
				return
			}
		}
	}
	_, _ = io.Copy(w, resp.Body)
}

func (s *consoleServer) logMutation(r *http.Request, target string, status int, start time.Time, err error) {
	attrs := []any{
		slog.String("method", r.Method),
		slog.String("path", strings.SplitN(target, "?", 2)[0]),
		slog.Int("status", status),
		slog.String("remote", remoteClientIP(r)),
		slog.Duration("dur", time.Since(start)),
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	s.logger.Info("console proxy mutation", attrs...)
}

func (s *consoleServer) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	// Strict Origin check required for WebSocket upgrades (prevents CSWSH).
	if !isAllowedOriginHeader(r.Header.Get("Origin"), s.port, true) {
		writeJSONError(w, http.StatusForbidden, "invalid or missing Origin header")
		return
	}

	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if sandboxID == "" || strings.ContainsAny(sandboxID, "/\\\x00") {
		writeJSONError(w, http.StatusBadRequest, "invalid sandbox id")
		return
	}

	q := r.URL.Query()
	var cols, rows uint16 = 80, 24
	if v, err := strconv.ParseUint(q.Get("cols"), 10, 16); err == nil && v > 0 {
		cols = uint16(v)
	}
	if v, err := strconv.ParseUint(q.Get("rows"), 10, 16); err == nil && v > 0 {
		rows = uint16(v)
	}
	termOpts := client.TerminalOptions{
		SessionID: q.Get("session_id"),
		User:      q.Get("user"),
		Cwd:       q.Get("cwd"),
		Term:      q.Get("term"),
		Cols:      cols,
		Rows:      rows,
	}
	if termOpts.Term == "" {
		termOpts.Term = "xterm-256color"
	}

	browserConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Origin already validated strictly above against exact loopback host:port.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	defer func() { _ = browserConn.CloseNow() }()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	sess, err := s.client.DialTerminal(ctx, sandboxID, termOpts)
	if err != nil {
		errFrame, _ := json.Marshal(map[string]any{
			"type":    "error",
			"code":    "terminal_dial_failed",
			"message": err.Error(),
		})
		_ = browserConn.Write(ctx, websocket.MessageText, errFrame)
		_ = browserConn.Close(websocket.StatusInternalError, "terminal dial failed")
		return
	}
	defer func() { _ = sess.Close() }()

	s.logger.Info("console terminal opened",
		slog.String("sandbox_id", sandboxID),
		slog.String("session_id", sess.SessionID()),
		slog.Bool("reattached", sess.Reattached()),
	)

	// Send initial ready frame so xterm.js learns session_id for reconnects.
	readyFrame, _ := json.Marshal(map[string]any{
		"type":       "ready",
		"session_id": sess.SessionID(),
		"cols":       sess.Cols(),
		"rows":       sess.Rows(),
		"reattached": sess.Reattached(),
	})
	if err := browserConn.Write(ctx, websocket.MessageText, readyFrame); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Daemon -> Browser
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			ev, rErr := sess.ReadEvent(ctx)
			if rErr != nil {
				return
			}
			raw, mErr := json.Marshal(ev)
			if mErr != nil {
				return
			}
			if wErr := browserConn.Write(ctx, websocket.MessageText, raw); wErr != nil {
				return
			}
			if ev.Type == "exit" {
				_ = browserConn.Close(websocket.StatusNormalClosure, "process exited")
				return
			}
		}
	}()

	// Browser -> Daemon
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			_, raw, rErr := browserConn.Read(ctx)
			if rErr != nil {
				return
			}
			var msg client.TerminalMessage
			if jErr := json.Unmarshal(raw, &msg); jErr != nil {
				continue
			}
			switch msg.Type {
			case "data":
				if len(msg.Data) > 0 {
					if wErr := sess.SendData(ctx, msg.Data); wErr != nil {
						return
					}
				} else if msg.Text != "" {
					if wErr := sess.SendData(ctx, []byte(msg.Text)); wErr != nil {
						return
					}
				}
			case "resize":
				if msg.Cols > 0 && msg.Rows > 0 {
					_ = sess.Resize(ctx, msg.Cols, msg.Rows)
				}
			case "signal":
				if msg.Signal != "" {
					_ = sess.SendSignal(ctx, msg.Signal)
				}
			case "ping":
				_ = sess.Ping(ctx, msg.ID)
			}
		}
	}()

	wg.Wait()
}
