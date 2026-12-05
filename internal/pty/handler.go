package pty

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
)

// RegisterRoutes mounts the WebSocket interactive terminal endpoint (§9.7, §14).
func RegisterRoutes(mux *http.ServeMux, svc *Service) {
	if mux == nil {
		return
	}
	mux.Handle("GET /v1/sandboxes/{id}/terminal", NewHandler(svc))
}

// NewHandler builds an http.Handler serving GET /v1/sandboxes/{id}/terminal WebSocket upgrades.
func NewHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "terminal_unavailable", "terminal service is not configured", nil)
			return
		}
		sandboxID := r.PathValue("id")
		params, err := svc.ParseConnectParams(r.Context(), sandboxID, r.URL.Query())
		if err != nil {
			writeConnectError(w, r, err)
			return
		}

		sess, reattached, err := svc.AcquireSession(r.Context(), params)
		if err != nil {
			writeConnectError(w, r, err)
			return
		}

		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify: true,
		})
		if err != nil {
			if !reattached {
				sess.Close()
			}
			return
		}
		conn.SetReadLimit(MaxWSMessageBytes)

		serveSessionWS(r.Context(), conn, sess, reattached)
	})
}

func serveSessionWS(ctx context.Context, conn *websocket.Conn, sess *Session, reattached bool) {
	outCh := make(chan ServerMessage, 64)
	att, replay, cols, rows, err := sess.attach(outCh)
	if err != nil {
		_ = conn.Close(websocket.StatusGoingAway, "terminal session unavailable")
		return
	}
	defer sess.detach(att.id)

	pumpCtx, pumpCancel := context.WithCancel(ctx)
	defer pumpCancel()

	go func() {
		select {
		case <-att.kickCh:
			pumpCancel()
		case <-pumpCtx.Done():
		}
	}()

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		keepalive := time.NewTicker(15 * time.Second)
		defer keepalive.Stop()

		writeJSON := func(msg ServerMessage) bool {
			raw, mErr := json.Marshal(msg)
			if mErr != nil {
				return false
			}
			wCtx, wCancel := context.WithTimeout(context.Background(), 5*time.Second)
			wErr := conn.Write(wCtx, websocket.MessageText, raw)
			wCancel()
			return wErr == nil
		}

		drainAndExit := func() {
			for {
				select {
				case msg := <-outCh:
					if !writeJSON(msg) {
						return
					}
					if msg.Type == "exit" {
						_ = conn.Close(websocket.StatusNormalClosure, "process exited")
						return
					}
				default:
					return
				}
			}
		}

		if !writeJSON(ServerMessage{
			Type:       "ready",
			SessionID:  sess.ID(),
			Cols:       cols,
			Rows:       rows,
			Reattached: reattached,
			TS:         time.Now().UTC(),
		}) {
			pumpCancel()
			return
		}
		if reattached && len(replay) > 0 {
			if !writeJSON(ServerMessage{
				Type:   "data",
				Data:   replay,
				Replay: true,
				TS:     time.Now().UTC(),
			}) {
				pumpCancel()
				return
			}
		}

		for {
			select {
			case msg := <-outCh:
				if !writeJSON(msg) {
					pumpCancel()
					return
				}
				if msg.Type == "exit" {
					_ = conn.Close(websocket.StatusNormalClosure, "process exited")
					pumpCancel()
					return
				}
			case <-keepalive.C:
				pCtx, pCancel := context.WithTimeout(pumpCtx, 5*time.Second)
				pErr := conn.Ping(pCtx)
				pCancel()
				if pErr != nil {
					pumpCancel()
					return
				}
			case <-pumpCtx.Done():
				drainAndExit()
				return
			}
		}
	}()

	sendErr := func(code, message string) {
		select {
		case outCh <- ServerMessage{
			Type:    "error",
			Code:    code,
			Message: message,
			TS:      time.Now().UTC(),
		}:
		case <-pumpCtx.Done():
		default:
		}
	}

	for {
		msgType, payload, rErr := conn.Read(pumpCtx)
		if rErr != nil {
			break
		}
		switch msgType {
		case websocket.MessageBinary:
			if wErr := sess.writeInput(pumpCtx, payload); wErr != nil {
				if errors.Is(wErr, context.DeadlineExceeded) {
					sendErr("input_rate_limited", "terminal input rate limit exceeded")
				} else {
					pumpCancel()
				}
			}
		case websocket.MessageText:
			var msg ClientMessage
			if uErr := json.Unmarshal(payload, &msg); uErr != nil {
				sendErr("invalid_message", "malformed JSON terminal frame")
				continue
			}
			switch strings.ToLower(strings.TrimSpace(msg.Type)) {
			case "data":
				input := msg.Data
				if len(input) == 0 && msg.Text != "" {
					input = []byte(msg.Text)
				}
				if wErr := sess.writeInput(pumpCtx, input); wErr != nil {
					if errors.Is(wErr, context.DeadlineExceeded) {
						sendErr("input_rate_limited", "terminal input rate limit exceeded")
					} else {
						pumpCancel()
					}
				}
			case "resize":
				if cErr := sess.checkControlRate(pumpCtx); cErr != nil {
					sendErr("input_rate_limited", "terminal control rate limit exceeded")
					continue
				}
				if rErr := sess.resize(msg.Cols, msg.Rows); rErr != nil {
					sendErr("invalid_resize", rErr.Error())
				}
			case "signal":
				if cErr := sess.checkControlRate(pumpCtx); cErr != nil {
					sendErr("input_rate_limited", "terminal control rate limit exceeded")
					continue
				}
				if sErr := sess.sendSignal(msg.Signal); sErr != nil {
					sendErr("invalid_signal", sErr.Error())
				}
			case "ping":
				if cErr := sess.checkControlRate(pumpCtx); cErr != nil {
					sendErr("input_rate_limited", "terminal control rate limit exceeded")
					continue
				}
				sess.svc.touchActivity(sess.sandboxID, false, sess)
				select {
				case outCh <- ServerMessage{
					Type: "pong",
					ID:   msg.ID,
					TS:   time.Now().UTC(),
				}:
				case <-pumpCtx.Done():
				}
			default:
				sendErr("invalid_message", "unsupported terminal message type")
			}
		}
	}

	pumpCancel()
	<-writeDone
	_ = conn.Close(websocket.StatusNormalClosure, "")
}

func writeConnectError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sandbox.ErrInvalidSpec), errors.Is(err, ErrInvalidRequest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	case errors.Is(err, sandbox.ErrNotFound), errors.Is(err, runtime.ErrNotFound), errors.Is(err, ErrSessionNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
	case errors.Is(err, sandbox.ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "sandbox_conflict", err.Error(), nil)
	case errors.Is(err, ErrTooManySessions):
		api.WriteError(w, r, http.StatusTooManyRequests, "too_many_sessions", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
	}
}
