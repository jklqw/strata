package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// TerminalOptions parameterizes GET /v1/sandboxes/{id}/terminal WebSocket connections.
type TerminalOptions struct {
	SessionID     string
	Cmd           []string
	Cwd           string
	User          string
	Term          string
	Cols          uint16
	Rows          uint16
	SessionGraceS *int
}

// TerminalMessage represents a client-to-server WebSocket terminal frame.
type TerminalMessage struct {
	Type   string `json:"type"`
	Data   []byte `json:"data,omitempty"`
	Text   string `json:"text,omitempty"`
	Cols   uint16 `json:"cols,omitempty"`
	Rows   uint16 `json:"rows,omitempty"`
	Signal string `json:"signal,omitempty"`
	ID     string `json:"id,omitempty"`
}

// TerminalEvent represents a server-to-client WebSocket terminal frame.
type TerminalEvent struct {
	Type       string    `json:"type"`
	SessionID  string    `json:"session_id,omitempty"`
	Cols       uint16    `json:"cols,omitempty"`
	Rows       uint16    `json:"rows,omitempty"`
	Reattached bool      `json:"reattached,omitempty"`
	Data       []byte    `json:"data,omitempty"`
	Replay     bool      `json:"replay,omitempty"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	ID         string    `json:"id,omitempty"`
	Code       string    `json:"code,omitempty"`
	Message    string    `json:"message,omitempty"`
	TS         time.Time `json:"ts"`
}

// TerminalSession wraps an active WebSocket interactive terminal connection to stratad.
type TerminalSession struct {
	conn       *websocket.Conn
	sessionID  string
	cols       uint16
	rows       uint16
	reattached bool
}

// DialTerminal opens or reattaches to a sandbox interactive PTY terminal over WebSocket.
func (c *Client) DialTerminal(ctx context.Context, id string, opts TerminalOptions) (*TerminalSession, error) {
	q := url.Values{}
	if strings.TrimSpace(opts.SessionID) != "" {
		q.Set("session_id", strings.TrimSpace(opts.SessionID))
	}
	for _, arg := range opts.Cmd {
		q.Add("cmd", arg)
	}
	if strings.TrimSpace(opts.Cwd) != "" {
		q.Set("cwd", strings.TrimSpace(opts.Cwd))
	}
	if strings.TrimSpace(opts.User) != "" {
		q.Set("user", strings.TrimSpace(opts.User))
	}
	if strings.TrimSpace(opts.Term) != "" {
		q.Set("term", strings.TrimSpace(opts.Term))
	}
	if opts.Cols > 0 {
		q.Set("cols", strconv.FormatUint(uint64(opts.Cols), 10))
	}
	if opts.Rows > 0 {
		q.Set("rows", strconv.FormatUint(uint64(opts.Rows), 10))
	}
	if opts.SessionGraceS != nil {
		q.Set("session_grace_s", strconv.Itoa(*opts.SessionGraceS))
	}

	wsBase := c.baseURL
	if rest, ok := strings.CutPrefix(wsBase, "https://"); ok {
		wsBase = "wss://" + rest
	} else if rest, ok := strings.CutPrefix(wsBase, "http://"); ok {
		wsBase = "ws://" + rest
	}
	targetURL := wsBase + "/v1/sandboxes/" + url.PathEscape(id) + "/terminal"
	if enc := q.Encode(); enc != "" {
		targetURL += "?" + enc
	}

	hdr := http.Header{}
	if c.bearerToken != "" {
		hdr.Set("Authorization", "Bearer "+c.bearerToken)
	}

	conn, resp, err := websocket.Dial(ctx, targetURL, &websocket.DialOptions{
		HTTPClient: c.sseClient,
		HTTPHeader: hdr,
	})
	if err != nil {
		if resp != nil && resp.Body != nil {
			defer func() { _ = resp.Body.Close() }()
			if apiErr := parseAPIError(resp); apiErr != nil {
				return nil, apiErr
			}
		}
		return nil, err
	}

	sess := &TerminalSession{conn: conn}
	ev, rErr := sess.ReadEvent(ctx)
	if rErr != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		return nil, rErr
	}
	if ev.Type != "ready" {
		_ = conn.Close(websocket.StatusProtocolError, "expected ready event")
		return nil, errors.New("expected initial ready frame from terminal endpoint")
	}
	sess.sessionID = ev.SessionID
	sess.cols = ev.Cols
	sess.rows = ev.Rows
	sess.reattached = ev.Reattached
	return sess, nil
}

// SessionID returns the daemon session identifier usable for reconnect within session_grace_s.
func (t *TerminalSession) SessionID() string { return t.sessionID }

// Cols returns the negotiated initial terminal width.
func (t *TerminalSession) Cols() uint16 { return t.cols }

// Rows returns the negotiated initial terminal height.
func (t *TerminalSession) Rows() uint16 { return t.rows }

// Reattached reports whether this connection resumed an existing detached PTY session.
func (t *TerminalSession) Reattached() bool { return t.reattached }

// ReadEvent reads the next structured server frame from the WebSocket terminal.
func (t *TerminalSession) ReadEvent(ctx context.Context) (TerminalEvent, error) {
	_, raw, err := t.conn.Read(ctx)
	if err != nil {
		return TerminalEvent{}, err
	}
	var ev TerminalEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return TerminalEvent{}, err
	}
	return ev, nil
}

// SendData writes raw stdin bytes to the remote PTY.
func (t *TerminalSession) SendData(ctx context.Context, p []byte) error {
	return t.writeJSON(ctx, TerminalMessage{Type: "data", Data: p})
}

// Resize updates the remote PTY window size (rows x cols).
func (t *TerminalSession) Resize(ctx context.Context, cols, rows uint16) error {
	return t.writeJSON(ctx, TerminalMessage{Type: "resize", Cols: cols, Rows: rows})
}

// SendSignal delivers an allow-listed POSIX signal to the remote PTY process/foreground group.
func (t *TerminalSession) SendSignal(ctx context.Context, sig string) error {
	return t.writeJSON(ctx, TerminalMessage{Type: "signal", Signal: sig})
}

// Ping sends an application-level terminal ping frame.
func (t *TerminalSession) Ping(ctx context.Context, id string) error {
	return t.writeJSON(ctx, TerminalMessage{Type: "ping", ID: id})
}

func (t *TerminalSession) writeJSON(ctx context.Context, msg TerminalMessage) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return t.conn.Write(ctx, websocket.MessageText, raw)
}

// Close closes the client WebSocket connection cleanly (leaving the PTY alive during session_grace_s).
func (t *TerminalSession) Close() error {
	if t == nil || t.conn == nil {
		return nil
	}
	return t.conn.Close(websocket.StatusNormalClosure, "client disconnect")
}
