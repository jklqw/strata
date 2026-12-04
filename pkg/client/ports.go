package client

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// ListeningPort describes a listening TCP/TCP6 socket discovered inside a running sandbox.
type ListeningPort struct {
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	State    string `json:"state"`
	Inode    uint64 `json:"inode,omitempty"`
	UID      uint32 `json:"uid,omitempty"`
}

// PortsResponse wraps GET /v1/sandboxes/{id}/ports.
type PortsResponse struct {
	SandboxID string          `json:"sandbox_id"`
	Ports     []ListeningPort `json:"ports"`
}

// PortTunnelOptions parameterizes GET /v1/sandboxes/{id}/ports/{port}/tunnel.
type PortTunnelOptions struct {
	IdleTimeout time.Duration
}

// ListSandboxPorts queries listening TCP/TCP6 ports inside a running sandbox.
func (c *Client) ListSandboxPorts(ctx context.Context, id string) (*PortsResponse, error) {
	var out PortsResponse
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(id)+"/ports", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DialPortTunnel opens a binary TCP-over-WebSocket tunnel to a listening port inside the sandbox,
// returning a net.Conn (with CloseWrite support via *websocket.Conn / NetConn).
func (c *Client) DialPortTunnel(ctx context.Context, id string, port int, opts PortTunnelOptions) (net.Conn, *websocket.Conn, error) {
	wsBase := c.baseURL
	if rest, ok := strings.CutPrefix(wsBase, "https://"); ok {
		wsBase = "wss://" + rest
	} else if rest, ok := strings.CutPrefix(wsBase, "http://"); ok {
		wsBase = "ws://" + rest
	}

	targetURL := wsBase + "/v1/sandboxes/" + url.PathEscape(id) + "/ports/" + strconv.Itoa(port) + "/tunnel"
	if opts.IdleTimeout > 0 {
		q := url.Values{}
		q.Set("idle_timeout", opts.IdleTimeout.String())
		targetURL += "?" + q.Encode()
	}

	hdr := http.Header{}
	if c.bearerToken != "" {
		hdr.Set("Authorization", "Bearer "+c.bearerToken)
	}

	wsConn, resp, err := websocket.Dial(ctx, targetURL, &websocket.DialOptions{
		HTTPClient: c.sseClient,
		HTTPHeader: hdr,
	})
	if err != nil {
		if resp != nil && resp.Body != nil {
			defer func() { _ = resp.Body.Close() }()
			if apiErr := parseAPIError(resp); apiErr != nil {
				return nil, nil, apiErr
			}
		}
		return nil, nil, err
	}
	return websocket.NetConn(ctx, wsConn, websocket.MessageBinary), wsConn, nil
}
