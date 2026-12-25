package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultUnixSocket is the default stratad Unix domain socket path.
const DefaultUnixSocket = "/run/strata/strata.sock"

// Options configures a Strata HTTP API Client.
type Options struct {
	Host            string
	TLSCAFile       string
	TLSCertFile     string
	TLSKeyFile      string
	BearerToken     string
	BearerTokenFile string
	Timeout         time.Duration
}

// Client talks to stratad over a Unix domain socket or TLS/mTLS TCP endpoint.
type Client struct {
	baseURL     string
	bearerToken string
	httpClient  *http.Client
	sseClient   *http.Client
}

// APIError represents a structured JSON error envelope returned by stratad.
type APIError struct {
	StatusCode int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	Details    any    `json:"details,omitempty"`
	RequestID  string `json:"request_id"`
}

func (e *APIError) Error() string {
	if e.RequestID != "" {
		return fmt.Sprintf("strata api %d (%s): %s [request_id=%s]", e.StatusCode, e.Code, e.Message, e.RequestID)
	}
	return fmt.Sprintf("strata api %d (%s): %s", e.StatusCode, e.Code, e.Message)
}

// HealthStatus is returned by /healthz and /readyz.
type HealthStatus struct {
	Status string `json:"status"`
}

// HostCheck records one host readiness check returned by GET /v1/host.
type HostCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

// HostInfo describes host metadata, runtime driver, and capacity from GET /v1/host.
type HostInfo struct {
	Hostname      string            `json:"hostname"`
	Kernel        string            `json:"kernel"`
	Arch          string            `json:"arch"`
	Driver        string            `json:"driver"`
	QuotaMode     string            `json:"quota_mode"`
	DataDir       string            `json:"data_dir"`
	CPUCores      int               `json:"cpu_cores"`
	MemoryTotalMB int64             `json:"memory_total_mb"`
	DiskTotalMB   int64             `json:"disk_total_mb"`
	DiskFreeMB    int64             `json:"disk_free_mb"`
	ChecksPassed  bool              `json:"checks_passed"`
	Checks        []HostCheck       `json:"checks,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
}

// Event matches the SSE payload emitted by GET /v1/events.
type Event struct {
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	OwnerID   string          `json:"owner_id,omitempty"`
	SandboxID string          `json:"sandbox_id,omitempty"`
	JobID     string          `json:"job_id,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// Job matches GET /v1/jobs/{id} and POST /v1/jobs/{id}:cancel payloads.
type Job struct {
	ID              string          `json:"id"`
	Kind            string          `json:"kind"`
	OwnerID         string          `json:"owner_id,omitempty"`
	SandboxID       string          `json:"sandbox_id,omitempty"`
	Status          string          `json:"status"`
	ProgressPct     int             `json:"progress_pct"`
	ProgressMsg     string          `json:"progress_msg,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	Result          json.RawMessage `json:"result,omitempty"`
	ErrorMsg        string          `json:"error,omitempty"`
	CancelRequested bool            `json:"cancel_requested"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
}

// EventStreamOptions parameterizes GET /v1/events.
type EventStreamOptions struct {
	AfterSeq   int64
	HasAfter   bool
	OwnerID    string
	SandboxID  string
	TypePrefix string
}

// New constructs a Client configured for Unix socket or TCP/TLS communication.
func New(opts Options) (*Client, error) {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		host = "unix://" + DefaultUnixSocket
	}

	token := strings.TrimSpace(opts.BearerToken)
	if token == "" && strings.TrimSpace(opts.BearerTokenFile) != "" {
		raw, err := os.ReadFile(filepath.Clean(opts.BearerTokenFile))
		if err != nil {
			return nil, fmt.Errorf("read bearer token file: %w", err)
		}
		token = strings.TrimSpace(string(raw))
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	var baseURL string
	var tr *http.Transport

	if sockPath, isUnix := parseUnixHost(host); isUnix {
		baseURL = "http://unix"
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		tr = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		}
	} else {
		parsed, err := url.Parse(host)
		if err != nil {
			return nil, fmt.Errorf("parse host %q: %w", host, err)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, fmt.Errorf("unsupported host scheme %q (expected unix://, https://, or http://)", parsed.Scheme)
		}
		baseURL = strings.TrimRight(parsed.String(), "/")
		tlsCfg, err := buildClientTLS(opts)
		if err != nil {
			return nil, err
		}
		tr = &http.Transport{
			TLSClientConfig: tlsCfg,
		}
	}

	return &Client{
		baseURL:     baseURL,
		bearerToken: token,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   timeout,
		},
		sseClient: &http.Client{
			Transport: tr,
		},
	}, nil
}

func parseUnixHost(host string) (string, bool) {
	if p, ok := strings.CutPrefix(host, "unix://"); ok {
		return p, true
	}
	if strings.HasPrefix(host, "/") {
		return host, true
	}
	return "", false
}

func buildClientTLS(opts Options) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if strings.TrimSpace(opts.TLSCAFile) != "" {
		caPEM, err := os.ReadFile(filepath.Clean(opts.TLSCAFile))
		if err != nil {
			return nil, fmt.Errorf("read TLS CA %q: %w", opts.TLSCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse TLS CA %q: no certificates found", opts.TLSCAFile)
		}
		tlsCfg.RootCAs = pool
	}
	if strings.TrimSpace(opts.TLSCertFile) != "" || strings.TrimSpace(opts.TLSKeyFile) != "" {
		if opts.TLSCertFile == "" || opts.TLSKeyFile == "" {
			return nil, errors.New("both TLSCertFile and TLSKeyFile must be set for client mTLS")
		}
		cert, err := tls.LoadX509KeyPair(filepath.Clean(opts.TLSCertFile), filepath.Clean(opts.TLSKeyFile))
		if err != nil {
			return nil, fmt.Errorf("load client TLS keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}

// Healthz queries GET /healthz.
func (c *Client) Healthz(ctx context.Context) (*HealthStatus, error) {
	var out HealthStatus
	if err := c.DoJSON(ctx, http.MethodGet, "/healthz", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Readyz queries GET /readyz.
func (c *Client) Readyz(ctx context.Context) (*HealthStatus, error) {
	var out HealthStatus
	if err := c.DoJSON(ctx, http.MethodGet, "/readyz", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Host queries GET /v1/host.
func (c *Client) Host(ctx context.Context) (*HostInfo, error) {
	var out HostInfo
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/host", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DoStream sends a raw authenticated request to stratad without imposing the
// short unary JSON timeout, returning the live HTTP response for the caller to
// read and close. Used by streaming proxies (SSE, NDJSON exec, file transfer).
func (c *Client) DoStream(ctx context.Context, method, pathAndQuery string, hdr http.Header, body io.Reader) (*http.Response, error) {
	if !strings.HasPrefix(pathAndQuery, "/") {
		return nil, fmt.Errorf("invalid API path %q", pathAndQuery)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+pathAndQuery, body)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	for k, vals := range hdr {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	resp, err := c.sseClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s %s: %w", method, pathAndQuery, err)
	}
	return resp, nil
}

// GetJob queries GET /v1/jobs/{id}.
func (c *Client) GetJob(ctx context.Context, id string) (*Job, error) {
	var out Job
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CancelJob invokes POST /v1/jobs/{id}:cancel.
func (c *Client) CancelJob(ctx context.Context, id string) (*Job, error) {
	var out Job
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(id)+":cancel", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StreamEvents opens an SSE connection to GET /v1/events and invokes fn for each received event.
func (c *Client) StreamEvents(ctx context.Context, opts EventStreamOptions, fn func(Event) error) error {
	if fn == nil {
		return errors.New("event callback must not be nil")
	}
	q := url.Values{}
	if opts.OwnerID != "" {
		q.Set("owner", opts.OwnerID)
	}
	if opts.SandboxID != "" {
		q.Set("sandbox_id", opts.SandboxID)
	}
	if opts.TypePrefix != "" {
		q.Set("type", opts.TypePrefix)
	}
	target := c.baseURL + "/v1/events"
	if encoded := q.Encode(); encoded != "" {
		target += "?" + encoded
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if opts.HasAfter {
		req.Header.Set("Last-Event-ID", strconv.FormatInt(opts.AfterSeq, 10))
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}

	resp, err := c.sseClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return parseAPIError(resp)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var dataLines []string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if len(dataLines) > 0 {
				var ev Event
				raw := strings.Join(dataLines, "\n")
				dataLines = dataLines[:0]
				if err := json.Unmarshal([]byte(raw), &ev); err != nil {
					return fmt.Errorf("decode SSE event JSON: %w", err)
				}
				if err := fn(ev); err != nil {
					return err
				}
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if payload, ok := strings.CutPrefix(line, "data:"); ok {
			dataLines = append(dataLines, strings.TrimSpace(payload))
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("read SSE stream: %w", err)
	}
	return nil
}

// DoJSON performs a JSON HTTP request against path and decodes the response into out if non-nil.
func (c *Client) DoJSON(ctx context.Context, method, path string, in, out any) error {
	return c.DoJSONWithHeaders(ctx, method, path, in, out, nil)
}

// DoJSONWithHeaders performs a JSON HTTP request with additional request headers and decodes out if non-nil.
func (c *Client) DoJSONWithHeaders(ctx context.Context, method, path string, in, out any, headers map[string]string) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("marshal request JSON: %w", err)
		}
		body = strings.NewReader(string(raw))
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode response JSON: %w", err)
	}
	return nil
}

func parseAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var apiErr APIError
	if len(raw) > 0 && json.Unmarshal(raw, &apiErr) == nil && apiErr.Code != "" {
		apiErr.StatusCode = resp.StatusCode
		return &apiErr
	}
	return &APIError{
		StatusCode: resp.StatusCode,
		Code:       http.StatusText(resp.StatusCode),
		Message:    strings.TrimSpace(string(raw)),
	}
}
