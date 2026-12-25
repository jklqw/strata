package blobstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultHTTPTimeout              = 30 * time.Second
	defaultHTTPMaxRetries           = 3
	defaultHTTPRetryBaseDelay       = 50 * time.Millisecond
	defaultHTTPListLimit            = 1000
	maxBlobTokenFileBytes     int64 = 4096
	maxCheckResponseBytes     int64 = 1024 * 1024
	maxListResponseBytes      int64 = 4 * 1024 * 1024
	maxUsageResponseBytes     int64 = 64 * 1024
	maxErrorResponseBytes     int64 = 16 * 1024
)

// HTTPConfig configures the Appendix A.1 remote Hearth BlobStore client.
type HTTPConfig struct {
	// URL is the Hearth BlobStore base URL (must be https:// unless AllowInsecureHTTPForTest is set).
	URL string
	// TokenFile is an optional path to a bearer token file.
	TokenFile string
	// CA is an optional PEM CA file path for verifying the server certificate.
	CA string
	// CAPEM is an optional in-memory PEM CA bundle (primarily for tests).
	CAPEM []byte
	// ClientCert and ClientKey configure optional mTLS client authentication.
	ClientCert string
	ClientKey  string
	// Timeout bounds each HTTP attempt (for headers/non-streaming calls; default 30s).
	Timeout time.Duration
	// MaxRetries bounds retry attempts on ErrRetryable failures (default 3; <0 disables retries).
	MaxRetries int
	// RetryBaseDelay sets the initial backoff before exponential+jitter retries (default 50ms).
	RetryBaseDelay time.Duration
	// ListLimit sets the limit query parameter on GET /v1/blobs (default 1000).
	ListLimit int
	// AllowInsecureHTTPForTest permits plain http:// URLs in unit tests only.
	AllowInsecureHTTPForTest bool
}

// HTTPClient implements BlobStore over Hearth's Appendix A.1 HTTP contract.
type HTTPClient struct {
	baseURL        *url.URL
	client         *http.Client
	mu             sync.RWMutex
	token          []byte
	closed         bool
	maxRetries     int
	retryBaseDelay time.Duration
	listLimit      int
}

// NewHTTP validates cfg and returns a streaming HTTP BlobStore client.
func NewHTTP(cfg HTTPConfig) (*HTTPClient, error) {
	parsedURL, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid url: %w", ErrFatal, err)
	}
	if parsedURL.Host == "" {
		return nil, fmt.Errorf("%w: url must include host", ErrFatal)
	}
	switch parsedURL.Scheme {
	case "https":
	case "http":
		if !cfg.AllowInsecureHTTPForTest {
			return nil, fmt.Errorf("%w: https scheme is required", ErrFatal)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported url scheme %q", ErrFatal, parsedURL.Scheme)
	}

	if cfg.TokenFile == "" && (cfg.ClientCert == "" || cfg.ClientKey == "") {
		return nil, fmt.Errorf("%w: require bearer token_file or mTLS client_cert/client_key", ErrFatal)
	}
	if (cfg.ClientCert == "") != (cfg.ClientKey == "") {
		return nil, fmt.Errorf("%w: client_cert and client_key must both be set", ErrFatal)
	}

	var token []byte
	if cfg.TokenFile != "" {
		token, err = readTokenFile(cfg.TokenFile)
		if err != nil {
			return nil, err
		}
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if cfg.CA != "" || len(cfg.CAPEM) > 0 {
		pool := x509.NewCertPool()
		var pemData []byte
		if cfg.CA != "" {
			pemData, err = os.ReadFile(cfg.CA)
			if err != nil {
				clear(token)
				return nil, fmt.Errorf("%w: read ca file: %w", ErrFatal, err)
			}
		} else {
			pemData = cfg.CAPEM
		}
		if !pool.AppendCertsFromPEM(pemData) {
			clear(token)
			return nil, fmt.Errorf("%w: no valid certificates in CA bundle", ErrFatal)
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCert != "" {
		cert, loadErr := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if loadErr != nil {
			clear(token)
			return nil, fmt.Errorf("%w: load mTLS client keypair: %w", ErrFatal, loadErr)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	} else if cfg.MaxRetries == 0 {
		maxRetries = defaultHTTPMaxRetries
	}
	retryBase := cfg.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = defaultHTTPRetryBaseDelay
	}
	listLimit := cfg.ListLimit
	if listLimit <= 0 {
		listLimit = defaultHTTPListLimit
	}

	cleanBase := *parsedURL
	cleanBase.Path = strings.TrimRight(parsedURL.Path, "/")
	cleanBase.RawQuery = ""
	cleanBase.Fragment = ""

	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &HTTPClient{
		baseURL:        &cleanBase,
		client:         client,
		token:          token,
		maxRetries:     maxRetries,
		retryBaseDelay: retryBase,
		listLimit:      listLimit,
	}, nil
}

// Close wipes the bearer token buffer and closes idle HTTP connections.
func (c *HTTPClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.token)
	c.token = nil
	c.closed = true
	c.client.CloseIdleConnections()
	return nil
}

// Check queries missing blob IDs in batches of <= 1000 via POST /v1/blobs:check.
func (c *HTTPClient) Check(ctx context.Context, owner string, ids []string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateOwner(owner); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if err := ValidateBlobID(id); err != nil {
			return nil, err
		}
	}
	if len(ids) == 0 {
		return []string{}, nil
	}

	missing := make([]string, 0)
	for start := 0; start < len(ids); start += MaxCheckBatch {
		end := min(start+MaxCheckBatch, len(ids))
		batch := ids[start:end]
		batchMissing, err := c.checkBatch(ctx, owner, batch)
		if err != nil {
			return nil, err
		}
		missing = append(missing, batchMissing...)
	}
	return missing, nil
}

func (c *HTTPClient) checkBatch(ctx context.Context, owner string, ids []string) ([]string, error) {
	payload, err := json.Marshal(struct {
		IDs []string `json:"ids"`
	}{IDs: ids})
	if err != nil {
		return nil, fmt.Errorf("%w: marshal check payload: %w", ErrFatal, err)
	}
	endpoint := c.endpoint("/v1/blobs:check")

	var out []string
	err = c.withRetry(ctx, func() error {
		req, reqErr := c.newRequest(ctx, http.MethodPost, endpoint, owner, bytes.NewReader(payload))
		if reqErr != nil {
			return reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, doErr := c.client.Do(req)
		if doErr != nil {
			return c.classifyTransportError(ctx, doErr)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			return readAndClassifyHTTPError(resp)
		}

		raw, readErr := readLimited(resp.Body, maxCheckResponseBytes)
		if readErr != nil {
			return readErr
		}
		var body struct {
			Missing []string `json:"missing"`
		}
		if jsonErr := json.Unmarshal(raw, &body); jsonErr != nil {
			return fmt.Errorf("%w: malformed check JSON: %w", ErrFatal, jsonErr)
		}
		for _, id := range body.Missing {
			if idErr := ValidateBlobID(id); idErr != nil {
				return idErr
			}
		}
		out = body.Missing
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Head checks existence of a single blob via HEAD /v1/blobs/{id}.
func (c *HTTPClient) Head(ctx context.Context, owner, id string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := ValidateOwner(owner); err != nil {
		return false, err
	}
	if err := ValidateBlobID(id); err != nil {
		return false, err
	}
	endpoint := c.endpoint("/v1/blobs/" + id)

	var exists bool
	err := c.withRetry(ctx, func() error {
		req, reqErr := c.newRequest(ctx, http.MethodHead, endpoint, owner, nil)
		if reqErr != nil {
			return reqErr
		}
		resp, doErr := c.client.Do(req)
		if doErr != nil {
			return c.classifyTransportError(ctx, doErr)
		}
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			exists = true
			return nil
		case http.StatusNotFound:
			exists = false
			return nil
		default:
			return readAndClassifyHTTPError(resp)
		}
	})
	return exists, err
}

// Put streams r to PUT /v1/blobs/{id} without buffering the full blob.
func (c *HTTPClient) Put(ctx context.Context, owner, id string, r io.Reader, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateOwner(owner); err != nil {
		return err
	}
	if err := ValidateBlobID(id); err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("%w: %w: reader must not be nil", ErrFatal, ErrInvalidInput)
	}
	if size < 0 {
		return fmt.Errorf("%w: %w: size must be >= 0", ErrFatal, ErrInvalidInput)
	}
	if size > MaxBlobSizeBytes {
		return fmt.Errorf("%w: %w: size %d exceeds %d", ErrFatal, ErrTooLarge, size, MaxBlobSizeBytes)
	}

	seeker, isSeekable := r.(io.Seeker)
	var startOffset int64
	if isSeekable {
		off, seekErr := seeker.Seek(0, io.SeekCurrent)
		if seekErr != nil {
			isSeekable = false
		} else {
			startOffset = off
		}
	}

	endpoint := c.endpoint("/v1/blobs/" + id)
	attempt := 0
	runOnce := func() error {
		if attempt > 0 && isSeekable {
			if _, seekErr := seeker.Seek(startOffset, io.SeekStart); seekErr != nil {
				return fmt.Errorf("%w: rewind stream for retry: %w", ErrFatal, seekErr)
			}
		}
		attempt++

		var bodyReader io.Reader
		var tracker *countingLimitReader
		if size == 0 {
			bodyReader = http.NoBody
		} else {
			tracker = &countingLimitReader{r: r, max: size}
			bodyReader = tracker
		}

		req, reqErr := c.newRequest(ctx, http.MethodPut, endpoint, owner, bodyReader)
		if reqErr != nil {
			return reqErr
		}
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/octet-stream")

		resp, doErr := c.client.Do(req)
		if doErr != nil {
			if tracker != nil && tracker.exceeded.Load() {
				if size == MaxBlobSizeBytes {
					return fmt.Errorf("%w: %w: stream exceeded %d", ErrFatal, ErrTooLarge, MaxBlobSizeBytes)
				}
				return fmt.Errorf("%w: %w: stream exceeded declared size %d", ErrFatal, ErrInvalidInput, size)
			}
			if tracker != nil && tracker.shortEOF.Load() {
				return fmt.Errorf("%w: %w: short stream (%d < %d)", ErrFatal, ErrInvalidInput, tracker.readBytes.Load(), size)
			}
			classified := c.classifyTransportError(ctx, doErr)
			if !isSeekable && size > 0 {
				return fmt.Errorf("%w: non-seekable upload failed: %w", ErrFatal, doErr)
			}
			return classified
		}
		defer func() { _ = resp.Body.Close() }()

		if tracker != nil && tracker.exceeded.Load() {
			return fmt.Errorf("%w: %w: stream exceeded declared size %d", ErrFatal, ErrInvalidInput, size)
		}
		if tracker != nil && tracker.readBytes.Load() < size && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return fmt.Errorf("%w: %w: short stream (%d < %d)", ErrFatal, ErrInvalidInput, tracker.readBytes.Load(), size)
		}

		switch resp.StatusCode {
		case http.StatusOK, http.StatusCreated, http.StatusNoContent:
			return nil
		default:
			err := readAndClassifyHTTPError(resp)
			if IsRetryable(err) && !isSeekable && size > 0 {
				// Non-seekable streams cannot be rewound safely after passing to net/http.
				return fmt.Errorf("%w: non-seekable upload failed: %w", ErrFatal, err)
			}
			return err
		}
	}

	if size > 0 && !isSeekable {
		return runOnce()
	}
	return c.withRetry(ctx, runOnce)
}

// Get streams GET /v1/blobs/{id} with response size capped at MaxBlobSizeBytes.
func (c *HTTPClient) Get(ctx context.Context, owner, id string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateOwner(owner); err != nil {
		return nil, err
	}
	if err := ValidateBlobID(id); err != nil {
		return nil, err
	}
	endpoint := c.endpoint("/v1/blobs/" + id)

	var body io.ReadCloser
	err := c.withRetry(ctx, func() error {
		req, reqErr := c.newRequest(ctx, http.MethodGet, endpoint, owner, nil)
		if reqErr != nil {
			return reqErr
		}
		resp, doErr := c.client.Do(req)
		if doErr != nil {
			return c.classifyTransportError(ctx, doErr)
		}

		if resp.StatusCode != http.StatusOK {
			defer func() { _ = resp.Body.Close() }()
			return readAndClassifyHTTPError(resp)
		}
		if resp.ContentLength > MaxBlobSizeBytes {
			_ = resp.Body.Close()
			return fmt.Errorf("%w: content-length %d exceeds %d", ErrTooLarge, resp.ContentLength, MaxBlobSizeBytes)
		}

		body = &boundedHTTPReadCloser{
			rc:        resp.Body,
			remaining: MaxBlobSizeBytes,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}

// Delete removes a blob via DELETE /v1/blobs/{id} idempotently.
func (c *HTTPClient) Delete(ctx context.Context, owner, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateOwner(owner); err != nil {
		return err
	}
	if err := ValidateBlobID(id); err != nil {
		return err
	}
	endpoint := c.endpoint("/v1/blobs/" + id)

	return c.withRetry(ctx, func() error {
		req, reqErr := c.newRequest(ctx, http.MethodDelete, endpoint, owner, nil)
		if reqErr != nil {
			return reqErr
		}
		resp, doErr := c.client.Do(req)
		if doErr != nil {
			return c.classifyTransportError(ctx, doErr)
		}
		defer func() { _ = resp.Body.Close() }()

		switch resp.StatusCode {
		case http.StatusNoContent, http.StatusOK, http.StatusNotFound:
			return nil
		default:
			return readAndClassifyHTTPError(resp)
		}
	})
}

// List queries GET /v1/blobs?prefix=&cursor=&limit=.
func (c *HTTPClient) List(ctx context.Context, owner, prefix, cursor string) ([]string, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if err := ValidateOwner(owner); err != nil {
		return nil, "", err
	}
	if err := ValidatePrefix(prefix); err != nil {
		return nil, "", err
	}
	if err := ValidateCursor(cursor); err != nil {
		return nil, "", err
	}

	u := *c.baseURL
	u.Path = c.baseURL.Path + "/v1/blobs"
	q := url.Values{}
	q.Set("prefix", prefix)
	q.Set("cursor", cursor)
	q.Set("limit", strconv.Itoa(c.listLimit))
	u.RawQuery = q.Encode()

	var ids []string
	var next string
	err := c.withRetry(ctx, func() error {
		req, reqErr := c.newRequest(ctx, http.MethodGet, u.String(), owner, nil)
		if reqErr != nil {
			return reqErr
		}
		req.Header.Set("Accept", "application/json")
		resp, doErr := c.client.Do(req)
		if doErr != nil {
			return c.classifyTransportError(ctx, doErr)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			return readAndClassifyHTTPError(resp)
		}
		raw, readErr := readLimited(resp.Body, maxListResponseBytes)
		if readErr != nil {
			return readErr
		}
		var body struct {
			IDs  []string `json:"ids"`
			Next string   `json:"next"`
		}
		if jsonErr := json.Unmarshal(raw, &body); jsonErr != nil {
			return fmt.Errorf("%w: malformed list JSON: %w", ErrFatal, jsonErr)
		}
		for _, id := range body.IDs {
			if idErr := ValidateBlobID(id); idErr != nil {
				return idErr
			}
		}
		if body.Next != "" {
			if curErr := ValidateCursor(body.Next); curErr != nil {
				return curErr
			}
		}
		ids = body.IDs
		next = body.Next
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return ids, next, nil
}

// Usage queries GET /v1/blobs:usage for owner's total stored bytes.
func (c *HTTPClient) Usage(ctx context.Context, owner string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := ValidateOwner(owner); err != nil {
		return 0, err
	}
	endpoint := c.endpoint("/v1/blobs:usage")

	var totalBytes int64
	err := c.withRetry(ctx, func() error {
		req, reqErr := c.newRequest(ctx, http.MethodGet, endpoint, owner, nil)
		if reqErr != nil {
			return reqErr
		}
		req.Header.Set("Accept", "application/json")
		resp, doErr := c.client.Do(req)
		if doErr != nil {
			return c.classifyTransportError(ctx, doErr)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			return readAndClassifyHTTPError(resp)
		}
		raw, readErr := readLimited(resp.Body, maxUsageResponseBytes)
		if readErr != nil {
			return readErr
		}
		var body struct {
			Bytes int64 `json:"bytes"`
			Count int64 `json:"count"`
		}
		if jsonErr := json.Unmarshal(raw, &body); jsonErr != nil {
			return fmt.Errorf("%w: malformed usage JSON: %w", ErrFatal, jsonErr)
		}
		if body.Bytes < 0 || body.Count < 0 {
			return fmt.Errorf("%w: negative usage reported", ErrFatal)
		}
		totalBytes = body.Bytes
		return nil
	})
	if err != nil {
		return 0, err
	}
	return totalBytes, nil
}

func (c *HTTPClient) endpoint(suffix string) string {
	u := *c.baseURL
	u.Path = c.baseURL.Path + suffix
	return u.String()
}

func (c *HTTPClient) newRequest(ctx context.Context, method, targetURL, owner string, body io.Reader) (*http.Request, error) {
	c.mu.RLock()
	closed := c.closed
	var token string
	if len(c.token) > 0 {
		token = string(c.token)
	}
	c.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("%w: http client closed", ErrFatal)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %w", ErrFatal, err)
	}
	req.Header.Set("X-Strata-Owner", owner)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func (c *HTTPClient) withRetry(ctx context.Context, fn func() error) error {
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if attempt > 0 {
			delay := retryDelayWithJitter(c.retryBaseDelay, attempt-1)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		err := fn()
		if err == nil {
			return nil
		}
		lastErr = err
		if !IsRetryable(err) || ctx.Err() != nil {
			return err
		}
	}
	return lastErr
}

func (c *HTTPClient) classifyTransportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && errors.Is(urlErr.Err, http.ErrUseLastResponse) {
		return fmt.Errorf("%w: redirect refused: %w", ErrFatal, err)
	}
	return fmt.Errorf("%w: %w", ErrRetryable, err)
}

func readAndClassifyHTTPError(resp *http.Response) error {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))
	status := resp.StatusCode
	switch {
	case status >= 300 && status < 400:
		return fmt.Errorf("%w: unexpected redirect status %d", ErrFatal, status)
	case status == http.StatusNotFound:
		return fmt.Errorf("%w: %w: http %d", ErrFatal, ErrNotFound, status)
	case status == http.StatusConflict:
		return fmt.Errorf("%w: %w: http %d", ErrFatal, ErrConflict, status)
	case status == http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w: %w: http %d", ErrFatal, ErrTooLarge, status)
	case status == http.StatusPaymentRequired || status == http.StatusInsufficientStorage:
		return fmt.Errorf("%w: %w: http %d", ErrFatal, ErrQuotaExceeded, status)
	case status == http.StatusTooManyRequests ||
		status == http.StatusInternalServerError ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout:
		return fmt.Errorf("%w: http %d", ErrRetryable, status)
	default:
		return fmt.Errorf("%w: http %d", ErrFatal, status)
	}
}

func readLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %w", ErrRetryable, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%w: response exceeded %d bytes", ErrFatal, maxBytes)
	}
	return raw, nil
}

func retryDelayWithJitter(base time.Duration, attempt int) time.Duration {
	if attempt > 6 {
		attempt = 6
	}
	delay := base << attempt
	if delay > 5*time.Second {
		delay = 5 * time.Second
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return delay
	}
	half := uint64(delay / 2)
	if half == 0 {
		return delay
	}
	jitter := time.Duration(binary.BigEndian.Uint64(rnd[:]) % half) //nolint:gosec // half <= 2.5s
	return delay + jitter
}

func readTokenFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat token_file: %w", ErrFatal, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: token_file must be a regular non-symlink file", ErrFatal)
	}
	f, err := os.Open(path) //nolint:gosec // path is operator-configured token file
	if err != nil {
		return nil, fmt.Errorf("%w: open token_file: %w", ErrFatal, err)
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat open token_file: %w", ErrFatal, err)
	}
	if !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: token_file changed during open", ErrFatal)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBlobTokenFileBytes+1))
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("%w: read token_file: %w", ErrFatal, err)
	}
	if int64(len(raw)) > maxBlobTokenFileBytes {
		clear(raw)
		return nil, fmt.Errorf("%w: token_file exceeds %d bytes", ErrFatal, maxBlobTokenFileBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		clear(raw)
		return nil, fmt.Errorf("%w: token_file is empty", ErrFatal)
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	clear(raw)
	return out, nil
}

type countingLimitReader struct {
	r         io.Reader
	max       int64
	readBytes atomic.Int64
	exceeded  atomic.Bool
	shortEOF  atomic.Bool
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	rem := c.max - c.readBytes.Load()
	if rem <= 0 {
		var probe [1]byte
		n, err := c.r.Read(probe[:])
		if n > 0 {
			c.exceeded.Store(true)
			return 0, fmt.Errorf("%w: stream exceeded %d bytes", ErrTooLarge, c.max)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	cur := c.readBytes.Add(int64(n))
	if errors.Is(err, io.EOF) && cur < c.max {
		c.shortEOF.Store(true)
	}
	return n, err
}

type boundedHTTPReadCloser struct {
	rc        io.ReadCloser
	remaining int64
}

func (b *boundedHTTPReadCloser) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var extra [1]byte
		n, err := b.rc.Read(extra[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: response body exceeded %d bytes", ErrTooLarge, MaxBlobSizeBytes)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.rc.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func (b *boundedHTTPReadCloser) Close() error {
	return b.rc.Close()
}
