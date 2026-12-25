package keys

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultHTTPTimeout           = 10 * time.Second
	defaultCacheTTL              = 60 * time.Second
	defaultMaxCacheEntries       = 4096
	defaultMaxRetries            = 3
	defaultRetryBaseDelay        = 50 * time.Millisecond
	maxKeyResponseBytes    int64 = 16 * 1024
	maxTokenFileBytes      int64 = 4096
)

// HTTPConfig configures the Appendix A.2 remote Hearth KeyProvider client.
type HTTPConfig struct {
	// URL is the Hearth base URL (must be https:// unless AllowInsecureHTTPForTest is set).
	URL string
	// TokenFile is an optional path to a bearer token file.
	TokenFile string
	// CA is an optional PEM-encoded CA certificate file path for verifying the server.
	CA string
	// CAPEM is an optional in-memory PEM CA bundle (used primarily in tests).
	CAPEM []byte
	// ClientCert and ClientKey configure optional mTLS client authentication.
	ClientCert string
	ClientKey  string
	// Timeout bounds each HTTP request attempt (default 10s).
	Timeout time.Duration
	// CacheTTL bounds in-memory caching of derived owner keys (default 60s).
	CacheTTL time.Duration
	// DisableCache disables the in-memory owner key cache when true.
	DisableCache bool
	// MaxCacheEntries bounds the in-memory cache size (default 4096).
	MaxCacheEntries int
	// MaxRetries bounds retry attempts on transient 429/5xx/transport errors (default 3).
	MaxRetries int
	// RetryBaseDelay sets the initial backoff delay before exponential+jitter retries (default 50ms).
	RetryBaseDelay time.Duration
	// Now overrides time.Now for deterministic TTL tests.
	Now func() time.Time
	// AllowInsecureHTTPForTest permits plain http:// URLs in unit tests only.
	AllowInsecureHTTPForTest bool
}

type cacheKey struct {
	ownerID    string
	reqVersion uint32
}

type cacheEntry struct {
	ownerKey   SecretKey
	keyID      string
	keyVersion uint32
	expiresAt  time.Time
}

// HTTPProvider implements KeyProvider against Hearth's POST /v1/keys:derive
// contract (Appendix A.2), keeping derived owner keys strictly in memory with
// bounded TTL and zeroization on eviction or Close.
type HTTPProvider struct {
	endpoint        string
	client          *http.Client
	token           []byte
	timeout         time.Duration
	cacheTTL        time.Duration
	disableCache    bool
	maxCacheEntries int
	maxRetries      int
	retryBaseDelay  time.Duration
	now             func() time.Time

	mu     sync.Mutex
	closed bool
	cache  map[cacheKey]*cacheEntry
}

// NewHTTPProvider validates cfg and constructs an HTTPProvider.
func NewHTTPProvider(cfg HTTPConfig) (*HTTPProvider, error) {
	parsedURL, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid url: %w", ErrRemoteKey, err)
	}
	if parsedURL.Host == "" {
		return nil, fmt.Errorf("%w: url must include host", ErrRemoteKey)
	}
	switch parsedURL.Scheme {
	case "https":
	case "http":
		if !cfg.AllowInsecureHTTPForTest {
			return nil, fmt.Errorf("%w: https scheme is required", ErrRemoteKey)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported url scheme %q", ErrRemoteKey, parsedURL.Scheme)
	}

	if cfg.TokenFile == "" && (cfg.ClientCert == "" || cfg.ClientKey == "") {
		return nil, fmt.Errorf("%w: require bearer token_file or mTLS client_cert/client_key", ErrRemoteKey)
	}
	if (cfg.ClientCert == "") != (cfg.ClientKey == "") {
		return nil, fmt.Errorf("%w: client_cert and client_key must both be set", ErrRemoteKey)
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
				return nil, fmt.Errorf("%w: read ca file: %w", ErrRemoteKey, err)
			}
		} else {
			pemData = cfg.CAPEM
		}
		if !pool.AppendCertsFromPEM(pemData) {
			clear(token)
			return nil, fmt.Errorf("%w: no valid certificates in CA bundle", ErrRemoteKey)
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCert != "" {
		cert, loadErr := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if loadErr != nil {
			clear(token)
			return nil, fmt.Errorf("%w: load mTLS client keypair: %w", ErrRemoteKey, loadErr)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL < 0 {
		clear(token)
		return nil, fmt.Errorf("%w: cache_ttl must be >= 0", ErrRemoteKey)
	}
	if cacheTTL == 0 && !cfg.DisableCache {
		cacheTTL = defaultCacheTTL
	}
	maxEntries := cfg.MaxCacheEntries
	if maxEntries <= 0 {
		maxEntries = defaultMaxCacheEntries
	}
	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	} else if cfg.MaxRetries == 0 {
		maxRetries = defaultMaxRetries
	}
	retryBase := cfg.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = defaultRetryBaseDelay
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	endpointURL := *parsedURL
	endpointURL.Path = strings.TrimRight(parsedURL.Path, "/") + "/v1/keys:derive"
	endpointURL.RawQuery = ""
	endpointURL.Fragment = ""

	transport := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        16,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: timeout,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Refuse redirects so bearer tokens or mTLS credentials are never forwarded.
			return http.ErrUseLastResponse
		},
	}

	return &HTTPProvider{
		endpoint:        endpointURL.String(),
		client:          client,
		token:           token,
		timeout:         timeout,
		cacheTTL:        cacheTTL,
		disableCache:    cfg.DisableCache,
		maxCacheEntries: maxEntries,
		maxRetries:      maxRetries,
		retryBaseDelay:  retryBase,
		now:             nowFn,
		cache:           make(map[cacheKey]*cacheEntry),
	}, nil
}

// GetOwnerKey fetches (or hits the in-memory TTL cache for) the owner root key
// from Hearth via POST /v1/keys:derive and derives the purpose-specific subkey
// locally using HKDF-SHA256.
func (p *HTTPProvider) GetOwnerKey(ctx context.Context, ownerID string, purpose Purpose, keyVersion uint32) (DerivedKey, error) {
	if err := ctx.Err(); err != nil {
		return DerivedKey{}, err
	}
	if err := ValidateOwnerID(ownerID); err != nil {
		return DerivedKey{}, err
	}
	if err := ValidatePurpose(purpose); err != nil {
		return DerivedKey{}, err
	}

	if cached, ok := p.lookupCache(ownerID, keyVersion); ok {
		defer clear(cached.ownerBytes[:])
		subKey, err := DerivePurposeKey(cached.ownerBytes[:], ownerID, purpose, cached.keyVersion)
		if err != nil {
			return DerivedKey{}, err
		}
		return DerivedKey{
			Key:        subKey,
			KeyID:      cached.keyID,
			KeyVersion: cached.keyVersion,
			OwnerID:    ownerID,
			Purpose:    purpose,
		}, nil
	}

	ownerKey, keyID, resolvedVer, err := p.fetchOwnerKeyWithRetry(ctx, ownerID, keyVersion)
	if err != nil {
		return DerivedKey{}, err
	}
	defer ownerKey.Zeroize()

	if !p.disableCache {
		p.storeCache(ownerID, keyVersion, ownerKey, keyID, resolvedVer)
	}

	subKey, err := DerivePurposeKey(ownerKey.raw[:], ownerID, purpose, resolvedVer)
	if err != nil {
		return DerivedKey{}, err
	}
	return DerivedKey{
		Key:        subKey,
		KeyID:      keyID,
		KeyVersion: resolvedVer,
		OwnerID:    ownerID,
		Purpose:    purpose,
	}, nil
}

// ResolveKeyByID resolves a historical or active derived key matching keyID for (ownerID, purpose).
func (p *HTTPProvider) ResolveKeyByID(ctx context.Context, ownerID string, purpose Purpose, keyID string) (DerivedKey, error) {
	if err := ctx.Err(); err != nil {
		return DerivedKey{}, err
	}
	if err := ValidateOwnerID(ownerID); err != nil {
		return DerivedKey{}, err
	}
	if err := ValidatePurpose(purpose); err != nil {
		return DerivedKey{}, err
	}
	if err := ValidateKeyID(keyID); err != nil {
		return DerivedKey{}, err
	}
	if cached, ok := p.lookupCacheByKeyID(ownerID, keyID); ok {
		defer clear(cached.ownerBytes[:])
		subKey, err := DerivePurposeKey(cached.ownerBytes[:], ownerID, purpose, cached.keyVersion)
		if err != nil {
			return DerivedKey{}, err
		}
		return DerivedKey{
			Key:        subKey,
			KeyID:      cached.keyID,
			KeyVersion: cached.keyVersion,
			OwnerID:    ownerID,
			Purpose:    purpose,
		}, nil
	}
	ver, ok := ResolveKeyVersionFromID(keyID)
	if !ok {
		return DerivedKey{}, fmt.Errorf("%w: %q", ErrKeyNotFound, keyID)
	}
	dk, err := p.GetOwnerKey(ctx, ownerID, purpose, ver)
	if err != nil {
		return DerivedKey{}, err
	}
	if dk.KeyID != keyID {
		gotID := dk.KeyID
		dk.Zeroize()
		return DerivedKey{}, fmt.Errorf("%w: resolved key_id %q does not match %q", ErrKeyNotFound, gotID, keyID)
	}
	return dk, nil
}

func (p *HTTPProvider) lookupCacheByKeyID(ownerID, keyID string) (cachedLookup, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.disableCache {
		return cachedLookup{}, false
	}
	now := p.now()
	for k, e := range p.cache {
		if k.ownerID != ownerID {
			continue
		}
		if !now.Before(e.expiresAt) {
			e.ownerKey.Zeroize()
			delete(p.cache, k)
			continue
		}
		if e.keyID == keyID {
			return cachedLookup{
				ownerBytes: e.ownerKey.CopyBytes(),
				keyID:      e.keyID,
				keyVersion: e.keyVersion,
			}, true
		}
	}
	return cachedLookup{}, false
}

// Close zeroizes all cached owner keys, wipes the bearer token buffer, and
// closes idle HTTP connections.
func (p *HTTPProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, e := range p.cache {
		e.ownerKey.Zeroize()
		delete(p.cache, k)
	}
	clear(p.token)
	p.token = nil
	p.closed = true
	p.client.CloseIdleConnections()
	return nil
}

type cachedLookup struct {
	ownerBytes [KeySize]byte
	keyID      string
	keyVersion uint32
}

func (p *HTTPProvider) lookupCache(ownerID string, reqVersion uint32) (cachedLookup, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.disableCache {
		return cachedLookup{}, false
	}
	now := p.now()
	k := cacheKey{ownerID: ownerID, reqVersion: reqVersion}
	e, ok := p.cache[k]
	if !ok {
		return cachedLookup{}, false
	}
	if !now.Before(e.expiresAt) {
		e.ownerKey.Zeroize()
		delete(p.cache, k)
		return cachedLookup{}, false
	}
	return cachedLookup{
		ownerBytes: e.ownerKey.CopyBytes(),
		keyID:      e.keyID,
		keyVersion: e.keyVersion,
	}, true
}

func (p *HTTPProvider) storeCache(ownerID string, reqVersion uint32, ownerKey SecretKey, keyID string, resolvedVer uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.disableCache {
		return
	}
	now := p.now()
	for k, e := range p.cache {
		if !now.Before(e.expiresAt) {
			e.ownerKey.Zeroize()
			delete(p.cache, k)
		}
	}

	put := func(k cacheKey) {
		if existing, exists := p.cache[k]; exists {
			existing.ownerKey.Zeroize()
			delete(p.cache, k)
		}
		for len(p.cache) >= p.maxCacheEntries {
			var oldestKey cacheKey
			var oldestExp time.Time
			first := true
			for ck, ce := range p.cache {
				if first || ce.expiresAt.Before(oldestExp) {
					oldestKey = ck
					oldestExp = ce.expiresAt
					first = false
				}
			}
			if !first {
				p.cache[oldestKey].ownerKey.Zeroize()
				delete(p.cache, oldestKey)
			}
		}
		p.cache[k] = &cacheEntry{
			ownerKey:   ownerKey,
			keyID:      keyID,
			keyVersion: resolvedVer,
			expiresAt:  now.Add(p.cacheTTL),
		}
	}

	put(cacheKey{ownerID: ownerID, reqVersion: reqVersion})
	if reqVersion == 0 && resolvedVer != 0 {
		put(cacheKey{ownerID: ownerID, reqVersion: resolvedVer})
	}
}

type deriveRequest struct {
	OwnerID    string  `json:"owner_id"`
	Purpose    string  `json:"purpose"`
	KeyVersion *uint32 `json:"key_version"`
}

type deriveResponse struct {
	KeyID      string `json:"key_id"`
	KeyVersion uint32 `json:"key_version"`
	Key        []byte `json:"key"`
}

func (p *HTTPProvider) fetchOwnerKeyWithRetry(ctx context.Context, ownerID string, keyVersion uint32) (SecretKey, string, uint32, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return SecretKey{}, "", 0, ErrProviderClosed
	}
	var tokenCopy []byte
	if len(p.token) > 0 {
		tokenCopy = make([]byte, len(p.token))
		copy(tokenCopy, p.token)
	}
	p.mu.Unlock()
	defer clear(tokenCopy)

	var reqVerPtr *uint32
	if keyVersion > 0 {
		v := keyVersion
		reqVerPtr = &v
	}
	reqBody, err := json.Marshal(deriveRequest{
		OwnerID:    ownerID,
		Purpose:    "owner",
		KeyVersion: reqVerPtr,
	})
	if err != nil {
		return SecretKey{}, "", 0, fmt.Errorf("%w: marshal request: %w", ErrRemoteKey, err)
	}

	var lastErr error
	for attempt := 0; attempt <= p.maxRetries; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return SecretKey{}, "", 0, ctxErr
		}
		if attempt > 0 {
			delay := retryDelayWithJitter(p.retryBaseDelay, attempt-1)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return SecretKey{}, "", 0, ctx.Err()
			case <-timer.C:
			}
		}

		sk, kid, ver, retryable, callErr := p.doDeriveOnce(ctx, reqBody, tokenCopy, keyVersion)
		if callErr == nil {
			return sk, kid, ver, nil
		}
		lastErr = callErr
		if !retryable || ctx.Err() != nil {
			return SecretKey{}, "", 0, lastErr
		}
	}
	return SecretKey{}, "", 0, lastErr
}

func (p *HTTPProvider) doDeriveOnce(ctx context.Context, reqBody, token []byte, requestedVersion uint32) (SecretKey, string, uint32, bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, p.endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return SecretKey{}, "", 0, false, fmt.Errorf("%w: build request: %w", ErrRemoteKey, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if len(token) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(token))
	}

	resp, err := p.client.Do(req)
	if err != nil {
		// Parent cancellation is non-retryable; transport/timeout is retryable while parent ctx lives.
		retryable := ctx.Err() == nil
		return SecretKey{}, "", 0, retryable, fmt.Errorf("%w: request failed: %w", ErrRemoteKey, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return SecretKey{}, "", 0, false, fmt.Errorf("%w: unexpected redirect status %d", ErrRemoteKey, resp.StatusCode)
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxKeyResponseBytes+1))
	defer clear(rawBody)
	if err != nil {
		return SecretKey{}, "", 0, ctx.Err() == nil, fmt.Errorf("%w: read response: %w", ErrRemoteKey, err)
	}
	if int64(len(rawBody)) > maxKeyResponseBytes {
		return SecretKey{}, "", 0, false, fmt.Errorf("%w: response exceeded %d bytes", ErrRemoteKey, maxKeyResponseBytes)
	}

	if resp.StatusCode != http.StatusOK {
		retryable := isRetryableStatus(resp.StatusCode)
		return SecretKey{}, "", 0, retryable, fmt.Errorf("%w: server returned status %d", ErrRemoteKey, resp.StatusCode)
	}

	sk, keyID, keyVersion, err := parseHTTPDeriveResponse(rawBody, requestedVersion)
	return sk, keyID, keyVersion, false, err
}

func parseHTTPDeriveResponse(rawBody []byte, requestedVersion uint32) (SecretKey, string, uint32, error) {
	if int64(len(rawBody)) > maxKeyResponseBytes {
		return SecretKey{}, "", 0, fmt.Errorf("%w: response exceeded %d bytes", ErrRemoteKey, maxKeyResponseBytes)
	}
	var decoded deriveResponse
	if err := json.Unmarshal(rawBody, &decoded); err != nil {
		clear(decoded.Key)
		return SecretKey{}, "", 0, fmt.Errorf("%w: malformed JSON response", ErrRemoteKey)
	}
	defer clear(decoded.Key)

	if err := ValidateKeyID(decoded.KeyID); err != nil {
		return SecretKey{}, "", 0, err
	}
	if decoded.KeyVersion == 0 {
		return SecretKey{}, "", 0, fmt.Errorf("%w: response key_version must be >= 1", ErrInvalidKeyVersion)
	}
	if requestedVersion > 0 && decoded.KeyVersion != requestedVersion {
		return SecretKey{}, "", 0, fmt.Errorf("%w: requested key_version %d, got %d", ErrInvalidKeyVersion, requestedVersion, decoded.KeyVersion)
	}
	if len(decoded.Key) != KeySize {
		return SecretKey{}, "", 0, fmt.Errorf("%w: expected %d key bytes, got %d", ErrInvalidKeyMaterial, KeySize, len(decoded.Key))
	}

	sk, err := SecretKeyFromBytes(decoded.Key)
	if err != nil {
		return SecretKey{}, "", 0, err
	}
	return sk, decoded.KeyID, decoded.KeyVersion, nil
}

func isRetryableStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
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
		return nil, fmt.Errorf("%w: stat token_file: %w", ErrInvalidKeyFile, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: token_file must be a regular non-symlink file", ErrInvalidKeyFile)
	}
	f, err := os.Open(path) //nolint:gosec // path is operator-configured token file
	if err != nil {
		return nil, fmt.Errorf("%w: open token_file: %w", ErrInvalidKeyFile, err)
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat open token_file: %w", ErrInvalidKeyFile, err)
	}
	if !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: token_file changed during open", ErrInvalidKeyFile)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("%w: read token_file: %w", ErrInvalidKeyFile, err)
	}
	if int64(len(raw)) > maxTokenFileBytes {
		clear(raw)
		return nil, fmt.Errorf("%w: token_file exceeds %d bytes", ErrInvalidKeyFile, maxTokenFileBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		clear(raw)
		return nil, fmt.Errorf("%w: token_file is empty", ErrInvalidKeyFile)
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	clear(raw)
	return out, nil
}
