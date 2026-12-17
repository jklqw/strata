package hooks

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	stratalog "github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

const (
	statusPending   = "pending"
	statusInFlight  = "in_flight"
	statusSucceeded = "succeeded"
	statusFailed    = "failed"

	defaultMaxBackoff = 15 * time.Minute
)

var (
	// ErrRateLimited indicates per-sandbox webhook rate limits or daemon concurrency caps were hit.
	ErrRateLimited = errors.New("hooks: rate or concurrency limit exceeded")
	// ErrPostStopPending indicates post_stop hook delivery has not succeeded yet, blocking eviction.
	ErrPostStopPending = errors.New("hooks: post_stop hook has not succeeded")
)

// Delivery records the non-secret persistent state of a pre_start or post_stop hook delivery.
type Delivery struct {
	DeliveryID  string
	SandboxID   string
	OwnerID     string
	Event       string
	HookURL     string
	Status      string
	Attempt     int
	MaxAttempts int
	NextRetryAt *time.Time
	HTTPStatus  int
	LastError   string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	CompletedAt *time.Time
}

// Options configures the webhook Service.
type Options struct {
	DB                     *store.Store
	Sandboxes              *sandbox.Manager
	Config                 config.HooksConfig
	BridgeCIDR             string
	Policy                 *Policy
	Bus                    *events.Bus
	Logger                 *slog.Logger
	Now                    func() time.Time
	RetryPollInterval      time.Duration
	MaxBackoff             time.Duration
	DisableBackgroundRetry bool
}

// Service manages signed pre_start and post_stop webhook validation, lock-free HTTP delivery,
// exponential backoff retries, audit rows, and eviction gating.
type Service struct {
	db            *store.Store
	sandboxes     *sandbox.Manager
	cfg           config.HooksConfig
	policy        *Policy
	client        *http.Client
	bus           *events.Bus
	logger        *slog.Logger
	now           func() time.Time
	retryInterval time.Duration
	maxBackoff    time.Duration

	sem chan struct{}

	rateMu    sync.Mutex
	rateHits  map[string][]time.Time
	rateLimit int

	policyMu sync.RWMutex
	loopMu   sync.Mutex
	started  bool
	closed   bool
	closedCh chan struct{}
	wg       sync.WaitGroup
}

// NewService constructs a hooks Service.
func NewService(opts Options) (*Service, error) {
	if opts.DB == nil {
		return nil, errors.New("hooks service requires sqlite store")
	}
	cfg := opts.Config
	if cfg.Timeout <= 0 {
		cfg.Timeout = config.Duration(120 * time.Second)
	}
	if cfg.MaxTimeout <= 0 {
		cfg.MaxTimeout = config.Duration(300 * time.Second)
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.BackoffBase <= 0 {
		cfg.BackoffBase = config.Duration(2 * time.Second)
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 8
	}
	if cfg.MaxPerSandboxPerMinute <= 0 {
		cfg.MaxPerSandboxPerMinute = 30
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 64 * 1024
	}

	pol := opts.Policy
	if pol == nil {
		var err error
		pol, err = NewPolicyFromConfig(cfg, opts.BridgeCIDR)
		if err != nil {
			return nil, fmt.Errorf("init hooks SSRF policy: %w", err)
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	retryInterval := opts.RetryPollInterval
	if retryInterval <= 0 {
		retryInterval = 500 * time.Millisecond
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}

	return &Service{
		db:            opts.DB,
		sandboxes:     opts.Sandboxes,
		cfg:           normalizeHooksConfig(opts.Config),
		policy:        pol,
		client:        pol.NewHTTPClient(),
		bus:           opts.Bus,
		logger:        logger,
		now:           nowFn,
		retryInterval: retryInterval,
		maxBackoff:    maxBackoff,
		sem:           make(chan struct{}, cfg.MaxConcurrent),
		rateHits:      make(map[string][]time.Time),
		rateLimit:     cfg.MaxPerSandboxPerMinute,
		closedCh:      make(chan struct{}),
	}, nil
}

func normalizeHooksConfig(cfg config.HooksConfig) config.HooksConfig {
	if cfg.Timeout <= 0 {
		cfg.Timeout = config.Duration(120 * time.Second)
	}
	if cfg.MaxTimeout <= 0 {
		cfg.MaxTimeout = config.Duration(300 * time.Second)
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.BackoffBase <= 0 {
		cfg.BackoffBase = config.Duration(2 * time.Second)
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 8
	}
	if cfg.MaxPerSandboxPerMinute <= 0 {
		cfg.MaxPerSandboxPerMinute = 30
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 64 * 1024
	}
	return cfg
}

func (s *Service) currentRuntime() (config.HooksConfig, *Policy, *http.Client) {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	return s.cfg, s.policy, s.client
}

// ReloadConfig validates and atomically swaps webhook SSRF policy and transport timeouts on config reload.
func (s *Service) ReloadConfig(cfg config.HooksConfig, bridgeCIDR string) error {
	cfg = normalizeHooksConfig(cfg)
	newPol, err := NewPolicyFromConfig(cfg, bridgeCIDR)
	if err != nil {
		return fmt.Errorf("reload hooks SSRF policy: %w", err)
	}
	newClient := newPol.NewHTTPClient()

	s.policyMu.Lock()
	oldClient := s.client
	s.cfg = cfg
	s.policy = newPol
	s.client = newClient
	s.policyMu.Unlock()

	if oldClient != nil {
		oldClient.CloseIdleConnections()
	}
	return nil
}

// Start launches the background retry worker for pending/failed post_stop hook deliveries.
func (s *Service) Start(ctx context.Context) {
	s.loopMu.Lock()
	if s.started || s.closed {
		s.loopMu.Unlock()
		return
	}
	s.started = true
	s.loopMu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(s.retryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.closedCh:
				return
			case <-ticker.C:
				_, _ = s.ProcessDueRetries(ctx)
			}
		}
	}()
}

// Close stops the background retry worker and waits for in-flight deliveries to exit.
func (s *Service) Close() {
	s.loopMu.Lock()
	if !s.closed {
		s.closed = true
		close(s.closedCh)
	}
	s.loopMu.Unlock()
	s.wg.Wait()
	_, pol, client := s.currentRuntime()
	if client != nil {
		client.CloseIdleConnections()
	}
	_ = pol
}

// ValidateSandboxHooks enforces URL/SSRF scheme policy and strict 0600 secret_ref validation
// during sandbox Create/PATCH.
func (s *Service) ValidateSandboxHooks(h sandbox.Hooks) error {
	cfg, pol, _ := s.currentRuntime()
	if h.PreStart == "" && h.PostStop == "" {
		if h.SecretRef != "" {
			return ValidateSecretFile(cfg.SecretsDir, h.SecretRef)
		}
		return nil
	}
	if strings.TrimSpace(h.SecretRef) == "" {
		return fmt.Errorf("%w: hooks.secret_ref is required when pre_start or post_stop URL is set", sandbox.ErrInvalidSpec)
	}
	for _, raw := range []string{h.PreStart, h.PostStop} {
		if raw == "" {
			continue
		}
		if _, err := pol.ValidateURL(raw); err != nil {
			return fmt.Errorf("%w: %w", sandbox.ErrInvalidSpec, err)
		}
	}
	if err := ValidateSecretFile(cfg.SecretsDir, h.SecretRef); err != nil {
		return fmt.Errorf("%w: %w", sandbox.ErrInvalidSpec, err)
	}
	return nil
}

// RunPreStart records intent in DB, performs the signed HTTP call WITHOUT holding locks or DB transactions,
// CASes the delivery outcome, writes an audit record, and emits hook.* events.
func (s *Service) RunPreStart(ctx context.Context, sb *sandbox.Sandbox) error {
	if sb == nil || strings.TrimSpace(sb.Hooks.PreStart) == "" {
		return nil
	}
	rec, err := s.enqueueDelivery(ctx, sb, EventPreStart, sb.Hooks.PreStart, 1)
	if err != nil {
		return err
	}
	return s.deliverAttempt(ctx, sb, rec.DeliveryID)
}

// EnqueuePostStop records durable pending intent for post_stop after the sandbox is stopped
// and supersedes any stale unfinished post_stop rows for that sandbox.
func (s *Service) EnqueuePostStop(ctx context.Context, sb *sandbox.Sandbox) (string, error) {
	if sb == nil || strings.TrimSpace(sb.Hooks.PostStop) == "" {
		return "", nil
	}
	cfg, _, _ := s.currentRuntime()
	rec, err := s.enqueueDelivery(ctx, sb, EventPostStop, sb.Hooks.PostStop, cfg.MaxAttempts)
	if err != nil {
		return "", err
	}
	return rec.DeliveryID, nil
}

// DeliverOnce executes a single delivery attempt for a persisted delivery_id lock-free.
func (s *Service) DeliverOnce(ctx context.Context, sb *sandbox.Sandbox, deliveryID string) error {
	if strings.TrimSpace(deliveryID) == "" {
		return nil
	}
	return s.deliverAttempt(ctx, sb, deliveryID)
}

// PostStop satisfies runtime.PostStopHook. It checks DB delivery state synchronously WITHOUT doing
// HTTP network I/O under Controller.lockSandbox. Eviction is blocked unless post_stop succeeded.
func (s *Service) PostStop(ctx context.Context, sb *sandbox.Sandbox) error {
	if sb == nil || strings.TrimSpace(sb.Hooks.PostStop) == "" {
		return nil
	}
	latest, found, err := s.latestDelivery(ctx, sb.ID, EventPostStop)
	if err != nil {
		return fmt.Errorf("check post_stop delivery status: %w", err)
	}
	if !found || latest.HookURL != sb.Hooks.PostStop {
		return fmt.Errorf("%w: no completed post_stop hook delivery for %s", ErrPostStopPending, sb.Hooks.PostStop)
	}
	if latest.Status == statusSucceeded {
		return nil
	}
	return fmt.Errorf("%w: status=%s attempt=%d/%d (%s)",
		ErrPostStopPending, latest.Status, latest.Attempt, latest.MaxAttempts, latest.LastError)
}

// EnsurePostStopReadyForEvict reads DB delivery state ONLY (zero network I/O) to verify that
// the out-of-band post_stop hook runner succeeded before eviction is allowed. If no delivery row
// exists yet for the current post_stop URL, it records pending DB intent and returns ErrPostStopPending.
func (s *Service) EnsurePostStopReadyForEvict(ctx context.Context, sb *sandbox.Sandbox) error {
	if sb == nil || strings.TrimSpace(sb.Hooks.PostStop) == "" {
		return nil
	}
	latest, found, err := s.latestDelivery(ctx, sb.ID, EventPostStop)
	if err != nil {
		return fmt.Errorf("%w: check post_stop status: %w", ErrPostStopPending, err)
	}
	if !found || latest.HookURL != sb.Hooks.PostStop {
		if _, eErr := s.EnqueuePostStop(ctx, sb); eErr != nil {
			return fmt.Errorf("%w: %w", ErrPostStopPending, eErr)
		}
		return fmt.Errorf("%w: no completed post_stop hook delivery for %s", ErrPostStopPending, sb.Hooks.PostStop)
	}
	if latest.Status == statusSucceeded {
		return nil
	}
	return fmt.Errorf("%w: status=%s attempt=%d/%d (%s)",
		ErrPostStopPending, latest.Status, latest.Attempt, latest.MaxAttempts, latest.LastError)
}

// ProcessDueRetries scans hook_deliveries for due pending/failed post_stop entries and runs one attempt each.
func (s *Service) ProcessDueRetries(ctx context.Context) (int, error) {
	if s.sandboxes == nil {
		return 0, nil
	}
	nowNS := s.now().UnixNano()
	rows, err := s.db.DB().QueryContext(ctx, `
		SELECT delivery_id, sandbox_id, hook_url
		FROM hook_deliveries
		WHERE event = ? AND status IN (?, ?) AND attempt < max_attempts
		  AND (next_retry_at IS NULL OR next_retry_at <= ?)
		ORDER BY next_retry_at ASC, created_at ASC
		LIMIT 32`,
		EventPostStop, statusPending, statusFailed, nowNS,
	)
	if err != nil {
		return 0, fmt.Errorf("query due hook deliveries: %w", err)
	}
	type item struct {
		id  string
		sb  string
		url string
	}
	var todo []item
	for rows.Next() {
		var it item
		if sErr := rows.Scan(&it.id, &it.sb, &it.url); sErr != nil {
			_ = rows.Close()
			return 0, sErr
		}
		todo = append(todo, it)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	processed := 0
	for _, it := range todo {
		sb, gErr := s.sandboxes.Get(ctx, it.sb)
		if gErr != nil {
			if errors.Is(gErr, sandbox.ErrNotFound) {
				_, _ = s.db.DB().ExecContext(ctx, `DELETE FROM hook_deliveries WHERE delivery_id = ?`, it.id)
			}
			continue
		}
		if sb.State != sandbox.StateStopped || sb.Hooks.PostStop != it.url {
			continue
		}
		processed++
		_ = s.deliverAttempt(ctx, sb, it.id)
	}
	return processed, nil
}

// LatestDelivery returns the most recent persisted hook delivery for (sandboxID, event).
func (s *Service) LatestDelivery(ctx context.Context, sandboxID, event string) (*Delivery, bool, error) {
	return s.latestDelivery(ctx, sandboxID, event)
}

func (s *Service) enqueueDelivery(ctx context.Context, sb *sandbox.Sandbox, event, hookURL string, maxAttempts int) (*Delivery, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	id, err := newDeliveryID()
	if err != nil {
		return nil, fmt.Errorf("generate hook delivery id: %w", err)
	}
	now := s.now()
	nowNS := now.UnixNano()

	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		if event == EventPostStop {
			// Supersede older incomplete post_stop records so eviction strictly reflects the latest stop.
			_, _ = tx.ExecContext(ctx, `
				UPDATE hook_deliveries
				SET status = 'failed', attempt = max_attempts, last_error = 'superseded by newer stop', updated_at = ?
				WHERE sandbox_id = ? AND event = ? AND status IN (?, ?, ?)`,
				nowNS, sb.ID, EventPostStop, statusPending, statusFailed, statusInFlight,
			)
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO hook_deliveries (
				delivery_id, sandbox_id, owner_id, event, hook_url,
				status, attempt, max_attempts, next_retry_at, http_status, last_error,
				created_at, updated_at, completed_at
			) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, 0, '', ?, ?, NULL)`,
			id, sb.ID, sb.OwnerID, event, hookURL, statusPending, maxAttempts, nowNS, nowNS, nowNS,
		)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("persist hook delivery intent: %w", err)
	}
	return &Delivery{
		DeliveryID:  id,
		SandboxID:   sb.ID,
		OwnerID:     sb.OwnerID,
		Event:       event,
		HookURL:     hookURL,
		Status:      statusPending,
		Attempt:     0,
		MaxAttempts: maxAttempts,
		NextRetryAt: &now,
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

func (s *Service) deliverAttempt(ctx context.Context, sb *sandbox.Sandbox, deliveryID string) error {
	now := s.now()
	nowNS := now.UnixNano()

	var (
		event       string
		hookURL     string
		attempt     int
		maxAttempts int
		claimed     bool
	)
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		var curStatus string
		var curAttempt, curMax int
		var nextNS sql.NullInt64
		row := tx.QueryRowContext(ctx, `
			SELECT event, hook_url, status, attempt, max_attempts, next_retry_at
			FROM hook_deliveries
			WHERE delivery_id = ?`, deliveryID)
		if err := row.Scan(&event, &hookURL, &curStatus, &curAttempt, &curMax, &nextNS); err != nil {
			return err
		}
		if curStatus == statusSucceeded || curStatus == statusInFlight {
			return nil
		}
		if curAttempt >= curMax {
			return nil
		}
		if nextNS.Valid && nextNS.Int64 > nowNS {
			return nil
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE hook_deliveries
			SET status = ?, attempt = attempt + 1, updated_at = ?
			WHERE delivery_id = ? AND status = ? AND attempt = ?`,
			statusInFlight, nowNS, deliveryID, curStatus, curAttempt,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 1 {
			claimed = true
			attempt = curAttempt + 1
			maxAttempts = curMax
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("claim hook delivery %s: %w", deliveryID, err)
	}
	if !claimed {
		return nil
	}

	s.emitEvent(ctx, events.EventHookStarted, sb.OwnerID, sb.ID, map[string]any{
		"delivery_id": deliveryID,
		"event":       event,
		"attempt":     attempt,
		"url":         redactURLForLog(hookURL),
	})

	httpStatus, deliverErr := s.performHTTP(ctx, sb, event, hookURL, deliveryID, attempt)
	finishTime := s.now()
	finishNS := finishTime.UnixNano()

	if deliverErr == nil {
		err = s.db.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `
				UPDATE hook_deliveries
				SET status = ?, http_status = ?, last_error = '', next_retry_at = NULL,
				    updated_at = ?, completed_at = ?
				WHERE delivery_id = ? AND status = ?`,
				statusSucceeded, httpStatus, finishNS, finishNS, deliveryID, statusInFlight,
			); err != nil {
				return err
			}
			return s.writeAuditTx(ctx, tx, sb, event, deliveryID, attempt, httpStatus, "allowed", "")
		})
		if err != nil {
			return err
		}
		s.emitEvent(ctx, events.EventHookSucceeded, sb.OwnerID, sb.ID, map[string]any{
			"delivery_id": deliveryID,
			"event":       event,
			"attempt":     attempt,
			"http_status": httpStatus,
		})
		return nil
	}

	sanitizedErr := stratalog.RedactText(deliverErr.Error())
	var nextRetryNS sql.NullInt64
	if attempt < maxAttempts {
		delay := s.backoffForAttempt(attempt)
		nextRetryNS = sql.NullInt64{Int64: finishTime.Add(delay).UnixNano(), Valid: true}
	}

	_ = s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, uErr := tx.ExecContext(ctx, `
			UPDATE hook_deliveries
			SET status = ?, http_status = ?, last_error = ?, next_retry_at = ?, updated_at = ?
			WHERE delivery_id = ? AND status = ?`,
			statusFailed, httpStatus, sanitizedErr, nextRetryNS, finishNS, deliveryID, statusInFlight,
		); uErr != nil {
			return uErr
		}
		return s.writeAuditTx(ctx, tx, sb, event, deliveryID, attempt, httpStatus, "failed", sanitizedErr)
	})

	s.emitEvent(ctx, events.EventHookFailed, sb.OwnerID, sb.ID, map[string]any{
		"delivery_id": deliveryID,
		"event":       event,
		"attempt":     attempt,
		"http_status": httpStatus,
		"error":       sanitizedErr,
	})
	return deliverErr
}

func (s *Service) performHTTP(ctx context.Context, sb *sandbox.Sandbox, event, hookURL, deliveryID string, attempt int) (int, error) {
	cfg, pol, client := s.currentRuntime()
	if _, err := pol.ValidateURL(hookURL); err != nil {
		return 0, err
	}
	if !s.allowRate(sb.ID) {
		return 0, fmt.Errorf("%w: per-sandbox webhook rate limit exceeded for %s", ErrRateLimited, sb.ID)
	}

	// Acquire bounded concurrency slot while respecting caller cancellation.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}

	secret, err := LoadSecret(cfg.SecretsDir, sb.Hooks.SecretRef)
	if err != nil {
		return 0, fmt.Errorf("load hook secret: %w", err)
	}
	defer secret.Clear()

	tsUnix := s.now().UTC().Unix()
	payload := Payload{
		Event:      event,
		SandboxID:  sb.ID,
		OwnerID:    sb.OwnerID,
		Name:       sb.Name,
		Username:   sb.Username,
		Attempt:    attempt,
		DeliveryID: deliveryID,
		TS:         tsUnix,
	}
	rawBody, tsHeader, sigHeader, err := MarshalAndSign(secret, payload)
	if err != nil {
		return 0, err
	}
	for _, hv := range []string{tsHeader, sigHeader, deliveryID, event} {
		if strings.ContainsAny(hv, "\r\n\x00") {
			return 0, errors.New("hooks: invalid control byte in outbound header")
		}
	}

	timeout := cfg.Timeout.Std()
	if timeout <= 0 || timeout > cfg.MaxTimeout.Std() {
		timeout = cfg.MaxTimeout.Std()
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, hookURL, bytes.NewReader(rawBody))
	if err != nil {
		return 0, fmt.Errorf("build hook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "strata-hooks/1")
	req.Header.Set(HeaderTimestamp, tsHeader)
	req.Header.Set(HeaderSignature, sigHeader)
	req.Header.Set(HeaderDeliveryID, deliveryID)
	req.Header.Set(HeaderEvent, event)

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("send hook %s: %w", event, err)
	}
	defer func() { _ = resp.Body.Close() }()

	maxBytes := pol.maxResponseBytes
	limited := io.LimitReader(resp.Body, maxBytes+1)
	body, rErr := io.ReadAll(limited)
	if rErr != nil {
		return resp.StatusCode, fmt.Errorf("read hook response: %w", rErr)
	}
	if int64(len(body)) > maxBytes {
		return resp.StatusCode, ErrResponseTooLarge
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("hook endpoint returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func (s *Service) backoffForAttempt(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	cfg, _, _ := s.currentRuntime()
	base := cfg.BackoffBase.Std()
	if base <= 0 {
		base = 2 * time.Second
	}
	shift := attempt - 1
	if shift > 10 {
		shift = 10
	}
	d := base << shift
	if d > s.maxBackoff || d < base {
		d = s.maxBackoff
	}
	return d
}

func (s *Service) allowRate(sandboxID string) bool {
	now := s.now()
	cutoff := now.Add(-time.Minute)

	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	hits := s.rateHits[sandboxID]
	kept := hits[:0]
	for _, t := range hits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= s.rateLimit {
		s.rateHits[sandboxID] = kept
		return false
	}
	kept = append(kept, now)
	s.rateHits[sandboxID] = kept
	return true
}

func (s *Service) latestDelivery(ctx context.Context, sandboxID, event string) (*Delivery, bool, error) {
	row := s.db.DB().QueryRowContext(ctx, `
		SELECT delivery_id, sandbox_id, owner_id, event, hook_url, status, attempt, max_attempts,
		       next_retry_at, http_status, last_error, created_at, updated_at, completed_at
		FROM hook_deliveries
		WHERE sandbox_id = ? AND event = ?
		ORDER BY created_at DESC, rowid DESC
		LIMIT 1`, sandboxID, event)

	var (
		d           Delivery
		nextNS      sql.NullInt64
		completedNS sql.NullInt64
		createdNS   int64
		updatedNS   int64
	)
	err := row.Scan(
		&d.DeliveryID, &d.SandboxID, &d.OwnerID, &d.Event, &d.HookURL,
		&d.Status, &d.Attempt, &d.MaxAttempts, &nextNS, &d.HTTPStatus, &d.LastError,
		&createdNS, &updatedNS, &completedNS,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	d.CreatedAt = time.Unix(0, createdNS).UTC()
	d.UpdatedAt = time.Unix(0, updatedNS).UTC()
	if nextNS.Valid {
		t := time.Unix(0, nextNS.Int64).UTC()
		d.NextRetryAt = &t
	}
	if completedNS.Valid {
		t := time.Unix(0, completedNS.Int64).UTC()
		d.CompletedAt = &t
	}
	return &d, true, nil
}

func (s *Service) writeAuditTx(ctx context.Context, tx *sql.Tx, sb *sandbox.Sandbox, event, deliveryID string, attempt, httpStatus int, outcome, errMsg string) error {
	details, _ := json.Marshal(map[string]any{
		"delivery_id": deliveryID,
		"event":       event,
		"attempt":     attempt,
		"http_status": httpStatus,
		"error":       errMsg,
	})
	_, err := tx.ExecContext(ctx, `
		INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
		VALUES ('stratad', ?, ?, ?, ?, ?, ?, ?)`,
		sb.OwnerID, sb.ID, "hook."+event, "sandbox/"+sb.ID+"/hook", outcome, string(details), s.now().UnixNano(),
	)
	return err
}

func (s *Service) emitEvent(ctx context.Context, evType, ownerID, sandboxID string, payload map[string]any) {
	if s.bus == nil {
		return
	}
	raw, _ := json.Marshal(payload)
	if _, err := s.bus.Publish(ctx, events.Event{
		Type:      evType,
		OwnerID:   ownerID,
		SandboxID: sandboxID,
		Payload:   raw,
	}); err != nil && s.logger != nil {
		s.logger.Warn("emit hook event failed", slog.String("type", evType), slog.String("error", stratalog.RedactText(err.Error())))
	}
}

func redactURLForLog(raw string) string {
	idx := strings.IndexAny(raw, "?#")
	if idx >= 0 {
		return raw[:idx]
	}
	return raw
}
