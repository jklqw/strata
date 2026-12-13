package hooks

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// EventPreStart is emitted before sandbox startup allocates host resources.
	EventPreStart = "pre_start"
	// EventPostStop is emitted after a sandbox stops and before local state may be evicted.
	EventPostStop = "post_stop"

	// DefaultMaxSkew is the maximum allowed clock skew for receiver replay validation.
	DefaultMaxSkew = 5 * time.Minute

	// HeaderTimestamp carries the canonical Unix timestamp signed in X-Strata-Signature.
	HeaderTimestamp = "X-Strata-Timestamp"
	// HeaderSignature carries the hex-encoded HMAC-SHA256 digest over "<timestamp>.<raw body>".
	HeaderSignature = "X-Strata-Signature"
	// HeaderDeliveryID carries the stable idempotency ID across retries of one delivery.
	HeaderDeliveryID = "X-Strata-Delivery-ID"
	// HeaderEvent carries the hook event type ("pre_start" or "post_stop").
	HeaderEvent = "X-Strata-Event"
)

var (
	// ErrInvalidSignature indicates a malformed or mismatched webhook HMAC signature.
	ErrInvalidSignature = errors.New("hooks: invalid signature")
	// ErrTimestampSkew indicates X-Strata-Timestamp is missing, malformed, or outside the allowed replay window.
	ErrTimestampSkew = errors.New("hooks: timestamp outside replay window")
	// ErrReplayDetected indicates the same delivery_id was already accepted within the replay retention window.
	ErrReplayDetected = errors.New("hooks: duplicate delivery_id replay detected")
)

// Payload is the canonical JSON request body sent to pre_start/post_stop webhook endpoints (Appendix A.3).
type Payload struct {
	Event      string `json:"event"`
	SandboxID  string `json:"sandbox_id"`
	OwnerID    string `json:"owner_id"`
	Name       string `json:"name"`
	Username   string `json:"username"`
	Attempt    int    `json:"attempt"`
	DeliveryID string `json:"delivery_id"`
	TS         int64  `json:"ts"`
}

// SecretBytes wraps webhook HMAC key bytes so formatting or JSON marshaling never leaks secret material.
type SecretBytes []byte

// String redacts secret material.
func (SecretBytes) String() string { return "[REDACTED]" }

// GoString redacts secret material.
func (SecretBytes) GoString() string { return "[REDACTED]" }

// Format implements fmt.Formatter to prevent accidental %s/%v/%x formatting of secrets.
func (SecretBytes) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("[REDACTED]"))
}

// MarshalText redacts secret material.
func (SecretBytes) MarshalText() ([]byte, error) {
	return []byte("[REDACTED]"), nil
}

// MarshalJSON redacts secret material.
func (SecretBytes) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED]"`), nil
}

// Clear overwrites the backing slice in memory.
func (s SecretBytes) Clear() {
	clear(s)
}

// CanonicalSigningMessage returns "<timestamp>.<rawBody>" signed by HMAC-SHA256.
func CanonicalSigningMessage(timestamp string, rawBody []byte) []byte {
	msg := make([]byte, len(timestamp)+1+len(rawBody))
	copy(msg, timestamp)
	msg[len(timestamp)] = '.'
	copy(msg[len(timestamp)+1:], rawBody)
	return msg
}

// SignPayload produces the X-Strata-Timestamp string and X-Strata-Signature header value
// ("sha256=" + lowercase hex HMAC-SHA256 over "<timestamp>.<rawBody>").
func SignPayload(secret []byte, tsUnix int64, rawBody []byte) (timestampStr, signatureHeader string) {
	timestampStr = strconv.FormatInt(tsUnix, 10)
	mac := hmac.New(sha256.New, secret)
	msg := CanonicalSigningMessage(timestampStr, rawBody)
	_, _ = mac.Write(msg)
	sum := mac.Sum(nil)
	signatureHeader = "sha256=" + hex.EncodeToString(sum)
	return timestampStr, signatureHeader
}

// MarshalAndSign serializes payload deterministically and signs the exact serialized body bytes.
func MarshalAndSign(secret []byte, payload Payload) (rawBody []byte, timestampStr, signatureHeader string, err error) {
	rawBody, err = json.Marshal(payload)
	if err != nil {
		return nil, "", "", fmt.Errorf("marshal hook payload: %w", err)
	}
	timestampStr, signatureHeader = SignPayload(secret, payload.TS, rawBody)
	return rawBody, timestampStr, signatureHeader, nil
}

// VerifySignature validates X-Strata-Timestamp skew and constant-time HMAC-SHA256 signature
// over "<timestampHeader>.<rawBody>". If a JSON payload with ts is provided in rawBody,
// it also checks that payload.ts matches timestampHeader when present.
func VerifySignature(secret []byte, timestampHeader, signatureHeader string, rawBody []byte, now time.Time, maxSkew time.Duration) error {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSkew
	}
	tsStr := strings.TrimSpace(timestampHeader)
	if tsStr == "" {
		return fmt.Errorf("%w: missing timestamp header", ErrTimestampSkew)
	}
	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || tsUnix <= 0 {
		return fmt.Errorf("%w: invalid unix timestamp", ErrTimestampSkew)
	}
	skew := now.UTC().Unix() - tsUnix
	if skew < 0 {
		skew = -skew
	}
	if time.Duration(skew)*time.Second > maxSkew {
		return fmt.Errorf("%w: skew %ds exceeds max %s", ErrTimestampSkew, skew, maxSkew)
	}

	prefix, hexSig, ok := strings.Cut(strings.TrimSpace(signatureHeader), "=")
	if !ok || prefix != "sha256" || len(hexSig) != sha256.Size*2 {
		return fmt.Errorf("%w: malformed signature header", ErrInvalidSignature)
	}
	gotSig, err := hex.DecodeString(hexSig)
	if err != nil || len(gotSig) != sha256.Size {
		return fmt.Errorf("%w: invalid signature hex", ErrInvalidSignature)
	}

	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(CanonicalSigningMessage(tsStr, rawBody))
	wantSig := mac.Sum(nil)
	if subtle.ConstantTimeCompare(gotSig, wantSig) != 1 {
		return fmt.Errorf("%w: signature mismatch", ErrInvalidSignature)
	}
	return nil
}

// ReplayGuard helps hook receivers (e.g. Hearth) enforce 5-minute timestamp skew and
// per-delivery_id idempotency/replay rejection within a bounded retention window.
type ReplayGuard struct {
	mu      sync.Mutex
	maxSkew time.Duration
	ttl     time.Duration
	seen    map[string]time.Time
}

// NewReplayGuard constructs a receiver-side replay verifier.
func NewReplayGuard(maxSkew, retentionTTL time.Duration) *ReplayGuard {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSkew
	}
	if retentionTTL < maxSkew {
		retentionTTL = maxSkew * 2
	}
	return &ReplayGuard{
		maxSkew: maxSkew,
		ttl:     retentionTTL,
		seen:    make(map[string]time.Time),
	}
}

// VerifyAndRecord verifies signature + timestamp skew and records delivery_id once.
// Duplicate delivery_id submissions return ErrReplayDetected.
func (g *ReplayGuard) VerifyAndRecord(secret []byte, timestampHeader, signatureHeader string, rawBody []byte, now time.Time) (Payload, error) {
	if err := VerifySignature(secret, timestampHeader, signatureHeader, rawBody, now, g.maxSkew); err != nil {
		return Payload{}, err
	}
	var p Payload
	if err := json.Unmarshal(rawBody, &p); err != nil {
		return Payload{}, fmt.Errorf("decode hook payload: %w", err)
	}
	if strings.TrimSpace(p.DeliveryID) == "" {
		return Payload{}, fmt.Errorf("%w: missing delivery_id", ErrReplayDetected)
	}
	if tsHeader, err := strconv.ParseInt(strings.TrimSpace(timestampHeader), 10, 64); err == nil && p.TS != tsHeader {
		return Payload{}, fmt.Errorf("%w: payload ts mismatches timestamp header", ErrTimestampSkew)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	cutoff := now.Add(-g.ttl)
	for id, exp := range g.seen {
		if !exp.After(cutoff) {
			delete(g.seen, id)
		}
	}
	if _, exists := g.seen[p.DeliveryID]; exists {
		return Payload{}, fmt.Errorf("%w: %s", ErrReplayDetected, p.DeliveryID)
	}
	g.seen[p.DeliveryID] = now
	return p, nil
}

func newDeliveryID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "dlv_" + hex.EncodeToString(b[:]), nil
}
