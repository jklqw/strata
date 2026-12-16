package diff

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

type cursorPayload struct {
	Version     int    `json:"v"`
	SandboxID   string `json:"s"`
	Kind        string `json:"k"`
	Against     string `json:"a"`
	To          string `json:"t"`
	Prefix      string `json:"p,omitempty"`
	Change      string `json:"c,omitempty"`
	LastPathB64 string `json:"l"`
}

func encodeCursor(secret []byte, scope cursorPayload) (string, error) {
	scope.Version = 1
	raw, err := json.Marshal(scope)
	if err != nil {
		return "", fmt.Errorf("diff: marshal cursor: %w", err)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("strata/diff/cursor/v1\x00"))
	mac.Write(raw)
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString(raw) + "." + sig, nil
}

func decodeCursor(secret []byte, token string, expected cursorPayload) ([]byte, error) {
	rawB64, sigHex, ok := strings.Cut(token, ".")
	if !ok || rawB64 == "" || len(sigHex) != sha256.Size*2 {
		return nil, fmt.Errorf("%w: malformed diff cursor", ErrInvalidRequest)
	}
	raw, err := base64.RawURLEncoding.DecodeString(rawB64)
	if err != nil || len(raw) == 0 || len(raw) > 16384 {
		return nil, fmt.Errorf("%w: invalid diff cursor encoding", ErrInvalidRequest)
	}
	gotSig, err := hex.DecodeString(sigHex)
	if err != nil || len(gotSig) != sha256.Size {
		return nil, fmt.Errorf("%w: invalid diff cursor signature", ErrInvalidRequest)
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("strata/diff/cursor/v1\x00"))
	mac.Write(raw)
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return nil, fmt.Errorf("%w: tampered or expired diff cursor", ErrInvalidRequest)
	}

	var p cursorPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("%w: corrupt diff cursor payload", ErrInvalidRequest)
	}
	if p.Version != 1 ||
		p.SandboxID != expected.SandboxID ||
		p.Kind != expected.Kind ||
		p.Against != expected.Against ||
		p.To != expected.To ||
		p.Prefix != expected.Prefix ||
		p.Change != expected.Change {
		return nil, fmt.Errorf("%w: cursor does not match diff query parameters", ErrInvalidRequest)
	}
	lastPath, err := base64.StdEncoding.DecodeString(p.LastPathB64)
	if err != nil || len(lastPath) == 0 {
		return nil, fmt.Errorf("%w: invalid cursor path", ErrInvalidRequest)
	}
	return lastPath, nil
}
