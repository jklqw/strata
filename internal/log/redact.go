package log

import (
	"log/slog"
	"strings"
)

// RedactedValue is the replacement string emitted for sensitive log fields.
const RedactedValue = "[REDACTED]"

var safeMetadataKeys = map[string]struct{}{
	"request_id":      {},
	"job_id":          {},
	"sandbox_id":      {},
	"owner_id":        {},
	"key_id":          {},
	"key_version":     {},
	"idempotency_key": {},
	"public_key":      {},
	"cache_key":       {},
	"ssh_public_key":  {},
}

var sensitiveKeyTokens = []string{
	"secret",
	"token",
	"password",
	"passwd",
	"authorization",
	"credential",
	"cookie",
	"private_key",
	"master_key",
	"bearer",
	"signature",
	"hmac",
	"x-strata-signature",
	"x-api-key",
}

// IsSensitiveKey reports whether an attribute key name must be redacted.
func IsSensitiveKey(key string) bool {
	norm := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(key, "-", "_")))
	if norm == "" {
		return false
	}
	if _, safe := safeMetadataKeys[norm]; safe {
		return false
	}
	for _, tok := range sensitiveKeyTokens {
		normTok := strings.ReplaceAll(tok, "-", "_")
		if strings.Contains(norm, normTok) {
			return true
		}
	}
	if norm == "key" || strings.HasSuffix(norm, "_key") {
		return true
	}
	return false
}

// RedactAttr masks sensitive slog attribute keys and secret-looking string values,
// recursing into slog.KindGroup attributes.
func RedactAttr(_ []string, attr slog.Attr) slog.Attr {
	attr.Value = attr.Value.Resolve()
	if attr.Value.Kind() == slog.KindGroup {
		members := attr.Value.Group()
		out := make([]slog.Attr, len(members))
		for i, m := range members {
			out[i] = RedactAttr(nil, m)
		}
		return slog.Attr{
			Key:   attr.Key,
			Value: slog.GroupValue(out...),
		}
	}

	if IsSensitiveKey(attr.Key) {
		return slog.String(attr.Key, RedactedValue)
	}

	if attr.Value.Kind() == slog.KindString {
		if sanitized, changed := sanitizeValue(attr.Value.String()); changed {
			return slog.String(attr.Key, sanitized)
		}
	}
	return attr
}

func sanitizeValue(val string) (string, bool) {
	trimmed := strings.TrimSpace(val)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "bearer ") && len(trimmed) > len("bearer ") {
		return RedactedValue, true
	}
	if strings.Contains(val, "-----BEGIN ") && strings.Contains(val, "PRIVATE KEY-----") {
		return RedactedValue, true
	}
	if strings.HasPrefix(lower, "sha256=") && len(trimmed) > 20 {
		// Redact webhook signature payloads if logged outside a sensitive key name.
		return RedactedValue, true
	}
	return val, false
}
