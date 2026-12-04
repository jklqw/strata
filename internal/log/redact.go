package log

import (
	"log/slog"
	"regexp"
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

var (
	rePEMBlock      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	reBearerHeader  = regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*bearer|bearer)\s+[A-Za-z0-9._~+/=-]{6,}`)
	reBasicHeader   = regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*basic|basic)\s+[A-Za-z0-9+/=]{8,}`)
	reWebhookSig    = regexp.MustCompile(`(?i)\bsha256=[0-9a-f]{20,}`)
	reKVSecret      = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|master[_-]?key|access[_-]?key|client[_-]?secret|x[_-]?api[_-]?key))\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
	reKnownTokenVal = regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b`)
)

// RedactText masks Bearer/Basic tokens, PEM private keys, key=value secrets, HMAC signatures,
// and common API token formats inside unstructured text lines such as sandbox console logs.
func RedactText(input string) string {
	if input == "" {
		return ""
	}
	out := rePEMBlock.ReplaceAllString(input, RedactedValue)
	out = reBearerHeader.ReplaceAllStringFunc(out, func(m string) string {
		if idx := strings.LastIndexAny(m, " \t"); idx != -1 {
			return m[:idx+1] + RedactedValue
		}
		return RedactedValue
	})
	out = reBasicHeader.ReplaceAllStringFunc(out, func(m string) string {
		if idx := strings.LastIndexAny(m, " \t"); idx != -1 {
			return m[:idx+1] + RedactedValue
		}
		return RedactedValue
	})
	out = reWebhookSig.ReplaceAllString(out, "sha256="+RedactedValue)
	out = reKVSecret.ReplaceAllString(out, "${1}${2}"+RedactedValue)
	out = reKnownTokenVal.ReplaceAllString(out, RedactedValue)
	return out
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
