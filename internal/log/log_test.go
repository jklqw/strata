package log_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/jklqw/strata/internal/log"
)

func TestStructuredJSONWithContextIDs(t *testing.T) {
	var buf bytes.Buffer
	logger, err := log.New("debug", "json", &buf)
	if err != nil {
		t.Fatalf("log.New failed: %v", err)
	}

	reqID := log.NewRequestID()
	if !strings.HasPrefix(reqID, "req_") {
		t.Fatalf("NewRequestID = %q, want req_ prefix", reqID)
	}

	ctx := context.Background()
	ctx = log.WithRequestID(ctx, reqID)
	ctx = log.WithJobID(ctx, "job_123")
	ctx = log.WithSandboxID(ctx, "sbx_456")
	ctx = log.WithOwnerID(ctx, "u_789")

	logger.InfoContext(ctx, "sandbox starting", slog.String("key_id", "k_v1"), slog.Int("key_version", 2))

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("json.Unmarshal log line failed: %v\nraw: %s", err, buf.String())
	}

	checks := map[string]any{
		"msg":         "sandbox starting",
		"request_id":  reqID,
		"job_id":      "job_123",
		"sandbox_id":  "sbx_456",
		"owner_id":    "u_789",
		"key_id":      "k_v1",
		"key_version": float64(2),
	}
	for k, want := range checks {
		if got := entry[k]; got != want {
			t.Fatalf("entry[%q] = %#v, want %#v", k, got, want)
		}
	}
}

func TestRedactionProtectsSecretsAndGroups(t *testing.T) {
	var buf bytes.Buffer
	logger, err := log.New("info", "json", &buf)
	if err != nil {
		t.Fatalf("log.New failed: %v", err)
	}

	const rawToken = "super-sensitive-bearer-value-999"
	const rawMasterKey = "raw-master-key-material-abc"
	const rawPEM = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY-----"

	logger.With(
		slog.String("authorization", "Bearer "+rawToken),
		slog.String("master_key", rawMasterKey),
	).Info(
		"auth attempt",
		slog.String("token", rawToken),
		slog.String("api_key", rawMasterKey),
		slog.String("header_value", "Bearer "+rawToken),
		slog.String("pem_payload", rawPEM),
		slog.String("idempotency_key", "idem-12345"),
		slog.Group("hook",
			slog.String("x_strata_signature", "sha256=deadbeef1234567890abcdef"),
			slog.String("url", "https://hooks.example.invalid/pre_start"),
		),
	)

	out := buf.String()
	for _, secret := range []string{rawToken, rawMasterKey, "MIIEvQIBADANBg", "deadbeef1234567890abcdef"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log output leaked sensitive material %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "idem-12345") {
		t.Fatalf("idempotency_key was unexpectedly redacted:\n%s", out)
	}
	if !strings.Contains(out, log.RedactedValue) {
		t.Fatalf("expected %s marker in log output:\n%s", log.RedactedValue, out)
	}
}

func TestInvalidLevelOrFormatRejected(t *testing.T) {
	if _, err := log.New("trace", "json", nil); err == nil {
		t.Fatal("expected error for invalid level")
	}
	if _, err := log.New("info", "xml", nil); err == nil {
		t.Fatal("expected error for invalid format")
	}
}

func TestRedactText(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		forbidden []string
		wantSub   string
	}{
		{
			name:      "bearer and basic auth",
			in:        "Authorization: Bearer abcdef1234567890 and Basic QWxhZGRpbjpvcGVu",
			forbidden: []string{"abcdef1234567890", "QWxhZGRpbjpvcGVu"},
			wantSub:   log.RedactedValue,
		},
		{
			name:      "kv secrets",
			in:        `starting app password="hunter2secret" db_password=dbpass99 vm_console_token=tok_val_88 api_key=my_secret_key_val token='tok_12345'`,
			forbidden: []string{"hunter2secret", "dbpass99", "tok_val_88", "my_secret_key_val", "tok_12345"},
			wantSub:   "vm_console_token=" + log.RedactedValue,
		},
		{
			name:      "pem private key",
			in:        "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBALeaks\n-----END RSA PRIVATE KEY-----",
			forbidden: []string{"MIIBogIBAAJBALeaks"},
			wantSub:   log.RedactedValue,
		},
		{
			name:      "known token prefixes and hmac",
			in:        "tok ghp_1234567890abcdef123456 sk-live-abcdef1234567890 sha256=0123456789abcdef0123456789abcdef",
			forbidden: []string{"ghp_1234567890abcdef123456", "sk-live-abcdef1234567890", "0123456789abcdef0123456789abcdef"},
			wantSub:   "sha256=" + log.RedactedValue,
		},
		{
			name:    "safe metadata preserved",
			in:      "sandbox sbx_123 started request_id=req_abc pid=42 exit_code=0",
			wantSub: "sandbox sbx_123 started request_id=req_abc pid=42 exit_code=0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := log.RedactText(tc.in)
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("RedactText leaked secret %q in %q", f, got)
				}
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("RedactText(%q) = %q, want substring %q", tc.in, got, tc.wantSub)
			}
		})
	}
}
