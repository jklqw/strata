package logs

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/api"
	stratalog "github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/store"
)

// AuditStore persists and queries exec/terminal audit records in SQLite.
type AuditStore struct {
	db *store.Store
}

// NewAuditStore creates a SQLite-backed exec/terminal audit recorder.
func NewAuditStore(st *store.Store) (*AuditStore, error) {
	if st == nil {
		return nil, errors.New("audit store requires SQLite store")
	}
	return &AuditStore{db: st}, nil
}

// CallerWho extracts a safe caller principal identifier from ctx (never raw secrets).
func CallerWho(ctx context.Context) string {
	id, ok := api.VerifiedIdentity(ctx)
	if !ok || id == nil {
		return "internal"
	}
	subj := stratalog.RedactText(strings.TrimSpace(id.Subject))
	if subj != "" {
		return subj
	}
	if id.HasUnixID {
		return fmt.Sprintf("unix:uid=%d,gid=%d", id.UID, id.GID)
	}
	if tr := strings.TrimSpace(id.Transport); tr != "" {
		return tr
	}
	return "internal"
}

// HashArgv computes safe audit metadata: redacted argv0 only, argc, and an irreversible
// length-prefixed SHA-256 digest of all arguments (zero raw secret args or env values retained).
func HashArgv(argv []string) (argv0 string, argc int, shaHex string) {
	argc = len(argv)
	h := sha256.New()
	var lenBuf [4]byte
	for _, arg := range argv {
		n := len(arg)
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(n)) // #nosec G115 -- argv element len fits uint32
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(arg))
	}
	shaHex = hex.EncodeToString(h.Sum(nil))
	if argc == 0 {
		return "", 0, shaHex
	}
	first := argv[0]
	if strings.Contains(first, "=") || stratalog.RedactText(first) != first {
		first = stratalog.RedactedValue
	}
	return first, argc, shaHex
}

// RecordExecAudit inserts one exec or terminal audit record into SQLite.
func (a *AuditStore) RecordExecAudit(ctx context.Context, e AuditEntry) error {
	if a == nil || a.db == nil {
		return nil
	}
	if e.ID == "" {
		e.ID = newAuditID()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	if e.Who == "" {
		e.Who = "internal"
	}
	timedOut := 0
	if e.TimedOut {
		timedOut = 1
	}
	_, err := a.db.DB().ExecContext(ctx, `
		INSERT INTO exec_audit (
			id, kind, sandbox_id, owner_id, who, argv0, argc, argv_sha256,
			sandbox_user, duration_ms, exit_code, timed_out, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		e.ID,
		e.Kind,
		e.SandboxID,
		e.OwnerID,
		e.Who,
		e.Argv0,
		e.Argc,
		e.ArgvSHA256,
		e.SandboxUser,
		e.DurationMS,
		e.ExitCode,
		timedOut,
		e.CreatedAt.UTC().UnixNano(),
	)
	if err != nil {
		return fmt.Errorf("insert exec_audit: %w", err)
	}
	return nil
}

// ListExecAudit returns recent audit entries for sandboxID newest-first.
func (a *AuditStore) ListExecAudit(ctx context.Context, sandboxID string, limit int) ([]AuditEntry, error) {
	if a == nil || a.db == nil {
		return nil, errors.New("audit store unavailable")
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := a.db.DB().QueryContext(ctx, `
		SELECT id, kind, sandbox_id, owner_id, who, argv0, argc, argv_sha256,
		       sandbox_user, duration_ms, exit_code, timed_out, created_at
		FROM exec_audit
		WHERE sandbox_id = ?
		ORDER BY created_at DESC
		LIMIT ?
	`, sandboxID, limit)
	if err != nil {
		return nil, fmt.Errorf("query exec_audit: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []AuditEntry
	for rows.Next() {
		var (
			e         AuditEntry
			timedOutI int
			createdNS int64
		)
		if err := rows.Scan(
			&e.ID, &e.Kind, &e.SandboxID, &e.OwnerID, &e.Who,
			&e.Argv0, &e.Argc, &e.ArgvSHA256, &e.SandboxUser,
			&e.DurationMS, &e.ExitCode, &timedOutI, &createdNS,
		); err != nil {
			return nil, fmt.Errorf("scan exec_audit: %w", err)
		}
		e.TimedOut = timedOutI != 0
		e.CreatedAt = time.Unix(0, createdNS).UTC()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func newAuditID() string {
	var b [10]byte
	_, _ = rand.Read(b[:])
	return "aud_" + hex.EncodeToString(b[:])
}
