package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// PeerIdentity describes the authenticated transport caller attached to a request context.
type PeerIdentity struct {
	Transport string
	Subject   string
	UID       uint32
	GID       uint32
	PID       int32
	HasUnixID bool
}

type authCtxKey uint8

const (
	ctxConnPeer authCtxKey = iota + 1
	ctxVerifiedIdentity
)

// WithPeerIdentity attaches a PeerIdentity to ctx (used by ConnContext and tests).
func WithPeerIdentity(ctx context.Context, p *PeerIdentity) context.Context {
	return context.WithValue(ctx, ctxConnPeer, p)
}

func peerIdentityFromContext(ctx context.Context) *PeerIdentity {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(ctxConnPeer).(*PeerIdentity)
	return v
}

// VerifiedIdentity returns the authenticated PeerIdentity after auth middleware has approved it.
func VerifiedIdentity(ctx context.Context) (*PeerIdentity, bool) {
	if ctx == nil {
		return nil, false
	}
	v, ok := ctx.Value(ctxVerifiedIdentity).(*PeerIdentity)
	return v, ok && v != nil
}

// WithVerifiedIdentity attaches an already-verified PeerIdentity to ctx (for unit tests).
func WithVerifiedIdentity(ctx context.Context, p *PeerIdentity) context.Context {
	return context.WithValue(ctx, ctxVerifiedIdentity, p)
}

// Authorizer enforces deny-by-default authentication for both Unix socket
// peer credentials (SO_PEERCRED) and TLS/mTLS/bearer TCP connections.
type Authorizer struct {
	allowUnixRoot bool
	allowedGID    *uint32
	checkSuppGrp  bool
	requireMTLS   bool
	bearerToken   []byte
	lookupUIDFn   func(uid uint32) ([]uint32, error)
}

// AuthOptions configures an Authorizer.
type AuthOptions struct {
	UnixGroup       string
	UnixGIDOverride *uint32
	RequireMTLS     bool
	BearerTokenFile string
}

// NewAuthorizer validates auth configuration and builds an Authorizer.
func NewAuthorizer(opts AuthOptions) (*Authorizer, error) {
	a := &Authorizer{
		allowUnixRoot: true,
		checkSuppGrp:  true,
		requireMTLS:   opts.RequireMTLS,
		lookupUIDFn:   lookupSupplementaryGIDs,
	}

	if opts.UnixGIDOverride != nil {
		gid := *opts.UnixGIDOverride
		a.allowedGID = &gid
	} else if grpName := strings.TrimSpace(opts.UnixGroup); grpName != "" {
		if grp, err := user.LookupGroup(grpName); err == nil {
			if gid64, convErr := strconv.ParseUint(grp.Gid, 10, 32); convErr == nil {
				gid := uint32(gid64)
				a.allowedGID = &gid
			}
		}
	}

	if path := strings.TrimSpace(opts.BearerTokenFile); path != "" {
		clean := filepath.Clean(path)
		raw, err := os.ReadFile(clean)
		if err != nil {
			return nil, fmt.Errorf("read bearer token file %q: %w", clean, err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return nil, fmt.Errorf("bearer token file %q must not be empty", clean)
		}
		a.bearerToken = []byte(tok)
	}

	return a, nil
}

// Middleware enforces deny-by-default authentication before passing requests to next.
func (a *Authorizer) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ident, status, code, msg := a.authenticate(r)
		if code != "" {
			if status == http.StatusUnauthorized && len(a.bearerToken) > 0 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="strata"`)
			}
			WriteError(w, r, status, code, msg, nil)
			return
		}
		ctx := context.WithValue(r.Context(), ctxVerifiedIdentity, ident)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *Authorizer) authenticate(r *http.Request) (*PeerIdentity, int, string, string) {
	peer := peerIdentityFromContext(r.Context())
	if peer != nil && peer.Transport == "unix" {
		if !peer.HasUnixID {
			return nil, http.StatusUnauthorized, "unauthorized", "missing unix peer credentials"
		}
		if a.allowUnixRoot && peer.UID == 0 {
			return peer, http.StatusOK, "", ""
		}
		if a.allowedGID != nil {
			if peer.GID == *a.allowedGID {
				return peer, http.StatusOK, "", ""
			}
			if a.checkSuppGrp && a.lookupUIDFn != nil {
				if gids, err := a.lookupUIDFn(peer.UID); err == nil {
					for _, g := range gids {
						if g == *a.allowedGID {
							return peer, http.StatusOK, "", ""
						}
					}
				}
			}
		}
		return nil, http.StatusForbidden, "forbidden", "unix peer is not root or a member of the authorized group"
	}

	if r.TLS != nil {
		if !a.requireMTLS && len(a.bearerToken) == 0 {
			return nil, http.StatusUnauthorized, "unauthorized", "no TCP authentication policy configured"
		}
		subject := "tls"
		if a.requireMTLS {
			if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
				return nil, http.StatusUnauthorized, "unauthorized", "verified client certificate required"
			}
			subject = "mtls:" + r.TLS.VerifiedChains[0][0].Subject.CommonName
		}
		if len(a.bearerToken) > 0 {
			tok, ok := extractBearerToken(r.Header.Get("Authorization"))
			gotHash := sha256.Sum256([]byte(tok))
			wantHash := sha256.Sum256(a.bearerToken)
			if !ok || subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) != 1 {
				return nil, http.StatusUnauthorized, "unauthorized", "valid bearer token required"
			}
			if subject == "tls" {
				subject = "bearer"
			} else {
				subject += "+bearer"
			}
		}
		return &PeerIdentity{
			Transport: "tcp-tls",
			Subject:   subject,
		}, http.StatusOK, "", ""
	}

	return nil, http.StatusUnauthorized, "unauthorized", "authentication required"
}

func extractBearerToken(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", false
	}
	tok := strings.TrimSpace(header[len(prefix):])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func lookupSupplementaryGIDs(uid uint32) ([]uint32, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, err
	}
	rawGIDs, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	out := make([]uint32, 0, len(rawGIDs))
	for _, s := range rawGIDs {
		gid, err := strconv.ParseUint(s, 10, 32)
		if err == nil {
			out = append(out, uint32(gid))
		}
	}
	return out, nil
}

// BuildServerTLSConfig loads server cert/key and optional client CA for mTLS TCP.
func BuildServerTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("server TLS certificate and key paths are required")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Clean(certFile), filepath.Clean(keyFile))
	if err != nil {
		return nil, fmt.Errorf("load server TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.NoClientCert,
	}
	if strings.TrimSpace(clientCAFile) != "" {
		caPEM, err := os.ReadFile(filepath.Clean(clientCAFile))
		if err != nil {
			return nil, fmt.Errorf("read TLS client CA %q: %w", clientCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse TLS client CA %q: no valid PEM certificates found", clientCAFile)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}
