package hooks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jklqw/strata/internal/config"
)

var (
	// ErrSSRFBlocked indicates a hook URL or resolved target IP violates SSRF network policy.
	ErrSSRFBlocked = errors.New("hooks: destination blocked by SSRF policy")
	// ErrInsecureScheme indicates an http:// URL was rejected because destination is not explicitly allow-listed.
	ErrInsecureScheme = errors.New("hooks: http scheme requires explicit allow-list entry (https required by default)")
	// ErrRedirectBlocked indicates the hook endpoint responded with an HTTP redirect, which is refused.
	ErrRedirectBlocked = errors.New("hooks: HTTP redirects are prohibited for webhooks")
	// ErrResponseTooLarge indicates the webhook response exceeded hooks.max_response_bytes.
	ErrResponseTooLarge = errors.New("hooks: response body exceeded maximum allowed bytes")

	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	thisNetPrefix     = netip.MustParsePrefix("0.0.0.0/8")
	ietfProtoPrefix   = netip.MustParsePrefix("192.0.0.0/24")
	benchPrefix       = netip.MustParsePrefix("198.18.0.0/15")
	reservedPrefix    = netip.MustParsePrefix("240.0.0.0/4")
	teredoPrefix      = netip.MustParsePrefix("2001::/32")
	sixToFourPrefix   = netip.MustParsePrefix("2002::/16")
	nat64WellKnown    = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local        = netip.MustParsePrefix("64:ff9b:1::/48")
	siteLocalV6       = netip.MustParsePrefix("fec0::/10")
	discardV6         = netip.MustParsePrefix("100::/64")
	linkLocalV4       = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalV6       = netip.MustParsePrefix("fe80::/10")
	alibabaMetaV4     = netip.MustParseAddr("100.100.100.200")
	awsIMDSv2IPv6Meta = netip.MustParseAddr("fd00:ec2::254")
)

// IPResolver abstracts DNS lookups for deterministic rebinding and negative SSRF tests.
type IPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// PolicyOptions configures webhook URL/network SSRF validation and HTTP transport bounds.
type PolicyOptions struct {
	AllowCIDRs            []string
	AllowHosts            []string
	BlockedBridgeCIDRs    []string
	HostAddrsFunc         func() ([]netip.Addr, error)
	Resolver              IPResolver
	CAFile                string
	MaxResponseBytes      int64
	OverallTimeout        time.Duration
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
}

// Policy enforces URL, scheme, DNS-rebinding, SSRF IP-range, redirect, TLS, and response-size rules.
type Policy struct {
	allowCIDRs            []netip.Prefix
	allowHosts            map[string]struct{}
	blockedBridgeCIDRs    []netip.Prefix
	hostAddrsFunc         func() ([]netip.Addr, error)
	resolver              IPResolver
	tlsConfig             *tls.Config
	maxResponseBytes      int64
	overallTimeout        time.Duration
	dialTimeout           time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
}

// NewPolicyFromConfig builds an SSRF Policy from daemon HooksConfig and NetConfig.
func NewPolicyFromConfig(hcfg config.HooksConfig, bridgeCIDR string) (*Policy, error) {
	var bridge []string
	if strings.TrimSpace(bridgeCIDR) != "" {
		bridge = []string{bridgeCIDR}
	}
	return NewPolicy(PolicyOptions{
		AllowCIDRs:         hcfg.AllowCIDRs,
		AllowHosts:         hcfg.AllowHosts,
		BlockedBridgeCIDRs: bridge,
		CAFile:             hcfg.CAFile,
		MaxResponseBytes:   hcfg.MaxResponseBytes,
		OverallTimeout:     hcfg.Timeout.Std(),
	})
}

// NewPolicy constructs a hardened SSRF Policy.
func NewPolicy(opts PolicyOptions) (*Policy, error) {
	p := &Policy{
		allowHosts:            make(map[string]struct{}, len(opts.AllowHosts)),
		hostAddrsFunc:         opts.HostAddrsFunc,
		resolver:              opts.Resolver,
		maxResponseBytes:      opts.MaxResponseBytes,
		overallTimeout:        opts.OverallTimeout,
		dialTimeout:           opts.DialTimeout,
		tlsHandshakeTimeout:   opts.TLSHandshakeTimeout,
		responseHeaderTimeout: opts.ResponseHeaderTimeout,
	}
	if p.hostAddrsFunc == nil {
		p.hostAddrsFunc = systemHostAddrs
	}
	if p.resolver == nil {
		p.resolver = net.DefaultResolver
	}
	if p.maxResponseBytes <= 0 {
		p.maxResponseBytes = 64 * 1024
	}
	if p.overallTimeout <= 0 {
		p.overallTimeout = 120 * time.Second
	}
	if p.dialTimeout <= 0 || p.dialTimeout > p.overallTimeout {
		p.dialTimeout = minDuration(5*time.Second, p.overallTimeout)
	}
	if p.tlsHandshakeTimeout <= 0 || p.tlsHandshakeTimeout > p.overallTimeout {
		p.tlsHandshakeTimeout = minDuration(5*time.Second, p.overallTimeout)
	}
	if p.responseHeaderTimeout <= 0 || p.responseHeaderTimeout > p.overallTimeout {
		p.responseHeaderTimeout = minDuration(15*time.Second, p.overallTimeout)
	}

	for _, raw := range opts.BlockedBridgeCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid bridge CIDR %q: %w", raw, err)
		}
		p.blockedBridgeCIDRs = append(p.blockedBridgeCIDRs, pfx.Masked())
	}
	if errs := config.ValidateHooksAllowlist(opts.AllowCIDRs, opts.AllowHosts, opts.BlockedBridgeCIDRs...); len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	for _, raw := range opts.AllowCIDRs {
		pfx, _ := netip.ParsePrefix(strings.TrimSpace(raw))
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		p.allowCIDRs = append(p.allowCIDRs, pfx.Masked())
	}
	for _, raw := range opts.AllowHosts {
		p.allowHosts[normalizeHost(raw)] = struct{}{}
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if strings.TrimSpace(opts.CAFile) != "" {
		pemBytes, err := os.ReadFile(opts.CAFile) // #nosec G304 -- operator-configured hooks.ca_file path
		if err != nil {
			return nil, fmt.Errorf("read hooks.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("hooks.ca_file contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	p.tlsConfig = tlsCfg
	return p, nil
}

// ValidateURL checks hook URL scheme, host, absence of userinfo/control chars, and literal IP policy.
func (p *Policy) ValidateURL(rawURL string) (*url.URL, error) {
	if rawURL == "" {
		return nil, fmt.Errorf("%w: empty hook URL", ErrSSRFBlocked)
	}
	if rawURL != strings.TrimSpace(rawURL) || strings.ContainsAny(rawURL, "\r\n\x00\t") {
		return nil, fmt.Errorf("%w: URL contains invalid whitespace or control characters", ErrSSRFBlocked)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL: %w", ErrSSRFBlocked, err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: URL userinfo is prohibited", ErrSSRFBlocked)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrSSRFBlocked, u.Scheme)
	}
	host := normalizeHost(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrSSRFBlocked)
	}
	if config.IsNonCanonicalIPLiteral(host) {
		return nil, fmt.Errorf("%w: non-canonical IP address spelling %q", ErrSSRFBlocked, host)
	}
	if portStr := u.Port(); portStr != "" {
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid TCP port %q", ErrSSRFBlocked, portStr)
		}
	}

	ip, ipErr := netip.ParseAddr(host)
	if ipErr == nil {
		if err := p.CheckIP(host, ip); err != nil {
			return nil, err
		}
	}

	if scheme == "http" && !p.isExplicitlyAllowedForHTTP(host, ip, ipErr == nil) {
		return nil, ErrInsecureScheme
	}
	return u, nil
}

func (p *Policy) isExplicitlyAllowedForHTTP(host string, literalIP netip.Addr, isIP bool) bool {
	if p.isHostAllowListed(host) {
		return true
	}
	if isIP && p.inAllowCIDRs(literalIP.Unmap()) {
		return true
	}
	return false
}

func (p *Policy) isHostAllowListed(host string) bool {
	_, ok := p.allowHosts[normalizeHost(host)]
	return ok
}

func (p *Policy) inAllowCIDRs(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, pfx := range p.allowCIDRs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckIP enforces fail-closed SSRF IP filtering across IPv4, IPv6, IPv4-mapped, 6to4, NAT64,
// Teredo, Strata bridge ranges, and local host interface addresses.
func (p *Policy) CheckIP(host string, ip netip.Addr) error {
	if !ip.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrSSRFBlocked)
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || thisNetPrefix.Contains(ip) {
		return fmt.Errorf("%w: %s is unspecified or multicast", ErrSSRFBlocked, ip)
	}
	if ip.Is4() && ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fmt.Errorf("%w: %s is broadcast", ErrSSRFBlocked, ip)
	}

	// Unwrap IPv6 transition/tunnel mechanisms before evaluating explicit exceptions so
	// wrapped private/metadata targets (6to4 / NAT64 / Teredo) cannot slip past outer prefixes.
	if ip.Is6() {
		a := ip.As16()
		if sixToFourPrefix.Contains(ip) {
			emb := netip.AddrFrom4([4]byte{a[2], a[3], a[4], a[5]})
			if err := p.checkIPDirect(host, emb); err != nil {
				return fmt.Errorf("%w (6to4 embedded %s): %w", ErrSSRFBlocked, emb, err)
			}
		}
		if nat64WellKnown.Contains(ip) || nat64Local.Contains(ip) {
			emb := netip.AddrFrom4([4]byte{a[12], a[13], a[14], a[15]})
			if err := p.checkIPDirect(host, emb); err != nil {
				return fmt.Errorf("%w (NAT64 embedded %s): %w", ErrSSRFBlocked, emb, err)
			}
		}
		if teredoPrefix.Contains(ip) {
			emb := netip.AddrFrom4([4]byte{a[12] ^ 0xff, a[13] ^ 0xff, a[14] ^ 0xff, a[15] ^ 0xff})
			if !p.inAllowCIDRs(ip) {
				return fmt.Errorf("%w: Teredo IPv6 %s (embedded %s) is blocked", ErrSSRFBlocked, ip, emb)
			}
		}
	}

	return p.checkIPDirect(host, ip)
}

func (p *Policy) checkIPDirect(host string, ip netip.Addr) error {
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || thisNetPrefix.Contains(ip) {
		return fmt.Errorf("%w: %s is non-routable", ErrSSRFBlocked, ip)
	}
	// Never allow Strata bridge ranges, link-local, metadata, or site-local/discard ranges,
	// even if allow_cidrs / allow_hosts are configured.
	for _, bPfx := range p.blockedBridgeCIDRs {
		if bPfx.Contains(ip) {
			return fmt.Errorf("%w: %s falls inside Strata sandbox bridge %s", ErrSSRFBlocked, ip, bPfx)
		}
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || linkLocalV4.Contains(ip) || linkLocalV6.Contains(ip) ||
		ip == alibabaMetaV4 || ip == awsIMDSv2IPv6Meta || siteLocalV6.Contains(ip) || discardV6.Contains(ip) {
		return fmt.Errorf("%w: %s is link-local, metadata, or site-local/discard", ErrSSRFBlocked, ip)
	}
	if ietfProtoPrefix.Contains(ip) || benchPrefix.Contains(ip) || reservedPrefix.Contains(ip) {
		return fmt.Errorf("%w: %s is reserved", ErrSSRFBlocked, ip)
	}

	if p.inAllowCIDRs(ip) {
		return nil
	}

	if p.isHostAllowListed(host) {
		return nil
	}

	if ip.IsLoopback() || ip.IsPrivate() || cgnatPrefix.Contains(ip) {
		return fmt.Errorf("%w: %s is loopback/private/CGNAT", ErrSSRFBlocked, ip)
	}

	if p.hostAddrsFunc != nil {
		hostAddrs, err := p.hostAddrsFunc()
		if err != nil {
			return fmt.Errorf("%w: enumerate host addresses failed: %w", ErrSSRFBlocked, err)
		}
		for _, ha := range hostAddrs {
			if ha.Unmap() == ip {
				return fmt.Errorf("%w: %s matches local host interface address", ErrSSRFBlocked, ip)
			}
		}
	}
	return nil
}

// NewHTTPClient returns an HTTP client bound to single-step DNS+Control validation,
// no environment proxies, no redirects, tight timeouts, TLS >= 1.2, and disable keepalives.
func (p *Policy) NewHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 nil, // Never read HTTP_PROXY/HTTPS_PROXY from environment.
		DialContext:           p.dialContext,
		TLSClientConfig:       p.tlsConfig.Clone(),
		TLSHandshakeTimeout:   p.tlsHandshakeTimeout,
		ResponseHeaderTimeout: p.responseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          0,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   p.overallTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
}

// dialContext resolves DNS once, checks EVERY resolved IP against SSRF policy, and dials ONLY the validated literal IP
// with net.Dialer.Control verifying the exact connect(2) target address against SSRF policy in the same flow.
func (p *Policy) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", ErrSSRFBlocked, network)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid target address %q", ErrSSRFBlocked, addr)
	}
	host = normalizeHost(host)
	if config.IsNonCanonicalIPLiteral(host) {
		return nil, fmt.Errorf("%w: non-canonical IP address spelling %q", ErrSSRFBlocked, host)
	}

	var ips []netip.Addr
	if literal, lErr := netip.ParseAddr(host); lErr == nil {
		ips = []netip.Addr{literal}
	} else {
		ips, err = p.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve hook host %q: %w", host, err)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: DNS lookup returned no addresses for %q", ErrSSRFBlocked, host)
	}

	validIPs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if err := p.CheckIP(host, ip); err != nil {
			return nil, err
		}
		validIPs = append(validIPs, ip.Unmap())
	}

	dialer := &net.Dialer{
		Timeout: p.dialTimeout,
		Control: func(_ string, targetAddr string, _ syscall.RawConn) error {
			tHost, _, sErr := net.SplitHostPort(targetAddr)
			if sErr != nil {
				return fmt.Errorf("%w: control check bad addr %q", ErrSSRFBlocked, targetAddr)
			}
			dialIP, pErr := netip.ParseAddr(normalizeHost(tHost))
			if pErr != nil {
				return fmt.Errorf("%w: control check non-IP target %q", ErrSSRFBlocked, tHost)
			}
			return p.CheckIP(host, dialIP)
		},
	}

	var lastErr error
	for _, ip := range validIPs {
		dialNet := "tcp4"
		if ip.Is6() {
			dialNet = "tcp6"
		}
		conn, dErr := dialer.DialContext(ctx, dialNet, net.JoinHostPort(ip.String(), port))
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, lastErr
}

func systemHostAddrs() ([]netip.Addr, error) {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ifAddrs))
	for _, a := range ifAddrs {
		switch v := a.(type) {
		case *net.IPNet:
			if addr, ok := netip.AddrFromSlice(v.IP); ok {
				out = append(out, addr.Unmap())
			}
		case *net.IPAddr:
			if addr, ok := netip.AddrFromSlice(v.IP); ok {
				out = append(out, addr.Unmap())
			}
		}
	}
	return out, nil
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
