package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	upstreamDialTimeout   = 10 * time.Second
	upstreamCooldown      = 30 * time.Second
	maxTier1Attempts      = 2
	maxLocalTrackedHosts  = 500
)

var DefaultProxyBypassDomains = []string{
	// GitHub & GHCR bulk transfer hosts (+ api.github.com ad-hoc fallback on GH runner's own Azure IP;
	// curl GETs are transparently rewritten to SW_GITHUB_API_URL centralized token RPC)
	"github.com", "api.github.com", "codeload.github.com", "uploads.github.com", "*.githubusercontent.com", "ghcr.io", "*.ghcr.io",
	// Container registries
	"docker.io", "*.docker.io", "*.docker.com", "quay.io", "*.quay.io", "gcr.io", "*.gcr.io", "*.pkg.dev", "mcr.microsoft.com",
	// AI & package registries
	"huggingface.co", "*.huggingface.co", "*.hf.co", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
	// Public OSINT & DoH sources (leverage each GH runner's independent Azure IP)
	"crt.sh", "otx.alienvault.com", "urlscan.io",
	"web.archive.org", "*.archive.org", "index.commoncrawl.org", "*.commoncrawl.org", "dns.google", "cloudflare-dns.com",
	// Public frontend static library CDNs
	"cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "fonts.googleapis.com", "fonts.gstatic.com",
	// Download, media & static asset subdomain prefixes
	"downloads.*", "download.*", "dl.*", "releases.*", "release.*", "file.*", "files.*", "mirror.*", "mirrors.*", "archive.*",
	"media.*", "media-*.*", "video.*", "videos.*",
	"cdn.*", "cdn-*.*", "cdn?.*", "static.*", "static-*.*", "assets.*", "asset.*", "img.*", "images.*", "image.*", "fonts.*", "font.*",
	// Public CDN & object storage suffixes
	"*.cloudfront.net", "*.fastly.net", "*.akamaized.net", "*.akamaihd.net", "*.edgecastcdn.net", "*.azureedge.net",
	"*.blob.core.windows.net", "*.s3.amazonaws.com", "*.s3-*.amazonaws.com", "*.digitaloceanspaces.com", "*.backblazeb2.com",
	"*.r2.cloudflarestorage.com", "*.storage.googleapis.com", "storage.googleapis.com", "firestore.googleapis.com",
}

var hardBypassExcludedHosts = map[string]struct{}{}

func normalizeDomainPatterns(patterns []string) []string {
	seen := make(map[string]struct{}, len(patterns))
	out := make([]string, 0, len(patterns))
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// matchDomainGlob matches ASCII/UTF-8 lowercase hostnames against '*' (0+ chars) and '?' (1 char).
func matchDomainGlob(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

type bypassMatcher struct {
	exact     map[string]struct{}
	suffix    map[string]struct{} // matches subdomains only (e.g. "example.com" matches "a.example.com")
	wildcards []string            // glob patterns containing '*' or '?'
}

func newBypassMatcher(patterns []string) *bypassMatcher {
	m := &bypassMatcher{
		exact:  make(map[string]struct{}),
		suffix: make(map[string]struct{}),
	}
	for _, pat := range normalizeDomainPatterns(patterns) {
		if strings.HasPrefix(pat, ".") {
			// Surge DOMAIN-SET ".example.com" matches both root and any subdomain.
			base := strings.TrimPrefix(pat, ".")
			if base != "" && !strings.ContainsAny(base, "*?") {
				m.exact[base] = struct{}{}
				m.suffix[base] = struct{}{}
				continue
			}
		}
		if strings.HasPrefix(pat, "*.") {
			base := strings.TrimPrefix(pat, "*.")
			if base != "" && !strings.ContainsAny(base, "*?") {
				m.suffix[base] = struct{}{}
				continue
			}
		}
		if strings.ContainsAny(pat, "*?") {
			m.wildcards = append(m.wildcards, pat)
			continue
		}
		m.exact[pat] = struct{}{}
	}
	return m
}

func (m *bypassMatcher) Match(host string) bool {
	if m == nil || (len(m.exact) == 0 && len(m.suffix) == 0 && len(m.wildcards) == 0) {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	if _, excluded := hardBypassExcludedHosts[h]; excluded {
		return false
	}
	if _, ok := m.exact[h]; ok {
		return true
	}
	// Check parent labels for suffix match (O(labels), matches subdomains only).
	for idx := strings.IndexByte(h, '.'); idx != -1; {
		parent := h[idx+1:]
		if _, ok := m.suffix[parent]; ok {
			return true
		}
		next := strings.IndexByte(parent, '.')
		if next == -1 {
			break
		}
		idx += 1 + next
	}
	for _, wc := range m.wildcards {
		if matchDomainGlob(wc, h) {
			return true
		}
	}
	return false
}

func matchBypassDomain(host string, patterns []string) bool {
	return newBypassMatcher(patterns).Match(host)
}

type ProxyTrafficDelta struct {
	Socks5Bytes    int64            `json:"socks5Bytes"`
	DirectBytes    int64            `json:"directBytes"`
	Socks5Conns    int64            `json:"socks5Conns"`
	DirectConns    int64            `json:"directConns"`
	TopSocks5Hosts map[string]int64 `json:"topSocks5Hosts,omitempty"`
}

var (
	cgnatNet     = mustParseCIDR("100.64.0.0/10")
	benchmarkNet = mustParseCIDR("198.18.0.0/15")
)

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func isBlockedDirectHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	if h == "localhost" || h == "metadata" || h == "metadata.google.internal" || h == "instance-data" {
		return true
	}
	for _, suf := range []string{".localhost", ".local", ".internal", ".localdomain", ".orb.local"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

func isBlockedDirectIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if cgnatNet.Contains(ip) || benchmarkNet.Contains(ip) {
		return true
	}
	return false
}

// dialDirectSafe resolves destHost, rejects private/loopback/link-local/metadata IPs,
// and connects directly to a validated resolved IP to prevent SSRF and DNS rebinding.
func dialDirectSafe(ctx context.Context, destHost string, destPort int) (net.Conn, error) {
	if destHost == "" || destPort <= 0 || destPort > 65535 {
		return nil, errors.New("invalid destination host or port")
	}
	if isBlockedDirectHost(destHost) {
		return nil, fmt.Errorf("direct dial blocked for internal host %q", destHost)
	}

	dialer := &net.Dialer{Timeout: upstreamDialTimeout}
	if ip := net.ParseIP(destHost); ip != nil {
		if isBlockedDirectIP(ip) {
			return nil, fmt.Errorf("direct dial blocked for non-public IP %s", ip.String())
		}
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(destPort)))
	}

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, destHost)
	if err != nil {
		return nil, fmt.Errorf("direct DNS lookup failed for %q: %w", destHost, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("direct DNS lookup returned no IPs for %q", destHost)
	}
	for _, a := range addrs {
		if isBlockedDirectIP(a.IP) {
			return nil, fmt.Errorf("direct dial blocked: %q resolved to non-public IP %s", destHost, a.IP.String())
		}
	}

	var lastErr error
	for _, a := range addrs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(a.IP.String(), strconv.Itoa(destPort)))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("direct dial failed")
	}
	return nil, lastErr
}

type upstreamProxy struct {
	addr     string
	username string
	password string

	mu            sync.Mutex
	cooldownUntil time.Time
}

func parseUpstreamProxy(raw string) (*upstreamProxy, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return nil, fmt.Errorf("proxy url missing host or port")
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if len(user) > 255 || len(pass) > 255 {
		return nil, errors.New("SOCKS5 credentials exceed 255 bytes")
	}
	return &upstreamProxy{
		addr:     net.JoinHostPort(host, port),
		username: user,
		password: pass,
	}, nil
}

func (u *upstreamProxy) isCooledDown(now time.Time) bool {
	u.mu.Lock()
	cd := u.cooldownUntil
	u.mu.Unlock()
	return now.Before(cd)
}

func (u *upstreamProxy) markFailed(now time.Time) {
	u.mu.Lock()
	u.cooldownUntil = now.Add(upstreamCooldown)
	u.mu.Unlock()
}

func (u *upstreamProxy) markOK() {
	u.mu.Lock()
	u.cooldownUntil = time.Time{}
	u.mu.Unlock()
}

// dialUpstreamSOCKS5 connects to destHost:destPort via an RFC 1928/1929 SOCKS5 upstream (socks5h remote DNS).
func dialUpstreamSOCKS5(ctx context.Context, p *upstreamProxy, destHost string, destPort int) (net.Conn, error) {
	if destHost == "" || destPort <= 0 || destPort > 65535 {
		return nil, errors.New("invalid destination host or port")
	}
	dialer := &net.Dialer{Timeout: upstreamDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	cleanup := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(upstreamDialTimeout)
	}
	_ = conn.SetDeadline(deadline)

	// 1. Greeting
	var greeting []byte
	if p.username != "" || p.password != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return cleanup(err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return cleanup(err)
	}
	if methodResp[0] != 0x05 {
		return cleanup(fmt.Errorf("invalid SOCKS5 version 0x%02x", methodResp[0]))
	}
	switch methodResp[1] {
	case 0x00:
		// No auth
	case 0x02:
		if p.username == "" && p.password == "" {
			return cleanup(errors.New("SOCKS5 upstream requires username/password"))
		}
		authReq := make([]byte, 0, 3+len(p.username)+len(p.password))
		authReq = append(authReq, 0x01, byte(len(p.username)))
		authReq = append(authReq, p.username...)
		authReq = append(authReq, byte(len(p.password)))
		authReq = append(authReq, p.password...)
		if _, err := conn.Write(authReq); err != nil {
			return cleanup(err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return cleanup(err)
		}
		if authResp[1] != 0x00 {
			return cleanup(fmt.Errorf("SOCKS5 auth failed 0x%02x", authResp[1]))
		}
	default:
		return cleanup(fmt.Errorf("SOCKS5 auth method rejected 0x%02x", methodResp[1]))
	}

	// 2. CONNECT request
	req := make([]byte, 0, 7+len(destHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(destHost); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(destHost) > 255 {
			return cleanup(errors.New("destination hostname exceeds 255 bytes"))
		}
		req = append(req, 0x03, byte(len(destHost)))
		req = append(req, destHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(destPort))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return cleanup(err)
	}

	// 3. CONNECT reply
	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return cleanup(err)
	}
	if repHdr[0] != 0x05 {
		return cleanup(fmt.Errorf("invalid SOCKS5 reply version 0x%02x", repHdr[0]))
	}
	if repHdr[1] != 0x00 {
		return cleanup(fmt.Errorf("SOCKS5 connect failed 0x%02x", repHdr[1]))
	}
	var addrLen int
	switch repHdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return cleanup(err)
		}
		addrLen = int(lb[0])
	default:
		return cleanup(fmt.Errorf("unsupported SOCKS5 reply ATYP 0x%02x", repHdr[3]))
	}
	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return cleanup(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// LocalProxyForwarder runs loopback HTTP/CONNECT + SOCKS5 listeners backed by an upstream
// SOCKS5 pool with round-robin rotation, failover, and optional SSRF-guarded direct fallback.
type LocalProxyForwarder struct {
	mu                  sync.RWMutex
	upstreams           []*upstreamProxy
	allowDirectFallback bool
	bypassMatcher       *bypassMatcher
	directDialFn        func(ctx context.Context, host string, port int) (net.Conn, error)
	rr                  atomic.Uint64

	trafficMu    sync.Mutex
	socks5Bytes  int64
	directBytes  int64
	socks5Conns  int64
	directConns  int64
	socks5ByHost map[string]int64

	httpLn         net.Listener
	socksLn        net.Listener
	httpSrv        *http.Server
	plainTransport *http.Transport
	httpAddr       string
	socksAddr      string

	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewLocalProxyForwarder(urls []string) (*LocalProxyForwarder, error) {
	f := &LocalProxyForwarder{
		allowDirectFallback: false,
		bypassMatcher:       newBypassMatcher(DefaultProxyBypassDomains),
		directDialFn:        dialDirectSafe,
		socks5ByHost:        make(map[string]int64),
		stopCh:              make(chan struct{}),
	}
	if err := f.UpdateUpstreams(urls); err != nil {
		return nil, err
	}

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpLn.Close()
		return nil, err
	}
	f.httpLn = httpLn
	f.socksLn = socksLn
	f.httpAddr = httpLn.Addr().String()
	f.socksAddr = socksLn.Addr().String()
	f.plainTransport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, derr := parseHostPort(addr, 80)
			if derr != nil {
				return nil, derr
			}
			conn, _, dialErr := f.dialViaUpstreams(ctx, h, p)
			return conn, dialErr
		},
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		DisableKeepAlives:   false,
	}

	f.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(f.handleHTTP),
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() { _ = f.httpSrv.Serve(httpLn) }()
	go f.serveSOCKS5()
	return f, nil
}

func (f *LocalProxyForwarder) UpdateUpstreams(urls []string) error {
	parsed := make([]*upstreamProxy, 0, len(urls))
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, err := parseUpstreamProxy(raw)
		if err != nil {
			continue
		}
		parsed = append(parsed, p)
	}
	f.mu.Lock()
	f.upstreams = parsed
	f.mu.Unlock()
	if f.plainTransport != nil {
		f.plainTransport.CloseIdleConnections()
	}
	return nil
}

func (f *LocalProxyForwarder) SetAllowDirectFallback(allow bool) {
	f.mu.Lock()
	f.allowDirectFallback = allow
	f.mu.Unlock()
	if f.plainTransport != nil {
		f.plainTransport.CloseIdleConnections()
	}
}

func (f *LocalProxyForwarder) SetBypassDomains(domains []string) {
	matcher := newBypassMatcher(domains)
	f.mu.Lock()
	f.bypassMatcher = matcher
	f.mu.Unlock()
	if f.plainTransport != nil {
		f.plainTransport.CloseIdleConnections()
	}
}

func (f *LocalProxyForwarder) recordTraffic(host string, usedDirect bool, conns int64, nBytes int64) {
	f.trafficMu.Lock()
	defer f.trafficMu.Unlock()
	if usedDirect {
		f.directConns += conns
		if nBytes > 0 {
			f.directBytes += nBytes
		}
		return
	}
	f.socks5Conns += conns
	if nBytes > 0 {
		f.socks5Bytes += nBytes
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if h != "" {
			if _, ok := f.socks5ByHost[h]; ok || len(f.socks5ByHost) < maxLocalTrackedHosts {
				f.socks5ByHost[h] += nBytes
			}
		}
	}
}

func (f *LocalProxyForwarder) DrainTrafficSnapshot(topN int) *ProxyTrafficDelta {
	f.trafficMu.Lock()
	sBytes := f.socks5Bytes
	dBytes := f.directBytes
	sConns := f.socks5Conns
	dConns := f.directConns
	hostMap := f.socks5ByHost
	if sBytes == 0 && dBytes == 0 && sConns == 0 && dConns == 0 {
		f.trafficMu.Unlock()
		return nil
	}
	f.socks5Bytes = 0
	f.directBytes = 0
	f.socks5Conns = 0
	f.directConns = 0
	f.socks5ByHost = make(map[string]int64)
	f.trafficMu.Unlock()

	if topN <= 0 {
		topN = 20
	}
	var topHosts map[string]int64
	if len(hostMap) > 0 {
		type kv struct {
			h string
			b int64
		}
		items := make([]kv, 0, len(hostMap))
		for h, b := range hostMap {
			if b > 0 {
				items = append(items, kv{h: h, b: b})
			}
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].b != items[j].b {
				return items[i].b > items[j].b
			}
			return items[i].h < items[j].h
		})
		if len(items) > topN {
			items = items[:topN]
		}
		if len(items) > 0 {
			topHosts = make(map[string]int64, len(items))
			for _, it := range items {
				topHosts[it.h] = it.b
			}
		}
	}
	return &ProxyTrafficDelta{
		Socks5Bytes:    sBytes,
		DirectBytes:    dBytes,
		Socks5Conns:    sConns,
		DirectConns:    dConns,
		TopSocks5Hosts: topHosts,
	}
}

func (f *LocalProxyForwarder) dialDirect(ctx context.Context, destHost string, destPort int) (net.Conn, error) {
	f.mu.RLock()
	fn := f.directDialFn
	f.mu.RUnlock()
	if fn == nil {
		fn = dialDirectSafe
	}
	return fn(ctx, destHost, destPort)
}

func (f *LocalProxyForwarder) HTTPProxyURL() string {
	return "http://" + f.httpAddr
}

func (f *LocalProxyForwarder) SOCKS5ProxyURL() string {
	return "socks5h://" + f.socksAddr
}

func (f *LocalProxyForwarder) Close() {
	f.stopOnce.Do(func() {
		close(f.stopCh)
		if f.plainTransport != nil {
			f.plainTransport.CloseIdleConnections()
		}
		if f.httpSrv != nil {
			_ = f.httpSrv.Close()
		}
		if f.httpLn != nil {
			_ = f.httpLn.Close()
		}
		if f.socksLn != nil {
			_ = f.socksLn.Close()
		}
	})
}

// dialViaUpstreams dials through configured Tier 1 SOCKS5 upstreams, bypassing SOCKS5
// via SSRF-guarded direct connection for configured public high-volume bypass domains,
// and falling back to direct when allowDirectFallback is enabled.
// Returns (conn, usedDirect, err).
func (f *LocalProxyForwarder) dialViaUpstreams(ctx context.Context, destHost string, destPort int) (net.Conn, bool, error) {
	if IsSanctionedHost(destHost) {
		return nil, false, errors.New("blocked: sanctioned jurisdiction domain")
	}
	f.mu.RLock()
	list := f.upstreams
	allowDirect := f.allowDirectFallback
	matcher := f.bypassMatcher
	f.mu.RUnlock()

	if matcher.Match(destHost) {
		conn, err := f.dialDirect(ctx, destHost, destPort)
		return conn, true, err
	}

	if len(list) == 0 {
		if allowDirect {
			conn, err := f.dialDirect(ctx, destHost, destPort)
			return conn, true, err
		}
		return nil, false, errors.New("fail-closed: no upstream proxies configured")
	}

	n := len(list)
	start := int((f.rr.Add(1) - 1) % uint64(n))
	now := time.Now()

	healthy := make([]*upstreamProxy, 0, n)
	cooled := make([]*upstreamProxy, 0, n)
	for i := 0; i < n; i++ {
		p := list[(start+i)%n]
		if p.isCooledDown(now) {
			cooled = append(cooled, p)
		} else {
			healthy = append(healthy, p)
		}
	}

	var order []*upstreamProxy
	if allowDirect {
		// Try at most maxTier1Attempts healthy proxies (skipping cooled-down ones), then fall back to direct.
		limit := len(healthy)
		if limit > maxTier1Attempts {
			limit = maxTier1Attempts
		}
		order = healthy[:limit]
	} else {
		// Fail-closed mode: try healthy upstreams first, then cooled-down upstreams as last resort; NEVER direct.
		order = append(healthy, cooled...)
	}

	var lastErr error
	for _, p := range order {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		dialCtx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
		conn, err := dialUpstreamSOCKS5(dialCtx, p, destHost, destPort)
		cancel()
		if err == nil {
			p.markOK()
			return conn, false, nil
		}
		p.markFailed(time.Now())
		lastErr = err
	}
	if allowDirect {
		conn, err := f.dialDirect(ctx, destHost, destPort)
		return conn, true, err
	}
	if lastErr == nil {
		lastErr = errors.New("all upstream proxies failed")
	}
	return nil, false, fmt.Errorf("fail-closed: all %d upstream proxies failed: %w", len(order), lastErr)
}

func parseHostPort(hostport string, defaultPort int) (string, int, error) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		pn, err := strconv.Atoi(p)
		if err != nil || pn <= 0 || pn > 65535 {
			return "", 0, errors.New("invalid port")
		}
		return h, pn, nil
	}
	return strings.Trim(hostport, "[]"), defaultPort, nil
}

func (f *LocalProxyForwarder) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		host, port, err := parseHostPort(r.Host, 443)
		if err != nil || host == "" {
			http.Error(w, "bad target host", http.StatusBadRequest)
			return
		}
		if IsSanctionedHost(host) {
			http.Error(w, "blocked: sanctioned jurisdiction domain", http.StatusForbidden)
			return
		}
		upConn, usedDirect, err := f.dialViaUpstreams(r.Context(), host, port)
		if err != nil {
			http.Error(w, "upstream proxy unavailable", http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upConn.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, bufRW, err := hj.Hijack()
		if err != nil {
			_ = upConn.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		nBytes := relayBidirectional(clientConn, bufRW.Reader, upConn)
		f.recordTraffic(host, usedDirect, 1, nBytes)
		return
	}

	// Plain HTTP proxy request (reuses pooled keep-alive transport per host)
	targetURL := r.URL
	if targetURL.Scheme == "" {
		targetURL.Scheme = "http"
	}
	if targetURL.Host == "" {
		targetURL.Host = r.Host
	}
	plainHost, _, _ := parseHostPort(targetURL.Host, 80)
	if IsSanctionedHost(plainHost) {
		http.Error(w, "blocked: sanctioned jurisdiction domain", http.StatusForbidden)
		return
	}
	f.mu.RLock()
	plainUsedDirect := f.bypassMatcher.Match(plainHost) || (len(f.upstreams) == 0 && f.allowDirectFallback)
	f.mu.RUnlock()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	resp, err := f.plainTransport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream proxy unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	copied, _ := io.Copy(w, resp.Body)
	if r.ContentLength > 0 {
		copied += r.ContentLength
	}
	f.recordTraffic(plainHost, plainUsedDirect, 1, copied)
}

func (f *LocalProxyForwarder) serveSOCKS5() {
	for {
		conn, err := f.socksLn.Accept()
		if err != nil {
			select {
			case <-f.stopCh:
				return
			default:
				continue
			}
		}
		go f.handleSOCKS5Conn(conn)
	}
}

func (f *LocalProxyForwarder) handleSOCKS5Conn(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	// Accept no-auth on loopback
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(client, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // Only CONNECT
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var destHost string
	switch reqHdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		destHost = net.IP(ip[:]).String()
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(client, lb[:]); err != nil {
			return
		}
		hostBytes := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(client, hostBytes); err != nil {
			return
		}
		destHost = string(hostBytes)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		destHost = net.IP(ip[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	destPort := int(binary.BigEndian.Uint16(portBuf[:]))
	if IsSanctionedHost(destHost) {
		_, _ = client.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	upConn, usedDirect, err := f.dialViaUpstreams(ctx, destHost, destPort)
	cancel()
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = upConn.Close()
		return
	}
	_ = client.SetDeadline(time.Time{})
	nBytes := relayBidirectional(client, nil, upConn)
	f.recordTraffic(destHost, usedDirect, 1, nBytes)
}

func relayBidirectional(client net.Conn, clientReader *bufio.Reader, upstream net.Conn) int64 {
	defer client.Close()
	defer upstream.Close()
	var total atomic.Int64
	done := make(chan struct{}, 2)
	go func() {
		var r io.Reader = client
		if clientReader != nil {
			r = clientReader
		}
		n, _ := io.Copy(upstream, r)
		total.Add(n)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(client, upstream)
		total.Add(n)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	return total.Load()
}
