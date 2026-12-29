package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// startMockSOCKS5 starts a minimal RFC 1928/1929 SOCKS5 server that records how many connections it served.
func startMockSOCKS5(t *testing.T, wantUser, wantPass string, hits *atomic.Int64) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if wantUser != "" {
					_, _ = conn.Write([]byte{0x05, 0x02})
					var ah [2]byte
					if _, err := io.ReadFull(conn, ah[:]); err != nil {
						return
					}
					ub := make([]byte, int(ah[1]))
					if _, err := io.ReadFull(conn, ub); err != nil {
						return
					}
					var pl [1]byte
					if _, err := io.ReadFull(conn, pl[:]); err != nil {
						return
					}
					pb := make([]byte, int(pl[0]))
					if _, err := io.ReadFull(conn, pb); err != nil {
						return
					}
					if string(ub) != wantUser || string(pb) != wantPass {
						_, _ = conn.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = conn.Write([]byte{0x01, 0x00})
				} else {
					_, _ = conn.Write([]byte{0x05, 0x00})
				}

				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					return
				}
				var host string
				switch reqHdr[3] {
				case 0x01:
					var ip [4]byte
					_, _ = io.ReadFull(conn, ip[:])
					host = net.IP(ip[:]).String()
				case 0x03:
					var lb [1]byte
					_, _ = io.ReadFull(conn, lb[:])
					hb := make([]byte, int(lb[0]))
					_, _ = io.ReadFull(conn, hb)
					host = string(hb)
				default:
					return
				}
				var pbuf [2]byte
				_, _ = io.ReadFull(conn, pbuf[:])
				port := int(binary.BigEndian.Uint16(pbuf[:]))
				dst, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				hits.Add(1)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				relayBidirectional(conn, nil, dst)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestLocalProxyForwarderRotationFailoverAndFailClosed(t *testing.T) {
	// Target HTTP server
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer target.Close()

	var hits1, hits2 atomic.Int64
	addr1, close1 := startMockSOCKS5(t, "u1", "p1", &hits1)
	defer close1()
	addr2, close2 := startMockSOCKS5(t, "u2", "p2", &hits2)
	defer close2()

	// Include one dead upstream + two live upstreams
	fwd, err := NewLocalProxyForwarder([]string{
		"socks5h://u1:p1@" + addr1,
		"socks5h://u2:p2@" + addr2,
		"socks5h://dead:dead@127.0.0.1:1",
	})
	if err != nil {
		t.Fatalf("NewLocalProxyForwarder: %v", err)
	}
	defer fwd.Close()

	proxyURL, _ := url.Parse(fwd.HTTPProxyURL())
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	for i := 0; i < 6; i++ {
		req, _ := http.NewRequest(http.MethodGet, target.URL, nil)
		req.Header.Set("Connection", "close")
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("req %d failed: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "proxied-ok" {
			t.Fatalf("unexpected response %d %q", resp.StatusCode, string(body))
		}
	}
	if hits1.Load() == 0 || hits2.Load() == 0 {
		t.Fatalf("expected round-robin across both live upstreams, got hits1=%d hits2=%d", hits1.Load(), hits2.Load())
	}

	// Now kill all live upstreams and verify strict fail-closed when allowDirectFallback=false
	fwd.SetAllowDirectFallback(false)
	close1()
	close2()
	resp, err := cli.Get(target.URL)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatalf("expected fail-closed (502 or error), but request succeeded directly with 200")
		}
	}
}

func TestLocalProxyForwarderDirectFallbackAndMaxAttempts(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct-ok"))
	}))
	defer target.Close()

	// Create 4 dead upstreams that immediately refuse connections, and a counter to verify
	// direct fallback happens after at most maxTier1Attempts (2) failed proxies.
	var directCalls atomic.Int64
	fwd, err := NewLocalProxyForwarder([]string{
		"socks5h://u:p@127.0.0.1:1",
		"socks5h://u:p@127.0.0.1:2",
		"socks5h://u:p@127.0.0.1:3",
		"socks5h://u:p@127.0.0.1:4",
	})
	if err != nil {
		t.Fatalf("NewLocalProxyForwarder: %v", err)
	}
	defer fwd.Close()

	// Test hook: allow dialing localhost httptest server while counting direct fallbacks.
	fwd.mu.Lock()
	fwd.directDialFn = func(ctx context.Context, host string, port int) (net.Conn, error) {
		directCalls.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	fwd.mu.Unlock()

	proxyURL, _ := url.Parse(fwd.HTTPProxyURL())
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	resp, err := cli.Get(target.URL)
	if err != nil {
		t.Fatalf("expected direct fallback to succeed, got err: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "direct-ok" {
		t.Fatalf("unexpected direct fallback response: %d %q", resp.StatusCode, string(body))
	}
	if directCalls.Load() != 1 {
		t.Fatalf("expected 1 direct dial call, got %d", directCalls.Load())
	}

	// Verify only 2 upstreams were cooled down (not all 4), proving maxTier1Attempts=2 cap.
	cooled := 0
	now := time.Now()
	fwd.mu.RLock()
	for _, u := range fwd.upstreams {
		if u.isCooledDown(now) {
			cooled++
		}
	}
	fwd.mu.RUnlock()
	if cooled != maxTier1Attempts {
		t.Fatalf("expected exactly %d upstreams attempted/cooled, got %d", maxTier1Attempts, cooled)
	}

	// Empty proxy list (pool cleared by hub) -> goes straight to direct
	_ = fwd.UpdateUpstreams(nil)
	resp2, err := cli.Get(target.URL)
	if err != nil {
		t.Fatalf("expected empty-pool direct dial to succeed, got err: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != 200 || directCalls.Load() != 2 {
		t.Fatalf("expected 200 and 2 direct calls, got status=%d calls=%d", resp2.StatusCode, directCalls.Load())
	}
}

func TestDialDirectSafeBlocksPrivateAndMetadata(t *testing.T) {
	blockedHosts := []string{
		"localhost",
		"sub.localhost",
		"metadata.google.internal",
		"foo.internal",
		"foo.local",
		"egress.scopeweaver-local.orb.local",
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	}
	ctx := context.Background()
	for _, h := range blockedHosts {
		conn, err := dialDirectSafe(ctx, h, 80)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected dialDirectSafe to block %q, but it succeeded", h)
		}
	}
	if isBlockedDirectIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("expected public IP 1.1.1.1 to be allowed")
	}
	if isBlockedDirectIP(net.ParseIP("2606:4700:4700::1111")) {
		t.Fatal("expected public IPv6 to be allowed")
	}
}

func TestWorkerAlwaysInjectsLocalProxyEvenWithZeroUpstreams(t *testing.T) {
	w := NewWorker(LoadConfig())
	defer w.Stop()

	res := w.RunJob(JobPayload{
		Script:     `echo "HTTP=$HTTP_PROXY ALL=$ALL_PROXY"`,
		TimeoutSec: 10,
	})
	if !res.OK {
		t.Fatalf("RunJob failed: %+v", res)
	}
	if !strings.Contains(res.Output, "HTTP=http://127.0.0.1:") || !strings.Contains(res.Output, "ALL=socks5h://127.0.0.1:") {
		t.Fatalf("expected loopback proxy env vars even before config push, got %q", res.Output)
	}

	// Clearing proxies via empty config push must keep forwarder running
	allow := true
	w.ApplyProxyConfig(nil, &allow, nil)
	res2 := w.RunJob(JobPayload{
		Script:     `echo "HTTP=$HTTP_PROXY"`,
		TimeoutSec: 10,
	})
	if !res2.OK || !strings.Contains(res2.Output, "HTTP=http://127.0.0.1:") {
		t.Fatalf("expected loopback proxy env after empty config push, got %+v", res2)
	}
}

func TestWorkerInjectsLocalProxyEnvWithoutCredentials(t *testing.T) {
	w := NewWorker(LoadConfig())
	defer w.Stop()
	w.ApplyProxies([]string{"socks5h://secretuser:secretpass@127.0.0.1:1"})

	res := w.RunJob(JobPayload{
		Script:     `echo "HTTP=$HTTP_PROXY ALL=$ALL_PROXY"`,
		TimeoutSec: 10,
	})
	if !res.OK {
		t.Fatalf("RunJob failed: %+v", res)
	}
	if !strings.Contains(res.Output, "HTTP=http://127.0.0.1:") || !strings.Contains(res.Output, "ALL=socks5h://127.0.0.1:") {
		t.Fatalf("expected loopback proxy env vars, got %q", res.Output)
	}
	if strings.Contains(res.Output, "secretuser") || strings.Contains(res.Output, "secretpass") {
		t.Fatalf("upstream proxy credentials leaked into child env: %q", res.Output)
	}
}

func TestMatchBypassDomain(t *testing.T) {
	pats := normalizeDomainPatterns(DefaultProxyBypassDomains)
	shouldMatch := []string{
		"github.com",
		"CODELOAD.GITHUB.COM",
		"raw.githubusercontent.com",
		"objects.githubusercontent.com.",
		"ghcr.io",
		"registry-1.docker.io",
		"cdn-lfs.hf.co",
		"web.archive.org",
		"cdn.jsdelivr.net",
		"downloads.marketplace.jetbrains.com",
		"downloads.mspilot.io",
		"videos.autopallet.bot",
		"dl.example.org",
	}
	for _, h := range shouldMatch {
		if !matchBypassDomain(h, pats) {
			t.Errorf("expected %q to match bypass domains", h)
		}
	}
	shouldNotMatch := []string{
		"api.github.com",
		"crt.sh",
		"otx.alienvault.com",
		"urlscan.io",
		"evilgithub.com",
		"target.github.io",
		"example.com",
		"1.2.3.4",
		"127.0.0.1",
		"my-app.pages.dev",
	}
	for _, h := range shouldNotMatch {
		if matchBypassDomain(h, pats) {
			t.Errorf("expected %q NOT to match bypass domains", h)
		}
	}

	// Verify Surge ".example.com" root+subdomain, DOMAIN-WILDCARD globs, and hard-exclude override
	m := newBypassMatcher([]string{
		".r2.dev",
		"*.s3.*.backblazeb2.com",
		"ftp.??.debian.org",
		"*.github.com", // even if explicitly passed, api.github.com must stay excluded
	})
	for _, h := range []string{"r2.dev", "pub-123.r2.dev", "bucket.s3.us-west-004.backblazeb2.com", "ftp.us.debian.org"} {
		if !m.Match(h) {
			t.Errorf("expected %q to match Surge/glob rules", h)
		}
	}
	for _, h := range []string{"api.github.com", "ftp.usa.debian.org", "notr2.dev"} {
		if m.Match(h) {
			t.Errorf("expected %q NOT to match Surge/glob/hard-exclude rules", h)
		}
	}
}

func TestProxyBypassAndTrafficStats(t *testing.T) {
	// Start an HTTP echo server on loopback
	echoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello-bypass-world"))
	}))
	defer echoSrv.Close()
	echoAddr := strings.TrimPrefix(echoSrv.URL, "http://")

	// Start forwarder with a dead SOCKS5 upstream and allowDirectFallback=false (fail-closed)
	fwd, err := NewLocalProxyForwarder([]string{"socks5h://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("NewLocalProxyForwarder: %v", err)
	}
	defer fwd.Close()
	fwd.SetAllowDirectFallback(false)

	var directCalled atomic.Int32
	fwd.directDialFn = func(ctx context.Context, host string, port int) (net.Conn, error) {
		directCalled.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", echoAddr)
	}

	proxyURL, _ := url.Parse(fwd.HTTPProxyURL())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// Bypassed domain must succeed via directDialFn even when allowDirectFallback=false and SOCKS5 is dead.
	resp, err := client.Get("http://raw.githubusercontent.com/test")
	if err != nil {
		t.Fatalf("bypassed host request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello-bypass-world" {
		t.Fatalf("unexpected body: %q", string(body))
	}
	// Second request to same host must reuse pooled keep-alive plainTransport connection (still 1 dial).
	respReuse, err := client.Get("http://raw.githubusercontent.com/test2")
	if err != nil {
		t.Fatalf("second bypassed host request failed: %v", err)
	}
	_, _ = io.ReadAll(respReuse.Body)
	_ = respReuse.Body.Close()
	if directCalled.Load() != 1 {
		t.Fatalf("expected directDialFn called once (keep-alive pooled), got %d", directCalled.Load())
	}

	// Non-bypassed domain must fail closed (502) because SOCKS5 is dead and allowDirectFallback=false.
	resp2, err := client.Get("http://target.example.com/secret")
	if err == nil {
		_ = resp2.Body.Close()
		if resp2.StatusCode == http.StatusOK {
			t.Fatalf("expected non-bypassed host to fail closed, got 200")
		}
	}

	// Verify traffic snapshot captured both direct requests and resets on drain.
	delta := fwd.DrainTrafficSnapshot(10)
	if delta == nil {
		t.Fatal("expected non-nil traffic delta")
	}
	if delta.DirectConns != 2 || delta.DirectBytes < int64(2*len("hello-bypass-world")) {
		t.Fatalf("unexpected direct traffic delta: %+v", delta)
	}
	if fwd.DrainTrafficSnapshot(10) != nil {
		t.Fatal("expected second drain to be nil")
	}
}

func TestWorkerWSGzipRoundtrip(t *testing.T) {
	small := []byte(`{"type":"hello"}`)
	if mt, wire := compressWSJSON(small); mt != websocket.TextMessage || string(wire) != string(small) {
		t.Fatalf("expected small message to stay text")
	}
	big := []byte(`{"type":"result","output":"` + strings.Repeat("compressed-worker-output ", 80) + `"}`)
	mt, wire := compressWSJSON(big)
	if mt != websocket.BinaryMessage || len(wire) >= len(big) {
		t.Fatalf("expected compressed binary frame smaller than %d, got mt=%d len=%d", len(big), mt, len(wire))
	}
	plain, err := decodeWSFrame(mt, wire)
	if err != nil || string(plain) != string(big) {
		t.Fatalf("decodeWSFrame failed: err=%v match=%v", err, string(plain) == string(big))
	}
}
