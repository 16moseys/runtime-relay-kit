package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestLocalProxyForwarderBlocksSanctionedDomains(t *testing.T) {
	fwd, err := NewLocalProxyForwarder(nil)
	if err != nil {
		t.Fatalf("start forwarder: %v", err)
	}
	defer fwd.Close()

	// 1. Plain HTTP to sanctioned domain -> 403 Forbidden
	proxyURL, _ := url.Parse(fwd.HTTPProxyURL())
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := cli.Get("http://example.cn/test")
	if err != nil {
		t.Fatalf("plain HTTP request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("plain HTTP status=%d, want 403", resp.StatusCode)
	}

	// 2. HTTPS CONNECT to sanctioned domain -> 403 Forbidden
	conn, err := net.Dial("tcp", strings.TrimPrefix(fwd.HTTPProxyURL(), "http://"))
	if err != nil {
		t.Fatalf("dial http proxy: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT example.ru:443 HTTP/1.1\r\nHost: example.ru:443\r\n\r\n")
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT status: %v", err)
	}
	if !strings.Contains(line, "403") {
		t.Fatalf("CONNECT status=%q, want 403", line)
	}

	// 3. SOCKS5 CONNECT to sanctioned domain -> reply 0x02 (not allowed by ruleset)
	sconn, err := net.Dial("tcp", strings.TrimPrefix(fwd.SOCKS5ProxyURL(), "socks5h://"))
	if err != nil {
		t.Fatalf("dial socks5 proxy: %v", err)
	}
	defer sconn.Close()
	_, _ = sconn.Write([]byte{0x05, 0x01, 0x00})
	var mrep [2]byte
	if _, err := io.ReadFull(sconn, mrep[:]); err != nil {
		t.Fatalf("read socks5 greeting: %v", err)
	}
	host := "gov.ir"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, []byte(host)...)
	req = append(req, 0x01, 0xbb) // port 443
	_, _ = sconn.Write(req)
	var crep [10]byte
	if _, err := io.ReadFull(sconn, crep[:]); err != nil {
		t.Fatalf("read socks5 reply: %v", err)
	}
	if crep[1] != 0x02 {
		t.Fatalf("socks5 reply=0x%02x, want 0x02", crep[1])
	}

	// 4. Preserve .hk / .mo / .ua / .so / .ly
	for _, allowed := range []string{"example.hk", "example.mo", "example.ua", "notion.so", "bit.ly", "example.com"} {
		if IsSanctionedHost(allowed) {
			t.Errorf("expected %q to be allowed", allowed)
		}
	}
}
