package main

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	ghWorkerAnonAPIBase       = "https://api.github.com"
	ghWorkerMaxRespBytes      = 4 * 1024 * 1024
	ghWorkerDirectTimeout     = 15 * time.Second
	ghWorkerCacheGetTimeout   = 5 * time.Second
	ghWorkerHubFallbackExpiry = 40 * time.Second
)

var ghWorkerAllowedRespHeaders = []string{
	"Content-Type",
	"Link",
	"ETag",
	"Last-Modified",
	"Cache-Control",
	"X-RateLimit-Limit",
	"X-RateLimit-Remaining",
	"X-RateLimit-Reset",
	"X-RateLimit-Resource",
	"X-GitHub-Media-Type",
	"Retry-After",
}

type githubAPIRPCResult struct {
	Status     int
	Headers    map[string]string
	BodyBase64 string
}

type githubAPICacheGetResult struct {
	State        string
	RequiresAuth bool
	ETag         string
	Status       int
	Headers      map[string]string
	BodyBase64   string
	Error        string
}

type LocalGitHubAPIProxy struct {
	worker *Worker
	ln     net.Listener
	srv    *http.Server
	url    string

	anonAPIBase  string
	directClient *http.Client

	mu              sync.Mutex
	pending         map[string]chan githubAPIRPCResult
	pendingCacheGet map[string]chan githubAPICacheGetResult
}

func NewLocalGitHubAPIProxy(w *Worker) (*LocalGitHubAPIProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	directTransport := &http.Transport{
		Proxy:               nil, // strictly direct via runner's own IP
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	p := &LocalGitHubAPIProxy{
		worker:          w,
		ln:              ln,
		url:             "http://" + ln.Addr().String(),
		anonAPIBase:     ghWorkerAnonAPIBase,
		directClient:    &http.Client{Transport: directTransport},
		pending:         make(map[string]chan githubAPIRPCResult),
		pendingCacheGet: make(map[string]chan githubAPICacheGetResult),
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.handleForward),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = p.srv.Serve(ln)
	}()
	return p, nil
}

func (p *LocalGitHubAPIProxy) URL() string {
	if p == nil {
		return ""
	}
	return p.url
}

func (p *LocalGitHubAPIProxy) Close() {
	if p == nil {
		return
	}
	_ = p.srv.Close()
	_ = p.ln.Close()
	p.mu.Lock()
	for id, ch := range p.pending {
		select {
		case ch <- githubAPIRPCResult{
			Status:     http.StatusServiceUnavailable,
			BodyBase64: base64.StdEncoding.EncodeToString([]byte(`{"error":"worker shutting down"}`)),
		}:
		default:
		}
		delete(p.pending, id)
	}
	for id, ch := range p.pendingCacheGet {
		select {
		case ch <- githubAPICacheGetResult{State: "miss"}:
		default:
		}
		delete(p.pendingCacheGet, id)
	}
	p.mu.Unlock()
}

func (p *LocalGitHubAPIProxy) Resolve(reqID string, status int, headers map[string]string, bodyBase64 string) {
	if p == nil || reqID == "" {
		return
	}
	p.mu.Lock()
	ch, ok := p.pending[reqID]
	if ok {
		delete(p.pending, reqID)
	}
	p.mu.Unlock()
	if !ok {
		return
	}
	if status == 0 {
		status = http.StatusOK
	}
	select {
	case ch <- githubAPIRPCResult{Status: status, Headers: headers, BodyBase64: bodyBase64}:
	default:
	}
}

func (p *LocalGitHubAPIProxy) ResolveCacheGet(reqID string, res githubAPICacheGetResult) {
	if p == nil || reqID == "" {
		return
	}
	p.mu.Lock()
	ch, ok := p.pendingCacheGet[reqID]
	if ok {
		delete(p.pendingCacheGet, reqID)
	}
	p.mu.Unlock()
	if !ok {
		return
	}
	select {
	case ch <- res:
	default:
	}
}

func ghWorkerRequiresAuthPath(rawPath string) bool {
	cleaned := path.Clean(strings.TrimSpace(rawPath))
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if strings.EqualFold(cleaned, "/search/code") {
		return true
	}
	lower := strings.ToLower(cleaned)
	if strings.HasPrefix(lower, "/orgs/") || strings.HasPrefix(lower, "/users/") {
		parts := strings.Split(strings.TrimPrefix(lower, "/"), "/")
		if len(parts) >= 3 && parts[2] == "packages" {
			return true
		}
	}
	return false
}

func (p *LocalGitHubAPIProxy) writeDecodedResponse(w http.ResponseWriter, method string, status int, headers map[string]string, bodyB64 string) {
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(status)
	if method != http.MethodHead && bodyB64 != "" {
		if decoded, err := base64.StdEncoding.DecodeString(bodyB64); err == nil && len(decoded) > 0 {
			_, _ = w.Write(decoded)
		}
	}
}

func (p *LocalGitHubAPIProxy) cacheGetViaHub(ctx context.Context, sess *wsSession, method, relPath, accept string) (githubAPICacheGetResult, bool) {
	reqID := newVerifyReqID()
	ch := make(chan githubAPICacheGetResult, 1)
	p.mu.Lock()
	p.pendingCacheGet[reqID] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pendingCacheGet, reqID)
		p.mu.Unlock()
	}()

	if !sess.sendJSON(map[string]any{
		"type":   "github_api_cache_get",
		"reqId":  reqID,
		"method": method,
		"path":   relPath,
		"accept": accept,
	}) {
		return githubAPICacheGetResult{State: "miss"}, false
	}

	select {
	case res := <-ch:
		return res, true
	case <-time.After(ghWorkerCacheGetTimeout):
		return githubAPICacheGetResult{State: "miss"}, false
	case <-ctx.Done():
		return githubAPICacheGetResult{State: "miss"}, false
	}
}

func (p *LocalGitHubAPIProxy) cachePutViaHub(sess *wsSession, method, relPath, accept string, status int, headers map[string]string, body []byte) {
	if sess == nil || sess.isClosed() {
		return
	}
	msg := map[string]any{
		"type":    "github_api_cache_put",
		"method":  method,
		"path":    relPath,
		"accept":  accept,
		"status":  status,
		"headers": headers,
	}
	if len(body) > 0 {
		msg["bodyBase64"] = base64.StdEncoding.EncodeToString(body)
	}
	sess.sendJSON(msg)
}

func (p *LocalGitHubAPIProxy) forwardViaHub(w http.ResponseWriter, r *http.Request, sess *wsSession, relPath, accept string) {
	reqID := newVerifyReqID()
	ch := make(chan githubAPIRPCResult, 1)
	p.mu.Lock()
	p.pending[reqID] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, reqID)
		p.mu.Unlock()
	}()

	if !sess.sendJSON(map[string]any{
		"type":   "github_api",
		"reqId":  reqID,
		"method": r.Method,
		"path":   relPath,
		"accept": accept,
	}) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"failed to send github_api over websocket"}`))
		return
	}

	select {
	case res := <-ch:
		p.writeDecodedResponse(w, r.Method, res.Status, res.Headers, res.BodyBase64)
	case <-time.After(ghWorkerHubFallbackExpiry):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte(`{"error":"github_api RPC timed out"}`))
	case <-r.Context().Done():
	}
}

func filterWorkerGitHubHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(ghWorkerAllowedRespHeaders))
	for _, k := range ghWorkerAllowedRespHeaders {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	return out
}

func (p *LocalGitHubAPIProxy) tryRunnerDirectAnon(ctx context.Context, method, relPath, accept, etag string) (status int, headers map[string]string, body []byte, fallback bool) {
	base := strings.TrimRight(p.anonAPIBase, "/")
	if base == "" {
		base = ghWorkerAnonAPIBase
	}
	reqCtx, cancel := context.WithTimeout(ctx, ghWorkerDirectTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, method, base+relPath, nil)
	if err != nil {
		return 0, nil, nil, true
	}
	if accept == "" {
		accept = "application/vnd.github+json"
	}
	httpReq.Header.Set("Accept", accept)
	httpReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	httpReq.Header.Set("User-Agent", "scopeweaver-runner-anon/1.0")
	if etag != "" {
		httpReq.Header.Set("If-None-Match", etag)
	}

	resp, err := p.directClient.Do(httpReq)
	if err != nil {
		return 0, nil, nil, true
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, resp.Body)
		return http.StatusNotModified, filterWorkerGitHubHeaders(resp.Header), nil, false
	}

	// Rate-limited, forbidden, unauthorized, or 5xx on runner IP -> fall back to worker-hub Tier 1
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode == http.StatusUnauthorized || resp.StatusCode >= 500 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
		return resp.StatusCode, nil, nil, true
	}

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, ghWorkerMaxRespBytes+1))
	if readErr != nil || len(raw) > ghWorkerMaxRespBytes {
		return 0, nil, nil, true
	}
	return resp.StatusCode, filterWorkerGitHubHeaders(resp.Header), raw, false
}

func (p *LocalGitHubAPIProxy) handleForward(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":"only GET and HEAD are allowed on SW_GITHUB_API_URL"}`))
		return
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"custom Authorization header is not permitted on SW_GITHUB_API_URL"}`))
		return
	}

	p.worker.connMu.Lock()
	sess := p.worker.curConn
	p.worker.connMu.Unlock()
	if sess == nil || sess.isClosed() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"hub websocket disconnected"}`))
		return
	}

	relPath := r.URL.Path
	if relPath == "" {
		relPath = "/"
	}
	if r.URL.RawQuery != "" {
		relPath += "?" + r.URL.RawQuery
	}
	accept := strings.TrimSpace(r.Header.Get("Accept"))

	// Auth-required endpoints (/search/code, /orgs|users/*/packages*) go directly to worker-hub.
	if ghWorkerRequiresAuthPath(r.URL.Path) {
		p.forwardViaHub(w, r, sess, relPath, accept)
		return
	}

	// Anonymous-eligible REST + non-code /search/*:
	// 1. Check worker-hub shared cache (fresh hit or stale ETag).
	cacheRes, ok := p.cacheGetViaHub(r.Context(), sess, r.Method, relPath, accept)
	if ok {
		switch cacheRes.State {
		case "blocked":
			status := cacheRes.Status
			if status == 0 {
				status = http.StatusForbidden
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"` + cacheRes.Error + `"}`))
			return
		case "hit":
			p.writeDecodedResponse(w, r.Method, cacheRes.Status, cacheRes.Headers, cacheRes.BodyBase64)
			return
		}
		if cacheRes.RequiresAuth {
			p.forwardViaHub(w, r, sess, relPath, accept)
			return
		}
	}

	// 2. Try runner's own IP directly (anonymous, carrying If-None-Match if stale).
	status, hdrs, body, needFallback := p.tryRunnerDirectAnon(r.Context(), r.Method, relPath, accept, cacheRes.ETag)
	if !needFallback {
		if status == http.StatusNotModified && cacheRes.State == "stale" {
			p.cachePutViaHub(sess, r.Method, relPath, accept, http.StatusNotModified, hdrs, nil)
			outHdrs := make(map[string]string, len(cacheRes.Headers)+2)
			for k, v := range cacheRes.Headers {
				outHdrs[k] = v
			}
			outHdrs["X-SW-GitHub-Cache"] = "revalidated"
			outHdrs["X-SW-GitHub-Source"] = "runner-direct"
			p.writeDecodedResponse(w, r.Method, cacheRes.Status, outHdrs, cacheRes.BodyBase64)
			return
		}
		if r.Method == http.MethodGet && (status == http.StatusOK || status == http.StatusNotFound) {
			p.cachePutViaHub(sess, r.Method, relPath, accept, status, hdrs, body)
		}
		if hdrs == nil {
			hdrs = make(map[string]string)
		}
		hdrs["X-SW-GitHub-Cache"] = "miss"
		hdrs["X-SW-GitHub-Source"] = "runner-direct"
		for k, v := range hdrs {
			w.Header().Set(k, v)
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		}
		w.WriteHeader(status)
		if r.Method != http.MethodHead && len(body) > 0 {
			_, _ = w.Write(body)
		}
		return
	}

	// 3. Runner IP failed or rate-limited (403/429/5xx/neterr) -> fall back to worker-hub Tier 1 anonymous pool.
	p.forwardViaHub(w, r, sess, relPath, accept)
}
