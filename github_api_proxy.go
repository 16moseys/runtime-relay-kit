package main

import (
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type githubAPIRPCResult struct {
	Status     int
	Headers    map[string]string
	BodyBase64 string
}

type LocalGitHubAPIProxy struct {
	worker *Worker
	ln     net.Listener
	srv    *http.Server
	url    string

	mu      sync.Mutex
	pending map[string]chan githubAPIRPCResult
}

func NewLocalGitHubAPIProxy(w *Worker) (*LocalGitHubAPIProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &LocalGitHubAPIProxy{
		worker:  w,
		ln:      ln,
		url:     "http://" + ln.Addr().String(),
		pending: make(map[string]chan githubAPIRPCResult),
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
		"accept": r.Header.Get("Accept"),
	}) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"failed to send github_api over websocket"}`))
		return
	}

	select {
	case res := <-ch:
		for k, v := range res.Headers {
			w.Header().Set(k, v)
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		}
		w.WriteHeader(res.Status)
		if r.Method != http.MethodHead && res.BodyBase64 != "" {
			if decoded, err := base64.StdEncoding.DecodeString(res.BodyBase64); err == nil && len(decoded) > 0 {
				_, _ = w.Write(decoded)
			}
		}
	case <-time.After(40 * time.Second):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte(`{"error":"github_api RPC timed out"}`))
	case <-r.Context().Done():
	}
}
