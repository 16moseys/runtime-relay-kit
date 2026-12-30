package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gorilla/websocket"
)

func TestLocalGitHubAPIProxyRoundTripAndGuardrails(t *testing.T) {
	var runnerDirectCalls atomic.Int32
	var runnerForce429 atomic.Bool
	var hubRPCFallbackCalls atomic.Int32
	var cachePutCount atomic.Int32
	var cacheState atomic.Value
	cacheState.Store("miss")

	// Mock direct api.github.com reachable from runner IP
	directGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		runnerDirectCalls.Add(1)
		if runnerForce429.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"message":"rate limit"}`))
			return
		}
		if r.Header.Get("If-None-Match") == `"runner-etag"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"runner-etag"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"source":"direct","path":"` + r.URL.RequestURI() + `"}`))
	}))
	defer directGH.Close()

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var msg map[string]any
			if err := json.Unmarshal(data, &msg); err != nil {
				continue
			}
			switch msg["type"] {
			case "github_api_cache_get":
				reqID, _ := msg["reqId"].(string)
				st := cacheState.Load().(string)
				resp := map[string]any{
					"type":  "github_api_cache_get_result",
					"reqId": reqID,
					"state": st,
				}
				if st == "hit" {
					resp["status"] = 200
					resp["headers"] = map[string]string{"Content-Type": "application/json", "X-SW-GitHub-Cache": "hit"}
					resp["bodyBase64"] = base64.StdEncoding.EncodeToString([]byte(`{"source":"shared-cache"}`))
				} else if st == "stale" {
					resp["status"] = 200
					resp["etag"] = `"runner-etag"`
					resp["headers"] = map[string]string{"Content-Type": "application/json", "ETag": `"runner-etag"`}
					resp["bodyBase64"] = base64.StdEncoding.EncodeToString([]byte(`{"source":"stale-revalidated"}`))
				}
				_ = conn.WriteJSON(resp)
			case "github_api_cache_put":
				cachePutCount.Add(1)
			case "github_api":
				hubRPCFallbackCalls.Add(1)
				reqID, _ := msg["reqId"].(string)
				resp := map[string]any{
					"type":   "github_api_result",
					"reqId":  reqID,
					"status": 200,
					"headers": map[string]string{
						"Content-Type":      "application/json",
						"X-SW-GitHub-Cache": "miss",
					},
					"bodyBase64": base64.StdEncoding.EncodeToString([]byte(`{"source":"hub","path":"` + msg["path"].(string) + `"}`)),
				}
				_ = conn.WriteJSON(resp)
			}
		}
	}))
	defer wsSrv.Close()

	w := NewWorker(WorkerConfig{Quiet: true})
	defer w.Stop()
	w.githubAPIProxy.anonAPIBase = directGH.URL
	w.githubAPIProxy.directClient = directGH.Client()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	rawConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	sess := newWSSession(rawConn)
	w.connMu.Lock()
	w.curConn = sess
	w.connMu.Unlock()
	go sess.writeLoop()
	go func() {
		for {
			_, data, err := rawConn.ReadMessage()
			if err != nil {
				return
			}
			var msg wsInboundMsg
			if err := json.Unmarshal(data, &msg); err != nil {
				continue
			}
			switch msg.Type {
			case "github_api_result":
				w.githubAPIProxy.Resolve(msg.ReqID, msg.Status, msg.Headers, msg.BodyBase64)
			case "github_api_cache_get_result":
				w.githubAPIProxy.ResolveCacheGet(msg.ReqID, githubAPICacheGetResult{
					State:        msg.State,
					RequiresAuth: msg.RequiresAuth,
					ETag:         msg.ETag,
					Status:       msg.Status,
					Headers:      msg.Headers,
					BodyBase64:   msg.BodyBase64,
					Error:        msg.Error,
				})
			}
		}
	}()

	// 1. Auth-required /search/code goes straight to hub RPC (0 runner direct calls)
	resp, err := http.Get(w.githubAPIProxy.URL() + "/search/code?q=secret")
	if err != nil {
		t.Fatalf("search/code GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != `{"source":"hub","path":"/search/code?q=secret"}` || runnerDirectCalls.Load() != 0 {
		t.Fatalf("expected /search/code to go direct to hub, status=%d body=%s direct=%d", resp.StatusCode, string(body), runnerDirectCalls.Load())
	}

	// 2. Anonymous /repos/* on cache miss -> runner direct fetch + cache_put
	resp2, err := http.Get(w.githubAPIProxy.URL() + "/repos/org/repo?per_page=5")
	if err != nil {
		t.Fatalf("repos GET failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 200 || resp2.Header.Get("X-SW-GitHub-Source") != "runner-direct" || string(body2) != `{"source":"direct","path":"/repos/org/repo?per_page=5"}` {
		t.Fatalf("expected runner-direct anonymous response, status=%d hdr=%v body=%s", resp2.StatusCode, resp2.Header, string(body2))
	}

	// 3. Shared cache hit avoids runner-direct and hub RPC
	cacheState.Store("hit")
	prevDirect := runnerDirectCalls.Load()
	respHit, err := http.Get(w.githubAPIProxy.URL() + "/repos/org/repo")
	if err != nil {
		t.Fatalf("cache hit GET failed: %v", err)
	}
	bodyHit, _ := io.ReadAll(respHit.Body)
	respHit.Body.Close()
	if respHit.StatusCode != 200 || string(bodyHit) != `{"source":"shared-cache"}` || runnerDirectCalls.Load() != prevDirect {
		t.Fatalf("expected shared cache hit without direct call, body=%s", string(bodyHit))
	}

	// 4. Stale ETag revalidation (304) via runner-direct
	cacheState.Store("stale")
	respReval, err := http.Get(w.githubAPIProxy.URL() + "/repos/org/repo")
	if err != nil {
		t.Fatalf("reval GET failed: %v", err)
	}
	bodyReval, _ := io.ReadAll(respReval.Body)
	respReval.Body.Close()
	if respReval.StatusCode != 200 || respReval.Header.Get("X-SW-GitHub-Cache") != "revalidated" || string(bodyReval) != `{"source":"stale-revalidated"}` {
		t.Fatalf("expected 304 revalidation, status=%d hdr=%v body=%s", respReval.StatusCode, respReval.Header, string(bodyReval))
	}

	// 5. Runner-direct 429 falls back to worker-hub Tier 1 RPC
	cacheState.Store("miss")
	runnerForce429.Store(true)
	prevHub := hubRPCFallbackCalls.Load()
	respFB, err := http.Get(w.githubAPIProxy.URL() + "/repos/org/fallback")
	if err != nil {
		t.Fatalf("fallback GET failed: %v", err)
	}
	bodyFB, _ := io.ReadAll(respFB.Body)
	respFB.Body.Close()
	if respFB.StatusCode != 200 || hubRPCFallbackCalls.Load() != prevHub+1 || string(bodyFB) != `{"source":"hub","path":"/repos/org/fallback"}` {
		t.Fatalf("expected hub Tier 1 fallback on runner 429, status=%d body=%s hubCalls=%d", respFB.StatusCode, string(bodyFB), hubRPCFallbackCalls.Load())
	}

	// 6. POST rejected locally with 405
	postResp, err := http.Post(w.githubAPIProxy.URL()+"/repos/org/repo", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST, got %d", postResp.StatusCode)
	}

	// 7. Custom Authorization rejected locally with 400
	authReq, _ := http.NewRequest(http.MethodGet, w.githubAPIProxy.URL()+"/repos/org/repo", nil)
	authReq.Header.Set("Authorization", "Bearer victim_token")
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatalf("auth GET failed: %v", err)
	}
	authResp.Body.Close()
	if authResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for custom Authorization, got %d", authResp.StatusCode)
	}
}
