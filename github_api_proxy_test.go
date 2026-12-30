package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestLocalGitHubAPIProxyRoundTripAndGuardrails(t *testing.T) {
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
			if msg["type"] == "github_api" {
				reqID, _ := msg["reqId"].(string)
				resp := map[string]any{
					"type":   "github_api_result",
					"reqId":  reqID,
					"status": 200,
					"headers": map[string]string{
						"Content-Type":      "application/json",
						"X-SW-GitHub-Cache": "miss",
					},
					"bodyBase64": base64.StdEncoding.EncodeToString([]byte(`{"path":"` + msg["path"].(string) + `"}`)),
				}
				_ = conn.WriteJSON(resp)
			}
		}
	}))
	defer wsSrv.Close()

	w := NewWorker(WorkerConfig{Quiet: true})
	defer w.Stop()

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
			if err := json.Unmarshal(data, &msg); err == nil && msg.Type == "github_api_result" {
				w.githubAPIProxy.Resolve(msg.ReqID, msg.Status, msg.Headers, msg.BodyBase64)
			}
		}
	}()

	// 1. Valid GET round-trip
	resp, err := http.Get(w.githubAPIProxy.URL() + "/repos/org/repo?per_page=5")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != `{"path":"/repos/org/repo?per_page=5"}` {
		t.Fatalf("unexpected GET response: status=%d body=%s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-SW-GitHub-Cache") != "miss" {
		t.Fatalf("expected X-SW-GitHub-Cache header, got %q", resp.Header.Get("X-SW-GitHub-Cache"))
	}

	// 2. POST rejected locally with 405
	postResp, err := http.Post(w.githubAPIProxy.URL()+"/repos/org/repo", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST, got %d", postResp.StatusCode)
	}

	// 3. Custom Authorization rejected locally with 400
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
