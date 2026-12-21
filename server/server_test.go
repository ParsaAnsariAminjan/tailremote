package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type sseEvent struct{ name, data string }

func setup(t *testing.T) *httptest.Server {
	t.Helper()
	store, err := OpenStore("")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{
		AcceptTimeout: 5 * time.Second,
		ProxyTimeout:  3 * time.Second,
		StunURLs:      []string{"stun:stun.example.org:3478"},
		TurnURLs:      []string{"turn:turn.example.org:3478"},
		TurnSecret:    "s3cret",
	}
	ts := httptest.NewServer(newServer(cfg, store).handler())
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close() })
	return ts
}

func postJSON(t *testing.T, url, token, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("POST %s: %v", url, err)
		return -1, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func registerHost(t *testing.T, ts *httptest.Server) (id, token string) {
	t.Helper()
	status, body := postJSON(t, ts.URL+"/v1/hosts/register", "", `{"name":"test box","os":"linux"}`)
	if status != http.StatusCreated {
		t.Fatalf("register: %d %s", status, body)
	}
	var out struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.ID) != 9 || !strings.HasPrefix(out.Token, out.ID+".") {
		t.Fatalf("unexpected id/token: %+v", out)
	}
	return out.ID, out.Token
}

func startHost(t *testing.T, ts *httptest.Server, token string) <-chan sseEvent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/hosts/events", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events: status %d", resp.StatusCode)
	}
	ch := make(chan sseEvent, 16)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		var ev sseEvent
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if ev.name != "" {
					ch <- ev
				}
				ev = sseEvent{}
			case strings.HasPrefix(line, "event: "):
				ev.name = line[len("event: "):]
			case strings.HasPrefix(line, "data: "):
				ev.data = line[len("data: "):]
			}
		}
	}()
	waitEvent(t, ch, "ready")
	return ch
}

func waitEvent(t *testing.T, ch <-chan sseEvent, name string) sseEvent {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("stream closed while waiting for %q", name)
			}
			if ev.name == name {
				return ev
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %q", name)
		}
	}
}

type viewerResult struct {
	status int
	body   string
}

func viewerConnect(t *testing.T, ts *httptest.Server, id string) <-chan viewerResult {
	done := make(chan viewerResult, 1)
	go func() {
		status, body := postJSON(t, ts.URL+"/v1/connect", "",
			fmt.Sprintf(`{"id":%q,"hello":{"name":"Chrome on Mac"},"auth":{"proof":"abc"}}`, id))
		done <- viewerResult{status, body}
	}()
	return done
}

func TestConnectAccepted(t *testing.T) {
	ts := setup(t)
	id, token := registerHost(t, ts)
	events := startHost(t, ts, token)

	done := viewerConnect(t, ts, id)
	ev := waitEvent(t, events, "connect-request")
	var req struct {
		RequestID string         `json:"requestId"`
		Hello     map[string]any `json:"hello"`
		Auth      map[string]any `json:"auth"`
		ViewerIP  string         `json:"viewerIp"`
	}
	if err := json.Unmarshal([]byte(ev.data), &req); err != nil {
		t.Fatal(err)
	}
	if req.RequestID == "" || req.Hello["name"] != "Chrome on Mac" || req.Auth["proof"] != "abc" || req.ViewerIP == "" {
		t.Fatalf("bad connect-request: %s", ev.data)
	}

	status, body := postJSON(t, ts.URL+"/v1/hosts/answer", token,
		fmt.Sprintf(`{"requestId":%q,"answer":{"token":"tok-abcdefgh12345"}}`, req.RequestID))
	if status != http.StatusNoContent {
		t.Fatalf("answer: %d %s", status, body)
	}
	select {
	case res := <-done:
		if res.status != http.StatusOK || !strings.Contains(res.body, `"token":"tok-abcdefgh12345"`) {
			t.Fatalf("viewer got %d %s", res.status, res.body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("viewer never got the answer")
	}

	// A second answer for the same request must be refused.
	status, _ = postJSON(t, ts.URL+"/v1/hosts/answer", token,
		fmt.Sprintf(`{"requestId":%q,"answer":{"sdp":"x"}}`, req.RequestID))
	if status != http.StatusNotFound {
		t.Fatalf("replayed answer: got %d, want 404", status)
	}
}

func TestConnectRejected(t *testing.T) {
	ts := setup(t)
	id, token := registerHost(t, ts)
	events := startHost(t, ts, token)

	done := viewerConnect(t, ts, id)
	ev := waitEvent(t, events, "connect-request")
	var req struct {
		RequestID string `json:"requestId"`
	}
	json.Unmarshal([]byte(ev.data), &req)
	postJSON(t, ts.URL+"/v1/hosts/answer", token,
		fmt.Sprintf(`{"requestId":%q,"error":{"code":"rejected"}}`, req.RequestID))

	res := <-done
	if res.status != http.StatusForbidden || !strings.Contains(res.body, `"code":"rejected"`) {
		t.Fatalf("viewer got %d %s", res.status, res.body)
	}
}

func TestOfflineAndBadID(t *testing.T) {
	ts := setup(t)
	id, _ := registerHost(t, ts) // registered but never connected

	status, body := postJSON(t, ts.URL+"/v1/connect", "", fmt.Sprintf(`{"id":%q}`, id))
	if status != http.StatusServiceUnavailable || !strings.Contains(body, "host-offline") {
		t.Fatalf("offline host: %d %s", status, body)
	}
	status, _ = postJSON(t, ts.URL+"/v1/connect", "", `{"id":"12ab"}`)
	if status != http.StatusBadRequest {
		t.Fatalf("bad id: got %d, want 400", status)
	}
	status, _ = postJSON(t, ts.URL+"/v1/connect", "", fmt.Sprintf(`{"id":%q,"hello":"not-an-object"}`, id))
	if status != http.StatusBadRequest {
		t.Fatalf("bad hello: got %d, want 400", status)
	}
}

func TestEventsRequireAuth(t *testing.T) {
	ts := setup(t)
	for _, auth := range []string{"", "Bearer nonsense", "Bearer 123456789.wrong"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/hosts/events", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("auth %q: got %d, want 401", auth, resp.StatusCode)
		}
	}
}

func TestViewerCancelNotifiesHost(t *testing.T) {
	ts := setup(t)
	id, token := registerHost(t, ts)
	events := startHost(t, ts, token)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/connect",
			strings.NewReader(fmt.Sprintf(`{"id":%q}`, id)))
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	waitEvent(t, events, "connect-request")
	cancel()
	waitEvent(t, events, "connect-cancel")
}

func TestHostInfoAndICE(t *testing.T) {
	ts := setup(t)
	id, token := registerHost(t, ts)

	get := func(path string) (int, string) {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if _, body := get("/v1/hosts/" + id); !strings.Contains(body, `"online":false`) {
		t.Fatalf("expected offline, got %s", body)
	}
	startHost(t, ts, token)
	if _, body := get("/v1/hosts/" + id); !strings.Contains(body, `"online":true`) {
		t.Fatalf("expected online, got %s", body)
	}
	if _, body := get("/v1/ice"); strings.Contains(body, `"credential"`) {
		t.Fatalf("TURN credentials without an online host ID: %s", body)
	}
	status, body := get("/v1/ice?id=" + id)
	if status != http.StatusOK || !strings.Contains(body, "stun:stun.example.org:3478") ||
		!strings.Contains(body, "turn:turn.example.org:3478") || !strings.Contains(body, `"credential"`) {
		t.Fatalf("ice: %d %s", status, body)
	}
}

func TestNormalizeID(t *testing.T) {
	good := map[string]string{"123456789": "123456789", "123 456 789": "123456789", " 123-456-789 ": "123456789"}
	for in, want := range good {
		if got, ok := normalizeID(in); !ok || got != want {
			t.Errorf("normalizeID(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "12345678", "1234567890", "023456789", "12345678a"} {
		if _, ok := normalizeID(in); ok {
			t.Errorf("normalizeID(%q) should be invalid", in)
		}
	}
}

// ---- relayed API calls ----------------------------------------------------

func viewerCall(t *testing.T, ts *httptest.Server, method, path, token, body string) viewerResult {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("%s %s: %v", method, path, err)
		return viewerResult{-1, ""}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return viewerResult{resp.StatusCode, string(b)}
}

func TestProxyRoundTrip(t *testing.T) {
	ts := setup(t)
	id, hostToken := registerHost(t, ts)
	events := startHost(t, ts, hostToken)
	const viewerToken = "viewer-token-123456"

	done := make(chan viewerResult, 1)
	go func() {
		done <- viewerCall(t, ts, "POST", "/v1/h/"+id+"/api/sessions/abc_1/stream", viewerToken, `{"fps":30}`)
	}()
	ev := waitEvent(t, events, "http-request")
	var req httpPayload
	if err := json.Unmarshal([]byte(ev.data), &req); err != nil {
		t.Fatal(err)
	}
	if req.Method != "POST" || req.Path != "/api/sessions/abc_1/stream" ||
		req.Token != viewerToken || req.Body != `{"fps":30}` || req.ViewerIP == "" {
		t.Fatalf("bad http-request: %s", ev.data)
	}
	reply, _ := json.Marshal(map[string]any{
		"requestId": req.RequestID,
		"answer":    map[string]any{"status": 200, "contentType": "application/json", "body": `{"ok":true}`},
	})
	if status, body := postJSON(t, ts.URL+"/v1/hosts/answer", hostToken, string(reply)); status != http.StatusNoContent {
		t.Fatalf("answer: %d %s", status, body)
	}
	res := <-done
	if res.status != 200 || res.body != `{"ok":true}` {
		t.Fatalf("viewer got %d %q", res.status, res.body)
	}
}

func TestProxyPassesHostErrorStatus(t *testing.T) {
	ts := setup(t)
	id, hostToken := registerHost(t, ts)
	events := startHost(t, ts, hostToken)

	done := make(chan viewerResult, 1)
	go func() { done <- viewerCall(t, ts, "GET", "/v1/h/"+id+"/api/status", "viewer-token-123456", "") }()
	ev := waitEvent(t, events, "http-request")
	var req httpPayload
	json.Unmarshal([]byte(ev.data), &req)
	reply, _ := json.Marshal(map[string]any{
		"requestId": req.RequestID,
		"answer":    map[string]any{"status": 401, "body": `{"error":"bad token","authRequired":true}`},
	})
	postJSON(t, ts.URL+"/v1/hosts/answer", hostToken, string(reply))
	res := <-done
	if res.status != 401 || !strings.Contains(res.body, `"authRequired":true`) {
		t.Fatalf("viewer got %d %q", res.status, res.body)
	}
}

func TestProxyRejectsDisallowedAndMalformed(t *testing.T) {
	ts := setup(t)
	id, hostToken := registerHost(t, ts)
	startHost(t, ts, hostToken)
	const tok = "viewer-token-123456"

	cases := []struct {
		name, method, path, token, body string
		want                            int
	}{
		{"file upload blocked", "POST", "/api/files/upload", tok, `{}`, 403},
		{"updates blocked", "POST", "/api/update/install", tok, `{}`, 403},
		{"auth blocked", "POST", "/api/auth", tok, `{}`, 403},
		{"direct settings blocked", "POST", "/api/direct", tok, `{}`, 403},
		{"wrong method", "DELETE", "/api/status", tok, "", 403},
		{"dot-dot in id segment", "DELETE", "/api/sessions/..", tok, "", 403},
		{"missing token", "GET", "/api/status", "", "", 401},
		{"short token", "GET", "/api/status", "abc", "", 401},
		{"bad query", "GET", "/api/status?x=<script>", tok, "", 400},
		{"oversize body", "POST", "/api/clipboard", tok, `{"t":"` + strings.Repeat("a", maxProxyBody) + `"}`, 413},
	}
	for _, c := range cases {
		res := viewerCall(t, ts, c.method, "/v1/h/"+id+c.path, c.token, c.body)
		if res.status != c.want {
			t.Errorf("%s: got %d (%s), want %d", c.name, res.status, res.body, c.want)
		}
	}
}

func TestProxyHostOfflineAndTimeout(t *testing.T) {
	ts := setup(t)
	id, hostToken := registerHost(t, ts)
	const tok = "viewer-token-123456"

	if res := viewerCall(t, ts, "GET", "/v1/h/"+id+"/api/status", tok, ""); res.status != 503 {
		t.Fatalf("offline: got %d %s", res.status, res.body)
	}
	startHost(t, ts, hostToken) // online, but never answers
	if res := viewerCall(t, ts, "GET", "/v1/h/"+id+"/api/status", tok, ""); res.status != 504 {
		t.Fatalf("timeout: got %d %s", res.status, res.body)
	}
}

// ---- static viewer ----------------------------------------------------------

func TestStaticViewer(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("remote.html", "REMOTE PAGE")
	write("index.html", "VIEWER PAGE")
	write("app.js", "console.log(1)")
	write("i18n/de.json", "{}")
	write(".secret", "nope")

	store, _ := OpenStore("")
	ts := httptest.NewServer(newServer(config{WebDir: dir, AcceptTimeout: time.Second, ProxyTimeout: time.Second}, store).handler())
	t.Cleanup(ts.Close)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	cases := []struct {
		method, path string
		status       int
		body         string
	}{
		{"GET", "/", 200, "REMOTE PAGE"},
		{"GET", "/index.html", 200, "VIEWER PAGE"}, // must not redirect to "/"
		{"GET", "/display/3", 200, "VIEWER PAGE"},
		{"GET", "/app.js", 200, "console.log(1)"},
		{"GET", "/i18n/de.json", 200, "{}"},
		{"GET", "/i18n/", 404, ""},
		{"GET", "/.secret", 404, ""},
		{"GET", "/missing.js", 404, ""},
		{"POST", "/", 405, ""},
		{"GET", "/healthz", 200, "ok"}, // API routes still win over the static catch-all
	}
	for _, c := range cases {
		req, _ := http.NewRequest(c.method, ts.URL+c.path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.status || (c.body != "" && !strings.Contains(string(b), c.body)) {
			t.Errorf("%s %s: got %d %q, want %d %q", c.method, c.path, resp.StatusCode, b, c.status, c.body)
		}
	}
}

func TestRegisterKey(t *testing.T) {
	store, _ := OpenStore("")
	ts := httptest.NewServer(newServer(config{RegisterKey: "let-me-in"}, store).handler())
	t.Cleanup(ts.Close)
	for body, want := range map[string]int{
		`{"name":"x"}`:                           http.StatusForbidden,
		`{"name":"x","registerKey":"wrong"}`:     http.StatusForbidden,
		`{"name":"x","registerKey":"let-me-in"}`: http.StatusCreated,
	} {
		if status, out := postJSON(t, ts.URL+"/v1/hosts/register", "", body); status != want {
			t.Errorf("%s: got %d %s, want %d", body, status, out, want)
		}
	}
}
