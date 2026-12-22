package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxSmallBody  = 4 << 10   // register
	maxConnBody   = 64 << 10  // connect
	maxProxyBody  = 256 << 10 // relayed viewer -> host request body
	maxAnswerBody = 1 << 20   // host -> viewer reply (authenticated host)
	turnCredTTL   = 10 * time.Minute
)

type server struct {
	cfg   config
	store *Store
	hub   *Hub

	registerLimit *limiter // per IP: host registrations
	ipLimit       *limiter // per IP: lookups / connects / ice
	proxyLimit    *limiter // per IP: relayed API calls
	targetLimit   *limiter // per host ID: connect prompts
}

func newServer(cfg config, store *Store) *server {
	return &server{
		cfg:           cfg,
		store:         store,
		hub:           NewHub(),
		registerLimit: newLimiter(5, time.Hour/5),
		ipLimit:       newLimiter(30, 2*time.Second),
		proxyLimit:    newLimiter(60, 100*time.Millisecond),
		targetLimit:   newLimiter(5, 10*time.Second),
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok\n"))
	})
	// Host side.
	mux.HandleFunc("POST /v1/hosts/register", s.handleRegister)
	mux.HandleFunc("GET /v1/hosts/events", s.handleEvents)
	mux.HandleFunc("POST /v1/hosts/answer", s.handleAnswer)
	// Viewer side.
	mux.HandleFunc("GET /v1/hosts/{id}", s.handleHostInfo)
	mux.HandleFunc("POST /v1/connect", s.handleConnect)
	mux.HandleFunc("/v1/h/{id}/api/{rest...}", s.handleProxy)
	// Both.
	mux.HandleFunc("GET /v1/ice", s.handleICE)
	if s.cfg.WebDir != "" {
		mux.Handle("/", s.staticHandler())
	}
	return s.withCORS(mux)
}

// ---- host: register ------------------------------------------------------

func (s *server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.registerLimit.Allow(s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate-limited", "too many registrations from this address")
		return
	}
	var in struct {
		Name        string `json:"name"`
		OS          string `json:"os"`
		PublicKey   string `json:"publicKey"`
		RegisterKey string `json:"registerKey"`
	}
	if !readJSON(w, r, maxSmallBody, &in) {
		return
	}
	if s.cfg.RegisterKey != "" && !hmac.Equal([]byte(in.RegisterKey), []byte(s.cfg.RegisterKey)) {
		writeErr(w, http.StatusForbidden, "bad-register-key", "this server requires a valid registration key")
		return
	}
	if in.PublicKey != "" {
		raw, err := base64.StdEncoding.DecodeString(in.PublicKey)
		if err != nil || len(raw) != 32 {
			writeErr(w, http.StatusBadRequest, "bad-public-key", "publicKey must be a base64 Ed25519 key (32 bytes)")
			return
		}
	}
	rec, token, err := s.store.Register(cleanLabel(in.Name, 64), cleanLabel(in.OS, 32), in.PublicKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not register host")
		return
	}
	// The token is returned exactly once; the host must persist it.
	writeJSON(w, http.StatusCreated, map[string]string{"id": rec.ID, "token": token})
}

// ---- host: event stream --------------------------------------------------

func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	rec, ok := s.authHost(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "missing or invalid host token")
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "internal", "streaming unsupported")
		return
	}
	conn := s.hub.Attach(rec.ID)
	defer s.hub.Detach(conn)

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no") // tell nginx not to buffer
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "event: ready\ndata: {\"id\":%q}\n\n", rec.ID)
	fl.Flush()

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case ev := <-conn.events:
			data, err := json.Marshal(ev.Data)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Name, data); err != nil {
				return
			}
			fl.Flush()
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		case <-conn.done: // replaced by a newer connection from the same host
			return
		case <-r.Context().Done():
			return
		}
	}
}

// ---- host: answer --------------------------------------------------------

func (s *server) handleAnswer(w http.ResponseWriter, r *http.Request) {
	rec, ok := s.authHost(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "missing or invalid host token")
		return
	}
	var in struct {
		RequestID string          `json:"requestId"`
		Answer    json.RawMessage `json:"answer,omitempty"`
		Error     *replyError     `json:"error,omitempty"`
	}
	if !readJSON(w, r, maxAnswerBody, &in) {
		return
	}
	if in.RequestID == "" || (in.Error == nil && len(in.Answer) == 0) {
		writeErr(w, http.StatusBadRequest, "bad-request", "need requestId and either answer or error")
		return
	}
	if err := s.hub.Answer(rec.ID, in.RequestID, hostReply{Answer: in.Answer, Err: in.Error}); err != nil {
		writeErr(w, http.StatusNotFound, "unknown-request", "request expired or not for this host")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- viewer: lookup ------------------------------------------------------

func (s *server) handleHostInfo(w http.ResponseWriter, r *http.Request) {
	if !s.ipLimit.Allow(s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate-limited", "slow down")
		return
	}
	id, ok := normalizeID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad-id", "ID must be 9 digits")
		return
	}
	// Unknown and offline hosts look identical so IDs cannot be enumerated.
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "online": s.hub.Online(id)})
}

// ---- viewer: connect (ask the host for permission) -----------------------

// handleConnect asks the host's user for permission. It blocks until the host
// accepts, rejects, or the accept timeout passes. On success the response is
// whatever JSON the host chose to return, normally {"token": "..."}; the
// viewer then presents that token on relayed API calls.
func (s *server) handleConnect(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.ipLimit.Allow(ip) {
		writeErr(w, http.StatusTooManyRequests, "rate-limited", "slow down")
		return
	}
	var in struct {
		ID    string          `json:"id"`
		Hello json.RawMessage `json:"hello,omitempty"` // optional viewer info shown in the prompt
		Auth  json.RawMessage `json:"auth,omitempty"`  // opaque password proof, checked by the host
	}
	if !readJSON(w, r, maxConnBody, &in) {
		return
	}
	id, ok := normalizeID(in.ID)
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad-id", "ID must be 9 digits")
		return
	}
	if len(in.Hello) > 0 && !isJSONObject(in.Hello) {
		writeErr(w, http.StatusBadRequest, "bad-hello", "hello must be a JSON object")
		return
	}
	if len(in.Auth) > 0 && !json.Valid(in.Auth) {
		writeErr(w, http.StatusBadRequest, "bad-auth", "auth must be valid JSON")
		return
	}
	if !s.targetLimit.Allow(id) {
		writeErr(w, http.StatusTooManyRequests, "rate-limited", "too many connection attempts to this host")
		return
	}
	p, err := s.hub.DispatchConnect(id, in.Hello, in.Auth, ip)
	if !s.checkDispatch(w, err) {
		return
	}
	s.awaitReply(w, r, p, s.cfg.AcceptTimeout, func(w http.ResponseWriter, answer json.RawMessage) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(answer)
	})
}

// ---- viewer: relayed API calls --------------------------------------------

// proxyRoutes is the allow-list of host APIs a remote viewer may call. File
// transfer, updates, device/direct settings and auth are deliberately absent.
var proxyRoutes = []struct {
	method string
	re     *regexp.Regexp
}{
	{"GET", regexp.MustCompile(`^/api/status$`)},
	{"POST", regexp.MustCompile(`^/api/offer$`)},
	{"POST", regexp.MustCompile(`^/api/displays$`)},
	{"DELETE", regexp.MustCompile(`^/api/displays/[A-Za-z0-9_-]{1,64}$`)},
	{"DELETE", regexp.MustCompile(`^/api/sessions/[A-Za-z0-9_-]{1,64}$`)},
	{"POST", regexp.MustCompile(`^/api/sessions/[A-Za-z0-9_-]{1,64}/(stream|audio|display)$`)},
	{"GET", regexp.MustCompile(`^/api/sessions/[A-Za-z0-9_-]{1,64}/stats$`)},
	{"GET", regexp.MustCompile(`^/api/clipboard$`)},
	{"POST", regexp.MustCompile(`^/api/clipboard$`)},
}

var (
	safeQuery = regexp.MustCompile(`^[A-Za-z0-9=&_.-]{0,256}$`)
	safeToken = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{8,256}$`)
)

func routeAllowed(method, path string) bool {
	if strings.Contains(path, "..") || strings.Contains(path, "//") || strings.Contains(path, "%") {
		return false
	}
	for _, rt := range proxyRoutes {
		if rt.method == method && rt.re.MatchString(path) {
			return true
		}
	}
	return false
}

// handleProxy relays one allow-listed API call from the viewer to the host.
// The viewer sends the token it received from /v1/connect as a Bearer token;
// the server cannot validate it, only the host can.
func (s *server) handleProxy(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.proxyLimit.Allow(ip) {
		writeErr(w, http.StatusTooManyRequests, "rate-limited", "slow down")
		return
	}
	id, ok := normalizeID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad-id", "ID must be 9 digits")
		return
	}
	path := "/api/" + r.PathValue("rest")
	if !routeAllowed(r.Method, path) {
		writeErr(w, http.StatusForbidden, "not-available-remotely", "this call is not available over a remote connection")
		return
	}
	if !safeQuery.MatchString(r.URL.RawQuery) {
		writeErr(w, http.StatusBadRequest, "bad-query", "unsupported query string")
		return
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !safeToken.MatchString(token) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]any{
			"error": "connect first", "code": "unauthorized", "authRequired": true,
		})
		return
	}
	var body string
	if r.Method == http.MethodPost {
		if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
			writeErr(w, http.StatusUnsupportedMediaType, "bad-content-type", "only JSON bodies are supported")
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxProxyBody))
		if err != nil {
			writeErr(w, http.StatusRequestEntityTooLarge, "too-large", "request body too large")
			return
		}
		if !utf8.Valid(raw) {
			writeErr(w, http.StatusBadRequest, "bad-body", "body must be UTF-8 JSON")
			return
		}
		body = string(raw)
	}
	full := path
	if r.URL.RawQuery != "" {
		full += "?" + r.URL.RawQuery
	}
	p, err := s.hub.DispatchHTTP(id, httpPayload{
		Method: r.Method, Path: full, Token: token, ViewerIP: ip,
		ContentType: "application/json", Body: body,
	})
	if !s.checkDispatch(w, err) {
		return
	}
	s.awaitReply(w, r, p, s.cfg.ProxyTimeout, func(w http.ResponseWriter, answer json.RawMessage) {
		var hr struct {
			Status      int    `json:"status"`
			ContentType string `json:"contentType"`
			Body        string `json:"body"`
		}
		if err := json.Unmarshal(answer, &hr); err != nil || hr.Status < 100 || hr.Status > 599 {
			writeErr(w, http.StatusBadGateway, "bad-host-reply", "host sent an invalid reply")
			return
		}
		ct := "application/json"
		if strings.HasPrefix(hr.ContentType, "text/plain") {
			ct = "text/plain; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(hr.Status)
		io.WriteString(w, hr.Body)
	})
}

// checkDispatch maps hub dispatch errors to HTTP errors; it reports whether
// the request was queued.
func (s *server) checkDispatch(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, errOffline):
		writeErr(w, http.StatusServiceUnavailable, "host-offline", "host is offline or the ID does not exist")
	case errors.Is(err, errBusy):
		writeErr(w, http.StatusTooManyRequests, "host-busy", "host has too many pending requests")
	default:
		writeErr(w, http.StatusInternalServerError, "internal", "could not queue request")
	}
	return false
}

// awaitReply waits for the host's answer to p and renders it with ok.
func (s *server) awaitReply(w http.ResponseWriter, r *http.Request, p *pendingReq, timeout time.Duration,
	ok func(http.ResponseWriter, json.RawMessage)) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-p.resp:
		if rep.Err != nil {
			status, msg := statusForReplyError(rep.Err)
			writeErr(w, status, rep.Err.Code, msg)
			return
		}
		ok(w, rep.Answer)
	case <-timer.C:
		s.hub.Cancel(p)
		writeErr(w, http.StatusGatewayTimeout, "timeout", "host did not respond in time")
	case <-r.Context().Done():
		s.hub.Cancel(p) // viewer went away
	}
}

func statusForReplyError(e *replyError) (int, string) {
	msg := e.Message
	switch e.Code {
	case "rejected":
		if msg == "" {
			msg = "the host declined the connection"
		}
		return http.StatusForbidden, msg
	case "auth-failed":
		if msg == "" {
			msg = "wrong password"
		}
		return http.StatusUnauthorized, msg
	case "host-offline":
		return http.StatusServiceUnavailable, "host went offline"
	default:
		if msg == "" {
			msg = "the host could not complete the connection"
		}
		return http.StatusBadGateway, msg
	}
}

// ---- ICE servers ---------------------------------------------------------

type iceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// handleICE returns STUN servers and, when configured, short-lived TURN
// credentials using coturn's "use-auth-secret" REST scheme.
func (s *server) handleICE(w http.ResponseWriter, r *http.Request) {
	if !s.ipLimit.Allow(s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "rate-limited", "slow down")
		return
	}
	var servers []iceServer
	if len(s.cfg.StunURLs) > 0 {
		servers = append(servers, iceServer{URLs: s.cfg.StunURLs})
	}
	// Relay bandwidth costs money: only hand out TURN credentials to someone
	// who knows the ID of a host that is online right now.
	id, ok := normalizeID(r.URL.Query().Get("id"))
	if ok && s.hub.Online(id) && len(s.cfg.TurnURLs) > 0 && s.cfg.TurnSecret != "" {
		user := strconv.FormatInt(time.Now().Add(turnCredTTL).Unix(), 10)
		mac := hmac.New(sha1.New, []byte(s.cfg.TurnSecret))
		mac.Write([]byte(user))
		servers = append(servers, iceServer{
			URLs:       s.cfg.TurnURLs,
			Username:   user,
			Credential: base64.StdEncoding.EncodeToString(mac.Sum(nil)),
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"iceServers": servers, "ttlSeconds": int(turnCredTTL.Seconds())})
}

// ---- helpers -------------------------------------------------------------

func (s *server) authHost(r *http.Request) (*HostRecord, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return nil, false
	}
	id, secret, ok := strings.Cut(tok, ".")
	if !ok {
		return nil, false
	}
	return s.store.Authenticate(id, secret)
}

// clientIP returns the caller's address. Behind a reverse proxy
// (-trust-proxy) it uses the LAST X-Forwarded-For entry, which is the one the
// trusted proxy appended; earlier entries can be forged by the client.
func (s *server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
				return last
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *server) withCORS(next http.Handler) http.Handler {
	if s.cfg.AllowOrigin == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", s.cfg.AllowOrigin)
		h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		h.Add("Vary", "Origin")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// normalizeID accepts "123 456 789" or "123-456-789" and returns "123456789".
func normalizeID(raw string) (string, bool) {
	id := strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(raw))
	if len(id) != 9 || id[0] == '0' {
		return "", false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return "", false
		}
	}
	return id, true
}

func isJSONObject(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return strings.HasPrefix(t, "{") && json.Valid(raw)
}

// cleanLabel trims a user-supplied label, drops control characters, and
// limits it to max runes.
func cleanLabel(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max])
	}
	return s
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeErr(w, http.StatusRequestEntityTooLarge, "too-large", "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, "bad-json", "invalid JSON body")
		}
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// writeErr uses the same {error, code} shape the web viewer's api() helper
// already understands.
func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}
