package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
)

var (
	errOffline        = errors.New("host offline")
	errBusy           = errors.New("host busy")
	errUnknownRequest = errors.New("unknown request")
)

// Pending-request kinds. A "connect" request waits for a human to press
// Accept; an "http" request is a short control call relayed to the host.
const (
	kindConnect = "connect"
	kindHTTP    = "http"

	eventBuffer = 32
)

// maxPending caps in-flight requests per host and kind.
var maxPending = map[string]int{kindConnect: 4, kindHTTP: 16}

// Event is one server-sent event delivered to a host.
type Event struct {
	Name string
	Data any
}

// connectPayload is delivered as the "connect-request" event: a viewer asks
// permission to connect. The host replies with an opaque answer (in practice
// a short-lived access token it will later check on every http-request).
type connectPayload struct {
	RequestID string          `json:"requestId"`
	Hello     json.RawMessage `json:"hello,omitempty"`
	Auth      json.RawMessage `json:"auth,omitempty"`
	ViewerIP  string          `json:"viewerIp"`
}

// httpPayload is delivered as the "http-request" event: one allow-listed
// call from the viewer to the host's local /api/*. The host agent must check
// Token itself; the server only relays.
type httpPayload struct {
	RequestID   string `json:"requestId"`
	Method      string `json:"method"`
	Path        string `json:"path"` // "/api/..." plus optional "?query"
	Token       string `json:"token"`
	ContentType string `json:"contentType,omitempty"`
	Body        string `json:"body,omitempty"` // JSON text, valid UTF-8
	ViewerIP    string `json:"viewerIp"`
}

type replyError struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// hostReply is what the host sends back for a request.
type hostReply struct {
	Answer json.RawMessage
	Err    *replyError
}

type hostConn struct {
	hostID string
	events chan Event
	done   chan struct{}
	once   sync.Once
}

func (c *hostConn) close() { c.once.Do(func() { close(c.done) }) }

type pendingReq struct {
	id     string
	kind   string
	hostID string
	conn   *hostConn
	resp   chan hostReply // buffered, capacity 1
}

// Hub tracks which hosts are online (have an open event stream) and which
// viewer requests are waiting for a host's answer.
type Hub struct {
	mu      sync.Mutex
	hosts   map[string]*hostConn
	pending map[string]*pendingReq
}

func NewHub() *Hub {
	return &Hub{
		hosts:   make(map[string]*hostConn),
		pending: make(map[string]*pendingReq),
	}
}

// Attach marks a host online. A newer connection replaces an older one.
func (h *Hub) Attach(hostID string) *hostConn {
	c := &hostConn{
		hostID: hostID,
		events: make(chan Event, eventBuffer),
		done:   make(chan struct{}),
	}
	h.mu.Lock()
	old := h.hosts[hostID]
	h.hosts[hostID] = c
	h.mu.Unlock()
	if old != nil {
		old.close()
	}
	return c
}

// Detach marks a host offline and fails requests that were waiting on it.
func (h *Hub) Detach(c *hostConn) {
	h.mu.Lock()
	if h.hosts[c.hostID] == c {
		delete(h.hosts, c.hostID)
	}
	var orphaned []*pendingReq
	for id, p := range h.pending {
		if p.conn == c {
			orphaned = append(orphaned, p)
			delete(h.pending, id)
		}
	}
	h.mu.Unlock()
	for _, p := range orphaned {
		p.resp <- hostReply{Err: &replyError{Code: "host-offline", Message: "host went offline"}}
	}
}

func (h *Hub) Online(hostID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hosts[hostID] != nil
}

// DispatchConnect queues a connect-request (the host will prompt its user).
func (h *Hub) DispatchConnect(hostID string, hello, auth json.RawMessage, viewerIP string) (*pendingReq, error) {
	return h.dispatch(hostID, kindConnect, func(reqID string) Event {
		return Event{Name: "connect-request", Data: connectPayload{
			RequestID: reqID, Hello: hello, Auth: auth, ViewerIP: viewerIP,
		}}
	})
}

// DispatchHTTP queues a relayed API call for the host.
func (h *Hub) DispatchHTTP(hostID string, p httpPayload) (*pendingReq, error) {
	return h.dispatch(hostID, kindHTTP, func(reqID string) Event {
		p.RequestID = reqID
		return Event{Name: "http-request", Data: p}
	})
}

func (h *Hub) dispatch(hostID, kind string, build func(reqID string) Event) (*pendingReq, error) {
	reqID, err := newRequestID()
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.hosts[hostID]
	if c == nil {
		return nil, errOffline
	}
	n := 0
	for _, p := range h.pending {
		if p.hostID == hostID && p.kind == kind {
			n++
		}
	}
	if n >= maxPending[kind] {
		return nil, errBusy
	}
	p := &pendingReq{id: reqID, kind: kind, hostID: hostID, conn: c, resp: make(chan hostReply, 1)}
	select {
	case c.events <- build(reqID):
	default:
		return nil, errBusy
	}
	h.pending[reqID] = p
	return p, nil
}

// Answer delivers a host's reply to the waiting viewer request.
func (h *Hub) Answer(hostID, reqID string, reply hostReply) error {
	h.mu.Lock()
	p := h.pending[reqID]
	if p == nil || p.hostID != hostID {
		h.mu.Unlock()
		return errUnknownRequest
	}
	delete(h.pending, reqID)
	h.mu.Unlock()
	p.resp <- reply
	return nil
}

// Cancel withdraws a pending request (viewer gave up or timed out). For
// connect requests it also tells the host so it can close its prompt.
func (h *Hub) Cancel(p *pendingReq) {
	h.mu.Lock()
	_, ok := h.pending[p.id]
	delete(h.pending, p.id)
	h.mu.Unlock()
	if !ok || p.kind != kindConnect {
		return
	}
	select {
	case p.conn.events <- Event{Name: "connect-cancel", Data: map[string]string{"requestId": p.id}}:
	default:
	}
}

func newRequestID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
