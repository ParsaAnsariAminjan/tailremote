// Command tailremote-rendezvous is the phase-1 rendezvous server: it hands
// out AnyDesk-style numeric IDs to hosts and relays WebRTC offers/answers
// between a browser viewer and the host that owns the ID. It never sees
// video or input; media flows peer-to-peer (or via TURN in phase 2).
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type config struct {
	Addr          string
	DataDir       string
	StunURLs      []string
	TurnURLs      []string
	TurnSecret    string
	TrustProxy    bool
	AllowOrigin   string
	AcceptTimeout time.Duration
	ProxyTimeout  time.Duration
	WebDir        string
	RegisterKey   string
}

func main() {
	var cfg config
	var stun, turn string
	flag.StringVar(&cfg.Addr, "addr", ":8080", "listen address (terminate TLS in a reverse proxy such as Caddy)")
	flag.StringVar(&cfg.DataDir, "data", "./data", "directory for the host registry")
	flag.StringVar(&stun, "stun", "stun:stun.l.google.com:19302", "comma-separated STUN URLs given to clients (use your own coturn in production)")
	flag.StringVar(&turn, "turn", "", "comma-separated TURN URLs, e.g. turn:relay.example.com:3478 (phase 2)")
	flag.StringVar(&cfg.TurnSecret, "turn-secret", os.Getenv("TAILREMOTE_TURN_SECRET"), "coturn static-auth-secret (or env TAILREMOTE_TURN_SECRET)")
	flag.BoolVar(&cfg.TrustProxy, "trust-proxy", false, "trust X-Forwarded-For from a reverse proxy in front of this server")
	flag.StringVar(&cfg.AllowOrigin, "allow-origin", "", "CORS origin allowed to call the API (empty = same-origin only)")
	flag.DurationVar(&cfg.AcceptTimeout, "accept-timeout", 90*time.Second, "how long a viewer waits for the host to press Accept")
	flag.DurationVar(&cfg.ProxyTimeout, "proxy-timeout", 15*time.Second, "how long a relayed API call waits for the host")
	flag.StringVar(&cfg.WebDir, "web", "", "directory of viewer assets to serve (the repo's web/); empty = API only")
	flag.StringVar(&cfg.RegisterKey, "register-key", os.Getenv("TAILREMOTE_REGISTER_KEY"), "if set, hosts need this key to register (or env TAILREMOTE_REGISTER_KEY)")
	flag.Parse()
	cfg.StunURLs = splitList(stun)
	cfg.TurnURLs = splitList(turn)

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		log.Fatal(err)
	}
	store, err := OpenStore(filepath.Join(cfg.DataDir, "hosts.json"))
	if err != nil {
		log.Fatal(err)
	}
	s := newServer(cfg, store)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				s.registerLimit.sweep(2 * time.Hour)
				s.ipLimit.sweep(time.Hour)
				s.proxyLimit.sweep(time.Hour)
				s.targetLimit.sweep(time.Hour)
			case <-ctx.Done():
				return
			}
		}
	}()

	// No WriteTimeout: /v1/hosts/events is a long-lived stream.
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	log.Printf("rendezvous server listening on %s (data: %s)", cfg.Addr, cfg.DataDir)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
