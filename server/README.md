# TailRemote rendezvous server (phase 1)

A small, dependency-free Go server that gives every host an AnyDesk-style
9-digit ID and relays WebRTC offers/answers between a browser viewer and the
host that owns the ID. It never sees video, audio or input.

See [`docs/rendezvous-design.md`](../docs/rendezvous-design.md) for the full
design and roadmap.

## Run

```sh
cd server
go test -race ./...
go build -o tailremote-rendezvous .
./tailremote-rendezvous -addr :8080 -data ./data -web ../web
```

With `-web ../web` the server also serves the browser viewer: open `/`, enter
a host's ID, and the viewer talks to the host through `/v1/h/{id}/api/...`.

Put a TLS-terminating reverse proxy in front (browsers require HTTPS for
WebRTC and clipboard). With Caddy:

```
remote.example.com {
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1      # keep the host event stream unbuffered
    }
}
```

Run with `-trust-proxy` when behind a proxy so rate limits use the real
client address.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-addr` | `:8080` | Listen address |
| `-data` | `./data` | Directory holding `hosts.json` (mode 0600) |
| `-stun` | Google STUN | Comma-separated STUN URLs. Use your own coturn in production |
| `-turn` | empty | Comma-separated TURN URLs (phase 2) |
| `-turn-secret` | `$TAILREMOTE_TURN_SECRET` | coturn `static-auth-secret` |
| `-trust-proxy` | false | Use the last `X-Forwarded-For` entry as client IP |
| `-allow-origin` | empty | CORS origin, only if the viewer is served from another origin |
| `-accept-timeout` | 90s | How long a viewer waits for the host to press Accept |
| `-proxy-timeout` | 15s | How long a relayed API call waits for the host |
| `-register-key` | `$TAILREMOTE_REGISTER_KEY` | If set, `register` needs `registerKey` in its body |
| `-web` | empty | Directory of viewer assets to serve (the repo's `web/`). Empty = API only |

## API

Host side (needs `Authorization: Bearer <id>.<secret>` except `register`):

| Method & path | Purpose |
| --- | --- |
| `POST /v1/hosts/register` | `{name, os, publicKey?}` -> `{id, token}`. The token is shown once; persist it |
| `GET /v1/hosts/events` | Server-sent events: `ready`, `connect-request`, `connect-cancel`, `http-request` |
| `POST /v1/hosts/answer` | `{requestId, answer}` or `{requestId, error:{code}}` |

Viewer side (no login; the host's approval or password is the gate):

| Method & path | Purpose |
| --- | --- |
| `GET /v1/hosts/{id}` | `{id, online}`. Unknown and offline IDs look identical |
| `GET /v1/ice?id=` | STUN servers; short-lived TURN credentials only if `id` is an online host |
| `POST /v1/connect` | `{id, hello?, auth?}`. Blocks until the host's user accepts or rejects; returns the host's answer, normally `{"token": "..."}` |
| `GET\|POST\|DELETE /v1/h/{id}/api/...` | Relays an allow-listed host API call. Needs `Authorization: Bearer <token from connect>` |

### How a session works

1. Viewer calls `POST /v1/connect`. The host receives a `connect-request`
   event, shows Accept / Reject (or checks `auth`), and answers with a token
   that **the host generates and later verifies itself**.
2. The viewer then talks to the host's normal `/api/*` through
   `/v1/h/{id}/api/...`: `GET /api/status`, `POST /api/offer`,
   `POST /api/sessions/{sid}/stream`, `DELETE /api/sessions/{sid}`, and so on.
   Each call reaches the host as an `http-request` event
   `{requestId, method, path, token, body}`; the host replies through
   `/v1/hosts/answer` with `{requestId, answer:{status, contentType, body}}`.
3. Media then flows peer-to-peer (or via TURN); the server is no longer
   involved except for these control calls.

### Relay allow-list

Relayed: `GET /api/status`, `POST /api/offer`, `POST /api/displays`,
`DELETE /api/displays/{id}`, `DELETE /api/sessions/{sid}`,
`POST /api/sessions/{sid}/(stream|audio|display)`,
`GET /api/sessions/{sid}/stats`, `GET|POST /api/clipboard`.

Refused with 403 `not-available-remotely`: file upload/download, drop-target,
updates, wake, device, direct-network settings and auth. Bodies must be UTF-8
JSON up to 256 KB. The host agent must re-check the allow-list and the token;
it must not trust the server.

Errors use `{error, code}`, the shape `web/api.js` already parses:
`host-offline` (503), `rejected` (403), `auth-failed` (401), `unauthorized`
(401, with `authRequired: true`), `not-available-remotely` (403), `timeout`
(504), `rate-limited` / `host-busy` (429).

## Try it with curl

```sh
curl -s -X POST localhost:8080/v1/hosts/register -d '{"name":"My PC","os":"linux"}'
# -> {"id":"802249656","token":"802249656.xxxxxxxx"}
curl -N -H "Authorization: Bearer 802249656.xxxxxxxx" localhost:8080/v1/hosts/events
curl -s localhost:8080/v1/hosts/802249656
```
