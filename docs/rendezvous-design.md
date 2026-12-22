# Remote access by ID: design

Replaces "both machines on one Tailscale network / LAN" with an AnyDesk-style
9-digit ID through a self-hosted server. Setup: `docs/SELF_HOSTING.fa.md`.
API: `server/README.md`.

## Parts

| Part | Where | State |
| --- | --- | --- |
| Rendezvous server (IDs, approval, API relay, ICE, viewer hosting) | `server/` | implemented, tested |
| Browser transport and ID screen | `web/remote*.{js,html}` | implemented, tested |
| STUN client and `srflx` candidate | `tailrtc/` | implemented, tested |
| Linux host agent | `linux/src/host/tr_rendezvous.c` | implemented, tested without capture |
| Windows host agent | `windows/host/Rendezvous.cpp` | written; compiles with mingw only, never run |
| macOS host agent | - | not started |

## Flow

1. The host dials out to the server (`GET /v1/hosts/events`) and owns an ID.
2. The viewer calls `POST /v1/connect`. The **host** decides: unattended
   password proof, or Accept / Reject. It mints a session token.
3. The viewer's `/api/*` calls are relayed. The host agent checks the token and
   its own allow-list, then calls the host's listener on 127.0.0.1.
4. Media is peer to peer. Hosts add a STUN-discovered candidate.

## NAT traversal

TURN is used by the **browser only**. A viewer behind CGNAT or symmetric NAT
offers a relay candidate on coturn; TailRTC, a full ICE agent, sends checks to
it. The host therefore needs no TURN client. This was verified with a
relay-only `aiortc` peer through coturn, with credentials issued by the server.
It does not cover a host network that blocks outgoing UDP.

## Trust model

- The unattended password never reaches the server: the browser sends
  `HMAC(PBKDF2(password, "tailremote-rdv-v1:"+id, 600k), "connect|id|ts|nonce")`.
  A malicious server can still brute-force weak passwords offline.
- **The server is trusted for session security**: it relays session tokens and
  SDP, so a compromised server could hijack a session. Binding the proof to the
  DTLS fingerprint would fix this and is not done.
- Registration can require a key; TURN credentials require the ID of a host
  that is online.

## Windows specifics

The agent talks to a second HTTP server bound to 127.0.0.1 on a random port,
which requires a per-run secret header. Direct Network settings and the
firewall are untouched. The prompt is a `WTSSendMessage` Yes/No box (60 s).
A request cancelled by the viewer leaves the box open until it times out.

## Not verified

The whole Windows agent at run time and under MSVC (no Windows machine; Wine
was broken in the build environment). 
Screen capture and video over a remote session (the build machine had no
GPU or Wayland compositor), real NATs and the public internet, and the
`notify-send` prompt on a real desktop.

## Open items

File transfer over the data channel; a panel UI for ID / Accept; a macOS agent; DTLS-fingerprint binding; accounts and address book.

## Verifying the Windows agent in CI

- `Build Windows (Unsigned)` (existing workflow, run it manually on the branch)
  builds the whole host with MSVC and runs its tests.
- `Remote by ID (Windows agent)` builds only the agent and runs
  `windows/tests/rendezvous_e2e.mjs`: approve, relay, unattended password and
  reject, against the real server on a Windows runner.
