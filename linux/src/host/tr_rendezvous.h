#pragma once
/*
 * Rendezvous agent: lets a remote browser reach this host by a 9-digit ID
 * through a TailRemote rendezvous server (see docs/rendezvous-design.md).
 *
 * The agent only dials out. It asks the owner (or checks the unattended
 * password) before minting a session token, verifies that token itself on
 * every relayed call, and forwards allow-listed calls to the host's own
 * loopback listener. It does not trust the server with anything else.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct tr_rdv tr_rdv_t;

typedef struct {
    const char *server_url; /* https://remote.example.com */
    const char *config_dir; /* ID and password live here (0600) */
    const char *host_name;
    uint16_t local_port;    /* host's loopback listener */
    /* Copies the listener's current access token. */
    bool (*local_token)(void *ctx, char *out, size_t cap);
    void *ctx;
} tr_rdv_config_t;

tr_rdv_t *tr_rdv_start(const tr_rdv_config_t *cfg);
void tr_rdv_stop(tr_rdv_t *rdv);

/* STUN server advertised by the rendezvous server, as an IP literal. */
bool tr_rdv_stun(tr_rdv_t *rdv, char *ip, size_t cap, uint16_t *port);

/* `tailremote rendezvous <id|accept|reject|set-password|clear-password>` */
int tr_rdv_cli(const char *config_dir, int argc, char **argv);

/* Exposed for tests. */
bool tr_rdv_route_allowed(const char *method, const char *path);
void tr_rdv_derive_key(const char *password, const char *host_id, uint8_t key[32]);
