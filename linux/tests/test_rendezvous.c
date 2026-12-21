/* Relay allow-list and password key derivation of the rendezvous agent. */
#include "../src/host/tr_rendezvous.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "CHECK failed line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

int main(void)
{
    CHECK(tr_rdv_route_allowed("GET", "/api/status"));
    CHECK(tr_rdv_route_allowed("POST", "/api/offer"));
    CHECK(tr_rdv_route_allowed("DELETE", "/api/sessions/abc123"));
    CHECK(tr_rdv_route_allowed("GET", "/api/sessions/abc123/stats"));
    CHECK(tr_rdv_route_allowed("POST", "/api/sessions/abc123/stream"));

    const char *denied[][2] = {
        {"POST", "/api/auth"}, {"POST", "/api/direct"}, {"POST", "/api/update/install"},
        {"POST", "/api/files/upload"}, {"POST", "/api/wake"}, {"DELETE", "/api/status"},
        {"DELETE", "/api/sessions/.."}, {"GET", "/api/sessions/a/../../direct"},
        {"GET", "/api/status#x"}, {"GET", "/api/%73tatus"}, {"GET", "http://evil/api/status"},
        {"POST", "/api/sessions/abc/unknown"},
    };
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); i++) {
        CHECK(!tr_rdv_route_allowed(denied[i][0], denied[i][1]));
    }

    /* Vector from Python hashlib.pbkdf2_hmac; web/remote.js uses the same parameters. */
    const char *expected = "adb63135883e8fa28854089d02f7e171dbc9ea8c6657f9cf0128d7ebaa0cf52a";
    uint8_t key[32];
    char hex[65];
    tr_rdv_derive_key("correct horse battery", "123456789", key);
    for (int i = 0; i < 32; i++) {
        snprintf(hex + i * 2, 3, "%02x", key[i]);
    }
    CHECK(strcmp(hex, expected) == 0);
    puts("test_rendezvous: ok");
    return 0;
}
