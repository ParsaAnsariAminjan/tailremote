/*
 * Server-reflexive discovery: response parsing, and a full handle_offer() run
 * against a fake STUN server on loopback.
 */
#include "tailrtc.h"
#include "tailrtc_internal.h"
#include "test_common.h"

#include <string.h>

#if defined(_WIN32)
int main(void)
{
    printf("test_stun_client: skipped on Windows\n");
    return 0;
}
#else

#include <poll.h>

typedef struct {
    int sock;
    uint16_t port;
    int answer;   /* 0 = stay silent */
    int requests; /* binding requests received */
} fake_stun_t;

/* Builds a Binding success response mapping to 203.0.113.7:54321. */
static size_t make_response(const uint8_t tx_id[12], uint8_t *out)
{
    const uint8_t cookie[4] = {0x21, 0x12, 0xA4, 0x42};
    const uint8_t ip[4] = {203, 0, 113, 7};
    const uint16_t port = 54321;
    memset(out, 0, 32);
    out[0] = 0x01; out[1] = 0x01;             /* success response */
    out[3] = 12;                              /* one 12-byte attribute */
    memcpy(out + 4, cookie, 4);
    memcpy(out + 8, tx_id, 12);
    out[21] = 0x20; out[23] = 8;              /* XOR-MAPPED-ADDRESS, len 8 */
    out[25] = 0x01;                           /* IPv4 */
    out[26] = (uint8_t)((port >> 8) ^ cookie[0]);
    out[27] = (uint8_t)((port & 0xFF) ^ cookie[1]);
    for (int i = 0; i < 4; i++) {
        out[28 + i] = (uint8_t)(ip[i] ^ cookie[i]);
    }
    return 32;
}

static void *fake_stun_thread(void *arg)
{
    fake_stun_t *s = (fake_stun_t *)arg;
    for (;;) {
        struct pollfd pfd = { .fd = s->sock, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 1500) <= 0) {
            return NULL;
        }
        uint8_t buf[512];
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(s->sock, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len);
        if (n != 20 || buf[0] != 0 || buf[1] != 1) {
            continue; /* ICE checks etc. are not binding requests of ours */
        }
        s->requests++;
        if (s->answer) {
            uint8_t reply[32];
            size_t len = make_response(buf + 8, reply);
            (void)sendto(s->sock, reply, len, 0, (struct sockaddr *)&from, from_len);
            return NULL;
        }
    }
}

static void fake_stun_start(fake_stun_t *s, int answer, pthread_t *thread)
{
    memset(s, 0, sizeof(*s));
    s->answer = answer;
    s->sock = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(s->sock >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s->sock, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    CHECK(getsockname(s->sock, (struct sockaddr *)&addr, &len) == 0);
    s->port = ntohs(addr.sin_port);
    CHECK(pthread_create(thread, NULL, fake_stun_thread, s) == 0);
}

static void offer_answer(int tailscale_only, uint16_t stun_port, uint32_t timeout_ms,
                         char *answer, size_t cap, uint64_t *elapsed_ms)
{
    tailrtc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    tailrtc_t *rtc = tailrtc_create(&cfg);
    CHECK(rtc != NULL);
    tailrtc_set_tailscale_only(rtc, tailscale_only);
    CHECK(tailrtc_set_stun_server(rtc, "127.0.0.1", stun_port, timeout_ms) == 0);

    char fingerprint[96];
    size_t at = 0;
    for (int i = 0; i < 32; i++) {
        at += (size_t)snprintf(fingerprint + at, sizeof(fingerprint) - at, i ? ":AA" : "AA");
    }
    char offer[1500];
    snprintf(offer, sizeof(offer),
             "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n"
             "m=video 9 UDP/TLS/RTP/SAVPF 104\r\nc=IN IP4 0.0.0.0\r\n"
             "a=ice-ufrag:peerufrg\r\na=ice-pwd:peerpassword123456789012\r\n"
             "a=fingerprint:sha-256 %s\r\na=setup:actpass\r\na=mid:0\r\na=recvonly\r\n"
             "a=rtcp-mux\r\na=rtpmap:104 H264/90000\r\n"
             "a=fmtp:104 packetization-mode=1;profile-level-id=640032\r\n",
             fingerprint);
    const char *host_ips[] = {tailscale_only ? "100.64.0.1" : "127.0.0.1"};
    uint64_t start = tailrtc_now_ms();
    CHECK(tailrtc_handle_offer(rtc, offer, host_ips, 1, answer, cap) == 0);
    *elapsed_ms = tailrtc_now_ms() - start;
    tailrtc_destroy(rtc);
}

static void test_parse(void)
{
    uint8_t tx[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    uint8_t request[20], reply[32];
    CHECK(tailrtc_stun_build_plain_request(tx, request, sizeof(request)) == 20);
    CHECK(tailrtc_stun_build_plain_request(tx, request, 19) < 0);
    size_t len = make_response(tx, reply);

    struct sockaddr_storage mapped;
    CHECK(tailrtc_stun_parse_plain_response(reply, len, tx, &mapped) == 0);
    const struct sockaddr_in *v4 = (const struct sockaddr_in *)&mapped;
    CHECK(v4->sin_family == AF_INET);
    CHECK(ntohs(v4->sin_port) == 54321);
    CHECK(ntohl(v4->sin_addr.s_addr) == 0xCB007107u);

    for (size_t cut = 0; cut < len; cut++) {
        CHECK(tailrtc_stun_parse_plain_response(reply, cut, tx, &mapped) != 0);
    }
    uint8_t other_tx[12] = {0};
    CHECK(tailrtc_stun_parse_plain_response(reply, len, other_tx, &mapped) != 0);
    reply[23] = 200; /* attribute runs past the message */
    CHECK(tailrtc_stun_parse_plain_response(reply, len, tx, &mapped) != 0);
}

int main(void)
{
    test_parse();

    char answer[4096];
    uint64_t elapsed = 0;
    fake_stun_t stun;
    pthread_t thread;

    /* Reachable STUN server: the answer carries the public candidate. */
    fake_stun_start(&stun, 1, &thread);
    offer_answer(0, stun.port, 1000, answer, sizeof(answer), &elapsed);
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(strstr(answer, " 203.0.113.7 54321 typ srflx raddr 127.0.0.1 rport ") != NULL);
    CHECK(strstr(answer, " typ host generation 0") != NULL);
    CHECK(elapsed < 900);
    close(stun.sock);

    /* Silent server: bounded wait, retransmits, host candidates only. */
    fake_stun_start(&stun, 0, &thread);
    offer_answer(0, stun.port, 500, answer, sizeof(answer), &elapsed);
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(strstr(answer, "typ srflx") == NULL);
    CHECK(strstr(answer, " typ host generation 0") != NULL);
    CHECK(elapsed >= 450 && elapsed < 2000);
    CHECK(stun.requests >= 2);
    close(stun.sock);

    /* Tailscale-only sessions never contact the STUN server. */
    fake_stun_start(&stun, 1, &thread);
    offer_answer(1, stun.port, 500, answer, sizeof(answer), &elapsed);
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(stun.requests == 0);
    CHECK(strstr(answer, "typ srflx") == NULL);
    close(stun.sock);

    printf("test_stun_client: ok\n");
    return 0;
}
#endif
