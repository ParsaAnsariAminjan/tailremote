#include "tr_rendezvous.h"

#include "../tr_json.h"
#include "../util/tr_curl.h"
#include "tr_proc.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* From TailRTC (works with both of its crypto backends). */
int tailrtc_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *data, size_t data_len, uint8_t out[32]);

/* libcurl options not listed in tr_curl.h */
#define RDV_CURLOPT_LOW_SPEED_LIMIT 19
#define RDV_CURLOPT_LOW_SPEED_TIME 20
#define RDV_CURLOPT_NOPROGRESS 43
#define RDV_CURLOPT_CUSTOMREQUEST 10036
#define RDV_CURLOPT_XFERINFODATA 10057
#define RDV_CURLOPT_XFERINFOFUNCTION 20219

#define KDF_ITERATIONS 600000
#define MIN_PASSWORD_LEN 10
#define PROOF_WINDOW_S 300
#define MAX_TOKENS 8
#define TOKEN_IDLE_S (12 * 3600)
#define MAX_WORKERS 24
#define MAX_PROMPTS 1
#define PROMPT_TIMEOUT_S 60
#define MAX_REPLY_BODY (512 * 1024)
#define MAX_EVENT_LINE (600 * 1024)

typedef struct {
    char token[33];
    time_t last_used;
} rdv_token_t;

struct tr_rdv {
    char server[256];
    char config_dir[512];
    char runtime_dir[512];
    char host_name[128];
    uint16_t local_port;
    bool (*local_token)(void *ctx, char *out, size_t cap);
    void *ctx;

    char id[16];
    char secret_token[128]; /* "<id>.<secret>" for the server */

    pthread_t thread;
    atomic_bool stop;
    atomic_int workers;

    pthread_mutex_t mu; /* everything below */
    rdv_token_t tokens[MAX_TOKENS];
    char stun_ip[64];
    uint16_t stun_port;
    int prompts;
    char cancelled[8][40]; /* recently cancelled connect requests */
    int cancelled_next;
    char nonces[64][40];
    int nonce_next;
    int pw_failures;
    time_t pw_locked_until;

    /* event stream parser (main thread only) */
    char *line;
    size_t line_len;
    char event[32];
};

/* ---- small helpers ------------------------------------------------------ */

static bool random_hex(char *out, size_t bytes)
{
    uint8_t raw[32];
    if (bytes > sizeof(raw) || getrandom(raw, bytes, 0) != (ssize_t)bytes) {
        return false;
    }
    for (size_t i = 0; i < bytes; i++) {
        snprintf(out + i * 2, 3, "%02x", raw[i]);
    }
    return true;
}

static void to_hex(const uint8_t *raw, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) {
        snprintf(out + i * 2, 3, "%02x", raw[i]);
    }
}

static bool equal_ct(const void *a, const void *b, size_t n)
{
    const uint8_t *x = a, *y = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (uint8_t)(x[i] ^ y[i]);
    }
    return diff == 0;
}

static bool is_safe_word(const char *s, size_t min, size_t max)
{
    size_t n = s ? strlen(s) : 0;
    if (n < min || n > max) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (!isalnum((unsigned char)s[i]) && s[i] != '-' && s[i] != '_' && s[i] != '.' && s[i] != ':') {
            return false;
        }
    }
    return true;
}

/* Viewer-supplied text ends up in a notification and a terminal. */
static void clean_label(const char *in, char *out, size_t cap)
{
    size_t n = 0;
    for (; in && *in && n + 1 < cap && n < 64; in++) {
        unsigned char c = (unsigned char)*in;
        if (c >= 0x20 && c < 0x7f && c != '<' && c != '>' && c != '&' && c != '\\') {
            out[n++] = (char)c;
        }
    }
    out[n] = '\0';
}

static bool write_private(const char *path, const char *text)
{
    char tmp[640];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    size_t len = strlen(text);
    bool ok = write(fd, text, len) == (ssize_t)len;
    ok = close(fd) == 0 && ok;
    return ok && rename(tmp, path) == 0;
}

static bool read_small(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "re");
    if (!f) {
        return false;
    }
    size_t n = fread(out, 1, cap - 1, f);
    fclose(f);
    out[n] = '\0';
    return n > 0;
}

static void runtime_dir(const char *config_dir, char *out, size_t cap)
{
    const char *run = getenv("XDG_RUNTIME_DIR");
    if (run && run[0] == '/') {
        snprintf(out, cap, "%s/tailremote-rdv", run);
    } else {
        snprintf(out, cap, "%s/rdv-run", config_dir);
    }
    (void)mkdir(out, 0700);
}

void tr_rdv_derive_key(const char *password, const char *host_id, uint8_t key[32])
{
    /* PBKDF2-HMAC-SHA256, one block; matches WebCrypto in web/remote.js. */
    uint8_t salt[64];
    int n = snprintf((char *)salt, sizeof(salt) - 4, "tailremote-rdv-v1:%s", host_id);
    memcpy(salt + n, "\0\0\0\1", 4);
    uint8_t u[32], next[32];
    const uint8_t *pw = (const uint8_t *)password;
    size_t pw_len = strlen(password);
    tailrtc_hmac_sha256(pw, pw_len, salt, (size_t)n + 4, u);
    memcpy(key, u, 32);
    for (int i = 1; i < KDF_ITERATIONS; i++) {
        tailrtc_hmac_sha256(pw, pw_len, u, 32, next);
        memcpy(u, next, 32);
        for (int j = 0; j < 32; j++) {
            key[j] ^= u[j];
        }
    }
}

bool tr_rdv_route_allowed(const char *method, const char *path)
{
    if (!method || !path || strncmp(path, "/api/", 5) != 0 || strlen(path) > 200 ||
        strstr(path, "..") || strstr(path, "//") || strchr(path, '%')) {
        return false;
    }
    for (const char *p = path; *p; p++) {
        if (!isalnum((unsigned char)*p) && !strchr("/_-.?=&", *p)) {
            return false;
        }
    }
    char p[201];
    snprintf(p, sizeof(p), "%s", path);
    char *query = strchr(p, '?');
    if (query) {
        *query = '\0';
    }
    bool get = strcmp(method, "GET") == 0;
    bool post = strcmp(method, "POST") == 0;
    bool del = strcmp(method, "DELETE") == 0;
    if (strcmp(p, "/api/status") == 0) return get;
    if (strcmp(p, "/api/offer") == 0 || strcmp(p, "/api/displays") == 0) return post;
    if (strcmp(p, "/api/clipboard") == 0) return get || post;
    if (strncmp(p, "/api/displays/", 14) == 0) {
        return del && p[14] && !strchr(p + 14, '/');
    }
    if (strncmp(p, "/api/sessions/", 14) == 0 && p[14] && p[14] != '/') {
        const char *tail = strchr(p + 14, '/');
        if (!tail) return del;
        if (strcmp(tail, "/stats") == 0) return get;
        return post && (strcmp(tail, "/stream") == 0 || strcmp(tail, "/audio") == 0 ||
                        strcmp(tail, "/display") == 0);
    }
    return false;
}

/* ---- HTTP ---------------------------------------------------------------- */

typedef struct {
    char *data;
    size_t len;
    size_t max;
} rdv_buf_t;

static size_t collect(char *ptr, size_t size, size_t n, void *ud)
{
    rdv_buf_t *b = ud;
    size_t add = size * n;
    if (b->len + add > b->max) {
        return 0;
    }
    char *grown = realloc(b->data, b->len + add + 1);
    if (!grown) {
        return 0;
    }
    b->data = grown;
    memcpy(b->data + b->len, ptr, add);
    b->len += add;
    b->data[b->len] = '\0';
    return add;
}

/* Returns the HTTP status, or 0 on a transport error. */
static long http_call(const char *method, const char *url, const char *const *headers,
                      const char *body, long timeout_ms, rdv_buf_t *out)
{
    const tr_curl_api_t *curl = tr_curl_get();
    if (!curl) {
        return 0;
    }
    void *h = curl->easy_init();
    if (!h) {
        return 0;
    }
    void *list = NULL;
    for (int i = 0; headers && headers[i]; i++) {
        list = curl->slist_append(list, headers[i]);
    }
    curl->easy_setopt(h, TR_CURLOPT_URL, url);
    curl->easy_setopt(h, TR_CURLOPT_NOSIGNAL, 1L);
    curl->easy_setopt(h, TR_CURLOPT_FOLLOWLOCATION, 0L);
    curl->easy_setopt(h, TR_CURLOPT_TIMEOUT_MS, timeout_ms);
    curl->easy_setopt(h, TR_CURLOPT_CONNECTTIMEOUT_MS, 8000L);
    curl->easy_setopt(h, TR_CURLOPT_HTTPHEADER, list);
    if (strncmp(url, "http://127.0.0.1:", 17) == 0) {
        curl->easy_setopt(h, TR_CURLOPT_PROXY, ""); /* never proxy loopback */
    }
    if (strcmp(method, "POST") == 0) {
        curl->easy_setopt(h, TR_CURLOPT_POSTFIELDSIZE, (long)strlen(body ? body : ""));
        curl->easy_setopt(h, TR_CURLOPT_POSTFIELDS, body ? body : "");
    } else if (strcmp(method, "DELETE") == 0) {
        curl->easy_setopt(h, RDV_CURLOPT_CUSTOMREQUEST, "DELETE");
    }
    curl->easy_setopt(h, TR_CURLOPT_WRITEFUNCTION, collect);
    curl->easy_setopt(h, TR_CURLOPT_WRITEDATA, out);
    long status = 0;
    if (curl->easy_perform(h) == 0) {
        curl->easy_getinfo(h, TR_CURLINFO_RESPONSE_CODE, &status);
    }
    curl->slist_free_all(list);
    curl->easy_cleanup(h);
    return status;
}

static void server_answer(tr_rdv_t *r, const char *json)
{
    char url[320], auth[160];
    snprintf(url, sizeof(url), "%s/v1/hosts/answer", r->server);
    snprintf(auth, sizeof(auth), "Authorization: Bearer %s", r->secret_token);
    const char *headers[] = {auth, "Content-Type: application/json", NULL};
    rdv_buf_t out = {.max = 4096};
    (void)http_call("POST", url, headers, json, 15000, &out);
    free(out.data);
}

static void answer_error(tr_rdv_t *r, const char *request_id, const char *code)
{
    tr_jb_t jb;
    tr_jb_init(&jb, 128);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "requestId", request_id);
    tr_jb_kv_obj_begin(&jb, "error");
    tr_jb_kv_str(&jb, "code", code);
    tr_jb_obj_end(&jb);
    tr_jb_obj_end(&jb);
    char *json = tr_jb_take(&jb, NULL);
    if (json) {
        server_answer(r, json);
        free(json);
    }
}

/* ---- session tokens ------------------------------------------------------ */

static bool token_mint(tr_rdv_t *r, char out[33])
{
    if (!random_hex(out, 16)) {
        return false;
    }
    pthread_mutex_lock(&r->mu);
    int slot = 0;
    for (int i = 1; i < MAX_TOKENS; i++) {
        if (r->tokens[i].last_used < r->tokens[slot].last_used) {
            slot = i; /* an empty or the least recently used slot */
        }
    }
    memcpy(r->tokens[slot].token, out, 33);
    r->tokens[slot].last_used = time(NULL);
    pthread_mutex_unlock(&r->mu);
    return true;
}

static bool token_valid(tr_rdv_t *r, const char *token)
{
    if (!token || strlen(token) != 32) {
        return false;
    }
    bool ok = false;
    time_t now = time(NULL);
    pthread_mutex_lock(&r->mu);
    for (int i = 0; i < MAX_TOKENS; i++) {
        if (r->tokens[i].token[0] && now - r->tokens[i].last_used < TOKEN_IDLE_S &&
            equal_ct(r->tokens[i].token, token, 32)) {
            r->tokens[i].last_used = now;
            ok = true;
        }
    }
    pthread_mutex_unlock(&r->mu);
    return ok;
}

/* ---- unattended password ------------------------------------------------- */

static bool password_check(tr_rdv_t *r, const tr_jv_t *auth)
{
    char path[640], hex[80];
    snprintf(path, sizeof(path), "%s/rendezvous-password", r->config_dir);
    if (!read_small(path, hex, sizeof(hex)) || strlen(hex) < 64) {
        return false;
    }
    uint8_t key[32];
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) {
            return false;
        }
        key[i] = (uint8_t)v;
    }
    const char *nonce = tr_jv_str(tr_jv_get(auth, "nonce"), "");
    const char *proof = tr_jv_str(tr_jv_get(auth, "proof"), "");
    int64_t ts = tr_jv_i64(tr_jv_get(auth, "ts"), 0);
    int64_t now = (int64_t)time(NULL);

    pthread_mutex_lock(&r->mu);
    bool ok = now >= r->pw_locked_until && is_safe_word(nonce, 32, 32) &&
              strlen(proof) == 64 && ts > now - PROOF_WINDOW_S && ts < now + PROOF_WINDOW_S;
    for (int i = 0; ok && i < 64; i++) {
        ok = strcmp(r->nonces[i], nonce) != 0; /* replay */
    }
    if (ok) {
        char msg[128], expect[65];
        uint8_t mac[32];
        int n = snprintf(msg, sizeof(msg), "connect|%s|%lld|%s", r->id, (long long)ts, nonce);
        tailrtc_hmac_sha256(key, sizeof(key), (const uint8_t *)msg, (size_t)n, mac);
        to_hex(mac, 32, expect);
        ok = equal_ct(expect, proof, 64);
    }
    if (ok) {
        snprintf(r->nonces[r->nonce_next], sizeof(r->nonces[0]), "%s", nonce);
        r->nonce_next = (r->nonce_next + 1) % 64;
        r->pw_failures = 0;
    } else if (now >= r->pw_locked_until && ++r->pw_failures >= 5) {
        r->pw_locked_until = now + 600;
        r->pw_failures = 0;
    }
    pthread_mutex_unlock(&r->mu);
    return ok;
}

/* ---- asking the owner ---------------------------------------------------- */

typedef struct {
    const char *body;
    atomic_bool stop;
    atomic_int result; /* 0 pending/no answer, 1 accept, -1 reject */
} notify_t;

static void *notify_thread(void *arg)
{
    notify_t *n = arg;
    const char *argv[] = {"notify-send", "-a", "TailRemote", "-u", "critical", "-t", "60000", "-w",
                          "-A", "accept=Accept", "-A", "reject=Reject", "--",
                          "TailRemote connection request", n->body, NULL};
    char *out = NULL;
    int code = 0;
    if (tr_proc_capture_cancellable(argv, PROMPT_TIMEOUT_S * 1000, 256, false, &n->stop,
                                    &out, NULL, &code) == 0 && code == 0 && out) {
        if (strncmp(out, "accept", 6) == 0) atomic_store(&n->result, 1);
        if (strncmp(out, "reject", 6) == 0) atomic_store(&n->result, -1);
    }
    free(out);
    return NULL;
}

static bool is_cancelled(tr_rdv_t *r, const char *request_id)
{
    bool found = false;
    pthread_mutex_lock(&r->mu);
    for (int i = 0; i < 8; i++) {
        found = found || strcmp(r->cancelled[i], request_id) == 0;
    }
    pthread_mutex_unlock(&r->mu);
    return found;
}

/* 1 accept, -1 reject or no answer, 0 the viewer gave up. */
static int ask_owner(tr_rdv_t *r, const char *request_id, const char *name, const char *ip)
{
    char request_path[640], decision_path[640], text[512];
    snprintf(request_path, sizeof(request_path), "%s/request", r->runtime_dir);
    snprintf(decision_path, sizeof(decision_path), "%s/decision", r->runtime_dir);
    (void)unlink(decision_path);
    snprintf(text, sizeof(text), "%s\n%s\n%s\n", request_id, name, ip);
    (void)write_private(request_path, text);
    fprintf(stderr, "tailremote: connection request from %s (%s). "
                    "Run `tailremote rendezvous accept` or `reject`.\n", name, ip);

    char body[256];
    snprintf(body, sizeof(body), "%s (%s) wants to view and control this computer.", name, ip);
    notify_t n = {.body = body};
    atomic_init(&n.stop, false);
    atomic_init(&n.result, 0);
    pthread_t notifier;
    bool notifying = tr_proc_find_in_path("notify-send") &&
                     pthread_create(&notifier, NULL, notify_thread, &n) == 0;

    int verdict = -1;
    time_t deadline = time(NULL) + PROMPT_TIMEOUT_S;
    while (time(NULL) < deadline && !atomic_load(&r->stop)) {
        if (is_cancelled(r, request_id)) {
            verdict = 0;
            break;
        }
        if (atomic_load(&n.result) != 0) {
            verdict = atomic_load(&n.result);
            break;
        }
        char decision[96];
        if (read_small(decision_path, decision, sizeof(decision))) {
            char word[8] = {0}, id[64] = {0};
            if (sscanf(decision, "%7s %63s", word, id) == 2 && strcmp(id, request_id) == 0) {
                verdict = strcmp(word, "accept") == 0 ? 1 : -1;
                break;
            }
        }
        usleep(200 * 1000);
    }
    if (notifying) {
        atomic_store(&n.stop, true);
        pthread_join(notifier, NULL);
    }
    (void)unlink(request_path);
    (void)unlink(decision_path);
    return verdict;
}

/* ---- event handlers (worker threads) ------------------------------------- */

static void handle_connect(tr_rdv_t *r, const tr_jv_t *ev)
{
    const char *request_id = tr_jv_str(tr_jv_get(ev, "requestId"), "");
    if (!is_safe_word(request_id, 8, 39)) {
        return;
    }
    char name[80], ip[64];
    clean_label(tr_jv_str(tr_jv_get(tr_jv_get(ev, "hello"), "name"), "Unknown viewer"), name, sizeof(name));
    clean_label(tr_jv_str(tr_jv_get(ev, "viewerIp"), ""), ip, sizeof(ip));

    const tr_jv_t *auth = tr_jv_get(ev, "auth");
    if (auth && tr_jv_is_obj(auth)) {
        if (!password_check(r, auth)) {
            answer_error(r, request_id, "auth-failed");
            return;
        }
    } else {
        pthread_mutex_lock(&r->mu);
        bool busy = r->prompts >= MAX_PROMPTS;
        if (!busy) r->prompts++;
        pthread_mutex_unlock(&r->mu);
        if (busy) {
            answer_error(r, request_id, "host-busy");
            return;
        }
        int verdict = ask_owner(r, request_id, name, ip);
        pthread_mutex_lock(&r->mu);
        r->prompts--;
        pthread_mutex_unlock(&r->mu);
        if (verdict == 0) return;
        if (verdict < 0) {
            answer_error(r, request_id, "rejected");
            return;
        }
    }

    char token[33], json[192];
    if (!token_mint(r, token)) {
        answer_error(r, request_id, "internal");
        return;
    }
    snprintf(json, sizeof(json), "{\"requestId\":\"%s\",\"answer\":{\"token\":\"%s\"}}", request_id, token);
    server_answer(r, json);
}

static void answer_http(tr_rdv_t *r, const char *request_id, long status, const char *body)
{
    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "requestId", request_id);
    tr_jb_kv_obj_begin(&jb, "answer");
    tr_jb_kv_int(&jb, "status", status);
    tr_jb_kv_str(&jb, "contentType", "application/json");
    tr_jb_kv_str(&jb, "body", body);
    tr_jb_obj_end(&jb);
    tr_jb_obj_end(&jb);
    char *json = tr_jb_take(&jb, NULL);
    if (json) {
        server_answer(r, json);
        free(json);
    }
}

static void handle_http(tr_rdv_t *r, const tr_jv_t *ev)
{
    const char *request_id = tr_jv_str(tr_jv_get(ev, "requestId"), "");
    const char *method = tr_jv_str(tr_jv_get(ev, "method"), "");
    const char *path = tr_jv_str(tr_jv_get(ev, "path"), "");
    const char *ip = tr_jv_str(tr_jv_get(ev, "viewerIp"), "");
    if (!is_safe_word(request_id, 8, 39)) {
        return;
    }
    if (!token_valid(r, tr_jv_str(tr_jv_get(ev, "token"), ""))) {
        answer_http(r, request_id, 401, "{\"error\":\"Session expired\",\"authRequired\":true}");
        return;
    }
    if (!tr_rdv_route_allowed(method, path)) {
        answer_http(r, request_id, 403, "{\"error\":\"Not available remotely\",\"code\":\"not-available-remotely\"}");
        return;
    }
    char local[65] = {0};
    if (!r->local_token(r->ctx, local, sizeof(local))) {
        answer_http(r, request_id, 503, "{\"error\":\"Host unavailable\"}");
        return;
    }
    char url[320], cookie[128], origin[64], viewer[96];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u%s", (unsigned)r->local_port, path);
    snprintf(cookie, sizeof(cookie), "Cookie: tr_auth=%s", local);
    snprintf(origin, sizeof(origin), "Origin: http://127.0.0.1:%u", (unsigned)r->local_port);
    snprintf(viewer, sizeof(viewer), "X-TR-Viewer-IP: %s", is_safe_word(ip, 2, 63) ? ip : "remote");
    const char *headers[] = {cookie, origin, viewer, "Content-Type: application/json", "Expect:", NULL};
    rdv_buf_t out = {.max = MAX_REPLY_BODY};
    long status = http_call(method, url, headers, tr_jv_str(tr_jv_get(ev, "body"), ""), 14000, &out);
    if (status == 0) {
        answer_http(r, request_id, 502, "{\"error\":\"Host did not respond\"}");
    } else {
        answer_http(r, request_id, status, out.data ? out.data : "{}");
    }
    free(out.data);
}

typedef struct {
    tr_rdv_t *rdv;
    tr_jv_t *ev;
    bool connect;
} job_t;

static void *worker(void *arg)
{
    job_t *job = arg;
    tr_rdv_t *r = job->rdv;
    if (job->connect) handle_connect(r, job->ev);
    else handle_http(r, job->ev);
    tr_json_free(job->ev);
    free(job);
    atomic_fetch_sub(&r->workers, 1);
    return NULL;
}

static void dispatch(tr_rdv_t *r, const char *event, const char *data)
{
    tr_jv_t *ev = tr_json_parse(data, strlen(data));
    if (!ev) {
        return;
    }
    if (strcmp(event, "connect-cancel") == 0) {
        pthread_mutex_lock(&r->mu);
        snprintf(r->cancelled[r->cancelled_next], sizeof(r->cancelled[0]), "%s",
                 tr_jv_str(tr_jv_get(ev, "requestId"), ""));
        r->cancelled_next = (r->cancelled_next + 1) % 8;
        pthread_mutex_unlock(&r->mu);
    }
    bool connect = strcmp(event, "connect-request") == 0;
    if ((connect || strcmp(event, "http-request") == 0) && atomic_load(&r->workers) < MAX_WORKERS) {
        job_t *job = malloc(sizeof(*job));
        if (job) {
            *job = (job_t){.rdv = r, .ev = ev, .connect = connect};
            atomic_fetch_add(&r->workers, 1);
            pthread_t t;
            if (pthread_create(&t, NULL, worker, job) == 0) {
                pthread_detach(t);
                return;
            }
            atomic_fetch_sub(&r->workers, 1);
            free(job);
        }
    }
    tr_json_free(ev);
}

static size_t on_stream(char *ptr, size_t size, size_t n, void *ud)
{
    tr_rdv_t *r = ud;
    for (size_t i = 0; i < size * n; i++) {
        if (ptr[i] != '\n') {
            if (r->line_len + 1 >= MAX_EVENT_LINE) return 0;
            r->line[r->line_len++] = ptr[i];
            continue;
        }
        r->line[r->line_len] = '\0';
        if (strncmp(r->line, "event: ", 7) == 0) {
            snprintf(r->event, sizeof(r->event), "%s", r->line + 7);
        } else if (strncmp(r->line, "data: ", 6) == 0) {
            dispatch(r, r->event, r->line + 6);
        } else if (r->line_len == 0) {
            r->event[0] = '\0';
        }
        r->line_len = 0;
    }
    return size * n;
}

static int on_progress(void *ud, int64_t a, int64_t b, int64_t c, int64_t d)
{
    (void)a; (void)b; (void)c; (void)d;
    return atomic_load(&((tr_rdv_t *)ud)->stop) ? 1 : 0;
}

/* ---- registration, ICE, main loop ---------------------------------------- */

static bool load_identity(tr_rdv_t *r)
{
    char path[640], text[512];
    snprintf(path, sizeof(path), "%s/rendezvous.json", r->config_dir);
    if (!read_small(path, text, sizeof(text))) {
        return false;
    }
    tr_jv_t *v = tr_json_parse(text, strlen(text));
    bool ok = strcmp(tr_jv_str(tr_jv_get(v, "server"), ""), r->server) == 0;
    const char *id = tr_jv_str(tr_jv_get(v, "id"), "");
    const char *token = tr_jv_str(tr_jv_get(v, "token"), "");
    ok = ok && strlen(id) == 9 && is_safe_word(id, 9, 9) && is_safe_word(token, 16, 120);
    if (ok) {
        snprintf(r->id, sizeof(r->id), "%s", id);
        snprintf(r->secret_token, sizeof(r->secret_token), "%s", token);
    }
    tr_json_free(v);
    return ok;
}

static bool register_host(tr_rdv_t *r)
{
    tr_jb_t jb;
    tr_jb_init(&jb, 128);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "name", r->host_name);
    tr_jb_kv_str(&jb, "os", "linux");
    const char *key = getenv("TAILREMOTE_REGISTER_KEY");
    if (key && key[0]) {
        tr_jb_kv_str(&jb, "registerKey", key);
    }
    tr_jb_obj_end(&jb);
    char *body = tr_jb_take(&jb, NULL);
    char url[320];
    snprintf(url, sizeof(url), "%s/v1/hosts/register", r->server);
    const char *headers[] = {"Content-Type: application/json", NULL};
    rdv_buf_t out = {.max = 4096};
    long status = body ? http_call("POST", url, headers, body, 15000, &out) : 0;
    free(body);
    bool ok = false;
    if (status == 201 && out.data) {
        tr_jv_t *v = tr_json_parse(out.data, out.len);
        const char *id = tr_jv_str(tr_jv_get(v, "id"), "");
        const char *token = tr_jv_str(tr_jv_get(v, "token"), "");
        if (strlen(id) == 9 && is_safe_word(id, 9, 9) && is_safe_word(token, 16, 120)) {
            tr_jb_init(&jb, 256);
            tr_jb_obj_begin(&jb);
            tr_jb_kv_str(&jb, "server", r->server);
            tr_jb_kv_str(&jb, "id", id);
            tr_jb_kv_str(&jb, "token", token);
            tr_jb_obj_end(&jb);
            char *state = tr_jb_take(&jb, NULL);
            char path[640];
            snprintf(path, sizeof(path), "%s/rendezvous.json", r->config_dir);
            ok = state && write_private(path, state) && load_identity(r);
            free(state);
        }
        tr_json_free(v);
    }
    free(out.data);
    return ok;
}

static void refresh_ice(tr_rdv_t *r)
{
    char url[320];
    snprintf(url, sizeof(url), "%s/v1/ice", r->server);
    rdv_buf_t out = {.max = 8192};
    if (http_call("GET", url, NULL, NULL, 8000, &out) == 200 && out.data) {
        tr_jv_t *v = tr_json_parse(out.data, out.len);
        const tr_jv_t *servers = tr_jv_get(v, "iceServers");
        for (size_t i = 0; i < tr_jv_len(servers); i++) {
            const char *u = tr_jv_str(tr_jv_at(tr_jv_get(tr_jv_at(servers, i), "urls"), 0), "");
            char host[200] = {0};
            unsigned port = 3478;
            if (strncmp(u, "stun:", 5) != 0 || sscanf(u + 5, "%199[^:?]:%u", host, &port) < 1 ||
                port == 0 || port > 65535) {
                continue;
            }
            /* Resolve here so a slow DNS never delays an offer. */
            struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM};
            struct addrinfo *res = NULL;
            if (getaddrinfo(host, NULL, &hints, &res) == 0 && res) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)(const void *)res->ai_addr;
                char ip[64];
                if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) {
                    pthread_mutex_lock(&r->mu);
                    snprintf(r->stun_ip, sizeof(r->stun_ip), "%s", ip);
                    r->stun_port = (uint16_t)port;
                    pthread_mutex_unlock(&r->mu);
                }
                freeaddrinfo(res);
                break;
            }
        }
        tr_json_free(v);
    }
    free(out.data);
}

bool tr_rdv_stun(tr_rdv_t *r, char *ip, size_t cap, uint16_t *port)
{
    if (!r) return false;
    pthread_mutex_lock(&r->mu);
    bool ok = r->stun_ip[0] != '\0';
    if (ok) {
        snprintf(ip, cap, "%s", r->stun_ip);
        *port = r->stun_port;
    }
    pthread_mutex_unlock(&r->mu);
    return ok;
}

static void stream_events(tr_rdv_t *r)
{
    const tr_curl_api_t *curl = tr_curl_get();
    void *h = curl ? curl->easy_init() : NULL;
    if (!h) return;
    char url[320], auth[160];
    snprintf(url, sizeof(url), "%s/v1/hosts/events", r->server);
    snprintf(auth, sizeof(auth), "Authorization: Bearer %s", r->secret_token);
    void *list = curl->slist_append(NULL, auth);
    r->line_len = 0;
    r->event[0] = '\0';
    curl->easy_setopt(h, TR_CURLOPT_URL, url);
    curl->easy_setopt(h, TR_CURLOPT_NOSIGNAL, 1L);
    curl->easy_setopt(h, TR_CURLOPT_HTTPHEADER, list);
    curl->easy_setopt(h, TR_CURLOPT_CONNECTTIMEOUT_MS, 8000L);
    curl->easy_setopt(h, RDV_CURLOPT_LOW_SPEED_LIMIT, 1L); /* server pings every 20 s */
    curl->easy_setopt(h, RDV_CURLOPT_LOW_SPEED_TIME, 60L);
    curl->easy_setopt(h, RDV_CURLOPT_NOPROGRESS, 0L);
    curl->easy_setopt(h, RDV_CURLOPT_XFERINFOFUNCTION, on_progress);
    curl->easy_setopt(h, RDV_CURLOPT_XFERINFODATA, r);
    curl->easy_setopt(h, TR_CURLOPT_WRITEFUNCTION, on_stream);
    curl->easy_setopt(h, TR_CURLOPT_WRITEDATA, r);
    (void)curl->easy_perform(h);
    long status = 0;
    curl->easy_getinfo(h, TR_CURLINFO_RESPONSE_CODE, &status);
    curl->slist_free_all(list);
    curl->easy_cleanup(h);
    if (status == 401) {
        fprintf(stderr, "tailremote: rendezvous server no longer knows this host; registering again\n");
        char path[640];
        snprintf(path, sizeof(path), "%s/rendezvous.json", r->config_dir);
        (void)unlink(path);
        r->secret_token[0] = '\0';
    }
}

static void *agent_thread(void *arg)
{
    tr_rdv_t *r = arg;
    int backoff = 1;
    while (!atomic_load(&r->stop)) {
        if (r->secret_token[0] || load_identity(r) || register_host(r)) {
            fprintf(stderr, "tailremote: remote ID %.3s %.3s %.3s (%s)\n",
                    r->id, r->id + 3, r->id + 6, r->server);
            refresh_ice(r);
            time_t started = time(NULL);
            stream_events(r);
            if (time(NULL) - started > 60) backoff = 1;
        }
        for (int i = 0; i < backoff * 10 && !atomic_load(&r->stop); i++) {
            usleep(100 * 1000);
        }
        backoff = backoff < 16 ? backoff * 2 : 30;
    }
    return NULL;
}

tr_rdv_t *tr_rdv_start(const tr_rdv_config_t *cfg)
{
    if (!cfg || !cfg->server_url || !cfg->config_dir || !cfg->local_token || !tr_curl_get()) {
        fprintf(stderr, "tailremote: rendezvous needs libcurl and a server URL\n");
        return NULL;
    }
    tr_rdv_t *r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    snprintf(r->server, sizeof(r->server), "%s", cfg->server_url);
    size_t n = strlen(r->server);
    while (n > 0 && r->server[n - 1] == '/') r->server[--n] = '\0';
    /* Plain HTTP would expose session tokens; allow it only for local testing. */
    if (strncmp(r->server, "https://", 8) != 0 && strncmp(r->server, "http://127.0.0.1", 16) != 0) {
        fprintf(stderr, "tailremote: the rendezvous URL must start with https://\n");
        free(r);
        return NULL;
    }
    snprintf(r->config_dir, sizeof(r->config_dir), "%s", cfg->config_dir);
    (void)mkdir(r->config_dir, 0700);
    runtime_dir(r->config_dir, r->runtime_dir, sizeof(r->runtime_dir));
    snprintf(r->host_name, sizeof(r->host_name), "%s", cfg->host_name ? cfg->host_name : "linux");
    r->local_port = cfg->local_port;
    r->local_token = cfg->local_token;
    r->ctx = cfg->ctx;
    r->line = malloc(MAX_EVENT_LINE);
    pthread_mutex_init(&r->mu, NULL);
    atomic_init(&r->stop, false);
    atomic_init(&r->workers, 0);
    if (!r->line || pthread_create(&r->thread, NULL, agent_thread, r) != 0) {
        free(r->line);
        free(r);
        return NULL;
    }
    return r;
}

void tr_rdv_stop(tr_rdv_t *r)
{
    if (!r) return;
    atomic_store(&r->stop, true);
    pthread_join(r->thread, NULL);
    while (atomic_load(&r->workers) > 0) { /* every worker call is time-bounded */
        usleep(50 * 1000);
    }
    pthread_mutex_destroy(&r->mu);
    free(r->line);
    free(r);
}

/* ---- command line -------------------------------------------------------- */

static bool read_password(const char *prompt, char *out, size_t cap)
{
    struct termios old;
    bool tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) {
        struct termios quiet = old;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
        fputs(prompt, stderr);
    }
    bool ok = fgets(out, (int)cap, stdin) != NULL;
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        fputc('\n', stderr);
    }
    if (ok) out[strcspn(out, "\r\n")] = '\0';
    return ok;
}

int tr_rdv_cli(const char *config_dir, int argc, char **argv)
{
    const char *cmd = argc > 0 ? argv[0] : "id";
    char path[640], text[512], run[512];
    snprintf(path, sizeof(path), "%s/rendezvous-password", config_dir);
    if (strcmp(cmd, "clear-password") == 0) {
        if (unlink(path) != 0 && errno != ENOENT) return 1;
        puts("Unattended access disabled.");
        return 0;
    }
    if (strcmp(cmd, "accept") == 0 || strcmp(cmd, "reject") == 0) {
        runtime_dir(config_dir, run, sizeof(run));
        char file[640], id[64] = {0}, decision[96];
        snprintf(file, sizeof(file), "%s/request", run);
        if (!read_small(file, text, sizeof(text)) || sscanf(text, "%63s", id) != 1) {
            fputs("No pending connection request.\n", stderr);
            return 1;
        }
        printf("%sed request:\n%s", cmd, strchr(text, '\n') ? strchr(text, '\n') + 1 : "");
        snprintf(file, sizeof(file), "%s/decision", run);
        snprintf(decision, sizeof(decision), "%s %s\n", cmd, id);
        return write_private(file, decision) ? 0 : 1;
    }

    snprintf(path, sizeof(path), "%s/rendezvous.json", config_dir);
    tr_jv_t *v = read_small(path, text, sizeof(text)) ? tr_json_parse(text, strlen(text)) : NULL;
    char id[16];
    snprintf(id, sizeof(id), "%s", tr_jv_str(tr_jv_get(v, "id"), ""));
    tr_json_free(v);
    if (strlen(id) != 9) {
        fputs("Not registered yet. Start with: tailremote up --rendezvous https://your.server\n", stderr);
        return 1;
    }
    if (strcmp(cmd, "id") == 0) {
        printf("%.3s %.3s %.3s\n", id, id + 3, id + 6);
        return 0;
    }
    if (strcmp(cmd, "set-password") == 0) {
        char pw[256];
        if (!read_password("New unattended-access password: ", pw, sizeof(pw)) ||
            strlen(pw) < MIN_PASSWORD_LEN) {
            fprintf(stderr, "Use at least %d characters.\n", MIN_PASSWORD_LEN);
            return 1;
        }
        uint8_t key[32];
        char hex[65];
        tr_rdv_derive_key(pw, id, key);
        to_hex(key, 32, hex);
        snprintf(path, sizeof(path), "%s/rendezvous-password", config_dir);
        if (!write_private(path, hex)) return 1;
        puts("Unattended access enabled.");
        return 0;
    }
    fputs("Usage: tailremote rendezvous [id|accept|reject|set-password|clear-password]\n", stderr);
    return 2;
}
