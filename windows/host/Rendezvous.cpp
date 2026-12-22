#include "Rendezvous.h"
#include "Json.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <wtsapi32.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <mutex>
#include <thread>
#include <vector>

namespace tv::rdv {
namespace {

constexpr int kKdfIterations = 600000;
constexpr size_t kMinPassword = 10;
constexpr int64_t kProofWindow = 300;
constexpr int64_t kTokenIdle = 12 * 3600;
constexpr size_t kMaxTokens = 8;
constexpr int kMaxWorkers = 24;
constexpr size_t kMaxReply = 512 * 1024;
constexpr size_t kMaxLine = 600 * 1024;

// ---- small helpers ----------------------------------------------------------

std::wstring widen(std::string_view s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string toHex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < n; ++i) {
        out += d[p[i] >> 4];
        out += d[p[i] & 15];
    }
    return out;
}

bool equalConstantTime(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return diff == 0;
}

bool safeWord(std::string_view s, size_t min, size_t max) {
    if (s.size() < min || s.size() > max) return false;
    return std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '-' || c == '_' || c == '.' || c == ':';
    });
}

std::string cleanLabel(std::string_view in) {
    std::string out;
    for (char c : in) {
        if (out.size() < 64 && c >= 0x20 && c < 0x7f) out += c;
    }
    return out;
}

bool readFile(const std::wstring& path, std::string& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    char buf[2048];
    DWORD n = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf), &n, nullptr);
    CloseHandle(h);
    out.assign(buf, ok ? n : 0);
    return !out.empty();
}

// The directory is inside the user's profile, whose ACL it inherits.
bool writeFile(const std::wstring& path, std::string_view text) {
    const std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD n = 0;
    BOOL ok = WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &n, nullptr) && n == text.size();
    CloseHandle(h);
    return ok && MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING);
}

bool hmacSha256(const uint8_t* key, size_t keyLen, std::string_view msg, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return false;
    }
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = BCryptCreateHash(alg, &hash, nullptr, 0, const_cast<PUCHAR>(key), static_cast<ULONG>(keyLen), 0) == 0 &&
              BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(msg.data())),
                             static_cast<ULONG>(msg.size()), 0) == 0 &&
              BCryptFinishHash(hash, out, 32, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// ---- HTTP (WinHTTP) ----------------------------------------------------------

struct Request {
    HINTERNET session = nullptr, connect = nullptr, request = nullptr;
    ~Request() {
        if (request) WinHttpCloseHandle(request);
        if (connect) WinHttpCloseHandle(connect);
        if (session) WinHttpCloseHandle(session);
    }
    // Sends the request and waits for the response headers; returns the status or 0.
    int send(const std::string& url, const wchar_t* method, const std::string& headers,
             std::string_view body, int timeoutMs) {
        const std::wstring wurl = widen(url);
        wchar_t host[256] = {}, path[1024] = {};
        URL_COMPONENTS parts{};
        parts.dwStructSize = sizeof(parts);
        parts.lpszHostName = host;
        parts.dwHostNameLength = 255;
        parts.lpszUrlPath = path;
        parts.dwUrlPathLength = 1023;
        if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &parts)) return 0;
        const bool loopback = wcscmp(host, L"127.0.0.1") == 0;
        session = WinHttpOpen(L"TailRemote", loopback ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                              WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!session) return 0;
        WinHttpSetTimeouts(session, 8000, 8000, timeoutMs, timeoutMs);
        connect = WinHttpConnect(session, host, parts.nPort, 0);
        if (!connect) return 0;
        request = WinHttpOpenRequest(connect, method, path, nullptr, WINHTTP_NO_REFERER,
                                     WINHTTP_DEFAULT_ACCEPT_TYPES,
                                     parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0);
        if (!request) return 0;
        DWORD never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &never, sizeof(never));
        DWORD noCookies = WINHTTP_DISABLE_COOKIES;
        WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &noCookies, sizeof(noCookies));
        const std::wstring wheaders = widen(headers);
        if (!wheaders.empty()) {
            WinHttpAddRequestHeaders(request, wheaders.c_str(), static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD);
        }
        const DWORD len = static_cast<DWORD>(body.size());
        if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                len ? const_cast<char*>(body.data()) : WINHTTP_NO_REQUEST_DATA, len, len, 0) ||
            !WinHttpReceiveResponse(request, nullptr)) {
            return 0;
        }
        DWORD status = 0, size = sizeof(status);
        WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
        return static_cast<int>(status);
    }
};

int call(const std::string& url, const wchar_t* method, const std::string& headers,
         std::string_view body, int timeoutMs, std::string& out) {
    Request r;
    const int status = r.send(url, method, headers, body, timeoutMs);
    out.clear();
    char buf[8192];
    DWORD n = 0;
    while (status && WinHttpReadData(r.request, buf, sizeof(buf), &n) && n > 0) {
        if (out.size() + n > kMaxReply) return 0;
        out.append(buf, n);
    }
    return status;
}

struct Token {
    std::string value;
    int64_t lastUsed = 0;
};

} // namespace

std::string randomHex(size_t bytes) {
    std::vector<uint8_t> raw(bytes);
    if (BCryptGenRandom(nullptr, raw.data(), static_cast<ULONG>(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    return toHex(raw.data(), bytes);
}

bool derivePasswordKey(std::string_view password, std::string_view hostId, uint8_t key[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return false;
    }
    std::string salt = "tailremote-rdv-v1:" + std::string(hostId);
    const bool ok = BCryptDeriveKeyPBKDF2(alg, reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
                                          static_cast<ULONG>(password.size()),
                                          reinterpret_cast<PUCHAR>(salt.data()), static_cast<ULONG>(salt.size()),
                                          kKdfIterations, key, 32, 0) == 0;
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool routeAllowed(std::string_view method, std::string_view path) {
    if (!path.starts_with("/api/") || path.size() > 200 || path.find("..") != std::string_view::npos ||
        path.find("//") != std::string_view::npos) {
        return false;
    }
    for (char c : path) {
        if (!(safeWord(std::string_view(&c, 1), 1, 1) && c != ':') && !std::strchr("/?=&", c)) return false;
    }
    const std::string_view p = path.substr(0, path.find('?'));
    const bool get = method == "GET", post = method == "POST", del = method == "DELETE";
    if (p == "/api/status") return get;
    if (p == "/api/offer" || p == "/api/displays") return post;
    if (p == "/api/clipboard") return get || post;
    if (p.starts_with("/api/displays/")) {
        const auto id = p.substr(14);
        return del && !id.empty() && id.find('/') == std::string_view::npos;
    }
    if (p.starts_with("/api/sessions/") && p.size() > 14 && p[14] != '/') {
        const auto slash = p.find('/', 14);
        if (slash == std::string_view::npos) return del;
        const auto tail = p.substr(slash);
        if (tail == "/stats") return get;
        return post && (tail == "/stream" || tail == "/audio" || tail == "/display");
    }
    return false;
}

Settings loadSettings(const std::wstring& dir) {
    Settings s;
    std::string text;
    if (readFile(dir + L"\\rendezvous-server", text)) {
        const auto nl = text.find('\n');
        s.server = text.substr(0, nl);
        if (nl != std::string::npos) s.registerKey = text.substr(nl + 1, text.find('\n', nl + 1) - nl - 1);
    }
    while (!s.server.empty() && (s.server.back() == '/' || s.server.back() == '\r')) s.server.pop_back();
    return s;
}

// ---- agent -------------------------------------------------------------------

struct Agent::Impl : std::enable_shared_from_this<Agent::Impl> {
    Config cfg;
    std::string id, secret;
    std::thread thread;
    std::atomic_bool stop{false};
    std::atomic_int workers{0};

    mutable std::mutex mu; // everything below
    HINTERNET stream = nullptr;
    std::vector<Token> tokens;
    std::vector<std::string> nonces, cancelled;
    std::string stunIp;
    uint16_t stunPort = 0;
    bool prompting = false;
    int failures = 0;
    int64_t lockedUntil = 0;

    static int64_t now() { return static_cast<int64_t>(std::time(nullptr)); }

    void reply(const std::string& json) {
        std::string out;
        call(cfg.settings.server + "/v1/hosts/answer", L"POST",
             "Authorization: Bearer " + secret + "\r\nContent-Type: application/json", json, 15000, out);
    }

    void replyError(const std::string& requestId, const char* code) {
        auto doc = MutJsonDoc::object();
        doc.root().set("requestId", requestId.c_str());
        doc.root().addObj("error").set("code", code);
        reply(doc.dump());
    }

    void replyHttp(const std::string& requestId, int status, const std::string& body) {
        auto doc = MutJsonDoc::object();
        doc.root().set("requestId", requestId.c_str());
        auto answer = doc.root().addObj("answer");
        answer.set("status", static_cast<int64_t>(status));
        answer.set("contentType", "application/json");
        answer.set("body", body.c_str());
        reply(doc.dump());
    }

    bool tokenValid(const std::string& value) {
        std::lock_guard lock(mu);
        bool ok = false;
        for (auto& t : tokens) {
            if (now() - t.lastUsed < kTokenIdle && equalConstantTime(t.value, value)) {
                t.lastUsed = now();
                ok = true;
            }
        }
        return ok;
    }

    bool passwordOk(const JsonVal& auth) {
        std::string hex;
        if (!readFile(cfg.dir + L"\\rendezvous-password", hex) || hex.size() < 64) return false;
        uint8_t key[32];
        for (int i = 0; i < 32; ++i) {
            unsigned v = 0;
            if (std::sscanf(hex.c_str() + i * 2, "%2x", &v) != 1) return false;
            key[i] = static_cast<uint8_t>(v);
        }
        const std::string nonce = auth.str("nonce"), proof = auth.str("proof");
        const int64_t ts = auth.i64("ts"), t = now();
        std::lock_guard lock(mu);
        bool ok = t >= lockedUntil && safeWord(nonce, 32, 32) && proof.size() == 64 &&
                  ts > t - kProofWindow && ts < t + kProofWindow &&
                  std::find(nonces.begin(), nonces.end(), nonce) == nonces.end();
        if (ok) {
            uint8_t mac[32];
            ok = hmacSha256(key, 32, "connect|" + id + "|" + std::to_string(ts) + "|" + nonce, mac) &&
                 equalConstantTime(toHex(mac, 32), proof);
        }
        if (ok) {
            nonces.push_back(nonce);
            if (nonces.size() > 64) nonces.erase(nonces.begin());
            failures = 0;
        } else if (t >= lockedUntil && ++failures >= 5) {
            lockedUntil = t + 600;
            failures = 0;
        }
        return ok;
    }

    bool askOwner(const std::string& viewer, const std::string& ip) {
        if (cfg.prompt) return cfg.prompt(viewer, ip);
        std::wstring title = L"TailRemote connection request";
        std::wstring text = widen(viewer + " (" + ip + ") wants to view and control this computer.\n\nAllow it?");
        DWORD session = 0;
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || session == 0) {
            session = WTSGetActiveConsoleSessionId();
        }
        DWORD response = 0;
        const BOOL shown = WTSSendMessageW(
            WTS_CURRENT_SERVER_HANDLE, session, title.data(), static_cast<DWORD>(title.size() * sizeof(wchar_t)),
            text.data(), static_cast<DWORD>(text.size() * sizeof(wchar_t)),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST, 60, &response, TRUE);
        return shown && response == IDYES;
    }

    void onConnect(const JsonVal& ev) {
        const std::string requestId = ev.str("requestId");
        if (!safeWord(requestId, 8, 39)) return;
        const JsonVal auth = ev["auth"];
        if (auth.isObject()) {
            if (!passwordOk(auth)) return replyError(requestId, "auth-failed");
        } else {
            {
                std::lock_guard lock(mu);
                if (prompting) return replyError(requestId, "host-busy");
                prompting = true;
            }
            const std::string name = cleanLabel(ev["hello"].str("name", "Unknown viewer"));
            const bool accepted = askOwner(name, cleanLabel(ev.str("viewerIp")));
            bool gone = false;
            {
                std::lock_guard lock(mu);
                prompting = false;
                gone = std::find(cancelled.begin(), cancelled.end(), requestId) != cancelled.end();
            }
            if (gone) return;
            if (!accepted) return replyError(requestId, "rejected");
        }
        const std::string token = randomHex(16);
        if (token.empty()) return replyError(requestId, "internal");
        {
            std::lock_guard lock(mu);
            if (tokens.size() >= kMaxTokens) {
                tokens.erase(std::min_element(tokens.begin(), tokens.end(),
                                              [](const Token& a, const Token& b) { return a.lastUsed < b.lastUsed; }));
            }
            tokens.push_back({token, now()});
        }
        auto doc = MutJsonDoc::object();
        doc.root().set("requestId", requestId.c_str());
        doc.root().addObj("answer").set("token", token.c_str());
        reply(doc.dump());
    }

    void onHttp(const JsonVal& ev) {
        const std::string requestId = ev.str("requestId");
        if (!safeWord(requestId, 8, 39)) return;
        if (!tokenValid(ev.str("token"))) {
            return replyHttp(requestId, 401, "{\"error\":\"Session expired\",\"authRequired\":true}");
        }
        const std::string method = ev.str("method"), path = ev.str("path"), ip = ev.str("viewerIp");
        if (!routeAllowed(method, path)) {
            return replyHttp(requestId, 403,
                             "{\"error\":\"Not available remotely\",\"code\":\"not-available-remotely\"}");
        }
        const std::string base = "http://127.0.0.1:" + std::to_string(cfg.localPort);
        const std::string headers = "X-TR-Agent-Key: " + cfg.agentKey + "\r\nX-TR-Viewer-IP: " +
                                    (safeWord(ip, 2, 63) ? ip : std::string("remote")) + "\r\nOrigin: " + base +
                                    "\r\nContent-Type: application/json";
        std::string out;
        const int status = call(base + path, widen(method).c_str(), headers, ev.str("body"), 14000, out);
        if (!status) return replyHttp(requestId, 502, "{\"error\":\"Host did not respond\"}");
        replyHttp(requestId, status, out.empty() ? std::string("{}") : out);
    }

    void dispatch(const std::string& event, const std::string& data) {
        auto doc = std::make_shared<JsonDoc>(JsonDoc::parse(data));
        if (!doc->isObject()) return;
        if (event == "connect-cancel") {
            std::lock_guard lock(mu);
            cancelled.push_back(doc->root().str("requestId"));
            if (cancelled.size() > 8) cancelled.erase(cancelled.begin());
            return;
        }
        const bool connect = event == "connect-request";
        if ((!connect && event != "http-request") || workers.load() >= kMaxWorkers) return;
        ++workers;
        std::thread([self = shared_from_this(), doc, connect] {
            if (connect) self->onConnect(doc->root());
            else self->onHttp(doc->root());
            --self->workers;
        }).detach();
    }

    bool loadIdentity() {
        std::string text;
        if (!readFile(cfg.dir + L"\\rendezvous.json", text)) return false;
        auto doc = JsonDoc::parse(text);
        if (!doc.isObject()) return false;
        const auto root = doc.root();
        if (root.str("server") != cfg.settings.server || !safeWord(root.str("id"), 9, 9) ||
            !safeWord(root.str("token"), 16, 120)) {
            return false;
        }
        id = root.str("id");
        secret = root.str("token");
        return true;
    }

    bool registerHost() {
        auto body = MutJsonDoc::object();
        body.root().set("name", cfg.hostName.c_str());
        body.root().set("os", "windows");
        if (!cfg.settings.registerKey.empty()) body.root().set("registerKey", cfg.settings.registerKey.c_str());
        std::string out;
        if (call(cfg.settings.server + "/v1/hosts/register", L"POST", "Content-Type: application/json",
                 body.dump(), 15000, out) != 201) {
            return false;
        }
        auto doc = JsonDoc::parse(out);
        if (!doc.isObject() || !safeWord(doc.root().str("id"), 9, 9) || !safeWord(doc.root().str("token"), 16, 120)) {
            return false;
        }
        auto state = MutJsonDoc::object();
        state.root().set("server", cfg.settings.server.c_str());
        state.root().set("id", doc.root().str("id").c_str());
        state.root().set("token", doc.root().str("token").c_str());
        return writeFile(cfg.dir + L"\\rendezvous.json", state.dump()) && loadIdentity();
    }

    // Takes the first "stun:host:port" the server advertises and resolves it here,
    // so a slow DNS never delays an offer.
    void refreshIce() {
        std::string out;
        if (call(cfg.settings.server + "/v1/ice", L"GET", "", "", 8000, out) != 200) return;
        const auto at = out.find("\"stun:");
        if (at == std::string::npos) return;
        const std::string url = out.substr(at + 6, out.find('"', at + 6) - at - 6);
        const auto colon = url.find(':');
        const std::string host = url.substr(0, colon);
        const int port = colon == std::string::npos ? 3478 : std::atoi(url.c_str() + colon + 1);
        WSADATA wsa;
        if (port <= 0 || port > 65535 || WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;
        addrinfo hints{};
        hints.ai_family = AF_INET;
        addrinfo* res = nullptr;
        if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
            const auto* b = reinterpret_cast<const uint8_t*>(&reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr);
            std::lock_guard lock(mu);
            stunIp = std::to_string(b[0]) + "." + std::to_string(b[1]) + "." + std::to_string(b[2]) + "." +
                     std::to_string(b[3]);
            stunPort = static_cast<uint16_t>(port);
            freeaddrinfo(res);
        }
        WSACleanup();
    }

    void streamEvents() {
        Request r;
        // Read timeout 60 s: the server pings every 20 s.
        const int status = r.send(cfg.settings.server + "/v1/hosts/events", L"GET",
                                  "Authorization: Bearer " + secret, "", 60000);
        if (status == 401) {
            DeleteFileW((cfg.dir + L"\\rendezvous.json").c_str());
            secret.clear();
            return;
        }
        if (status != 200) return;
        {
            std::lock_guard lock(mu);
            if (stop) return;
            stream = r.request; // the destructor of Agent closes it to unblock ReadData
        }
        std::string line, event;
        char ch[512];
        DWORD n = 0;
        while (!stop && WinHttpQueryDataAvailable(r.request, &n) && n > 0 &&
               WinHttpReadData(r.request, ch, std::min<DWORD>(n, sizeof(ch)), &n) && n > 0) {
            for (DWORD i = 0; i < n; ++i) {
                if (ch[i] != '\n') {
                    if (line.size() < kMaxLine) line += ch[i];
                    continue;
                }
                if (line.starts_with("event: ")) event = line.substr(7);
                else if (line.starts_with("data: ")) dispatch(event, line.substr(6));
                else if (line.empty()) event.clear();
                line.clear();
            }
        }
        std::lock_guard lock(mu);
        if (!stream) r.request = nullptr; // already closed by the destructor
        stream = nullptr;
    }

    void run() {
        int backoff = 1;
        while (!stop) {
            if (!secret.empty() || loadIdentity() || registerHost()) {
                refreshIce();
                const int64_t started = now();
                streamEvents();
                if (now() - started > 60) backoff = 1;
            }
            for (int i = 0; i < backoff * 10 && !stop; ++i) Sleep(100);
            backoff = backoff < 16 ? backoff * 2 : 30;
        }
    }
};

std::unique_ptr<Agent> Agent::start(Config cfg) {
    const std::string& url = cfg.settings.server;
    // Plain HTTP would expose session tokens; allow it only for local testing.
    if (!url.starts_with("https://") && !url.starts_with("http://127.0.0.1")) return nullptr;
    auto agent = std::unique_ptr<Agent>(new Agent());
    agent->impl_ = std::make_shared<Impl>();
    agent->impl_->cfg = std::move(cfg);
    agent->impl_->thread = std::thread([impl = agent->impl_.get()] { impl->run(); });
    return agent;
}

Agent::~Agent() {
    impl_->stop = true;
    {
        std::lock_guard lock(impl_->mu);
        if (impl_->stream) WinHttpCloseHandle(impl_->stream);
        impl_->stream = nullptr;
    }
    if (impl_->thread.joinable()) impl_->thread.join();
    // Detached workers hold their own reference to impl_ (an open prompt times out).
}

bool Agent::stunServer(std::string& ip, uint16_t& port) const {
    std::lock_guard lock(impl_->mu);
    ip = impl_->stunIp;
    port = impl_->stunPort;
    return !ip.empty();
}

// ---- command line ------------------------------------------------------------

int runCli(const std::wstring& dir, int argc, const std::string* argv) {
    const std::string cmd = argc > 0 ? argv[0] : "id";
    if (cmd == "server" && argc >= 2) {
        if (!argv[1].starts_with("https://") && !argv[1].starts_with("http://127.0.0.1")) {
            std::fputs("The URL must start with https://\n", stderr);
            return 2;
        }
        CreateDirectoryW(dir.c_str(), nullptr);
        if (!writeFile(dir + L"\\rendezvous-server", argv[1] + "\n" + (argc > 2 ? argv[2] : "") + "\n")) return 1;
        std::puts("Saved. Restart TailRemote to apply.");
        return 0;
    }
    if (cmd == "off") {
        DeleteFileW((dir + L"\\rendezvous-server").c_str());
        std::puts("Remote access by ID disabled. Restart TailRemote to apply.");
        return 0;
    }
    if (cmd == "clear-password") {
        DeleteFileW((dir + L"\\rendezvous-password").c_str());
        std::puts("Unattended access disabled.");
        return 0;
    }
    std::string text;
    std::string id;
    if (readFile(dir + L"\\rendezvous.json", text)) {
        auto doc = JsonDoc::parse(text);
        if (doc.isObject()) id = doc.root().str("id");
    }
    if (cmd != "id" && cmd != "set-password") {
        std::fputs("Usage: tailremote rendezvous [server <url> [register-key]|off|id|set-password|clear-password]\n", stderr);
        return 2;
    }
    if (id.size() != 9) {
        std::fputs("Not registered yet. Run `tailremote rendezvous server <url>` and start TailRemote.\n", stderr);
        return 1;
    }
    if (cmd == "id") {
        std::printf("%s %s %s\n", id.substr(0, 3).c_str(), id.substr(3, 3).c_str(), id.substr(6).c_str());
        return 0;
    }
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    const bool console = GetConsoleMode(in, &mode);
    if (console) {
        SetConsoleMode(in, mode & ~ENABLE_ECHO_INPUT);
        std::fputs("New unattended-access password: ", stderr);
    }
    char pw[256] = {};
    const bool got = std::fgets(pw, sizeof(pw), stdin) != nullptr;
    if (console) {
        SetConsoleMode(in, mode);
        std::fputs("\n", stderr);
    }
    pw[std::strcspn(pw, "\r\n")] = '\0';
    uint8_t key[32];
    if (!got || std::strlen(pw) < kMinPassword) {
        std::fputs("Use at least 10 characters.\n", stderr);
        return 1;
    }
    if (!derivePasswordKey(pw, id, key) || !writeFile(dir + L"\\rendezvous-password", toHex(key, 32))) return 1;
    std::puts("Unattended access enabled.");
    return 0;
}

} // namespace tv::rdv
