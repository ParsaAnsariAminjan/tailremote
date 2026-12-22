#pragma once
// Rendezvous agent for Windows: remote access by a 9-digit ID (see
// docs/rendezvous-design.md). Same protocol and trust rules as the Linux agent
// (linux/src/host/tr_rendezvous.c): the host decides who connects, checks its
// own session token and allow-list, and forwards only to its private loopback
// server. Uses WinHTTP, BCrypt and WTS only.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace tv::rdv {

struct Settings {
    std::string server;      // https://remote.example.com, empty = disabled
    std::string registerKey; // optional
};

struct Config {
    Settings settings;
    std::wstring dir; // identity and password are stored here
    std::string hostName;
    uint16_t localPort = 0; // private loopback server
    std::string agentKey;   // secret that server requires
    // Returns true to accept. Empty = a Windows message box on the desktop.
    std::function<bool(const std::string& viewer, const std::string& ip)> prompt;
};

class Agent {
public:
    static std::unique_ptr<Agent> start(Config cfg);
    ~Agent();
    bool stunServer(std::string& ip, uint16_t& port) const;

private:
    Agent() = default;
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

Settings loadSettings(const std::wstring& dir);
std::string randomHex(size_t bytes);
bool routeAllowed(std::string_view method, std::string_view path);
bool derivePasswordKey(std::string_view password, std::string_view hostId, uint8_t key[32]);
// `tailremote rendezvous <server URL [KEY]|off|id|set-password|clear-password>`
int runCli(const std::wstring& dir, int argc, const std::string* argv);

} // namespace tv::rdv
