// Drives the agent without the rest of the host: self-checks, then serves a
// real rendezvous server, forwarding to a local HTTP server given on the
// command line. Used to test under Wine; also builds with MSVC.
//   harness <server> <dir> <localPort> <agentKey> accept|reject|cli ...
#include "Rendezvous.h"
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    using namespace tv::rdv;
    auto widen = [](const char* s) { return std::wstring(s, s + std::char_traits<char>::length(s)); };
    if (argc >= 3 && std::string(argv[1]) == "cli") {
        std::vector<std::string> args(argv + 3, argv + argc);
        return runCli(widen(argv[2]), static_cast<int>(args.size()), args.data());
    }
    if (argc != 6) return 2;
    if (!routeAllowed("GET", "/api/status") || !routeAllowed("POST", "/api/sessions/a1/stream") ||
        routeAllowed("POST", "/api/auth") || routeAllowed("DELETE", "/api/sessions/..") ||
        routeAllowed("POST", "/api/files/upload") || routeAllowed("GET", "/api/%73tatus")) {
        std::puts("route check FAILED");
        return 1;
    }
    Config cfg;
    cfg.settings.server = argv[1];
    cfg.dir = widen(argv[2]);
    CreateDirectoryW(cfg.dir.c_str(), nullptr);
    cfg.hostName = "harness";
    cfg.localPort = static_cast<uint16_t>(std::atoi(argv[3]));
    cfg.agentKey = argv[4];
    const bool accept = std::string(argv[5]) == "accept";
    cfg.prompt = [accept](const std::string& viewer, const std::string&) {
        std::printf("prompt for %s\n", viewer.c_str());
        return accept;
    };
    auto agent = Agent::start(std::move(cfg));
    if (!agent) return 1;
    Sleep(25000);
    std::puts("stopping");
    agent.reset();
    std::puts("stopped");
    return 0;
}
