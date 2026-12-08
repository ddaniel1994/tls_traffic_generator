#include "common/json.hpp"
#include "dataplane/worker_base.hpp"
#include "tls/capabilities.hpp"
#include "tls/pki.hpp"
#include "tls/ssl_ctx_builder.hpp"

#include <csignal>
#include <cstring>
#include <fstream>
#include <iostream>
#include <openssl/opensslv.h>
#include <sstream>
#include <string>
#include <sys/resource.h>

namespace {

tlsgen::EngineControl* g_ctrl = nullptr;

void handle_signal(int sig) {
    if (!g_ctrl) return;
    if (sig == SIGUSR1) {
        g_ctrl->stop_immediate.store(true, std::memory_order_relaxed);
    } else if (sig == SIGTERM || sig == SIGINT) {
        g_ctrl->stop_graceful.store(true, std::memory_order_relaxed);
    }
}

void raise_nofile_limit() {
    struct rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) != 0) return;
    rlim_t target = 1048576;
    if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < target) {
        target = rl.rlim_max;
    }
    if (rl.rlim_cur < target) {
        rl.rlim_cur = target;
        ::setrlimit(RLIMIT_NOFILE, &rl);
    }
}

std::string read_file_contents(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Cannot open config file: " + path);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

void print_usage(const char* prog) {
    std::cerr << "Usage:\n"
              << "  " << prog << " --capabilities\n"
              << "  " << prog << " --gen-pki --config <file.json>\n"
              << "  " << prog << " --validate --config <file.json>\n"
              << "  " << prog << " --run --role <client|server> --config <file.json>\n";
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);

    std::string mode;
    std::string role;
    std::string config_path;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--capabilities") {
            mode = "capabilities";
        } else if (arg == "--gen-pki") {
            mode = "gen-pki";
        } else if (arg == "--validate") {
            mode = "validate";
        } else if (arg == "--run") {
            mode = "run";
        } else if (arg == "--role" && i + 1 < argc) {
            role = argv[++i];
        } else if (arg == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--version") {
            std::cout << "tlsgen-engine 1.0.0 (" << OPENSSL_VERSION_TEXT << ")\n";
            return 0;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    if (mode.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    try {
        if (mode == "capabilities") {
            tlsgen::TlsCapabilities caps = tlsgen::discover_tls_capabilities();
            std::cout << caps.to_json().dump(2) << "\n";
            return 0;
        }

        if (config_path.empty()) {
            std::cerr << "--config <file> is required for --" << mode << "\n";
            return 1;
        }

        std::string raw_json = read_file_contents(config_path);
        tlsgen::JsonValue cfg_json = tlsgen::JsonValue::parse(raw_json);

        if (mode == "gen-pki") {
            tlsgen::PkiRequest req = tlsgen::pki_request_from_config(cfg_json);
            tlsgen::PkiBundle bundle = tlsgen::generate_ephemeral_pki(req);
            std::cout << bundle.to_json().dump(2) << "\n";
            return 0;
        }

        tlsgen::RunConfig cfg = tlsgen::RunConfig::from_json(cfg_json);

        if (mode == "validate") {
            tlsgen::ValidationResult res = tlsgen::validate_and_dry_run(cfg);
            std::cout << res.to_json().dump(2) << "\n";
            return res.valid ? 0 : 2;
        }

        if (mode == "run") {
            if (role != "client" && role != "server") {
                std::cerr << "--role must be 'client' or 'server'\n";
                return 1;
            }
            raise_nofile_limit();

            tlsgen::EngineControl ctrl;
            g_ctrl = &ctrl;

            struct sigaction sa{};
            sa.sa_handler = handle_signal;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = 0;
            ::sigaction(SIGTERM, &sa, nullptr);
            ::sigaction(SIGINT, &sa, nullptr);
            ::sigaction(SIGUSR1, &sa, nullptr);

            int rc = (role == "server")
                         ? tlsgen::run_server_engine(cfg, ctrl)
                         : tlsgen::run_client_engine(cfg, ctrl);
            g_ctrl = nullptr;
            return rc;
        }
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 2;
    }

    return 1;
}
