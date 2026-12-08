#pragma once

#include "common/ip_pool.hpp"
#include "common/json.hpp"
#include "tls/pki.hpp"
#include <array>
#include <cstdint>
#include <memory>
#include <openssl/ssl.h>
#include <string>
#include <utility>
#include <vector>

namespace tlsgen {

enum class ResumptionMode {
    None,
    SessionId,
    Tickets,
    Both
};

enum class MtlsVerifyMode {
    None,
    Optional,
    Required
};

enum class SniMode {
    None,
    Fixed,
    Templated,
    List
};

enum class LoadMode {
    Cps,
    Bulk,
    KeepAlive
};

enum class CloseMode {
    GracefulFin,
    FastRst
};

enum class PayloadDirection {
    ClientToServer,
    ServerToClient,
    Bidirectional
};

enum class StopType {
    Duration,
    TotalConnections,
    TotalBytes,
    Manual
};

struct ResumptionConfig {
    ResumptionMode mode = ResumptionMode::None;
    uint64_t reuse_count = 0;
    uint64_t ticket_lifetime_sec = 300;
    int num_tickets = 2;
    std::string ticket_seed_hex;
};

struct OcspConfig {
    bool server_staple = false;
    bool client_require = false;
};

struct SniConfig {
    SniMode mode = SniMode::None;
    std::string value;
    std::vector<std::string> list;

    std::string resolve_for_tuple(uint32_t client_ip, uint32_t server_ip, uint16_t server_port, uint64_t idx) const;
};

struct PkiConfig {
    std::string mode = "auto_ephemeral";
    std::string key_type = "ECDSA-P256";
    std::string ca_pem;
    std::string server_cert_pem;
    std::string server_key_pem;
    std::string client_cert_pem;
    std::string client_key_pem;
    std::string ocsp_response_b64;
};

struct TlsSideConfig {
    int seclevel = 2;
    std::string min_version = "TLSv1.2";
    std::string max_version = "TLSv1.3";
    std::string cipher_list = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384";
    std::string ciphersuites = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
    std::string groups = "X25519:P-256:P-384";
    std::string sigalgs;
    std::string client_sigalgs;
    bool server_cipher_preference = true;
    std::vector<std::string> alpn;
    bool alpn_enforce = false;
    ResumptionConfig resumption;
    MtlsVerifyMode mtls_verify = MtlsVerifyMode::None;
    bool verify_hostname = false;
    int verify_depth = 4;
    OcspConfig ocsp_stapling;
    bool extended_master_secret = true;
    bool encrypt_then_mac = true;
    bool middlebox_compat = true;
    bool allow_renegotiation = false;
    uint64_t key_update_bytes = 0;
    bool early_data = false;
    uint32_t max_send_fragment = 16384;
    std::vector<std::pair<std::string, std::string>> ssl_conf_cmds;
};

struct NetworkConfig {
    std::string client_interface = "enp6s18";
    std::string server_interface = "enp6s18";
    std::string client_cidr = "127.0.0.1/32";
    std::string server_cidr = "127.0.0.2/32";
    std::vector<uint16_t> server_ports = {8443};
    TupleDistMode tuple_distribution = TupleDistMode::RoundRobin;
    bool strip_host_edges = false;
};

struct LoadConfig {
    LoadMode mode = LoadMode::Cps;
    int worker_threads = 4;
    uint64_t target_cps = 0;
    uint64_t max_concurrent = 1024;
    double ramp_up_sec = 0.0;
    double ramp_down_sec = 0.0;
    StopType stop_type = StopType::Duration;
    double duration_sec = 10.0;
    uint64_t total_connections = 0;
    uint64_t total_bytes = 0;
    CloseMode close_mode = CloseMode::GracefulFin;
    PayloadDirection payload_direction = PayloadDirection::Bidirectional;
    size_t io_chunk_bytes = 4096;
    size_t payload_bytes = 0;
    size_t request_bytes = 64;
    size_t response_bytes = 64;
    uint64_t requests_per_conn = 0;
    uint64_t think_time_ms = 0;
    uint64_t connect_timeout_ms = 5000;
    uint64_t drain_timeout_ms = 3000;
};

struct TicketKeyMaterial {
    std::array<uint8_t, 16> key_name{};
    std::array<uint8_t, 32> aes_key{};
    std::array<uint8_t, 32> hmac_key{};
};

struct RunConfig {
    std::string name;
    bool allow_mismatch_negative_test = false;
    NetworkConfig network;
    LoadConfig load;
    TlsSideConfig client_tls;
    TlsSideConfig server_tls;
    SniConfig sni;
    PkiConfig pki;
    TicketKeyMaterial ticket_key;

    static RunConfig from_json(const JsonValue& root);
};

// Attached to SSL_CTX via ex_data so callbacks can inspect config safely without global mutable state
struct SslCtxRuntimeData {
    std::vector<uint8_t> alpn_wire;
    bool alpn_enforce = false;
    std::vector<uint8_t> ocsp_der;
    bool ocsp_client_require = false;
    TicketKeyMaterial ticket_key;
    bool has_ticket_key = false;
    std::string last_sni;
};

struct BuiltSslCtx {
    std::unique_ptr<OSSL_LIB_CTX, decltype(&OSSL_LIB_CTX_free)> libctx{nullptr, &OSSL_LIB_CTX_free};
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx{nullptr, &SSL_CTX_free};
    std::shared_ptr<SslCtxRuntimeData> runtime;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
};

int parse_tls_version(const std::string& s);
std::string tls_version_to_string(int ver);

BuiltSslCtx build_ssl_ctx(const RunConfig& cfg, bool is_server, const PkiBundle* ephemeral_override = nullptr);

struct ValidationResult {
    bool valid = false;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
    std::string negotiated_version;
    std::string negotiated_cipher;
    std::string negotiated_alpn;

    JsonValue to_json() const;
};

ValidationResult validate_and_dry_run(const RunConfig& cfg);

} // namespace tlsgen
