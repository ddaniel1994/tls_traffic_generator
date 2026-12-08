#include "common/histogram.hpp"
#include "common/ip_pool.hpp"
#include "common/json.hpp"
#include "dataplane/stats.hpp"
#include "dataplane/worker_base.hpp"
#include "tls/capabilities.hpp"
#include "tls/error_classify.hpp"
#include "tls/pki.hpp"
#include "tls/ssl_ctx_builder.hpp"

#include <cassert>
#include <condition_variable>
#include <csignal>
#include <cstring>
#include <iostream>
#include <mutex>
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/ssl.h>
#include <sstream>
#include <streambuf>
#include <thread>
#include <unordered_set>
#include <vector>

using namespace tlsgen;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond "\n";   \
            std::exit(1);                                                                \
        }                                                                                \
    } while (0)

static void test_json() {
    std::string raw = R"({
        "str": "hello\n\"world\"\\\/\b\f\r\t\u0041\uD83D\uDE00",
        "int": -42,
        "big": 10000000000,
        "flt": 3.14159,
        "b1": true,
        "b2": false,
        "n": null,
        "arr": [1, "two", {"three": 3}]
    })";
    JsonValue v = JsonValue::parse(raw);
    CHECK(v.is_object());
    CHECK(v.get("int").as_int() == -42);
    CHECK(v.get("big").as_int() == 10000000000LL);
    CHECK(v.get("b1").as_bool() == true);
    CHECK(v.get("b2").as_bool() == false);
    CHECK(v.get("n").is_null());
    CHECK(v.get("arr").as_array().size() == 3);
    CHECK(v.get("arr").as_array()[2].get("three").as_int() == 3);

    std::string dumped = v.dump(-1);
    JsonValue rt = JsonValue::parse(dumped);
    CHECK(rt.get("str").as_string() == v.get("str").as_string());
    CHECK(rt.get("big").as_int() == 10000000000LL);

    // Strict error cases
    for (const char* bad : {"", "01", "{bad:1}", "[1,]", "{\"a\":1} trailing", "\"unterminated", "\"\x01\""}) {
        bool threw = false;
        try {
            (void)JsonValue::parse(bad);
        } catch (const JsonParseError&) {
            threw = true;
        }
        CHECK(threw);
    }
    std::cout << "[PASS] test_json\n";
}

static void test_ip_pool_and_tuples() {
    auto c32 = CidrBlock::parse("10.0.0.5/32");
    CHECK(c32.count == 1);
    CHECK(c32.at(0) == c32.first_ip);
    CHECK(format_ipv4(c32.at(0)) == "10.0.0.5");

    auto c31 = CidrBlock::parse("192.168.1.0/31");
    CHECK(c31.count == 2);
    CHECK(format_ipv4(c31.at(0)) == "192.168.1.0");
    CHECK(format_ipv4(c31.at(1)) == "192.168.1.1");

    auto c24_full = CidrBlock::parse("172.20.1.0/24", false);
    CHECK(c24_full.count == 256);
    CHECK(format_ipv4(c24_full.at(0)) == "172.20.1.0");
    CHECK(format_ipv4(c24_full.at(255)) == "172.20.1.255");

    auto c24_hosts = CidrBlock::parse("172.20.1.0/24", true);
    CHECK(c24_hosts.count == 254);
    CHECK(format_ipv4(c24_hosts.at(0)) == "172.20.1.1");
    CHECK(format_ipv4(c24_hosts.at(253)) == "172.20.1.254");

    // Overlap checks
    auto a = CidrBlock::parse("10.204.138.0/21");
    auto b = CidrBlock::parse("10.204.139.0/24");
    auto c = CidrBlock::parse("172.20.0.0/16");
    CHECK(CidrBlock::overlaps(a, b) == true);
    CHECK(CidrBlock::overlaps(b, a) == true);
    CHECK(CidrBlock::overlaps(a, c) == false);

    // Round-robin fastest-rotating client_ip
    auto cli = CidrBlock::parse("172.20.0.0/20"); // 4096
    auto srv = CidrBlock::parse("172.21.0.0/24"); // 256
    TupleMapper rr(cli, srv, {443, 8443}, TupleDistMode::RoundRobin);
    CHECK(rr.total_space() == 4096ULL * 256ULL * 2ULL);

    auto t0 = rr.at(0);
    auto t1 = rr.at(1);
    auto t4096 = rr.at(4096);
    CHECK(t0.server_ip == t1.server_ip);
    CHECK(t0.client_ip + 1 == t1.client_ip);
    CHECK(t4096.client_ip == t0.client_ip);
    CHECK(t4096.server_ip == t0.server_ip + 1);
    CHECK(rr.at(4096ULL * 256ULL).server_port == 8443);

    // Bijective Random permutation on non-power-of-2 sizes
    for (uint64_t sz : {1ULL, 7ULL, 1000ULL, 10003ULL}) {
        BijectivePermuter perm(sz, 0x123456789ABCDEF0ULL);
        std::vector<bool> seen(sz, false);
        for (uint64_t i = 0; i < sz; ++i) {
            uint64_t out = perm.permute(i);
            CHECK(out < sz);
            CHECK(!seen[out]);
            seen[out] = true;
        }
    }

    // 100,000,000+ tuple space without allocating IP arrays
    auto huge_cli = CidrBlock::parse("10.0.0.0/8");    // 16,777,216
    auto huge_srv = CidrBlock::parse("172.16.0.0/16"); // 65,536
    TupleMapper huge_map(huge_cli, huge_srv, {443, 8443}, TupleDistMode::Random);
    CHECK(huge_map.total_space() > 100000000ULL);
    auto ht = huge_map.at(123456789ULL);
    CHECK(huge_cli.contains(ht.client_ip));
    CHECK(huge_srv.contains(ht.server_ip));
    CHECK(ht.server_port == 443 || ht.server_port == 8443);

    std::cout << "[PASS] test_ip_pool_and_tuples\n";
}

static void test_histogram() {
    LatencyHistogram h1, h2;
    for (uint64_t i = 1; i <= 1000; ++i) {
        h1.record(i * 10); // 10..10000 us
    }
    h2.record(1);
    h2.record(67000000); // ~67s
    h1.merge(h2);

    CHECK(h1.count() == 1002);
    CHECK(h1.min() == 1);
    CHECK(h1.max() == 67000000);
    CHECK(h1.p50() >= 4000 && h1.p50() <= 6000);
    CHECK(h1.p95() >= 8500 && h1.p95() <= 10500);
    CHECK(h1.p99() >= 9000 && h1.p99() <= 11000);
    CHECK(h1.min() <= h1.p50() && h1.p50() <= h1.p95() && h1.p95() <= h1.p99() && h1.p99() <= h1.max());

    SingleWriterHistogram swh;
    swh.record(42);
    swh.record(100);
    LatencyHistogram merged;
    swh.merge_into(merged);
    CHECK(merged.count() == 2);
    CHECK(merged.min() == 42);
    CHECK(merged.max() == 100);
    CHECK(merged.p50() >= 42 && merged.p50() <= 100);

    std::cout << "[PASS] test_histogram\n";
}

static void test_capabilities() {
    TlsCapabilities caps = discover_tls_capabilities();
    CHECK(!caps.openssl_version.empty());
    CHECK(!caps.tls13_ciphersuites.empty());
    CHECK(!caps.tls12_ciphers.empty());
    CHECK(!caps.groups.empty());
    CHECK(!caps.sigalgs.empty());

    bool found_tls13 = false, found_tls12 = false, found_tls10 = false;
    for (const auto& p : caps.protocols) {
        if (p.name == "TLSv1.3") {
            found_tls13 = true;
            CHECK(p.supported_seclevel2 == true);
            CHECK(p.max_seclevel == 5);
        }
        if (p.name == "TLSv1.2") {
            found_tls12 = true;
            CHECK(p.supported_seclevel2 == true);
            CHECK(p.max_seclevel == 5);
        }
        if (p.name == "TLSv1") {
            found_tls10 = true;
            CHECK(p.supported_seclevel2 == false);
        }
    }
    CHECK(found_tls13 && found_tls12 && found_tls10);

    std::cout << "[PASS] test_capabilities (tls12=" << caps.tls12_ciphers.size()
              << ", tls13=" << caps.tls13_ciphersuites.size()
              << ", groups=" << caps.groups.size()
              << ", sigalgs=" << caps.sigalgs.size() << ")\n";
}

static void test_pki_and_validation() {
    for (PkiKeyType kt : {PkiKeyType::ECDSA_P256, PkiKeyType::ECDSA_P384, PkiKeyType::RSA2048, PkiKeyType::Ed25519}) {
        PkiRequest preq;
        preq.key_type = kt;
        preq.san_dns = {"tls.lab.local", "localhost"};
        preq.san_ips = {"127.0.0.2"};
        preq.generate_client_cert = true;
        preq.generate_ocsp_response = true;
        PkiBundle pki = generate_ephemeral_pki(preq);
        CHECK(!pki.ca_pem.empty());
        CHECK(!pki.server_cert_pem.empty());
        CHECK(!pki.server_key_pem.empty());
        CHECK(!pki.client_cert_pem.empty());
        CHECK(!pki.client_key_pem.empty());
        CHECK(!pki.ocsp_response_b64.empty());

        auto der = base64_decode(pki.ocsp_response_b64);
        CHECK(!der.empty());
        const unsigned char* p = der.data();
        OCSP_RESPONSE* resp = d2i_OCSP_RESPONSE(nullptr, &p, static_cast<long>(der.size()));
        CHECK(resp != nullptr);
        CHECK(OCSP_response_status(resp) == OCSP_RESPONSE_STATUS_SUCCESSFUL);
        OCSP_RESPONSE_free(resp);
    }

    // 1. Valid TLS 1.3 + mTLS + OCSP Stapling + ALPN + SNI
    PkiRequest req;
    req.key_type = PkiKeyType::ECDSA_P256;
    req.san_dns = {"tls.lab.local"};
    req.san_ips = {"127.0.0.2"};
    PkiBundle pki = generate_ephemeral_pki(req);

    JsonValue j = JsonValue::parse(R"({
        "network": {"client_cidr": "127.0.0.1/32", "server_cidr": "127.0.0.2/32", "server_ports": [8443]},
        "tls": {
            "shared": {
                "seclevel": 2,
                "min_version": "TLSv1.3",
                "max_version": "TLSv1.3",
                "ciphersuites": "TLS_CHACHA20_POLY1305_SHA256",
                "groups": "X25519:P-256",
                "alpn": ["h2", "http/1.1"],
                "alpn_enforce": true,
                "mtls_verify": "required",
                "verify_hostname": true,
                "ocsp_stapling": {"server_staple": true, "client_require": true}
            },
            "sni": {"mode": "fixed", "value": "tls.lab.local"}
        }
    })");
    j["tls"]["pki"]["mode"] = "custom";
    j["tls"]["pki"]["ca_pem"] = pki.ca_pem;
    j["tls"]["pki"]["server_cert_pem"] = pki.server_cert_pem;
    j["tls"]["pki"]["server_key_pem"] = pki.server_key_pem;
    j["tls"]["pki"]["client_cert_pem"] = pki.client_cert_pem;
    j["tls"]["pki"]["client_key_pem"] = pki.client_key_pem;
    j["tls"]["pki"]["ocsp_response_b64"] = pki.ocsp_response_b64;

    RunConfig cfg = RunConfig::from_json(j);
    ValidationResult vr = validate_and_dry_run(cfg);
    if (!vr.valid) {
        for (const auto& e : vr.errors) std::cerr << "Unexpected err: " << e << "\n";
    }
    CHECK(vr.valid == true);
    CHECK(vr.negotiated_version == "TLSv1.3");
    CHECK(vr.negotiated_cipher == "TLS_CHACHA20_POLY1305_SHA256");
    CHECK(vr.negotiated_alpn == "h2");

    // 2. OCSP failure when server doesn't staple but client requires
    {
        JsonValue j_bad_ocsp = j;
        j_bad_ocsp["tls"]["shared"]["ocsp_stapling"]["server_staple"] = false;
        ValidationResult r2 = validate_and_dry_run(RunConfig::from_json(j_bad_ocsp));
        CHECK(r2.valid == false);
    }

    // 3. ALPN enforcement mismatch
    {
        JsonValue j_alpn = j;
        j_alpn["tls"]["client_overrides"] = JsonValue::object();
        JsonValue calpn = JsonValue::array();
        calpn.push_back("custom-proto");
        j_alpn["tls"]["client_overrides"]["alpn"] = calpn;
        ValidationResult r3 = validate_and_dry_run(RunConfig::from_json(j_alpn));
        CHECK(r3.valid == false);
    }

    // 4. @SECLEVEL=2 rejects TLSv1, @SECLEVEL=0 allows (if cipher supported)
    {
        JsonValue j_t10 = j;
        j_t10["tls"]["shared"]["min_version"] = "TLSv1";
        j_t10["tls"]["shared"]["max_version"] = "TLSv1";
        j_t10["tls"]["shared"]["ocsp_stapling"]["client_require"] = false;
        j_t10["tls"]["shared"]["ocsp_stapling"]["server_staple"] = false;
        ValidationResult r4 = validate_and_dry_run(RunConfig::from_json(j_t10));
        CHECK(r4.valid == false);
    }

    // 5. Disjoint TLS versions + allow_mismatch_negative_test
    {
        JsonValue j_neg = j;
        j_neg["tls"]["shared"]["ocsp_stapling"]["client_require"] = false;
        j_neg["tls"]["client_overrides"] = JsonValue::object();
        j_neg["tls"]["client_overrides"]["min_version"] = "TLSv1.2";
        j_neg["tls"]["client_overrides"]["max_version"] = "TLSv1.2";
        j_neg["tls"]["server_overrides"] = JsonValue::object();
        j_neg["tls"]["server_overrides"]["min_version"] = "TLSv1.3";
        j_neg["tls"]["server_overrides"]["max_version"] = "TLSv1.3";

        ValidationResult r_block = validate_and_dry_run(RunConfig::from_json(j_neg));
        CHECK(r_block.valid == false);

        j_neg["allow_mismatch_negative_test"] = true;
        ValidationResult r_allow = validate_and_dry_run(RunConfig::from_json(j_neg));
        CHECK(r_allow.valid == true);
        CHECK(!r_allow.warnings.empty());
    }

    // 6. SSL_CONF_cmd passthrough
    {
        JsonValue j_conf = j;
        JsonValue cmds = JsonValue::array();
        JsonValue cmd = JsonValue::object();
        cmd["cmd"] = "Options";
        cmd["value"] = "-Compression";
        cmds.push_back(cmd);
        j_conf["tls"]["shared"]["ssl_conf_cmds"] = cmds;
        ValidationResult r_conf = validate_and_dry_run(RunConfig::from_json(j_conf));
        CHECK(r_conf.valid == true);
    }

    // 7. Deduplicate server_ports, 64 SAN IPs, and verify_hostname with sni.mode == "none"
    {
        JsonValue j_sni_none = j;
        JsonValue dup_ports = JsonValue::array();
        dup_ports.push_back(8443);
        dup_ports.push_back(9443);
        dup_ports.push_back(8443);
        j_sni_none["network"]["server_ports"] = dup_ports;
        j_sni_none["network"]["server_cidr"] = "127.0.2.0/25"; // 128 IPs -> capped at 64 SAN IPs
        j_sni_none["tls"]["sni"]["mode"] = "none";
        j_sni_none["tls"]["sni"]["value"] = "";
        RunConfig cfg_dedup = RunConfig::from_json(j_sni_none);
        CHECK(cfg_dedup.network.server_ports.size() == 2);
        CHECK(cfg_dedup.network.server_ports[0] == 8443);
        CHECK(cfg_dedup.network.server_ports[1] == 9443);

        PkiRequest pr_64 = pki_request_from_config(j_sni_none);
        CHECK(pr_64.san_ips.size() == 64);

        // With sni.mode="none" and verify_hostname=true, validate_and_dry_run verifies server IP (127.0.2.0)
        j_sni_none["network"]["server_cidr"] = "127.0.0.2/32";
        ValidationResult r_ip_verify = validate_and_dry_run(RunConfig::from_json(j_sni_none));
        CHECK(r_ip_verify.valid == true);
    }

    std::cout << "[PASS] test_pki_and_validation\n";
}

static void test_error_classify() {
    CHECK(classify_errno(ETIMEDOUT) == ErrorCategory::TcpTimeout);
    CHECK(classify_errno(ECONNREFUSED) == ErrorCategory::TcpRefused);
    CHECK(classify_errno(ECONNRESET) == ErrorCategory::TcpReset);
    CHECK(classify_errno(EMFILE) == ErrorCategory::SocketFd);
    CHECK(std::string(error_category_name(ErrorCategory::TlsVersionCipher)) == "tls_version_cipher");
    std::cout << "[PASS] test_error_classify\n";
}

class ThreadSafeCoutCapture {
public:
    ThreadSafeCoutCapture() : old_buf_(std::cout.rdbuf(&buf_)) {}
    ~ThreadSafeCoutCapture() { std::cout.rdbuf(old_buf_); }

    bool wait_for_substring(const std::string& needle, int timeout_ms) {
        return buf_.wait_for(needle, timeout_ms);
    }

    std::vector<JsonValue> parse_ndjson() {
        std::string all = buf_.take_all();
        std::vector<JsonValue> out;
        std::istringstream iss(all);
        std::string line;
        while (std::getline(iss, line)) {
            if (line.empty()) continue;
            out.push_back(JsonValue::parse(line));
        }
        return out;
    }

private:
    class SyncBuf : public std::streambuf {
    public:
        bool wait_for(const std::string& needle, int timeout_ms) {
            std::unique_lock<std::mutex> lk(mu_);
            return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&]() {
                return data_.find(needle) != std::string::npos;
            });
        }

        std::string take_all() {
            std::lock_guard<std::mutex> lk(mu_);
            return data_;
        }

    protected:
        int overflow(int c) override {
            if (c != EOF) {
                std::lock_guard<std::mutex> lk(mu_);
                data_.push_back(static_cast<char>(c));
                if (c == '\n') cv_.notify_all();
            }
            return c;
        }

        std::streamsize xsputn(const char* s, std::streamsize n) override {
            std::lock_guard<std::mutex> lk(mu_);
            data_.append(s, static_cast<size_t>(n));
            cv_.notify_all();
            return n;
        }

    private:
        std::mutex mu_;
        std::condition_variable cv_;
        std::string data_;
    };

    SyncBuf buf_;
    std::streambuf* old_buf_ = nullptr;
};

struct LoopbackOutcome {
    JsonValue server_stopped;
    JsonValue client_stopped;
};

static LoopbackOutcome run_loopback_case(JsonValue cfg_json, const PkiBundle& pki) {
    cfg_json["tls"]["pki"]["mode"] = "custom";
    cfg_json["tls"]["pki"]["ca_pem"] = pki.ca_pem;
    cfg_json["tls"]["pki"]["server_cert_pem"] = pki.server_cert_pem;
    cfg_json["tls"]["pki"]["server_key_pem"] = pki.server_key_pem;
    cfg_json["tls"]["pki"]["client_cert_pem"] = pki.client_cert_pem;
    cfg_json["tls"]["pki"]["client_key_pem"] = pki.client_key_pem;

    RunConfig cfg = RunConfig::from_json(cfg_json);
    EngineControl srv_ctrl;
    EngineControl cli_ctrl;

    int srv_rc = -1;
    int cli_rc = -1;
    std::vector<JsonValue> events;

    {
        ThreadSafeCoutCapture cap;
        std::thread srv_thr([&]() { srv_rc = run_server_engine(cfg, srv_ctrl); });
        CHECK(cap.wait_for_substring("\"role\":\"server\"", 5000));

        cli_rc = run_client_engine(cfg, cli_ctrl);
        srv_ctrl.stop_graceful.store(true, std::memory_order_relaxed);
        srv_thr.join();

        events = cap.parse_ndjson();
    }

    CHECK(srv_rc == 0);
    CHECK(cli_rc == 0);

    LoopbackOutcome out;
    for (const auto& ev : events) {
        if (ev.get("event").as_string_or("") == "stopped") {
            if (ev.get("role").as_string_or("") == "server") out.server_stopped = ev;
            if (ev.get("role").as_string_or("") == "client") out.client_stopped = ev;
        }
    }
    CHECK(out.server_stopped.is_object());
    CHECK(out.client_stopped.is_object());
    return out;
}

static void test_dataplane_loopback() {
    PkiRequest preq;
    preq.key_type = PkiKeyType::ECDSA_P256;
    preq.san_dns = {"tls.lab.local", "localhost"};
    preq.san_ips = {"127.0.0.2"};
    PkiBundle pki = generate_ephemeral_pki(preq);

    // 1. CPS + unique_4tuples == 50 on /32 -> /32
    {
        JsonValue j = JsonValue::parse(R"({
            "network": {
                "client_interface": "lo",
                "server_interface": "lo",
                "client_cidr": "127.0.0.1/32",
                "server_cidr": "127.0.0.2/32",
                "server_ports": [19443]
            },
            "load": {
                "mode": "cps",
                "worker_threads": 2,
                "max_concurrent": 16,
                "payload_bytes": 128,
                "close_mode": "graceful_fin",
                "stop_condition": {"type": "total_connections", "total_connections": 50}
            },
            "tls": {
                "shared": {"seclevel": 2, "min_version": "TLSv1.3", "max_version": "TLSv1.3"}
            }
        })");
        auto res = run_loopback_case(j, pki);
        const auto& cs = res.client_stopped.get("stats");
        const auto& ss = res.server_stopped.get("stats");
        CHECK(cs.get("tls_handshakes_ok").as_uint() == 50);
        CHECK(cs.get("tls_handshakes_err").as_uint() == 0);
        CHECK(cs.get("unique_4tuples").as_uint() == 50);
        CHECK(cs.get("tuple_space").as_uint() >= 28232);
        CHECK(cs.get("bytes_tx").as_uint() == 50ULL * 128ULL);
        CHECK(cs.get("bytes_rx").as_uint() == 50ULL * 128ULL);
        CHECK(ss.get("tls_handshakes_ok").as_uint() == 50);
        CHECK(ss.get("tls_handshakes_err").as_uint() == 0);
        std::cout << "[PASS] loopback cps + unique_4tuples=50\n";
    }

    // 2. Bulk with key_update_bytes > 0 (bidirectional)
    {
        JsonValue j = JsonValue::parse(R"({
            "network": {
                "client_interface": "lo",
                "server_interface": "lo",
                "client_cidr": "127.0.0.1/32",
                "server_cidr": "127.0.0.2/32",
                "server_ports": [19444]
            },
            "load": {
                "mode": "bulk",
                "worker_threads": 2,
                "max_concurrent": 8,
                "io_chunk_bytes": 16384,
                "payload_direction": "bidirectional",
                "close_mode": "graceful_fin",
                "stop_condition": {"type": "duration", "duration_sec": 0.8}
            },
            "tls": {
                "shared": {
                    "seclevel": 2,
                    "min_version": "TLSv1.3",
                    "max_version": "TLSv1.3",
                    "key_update_bytes": 65536
                }
            }
        })");
        auto res = run_loopback_case(j, pki);
        const auto& cs = res.client_stopped.get("stats");
        const auto& ss = res.server_stopped.get("stats");
        CHECK(cs.get("tls_handshakes_ok").as_uint() >= 8);
        CHECK(cs.get("tls_handshakes_err").as_uint() == 0);
        CHECK(cs.get("bytes_tx").as_uint() >= 512ULL * 1024ULL);
        CHECK(cs.get("bytes_rx").as_uint() >= 512ULL * 1024ULL);
        CHECK(ss.get("tls_handshakes_err").as_uint() == 0);
        std::cout << "[PASS] loopback bulk key_update_bytes>0 (tx=" << cs.get("bytes_tx").as_uint()
                  << ", rx=" << cs.get("bytes_rx").as_uint() << ")\n";
    }

    // 3. KeepAlive
    {
        JsonValue j = JsonValue::parse(R"({
            "network": {
                "client_interface": "lo",
                "server_interface": "lo",
                "client_cidr": "127.0.0.1/32",
                "server_cidr": "127.0.0.2/32",
                "server_ports": [19445]
            },
            "load": {
                "mode": "keepalive",
                "worker_threads": 2,
                "max_concurrent": 4,
                "requests_per_conn": 5,
                "request_bytes": 128,
                "response_bytes": 256,
                "close_mode": "graceful_fin",
                "stop_condition": {"type": "total_connections", "total_connections": 10}
            },
            "tls": {
                "shared": {"seclevel": 2, "min_version": "TLSv1.3", "max_version": "TLSv1.3"}
            }
        })");
        auto res = run_loopback_case(j, pki);
        const auto& cs = res.client_stopped.get("stats");
        const auto& ss = res.server_stopped.get("stats");
        CHECK(cs.get("tls_handshakes_ok").as_uint() == 10);
        CHECK(cs.get("tls_handshakes_err").as_uint() == 0);
        CHECK(cs.get("bytes_tx").as_uint() == 10ULL * 5ULL * 128ULL);
        CHECK(cs.get("bytes_rx").as_uint() == 10ULL * 5ULL * 256ULL);
        CHECK(ss.get("tls_handshakes_ok").as_uint() == 10);
        CHECK(ss.get("tls_handshakes_err").as_uint() == 0);
        std::cout << "[PASS] loopback keepalive\n";
    }

    // 4. fast_rst with payload_bytes == 0 (TLS 1.3)
    {
        JsonValue j = JsonValue::parse(R"({
            "network": {
                "client_interface": "lo",
                "server_interface": "lo",
                "client_cidr": "127.0.0.1/32",
                "server_cidr": "127.0.0.2/32",
                "server_ports": [19446]
            },
            "load": {
                "mode": "cps",
                "worker_threads": 2,
                "max_concurrent": 8,
                "payload_bytes": 0,
                "close_mode": "fast_rst",
                "stop_condition": {"type": "total_connections", "total_connections": 30}
            },
            "tls": {
                "shared": {"seclevel": 2, "min_version": "TLSv1.3", "max_version": "TLSv1.3"}
            }
        })");
        auto res = run_loopback_case(j, pki);
        const auto& cs = res.client_stopped.get("stats");
        const auto& ss = res.server_stopped.get("stats");
        CHECK(cs.get("tls_handshakes_ok").as_uint() == 30);
        CHECK(cs.get("tls_handshakes_err").as_uint() == 0);
        CHECK(ss.get("tls_handshakes_ok").as_uint() == 30);
        CHECK(ss.get("tls_handshakes_err").as_uint() == 0);
        std::cout << "[PASS] loopback fast_rst payload_bytes=0\n";
    }

    // 5. TLS 1.3 tickets resumption hit rate > 75%
    {
        JsonValue j = JsonValue::parse(R"({
            "network": {
                "client_interface": "lo",
                "server_interface": "lo",
                "client_cidr": "127.0.0.1/32",
                "server_cidr": "127.0.0.2/32",
                "server_ports": [19447]
            },
            "load": {
                "mode": "cps",
                "worker_threads": 2,
                "max_concurrent": 4,
                "payload_bytes": 64,
                "close_mode": "graceful_fin",
                "stop_condition": {"type": "total_connections", "total_connections": 40}
            },
            "tls": {
                "shared": {
                    "seclevel": 2,
                    "min_version": "TLSv1.3",
                    "max_version": "TLSv1.3",
                    "resumption": {"mode": "tickets", "reuse_count": 10, "num_tickets": 2}
                }
            }
        })");
        auto res = run_loopback_case(j, pki);
        const auto& cs = res.client_stopped.get("stats");
        const auto& ss = res.server_stopped.get("stats");
        uint64_t ok = cs.get("tls_handshakes_ok").as_uint();
        uint64_t resumed = cs.get("resumed_sessions").as_uint();
        std::cout << "[INFO] tls1.3 tickets resumed=" << resumed << "/" << ok << "\n";
        CHECK(ok == 40);
        CHECK(cs.get("tls_handshakes_err").as_uint() == 0);
        CHECK(ss.get("tls_handshakes_err").as_uint() == 0);
        CHECK(resumed * 100 > ok * 75);
        std::cout << "[PASS] loopback tls1.3 tickets resumption (" << resumed << "/" << ok << ")\n";
    }
}

int main() {
    std::signal(SIGPIPE, SIG_IGN);
    test_json();
    test_ip_pool_and_tuples();
    test_histogram();
    test_capabilities();
    test_pki_and_validation();
    test_error_classify();
    test_dataplane_loopback();
    std::cout << "ALL ENGINE UNIT TESTS PASSED\n";
    return 0;
}
