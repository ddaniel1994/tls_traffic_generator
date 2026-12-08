#pragma once

#include "common/histogram.hpp"
#include "common/json.hpp"
#include "tls/error_classify.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <openssl/ssl.h>
#include <string>
#include <vector>

namespace tlsgen {

inline uint64_t now_epoch_ms() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

inline uint64_t now_steady_us() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

inline uint64_t read_ephemeral_port_count() noexcept {
    constexpr uint64_t kDefaultEphemeralPorts = 28232ULL; // 32768..60999 inclusive
    std::ifstream ifs("/proc/sys/net/ipv4/ip_local_port_range");
    if (!ifs) return kDefaultEphemeralPorts;
    uint64_t lo = 0;
    uint64_t hi = 0;
    if (!(ifs >> lo >> hi) || hi < lo || hi > 65535) {
        return kDefaultEphemeralPorts;
    }
    return (hi - lo) + 1;
}

struct SingleWriterCounter {
    std::atomic<uint64_t> val{0};

    void inc(uint64_t n = 1) noexcept {
        val.store(val.load(std::memory_order_relaxed) + n, std::memory_order_relaxed);
    }
    void dec(uint64_t n = 1) noexcept {
        uint64_t cur = val.load(std::memory_order_relaxed);
        val.store(cur >= n ? cur - n : 0, std::memory_order_relaxed);
    }
    void set(uint64_t v) noexcept {
        val.store(v, std::memory_order_relaxed);
    }
    uint64_t get() const noexcept {
        return val.load(std::memory_order_relaxed);
    }
};

struct SingleWriterHistogram {
    std::array<std::atomic<uint64_t>, LatencyHistogram::kNumBins> bins{};
    SingleWriterCounter count;
    SingleWriterCounter sum_us;
    std::atomic<uint64_t> min_us{std::numeric_limits<uint64_t>::max()};
    std::atomic<uint64_t> max_us{0};

    void record(uint64_t us) noexcept {
        uint64_t cur_min = min_us.load(std::memory_order_relaxed);
        if (us < cur_min) min_us.store(us, std::memory_order_relaxed);
        uint64_t cur_max = max_us.load(std::memory_order_relaxed);
        if (us > cur_max) max_us.store(us, std::memory_order_relaxed);
        sum_us.inc(us);
        size_t idx = LatencyHistogram::value_to_bin(us);
        bins[idx].store(bins[idx].load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
        count.val.store(count.val.load(std::memory_order_relaxed) + 1, std::memory_order_release);
    }

    void merge_into(LatencyHistogram& dst) const noexcept {
        uint64_t cnt = count.val.load(std::memory_order_acquire);
        if (cnt == 0) return;
        uint64_t mn = min_us.load(std::memory_order_relaxed);
        uint64_t mx = max_us.load(std::memory_order_relaxed);
        if (mn > mx) return;
        LatencyHistogram local;
        for (size_t i = 0; i < LatencyHistogram::kNumBins; ++i) {
            local.set_bin(i, bins[i].load(std::memory_order_relaxed));
        }
        local.set_meta(cnt, sum_us.get(), mn, mx);
        dst.merge(local);
    }
};

struct alignas(64) WorkerStats {
    static constexpr size_t kMaxCiphers = 64;
    static constexpr size_t kMaxAlpns = 32;
    static constexpr size_t kMaxErrorSamples = 10;

    enum class TlsVerSlot : size_t {
        Tls10 = 0,
        Tls11 = 1,
        Tls12 = 2,
        Tls13 = 3,
        Other = 4,
        Count = 5
    };

    SingleWriterCounter attempts;
    SingleWriterCounter tcp_connected;
    SingleWriterCounter tls_handshakes_ok;
    SingleWriterCounter tls_handshakes_err;
    SingleWriterCounter resumed_sessions;
    SingleWriterCounter active_conns;
    SingleWriterCounter bytes_tx;
    SingleWriterCounter bytes_rx;
    SingleWriterCounter tuples_generated;

    std::array<SingleWriterCounter, static_cast<size_t>(TlsVerSlot::Count)> by_tls_version{};
    std::array<SingleWriterCounter, static_cast<size_t>(ErrorCategory::Count)> errors_by_category{};

    struct CipherSlot {
        std::atomic<uint8_t> ready{0};
        uint32_t cipher_id = 0;
        char name[64]{};
        SingleWriterCounter count;
    };
    std::array<CipherSlot, kMaxCiphers> by_cipher{};

    struct AlpnSlot {
        std::atomic<uint8_t> ready{0};
        char name[32]{};
        SingleWriterCounter count;
    };
    std::array<AlpnSlot, kMaxAlpns> by_alpn{};

    SingleWriterHistogram handshake_hist;

    // Only touched on errors
    std::mutex err_mu;
    std::array<std::string, kMaxErrorSamples> error_samples;
    size_t error_head = 0;
    size_t error_count = 0;

    void record_tls_handshake(SSL* ssl, uint64_t latency_us, bool resumed) noexcept {
        tls_handshakes_ok.inc(1);
        if (resumed) resumed_sessions.inc(1);
        handshake_hist.record(latency_us);

        int ver = SSL_version(ssl);
        TlsVerSlot vslot = TlsVerSlot::Other;
        if (ver == TLS1_VERSION) vslot = TlsVerSlot::Tls10;
        else if (ver == TLS1_1_VERSION) vslot = TlsVerSlot::Tls11;
        else if (ver == TLS1_2_VERSION) vslot = TlsVerSlot::Tls12;
        else if (ver == TLS1_3_VERSION) vslot = TlsVerSlot::Tls13;
        by_tls_version[static_cast<size_t>(vslot)].inc(1);

        const SSL_CIPHER* c = SSL_get_current_cipher(ssl);
        if (c) {
            uint32_t cid = SSL_CIPHER_get_id(c);
            const char* cname = SSL_CIPHER_get_name(c);
            for (size_t i = 0; i < kMaxCiphers; ++i) {
                uint8_t r = by_cipher[i].ready.load(std::memory_order_acquire);
                if (r == 1 && by_cipher[i].cipher_id == cid) {
                    by_cipher[i].count.inc(1);
                    break;
                }
                if (r == 0) {
                    by_cipher[i].cipher_id = cid;
                    if (cname) {
                        std::strncpy(by_cipher[i].name, cname, sizeof(by_cipher[i].name) - 1);
                        by_cipher[i].name[sizeof(by_cipher[i].name) - 1] = '\0';
                    }
                    by_cipher[i].count.inc(1);
                    by_cipher[i].ready.store(1, std::memory_order_release);
                    break;
                }
            }
        }

        const unsigned char* alpn_ptr = nullptr;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
        if (alpn_ptr && alpn_len > 0) {
            size_t len = std::min<size_t>(alpn_len, 31);
            for (size_t i = 0; i < kMaxAlpns; ++i) {
                uint8_t r = by_alpn[i].ready.load(std::memory_order_acquire);
                if (r == 1 && std::strlen(by_alpn[i].name) == len &&
                    std::memcmp(by_alpn[i].name, alpn_ptr, len) == 0) {
                    by_alpn[i].count.inc(1);
                    break;
                }
                if (r == 0) {
                    std::memcpy(by_alpn[i].name, alpn_ptr, len);
                    by_alpn[i].name[len] = '\0';
                    by_alpn[i].count.inc(1);
                    by_alpn[i].ready.store(1, std::memory_order_release);
                    break;
                }
            }
        }
    }

    void record_error(ErrorCategory cat, const std::string& msg) {
        tls_handshakes_err.inc(1);
        errors_by_category[static_cast<size_t>(cat)].inc(1);
        if (!msg.empty()) {
            std::lock_guard<std::mutex> lk(err_mu);
            error_samples[error_head] = msg;
            error_head = (error_head + 1) % kMaxErrorSamples;
            if (error_count < kMaxErrorSamples) ++error_count;
        }
    }
};

class StatsAggregator {
public:
    StatsAggregator(std::vector<std::unique_ptr<WorkerStats>>& workers,
                    uint64_t tuple_space)
        : workers_(workers), tuple_space_(tuple_space) {}

    JsonValue build_snapshot_payload(double elapsed_sec, double interval_sec) {
        uint64_t sum_attempts = 0;
        uint64_t sum_tcp_conn = 0;
        uint64_t sum_hs_ok = 0;
        uint64_t sum_hs_err = 0;
        uint64_t sum_resumed = 0;
        uint64_t sum_active = 0;
        uint64_t sum_tx = 0;
        uint64_t sum_rx = 0;
        uint64_t sum_tuples = 0;

        std::array<uint64_t, static_cast<size_t>(WorkerStats::TlsVerSlot::Count)> ver_totals{};
        std::array<uint64_t, static_cast<size_t>(ErrorCategory::Count)> err_totals{};
        std::map<std::string, uint64_t> cipher_totals;
        std::map<std::string, uint64_t> alpn_totals;
        LatencyHistogram merged_hist;
        std::vector<std::string> err_samples;

        for (const auto& w : workers_) {
            sum_attempts += w->attempts.get();
            sum_tcp_conn += w->tcp_connected.get();
            sum_hs_ok += w->tls_handshakes_ok.get();
            sum_hs_err += w->tls_handshakes_err.get();
            sum_resumed += w->resumed_sessions.get();
            sum_active += w->active_conns.get();
            sum_tx += w->bytes_tx.get();
            sum_rx += w->bytes_rx.get();
            sum_tuples += w->tuples_generated.get();

            for (size_t i = 0; i < ver_totals.size(); ++i) {
                ver_totals[i] += w->by_tls_version[i].get();
            }
            for (size_t i = 0; i < err_totals.size(); ++i) {
                err_totals[i] += w->errors_by_category[i].get();
            }
            for (size_t i = 0; i < WorkerStats::kMaxCiphers; ++i) {
                if (w->by_cipher[i].ready.load(std::memory_order_acquire) == 1) {
                    uint64_t c = w->by_cipher[i].count.get();
                    if (c > 0) cipher_totals[w->by_cipher[i].name] += c;
                }
            }
            for (size_t i = 0; i < WorkerStats::kMaxAlpns; ++i) {
                if (w->by_alpn[i].ready.load(std::memory_order_acquire) == 1) {
                    uint64_t c = w->by_alpn[i].count.get();
                    if (c > 0) alpn_totals[w->by_alpn[i].name] += c;
                }
            }
            w->handshake_hist.merge_into(merged_hist);

            if (err_samples.size() < 10) {
                std::lock_guard<std::mutex> lk(w->err_mu);
                for (size_t i = 0; i < w->error_count && err_samples.size() < 10; ++i) {
                    size_t idx = (w->error_head + WorkerStats::kMaxErrorSamples - 1 - i) % WorkerStats::kMaxErrorSamples;
                    if (!w->error_samples[idx].empty()) {
                        err_samples.push_back(w->error_samples[idx]);
                    }
                }
            }
        }

        double dt = interval_sec > 0.01 ? interval_sec : 1.0;
        double att_cps = static_cast<double>(sum_attempts - prev_attempts_) / dt;
        double ok_cps = static_cast<double>(sum_hs_ok - prev_hs_ok_) / dt;
        double err_cps = static_cast<double>(sum_hs_err - prev_hs_err_) / dt;
        double tx_bps_sec = static_cast<double>(sum_tx - prev_tx_) / dt;
        double rx_bps_sec = static_cast<double>(sum_rx - prev_rx_) / dt;

        prev_attempts_ = sum_attempts;
        prev_hs_ok_ = sum_hs_ok;
        prev_hs_err_ = sum_hs_err;
        prev_tx_ = sum_tx;
        prev_rx_ = sum_rx;

        uint64_t unique_tuples = (tuple_space_ > 0) ? std::min(sum_tuples, tuple_space_) : sum_tuples;
        uint64_t tuple_wraps = (tuple_space_ > 0) ? (sum_tuples / tuple_space_) : 0;

        JsonValue stats = JsonValue::object();
        stats["attempts"] = sum_attempts;
        stats["tcp_connected"] = sum_tcp_conn;
        stats["tls_handshakes_ok"] = sum_hs_ok;
        stats["tls_handshakes_err"] = sum_hs_err;
        stats["resumed_sessions"] = sum_resumed;
        stats["active_conns"] = sum_active;
        stats["bytes_tx"] = sum_tx;
        stats["bytes_rx"] = sum_rx;
        stats["tuples_generated"] = sum_tuples;
        stats["unique_4tuples"] = unique_tuples;
        stats["tuple_space"] = tuple_space_;
        stats["tuple_wraps"] = tuple_wraps;
        stats["attempted_cps"] = att_cps;
        stats["succeeded_cps"] = ok_cps;
        stats["failed_cps"] = err_cps;
        stats["tx_bytes_per_sec"] = tx_bps_sec;
        stats["rx_bytes_per_sec"] = rx_bps_sec;
        stats["tx_mbps"] = (tx_bps_sec * 8.0) / 1e6;
        stats["rx_mbps"] = (rx_bps_sec * 8.0) / 1e6;

        JsonValue lat = JsonValue::object();
        lat["count"] = merged_hist.count();
        lat["min"] = merged_hist.min();
        lat["p50"] = merged_hist.p50();
        lat["p95"] = merged_hist.p95();
        lat["p99"] = merged_hist.p99();
        lat["max"] = merged_hist.max();
        lat["mean"] = merged_hist.mean();

        JsonValue by_ver = JsonValue::object();
        static constexpr const char* kVerNames[] = {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "Other"};
        for (size_t i = 0; i < ver_totals.size(); ++i) {
            if (ver_totals[i] > 0) by_ver[kVerNames[i]] = ver_totals[i];
        }

        JsonValue by_ciph = JsonValue::object();
        for (const auto& [k, v] : cipher_totals) by_ciph[k] = v;

        JsonValue by_alpn = JsonValue::object();
        for (const auto& [k, v] : alpn_totals) by_alpn[k] = v;

        JsonValue tls_bd = JsonValue::object();
        tls_bd["by_version"] = std::move(by_ver);
        tls_bd["by_cipher"] = std::move(by_ciph);
        tls_bd["by_alpn"] = std::move(by_alpn);

        JsonValue err_cat = JsonValue::object();
        for (size_t i = 0; i < err_totals.size(); ++i) {
            err_cat[error_category_name(static_cast<ErrorCategory>(i))] = err_totals[i];
        }
        JsonValue samples_arr = JsonValue::array();
        for (const auto& s : err_samples) samples_arr.push_back(s);

        JsonValue errs = JsonValue::object();
        errs["by_category"] = std::move(err_cat);
        errs["samples"] = std::move(samples_arr);

        JsonValue root = JsonValue::object();
        root["ts_ms"] = now_epoch_ms();
        root["elapsed_sec"] = elapsed_sec;
        root["stats"] = std::move(stats);
        root["latency_us"] = std::move(lat);
        root["tls_breakdown"] = std::move(tls_bd);
        root["errors"] = std::move(errs);
        return root;
    }

    uint64_t total_bytes() const noexcept {
        uint64_t tot = 0;
        for (const auto& w : workers_) {
            tot += w->bytes_tx.get() + w->bytes_rx.get();
        }
        return tot;
    }

    uint64_t total_completed_conns() const noexcept {
        uint64_t tot = 0;
        for (const auto& w : workers_) {
            tot += w->tls_handshakes_ok.get() + w->tls_handshakes_err.get();
        }
        return tot;
    }

    static void emit_ndjson(const JsonValue& obj) {
        static std::mutex out_mu;
        std::string line = obj.dump(-1);
        std::lock_guard<std::mutex> lk(out_mu);
        std::cout << line << '\n' << std::flush;
    }

    static void emit_ready(const std::string& role,
                           int workers,
                           uint64_t tuple_space,
                           const std::vector<std::string>& listening = {}) {
        JsonValue ev = JsonValue::object();
        ev["event"] = "ready";
        ev["role"] = role;
        ev["workers"] = workers;
        ev["tuple_space"] = tuple_space;
        ev["ts_ms"] = now_epoch_ms();
        JsonValue arr = JsonValue::array();
        for (const auto& s : listening) arr.push_back(s);
        ev["listening"] = std::move(arr);
        emit_ndjson(ev);
    }

    void emit_stats(double elapsed_sec, double interval_sec) {
        JsonValue ev = build_snapshot_payload(elapsed_sec, interval_sec);
        ev["event"] = "stats";
        emit_ndjson(ev);
    }

    void emit_stopped(const std::string& role, const std::string& reason, double elapsed_sec, double interval_sec) {
        JsonValue ev = build_snapshot_payload(elapsed_sec, interval_sec);
        ev["event"] = "stopped";
        ev["role"] = role;
        ev["reason"] = reason;
        emit_ndjson(ev);
    }

private:
    std::vector<std::unique_ptr<WorkerStats>>& workers_;
    uint64_t tuple_space_ = 0;
    uint64_t prev_attempts_ = 0;
    uint64_t prev_hs_ok_ = 0;
    uint64_t prev_hs_err_ = 0;
    uint64_t prev_tx_ = 0;
    uint64_t prev_rx_ = 0;
};

} // namespace tlsgen
