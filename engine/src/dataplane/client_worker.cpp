#include "dataplane/worker_base.hpp"
#include "common/ip_pool.hpp"
#include "tls/error_classify.hpp"
#include "tls/ssl_ctx_builder.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <deque>
#include <iostream>
#include <latch>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <queue>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace tlsgen {

namespace {

struct CachedSession {
    SSL_SESSION* sess = nullptr;
    uint64_t remaining_uses = 0;
};

struct WorkerSessionPool {
    ResumptionMode mode = ResumptionMode::None;
    uint64_t reuse_count = 0;
    uint64_t streak = 0;
    std::deque<CachedSession> queue;
    static constexpr size_t kMaxCached = 1024;

    ~WorkerSessionPool() { clear(); }

    void clear() {
        for (auto& e : queue) {
            if (e.sess) SSL_SESSION_free(e.sess);
        }
        queue.clear();
        streak = 0;
    }

    void add_session(SSL_SESSION* s) {
        if (!s || mode == ResumptionMode::None) return;
        if (queue.size() >= kMaxCached) {
            SSL_SESSION_free(queue.front().sess);
            queue.pop_front();
        }
        SSL_SESSION_up_ref(s);
        // TLS 1.3 PSK tickets are single-use per RFC 8446; TLS <= 1.2 sessions can be reused reuse_count times
        bool is_tls13 = (SSL_SESSION_get_protocol_version(s) == TLS1_3_VERSION);
        uint64_t uses = is_tls13 ? 1 : ((reuse_count > 0) ? reuse_count : 100);
        queue.push_back(CachedSession{s, uses});
    }

    // Returns a borrowed SSL_SESSION* with +1 refcount (caller must SSL_SESSION_free after SSL_set_session)
    SSL_SESSION* acquire_session() {
        if (mode == ResumptionMode::None || queue.empty()) return nullptr;
        if (reuse_count > 0 && streak >= reuse_count) {
            // Force a fresh full handshake after reuse_count consecutive resumptions
            streak = 0;
            return nullptr;
        }
        CachedSession& front = queue.front();
        SSL_SESSION* out = front.sess;
        SSL_SESSION_up_ref(out);
        if (front.remaining_uses <= 1) {
            SSL_SESSION_free(front.sess);
            queue.pop_front();
        } else {
            front.remaining_uses -= 1;
        }
        streak += 1;
        return out;
    }

    bool empty() const noexcept { return queue.empty(); }
};

int get_client_pool_ex_index() {
    static int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return idx;
}

int client_new_session_cb(SSL* ssl, SSL_SESSION* sess) {
    SSL_CTX* ctx = SSL_get_SSL_CTX(ssl);
    auto* pool = static_cast<WorkerSessionPool*>(SSL_CTX_get_ex_data(ctx, get_client_pool_ex_index()));
    if (pool) {
        pool->add_session(sess);
    }
    return 0; // 0 means OpenSSL will free its reference when done (we up-reffed in add_session)
}

void client_worker_loop(int worker_id,
                        int num_workers,
                        const RunConfig& cfg,
                        const TupleMapper& mapper,
                        SSL_CTX* ssl_ctx,
                        WorkerStats& stats,
                        EngineControl& ctrl,
                        std::latch& ready_latch) {
    uint64_t worker_max_conc = cfg.load.max_concurrent / static_cast<uint64_t>(num_workers);
    if (static_cast<uint64_t>(worker_id) < (cfg.load.max_concurrent % static_cast<uint64_t>(num_workers))) {
        worker_max_conc += 1;
    }
    if (worker_max_conc == 0 && cfg.load.max_concurrent > 0) {
        worker_max_conc = 1;
    }

    EpollWorkerContext ep(std::max<size_t>(256, worker_max_conc + 64));
    if (!ep.valid()) {
        ready_latch.count_down();
        return;
    }

    WorkerSessionPool sess_pool;
    sess_pool.mode = cfg.client_tls.resumption.mode;
    sess_pool.reuse_count = cfg.client_tls.resumption.reuse_count;
    if (sess_pool.mode != ResumptionMode::None) {
        SSL_CTX_set_ex_data(ssl_ctx, get_client_pool_ex_index(), &sess_pool);
        SSL_CTX_sess_set_new_cb(ssl_ctx, client_new_session_cb);
    }

    ready_latch.count_down();

    const size_t chunk_sz = cfg.load.io_chunk_bytes;
    std::vector<uint8_t> tx_buf(std::max<size_t>(chunk_sz, 65536), 0x43);
    std::vector<uint8_t> rx_buf(65536);

    std::priority_queue<TimerEntry, std::vector<TimerEntry>, std::greater<TimerEntry>> timers;
    std::vector<struct epoll_event> events(1024);

    uint64_t next_tuple_idx = static_cast<uint64_t>(worker_id);
    uint64_t start_us = now_steady_us();
    uint64_t last_token_us = start_us;
    double tokens = 0.0;
    const double base_target_cps = (cfg.load.target_cps > 0)
                                       ? (static_cast<double>(cfg.load.target_cps) / static_cast<double>(num_workers))
                                       : 0.0;

    bool stop_launching = false;

    auto claim_one_connection = [&]() -> bool {
        if (cfg.load.stop_type != StopType::TotalConnections || cfg.load.total_connections == 0) {
            return true;
        }
        uint64_t cur = ctrl.global_conn_claimed.load(std::memory_order_relaxed);
        while (cur < cfg.load.total_connections) {
            if (ctrl.global_conn_claimed.compare_exchange_weak(cur, cur + 1, std::memory_order_relaxed)) {
                return true;
            }
        }
        return false;
    };

    auto record_ssl_fail = [&](SSL* ssl, int ret, const char* /*where*/ = "") {
        int saved_errno = errno;
        int ssl_err = SSL_get_error(ssl, ret);
        unsigned long oerr = ERR_get_error();
        std::string msg = oerr ? format_openssl_error(oerr) : "";
        if (msg.empty() && ssl_err == SSL_ERROR_SYSCALL && saved_errno != 0) {
            msg = std::strerror(saved_errno);
        }
        if (msg.empty()) {
            long vr = SSL_get_verify_result(ssl);
            if (vr != X509_V_OK) {
                msg = std::string("X509 verify: ") + X509_verify_cert_error_string(vr);
                ERR_clear_error();
                stats.record_error(ErrorCategory::CertVerify, msg);
                return;
            }
        }
        ERR_clear_error();
        ErrorCategory cat = classify_openssl_error(oerr, ssl_err, saved_errno);
        stats.record_error(cat, msg);
    };

    auto close_slot_per_mode = [&](uint32_t slot_idx) {
        bool rst = (cfg.load.close_mode == CloseMode::FastRst);
        ConnSlot& s = ep.slot_at(slot_idx);
        if (s.ssl && s.state != ConnState::TcpConnecting && s.state != ConnState::TlsHandshaking) {
            if (rst) {
                // Mark session cleanly shut down without sending close_notify so SSL_free does not invalidate SSL_SESSION
                SSL_set_quiet_shutdown(s.ssl, 1);
            }
            SSL_shutdown(s.ssl);
            ERR_clear_error();
        }
        ep.close_connection(slot_idx, stats, rst);
    };

    auto finish_cps_slot = [&](uint32_t slot_idx) {
        ConnSlot& s = ep.slot_at(slot_idx);
        if (cfg.load.close_mode == CloseMode::FastRst && s.tx_target == 0 && s.rx_target == 0 && s.ssl) {
            s.state = ConnState::TlsShuttingDown;
            int sr = SSL_shutdown(s.ssl);
            if (sr == 1) {
                ERR_clear_error();
                ep.close_connection(slot_idx, stats, true);
                return;
            }
            int serr = (sr < 0) ? SSL_get_error(s.ssl, sr) : SSL_ERROR_WANT_READ;
            if (sr == 0 || serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
                uint64_t dl = now_steady_us() + 500000ULL;
                timers.push(TimerEntry{dl, slot_idx, s.gen, 4});
                ep.update_events(slot_idx, (serr == SSL_ERROR_WANT_WRITE)
                                               ? (EPOLLIN | EPOLLOUT | EPOLLRDHUP)
                                               : (EPOLLIN | EPOLLRDHUP));
                return;
            }
            ERR_clear_error();
            ep.close_connection(slot_idx, stats, true);
            return;
        }
        close_slot_per_mode(slot_idx);
    };

    auto begin_tls_handshake = [&](uint32_t slot_idx) {
        ConnSlot& s = ep.slot_at(slot_idx);
        s.state = ConnState::TlsHandshaking;
        s.hs_start_us = now_steady_us();

        auto drive_hs = [&]() -> bool {
            // Handle 0-RTT early data if resumed and configured
            if (cfg.client_tls.early_data && !s.early_data_done && s.tx_target > s.tx_done) {
                SSL_SESSION* sess = SSL_get0_session(s.ssl);
                if (sess && SSL_SESSION_get_max_early_data(sess) > 0) {
                    size_t written = 0;
                    size_t to_write = std::min<size_t>(s.tx_target - s.tx_done, tx_buf.size());
                    int er = SSL_write_early_data(s.ssl, tx_buf.data(), to_write, &written);
                    if (er == 1) {
                        s.tx_done += written;
                        stats.bytes_tx.inc(written);
                    }
                }
                s.early_data_done = true;
            }

            int r = SSL_do_handshake(s.ssl);
            if (r == 1) {
                uint64_t lat = now_steady_us() - s.hs_start_us;
                bool resumed = (SSL_session_reused(s.ssl) == 1);
                s.resumed_flag = resumed;
                s.is_tls13 = (SSL_version(s.ssl) == TLS1_3_VERSION);
                stats.record_tls_handshake(s.ssl, lat, resumed);
                s.state = ConnState::ActiveIo;
                return true;
            }
            int err = SSL_get_error(s.ssl, r);
            if (err == SSL_ERROR_WANT_READ) {
                ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                return false;
            }
            if (err == SSL_ERROR_WANT_WRITE) {
                ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                return false;
            }
            record_ssl_fail(s.ssl, r);
            ep.close_connection(slot_idx, stats, false);
            return false;
        };

        drive_hs();
    };

    auto drive_client_io = [&](uint32_t slot_idx, bool peer_rdhup = false) {
        ConnSlot& s = ep.slot_at(slot_idx);
        if (!s.in_use) return;

        if (s.state == ConnState::TcpConnecting) {
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (::getsockopt(s.fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                int err_no = (so_err != 0) ? so_err : errno;
                stats.record_error(classify_errno(err_no), std::strerror(err_no));
                ep.close_connection(slot_idx, stats, false);
                return;
            }
            stats.tcp_connected.inc(1);
            begin_tls_handshake(slot_idx);
            if (!s.in_use || s.state != ConnState::ActiveIo) return;
        } else if (s.state == ConnState::TlsHandshaking) {
            int r = SSL_do_handshake(s.ssl);
            if (r == 1) {
                uint64_t lat = now_steady_us() - s.hs_start_us;
                bool resumed = (SSL_session_reused(s.ssl) == 1);
                s.resumed_flag = resumed;
                s.is_tls13 = (SSL_version(s.ssl) == TLS1_3_VERSION);
                stats.record_tls_handshake(s.ssl, lat, resumed);
                s.state = ConnState::ActiveIo;
            } else {
                int err = SSL_get_error(s.ssl, r);
                if (err == SSL_ERROR_WANT_READ) {
                    ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                    return;
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                    return;
                }
                record_ssl_fail(s.ssl, r);
                ep.close_connection(slot_idx, stats, false);
                return;
            }
        }

        if (s.state == ConnState::TlsShuttingDown) {
            bool rx_drained = false;
            for (int rd_iter = 0; rd_iter < 16 || (SSL_pending(s.ssl) > 0 && rd_iter < 64); ++rd_iter) {
                int nr = SSL_read(s.ssl, rx_buf.data(), static_cast<int>(rx_buf.size()));
                if (nr > 0) {
                    continue;
                }
                int err = SSL_get_error(s.ssl, nr);
                if (err == SSL_ERROR_WANT_READ) {
                    rx_drained = (SSL_pending(s.ssl) == 0);
                    break;
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                    return;
                }
                ERR_clear_error();
                ep.close_connection(slot_idx, stats, true);
                return;
            }
            if (peer_rdhup && rx_drained) {
                ERR_clear_error();
                ep.close_connection(slot_idx, stats, true);
                return;
            }
            int sr = SSL_shutdown(s.ssl);
            if (sr == 1) {
                ERR_clear_error();
                ep.close_connection(slot_idx, stats, true);
                return;
            }
            int serr = (sr < 0) ? SSL_get_error(s.ssl, sr) : SSL_ERROR_WANT_READ;
            if (serr == SSL_ERROR_WANT_WRITE) {
                ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
            } else if (serr == SSL_ERROR_WANT_READ) {
                ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
            } else {
                ERR_clear_error();
                ep.close_connection(slot_idx, stats, true);
            }
            return;
        }

        if (s.state == ConnState::ThinkWait) {
            // Just drain any unexpected server close/alerts while sleeping
            uint8_t dummy[64];
            int nr = SSL_read(s.ssl, dummy, sizeof(dummy));
            if (nr == 0) {
                close_slot_per_mode(slot_idx);
            } else if (nr < 0) {
                int err = SSL_get_error(s.ssl, nr);
                if (err == SSL_ERROR_ZERO_RETURN || (peer_rdhup && err == SSL_ERROR_WANT_READ)) {
                    close_slot_per_mode(slot_idx);
                } else if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    record_ssl_fail(s.ssl, nr, "bulk_read");
                    ep.close_connection(slot_idx, stats, false);
                }
            }
            return;
        }

        if (s.state != ConnState::ActiveIo) return;

        // Mode-specific ActiveIo
        if (cfg.load.mode == LoadMode::Cps) {
            if (s.write_pending) {
                size_t plen = s.write_pending_len;
                int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(plen));
                if (nw > 0) {
                    s.write_pending = false;
                    s.write_pending_len = 0;
                    s.tx_done += static_cast<size_t>(nw);
                    stats.bytes_tx.inc(static_cast<size_t>(nw));
                } else {
                    int err = SSL_get_error(s.ssl, nw);
                    if (err == SSL_ERROR_WANT_WRITE) {
                        ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                        return;
                    }
                    if (err == SSL_ERROR_WANT_READ) {
                        ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                        return;
                    }
                    record_ssl_fail(s.ssl, nw);
                    ep.close_connection(slot_idx, stats, false);
                    return;
                }
            }

            if (s.tx_done < s.tx_target) {
                while (s.tx_done < s.tx_target) {
                    size_t rem = std::min<size_t>(s.tx_target - s.tx_done, tx_buf.size());
                    int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(rem));
                    if (nw > 0) {
                        s.tx_done += static_cast<size_t>(nw);
                        stats.bytes_tx.inc(static_cast<size_t>(nw));
                    } else {
                        int err = SSL_get_error(s.ssl, nw);
                        if (err == SSL_ERROR_WANT_WRITE) {
                            s.write_pending = true;
                            s.write_pending_len = rem;
                            ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                            return;
                        }
                        if (err == SSL_ERROR_WANT_READ) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                            return;
                        }
                        record_ssl_fail(s.ssl, nw, "bulk_wp");
                        ep.close_connection(slot_idx, stats, false);
                        return;
                    }
                }
            }

            if (s.rx_done < s.rx_target) {
                while (s.rx_done < s.rx_target) {
                    int nr = SSL_read(s.ssl, rx_buf.data(), static_cast<int>(rx_buf.size()));
                    if (nr > 0) {
                        s.rx_done += static_cast<size_t>(nr);
                        stats.bytes_rx.inc(static_cast<size_t>(nr));
                    } else {
                        int err = SSL_get_error(s.ssl, nr);
                        if (err == SSL_ERROR_WANT_READ) {
                            if (peer_rdhup && SSL_pending(s.ssl) == 0 && s.rx_done >= s.rx_target) {
                                break;
                            }
                            ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                            return;
                        }
                        if (err == SSL_ERROR_WANT_WRITE) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                            return;
                        }
                        if (err == SSL_ERROR_ZERO_RETURN) {
                            close_slot_per_mode(slot_idx);
                            return;
                        }
                        record_ssl_fail(s.ssl, nr, "bulk_read");
                        ep.close_connection(slot_idx, stats, false);
                        return;
                    }
                }
            }

            // If TLS 1.3 resumption with tickets is enabled, peek on BOTH full and resumed handshakes
            // so replacement single-use NewSessionTickets are captured into sess_pool.
            if ((sess_pool.mode == ResumptionMode::Tickets || sess_pool.mode == ResumptionMode::Both) &&
                s.is_tls13 && !s.ticket_peeked) {
                uint8_t pbuf[16];
                int pr = SSL_peek(s.ssl, pbuf, sizeof(pbuf));
                if (pr <= 0) {
                    int err = SSL_get_error(s.ssl, pr);
                    if (err == SSL_ERROR_WANT_READ && !peer_rdhup) {
                        if (s.deadline_us == 0) {
                            s.deadline_us = now_steady_us() + 20000ULL;
                            ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                            timers.push(TimerEntry{s.deadline_us, slot_idx, s.gen, 3});
                            return;
                        }
                        if (now_steady_us() < s.deadline_us && sess_pool.empty()) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                            return;
                        }
                    }
                }
                s.ticket_peeked = true;
            }

            // CPS transaction complete -> close (gracefully shutting down first if fast_rst + 0 payload)
            finish_cps_slot(slot_idx);
            return;
        }

        if (cfg.load.mode == LoadMode::KeepAlive) {
            while (cfg.load.requests_per_conn == 0 || s.reqs_done < cfg.load.requests_per_conn) {
                if (s.write_pending) {
                    size_t plen = s.write_pending_len;
                    int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(plen));
                    if (nw > 0) {
                        s.write_pending = false;
                        s.write_pending_len = 0;
                        s.tx_done += static_cast<size_t>(nw);
                        stats.bytes_tx.inc(static_cast<size_t>(nw));
                        s.bytes_since_key_update += static_cast<size_t>(nw);
                    } else {
                        int err = SSL_get_error(s.ssl, nw);
                        if (err == SSL_ERROR_WANT_WRITE) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                            return;
                        }
                        if (err == SSL_ERROR_WANT_READ) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                            return;
                        }
                        record_ssl_fail(s.ssl, nw, "bulk_wp");
                        ep.close_connection(slot_idx, stats, false);
                        return;
                    }
                }

                while (s.tx_done < s.tx_target) {
                    size_t rem = std::min<size_t>(s.tx_target - s.tx_done, tx_buf.size());
                    int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(rem));
                    if (nw > 0) {
                        s.tx_done += static_cast<size_t>(nw);
                        stats.bytes_tx.inc(static_cast<size_t>(nw));
                        s.bytes_since_key_update += static_cast<size_t>(nw);
                    } else {
                        int err = SSL_get_error(s.ssl, nw);
                        if (err == SSL_ERROR_WANT_WRITE) {
                            s.write_pending = true;
                            s.write_pending_len = rem;
                            ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                            return;
                        }
                        if (err == SSL_ERROR_WANT_READ) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                            return;
                        }
                        record_ssl_fail(s.ssl, nw, "bulk_wp");
                        ep.close_connection(slot_idx, stats, false);
                        return;
                    }
                }

                while (s.rx_done < s.rx_target) {
                    int nr = SSL_read(s.ssl, rx_buf.data(), static_cast<int>(rx_buf.size()));
                    if (nr > 0) {
                        s.rx_done += static_cast<size_t>(nr);
                        stats.bytes_rx.inc(static_cast<size_t>(nr));
                        s.bytes_since_key_update += static_cast<size_t>(nr);
                    } else {
                        int err = SSL_get_error(s.ssl, nr);
                        if (err == SSL_ERROR_WANT_READ) {
                            if (peer_rdhup && SSL_pending(s.ssl) == 0) {
                                close_slot_per_mode(slot_idx);
                                return;
                            }
                            ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                            return;
                        }
                        if (err == SSL_ERROR_WANT_WRITE) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                            return;
                        }
                        if (err == SSL_ERROR_ZERO_RETURN) {
                            close_slot_per_mode(slot_idx);
                            return;
                        }
                        record_ssl_fail(s.ssl, nr, "bulk_read");
                        ep.close_connection(slot_idx, stats, false);
                        return;
                    }
                }

                if (cfg.client_tls.key_update_bytes > 0 && s.is_tls13 &&
                    s.bytes_since_key_update >= cfg.client_tls.key_update_bytes) {
                    s.key_update_pending = true;
                    s.bytes_since_key_update = 0;
                }
                if (s.key_update_pending && !s.write_pending && !s.read_wants_write) {
                    if (SSL_key_update(s.ssl, SSL_KEY_UPDATE_REQUESTED) == 1) {
                        s.key_update_pending = false;
                    } else {
                        ERR_clear_error();
                    }
                }

                s.reqs_done += 1;
                if ((cfg.load.requests_per_conn == 0 && stop_launching) ||
                    (cfg.load.requests_per_conn > 0 && s.reqs_done >= cfg.load.requests_per_conn)) {
                    close_slot_per_mode(slot_idx);
                    return;
                }

                s.tx_done = 0;
                s.rx_done = 0;
                s.tx_target = cfg.load.request_bytes;
                s.rx_target = cfg.load.response_bytes;

                if (cfg.load.think_time_ms > 0 || cfg.load.requests_per_conn == 0) {
                    s.state = ConnState::ThinkWait;
                    uint64_t wait_us = cfg.load.think_time_ms > 0 ? (cfg.load.think_time_ms * 1000ULL) : 1000ULL;
                    uint64_t wake = now_steady_us() + wait_us;
                    timers.push(TimerEntry{wake, slot_idx, s.gen, 1});
                    ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                    return;
                }
            }
            return;
        }

        // LoadMode::Bulk
        bool want_read = true;
        bool want_write = false;
        bool rx_drained = false;

        // If an earlier SSL_write returned WANT_WRITE, OpenSSL's internal wbuf is locked to that
        // pending write. Retry it BEFORE calling SSL_read (which could otherwise receive a KeyUpdate
        // and attempt to queue a handshake reply onto the busy wbuf, causing SSL_R_BAD_LENGTH).
        bool can_write = (cfg.load.payload_direction == PayloadDirection::ClientToServer ||
                          cfg.load.payload_direction == PayloadDirection::Bidirectional);

        if (s.write_pending) {
            size_t plen = s.write_pending_len;
            int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(plen));
            if (nw > 0) {
                s.write_pending = false;
                s.write_pending_len = 0;
                stats.bytes_tx.inc(static_cast<size_t>(nw));
                s.bytes_since_key_update += static_cast<size_t>(nw);
            } else {
                int err = SSL_get_error(s.ssl, nw);
                if (err == SSL_ERROR_WANT_WRITE) {
                    ep.update_events(slot_idx, EPOLLOUT | EPOLLRDHUP);
                    return;
                }
                if (err == SSL_ERROR_WANT_READ) {
                    want_read = true;
                } else {
                    record_ssl_fail(s.ssl, nw, "bulk_wp");
                    ep.close_connection(slot_idx, stats, false);
                    return;
                }
            }
        }

        // Always drain incoming bytes (server->client data or TLS 1.3 post-handshake tickets/alerts)
        if (!s.write_pending) {
            for (int rd_iter = 0; rd_iter < 64 || (SSL_pending(s.ssl) > 0 && rd_iter < 256); ++rd_iter) {
                int nr = SSL_read(s.ssl, rx_buf.data(), static_cast<int>(rx_buf.size()));
                if (nr > 0) {
                    s.read_wants_write = false;
                    stats.bytes_rx.inc(static_cast<size_t>(nr));
                    s.bytes_since_key_update += static_cast<size_t>(nr);
                } else {
                    int err = SSL_get_error(s.ssl, nr);
                    if (err == SSL_ERROR_WANT_READ) {
                        s.read_wants_write = false;
                        rx_drained = (SSL_pending(s.ssl) == 0);
                        break;
                    }
                    if (err == SSL_ERROR_WANT_WRITE) {
                        s.read_wants_write = true;
                        want_write = true;
                        break;
                    }
                    if (err == SSL_ERROR_ZERO_RETURN) {
                        close_slot_per_mode(slot_idx);
                        return;
                    }
                    record_ssl_fail(s.ssl, nr, "bulk_read");
                    ep.close_connection(slot_idx, stats, false);
                    return;
                }
            }
        }

        if (!s.read_wants_write && !s.write_pending && can_write) {
            for (int wr_iter = 0; wr_iter < 8; ++wr_iter) {
                int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(chunk_sz));
                if (nw > 0) {
                    stats.bytes_tx.inc(static_cast<size_t>(nw));
                    s.bytes_since_key_update += static_cast<size_t>(nw);
                } else {
                    int err = SSL_get_error(s.ssl, nw);
                    if (err == SSL_ERROR_WANT_WRITE) {
                        s.write_pending = true;
                        s.write_pending_len = chunk_sz;
                        want_write = true;
                        break;
                    }
                    if (err == SSL_ERROR_WANT_READ) {
                        want_read = true;
                        break;
                    }
                    record_ssl_fail(s.ssl, nw, "bulk_wp");
                    ep.close_connection(slot_idx, stats, false);
                    return;
                }
            }
            if (s.in_use) want_write = true;
        }

        if (cfg.client_tls.key_update_bytes > 0 && s.is_tls13 &&
            s.bytes_since_key_update >= cfg.client_tls.key_update_bytes) {
            s.key_update_pending = true;
            s.bytes_since_key_update = 0;
        }
        if (s.key_update_pending && !s.write_pending && !s.read_wants_write && !SSL_in_init(s.ssl)) {
            if (SSL_key_update(s.ssl, SSL_KEY_UPDATE_REQUESTED) == 1) {
                s.key_update_pending = false;
            } else {
                ERR_clear_error();
            }
        }

        if (peer_rdhup && rx_drained && !s.write_pending && !s.read_wants_write) {
            close_slot_per_mode(slot_idx);
            return;
        }

        uint32_t mask = EPOLLRDHUP;
        if (want_read) mask |= EPOLLIN;
        if (want_write) mask |= EPOLLOUT;
        ep.update_events(slot_idx, mask);
    };

    auto launch_connection = [&]() -> bool {
        if (!claim_one_connection()) {
            stop_launching = true;
            return false;
        }

        uint64_t tidx = next_tuple_idx;
        next_tuple_idx += static_cast<uint64_t>(num_workers);
        ConnectionTuple tup = mapper.at(tidx);

        stats.attempts.inc(1);
        stats.tuples_generated.inc(1);

        int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            stats.record_error(classify_errno(errno), std::strerror(errno));
            return false;
        }

        int one = 1;
        ::setsockopt(fd, SOL_IP, IP_FREEBIND, &one, sizeof(one));
        ::setsockopt(fd, SOL_IP, IP_BIND_ADDRESS_NO_PORT, &one, sizeof(one));
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        struct sockaddr_in src{};
        src.sin_family = AF_INET;
        src.sin_addr.s_addr = htonl(tup.client_ip);
        src.sin_port = 0;
        if (::bind(fd, reinterpret_cast<struct sockaddr*>(&src), sizeof(src)) != 0) {
            stats.record_error(classify_errno(errno), "bind(" + format_ipv4(tup.client_ip) + "): " + std::strerror(errno));
            ::close(fd);
            return false;
        }

        struct sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(tup.server_ip);
        dst.sin_port = htons(tup.server_port);

        int rc = ::connect(fd, reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
        if (rc != 0 && errno != EINPROGRESS) {
            stats.record_error(classify_errno(errno), "connect(" + format_ipv4(tup.server_ip) + ":" +
                               std::to_string(tup.server_port) + "): " + std::strerror(errno));
            ::close(fd);
            return false;
        }

        uint32_t slot_idx = ep.alloc_slot();
        ConnSlot& s = ep.slot_at(slot_idx);
        s.fd = fd;
        s.is_server = false;
        s.start_us = now_steady_us();
        s.close_with_rst = (cfg.load.close_mode == CloseMode::FastRst);
        if (cfg.load.mode == LoadMode::Cps) {
            s.tx_target = cfg.load.payload_bytes;
            s.rx_target = cfg.load.payload_bytes;
        } else if (cfg.load.mode == LoadMode::KeepAlive) {
            s.tx_target = cfg.load.request_bytes;
            s.rx_target = cfg.load.response_bytes;
        }

        s.ssl = SSL_new(ssl_ctx);
        if (!s.ssl) {
            ep.release_slot(slot_idx);
            stats.record_error(ErrorCategory::Other, "SSL_new failed");
            return false;
        }
        SSL_set_fd(s.ssl, fd);
        SSL_set_connect_state(s.ssl);

        std::string sni_host = cfg.sni.resolve_for_tuple(tup.client_ip, tup.server_ip, tup.server_port, tidx);
        if (!sni_host.empty()) {
            SSL_set_tlsext_host_name(s.ssl, sni_host.c_str());
        }
        if (cfg.client_tls.verify_hostname) {
            if (!sni_host.empty()) {
                SSL_set1_host(s.ssl, sni_host.c_str());
            } else {
                X509_VERIFY_PARAM_set1_ip(SSL_get0_param(s.ssl),
                                          reinterpret_cast<const unsigned char*>(&dst.sin_addr),
                                          sizeof(dst.sin_addr));
            }
        }
        if (cfg.client_tls.ocsp_stapling.client_require) {
            SSL_set_tlsext_status_type(s.ssl, TLSEXT_STATUSTYPE_ocsp);
        }

        if (sess_pool.mode != ResumptionMode::None) {
            SSL_SESSION* cached = sess_pool.acquire_session();
            if (cached) {
                SSL_set_session(s.ssl, cached);
                SSL_SESSION_free(cached);
            }
        }

        if (!ep.register_fd(slot_idx, fd, (rc == 0) ? (EPOLLIN | EPOLLOUT | EPOLLRDHUP) : (EPOLLOUT | EPOLLRDHUP))) {
            ep.release_slot(slot_idx);
            stats.record_error(ErrorCategory::SocketFd, "epoll_ctl(ADD) failed");
            return false;
        }

        stats.active_conns.inc(1);
        s.counted_active = true;

        if (cfg.load.connect_timeout_ms > 0) {
            timers.push(TimerEntry{s.start_us + cfg.load.connect_timeout_ms * 1000ULL, slot_idx, s.gen, 2});
        }

        if (rc == 0) {
            stats.tcp_connected.inc(1);
            begin_tls_handshake(slot_idx);
        } else {
            s.state = ConnState::TcpConnecting;
        }
        return true;
    };

    uint64_t drain_start_us = 0;

    while (true) {
        if (ctrl.stop_immediate.load(std::memory_order_relaxed)) {
            break;
        }

        uint64_t now_us = now_steady_us();
        double elapsed_sec = static_cast<double>(now_us - start_us) / 1e6;

        if (!stop_launching) {
            bool trigger_stop = false;
            if (ctrl.stop_graceful.load(std::memory_order_relaxed)) {
                trigger_stop = true;
            } else if (cfg.load.stop_type == StopType::Duration && cfg.load.duration_sec > 0.0 &&
                       elapsed_sec >= cfg.load.duration_sec) {
                ctrl.stop_reason_limit.store(true, std::memory_order_relaxed);
                trigger_stop = true;
            } else if (cfg.load.stop_type == StopType::TotalConnections && cfg.load.total_connections > 0 &&
                       ctrl.global_conn_claimed.load(std::memory_order_relaxed) >= cfg.load.total_connections) {
                ctrl.stop_reason_limit.store(true, std::memory_order_relaxed);
                trigger_stop = true;
            }
            if (trigger_stop) {
                stop_launching = true;
                drain_start_us = now_us;
                if (cfg.load.mode == LoadMode::Bulk) {
                    // Gracefully close persistent bulk streams with SSL_shutdown + FIN (never RST on graceful stop)
                    for (uint32_t i = 0; i < ep.capacity(); ++i) {
                        ConnSlot& bs = ep.slot_at(i);
                        if (bs.in_use) {
                            if (bs.ssl && bs.state != ConnState::TcpConnecting && bs.state != ConnState::TlsHandshaking) {
                                if (!bs.write_pending && !bs.read_wants_write) {
                                    int sret = SSL_shutdown(bs.ssl);
                                    if (sret == 0 && cfg.load.drain_timeout_ms > 0) {
                                        bs.state = ConnState::TlsShuttingDown;
                                        timers.push(TimerEntry{now_us + cfg.load.drain_timeout_ms * 1000ULL, i, bs.gen, 4});
                                        continue;
                                    }
                                }
                                ERR_clear_error();
                            }
                            ep.close_connection(i, stats, false);
                        }
                    }
                    if (cfg.load.drain_timeout_ms == 0) {
                        break;
                    }
                }
            }
        }

        if (stop_launching) {
            if (stats.active_conns.get() == 0) {
                break;
            }
            if (drain_start_us > 0 && (now_us - drain_start_us) >= cfg.load.drain_timeout_ms * 1000ULL) {
                break;
            }
        }

        // Launch new connections up to worker_max_conc and token bucket rate
        if (!stop_launching) {
            uint64_t eff_max_conc = worker_max_conc;
            if (cfg.load.mode != LoadMode::Cps && cfg.load.ramp_up_sec > 0.0 && elapsed_sec < cfg.load.ramp_up_sec) {
                eff_max_conc = std::max<uint64_t>(1, static_cast<uint64_t>(worker_max_conc * (elapsed_sec / cfg.load.ramp_up_sec)));
            }
            uint64_t cur_active = stats.active_conns.get();
            if (cur_active < eff_max_conc) {
                size_t budget = static_cast<size_t>(eff_max_conc - cur_active);
                if (cfg.load.mode == LoadMode::Cps && base_target_cps > 0.0) {
                    double dt = static_cast<double>(now_us - last_token_us) / 1e6;
                    last_token_us = now_us;
                    double eff_rate = base_target_cps;
                    if (cfg.load.ramp_up_sec > 0.0 && elapsed_sec < cfg.load.ramp_up_sec) {
                        eff_rate = base_target_cps * std::max(0.01, elapsed_sec / cfg.load.ramp_up_sec);
                    }
                    tokens = std::min(tokens + eff_rate * dt, std::max(eff_rate * 0.1, 4.0));
                    size_t token_budget = (tokens >= 1.0) ? static_cast<size_t>(tokens) : 0;
                    budget = std::min(budget, token_budget);
                } else {
                    last_token_us = now_us;
                }

                // Launch in bounded batch per loop iteration so I/O isn't starved
                size_t batch = std::min<size_t>(budget, 64);
                for (size_t b = 0; b < batch; ++b) {
                    if (!launch_connection()) break;
                    if (cfg.load.mode == LoadMode::Cps && base_target_cps > 0.0) {
                        tokens -= 1.0;
                    }
                }
            } else {
                last_token_us = now_us;
            }
        }

        // Process expired timers
        while (!timers.empty() && timers.top().deadline_us <= now_us) {
            TimerEntry te = timers.top();
            timers.pop();
            ConnSlot* s = ep.get_slot_by_idx(te.slot_idx, te.gen);
            if (!s) continue;
            if (te.kind == 1 && s->state == ConnState::ThinkWait) {
                if (stop_launching && cfg.load.requests_per_conn == 0) {
                    close_slot_per_mode(te.slot_idx);
                } else {
                    s->state = ConnState::ActiveIo;
                    drive_client_io(te.slot_idx);
                }
            } else if (te.kind == 2 && (s->state == ConnState::TcpConnecting || s->state == ConnState::TlsHandshaking)) {
                stats.record_error(ErrorCategory::TcpTimeout, "Connection/handshake timed out");
                ep.close_connection(te.slot_idx, stats, false);
            } else if (te.kind == 3 && s->state == ConnState::ActiveIo && cfg.load.mode == LoadMode::Cps) {
                s->ticket_peeked = true;
                finish_cps_slot(te.slot_idx);
            } else if (te.kind == 4 && s->state == ConnState::TlsShuttingDown) {
                ERR_clear_error();
                ep.close_connection(te.slot_idx, stats, true);
            }
        }

        int wait_ms = 5;
        if (!stop_launching && cfg.load.mode == LoadMode::Cps && base_target_cps > 0.0 &&
            stats.active_conns.get() < worker_max_conc && tokens < 1.0) {
            wait_ms = 1;
        }
        if (!timers.empty()) {
            uint64_t next_dl = timers.top().deadline_us;
            uint64_t cur = now_steady_us();
            if (next_dl <= cur) wait_ms = 0;
            else {
                int tms = static_cast<int>((next_dl - cur + 999) / 1000);
                wait_ms = std::min(wait_ms, tms);
            }
        }

        int nfds = ::epoll_wait(ep.epoll_fd(), events.data(), static_cast<int>(events.size()), wait_ms);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (int i = 0; i < nfds; ++i) {
            uint64_t u64 = events[i].data.u64;
            uint32_t ev_mask = events[i].events;
            ConnSlot* s = ep.get_slot(u64);
            if (!s) continue;
            uint32_t slot_idx = static_cast<uint32_t>(u64 & 0xFFFFFFFFULL);

            if (ev_mask & (EPOLLERR | EPOLLHUP)) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (::getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0) {
                    so_err = errno;
                }
                if (so_err == 0 && (ev_mask & EPOLLERR) == 0 && (ev_mask & EPOLLIN) != 0 &&
                    s->state != ConnState::TcpConnecting && s->state != ConnState::TlsHandshaking) {
                    drive_client_io(slot_idx, true);
                    if (ConnSlot* cur = ep.get_slot(u64)) {
                        ep.close_connection(slot_idx, stats, cur->state == ConnState::TlsShuttingDown);
                    }
                    continue;
                }
                if (s->state == ConnState::TlsShuttingDown) {
                    ERR_clear_error();
                    ep.close_connection(slot_idx, stats, true);
                    continue;
                }
                if (so_err != 0) {
                    stats.record_error(classify_errno(so_err), std::strerror(so_err));
                } else if (s->state == ConnState::TcpConnecting || s->state == ConnState::TlsHandshaking) {
                    stats.record_error(ErrorCategory::EofUnexpected, "Socket closed during connect/handshake");
                }
                ep.close_connection(slot_idx, stats, false);
                continue;
            }

            drive_client_io(slot_idx, (ev_mask & EPOLLRDHUP) != 0);
        }
    }

    const bool final_rst = (cfg.load.close_mode == CloseMode::FastRst) &&
                           (cfg.load.mode != LoadMode::Bulk || ctrl.stop_immediate.load(std::memory_order_relaxed));
    ep.close_all(stats, final_rst);
    sess_pool.clear();
}

} // namespace

int run_client_engine(const RunConfig& cfg, EngineControl& ctrl) {
    CidrBlock client_pool;
    CidrBlock server_pool;
    try {
        client_pool = CidrBlock::parse(cfg.network.client_cidr, cfg.network.strip_host_edges);
        server_pool = CidrBlock::parse(cfg.network.server_cidr, cfg.network.strip_host_edges);
    } catch (const std::exception& e) {
        std::cerr << "Invalid CIDR config: " << e.what() << "\n";
        return 2;
    }

    if (cfg.network.server_ports.empty()) {
        std::cerr << "server_ports cannot be empty\n";
        return 2;
    }

    TupleMapper mapper(client_pool, server_pool, cfg.network.server_ports, cfg.network.tuple_distribution);

    int W = std::max(1, cfg.load.worker_threads);
    std::vector<BuiltSslCtx> worker_ctxs;
    worker_ctxs.reserve(static_cast<size_t>(W));
    for (int w = 0; w < W; ++w) {
        BuiltSslCtx bc = build_ssl_ctx(cfg, false);
        if (!bc.errors.empty() || !bc.ctx) {
            for (const auto& e : bc.errors) std::cerr << "Client SSL_CTX error: " << e << "\n";
            return 2;
        }
        worker_ctxs.push_back(std::move(bc));
    }

    std::vector<std::unique_ptr<WorkerStats>> worker_stats;
    worker_stats.reserve(static_cast<size_t>(W));
    for (int w = 0; w < W; ++w) {
        worker_stats.push_back(std::make_unique<WorkerStats>());
    }

    std::latch ready_latch(W);
    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(W));

    for (int w = 0; w < W; ++w) {
        threads.emplace_back([&, w]() {
            client_worker_loop(w, W, cfg, mapper,
                               worker_ctxs[static_cast<size_t>(w)].ctx.get(),
                               *worker_stats[static_cast<size_t>(w)],
                               ctrl, ready_latch);
        });
    }

    ready_latch.wait();
    uint64_t ephemeral_ports = read_ephemeral_port_count();
    __uint128_t full_space = mapper.total_space_128() * static_cast<__uint128_t>(ephemeral_ports);
    uint64_t tuple_space = (full_space > static_cast<__uint128_t>(UINT64_MAX))
                               ? UINT64_MAX
                               : static_cast<uint64_t>(full_space);
    StatsAggregator agg(worker_stats, tuple_space);
    StatsAggregator::emit_ready("client", W, tuple_space);

    uint64_t start_us = now_steady_us();
    uint64_t last_report_us = start_us;

    while (true) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        uint64_t now_us = now_steady_us();
        double elapsed = static_cast<double>(now_us - start_us) / 1e6;

        if (cfg.load.stop_type == StopType::TotalBytes && cfg.load.total_bytes > 0 &&
            agg.total_bytes() >= cfg.load.total_bytes) {
            ctrl.stop_reason_limit.store(true, std::memory_order_relaxed);
            ctrl.stop_graceful.store(true, std::memory_order_relaxed);
        }
        if (cfg.load.stop_type == StopType::Duration && cfg.load.duration_sec > 0.0 &&
            elapsed >= cfg.load.duration_sec + (static_cast<double>(cfg.load.drain_timeout_ms) / 1000.0) + 0.5) {
            ctrl.stop_graceful.store(true, std::memory_order_relaxed);
        }

        if (now_us - last_report_us >= 1000000ULL) {
            double interval = static_cast<double>(now_us - last_report_us) / 1e6;
            agg.emit_stats(elapsed, interval);
            last_report_us = now_us;
        }

        // Check if all workers are done when stop conditions reached
        bool all_idle = true;
        for (const auto& ws : worker_stats) {
            if (ws->active_conns.get() > 0) {
                all_idle = false;
                break;
            }
        }
        if (ctrl.stop_immediate.load(std::memory_order_relaxed) ||
            ctrl.stop_graceful.load(std::memory_order_relaxed)) {
            if (all_idle || ctrl.stop_immediate.load(std::memory_order_relaxed)) {
                break;
            }
        }
        if (cfg.load.stop_type == StopType::Duration && cfg.load.duration_sec > 0.0 &&
            elapsed >= cfg.load.duration_sec && all_idle) {
            break;
        }
        if (cfg.load.stop_type == StopType::TotalConnections && cfg.load.total_connections > 0 &&
            ctrl.global_conn_claimed.load(std::memory_order_relaxed) >= cfg.load.total_connections && all_idle) {
            break;
        }
    }

    for (auto& t : threads) t.join();

    uint64_t end_us = now_steady_us();
    double elapsed = static_cast<double>(end_us - start_us) / 1e6;
    double interval = static_cast<double>(end_us - last_report_us) / 1e6;
    std::string reason = "completed";
    if (ctrl.stop_immediate.load()) reason = "sigusr1_abort";
    else if (ctrl.stop_graceful.load() && !ctrl.stop_reason_limit.load()) reason = "sigterm_graceful";
    else if (ctrl.stop_reason_limit.load()) reason = "stop_condition_met";
    agg.emit_stopped("client", reason, elapsed, interval);
    return 0;
}

} // namespace tlsgen
