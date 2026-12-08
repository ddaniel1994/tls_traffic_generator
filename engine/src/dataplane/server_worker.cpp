#include "dataplane/worker_base.hpp"
#include "common/ip_pool.hpp"
#include "tls/error_classify.hpp"
#include "tls/ssl_ctx_builder.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <latch>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace tlsgen {

namespace {

int create_listen_socket(uint32_t bind_ip_host,
                         uint16_t port,
                         const std::string& iface,
                         bool bind_to_device,
                         std::string& err_msg) {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        err_msg = "socket() failed: " + std::string(std::strerror(errno));
        return -1;
    }

    int one = 1;
    if (::setsockopt(fd, SOL_IP, IP_FREEBIND, &one, sizeof(one)) != 0) {
        // Non-fatal on loopback if unsupported, but record if needed
    }
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0) {
        err_msg = "setsockopt(SO_REUSEPORT) failed: " + std::string(std::strerror(errno));
        ::close(fd);
        return -1;
    }

    if (bind_to_device && !iface.empty() && iface != "lo" && iface != "any") {
        if (::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface.c_str(),
                         static_cast<socklen_t>(iface.size() + 1)) != 0) {
            // If lacking CAP_NET_RAW, fallback cleanly to getsockname() CIDR check
        }
    }

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(bind_ip_host);
    addr.sin_port = htons(port);

    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        err_msg = "bind(" + format_ipv4(bind_ip_host) + ":" + std::to_string(port) +
                  ") failed: " + std::string(std::strerror(errno));
        ::close(fd);
        return -1;
    }

    if (::listen(fd, 4096) != 0) {
        err_msg = "listen() failed: " + std::string(std::strerror(errno));
        ::close(fd);
        return -1;
    }

    return fd;
}

void server_worker_loop(int worker_id,
                        const RunConfig& cfg,
                        const CidrBlock& server_pool,
                        bool wildcard_bind,
                        SSL_CTX* ssl_ctx,
                        WorkerStats& stats,
                        EngineControl& ctrl,
                        std::latch& ready_latch,
                        std::atomic<bool>& bind_failed,
                        std::vector<std::string>* out_listening) {
    EpollWorkerContext ep(std::max<size_t>(256, cfg.load.max_concurrent / cfg.load.worker_threads + 64));
    if (!ep.valid()) {
        bind_failed.store(true);
        ready_latch.count_down();
        return;
    }

    std::vector<int> listen_fds;
    if (wildcard_bind) {
        for (uint16_t port : cfg.network.server_ports) {
            std::string err;
            int lfd = create_listen_socket(INADDR_ANY, port, cfg.network.server_interface, true, err);
            if (lfd < 0) {
                stats.record_error(ErrorCategory::SocketFd, err);
                bind_failed.store(true);
                for (int fd : listen_fds) ::close(fd);
                ready_latch.count_down();
                return;
            }
            ep.register_listen_fd(lfd, static_cast<uint32_t>(listen_fds.size()));
            listen_fds.push_back(lfd);
            if (worker_id == 0 && out_listening) {
                out_listening->push_back("0.0.0.0:" + std::to_string(port) + " (" + server_pool.to_string() + ")");
            }
        }
    } else {
        for (uint64_t i = 0; i < server_pool.count; ++i) {
            uint32_t ip = server_pool.at(i);
            for (uint16_t port : cfg.network.server_ports) {
                std::string err;
                int lfd = create_listen_socket(ip, port, cfg.network.server_interface, false, err);
                if (lfd < 0) {
                    stats.record_error(ErrorCategory::SocketFd, err);
                    bind_failed.store(true);
                    for (int fd : listen_fds) ::close(fd);
                    ready_latch.count_down();
                    return;
                }
                ep.register_listen_fd(lfd, static_cast<uint32_t>(listen_fds.size()));
                listen_fds.push_back(lfd);
                if (worker_id == 0 && out_listening) {
                    out_listening->push_back(format_ipv4(ip) + ":" + std::to_string(port));
                }
            }
        }
    }

    ready_latch.count_down();

    const size_t chunk_sz = cfg.load.io_chunk_bytes;
    std::vector<uint8_t> tx_buf(std::max<size_t>(chunk_sz, 65536), 0x53);
    std::vector<uint8_t> rx_buf(65536);

    bool listeners_closed = false;
    uint64_t drain_start_us = 0;

    std::vector<struct epoll_event> events(1024);

    auto close_listeners = [&]() {
        if (listeners_closed) return;
        for (int lfd : listen_fds) {
            ::epoll_ctl(ep.epoll_fd(), EPOLL_CTL_DEL, lfd, nullptr);
            ::close(lfd);
        }
        listen_fds.clear();
        listeners_closed = true;
    };

    auto record_ssl_fail = [&](SSL* ssl, int ret, const char* /*where*/ = "") {
        int saved_errno = errno;
        int ssl_err = SSL_get_error(ssl, ret);
        unsigned long oerr = ERR_get_error();
        std::string msg = oerr ? format_openssl_error(oerr) : "";
        if (msg.empty() && ssl_err == SSL_ERROR_SYSCALL && saved_errno != 0) {
            msg = std::strerror(saved_errno);
        }
        ERR_clear_error();
        ErrorCategory cat = classify_openssl_error(oerr, ssl_err, saved_errno);
        stats.record_error(cat, msg);
    };

    auto is_expected_active_reset = [&](const ConnSlot& s, int err_no) -> bool {
        if (err_no != ECONNRESET && err_no != EPIPE) return false;
        if (ctrl.stop_graceful.load(std::memory_order_relaxed)) return true;
        if (s.state == ConnState::ActiveIo &&
            (cfg.load.close_mode == CloseMode::FastRst || cfg.load.mode == LoadMode::Bulk)) {
            return true;
        }
        return false;
    };

    auto quiet_close_slot = [&](uint32_t slot_idx) {
        ConnSlot& s = ep.slot_at(slot_idx);
        if (s.ssl) {
            SSL_set_quiet_shutdown(s.ssl, 1);
            SSL_shutdown(s.ssl);
            ERR_clear_error();
        }
        ep.close_connection(slot_idx, stats, false);
    };

    auto drive_server_io = [&](uint32_t slot_idx, bool peer_rdhup = false) {
        ConnSlot& s = ep.slot_at(slot_idx);
        if (!s.in_use || !s.ssl) return;

        bool want_read = true;
        bool want_write = false;
        bool rx_drained = false;

        if (s.state == ConnState::TlsHandshaking) {
            if (cfg.server_tls.early_data && !s.early_data_done) {
                while (true) {
                    size_t readbytes = 0;
                    int er = SSL_read_early_data(s.ssl, rx_buf.data(), rx_buf.size(), &readbytes);
                    if (er == SSL_READ_EARLY_DATA_SUCCESS) {
                        if (readbytes > 0) {
                            stats.bytes_rx.inc(readbytes);
                            if (cfg.load.mode == LoadMode::Cps) {
                                s.tx_target += readbytes;
                            } else if (cfg.load.mode == LoadMode::KeepAlive) {
                                s.rx_done += readbytes;
                            }
                        }
                        continue;
                    } else if (er == SSL_READ_EARLY_DATA_FINISH) {
                        s.early_data_done = true;
                        break;
                    } else {
                        int err = SSL_get_error(s.ssl, er);
                        if (err == SSL_ERROR_WANT_READ) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLRDHUP);
                            return;
                        }
                        if (err == SSL_ERROR_WANT_WRITE) {
                            ep.update_events(slot_idx, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                            return;
                        }
                        record_ssl_fail(s.ssl, er);
                        ep.close_connection(slot_idx, stats, false);
                        return;
                    }
                }
            }

            int r = SSL_do_handshake(s.ssl);
            if (r == 1) {
                uint64_t lat = now_steady_us() - s.hs_start_us;
                bool resumed = (SSL_session_reused(s.ssl) == 1);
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
                if (ctrl.stop_graceful.load(std::memory_order_relaxed)) {
                    ERR_clear_error();
                } else {
                    record_ssl_fail(s.ssl, r);
                }
                ep.close_connection(slot_idx, stats, false);
                return;
            }
        }

        if (s.state == ConnState::ActiveIo) {
            bool bulk_tx = (cfg.load.mode == LoadMode::Bulk) &&
                           (cfg.load.payload_direction == PayloadDirection::ServerToClient ||
                            cfg.load.payload_direction == PayloadDirection::Bidirectional);

            auto handle_write_err = [&](int nw, size_t attempted_len) -> bool {
                int saved_errno = errno;
                int err = SSL_get_error(s.ssl, nw);
                if (err == SSL_ERROR_WANT_WRITE) {
                    s.write_pending = true;
                    s.write_pending_len = attempted_len;
                    want_write = true;
                    return true;
                }
                if (err == SSL_ERROR_WANT_READ) {
                    want_read = true;
                    return true;
                }
                if (err == SSL_ERROR_SYSCALL && is_expected_active_reset(s, saved_errno)) {
                    quiet_close_slot(slot_idx);
                    return false;
                }
                record_ssl_fail(s.ssl, nw, "bulk_write");
                ep.close_connection(slot_idx, stats, false);
                return false;
            };

            // Retry any pending SSL_write BEFORE calling SSL_read so a peer KeyUpdate cannot
            // collide with an uncommitted wbuf write (SSL_R_BAD_LENGTH).
            if (s.write_pending) {
                size_t plen = s.write_pending_len;
                int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(plen));
                if (nw > 0) {
                    s.write_pending = false;
                    s.write_pending_len = 0;
                    if (!bulk_tx) {
                        s.tx_done += static_cast<size_t>(nw);
                    }
                    stats.bytes_tx.inc(static_cast<size_t>(nw));
                    s.bytes_since_key_update += static_cast<size_t>(nw);
                } else {
                    if (!handle_write_err(nw, plen)) return;
                    if (s.write_pending) {
                        ep.update_events(slot_idx, EPOLLOUT | EPOLLRDHUP);
                        return;
                    }
                }
            }

            if (!s.write_pending) {
                for (int rd_iter = 0; rd_iter < 64 || (SSL_pending(s.ssl) > 0 && rd_iter < 256); ++rd_iter) {
                    int nr = SSL_read(s.ssl, rx_buf.data(), static_cast<int>(rx_buf.size()));
                    if (nr > 0) {
                        s.read_wants_write = false;
                        size_t n = static_cast<size_t>(nr);
                        stats.bytes_rx.inc(n);
                        s.bytes_since_key_update += n;
                        if (cfg.load.mode == LoadMode::Cps) {
                            s.tx_target += n;
                        } else if (cfg.load.mode == LoadMode::KeepAlive) {
                            s.rx_done += n;
                            size_t req_sz = cfg.load.request_bytes;
                            if (req_sz > 0) {
                                while (s.rx_done >= req_sz) {
                                    s.rx_done -= req_sz;
                                    s.tx_target += cfg.load.response_bytes;
                                }
                            } else {
                                s.tx_target += cfg.load.response_bytes;
                            }
                        }
                    } else {
                        int saved_errno = errno;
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
                            SSL_shutdown(s.ssl);
                            ERR_clear_error();
                            ep.close_connection(slot_idx, stats, false);
                            return;
                        }
                        if (err == SSL_ERROR_SYSCALL && is_expected_active_reset(s, saved_errno)) {
                            quiet_close_slot(slot_idx);
                            return;
                        }
                        if (err == SSL_ERROR_SSL &&
                            ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING &&
                            (ctrl.stop_graceful.load(std::memory_order_relaxed) ||
                             cfg.load.mode == LoadMode::Bulk ||
                             cfg.load.close_mode == CloseMode::FastRst)) {
                            ERR_clear_error();
                            quiet_close_slot(slot_idx);
                            return;
                        }
                        record_ssl_fail(s.ssl, nr, "bulk_read");
                        ep.close_connection(slot_idx, stats, false);
                        return;
                    }
                }
            }

            // Write path (defer SSL_write while SSL_read is waiting on EPOLLOUT for an internal handshake write)
            if (!s.read_wants_write && !s.write_pending && (bulk_tx || s.tx_done < s.tx_target)) {
                if (bulk_tx) {
                    for (int wr_iter = 0; wr_iter < 8; ++wr_iter) {
                        int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(chunk_sz));
                        if (nw > 0) {
                            stats.bytes_tx.inc(static_cast<size_t>(nw));
                            s.bytes_since_key_update += static_cast<size_t>(nw);
                        } else {
                            if (!handle_write_err(nw, chunk_sz)) return;
                            break;
                        }
                    }
                    if (s.in_use) {
                        want_write = true;
                    }
                } else if (s.tx_done < s.tx_target) {
                    while (s.tx_done < s.tx_target) {
                        size_t rem = std::min<size_t>(s.tx_target - s.tx_done, tx_buf.size());
                        int nw = SSL_write(s.ssl, tx_buf.data(), static_cast<int>(rem));
                        if (nw > 0) {
                            s.tx_done += static_cast<size_t>(nw);
                            stats.bytes_tx.inc(static_cast<size_t>(nw));
                            s.bytes_since_key_update += static_cast<size_t>(nw);
                        } else {
                            if (!handle_write_err(nw, rem)) return;
                            break;
                        }
                    }
                    if (s.tx_done < s.tx_target) want_write = true;
                }
            }

            if (cfg.server_tls.key_update_bytes > 0 && s.is_tls13 &&
                s.bytes_since_key_update >= cfg.server_tls.key_update_bytes) {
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

            if (peer_rdhup && rx_drained && !s.write_pending && !s.read_wants_write &&
                (bulk_tx || s.tx_done >= s.tx_target)) {
                SSL_shutdown(s.ssl);
                ERR_clear_error();
                ep.close_connection(slot_idx, stats, false);
                return;
            }

            uint32_t mask = EPOLLRDHUP;
            if (want_read) mask |= EPOLLIN;
            if (want_write) mask |= EPOLLOUT;
            ep.update_events(slot_idx, mask);
        }
    };

    while (true) {
        if (ctrl.stop_immediate.load(std::memory_order_relaxed)) {
            break;
        }
        if (ctrl.stop_graceful.load(std::memory_order_relaxed)) {
            if (!listeners_closed) {
                close_listeners();
                drain_start_us = now_steady_us();
            }
            if (stats.active_conns.get() == 0) {
                break;
            }
            if (now_steady_us() - drain_start_us >= cfg.load.drain_timeout_ms * 1000ULL) {
                break;
            }
        }

        int nfds = ::epoll_wait(ep.epoll_fd(), events.data(), static_cast<int>(events.size()), 10);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (int i = 0; i < nfds; ++i) {
            uint64_t u64 = events[i].data.u64;
            uint32_t ev_mask = events[i].events;

            if (EpollWorkerContext::is_listen_event(u64)) {
                uint32_t ltag = EpollWorkerContext::listen_tag(u64);
                if (ltag >= listen_fds.size()) continue;
                int lfd = listen_fds[ltag];

                for (int acc = 0; acc < 256; ++acc) {
                    struct sockaddr_in peer{};
                    socklen_t plen = sizeof(peer);
                    int cfd = ::accept4(lfd, reinterpret_cast<struct sockaddr*>(&peer), &plen,
                                        SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cfd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        if (errno == EMFILE || errno == ENFILE) {
                            stats.record_error(ErrorCategory::SocketFd, std::strerror(errno));
                        }
                        break;
                    }

                    if (wildcard_bind) {
                        struct sockaddr_in local{};
                        socklen_t llen = sizeof(local);
                        if (::getsockname(cfd, reinterpret_cast<struct sockaddr*>(&local), &llen) == 0) {
                            uint32_t dst_ip = ntohl(local.sin_addr.s_addr);
                            if (!server_pool.contains(dst_ip)) {
                                struct linger lg{1, 0};
                                ::setsockopt(cfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                                ::close(cfd);
                                continue;
                            }
                        }
                    }

                    int one = 1;
                    ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

                    uint32_t slot_idx = ep.alloc_slot();
                    ConnSlot& s = ep.slot_at(slot_idx);
                    s.fd = cfd;
                    s.is_server = true;
                    s.state = ConnState::TlsHandshaking;
                    s.start_us = now_steady_us();
                    s.hs_start_us = s.start_us;
                    s.ssl = SSL_new(ssl_ctx);
                    if (!s.ssl) {
                        ep.release_slot(slot_idx);
                        stats.record_error(ErrorCategory::Other, "SSL_new failed");
                        continue;
                    }
                    SSL_set_fd(s.ssl, cfd);
                    SSL_set_accept_state(s.ssl);

                    if (!ep.register_fd(slot_idx, cfd, EPOLLIN | EPOLLRDHUP)) {
                        ep.release_slot(slot_idx);
                        stats.record_error(ErrorCategory::SocketFd, "epoll_ctl(ADD) failed");
                        continue;
                    }

                    stats.attempts.inc(1);
                    stats.tcp_connected.inc(1);
                    stats.active_conns.inc(1);
                    s.counted_active = true;

                    // Drive initial TLS accept step immediately
                    drive_server_io(slot_idx);
                }
                continue;
            }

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
                    s->state != ConnState::TlsHandshaking) {
                    drive_server_io(slot_idx, true);
                    if (ep.get_slot(u64)) {
                        ep.close_connection(slot_idx, stats, false);
                    }
                    continue;
                }
                if (so_err != 0) {
                    if (is_expected_active_reset(*s, so_err)) {
                        quiet_close_slot(slot_idx);
                        continue;
                    }
                    stats.record_error(classify_errno(so_err), std::strerror(so_err));
                } else if (s->state == ConnState::TlsHandshaking && !ctrl.stop_graceful.load(std::memory_order_relaxed)) {
                    stats.record_error(ErrorCategory::EofUnexpected, "Peer closed during handshake");
                }
                ep.close_connection(slot_idx, stats, false);
                continue;
            }

            drive_server_io(slot_idx, (ev_mask & EPOLLRDHUP) != 0);
        }
    }

    close_listeners();
    ep.close_all(stats, false);
}

} // namespace

int run_server_engine(const RunConfig& cfg, EngineControl& ctrl) {
    CidrBlock server_pool;
    try {
        server_pool = CidrBlock::parse(cfg.network.server_cidr, cfg.network.strip_host_edges);
    } catch (const std::exception& e) {
        std::cerr << "Invalid server_cidr: " << e.what() << "\n";
        return 2;
    }

    if (cfg.network.server_ports.empty()) {
        std::cerr << "server_ports cannot be empty\n";
        return 2;
    }

    int W = std::max(1, cfg.load.worker_threads);
    // Validate and build per-worker SSL_CTX objects upfront
    std::vector<BuiltSslCtx> worker_ctxs;
    worker_ctxs.reserve(static_cast<size_t>(W));
    for (int w = 0; w < W; ++w) {
        BuiltSslCtx bc = build_ssl_ctx(cfg, true);
        if (!bc.errors.empty() || !bc.ctx) {
            for (const auto& e : bc.errors) std::cerr << "Server SSL_CTX error: " << e << "\n";
            return 2;
        }
        worker_ctxs.push_back(std::move(bc));
    }

    uint64_t endpoints = server_pool.count * cfg.network.server_ports.size();
    bool wildcard_bind = (endpoints > 256);

    std::vector<std::unique_ptr<WorkerStats>> worker_stats;
    worker_stats.reserve(static_cast<size_t>(W));
    for (int w = 0; w < W; ++w) {
        worker_stats.push_back(std::make_unique<WorkerStats>());
    }

    std::latch ready_latch(W);
    std::atomic<bool> bind_failed{false};
    std::vector<std::string> listening_endpoints;
    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(W));

    for (int w = 0; w < W; ++w) {
        threads.emplace_back([&, w]() {
            server_worker_loop(w, cfg, server_pool, wildcard_bind,
                               worker_ctxs[static_cast<size_t>(w)].ctx.get(),
                               *worker_stats[static_cast<size_t>(w)],
                               ctrl, ready_latch, bind_failed,
                               w == 0 ? &listening_endpoints : nullptr);
        });
    }

    ready_latch.wait();
    if (bind_failed.load()) {
        ctrl.stop_immediate.store(true);
        for (auto& t : threads) t.join();
        for (const auto& ws : worker_stats) {
            std::lock_guard<std::mutex> lk(ws->err_mu);
            for (size_t i = 0; i < ws->error_count; ++i) {
                std::cerr << "Server bind error: " << ws->error_samples[i] << "\n";
            }
        }
        return 1;
    }

    StatsAggregator agg(worker_stats, endpoints);
    StatsAggregator::emit_ready("server", W, endpoints, listening_endpoints);

    uint64_t start_us = now_steady_us();
    uint64_t last_report_us = start_us;

    while (!ctrl.stop_graceful.load(std::memory_order_relaxed) &&
           !ctrl.stop_immediate.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        uint64_t now_us = now_steady_us();
        if (now_us - last_report_us >= 1000000ULL) {
            double elapsed = static_cast<double>(now_us - start_us) / 1e6;
            double interval = static_cast<double>(now_us - last_report_us) / 1e6;
            agg.emit_stats(elapsed, interval);
            last_report_us = now_us;
        }
    }

    for (auto& t : threads) t.join();

    uint64_t end_us = now_steady_us();
    double elapsed = static_cast<double>(end_us - start_us) / 1e6;
    double interval = static_cast<double>(end_us - last_report_us) / 1e6;
    std::string reason = ctrl.stop_immediate.load() ? "sigusr1_abort" : "sigterm_graceful";
    agg.emit_stopped("server", reason, elapsed, interval);
    return 0;
}

} // namespace tlsgen
