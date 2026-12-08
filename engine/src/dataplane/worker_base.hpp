#pragma once

#include "dataplane/stats.hpp"
#include "tls/ssl_ctx_builder.hpp"

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <queue>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace tlsgen {

struct EngineControl {
    std::atomic<bool> stop_graceful{false};
    std::atomic<bool> stop_immediate{false};
    std::atomic<uint64_t> global_conn_claimed{0};
    std::atomic<bool> stop_reason_limit{false};
};

enum class ConnState : uint8_t {
    Unused = 0,
    TcpConnecting,
    TlsHandshaking,
    EarlyDataWrite,
    ActiveIo,
    ThinkWait,
    TlsShuttingDown
};

struct ConnSlot {
    uint32_t gen = 1;
    bool in_use = false;
    bool counted_active = false;
    bool is_server = false;
    bool close_with_rst = false;
    bool resumed_flag = false;
    bool is_tls13 = false;
    bool early_data_done = false;
    bool ticket_peeked = false;
    bool key_update_pending = false;
    bool write_pending = false;
    bool read_wants_write = false;
    ConnState state = ConnState::Unused;

    int fd = -1;
    SSL* ssl = nullptr;
    uint32_t epoll_events = 0;

    uint64_t start_us = 0;
    uint64_t hs_start_us = 0;
    uint64_t deadline_us = 0;

    // Protocol/workload progress
    uint64_t reqs_done = 0;
    size_t tx_target = 0;
    size_t tx_done = 0;
    size_t rx_target = 0;
    size_t rx_done = 0;
    size_t write_pending_len = 0;
    uint64_t bytes_since_key_update = 0;
};

struct TimerEntry {
    uint64_t deadline_us = 0;
    uint32_t slot_idx = 0;
    uint32_t gen = 0;
    int kind = 0; // 1 = think_time, 2 = connect/hs timeout

    bool operator>(const TimerEntry& o) const noexcept {
        return deadline_us > o.deadline_us;
    }
};

class EpollWorkerContext {
public:
    explicit EpollWorkerContext(size_t initial_reserve = 256) {
        epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (epoll_fd_ >= 0 && initial_reserve > 0) {
            slots_.resize(initial_reserve);
            free_list_.reserve(initial_reserve);
            for (size_t i = initial_reserve; i > 0; --i) {
                free_list_.push_back(static_cast<uint32_t>(i - 1));
            }
        }
    }

    ~EpollWorkerContext() {
        close_all_no_stats();
        if (epoll_fd_ >= 0) {
            ::close(epoll_fd_);
            epoll_fd_ = -1;
        }
    }

    EpollWorkerContext(const EpollWorkerContext&) = delete;
    EpollWorkerContext& operator=(const EpollWorkerContext&) = delete;

    int epoll_fd() const noexcept { return epoll_fd_; }
    bool valid() const noexcept { return epoll_fd_ >= 0; }

    uint32_t alloc_slot() {
        if (free_list_.empty()) {
            uint32_t old_sz = static_cast<uint32_t>(slots_.size());
            uint32_t new_sz = std::max<uint32_t>(old_sz * 2, 64);
            slots_.resize(new_sz);
            for (uint32_t i = new_sz; i > old_sz; --i) {
                free_list_.push_back(i - 1);
            }
        }
        uint32_t idx = free_list_.back();
        free_list_.pop_back();
        ConnSlot& s = slots_[idx];
        uint32_t preserved_gen = s.gen;
        s = ConnSlot{};
        s.gen = preserved_gen;
        s.in_use = true;
        return idx;
    }

    ConnSlot* get_slot(uint64_t epoll_u64) noexcept {
        uint32_t idx = static_cast<uint32_t>(epoll_u64 & 0xFFFFFFFFULL);
        uint32_t gen = static_cast<uint32_t>(epoll_u64 >> 32);
        if (idx >= slots_.size()) return nullptr;
        ConnSlot& s = slots_[idx];
        if (!s.in_use || s.gen != gen) return nullptr;
        return &s;
    }

    ConnSlot* get_slot_by_idx(uint32_t idx, uint32_t gen) noexcept {
        if (idx >= slots_.size()) return nullptr;
        ConnSlot& s = slots_[idx];
        if (!s.in_use || s.gen != gen) return nullptr;
        return &s;
    }

    ConnSlot& slot_at(uint32_t idx) noexcept { return slots_[idx]; }
    size_t capacity() const noexcept { return slots_.size(); }

    bool register_fd(uint32_t slot_idx, int fd, uint32_t events) {
        ConnSlot& s = slots_[slot_idx];
        s.fd = fd;
        s.epoll_events = events;
        struct epoll_event ev{};
        ev.events = events;
        ev.data.u64 = (static_cast<uint64_t>(s.gen) << 32) | slot_idx;
        return ::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) == 0;
    }

    bool register_listen_fd(int fd, uint32_t listen_tag) {
        struct epoll_event ev{};
        ev.events = EPOLLIN;
        // High bit set (0x8000000000000000ULL) distinguishes listen FDs from connection slots
        ev.data.u64 = 0x8000000000000000ULL | static_cast<uint64_t>(listen_tag);
        return ::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) == 0;
    }

    static bool is_listen_event(uint64_t epoll_u64) noexcept {
        return (epoll_u64 & 0x8000000000000000ULL) != 0;
    }

    static uint32_t listen_tag(uint64_t epoll_u64) noexcept {
        return static_cast<uint32_t>(epoll_u64 & 0x7FFFFFFFULL);
    }

    void update_events(uint32_t slot_idx, uint32_t events) {
        ConnSlot& s = slots_[slot_idx];
        if (!s.in_use || s.fd < 0 || s.epoll_events == events) return;
        s.epoll_events = events;
        struct epoll_event ev{};
        ev.events = events;
        ev.data.u64 = (static_cast<uint64_t>(s.gen) << 32) | slot_idx;
        ::epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, s.fd, &ev);
    }

    // Release a slot that failed before/during epoll registration without leaking free_list_
    void release_slot(uint32_t slot_idx) noexcept {
        if (slot_idx >= slots_.size()) return;
        ConnSlot& s = slots_[slot_idx];
        if (!s.in_use) return;

        s.gen += 1;
        if (s.gen == 0) s.gen = 1;

        if (s.ssl) {
            SSL_free(s.ssl);
            s.ssl = nullptr;
        }
        if (s.fd >= 0) {
            ::close(s.fd);
            s.fd = -1;
        }
        s.counted_active = false;
        s.in_use = false;
        s.state = ConnState::Unused;
        s.epoll_events = 0;
        free_list_.push_back(slot_idx);
    }

    // Single RAII-equivalent close path guaranteeing zero FD and SSL* leaks
    void close_connection(uint32_t slot_idx, WorkerStats& stats, bool fast_rst = false) noexcept {
        if (slot_idx >= slots_.size()) return;
        ConnSlot& s = slots_[slot_idx];
        if (!s.in_use) return;

        // Bump generation first to invalidate any buffered events in the current epoll batch
        s.gen += 1;
        if (s.gen == 0) s.gen = 1;

        if (s.fd >= 0 && epoll_fd_ >= 0) {
            ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, s.fd, nullptr);
        }

        if (fast_rst && s.fd >= 0) {
            struct linger lg{1, 0};
            ::setsockopt(s.fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        }

        if (s.ssl) {
            SSL_free(s.ssl);
            s.ssl = nullptr;
        }
        if (s.fd >= 0) {
            ::close(s.fd);
            s.fd = -1;
        }

        if (s.counted_active) {
            stats.active_conns.dec(1);
            s.counted_active = false;
        }

        s.in_use = false;
        s.state = ConnState::Unused;
        s.epoll_events = 0;
        free_list_.push_back(slot_idx);
    }

    void close_all(WorkerStats& stats, bool fast_rst = false) noexcept {
        for (uint32_t i = 0; i < slots_.size(); ++i) {
            if (slots_[i].in_use) {
                close_connection(i, stats, fast_rst);
            }
        }
    }

private:
    int epoll_fd_ = -1;
    std::vector<ConnSlot> slots_;
    std::vector<uint32_t> free_list_;

    void close_all_no_stats() noexcept {
        for (auto& s : slots_) {
            if (!s.in_use) continue;
            if (s.fd >= 0 && epoll_fd_ >= 0) {
                ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, s.fd, nullptr);
            }
            if (s.ssl) {
                SSL_free(s.ssl);
                s.ssl = nullptr;
            }
            if (s.fd >= 0) {
                ::close(s.fd);
                s.fd = -1;
            }
            s.in_use = false;
        }
    }
};

// Declarations for server & client runners
int run_server_engine(const RunConfig& cfg, EngineControl& ctrl);
int run_client_engine(const RunConfig& cfg, EngineControl& ctrl);

} // namespace tlsgen
