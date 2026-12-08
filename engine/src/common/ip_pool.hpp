#pragma once

#include <arpa/inet.h>
#include <bit>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace tlsgen {

inline bool parse_ipv4(std::string_view s, uint32_t& out_host_order) {
    std::string tmp(s);
    struct in_addr addr{};
    if (::inet_pton(AF_INET, tmp.c_str(), &addr) != 1) {
        return false;
    }
    out_host_order = ntohl(addr.s_addr);
    return true;
}

inline std::string format_ipv4(uint32_t host_order) {
    struct in_addr addr{};
    addr.s_addr = htonl(host_order);
    char buf[INET_ADDRSTRLEN]{};
    if (!::inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
        return "0.0.0.0";
    }
    return std::string(buf);
}

struct CidrBlock {
    uint32_t network = 0;     // host byte order, masked
    uint32_t mask = 0;        // host byte order
    uint8_t prefix_len = 32;  // 0..32
    uint32_t first_ip = 0;    // host byte order
    uint32_t last_ip = 0;     // host byte order
    uint64_t count = 0;       // number of usable IPs
    bool strip_edges = false;

    static CidrBlock parse(std::string_view cidr_str, bool strip_network_broadcast = false) {
        auto slash = cidr_str.find('/');
        std::string_view ip_part = (slash == std::string_view::npos) ? cidr_str : cidr_str.substr(0, slash);
        uint32_t ip = 0;
        if (!parse_ipv4(ip_part, ip)) {
            throw std::invalid_argument("Invalid IPv4 address in CIDR: " + std::string(cidr_str));
        }

        uint8_t prefix = 32;
        if (slash != std::string_view::npos) {
            std::string_view pfx_part = cidr_str.substr(slash + 1);
            if (pfx_part.empty() || pfx_part.size() > 2) {
                throw std::invalid_argument("Invalid prefix length in CIDR: " + std::string(cidr_str));
            }
            int p = 0;
            for (char c : pfx_part) {
                if (c < '0' || c > '9') {
                    throw std::invalid_argument("Non-numeric prefix length in CIDR: " + std::string(cidr_str));
                }
                p = p * 10 + (c - '0');
            }
            if (p < 0 || p > 32) {
                throw std::invalid_argument("Prefix length out of range [0,32]: " + std::string(cidr_str));
            }
            prefix = static_cast<uint8_t>(p);
        }

        CidrBlock blk;
        blk.prefix_len = prefix;
        blk.mask = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix));
        blk.network = ip & blk.mask;
        blk.strip_edges = strip_network_broadcast;

        uint64_t total = uint64_t{1} << (32 - prefix);
        uint32_t broadcast = blk.network | (~blk.mask);

        if (prefix == 32) {
            blk.first_ip = blk.network;
            blk.last_ip = blk.network;
            blk.count = 1;
        } else if (prefix == 31) {
            blk.first_ip = blk.network;
            blk.last_ip = broadcast;
            blk.count = 2;
        } else if (strip_network_broadcast) {
            blk.first_ip = blk.network + 1;
            blk.last_ip = broadcast - 1;
            blk.count = total - 2;
        } else {
            blk.first_ip = blk.network;
            blk.last_ip = broadcast;
            blk.count = total;
        }
        return blk;
    }

    bool contains(uint32_t ip_host_order) const noexcept {
        return (ip_host_order & mask) == network;
    }

    bool contains_usable(uint32_t ip_host_order) const noexcept {
        return ip_host_order >= first_ip && ip_host_order <= last_ip;
    }

    uint32_t at(uint64_t idx) const noexcept {
        if (count == 0) return network;
        return first_ip + static_cast<uint32_t>(idx % count);
    }

    std::string to_string() const {
        return format_ipv4(network) + "/" + std::to_string(prefix_len);
    }

    static bool overlaps(const CidrBlock& a, const CidrBlock& b) noexcept {
        uint32_t common_mask = (a.prefix_len <= b.prefix_len) ? a.mask : b.mask;
        return (a.network & common_mask) == (b.network & common_mask);
    }
};

enum class TupleDistMode {
    RoundRobin,
    Random
};

struct ConnectionTuple {
    uint32_t client_ip = 0;    // host byte order
    uint32_t server_ip = 0;    // host byte order
    uint16_t server_port = 0;  // host byte order
};

// Bijective O(1) permutation over [0, range) using a 4-round cycle-walking Feistel network
// keyed with SplitMix64. Zero memory allocation, works for any range in [1, UINT64_MAX].
class BijectivePermuter {
public:
    BijectivePermuter() = default;
    BijectivePermuter(uint64_t range, uint64_t seed)
        : range_(range), seed_(seed) {
        if (range_ <= 1) {
            half_bits_ = 0;
            half_mask_ = 0;
            return;
        }
        unsigned bits = std::bit_width(range_ - 1);
        if (bits < 2) bits = 2;
        if (bits % 2 != 0) ++bits;
        half_bits_ = bits / 2;
        half_mask_ = (half_bits_ >= 32) ? 0xFFFFFFFFULL : ((uint64_t{1} << half_bits_) - 1ULL);
    }

    uint64_t permute(uint64_t idx) const noexcept {
        if (range_ <= 1) return 0;
        uint64_t x = idx % range_;
        do {
            x = feistel4(x);
        } while (x >= range_);
        return x;
    }

private:
    uint64_t range_ = 1;
    uint64_t seed_ = 0x9E3779B97F4A7C15ULL;
    unsigned half_bits_ = 0;
    uint64_t half_mask_ = 0;

    static uint64_t splitmix64(uint64_t z) noexcept {
        z += 0x9E3779B97F4A7C15ULL;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    uint64_t feistel4(uint64_t x) const noexcept {
        uint64_t l = (x >> half_bits_) & half_mask_;
        uint64_t r = x & half_mask_;
        for (int round = 0; round < 4; ++round) {
            uint64_t f = splitmix64(r ^ seed_ ^ (static_cast<uint64_t>(round) * 0xD6E8FEB86659FD93ULL)) & half_mask_;
            uint64_t next_l = r;
            uint64_t next_r = l ^ f;
            l = next_l;
            r = next_r;
        }
        return (l << half_bits_) | r;
    }
};

class TupleMapper {
public:
    TupleMapper() = default;

    TupleMapper(CidrBlock client_pool,
                CidrBlock server_pool,
                std::vector<uint16_t> server_ports,
                TupleDistMode mode = TupleDistMode::RoundRobin,
                uint64_t seed = 0x517CC1B727220A95ULL)
        : client_pool_(client_pool),
          server_pool_(server_pool),
          server_ports_(std::move(server_ports)),
          mode_(mode),
          seed_(seed) {
        if (client_pool_.count == 0 || server_pool_.count == 0 || server_ports_.empty()) {
            throw std::invalid_argument("Client pool, server pool, and server ports must be non-empty");
        }
        __uint128_t nc = client_pool_.count;
        __uint128_t ns = server_pool_.count;
        __uint128_t np = server_ports_.size();
        __uint128_t total = nc * ns * np;
        total_128_ = total;
        total_u64_ = (total > static_cast<__uint128_t>(UINT64_MAX))
                         ? UINT64_MAX
                         : static_cast<uint64_t>(total);
        permuter_ = BijectivePermuter(total_u64_, seed_);
    }

    uint64_t total_space() const noexcept { return total_u64_; }
    __uint128_t total_space_128() const noexcept { return total_128_; }

    const CidrBlock& client_pool() const noexcept { return client_pool_; }
    const CidrBlock& server_pool() const noexcept { return server_pool_; }
    const std::vector<uint16_t>& server_ports() const noexcept { return server_ports_; }
    TupleDistMode mode() const noexcept { return mode_; }

    ConnectionTuple at(uint64_t global_idx) const noexcept {
        uint64_t eff_idx = global_idx;
        if (mode_ == TupleDistMode::Random) {
            uint64_t epoch = global_idx / total_u64_;
            uint64_t within = global_idx % total_u64_;
            if (epoch == 0) {
                eff_idx = permuter_.permute(within);
            } else {
                BijectivePermuter epoch_perm(total_u64_, seed_ ^ (epoch * 0x9E3779B97F4A7C15ULL));
                eff_idx = epoch_perm.permute(within);
            }
        }

        uint64_t nc = client_pool_.count;
        uint64_t ns = server_pool_.count;
        uint64_t np = server_ports_.size();

        uint64_t c_idx = eff_idx % nc;
        uint64_t q1 = eff_idx / nc;
        uint64_t s_idx = q1 % ns;
        uint64_t p_idx = (q1 / ns) % np;

        return ConnectionTuple{
            client_pool_.at(c_idx),
            server_pool_.at(s_idx),
            server_ports_[static_cast<size_t>(p_idx)]
        };
    }

private:
    CidrBlock client_pool_{};
    CidrBlock server_pool_{};
    std::vector<uint16_t> server_ports_;
    TupleDistMode mode_ = TupleDistMode::RoundRobin;
    uint64_t seed_ = 0;
    __uint128_t total_128_ = 0;
    uint64_t total_u64_ = 0;
    BijectivePermuter permuter_{};
};

} // namespace tlsgen
