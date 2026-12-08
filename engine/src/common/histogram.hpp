#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <limits>

namespace tlsgen {

class LatencyHistogram {
public:
    static constexpr size_t kNumBins = 256;

    LatencyHistogram() { reset(); }

    void reset() noexcept {
        bins_.fill(0);
        count_ = 0;
        sum_us_ = 0;
        min_us_ = std::numeric_limits<uint64_t>::max();
        max_us_ = 0;
    }

    static size_t value_to_bin(uint64_t us) noexcept {
        if (us < 4) {
            return static_cast<size_t>(us);
        }
        unsigned b = static_cast<unsigned>(std::bit_width(us) - 1); // >= 2, <= 63
        unsigned s = b - 1;                                           // 1..62
        unsigned sub = static_cast<unsigned>((us >> (b - 2)) & 3ULL);
        size_t idx = static_cast<size_t>(s) * 4 + sub;
        return idx < kNumBins ? idx : (kNumBins - 1);
    }

    static std::pair<uint64_t, uint64_t> bin_bounds(size_t bin) noexcept {
        if (bin < 4) {
            return {bin, bin};
        }
        size_t s = bin / 4;
        size_t sub = bin % 4;
        unsigned shift = static_cast<unsigned>(s - 1); // b - 2 = s - 1
        if (shift >= 62) {
            return {std::numeric_limits<uint64_t>::max(), std::numeric_limits<uint64_t>::max()};
        }
        uint64_t width = uint64_t{1} << shift;
        uint64_t low = (uint64_t{4} + sub) << shift;
        uint64_t high = low + width - 1;
        return {low, high};
    }

    void record(uint64_t us) noexcept {
        size_t bin = value_to_bin(us);
        bins_[bin] += 1;
        count_ += 1;
        sum_us_ += us;
        if (us < min_us_) min_us_ = us;
        if (us > max_us_) max_us_ = us;
    }

    void merge(const LatencyHistogram& other) noexcept {
        if (other.count_ == 0) return;
        for (size_t i = 0; i < kNumBins; ++i) {
            bins_[i] += other.bins_[i];
        }
        count_ += other.count_;
        sum_us_ += other.sum_us_;
        if (other.min_us_ < min_us_) min_us_ = other.min_us_;
        if (other.max_us_ > max_us_) max_us_ = other.max_us_;
    }

    uint64_t count() const noexcept { return count_; }
    uint64_t sum_us() const noexcept { return sum_us_; }
    uint64_t min() const noexcept { return (count_ == 0 || min_us_ > max_us_) ? 0 : min_us_; }
    uint64_t max() const noexcept { return (count_ == 0 || min_us_ > max_us_) ? 0 : max_us_; }
    double mean() const noexcept { return count_ == 0 ? 0.0 : static_cast<double>(sum_us_) / static_cast<double>(count_); }

    // p in [0.0, 1.0], e.g., 0.50, 0.95, 0.99
    uint64_t percentile(double p) const noexcept {
        if (count_ == 0) return 0;
        if (p <= 0.0) return min();
        if (p >= 1.0) return max();

        double target = p * static_cast<double>(count_);
        uint64_t cum = 0;
        for (size_t i = 0; i < kNumBins; ++i) {
            uint64_t c = bins_[i];
            if (c == 0) continue;
            uint64_t next_cum = cum + c;
            if (static_cast<double>(next_cum) >= target) {
                auto [low, high] = bin_bounds(i);
                double frac = (target - static_cast<double>(cum)) / static_cast<double>(c);
                frac = std::clamp(frac, 0.0, 1.0);
                uint64_t val = low + static_cast<uint64_t>(frac * static_cast<double>(high - low));
                if (min_us_ <= max_us_) {
                    return std::clamp(val, min_us_, max_us_);
                }
                return val;
            }
            cum = next_cum;
        }
        return max();
    }

    uint64_t p50() const noexcept { return percentile(0.50); }
    uint64_t p95() const noexcept { return percentile(0.95); }
    uint64_t p99() const noexcept { return percentile(0.99); }

    const std::array<uint64_t, kNumBins>& bins() const noexcept { return bins_; }
    void set_bin(size_t i, uint64_t v) noexcept { bins_[i] = v; }
    void set_meta(uint64_t cnt, uint64_t sum, uint64_t mn, uint64_t mx) noexcept {
        count_ = cnt;
        sum_us_ = sum;
        min_us_ = mn;
        max_us_ = mx;
    }

private:
    std::array<uint64_t, kNumBins> bins_{};
    uint64_t count_ = 0;
    uint64_t sum_us_ = 0;
    uint64_t min_us_ = std::numeric_limits<uint64_t>::max();
    uint64_t max_us_ = 0;
};

} // namespace tlsgen
