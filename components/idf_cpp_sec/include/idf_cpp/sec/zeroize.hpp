#pragma once

/**
 * @file zeroize.hpp
 * @brief Compiler-barriered secret zeroization, constant-time equality, and non-throwing secret buffers.
 *
 * Wraps mbedtls_platform_zeroize() and mbedtls_ct_memcmp() without leaking mbedtls headers.
 * Avoids std::vector's -fno-exceptions OOM abort path and std::allocator zeroization hazards.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <new>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::sec {

/// Scrubs mutable byte span using compiler-barriered mbedtls_platform_zeroize(). No-op if empty.
IDF_CPP_EXPORT void zeroize(std::span<std::byte> buf) noexcept;

/// Convenience overload for uint8_t buffers.
IDF_CPP_EXPORT inline void zeroize(std::span<uint8_t> buf) noexcept {
    zeroize(std::as_writable_bytes(buf));
}

/// Scrubs a trivially copyable non-const object in place.
IDF_CPP_EXPORT template <typename T>
    requires(std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
inline void zeroize_object(T &obj) noexcept {
    zeroize(std::as_writable_bytes(std::span<T, 1U>{&obj, 1U}));
}

/**
 * @brief Timing-safe comparison of equal-length spans via mbedtls_ct_memcmp().
 *
 * Length mismatch short-circuits immediately (`false`); empty equal-length
 * spans return `true` without passing nullptr to mbedtls_ct_memcmp().
 */
IDF_CPP_EXPORT [[nodiscard]] bool constant_time_equal(std::span<const std::byte> lhs,
                                                  std::span<const std::byte> rhs) noexcept;

IDF_CPP_EXPORT [[nodiscard]] inline bool constant_time_equal(std::span<const uint8_t> lhs,
                                                         std::span<const uint8_t> rhs) noexcept {
    return constant_time_equal(std::as_bytes(lhs), std::as_bytes(rhs));
}

IDF_CPP_EXPORT [[nodiscard]] inline bool constant_time_equal(std::string_view lhs,
                                                         std::string_view rhs) noexcept {
    return constant_time_equal(std::as_bytes(std::span{lhs}), std::as_bytes(std::span{rhs}));
}

/**
 * @brief Fixed-capacity secret buffer wiped automatically on destruction, move-from, or clear().
 *
 * Non-copyable to prevent untracked secret duplication across stack frames.
 */
IDF_CPP_EXPORT template <std::size_t N, typename T = std::byte>
    requires(std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
class ZeroizedArray {
public:
    using value_type = T; // NOLINT(readability-identifier-naming)

    constexpr ZeroizedArray() noexcept = default;

    ZeroizedArray(const ZeroizedArray &) =
        delete("ZeroizedArray is non-copyable to avoid untracked key material copies");
    ZeroizedArray &operator=(const ZeroizedArray &) =
        delete("ZeroizedArray is non-copyable to avoid untracked key material copies");

    ZeroizedArray(ZeroizedArray &&other) noexcept : data_(other.data_) { other.clear(); }

    ZeroizedArray &operator=(ZeroizedArray &&other) noexcept {
        if (this != &other) {
            clear();
            data_ = other.data_;
            other.clear();
        }
        return *this;
    }

    ~ZeroizedArray() noexcept { clear(); }

    void clear() noexcept { zeroize(std::as_writable_bytes(std::span<T, N>{data_})); }

    [[nodiscard]] constexpr std::size_t size() const noexcept { return N; }
    [[nodiscard]] constexpr bool empty() const noexcept { return N == 0U; }

    [[nodiscard]] constexpr T *data() noexcept { return data_.data(); }
    [[nodiscard]] constexpr const T *data() const noexcept { return data_.data(); }

    [[nodiscard]] constexpr std::span<T, N> span() noexcept { return data_; }
    [[nodiscard]] constexpr std::span<const T, N> span() const noexcept { return data_; }

    [[nodiscard]] std::span<std::byte, N * sizeof(T)> writable_bytes() noexcept {
        return std::as_writable_bytes(std::span<T, N>{data_});
    }
    [[nodiscard]] std::span<const std::byte, N * sizeof(T)> bytes() const noexcept {
        return std::as_bytes(std::span<const T, N>{data_});
    }

    [[nodiscard]] constexpr T &operator[](std::size_t idx) noexcept { return data_[idx]; }
    [[nodiscard]] constexpr const T &operator[](std::size_t idx) const noexcept { return data_[idx]; }

private:
    std::array<T, N> data_{};
};

/**
 * @brief Non-throwing, move-only dynamic secret buffer with zeroize-on-shrink/reallocate/drop.
 *
 * Uses `new (std::nothrow)` rather than throwing `std::vector` so OOM under
 * `-fno-exceptions` returns `Error::no_mem()` instead of calling `abort()`.
 */
IDF_CPP_EXPORT template <typename T = std::byte>
    requires(std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
class [[nodiscard]] ZeroizedVector {
public:
    using value_type = T; // NOLINT(readability-identifier-naming)

    constexpr ZeroizedVector() noexcept = default;

    ZeroizedVector(const ZeroizedVector &) =
        delete("ZeroizedVector is move-only; use clone() for explicit copy");
    ZeroizedVector &operator=(const ZeroizedVector &) =
        delete("ZeroizedVector is move-only; use clone() for explicit copy");

    ZeroizedVector(ZeroizedVector &&other) noexcept
        : data_(std::exchange(other.data_, nullptr)),
          size_(std::exchange(other.size_, 0U)),
          cap_(std::exchange(other.cap_, 0U)) {}

    ZeroizedVector &operator=(ZeroizedVector &&other) noexcept {
        if (this != &other) {
            release_and_wipe();
            data_ = std::exchange(other.data_, nullptr);
            size_ = std::exchange(other.size_, 0U);
            cap_ = std::exchange(other.cap_, 0U);
        }
        return *this;
    }

    ~ZeroizedVector() noexcept { release_and_wipe(); }

    [[nodiscard]] static core::Result<ZeroizedVector> create(std::size_t count) noexcept {
        ZeroizedVector out;
        if (auto st = out.resize(count); !st.has_value()) {
            return std::unexpected{st.error()};
        }
        return out;
    }

    [[nodiscard]] static core::Result<ZeroizedVector> from_span(std::span<const T> src) noexcept {
        ZeroizedVector out;
        if (auto st = out.assign(src); !st.has_value()) {
            return std::unexpected{st.error()};
        }
        return out;
    }

    [[nodiscard]] core::Result<ZeroizedVector> clone() const noexcept { return from_span(span()); }

    [[nodiscard]] core::Status reserve(std::size_t new_cap) noexcept {
        if (new_cap <= cap_) {
            return {};
        }
        if (new_cap > (std::numeric_limits<std::size_t>::max() / sizeof(T))) {
            return std::unexpected{core::Error::invalid_size()};
        }
        T *next = static_cast<T *>(
            ::operator new(new_cap * sizeof(T), std::align_val_t{alignof(T)}, std::nothrow));
        if (next == nullptr) {
            return std::unexpected{core::Error::no_mem()};
        }
        if (size_ > 0U && data_ != nullptr) {
            std::memcpy(next, data_, size_ * sizeof(T));
        }
        if (data_ != nullptr) {
            zeroize(std::as_writable_bytes(std::span<T>{data_, cap_}));
            ::operator delete(data_, std::align_val_t{alignof(T)});
        }
        data_ = next;
        cap_ = new_cap;
        return {};
    }

    [[nodiscard]] core::Status resize(std::size_t new_size) noexcept {
        if (new_size < size_) {
            if (data_ != nullptr) {
                zeroize(std::as_writable_bytes(std::span<T>{data_ + new_size, size_ - new_size}));
            }
            size_ = new_size;
            return {};
        }
        if (new_size > cap_) {
            if (auto st = reserve(new_size); !st.has_value()) {
                return st;
            }
        }
        if (new_size > size_ && data_ != nullptr) {
            std::memset(data_ + size_, 0, (new_size - size_) * sizeof(T));
        }
        size_ = new_size;
        return {};
    }

    /// Assigns `src` safely even when `src` aliases a subspan of `*this` (self-overlap safe).
    [[nodiscard]] core::Status assign(std::span<const T> src) noexcept {
        if (src.size() > cap_) {
            if (src.size() > (std::numeric_limits<std::size_t>::max() / sizeof(T))) {
                return std::unexpected{core::Error::invalid_size()};
            }
            T *next = static_cast<T *>(
                ::operator new(src.size() * sizeof(T), std::align_val_t{alignof(T)}, std::nothrow));
            if (next == nullptr) {
                return std::unexpected{core::Error::no_mem()};
            }
            if (!src.empty()) {
                std::memcpy(next, src.data(), src.size() * sizeof(T));
            }
            release_and_wipe();
            data_ = next;
            size_ = src.size();
            cap_ = src.size();
            return {};
        }
        if (!src.empty()) {
            std::memmove(data_, src.data(), src.size() * sizeof(T));
        }
        if (src.size() < size_ && data_ != nullptr) {
            zeroize(std::as_writable_bytes(std::span<T>{data_ + src.size(), size_ - src.size()}));
        }
        size_ = src.size();
        return {};
    }

    void clear() noexcept {
        if (data_ != nullptr && size_ > 0U) {
            zeroize(std::as_writable_bytes(std::span<T>{data_, size_}));
        }
        size_ = 0U;
    }

    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] std::size_t capacity() const noexcept { return cap_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0U; }

    [[nodiscard]] T *data() noexcept { return data_; }
    [[nodiscard]] const T *data() const noexcept { return data_; }

    [[nodiscard]] std::span<T> span() noexcept { return std::span<T>{data_, size_}; }
    [[nodiscard]] std::span<const T> span() const noexcept {
        return std::span<const T>{data_, size_};
    }

    [[nodiscard]] std::span<std::byte> writable_bytes() noexcept {
        return std::as_writable_bytes(span());
    }
    [[nodiscard]] std::span<const std::byte> bytes() const noexcept { return std::as_bytes(span()); }

    [[nodiscard]] T &operator[](std::size_t idx) noexcept { return data_[idx]; }
    [[nodiscard]] const T &operator[](std::size_t idx) const noexcept { return data_[idx]; }

private:
    void release_and_wipe() noexcept {
        if (data_ != nullptr) {
            zeroize(std::as_writable_bytes(std::span<T>{data_, cap_}));
            ::operator delete(data_, std::align_val_t{alignof(T)});
            data_ = nullptr;
        }
        size_ = 0U;
        cap_ = 0U;
    }

    T *data_{nullptr};
    std::size_t size_{0U};
    std::size_t cap_{0U};
};

} // namespace idf_cpp::sec
