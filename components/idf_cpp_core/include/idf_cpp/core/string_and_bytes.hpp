#pragma once

/**
 * @file string_and_bytes.hpp
 * @brief Structural NTTP FixedString<N>, null-termination-safe zstring_view,
 *        and zero-<format>-bloat MacAddress (Archetype 11A).
 */

#include <array>
#include <charconv>
#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <type_traits>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::core {

/**
 * @brief Structural compile-time fixed string (N includes trailing NUL, N >= 1).
 *
 * Usable as a C++20/26 non-type template parameter (e.g., Logger<"WIFI">).
 */
IDF_CPP_EXPORT template <std::size_t N>
    requires(N >= 1U)
struct FixedString {
    char data[N]{};

    constexpr FixedString() noexcept = default;

    constexpr FixedString(const char (&lit)[N]) noexcept {
        for (std::size_t i = 0; i < N; ++i) {
            data[i] = lit[i];
        }
        data[N - 1U] = '\0';
    }

    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return N - 1U; }

    [[nodiscard]] constexpr std::size_t size() const noexcept {
        std::size_t len = 0;
        while (len < N - 1U && data[len] != '\0') {
            ++len;
        }
        return len;
    }

    [[nodiscard]] constexpr bool empty() const noexcept { return size() == 0U; }
    [[nodiscard]] constexpr const char *c_str() const noexcept { return data; }
    [[nodiscard]] constexpr std::string_view view() const noexcept {
        return std::string_view{data, size()};
    }

    [[nodiscard]] friend constexpr bool operator==(const FixedString &,
                                                   const FixedString &) noexcept = default;
    [[nodiscard]] friend constexpr std::strong_ordering
    operator<=>(const FixedString &, const FixedString &) noexcept = default;
};

template <std::size_t N>
FixedString(const char (&)[N]) -> FixedString<N>;

/**
 * @brief Non-owning view over a guaranteed null-terminated C string.
 *
 * Prevents UB from passing non-null-terminated std::string_view slices or
 * runtime mutable char arrays directly into ESP-IDF C APIs.
 */
IDF_CPP_EXPORT class zstring_view { // NOLINT(readability-identifier-naming)
public:
    constexpr zstring_view() noexcept : data_(""), size_(0U) {} // NOLINT(readability-identifier-naming)

    /// Consteval literal constructor: rejects runtime mutable `char buf[N]` arrays.
    template <std::size_t N>
        requires(N >= 1U)
    consteval zstring_view(const char (&lit)[N]) noexcept : data_(lit), size_(0U) { // NOLINT(readability-identifier-naming)
        std::size_t len = 0;
        while (len < N && lit[len] != '\0') {
            ++len;
        }
        // Guarantees trailing NUL exists within lit[0..N-1] at compile time.
        if (len == N) {
            // Trigger compile-time error in consteval context.
            const char *invalid = nullptr;
            size_ = static_cast<std::size_t>(*invalid);
        } else {
            size_ = len;
        }
    }

    /// Constexpr constructor from guaranteed null-terminated FixedString<N>.
    template <std::size_t N>
    constexpr zstring_view(const FixedString<N> &str) noexcept // NOLINT(readability-identifier-naming)
        : data_(str.c_str()), size_(str.size()) {}

    /// Constrained constructor for std::string-like lvalues without pulling <string>.
    template <typename S>
        requires(!std::same_as<std::remove_cvref_t<S>, zstring_view> &&
                 requires(const S &s) {
                     { s.c_str() } -> std::same_as<const char *>;
                     { s.size() } -> std::convertible_to<std::size_t>;
                 })
    constexpr zstring_view(const S &str) noexcept // NOLINT(readability-identifier-naming)
        : data_(str.c_str() != nullptr ? str.c_str() : ""),
          size_(str.c_str() != nullptr ? static_cast<std::size_t>(str.size()) : 0U) {}

    zstring_view(std::string_view) = delete( // NOLINT(readability-identifier-naming)
        "std::string_view is not guaranteed null-terminated; pass a string literal, FixedString, "
        "or zstring_view::from_c_str()");
    zstring_view(std::nullptr_t) = delete( // NOLINT(readability-identifier-naming)
        "zstring_view cannot be constructed from nullptr; use zstring_view{} or try_from_c_str()");
    template <std::size_t N>
    zstring_view(char (&)[N]) = delete( // NOLINT(readability-identifier-naming)
        "mutable char[N] arrays are not guaranteed null-terminated; use zstring_view::from_c_str()");

    /// Construct from a runtime null-terminated C string (nullptr maps safely to "").
    [[nodiscard]] static constexpr zstring_view from_c_str(const char *str) noexcept {
        if (str == nullptr) {
            return zstring_view{};
        }
        return zstring_view{str, cstr_len(str), RawTag{}};
    }

    /// Checked construction from a runtime C string (returns std::nullopt on nullptr).
    [[nodiscard]] static constexpr std::optional<zstring_view>
    try_from_c_str(const char *str) noexcept {
        if (str == nullptr) {
            return std::nullopt;
        }
        return zstring_view{str, cstr_len(str), RawTag{}};
    }

    [[nodiscard]] constexpr const char *c_str() const noexcept { return data_; }
    [[nodiscard]] constexpr const char *data() const noexcept { return data_; }
    [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return size_ == 0U; }

    [[nodiscard]] constexpr std::string_view view() const noexcept {
        return std::string_view{data_, size_};
    }
    [[nodiscard]] constexpr operator std::string_view() const noexcept { return view(); }

    /// Removing a prefix preserves trailing null-termination.
    [[nodiscard]] constexpr zstring_view remove_prefix(std::size_t count) const noexcept {
        const std::size_t clamped = count <= size_ ? count : size_;
        return zstring_view{data_ + clamped, size_ - clamped, RawTag{}};
    }

    /// Arbitrary slicing cannot preserve trailing NUL, so returns std::string_view.
    [[nodiscard]] constexpr std::string_view
    substr(std::size_t pos = 0U, std::size_t count = std::string_view::npos) const noexcept {
        if (pos >= size_) {
            return {};
        }
        const std::size_t rem = size_ - pos;
        const std::size_t len = count < rem ? count : rem;
        return std::string_view{data_ + pos, len};
    }

    [[nodiscard]] friend constexpr bool operator==(zstring_view lhs, zstring_view rhs) noexcept {
        return lhs.view() == rhs.view();
    }
    [[nodiscard]] friend constexpr bool operator==(zstring_view lhs,
                                                   std::string_view rhs) noexcept {
        return lhs.view() == rhs;
    }
    [[nodiscard]] friend constexpr std::strong_ordering operator<=>(zstring_view lhs,
                                                                    zstring_view rhs) noexcept {
        return lhs.view() <=> rhs.view();
    }

private:
    struct RawTag {};
    static constexpr std::size_t cstr_len(const char *str) noexcept {
        std::size_t len = 0U;
        while (str[len] != '\0') {
            ++len;
        }
        return len;
    }

    constexpr zstring_view(const char *str, std::size_t len, RawTag) noexcept
        : data_(str), size_(len) {}

    const char *data_;
    std::size_t size_;
};

/**
 * @brief 6-byte IEEE 802 MAC address with integer-<charconv> parse/format (zero <format> bloat).
 */
IDF_CPP_EXPORT class MacAddress {
public:
    static constexpr std::size_t kSize = 6U;
    static constexpr std::size_t kFormattedLength = 17U; // "AA:BB:CC:DD:EE:FF"

    constexpr MacAddress() noexcept = default;
    constexpr explicit MacAddress(std::array<uint8_t, kSize> octets) noexcept : bytes_(octets) {}

    constexpr MacAddress(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4,
                         uint8_t b5) noexcept
        : bytes_{b0, b1, b2, b3, b4, b5} {}

    [[nodiscard]] static constexpr Result<MacAddress>
    from_span(std::span<const uint8_t> raw) noexcept {
        if (raw.size() != kSize) {
            return std::unexpected(Error::invalid_mac());
        }
        return MacAddress{raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]};
    }

    /// Parse "AA:BB:CC:DD:EE:FF" or "AA-BB-CC-DD-EE-FF" (case-insensitive, consistent separator).
    [[nodiscard]] static constexpr Result<MacAddress> parse(std::string_view text) noexcept {
        if (text.size() != kFormattedLength) {
            return std::unexpected(Error::invalid_mac());
        }
        const char sep = text[2];
        if (sep != ':' && sep != '-') {
            return std::unexpected(Error::invalid_mac());
        }

        std::array<uint8_t, kSize> out{};
        for (std::size_t i = 0; i < kSize; ++i) {
            const std::size_t offset = i * 3U;
            if (i > 0U && text[offset - 1U] != sep) {
                return std::unexpected(Error::invalid_mac());
            }
            const char *first = text.data() + offset;
            const char *last = first + 2U;
            // Reject leading sign/whitespace accepted by looser parsers.
            if (first[0] == '+' || first[0] == '-' || first[0] == ' ') {
                return std::unexpected(Error::invalid_mac());
            }
            unsigned int val = 0U;
            const auto [ptr, ec] = std::from_chars(first, last, val, 16);
            if (ec != std::errc{} || ptr != last || val > 0xFFU) {
                return std::unexpected(Error::invalid_mac());
            }
            out[i] = static_cast<uint8_t>(val);
        }
        return MacAddress{out};
    }

    [[nodiscard]] constexpr FixedString<kFormattedLength + 1U>
    to_fixed_string(char sep = ':', bool uppercase = true) const noexcept {
        constexpr char kUpperHex[] = "0123456789ABCDEF";
        constexpr char kLowerHex[] = "0123456789abcdef";
        const char *digits = uppercase ? kUpperHex : kLowerHex;

        FixedString<kFormattedLength + 1U> result{};
        for (std::size_t i = 0; i < kSize; ++i) {
            const std::size_t pos = i * 3U;
            result.data[pos] = digits[(bytes_[i] >> 4U) & 0x0FU];
            result.data[pos + 1U] = digits[bytes_[i] & 0x0FU];
            if (i + 1U < kSize) {
                result.data[pos + 2U] = sep;
            }
        }
        result.data[kFormattedLength] = '\0';
        return result;
    }

    /// Format into caller buffer (writes 17 chars + NUL if space >= 18, returns 17).
    [[nodiscard]] constexpr Result<std::size_t>
    format_to(std::span<char> out, char sep = ':', bool uppercase = true) const noexcept {
        if (out.size() < kFormattedLength + 1U) {
            return std::unexpected(Error::invalid_size());
        }
        const auto formatted = to_fixed_string(sep, uppercase);
        for (std::size_t i = 0; i <= kFormattedLength; ++i) {
            out[i] = formatted.data[i];
        }
        return kFormattedLength;
    }

    [[nodiscard]] constexpr const std::array<uint8_t, kSize> &bytes() const noexcept {
        return bytes_;
    }
    [[nodiscard]] constexpr std::span<const uint8_t, kSize> span() const noexcept {
        return std::span<const uint8_t, kSize>{bytes_};
    }

    [[nodiscard]] constexpr bool is_zero() const noexcept {
        for (const uint8_t b : bytes_) {
            if (b != 0U) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] constexpr bool is_broadcast() const noexcept {
        for (const uint8_t b : bytes_) {
            if (b != 0xFFU) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] constexpr bool is_multicast() const noexcept {
        return (bytes_[0] & 0x01U) != 0U;
    }

    [[nodiscard]] constexpr bool is_locally_administered() const noexcept {
        return (bytes_[0] & 0x02U) != 0U;
    }

    [[nodiscard]] friend constexpr bool operator==(const MacAddress &,
                                                   const MacAddress &) noexcept = default;
    [[nodiscard]] friend constexpr std::strong_ordering
    operator<=>(const MacAddress &, const MacAddress &) noexcept = default;

private:
    std::array<uint8_t, kSize> bytes_{};
};

static_assert(std::is_trivially_copyable_v<MacAddress>,
              "MacAddress must remain trivially copyable");
static_assert(sizeof(MacAddress) == 6U, "MacAddress must be exactly 6 bytes");

} // namespace idf_cpp::core

namespace idf_cpp {

IDF_CPP_EXPORT using core::FixedString;
IDF_CPP_EXPORT using core::MacAddress;
IDF_CPP_EXPORT using core::zstring_view;

} // namespace idf
