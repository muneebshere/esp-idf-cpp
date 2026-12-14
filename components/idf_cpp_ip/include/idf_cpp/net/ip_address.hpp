#pragma once

/**
 * @file ip_address.hpp
 * @brief Zero-allocation constexpr IPv4/IPv6/dual-stack address vocabulary types and
 *        LwIP error adapter for idf_cpp::net (Seam #3 Micro-Slice).
 *
 * Isolates LwIP (`lwip/err.h`, `lwip/inet.h`, `lwip/ip_addr.h`) and `esp_netif_ip_addr.h`
 * strictly inside the compiled library so zero C macros (`htons`, `ntohl`, `s6_addr`, `INADDR_*`) leak into
 * consumer translation units. Parsing and formatting use integer `<charconv>` only
 * (zero `<format>`, `<iostream>`, or heap allocation).
 */

#include <array>
#include <bit>
#include <charconv>
#include <compare>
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
#include "idf_cpp/core/string_and_bytes.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::net {

// ---------------------------------------------------------------------------
// Stack Capabilities & Formatting Bounds
// ---------------------------------------------------------------------------

#if defined(CONFIG_LWIP_IPV4) && (CONFIG_LWIP_IPV4)
IDF_CPP_EXPORT inline constexpr bool kLwipIpv4Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kLwipIpv4Enabled = false;
#endif

#if defined(CONFIG_LWIP_IPV6) && (CONFIG_LWIP_IPV6)
IDF_CPP_EXPORT inline constexpr bool kLwipIpv6Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kLwipIpv6Enabled = false;
#endif

/// Matches IP4ADDR_STRLEN_MAX (15 chars + NUL).
IDF_CPP_EXPORT inline constexpr std::size_t kIpv4AddrStrLenMax = 16U;

/// Matches IP6ADDR_STRLEN_MAX (45 chars + NUL).
IDF_CPP_EXPORT inline constexpr std::size_t kIpv6AddrStrLenMax = 46U;

// ---------------------------------------------------------------------------
// LwIP Error Adapter (lwip/err.h)
// ---------------------------------------------------------------------------

/**
 * @brief Strongly-typed LwIP error codes matching `err_enum_t` in `lwip/err.h`.
 */
IDF_CPP_EXPORT enum class LwipErrorCode : int8_t {
    Ok = 0,
    Mem = -1,
    Buf = -2,
    Timeout = -3,
    Rte = -4,
    InProgress = -5,
    Val = -6,
    WouldBlock = -7,
    Use = -8,
    Already = -9,
    IsConn = -10,
    Conn = -11,
    If = -12,
    Abrt = -13,
    Rst = -14,
    Clsd = -15,
    Arg = -16,
};

/**
 * @brief Maps a raw LwIP `err_t` (`int8_t`) to an `idf_cpp::core::Error`.
 *
 * Unknown/out-of-range error codes map to `Error::fail()`.
 */
IDF_CPP_EXPORT [[nodiscard]] constexpr core::Error lwip_err_to_error(int8_t err) noexcept {
    switch (err) {
    case 0:
        return core::Error::ok();
    case -1:
    case -2:
        return core::Error::no_mem();
    case -3:
    case -7:
        return core::Error::timeout();
    case -5:
        return core::Error::not_finished();
    case -6:
    case -16:
        return core::Error::invalid_arg();
    case -8:
    case -9:
    case -10:
    case -11:
    case -15:
        return core::Error::invalid_state();
    case -4:
    case -12:
    case -13:
    case -14:
    default:
        return core::Error::fail();
    }
}

IDF_CPP_EXPORT [[nodiscard]] constexpr core::Error lwip_err_to_error(LwipErrorCode err) noexcept {
    return lwip_err_to_error(static_cast<int8_t>(err));
}

/// ADL hook satisfying `idf_cpp::core::DomainErrorConvertible<LwipErrorCode>`.
IDF_CPP_EXPORT [[nodiscard]] constexpr core::Error to_idf_error(LwipErrorCode err) noexcept {
    return lwip_err_to_error(err);
}

static_assert(core::DomainErrorConvertible<LwipErrorCode>,
              "LwipErrorCode must satisfy core::DomainErrorConvertible");

/**
 * @brief Converts a raw LwIP `err_t` (`int8_t`) to `idf_cpp::core::Status`.
 */
IDF_CPP_EXPORT [[nodiscard]] constexpr core::Status lwip_err_to_status(int8_t err) noexcept {
    if (err == 0) {
        return {};
    }
    return std::unexpected(lwip_err_to_error(err));
}

IDF_CPP_EXPORT [[nodiscard]] constexpr core::Status lwip_err_to_status(LwipErrorCode err) noexcept {
    return lwip_err_to_status(static_cast<int8_t>(err));
}

/// Returns a static diagnostic name regardless of `CONFIG_LWIP_DEBUG` (`"UNKNOWN"` if out of range).
IDF_CPP_EXPORT [[nodiscard]] constexpr std::string_view lwip_err_name(int8_t err) noexcept {
    switch (err) {
    case 0:
        return "ERR_OK";
    case -1:
        return "ERR_MEM";
    case -2:
        return "ERR_BUF";
    case -3:
        return "ERR_TIMEOUT";
    case -4:
        return "ERR_RTE";
    case -5:
        return "ERR_INPROGRESS";
    case -6:
        return "ERR_VAL";
    case -7:
        return "ERR_WOULDBLOCK";
    case -8:
        return "ERR_USE";
    case -9:
        return "ERR_ALREADY";
    case -10:
        return "ERR_ISCONN";
    case -11:
        return "ERR_CONN";
    case -12:
        return "ERR_IF";
    case -13:
        return "ERR_ABRT";
    case -14:
        return "ERR_RST";
    case -15:
        return "ERR_CLSD";
    case -16:
        return "ERR_ARG";
    default:
        return "UNKNOWN";
    }
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::string_view lwip_err_name(LwipErrorCode err) noexcept {
    return lwip_err_name(static_cast<int8_t>(err));
}

/// Wraps LwIP `err_to_errno()` out-of-line (`EIO` on out-of-range codes; `-1` on `ERR_IF`).
IDF_CPP_EXPORT [[nodiscard]] int lwip_err_to_errno(int8_t err) noexcept;

IDF_CPP_EXPORT [[nodiscard]] inline int lwip_err_to_errno(LwipErrorCode err) noexcept {
    return lwip_err_to_errno(static_cast<int8_t>(err));
}

// ---------------------------------------------------------------------------
// IP Address Family Tag (lwip_ip_addr_type / ESP_IPADDR_TYPE_*)
// ---------------------------------------------------------------------------

/**
 * @brief Address type discriminant matching `lwip_ip_addr_type` and `ESP_IPADDR_TYPE_*`.
 */
IDF_CPP_EXPORT enum class IpAddrType : uint8_t {
    V4 = 0U,
    V6 = 6U,
    Any = 46U,
};

// ---------------------------------------------------------------------------
// Ipv4Address
// ---------------------------------------------------------------------------

/**
 * @brief 4-byte trivially copyable IPv4 address stored in network byte order (`octets_[0..3]`).
 *
 * `to_network_u32()` matches the raw memory word of `ip4_addr_t::addr`, `esp_ip4_addr_t::addr`,
 * and POSIX `in_addr::s_addr` directly without requiring LwIP headers in consumer TUs.
 */
IDF_CPP_EXPORT class Ipv4Address {
public:
    static constexpr std::size_t kSize = 4U;

    constexpr Ipv4Address() noexcept = default;

    constexpr Ipv4Address(uint8_t a, uint8_t b, uint8_t c, uint8_t d) noexcept
        : octets_{a, b, c, d} {}

    constexpr explicit Ipv4Address(std::array<uint8_t, kSize> octets) noexcept : octets_(octets) {}

    [[nodiscard]] static constexpr Ipv4Address
    from_bytes(std::array<uint8_t, kSize> octets) noexcept {
        return Ipv4Address{octets};
    }

    /// Returns `Error::invalid_size()` if `raw.size() != 4`.
    [[nodiscard]] static constexpr core::Result<Ipv4Address>
    from_span(std::span<const uint8_t> raw) noexcept {
        if (raw.size() != kSize) {
            return std::unexpected(core::Error::invalid_size());
        }
        return Ipv4Address{raw[0], raw[1], raw[2], raw[3]};
    }

    /// Constructs from a host-order 32-bit integer (e.g. `0x7F000001U` -> `127.0.0.1`).
    [[nodiscard]] static constexpr Ipv4Address from_host_u32(uint32_t addr) noexcept {
        return Ipv4Address{
            static_cast<uint8_t>((addr >> 24U) & 0xFFU),
            static_cast<uint8_t>((addr >> 16U) & 0xFFU),
            static_cast<uint8_t>((addr >> 8U) & 0xFFU),
            static_cast<uint8_t>(addr & 0xFFU),
        };
    }

    /// Constructs from a network-byte-order 32-bit word (`ip4_addr_t::addr` / `esp_ip4_addr_t::addr`).
    [[nodiscard]] static constexpr Ipv4Address from_network_u32(uint32_t addr) noexcept {
        return Ipv4Address{std::bit_cast<std::array<uint8_t, kSize>>(addr)};
    }

    [[nodiscard]] static constexpr Ipv4Address any() noexcept { return Ipv4Address{0U, 0U, 0U, 0U}; }
    [[nodiscard]] static constexpr Ipv4Address loopback() noexcept {
        return Ipv4Address{127U, 0U, 0U, 1U};
    }
    [[nodiscard]] static constexpr Ipv4Address broadcast() noexcept {
        return Ipv4Address{255U, 255U, 255U, 255U};
    }

    /**
     * @brief Strictly parses dotted-decimal IPv4 (`"a.b.c.d"`).
     *
     * Rejects leading zeros (`"01.2.3.4"`), signs/whitespace, octets `> 255`,
     * trailing characters, or wrong octet counts with `Error::invalid_arg()`.
     */
    [[nodiscard]] static constexpr core::Result<Ipv4Address>
    parse(std::string_view text) noexcept {
        if (text.empty() || text.size() > 15U) {
            return std::unexpected(core::Error::invalid_arg());
        }

        std::array<uint8_t, kSize> out{};
        std::size_t pos = 0U;
        for (std::size_t octet_idx = 0U; octet_idx < kSize; ++octet_idx) {
            std::size_t dot = std::string_view::npos;
            for (std::size_t scan = pos; scan < text.size(); ++scan) {
                if (text[scan] == '.') {
                    dot = scan;
                    break;
                }
            }
            std::size_t seg_end = 0U;
            if (octet_idx < kSize - 1U) {
                if (dot == std::string_view::npos) {
                    return std::unexpected(core::Error::invalid_arg());
                }
                seg_end = dot;
            } else {
                if (dot != std::string_view::npos) {
                    return std::unexpected(core::Error::invalid_arg());
                }
                seg_end = text.size();
            }

            const std::size_t seg_len = seg_end - pos;
            if (seg_len == 0U || seg_len > 3U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if (seg_len > 1U && text[pos] == '0') {
                return std::unexpected(core::Error::invalid_arg());
            }
            unsigned int val = 0U;
            for (std::size_t k = pos; k < seg_end; ++k) {
                const char ch = text[k];
                if (ch < '0' || ch > '9') {
                    return std::unexpected(core::Error::invalid_arg());
                }
                val = (val * 10U) + static_cast<unsigned int>(ch - '0');
            }
            if (val > 255U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            out[octet_idx] = static_cast<uint8_t>(val);
            pos = seg_end + 1U;
        }
        return Ipv4Address{out};
    }

    [[nodiscard]] constexpr core::FixedString<kIpv4AddrStrLenMax>
    to_fixed_string() const noexcept {
        core::FixedString<kIpv4AddrStrLenMax> out{};
        char *cur = out.data;
        char *const end = out.data + out.capacity();
        for (std::size_t i = 0U; i < kSize; ++i) {
            if (i > 0U) {
                *cur++ = '.';
            }
            const auto res = std::to_chars(cur, end, octets_[i], 10);
            cur = res.ptr;
        }
        *cur = '\0';
        return out;
    }

    /**
     * @brief Formats into caller buffer (`buf` must hold formatted length + NUL).
     *
     * Returns `Error::invalid_arg()` if `buf.data() == nullptr` on non-empty span,
     * or `Error::invalid_size()` if `buf` cannot fit the string plus NUL terminator.
     */
    [[nodiscard]] constexpr core::Result<std::string_view>
    to_string(std::span<char> buf) const noexcept {
        if (!buf.empty() && buf.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const auto formatted = to_fixed_string();
        const std::size_t len = formatted.size();
        if (buf.size() < len + 1U) {
            return std::unexpected(core::Error::invalid_size());
        }
        for (std::size_t i = 0U; i <= len; ++i) {
            buf[i] = formatted.data[i];
        }
        return std::string_view{buf.data(), len};
    }

    [[nodiscard]] constexpr const std::array<uint8_t, kSize> &octets() const noexcept {
        return octets_;
    }

    [[nodiscard]] constexpr std::span<const uint8_t, kSize> span() const noexcept {
        return std::span<const uint8_t, kSize>{octets_};
    }

    /// Host-order 32-bit integer (`a.b.c.d` -> `(a<<24)|(b<<16)|(c<<8)|d`).
    [[nodiscard]] constexpr uint32_t to_host_u32() const noexcept {
        return (static_cast<uint32_t>(octets_[0]) << 24U) |
               (static_cast<uint32_t>(octets_[1]) << 16U) |
               (static_cast<uint32_t>(octets_[2]) << 8U) | static_cast<uint32_t>(octets_[3]);
    }

    /// Network-byte-order 32-bit word matching `ip4_addr_t::addr` / `esp_ip4_addr_t::addr`.
    [[nodiscard]] constexpr uint32_t to_network_u32() const noexcept {
        return std::bit_cast<uint32_t>(octets_);
    }

    [[nodiscard]] constexpr bool is_unspecified() const noexcept { return to_host_u32() == 0U; }
    [[nodiscard]] constexpr bool is_loopback() const noexcept { return octets_[0] == 127U; }
    [[nodiscard]] constexpr bool is_multicast() const noexcept {
        return (octets_[0] & 0xF0U) == 0xE0U;
    }
    [[nodiscard]] constexpr bool is_broadcast() const noexcept {
        return to_host_u32() == 0xFFFFFFFFU;
    }
    [[nodiscard]] constexpr bool is_link_local() const noexcept {
        return octets_[0] == 169U && octets_[1] == 254U;
    }
    /// Checks RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
    [[nodiscard]] constexpr bool is_private() const noexcept {
        if (octets_[0] == 10U) {
            return true;
        }
        if (octets_[0] == 172U && octets_[1] >= 16U && octets_[1] <= 31U) {
            return true;
        }
        return octets_[0] == 192U && octets_[1] == 168U;
    }

    [[nodiscard]] constexpr bool is_in_subnet(Ipv4Address network,
                                              Ipv4Address netmask) const noexcept {
        const uint32_t mask = netmask.to_host_u32();
        return (to_host_u32() & mask) == (network.to_host_u32() & mask);
    }

    /// Matches `ip4_addr_netmask_valid()`: contiguous leading 1-bits followed by 0-bits.
    [[nodiscard]] constexpr bool is_valid_netmask() const noexcept {
        const uint32_t inv = ~to_host_u32();
        return (inv & (inv + 1U)) == 0U;
    }

    [[nodiscard]] friend constexpr bool operator==(Ipv4Address, Ipv4Address) noexcept = default;
    [[nodiscard]] friend constexpr std::strong_ordering operator<=>(Ipv4Address,
                                                                    Ipv4Address) noexcept = default;

private:
    std::array<uint8_t, kSize> octets_{};
};

static_assert(std::is_trivially_copyable_v<Ipv4Address>,
              "Ipv4Address must remain trivially copyable");
static_assert(std::is_standard_layout_v<Ipv4Address>,
              "Ipv4Address must remain standard-layout");

// ---------------------------------------------------------------------------
// Ipv6Address
// ---------------------------------------------------------------------------

/**
 * @brief 16-byte + numeric `uint8_t` zone IPv6 address (RFC 4291 / RFC 5952 / RFC 4007).
 *
 * `to_network_u32_words()` and `zone()` match `ip6_addr_t` (`addr[4]`, `zone`) and
 * `esp_ip6_addr_t` (`addr[4]`, `zone`) directly. Comparisons (`==`, `<=>`) include `zone()`;
 * use `equals_zoneless()` to ignore scope IDs.
 */
IDF_CPP_EXPORT class Ipv6Address {
public:
    static constexpr std::size_t kSize = 16U;
    static constexpr std::size_t kHextetCount = 8U;
    static constexpr std::size_t kWordCount = 4U;

    constexpr Ipv6Address() noexcept = default;

    constexpr explicit Ipv6Address(std::array<uint8_t, kSize> octets,
                                   uint8_t zone = 0U) noexcept
        : octets_(octets), zone_(zone) {}

    [[nodiscard]] static constexpr Ipv6Address
    from_bytes(std::array<uint8_t, kSize> octets, uint8_t zone = 0U) noexcept {
        return Ipv6Address{octets, zone};
    }

    /// Returns `Error::invalid_size()` if `raw.size() != 16`.
    [[nodiscard]] static constexpr core::Result<Ipv6Address>
    from_span(std::span<const uint8_t> raw, uint8_t zone = 0U) noexcept {
        if (raw.size() != kSize) {
            return std::unexpected(core::Error::invalid_size());
        }
        std::array<uint8_t, kSize> out{};
        for (std::size_t i = 0U; i < kSize; ++i) {
            out[i] = raw[i];
        }
        return Ipv6Address{out, zone};
    }

    /// Constructs from 8 host-order 16-bit hextets (`h0..h7`).
    [[nodiscard]] static constexpr Ipv6Address
    from_hextets(std::array<uint16_t, kHextetCount> hextets, uint8_t zone = 0U) noexcept {
        std::array<uint8_t, kSize> out{};
        for (std::size_t i = 0U; i < kHextetCount; ++i) {
            out[i * 2U] = static_cast<uint8_t>((hextets[i] >> 8U) & 0xFFU);
            out[(i * 2U) + 1U] = static_cast<uint8_t>(hextets[i] & 0xFFU);
        }
        return Ipv6Address{out, zone};
    }

    /// Constructs from 4 network-byte-order 32-bit words (`ip6_addr_t::addr` / `esp_ip6_addr_t::addr`).
    [[nodiscard]] static constexpr Ipv6Address
    from_network_u32_words(std::array<uint32_t, kWordCount> words, uint8_t zone = 0U) noexcept {
        std::array<uint8_t, kSize> out{};
        for (std::size_t i = 0U; i < kWordCount; ++i) {
            const auto bytes = std::bit_cast<std::array<uint8_t, 4U>>(words[i]);
            out[(i * 4U) + 0U] = bytes[0];
            out[(i * 4U) + 1U] = bytes[1];
            out[(i * 4U) + 2U] = bytes[2];
            out[(i * 4U) + 3U] = bytes[3];
        }
        return Ipv6Address{out, zone};
    }

    /// Constructs from 4 host-order 32-bit words (matching `IPADDR6_INIT_HOST`).
    [[nodiscard]] static constexpr Ipv6Address
    from_host_u32_words(std::array<uint32_t, kWordCount> words, uint8_t zone = 0U) noexcept {
        std::array<uint8_t, kSize> out{};
        for (std::size_t i = 0U; i < kWordCount; ++i) {
            out[(i * 4U) + 0U] = static_cast<uint8_t>((words[i] >> 24U) & 0xFFU);
            out[(i * 4U) + 1U] = static_cast<uint8_t>((words[i] >> 16U) & 0xFFU);
            out[(i * 4U) + 2U] = static_cast<uint8_t>((words[i] >> 8U) & 0xFFU);
            out[(i * 4U) + 3U] = static_cast<uint8_t>(words[i] & 0xFFU);
        }
        return Ipv6Address{out, zone};
    }

    /// Constructs an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
    [[nodiscard]] static constexpr Ipv6Address from_ipv4_mapped(Ipv4Address v4) noexcept {
        const auto &b = v4.octets();
        return Ipv6Address{
            std::array<uint8_t, kSize>{
                0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0xFFU, 0xFFU, b[0], b[1], b[2], b[3],
            },
            0U,
        };
    }

    [[nodiscard]] static constexpr Ipv6Address any() noexcept { return Ipv6Address{}; }
    [[nodiscard]] static constexpr Ipv6Address loopback() noexcept {
        return Ipv6Address{
            std::array<uint8_t, kSize>{
                0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U,
            },
            0U,
        };
    }

    /**
     * @brief Parses RFC 4291 / RFC 5952 IPv6 literals with optional numeric `%<zone>` (`0..255`).
     *
     * Supports `::` zero compression and trailing embedded IPv4 (`::ffff:192.0.2.1`).
     * Rejects multiple `::` (including `:::`), `> 8` hextets, zero-compression of `0` hextets,
     * invalid hex, non-numeric or out-of-range zones, and empty `%` with `Error::invalid_arg()`.
     */
    [[nodiscard]] static constexpr core::Result<Ipv6Address>
    parse(std::string_view text) noexcept {
        if (text.empty()) {
            return std::unexpected(core::Error::invalid_arg());
        }

        uint8_t parsed_zone = 0U;
        std::string_view addr_part = text;
        if (const std::size_t pct = text.find('%'); pct != std::string_view::npos) {
            addr_part = text.substr(0U, pct);
            const std::string_view zone_str = text.substr(pct + 1U);
            if (zone_str.empty() || zone_str.size() > 3U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if (zone_str.size() > 1U && zone_str[0] == '0') {
                return std::unexpected(core::Error::invalid_arg());
            }
            unsigned int zval = 0U;
            for (const char ch : zone_str) {
                if (ch < '0' || ch > '9') {
                    return std::unexpected(core::Error::invalid_arg());
                }
                zval = (zval * 10U) + static_cast<unsigned int>(ch - '0');
            }
            if (zval > 255U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            parsed_zone = static_cast<uint8_t>(zval);
        }

        if (addr_part.empty()) {
            return std::unexpected(core::Error::invalid_arg());
        }

        const std::size_t dc_pos = addr_part.find("::");
        const bool has_dc = (dc_pos != std::string_view::npos);
        std::string_view left = addr_part;
        std::string_view right{};
        if (has_dc) {
            if (addr_part.find("::", dc_pos + 1U) != std::string_view::npos) {
                return std::unexpected(core::Error::invalid_arg());
            }
            left = addr_part.substr(0U, dc_pos);
            right = addr_part.substr(dc_pos + 2U);
            if ((!left.empty() && (left.front() == ':' || left.back() == ':')) ||
                (!right.empty() && (right.front() == ':' || right.back() == ':'))) {
                return std::unexpected(core::Error::invalid_arg());
            }
        } else {
            if (addr_part.front() == ':' || addr_part.back() == ':') {
                return std::unexpected(core::Error::invalid_arg());
            }
        }

        auto parse_side = [](std::string_view side, bool allow_trailing_v4,
                             std::array<uint16_t, kHextetCount> &dst,
                             std::size_t &count) constexpr noexcept -> bool {
            count = 0U;
            if (side.empty()) {
                return true;
            }
            std::size_t pos = 0U;
            while (pos < side.size()) {
                const std::size_t colon = side.find(':', pos);
                const bool is_last = (colon == std::string_view::npos);
                const std::size_t seg_end = is_last ? side.size() : colon;
                const std::string_view seg = side.substr(pos, seg_end - pos);
                if (seg.empty()) {
                    return false;
                }

                if (is_last && allow_trailing_v4 && seg.find('.') != std::string_view::npos) {
                    if (count + 2U > kHextetCount) {
                        return false;
                    }
                    const auto v4 = Ipv4Address::parse(seg);
                    if (!v4.has_value()) {
                        return false;
                    }
                    const auto &b = v4->octets();
                    dst[count++] = static_cast<uint16_t>((static_cast<uint16_t>(b[0]) << 8U) |
                                                         static_cast<uint16_t>(b[1]));
                    dst[count++] = static_cast<uint16_t>((static_cast<uint16_t>(b[2]) << 8U) |
                                                         static_cast<uint16_t>(b[3]));
                    return true;
                }

                if (seg.size() > 4U || count >= kHextetCount) {
                    return false;
                }
                unsigned int hval = 0U;
                for (const char ch : seg) {
                    unsigned int nib = 0U;
                    if (ch >= '0' && ch <= '9') {
                        nib = static_cast<unsigned int>(ch - '0');
                    } else if (ch >= 'a' && ch <= 'f') {
                        nib = 10U + static_cast<unsigned int>(ch - 'a');
                    } else if (ch >= 'A' && ch <= 'F') {
                        nib = 10U + static_cast<unsigned int>(ch - 'A');
                    } else {
                        return false;
                    }
                    hval = (hval << 4U) | nib;
                }
                if (hval > 0xFFFFU) {
                    return false;
                }
                dst[count++] = static_cast<uint16_t>(hval);
                if (is_last) {
                    break;
                }
                pos = seg_end + 1U;
            }
            return true;
        };

        std::array<uint16_t, kHextetCount> left_vals{};
        std::array<uint16_t, kHextetCount> right_vals{};
        std::size_t left_count = 0U;
        std::size_t right_count = 0U;

        const bool v4_in_left = !has_dc;
        const bool v4_in_right = has_dc && !right.empty();
        if (!parse_side(left, v4_in_left, left_vals, left_count) ||
            !parse_side(right, v4_in_right, right_vals, right_count)) {
            return std::unexpected(core::Error::invalid_arg());
        }

        if (!has_dc) {
            if (left_count != kHextetCount) {
                return std::unexpected(core::Error::invalid_arg());
            }
            return from_hextets(left_vals, parsed_zone);
        }

        if (left_count + right_count >= kHextetCount) {
            return std::unexpected(core::Error::invalid_arg());
        }

        std::array<uint16_t, kHextetCount> hextets{};
        for (std::size_t i = 0U; i < left_count; ++i) {
            hextets[i] = left_vals[i];
        }
        const std::size_t right_start = kHextetCount - right_count;
        for (std::size_t i = 0U; i < right_count; ++i) {
            hextets[right_start + i] = right_vals[i];
        }
        return from_hextets(hextets, parsed_zone);
    }

    /**
     * @brief Formats using RFC 5952 canonical lowercase shortest-output `::` compression.
     *
     * Compresses the leftmost longest run of `>= 2` zero hextets; formats IPv4-mapped
     * addresses (`::ffff:0:0/96`) as `::ffff:a.b.c.d`; appends `%<zone>` when `zone() != 0`.
     */
    [[nodiscard]] constexpr core::FixedString<kIpv6AddrStrLenMax>
    to_fixed_string() const noexcept {
        core::FixedString<kIpv6AddrStrLenMax> out{};
        char *cur = out.data;
        char *const end = out.data + out.capacity();

        if (is_ipv4_mapped()) {
            constexpr std::string_view kMappedPrefix = "::ffff:";
            for (const char ch : kMappedPrefix) {
                *cur++ = ch;
            }
            const auto v4 =
                Ipv4Address{octets_[12], octets_[13], octets_[14], octets_[15]}.to_fixed_string();
            const std::size_t v4_len = v4.size();
            for (std::size_t i = 0U; i < v4_len; ++i) {
                *cur++ = v4.data[i];
            }
        } else {
            const auto hextets = to_hextets();
            std::size_t best_start = kHextetCount;
            std::size_t best_len = 0U;
            std::size_t cur_start = 0U;
            std::size_t cur_len = 0U;
            for (std::size_t i = 0U; i < kHextetCount; ++i) {
                if (hextets[i] == 0U) {
                    if (cur_len == 0U) {
                        cur_start = i;
                    }
                    ++cur_len;
                    if (cur_len > best_len) {
                        best_len = cur_len;
                        best_start = cur_start;
                    }
                } else {
                    cur_len = 0U;
                }
            }
            if (best_len < 2U) {
                best_start = kHextetCount;
                best_len = 0U;
            }

            for (std::size_t i = 0U; i < kHextetCount;) {
                if (i == best_start) {
                    *cur++ = ':';
                    *cur++ = ':';
                    i += best_len;
                    continue;
                }
                if (i > 0U && i != (best_start + best_len)) {
                    *cur++ = ':';
                }
                const auto res = std::to_chars(cur, end, hextets[i], 16);
                cur = res.ptr;
                ++i;
            }
        }

        if (zone_ != 0U) {
            *cur++ = '%';
            const auto zres = std::to_chars(cur, end, zone_, 10);
            cur = zres.ptr;
        }
        *cur = '\0';
        return out;
    }

    /**
     * @brief Formats into caller buffer (`buf` must hold formatted length + NUL).
     *
     * Returns `Error::invalid_arg()` if `buf.data() == nullptr` on non-empty span,
     * or `Error::invalid_size()` if `buf` cannot fit the string plus NUL terminator.
     */
    [[nodiscard]] constexpr core::Result<std::string_view>
    to_string(std::span<char> buf) const noexcept {
        if (!buf.empty() && buf.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const auto formatted = to_fixed_string();
        const std::size_t len = formatted.size();
        if (buf.size() < len + 1U) {
            return std::unexpected(core::Error::invalid_size());
        }
        for (std::size_t i = 0U; i <= len; ++i) {
            buf[i] = formatted.data[i];
        }
        return std::string_view{buf.data(), len};
    }

    [[nodiscard]] constexpr const std::array<uint8_t, kSize> &octets() const noexcept {
        return octets_;
    }

    [[nodiscard]] constexpr std::span<const uint8_t, kSize> span() const noexcept {
        return std::span<const uint8_t, kSize>{octets_};
    }

    /// Returns 8 host-order 16-bit hextets (`h0..h7`).
    [[nodiscard]] constexpr std::array<uint16_t, kHextetCount> to_hextets() const noexcept {
        std::array<uint16_t, kHextetCount> out{};
        for (std::size_t i = 0U; i < kHextetCount; ++i) {
            out[i] = static_cast<uint16_t>((static_cast<uint16_t>(octets_[i * 2U]) << 8U) |
                                           static_cast<uint16_t>(octets_[(i * 2U) + 1U]));
        }
        return out;
    }

    /// Returns 4 network-byte-order 32-bit words matching `ip6_addr_t::addr` / `esp_ip6_addr_t::addr`.
    [[nodiscard]] constexpr std::array<uint32_t, kWordCount>
    to_network_u32_words() const noexcept {
        std::array<uint32_t, kWordCount> words{};
        for (std::size_t i = 0U; i < kWordCount; ++i) {
            const std::array<uint8_t, 4U> bytes{
                octets_[(i * 4U) + 0U],
                octets_[(i * 4U) + 1U],
                octets_[(i * 4U) + 2U],
                octets_[(i * 4U) + 3U],
            };
            words[i] = std::bit_cast<uint32_t>(bytes);
        }
        return words;
    }

    [[nodiscard]] constexpr uint8_t zone() const noexcept { return zone_; }
    [[nodiscard]] constexpr bool has_zone() const noexcept { return zone_ != 0U; }

    [[nodiscard]] constexpr Ipv6Address with_zone(uint8_t zone) const noexcept {
        return Ipv6Address{octets_, zone};
    }

    [[nodiscard]] constexpr Ipv6Address without_zone() const noexcept {
        return Ipv6Address{octets_, 0U};
    }

    [[nodiscard]] constexpr bool is_unspecified() const noexcept {
        for (const uint8_t b : octets_) {
            if (b != 0U) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] constexpr bool is_loopback() const noexcept {
        for (std::size_t i = 0U; i < kSize - 1U; ++i) {
            if (octets_[i] != 0U) {
                return false;
            }
        }
        return octets_[kSize - 1U] == 1U;
    }

    [[nodiscard]] constexpr bool is_link_local() const noexcept {
        return octets_[0] == 0xFEU && (octets_[1] & 0xC0U) == 0x80U;
    }

    [[nodiscard]] constexpr bool is_site_local() const noexcept {
        return octets_[0] == 0xFEU && (octets_[1] & 0xC0U) == 0xC0U;
    }

    [[nodiscard]] constexpr bool is_unique_local() const noexcept {
        return (octets_[0] & 0xFEU) == 0xFCU;
    }

    [[nodiscard]] constexpr bool is_global_unicast() const noexcept {
        return (octets_[0] & 0xE0U) == 0x20U;
    }

    [[nodiscard]] constexpr bool is_multicast() const noexcept { return octets_[0] == 0xFFU; }

    [[nodiscard]] constexpr bool is_ipv4_mapped() const noexcept {
        for (std::size_t i = 0U; i < 10U; ++i) {
            if (octets_[i] != 0U) {
                return false;
            }
        }
        return octets_[10] == 0xFFU && octets_[11] == 0xFFU;
    }

    [[nodiscard]] constexpr std::optional<Ipv4Address> to_ipv4_mapped() const noexcept {
        if (!is_ipv4_mapped()) {
            return std::nullopt;
        }
        return Ipv4Address{octets_[12], octets_[13], octets_[14], octets_[15]};
    }

    /// True if RFC 4007 / LwIP default policy requires a zone ID (link-local unicast or if/link-local multicast).
    [[nodiscard]] constexpr bool is_scoped() const noexcept {
        if (is_link_local()) {
            return true;
        }
        if (is_multicast()) {
            const uint8_t scope_bits = static_cast<uint8_t>(octets_[1] & 0x8FU);
            return scope_bits == 0x01U || scope_bits == 0x02U;
        }
        return false;
    }

    [[nodiscard]] constexpr bool equals_zoneless(const Ipv6Address &other) const noexcept {
        return octets_ == other.octets_;
    }

    [[nodiscard]] friend constexpr bool operator==(const Ipv6Address &,
                                                   const Ipv6Address &) noexcept = default;
    [[nodiscard]] friend constexpr std::strong_ordering
    operator<=>(const Ipv6Address &, const Ipv6Address &) noexcept = default;

private:
    std::array<uint8_t, kSize> octets_{};
    uint8_t zone_{0U};
};

static_assert(std::is_trivially_copyable_v<Ipv6Address>,
              "Ipv6Address must remain trivially copyable");
static_assert(std::is_standard_layout_v<Ipv6Address>,
              "Ipv6Address must remain standard-layout");

// ---------------------------------------------------------------------------
// IpAddress (Compact Tagged Union)
// ---------------------------------------------------------------------------

/**
 * @brief Trivially copyable dual-stack IPv4/IPv6 tagged value (`0.0.0.0` by default).
 *
 * Ordered with all IPv4 addresses before all IPv6 addresses (`IpAddrType::V4 < IpAddrType::V6`).
 */
IDF_CPP_EXPORT class IpAddress {
public:
    constexpr IpAddress() noexcept = default;
    constexpr IpAddress(Ipv4Address v4) noexcept : storage_(v4), type_(IpAddrType::V4) {}
    constexpr IpAddress(Ipv6Address v6) noexcept : storage_(v6), type_(IpAddrType::V6) {}

    [[nodiscard]] static constexpr IpAddress any_v4() noexcept {
        return IpAddress{Ipv4Address::any()};
    }
    [[nodiscard]] static constexpr IpAddress any_v6() noexcept {
        return IpAddress{Ipv6Address::any()};
    }
    [[nodiscard]] static constexpr IpAddress loopback_v4() noexcept {
        return IpAddress{Ipv4Address::loopback()};
    }
    [[nodiscard]] static constexpr IpAddress loopback_v6() noexcept {
        return IpAddress{Ipv6Address::loopback()};
    }

    /// Parses either dotted-decimal IPv4 or RFC 4291/5952 IPv6 (`Error::invalid_arg()` otherwise).
    [[nodiscard]] static constexpr core::Result<IpAddress> parse(std::string_view text) noexcept {
        if (text.find(':') != std::string_view::npos) {
            auto v6 = Ipv6Address::parse(text);
            if (!v6.has_value()) {
                return std::unexpected(v6.error());
            }
            return IpAddress{*v6};
        }
        auto v4 = Ipv4Address::parse(text);
        if (!v4.has_value()) {
            return std::unexpected(v4.error());
        }
        return IpAddress{*v4};
    }

    [[nodiscard]] constexpr IpAddrType type() const noexcept { return type_; }
    [[nodiscard]] constexpr bool is_v4() const noexcept { return type_ == IpAddrType::V4; }
    [[nodiscard]] constexpr bool is_v6() const noexcept { return type_ == IpAddrType::V6; }

    [[nodiscard]] constexpr std::optional<Ipv4Address> as_v4() const noexcept {
        if (!is_v4()) {
            return std::nullopt;
        }
        return storage_.v4;
    }

    [[nodiscard]] constexpr std::optional<Ipv6Address> as_v6() const noexcept {
        if (!is_v6()) {
            return std::nullopt;
        }
        return storage_.v6;
    }

    [[nodiscard]] constexpr bool is_unspecified() const noexcept {
        return is_v4() ? storage_.v4.is_unspecified() : storage_.v6.is_unspecified();
    }
    [[nodiscard]] constexpr bool is_loopback() const noexcept {
        return is_v4() ? storage_.v4.is_loopback() : storage_.v6.is_loopback();
    }
    [[nodiscard]] constexpr bool is_multicast() const noexcept {
        return is_v4() ? storage_.v4.is_multicast() : storage_.v6.is_multicast();
    }
    [[nodiscard]] constexpr bool is_link_local() const noexcept {
        return is_v4() ? storage_.v4.is_link_local() : storage_.v6.is_link_local();
    }

    [[nodiscard]] constexpr core::FixedString<kIpv6AddrStrLenMax>
    to_fixed_string() const noexcept {
        if (is_v4()) {
            const auto v4 = storage_.v4.to_fixed_string();
            core::FixedString<kIpv6AddrStrLenMax> out{};
            const std::size_t len = v4.size();
            for (std::size_t i = 0U; i < len; ++i) {
                out.data[i] = v4.data[i];
            }
            out.data[len] = '\0';
            return out;
        }
        return storage_.v6.to_fixed_string();
    }

    [[nodiscard]] constexpr core::Result<std::string_view>
    to_string(std::span<char> buf) const noexcept {
        return is_v4() ? storage_.v4.to_string(buf) : storage_.v6.to_string(buf);
    }

private:
    union Storage {
        Ipv4Address v4{};
        Ipv6Address v6;

        constexpr Storage() noexcept = default;
        constexpr explicit Storage(Ipv4Address addr) noexcept : v4(addr) {}
        constexpr explicit Storage(Ipv6Address addr) noexcept : v6(addr) {}
    };

    Storage storage_{};
    IpAddrType type_{IpAddrType::V4};
};

IDF_CPP_EXPORT [[nodiscard]] constexpr bool operator==(const IpAddress &lhs,
                                                  const IpAddress &rhs) noexcept {
    if (lhs.type() != rhs.type()) {
        return false;
    }
    if (lhs.is_v4()) {
        return *lhs.as_v4() == *rhs.as_v4();
    }
    return *lhs.as_v6() == *rhs.as_v6();
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::strong_ordering
operator<=>(const IpAddress &lhs, const IpAddress &rhs) noexcept {
    if (lhs.type() != rhs.type()) {
        return static_cast<uint8_t>(lhs.type()) <=> static_cast<uint8_t>(rhs.type());
    }
    if (lhs.is_v4()) {
        return *lhs.as_v4() <=> *rhs.as_v4();
    }
    return *lhs.as_v6() <=> *rhs.as_v6();
}

static_assert(std::is_trivially_copyable_v<IpAddress>,
              "IpAddress must remain trivially copyable");
static_assert(std::is_standard_layout_v<IpAddress>, "IpAddress must remain standard-layout");

} // namespace idf_cpp::net
