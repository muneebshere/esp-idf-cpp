#pragma once

/**
 * @file types.hpp
 * @brief Constexpr BLE address and UUID value types (eliminates BLE_ADDR_ANY / BLE_UUID*_DECLARE UB).
 */

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::bt::nimble {

/// BLE address identity types matching nimble/ble.h `BLE_ADDR_*`.
IDF_CPP_EXPORT enum class AddressType : uint8_t {
    Public = 0x00,
    Random = 0x01,
    PublicId = 0x02,
    RandomId = 0x03,
    Anonymous = 0xFF,
};

/// Local own-address selection matching nimble/ble.h `BLE_OWN_ADDR_*`.
IDF_CPP_EXPORT enum class OwnAddressType : uint8_t {
    Public = 0x00,
    Random = 0x01,
    RpaPublicDefault = 0x02,
    RpaRandomDefault = 0x03,
};

/// Top-2-MSB classification of a BLE Random address (`le_bytes[5] & 0xC0`).
IDF_CPP_EXPORT enum class RandomAddressSubtype : uint8_t {
    NonResolvablePrivate = 0x00, // bits 47:46 == 00
    ResolvablePrivate = 0x40,    // bits 47:46 == 01
    Reserved = 0x80,             // bits 47:46 == 10 (invalid per Core Spec)
    Static = 0xC0,               // bits 47:46 == 11
};

/**
 * @brief 7-byte trivially copyable BLE device address replacing C `ble_addr_t`.
 *
 * Internal `le_bytes` matches `ble_addr_t.val[6]` (little-endian LSB-first wire order);
 * `from_mac()` / `to_mac()` convert explicitly to big-endian `idf_cpp::core::MacAddress`.
 */
IDF_CPP_EXPORT class BleAddress {
public:
    static constexpr std::size_t kAddressBytes = 6U;

    constexpr BleAddress() noexcept = default;
    constexpr BleAddress(AddressType type, std::array<uint8_t, kAddressBytes> le_octets) noexcept
        : type_(type), le_bytes_(le_octets) {}

    /// Constexpr replacement for C99 compound-literal macro `BLE_ADDR_ANY`.
    [[nodiscard]] static constexpr BleAddress any() noexcept {
        return BleAddress{AddressType::Public, {0U, 0U, 0U, 0U, 0U, 0U}};
    }

    [[nodiscard]] static constexpr BleAddress
    from_le_bytes(AddressType type, std::array<uint8_t, kAddressBytes> le_octets) noexcept {
        return BleAddress{type, le_octets};
    }

    [[nodiscard]] static constexpr BleAddress
    from_mac(AddressType type, core::MacAddress msb_mac) noexcept {
        const auto &b = msb_mac.bytes();
        return BleAddress{type, {b[5], b[4], b[3], b[2], b[1], b[0]}};
    }

    [[nodiscard]] static constexpr core::Result<BleAddress>
    parse(AddressType type, std::string_view text) noexcept {
        auto mac = core::MacAddress::parse(text);
        if (!mac.has_value()) {
            return std::unexpected(mac.error());
        }
        return from_mac(type, *mac);
    }

    [[nodiscard]] constexpr AddressType type() const noexcept { return type_; }
    [[nodiscard]] constexpr const std::array<uint8_t, kAddressBytes> &le_bytes() const noexcept {
        return le_bytes_;
    }

    /// Converts internal LSB-first bytes to canonical MSB-first MacAddress for display/logging.
    [[nodiscard]] constexpr core::MacAddress to_mac() const noexcept {
        return core::MacAddress{
            le_bytes_[5], le_bytes_[4], le_bytes_[3],
            le_bytes_[2], le_bytes_[1], le_bytes_[0],
        };
    }

    [[nodiscard]] constexpr core::FixedString<core::MacAddress::kFormattedLength + 1U>
    to_fixed_string(char sep = ':', bool uppercase = true) const noexcept {
        return to_mac().to_fixed_string(sep, uppercase);
    }

    [[nodiscard]] constexpr bool is_zero_address() const noexcept {
        for (const uint8_t b : le_bytes_) {
            if (b != 0U) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] constexpr bool is_any() const noexcept {
        return type_ == AddressType::Public && is_zero_address();
    }

    [[nodiscard]] constexpr std::optional<RandomAddressSubtype>
    random_subtype() const noexcept {
        if (type_ != AddressType::Random && type_ != AddressType::RandomId) {
            return std::nullopt;
        }
        return static_cast<RandomAddressSubtype>(le_bytes_[5] & 0xC0U);
    }

    [[nodiscard]] constexpr bool is_rpa() const noexcept {
        return random_subtype() == RandomAddressSubtype::ResolvablePrivate;
    }
    [[nodiscard]] constexpr bool is_nrpa() const noexcept {
        return random_subtype() == RandomAddressSubtype::NonResolvablePrivate;
    }
    [[nodiscard]] constexpr bool is_static_random() const noexcept {
        return random_subtype() == RandomAddressSubtype::Static;
    }

    [[nodiscard]] friend constexpr bool operator==(const BleAddress &,
                                                   const BleAddress &) noexcept = default;
    [[nodiscard]] friend constexpr std::strong_ordering
    operator<=>(const BleAddress &, const BleAddress &) noexcept = default;

private:
    AddressType type_{AddressType::Public};
    std::array<uint8_t, kAddressBytes> le_bytes_{};
};

static_assert(std::is_trivially_copyable_v<BleAddress>);
static_assert(sizeof(BleAddress) == 7U);

/// UUID representation width matching `BLE_UUID_TYPE_{16,32,128}` in host/ble_uuid.h.
IDF_CPP_EXPORT enum class UuidKind : uint8_t {
    Uuid16 = 16,
    Uuid32 = 32,
    Uuid128 = 128,
};

/**
 * @brief Constexpr, trivially copyable Bluetooth UUID replacing `ble_uuid_any_t` & `BLE_UUID*_DECLARE`.
 *
 * `operator==` and `operator<=>` perform semantic normalization of 16-bit and 32-bit UUIDs
 * against the Bluetooth SIG Base UUID (`00000000-0000-1000-8000-00805F9B34FB`).
 * Use `identical_encoding()` for exact wire-format (`kind()` + raw bits) equality matching
 * NimBLE's `ble_uuid_cmp()`.
 */
IDF_CPP_EXPORT class BleUuid {
public:
    static constexpr std::size_t kStrBufferLen = 37U; // BLE_UUID_STR_LEN

    constexpr BleUuid() noexcept = default;

    [[nodiscard]] static constexpr BleUuid from_u16(uint16_t val) noexcept {
        BleUuid out;
        out.kind_ = UuidKind::Uuid16;
        out.le_bytes_[0] = static_cast<uint8_t>(val & 0xFFU);
        out.le_bytes_[1] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
        return out;
    }

    [[nodiscard]] static constexpr BleUuid from_u32(uint32_t val) noexcept {
        BleUuid out;
        out.kind_ = UuidKind::Uuid32;
        out.le_bytes_[0] = static_cast<uint8_t>(val & 0xFFU);
        out.le_bytes_[1] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
        out.le_bytes_[2] = static_cast<uint8_t>((val >> 16U) & 0xFFU);
        out.le_bytes_[3] = static_cast<uint8_t>((val >> 24U) & 0xFFU);
        return out;
    }

    /// Accepts 16-byte air/NimBLE little-endian order (`ble_uuid128_t::value`); auto-shortens SIG Base UUIDs if requested.
    [[nodiscard]] static constexpr BleUuid
    from_u128_le(std::array<uint8_t, 16> le_bytes, bool shorten_sig_base = true) noexcept {
        if (shorten_sig_base && is_sig_base_le(le_bytes)) {
            const uint32_t low32 = static_cast<uint32_t>(le_bytes[12]) |
                                   (static_cast<uint32_t>(le_bytes[13]) << 8U) |
                                   (static_cast<uint32_t>(le_bytes[14]) << 16U) |
                                   (static_cast<uint32_t>(le_bytes[15]) << 24U);
            if (low32 <= 0xFFFFU) {
                return from_u16(static_cast<uint16_t>(low32));
            }
            return from_u32(low32);
        }
        BleUuid out;
        out.kind_ = UuidKind::Uuid128;
        out.le_bytes_ = le_bytes;
        return out;
    }

    /// Accepts standard RFC/display big-endian byte order (`bytes[0..3]` = time_low MSB first).
    [[nodiscard]] static constexpr BleUuid
    from_u128_be(std::array<uint8_t, 16> be_bytes, bool shorten_sig_base = true) noexcept {
        std::array<uint8_t, 16> le{};
        for (std::size_t i = 0U; i < 16U; ++i) {
            le[i] = be_bytes[15U - i];
        }
        return from_u128_le(le, shorten_sig_base);
    }

    /// Parses 2, 4, or 16 little-endian bytes (`ble_uuid_init_from_buf`); rejects other lengths with `Error::invalid_arg()`.
    [[nodiscard]] static constexpr core::Result<BleUuid>
    from_bytes(std::span<const std::byte> le_bytes, bool shorten_sig_base = true) noexcept {
        if (le_bytes.size() == 2U) {
            const uint16_t v = static_cast<uint16_t>(
                std::to_integer<uint16_t>(le_bytes[0]) |
                static_cast<uint16_t>(std::to_integer<uint16_t>(le_bytes[1]) << 8U));
            return from_u16(v);
        }
        if (le_bytes.size() == 4U) {
            const uint32_t v = std::to_integer<uint32_t>(le_bytes[0]) |
                               (std::to_integer<uint32_t>(le_bytes[1]) << 8U) |
                               (std::to_integer<uint32_t>(le_bytes[2]) << 16U) |
                               (std::to_integer<uint32_t>(le_bytes[3]) << 24U);
            return from_u32(v);
        }
        if (le_bytes.size() == 16U) {
            std::array<uint8_t, 16> arr{};
            for (std::size_t i = 0U; i < 16U; ++i) {
                arr[i] = std::to_integer<uint8_t>(le_bytes[i]);
            }
            return from_u128_le(arr, shorten_sig_base);
        }
        return std::unexpected(core::Error::invalid_arg());
    }

    /// Constexpr parser supporting "0x1234", "0x12345678", hyphenated 36-char, and flat 32-hex 128-bit UUIDs.
    /// Rejects malformed strings with `Error::invalid_arg()`, without NimBLE `ble_uuid_base` heap allocation.
    [[nodiscard]] static constexpr core::Result<BleUuid> parse(std::string_view text) noexcept {
        if (text.size() == 6U && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
            const auto parsed = parse_hex_u32(text.substr(2U));
            if (!parsed.has_value()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            return from_u16(static_cast<uint16_t>(*parsed));
        }
        if (text.size() == 10U && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
            const auto parsed = parse_hex_u32(text.substr(2U));
            if (!parsed.has_value()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            return from_u32(*parsed);
        }
        if (text.size() == 36U || text.size() == 32U) {
            const bool hyphenated = (text.size() == 36U);
            std::array<uint8_t, 16> be{};
            std::size_t pos = 0U;
            for (std::size_t byte_idx = 0U; byte_idx < 16U; ++byte_idx) {
                if (hyphenated && (pos == 8U || pos == 13U || pos == 18U || pos == 23U)) {
                    if (text[pos] != '-') {
                        return std::unexpected(core::Error::invalid_arg());
                    }
                    ++pos;
                }
                const auto b = parse_hex_byte(text[pos], text[pos + 1U]);
                if (!b.has_value()) {
                    return std::unexpected(core::Error::invalid_arg());
                }
                be[byte_idx] = *b;
                pos += 2U;
            }
            if (pos != text.size()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            return from_u128_be(be, true);
        }
        return std::unexpected(core::Error::invalid_arg());
    }

    [[nodiscard]] constexpr UuidKind kind() const noexcept { return kind_; }

    /// Returns engaged 16-bit value iff kind() == UuidKind::Uuid16 (eliminates `0` vs non-16-bit ambiguity).
    [[nodiscard]] constexpr std::optional<uint16_t> u16() const noexcept {
        if (kind_ != UuidKind::Uuid16) {
            return std::nullopt;
        }
        return static_cast<uint16_t>(static_cast<uint16_t>(le_bytes_[0]) |
                                     static_cast<uint16_t>(static_cast<uint16_t>(le_bytes_[1]) << 8U));
    }

    [[nodiscard]] constexpr std::optional<uint32_t> u32() const noexcept {
        if (kind_ != UuidKind::Uuid32) {
            return std::nullopt;
        }
        return static_cast<uint32_t>(le_bytes_[0]) |
               (static_cast<uint32_t>(le_bytes_[1]) << 8U) |
               (static_cast<uint32_t>(le_bytes_[2]) << 16U) |
               (static_cast<uint32_t>(le_bytes_[3]) << 24U);
    }

    /// Always returns canonical 16-byte little-endian representation (promotes 16/32-bit via SIG Base UUID).
    [[nodiscard]] constexpr std::array<uint8_t, 16> bytes128_le() const noexcept {
        if (kind_ == UuidKind::Uuid128) {
            return le_bytes_;
        }
        std::array<uint8_t, 16> out = kSigBaseLe;
        out[12] = le_bytes_[0];
        out[13] = le_bytes_[1];
        if (kind_ == UuidKind::Uuid32) {
            out[14] = le_bytes_[2];
            out[15] = le_bytes_[3];
        }
        return out;
    }

    /// Formats "0x1234", "0x12345678", or "12345678-1234-1234-1234-123456789abc".
    [[nodiscard]] constexpr core::FixedString<kStrBufferLen>
    to_fixed_string(bool lowercase = true) const noexcept {
        constexpr char kLowerHex[] = "0123456789abcdef";
        constexpr char kUpperHex[] = "0123456789ABCDEF";
        const char *digits = lowercase ? kLowerHex : kUpperHex;

        core::FixedString<kStrBufferLen> out{};
        if (kind_ == UuidKind::Uuid16) {
            out.data[0] = '0';
            out.data[1] = 'x';
            write_hex_byte(digits, le_bytes_[1], out.data, 2U);
            write_hex_byte(digits, le_bytes_[0], out.data, 4U);
            out.data[6] = '\0';
            return out;
        }
        if (kind_ == UuidKind::Uuid32) {
            out.data[0] = '0';
            out.data[1] = 'x';
            write_hex_byte(digits, le_bytes_[3], out.data, 2U);
            write_hex_byte(digits, le_bytes_[2], out.data, 4U);
            write_hex_byte(digits, le_bytes_[1], out.data, 6U);
            write_hex_byte(digits, le_bytes_[0], out.data, 8U);
            out.data[10] = '\0';
            return out;
        }
        std::size_t pos = 0U;
        for (std::size_t i = 0U; i < 16U; ++i) {
            if (i == 4U || i == 6U || i == 8U || i == 10U) {
                out.data[pos++] = '-';
            }
            write_hex_byte(digits, le_bytes_[15U - i], out.data, pos);
            pos += 2U;
        }
        out.data[36] = '\0';
        return out;
    }

    /// Writes formatted UUID + NUL into `out`, returning char count (excluding NUL); `Error::invalid_size()` if too small.
    [[nodiscard]] constexpr core::Result<std::size_t>
    format_to(std::span<char> out, bool lowercase = true) const noexcept {
        const auto formatted = to_fixed_string(lowercase);
        const std::size_t len = formatted.size();
        if (out.size() < len + 1U) {
            return std::unexpected(core::Error::invalid_size());
        }
        for (std::size_t i = 0U; i <= len; ++i) {
            out[i] = formatted.data[i];
        }
        return len;
    }

    /// Exact wire-format identity (same kind and stored bits), matching raw `ble_uuid_cmp()` type sensitivity.
    [[nodiscard]] constexpr bool identical_encoding(const BleUuid &other) const noexcept {
        return kind_ == other.kind_ && le_bytes_ == other.le_bytes_;
    }

    /// Semantic SIG-normalized comparison (expands 16/32-bit UUIDs to SIG Base before comparing).
    [[nodiscard]] friend constexpr bool operator==(const BleUuid &lhs,
                                                   const BleUuid &rhs) noexcept {
        return lhs.bytes128_le() == rhs.bytes128_le();
    }
    [[nodiscard]] friend constexpr std::strong_ordering
    operator<=>(const BleUuid &lhs, const BleUuid &rhs) noexcept {
        return lhs.bytes128_le() <=> rhs.bytes128_le();
    }

private:
    static constexpr std::array<uint8_t, 16> kSigBaseLe{
        0xfbU, 0x34U, 0x9bU, 0x5fU, 0x80U, 0x00U, 0x00U, 0x80U,
        0x00U, 0x10U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
    };

    [[nodiscard]] static constexpr bool
    is_sig_base_le(const std::array<uint8_t, 16> &le) noexcept {
        for (std::size_t i = 0U; i < 12U; ++i) {
            if (le[i] != kSigBaseLe[i]) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] static constexpr std::optional<uint8_t> hex_nibble(char c) noexcept {
        if (c >= '0' && c <= '9') {
            return static_cast<uint8_t>(c - '0');
        }
        if (c >= 'a' && c <= 'f') {
            return static_cast<uint8_t>(c - 'a' + 10);
        }
        if (c >= 'A' && c <= 'F') {
            return static_cast<uint8_t>(c - 'A' + 10);
        }
        return std::nullopt;
    }

    [[nodiscard]] static constexpr std::optional<uint8_t>
    parse_hex_byte(char hi, char lo) noexcept {
        const auto h = hex_nibble(hi);
        const auto l = hex_nibble(lo);
        if (!h.has_value() || !l.has_value()) {
            return std::nullopt;
        }
        return static_cast<uint8_t>(static_cast<uint8_t>(*h << 4U) | *l);
    }

    [[nodiscard]] static constexpr std::optional<uint32_t>
    parse_hex_u32(std::string_view hex) noexcept {
        uint32_t acc = 0U;
        for (const char c : hex) {
            const auto d = hex_nibble(c);
            if (!d.has_value()) {
                return std::nullopt;
            }
            acc = (acc << 4U) | static_cast<uint32_t>(*d);
        }
        return acc;
    }

    static constexpr void write_hex_byte(const char *digits, uint8_t b, char *dst,
                                         std::size_t offset) noexcept {
        dst[offset] = digits[(b >> 4U) & 0x0FU];
        dst[offset + 1U] = digits[b & 0x0FU];
    }

    UuidKind kind_{UuidKind::Uuid16};
    std::array<uint8_t, 16> le_bytes_{};
};

static_assert(std::is_trivially_copyable_v<BleUuid>);

} // namespace idf_cpp::bt::nimble
