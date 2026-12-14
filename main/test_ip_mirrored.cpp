// Leg 3 Independent Blind Test Mirror (ADR-007) — Stage 1B Seam #3 IP Address (`idf_cpp_ip`)
//
// Mirrored Coverage & C++26 Contract Matrix:
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | ID     | ESP-IDF v6.1 Source / Contract           | Mirrored C++26 TEST_CASE / Static Proof                             | Tags                                          |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | C++-01 | ADR-003 / ip_address.hpp IPv4 constexpr  | Ipv4Address parse/format/endianness/predicates/subnet/netmask       | compile-time static_assert                    |
// | C++-02 | ADR-003 / ip_address.hpp IPv6 constexpr  | Ipv6Address RFC 4291/5952 parse, canonical format, zones, embedded  | compile-time static_assert                    |
// | C++-03 | ADR-003 / ip_address.hpp IpAddress/LwIP  | IpAddress union, <=>, DomainErrorConvertible<LwipErrorCode>, proofs | compile-time static_assert                    |
// | IP-01  | lwip_test.c:37 / inet_ntop / to_string   | to_string(span<char>) exact fit, buffer-too-small, null span        | [ip][S0][QEMU][IP-01]                         |
// | IP-02  | lwip/err.h & err_to_errno()              | lwip_err_to_error/status/name/errno across all 17 LwipErrorCode     | [ip][S0][QEMU][IP-02]                         |
// | IP-03  | Runtime IPv4/IPv6/IpAddress round-trips  | Runtime parse/format/equality/comparison sanity checks              | [ip][S0][QEMU][IP-03]                         |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+

#include <array>
#include <bit>
#include <cerrno>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>

#include "idf_cpp/core/core.hpp"
#include "idf_cpp/net/ip_address.hpp"
#include "unity.h"

namespace {

using idf_cpp::net::IpAddrType;
using idf_cpp::net::IpAddress;
using idf_cpp::net::Ipv4Address;
using idf_cpp::net::Ipv6Address;
using idf_cpp::net::LwipErrorCode;

// ---------------------------------------------------------------------------
// C++-01: Exhaustive Constexpr IPv4 Compile-Time Proofs
// ---------------------------------------------------------------------------

static_assert(sizeof(Ipv4Address) == 4U);
static_assert(std::is_trivially_copyable_v<Ipv4Address>);
static_assert(std::is_standard_layout_v<Ipv4Address>);
static_assert(idf_cpp::net::kIpv4AddrStrLenMax == 16U);
static_assert(idf_cpp::net::kIpv6AddrStrLenMax == 46U);

// Negative compile-time type-safety proofs
static_assert(!std::is_convertible_v<uint32_t, Ipv4Address>,
              "Ipv4Address must not implicitly convert from raw uint32_t");
static_assert(!std::is_convertible_v<std::array<uint8_t, 4>, Ipv4Address>,
              "Ipv4Address(array) must be explicit");
static_assert(!std::is_convertible_v<std::array<uint8_t, 16>, Ipv6Address>,
              "Ipv6Address(array) must be explicit");
static_assert(!std::is_convertible_v<int8_t, LwipErrorCode>,
              "LwipErrorCode must not implicitly convert from int8_t");
static_assert(!std::is_convertible_v<Ipv4Address, uint32_t>);
static_assert(!std::is_convertible_v<IpAddress, const char *>);

template <typename Addr>
concept CanAssignU32 = requires(Addr &a) { a = 0x7F000001U; };
template <typename Addr>
concept CanCastToCStr = requires(const Addr &a) { static_cast<const char *>(a); };

static_assert(!CanAssignU32<Ipv4Address>);
static_assert(!CanCastToCStr<Ipv4Address>);
static_assert(!CanCastToCStr<IpAddress>);

// Valid IPv4 parsing
constexpr auto kV4AnyParsed = Ipv4Address::parse("0.0.0.0");
constexpr auto kV4LoopParsed = Ipv4Address::parse("127.0.0.1");
constexpr auto kV4BcastParsed = Ipv4Address::parse("255.255.255.255");
constexpr auto kV4PrivParsed = Ipv4Address::parse("192.168.1.42");

static_assert(kV4AnyParsed.has_value() && *kV4AnyParsed == Ipv4Address::any());
static_assert(kV4LoopParsed.has_value() && *kV4LoopParsed == Ipv4Address::loopback());
static_assert(kV4BcastParsed.has_value() && *kV4BcastParsed == Ipv4Address::broadcast());
static_assert(kV4PrivParsed.has_value() &&
              *kV4PrivParsed == Ipv4Address{192U, 168U, 1U, 42U});

// Invalid IPv4 parsing (leading zeros, >255, empty, trailing garbage, bad octet counts)
[[nodiscard]] consteval bool v4_rejects_invalid(std::string_view text) noexcept {
    const auto res = Ipv4Address::parse(text);
    return !res.has_value() && res.error() == idf_cpp::Error::invalid_arg();
}

static_assert(v4_rejects_invalid(""));
static_assert(v4_rejects_invalid("01.2.3.4"));
static_assert(v4_rejects_invalid("1.02.3.4"));
static_assert(v4_rejects_invalid("1.2.03.4"));
static_assert(v4_rejects_invalid("1.2.3.04"));
static_assert(v4_rejects_invalid("00.0.0.0"));
static_assert(v4_rejects_invalid("256.0.0.1"));
static_assert(v4_rejects_invalid("1.256.0.1"));
static_assert(v4_rejects_invalid("1.2.3.999"));
static_assert(v4_rejects_invalid("1.2.3"));
static_assert(v4_rejects_invalid("1.2.3.4.5"));
static_assert(v4_rejects_invalid("1..2.3"));
static_assert(v4_rejects_invalid(".1.2.3"));
static_assert(v4_rejects_invalid("1.2.3."));
static_assert(v4_rejects_invalid("1.2.3.4 "));
static_assert(v4_rejects_invalid(" 1.2.3.4"));
static_assert(v4_rejects_invalid("1.2.3.4/24"));
static_assert(v4_rejects_invalid("1.2.3.4x"));
static_assert(v4_rejects_invalid("+1.2.3.4"));
static_assert(v4_rejects_invalid("-1.2.3.4"));

// IPv4 formatting
static_assert(Ipv4Address::any().to_fixed_string().view() == "0.0.0.0");
static_assert(Ipv4Address::loopback().to_fixed_string().view() == "127.0.0.1");
static_assert(Ipv4Address::broadcast().to_fixed_string().view() == "255.255.255.255");
static_assert(Ipv4Address{192U, 168U, 1U, 42U}.to_fixed_string().view() == "192.168.1.42");

// Endianness: from_host_u32 / from_network_u32 / to_host_u32 / to_network_u32
constexpr Ipv4Address kHostV4 = Ipv4Address::from_host_u32(0xC0A8012AU); // 192.168.1.42
static_assert(kHostV4 == Ipv4Address{192U, 168U, 1U, 42U});
static_assert(kHostV4.to_host_u32() == 0xC0A8012AU);
constexpr uint32_t kExpectedNetWord =
    (std::endian::native == std::endian::little) ? 0x2A01A8C0U : 0xC0A8012AU;
static_assert(kHostV4.to_network_u32() == kExpectedNetWord);
static_assert(Ipv4Address::from_network_u32(kExpectedNetWord) == kHostV4);
static_assert(Ipv4Address::from_host_u32(0x7F000001U) == Ipv4Address::loopback());

// from_bytes / from_span
constexpr std::array<uint8_t, 4> kOctets{10U, 20U, 30U, 40U};
constexpr std::array<uint8_t, 3> kShortOctets{10U, 20U, 30U};
static_assert(Ipv4Address::from_bytes(kOctets) == Ipv4Address{10U, 20U, 30U, 40U});
static_assert(Ipv4Address::from_span(kOctets).has_value());
static_assert(!Ipv4Address::from_span(kShortOctets).has_value() &&
              Ipv4Address::from_span(kShortOctets).error() == idf_cpp::Error::invalid_size());

// IPv4 address classification predicates
static_assert(Ipv4Address::any().is_unspecified());
static_assert(!Ipv4Address{0U, 0U, 0U, 1U}.is_unspecified());

static_assert(Ipv4Address::loopback().is_loopback());
static_assert(Ipv4Address{127U, 255U, 255U, 254U}.is_loopback());
static_assert(!Ipv4Address{128U, 0U, 0U, 1U}.is_loopback());

static_assert(Ipv4Address{10U, 0U, 0U, 1U}.is_private());
static_assert(Ipv4Address{10U, 255U, 255U, 254U}.is_private());
static_assert(Ipv4Address{172U, 16U, 0U, 1U}.is_private());
static_assert(Ipv4Address{172U, 31U, 255U, 254U}.is_private());
static_assert(Ipv4Address{192U, 168U, 0U, 1U}.is_private());
static_assert(Ipv4Address{192U, 168U, 255U, 254U}.is_private());
static_assert(!Ipv4Address{172U, 15U, 255U, 255U}.is_private());
static_assert(!Ipv4Address{172U, 32U, 0U, 1U}.is_private());
static_assert(!Ipv4Address{192U, 169U, 0U, 1U}.is_private());
static_assert(!Ipv4Address{8U, 8U, 8U, 8U}.is_private());

static_assert(Ipv4Address{224U, 0U, 0U, 1U}.is_multicast());
static_assert(Ipv4Address{239U, 255U, 255U, 255U}.is_multicast());
static_assert(!Ipv4Address{223U, 255U, 255U, 255U}.is_multicast());
static_assert(!Ipv4Address{240U, 0U, 0U, 0U}.is_multicast());

static_assert(Ipv4Address::broadcast().is_broadcast());
static_assert(!Ipv4Address{255U, 255U, 255U, 254U}.is_broadcast());

static_assert(Ipv4Address{169U, 254U, 0U, 1U}.is_link_local());
static_assert(Ipv4Address{169U, 254U, 255U, 254U}.is_link_local());
static_assert(!Ipv4Address{169U, 253U, 255U, 255U}.is_link_local());
static_assert(!Ipv4Address{169U, 255U, 0U, 1U}.is_link_local());

// Subnet & netmask checks
static_assert(Ipv4Address{192U, 168U, 1U, 42U}.is_in_subnet(
    Ipv4Address{192U, 168U, 1U, 0U}, Ipv4Address{255U, 255U, 255U, 0U}));
static_assert(!Ipv4Address{192U, 168U, 2U, 42U}.is_in_subnet(
    Ipv4Address{192U, 168U, 1U, 0U}, Ipv4Address{255U, 255U, 255U, 0U}));

static_assert(Ipv4Address{255U, 255U, 255U, 0U}.is_valid_netmask());
static_assert(Ipv4Address{255U, 255U, 254U, 0U}.is_valid_netmask());
static_assert(Ipv4Address{255U, 255U, 255U, 255U}.is_valid_netmask());
static_assert(Ipv4Address{0U, 0U, 0U, 0U}.is_valid_netmask());
static_assert(Ipv4Address{128U, 0U, 0U, 0U}.is_valid_netmask());
static_assert(!Ipv4Address{255U, 0U, 255U, 0U}.is_valid_netmask());
static_assert(!Ipv4Address{0U, 255U, 255U, 0U}.is_valid_netmask());
static_assert(!Ipv4Address{255U, 255U, 255U, 1U}.is_valid_netmask());

// ---------------------------------------------------------------------------
// C++-02: Exhaustive Constexpr IPv6 Compile-Time Proofs (RFC 4291 / 5952 / 4007)
// ---------------------------------------------------------------------------

static_assert(std::is_trivially_copyable_v<Ipv6Address>);
static_assert(std::is_standard_layout_v<Ipv6Address>);

constexpr auto kV6AnyParsed = Ipv6Address::parse("::");
constexpr auto kV6LoopParsed = Ipv6Address::parse("::1");
constexpr auto kV6LinkLocalParsed = Ipv6Address::parse("fe80::1");
constexpr auto kV6MappedParsed = Ipv6Address::parse("::ffff:192.0.2.1");
constexpr auto kV6ZonedParsed = Ipv6Address::parse("fe80::1%3");
constexpr auto kV6ZonedMaxParsed = Ipv6Address::parse("fe80::1%255");

static_assert(kV6AnyParsed.has_value() && *kV6AnyParsed == Ipv6Address::any());
static_assert(kV6LoopParsed.has_value() && *kV6LoopParsed == Ipv6Address::loopback());
static_assert(kV6LinkLocalParsed.has_value() && kV6LinkLocalParsed->is_link_local());
static_assert(kV6MappedParsed.has_value() && kV6MappedParsed->is_ipv4_mapped());
static_assert(kV6MappedParsed->to_ipv4_mapped() == Ipv4Address{192U, 0U, 2U, 1U});
static_assert(kV6ZonedParsed.has_value() && kV6ZonedParsed->has_zone() &&
              kV6ZonedParsed->zone() == 3U);
static_assert(kV6ZonedMaxParsed.has_value() && kV6ZonedMaxParsed->zone() == 255U);

// Zone equality & zoneless comparison
constexpr auto kV6ZonedOther = Ipv6Address::parse("fe80::1%9");
static_assert(kV6ZonedOther.has_value());
static_assert(*kV6ZonedParsed != *kV6ZonedOther);
static_assert(kV6ZonedParsed->equals_zoneless(*kV6ZonedOther));
static_assert(kV6ZonedParsed->without_zone() == *kV6LinkLocalParsed);
static_assert(kV6LinkLocalParsed->with_zone(3U) == *kV6ZonedParsed);

// Invalid IPv6 literals rejected
[[nodiscard]] consteval bool v6_rejects_invalid(std::string_view text) noexcept {
    const auto res = Ipv6Address::parse(text);
    return !res.has_value() && res.error() == idf_cpp::Error::invalid_arg();
}

static_assert(v6_rejects_invalid(""));
static_assert(v6_rejects_invalid(":::"));
static_assert(v6_rejects_invalid(":::1"));
static_assert(v6_rejects_invalid("1:::2"));
static_assert(v6_rejects_invalid("2001::db8::1"));
static_assert(v6_rejects_invalid("1::2::3"));
static_assert(v6_rejects_invalid("1:2:3:4:5:6:7:8:9"));
static_assert(v6_rejects_invalid("1:2:3:4:5:6:7::8"));
static_assert(v6_rejects_invalid("1:2:3:4:5:6:7"));
static_assert(v6_rejects_invalid(":1"));
static_assert(v6_rejects_invalid("1:"));
static_assert(v6_rejects_invalid("12345::1"));
static_assert(v6_rejects_invalid("fe80::1%01"));
static_assert(v6_rejects_invalid("fe80::1%"));
static_assert(v6_rejects_invalid("fe80::1%256"));
static_assert(v6_rejects_invalid("fe80::1%eth0"));
static_assert(v6_rejects_invalid("::ffff:999.0.0.1"));
static_assert(v6_rejects_invalid("2001:db8::g"));

// Canonical RFC 5952 formatting rules
constexpr Ipv6Address kSingleZero =
    Ipv6Address::from_hextets({0x2001U, 0x0DB8U, 0U, 1U, 1U, 1U, 1U, 1U});
static_assert(kSingleZero.to_fixed_string().view() == "2001:db8:0:1:1:1:1:1");

constexpr Ipv6Address kTieLeftmost =
    Ipv6Address::from_hextets({0x2001U, 0x0DB8U, 0U, 0U, 1U, 0U, 0U, 1U});
static_assert(kTieLeftmost.to_fixed_string().view() == "2001:db8::1:0:0:1");

constexpr Ipv6Address kLongestWins =
    Ipv6Address::from_hextets({0x2001U, 0x0DB8U, 0U, 1U, 0U, 0U, 0U, 1U});
static_assert(kLongestWins.to_fixed_string().view() == "2001:db8:0:1::1");

constexpr Ipv6Address kMapped = Ipv6Address::from_ipv4_mapped(Ipv4Address{192U, 0U, 2U, 1U});
static_assert(kMapped.to_fixed_string().view() == "::ffff:192.0.2.1");
static_assert(kV6ZonedParsed->to_fixed_string().view() == "fe80::1%3");
static_assert(Ipv6Address::any().to_fixed_string().view() == "::");
static_assert(Ipv6Address::loopback().to_fixed_string().view() == "::1");

// IPv6 host/network word round-trip & predicates
constexpr std::array<uint32_t, 4> kHostWords{0x20010DB8U, 0x00000000U, 0x00000000U, 0x00000001U};
constexpr Ipv6Address kFromHostWords = Ipv6Address::from_host_u32_words(kHostWords);
static_assert(kFromHostWords.to_fixed_string().view() == "2001:db8::1");
static_assert(Ipv6Address::from_network_u32_words(kFromHostWords.to_network_u32_words()) ==
              kFromHostWords);

static_assert(Ipv6Address::any().is_unspecified());
static_assert(Ipv6Address::loopback().is_loopback());
static_assert(kV6LinkLocalParsed->is_link_local() && kV6LinkLocalParsed->is_scoped());
static_assert((*Ipv6Address::parse("fec0::1")).is_site_local());
static_assert((*Ipv6Address::parse("fd00::1")).is_unique_local());
static_assert((*Ipv6Address::parse("2001:db8::1")).is_global_unicast());
static_assert((*Ipv6Address::parse("ff02::fb")).is_multicast() &&
              (*Ipv6Address::parse("ff02::fb")).is_scoped());

// ---------------------------------------------------------------------------
// C++-03: IpAddress Tagged Union, Ordering, and DomainErrorConvertible<LwipErrorCode>
// ---------------------------------------------------------------------------

static_assert(std::is_trivially_copyable_v<IpAddress>);
static_assert(std::is_standard_layout_v<IpAddress>);
static_assert(idf_cpp::core::DomainErrorConvertible<LwipErrorCode>);
static_assert(idf_cpp::to_error(LwipErrorCode::Ok) == idf_cpp::Error::ok());
static_assert(idf_cpp::to_error(LwipErrorCode::Mem) == idf_cpp::Error::no_mem());
static_assert(idf_cpp::net::lwip_err_to_error(static_cast<int8_t>(-17)) == idf_cpp::Error::fail());
static_assert(idf_cpp::net::lwip_err_name(static_cast<int8_t>(-17)) == "UNKNOWN");

constexpr IpAddress kDefaultIp{};
static_assert(kDefaultIp.is_v4() && !kDefaultIp.is_v6());
static_assert(kDefaultIp.type() == IpAddrType::V4);
static_assert(kDefaultIp.is_unspecified());
static_assert(kDefaultIp.as_v4() == Ipv4Address::any());
static_assert(!kDefaultIp.as_v6().has_value());

constexpr auto kParsedDualV4 = IpAddress::parse("127.0.0.1");
constexpr auto kParsedDualV6 = IpAddress::parse("::1");
constexpr auto kParsedDualBad = IpAddress::parse("not_an_ip");
static_assert(kParsedDualV4.has_value() && kParsedDualV4->is_v4() &&
              kParsedDualV4->is_loopback());
static_assert(kParsedDualV6.has_value() && kParsedDualV6->is_v6() &&
              kParsedDualV6->is_loopback());
static_assert(!kParsedDualBad.has_value() &&
              kParsedDualBad.error() == idf_cpp::Error::invalid_arg());

// Total ordering: all V4 < all V6
static_assert(IpAddress{Ipv4Address::broadcast()} < IpAddress{Ipv6Address::any()});
static_assert(IpAddress{Ipv4Address{10U, 0U, 0U, 1U}} <
              IpAddress{Ipv4Address{10U, 0U, 0U, 2U}});
static_assert(IpAddress{Ipv6Address::any()} < IpAddress{Ipv6Address::loopback()});
static_assert((IpAddress::loopback_v4() <=> IpAddress::loopback_v6()) ==
              std::strong_ordering::less);

} // namespace

// ===========================================================================
// IP-01: to_string(std::span<char>) exact fit, buffer-too-small, and nullptr
// ===========================================================================
TEST_CASE("ip to_string span formatting bounds and null checks [IP-01]",
          "[ip][S0][QEMU][IP-01]") {
    // IPv4 "192.168.1.42" is 12 chars + NUL = 13 bytes
    const Ipv4Address v4{192U, 168U, 1U, 42U};
    {
        std::array<char, 12> too_small{};
        const auto res = v4.to_string(too_small);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), res.error().code());

        const auto empty_res = v4.to_string(std::span<char>{});
        TEST_ASSERT_FALSE(empty_res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), empty_res.error().code());

        const auto null_res = v4.to_string(std::span<char>{static_cast<char *>(nullptr), 16U});
        TEST_ASSERT_FALSE(null_res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), null_res.error().code());

        std::array<char, 13> exact{};
        const auto ok_res = v4.to_string(exact);
        TEST_ASSERT_TRUE(ok_res.has_value());
        TEST_ASSERT_EQUAL_STRING("192.168.1.42", ok_res->data());
        TEST_ASSERT_EQUAL_UINT32(12U, static_cast<uint32_t>(ok_res->size()));
        TEST_ASSERT_EQUAL_CHAR('\0', exact[12]);
    }

    // IPv6 "::ffff:192.0.2.1" is 16 chars + NUL = 17 bytes
    const Ipv6Address v6 = Ipv6Address::from_ipv4_mapped(Ipv4Address{192U, 0U, 2U, 1U});
    {
        std::array<char, 16> too_small{};
        const auto res = v6.to_string(too_small);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), res.error().code());

        const auto null_res = v6.to_string(std::span<char>{static_cast<char *>(nullptr), 46U});
        TEST_ASSERT_FALSE(null_res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), null_res.error().code());

        std::array<char, 17> exact{};
        const auto ok_res = v6.to_string(exact);
        TEST_ASSERT_TRUE(ok_res.has_value());
        TEST_ASSERT_EQUAL_STRING("::ffff:192.0.2.1", ok_res->data());
        TEST_ASSERT_EQUAL_UINT32(16U, static_cast<uint32_t>(ok_res->size()));
        TEST_ASSERT_EQUAL_CHAR('\0', exact[16]);
    }

    // Dual-stack IpAddress to_string()
    {
        const IpAddress dual_v4{v4};
        const IpAddress dual_v6{v6};
        std::array<char, 13> buf4{};
        std::array<char, 17> buf6{};
        std::array<char, 4> tiny{};

        TEST_ASSERT_FALSE(dual_v4.to_string(tiny).has_value());
        TEST_ASSERT_FALSE(dual_v6.to_string(tiny).has_value());

        const auto r4 = dual_v4.to_string(buf4);
        const auto r6 = dual_v6.to_string(buf6);
        TEST_ASSERT_TRUE(r4.has_value());
        TEST_ASSERT_TRUE(r6.has_value());
        TEST_ASSERT_EQUAL_STRING("192.168.1.42", r4->data());
        TEST_ASSERT_EQUAL_STRING("::ffff:192.0.2.1", r6->data());
    }
}

// ===========================================================================
// IP-02: LwIP error adapter coverage across all 17 LwipErrorCode values
// ===========================================================================
TEST_CASE("ip LwIP error adapter covers all 17 LwipErrorCode values [IP-02]",
          "[ip][S0][QEMU][IP-02]") {
    struct LwipCodeExpectation {
        LwipErrorCode code;
        int8_t raw;
        bool expect_ok;
        bool expect_minus_one_errno;
    };

    constexpr std::array<LwipCodeExpectation, 17> kTable{{
        {LwipErrorCode::Ok, 0, true, false},
        {LwipErrorCode::Mem, -1, false, false},
        {LwipErrorCode::Buf, -2, false, false},
        {LwipErrorCode::Timeout, -3, false, false},
        {LwipErrorCode::Rte, -4, false, false},
        {LwipErrorCode::InProgress, -5, false, false},
        {LwipErrorCode::Val, -6, false, false},
        {LwipErrorCode::WouldBlock, -7, false, false},
        {LwipErrorCode::Use, -8, false, false},
        {LwipErrorCode::Already, -9, false, false},
        {LwipErrorCode::IsConn, -10, false, false},
        {LwipErrorCode::Conn, -11, false, false},
        {LwipErrorCode::If, -12, false, true},
        {LwipErrorCode::Abrt, -13, false, false},
        {LwipErrorCode::Rst, -14, false, false},
        {LwipErrorCode::Clsd, -15, false, false},
        {LwipErrorCode::Arg, -16, false, false},
    }};

    for (const auto &entry : kTable) {
        const idf_cpp::Error enum_err = idf_cpp::net::lwip_err_to_error(entry.code);
        const idf_cpp::Error raw_err = idf_cpp::net::lwip_err_to_error(entry.raw);
        const idf_cpp::Error adl_err = idf_cpp::to_error(entry.code);
        TEST_ASSERT_EQUAL_INT32(enum_err.code(), raw_err.code());
        TEST_ASSERT_EQUAL_INT32(enum_err.code(), adl_err.code());

        const idf_cpp::Status enum_st = idf_cpp::net::lwip_err_to_status(entry.code);
        const idf_cpp::Status raw_st = idf_cpp::net::lwip_err_to_status(entry.raw);
        TEST_ASSERT_EQUAL(entry.expect_ok, enum_st.has_value());
        TEST_ASSERT_EQUAL(entry.expect_ok, raw_st.has_value());
        if (entry.expect_ok) {
            TEST_ASSERT_TRUE(enum_err.is_ok());
        } else {
            TEST_ASSERT_TRUE(enum_err.is_error());
            TEST_ASSERT_EQUAL_INT32(enum_err.code(), enum_st.error().code());
            TEST_ASSERT_EQUAL_INT32(raw_err.code(), raw_st.error().code());
        }

        const std::string_view enum_name = idf_cpp::net::lwip_err_name(entry.code);
        const std::string_view raw_name = idf_cpp::net::lwip_err_name(entry.raw);
        TEST_ASSERT_FALSE(enum_name.empty());
        TEST_ASSERT_TRUE(enum_name == raw_name);
        TEST_ASSERT_FALSE(enum_name == "UNKNOWN");

        const int enum_errno = idf_cpp::net::lwip_err_to_errno(entry.code);
        const int raw_errno = idf_cpp::net::lwip_err_to_errno(entry.raw);
        TEST_ASSERT_EQUAL_INT(enum_errno, raw_errno);
        if (entry.expect_ok) {
            TEST_ASSERT_EQUAL_INT(0, enum_errno);
        } else if (entry.expect_minus_one_errno) {
            TEST_ASSERT_EQUAL_INT(-1, enum_errno);
        } else {
            TEST_ASSERT_TRUE(enum_errno > 0);
        }
    }

    // Out-of-range raw codes
    for (const int8_t bad : {int8_t{1}, int8_t{-17}, int8_t{-128}}) {
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::fail().code(),
                                idf_cpp::net::lwip_err_to_error(bad).code());
        TEST_ASSERT_FALSE(idf_cpp::net::lwip_err_to_status(bad).has_value());
        TEST_ASSERT_TRUE(idf_cpp::net::lwip_err_name(bad) == "UNKNOWN");
        TEST_ASSERT_EQUAL_INT(EIO, idf_cpp::net::lwip_err_to_errno(bad));
    }
}

// ===========================================================================
// IP-03: Runtime parse/format/comparison parity
// ===========================================================================
TEST_CASE("ip runtime parse, format, and dual-stack comparison [IP-03]",
          "[ip][S0][QEMU][IP-03]") {
    const auto v4 = Ipv4Address::parse("127.0.0.1");
    TEST_ASSERT_TRUE(v4.has_value());
    TEST_ASSERT_TRUE(v4->is_loopback());
    TEST_ASSERT_TRUE(v4->to_fixed_string().view() == "127.0.0.1");

    const auto v6 = Ipv6Address::parse("fe80::1%2");
    TEST_ASSERT_TRUE(v6.has_value());
    TEST_ASSERT_TRUE(v6->is_link_local());
    TEST_ASSERT_TRUE(v6->is_scoped());
    TEST_ASSERT_EQUAL_UINT8(2U, v6->zone());
    TEST_ASSERT_TRUE(v6->to_fixed_string().view() == "fe80::1%2");

    const IpAddress dual4{*v4};
    const IpAddress dual6{*v6};
    TEST_ASSERT_TRUE(dual4 < dual6);
    TEST_ASSERT_TRUE(dual4.is_loopback());
    TEST_ASSERT_TRUE(dual6.is_link_local());
}
