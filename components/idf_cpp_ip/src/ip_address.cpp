#include "idf_cpp/net/ip_address.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "esp_netif_ip_addr.h"
#include "lwip/err.h"
#include "lwip/inet.h"
#include "lwip/ip4_addr.h"
#include "lwip/ip6_addr.h"
#include "lwip/ip_addr.h"

namespace idf_cpp::net {

// ---------------------------------------------------------------------------
// Compile-Time ABI, Endianness & Constant Parity Checks
// ---------------------------------------------------------------------------

// C++26 value-type exact sizes (verified in .cpp so stripped .hpp remains valid)
static_assert(sizeof(Ipv4Address) == 4U, "Ipv4Address must be exactly 4 bytes");
static_assert(sizeof(Ipv6Address) == 17U, "Ipv6Address must be 16 address bytes + 1 zone byte");
static_assert(sizeof(IpAddress) == 18U, "IpAddress must remain compact (18 bytes)");

// lwip/err.h parity
static_assert(sizeof(err_t) == sizeof(int8_t));
static_assert(std::is_signed_v<err_t>);
static_assert(static_cast<int8_t>(LwipErrorCode::Ok) == ERR_OK);
static_assert(static_cast<int8_t>(LwipErrorCode::Mem) == ERR_MEM);
static_assert(static_cast<int8_t>(LwipErrorCode::Buf) == ERR_BUF);
static_assert(static_cast<int8_t>(LwipErrorCode::Timeout) == ERR_TIMEOUT);
static_assert(static_cast<int8_t>(LwipErrorCode::Rte) == ERR_RTE);
static_assert(static_cast<int8_t>(LwipErrorCode::InProgress) == ERR_INPROGRESS);
static_assert(static_cast<int8_t>(LwipErrorCode::Val) == ERR_VAL);
static_assert(static_cast<int8_t>(LwipErrorCode::WouldBlock) == ERR_WOULDBLOCK);
static_assert(static_cast<int8_t>(LwipErrorCode::Use) == ERR_USE);
static_assert(static_cast<int8_t>(LwipErrorCode::Already) == ERR_ALREADY);
static_assert(static_cast<int8_t>(LwipErrorCode::IsConn) == ERR_ISCONN);
static_assert(static_cast<int8_t>(LwipErrorCode::Conn) == ERR_CONN);
static_assert(static_cast<int8_t>(LwipErrorCode::If) == ERR_IF);
static_assert(static_cast<int8_t>(LwipErrorCode::Abrt) == ERR_ABRT);
static_assert(static_cast<int8_t>(LwipErrorCode::Rst) == ERR_RST);
static_assert(static_cast<int8_t>(LwipErrorCode::Clsd) == ERR_CLSD);
static_assert(static_cast<int8_t>(LwipErrorCode::Arg) == ERR_ARG);

// lwip/ip_addr.h & esp_netif_ip_addr.h type enum parity
static_assert(static_cast<uint8_t>(IpAddrType::V4) == IPADDR_TYPE_V4);
static_assert(static_cast<uint8_t>(IpAddrType::V6) == IPADDR_TYPE_V6);
static_assert(static_cast<uint8_t>(IpAddrType::Any) == IPADDR_TYPE_ANY);
static_assert(static_cast<uint8_t>(IpAddrType::V4) == ESP_IPADDR_TYPE_V4);
static_assert(static_cast<uint8_t>(IpAddrType::V6) == ESP_IPADDR_TYPE_V6);
static_assert(static_cast<uint8_t>(IpAddrType::Any) == ESP_IPADDR_TYPE_ANY);

// esp_netif_ip_addr.h layout & byte-order parity (unconditional regardless of LWIP_IPV4/6)
static_assert(sizeof(esp_ip4_addr_t) == sizeof(Ipv4Address));
static_assert(offsetof(esp_ip4_addr_t, addr) == 0U);
static_assert(sizeof(esp_ip6_addr_t::addr) == 16U);
static_assert(sizeof(esp_ip6_addr_t::zone) == sizeof(uint8_t));
static_assert(Ipv4Address{192U, 168U, 1U, 10U}.to_network_u32() == ESP_IP4TOADDR(192U, 168U, 1U, 10U));
static_assert(Ipv4Address{192U, 168U, 1U, 10U}.to_host_u32() == ESP_IP4TOUINT32(192U, 168U, 1U, 10U));
static_assert(kIpv4AddrStrLenMax == IP4ADDR_STRLEN_MAX);

// lwip/inet.h POSIX struct & constant parity
static_assert(sizeof(struct in_addr) == sizeof(Ipv4Address));
static_assert(offsetof(struct in_addr, s_addr) == 0U);
static_assert(sizeof(struct in6_addr) == 16U);

#if LWIP_IPV4
static_assert(Ipv4Address::any().to_host_u32() == INADDR_ANY);
static_assert(Ipv4Address::loopback().to_host_u32() == INADDR_LOOPBACK);
static_assert(Ipv4Address::broadcast().to_host_u32() == INADDR_BROADCAST);
static_assert(Ipv4Address::broadcast().to_host_u32() == INADDR_NONE);
static_assert(INET_ADDRSTRLEN == kIpv4AddrStrLenMax);
static_assert(sizeof(ip4_addr_t) == sizeof(Ipv4Address));
static_assert(offsetof(ip4_addr_t, addr) == 0U);
static_assert(Ipv4Address::any().to_host_u32() == IPADDR_ANY);
static_assert(Ipv4Address::loopback().to_host_u32() == IPADDR_LOOPBACK);
static_assert(Ipv4Address::broadcast().to_host_u32() == IPADDR_BROADCAST);
static_assert(Ipv4Address::broadcast().to_host_u32() == IPADDR_NONE);
static_assert(Ipv4Address{192U, 168U, 4U, 1U}.to_network_u32() == PP_HTONL(LWIP_MAKEU32(192U, 168U, 4U, 1U)));
static_assert(IP4ADDR_STRLEN_MAX == kIpv4AddrStrLenMax);
#endif

#if LWIP_IPV6
static_assert(sizeof(ip6_addr_t::addr) == 16U);
static_assert(offsetof(ip6_addr_t, addr) == 0U);
static_assert(IP6_NO_ZONE == 0U);
static_assert(IP6ADDR_STRLEN_MAX == kIpv6AddrStrLenMax);
static_assert(INET6_ADDRSTRLEN == kIpv6AddrStrLenMax);
#if LWIP_IPV6_SCOPES
static_assert(sizeof(ip6_addr_t::zone) == sizeof(uint8_t));
static_assert(sizeof(ip6_addr_t) == sizeof(esp_ip6_addr_t));
#endif
static_assert(Ipv6Address::from_network_u32_words({0U, 0U, 0U, PP_HTONL(1U)}) ==
              Ipv6Address::loopback());
#endif

#if LWIP_IPV4 && LWIP_IPV6
static_assert(IPADDR_STRLEN_MAX == kIpv6AddrStrLenMax);
static_assert(sizeof(ip_addr_t) == sizeof(esp_ip_addr_t));
static_assert(offsetof(ip_addr_t, type) == offsetof(esp_ip_addr_t, type));
#endif

// Constexpr round-trip & parser/formatter checks (executed at compile time in .cpp so
// stripped .hpp remains free of body-dependent static_asserts per ADR-007).
static_assert(Ipv4Address::parse("192.168.1.42").has_value());
static_assert(Ipv4Address::parse("192.168.1.42").value_or(Ipv4Address{}) ==
              Ipv4Address{192U, 168U, 1U, 42U});
static_assert(!Ipv4Address::parse("01.2.3.4").has_value());
static_assert(!Ipv4Address::parse("256.0.0.1").has_value());
static_assert(Ipv4Address{10U, 0U, 0U, 1U}.is_private());
static_assert(Ipv4Address{169U, 254U, 1U, 2U}.is_link_local());
static_assert(Ipv4Address{224U, 0U, 0U, 251U}.is_multicast());
static_assert(Ipv4Address{255U, 255U, 255U, 0U}.is_valid_netmask());
static_assert(!Ipv4Address{255U, 0U, 255U, 0U}.is_valid_netmask());
static_assert(Ipv4Address{192U, 168U, 1U, 42U}.to_fixed_string().view() == "192.168.1.42");

static_assert(Ipv6Address::parse("::1").has_value());
static_assert(Ipv6Address::parse("::1").value_or(Ipv6Address{}) == Ipv6Address::loopback());
static_assert(Ipv6Address::parse("fe80::1%3").value_or(Ipv6Address{}).zone() == 3U);
static_assert(Ipv6Address::parse("::ffff:192.0.2.1").value_or(Ipv6Address{}).is_ipv4_mapped());
static_assert(Ipv6Address::parse("2001:0:0:1:0:0:0:1").value_or(Ipv6Address{}).to_fixed_string().view() ==
              "2001:0:0:1::1");
static_assert(!Ipv6Address::parse("2001::db8::1").has_value());
static_assert(!Ipv6Address::parse("1:2:3:4::5:6:7:8").has_value());
static_assert(!Ipv6Address::parse("fe80::1%01").has_value());
static_assert(IpAddress::parse("127.0.0.1").value_or(IpAddress{}).is_v4());
static_assert(IpAddress::parse("fe80::1").value_or(IpAddress{}).is_v6());
static_assert(std::endian::native == std::endian::little);

// ---------------------------------------------------------------------------
// Out-of-Line LwIP Error Bridge
// ---------------------------------------------------------------------------

int lwip_err_to_errno(int8_t err) noexcept {
    return err_to_errno(static_cast<err_t>(err));
}

} // namespace idf_cpp::net
