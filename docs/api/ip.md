# `idf_cpp::net` (`idf_cpp_ip`) — Self-Contained Developer Reference

> **Status & Verification Tiers (`ADR-008`, `ADR-015` Seam #3 Micro-Slice):**
> - **Classic `esp32` (`S0`):** `Compile-verified [S1]` via strict `xtensa-esp32-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3` *(pending Wave 1B.3 Unity mirror + QEMU/HIL execution)*.
> - **`esp32s2` / `esp32s3` (`S1`):** `Compile-verified [S1]` via strict `xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3`.
> - **Stage Scope:** Seam #3 micro-slice (`REQUIRES idf_cpp_core`, `PRIV_REQUIRES lwip esp_netif`) providing zero-allocation `constexpr` IPv4/IPv6/dual-stack address vocabulary types and LwIP error bridging with zero C macro leakage. Later re-exported via `// IWYU pragma: export` by `idf_cpp_net` in Stage 2 (alongside full `esp_netif`, `esp_eth`, and LwIP socket wrappers).

This guide is **100% self-contained**: it covers IPv4/IPv6 host vs. network byte order, exact binary interop with LwIP (`ip4_addr_t`, `ip6_addr_t`, `ip_addr_t`), `esp_netif` (`esp_ip4_addr_t`, `esp_ip6_addr_t`, `esp_ip_addr_t`), and POSIX (`in_addr`, `in6_addr`), RFC 4291/5952 parsing and canonical formatting, RFC 4007 IPv6 zone IDs, LwIP error code mapping, and `CONFIG_LWIP_IPV4` / `CONFIG_LWIP_IPV6` Kconfig tuning so downstream projects never need to consult Espressif's or LwIP's C documentation. Individual symbol contracts live in [`ip_address.hpp`](../../components/idf_cpp_ip/include/idf_cpp/net/ip_address.hpp) and are linked rather than duplicated here.

---

## 1. Component Integration & Header Topology

Require `idf_cpp_ip` in your component or application `CMakeLists.txt` and include [`idf_cpp/net/ip_address.hpp`](../../components/idf_cpp_ip/include/idf_cpp/net/ip_address.hpp):

```cmake
idf_component_register(
    SRCS "app_main.cpp"
    REQUIRES idf_cpp_ip
)
```

| Header | Primary Abstractions | Zero-Leakage Guarantee |
| :--- | :--- | :--- |
| [`ip_address.hpp`](../../components/idf_cpp_ip/include/idf_cpp/net/ip_address.hpp) | `Ipv4Address`, `Ipv6Address`, `IpAddress`, `IpAddrType`, `LwipErrorCode`, `lwip_err_to_error()`, `lwip_err_to_status()`, `lwip_err_to_errno()`, `lwip_err_name()`, `kLwipIpv4Enabled`, `kLwipIpv6Enabled` | Isolates `lwip/*.h` and `esp_netif_ip_addr.h` strictly inside [`ip_address.cpp`](../../components/idf_cpp_ip/src/ip_address.cpp); **zero C macros (`htons`, `ntohl`, `s6_addr`, `INADDR_*`) leak into consumer TUs**. |

---

## 2. Byte Order, Memory Layout & LwIP / `esp_netif` Interop

### Value Types & Sizes

| Type | Size / Layout | Trivially Copyable | Default Value |
| :--- | :---: | :---: | :--- |
| **`Ipv4Address`** | `4 B` (`std::array<uint8_t, 4>`, `alignof == 1`) | Yes | `0.0.0.0` (`any()`) |
| **`Ipv6Address`** | `17 B` (`std::array<uint8_t, 16>` + `uint8_t zone`, `alignof == 1`) | Yes | `::` with `zone == 0` (`any()`) |
| **`IpAddress`** | `18 B` (tagged union of `Ipv4Address`/`Ipv6Address` + `IpAddrType`) | Yes | `0.0.0.0` (`IpAddrType::V4`) |

All three types are 100% `constexpr`-capable and perform **zero heap allocation**, **zero `<iostream>`**, and **zero `<format>`** (using integer `<charconv>` only).

### Host Order vs. Network Byte Order (Xtensa Little-Endian)
Xtensa ESP32/ESP32-S2/ESP32-S3 CPUs are **little-endian**. Understanding the two 32-bit integer conventions prevents byte-swapping bugs when bridging to LwIP or `esp_netif`:

1. **Network Byte Order (`to_network_u32()` / `from_network_u32()`, `to_network_u32_words()` / `from_network_u32_words()`):**
   - Stores octets directly in wire/memory order: for `192.168.1.10`, byte `0` is `192`, byte `1` is `168`, byte `2` is `1`, byte `3` is `10`.
   - On little-endian Xtensa, this produces the raw 32-bit word `0x0A01A8C0U` (`PP_HTONL(LWIP_MAKEU32(192, 168, 1, 10))` / `ESP_IP4TOADDR(192, 168, 1, 10)`).
   - **Matches `ip4_addr_t::addr`, `esp_ip4_addr_t::addr`, `in_addr::s_addr`, `ip6_addr_t::addr[4]`, `esp_ip6_addr_t::addr[4]`, and `in6_addr::un.u32_addr[4]` bit-for-bit.**
2. **Host Byte Order (`to_host_u32()` / `from_host_u32()`, `from_host_u32_words()`):**
   - Packs the first octet into the most significant bits: for `192.168.1.10`, `(192 << 24) | (168 << 16) | (1 << 8) | 10` = `0xC0A8010AU` (`ESP_IP4TOUINT32(192, 168, 1, 10)`).
   - Matches LwIP host-order constants (`IPADDR_LOOPBACK == 0x7F000001UL`, `INADDR_ANY == 0x00000000UL`, `INADDR_BROADCAST == 0xFFFFFFFFUL`) and `IPADDR6_INIT_HOST`.

### Direct C Struct Mapping (Checked by `static_assert` in `src/ip_address.cpp`)
Because `idf_cpp_ip` keeps LwIP/netif headers out of public `.hpp` files, downstream `.cpp` implementations (such as `idf_cpp_mdns` or `idf_cpp_net`) convert cleanly via raw words/bytes:

| C++26 Type | LwIP (`lwip/ip*_addr.h`) | `esp_netif` (`esp_netif_ip_addr.h`) | POSIX (`lwip/inet.h`) |
| :--- | :--- | :--- | :--- |
| **`Ipv4Address`** | `ip4_addr_t{.addr = v4.to_network_u32()}` | `esp_ip4_addr_t{.addr = v4.to_network_u32()}` | `in_addr{.s_addr = v4.to_network_u32()}` |
| **`Ipv6Address`** | `ip6_addr_t` (`addr[4] = to_network_u32_words()`, `zone = v6.zone()` when `LWIP_IPV6_SCOPES`) | `esp_ip6_addr_t` (`addr[4] = to_network_u32_words()`, `zone = v6.zone()`) | `in6_addr` (`un.u32_addr[4] = to_network_u32_words()`) |
| **`IpAddrType`** | `lwip_ip_addr_type` (`0`, `6`, `46`) | `ESP_IPADDR_TYPE_{V4,V6,ANY}` (`0`, `6`, `46`) | `AF_INET` / `AF_INET6` (mapped at socket layer) |

> [!NOTE]
> **Single-Stack `ip_addr_t` Layout:** In `lwip/ip_addr.h`, `ip_addr_t` is the tagged dual-stack union (`u_addr` + `type`) **only when both `CONFIG_LWIP_IPV4=y` and `CONFIG_LWIP_IPV6=y`**. When one protocol is disabled, `ip_addr_t` aliases `ip4_addr_t` or `ip6_addr_t` directly without a `.type` member. In contrast, `esp_ip_addr_t` and `idf_cpp::net::IpAddress` always keep their tagged dual-stack layout regardless of Kconfig.

---

## 3. Parsing, RFC 5952 Formatting & Validation Rules

### Strict Parsing (`parse()`)
All `parse()` functions are `constexpr` and return `idf_cpp::Result<T>` (`Error::invalid_arg()` on malformed input):

1. **`Ipv4Address::parse(std::string_view)`:**
   - Accepts strict dotted-decimal `"a.b.c.d"` (`0..255` per octet).
   - **Rejects octal ambiguity:** Leading zeros on multi-digit octets (e.g., `"01.2.3.4"`, `"192.168.00.1"`) are rejected (`"0"` as a single digit is valid).
   - Rejects leading/trailing whitespace, `+`/`-` signs, missing/extra dots, octets `> 255`, and trailing characters.
2. **`Ipv6Address::parse(std::string_view)` (RFC 4291 / RFC 5952 + Zone ID):**
   - Accepts 8 colon-separated 16-bit hex groups (`1..4` hex digits each, case-insensitive, leading zeros allowed within each 4-digit hextet).
   - Supports single `::` zero compression representing **one or more** zero hextets (`left_hextets + right_hextets <= 7`; `1:2:3:4::5:6:7:8` and multiple `::` such as `:::` or `2001::db8::1` are rejected).
   - Supports trailing embedded IPv4 dotted-quad (`::ffff:192.0.2.1`, `::192.0.2.1`, `64:ff9b::192.0.2.1`) strictly at the end of the address (`192.0.2.1::1` is rejected).
   - Supports optional numeric `%<zone>` suffix (`0..255`, e.g., `"fe80::1%3"`). Rejects empty `%`, non-numeric interface names (`%eth0`), and values `> 255`.
3. **`IpAddress::parse(std::string_view)`:**
   - Dispatches to `Ipv6Address::parse()` if `':'` is present, otherwise `Ipv4Address::parse()`.

### Canonical Formatting (`to_fixed_string()`, `to_string()`)
- **`Ipv4Address::to_fixed_string()`** returns `core::FixedString<16>` (`kIpv4AddrStrLenMax == 16`).
- **`Ipv6Address::to_fixed_string()`** returns `core::FixedString<46>` (`kIpv6AddrStrLenMax == 46`) using **RFC 5952 canonical lowercase compression**:
  1. Hex digits are always lowercase (`a`–`f`), with no leading zeros per hextet (`0` renders as `"0"`).
  2. Compresses only the **longest** run of **2 or more** consecutive zero hextets (`2001:db8:0:1:1:1:1:1` is never compressed).
  3. On equal-length zero-run ties, compresses the **leftmost** run (`2001:db8:0:0:1:0:0:1` → `2001:db8::1:0:0:1`).
  4. IPv4-mapped addresses (`::ffff:0:0/96`) format as `::ffff:a.b.c.d` (RFC 5952 §5 mixed notation, lowercase, matching `Ipv6Address::parse()` round-trips).
  5. Non-zero zones (`zone() != 0`) append `%<zone>` (e.g., `fe80::1%3`).
- **`to_string(std::span<char> buf)`** writes into a caller-supplied buffer including the trailing `'\0'`, returning `std::string_view` over the written address on success, `Error::invalid_size()` if `buf` is too small for `len + 1` bytes, or `Error::invalid_arg()` if `buf.data() == nullptr` on a non-empty span.

---

## 4. IPv6 Scopes & Zone IDs (`RFC 4007`)

In ESP-IDF's multi-interface LwIP configuration (`LWIP_IPV6_SCOPES == 1` when `LWIP_IPV6 && !LWIP_SINGLE_NETIF`), scoped IPv6 addresses carry a numeric 8-bit zone index (`0 == IP6_NO_ZONE`, non-zero = interface index `netif_get_index(netif)`):

- **Scoped addresses (`is_scoped() == true`):** Link-local unicast (`fe80::/10`) and RFC 4291 interface-local / link-local multicast flag variants `ff[0-7]1::/16` and `ff[0-7]2::/16` (matching LwIP's `0xff8f0000` mask).
- **Unscoped addresses:** Global unicast (`2000::/3`), unique-local (`fc00::/7`), loopback (`::1`), unspecified (`::`), and global multicast should keep `zone() == 0`.
- **Comparison semantics:** `Ipv6Address::operator==` and `operator<=>` compare both `octets()` and `zone()` (matching `ip6_addr_eq()`). Use `equals_zoneless(other)` to compare only the 128-bit address (matching `ip6_addr_zoneless_eq()`). Use `with_zone(z)` / `without_zone()` to derive zoned/un-zoned copies immutably.

---

## 5. LwIP Error Bridging (`lwip/err.h`)

`LwipErrorCode` mirrors all 17 constants of `err_enum_t` (`ERR_OK = 0` .. `ERR_ARG = -16`) and satisfies `idf_cpp::core::DomainErrorConvertible`:

| `LwipErrorCode` / `err_t` | Value | `lwip_err_to_error()` | `lwip_err_name()` | `lwip_err_to_errno()` |
| :--- | :---: | :--- | :--- | :--- |
| `Ok` (`ERR_OK`) | `0` | `Error::ok()` | `"ERR_OK"` | `0` |
| `Mem` (`ERR_MEM`) | `-1` | `Error::no_mem()` | `"ERR_MEM"` | `ENOMEM` |
| `Buf` (`ERR_BUF`) | `-2` | `Error::no_mem()` | `"ERR_BUF"` | `ENOBUFS` |
| `Timeout` (`ERR_TIMEOUT`) | `-3` | `Error::timeout()` | `"ERR_TIMEOUT"` | `EWOULDBLOCK` |
| `Rte` (`ERR_RTE`) | `-4` | `Error::fail()` | `"ERR_RTE"` | `EHOSTUNREACH` |
| `InProgress` (`ERR_INPROGRESS`) | `-5` | `Error::not_finished()` | `"ERR_INPROGRESS"` | `EINPROGRESS` |
| `Val` (`ERR_VAL`) | `-6` | `Error::invalid_arg()` | `"ERR_VAL"` | `EINVAL` |
| `WouldBlock` (`ERR_WOULDBLOCK`) | `-7` | `Error::timeout()` | `"ERR_WOULDBLOCK"` | `EWOULDBLOCK` |
| `Use` (`ERR_USE`) | `-8` | `Error::invalid_state()` | `"ERR_USE"` | `EADDRINUSE` |
| `Already` (`ERR_ALREADY`) | `-9` | `Error::invalid_state()` | `"ERR_ALREADY"` | `EALREADY` |
| `IsConn` (`ERR_ISCONN`) | `-10` | `Error::invalid_state()` | `"ERR_ISCONN"` | `EISCONN` |
| `Conn` (`ERR_CONN`) | `-11` | `Error::invalid_state()` | `"ERR_CONN"` | `ENOTCONN` |
| `If` (`ERR_IF`) | `-12` | `Error::fail()` | `"ERR_IF"` | `-1` |
| `Abrt` (`ERR_ABRT`) | `-13` | `Error::fail()` | `"ERR_ABRT"` | `ECONNABORTED` |
| `Rst` (`ERR_RST`) | `-14` | `Error::fail()` | `"ERR_RST"` | `ECONNRESET` |
| `Clsd` (`ERR_CLSD`) | `-15` | `Error::invalid_state()` | `"ERR_CLSD"` | `ENOTCONN` |
| `Arg` (`ERR_ARG`) | `-16` | `Error::invalid_arg()` | `"ERR_ARG"` | `EIO` |

`lwip_err_name()` works even when `CONFIG_LWIP_DEBUG=n` (whereas raw C `lwip_strerr()` collapses to `""` without debug mode).

---

## 6. Multi-SoC Matrix (`esp32` / `esp32s2` / `esp32s3`)

| Feature / Property | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Verification Status (`ADR-008`)** | `Compile-verified [S1]` | `Compile-verified [S1]` | `Compile-verified [S1]` | Pending Wave 1B.3 Unity mirror + QEMU/HIL |
| **CPU Endianness** | Little-endian | Little-endian | Little-endian | Checked via `static_assert(std::endian::native == std::endian::little)` |
| **Address Types (`Ipv4`/`Ipv6`/`IpAddress`)** | Full | Full | Full | Pure C++26 `constexpr` value types; available even if stack IPv4/IPv6 is disabled |
| **LwIP / `esp_netif` Layout Parity** | Full | Full | Full | Identical `ip4_addr_t` / `ip6_addr_t` / `esp_ip*_addr_t` ABI |

---

## 7. Complete `sdkconfig` (`CONFIG_LWIP_*`) Reference

| Option | Default | Effect on `idf_cpp::net` & LwIP Stack |
| :--- | :---: | :--- |
| `CONFIG_LWIP_ENABLE` | `y` | Enables the LwIP TCP/IP stack on ESP targets (`n` on Linux host target). |
| `CONFIG_LWIP_IPV4` | `y` | `kLwipIpv4Enabled`; enables IPv4 stack in LwIP (`n` saves ~26 KB Flash / ~6 KB runtime RAM). |
| `CONFIG_LWIP_IPV6` | `y` | `kLwipIpv6Enabled`; enables IPv6 stack in LwIP (`n` saves ~39 KB Flash / ~7 KB runtime RAM). Note `Ipv6Address` remains usable as a value type even when `n`. |
| `CONFIG_LWIP_IPV6_AUTOCONFIG` | `n` | Enables IPv6 SLAAC (RFC 4862) Router Advertisement autoconfiguration globally across interfaces. |
| `CONFIG_LWIP_IPV6_DHCP6` | `n` | Enables stateless DHCPv6 (RFC 8415; requires `CONFIG_LWIP_IPV6_AUTOCONFIG=y`). |
| `CONFIG_LWIP_IPV6_NUM_ADDRESSES` | `3` | Maximum IPv6 addresses assigned per `netif` (slot 0 is typically link-local). |
| `CONFIG_LWIP_IPV6_DUP_DETECT_ATTEMPTS` | `1` | Duplicate Address Detection (DAD) NS probes (`0..7`). |
| `CONFIG_LWIP_ND6` | `y` | Enables Neighbor Discovery Protocol for IPv6. |
| `CONFIG_LWIP_MAX_SOCKETS` | `10` | Maximum concurrent BSD/Netconn sockets (`1..253`). |
| `CONFIG_LWIP_DNS_SUPPORT_MDNS_QUERIES` | `y` | Enables `.local` mDNS resolution via `gethostbyname()`. |
| `CONFIG_LWIP_CHECK_THREAD_SAFETY` | `n` | Asserts LwIP core locking/task ownership on non-socket LwIP API calls. |
| `CONFIG_LWIP_DEBUG` | `n` | Enables LwIP debug logging and `lwip_strerr()` string table (`idf_cpp::net::lwip_err_name()` works regardless). |

---

## 8. Idiomatic C++26 Recipes

### Compile-Time Parsing, Subnet Checking & Zero-Heap Formatting
```cpp
#include <array>
#include "idf_cpp/net/ip_address.hpp"

inline constexpr auto kGateway = idf_cpp::net::Ipv4Address{192U, 168U, 4U, 1U};
inline constexpr auto kNetmask = idf_cpp::net::Ipv4Address{255U, 255U, 255U, 0U};

idf_cpp::Status format_peer_ip(std::string_view input) noexcept {
    auto ip_res = idf_cpp::net::IpAddress::parse(input);
    if (!ip_res) {
        return std::unexpected(ip_res.error());
    }

    if (const auto v4 = ip_res->as_v4()) {
        if (!v4->is_in_subnet(kGateway, kNetmask)) {
            return std::unexpected(idf_cpp::Error::invalid_arg());
        }
    }

    std::array<char, idf_cpp::net::kIpv6AddrStrLenMax> buf{};
    auto str_res = ip_res->to_string(buf);
    if (!str_res) {
        return std::unexpected(str_res.error());
    }
    // Use *str_res or ip_res->to_fixed_string().c_str() with zero heap allocation
    return {};
}
```

### Bridging `Ipv4Address` / `Ipv6Address` to `esp_ip_addr_t` Inside Driver `.cpp` Files
```cpp
#include "esp_netif_ip_addr.h"
#include "idf_cpp/net/ip_address.hpp"

esp_ip_addr_t to_esp_ip_addr(const idf_cpp::net::IpAddress &addr) noexcept {
    esp_ip_addr_t out{};
    if (const auto v4 = addr.as_v4()) {
        out.type = ESP_IPADDR_TYPE_V4;
        out.u_addr.ip4.addr = v4->to_network_u32();
    } else if (const auto v6 = addr.as_v6()) {
        out.type = ESP_IPADDR_TYPE_V6;
        const auto words = v6->to_network_u32_words();
        for (std::size_t i = 0; i < 4U; ++i) {
            out.u_addr.ip6.addr[i] = words[i];
        }
        out.u_addr.ip6.zone = v6->zone();
    }
    return out;
}
```
