# `idf_cpp_ip`

Zero-allocation `constexpr` IPv4/IPv6 address value types and lwIP / `esp_netif` adapters for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_ip^0.3.2"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Header & Key Types

Header: `#include "idf_cpp/net/ip_address.hpp"` (namespace `idf_cpp::net`).

- `Ipv4Address` — `constexpr` IPv4 value type with parsing, formatting, loopback/multicast/private classification, and `esp_ip4_addr_t` conversions.
- `Ipv6Address` — `constexpr` IPv6 value type with zone ID support and `esp_ip6_addr_t` conversions.
- `IpAddress` — dual-stack tagged value type (`Ipv4Address` / `Ipv6Address`) with zero heap allocation.

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [IP API Guide (`docs/api/ip.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/ip.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
