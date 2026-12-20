# `idf_cpp_mdns`

Non-throwing RAII facade over `espressif/mdns` with scoped services, browse handles, and TXT builders for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_mdns^0.3.2"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Header & Key Types

Header: `#include "idf_cpp/mdns/mdns.hpp"` (namespace `idf_cpp::mdns`).

- `ServiceDaemon` — move-only RAII lifecycle guard for `mdns_init()` / `mdns_free()`, hostname/instance configuration, and service registration.
- Scoped service announcements, TXT record builders, and typed browse/query results integrated with `idf_cpp::net::IpAddress`.

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [mDNS API Guide (`docs/api/mdns.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/mdns.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
