# `idf_cpp` — `esp-idf-cpp` Umbrella Component

Umbrella C++26 meta-component for **ESP-IDF v6.1+**, re-exporting the core, event, timer, security, TLS, partition, HTTP, OTA, and IP libraries from [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp) through a single header (`#include "idf_cpp/idf_cpp.hpp"`).

> **Distinct from `espressif/esp-idf-cxx`:** All symbols live in `namespace idf_cpp` (`#include "idf_cpp/..."`), allowing coexistence with `namespace idf` without ODR collisions.

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp^0.3.3"
```

Requirements:
- **ESP-IDF:** `v6.1+`
- **C++ standard:** `-std=gnu++26` (`set(CMAKE_CXX_STANDARD 26)` in your project `CMakeLists.txt`)
- **Runtime:** `CONFIG_COMPILER_CXX_EXCEPTIONS=n` and `CONFIG_COMPILER_CXX_RTTI=n` (zero-overhead `std::expected`-based error handling)

## Included Components

| Component | Header | Summary |
| :--- | :--- | :--- |
| `muneebshere/idf_cpp_core` | `idf_cpp/core/core.hpp` | `Error`/`Result<T>`/`Status`, RAII handles, typestate FSM, `IsrCallback`, `zstring_view`, `log` |
| `muneebshere/idf_cpp_event` | `idf_cpp/event/event.hpp` | Typed `EventLoop`, `DefaultEventLoop`, UAF-safe `EventSubscription` |
| `muneebshere/idf_cpp_timer` | `idf_cpp/timer/timer.hpp` | `HighResTimer` (Task & ISR), `std::chrono` `SteadyClock` |
| `muneebshere/idf_cpp_sec` | `idf_cpp/sec/sec.hpp` | Bounded PSA Crypto, zeroizing `SecretBuffer`, HW locks, NVS encryption |
| `muneebshere/idf_cpp_tls` | `idf_cpp/tls/tls.hpp` | `TlsClientSession`/`TlsServerSession`, `CrtBundle`, image verification |
| `muneebshere/idf_cpp_partition` | `idf_cpp/storage/partition.hpp` | Partition discovery, bounds-checked R/W/erase, mmap RAII |
| `muneebshere/idf_cpp_http` | `idf_cpp/http/http.hpp` | `HttpServer`, `HttpsServer`, `HttpClient`, TCP/SSL/WS/SOCKS transports |
| `muneebshere/idf_cpp_ota` | `idf_cpp/ota/ota.hpp` | Pull `HttpsOtaClient`, push `OtaUpdateSession`, dual-slot rollback |
| `muneebshere/idf_cpp_ip` | `idf_cpp/net/ip_address.hpp` | `constexpr` `Ipv4Address`/`Ipv6Address`/`IpAddress`, lwIP adapters |

Optional components (add separately if needed, automatically re-exported by `idf_cpp/idf_cpp.hpp` when present):
- `muneebshere/idf_cpp_mdns` — `espressif/mdns` RAII wrapper
- `muneebshere/idf_cpp_nimble` — Typestate NimBLE host, `UniqueMbuf`, GAP service, NVS bond store
- `muneebshere/idf_cpp_prov` — Modular `protocomm` & Wi-Fi provisioning (BLE/SoftAP/HTTP/Console)

## Quick Example

```cpp
#include "idf_cpp/idf_cpp.hpp"

using namespace std::chrono_literals;

idf_cpp::Result<idf_cpp::timer::HighResTimer> start_heartbeat() noexcept {
    auto running = idf_cpp::ota::BootPartitionInfo::running_partition();
    IDF_CPP_RETURN_IF_ERROR(running);
    idf_cpp::log::info("boot", "Running from %.*s",
                       static_cast<int>(running->label().size()), running->label().data());

    auto timer = idf_cpp::timer::HighResTimer::create(
        {.name = "heartbeat"},
        []() noexcept { idf_cpp::log::info("hb", "tick"); });
    IDF_CPP_RETURN_IF_ERROR(timer);
    IDF_CPP_RETURN_IF_ERROR(timer->start_periodic(1s));
    return timer;
}
```

## Targets & Verification

| Target | Verification Tier |
| :--- | :--- |
| `esp32` | `HIL-verified` (physical hardware, 272/272 Unity tests) · `QEMU-verified` |
| `esp32s2`, `esp32s3` | `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`) |

## Documentation & Links

- [Project README](https://github.com/muneebshere/esp-idf-cpp#readme)
- [Full Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md)
- [API Guides](https://github.com/muneebshere/esp-idf-cpp/tree/main/docs/api)
- [Architecture Decisions](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/DECISIONS.md)
- [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
