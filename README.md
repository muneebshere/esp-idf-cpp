# `esp-idf-cpp`

**Zero-overhead, memory-safe C++26 components for ESP-IDF v6.1+.**

[![CI](https://github.com/muneebshere/esp-idf-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/muneebshere/esp-idf-cpp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![ESP-IDF](https://img.shields.io/badge/ESP--IDF-v6.1%2B-E7352C.svg)](https://docs.espressif.com/projects/esp-idf/en/v6.1/)
[![C++26](https://img.shields.io/badge/C%2B%2B-gnu%2B%2B26-00599C.svg)](docs/DECISIONS.md#adr-003-c26-runtime-baseline--fno-exceptions--fno-rtti--optional-layer-2-idf_cppasync)
[![Status](https://img.shields.io/badge/Status-Experimental%200.3.2-orange.svg)](docs/ROADMAP.md)

> [!NOTE]
> **Pre-1.0 Experimental (`0.x`):** APIs may change across `0.x` releases. The 12 domain components shipped in `0.3.2` (plus the `idf_cpp` umbrella) are implemented, documented, and tested today; the remaining ESP-IDF surface is actively tracked on the [Roadmap](docs/ROADMAP.md).
>
> **Distinct from `espressif/esp-idf-cxx`:** `esp-idf-cpp` uses `namespace idf_cpp` (`#include "idf_cpp/..."`) rather than `namespace idf`, so both libraries can coexist in the same project without symbol or ODR collisions.

---

## Why `esp-idf-cpp`?

- **Zero-Overhead `-fno-exceptions -fno-rtti`:** Built around `std::expected<T, idf_cpp::Error>` (`Result<T>` / `Status`), move-only RAII handles, `std::span`, `std::chrono`, and `zstring_view` — no exceptions, RTTI, or `<iostream>`/`<format>` bloat (`idf_cpp_core` adds ~800 B linked; all 12 libraries combined total ~87.4 KiB Flash and +201 B IRAM).
- **Hardware & Lifetime Safety by Construction:** Eliminates Flash-vtable crashes in `IRAM_ATTR` ISRs (non-virtual `IsrCallback` vs. `TaskCallback`), null-termination bugs (`zstring_view`), parent–child teardown races (`ParentAnchor` / `ChildHandle`), and out-of-order C++26 designated initializers.
- **Modular Registry Components:** Install only the domains you need (`muneebshere/idf_cpp_ota`, `muneebshere/idf_cpp_prov`, …) or pull the core/networking umbrella (`muneebshere/idf_cpp`).
- **Self-Contained Docs & Mirrored Tests:** Every shipped component includes a standalone [API guide](docs/api/core.md) and a Unity C++26 test suite mirrored from ESP-IDF's own `test_apps/`.

## Quick Taste

```cpp
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/ota/ota.hpp"
#include "idf_cpp/timer/timer.hpp"

using namespace std::chrono_literals;

idf_cpp::Result<idf_cpp::timer::HighResTimer> start_heartbeat() noexcept {
    // 1. Inspect the active OTA partition without raw pointers or exceptions
    auto running = idf_cpp::ota::BootPartitionInfo::running_partition();
    IDF_CPP_RETURN_IF_ERROR(running);
    idf_cpp::log::info("boot", "Running from %.*s",
                       static_cast<int>(running->label().size()), running->label().data());

    // 2. Create a move-only RAII timer (stops & cleans up automatically on drop)
    auto timer = idf_cpp::timer::HighResTimer::create(
        {.name = "heartbeat"},
        []() noexcept { idf_cpp::log::info("hb", "tick"); });
    IDF_CPP_RETURN_IF_ERROR(timer);
    IDF_CPP_RETURN_IF_ERROR(timer->start_periodic(1s));
    return timer;
}
```

## Installation

### Requirements
- **ESP-IDF:** `v6.1+`
- **Compiler:** Xtensa GCC `15.2.0+` with `-std=gnu++26 -fno-exceptions -fno-rtti` (enabled in your project `CMakeLists.txt` or `sdkconfig.defaults`: `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, `CONFIG_COMPILER_CXX_RTTI=n`)
- **Targets:** `esp32`, `esp32s2`, `esp32s3` (see [Target Policy](docs/ROADMAP.md#target-soc-policy))

### ESP Component Registry (Recommended)

Add the umbrella component (or individual domain components like `muneebshere/idf_cpp_ota`):

```bash
idf.py add-dependency "muneebshere/idf_cpp^0.3.2"
```

### Git Dependency

In your component's `idf_component.yml`:

```yaml
dependencies:
  muneebshere/idf_cpp_core:
    version: "^0.3.2"
    git: https://github.com/muneebshere/esp-idf-cpp.git
    path: components/idf_cpp_core
```

And in your root `CMakeLists.txt`, ensure C++26 is enabled (`set(CMAKE_CXX_STANDARD 26)`). See [`examples/`](examples/) for runnable minimal projects.

## Available Today (`0.3.2`)

Every shipped component follows our 3-tier verification reporting — **we never claim hardware parity for compile-only targets**:

| Component | Namespace / Header | Scope | Verification Tier | Docs |
| :--- | :--- | :--- | :--- | :--- |
| `idf_cpp_core` | `idf_cpp::core` (`idf_cpp/core/core.hpp`) | `Error`/`Result`/`Status`, RAII handles, typestate FSM, `IsrCallback`, `zstring_view`, Log | `HIL [S0]` · `QEMU` · `Compile [S1]` | [core.md](docs/api/core.md) |
| `idf_cpp_event` | `idf_cpp::event` (`idf_cpp/event/event.hpp`) | Typed `EventLoop`, `DefaultEventLoop`, scoped `EventSubscription` | `HIL [S0]` · `QEMU` · `Compile [S1]` | [event.md](docs/api/event.md) |
| `idf_cpp_timer` | `idf_cpp::timer` (`idf_cpp/timer/timer.hpp`) | `HighResTimer` (Task & ISR), `SteadyClock` (`std::chrono`) | `HIL [S0]` · `QEMU` · `Compile [S1]` | [timer.md](docs/api/timer.md) |
| `idf_cpp_sec` | `idf_cpp::sec` (`idf_cpp/sec/sec.hpp`) | Bounded PSA Crypto, `SecretBuffer`, HW locks, NVS encryption | `HIL [S0]` · `QEMU` · `Compile [S1]` | [sec.md](docs/api/sec.md) |
| `idf_cpp_tls` | `idf_cpp::tls` (`idf_cpp/tls/tls.hpp`) | `TlsClientSession`/`TlsServerSession`, `CrtBundle`, image verify | `HIL [S0]` · `QEMU` · `Compile [S1]` | [tls.md](docs/api/tls.md) |
| `idf_cpp_partition` | `idf_cpp::storage` (`idf_cpp/storage/partition.hpp`) | Partition discovery, bounds-checked R/W/erase, mmap RAII | `HIL [S0]` · `QEMU` · `Compile [S1]` | [partition.md](docs/api/partition.md) |
| `idf_cpp_http` | `idf_cpp::http` (`idf_cpp/http/http.hpp`) | `HttpServer`, `HttpsServer`, `HttpClient`, TCP/SSL/WS/SOCKS transports | `HIL [S0]` · `QEMU` · `Compile [S1]` | [http.md](docs/api/http.md) |
| `idf_cpp_ota` | `idf_cpp::ota` (`idf_cpp/ota/ota.hpp`) | Pull `HttpsOtaClient`, push `OtaUpdateSession`, dual-slot rollback | `HIL [S0]` · `QEMU` · `Compile [S1]` | [ota.md](docs/api/ota.md) |
| `idf_cpp_ip` | `idf_cpp::net` (`idf_cpp/net/ip_address.hpp`) | `constexpr` `Ipv4Address`/`Ipv6Address`/`IpAddress`, lwIP adapters | `HIL [S0]` · `QEMU` · `Compile [S1]` | [ip.md](docs/api/ip.md) |
| `idf_cpp_mdns` | `idf_cpp::mdns` (`idf_cpp/mdns/mdns.hpp`) | `ServiceDaemon`, scoped services, browse/query (`espressif/mdns`) | `HIL [S0]` · `QEMU` · `Compile [S1]` | [mdns.md](docs/api/mdns.md) |
| `idf_cpp_nimble` | `idf_cpp::bt::nimble` (`idf_cpp/bt/nimble/nimble.hpp`) | Typestate `HostSession`, `UniqueMbuf`, GAP service, `NvsBondStore` | `HIL [S0]` · `QEMU` · `Compile [S1]` | [nimble.md](docs/api/nimble.md) |
| `idf_cpp_prov` | `idf_cpp::prov` (`idf_cpp/prov/prov.hpp`) | Modular `protocomm` + BLE/SoftAP/HTTP/Console provisioning | `HIL [S0]` · `QEMU` · `Compile [S1]` | [prov.md](docs/api/prov.md) |
| `idf_cpp` | `idf_cpp/idf_cpp.hpp` | Umbrella meta-component (non-BLE/mDNS core & net stack) | `HIL [S0]` · `QEMU` · `Compile [S1]` | — |

- **`HIL [S0]`:** Tested on physical classic `esp32` (`272 Tests, 0 Failures`).
- **`QEMU`:** Tested under `qemu-xtensa` (`esp32` `272/272`; partial `esp32s3`).
- **`Compile [S1]`:** Verified with strict `xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` and `clang-tidy` (not yet hardware-tested on S1).

## Roadmap Overview

- **Now (`0.3.x`):** Stabilize the 12 shipped components, registry packaging, and CI verification.
- **Next (`0.4.x`):** System & RTOS foundations (`sys`, `efuse`, `console`, `rtos`, `mem`/`dma`, `pm`/`sleep`), storage (`nvs`, `vfs`, `spiffs`, `fatfs`), and core peripherals (`gpio`, `adc`, `uart`, `i2c`, `spi`, `ledc`, `rmt`).
- **Later (`0.5.x+`):** `wifi`, `netif`/`eth`/sockets, remaining protocols (`mqtt`, `sntp`), full BLE GATT/Mesh, cross-domain seam freeze, and optional `idf_cpp::async` coroutine layer.

See the full domain-by-domain breakdown in [docs/ROADMAP.md](docs/ROADMAP.md).

## Documentation & Contributing

- **[Full Roadmap (`docs/ROADMAP.md`)](docs/ROADMAP.md)** — Complete ESP-IDF v6.1 domain status, target SoC policy, and milestones.
- **[API References (`docs/api/`)](docs/api/core.md)** — Self-contained developer guides for every shipped domain.
- **[Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)** — Toolchain setup, build/lint commands, coding standards, and PR checklist.
- **[Architecture Decisions (`docs/DECISIONS.md`)](docs/DECISIONS.md)** — Design rationale (`ADR-001`–`ADR-015`).
- **[Security Policy (`SECURITY.md`)](SECURITY.md)** — Private vulnerability reporting.

## License

Released under the [MIT License](LICENSE).
