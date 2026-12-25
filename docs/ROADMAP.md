# `esp-idf-cpp` Roadmap

`esp-idf-cpp` aims to cover the full public ESP-IDF v6.1+ C API surface (`146` components, `526` active S1 public headers across `20` domain chunks plus curated third-party surfaces) with zero-overhead, `-fno-exceptions -fno-rtti` C++26 wrappers.

> [!NOTE]
> `esp-idf-cpp` is currently **pre-1.0 (`0.3.3`)**. Components marked **Shipped** are usable today and verified under the tiers below; **In Progress** and **Planned** domains are scheduled across upcoming `0.x` milestones.

---

## Target SoC Policy

- **Active Target Scope:** `esp32` (`S0`), `esp32s2` (`S1`), and `esp32s3` (`S1`).
- **Cross-Chip Polyfills:** Seven unified abstractions bridge hardware differences across `S0` and `S1` (`PinBundle`, `SignalRoute`, `ParallelTxStream`, `AnalogOutput`, `AsyncMemcpy`, PSA `Signer`/`MacEngine`, and `RmtProtocolEncoder`).
- **Deferred Targets (`S2`–`S4`):** RISC-V and newer targets (`esp32c2`, `esp32c3`, `esp32c5`, `esp32c6`, `esp32h2`, `esp32p4`, etc.) and target-exclusive peripherals (ETM, PARLIO, CAM/ISP/JPEG, LP-Core, OpenThread/IEEE 802.15.4, BLE Audio/ISO) are deferred until S0/S1 coverage matures, while keeping `SOC_*_SUPPORTED` capability concepts extensible.

### Verification Tiers

Every component reports what has actually been verified:
- **`HIL-verified [S0]`:** Built and executed on physical classic `esp32` hardware (`272 Tests, 0 Failures`).
- **`QEMU-verified`:** Executed under `qemu-xtensa` (`esp32` and partial `esp32s3` coverage).
- **`Compile-verified [S1]`:** Verified with strict `xtensa-esp32s2-elf-g++` / `xtensa-esp32s3-elf-g++` (`-std=gnu++26 -Wall -Wextra -Werror`) and `clang-tidy`, without physical S1 hardware runs yet.

---

## Milestones (Now / Next / Later)

### Now — `0.3.x` (Shipped Foundation & Connected Firmware Stack)
Deliver and stabilize the core primitives and full provisioning, security, TLS, HTTP/HTTPS, OTA, and mDNS stack:
- `idf_cpp_core`, `idf_cpp_event`, `idf_cpp_timer`
- `idf_cpp_sec`, `idf_cpp_tls`, `idf_cpp_partition`, `idf_cpp_http`, `idf_cpp_ota`, `idf_cpp_ip`, `idf_cpp_mdns`
- `idf_cpp_nimble` (host lifecycle, buffers, GAP service, NVS bonds), `idf_cpp_prov` (modular `protocomm` + BLE/SoftAP/HTTP/Console)
- Umbrella `idf_cpp` package, ESP Component Registry publishing, CI gates, and runnable `examples/`.

### Next — `0.4.x` (System, RTOS, Storage & Core Peripherals)
- **System & RTOS:** `idf_cpp_sys` (`clk_tree`, `task_wdt`, `app_desc`, stdio/debug), `idf_cpp_efuse`, `idf_cpp_console`, `idf_cpp_rtos` (`Task`, `Queue`, `Semaphore`, `Mutex`, `EventGroup`, `StreamBuffer`, `RingBuffer`, `pthread` adapter), `idf_cpp_mem`/`dma` (PSRAM, heap caps, cache-aligned DMA buffers & `AsyncMemcpy`), `idf_cpp_pm` (power management, sleep, interrupts, ULP).
- **Storage:** `idf_cpp_nvs`, `idf_cpp_vfs`, `idf_cpp_fatfs`, `idf_cpp_spiffs`, `idf_cpp_sdmmc` (building on `idf_cpp_partition`).
- **Core Peripherals:** `idf_cpp_gpio` (`PinBundle` polyfill), `idf_cpp_adc` (`AnalogOutput` polyfill), `idf_cpp_uart`, `idf_cpp_i2c`, `idf_cpp_spi`.

### Later — `0.5.x+` (Networking, Wi-Fi, Full BLE & Optional Async Facade)
- **Peripherals & Media:** `idf_cpp_pwm` (`LEDC`, `MCPWM`, `PCNT`, `RmtProtocolEncoder`), `idf_cpp_media` (`I2S`, `LCD` / `ParallelTxStream`).
- **Wi-Fi & Networking:** `idf_cpp_wifi` (`STA`/`AP`, Mesh, ESP-NOW, NAN/DPP/SmartConfig), `idf_cpp_net` (`esp_netif`, Ethernet, LwIP socket wrappers), `idf_cpp_mqtt`, `idf_cpp_sntp`, `idf_cpp_local_ctrl`.
- **Bluetooth Completion:** NimBLE GATT server/client builders, Bluedroid BLE & Classic/HID hosts, ESP-BLE-Mesh v1.0/v1.1.
- **Cross-Domain Seam Freeze & `1.0` Prep:** Lock the 6 cross-domain seam headers (`DMA`, `EventLoop`, `Netif`, `VFS`, `Security`, `PM/Intr`), complete full-repo parity audits, and layer an optional `idf_cpp::async` coroutine/sender facade strictly above Layer-1 drivers.

---

## Domain Status Matrix

| Domain | Components / Scope | Status | Verification Tier | Notes |
| :--- | :--- | :---: | :--- | :--- |
| **Core Primitives** | `idf_cpp_core` (`Error`, `Result`, handles, `IsrCallback`, `Log`) | **Shipped** | `HIL [S0]` · `QEMU` · `Compile [S1]` | ~803 B linked |
| **Events & Timers** | `idf_cpp_event`, `idf_cpp_timer` | **Shipped** | `HIL [S0]` · `QEMU` · `Compile [S1]` | Task & ISR timers |
| **Security & TLS** | `idf_cpp_sec` (PSA Crypto, zeroizing buffers), `idf_cpp_tls` | **Shipped** | `HIL [S0]` · `QEMU` · `Compile [S1]` | Non-destructive PSA init |
| **HTTP / HTTPS** | `idf_cpp_http` (Server, HTTPS Server, Client, TCP/SSL/WS/SOCKS) | **Shipped** | `HIL [S0]` · `QEMU` · `Compile [S1]` | — |
| **Partitions & OTA** | `idf_cpp_partition`, `idf_cpp_ota` (Pull + Push + Rollback) | **Shipped** | `HIL [S0]` · `QEMU` · `Compile [S1]` | Zero-pre-erase push OTA |
| **IP & mDNS** | `idf_cpp_ip`, `idf_cpp_mdns` (`espressif/mdns`) | **Shipped** | `HIL [S0]` · `QEMU` · `Compile [S1]` | `constexpr` IPv4/IPv6 |
| **BLE & Provisioning** | `idf_cpp_nimble` (lifecycle/buffers/bonds), `idf_cpp_prov` | **Shipped** | `HIL [S0]` · `QEMU` · `Compile [S1]` | Modular `protocomm` |
| **Sys / eFuse / Console / RTOS** | `sys`, `efuse`, `console`, core `rtos` headers | **In Progress** | Header drafts parked | Next up after `0.3.3` |
| **Memory, DMA & Power** | Heap caps, PSRAM, cache, GDMA, PM, sleep, WDT, ULP | **Planned** | — | Includes `AsyncMemcpy` polyfill |
| **GPIO, Analog & Serial Buses** | GPIO, ADC/DAC/Touch, UART, I2C, SPI, OneWire | **Planned** | — | Includes `PinBundle`/`SignalRoute` |
| **Waveforms, Audio & Display** | LEDC, MCPWM, PCNT, RMT, I2S, LCD | **Planned** | — | Includes `RmtProtocolEncoder`, `ParallelTxStream` |
| **Storage & VFS** | NVS, VFS, FatFS, SPIFFS, SD/MMC, Wear Levelling | **Planned** | — | Builds on `idf_cpp_partition` |
| **Wi-Fi, Netif, Eth & Protocols** | Wi-Fi, ESP-NOW, Mesh, Netif, Ethernet, Sockets, MQTT, SNTP | **Planned** | — | Builds on `idf_cpp_ip` / `idf_cpp_tls` |
| **Full BLE / Classic BT / Mesh** | NimBLE GATT builders, Bluedroid BLE/Classic/HID, BLE Mesh | **Planned** | — | Builds on `idf_cpp_nimble` |
| **Layer-2 Coroutines** | Optional `idf_cpp::async` sender/coroutine facade | **Planned** | — | Strictly above Layer 1 |
| **RISC-V & S2–S4 Targets** | `esp32c3`/`c6`/`h2`/`p4`, ETM, PARLIO, LP-Core, OpenThread | **Deferred** | — | `SOC_*_SUPPORTED` extensible |

---

## Non-Goals

- **No Exceptions or RTTI:** `-fno-exceptions -fno-rtti` is a hard requirement across all Layer-1 components.
- **No Mandatory Coroutines in Drivers:** Layer-1 hardware drivers remain callback/RAII-based with deterministic lifetimes.
- **No `<iostream>` or Mandatory `<format>`:** `idf_cpp::log::fmt` (`log_format.hpp`) remains strictly opt-in due to ~350 KiB Flash overhead.
- **No Shadow Manager Tasks:** Components like `idf_cpp_prov` expose composable building blocks without spawning hidden background state machines that conflict with application orchestration.

---

## Appendix: Internal Development Phase Mapping

For contributors reading [Architecture Decisions (`docs/DECISIONS.md`)](DECISIONS.md) or the archived planning notes in `docs/internal/`:

| Public Milestone | Internal Phase / Stage | Scope |
| :--- | :--- | :--- |
| `0.1.0` | **Phase 0 + Phase 1** | Full ESP-IDF v6.1 surface manifest (`146` components), Layer-C 518-header gate (`ADR-010`), Core Charter, `idf_cpp_core` |
| `0.2.0` | **Stage 1A (`ADR-015`)** | `idf_cpp_event`, `idf_cpp_timer`, `idf_cpp_nimble`, `idf_cpp_http` (server slice), `idf_cpp_prov` |
| `0.3.3` *(current)* | **Stage 1B (`ADR-015`)** | `idf_cpp_sec`, `idf_cpp_tls`, `idf_cpp_partition`, `idf_cpp_http` (client/HTTPS/mTLS `user_cb`/transports), `idf_cpp_ota`, `idf_cpp_ip`, `idf_cpp_mdns`, umbrella `idf_cpp` |
| `0.4.x` | **Phase 2 (`C01_rem`–`C08`, `C18`)** | Lower-stackRemainder (`sys`, `efuse`, `console`, `rtos`, `mem`/`dma`, `pm`, peripherals, media, C++ test/runtime) |
| `0.5.x+` | **Phase 3–5 + Impl Waves** | Upper-stack remainder (`wifi`, `net`, `storage`, `bt`), bounded cross-domain seam lock, global audit, full implementation & mirrored test waves |
