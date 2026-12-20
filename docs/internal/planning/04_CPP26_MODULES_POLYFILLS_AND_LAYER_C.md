# 04 — C++26 Archetypes, Modules, Toolchains, Polyfills & Layer C

> **Part of the [`esp-idf-cpp` Planning & Research Archive](../../DECISIONS.md).**
> Captures the 12 C-to-C++26 transformation archetypes, empirical C++20 modules & toolchain upgrade investigations, all 7 cross-chip polyfill designs, and the granular Layer C / Option 2 selection analysis.

---

## 1. The 12 Universal C-to-C++26 Transformation Archetypes

Every chunk design maps C primitives onto a single unified `idf_cpp::core` idiom system:

1. **Error Model:** `esp_err_t` + subsystem errors → trivially copyable `idf_cpp::Error` + `std::expected<T, Error>` (`idf_cpp::Result<T>` / `idf_cpp::Status`) + `[[nodiscard]]` + monadic combinators.
2. **Opaque Resource RAII:** `new`/`create`/`init`/`install` ↔ `del`/`destroy`/`deinit`/`uninstall` → move-only `UniqueHandle<Tag>` + two-phase `static Result<T> create(...)` factories + non-owning borrowed views.
3. **FSM / Typestate Lifecycle:** Runtime `new → enable → start → stop → disable → del` → consuming typestate transitions or RAII `EnabledGuard` scopes.
4. **Parent–Child & Bus–Device Lifetimes:** Explicit ownership/anchor relationships (`I2cBus → I2cDevice`, `McpwmTimer → Operator → Generator`, `LcdPanelIO → LcdPanel`) preventing teardown use-after-free.
5. **Type-Safe Config Aggregates & Strong Units:** C99 `*_config_t` → C++26 structs with default member initializers, `std::chrono::duration`, strong units (`Hz`, `Baud`, `GpioPin`, `Millivolts`), typed `Flags<Enum>` bitmasks (never vulnerable to C++26 member-order traps).
6. **Buffers, DMA & Cache Safety:** `(void*, size_t)` → `std::span<std::byte>`, `CapsAllocator<Caps>` / `DmaBuffer<T>` (`MALLOC_CAP_DMA`, `SOC_CACHE_LINE_SIZE` alignment), and lifetime-pinned `AsyncTransfer` tokens (destructor cancels/awaits DMA before freeing memory).
7. **ISR-Safe vs. Task-Context Callbacks:** Type-level split between `IsrCallback` (non-virtual, non-allocating `IRAM_ATTR` static trampoline + `IsrYieldToken` replacing manual `BaseType_t* high_task_woken`) and `TaskCallback` (`std::move_only_function` / `std::function_ref`). *Eliminates Flash-vtable crashes when Flash cache is disabled.*
8. **Typed Event Loops:** `esp_event_base_t` + `int32_t` + `void*` → `EventTag<Base, Id, Payload>` + RAII `EventSubscription`.
9. **Concurrency & Execution Contexts:** Typed `Queue<T>`, `RingBuffer<T>`, `Spinlock` (`BasicLockable`), `PinnedTask`, plus compile-time `IsrContext` token preventing accidental blocking calls inside ISRs.
10. **Multi-SoC Capability Gating:** `SOC_*_SUPPORTED` / `CONFIG_*` → C++20/26 `requires` clauses & `if constexpr`.
11. **Zero-Copy Strings, Views & Formatting:** `zstring_view` (null-terminated view for C FFI—preventing `std::string_view` missing-`\0` UB!), `MacAddress`, `IpAddress`, `std::formatter`, typed `ESP_LOGx` wrappers with `std::source_location`.
12. **Wrap vs. Adapt vs. Defer Policy:** Clear rules on deferring to ISO C++ (`<atomic>`, `<chrono>`, `<filesystem>`), thin adapters (`ScopedPthreadConfig`, VFS hooks, NimBLE/LwIP/PSA boundaries), vs. rich RAII drivers.

---

## 2. Empirical C++20 Modules & In-Place Toolchain Upgrade Analysis

### C++20 Modules Probe (`xtensa-esp32-elf-g++` 15.2.0 & ESP-IDF v6.1 CMake)
Measured directly on `${IDF_PATH}` and `xtensa-esp32-elf-g++` 15.2.0:
- **Toolchain capability:** `xtensa-esp32-elf-g++ -std=gnu++26 -fmodules` defines `__cpp_modules == 201810L` and ships `g++-mapper-server.exe` plus `bits/std.cc`. ESP-IDF bundles CMake `4.0.3` and Ninja `1.12.1`.
- **ESP-IDF CMake gap:** `${IDF_PATH}\tools\cmake\*.cmake` has **zero** support for `FILE_SET CXX_MODULES`, `CMAKE_CXX_SCAN_FOR_MODULES`, `.cppm`, or `-fmodules` inside `idf_component_register()`.

**Why Pure Modules-Primary Fails Here:**
1. **GCC `.gcm` vs. `esp-clangd` `.pcm` BMI Incompatibility:** Build compiles with GCC 15.2.0 (`.gcm`); LSP runs Clang 21.1.3 (`esp-clangd`, `.pcm`). Clang cannot consume GCC's `.gcm` files or `-fmodule-mapper`, breaking LSP `diagnostics`, `hover`, and `inlay_hints`.
2. **Breaks Stateless Single-File `-fsyntax-only` Gates:** Parallel subagents verify single `.hpp` files in ~200 ms without a build DAG; modules require compiling every upstream `.gcm` in strict topological order first.
3. **Anonymous C Struct Linkage Pitfalls:** Many ESP-IDF headers use `typedef struct { ... } foo_config_t;`, triggering GCC 15 GMF/ODR diagnostics when included across multiple module fragments.
4. **ESP-IDF `ldgen` & Call-Site Macros:** Modules cannot export `IRAM_ATTR`/`DRAM_ATTR`/`ESP_LOG*` macros, and module-attached symbols use Itanium `_ZW...` mangling unknown to `ldgen`.

**Solution (`ADR-002`):** **Headers-First (`#include "idf_cpp/<domain>/<header>.hpp"`) + `IDF_CPP_EXPORT` macros**, enabling thin `.cppm` wrapper units (`module; #include ... export module idf_cpp.<domain>;`) later with zero duplicate declarations.

### Toolchain In-Place Upgrade Analysis (`tools.json`, `eim_idf.json`, `Microsoft.v6.1.PowerShell_profile.ps1`)
- **Vanilla Host Tools (`cmake` 4.0.3, `ninja` 1.12.1, `ccache` 4.12.1):** Upgradable in-place freely by updating profile/tool paths (neither `idf.py` nor CMake enforces checksums at build time).
- **Espressif-Forked Target Tools (`xtensa-esp-elf` 15.2.0, `esp-clang` / `esp-clangd` 21.1.3, `openocd-esp32`, `qemu-xtensa`):** **Cannot** be swapped with vanilla upstream LLVM/GCC binaries (upstream LLVM lacks Xtensa LX6/LX7 windowed-ABI, hardware-loop, S3 TIE SIMD patches, and ESP-IDF multilib matching precompiled Wi-Fi/BT `.a` blobs; vanilla `clangd` rejects `xtensa-esp32-elf`). Upgradable only via Espressif's own `esp-*` tool releases.
- **Note:** Upgrading CMake/Clang versions would *not* resolve the GCC `.gcm` vs. Clang `.pcm` BMI split or ESP-IDF's `component.cmake` / `ldgen` gaps.

---

## 3. All 7 Approved Cross-Chip Unified Polyfill Abstractions (`ADR-009`)

Empirically discovered cases where ESP-IDF marks modules chip-specific (`S1+` or `S3+`), yet classic `esp32` (`S0`) and `S1` silicon/peripherals can support equivalent portable C++26 abstractions:

| # | Abstraction | ESP-IDF Restriction | Portable Cross-Chip Backend Strategy |
| :-: | :--- | :--- | :--- |
| **1** | `idf_cpp::gpio::PinBundle` | `dedic_gpio.h` gated to `SOC_DEDICATED_GPIO_SUPPORTED` (`S1+`; absent on `esp32`). | CPU CSR `dedic_gpio` on `S1+`; single-store atomic `GPIO.out_w1ts`/`GPIO.out_w1tc`/`GPIO.in` 32-bit bitmask register operations on classic `esp32`. |
| **2** | `idf_cpp::hw::SignalRoute` | `esp_etm.h` gated to `SOC_ETM_SUPPORTED` (`S3+`). | Hardware ETM channels on `S3+`; zero-CPU **GPIO Matrix internal signal loopback** (`esp_rom_gpio_connect_out_signal` → `esp_rom_gpio_connect_in_signal`) across `S0`/`S1`. |
| **3** | `idf_cpp::parlio::ParallelTxStream` | `esp_driver_parlio` gated to `S3+`. | Native `parlio_tx` on `S3+`; **I2S Parallel DMA mode** (`S0`/`esp32s2`) and **LCD_CAM DMA** (`esp32s3`) backends exposing a general-purpose parallel byte-stream driver. |
| **4** | `idf_cpp::analog::AnalogOutput` | `esp_driver_dac` exists only on `esp32` & `esp32s2`. | Unified concept satisfied by `DacChannel` (`esp32`/`s2`) and `SdmChannel` (`esp_driver_sdm` Sigma-Delta) / `PwmDacChannel` (`ledc`) across all targets. |
| **5** | `idf_cpp::dma::AsyncMemcpy` | `esp_async_memcpy.h` / GDMA gated to `S1+`. | Hardware GDMA on `S1+`; transparent fallback on `S0` (`esp32`) with a compile-time `constexpr bool is_hw_accelerated()` trait. |
| **6** | `idf_cpp::sec::MacEngine` / `Signer` | `esp_hmac.h` / `esp_ds.h` gated to `S1+` (eFuse peripherals). | Dedicated HMAC/DS peripherals on `S1+`; unified PSA Crypto + Flash-encrypted NVS key-provider backend on `S0`. |
| **7** | `idf_cpp::rmt::ProtocolEncoder` | No dedicated HW peripherals for OneWire/WS2812/DShot/Manchester/IR. | Zero-allocation `constexpr` C++26 RMT encoder combinator framework portable across all `SOC_RMT_SUPPORTED` targets (`S0` + `S1`). |

---

## 4. Layer C Scope: Concrete Payoffs & Approved Selection (`ADR-010`)

### Concrete Examples from `motivating-firmware-project`
1. **`ProvisioningSecurity` (`psa/crypto.h` + `mbedtls_platform_zeroize`):** Option 3 ignores `components/mbedtls`, forcing hand-written 35-line move constructors and manual 5-array zeroization. Option 1's `PsaKeyHandle` + `ZeroizedArray`/`ZeroizedVector` make `ProvisioningSecurity` (and future Security 2 handlers) **Rule-of-Zero**.
2. **`ProvisioningClient` & Middle Way 1 (`nimble/*` + `network_provisioning` + `protocomm`):** Option 3 stops at `esp_bt_controller_*`, leaving `nimble_port_init()`, `ble_hs_cfg`, and the dual static semaphore teardown dance unwrapped. Option 1 delivers `idf_cpp::bt::nimble::HostSession` plus the Registry Annex seam for `espressif/network_provisioning`.
3. **Verifying NimBLE GATT Deferral (`protocomm_ble.h`):** Direct inspection of `${IDF_PATH}\components\protocomm\include\transports\protocomm_ble.h` confirmed `protocomm_ble_start()` takes a flat `protocomm_ble_name_uuid_t *nu_lookup` array (`{name, uuid16}`) and builds the NimBLE GATT service internally. Thus a raw NimBLE GATT table builder is **not needed** for `network_provisioning` or `0xFF54+` Protocomm endpoints and remains **Deferred** (while a `constexpr protocomm_ble` config/`nu_lookup` builder is included in first-party `C13`).
4. **Filtering `mbedtls/test_apps` for S0:** `components/mbedtls/test_apps/mbedtls_ut/main/` contains S1/S3 HW-crypto peripheral tests (`test_ds_sign_and_decrypt.c`, `test_psa_ecdsa.c`, `test_psa_hmac.c`, `test_apb_dport_access.c`, perf benchmarks) that do not apply on classic `esp32` (`S0`); only functional PSA/CRT tests relevant to S0 and our bounded wrappers are mirrored.

### Approved Component-Level Option 1 + Option 2 Selection (Pending Phase-0 Per-Header Gate)

| Stack | Scope Item | Approved Draft Decision | Rationale |
| :--- | :--- | :--- | :--- |
| **NimBLE** | ESP Port, `HostSession` lifecycle, `ble_hs_cfg`, store init | **Include (Opt 1)** | Direct `ProvisioningClient` teardown safety |
| | `os_mbuf` RAII owner | **Include (Micro)** | Tiny surface, high classic leak hazard |
| | Raw GAP/GATT tables, SM, L2CAP CoC, services | **Defer** | Not needed for `protocomm_ble`/`network_provisioning` |
| **LwIP** | ESP extensions, `esp_netif` glue, SNTP, ICMP ping | **Include (Opt 1)** | ESP-IDF's documented network surface |
| | RAII socket + `SockAddr` + `TcpipCoreLock` guard | **Include (Micro)** | Primary user network API + thread-safety guard |
| | Raw `pbuf` / PCB / `netconn` / DNS / IGMP / PPP | **Exclude** | 30.6K LOC, discouraged upstream, 0 IDF tests |
| **MbedTLS 4 / PSA** | `PsaKeyHandle`, `Zeroized*`, `CrtBundle`, opaque HW hooks | **Include (Opt 1)** | Direct `ProvisioningSecurity` Rule-of-Zero payoff |
| | **Bounded PSA subset** (key-attr builder, hash/MAC/cipher/AEAD RAII, sign/verify, key agreement, RNG) | **Include (Bounded, on-demand)** | `MBEDTLS_MAJOR_VERSION=4` makes PSA the primary crypto API; RAII ensures explicit `abort()` on drop |
| | Non-S0 crypto HW-accel tests, X.509/SSL objects, legacy MPI/ECP | **Exclude** | No S0 HW acceleration (`esp-tls` covers TLS) |
| **FatFS / VFS** | `esp_vfs_fat` mount guards | **Include (Opt 1)** | Safe mount/unmount RAII (`std::filesystem` interop) |
| | Native `ff.h` `FIL`/`DIR` | **Exclude** | Covered by POSIX / `<filesystem>` |
| **`protobuf-c`** | `UniqueProtobufMessage` (unpack/free RAII) | **Include (Micro)** | Used by `network_provisioning` / `protocomm` seams |
| **`http_parser`** | Raw parser | **Exclude** | Internal to HTTP client/server |
| **`pthread` / `esp_libc`** | `esp_pthread` `ScopedPthreadConfig` | **Include (Opt 1)** | Essential for `std::thread` / `std::jthread` stack & core pinning |
| | Full POSIX/libc wrappers | **Exclude** | Defer to ISO C++ |
| **OpenThread** | ESP port + upstream | **Out of S1** | `S3+` only; revisit with S3 |

**Mandatory Phase-0 Step-1 Gate:** Before chunk design begins, perform an **exhaustive per-header** Option 2 granularity audit with explicit reasoning per header and obtain user approval.
