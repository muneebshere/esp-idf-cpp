# Tier-1 Blind C++26 Safety & Architecture Design — `idf_cpp_nimble` (`idf_cpp::bt::nimble`)

- **Component:** `components/idf_cpp_nimble/`
- **Namespace:** `idf_cpp::bt::nimble`
- **Stage / Wave:** Stage 1A / Wave 1A.2 (`ADR-004`, `ADR-010`, `ADR-015`)
- **Origin Surface:** `docs/fast_track/inputs/nimble_leg2_surface.json` (`14` Layer-C included NimBLE headers + `2` bounded `esp_bt.h` headers for S0 `esp32` / S1 `esp32c3`/`esp32s3`)
- **Governance Baseline:** `docs/phase1/01_CPP_CORE_CHARTER.md` (§1.2–§1.5, §4 Archetypes 1–12), `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md` (§2 rows 28–41, §3 `AUD-L1L2-001`..`004`)
- **Clean-Room Attestation:** Blind to `docs/fast_track/audits/nimble_completeness.md`, all ESP-IDF `test_apps/`, and `docs/fast_track/ledgers/nimble_test_ledger.json`. Authoring design artifact ONLY; implementation awaits Neon Arbitration.

---

## 1. Executive Summary & Architectural Principles

`idf_cpp_nimble` provides a **coroutine-free, non-throwing (`-fno-exceptions -fno-rtti`), C++26 Layer-1 wrapper** over ESP-IDF v6.1's NimBLE host lifecycle, HCI/Host error domain, BLE identity/address/UUID vocabulary types, chained packet buffers (`os_mbuf`), Classic BT memory release (`esp_bt_controller_mem_release`), GAP Service configuration, and NVS/RAM bond storage.

### Key Raw C Safety Hazards Eliminated
Inspecting the raw ESP-IDF v6.1 headers and C sources uncovered **9 concrete safety, UB, and lifecycle bugs** that this C++26 contract eliminates by construction:

1. **Numeric Error Collision with `esp_err_t`:** NimBLE `BLE_HS_*` codes span `1..31` and shifted sub-bases `0x100` (`BLE_HS_ERR_ATT_BASE`) through `0x600` (`BLE_HS_ERR_HW_BASE`), colliding numerically with ESP-IDF `ESP_ERR_NO_MEM` (`0x101 == BLE_HS_ERR_ATT_BASE + 1`). Storing raw NimBLE integers inside `idf_cpp::Error` corrupts error identity. `HostError` and `BleHciError` preserve exact NimBLE semantics and implement `idf_cpp::core::DomainErrorConvertible`.
2. **Broken `extern "C"` Guard in `ble_hs_stop.h`:** `host/ble_hs_stop.h` has **no** `extern "C"` wrapper and uses `SLIST_ENTRY(ble_hs_stop_listener)` without including `os/queue.h`; moreover, `host/ble_hs.h:40` includes `"host/ble_hs_stop.h"` **before** `ble_hs.h:49`'s `extern "C" {`. Encapsulating `ble_hs.h` and `ble_hs_stop.h` strictly inside `src/*.cpp` (with explicit `extern "C"` wrapping) prevents C++ mangling link failures and header breakage.
3. **C99 Macro & Extension Leakage in Public Headers:** `os/os_mbuf.h` (also pulled transitively by `nimble/ble.h` -> `os/os.h`) contains `uint8_t om_databuf[0]` (zero-length array rejected under `-Werror`), `#define os_mbuf_* r_os_mbuf_*` symbol rewrites, and BSD queue macros; `nimble/ble.h` defines `BLE_ADDR_ANY` and `host/ble_uuid.h` defines `BLE_UUID*_DECLARE` via C99 compound-literal address-of (`&(T){...}`), which is invalid/UB in C++26. Public `.hpp` headers therefore include **zero** NimBLE or BT C headers.
4. **Missing C Prototype in `ble_store_config.h`:** `store/config/ble_store_config.h` omits `void ble_store_config_init(void);` (`ble_store_config.c:1220`). Encapsulated safely in `src/bond_store.cpp`.
5. **Unchecked Task Creation in `nimble_port_freertos.c`:** `esp_nimble_enable()` (`nimble_port_freertos.c:36-47`) ignores `xTaskCreatePinnedToCore()` failure and always returns `ESP_OK`. `HostSession` creates and tracks `TaskHandle_t` directly, reporting OOM (`HostError::Code::NoMem`).
6. **`nimble_port_stop()` Self-Deadlock & Post-`ble_hs_stop` Hang (`nimble_port.c:379-412`):**
   - Calling `nimble_port_stop()` from inside `nimble_host` deadlocks forever on `ble_hs_stop_sem`. `HostSessionRunning` compares `xTaskGetCurrentTaskHandle() == host_task_handle_` and fails fast before touching the semaphore.
   - If `ble_hs_stop()` returns `BLE_HS_EALREADY` (e.g., an earlier `ble_hs_stop()` already completed or start failed before entering `ON`), `nimble_port_stop()` (`nimble_port.c:395`) returns early **without posting `ble_hs_ev_stop`**, stranding `nimble_port_run()` in an infinite loop.
   - `nimble_port_stop()` returns before `nimble_port_run()` finishes returning and before `vTaskDelete()` completes, creating a race with `esp_nimble_deinit()`. `HostSession` fixes both via a deterministic `host_exit_sem` signaled right before `vTaskDelete(nullptr)` and a dedicated queue-exit event.
7. **Multi-Cycle `ble_hs_cfg` & `ble_svc_gap` Stale Callback Retention:** `ble_hs_deinit()` (`ble_hs.c:1087-1186`) and `ble_svc_gap_deinit()` (`ble_svc_gap.c:617-627`) do **not** reset `ble_hs_cfg` callbacks (`sync_cb`, `reset_cb`, `store_*_cb`, `gatts_register_cb`) or `ble_svc_gap_chr_changed_cb_fn`. `HostSession` snapshots initial Kconfig-default `ble_hs_cfg` once and restores it cleanly on every teardown alongside `ble_svc_gap_set_chr_changed_cb(nullptr)`.
8. **Silent `uint16_t` Truncation & `OS_*` Error Code Mixing in `os_mbuf`:** `os_mbuf_append()` returns `OS_ENOMEM` (`1`) / `OS_EINVAL` (`2`) from `os/os_error.h`—which numerically equal `BLE_HS_EAGAIN` (`1`) and `BLE_HS_EALREADY` (`2`)! `UniqueMbuf` translates `os_error` cleanly to `HostError`, rejects spans `> UINT16_MAX`, distinguishes `pkthdr` vs raw chained `os_mbuf`, and always frees via `os_mbuf_free_chain()`.
9. **Address / UUID Endianness Ambiguity:** `ble_addr_t.val[6]` and `ble_uuid128_t.value[16]` are **little-endian (LSB-first)**, whereas `idf_cpp::core::MacAddress` and UUID text are big-endian (MSB-first). `BleAddress` and `BleUuid` make endianness explicit and replace `ble_uuid_u16()`'s `0`-vs-non-16-bit ambiguity with `std::optional<uint16_t>`.

---

## 2. CMake & S0/S1 Target Gating

### 2.1 Target & Kconfig Compatibility Matrix

| Build Configuration | `kHasBt` / `kHasBle` | `kHasBtClassic` | `bt` in `PRIV_REQUIRES` | `nvs_flash` in `PRIV_REQUIRES` | Public `.hpp` Behavior |
|---|---|---|---|---|---|
| **`esp32` (`S0`)** `BT_ENABLED=y`, `BT_NIMBLE_ENABLED=y` | `true` / `true` | `true` | Yes | Conditional (`BT_NIMBLE_NVS_PERSIST`) | Full APIs enabled; `release_classic_bt_memory()` frees Classic BT EM RAM |
| **`esp32` (`S0`)** `BT_ENABLED=y`, Bluedroid (`BT_NIMBLE_ENABLED=n`) | `true` / `true` | `true` | Yes (controller only) | No | `release_classic_bt_memory()` works; NimBLE stack APIs gated off via `kEnabled == false` |
| **`esp32` (`S0`)** or **`esp32s3` (`S1`)** `BT_ENABLED=n` | `true` / `true` | `true` (`S0`) / `false` (`S3`) | **No** (avoids pulling PHY/Wi-Fi/BT tree unnecessarily) | No | Headers compile cleanly; runtime stubs link cleanly (`main` link-complete) |
| **`esp32s2` (`S1`)** `SOC_BT_SUPPORTED == 0` | `false` / `false` | `false` | **Never** (zero BT header/CMake leakage) | No | Vocabulary types compile; radio/host/mem-release APIs compile-gated out via `requires` |
| **`esp32s3` (`S1`)** `BT_ENABLED=y`, `BT_NIMBLE_ENABLED=y` | `true` / `true` | `false` | Yes (`esp32c3/esp_bt.h`) | Conditional (`BT_NIMBLE_NVS_PERSIST`) | Full BLE APIs enabled; `release_classic_bt_memory()` is a clean no-op (`Status{}`) when controller idle |

### 2.2 `components/idf_cpp_nimble/CMakeLists.txt`

Public headers (`include/idf_cpp/bt/nimble/*.hpp`) include **only** C++26 standard headers, `idf_cpp/core/*.hpp`, and `sdkconfig.h`. Therefore `REQUIRES` is strictly `idf_cpp_core`, isolating consumers completely from ESP-IDF's `bt` component headers and C99 macros.

```cmake
idf_build_get_property(idf_target IDF_TARGET)

set(nimble_priv_requires "")
if(NOT "${idf_target}" STREQUAL "esp32s2")
    if(CONFIG_BT_NIMBLE_ENABLED OR (CONFIG_BT_ENABLED AND CONFIG_BT_CONTROLLER_ENABLED))
        list(APPEND nimble_priv_requires bt)
    endif()
endif()

if(CONFIG_BT_NIMBLE_ENABLED)
    list(APPEND nimble_priv_requires freertos)
    if(CONFIG_BT_NIMBLE_NVS_PERSIST)
        list(APPEND nimble_priv_requires nvs_flash)
    endif()
endif()

idf_component_register(
    SRCS
        "src/error.cpp"
        "src/mbuf.cpp"
        "src/bond_store.cpp"
        "src/gap_service.cpp"
        "src/host.cpp"
    INCLUDE_DIRS "include"
    REQUIRES idf_cpp_core
    PRIV_REQUIRES ${nimble_priv_requires}
)

# Re-assert strict warnings after ESP-IDF's global -Wno-* relaxations (ADR-013).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
```

**Why `SRCS` remain unconditional with `#if` guards inside `src/*.cpp`:**
- When `CONFIG_BT_NIMBLE_ENABLED=n` (e.g., default repo `sdkconfig.defaults`) or on `esp32s2`, `src/error.cpp` and lightweight guarded symbols still compile into `libidf_cpp_nimble.a`, keeping `main` 100% linkable across `esp32`, `esp32s2`, and `esp32s3` without build-system churn.
- Note on `components/bt/CMakeLists.txt:24`: When `CONFIG_BT_ENABLED=n`, `components/bt` registers empty `INCLUDE_DIRS`. Guarding `PRIV_REQUIRES bt` on `NOT esp32s2 AND (CONFIG_BT_NIMBLE_ENABLED OR (CONFIG_BT_ENABLED AND CONFIG_BT_CONTROLLER_ENABLED))` ensures `src/*.cpp` only includes `esp_bt.h` when `bt` actually exports `include/<soc>/include`, preventing missing-header errors on both `esp32s2` and BT-disabled builds.

### 2.3 Compile-Time Build & Silicon Trait Gating (`config.hpp`)

Following Charter Archetype 10 (`soc_caps.hpp`), silicon facts (`idf_cpp::soc::caps`) remain strictly separated from `sdkconfig.h` build flags (`CONFIG_*`). Note that `sdkconfig.h` does **not** define Apache Mynewt `MYNEWT_VAL(...)` macros (`esp_nimble_cfg.h` lives strictly in `.cpp`); therefore public headers inspect **only** `CONFIG_*` and `idf_cpp::soc::caps`:

- `kSupported`: `idf_cpp::soc::caps::kHasBle` (`true` on `esp32`, `esp32s3`; `false` on `esp32s2`)
- `kHasClassicBt`: `idf_cpp::soc::caps::kHasBtClassic` (`true` on `esp32`; `false` on `esp32s2`, `esp32s3`)
- `kControllerEnabled`: `true` iff `kSupported && defined(CONFIG_BT_ENABLED) && CONFIG_BT_ENABLED && defined(CONFIG_BT_CONTROLLER_ENABLED) && CONFIG_BT_CONTROLLER_ENABLED`
- `kEnabled`: `true` iff `kSupported && defined(CONFIG_BT_ENABLED) && CONFIG_BT_ENABLED && defined(CONFIG_BT_NIMBLE_ENABLED) && CONFIG_BT_NIMBLE_ENABLED`
- `kGapServiceEnabled`: `true` iff `kEnabled && defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && CONFIG_BT_NIMBLE_GAP_SERVICE`
- `kMaxGapDeviceNameLen`: `static_cast<std::size_t>(CONFIG_BT_NIMBLE_GAP_DEVICE_NAME_MAX_LEN)` when `kGapServiceEnabled`, else `0U`
- `kSmEnabled`: `true` iff `kEnabled && defined(CONFIG_BT_NIMBLE_SECURITY_ENABLE) && CONFIG_BT_NIMBLE_SECURITY_ENABLE`
- `kSmScEnabled`: `true` iff `kSmEnabled && defined(CONFIG_BT_NIMBLE_SM_SC) && CONFIG_BT_NIMBLE_SM_SC`
- `kSmScOnlyDefault`: `true` iff `kSmEnabled && defined(CONFIG_BT_NIMBLE_SM_SC_ONLY) && (CONFIG_BT_NIMBLE_SM_SC_ONLY != 0)`
- `kStaticPasskeyEnabled`: `true` iff `kSmEnabled && defined(CONFIG_BT_NIMBLE_STATIC_PASSKEY) && CONFIG_BT_NIMBLE_STATIC_PASSKEY`
- `kNvsPersistEnabled`: `true` iff `kSmEnabled && defined(CONFIG_BT_NIMBLE_NVS_PERSIST) && CONFIG_BT_NIMBLE_NVS_PERSIST`
- `kMaxBonds`: `static_cast<std::size_t>(CONFIG_BT_NIMBLE_MAX_BONDS)` when `kSmEnabled`, else `0U`
- `kDefaultHostTaskStackSize`: `static_cast<std::size_t>(CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE)` when `kEnabled`, else `4096U`
- `kDefaultHostTaskCore`: `static_cast<uint32_t>(CONFIG_BT_NIMBLE_PINNED_TO_CORE)` when `kEnabled && defined(CONFIG_BT_NIMBLE_PINNED_TO_CORE)`, else `0U`

**Gating Mechanism (`requires` vs Runtime):**
- Silicon-gated controller API (`release_classic_bt_memory()`): constrained with `template <bool Enabled = idf_cpp::soc::caps::kHasBt> requires(Enabled && idf_cpp::soc::caps::kHasBt)` -> compile-time rejected on `esp32s2` (`!requires { release_classic_bt_memory(); }`), compiles cleanly on `esp32` and `esp32s3` (returning `Error::not_supported()` if `CONFIG_BT_CONTROLLER_ENABLED=n`).
- NimBLE stack operations (`HostSessionInitialized::create`, `UniqueMbuf` factories, `HostIdentity`, `BondStore`): constrained with `template <bool Enabled = kEnabled> requires(Enabled && kEnabled)` (see Open Design Question Q3 on `kEnabled` vs `kSupported`).
- Optional Kconfig services:
  - `GapService` operations: constrained with `template <bool Enabled = kGapServiceEnabled> requires(Enabled && kGapServiceEnabled)` (`CONFIG_BT_NIMBLE_GAP_SERVICE`).
  - `NvsBondStore::init_persistent()`: constrained with `template <bool Enabled = kNvsPersistEnabled> requires(Enabled && kNvsPersistEnabled)` (`CONFIG_BT_NIMBLE_NVS_PERSIST`).
  - `HostConfig::sm_sc`, `sm_sc_only`, `sm_static_passkey`: validated dynamically at `HostSessionInitialized::create(cfg)` against `kSmEnabled` / `kSmScEnabled` / `kStaticPasskeyEnabled`, returning `HostError::Code::NotSupported` if caller explicitly requests a Security Manager feature disabled in `sdkconfig`.

---

## 3. Header & File Layout, Module Readiness & `strip_hpp_bodies.py` Compatibility

### 3.1 File Tree under `components/idf_cpp_nimble/`

```text
components/idf_cpp_nimble/
├── CMakeLists.txt
├── include/idf_cpp/bt/nimble/
│   ├── config.hpp        # Capability/Kconfig traits (no C BT headers)
│   ├── error.hpp         # HostError, BleHciError, HostResult<T>, HostStatus
│   ├── types.hpp         # AddressType, OwnAddressType, RandomAddressSubtype, BleAddress, BleUuid
│   ├── mbuf.hpp          # Forward-decl struct os_mbuf; MbufTraits, BorrowedMbuf, UniqueMbuf
│   ├── bond_store.hpp    # BondStore, NvsBondStore, typed security/CCCD store records
│   ├── gap_service.hpp   # GapService (device name, appearance, change callback)
│   ├── host.hpp          # release_classic_bt_memory(), HostConfig, HostSession*, HostIdentity
│   └── nimble.hpp        # Umbrella header (`// IWYU pragma: export` all 7 headers)
└── src/
    ├── error.cpp         # HostError / BleHciError mapping & human-readable names
    ├── mbuf.cpp          # Encapsulates os/os_mbuf.h & host/ble_hs_mbuf.h
    ├── bond_store.cpp    # Encapsulates host/ble_store.h, store/config/ble_store_config.h (+ init proto)
    ├── gap_service.cpp   # Encapsulates services/gap/ble_svc_gap.h
    └── host.cpp          # Encapsulates esp_bt.h, nimble_port*.h, host/ble_hs.h, extern "C" ble_hs_stop.h
```

Planned Tier-B documentation file upon implementation: `docs/api/nimble.md` (required by `tools/lint_charter.py`).
Umbrella integration: optionally `#include "idf_cpp/bt/nimble/nimble.hpp" // IWYU pragma: export` in `components/idf_cpp/include/idf_cpp/idf_cpp.hpp` (deferred to Arbiter Q5).

### 3.2 Encapsulation & Charter Compliance Rules

- **Strictly encapsulated C headers (`src/*.cpp` only):**
  - `os/os_mbuf.h` (`uint8_t om_databuf[0]`, BSD queue macros, `os_mbuf_*` macro aliases) -> `src/mbuf.cpp` only.
  - `host/ble_hs.h` & `host/ble_hs_stop.h` (missing `extern "C"`, missing `os/queue.h` include) -> `src/host.cpp` only, using:
    ```cpp
    extern "C" {
    #include "os/queue.h"
    #include "host/ble_hs_stop.h"
    }
    #include "host/ble_hs.h"
    ```
  - `nimble/ble.h` (`BLE_ADDR_ANY`, pulls `os/os_mbuf.h`) & `host/ble_uuid.h` (`BLE_UUID*_DECLARE`) -> `src/*.cpp` only.
  - `store/config/ble_store_config.h` + explicit `extern "C" void ble_store_config_init(void);` -> `src/bond_store.cpp` only.
  - `esp_bt.h` -> `src/host.cpp` only, guarded by `#if defined(SOC_BT_SUPPORTED) && (SOC_BT_SUPPORTED) && defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && defined(CONFIG_BT_CONTROLLER_ENABLED) && (CONFIG_BT_CONTROLLER_ENABLED)`.
  - FreeRTOS headers in `src/host.cpp` strictly obey:
    ```cpp
    #include "freertos/FreeRTOS.h" // IWYU pragma: keep
    #include "freertos/semphr.h"
    #include "freertos/task.h"
    ```
- **`IDF_CPP_EXPORT` Module Grammar:** Every public declaration in `namespace idf_cpp::bt::nimble` carries `IDF_CPP_EXPORT` directly before the keyword (`IDF_CPP_EXPORT struct ...`, `IDF_CPP_EXPORT class ...`, `IDF_CPP_EXPORT enum class ...`, `IDF_CPP_EXPORT inline constexpr ...`, and `IDF_CPP_EXPORT template <...>` — never after `template <...>`, and never inside `namespace detail`).
- **`strip_hpp_bodies.py` & Lint Hygiene:** Non-trivial implementation bodies stay out-of-line in `src/*.cpp`. Header `constexpr` value operations use clean single-block braces without GNU `({...})` statement expressions, without `.value()`, and without `<iostream>` or `<format>`. Every `.hpp` opens with `#pragma once` and `@file`/`@brief` within the first 1,200 characters.

---

## 4. Exact C++26 Public API Contracts

### 4.0 Build Configuration & Capability Traits — `include/idf_cpp/bt/nimble/config.hpp`

```cpp
#pragma once

/**
 * @file config.hpp
 * @brief Normalized silicon capabilities and Kconfig build traits for idf_cpp::bt::nimble.
 */

#include <cstddef>
#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::bt::nimble {

IDF_CPP_EXPORT inline constexpr bool kSupported = idf_cpp::soc::caps::kHasBle;
IDF_CPP_EXPORT inline constexpr bool kHasClassicBt = idf_cpp::soc::caps::kHasBtClassic;

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_CONTROLLER_ENABLED) && (CONFIG_BT_CONTROLLER_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kControllerEnabled = idf_cpp::soc::caps::kHasBt;
#else
IDF_CPP_EXPORT inline constexpr bool kControllerEnabled = false;
#endif

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kEnabled = kSupported;
#else
IDF_CPP_EXPORT inline constexpr bool kEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE)
IDF_CPP_EXPORT inline constexpr bool kGapServiceEnabled = kEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kGapServiceEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_GAP_DEVICE_NAME_MAX_LEN)
IDF_CPP_EXPORT inline constexpr std::size_t kMaxGapDeviceNameLen =
    kGapServiceEnabled ? static_cast<std::size_t>(CONFIG_BT_NIMBLE_GAP_DEVICE_NAME_MAX_LEN) : 0U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kMaxGapDeviceNameLen = kGapServiceEnabled ? 31U : 0U;
#endif

#if defined(CONFIG_BT_NIMBLE_SECURITY_ENABLE) && (CONFIG_BT_NIMBLE_SECURITY_ENABLE)
IDF_CPP_EXPORT inline constexpr bool kSmEnabled = kEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kSmEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_SM_SC) && (CONFIG_BT_NIMBLE_SM_SC)
IDF_CPP_EXPORT inline constexpr bool kSmScEnabled = kSmEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kSmScEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_SM_SC_ONLY) && (CONFIG_BT_NIMBLE_SM_SC_ONLY != 0)
IDF_CPP_EXPORT inline constexpr bool kSmScOnlyDefault = kSmEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kSmScOnlyDefault = false;
#endif

#if defined(CONFIG_BT_NIMBLE_STATIC_PASSKEY) && (CONFIG_BT_NIMBLE_STATIC_PASSKEY)
IDF_CPP_EXPORT inline constexpr bool kStaticPasskeyEnabled = kSmEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kStaticPasskeyEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_NVS_PERSIST) && (CONFIG_BT_NIMBLE_NVS_PERSIST)
IDF_CPP_EXPORT inline constexpr bool kNvsPersistEnabled = kSmEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kNvsPersistEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_MAX_BONDS)
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBonds =
    kSmEnabled ? static_cast<std::size_t>(CONFIG_BT_NIMBLE_MAX_BONDS) : 0U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBonds = 0U;
#endif

#if defined(CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE)
IDF_CPP_EXPORT inline constexpr std::size_t kDefaultHostTaskStackSize =
    kEnabled ? static_cast<std::size_t>(CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE) : 4096U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kDefaultHostTaskStackSize = 4096U;
#endif

#if defined(CONFIG_BT_NIMBLE_PINNED_TO_CORE)
IDF_CPP_EXPORT inline constexpr uint32_t kDefaultHostTaskCore =
    kEnabled ? static_cast<uint32_t>(CONFIG_BT_NIMBLE_PINNED_TO_CORE) : 0U;
#else
IDF_CPP_EXPORT inline constexpr uint32_t kDefaultHostTaskCore = 0U;
#endif

} // namespace idf_cpp::bt::nimble
```

### 4.1 Error Model — `include/idf_cpp/bt/nimble/error.hpp`

```cpp
#pragma once

/**
 * @file error.hpp
 * @brief Non-colliding NimBLE HostError and BleHciError domain error wrappers (ADR-003).
 *
 * Raw NimBLE error integers (1..31, 0x100..0x6ff) collide numerically with
 * ESP-IDF esp_err_t values (e.g. BLE_HS_ERR_ATT_BASE + 1 == 0x101 == ESP_ERR_NO_MEM).
 * Both error types preserve full NimBLE fidelity and satisfy core::DomainErrorConvertible.
 */

#include <concepts>
#include <cstdint>
#include <expected>
#include <optional>
#include <string_view>
#include <type_traits>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::bt::nimble {

/// Bluetooth Core / NimBLE HCI error codes matching `enum ble_error_codes` in `nimble/ble.h`.
IDF_CPP_EXPORT enum class BleHciError : uint8_t {
    Success = 0x00,
    UnknownHciCmd = 0x01,
    UnknownConnId = 0x02,
    HwFail = 0x03,
    PageTimeout = 0x04,
    AuthFail = 0x05,
    PinKeyMissing = 0x06,
    MemCapacity = 0x07,
    ConnSupervisionTimeout = 0x08,
    ConnLimit = 0x09,
    SynchConnLimit = 0x0a,
    AclConnExists = 0x0b,
    CmdDisallowed = 0x0c,
    ConnRejResources = 0x0d,
    ConnRejSecurity = 0x0e,
    ConnRejBdAddr = 0x0f,
    ConnAcceptTimeout = 0x10,
    Unsupported = 0x11,
    InvalidHciCmdParms = 0x12,
    RemoteUserConnTerm = 0x13,
    RemoteDevConnTermResources = 0x14,
    RemoteDevConnTermPowerOff = 0x15,
    ConnTermLocal = 0x16,
    RepeatedAttempts = 0x17,
    NoPairing = 0x18,
    UnknownLmp = 0x19,
    UnsupportedRemoteFeature = 0x1a,
    ScoOffset = 0x1b,
    ScoInterval = 0x1c,
    ScoAirMode = 0x1d,
    InvalidLmpLlParm = 0x1e,
    Unspecified = 0x1f,
    UnsupportedLmpLlParm = 0x20,
    NoRoleChange = 0x21,
    LmpLlRspTimeout = 0x22,
    LmpCollision = 0x23,
    LmpPdu = 0x24,
    EncryptionMode = 0x25,
    LinkKeyChange = 0x26,
    UnsupportedQos = 0x27,
    InstantPassed = 0x28,
    UnitKeyPairing = 0x29,
    DiffTransCollision = 0x2a,
    QosParm = 0x2c,
    QosRejected = 0x2d,
    ChanClass = 0x2e,
    InsufficientSecurity = 0x2f,
    ParmOutOfRange = 0x30,
    PendingRoleSwitch = 0x32,
    ReservedSlot = 0x34,
    RoleSwitchFail = 0x35,
    InqRspTooBig = 0x36,
    SecSimplePair = 0x37,
    HostBusyPair = 0x38,
    ConnRejChannel = 0x39,
    ControllerBusy = 0x3a,
    ConnParms = 0x3b,
    DirAdvTimeout = 0x3c,
    ConnTermMic = 0x3d,
    ConnEstablishment = 0x3e,
    MacConnFail = 0x3f,
    CoarseClkAdj = 0x40,
    Type0SubmapNdef = 0x41,
    UnknownAdvIdent = 0x42,
    LimitReached = 0x43,
    OperationCancelled = 0x44,
    PacketTooLong = 0x45,
    Max = 0xff,
};

/// Maps BleHciError into canonical idf_cpp::core::Error via ADL for core::DomainErrorConvertible.
IDF_CPP_EXPORT [[nodiscard]] constexpr core::Error to_idf_error(BleHciError err) noexcept {
    switch (err) {
    case BleHciError::Success:
        return core::Error::ok();
    case BleHciError::MemCapacity:
    case BleHciError::ConnLimit:
    case BleHciError::SynchConnLimit:
    case BleHciError::ConnRejResources:
    case BleHciError::RemoteDevConnTermResources:
    case BleHciError::LimitReached:
        return core::Error::no_mem();
    case BleHciError::Unsupported:
    case BleHciError::UnsupportedRemoteFeature:
    case BleHciError::UnsupportedLmpLlParm:
    case BleHciError::UnsupportedQos:
        return core::Error::not_supported();
    case BleHciError::InvalidHciCmdParms:
    case BleHciError::InvalidLmpLlParm:
    case BleHciError::ParmOutOfRange:
    case BleHciError::ConnParms:
        return core::Error::invalid_arg();
    case BleHciError::InqRspTooBig:
    case BleHciError::PacketTooLong:
        return core::Error::invalid_size();
    case BleHciError::PageTimeout:
    case BleHciError::ConnSupervisionTimeout:
    case BleHciError::ConnAcceptTimeout:
    case BleHciError::LmpLlRspTimeout:
    case BleHciError::DirAdvTimeout:
        return core::Error::timeout();
    case BleHciError::UnknownConnId:
    case BleHciError::AclConnExists:
    case BleHciError::CmdDisallowed:
    case BleHciError::PendingRoleSwitch:
    case BleHciError::HostBusyPair:
    case BleHciError::ControllerBusy:
        return core::Error::invalid_state();
    case BleHciError::AuthFail:
    case BleHciError::PinKeyMissing:
    case BleHciError::ConnRejSecurity:
    case BleHciError::NoPairing:
    case BleHciError::EncryptionMode:
    case BleHciError::InsufficientSecurity:
    case BleHciError::SecSimplePair:
    case BleHciError::ConnTermMic:
        return core::Error::not_allowed();
    default:
        return core::Error::fail();
    }
}

/// Diagnostic name literal for BleHciError ("Success", "AuthFail", ...).
IDF_CPP_EXPORT [[nodiscard]] std::string_view error_name(BleHciError err) noexcept;

/**
 * @brief Non-colliding wrapper around NimBLE `BLE_HS_*` host and sub-protocol status codes.
 *
 * Preserves core errors (1..31) and shifted bases (ATT 0x100, HCI 0x200, L2CAP 0x300,
 * local SM 0x400, peer SM 0x500, HW 0x600) while mapping explicitly to idf_cpp::Error.
 */
IDF_CPP_EXPORT class [[nodiscard]] HostError {
public:
    enum class Category : uint8_t {
        Ok = 0,
        HostCore,
        Att,
        Hci,
        L2cap,
        SmLocal,
        SmPeer,
        Hardware,
        Unknown,
    };

    /// Core `BLE_HS_E*` codes (ble_hs.h 1..31).
    enum class Code : int {
        Ok = 0,
        Again = 1,
        Already = 2,
        Invalid = 3,
        MsgSize = 4,
        NoEnt = 5,
        NoMem = 6,
        NotConn = 7,
        NotSupported = 8,
        App = 9,
        BadData = 10,
        Os = 11,
        Controller = 12,
        Timeout = 13,
        Done = 14,
        Busy = 15,
        Reject = 16,
        Unknown = 17,
        Role = 18,
        TimeoutHci = 19,
        NoMemEvt = 20,
        NoAddr = 21,
        NotSynced = 22,
        Authen = 23,
        Author = 24,
        Encrypt = 25,
        EncryptKeySize = 26,
        StoreCap = 27,
        StoreFail = 28,
        Preempted = 29,
        Disabled = 30,
        Stalled = 31,
    };

    static constexpr int kAttBase = 0x100;
    static constexpr int kHciBase = 0x200;
    static constexpr int kL2cBase = 0x300;
    static constexpr int kSmLocalBase = 0x400;
    static constexpr int kSmPeerBase = 0x500;
    static constexpr int kHwBase = 0x600;

    constexpr HostError() noexcept = default;
    constexpr explicit HostError(Code code) noexcept : raw_(static_cast<int>(code)) {}

    [[nodiscard]] static constexpr HostError ok() noexcept { return HostError{}; }
    [[nodiscard]] static constexpr HostError from_raw(int raw_rc) noexcept {
        HostError err;
        err.raw_ = raw_rc;
        return err;
    }
    [[nodiscard]] static constexpr HostError from_code(Code code) noexcept {
        return HostError{code};
    }
    [[nodiscard]] static constexpr HostError from_hci(BleHciError hci) noexcept {
        return hci == BleHciError::Success ? ok()
                                           : from_raw(kHciBase + static_cast<int>(hci));
    }
    [[nodiscard]] static constexpr HostError att(uint8_t att_code) noexcept {
        return att_code == 0U ? ok() : from_raw(kAttBase + static_cast<int>(att_code));
    }
    [[nodiscard]] static constexpr HostError l2cap(uint8_t l2c_code) noexcept {
        return l2c_code == 0U ? ok() : from_raw(kL2cBase + static_cast<int>(l2c_code));
    }
    [[nodiscard]] static constexpr HostError sm_local(uint8_t sm_code) noexcept {
        return sm_code == 0U ? ok() : from_raw(kSmLocalBase + static_cast<int>(sm_code));
    }
    [[nodiscard]] static constexpr HostError sm_peer(uint8_t sm_code) noexcept {
        return sm_code == 0U ? ok() : from_raw(kSmPeerBase + static_cast<int>(sm_code));
    }
    [[nodiscard]] static constexpr HostError hw(uint8_t hw_code) noexcept {
        return from_raw(kHwBase + static_cast<int>(hw_code));
    }

    [[nodiscard]] constexpr int raw() const noexcept { return raw_; }
    [[nodiscard]] constexpr bool is_ok() const noexcept { return raw_ == 0; }
    [[nodiscard]] constexpr bool is_error() const noexcept { return raw_ != 0; }

    [[nodiscard]] constexpr Category category() const noexcept {
        if (raw_ == 0) {
            return Category::Ok;
        }
        if (raw_ >= 1 && raw_ <= static_cast<int>(Code::Stalled)) {
            return Category::HostCore;
        }
        if (raw_ >= kAttBase && raw_ < kHciBase) {
            return Category::Att;
        }
        if (raw_ >= kHciBase && raw_ < kL2cBase) {
            return Category::Hci;
        }
        if (raw_ >= kL2cBase && raw_ < kSmLocalBase) {
            return Category::L2cap;
        }
        if (raw_ >= kSmLocalBase && raw_ < kSmPeerBase) {
            return Category::SmLocal;
        }
        if (raw_ >= kSmPeerBase && raw_ < kHwBase) {
            return Category::SmPeer;
        }
        if (raw_ >= kHwBase && raw_ < kHwBase + 0x100) {
            return Category::Hardware;
        }
        return Category::Unknown;
    }

    [[nodiscard]] constexpr std::optional<Code> core_code() const noexcept {
        if (raw_ == 0 || (raw_ >= 1 && raw_ <= static_cast<int>(Code::Stalled))) {
            return static_cast<Code>(raw_);
        }
        return std::nullopt;
    }

    [[nodiscard]] constexpr uint8_t sub_code() const noexcept {
        return static_cast<uint8_t>(raw_ & 0xFF);
    }

    [[nodiscard]] constexpr std::optional<BleHciError> hci_error() const noexcept {
        if (category() != Category::Hci) {
            return std::nullopt;
        }
        return static_cast<BleHciError>(sub_code());
    }

    /// Maps HostError cleanly to canonical idf_cpp::core::Error without numeric ESP_ERR collision.
    [[nodiscard]] constexpr core::Error to_error() const noexcept {
        if (raw_ == 0) {
            return core::Error::ok();
        }
        if (const auto hci = hci_error(); hci.has_value()) {
            return to_idf_error(*hci);
        }
        const auto c = core_code();
        if (!c.has_value()) {
            return core::Error::fail();
        }
        switch (*c) {
        case Code::Ok:
            return core::Error::ok();
        case Code::NoMem:
        case Code::NoMemEvt:
        case Code::StoreCap:
            return core::Error::no_mem();
        case Code::Invalid:
        case Code::BadData:
            return core::Error::invalid_arg();
        case Code::MsgSize:
            return core::Error::invalid_size();
        case Code::NoEnt:
            return core::Error::not_found();
        case Code::NotSupported:
            return core::Error::not_supported();
        case Code::Timeout:
        case Code::TimeoutHci:
            return core::Error::timeout();
        case Code::NoAddr:
            return core::Error::invalid_mac();
        case Code::Again:
        case Code::Preempted:
        case Code::Stalled:
            return core::Error::not_finished();
        case Code::Already:
        case Code::NotConn:
        case Code::Done:
        case Code::Busy:
        case Code::Role:
        case Code::NotSynced:
        case Code::Disabled:
            return core::Error::invalid_state();
        case Code::Reject:
        case Code::Authen:
        case Code::Author:
        case Code::Encrypt:
        case Code::EncryptKeySize:
            return core::Error::not_allowed();
        default:
            return core::Error::fail();
        }
    }

    [[nodiscard]] std::string_view name() const noexcept;

    [[nodiscard]] friend constexpr bool operator==(HostError, HostError) noexcept = default;
    [[nodiscard]] friend constexpr bool operator==(HostError lhs, Code rhs) noexcept {
        return lhs.raw_ == static_cast<int>(rhs);
    }

private:
    int raw_{0};
};

static_assert(std::is_trivially_copyable_v<HostError>);
static_assert(sizeof(HostError) == sizeof(int));
static_assert(core::DomainErrorConvertible<HostError>);
static_assert(core::DomainErrorConvertible<BleHciError>);

IDF_CPP_EXPORT template <typename T>
using HostResult = std::expected<T, HostError>;

IDF_CPP_EXPORT using HostStatus = std::expected<void, HostError>;

/// Converts HostResult<T> into idf_cpp::Result<T> via DomainErrorConvertible::to_error().
IDF_CPP_EXPORT template <typename T>
[[nodiscard]] constexpr core::Result<T> to_idf_result(HostResult<T> res) noexcept(
    std::is_nothrow_move_constructible_v<T>) {
    if (res.has_value()) {
        return core::Result<T>{std::in_place, std::move(*res)};
    }
    return std::unexpected(core::to_error(res.error()));
}

IDF_CPP_EXPORT [[nodiscard]] constexpr core::Status to_idf_status(HostStatus st) noexcept {
    if (st.has_value()) {
        return {};
    }
    return std::unexpected(core::to_error(st.error()));
}

} // namespace idf_cpp::bt::nimble
```

**Canonical `HostError::to_error()` Mapping (Selected Core Codes):**
- `Ok` -> `Error::ok()`
- `NoMem`, `NoMemEvt`, `StoreCap` -> `Error::no_mem()`
- `Invalid`, `BadData` -> `Error::invalid_arg()`
- `MsgSize` -> `Error::invalid_size()`
- `NoEnt` -> `Error::not_found()`
- `NotSupported` -> `Error::not_supported()`
- `Timeout`, `TimeoutHci` -> `Error::timeout()`
- `NoAddr` -> `Error::invalid_mac()`
- `Again`, `Preempted`, `Stalled` -> `Error::not_finished()`
- `Already`, `NotConn`, `Busy`, `Role`, `NotSynced`, `Disabled`, `Done` -> `Error::invalid_state()`
- `Authen`, `Author`, `Encrypt`, `EncryptKeySize`, `Reject` -> `Error::not_allowed()`
- `Hci` -> delegates to `to_idf_error(*hci_error())`
- `Os`, `Controller`, `StoreFail`, `App`, `Att`, `L2cap`, `SmLocal`, `SmPeer`, `Hardware`, `Unknown` -> `Error::fail()`

> **Safety Note:** `error_name(BleHciError)` and `HostError::name()` use `switch` over string literals rather than `std::format`, respecting the zero-`<format>`-bloat rule. Internal `.cpp` code must **never** treat raw `os_error` (`OS_ENOMEM == 1`) as `HostError` (`1 == Again`) without explicit `os_error` -> `HostError` translation.

---

### 4.2 `BleAddress`, `OwnAddressType`, `BleUuid` — `include/idf_cpp/bt/nimble/types.hpp`

Eliminates C99 compound-literal UB (`BLE_ADDR_ANY`, `BLE_UUID16_DECLARE`, `BLE_UUID32_DECLARE`, `BLE_UUID128_DECLARE`), clarifies BLE little-endian byte order vs `core::MacAddress` MSB byte order, and allows full `constexpr` construction and parsing without heap allocation (`ble_uuid_base` heap allocation in `ble_uuid_from_str` is bypassed completely in C++26).

```cpp
#pragma once

/**
 * @file types.hpp
 * @brief Constexpr BLE address and UUID value types (eliminates BLE_ADDR_ANY / BLE_UUID*_DECLARE UB).
 */

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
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
        return BleAddress{AddressType::Public, {0, 0, 0, 0, 0, 0}};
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
 * Equality and ordering normalize 16/32-bit UUIDs against Bluetooth SIG Base UUID
 * (`00000000-0000-1000-8000-00805F9B34FB`), matching NimBLE `ble_uuid_cmp()` semantics.
 */
IDF_CPP_EXPORT class BleUuid {
public:
    static constexpr std::size_t kStrBufferLen = 37U; // BLE_UUID_STR_LEN

    constexpr BleUuid() noexcept = default;

    [[nodiscard]] static constexpr BleUuid from_u16(uint16_t val) noexcept;
    [[nodiscard]] static constexpr BleUuid from_u32(uint32_t val) noexcept;

    /// Accepts 16-byte air/NimBLE little-endian order (`ble_uuid128_t::value`); auto-shortens SIG Base UUIDs if requested.
    [[nodiscard]] static constexpr BleUuid
    from_u128_le(std::array<uint8_t, 16> le_bytes, bool shorten_sig_base = true) noexcept;

    /// Accepts standard RFC/display big-endian byte order (`bytes[0..3]` = time_low MSB first).
    [[nodiscard]] static constexpr BleUuid
    from_u128_be(std::array<uint8_t, 16> be_bytes, bool shorten_sig_base = true) noexcept;

    /// Constexpr parser supporting "0x1234", "0x12345678", hyphenated 36-char, and flat 32-hex 128-bit UUIDs.
    /// Rejects malformed strings with `Error::invalid_arg()`, without NimBLE `ble_uuid_base` heap allocation.
    [[nodiscard]] static constexpr core::Result<BleUuid> parse(std::string_view text) noexcept;

    [[nodiscard]] constexpr UuidKind kind() const noexcept { return kind_; }

    /// Returns engaged 16-bit value iff kind() == UuidKind::Uuid16 (eliminates `0` vs non-16-bit ambiguity).
    [[nodiscard]] constexpr std::optional<uint16_t> u16() const noexcept;
    [[nodiscard]] constexpr std::optional<uint32_t> u32() const noexcept;

    /// Always returns canonical 16-byte little-endian representation (promotes 16/32-bit via SIG Base UUID).
    [[nodiscard]] constexpr std::array<uint8_t, 16> bytes128_le() const noexcept;

    /// Formats "0x1234", "0x12345678", or "12345678-1234-1234-1234-123456789abc".
    [[nodiscard]] constexpr core::FixedString<kStrBufferLen>
    to_fixed_string(bool lowercase = true) const noexcept;

    [[nodiscard]] constexpr core::Result<std::size_t>
    format_to(std::span<char> out, bool lowercase = true) const noexcept;

    /// Exact wire-format identity (same kind and stored bits).
    [[nodiscard]] constexpr bool identical_encoding(const BleUuid &other) const noexcept {
        return kind_ == other.kind_ && le_bytes_ == other.le_bytes_;
    }

    /// Canonical SIG-normalized comparison matching NimBLE `ble_uuid_cmp()`.
    [[nodiscard]] friend constexpr bool operator==(const BleUuid &lhs,
                                                   const BleUuid &rhs) noexcept {
        return lhs.bytes128_le() == rhs.bytes128_le();
    }
    [[nodiscard]] friend constexpr std::strong_ordering
    operator<=>(const BleUuid &lhs, const BleUuid &rhs) noexcept {
        return lhs.bytes128_le() <=> rhs.bytes128_le();
    }

private:
    UuidKind kind_{UuidKind::Uuid16};
    std::array<uint8_t, 16> le_bytes_{};
};

static_assert(std::is_trivially_copyable_v<BleUuid>);

} // namespace idf_cpp::bt::nimble
```

---

### 4.3 `UniqueMbuf` — `include/idf_cpp/bt/nimble/mbuf.hpp`

Owns `struct os_mbuf *` via `core::UniqueHandle<MbufTraits>` (`sizeof(UniqueMbuf) == sizeof(void *)`), freeing whole chains with `os_mbuf_free_chain()` and guarding `pkthdr`, chain length, `uint16_t` overflow, and `os_error` translation.

```cpp
#pragma once

/**
 * @file mbuf.hpp
 * @brief Zero-macro, move-only RAII wrapper around NimBLE chained os_mbuf packets.
 *
 * Encapsulates os/os_mbuf.h (zero-length om_databuf[0], BSD queue macros, r_os_mbuf_* macros)
 * strictly inside mbuf.cpp. Frees whole chains via os_mbuf_free_chain().
 */

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"

struct os_mbuf;

namespace idf_cpp::bt::nimble {

IDF_CPP_EXPORT struct MbufTraits {
    using Pointer = struct os_mbuf *;

    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    void destroy(Pointer om) noexcept; // Calls os_mbuf_free_chain(om) in src/mbuf.cpp
};

static_assert(core::HandleTraits<MbufTraits>);

IDF_CPP_EXPORT using BorrowedMbuf = core::BorrowedHandle<MbufTraits>;

IDF_CPP_EXPORT class [[nodiscard]] UniqueMbuf {
public:
    UniqueMbuf() noexcept = default;
    UniqueMbuf(const UniqueMbuf &) =
        delete("UniqueMbuf owns an os_mbuf chain; use borrow() for non-owning inspection");
    UniqueMbuf &operator=(const UniqueMbuf &) =
        delete("UniqueMbuf owns an os_mbuf chain; use borrow() for non-owning inspection");
    UniqueMbuf(UniqueMbuf &&) noexcept = default;
    UniqueMbuf &operator=(UniqueMbuf &&) noexcept = default;
    ~UniqueMbuf() noexcept = default;

    /// Takes ownership of a raw `os_mbuf*` chain (must later be freed via `os_mbuf_free_chain`).
    [[nodiscard]] static UniqueMbuf adopt(struct os_mbuf *raw) noexcept {
        UniqueMbuf m;
        m.handle_.reset(raw);
        return m;
    }

    /// Allocates an ATT packet mbuf with leading HCI/L2CAP/ATT headroom (`ble_hs_mbuf_att_pkt`).
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<UniqueMbuf> att_packet() noexcept {
        return att_packet_impl();
    }

    /// Allocates an ATT packet mbuf populated from `data`; rejects `data.size() > UINT16_MAX` (`MsgSize`).
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<UniqueMbuf> from_bytes(std::span<const std::byte> data) noexcept {
        return from_bytes_impl(data);
    }

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] struct os_mbuf *native_handle() const noexcept { return handle_.get(); }
    [[nodiscard]] BorrowedMbuf borrow() const noexcept { return handle_.borrow(); }

    /// Releases chain ownership to a consuming C FFI call (prevents double free).
    [[nodiscard]] struct os_mbuf *release() noexcept { return handle_.release(); }
    void reset() noexcept { handle_.reset(); }

    /// Safe pkthdr query (checks `OS_MBUF_IS_PKTHDR` before reading `OS_MBUF_PKTLEN`).
    [[nodiscard]] bool is_pkthdr() const noexcept;
    [[nodiscard]] std::size_t length() const noexcept;
    [[nodiscard]] std::optional<std::size_t> pkthdr_length() const noexcept;

    /// Appends `data` to the mbuf chain; translates `OS_ENOMEM`/`OS_EINVAL` accurately to `HostError`.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] HostStatus append(std::span<const std::byte> data) noexcept {
        return append_impl(data);
    }

    /// Copies full chain into `out`, returning bytes written.
    /// Rejects undersized `out` with `HostError::Code::MsgSize` (handles both pkthdr and non-pkthdr chains).
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] HostResult<std::size_t> to_bytes(std::span<std::byte> out) const noexcept {
        return to_bytes_impl(out);
    }

    /// Bounded slice copy starting at `offset` (`out.size()` bytes; rejects out-of-range with `MsgSize`).
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] HostStatus copy_from(std::size_t offset, std::span<std::byte> out) const noexcept {
        return copy_from_impl(offset, out);
    }

    /// Trims `bytes` from front/back cleanly without signed `int` UB in `os_mbuf_adj`.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] HostStatus trim_front(std::size_t bytes) noexcept {
        return trim_impl(bytes, true);
    }
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] HostStatus trim_back(std::size_t bytes) noexcept {
        return trim_impl(bytes, false);
    }

private:
    [[nodiscard]] static HostResult<UniqueMbuf> att_packet_impl() noexcept;
    [[nodiscard]] static HostResult<UniqueMbuf> from_bytes_impl(std::span<const std::byte> data) noexcept;
    [[nodiscard]] HostStatus append_impl(std::span<const std::byte> data) noexcept;
    [[nodiscard]] HostResult<std::size_t> to_bytes_impl(std::span<std::byte> out) const noexcept;
    [[nodiscard]] HostStatus copy_from_impl(std::size_t offset, std::span<std::byte> out) const noexcept;
    [[nodiscard]] HostStatus trim_impl(std::size_t bytes, bool from_front) noexcept;

    core::UniqueHandle<MbufTraits> handle_{};
};

} // namespace idf_cpp::bt::nimble
```

**Critical Implementation Invariants (`src/mbuf.cpp`):**
- `from_bytes_impl`: guards `if (data.size() > 0xFFFFU) return unexpected(HostError::Code::MsgSize);` BEFORE calling `ble_hs_mbuf_from_flat(...)`. Checks `HostSession` initialized / active `os_msys` pool availability (returns `HostError::Code::Disabled` instead of `nullptr`/assert if uninitialized). Note `ble_hs_mbuf_from_flat(data.empty() ? nullptr : data.data(), static_cast<uint16_t>(data.size()))` safely allocates a 0-length `pkthdr` mbuf when `data.empty()`.
- `to_bytes_impl`: checks `OS_MBUF_IS_PKTHDR(om)` first! `ble_hs_mbuf_to_flat()` blindly reads `OS_MBUF_PKTLEN(om)` (`ble_hs_mbuf.c:159`), which causes UB on non-pkthdr chains adopted via `adopt()`. If non-pkthdr, measure `os_mbuf_len(om)`, verify `len <= out.size()`, then call `os_mbuf_copydata(om, 0, len, out.data())`.
- `append_impl`: checks `data.size() <= 0xFFFFU` and translates `os_mbuf_append()` return codes (`OS_ENOMEM == 1` -> `HostError::Code::NoMem`, `OS_EINVAL == 2` / `OS_INVALID_PARM == 3` -> `HostError::Code::Invalid`).

---

### 4.4 GAP Service — `include/idf_cpp/bt/nimble/gap_service.hpp`

Wraps `services/gap/ble_svc_gap.h` (`ble_svc_gap_*`), gated strictly on `kGapServiceEnabled` (`CONFIG_BT_NIMBLE_ENABLED && CONFIG_BT_NIMBLE_GAP_SERVICE`).

```cpp
#pragma once

/**
 * @file gap_service.hpp
 * @brief Typed wrapper over NimBLE GAP Service device name, appearance, and change notifications.
 */

#include <cstdint>
#include <span>

#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::bt::nimble {

/// Standard Bluetooth GAP Appearance values from ble_svc_gap.h (any uint16_t code allowed).
IDF_CPP_EXPORT enum class GapAppearance : uint16_t {
    Unknown = 0x0000U,
    GenericComputer = 0x0080U,
    GenericHid = 0x03C0U,
    CyclingSpeedAndCadenceSensor = 0x0485U,
};

IDF_CPP_EXPORT class GapService {
public:
    static constexpr uint16_t kServiceUuid16 = 0x1800U;
    static constexpr std::size_t kMaxDeviceNameLen = kMaxGapDeviceNameLen;

    /// Sets the GAP Device Name (`<= kMaxDeviceNameLen`, guaranteed NUL-terminated via zstring_view).
    /// Safe both in `HostSessionInitialized` (pre-start) and `HostSessionRunning`; returns
    /// `HostError::Code::Invalid` if `name.size() > kMaxDeviceNameLen`.
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostStatus set_device_name(core::zstring_view name) noexcept {
        return set_device_name_impl(name);
    }

    /// Non-owning view of the current GAP device name (`""` if uninitialized).
    /// Lifetime valid only until the next `set_device_name()` or host teardown; prefer `copy_device_name()`.
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static core::zstring_view device_name() noexcept {
        return device_name_impl();
    }

    /// Race-safe bounded copy of the GAP device name into `out` (always NUL-terminated when `!out.empty()`).
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostResult<std::size_t> copy_device_name(std::span<char> out) noexcept {
        return copy_device_name_impl(out);
    }

    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostStatus set_appearance(uint16_t appearance) noexcept {
        return set_appearance_impl(appearance);
    }

    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostStatus set_appearance(GapAppearance appearance) noexcept {
        return set_appearance_impl(static_cast<uint16_t>(appearance));
    }

    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static uint16_t appearance() noexcept {
        return appearance_impl();
    }

    /// Registers/clears (empty TaskCallback) notification when a GAP characteristic is written remotely.
    /// Automatically cleared by `HostSession` teardown to prevent dangling multi-cycle callbacks.
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    static void set_characteristic_changed_callback(
        core::TaskCallback<void(uint16_t chr_uuid)> callback) noexcept {
        set_chr_changed_impl(std::move(callback));
    }

private:
    [[nodiscard]] static HostStatus set_device_name_impl(core::zstring_view name) noexcept;
    [[nodiscard]] static core::zstring_view device_name_impl() noexcept;
    [[nodiscard]] static HostResult<std::size_t> copy_device_name_impl(std::span<char> out) noexcept;
    [[nodiscard]] static HostStatus set_appearance_impl(uint16_t appearance) noexcept;
    [[nodiscard]] static uint16_t appearance_impl() noexcept;
    static void set_chr_changed_impl(core::TaskCallback<void(uint16_t)> callback) noexcept;
};

} // namespace idf_cpp::bt::nimble
```

**Lifecycle Trap Avoided (`ble_svc_gap.c:450-627`):**
- `ble_svc_gap_device_name_set()` frees and reallocates `ble_hs_gap_svc_ctx->svc_gap_name`, invalidating pointers returned earlier by `ble_svc_gap_device_name()`; `copy_device_name()` avoids dangling pointer use across concurrent modifications.
- Calling `set_device_name()` while `HostSession` is `Idle` lazily allocates `ble_hs_gap_svc_ctx` (`ble_svc_gap.c:450`), which is cleaned up once a subsequent `HostSession` initializes and deinitializes (`ble_hs_deinit()` calls `ble_svc_gap_deinit()`). `HostSession` teardown also clears `ble_svc_gap_set_chr_changed_cb(nullptr)`.

---

### 4.5 Bond Store & NVS Persistence — `include/idf_cpp/bt/nimble/bond_store.hpp`

Wraps `host/ble_store.h` and `store/config/ble_store_config.h` with strongly typed records (zero raw `union ble_store_key` / `union ble_store_value` type-punning in public headers) and encapsulates `extern "C" void ble_store_config_init(void);` in `src/bond_store.cpp`.

```cpp
#pragma once

/**
 * @file bond_store.hpp
 * @brief Typed BLE Security/CCCD BondStore and NVS-persistent store initializer.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/bt/nimble/types.hpp"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"

namespace idf_cpp::bt::nimble {

IDF_CPP_EXPORT enum class StoreObjectType : int {
    OurSec = 1,
    PeerSec = 2,
    Cccd = 3,
    PeerDevRec = 4,
    EncAdvData = 5,
    PeerAddr = 6,
    LocalIrk = 7,
    Csfc = 8,
};

IDF_CPP_EXPORT enum class StoreStatusEventKind : uint8_t {
    Overflow = 1,
    Full = 2,
};

IDF_CPP_EXPORT struct StoreStatusEvent {
    StoreStatusEventKind kind{StoreStatusEventKind::Overflow};
    StoreObjectType obj_type{StoreObjectType::PeerSec};
    uint16_t conn_handle{0U}; // Valid when kind == StoreStatusEventKind::Full
};

IDF_CPP_EXPORT enum class StoreStatusPolicy : uint8_t {
    /// Leaves store_status_cb null; writes fail with HostError::Code::StoreCap on full store.
    RejectOnOverflow = 0,
    /// Binds `ble_store_util_status_rr` to evict oldest peer record on overflow.
    RoundRobinEvictOldest = 1,
    /// Invokes `HostConfig::on_store_status` TaskCallback.
    CustomCallback = 2,
};

IDF_CPP_EXPORT struct BondSecKey {
    BleAddress peer_addr{BleAddress::any()};
    uint8_t index{0U};
};

IDF_CPP_EXPORT struct BondSecRecord {
    BleAddress peer_addr{BleAddress::any()};
    uint8_t key_size{0U};
    uint16_t ediv{0U};
    uint64_t rand_num{0U};
    std::array<uint8_t, 16> ltk{};
    std::array<uint8_t, 16> irk{};
    std::array<uint8_t, 16> csrk{};
    uint32_t sign_counter{0U};
    bool ltk_present{false};
    bool irk_present{false};
    bool csrk_present{false};
    bool authenticated{false};
    bool secure_connections{false};
};

IDF_CPP_EXPORT struct BondCccdKey {
    BleAddress peer_addr{BleAddress::any()};
    uint16_t chr_val_handle{0U};
    uint8_t index{0U};
};

IDF_CPP_EXPORT struct BondCccdRecord {
    BleAddress peer_addr{BleAddress::any()};
    uint16_t chr_val_handle{0U};
    uint16_t flags{0U};
    bool value_changed{false};
};

/**
 * @brief Static facade over NimBLE bond & CCCD storage (`ble_store_*`).
 */
IDF_CPP_EXPORT class BondStore {
public:
    static constexpr bool kPersistsInNvs = kNvsPersistEnabled;
    static constexpr std::size_t kMaxBonds = idf_cpp::bt::nimble::kMaxBonds;

    /// Attaches NimBLE default RAM/NVS store callbacks (`ble_store_config_init`).
    /// Must run before `HostSessionInitialized::start()`. When `kNvsPersistEnabled == true`,
    /// `nvs_flash_init()` must already have succeeded before calling this function.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    static void init_default_store() noexcept {
        init_default_store_impl();
    }

    /// Invokes NimBLE's built-in `ble_store_util_status_rr` policy directly.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostError round_robin_status_policy(const StoreStatusEvent &event) noexcept {
        return rr_status_impl(event);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<std::size_t> count(StoreObjectType type) noexcept {
        return count_impl(type);
    }

    /// Populates `out_addrs` with bonded peer identity addresses; returns exact number written.
    /// Rejects `out_addrs.empty()` cleanly with `0U` without hitting NimBLE `max_peers <= 0` EINVAL.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<std::size_t>
    bonded_peers(std::span<BleAddress> out_addrs) noexcept {
        return bonded_peers_impl(out_addrs);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_peer(const BleAddress &peer_id_addr) noexcept {
        return delete_peer_impl(peer_id_addr);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_oldest_peer() noexcept {
        return delete_oldest_peer_impl();
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus clear() noexcept {
        return clear_impl();
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<BondSecRecord> read_our_sec(const BondSecKey &key) noexcept {
        return read_sec_impl(StoreObjectType::OurSec, key);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus write_our_sec(const BondSecRecord &val) noexcept {
        return write_sec_impl(StoreObjectType::OurSec, val);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_our_sec(const BondSecKey &key) noexcept {
        return delete_sec_impl(StoreObjectType::OurSec, key);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<BondSecRecord> read_peer_sec(const BondSecKey &key) noexcept {
        return read_sec_impl(StoreObjectType::PeerSec, key);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus write_peer_sec(const BondSecRecord &val) noexcept {
        return write_sec_impl(StoreObjectType::PeerSec, val);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_peer_sec(const BondSecKey &key) noexcept {
        return delete_sec_impl(StoreObjectType::PeerSec, key);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<BondCccdRecord> read_cccd(const BondCccdKey &key) noexcept {
        return read_cccd_impl(key);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus write_cccd(const BondCccdRecord &val) noexcept {
        return write_cccd_impl(val);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_cccd(const BondCccdKey &key) noexcept {
        return delete_cccd_impl(key);
    }

    /// Iterates security records (`OurSec` or `PeerSec`); callback returns `true` to continue, `false` to stop.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus for_each_sec(
        StoreObjectType type,
        core::FunctionRef<bool(const BondSecRecord &) noexcept> visitor) noexcept {
        return for_each_sec_impl(type, visitor);
    }

private:
    static void init_default_store_impl() noexcept;
    [[nodiscard]] static HostError rr_status_impl(const StoreStatusEvent &event) noexcept;
    [[nodiscard]] static HostResult<std::size_t> count_impl(StoreObjectType type) noexcept;
    [[nodiscard]] static HostResult<std::size_t> bonded_peers_impl(std::span<BleAddress> out) noexcept;
    [[nodiscard]] static HostStatus delete_peer_impl(const BleAddress &peer_id_addr) noexcept;
    [[nodiscard]] static HostStatus delete_oldest_peer_impl() noexcept;
    [[nodiscard]] static HostStatus clear_impl() noexcept;
    [[nodiscard]] static HostResult<BondSecRecord> read_sec_impl(StoreObjectType type, const BondSecKey &key) noexcept;
    [[nodiscard]] static HostStatus write_sec_impl(StoreObjectType type, const BondSecRecord &val) noexcept;
    [[nodiscard]] static HostStatus delete_sec_impl(StoreObjectType type, const BondSecKey &key) noexcept;
    [[nodiscard]] static HostResult<BondCccdRecord> read_cccd_impl(const BondCccdKey &key) noexcept;
    [[nodiscard]] static HostStatus write_cccd_impl(const BondCccdRecord &val) noexcept;
    [[nodiscard]] static HostStatus delete_cccd_impl(const BondCccdKey &key) noexcept;
    [[nodiscard]] static HostStatus for_each_sec_impl(
        StoreObjectType type,
        core::FunctionRef<bool(const BondSecRecord &) noexcept> visitor) noexcept;
};

/**
 * @brief NVS-backed BondStore entrypoint strictly requiring `CONFIG_BT_NIMBLE_NVS_PERSIST=y`.
 */
IDF_CPP_EXPORT class NvsBondStore {
public:
    template <bool Enabled = kNvsPersistEnabled>
        requires(Enabled && kNvsPersistEnabled)
    static void init() noexcept {
        BondStore::init_default_store<true>();
    }
};

} // namespace idf_cpp::bt::nimble
```

**Multi-Cycle Persistence Verification (`ble_store_nvs.c:1082-1096` & `ble_hs.c:1168`):**
- On ESP-IDF targets with `CONFIG_BT_NIMBLE_NVS_PERSIST=y`, `ble_store_config_init()` invokes ESP-IDF's `ble_store_nvs.c` `ble_store_config_conf_init()` -> `ble_nvs_restore_sec_keys()` (NOT Mynewt's `ble_store_config_conf.c` `conf_register`), which restores saved keys from NVS namespace `"nimble_bond"` cleanly on every restart cycle after `ble_hs_deinit()` calls `ble_store_config_deinit()`.

---

### 4.6 Controller Memory Release, `HostConfig`, `HostSession`, & `HostIdentity` — `include/idf_cpp/bt/nimble/host.hpp`

```cpp
#pragma once

/**
 * @file host.hpp
 * @brief Classic BT memory release, HostConfig, Typestate HostSession, and HostIdentity.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>

#include "idf_cpp/bt/nimble/bond_store.hpp"
#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/bt/nimble/types.hpp"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "idf_cpp/core/traits_and_units.hpp"

namespace idf_cpp::bt::nimble {

/// Out-of-line controller memory release facade keeping `esp_bt.h` strictly in src/host.cpp.
IDF_CPP_EXPORT class ControllerMemory {
public:
    template <bool Enabled = idf_cpp::soc::caps::kHasBt>
        requires(Enabled && idf_cpp::soc::caps::kHasBt)
    [[nodiscard]] static core::Status release_classic_bt() noexcept {
        return release_classic_bt_impl();
    }

    template <bool Enabled = idf_cpp::soc::caps::kHasBt>
        requires(Enabled && idf_cpp::soc::caps::kHasBt)
    [[nodiscard]] static core::Status release_all_bt() noexcept {
        return release_all_bt_impl();
    }

private:
    [[nodiscard]] static core::Status release_classic_bt_impl() noexcept;
    [[nodiscard]] static core::Status release_all_bt_impl() noexcept;
};

/// Reclaims Classic BT controller memory on S0 (`esp32`); clean no-op returning `Ok` on S3
/// when controller is idle; compile-time gated off on S2 (`SOC_BT_SUPPORTED == 0`).
/// Idempotent once released on S0 while controller remains `ESP_BT_CONTROLLER_STATUS_IDLE`.
/// Returns `Error::invalid_state()` if controller is already initialized/enabled, or
/// `Error::not_supported()` if `CONFIG_BT_CONTROLLER_ENABLED=n`.
IDF_CPP_EXPORT template <bool Enabled = idf_cpp::soc::caps::kHasBt>
    requires(Enabled && idf_cpp::soc::caps::kHasBt)
[[nodiscard]] core::Status release_classic_bt_memory() noexcept {
    return ControllerMemory::release_classic_bt<Enabled>();
}

/// Permanently releases all BT controller & host RAM (`esp_bt_mem_release(ESP_BT_MODE_BTDM)`)
/// when Bluetooth will not be used until reboot; controller must be IDLE.
IDF_CPP_EXPORT template <bool Enabled = idf_cpp::soc::caps::kHasBt>
    requires(Enabled && idf_cpp::soc::caps::kHasBt)
[[nodiscard]] core::Status release_all_bt_memory() noexcept {
    return ControllerMemory::release_all_bt<Enabled>();
}

/// Local SM IO capability matching `BLE_HS_IO_*` in host/ble_hs.h.
IDF_CPP_EXPORT enum class SmIoCap : uint8_t {
    DisplayOnly = 0x00,
    DisplayYesNo = 0x01,
    KeyboardOnly = 0x02,
    NoInputOutput = 0x03,
    KeyboardDisplay = 0x04,
};

/// LE key distribution bits matching `BLE_HS_KEY_DIST_*` in host/ble_hs.h.
IDF_CPP_EXPORT enum class KeyDistFlag : uint8_t {
    None = 0x00,
    EncKey = 0x01,
    IdKey = 0x02,
};
IDF_CPP_EXPORT using KeyDistFlags = core::Flags<KeyDistFlag>;

/**
 * @brief Flat declaration-order configuration for NimBLE host initialization (C++26 safe).
 *
 * `std::optional` security/stack members preserve link-time Kconfig defaults in `ble_hs_cfg.c`
 * when left as `std::nullopt`, avoiding `esp_nimble_cfg.h` (`MYNEWT_VAL`) leakage in `.hpp`.
 */
IDF_CPP_EXPORT struct HostConfig {
    static constexpr std::size_t kMinStackSize = 2048U;
    static constexpr std::size_t kDefaultStackSize = kDefaultHostTaskStackSize;
    static constexpr uint32_t kUseIdfDefaultPriority = 0U;

    // Lifecycle & storage callbacks (strictly task-context, on nimble_host task).
    core::TaskCallback<void()> on_sync{};
    core::TaskCallback<void(HostError reason)> on_reset{};
    StoreStatusPolicy store_status_policy{StoreStatusPolicy::RoundRobinEvictOldest};
    core::TaskCallback<HostError(const StoreStatusEvent &)> on_store_status{};

    // Security Manager overrides (`std::nullopt` preserves sdkconfig defaults in ble_hs_cfg).
    std::optional<SmIoCap> sm_io_cap{std::nullopt};
    std::optional<bool> sm_oob_data{std::nullopt};
    std::optional<bool> sm_bonding{std::nullopt};
    std::optional<bool> sm_mitm{std::nullopt};
    std::optional<bool> sm_sc{std::nullopt};
    std::optional<bool> sm_sc_only{std::nullopt};
    std::optional<uint8_t> sm_sec_lvl{std::nullopt};
    std::optional<bool> sm_keypress{std::nullopt};
    std::optional<uint8_t> eatt_channels{std::nullopt};
    std::optional<KeyDistFlags> sm_our_key_dist{std::nullopt};
    std::optional<KeyDistFlags> sm_their_key_dist{std::nullopt};
    std::optional<bool> gatt_use_cache{std::nullopt};
    std::optional<uint32_t> sm_static_passkey{std::nullopt};

    // FreeRTOS host task & init behavior.
    std::size_t host_task_stack_size{kDefaultStackSize};
    uint32_t host_task_priority{kUseIdfDefaultPriority}; // 0 => IDF default (configMAX_PRIORITIES - 4)
    std::optional<uint32_t> host_task_core_id{kDefaultHostTaskCore}; // nullopt => tskNO_AFFINITY
    bool release_classic_bt_mem_on_init{true};
    bool init_bond_store_on_create{true};
};

IDF_CPP_EXPORT struct HostInitializedState {};
IDF_CPP_EXPORT struct HostRunningState {};

IDF_CPP_EXPORT struct HostSessionTraits {
    using Pointer = uint32_t; // Non-zero generation token for process-wide NimBLE singleton

    [[nodiscard]] static constexpr Pointer invalid() noexcept { return 0U; }

    /// Full teardown; if called in Running state from outside nimble_host, performs bounded sync stop.
    void destroy(HostInitializedState, Pointer token) noexcept;
    void destroy(HostRunningState, Pointer token) noexcept;
};

static_assert(core::HandleTraits<HostSessionTraits>);

IDF_CPP_EXPORT class HostSessionRunning;

/**
 * @brief Phase-1 NimBLE host handle: controller + `esp_nimble_init()` complete, host task NOT yet running.
 *
 * Safe window to configure GAP device name/appearance, NVS bond store, and Stage 1A/2 GATT
 * services before `std::move(init).start()` launches `nimble_host` (`BLE_HS_AUTO_START == 1`).
 */
IDF_CPP_EXPORT class [[nodiscard]] HostSessionInitialized {
public:
    static constexpr std::chrono::milliseconds kDefaultStopTimeout{5000};

    HostSessionInitialized() noexcept = default;
    HostSessionInitialized(const HostSessionInitialized &) =
        delete("HostSessionInitialized owns the singleton NimBLE host; move-only");
    HostSessionInitialized &operator=(const HostSessionInitialized &) =
        delete("HostSessionInitialized owns the singleton NimBLE host; move-only");
    HostSessionInitialized(HostSessionInitialized &&) noexcept = default;
    HostSessionInitialized &operator=(HostSessionInitialized &&) noexcept = default;
    ~HostSessionInitialized() noexcept = default;

    /// Initializes BT controller + NimBLE host (`nimble_port_init()`), applies `config`,
    /// snapshots/resets `ble_hs_cfg`, and rejects double-init (`HostError::Code::Already`) or
    /// unsupported Kconfig requests (`HostError::Code::NotSupported`).
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<HostSessionInitialized>
    create(HostConfig config) noexcept {
        return create_impl(std::move(config));
    }

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Configures GAP Device Name during pre-start phase (requires `kGapServiceEnabled`).
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] HostStatus set_gap_device_name(core::zstring_view name) noexcept {
        return set_gap_name_impl(name);
    }

    /// Explicitly attaches default RAM/NVS bond store (`ble_store_config_init`).
    [[nodiscard]] HostStatus init_bond_store() noexcept;

    /// Transitions Initialized -> Running by spawning checked `nimble_host` FreeRTOS task.
    /// Consumes `*this` (`std::move(init).start()`); on task-creation OOM, `*this` remains intact
    /// in Initialized state so caller or destructor still cleanly calls `nimble_port_deinit()`.
    [[nodiscard]] HostResult<HostSessionRunning> start() && noexcept;
    auto start() & =
        delete("HostSessionInitialized::start requires std::move(session) to transition to Running");

    void reset() noexcept { handle_.reset(); }

private:
    [[nodiscard]] static HostResult<HostSessionInitialized> create_impl(HostConfig config) noexcept;
    [[nodiscard]] HostStatus set_gap_name_impl(core::zstring_view name) noexcept;

    core::TypestateHandle<HostSessionTraits, HostInitializedState> handle_{};
};

/**
 * @brief Phase-2 NimBLE host handle: `nimble_host` FreeRTOS task active and servicing eventq.
 *
 * Precondition for `stop()`, `request_stop_async()`, and `~HostSessionRunning()`:
 * caller MUST execute OUTSIDE `nimble_host` task and NOT in ISR context.
 */
IDF_CPP_EXPORT class [[nodiscard]] HostSessionRunning {
public:
    static constexpr std::chrono::milliseconds kDefaultStopTimeout{5000};

    HostSessionRunning() noexcept = default;
    HostSessionRunning(const HostSessionRunning &) =
        delete("HostSessionRunning owns the live NimBLE host task; move-only");
    HostSessionRunning &operator=(const HostSessionRunning &) =
        delete("HostSessionRunning owns the live NimBLE host task; move-only");
    HostSessionRunning(HostSessionRunning &&) noexcept = default;
    HostSessionRunning &operator=(HostSessionRunning &&) noexcept = default;
    ~HostSessionRunning() noexcept = default;

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// True iff current task IS `nimble_host` (helpers can verify safe teardown caller context).
    [[nodiscard]] bool is_current_task_host_task() const noexcept;

    /// Initiates non-blocking GAP/connection termination via `ble_hs_stop()`, invoking `on_stopped`
    /// on `nimble_host` when protocol stop finishes. Caller remains responsible for subsequent `stop()`
    /// or destruction from outside `nimble_host` to exit the host task and reclaim heap.
    /// Rejects ISR context and calls from inside `nimble_host` with `HostError::Code::Invalid`.
    [[nodiscard]] HostStatus
    request_stop_async(core::TaskCallback<void(HostStatus)> on_stopped) noexcept;

    /// Deterministic synchronous full shutdown strictly from OUTSIDE `nimble_host`:
    /// 1) Fails fast with `HostError::Code::Invalid` if called in ISR or on `nimble_host` task;
    /// 2) Runs `ble_hs_stop()` (gracefully treating `BLE_HS_EALREADY` as protocol-already-off);
    /// 3) Posts queue exit event and awaits `host_exit_sem` up to `timeout`;
    /// 4) On `timeout` expiry, preserves handle and returns `HostError::Code::Timeout` without
    ///    freeing `ble_hs_ctx` under a live host task;
    /// 5) Otherwise calls `nimble_port_deinit()`, restores default `ble_hs_cfg`, clears callbacks,
    ///    and consumes `*this` back to invalid/stopped state ready for a fresh cycle.
    [[nodiscard]] HostStatus
    stop(std::chrono::milliseconds timeout = kDefaultStopTimeout) && noexcept;
    auto stop(std::chrono::milliseconds = kDefaultStopTimeout) & =
        delete("HostSessionRunning::stop requires std::move(session) to consume Running ownership");

private:
    friend class HostSessionInitialized;

    explicit HostSessionRunning(
        core::TypestateHandle<HostSessionTraits, HostRunningState> handle) noexcept
        : handle_(std::move(handle)) {}

    core::TypestateHandle<HostSessionTraits, HostRunningState> handle_{};
};

/// Result of `HostIdentity::copy_address`.
IDF_CPP_EXPORT struct IdentityAddressInfo {
    BleAddress address{};
    bool is_nrpa{false};
};

/**
 * @brief Static facade over `host/ble_hs_id.h` and `host/util/util.h` identity address helpers.
 */
IDF_CPP_EXPORT class HostIdentity {
public:
    IDF_CPP_EXPORT template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus ensure_address(bool prefer_random = false) noexcept {
        return ensure_address_impl(prefer_random);
    }

    IDF_CPP_EXPORT template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<BleAddress>
    generate_random(bool non_resolvable = false) noexcept {
        return generate_random_impl(non_resolvable);
    }

    /// Requires `addr.type() == AddressType::Random` (`HostError::Code::Invalid` otherwise).
    IDF_CPP_EXPORT template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus set_random(const BleAddress &addr) noexcept {
        return set_random_impl(addr);
    }

    /// Requires `id_addr_type` in `{AddressType::Public, AddressType::Random}`.
    IDF_CPP_EXPORT template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<IdentityAddressInfo>
    copy_address(AddressType id_addr_type) noexcept {
        return copy_address_impl(id_addr_type);
    }

    IDF_CPP_EXPORT template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<OwnAddressType>
    infer_own_address_type(bool use_privacy = false) noexcept {
        return infer_own_addr_impl(use_privacy);
    }

private:
    [[nodiscard]] static HostStatus ensure_address_impl(bool prefer_random) noexcept;
    [[nodiscard]] static HostResult<BleAddress> generate_random_impl(bool non_resolvable) noexcept;
    [[nodiscard]] static HostStatus set_random_impl(const BleAddress &addr) noexcept;
    [[nodiscard]] static HostResult<IdentityAddressInfo> copy_address_impl(AddressType type) noexcept;
    [[nodiscard]] static HostResult<OwnAddressType> infer_own_addr_impl(bool use_privacy) noexcept;
};

} // namespace idf_cpp::bt::nimble
```

### 4.7 Detailed Multi-Cycle Lifecycle, Locking & Heap-Reclamation Mechanics (`src/host.cpp`)

To guarantee zero double-init, zero teardown race, and clean multi-cycle heap reclamation (under `BT_NIMBLE_STATIC_TO_DYNAMIC=y` and across `sync_cb`/`reset_cb`/GAP/BondStore resets):

1. **Singleton State Machine (Guarded by Static FreeRTOS Mutex):**
   - `enum class SingletonPhase : uint8_t { Idle, Initialized, Running, Stopping };`
   - Protected by a lazy-created static FreeRTOS mutex (or `portMUX_TYPE` for fast state check + mutex for blocking transitions), paired with `std::atomic<uint32_t> s_active_generation{0}` and `std::atomic<TaskHandle_t> s_host_task{nullptr}`.
   - `HostSessionInitialized::create(cfg)`:
     - Rejects ISR context (`xPortInIsrContext()`) with `Invalid`.
     - Validates `cfg` against Kconfig & silicon limits:
       - If `(cfg.sm_sc.value_or(false) || cfg.sm_sc_only.value_or(false)) && !kSmScEnabled` -> `NotSupported`.
       - If `(cfg.sm_bonding.has_value() || cfg.sm_mitm.has_value() || cfg.sm_oob_data.has_value() || cfg.sm_keypress.has_value() || cfg.sm_sec_lvl.has_value()) && !kSmEnabled` -> `NotSupported`.
       - If `cfg.sm_static_passkey.has_value()` and (`!kStaticPasskeyEnabled || *cfg.sm_static_passkey > 999999U`) -> `NotSupported` / `Invalid`.
       - If `cfg.host_task_core_id.has_value() && *cfg.host_task_core_id >= idf_cpp::soc::caps::kCpuCores` -> `Invalid`.
       - If `cfg.host_task_stack_size < configMINIMAL_STACK_SIZE` -> `Invalid`.
       - If `cfg.store_status_policy == StoreStatusPolicy::CustomCallback && !cfg.on_store_status` -> `Invalid`.
     - Checks `phase == Idle` (`Already` if non-Idle).
     - Captures `static const ble_hs_cfg s_kconfig_hs_cfg_snapshot = ble_hs_cfg;` once before first mutation.
     - If `cfg.release_classic_bt_mem_on_init`, executes `release_classic_bt_memory()` (note: `nimble_port_init()` also runs `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` on `esp32`, which is idempotent when `IDLE` per `esp32/bt.c:1386-1389`).
     - Calls `nimble_port_init()`; if failure, resets callbacks/config and leaves `phase == Idle`.
     - Restores `ble_hs_cfg = s_kconfig_hs_cfg_snapshot;`, applies `cfg` overrides, installs static C trampolines (`c_on_sync`, `c_on_reset`, `c_on_store_status` or `ble_store_util_status_rr`), stores `TaskCallback`s in singleton runtime block, and if `cfg.init_bond_store_on_create`, calls `ble_store_config_init()`.
     - Advances `phase = Initialized`, increments `s_active_generation`, returns `HostSessionInitialized`.

2. **`HostSessionInitialized::start() &&`:**
   - Pre-creates binary `host_exit_sem` and initializes `ble_npl_event_init(&exit_event, c_noop_exit_ev, nullptr)` (`ble_hs_evq_get` target).
   - Calls `xTaskCreatePinnedToCore(c_nimble_host_task, "nimble_host", cfg.host_task_stack_size / sizeof(StackType_t)? ... )` — **IMPORTANT STACK UNIT NOTE:** verify IDF `NIMBLE_HS_STACK_SIZE` in `FreeRTOS` on ESP-IDF is **bytes** (`xTaskCreatePinnedToCore` in IDF FreeRTOS takes stack size in **bytes**, matching `nimble_port_freertos.c:43`: `NIMBLE_HS_STACK_SIZE` == `CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE` directly!). Checks return `== pdPASS`; on `!= pdPASS`, frees `host_exit_sem` + `ble_npl_event_deinit(&exit_event)` and returns `HostError::Code::NoMem` while leaving `HostSessionInitialized` valid!
   - Wait on host loop design (see Arbiter Question Q2): `c_nimble_host_task` pumps `struct ble_npl_eventq *evq = nimble_port_get_dflt_eventq();` in `while (!s_exit_requested.load(std::memory_order_acquire))`, calling `ble_npl_event_run(ev)` until `ev == &s_exit_event`, then `ble_npl_event_deinit(&s_exit_event)`, clears `s_host_task`, gives `host_exit_sem`, and executes `vTaskDelete(nullptr)`.

3. **`HostSessionRunning::stop(timeout) &&` & Teardown Sequence:**
   - Rejects `xPortInIsrContext()` and `xTaskGetCurrentTaskHandle() == s_host_task.load()` with `HostError::Code::Invalid`.
   - Calls `ble_hs_stop(&sync_listener, c_sync_stop_cb, &stop_done_sem)`:
     - If `0`: waits on `stop_done_sem` up to remaining budget. (Note: `BLE_HOST_STOP_TIMEOUT_MS` handles stuck ACL terminations inside `ble_hs_stop.c:304`!).
     - If `BLE_HS_EALREADY`: treats protocol stack as already stopped (`0`), avoiding `nimble_port_stop()`'s stranding bug (`nimble_port.c:395`).
   - Enqueues `&s_exit_event` on `nimble_port_get_dflt_eventq()` (`ble_npl_eventq_put`) and waits deterministically on `host_exit_sem` (`xSemaphoreTake(..., pdMS_TO_TICKS(timeout))`).
   - If `host_exit_sem` wait times out: **do NOT** call `nimble_port_deinit()` (avoids freeing `ble_npl_ctx`/`ble_hs_ctx` under live `nimble_host`!); returns `HostError::Code::Timeout` so `*this` remains intact.
   - Once `host_exit_sem` is taken (host task guaranteed exited & deleted):
     1. Calls `nimble_port_deinit()` (`esp_nimble_deinit()` -> `ble_hs_deinit()` + `ble_store_config_deinit()` + `ble_svc_gap_deinit()`, plus `esp_bt_controller_disable()` + `esp_bt_controller_deinit()`).
     2. Restores `ble_hs_cfg = s_kconfig_hs_cfg_snapshot;`.
     3. Calls `ble_svc_gap_set_chr_changed_cb(nullptr);` (when `kGapServiceEnabled`).
     4. Clears all captured `TaskCallback` instances and semaphores; transitions `phase = Idle`.
   - **`~HostSessionRunning()` Destructor Fallback:** If dropped while `is_valid()` from outside `nimble_host`, executes `std::move(*this).stop(portMAX_DELAY)` (Wait: `kDefaultStopTimeout` or indefinite safe wait? Use `std::chrono::milliseconds::max()` or bounded safe log on timeout; if destructed illegally from *inside* `nimble_host` task or ISR, logs `ESP_LOGE` fatal diagnostic and avoids deadlocking the host task!).

4. **`release_classic_bt_memory()` Safety Matrix (`esp32/bt.c` & `esp32c3/bt.c`):**
   - `esp32` (`S0`): `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` checks `btdm_controller_status != ESP_BT_CONTROLLER_STATUS_IDLE -> ESP_ERR_INVALID_STATE` (`esp32/bt.c:1435`), then checks `!(mode & btdm_dram_available_region[0].mode)` -> logs `already released` and returns `ESP_OK` (`L1386-1389`). Thus safe and idempotent when controller is `IDLE`; returns `Error::invalid_state()` if called after controller init. Caching `s_classic_released` in `src/host.cpp` suppresses repeat `ESP_LOGW` noise on multi-cycle restarts while still calling `esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_IDLE` check first so invalid-state errors are never masked!
   - `esp32s3` (`S1`): `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` (`esp32c3/bt.c:1556-1584`) checks `IDLE -> ESP_ERR_INVALID_STATE`, then skips `(mode & ESP_BT_MODE_BLE)` (0 for Classic) and returns `ESP_OK` cleanly as a no-op.
   - `esp32s2` (`S1`): Compile-time rejected by `requires(Enabled && idf_cpp::soc::caps::kHasBt)`.

---

## 5. Explicit Non-Goals (Deferred to Stage 2 / Out of Scope)

Per `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md` and `docs/fast_track/inputs/nimble_leg2_surface.json`:
1. **GATT Server Service Table Builders (`Defer-Opt3`):** `host/ble_gatt.h`, `ble_gatt_svc_def`, `ble_gatt_chr_def`, `ble_gatt_dsc_def`, `ble_gatts_count_cfg`, `ble_gatts_add_svcs`, `services/gatt/ble_svc_gatt.h`, and `gatts_register_cb` typed wrappers remain **deferred to Stage 2**.
2. **GAP Advertising, Scanning, Connections & Event Listeners:** `host/ble_gap.h`, `host/ble_hs_adv.h`, `host/ble_eddystone.h`, `host/ble_ibeacon.h` remain **deferred to Stage 2**.
3. **GATT Client, L2CAP CoC, SM Pairing Dialogues & Ancillary Profiles:** `ble_gattc_*`, `host/ble_l2cap.h`, `host/ble_sm.h`, `ble_ead.h`, Periodic Adv, EATT, ANS/BAS/CTS/DIS/HRS/IAS/LLS/TPS/Mesh remain out of scope for Wave 1A.2.
4. **Excluded Legacy/Private Headers:** `esp_nimble_hci.h` (`Exclude-Forever`, `AUD-L1L2-002`) and `host/ble_esp_hs.h` (`Exclude-Forever`, `AUD-L1L2-004`).
5. **Coroutines / Async Senders:** Layer-1 `idf_cpp_nimble` remains 100% coroutine-free (`ADR-003`).

---

## 6. Open Design Questions for the Neon Arbiter

1. **Q1 — Domain Return Type Policy (`HostResult<T>` / `HostStatus` vs `idf_cpp::Result<T>` / `idf_cpp::Status`):**
   This draft returns `HostResult<T>` / `HostStatus` (`std::expected<T, HostError>`) on NimBLE stack operations (`HostSession*`, `UniqueMbuf`, `HostIdentity`, `GapService`, `BondStore`) so callers preserve `BLE_HS_EMSGSIZE`, `BLE_HS_ENOADDR`, `BLE_HS_EALREADY`, and ATT/HCI/SM/L2CAP sub-codes, while `release_classic_bt_memory()` returns `idf_cpp::Status` (`esp_err_t` boundary) and `to_idf_result()` / `to_idf_status()` + `DomainErrorConvertible` bridge cleanly to `idf_cpp::Error`. Confirm whether `idf_cpp_nimble` should keep `HostResult`/`HostStatus` or unify every public return directly onto `idf_cpp::Result<T>`/`idf_cpp::Status`.

2. **Q2 — Host Event Loop Implementation (`nimble_port_run()` vs Controlled `ble_npl_eventq_get` Loop):**
   IDF's `nimble_port_stop()` returns `BLE_HS_EALREADY` without waking `nimble_port_run()` if `ble_hs_stop()` was already invoked via `request_stop_async()` or host never entered `ON` state (`nimble_port.c:394-396`), and `nimble_port_freertos.c:43` drops `xTaskCreatePinnedToCore` OOM. Confirm approval to drive `ble_npl_eventq_get(nimble_port_get_dflt_eventq(), ...)` directly inside `src/host.cpp`'s FreeRTOS task (matching `nimble_port_run()`'s `IRAM_ATTR` placement when `!BLE_LOW_SPEED_MODE` and avoiding raw `nimble_port_run()`/`nimble_port_stop()` hangs).

3. **Q3 — S0/S3 Behavior When `CONFIG_BT_NIMBLE_ENABLED=n` (`requires(kEnabled)` vs Runtime `NotSupported`):**
   On `esp32s2` (`SOC_BT_SUPPORTED == 0`), `requires` gating is mandatory (`release_classic_bt_memory()` and NimBLE operations fail at compile time). On `esp32`/`esp32s3` when `CONFIG_BT_NIMBLE_ENABLED=n` (e.g., default repo `sdkconfig.defaults`), should `HostSessionInitialized::create`, `UniqueMbuf` allocation, `HostIdentity`, and `BondStore` ALSO be compile-gated by `requires(Enabled && kEnabled)` (matching `idf_cpp_timer`'s `kSupportsIsrDispatch`), or remain instantiable on S0/S3 and return `HostError::Code::NotSupported` at runtime so non-templated multi-target `main` harnesses can branch with `if (nimble::kEnabled)` without template wrappers?

4. **Q4 — Stage 1A Pre-Start GATT Hook Seam for Wave 1A.3 (`idf_cpp_prov`):**
   Downstream `idf_cpp_prov` (`protocomm_ble` / BluFi-style C registration) must register GATT services during `HostSessionInitialized` (after `nimble_port_init()`, before `std::move(init).start()`) without leaking `host/ble_gatt.h` into Stage 1A public `.hpp` headers. Should `HostSessionInitialized` expose a guarded pre-start hook method (e.g. `HostStatus run_pre_start(core::FunctionRef<HostStatus() noexcept> hook) noexcept`, plus optional `on_gatts_register` raw hook)?

5. **Q5 — `UniqueMbuf` Pre-Init Pool Guard & Umbrella `idf.hpp` Inclusion:**
   - Calling `ble_hs_mbuf_att_pkt()` before `HostSessionInitialized::create()` hits uninitialized `os_msys` pools. Confirm checking `HostSession` active state inside `att_packet_impl()`/`from_bytes_impl()` and returning `HostError::Code::Disabled`.
   - Confirm whether `components/idf_cpp/include/idf_cpp/idf_cpp.hpp` should immediately re-export `idf_cpp/bt/nimble/nimble.hpp` on merge (with zero BT header leakage guaranteed on `esp32s2`), or defer umbrella update until Wave 1A completes.
