# `idf_cpp_nimble` — C++26 Bluetooth Low Energy (NimBLE) Core Host Guide

> **Namespace:** `idf_cpp::bt::nimble` · **Component:** `components/idf_cpp_nimble/` · **Header:** `#include "idf_cpp/bt/nimble/nimble.hpp"` (or leaf headers under `idf_cpp/bt/nimble/*.hpp`)  
> **Verification Tier:** **`Compile-verified [S1]`** *(Zero public BT/NimBLE header leakage verified across `esp32`, `esp32s2`, and `esp32s3` with Xtensa GCC 15.2.0 `-std=gnu++26`; physical `S0` hardware-in-the-loop test suite deferred to Leg-3/Leg-4.)*

---

## 1. Domain Overview & Architectural Design

`idf_cpp_nimble` provides the **Layer-1 foundational NimBLE host abstractions** (`ADR-010` / `ADR-015` Stage 1A.2): value types, non-colliding error handling, RAII packet buffers (`os_mbuf`), GAP service device metadata, security/CCCD bond store access, controller memory release, identity addresses, and a race-free two-phase typestate singleton lifecycle (`HostSessionInitialized` $\to$ `HostSessionRunning`).

Higher-level Bluetooth operations (GATT server tables, GAP advertising/scanning/connections, ATT/L2CAP streams) build cleanly above `HostSessionInitialized::run_pre_start(...)` without polluting Layer-1 headers.

### Mandatory Zero-Leakage Isolation
- Public headers (`include/idf_cpp/bt/nimble/*.hpp`) **never** include any ESP-IDF `nimble/*.h`, `host/*.h`, `services/gap/*.h`, `os/os_mbuf.h`, `esp_bt.h`, or `esp_nimble_cfg.h` headers.
- Downstream projects using `idf_cpp_core` + `idf_cpp_nimble` include only C++26 standard headers, Core primitives, and `"sdkconfig.h"`.
- On Bluetooth-less chips (`esp32s2`, `SOC_BT_SUPPORTED == 0`), `#include "idf_cpp/bt/nimble/nimble.hpp"` compiles cleanly with `idf_cpp::bt::nimble::kSupported == false` and rejects NimBLE/controller calls at compile time via C++20/26 `requires` clauses.

### Header Map (Tier-A Contracts)
| Header | Primary Symbols | Role |
| :--- | :--- | :--- |
| [config.hpp](../../components/idf_cpp_nimble/include/idf_cpp/bt/nimble/config.hpp) | `kSupported`, `kEnabled`, `kGapServiceEnabled`, `kSmScEnabled`, `kNvsPersistEnabled`, `kStaticToDynamicEnabled`, `kMaxBonds` | Normalized silicon & Kconfig feature traits |
| [error.hpp](../../components/idf_cpp_nimble/include/idf_cpp/bt/nimble/error.hpp) | `BleHciError`, `HostError`, `HostResult<T>`, `HostStatus`, `to_idf_result()`, `to_idf_status()` | Non-colliding host/HCI errors (`core::DomainErrorConvertible`) |
| [types.hpp](../../components/idf_cpp_nimble/include/idf_cpp/bt/nimble/types.hpp) | `AddressType`, `OwnAddressType`, `RandomAddressSubtype`, `BleAddress`, `UuidKind`, `BleUuid` | `constexpr` BLE address & SIG-normalized UUID value types |
| [mbuf.hpp](../../components/idf_cpp_nimble/include/idf_cpp/bt/nimble/mbuf.hpp) | `MbufTraits`, `BorrowedMbuf`, `MbufPoolStats`, `UniqueMbuf` | Move-only `os_mbuf` chain RAII & `os_msys` pool telemetry |
| [bond_store.hpp](../../components/idf_cpp_nimble/include/idf_cpp/bt/nimble/bond_store.hpp) | `StoreObjectType`, `StoreStatusEvent`, `StoreStatusPolicy`, `BondSecRecord`, `BondCccdRecord`, `BondStore`, `NvsBondStore` | Typed security/CCCD persistence & overflow eviction |
| [gap_service.hpp](../../components/idf_cpp_nimble/include/idf_cpp/bt/nimble/gap_service.hpp) | `GapAppearance`, `GapService` | Built-in GAP (`0x1800`) registration, name & appearance |
| [host.hpp](../../components/idf_cpp_nimble/include/idf_cpp/bt/nimble/host.hpp) | `ControllerMemory`, `release_classic_bt_memory()`, `release_all_bt_memory()`, `HostInitMode`, `HostConfig`, `HostSessionInitialized`, `HostSessionRunning`, `HostIdentity` | Controller RAM reclaim, typestate singleton host & identity |
| [nimble.hpp](../../components/idf_cpp_nimble/include/idf_cpp/bt/nimble/nimble.hpp) | Umbrella re-export | `// IWYU pragma: export` over all 7 leaf headers |

---

## 2. Target SoC Matrix (`S0` / `S1` Parity)

| Feature / Capability | `esp32` (`S0`) | `esp32s2` (`S1` BT-less) | `esp32s3` (`S1`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `idf_cpp/bt/nimble/nimble.hpp` header inclusion | `Yes` | `Yes (0 BT hdrs)` | `Yes` | Value types (`BleAddress`, `BleUuid`, `HostError`) always compile |
| `kSupported` (`soc::caps::kHasBle`) | `true` | `false` | `true` | Gated by `SOC_BT_SUPPORTED` & `SOC_BLE_SUPPORTED` |
| `kHasClassicBt` (`soc::caps::kHasBtClassic`) | `true` | `false` | `false` | Classic BT controller exists only on classic `esp32` |
| `HostSessionInitialized` / `HostSessionRunning` | `kEnabled` | Compile-time rejected | `kEnabled` | `requires(Enabled && kEnabled)` |
| `release_classic_bt_memory()` | Reclaims Classic BT RAM (`ESP_BT_MODE_CLASSIC_BT`) | Compile-time rejected | IDLE-checked `Ok` no-op | Must be called while controller is `IDLE` |
| `release_all_bt_memory()` | `esp_bt_mem_release(ESP_BT_MODE_BTDM)` | Compile-time rejected | `esp_bt_mem_release(ESP_BT_MODE_BLE)` | Irreversible until chip reset; controller must be `IDLE` |
| `GapService` | `kGapServiceEnabled` | Compile-time rejected | `kGapServiceEnabled` | Requires **both** `GAP_SERVICE=y` and `GATT_SERVER=y` |
| `NvsBondStore::init()` | `kNvsPersistEnabled` | Compile-time rejected | `kNvsPersistEnabled` | Requires `SECURITY_ENABLE=y` & `NVS_PERSIST=y` |
| Verification Tier | `Compile-verified [S1]` | `Compile-verified [S1]` | `Compile-verified [S1]` | S1 non-S0 targets lack local HIL rig |

---

## 3. Classic BT Memory Release Semantics (`esp32` vs `esp32s3`)

1. **Classic `esp32` (`kHasClassicBt == true`):**
   - `esp32` shares controller DRAM/BSS between Classic BT (BR/EDR) and BLE. Calling `release_classic_bt_memory()` executes `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` while the BT controller is `ESP_BT_CONTROLLER_STATUS_IDLE`, reclaiming Classic BT static memory to heap (~30 KB+ depending on IDF configuration). It is **idempotent** as long as the controller stays `IDLE`, and returns `core::Error::invalid_state()` if the controller is already initialized/enabled.
   - Calling `HostSessionInitialized::create()` with `HostInitMode::FullPort` invokes `nimble_port_init()`, which **unconditionally** calls `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` on `esp32`. If Classic BT coexistence is needed with an externally managed controller, use `HostInitMode::HostOnly` (`esp_nimble_init()`).
   - `release_all_bt_memory()` calls `esp_bt_mem_release(ESP_BT_MODE_BTDM)` when IDLE, permanently releasing all Bluetooth controller and host memory until reset.
2. **ESP32-S3 (`kHasClassicBt == false`, `soc::caps::kHasBt == true`):**
   - ESP32-S3 has a BLE-only controller (`ESP_BT_MODE_BTDM` is unsupported).
   - `release_classic_bt_memory()` checks `esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_IDLE` (returning `core::Error::invalid_state()` if active or `core::Error::not_supported()` if `CONFIG_BT_CONTROLLER_ENABLED=n`) and returns `Ok` as a safe cross-chip no-op.
   - `release_all_bt_memory()` invokes `esp_bt_mem_release(ESP_BT_MODE_BLE)`.
3. **ESP32-S2 (`soc::caps::kHasBt == false`):**
   - Both free functions and `ControllerMemory` static methods are removed from overload resolution (`requires(Enabled && idf_cpp::soc::caps::kHasBt)`), preventing invalid calls at compile time.

---

## 4. Two-Phase Typestate Host Lifecycle & Multi-Cycle Teardown

NimBLE is a process-wide singleton (`nimble_port_*`, `ble_hs_cfg`, `ble_hs_ctx`) whose GATT service table becomes immutable once the host starts. `idf_cpp_nimble` encodes this state machine in types:

```text
  [Idle] --(create(cfg))--> [HostSessionInitialized] --(std::move(s).start())--> [HostSessionRunning]
    ^                                |                                                    |
    |                                +--(~dtor / reset())--> deinit                       |
    +-------------------(std::move(s).stop(timeout) / ~dtor outside nimble_host)----------+
```

### Phase 1 (`HostSessionInitialized`)
- `create(HostConfig config = {})` validates non-ISR context, stack size (`>= max(2048, configMINIMAL_STACK_SIZE)`), priority (`< configMAX_PRIORITIES`), core affinity (`< soc::caps::kCpuCores`), Kconfig availability (`sm_*`, `sm_static_passkey`), and `CustomCallback` completeness **before** initializing NimBLE.
- Captures a once-per-process baseline snapshot of `ble_hs_cfg` before applying `HostConfig` overrides so subsequent cycles start cleanly without leaking prior security settings or stale callback pointers.
- Pre-start setup window: call `init_gap_service()`, `set_gap_device_name()`, `init_bond_store()`, or `run_pre_start(hook)` to register custom GATT services before launching the event loop. `init_gap_service()` executes `ble_svc_gap_init()` strictly once per cycle while in `Initialized` phase.
- `std::move(init).start()` requires rvalue ownership. If `xTaskCreatePinnedToCore` returns out-of-memory (`HostError::Code::NoMem`), `*this` remains intact in `Initialized` so its destructor or caller still cleanly deinitializes controller/host allocations.

### Phase 2 (`HostSessionRunning`) & Deterministic Heap Reclamation
- **Caller Constraint:** `stop()`, `request_stop_async()`, and `~HostSessionRunning()` **must** execute outside the `nimble_host` task and outside ISR context. Calling `stop()` or `request_stop_async()` from `nimble_host` or an ISR fails fast with `HostError::Code::Invalid`. If `~HostSessionRunning()` runs illegally from inside `nimble_host` or ISR, it logs an error instead of self-deadlocking.
- **Race-Free Teardown Protocol (`std::move(running).stop(timeout)`):**
  1. **Static Pinned Listener:** Uses singleton static storage (`ble_hs_stop_listener` + semaphore) guarded by atomic armed flags rather than stack-local listener variables. If `stop(timeout)` returns `HostError::Code::Timeout`, the handle remains valid in `Running`/`Stopping` state without freeing NimBLE memory under a live task and without causing dangling-stack SLIST corruption or SLIST double-insertion loops when `stop()` is retried.
  2. **Graceful `BLE_HS_EALREADY`:** If the host protocol was already disabled (e.g., following an earlier `request_stop_async()`), `stop()` skips waiting on protocol stop and proceeds directly to task exit.
  3. **Synchronous Task & Stack Reclamation:** Instead of upstream `nimble_port_freertos.c`'s self-deleting `vTaskDelete(nullptr)` (which defers TCB + 4 KB+ stack reclamation to the FreeRTOS Idle task and can race with `nimble_port_deinit()` on SMP cores), `nimble_host` deinitializes its static exit event, signals completion, and calls `vTaskSuspend(nullptr)`. The external `stop()` caller spins until `eTaskGetState(host_task) == eSuspended`, calls `vTaskDelete(host_task)` synchronously freeing the TCB and stack immediately, and only then runs `nimble_port_deinit()` (or `esp_nimble_deinit()` in `HostOnly` mode).
  4. **Clean Multi-Cycle Reset:** Restores `ble_hs_cfg` to its pre-first-use Kconfig snapshot, clears `ble_svc_gap_set_chr_changed_cb(nullptr)` and internal `GapService` state, destroys stored `TaskCallback`s, and transitions back to `Idle` ready for the next `HostSessionInitialized::create()` cycle. Under `CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC=y`, this preserves clean heap watermarks across repeated init/stop cycles.

---

## 5. Domain Error Model & `UniqueMbuf` Memory Rules

- **Numeric Collision Avoidance:** NimBLE core errors (`1..31`) and shifted protocol bases (`ATT 0x100`, `HCI 0x200`, `L2CAP 0x300`, `SM local 0x400`, `SM peer 0x500`, `HW 0x600`) numerically collide with ESP-IDF `esp_err_t` constants (e.g., `BLE_HS_ERR_ATT_BASE + 1 == 0x101 == ESP_ERR_NO_MEM`). `HostError` and `BleHciError` preserve exact raw NimBLE/HCI fidelity and explicitly convert to canonical `idf_cpp::core::Error` via `to_error()` / `to_idf_result()` / `to_idf_status()`. Neither error type defines `operator bool()` to prevent truthiness polarity bugs.
- **`os_error` Isolation (`UniqueMbuf`):** `os_mbuf` functions return `os_error` (`OS_ENOMEM == 1`, `OS_EINVAL == 2`) rather than `BLE_HS_E*` (`BLE_HS_EAGAIN == 1`). `UniqueMbuf` translates `os_error` cleanly into `HostError` (`OS_ENOMEM` $\to$ `NoMem`, `OS_EINVAL`/`OS_INVALID_PARM` $\to$ `Invalid`).
- **Pre-Init Mbuf Guard:** `UniqueMbuf::att_packet()`, `from_bytes()`, `allocate_pkthdr()`, and `msys_stats()` check that `HostSession` is initialized before querying/allocating `os_msys` pools (preventing `BLE_STATIC_TO_DYNAMIC` lazy pool allocation leaks while `Idle`), returning `HostError::Code::Disabled` cleanly if uninitialized.
- **Empty / Moved-From Mbuf Invariants:** An empty `UniqueMbuf` reports `is_pkthdr() == false`, `length() == 0U`, `pkthdr_length() == std::nullopt`, and rejects `append()`, `to_bytes()`, `copy_from()`, `trim_front()`, `trim_back()`, `concat()`, and `duplicate()` with `HostError::Code::Invalid`.

---

## 6. Relevant `sdkconfig` (`CONFIG_BT_*` / `CONFIG_BT_NIMBLE_*`) Reference

| Kconfig Symbol | Default | Impact in `idf_cpp_nimble` |
| :--- | :--- | :--- |
| `CONFIG_SOC_BT_SUPPORTED` | SoC-defined | `1` on `esp32`/`esp32s3`; unset/`0` on `esp32s2`. Controls `bt` link & `ControllerMemory` availability. |
| `CONFIG_BT_ENABLED` | `n` | Master Bluetooth switch. When `n`, `kEnabled == false` and zero BT headers/libs are pulled. |
| `CONFIG_BT_CONTROLLER_ENABLED` | `y` (when BT on) | Controls `kControllerEnabled` and `esp_bt.h` inclusion in `ControllerMemory`. |
| `CONFIG_BT_NIMBLE_ENABLED` | `n` | Enables NimBLE stack (`kEnabled == true`); unlocks `HostSession`, `UniqueMbuf`, `BondStore`, `HostIdentity`. |
| `CONFIG_BT_NIMBLE_GAP_SERVICE` | `y` | Enables built-in GAP GATT service (`0x1800`) when paired with `GATT_SERVER=y`. |
| `CONFIG_BT_NIMBLE_GATT_SERVER` | `y` | Required alongside `GAP_SERVICE` (`kGapServiceEnabled`) because `ble_svc_gap.c` depends on GATTS. |
| `CONFIG_BT_NIMBLE_GAP_DEVICE_NAME_MAX_LEN` | `31` | Exposed as `kMaxGapDeviceNameLen` and `GapService::kMaxDeviceNameLen`. |
| `CONFIG_BT_NIMBLE_SECURITY_ENABLE` | `y` | Controls `kSmEnabled` and SM config overrides (`sm_io_cap`, `sm_bonding`, `sm_mitm`, etc.). |
| `CONFIG_BT_NIMBLE_SM_SC` | `y` | Exposed as `kSmScEnabled` / `BondStore::kSmScSupported`. Note `ble_store_*` read/iterate return `NotSupported` when `n`. |
| `CONFIG_BT_NIMBLE_SM_SC_ONLY` | `n` | Exposed as `kSmScOnlyDefault`. Overridable per-session via `HostConfig::sm_sc_only`. |
| `CONFIG_BT_NIMBLE_STATIC_PASSKEY` | `n` | Controls `kStaticPasskeyEnabled`; required to set `HostConfig::sm_static_passkey` (`0..999999`). |
| `CONFIG_BT_NIMBLE_NVS_PERSIST` | `n` | Controls `kNvsPersistEnabled`, `BondStore::kPersistsInNvs`, `nvs_flash` link, and `NvsBondStore::init()`. |
| `CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC` | `n` | Exposed as `kStaticToDynamicEnabled`. Allocates NimBLE contexts dynamically for heap reclamation across stop cycles. |
| `CONFIG_BT_NIMBLE_MAX_BONDS` | `3` | Exposed as `kMaxBonds` and `BondStore::kMaxBonds`. |
| `CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE` | `4096` | Default byte size for `HostConfig::host_task_stack_size` (`>= max(2048, configMINIMAL_STACK_SIZE)`). |
| `CONFIG_BT_NIMBLE_PINNED_TO_CORE` | `0` | Default core ID for `HostConfig::host_task_core_id`. |
| `CONFIG_BT_NIMBLE_LOW_SPEED_MODE` | `n` | Places `nimble_host` task loop in Flash (`n` puts loop in IRAM via `IDF_CPP_IRAM_ATTR`). |

---

## 7. Recipes

### Recipe A — Two-Phase Init, Pre-Start Setup, Sync & Clean Multi-Cycle Teardown

```cpp
#include "idf_cpp/bt/nimble/nimble.hpp"
#include "esp_log.h"
#include "nvs_flash.h" // Only if CONFIG_BT_NIMBLE_NVS_PERSIST=y

namespace nimble = idf_cpp::bt::nimble;

void run_ble_cycle() noexcept {
    if constexpr (nimble::kNvsPersistEnabled) {
        (void)nvs_flash_init();
    }

    auto init_res = nimble::HostSessionInitialized::create(nimble::HostConfig{
        .on_sync = []() noexcept {
            if (auto st = nimble::HostIdentity::ensure_address(); !st.has_value()) {
                ESP_LOGE("app", "ensure_address failed: %.*s",
                         static_cast<int>(st.error().name().size()), st.error().name().data());
            }
        },
        .on_reset = [](nimble::HostError reason) noexcept {
            ESP_LOGW("app", "host reset: %.*s",
                     static_cast<int>(reason.name().size()), reason.name().data());
        },
    });
    if (!init_res.has_value()) {
        return;
    }

    nimble::HostSessionInitialized init = std::move(*init_res);
    if constexpr (nimble::kGapServiceEnabled) {
        (void)init.init_gap_service();
        (void)init.set_gap_device_name("esp32-cpp");
    }

    auto running_res = std::move(init).start();
    if (!running_res.has_value()) {
        return; // `init` destructor cleans up controller + host automatically on OOM.
    }

    nimble::HostSessionRunning running = std::move(*running_res);
    // ... run application work outside nimble_host task ...

    auto stop_st = std::move(running).stop();
    if (!stop_st.has_value()) {
        ESP_LOGE("app", "stop failed: %d", stop_st.error().raw());
    }
}
```

### Recipe B — Constexpr BLE Addresses & SIG-Normalized UUIDs (0 Heap Allocation)

```cpp
#include "idf_cpp/bt/nimble/types.hpp"

constexpr auto kAddrRes = idf_cpp::bt::nimble::BleAddress::parse(
    idf_cpp::bt::nimble::AddressType::Random, "C1:02:03:04:05:06");
static_assert(kAddrRes.has_value());
static_assert(kAddrRes->random_subtype() ==
              idf_cpp::bt::nimble::RandomAddressSubtype::Static);

constexpr auto kGattUuid = idf_cpp::bt::nimble::BleUuid::from_u16(0x180AU);
constexpr auto kFullSig =
    idf_cpp::bt::nimble::BleUuid::parse("0000180a-0000-1000-8000-00805f9b34fb");
static_assert(kFullSig.has_value());
static_assert(kGattUuid == *kFullSig); // Semantic SIG-Base equality
static_assert(!kGattUuid.identical_encoding(*kFullSig)); // Wire form differs (16-bit vs 128-bit)
```

### Recipe C — Safe Mbuf Construction, Concatenation & Bounded Readback

```cpp
#include <array>
#include <cstddef>
#include "idf_cpp/bt/nimble/mbuf.hpp"

idf_cpp::bt::nimble::HostStatus build_and_read_mbuf() noexcept {
    constexpr std::array<std::byte, 4> kHead{
        std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04}};
    constexpr std::array<std::byte, 2> kTail{std::byte{0x05}, std::byte{0x06}};

    auto head = idf_cpp::bt::nimble::UniqueMbuf::from_bytes(kHead);
    if (!head.has_value()) {
        return std::unexpected(head.error());
    }
    auto tail = idf_cpp::bt::nimble::UniqueMbuf::from_bytes(kTail);
    if (!tail.has_value()) {
        return std::unexpected(tail.error());
    }
    if (auto st = head->concat(std::move(*tail)); !st.has_value()) {
        return std::unexpected(st.error());
    }

    std::array<std::byte, 8> out{};
    auto copied = head->to_bytes(out);
    if (!copied.has_value()) {
        return std::unexpected(copied.error());
    }
    return {};
}
```
