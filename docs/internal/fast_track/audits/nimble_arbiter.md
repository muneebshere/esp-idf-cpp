# Wave 1A.2 Tier-1 Neon Arbitration & Independent Red-Team Audit — `idf_cpp_nimble` (`idf_cpp::bt::nimble`)

**Final Verdict:** **`PASS_WITH_CHANGES`** *(Both blind analyst drafts are reconciled; **`6 BLOCKER`**, **`8 MAJOR`**, and **`3 MINOR`** defects are resolved below into the **Binding Locked Contract Spec** ready for `ft-leg2-implementer`.)*

---

## 1. Raw-First Tool Verification Trace

All authoritative rules and raw ESP-IDF v6.1 sources were inspected **strictly BEFORE** opening either `nimble_completeness.md` or `nimble_safety_draft.md`:

1. **Governance & Manifests Read First:**
   - [INDEPENDENT_AUDIT_PLAYBOOK.md](../../playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md), [MCP_TOOLING_PLAYBOOK.md](../../playbooks/MCP_TOOLING_PLAYBOOK.md)
   - [01_CPP_CORE_CHARTER.md](../../phase1/01_CPP_CORE_CHARTER.md) (§1.2–§1.5, §2–§4)
   - [04_LAYER_C_PER_HEADER_AUDIT.md](../../phase0/04_LAYER_C_PER_HEADER_AUDIT.md) (§2 rows 28–41, §3 `AUD-L1L2-001..004`)
   - [nimble_leg2_surface.json](../inputs/nimble_leg2_surface.json), [10_STAGE_1A_1B_FAST_TRACK_PLAN.md](../../planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md), [sdkconfig.defaults](sdkconfig.defaults)
2. **Raw ESP-IDF v6.1 Headers & Sources Inspected Independently (Before Analyst Drafts):**
   - All `14 / 14` L1 NimBLE headers: `host/ble_hs.h`, `host/ble_hs_id.h`, `host/ble_hs_mbuf.h`, `host/ble_hs_stop.h`, `host/ble_store.h`, `host/ble_uuid.h`, `services/gap/ble_svc_gap.h`, `store/config/ble_store_config.h`, `host/util/util.h`, `nimble/ble.h`, `nimble/nimble_port.h`, `os/os_mbuf.h`, `porting/npl/{esp-idf,freertos}/include/nimble/nimble_port_freertos.h`.
   - Both bounded `esp_bt.h` headers: `components/bt/include/esp32/include/esp_bt.h` and `components/bt/include/esp32c3/include/esp_bt.h`.
   - Raw C implementations & build/config files: `nimble_port.c`, `ble_hs.c`, `ble_hs_cfg.c`, `ble_hs_stop.c`, both `nimble_port_freertos.c` variants, `ble_svc_gap.c`, `ble_svc_gap_stub.h`, `ble_store.c`, `ble_store_config.c`, `ble_store_nvs.c`, `ble_store_util.c`, `ble_uuid.c`, `ble_hs_id.c`, `ble_hs_mbuf.c`, `host/util/src/addr.c`, `os_mbuf.c`, `protocomm_nimble.c`, `controller/esp32/bt.c`, `controller/esp32c3/bt.c`, `components/bt/CMakeLists.txt`, `components/bt/Kconfig`, `components/bt/host/nimble/CMakeLists.txt`, `components/bt/host/nimble/Kconfig.in`, `port/include/esp_nimble_cfg.h`, `docs/en/api-reference/bluetooth/nimble/index.rst`.
   - MCP (`codebase-memory-mcp`): `search_code` on `motivating-firmware-project/components/wifi-connection-manager/provisioning-client.cpp`, `esp-idf-v61` `esp_bt_controller_mem_release` across all SoCs, and `ble_svc_gap_init` / `ble_svc_gap_stub` callers.
3. **Analyst Drafts Opened & Reconciled Only After Independent Baseline:**
   - [nimble_completeness.md](nimble_completeness.md) (Analyst 1)
   - [nimble_safety_draft.md](nimble_safety_draft.md) (Analyst 2)
   - Cross-checked against workspace `idf_cpp_core` (`handle.hpp`, `traits_and_units.hpp`, `soc_caps.hpp`), `idf_cpp_timer/include/idf_cpp/timer/timer.hpp`, `idf_cpp/include/idf_cpp/idf_cpp.hpp`, `esp_blufi.c`, and `components/freertos/FreeRTOS-Kernel-SMP/tasks.c` (`vTaskDelete`).

---

## 2. Accounting Verification (`16 / 16` In-Scope Headers — `0` Missing, `0` Option-2 Creep)

| # | Header Path (`${IDF_PATH}\...`) | LOC | Bucket | Locked C++26 Surface (`idf_cpp::bt::nimble`) | Header Isolation |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 1 | `bt/host/nimble/.../host/ble_hs.h` | 532 | `Include-Opt1` | `HostConfig`, `HostError`, `SmIoCap`, `KeyDistFlag`/`KeyDistFlags`, `HostSessionInitialized`, `HostSessionRunning` (`is_enabled`, `is_synced`, `schedule_reset`); `ble_hs_shutdown` dead (`#ifdef MYNEWT`) | `src/host.cpp` only |
| 2 | `bt/host/nimble/.../host/ble_hs_id.h` | 132 | `Include-Opt1` | `HostIdentity` (`generate_random`, `set_random`, `copy_address`, `infer_own_address_type`) + `IdentityAddressInfo` | `src/host.cpp` only |
| 3 | `bt/host/nimble/.../host/ble_hs_mbuf.h` | 82 | `Include-Micro` | `UniqueMbuf::att_packet()`, `from_bytes()`, `to_bytes()` | `src/mbuf.cpp` only |
| 4 | `bt/host/nimble/.../host/ble_hs_stop.h` | 86 | `Include-Opt1` | `HostSessionRunning::stop()`, `request_stop_async()` (static pinned `ble_hs_stop_listener`s) | `src/host.cpp` (`extern "C"` + `os/queue.h`) |
| 5 | `bt/host/nimble/.../host/ble_store.h` | 460 | `Include-Opt1` | `BondStore`, `StoreObjectType`, `StoreStatusEvent`, `StoreStatusPolicy`, `BondSecKey`/`Record`, `BondCccdKey`/`Record` | `src/bond_store.cpp` only |
| 6 | `bt/host/nimble/.../host/ble_uuid.h` | 283 | `Include-Micro` | `BleUuid` (`constexpr` value type: `from_u16/32/128_le/128_be/bytes`, `parse`, `to_fixed_string`, `format_to`, `u16`, `u32`, `bytes128_le`, `identical_encoding`) | Pure `.hpp` (`0` C include) |
| 7 | `bt/host/nimble/.../services/gap/ble_svc_gap.h` | 71 | `Include-Opt1` | `GapService` (`init`, `set_device_name`, `device_name`, `copy_device_name`, `set_appearance`, `appearance`, `set_characteristic_changed_callback`) + `GapAppearance` *(EAD key material deferred w/ `ble_ead.h`)* | `src/gap_service.cpp` only |
| 8 | `bt/host/nimble/.../store/config/ble_store_config.h` | 39 | `Include-Opt1` | `BondStore::init_default_store()`, `NvsBondStore::init()`, `HostSessionInitialized::init_bond_store()` (encapsulates missing `extern "C" void ble_store_config_init(void);`) | `src/bond_store.cpp` only |
| 9 | `bt/host/nimble/.../host/util/util.h` | 46 | `Include-Opt1` | `HostIdentity::ensure_address(bool prefer_random)` | `src/host.cpp` only |
| 10 | `bt/host/nimble/.../nimble/ble.h` | 318 | `Include-Opt1` | `BleAddress`, `AddressType`, `OwnAddressType`, `RandomAddressSubtype`, `BleHciError` | Pure `.hpp` (`0` C include) |
| 11 | `bt/host/nimble/.../nimble/nimble_port.h` | 83 | `Include-Opt1` | `HostSessionInitialized` / `HostSessionRunning` (`HostInitMode::FullPort` = `nimble_port_{init,deinit}`, `HostInitMode::HostOnly` = `esp_nimble_{init,deinit}`, internal `nimble_port_get_dflt_eventq()`) | `src/host.cpp` only |
| 12 | `bt/host/nimble/.../os/os_mbuf.h` | 1,750 | `Include-Micro` | `UniqueMbuf` (`adopt`, `allocate_pkthdr`, `append`, `to_bytes`, `copy_from`, `trim_front`, `trim_back`, `concat`, `duplicate`, `is_pkthdr`, `length`, `pkthdr_length`, `msys_stats`) + `BorrowedMbuf`, `MbufPoolStats` | `src/mbuf.cpp` only (fwd-decl `struct os_mbuf;`) |
| 13 | `bt/host/nimble/.../porting/npl/esp-idf/include/nimble/nimble_port_freertos.h` | 41 | `Include-Opt1` | Superseded/internalized by `HostSession` checked FreeRTOS host task + deterministic suspend/delete exit | `src/host.cpp` only |
| 14 | `bt/host/nimble/.../porting/npl/freertos/include/nimble/nimble_port_freertos.h` | 57 | `Include-Opt1` | Superseded/internalized by `HostSession` checked FreeRTOS host task + deterministic suspend/delete exit | `src/host.cpp` only |
| 15 | `bt/include/esp32/include/esp_bt.h` | 749 | Active (`S0`) | Bounded to `release_classic_bt_memory()`, `release_all_bt_memory()`, `ControllerMemory` (`esp_bt_controller_mem_release`, `esp_bt_mem_release`, `esp_bt_controller_get_status`) | `src/host.cpp` only (`#if SOC_BT_SUPPORTED`) |
| 16 | `bt/include/esp32c3/include/esp_bt.h` | 968 | Active (`S1` S3) | Bounded to `release_classic_bt_memory()` (S3 IDLE-checked no-op), `release_all_bt_memory()` (`ESP_BT_MODE_BLE` on S3), `ControllerMemory` | `src/host.cpp` only (`#if SOC_BT_SUPPORTED`) |

- **Accounting:** `14 / 14` L1 NimBLE headers + `2 / 2` bounded `esp_bt.h` headers = **`16 / 16` matched (`0` missing, `0` Option-2 GATT/GAP/ATT/L2CAP/SM/VHCI creep)**.

---

## 3. Prioritized Findings Table

| Finding ID | Severity | File / Symbol | Independent Raw Evidence | Draft Issue vs. Required Correction |
| :--- | :-: | :--- | :--- | :--- |
| **`ARB-NIM-001`** | **`BLOCKER`** | `host.hpp` / `HostSessionTraits` | [handle.hpp:25-34](../../../../components/idf_cpp_core/include/idf_cpp/core/handle.hpp#L25-L34) strictly requires `{ t.destroy(p) } noexcept;` (1-arg overload) to satisfy `core::HandleTraits`. | Analyst 2 (`nimble_safety_draft.md:1549-1559`) only declares 2-arg `destroy(StateTag, Pointer)` and asserts `static_assert(core::HandleTraits<HostSessionTraits>)` -> **hard compile failure**. **Fix:** Add `void destroy(Pointer token) noexcept;` alongside the two per-state overloads. |
| **`ARB-NIM-002`** | **`BLOCKER`** | `host.hpp` / `KeyDistFlags` | [traits_and_units.hpp:25-34](../../../../components/idf_cpp_core/include/idf_cpp/core/traits_and_units.hpp#L25-L34) requires `enable_bitmask_operators<E> == true` for `core::Flags<E>`. | Analyst 2 (`nimble_safety_draft.md:1499-1504`) writes `using KeyDistFlags = core::Flags<KeyDistFlag>;` without specializing `enable_bitmask_operators` -> **hard compile failure**. **Fix:** Specialize `idf_cpp::core::enable_bitmask_operators<idf_cpp::bt::nimble::KeyDistFlag> = true` in `namespace idf_cpp::core` before `KeyDistFlags`. |
| **`ARB-NIM-003`** | **`BLOCKER`** | `host.hpp` / `HostIdentity` | [01_CPP_CORE_CHARTER.md](../../phase1/01_CPP_CORE_CHARTER.md) §1.2 (`AUD-008`) & C++20/26 `[module.interface]`: `IDF_CPP_EXPORT` is illegal inside class definitions. | Analyst 2 (`nimble_safety_draft.md:1687-1720`) places `IDF_CPP_EXPORT` on all 5 member templates inside `class HostIdentity` -> fails `lint_charter.py` and module compilation. **Fix:** Remove `IDF_CPP_EXPORT` from member declarations inside `HostIdentity`. |
| **`ARB-NIM-004`** | **`BLOCKER`** | `config.hpp` / `kGapServiceEnabled` | `ble_svc_gap.c:30` gates ALL `ble_svc_gap_*` symbols on `#if MYNEWT_VAL(BLE_GATTS) && CONFIG_BT_NIMBLE_GAP_SERVICE`. | Analyst 2 (`nimble_safety_draft.md:214-218`) omits `CONFIG_BT_NIMBLE_GATT_SERVER` (caught independently by Analyst 1 §2). Builds with `GATT_SERVER=n && GAP_SERVICE=y` fail to link. **Fix:** Require `CONFIG_BT_NIMBLE_GAP_SERVICE && CONFIG_BT_NIMBLE_GATT_SERVER`. |
| **`ARB-NIM-005`** | **`BLOCKER`** | `src/host.cpp` / `stop()` `ble_hs_stop_listener` | `ble_hs_stop.c:97-99,215,258-314` links `listener` into global `ble_hs_stop_listeners` SLIST until async disconnect or `BLE_HOST_STOP_TIMEOUT_MS` completes. | Analyst 2 (`nimble_safety_draft.md:1763-1767`) uses stack-local `sync_listener` + `stop_done_sem` and returns early on `timeout` -> **stack UAF crash** when `ble_hs_stop_done()` later fires, and re-arming an active static node causes an **infinite SLIST loop**. **Fix:** Store `s_sync_stop_listener`, `s_async_stop_listener`, `s_stop_done_sem`, `s_exit_event`, `s_host_exit_sem` in static singleton storage guarded by atomic `s_sync_stop_armed` / `s_async_stop_armed` flags. |
| **`ARB-NIM-006`** | **`BLOCKER`** | `src/host.cpp` / Host task exit & stack reclamation | `FreeRTOS-Kernel-SMP/tasks.c:2248-2276` proves `vTaskDelete(nullptr)` (self-delete) sets `xDeleteTCBInIdleTask = pdTRUE`, racing with immediate `nimble_port_deinit()` on dual-core AND deferring 4 KB+ TCB/stack free to Idle task. `nimble_port_freertos.c:57-58` also skips `host_task_h = NULL` on self-delete. | Analyst 2 (`nimble_safety_draft.md:1759`) uses `xSemaphoreGive(host_exit_sem); vTaskDelete(nullptr);`. **Fix:** Host task calls `ble_npl_event_deinit(&s_exit_event); xSemaphoreGive(s_host_exit_sem); vTaskSuspend(nullptr);`. External stopper takes `s_host_exit_sem`, awaits `eTaskGetState(host_task) == eSuspended`, calls `vTaskDelete(host_task)` (synchronously freeing TCB + stack!), clears `s_host_task`, then calls `nimble_port_deinit()` / `esp_nimble_deinit()`. |
| **`ARB-NIM-007`** | **`MAJOR`** | `bond_store.hpp` / `StoreStatusEvent`, `round_robin_status_policy` | `ble_store_util.c:454-458` dereferences `event->overflow.value->cccd.peer_addr` and `csfc.peer_addr` on `BLE_STORE_EVENT_OVERFLOW`. | Analyst 2 (`nimble_safety_draft.md:1212-1216`) omits `peer_addr` from `StoreStatusEvent`; invoking `ble_store_util_status_rr` with null `value` crashes for `Cccd`/`Csfc`. **Fix:** Add `std::optional<BleAddress> peer_addr{std::nullopt};` to `StoreStatusEvent`, populate in C trampoline, and synthesize a local `union ble_store_value` before calling `ble_store_util_status_rr` (returning `Invalid` if `peer_addr` missing for `Cccd`/`Csfc`). |
| **`ARB-NIM-008`** | **`MAJOR`** | `src/host.cpp`, `src/bond_store.cpp` / `HostIdentity`, `BondStore` | `ble_hs_id.c:236,342,433` and `ble_store.c:34,57,98` call `ble_hs_lock()` (aborts if `ble_hs_mutex` uninitialized/deinited). `ble_store.c:200-204,267-268` call `BLE_HS_DBG_ASSERT` on invalid `peer_addr.type` or missing key-present flag. | Analyst 2 lacks `is_host_initialized()` guards and `write_*_sec`/`read_peer_sec` pre-validation; `init_default_store()` returns `void`. **Fix:** Return `HostError::Code::Disabled` when `HostSession` is `Idle`; validate `peer_addr.type` (`Public`/`Random`) and `(ltk_present \|\| irk_present \|\| csrk_present)` returning `Invalid`; make `init_default_store()` / `NvsBondStore::init()` return `[[nodiscard]] HostStatus`. |
| **`ARB-NIM-009`** | **`MAJOR`** | `host.hpp`, `gap_service.hpp`, `mbuf.hpp`, `types.hpp` | `nimble_leg2_surface.json` & `04_LAYER_C_PER_HEADER_AUDIT.md` rows 28–41 explicitly list `ble_hs_{is_enabled,synced,sched_reset}`, `ble_svc_gap_init`, `esp_nimble_{init,deinit}`, `os_msys_{get_pkthdr,count,num_free}`, `os_mbuf_{concat,dup}`, `ble_uuid_init_from_buf`. | Omitted in Analyst 2 draft. **Fix:** Add `HostSessionRunning::{is_enabled,is_synced,schedule_reset}`, `HostConfig::init_mode` (`FullPort`/`HostOnly`), `GapService::init()` & `HostSessionInitialized::init_gap_service()`, `UniqueMbuf::{allocate_pkthdr,concat,duplicate,msys_stats}` (`MbufPoolStats`), and `BleUuid::from_bytes()`. |
| **`ARB-NIM-010`** | **`MAJOR`** | `host.hpp` / `HostConfig::release_classic_bt_mem_on_init` | `nimble_port.c:298-300` unconditionally calls `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` on `esp32`. | Analyst 2's `bool release_classic_bt_mem_on_init{true};` is deceptive when set to `false` under `nimble_port_init()`. **Fix:** Remove this field from `HostConfig`; replace with `HostInitMode init_mode{HostInitMode::FullPort};` and document exact Classic BT release behavior. |
| **`ARB-NIM-011`** | **`MAJOR`** | `host.hpp` / `HostSessionInitialized` pre-start seam | `provisioning-client.cpp:151-186` & `protocomm_nimble.c:630-677` require GATT service / GAP / store setup between port init and host-task start. | Analyst 1 Esc #1 & Analyst 2 Q4. **Fix:** Add `HostSessionInitialized::run_pre_start(core::FunctionRef<HostStatus() noexcept>)` + `init_gap_service()` + `set_gap_device_name()` + `init_bond_store()`, keeping `host/ble_gatt.h` strictly out of Stage 1A `.hpp`. |
| **`ARB-NIM-012`** | **`MAJOR`** | `src/host.cpp` / validation & S3 `release_all_bt` | `esp32c3/include/esp_bt.h:56` marks `ESP_BT_MODE_BTDM` unsupported on S3; `HostConfig::kMinStackSize` is `2048U`. | Analyst 2 checked `configMINIMAL_STACK_SIZE` instead of `kMinStackSize`, omitted `host_task_priority < configMAX_PRIORITIES`, and passed `ESP_BT_MODE_BTDM` on S3. **Fix:** Validate `>= max(kMinStackSize, configMINIMAL_STACK_SIZE)` and `< configMAX_PRIORITIES`; pass `ESP_BT_MODE_BTDM` iff `kHasBtClassic`, else `ESP_BT_MODE_BLE`. |
| **`ARB-NIM-013`** | **`MAJOR`** | `mbuf.hpp` / `UniqueMbuf` member templates & empty contract | `os_mbuf.c:250-284` (`os_msys_count` = total pool blocks, NOT allocated count); constrained member templates require `.template` syntax in generic code. | Analyst 2 constrained instance methods (`append`, `to_bytes`, `copy_from`, `trim_*`) as member templates and left empty-handle behavior implicit. **Fix:** Gate static factories (`att_packet`, `from_bytes`, `allocate_pkthdr`, `msys_stats`) on `requires(Enabled && kEnabled)`; keep instance methods non-template with explicit empty-handle contracts (`Invalid`). |
| **`ARB-NIM-014`** | **`MAJOR`** | `types.hpp` / `BleUuid` comparison docstring | `ble_uuid.c:130-132`: `ble_uuid_cmp()` compares `uuid1->type != uuid2->type` directly without SIG Base normalization. | Analyst 2's docstring (`nimble_safety_draft.md:858-859,903`) falsely claims `operator==` matches `ble_uuid_cmp()`. **Fix:** Keep SIG-normalized `operator==`/`<=>` and `identical_encoding()`, and document the intentional semantic distinction accurately. |
| **`ARB-NIM-015`** | **`MINOR`** | `error.hpp` / `HostError` | Charter `AUD-015` polarity safety invariant. | Add `static_assert(!std::is_convertible_v<HostError, bool>);`. |
| **`ARB-NIM-016`** | **`MINOR`** | `bond_store.hpp`, `src/host.cpp` | `ble_store.c:30,53,94,687` (`BLE_SM_SC`); `ble_hs.c:1182-1184` only calls `ble_svc_gap_deinit()` under `BLE_STATIC_TO_DYNAMIC`. | Expose `BondStore::kSmScSupported = kSmScEnabled`; unconditionally reset `ble_svc_gap_set_chr_changed_cb(nullptr)` on teardown when `kGapServiceEnabled`. |
| **`ARB-NIM-017`** | **`MINOR`** | `CMakeLists.txt` | `esp32s2` has `CONFIG_SOC_BT_SUPPORTED` unset (`0`), as do future BT-less SoCs. | Use `if(CONFIG_SOC_BT_SUPPORTED)` instead of hardcoding `NOT "${idf_target}" STREQUAL "esp32s2"` when conditionally appending `bt` to `PRIV_REQUIRES`. |

---

## 4. Definitive Rulings on All Open Design Questions & Escalations

1. **Q1 (Domain Return Types — `HostResult<T>`/`HostStatus` vs `idf_cpp::Result`/`Status`):** **LOCKED `HostResult<T>` / `HostStatus`** (`std::expected<T, HostError>`) across all NimBLE stack APIs (`HostSession*`, `UniqueMbuf`, `HostIdentity`, `GapService`, `BondStore`, `NvsBondStore`) with `HostError` & `BleHciError` satisfying `core::DomainErrorConvertible` + `to_idf_result()` / `to_idf_status()`. `release_classic_bt_memory()` / `release_all_bt_memory()` / `ControllerMemory` return `core::Status` (`esp_err_t` boundary). Eliminates numeric collision (`0x101 == ESP_ERR_NO_MEM == BLE_HS_ERR_ATT_BASE + 1`).
2. **Q2 (Controlled Eventq Loop vs Raw `nimble_port_run()`/`nimble_port_stop()`):** **LOCKED controlled `ble_npl_eventq_get(nimble_port_get_dflt_eventq(), BLE_NPL_TIME_FOREVER)` loop** in `src/host.cpp` (marked `IDF_CPP_IRAM_ATTR` when `!MYNEWT_VAL(BLE_LOW_SPEED_MODE)`), combined with static pinned `ble_hs_stop_listener`s (`ARB-NIM-005`) and **`vTaskSuspend(nullptr)` + external `vTaskDelete(host_task)`** (`ARB-NIM-006`). Eliminates all 4 upstream `nimble_port.c`/`nimble_port_freertos.c` bugs and guarantees deterministic multi-cycle TCB/stack heap reclamation.
3. **Q3 (`requires(Enabled && kEnabled)` vs Runtime `NotSupported` when `CONFIG_BT_NIMBLE_ENABLED=n` on S0/S3):** **LOCKED compile-time `requires(Enabled && kEnabled)`** on static NimBLE stack entrypoints (`HostSessionInitialized::create`, `UniqueMbuf` static factories/stats, `HostIdentity` static methods, `BondStore` static methods), `requires(Enabled && kGapServiceEnabled)` on `GapService`, `requires(Enabled && kNvsPersistEnabled)` on `NvsBondStore`, and `requires(Enabled && idf_cpp::soc::caps::kHasBt)` on `release_classic_bt_memory()`/`release_all_bt_memory()`. Instance methods on `HostSession*` and `UniqueMbuf` remain non-template (zero `.template` ergonomics tax). Matches Wave 1A.1 `idf_cpp_timer::kSupportsIsrDispatch` and `ADR-007` `static_assert(!requires{...})` proofs.
4. **Q4 / Analyst 1 Escalation #1 (Pre-Start Setup Seam for `idf_cpp_prov` / `ProvisioningClient`):** **LOCKED** `HostSessionInitialized` typestate (`Initialized` -> `Running`) with `init_gap_service()`, `set_gap_device_name()`, `init_bond_store()`, `run_pre_start(core::FunctionRef<HostStatus() noexcept>)`, and `HostConfig::init_mode` (`FullPort` / `HostOnly`). `host/ble_gatt.h` remains 100% excluded from Stage 1A `.hpp`.
5. **Q5 (`UniqueMbuf` Pre-Init Guard & Umbrella `idf.hpp`):**
   - **Pre-Init Guard LOCKED:** All `UniqueMbuf` allocation factories check `is_host_initialized() && os_msys_count() > 0` and return `HostError::Code::Disabled` cleanly if called before `HostSessionInitialized::create()`.
   - **Umbrella `idf.hpp` LOCKED:** Do **NOT** modify `components/idf_cpp/include/idf_cpp/idf_cpp.hpp` in Wave 1A.2 (consistent with Wave 1A.1 `event`/`timer`); wire all Stage 1A umbrellas together at Stage 1A integration. `idf_cpp/bt/nimble/nimble.hpp` MUST still compile cleanly on `esp32s2` with zero BT header leakage.
6. **Analyst 1 Escalation #2 (`CONFIG_BT_NIMBLE_GAP_SERVICE` / `CONFIG_BT_NIMBLE_SM_SC` Gating):** **LOCKED** `kGapServiceEnabled` requires `CONFIG_BT_NIMBLE_GAP_SERVICE && CONFIG_BT_NIMBLE_GATT_SERVER` (`ARB-NIM-004`). `BondStore` stays compiled/callable under `kEnabled`, exposes `BondStore::kSmScSupported = kSmScEnabled`, and cleanly propagates NimBLE's `HostError::Code::NotSupported` (`BLE_HS_ENOTSUP`) when `CONFIG_BT_NIMBLE_SM_SC=n` (while `NvsBondStore::init()` gates on `kNvsPersistEnabled`).

---

## 5. Binding Locked Contract Spec — `components/idf_cpp_nimble/`

### 5.1 File Layout & CMake Contract
```text
components/idf_cpp_nimble/
├── CMakeLists.txt
├── include/idf_cpp/bt/nimble/
│   ├── config.hpp        # Silicon + Kconfig traits (0 BT/NimBLE C headers)
│   ├── error.hpp         # BleHciError, HostError, HostResult<T>, HostStatus, to_idf_{result,status}
│   ├── types.hpp         # AddressType, OwnAddressType, RandomAddressSubtype, BleAddress, UuidKind, BleUuid
│   ├── mbuf.hpp          # Fwd-decl struct os_mbuf; MbufTraits, BorrowedMbuf, MbufPoolStats, UniqueMbuf
│   ├── bond_store.hpp    # StoreObjectType, StoreStatusEventKind/Event/Policy, BondSec*/BondCccd*, BondStore, NvsBondStore
│   ├── gap_service.hpp   # GapAppearance, GapService
│   ├── host.hpp          # ControllerMemory, release_{classic,all}_bt_memory(), SmIoCap, KeyDistFlag/Flags, HostInitMode, HostConfig, HostSessionTraits/Initialized/Running, IdentityAddressInfo, HostIdentity
│   └── nimble.hpp        # Umbrella header (`// IWYU pragma: export` all 7 headers above)
└── src/
    ├── error.cpp         # Switch-based literal error_name(BleHciError) & HostError::name() (0 <format>)
    ├── mbuf.cpp          # Encapsulates os/os_mbuf.h & host/ble_hs_mbuf.h
    ├── bond_store.cpp    # Encapsulates host/ble_store.h, store/config/ble_store_config.h, extern "C" ble_store_config_init()
    ├── gap_service.cpp   # Encapsulates services/gap/ble_svc_gap.h
    └── host.cpp          # Encapsulates esp_bt.h (#if SOC_BT_SUPPORTED), nimble_port.h, host/ble_hs.h, extern "C" { os/queue.h + host/ble_hs_stop.h }, host/ble_hs_id.h, host/util/util.h, FreeRTOS headers (FreeRTOS.h first w/ IWYU pragma: keep)
```
Plus Tier-B reference doc: `docs/api/nimble.md`.

**Locked `CMakeLists.txt`:**
- `REQUIRES idf_cpp_core` ONLY (zero public BT/NimBLE header leakage).
- `PRIV_REQUIRES`:
  - Append `bt` iff `CONFIG_SOC_BT_SUPPORTED AND (CONFIG_BT_NIMBLE_ENABLED OR (CONFIG_BT_ENABLED AND CONFIG_BT_CONTROLLER_ENABLED))`.
  - Append `freertos` iff `CONFIG_BT_NIMBLE_ENABLED`.
  - Append `nvs_flash` iff `CONFIG_BT_NIMBLE_ENABLED AND CONFIG_BT_NIMBLE_NVS_PERSIST`.
- Append anti-shadowing flags: `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`.

### 5.2 Locked Header-by-Header Delta Rules (Applying All 17 Findings to Analyst 2's Baseline)

1. **`config.hpp`:**
   - All traits from Analyst 2 §4.0, WITH **`kGapServiceEnabled`** corrected (`ARB-NIM-004`):
     ```cpp
     #if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && \
         defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)
     IDF_CPP_EXPORT inline constexpr bool kGapServiceEnabled = kEnabled;
     #else
     IDF_CPP_EXPORT inline constexpr bool kGapServiceEnabled = false;
     #endif
     ```
   - Also expose `kStaticToDynamicEnabled` (`defined(CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC) && (CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC)` gated on `kEnabled`).
2. **`error.hpp`:**
   - Adopt Analyst 2 §4.1 verbatim (`BleHciError`, `to_idf_error`, `error_name`, `HostError`, `HostResult<T>`, `HostStatus`, `to_idf_result`, `to_idf_status`) PLUS `static_assert(!std::is_convertible_v<HostError, bool>);` (`ARB-NIM-015`).
3. **`types.hpp`:**
   - Adopt Analyst 2 §4.2 (`AddressType`, `OwnAddressType`, `RandomAddressSubtype`, `BleAddress`, `UuidKind`, `BleUuid`) PLUS:
     - Add `[[nodiscard]] static constexpr core::Result<BleUuid> from_bytes(std::span<const std::byte> le_bytes, bool shorten_sig_base = true) noexcept;` accepting 2, 4, or 16 LE bytes (returns `Error::invalid_arg()` otherwise, covering `ble_uuid_init_from_buf`, `ARB-NIM-009`).
     - Fix `BleUuid` docstring to explicitly state that `operator==` / `<=>` perform SIG-Base 128-bit semantic normalization, while `identical_encoding()` matches raw wire-type equality (`ble_uuid_cmp()`, `ARB-NIM-014`).
4. **`mbuf.hpp`:**
   - Forward-declare `struct os_mbuf;` only (ZERO `#include "os/os_mbuf.h"`).
   - `MbufTraits` (`Pointer = struct os_mbuf *`, `destroy` calls `os_mbuf_free_chain`), `BorrowedMbuf`.
   - Add `IDF_CPP_EXPORT struct MbufPoolStats { uint32_t total_blocks{0U}; uint32_t free_blocks{0U}; [[nodiscard]] constexpr uint32_t in_use_blocks() const noexcept { return total_blocks >= free_blocks ? total_blocks - free_blocks : 0U; } };`.
   - `UniqueMbuf`:
     - Static factories gated on `template <bool Enabled = kEnabled> requires(Enabled && kEnabled)`: `att_packet()`, `from_bytes(std::span<const std::byte>)`, `allocate_pkthdr(uint16_t reserve_data_len = 0U, uint16_t user_hdr_len = 0U)`, `msys_stats()` -> `HostResult<MbufPoolStats>`. All allocation factories check `is_host_initialized() && os_msys_count() > 0` (`HostError::Code::Disabled` if uninitialized).
     - `adopt(struct os_mbuf *)`, `is_valid()`, `operator bool()`, `native_handle()`, `borrow()`, `release()`, `reset()`.
     - Non-template instance methods (`ARB-NIM-013`): `is_pkthdr()`, `length()`, `pkthdr_length()`, `append(std::span<const std::byte>)`, `to_bytes(std::span<std::byte>)`, `copy_from(std::size_t offset, std::span<std::byte>)`, `trim_front(std::size_t)`, `trim_back(std::size_t)`, `concat(UniqueMbuf &&tail)` (`HostStatus`, consumes `tail` only on success; rejects empty `*this` or empty `tail` or self-concat with `Invalid`), `duplicate() const` (`HostResult<UniqueMbuf>` via `os_mbuf_dup`).
     - Empty/moved-from contract: `is_pkthdr() == false`, `length() == 0`, `pkthdr_length() == std::nullopt`, operations return `HostError::Code::Invalid`.
     - Translate `os_error` (`OS_ENOMEM==1` -> `NoMem`, `OS_EINVAL==2`/`OS_INVALID_PARM==3` -> `Invalid`) cleanly in `src/mbuf.cpp`.
5. **`bond_store.hpp`:**
   - Add `std::optional<BleAddress> peer_addr{std::nullopt};` to `StoreStatusEvent` (`ARB-NIM-007`).
   - `BondStore`: expose `kPersistsInNvs = kNvsPersistEnabled`, `kSmScSupported = kSmScEnabled`, `kMaxBonds = idf_cpp::bt::nimble::kMaxBonds`.
   - Change `BondStore::init_default_store()` and `NvsBondStore::init()` return types to `[[nodiscard]] static HostStatus` (`ARB-NIM-008`), validating `HostSession` is in `Initialized` phase (rejecting `Idle`/`Running` with `Disabled`/`Invalid`).
   - Guard all `BondStore` read/write/delete/count/bonded_peers/iterate/clear/round_robin_status_policy methods with `is_host_initialized()` (`Disabled` when `Idle`) and pre-validate `BLE_HS_DBG_ASSERT` preconditions (`ARB-NIM-008`).
6. **`gap_service.hpp`:**
   - Gate all `GapService` methods on `template <bool Enabled = kGapServiceEnabled> requires(Enabled && kGapServiceEnabled)` (now requiring `GAP_SERVICE && GATT_SERVER`, `ARB-NIM-004`).
   - Add `[[nodiscard]] static HostStatus init() noexcept` (`ble_svc_gap_init()`, guarded once-per-cycle while `HostSession` is in `Initialized` state so `SYSINIT_PANIC_ASSERT` is never triggered, `ARB-NIM-009`), alongside `set_device_name`, `device_name`, `copy_device_name`, `set_appearance` (uint16_t & `GapAppearance`), `appearance`, `set_characteristic_changed_callback`.
7. **`host.hpp` & `src/host.cpp`:**
   - `ControllerMemory`, `release_classic_bt_memory()`, `release_all_bt_memory()` gated on `requires(Enabled && idf_cpp::soc::caps::kHasBt)`:
     - `esp32`: `release_classic_bt_memory()` calls `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` (idempotent while `IDLE`, `InvalidState` if active); `release_all_bt_memory()` calls `esp_bt_mem_release(ESP_BT_MODE_BTDM)`.
     - `esp32s3`: `release_classic_bt_memory()` verifies controller `IDLE` (returns `InvalidState` if active, `NotSupported` if `!kControllerEnabled`) and returns `Status{}` no-op; `release_all_bt_memory()` calls `esp_bt_mem_release(ESP_BT_MODE_BLE)` (`ARB-NIM-012`).
     - `esp32s2`: compile-time rejected by `requires` (`0` BT headers/types).
   - Specialize `idf_cpp::core::enable_bitmask_operators<idf_cpp::bt::nimble::KeyDistFlag> = true` in `namespace idf_cpp::core` (`ARB-NIM-002`).
   - `HostInitMode { FullPort = 0, HostOnly = 1 }` replaces deceptive `release_classic_bt_mem_on_init` in `HostConfig` (`ARB-NIM-009`, `ARB-NIM-010`).
   - `HostSessionTraits` defines `void destroy(Pointer token) noexcept;` PLUS `destroy(HostInitializedState, Pointer)` and `destroy(HostRunningState, Pointer)` (`ARB-NIM-001`).
   - `HostSessionInitialized` (Phase 1):
     - `create(HostConfig)` (`requires(Enabled && kEnabled)`) validates Kconfig flags, stack size `>= max(kMinStackSize, configMINIMAL_STACK_SIZE)`, priority `< configMAX_PRIORITIES`, core `< kCpuCores`, `CustomCallback` non-empty, `Idle` singleton state; snapshots initial `ble_hs_cfg` once; invokes `nimble_port_init()` (`FullPort`) or `esp_nimble_init()` (`HostOnly`); applies config; optionally calls `ble_store_config_init()` if `init_bond_store_on_create`.
     - Pre-start methods: `init_gap_service()` (`requires(kGapServiceEnabled)`), `set_gap_device_name(zstring_view)` (`requires(kGapServiceEnabled)`), `init_bond_store()`, `run_pre_start(core::FunctionRef<HostStatus() noexcept>)` (`ARB-NIM-011`).
     - `start() &&` (`start() & = delete(...)`): spawns checked `nimble_host` task via `xTaskCreatePinnedToCore`; preserves `*this` intact in `Initialized` on OOM (`HostError::Code::NoMem`).
   - `HostSessionRunning` (Phase 2):
     - `is_current_task_host_task()`, `is_enabled()` (`ble_hs_is_enabled()`), `is_synced()` (`ble_hs_synced()`), `schedule_reset(HostError reason)` (`ble_hs_sched_reset()`, `ARB-NIM-009`), `request_stop_async(TaskCallback<void(HostStatus)>)`, `stop(timeout) &&` (`stop() & = delete(...)`).
     - **Deadlock & Race-Free Teardown Protocol (`ARB-NIM-005`, `ARB-NIM-006`):**
       1. Fail fast (`HostError::Code::Invalid`) if called in ISR or on `nimble_host` task.
       2. Arm static singleton `s_sync_stop_listener` once (atomic `s_sync_stop_armed`) and call `ble_hs_stop()`; treat `BLE_HS_EALREADY` as protocol-already-off; await `s_stop_done_sem` up to budget.
       3. Post static `s_exit_event` to `nimble_port_get_dflt_eventq()`; await `s_host_exit_sem` up to remaining timeout. On timeout, preserve `*this` and return `HostError::Code::Timeout` without freeing NimBLE contexts under a live host task.
       4. Host task runs `ble_npl_event_deinit(&s_exit_event)`, gives `s_host_exit_sem`, and calls **`vTaskSuspend(nullptr)`**.
       5. Stopper awaits `eTaskGetState(host_task) == eSuspended`, calls **`vTaskDelete(host_task)`** (synchronous TCB + stack free), nulls `s_host_task`, calls `nimble_port_deinit()` (`FullPort`) or `esp_nimble_deinit()` (`HostOnly`), restores `ble_hs_cfg = s_kconfig_hs_cfg_snapshot`, clears `ble_svc_gap_set_chr_changed_cb(nullptr)` (when `kGapServiceEnabled`), destroys stored `TaskCallback`s, resets `s_sync_stop_armed`/`s_async_stop_armed`/`s_gap_initialized`, and transitions `phase = Idle`.
       6. `~HostSessionRunning()` calls `stop(kDefaultStopTimeout)` when valid & outside `nimble_host`; if destructed illegally from inside `nimble_host` or ISR, logs `ESP_LOGE` and avoids deadlocking.
   - `HostIdentity`: remove illegal inner `IDF_CPP_EXPORT` (`ARB-NIM-003`), keep `requires(Enabled && kEnabled)`, guard all 5 methods with `is_host_initialized()` (`ARB-NIM-008`).

---

## 6. Spot-Check Confirmation Sample

Independently confirmed sound across raw ESP-IDF v6.1 sources and both analyst drafts:
1. `host/ble_hs_stop.h` missing `extern "C"` & `<sys/queue.h>` + `ble_hs_stop.c:271-272` `BLE_HS_EBUSY -> 0` mapping — **confirmed verbatim**; isolating inside `src/host.cpp` is mandatory.
2. `store/config/ble_store_config.h` missing `ble_store_config_init()` (`ble_store_config.c:1220`) — **confirmed verbatim**.
3. `os/os_mbuf.h:114` `uint8_t om_databuf[0]` & `os_mbuf.c:382` `os_mbuf_free_chain(nullptr) == 0` & `ble_hs_mbuf.c:159` `OS_MBUF_PKTLEN` precondition — **confirmed verbatim**.
4. `esp32/bt.c:1386-1389` (ESP32 idempotent Classic BT release while IDLE) vs `esp32c3/bt.c:1572` (ESP32-S3 no-op for `ESP_BT_MODE_CLASSIC_BT`, IDLE-checked) — **confirmed verbatim**.
5. `ble_hs.h:165-198` shifted error bases (`0x100..0x600`) colliding with `ESP_ERR_NO_MEM` (`0x101`) — **confirmed verbatim**; `HostError` isolation is sound.
6. `ble_hs_cfg.c:23-49` & `ble_hs.c:1087-1186` proving `ble_hs_deinit()` never resets `ble_hs_cfg` — **confirmed verbatim**; snapshot-and-restore on teardown is mandatory.
7. `bt/CMakeLists.txt:24` & `bt/host/nimble/CMakeLists.txt:33` proving `bt` exports zero headers when `CONFIG_BT_ENABLED=n` / `CONFIG_BT_NIMBLE_ENABLED=n` — **confirmed verbatim**.

---

## 7. Final Verdict

**`PASS_WITH_CHANGES`** — Proceed directly to `ft-leg2-implementer` for `components/idf_cpp_nimble/` (`CMakeLists.txt`, `8` public `.hpp` headers, `5` `.cpp` units, and `docs/api/nimble.md`) strictly governed by **§5 Binding Locked Contract Spec** above, resolving all `6 BLOCKER`, `8 MAJOR`, and `3 MINOR` findings on first pass.
