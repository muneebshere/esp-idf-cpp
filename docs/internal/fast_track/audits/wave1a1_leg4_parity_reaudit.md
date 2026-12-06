# Wave 1A.1 Leg-4 Independent Test Parity Re-Audit Report (`idf_cpp_event` & `idf_cpp_timer`)

**Final Verdict:** **`PASS`** *(9 / 9 findings `AUD-001`..`AUD-009` **RESOLVED**, zero regressions, `0` LSP errors / `0` LSP warnings across both mirrored test files.)*

---

## 1. Raw-First Tool Verification Trace (Anti-Groupthink Ordering)

All governance rules, prior audit findings, and upstream ESP-IDF v6.1 raw C/C++ sources were inspected **before** opening the updated mirrored test files:
1. **Governance & Charter:** `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`, `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`, `docs/fast_track/audits/wave1a1_leg4_parity_audit.md`.
2. **Raw ESP-IDF v6.1 & Core Sources (read prior to mirrored tests):**
   - `components/idf_cpp_core/include/idf_cpp/core/callback_and_isr.hpp:250-340` (`IsrSafeCallable`, `IsrCallback::bind`)
   - `${IDF_PATH}\components\esp_timer\test_apps\main\test_esp_timer.c:695-845, 1220-1310` (`TC-096`, `TC-097`, `TC-098`, `TC-107`, `TC-108`)
   - `${IDF_PATH}\components\esp_timer\src\esp_timer.c:290-360` (`esp_timer_stop_blocking`)
   - `${IDF_PATH}\components\esp_timer\test_apps\main\test_ets_timer.c:1-250` (`TC-114`, `TC-115`, `TC-116`, `TC-117`)
   - `${IDF_PATH}\components\esp_timer\test_apps\main\test_esp_timer_light_sleep.c:1-58` (`TC-113`)
   - `${IDF_PATH}\components\esp_event\test_apps\main\test_event_common.cpp:210-255, 455-500` (`TC-009`, `TC-017`)
   - Cross-checked `components/idf_cpp_event/src/event.cpp:175-235` (`post_from_isr_raw` null-base guard).
3. **Updated Mirrored Test Inspection & LSP Verification (read after baseline):**
   - Direct `read_file` of `main/test_event_mirrored.cpp` (L1–300, L580–730, L1430–1580, L1990–2067) and `main/test_timer_mirrored.cpp` (L1–340, L470–820, L975–1160, L1220–1510, L1600–1897).
   - `beruang-lsp-mcp`: `lsp_wait_for_diagnostics` + `lsp_diagnostics(severity="error"|"warning")` with `fresh: true` on both `main/test_event_mirrored.cpp` (`0` errors, `0` warnings) and `main/test_timer_mirrored.cpp` (`0` errors, `0` warnings).

---

## 2. Verification Table (`AUD-001`..`AUD-009`)

| Finding ID | Severity | Status | Verified Implementation Evidence |
| :--- | :--- | :---: | :--- |
| **`AUD-001`** | **`BLOCKER`** | **RESOLVED** | `main/test_timer_mirrored.cpp`: All 4 ISR functors (`IsrCtxCheck` L1269–1284, `IsrNoBlock` L1325–1335, `CpuCountCb` L1440–1455, `SlowVsFastIsr` L1477–1487) now store `std::atomic<int> *` pointing to separate `static std::atomic<int>` counters, keeping every bound functor trivially copyable and non-polymorphic, each verified with explicit `static_assert(idf_cpp::IsrSafeCallable<..., void>)` (L1279, L1331, L1448, L1483). Remaining ISR functors (`YieldSemCb` L1370, `NeverIsr` L1403) also hold only pointer members. |
| **`AUD-002`** | **`MAJOR`** | **RESOLVED** | `main/test_timer_mirrored.cpp:1440-1474` (`TC-107`): `CpuCountCb` records both `count` and `isr_core` via `std::atomic<int>*`; captures `stalled_core = static_cast<int>(xPortGetCoreID())` while interrupts are disabled, asserts `TEST_ASSERT_EQUAL_INT(0, stalled_core)` after `portENABLE_INTERRUPTS()` (L1466), and under `#if defined(CONFIG_ESP_TIMER_ISR_AFFINITY_NO_AFFINITY) || defined(CONFIG_ESP_TIMER_ISR_AFFINITY_CPU1)` asserts `cpu_cb.isr_core->load(std::memory_order_acquire) == 1` (L1472) and `cpu_cb.count->load(std::memory_order_acquire) >= 5` (L1473). |
| **`AUD-003`** | **`MAJOR`** | **RESOLVED** | `main/test_timer_mirrored.cpp:1022-1133` (`TC-097`/`TC-098`): Adds counting `SemaphoreHandle_t done = xSemaphoreCreateCounting(kWorkerCount, 0)` (`2U` when `!UNICORE && SOC_DPORT_WORKAROUND`, else `1U`). Both `check_time_task` (L1047) and `dport_stall_task` (L1072) signal `done` before `vTaskDelete(nullptr)`, creation-failure cleanup joins already-spawned workers (L1077–1082), and teardown takes all `kWorkerCount` tokens (L1122–1131) and asserts `all_joined` before exiting the stack frame. |
| **`AUD-004`** | **`MAJOR`** | **RESOLVED** | `main/test_event_mirrored.cpp`: Adds `CanSubscribeAnyWithId` negative concept proof for both `EventLoop` and `EventLoopView` (`TC-009`, L204–215). In `TC-017` (L609–646), registers handlers at all 3 levels (`s_any`, `s_base`, `s_id`), asserts `Error::invalid_arg()` on `loop.subscribe<BadNullBaseTag>()`, `loop.post<BadNullBaseTag>()`, `loop.view().post<BadNullBaseTag>()`, and `#if CONFIG_ESP_EVENT_POST_FROM_ISR` `loop.post_from_isr<BadNullBaseTag>(isr_ctx)` (verified safe in `event.cpp:201-203` early return before ISR queue calls), then runs `loop.run(kZeroDelay)` and asserts `any_cnt == 0`, `base_cnt == 0`, `id_cnt == 0`. |
| **`AUD-005`** | **`MINOR`** | **RESOLVED** | `main/test_timer_mirrored.cpp:264, 289-300, 996, 1011` (`TC-096`): Renamed flag to `stop_blocking_from_isr_ok`, and combined `if (blk.has_value() || blk.error() == idf_cpp::Error::not_finished())` so both outcomes set the flag and re-arm `start_once(500ms)` before step 2 `stop()`. |
| **`AUD-006`** | **`MINOR`** | **RESOLVED** | `main/test_timer_mirrored.cpp:1792-1797` (`TC-115`): Asserts lower (`>= expected_ms - portTICK_PERIOD_MS`) and upper (`<= expected_ms + 120`) bounds on every `st.ms[i]` (`0 <= i < 16`), matching `TC-086` (L581–585). |
| **`AUD-007`** | **`MINOR`** | **RESOLVED** | `main/test_timer_mirrored.cpp:1702-1712` (`TC-113`): Hardware `has_hw_efuse_mac` branch now asserts `TEST_ESP_OK(esp_light_sleep_start())` (L1706) and `TEST_ASSERT_INT_WITHIN(2, 5, calls)` (L1710), matching upstream `test_esp_timer_light_sleep.c:41-52` while keeping the QEMU-safe eFuse MAC guard intact. |
| **`AUD-008`** | **`MINOR`** | **RESOLVED** | `main/test_event_mirrored.cpp:68-95`: Removed unused `<vector>` and `esp_err.h`; moved `#include "esp_memory_utils.h"` inside `#if defined(CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM) && (CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM) && defined(CONFIG_SPIRAM) && (CONFIG_SPIRAM)` (L92–95). `esp-clangd` reports `0` unused-include warnings. |
| **`AUD-009`** | **`MINOR`** | **RESOLVED** | `main/test_timer_mirrored.cpp`: `TC-085` (L484–516) and `TC-114` (L1730–1750) now use `std::atomic<int64_t> t_end_us{0}` with release/acquire ordering and `end_val != 0` guard. `TC-116` (L1802–1819, and `TC-087` L593–613) 3× scaling (`{30,120,60,120,90}`, `{60,60,180,90,120}`, `{90,90,180,90,30}`) produces cumulative timestamps `{30,150,210,330,420}`, `{60,120,300,390,510}`, `{90,180,360,450,480}` — 15 strictly distinct firing times with 30 ms minimum spacing preserving the exact upstream 15-step sequence `{1,2,3,2,1,3,1,2,1,3,2,1,3,3,2}`. |

---

## 3. Regression & Charter Hygiene Check

- **LSP Diagnostics (`beruang-lsp-mcp` / `esp-clangd` 21.1.3, `fresh: true`):**
  - `main/test_event_mirrored.cpp`: **`0` errors, `0` warnings**.
  - `main/test_timer_mirrored.cpp`: **`0` errors, `0` warnings**.
- **Charter Invariants:** Zero `.value()` calls, zero `<iostream>`/`<format>`/`<print>`, zero exceptions/RTTI, `"freertos/FreeRTOS.h" // IWYU pragma: keep` remains first in both files, and `TC-059` ext-RAM guard (`L2044-2048`) remains aligned with the guarded `esp_memory_utils.h` include (`L92-95`).
- **Accounting Integrity:** `59 / 59` `esp_event` and `35 / 35` (+ `1` S2–S4 deferred) `esp_timer` parity mapping remains 100% intact.

---

## 4. Final Verdict

**`PASS`** — All 9 findings (`AUD-001`..`AUD-009`) are completely resolved with zero regressions. Wave 1A.1 Leg-4 test parity for `idf_cpp_event` and `idf_cpp_timer` is approved.
