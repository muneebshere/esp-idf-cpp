# Wave 1A.1 Leg-4 Independent Test Parity Audit Report (`idf_cpp_event` & `idf_cpp_timer`)

**Verdict:** **`FAIL`** *(1 `BLOCKER`, 3 `MAJOR`, 5 `MINOR` — targeted fixes required in `main/test_timer_mirrored.cpp` and `main/test_event_mirrored.cpp`; 100% TC accounting parity `59/59` + `35/35 + 1 deferred` is confirmed.)*

---

## 1. Raw-First Tool Verification Trace (Anti-Groupthink Ordering)

All raw authoritative sources were read and analyzed to form an independent baseline **before** opening any stripped header, C++26 implementation, or mirrored Unity test file:

1. **Governance & Charter Rules Read First:**
   - `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md` (lines 1–52)
   - `docs/playbooks/MCP_TOOLING_PLAYBOOK.md` (lines 1–127)
   - `docs/phase1/01_CPP_CORE_CHARTER.md` (lines 1–457)
2. **Leg-1 Blind Test Ledger Read Second:**
   - `docs/phase2/ledgers/C02B_test_ledger.json` — filtered `component == "esp_event"` (`TC-001`..`TC-059`, 59 S0-compatible) and `component == "esp_timer"` (`TC-083`..`TC-117`, 35 S0-compatible + `TC-DEF-001` S2-S4-deferred).
3. **Independent Raw ESP-IDF v6.1 Verification (`codebase-memory-mcp` + direct `read_file`) Third:**
   - `codebase-memory-mcp`: `search_code(project="esp-idf-v61", path_filter="components/esp_event/test_apps", pattern="TEST_CASE(")` → confirmed exact **`59`** matches across 2 files (`test_event_common.cpp`, `test_event_target.c`).
   - `codebase-memory-mcp`: `search_code(project="esp-idf-v61", path_filter="components/esp_timer/test_apps", pattern="TEST_CASE(")` → confirmed exact **`36`** matches (`35` S0 + `1` ETM deferred) across 5 files (`test_esp_timer.c`, `test_esp_timer_dfs.c`, `test_esp_timer_light_sleep.c`, `test_ets_timer.c`, `test_esp_timer_etm.c`).
   - Direct `read_file` of all 7 upstream raw C/C++ test files + raw public headers `components/esp_event/include/esp_event.h`, `components/esp_timer/include/esp_timer.h`, and Kconfig files `components/esp_event/Kconfig`, `components/esp_timer/Kconfig`.
4. **Stripped Headers, Mirrored Tests & Static Verification Read Fourth (ONLY after baseline formation):**
   - `build/stripped_headers/wave1a1/event/include/idf_cpp/event/event.hpp`
   - `build/stripped_headers/wave1a1/timer/include/idf_cpp/timer/timer.hpp`
   - `main/test_event_mirrored.cpp` (lines 1–2024)
   - `main/test_timer_mirrored.cpp` (lines 1–1820)
   - `beruang-lsp-mcp`: `lsp_wait_for_diagnostics` + `lsp_diagnostics(severity="error"|"warning")` on both mirrored test files (`0` errors / `3` unused-include warnings on `test_event_mirrored.cpp`; `0` errors / `0` warnings on `test_timer_mirrored.cpp`).
   - Cross-checked specific findings against raw `components/esp_timer/src/esp_timer.c` (`esp_timer_stop_blocking`), `components/idf_cpp_core/include/idf_cpp/core/callback_and_isr.hpp` (`IsrSafeCallable`), `components/idf_cpp_event/src/event.cpp`, and `components/idf_cpp_timer/src/timer.cpp`.

---

## 2. Accounting Verification (`59 / 59` `esp_event` + `35 / 35` + `1 deferred` `esp_timer`)

### A. `idf_cpp_event` (`esp_event` — `59 / 59` matched, `0` missing, `0` extra)

| Ledger IDs | Count | Upstream Source | Mirrored Location (`main/test_event_mirrored.cpp`) | Parity Mode / Notes |
| :--- | :---: | :--- | :--- | :--- |
| `TC-001`..`TC-002` | 2 | `test_event_common.cpp:67,77` | `TEST_CASE` L424–468 | Runtime 1:1 + RAII move & active-sub `close()` guard |
| `TC-003`..`TC-005` | 3 | `test_event_common.cpp:86,104,116` | `TEST_CASE` L473–508 | Runtime 1:1 (queue=2 fill, queue=1 timeout 0/10ms, empty run) |
| `TC-006`..`TC-008` | 3 | `test_event_common.cpp:131,154,186` | `TEST_CASE` L513–585 + L181 `static_assert` | RAII adaptation (`!CanReleaseSubscription`, move-replace for `TC-007`, dual instance for `TC-008`) |
| `TC-009`..`TC-018` | 10 | `test_event_common.cpp:215..484` | `static_assert` L183–217 + `TEST_CASE` L590–709 | Compile-time wildcard proofs + full routing matrix + 7-level dispatch *(see `AUD-004` for `TC-017` `BadNullBaseTag` gap)* |
| `TC-019`..`TC-025` | 7 | `test_event_common.cpp:552..766` | `static_assert` L219–224 + `TEST_CASE` L714–841 | Compile-time no-raw-unregister + empty `EventSubscription` no-op + full isolation matrix |
| `TC-026`..`TC-027` | 2 | `test_event_common.cpp:823,867` | `TEST_CASE` L846–910 | Runtime 1:1 + mid-callback `std::optional` destruction & payload-read UAF proof |
| `TC-028`..`TC-030` | 3 | `test_event_common.cpp:948,992,1036` | `TEST_CASE` L915–976 | Runtime 1:1 FIFO dispatch order `{0,1,2,3}` at ID/base/loop levels + `dump(stdout)` |
| `TC-031`..`TC-034` | 4 | `test_event_common.cpp:1091..1201` | `TEST_CASE` L981–1081 | Runtime 1:1 nested loop create/close & handler-reentrant post + queue=1 timeout |
| `TC-035`..`TC-036` | 2 | `test_event_common.cpp:1253,1312` | `TEST_CASE` L1086–1185 | Runtime 1:1 concurrent post during blocked handler (dedicated task vs manual runner) |
| `TC-037`..`TC-042` | 6 | `test_event_common.cpp:1388..1509` | `TEST_CASE` L1190–1304 | Runtime 1:1 null/1B/0B/16B/copy-on-post + bonus `alignas(16)` marshalling proof |
| `TC-043`..`TC-046` | 4 | `test_event_common.cpp:1535..1583` | `TEST_CASE` L1309–1431 | Runtime 1:1 uninit default loop `invalid_state()`, `ScopedDefaultEventLoop`, wildcard |
| `TC-047`..`TC-049` | 3 | `test_event_common.cpp:1625..1721` | `TEST_CASE` L1436–1570 | Runtime 1:1 + stronger `entered` sync in `TC-049` *(see `AUD-009` for `kProfilingEnabled` dump parse)* |
| `TC-050`..`TC-053` | 4 | `test_event_target.c:173..434` | `TEST_CASE` L1575–1753 | Runtime 1:1; `TC-050` QEMU-adapted bound `<500ms` preserves anti-starvation invariant |
| `TC-054`..`TC-055` | 2 | `test_event_target.c:642,647` | `TEST_CASE` L1758–1859 | Scaled 4x4 QEMU-safe throughput benchmark (dedicated vs manual); omits HW perf threshold |
| `TC-056`..`TC-058` | 3 | `test_event_target.c:653,675,719` | `static_assert` L231–262 + `TEST_CASE` L1864–1982 | Black-box normal/large vs ISR inline + `Error::fail()` full queue + compile-time oversized ISR rejection + real GPTimer ISR |
| `TC-059` | 1 | `test_event_target.c:767` | `TEST_CASE` L1987–2024 | Runtime 1:1 with `#if CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM && CONFIG_SPIRAM` pointer checks |

### B. `idf_cpp_timer` (`esp_timer` — `35 / 35` active S0 + `1 / 1` `S2-S4-deferred`, `0` missing, `0` extra)

| Ledger IDs | Count | Upstream Source | Mirrored Location (`main/test_timer_mirrored.cpp`) | Parity Mode / Notes |
| :--- | :---: | :--- | :--- | :--- |
| `TC-083` | 1 | `test_esp_timer.c:37` | `TEST_CASE` L348–444 | Runtime 1:1 `fmemopen` + `std::from_chars` order parse in both profiling modes |
| `TC-084` | 1 | `test_esp_timer.c:111` | `TEST_CASE` L449–475 | Public-API equivalent (per-core `restart`/`start_once` stress for 300ms; replaces private `esp_timer_impl_set_alarm`) |
| `TC-085`..`TC-086` | 2 | `test_esp_timer.c:132,196` | `TEST_CASE` L480–583 | Runtime 1:1 QEMU-adapted upper margins (`+100ms`/`+120ms`), plus `period()`/`expiry_time()` *(see `AUD-009`)* |
| `TC-087` | 1 | `test_esp_timer.c:273` | `TEST_CASE` L588–665 | Runtime 1:1 exact 15-step sequence `{1,2,3,2,1,3,1,2,1,3,2,1,3,3,2}` (3x scaled intervals for QEMU) |
| `TC-088` | 1 | `test_esp_timer.c:362` | `TEST_CASE` L670–710 | Runtime 1:1 `-150..+145us` (step 5) near-simultaneous sweep + `stop()` `invalid_state()` |
| `TC-089`..`TC-090` | 2 | `test_esp_timer.c:405,471` | `TEST_CASE` L715–765 | Runtime monotonicity & 10k loop *(see `AUD-009` for `TC-089` missing IRAM/upper latency bound)* |
| `TC-091` | 1 | `test_esp_timer.c:502` | `TEST_CASE` L770–798 | Runtime 1:1 200 named timers `dump(stdout)` buffer growth |
| `TC-092`..`TC-093` | 2 | `test_esp_timer.c:543,592` | `TEST_CASE` L803–884 | Runtime 1:1 self-destroy + **sound** `TC-093` drain-before-destroy adaptation (`drained_before_destroy == true`) |
| `TC-094`,`TC-095`,`TC-099` | 3 | `test_esp_timer.c:618,639,844` | `TEST_CASE` L889–973 | Public-API equivalent (TimePoint `start_once_at`/`start_periodic_at`/`restart_at`, past/neg rejection, `0us` boundary; replaces private `esp_timer_impl_*`) |
| `TC-096` | 1 | `test_esp_timer.c:700` | `TEST_CASE` L978–1008 + L258–307 | Runtime 1:1 16-tick ISR start/stop *(see `AUD-005` for misleading `saw_stop_blocking_not_finished`)* |
| `TC-097`..`TC-098` | 2 | `test_esp_timer.c:754,804` | `TEST_CASE` L1013–1092 | Runtime DPORT stall + periodic/re-arming monotonicity *(**see `AUD-003` stack-UAF teardown race**)* |
| `TC-100` | 1 | `test_esp_timer.c:867` | `TEST_CASE` L1097–1128 | Runtime 1:1 latency vs `next_alarm()` (QEMU bound `<100ms` vs HW `<=50us`) |
| `TC-101`..`TC-102` | 2 | `test_esp_timer.c:917,960` | `TEST_CASE` L1133–1216 | Runtime 1:1 periodic & one-shot `restart()` + disarmed/negative error checks |
| `TC-103`..`TC-108` | 6 | `test_esp_timer.c:1013..1305` | `static_assert` L111–171 + `TEST_CASE` L1221–1451 | **`BLOCKER` `AUD-001` (4 functors fail to compile when ISR dispatch enabled) + `MAJOR` `AUD-002` (`TC-107` missing assertion)** |
| `TC-109`..`TC-110` | 2 | `test_esp_timer.c:1368,1440` | `TEST_CASE` L1456–1565 | Runtime 1:1 `stop_blocking()` wait/timeout & self-callback non-deadlock |
| `TC-111`..`TC-113` | 3 | `test_esp_timer_dfs.c:129,171`, `test_esp_timer_light_sleep.c:24` | `TEST_CASE` L1570–1653 | DFS fallback/PM check + `TC-113` `next_alarm_for_wake_up()` + HW eFuse MAC light-sleep gate *(see `AUD-007`)* |
| `TC-114`..`TC-117` | 4 | `test_ets_timer.c:27..242` | `TEST_CASE` L1658–1820 | `HighResTimer` + IRAM cache-disable `SteadyClock` parity *(see `AUD-006` for `TC-115` unchecked array)* |
| `TC-DEF-001` | 1 | `test_esp_timer_etm.c:22` | `static_assert` L173–177 | `S2-S4-deferred`: `static_assert(!idf_cpp::caps::kHasEtm)` on `esp32`/`s2`/`s3` |

---

## 3. Prioritized Findings Table

| Finding ID | Severity | File / Symbol / TC | Independent Evidence (Raw C / C++26 / MCP) | Current Mirror vs. Required Correction |
| :--- | :--- | :--- | :--- | :--- |
| **`AUD-001`** | **`BLOCKER`** | `main/test_timer_mirrored.cpp:1228,1281,1393,1413` (`TC-103`, `TC-104`, `TC-107`, `TC-108`) | `idf_cpp::IsrSafeCallable` (`components/idf_cpp_core/include/idf_cpp/core/callback_and_isr.hpp:270`) requires `std::is_trivially_copyable_v<std::remove_const_t<F>>`. Per C++20/26 `[class.prop]/1`, `std::atomic<int>` has deleted copy ctor/assign and no move ctor/assign (0 eligible copy/move special members), so `std::is_trivially_copyable_v<std::atomic<int>> == false`. `IsrCtxCheck`, `IsrNoBlock`, `CpuCountCb`, and `SlowVsFastIsr` embed `std::atomic<int> count{0}` **by value** and pass themselves to `IsrCallback::bind(...)`. This fails to compile whenever `CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD=y` is enabled (unnoticed only because default sdkconfig sets it `n`). | Change those 4 ISR functor structs to store `std::atomic<int> *count{nullptr};` pointing to a separate `static std::atomic<int>` (keeping the bound functor trivially copyable), and verify compilation with `-DCONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD=1`. |
| **`AUD-002`** | **`MAJOR`** | `main/test_timer_mirrored.cpp:1392-1411` (`TC-107`) | Raw `test_esp_timer.c:1242-1268` asserts `xPortGetCoreID() == 0` on the stalled core, `xPortGetCoreID() == 1` in ISR (under `NO_AFFINITY`/`CPU1`), and `TEST_ASSERT_INT_WITHIN(3, 10, data)`. In `test_timer_mirrored.cpp:1392-1411`, `cpu_cb.count` is incremented inside the ISR but **never read or asserted** — the test silently passes even if `0` ISR callbacks fire. | Add explicit assertions: capture ISR core ID + assert `cpu_cb.count` (under `#if defined(CONFIG_ESP_TIMER_ISR_AFFINITY_NO_AFFINITY) || defined(CONFIG_ESP_TIMER_ISR_AFFINITY_CPU1)`, assert `isr_core == 1` and `cpu_cb.count >= 5`; verify `xPortGetCoreID() == 0` while interrupts disabled). |
| **`AUD-003`** | **`MAJOR`** | `main/test_timer_mirrored.cpp:1015-1091` (`TC-097`, `TC-098`) | `check_time_task` and `dport_stall_task` dereference pointers to stack-local `stop_flag`, `time_jumped`, and `check_ctx`, but main waits only `vTaskDelay(pdMS_TO_TICKS(50))` without joining the tasks via a completion semaphore (unlike upstream `test_esp_timer.c:718-719` which used file-scope `static` flags). Under QEMU host jitter (>50 ms), exiting the `TEST_CASE` stack frame causes a latent stack use-after-free. | Add a counting `done` semaphore signaled by `check_time_task` and `dport_stall_task` prior to `vTaskDelete(nullptr)`, and `xSemaphoreTake` all spawned workers before stack cleanup. |
| **`AUD-004`** | **`MAJOR`** | `main/test_event_mirrored.cpp:208-218, 598-603` (`TC-017`, `TC-009`) | Raw `test_event_common.cpp:472-478` (`TC-017`) tests all 3 invalid `post` combinations: `(ANY_BASE, ANY_ID)`, `(base1, ANY_ID)`, and `(ANY_BASE, EV1)`. `EventLoop::post<E>()` (`event.hpp:221`) constrains `E::kId != ESP_EVENT_ANY_ID` at compile time, but accepts `BadNullBaseTag` (`base() == nullptr == ESP_EVENT_ANY_BASE`, `kId = 0`), relying on runtime validation in `EventLoopView::post_raw` (`event.cpp:180-182`). `test_event_mirrored.cpp` tests `loop.subscribe<BadNullBaseTag>()` twice (L524, L600) but **never tests `loop.post<BadNullBaseTag>()`** (or `post_from_isr<BadNullBaseTag>`). | Add runtime assertions for `loop.post<BadNullBaseTag>()` (and `post_from_isr<BadNullBaseTag>(isr_ctx)` when `kSupportsIsrPost`) returning `Error::invalid_arg()` with registered counters unchanged (`== 0`). Also add `CanSubscribeAnyWithId` (`loop.subscribe_any(0, cb)`) to `TC-009` compile-time proofs. |
| **`AUD-005`** | **`MINOR`** | `main/test_timer_mirrored.cpp:289-300` (`TC-096`) | Raw `components/esp_timer/src/esp_timer.c:291-357` shows `esp_timer_stop_blocking` returns `ESP_ERR_NOT_FINISHED` in ISR **only** when `FL_CALLBACK_IS_RUNNING` is set; otherwise it disarms and returns `ESP_OK`. In `test_tick_isr_hook()` step 1, the timer was just armed (`500ms`), so `stop_blocking()` always returns `ESP_OK`, yet `saw_stop_blocking_not_finished` is set `true` in **both** branches — and if `Error::not_finished()` were ever returned, step 2's `stop()` would fail with `invalid_state()` because the timer was already disarmed without re-arming. | Rename the flag accurately (e.g. `stop_blocking_from_isr_ok`) and re-arm after `stop_blocking()` in both branches (or test `Error::not_finished()` against a callback actively blocked on a semaphore). |
| **`AUD-006`** | **`MINOR`** | `main/test_timer_mirrored.cpp:1684-1721` (`TC-115`) | `TC-115` records all 16 elapsed timestamps into `st.ms[0..15]`, but never asserts any element of `st.ms` (unlike upstream `test_ets_timer.c:96-98` and `TC-086` L577–581). | Add the `for (std::size_t i = 0; i < kIntervals; ++i)` timing bounds assertion on `st.ms[i]` matching `TC-086`. |
| **`AUD-007`** | **`MINOR`** | `main/test_timer_mirrored.cpp:1635-1645` (`TC-113`) | The hardware-MAC gate (`esp_efuse_mac_get_default` non-zero check) + unconditional `next_alarm_for_wake_up() == std::nullopt` check are sound for QEMU safety, but on physical hardware (`has_hw_efuse_mac == true`), `TEST_ASSERT_TRUE(calls <= 10)` has no lower bound (`0` passes, vs upstream `TEST_ASSERT_INT_WITHIN(2, 5, saved_count_calls)`) and silently skips if `esp_light_sleep_start() != ESP_OK`. | On hardware, retry/assert `esp_light_sleep_start() == ESP_OK` and assert both lower and upper bounds (`TEST_ASSERT_INT_WITHIN(2, 5, calls)`). |
| **`AUD-008`** | **`MINOR`** | `main/test_event_mirrored.cpp:82,85,87` | `beruang-lsp-mcp` `lsp_diagnostics` reports 3 `unused-includes` warnings (`<vector>`, `esp_err.h`, and unguarded `esp_memory_utils.h` which is only used inside `#if CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM && CONFIG_SPIRAM`). | Remove `<vector>` and `esp_err.h`; move `#include "esp_memory_utils.h"` inside the `#if CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM && CONFIG_SPIRAM` guard. |
| **`AUD-009`** | **`MINOR`** | `main/test_event_mirrored.cpp:1442-1519` (`TC-047`, `TC-048`); `main/test_timer_mirrored.cpp:484,717-736,1663` (`TC-085`, `TC-089`, `TC-114`) | (1) `TC-047`/`TC-048` pass `stdout` to `dump()` without parsing via `fmemopen` under `if constexpr (kProfilingEnabled)`. (2) `TC-089` runs in Flash and asserts only `ns_per_call >= 0` (redundant with `mono`, no upper latency bound). (3) `TC-085` (L484) and `TC-114` (L1663) share non-atomic `TimePoint t_end` across tasks without a semaphore/atomic (latent data race under extreme QEMU jitter). | Optional polish: parse `fmemopen` output under `if constexpr (kProfilingEnabled)` in `TC-047`/`TC-048`; run `TC-089` loop in `IDF_CPP_IRAM_ATTR` with a sanity bound; use `std::atomic<int64_t>` for `t_end` in `TC-085`/`TC-114`. |

---

## 4. Charter, Negative-Proof & Verification-Label Audit Summary

- **Charter Hygiene (`01_CPP_CORE_CHARTER.md`):**
  - **`.value()` ban:** `0` occurrences in `main/test_event_mirrored.cpp` and `main/test_timer_mirrored.cpp` (all checks use `.has_value()`, `*res`, `res->`, `.error()`).
  - **Bloat/Exception/RTTI ban:** `0` `<iostream>`, `<format>`, `<print>`, `throw`, `try`, `catch`, `dynamic_cast`, `typeid`, or `std::stoi`. `TC-083` properly uses `<charconv>` (`std::from_chars`).
  - **FreeRTOS include order:** Both files include `"freertos/FreeRTOS.h" // IWYU pragma: keep` before `freertos/semphr.h` and `freertos/task.h`.
  - **Verification Labels (`ADR-008`):** Accurate `[S0][QEMU]` tags on all `TEST_CASE`s; zero false `[HIL]` or `[S1]` claims; `TC-DEF-001` cleanly tagged `S2-S4-deferred` with `!idf_cpp::caps::kHasEtm`.
- **Specific Adaptation Verifications:**
  - **`TC-093` drain-before-destroy adaptation (`test_timer_mirrored.cpp:836-883`):** **Confirmed semantically sound and stronger than upstream C.** Because `HighResTimer::reset()` / `TimerTraits::destroy()` intentionally blocks via `esp_timer_stop_blocking()` to prevent C++ callback UAF, having the callback sleep 30 ms while the deleter task calls `c->timer.reset()` and then asserting `drained_before_destroy == true` proves both deadlock-free cross-task destruction and the drain-before-free invariant.
  - **`TC-113` hardware-MAC light-sleep gate (`test_timer_mirrored.cpp:1607-1652`):** Gate mechanism (`esp_efuse_mac_get_default` non-zero check + unconditional `next_alarm_for_wake_up() == std::nullopt`) is sound for QEMU safety; hardware branch assertion tightened via `AUD-007`.
  - **QEMU timing adaptations (`TC-050`, `TC-054/055`, `TC-084`, `TC-085/086`, `TC-087`, `TC-088`, `TC-100`):** Genuine semantic equivalence preserved (anti-starvation exit, exact 15-step ordering, near-simultaneous delta sweep, non-early firing lower bounds).

---

## 5. Spot-Check Confirmation Sample (Confirmed Sound)

1. **`TC-027` (`test_event_mirrored.cpp:877-907`):** Destroys `std::optional<EventSubscription>` mid-callback, then reads payload `val` and writes `post_reset_sentinel = 0x5A5A` — directly verifies `CallbackBox` refcount UAF safety.
2. **`TC-035` / `TC-036` (`test_event_mirrored.cpp:1086-1185`):** Exact concurrency distinction between task-backed loop (allows 1 queued event then `Error::timeout()`) and taskless worker-run loop (immediate `Error::timeout()` while handler holds mutex).
3. **`TC-049` (`test_event_mirrored.cpp:1521-1569`):** Improves on upstream C by synchronizing on `entered` before releasing `mutex`, deterministically proving 2 queued events only invoke a self-unregistered handler once.
4. **`TC-058` + L237–260 (`test_event_mirrored.cpp`):** Upgrades upstream 5-byte ISR post runtime error to compile-time `static_assert(!CanPostIsrPayload<..., OversizedIsrEv, ...>)` and exercises real GPTimer `IRAM_ATTR` ISR posting to `DefaultEventLoop::view()` (verified `IDF_CPP_IRAM_ATTR` in `event.cpp:329-334`).
5. **`TC-083` (`test_timer_mirrored.cpp:348-444`):** Parses `esp_timer_dump` via `fmemopen` + `std::from_chars` across both `kProfilingEnabled` and `!kProfilingEnabled` formats, matching exact upstream index table `{3,0,4,2,5,1}`.
6. **`TC-092` / `TC-093` (`test_timer_mirrored.cpp:803-884`):** Verifies both self-destruction from own Task callback (`post_reset_check == 0xBEEF` + `heap_caps_check_integrity_all(true)`) and cross-task drain-before-destroy (`drained_before_destroy == true`).
7. **`TC-109` / `TC-110` (`test_timer_mirrored.cpp:1456-1565`):** Exact 1:1 parity with `esp_timer_stop_blocking` wait/timeout (`Error::timeout()`, `is_active()`) and self-callback non-deadlock (`ESP_OK`, still active until callback returns).
8. **`TC-117` (`test_timer_mirrored.cpp:1791-1819`):** Runs `SteadyClock::now()` / `idf_cpp::timer::now()` inside `unity_utils_run_cache_disable_stub` under `IDF_CPP_IRAM_ATTR` (`if constexpr (kInIram)`) and verifies `Error::invalid_state()` on redundant `start_once()`.

---

## 6. Final Verdict

**`FAIL`** — Resolving `AUD-001` (`BLOCKER`) and `AUD-002`..`AUD-004` (`MAJOR`) (plus recommended `MINOR` cleanups `AUD-005`..`AUD-008`) will bring both `idf_cpp_event` and `idf_cpp_timer` to full Leg-4 parity approval.
