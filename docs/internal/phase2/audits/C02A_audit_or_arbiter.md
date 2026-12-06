# C02A Tier-1 Independent Arbitration Report (`idf_cpp_rtos`, Part 1)

> **Role:** Fresh Zero-Context Independent Neon Red-Team Auditor & Tier-1 Arbiter (`AGENTS.md` §6, `ADR-004`, `INDEPENDENT_AUDIT_PLAYBOOK.md`).  
> **Scope:** `C02A` (`9` active ESP-IDF v6.1 headers, `8,304` LOC, `0` Layer-C headers, `0` polyfills) → `components/idf_cpp_rtos/include/idf_cpp/rtos/{task,sync,queue,ipc}.hpp`.  
> **Target Scope:** Cumulative Level S1 (`esp32` [S0], `esp32s2` [S1], `esp32s3` [S1]).

---

## 1. Tool Verification Trace (Raw-First Anti-Groupthink Proof)

All raw ESP-IDF v6.1 sources and project governance files were inspected **strictly BEFORE** opening `C02A_completeness.md` or `C02A_safety_draft.md`:

1. **Governance & Harness Baseline (`read_file`):**
   - `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`, `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`, `docs/planning/09_PHASE_2_EXECUTION_PLAN.md`, `docs/phase2/inputs/C02A_leg2_surface.json`.
   - `components/idf_cpp_core/include/idf_cpp/core/{callback_and_isr,soc_caps,handle,traits_and_units}.hpp`, `tools/lint_charter.py`, `tools/phase1/strip_hpp_bodies.py`.
2. **Raw ESP-IDF v6.1 Headers, Implementations, Kconfigs & `.rst` Docs (`read_file` + `codebase-memory-mcp` on `esp-idf-v61` & `motivating-firmware-project`):**
   - All 9 assigned headers: `esp_expression_with_stack.h`, `esp_freertos_hooks.h`, `esp_ipc.h`, `esp_ipc_isr.h`, `freertos/idf_additions.h`, `freertos/semphr.h`, `freertos/queue.h`, `freertos/task.h`, `freertos/FreeRTOS.h`.
   - Deep implementation/port verification: `freertos/FreeRTOS-Kernel/portable/xtensa/include/freertos/portmacro.h` (verified `portYIELD_FROM_ISR` GNU `({...})` at lines 461–481), `freertos/FreeRTOS-Kernel/include/freertos/projdefs.h` (verified 32-bit `pdMS_TO_TICKS` overflow at line 46), `esp_hw_support/include/spinlock.h` (verified `SPINLOCK_INITIALIZER = {.owner = 0xB33FFFFF, .count = 0}` at lines 31–34), `freertos/config/include/freertos/FreeRTOSConfig.h`, `freertos/esp_additions/idf_additions.c` (verified `vTaskDeleteWithCaps` self-delete helper/abort & `xTaskGetCurrentTaskHandleForCore` loop at lines 93–206), `esp_system/freertos_hooks.c` (verified `MAX_HOOKS=8` and multi-slot/all-core deregister semantics at lines 24–150), `esp_system/port/arch/xtensa/expression_with_stack.c` (verified `assert(stack_size >= CONFIG_ESP_MINIMAL_SHARED_STACK_SIZE)` and global unsynchronized `xtensa_shared_stack_env` at lines 13–75), `esp_system/include/esp_private/esp_ipc.h` (confirmed `esp_ipc_call_nonblocking` is **private**, NOT public).
   - Kconfig & `.rst`: `components/freertos/Kconfig` (confirmed `FREERTOS_SMP` is `esp32`-only experimental `default n`), `components/esp_system/Kconfig`, `docs/en/api-reference/system/{freertos_idf,freertos_additions,ipc,esp_function_with_shared_stack}.rst`, `FreeRTOS-Kernel-SMP/include/freertos/task.h`.
   - `codebase-memory-mcp` queries: `list_projects`, `get_file_outline` (`task.h`, `queue.h`, `semphr.h`, `FreeRTOS.h`), `search_code` (`esp_ipc_call`, `esp_ipc_call_nonblocking`, `portYIELD_FROM_ISR`, `portMUX_INITIALIZER_UNLOCKED`, `esp_execute_shared_stack_function`, `CONFIG_FREERTOS_SMP`, `ESP_IPC_ISR_ENABLE`, `SPINLOCK_INITIALIZER`, `SOC_CPU_CORES_NUM`/`SOC_CPU_HAS_FPU`, and `motivating-firmware-project` FreeRTOS consumer patterns).
3. **Phase 2 (Only After Phase 1 Checklist Locked):** Read `C02A_completeness.md` and `C02A_safety_draft.md`.

---

## 2. Accounting Verification

| Metric | Manifest (`C02A_leg2_surface.json`) | Analyst 1 | Analyst 2 | Arbiter Verification |
| :--- | :---: | :---: | :---: | :---: |
| Active S1 Headers | `9` (`8,304` LOC) | `9 / 9` (`8,304` LOC) | `9 / 9` | **Exact match (`0` missing, `0` extra)** |
| Layer-C Headers | `0` | `0` | `0` | **Exact match** |
| Assigned Polyfills | `0` | `0` | `0` | **Exact match** |
| Private IDF Header Leak (`esp_private/esp_ipc.h`) | `0` | `0` | `0` | **`esp_ipc_call_nonblocking` confirmed private → excluded** |

---

## 3. Prioritized Findings Table

| ID | Severity | File / Header / Symbol | Independent Evidence (Raw C / MCP) | Draft Defect vs. Required Arbiter Correction |
| :--- | :--- | :--- | :--- | :--- |
| `AUD-001` | **`BLOCKER`** | `esp_expression_with_stack.h` / `idf_cpp/rtos/ipc.hpp` (`SharedStack`) | `components/esp_system/port/arch/xtensa/expression_with_stack.c:13-18, 47-74`: (1) `assert(stack_size > 0 && stack_size >= CONFIG_ESP_MINIMAL_SHARED_STACK_SIZE)` (default `2048 B`, NOT `configMINIMAL_STACK_SIZE` = `1536 B` — aborts instead of falling back as stale `.h` comment claims); (2) `xtensa_shared_stack_env` (`jmp_buf`), `xtensa_shared_stack_callback`, and `current_task_stack` are **single process-wide globals** unprotected after `xtensa_shared_stack_spinlock` exits on line 57! | Analyst 2 validated `>= configMINIMAL_STACK_SIZE` (aborts for 1536–2047 B) and accepted per-instance `Mutex&` (two `SharedStack` instances running concurrently corrupt the global `jmp_buf`!). Analyst 1 repeated the stale header comment claiming silent fallback. **Fix:** `SharedStack::create(std::span<StackType_t> stack)` validates `stack.size() >= CONFIG_ESP_MINIMAL_SHARED_STACK_SIZE` and 16-byte alignment; `SharedStack::run(SharedStackFn)` serializes **all** calls via a single process-wide internal `StaticSemaphore_t` mutex in `src/ipc.cpp` (eliminating global `jmp_buf` race, lock-order inversion, and the `ipc.hpp → sync.hpp` include edge). |
| `AUD-002` | **`BLOCKER`** | `freertos/task.h` + `idf_additions.h` / `idf_cpp/rtos/task.hpp` (`Task::join`, `detach`, `~Task`) | `components/freertos/esp_additions/idf_additions.c:93-206`: (1) `eTaskGetState == eSuspended` alone does NOT guarantee the worker is off the sibling core's `pxCurrentTCBs[]`; `vTaskDelete` defers to Idle unless the task is off all cores (causing `StaticTaskStorage` UAF on `join()` return); (2) If `detach()` is called on a managed dynamic task whose trampoline ends in `vTaskSuspend(nullptr)`, the task hangs suspended forever and leaks TCB+stack! | Analyst 2's `join()` checked only `eTaskGetState == eSuspended` and did not specify the atomic `Running/Detached/Finished` handoff for `detach()`. **Fix:** Lock the atomic 3-state control block (`Running`, `Detached`, `Finished`): worker unwinds user `{ fn(stop); }` completely, then CAS-transitions `Running → Finished` (if already `Detached`, frees heap control block & calls `vTaskDelete(nullptr)`; else gives embedded `StaticSemaphore_t` `done_sem` and loops `vTaskSuspend(nullptr)`). `join()` waits on `done_sem`, then polls until `eTaskGetState == eSuspended` AND `xTaskGetCurrentTaskHandleForCore(c) != handle` for all active cores before calling `vTaskDelete` / `vTaskDeleteWithCaps`. `detach()` returns `Error::not_supported()` on `WithCaps`/`Static` tasks; on dynamic tasks it CAS-transitions `Running → Detached` (or completes synchronous `join()` cleanup if already `Finished`). |
| `AUD-003` | **`BLOCKER`** | `task.h`, `queue.h`, `semphr.h`, `idf_additions.h` / `idf_cpp/rtos/{task,sync,queue}.hpp` | Raw headers expose public APIs omitted from Analyst 2's contract: (1) `xTaskGetStaticBuffers` (`task.h:1484`), `xQueueGetStaticBuffers` (`queue.h:247`), `xSemaphoreGetStaticBuffer` (`semphr.h:1108`); (2) `TaskStatus_t` / `vTaskGetInfo` / `uxTaskGetSystemState` (`CONFIG_FREERTOS_USE_TRACE_FACILITY`), `ulTaskGetIdleRunTimeCounter/Percent[_ForCore]` (`CONFIG_FREERTOS_GENERATE_RUN_TIME_STATS`), `vTaskList` / `vTaskGetRunTimeStats` (`CONFIG_FREERTOS_USE_STATS_FORMATTING_FUNCTIONS`); (3) `TimeOut_t` (`vTaskSetTimeOutState` / `xTaskCheckForTimeOut`, `task.h:2660,2740`) and `xTaskCatchUpTicks` (`task.h:2764`); (4) `configUSE_APPLICATION_TASK_TAG` (`task.h:1554-1570,1640`); (5) Queue Registry (`configQUEUE_REGISTRY_SIZE > 0`) applies to **semaphores & mutexes** too (`queue.h:1392`), and stores raw `const char*` without copying. | Analyst 2 omitted items (1)–(4) and limited (5) to `Queue<T>`. **Fix:** Add all 5 to the Locked Contract Spec below (`static_buffers()` queries, `TaskInfo` + `system_state()` + runtime stats + bounded `format_task_list`/`format_run_time_stats`, `DeadlineTracker`, `catch_up_ticks()`, guarded task-tag methods, and `queue_registry` helpers accepting `Queue`/`QueueView`/Semaphores/Mutexes with `StaticLabel` compile-time literal lifetime enforcement). |
| `AUD-004` | **`BLOCKER`** | `freertos/queue.h` / `idf_cpp/rtos/queue.hpp` (`QueueView::overwrite`, `QueuePayload`) | `queue.h:505,1030`: `xQueueOverwrite*` triggers `configASSERT(pxQueue->uxLength == 1)`. Computing `uxQueueMessagesWaiting(h) + uxQueueSpacesAvailable(h) == 1U` is **non-atomic across SMP cores/ISRs**: on a capacity-2 queue, concurrent ISR send/receive yields `0 + 1 == 1` (false positive → assertion crash!), and on a capacity-1 queue yields `1 + 1 == 2` (false negative!). Also `QueuePayload` lacked `!std::is_const_v<T> && !std::is_volatile_v<T>`. | Analyst 2 proposed `messages_waiting() + spaces_available() == 1U` on `QueueView<T>::overwrite()`. **Fix:** Store `UBaseType_t capacity_{0}` inside owning `Queue<T>` so `Queue<T>::overwrite` and `overwrite_from_isr` validate `capacity_ == 1U` race-free (`Error::invalid_state()` otherwise) and expose O(1) `capacity()`. On non-owning `QueueView<T>`, drop the racy sum and document `uxQueueLength == 1` as a Tier-A precondition. Constrain `QueuePayload` with `!std::is_const_v<T> && !std::is_volatile_v<T>`. |
| `AUD-005` | **`MAJOR`** | `freertos/Kconfig`, `idf_additions.h` / `idf_cpp/rtos/task.hpp` (`CONFIG_FREERTOS_SMP` & `CoreId`) | `components/freertos/Kconfig:7-11,610-611`: `CONFIG_FREERTOS_SMP` is `esp32`-only experimental (`default n`), hides `*ForCore` APIs in `idf_additions.h:134-190`, and changes `tskNO_AFFINITY` to `0xFFFFFFFFU`, which is a narrowing error inside `enum class CoreId : BaseType_t { Any = tskNO_AFFINITY }` under `-Werror`! `C02A_leg2_surface.json` indexes `FreeRTOS-Kernel/include` only. | Analyst 1 escalated; Analyst 2 mixed speculative SMP branches (`vTaskCoreAffinityGet`) into `CoreId : BaseType_t`. **Fix (Ruling):** Lock `idf_cpp_rtos` v1 to IDF FreeRTOS (`!CONFIG_FREERTOS_SMP`) via an explicit `#if defined(CONFIG_FREERTOS_SMP) && (CONFIG_FREERTOS_SMP) #error ... #endif` in `idf_cpp/rtos/task.hpp`; omit untested Amazon-SMP branches. |
| `AUD-006` | **`MAJOR`** | `idf_cpp/rtos/{task,sync,queue}.hpp` (IRAM Placement, `Spinlock` Syntax Typo & `to_ticks` Overflow) | (1) `C02A_safety_draft.md:124` wrote `portMUX_TYPE mux_ portMUX_INITIALIZER_UNLOCKED;` (missing `=`). (2) `projdefs.h:46` `pdMS_TO_TICKS` overflows 32-bit at 71.5 min @ 1 kHz; `std::chrono::ceil<WideTicks>(std::chrono::hours::max())` can also overflow `int64_t` during ratio scaling if not pre-clamped. (3) Template `*_from_isr` methods on `Queue<T>`/`QueueView<T>` must NEVER use `IDF_CPP_IRAM_ATTR` (`CHARTER-004` COMDAT hazard), whereas non-template `*_from_isr` functions in `.cpp` MUST carry `IDF_CPP_IRAM_ATTR`. | **Fix:** (1) `portMUX_TYPE mux_ = portMUX_INITIALIZER_UNLOCKED;`. (2) `to_ticks` performs overflow-free saturation to `kMaxFiniteDelay = portMAX_DELAY - 1U` (including extreme durations like `seconds::max()`). (3) Lock IRAM split: non-template `*_from_isr` & `yield_from_isr` & `ScopedIsrCritical` are declared out-of-line in `.hpp` (no `IDF_CPP_IRAM_ATTR` in `.hpp`) and defined with `IDF_CPP_IRAM_ATTR` in Phase 6 `src/*.cpp`; template `QueueView<T>`/`Queue<T>` `*_from_isr` methods are `IDF_CPP_FORCE_INLINE` (zero `IDF_CPP_IRAM_ATTR` on templates). |
| `AUD-007` | **`MINOR`** | `freertos/semphr.h` / `idf_cpp/rtos/sync.hpp` (`StaticSemaphore_t` Pinning) | Raw `StaticSemaphore_t` (`StaticQueue_t`) is copyable/movable; moving it after `xSemaphoreCreate*Static` corrupts kernel `StaticList_t` self-pointers. | Analyst 2 passed raw `StaticSemaphore_t&` to `create_static`. **Fix:** Introduce non-copyable, non-movable `StaticSemaphoreStorage` (consistent with `StaticTaskStorage` & `StaticQueueStorage`). |
| `AUD-008` | **`MINOR`** | `esp_freertos_hooks.h` / `idf_cpp/rtos/ipc.hpp` (`IdleHookGuard`, `TickHookGuard`) | `components/esp_system/freertos_hooks.c:79-82,120-127`: `esp_register_freertos_*_hook(cb)` registers on **current core**, whereas `esp_deregister_freertos_*_hook(cb)` removes `cb` from **ALL cores** (silently killing a sibling core's guard!). Also deregister clears all matching slots on that core. | Analyst 2 only stored `CoreId` on `create_for_cpu`. **Fix:** `create(cb)` captures current `CoreId` (`xPortGetCoreID()`) at creation and delegates to `*_for_cpu` for BOTH register and deregister; document non-refcounted same-core duplicate caveat in Tier A. |
| `AUD-009` | **`MINOR`** | `idf_cpp/rtos/queue.hpp` (`QueueSet` ↔ `C02B` `RingBuffer` Seam) | `freertos_additions.rst:322`: `RingBuffer` joins a queue set via `xRingbufferAddToQueueSetRead(rb, QueueSetHandle_t)`, NOT `xQueueAddToSet`. | Analyst 2 suggested `RingBuffer` satisfy `QueueSetMember`. **Fix:** Expose `QueueSet::native_handle() const noexcept -> QueueSetHandle_t` so `C02B` `RingBuffer` cleanly calls `xRingbufferAddToQueueSetRead(rb, set.native_handle())`; keep `QueueSetMember` strictly for `Queue<T>`, `QueueView<T>`, `BinarySemaphore`, `CountingSemaphore` (excluding `Mutex`/`RecursiveMutex`). |

---

## 4. Explicit Locked Contract Spec (`idf_cpp/rtos/{task,sync,queue,ipc}.hpp`)

`phase2-blind-architect` MUST emit the 4 headers below adhering verbatim to these locked rulings.

### Universal Header & Gate-6 Invariants (All 4 Headers)
- **Header Order:** `#include "freertos/FreeRTOS.h" // IWYU pragma: keep` MUST be the first FreeRTOS include in every header (`CHARTER-006`).
- **Acyclic DAG (2-Level Flat Topology):**
  - Level 0: `idf_cpp/rtos/task.hpp`
  - Level 1 (independent siblings, each including ONLY `idf_cpp/rtos/task.hpp` + required IDF/core headers): `idf_cpp/rtos/sync.hpp`, `idf_cpp/rtos/queue.hpp`, `idf_cpp/rtos/ipc.hpp`. *(Eliminating `SharedStack`'s user `Mutex&` removes the `ipc.hpp → sync.hpp` edge!)*
- **Module & Charter Grammar:** `IDF_CPP_EXPORT` precedes `template <...>`; zero `IDF_CPP_EXPORT` inside `namespace detail` or on `static`; zero `.value()`, exceptions, RTTI, `<iostream>`, `<format>`, `setjmp`/`longjmp`, GNU `({...})`, or `IDF_CPP_IRAM_ATTR` on templates (`CHARTER-001`..`105`).
- **Gate 6 (`strip_hpp_bodies.py`) Compatibility:**
  - All non-template, non-trivial functions/methods are declared **out-of-line** in `.hpp` (bodies land in Phase 6 `src/*.cpp`).
  - Zero `static_assert` or `inline constexpr` in `.hpp` may call a same-header `constexpr` function/constructor.
  - Zero `private:` or `namespace detail` symbols in public signatures, return types, or concept definitions.
  - Public `UniqueHandle` traits structs live in `namespace idf_cpp::rtos` (or are hidden inside `private:` member variables, never leaked via `detail::` in public aliases).

---

### Header 1: `include/idf_cpp/rtos/task.hpp`
- **SMP Baseline Guard:**
  ```cpp
  #if defined(CONFIG_FREERTOS_SMP) && (CONFIG_FREERTOS_SMP)
  #error "idf_cpp_rtos requires IDF FreeRTOS (CONFIG_FREERTOS_SMP=n); experimental Amazon SMP kernel is not supported in v1"
  #endif
  ```
- **Constants & Shared Vocabulary (Re-used by `C02B`):**
  - `kNoWait = 0U`, `kMaxDelay = portMAX_DELAY`, `kMaxFiniteDelay = static_cast<TickType_t>(portMAX_DELAY - 1U)`, `kTickRateHz = static_cast<uint32_t>(configTICK_RATE_HZ)`, `kActiveCores = static_cast<uint32_t>(configNUMBER_OF_CORES)`, `kMinStackSize = Bytes{configMINIMAL_STACK_SIZE}`, `kMaxTaskNameLen = static_cast<std::size_t>(configMAX_TASK_NAME_LEN)`, `kNotifyArrayEntries = static_cast<UBaseType_t>(configTASK_NOTIFICATION_ARRAY_ENTRIES)`, `kTlsSlotCount = static_cast<UBaseType_t>(CONFIG_FREERTOS_THREAD_LOCAL_STORAGE_POINTERS)`.
  - `using TickDuration = std::chrono::duration<TickType_t, std::ratio<1, configTICK_RATE_HZ>>;`
  - `struct NoWaitTag {}; inline constexpr NoWaitTag kNoWaitTag{};`
  - `struct WaitForeverTag {}; inline constexpr WaitForeverTag kWaitForever{};`
  - `template <typename Rep, typename Period> [[nodiscard]] constexpr TickType_t to_ticks(std::chrono::duration<Rep, Period> dur) noexcept`: `<= 0` → `0U`; positive sub-tick rounds up via ceiling (`>= 1` tick); finite values above `kMaxFiniteDelay` saturate safely without intermediate overflow to `kMaxFiniteDelay` (never `portMAX_DELAY`).
  - `class Timeout` (trivially copyable, `sizeof == sizeof(TickType_t)`): `no_wait()`, `forever()`, `from_ticks(TickType_t)`, implicit ctors from `NoWaitTag`, `WaitForeverTag`, and `std::chrono::duration<Rep, Period>`; `raw_ticks()`, `is_forever()`, `is_no_wait()`.
  - `void yield_from_isr(IsrYieldToken &token) noexcept;` *(out-of-line; `IDF_CPP_IRAM_ATTR` in `src/task.cpp` isolating `portYIELD_FROM_ISR` GNU `({...})`)*.
  - `IDF_CPP_FORCE_INLINE void yield_from_isr(IsrContext ctx) noexcept { yield_from_isr(ctx.yield_token()); }`
  - `struct TickClock` (`rep = TickType_t`, `period = std::ratio<1, configTICK_RATE_HZ>`, `duration = TickDuration`, `time_point = std::chrono::time_point<TickClock>`, `is_steady = true`; out-of-line `now() noexcept` and `now_from_isr(IsrContext) noexcept` [`IDF_CPP_IRAM_ATTR` in `.cpp`]).
  - `class DeadlineTracker`: thin wrapper over `TimeOut_t` + remaining `TickType_t` (`start(Timeout)`, `is_expired() -> bool`, `remaining_ticks() const noexcept -> TickType_t`, `remaining() const noexcept -> Timeout`).
  - `enum class CoreId : BaseType_t { Cpu0 = 0, Cpu1 = 1, Any = tskNO_AFFINITY };` + `is_pinned_core(CoreId)` + `is_valid_affinity(CoreId)`.
  - `class Priority` (trivially copyable, `sizeof == sizeof(UBaseType_t)`, default ctor = `kIdle` (`0`), no implicit int ctor): `kIdle = tskIDLE_PRIORITY`, `kMax = configMAX_PRIORITIES - 1`, `template <UBaseType_t V> requires (V < configMAX_PRIORITIES) static constexpr Priority constant()`, `static constexpr Result<Priority> create(UBaseType_t)`, `static constexpr Priority clamp(UBaseType_t)`, `static constexpr Priority idle()`, `raw()`, `operator<=>`, `operator==`.
  - `template <UBaseType_t Idx> requires (Idx < configTASK_NOTIFICATION_ARRAY_ENTRIES) struct NotifyIndex { static constexpr UBaseType_t kIndex = Idx; };` + `kDefaultNotifyIndex`, `class NotifySlot` (`create(UBaseType_t) -> Result<NotifySlot>`), `enum class NotifyAction : uint8_t`, `enum class TaskState : uint8_t`, `enum class SchedulerState : uint8_t`.
  - `struct StaticTaskBuffers { StackType_t *stack{nullptr}; StaticTask_t *tcb{nullptr}; };`
  - `#if defined(CONFIG_FREERTOS_USE_TRACE_FACILITY) && (CONFIG_FREERTOS_USE_TRACE_FACILITY)`: `struct TaskInfo` (typed wrapper over `TaskStatus_t`, conditionally including `CoreId core_id` under `configTASKLIST_INCLUDE_COREID == 1`).
- **Non-Null `TaskRef`** (`TaskRef() = delete`, `TaskRef(nullptr_t) = delete`, `from_raw(TaskHandle_t) -> Result<TaskRef>`):
  - Observers/Control: `native_handle()`, `name() -> zstring_view`, `priority() -> Priority`, `priority_from_isr(IsrContext) -> Priority`, `set_priority(Priority) -> Status`, `state() -> TaskState`, `core_id() -> CoreId`, `stack_high_water_mark() -> Bytes`, `stack_start() -> const StackType_t *`, `static_buffers() -> std::optional<StaticTaskBuffers>` (`xTaskGetStaticBuffers`), `suspend()`, `resume()`, `resume_from_isr(IsrContext) -> bool`, `abort_delay() -> Status`.
  - Notifications (default index `0`, `NotifyIndex<Idx>`, and runtime `NotifySlot`): `notify`, `notify_and_query`, `notify_give`, `notify_from_isr(IsrContext, ...)`, `notify_and_query_from_isr(IsrContext, ...)`, `notify_give_from_isr(IsrContext)`, `clear_notify_state`, `clear_notify_bits`.
  - TLSP: `tls_pointer(UBaseType_t idx) -> Result<void*>`, `set_tls_pointer(UBaseType_t idx, void *val) -> Status`, and `#if defined(CONFIG_FREERTOS_TLSP_DELETION_CALLBACKS) && (CONFIG_FREERTOS_TLSP_DELETION_CALLBACKS)` `set_tls_pointer_with_deleter(UBaseType_t idx, void *val, TlsDeleteCallbackFunction_t cb) -> Status` (validates `idx < kTlsSlotCount`; documents index `0` reserved for `pthread`!).
  - Guarded extensions: `info(bool include_hwm = true, bool include_state = true) -> TaskInfo` (`CONFIG_FREERTOS_USE_TRACE_FACILITY`); `application_tag()`, `application_tag_from_isr(IsrContext)`, `set_application_tag(TaskHookFunction_t)`, `call_application_hook(void*)` (`configUSE_APPLICATION_TASK_TAG == 1`).
- **`namespace this_task`:**
  - `current() -> TaskRef`, `delay(Timeout)`, `delay_until(TickClock::time_point &last_wake, TickDuration period) -> bool`, `yield()`, `suspend_self()`, `priority()`, `set_priority(Priority)`, `name()`, `stack_high_water_mark()`, `core_id()`, `notify_wait`, `notify_take`, `clear_notify_state`, `clear_notify_bits`.
- **Kernel & Diagnostic Free Functions (`namespace idf_cpp::rtos`):**
  - `find_task(zstring_view name) -> std::optional<TaskRef>`, `idle_task() -> TaskRef`, `idle_task_for_cpu(CoreId) -> Result<TaskRef>`, `current_task_for_cpu(CoreId) -> Result<TaskRef>`, `scheduler_state() -> SchedulerState`, `task_count() -> UBaseType_t`, `catch_up_ticks(TickType_t) -> bool`.
  - `class [[nodiscard]] ScopedSchedulerSuspend` (non-copyable, non-movable; `vTaskSuspendAll`/`xTaskResumeAll`; documented as calling-core only, NOT SMP lock).
  - Guarded trace/stats: `system_state(std::span<TaskStatus_t>, configRUN_TIME_COUNTER_TYPE *total = nullptr) -> std::size_t` (`CONFIG_FREERTOS_USE_TRACE_FACILITY`); `idle_run_time_counter[_for_cpu]`, `idle_run_time_percent[_for_cpu]` (`CONFIG_FREERTOS_GENERATE_RUN_TIME_STATS`); bounded `format_task_list(std::span<char>) -> Result<std::size_t>` & `format_run_time_stats(std::span<char>) -> Result<std::size_t>` (`CONFIG_FREERTOS_USE_STATS_FORMATTING_FUNCTIONS`, validating `buf.size() >= task_count() * 48U + 64U` else `Error::invalid_size()`).
- **Cooperative RAII Task Ownership (`StopToken`, `TaskConfig`, `PinnedTaskConfig`, `StaticTaskStorage<StackBytes>`, `Task`, `PinnedTask`):**
  - `TaskConfig { zstring_view name{"task"}; Bytes stack_size{2048U}; Priority priority{}; CoreId core{CoreId::Any}; };`
  - `PinnedTaskConfig { zstring_view name{"task"}; Bytes stack_size{2048U}; Priority priority{}; CoreId core{CoreId::Cpu0}; };`
  - `StaticTaskStorage<std::size_t StackBytes>` (`requires (StackBytes >= configMINIMAL_STACK_SIZE && (StackBytes % portBYTE_ALIGNMENT) == 0U)`): non-copyable, non-movable; embeds `StaticTask_t`, `alignas(portBYTE_ALIGNMENT) std::array<StackType_t, StackBytes>`, and cooperative control storage (zero heap allocation for `create_static` within `TaskCallback`'s 12 B SBO).
  - `Task` (move-only): `create(cfg, TaskCallback<void(StopToken)>)`, `create_with_caps(cfg, UBaseType_t caps, TaskCallback<void(StopToken)>)`, `create_static(cfg, StaticTaskStorage<N>&, TaskCallback<void(StopToken)>)`, `spawn_detached(cfg, TaskCallback<void()>)` (dynamic-only); `request_stop()`, `join() -> Status`, `detach() -> Status` (`Error::not_supported()` on `WithCaps`/`Static`), `~Task()` (auto `request_stop()` + `join()`), `ref() -> Result<TaskRef>`, `is_joinable()`, `is_valid()`.
  - `PinnedTask` (move-only): wraps `Task` enforcing `is_pinned_core(cfg.core)`.

---

### Header 2: `include/idf_cpp/rtos/sync.hpp`
- **Pinned Static Storage:** `class StaticSemaphoreStorage` (non-copyable, non-movable wrapper over `StaticSemaphore_t`).
- **Owner-Safe `template <typename Lockable> class [[nodiscard]] LockGuard`** (move-only, unlocks in `~LockGuard()`, exposes `unlock() -> Status`, `release()`, `owns_lock()`).
- **`class [[nodiscard]] Mutex` & `class [[nodiscard]] RecursiveMutex`** (move-only; `create()`, `create_with_caps(UBaseType_t caps)`, `create_static(StaticSemaphoreStorage&)`):
  - **Compile-Time ISR Exclusion:** `lock(IsrContext) = delete(...)`, `try_lock(IsrContext) = delete(...)`, `unlock(IsrContext) = delete(...)`.
  - **Compile-Time QueueSet Exclusion:** MUST NOT define `raw_queue_set_member()`.
  - Methods: `acquire(Timeout = kWaitForever) -> Result<LockGuard<Self>>`, `try_acquire() -> Result<LockGuard<Self>>`, `lock(Timeout = kWaitForever) -> Status`, `try_lock() -> bool`, `unlock() -> Status`, `holder() const noexcept -> std::optional<TaskRef>`, `holder_from_isr(IsrContext) const noexcept -> std::optional<TaskRef>`, `is_held_by_current_task() const noexcept -> bool`, `static_buffer() const noexcept -> StaticSemaphore_t *` (`xSemaphoreGetStaticBuffer`), `native_handle()`, `is_valid()`.
- **`class [[nodiscard]] BinarySemaphore` & `class [[nodiscard]] CountingSemaphore`** (move-only; `create(...)`, `create_with_caps(...)`, `create_static(StaticSemaphoreStorage&)`):
  - `BinarySemaphore::create(bool initially_signaled = false)` (never uses deprecated `vSemaphoreCreateBinary`).
  - `CountingSemaphore::create(UBaseType_t max_count, UBaseType_t initial_count = 0U)` (validates `max_count >= 1U && initial_count <= max_count`).
  - Task API: `take(Timeout = kWaitForever) -> Status`, `try_take() -> bool`, `give() -> Status`, `count() const noexcept -> UBaseType_t`, `static_buffer() const noexcept -> StaticSemaphore_t *`.
  - ISR API (out-of-line in `.hpp`, `IDF_CPP_IRAM_ATTR` in `src/sync.cpp`): `give_from_isr(IsrContext) -> Status`, `signal_from_isr(IsrContext) -> bool`, `try_take_from_isr(IsrContext) -> bool`, `count_from_isr(IsrContext) -> UBaseType_t`.
  - QueueSet Seam: `QueueSetMemberHandle_t raw_queue_set_member() const noexcept`.
- **`class Spinlock`, `class [[nodiscard]] ScopedCritical`, `class [[nodiscard]] ScopedIsrCritical`:**
  - `Spinlock`: non-copyable, non-movable; `portMUX_TYPE mux_ = portMUX_INITIALIZER_UNLOCKED;` (**never `{}`**). Task: `enter()`, `exit()`, `try_enter(int32_t timeout_cycles = portMUX_TRY_LOCK) -> bool`; ISR (out-of-line + `IDF_CPP_IRAM_ATTR` in `.cpp`): `enter(IsrContext)`, `exit(IsrContext)`, `try_enter(IsrContext, int32_t timeout_cycles = portMUX_TRY_LOCK) -> bool`; `native_handle() -> portMUX_TYPE *`.
  - `ScopedCritical(Spinlock&)` & `ScopedIsrCritical(Spinlock&, IsrContext)`: **strictly non-copyable AND non-movable** (`= delete("...")`).

---

### Header 3: `include/idf_cpp/rtos/queue.hpp`
- **Payload Concept:**
  ```cpp
  IDF_CPP_EXPORT template <typename T>
  concept QueuePayload = std::is_object_v<T> && !std::is_array_v<T> &&
                         !std::is_const_v<T> && !std::is_volatile_v<T> &&
                         std::is_trivially_copyable_v<T> && !std::is_polymorphic_v<T> &&
                         (sizeof(T) > 0U);
  ```
- **`struct StaticQueueBuffers { uint8_t *storage{nullptr}; StaticQueue_t *control_block{nullptr}; };`**
- **`template <QueuePayload T, UBaseType_t Capacity> requires (Capacity >= 1U) class StaticQueueStorage`** (non-copyable, non-movable; embeds `StaticQueue_t` + `alignas(T) std::array<uint8_t, static_cast<std::size_t>(Capacity) * sizeof(T)>`).
- **`template <QueuePayload T> class QueueView`** (non-owning, trivially copyable `sizeof == sizeof(QueueHandle_t)`, C06 driver seam):
  - `from_raw(QueueHandle_t) -> Result<QueueView<T>>`.
  - Task API: `send`, `try_send`, `send_front`, `try_send_front`, `overwrite` *(Tier-A precondition: capacity == 1; NO racy `messages_waiting + spaces_available` check!)*, `receive(Timeout) -> Result<T>` (via `std::bit_cast` from byte array), `try_receive() -> Result<T>`, `receive_into(T&, Timeout) -> Status`, `peek(Timeout) -> Result<T>`, `try_peek() -> Result<T>`, `reset() -> Status`, `messages_waiting()`, `spaces_available()`, `empty()`, `full()`, `static_buffers() -> std::optional<StaticQueueBuffers>` (`xQueueGetStaticBuffers`).
  - ISR API (**`IDF_CPP_FORCE_INLINE`**, NEVER `IDF_CPP_IRAM_ATTR` on template!): `send_from_isr(IsrContext, const T&)`, `send_front_from_isr(IsrContext, const T&)`, `overwrite_from_isr(IsrContext, const T&)`, `receive_from_isr(IsrContext) -> Result<T>`, `receive_into_from_isr(IsrContext, T&)`, `peek_from_isr(IsrContext) -> Result<T>`, `messages_waiting_from_isr(IsrContext)`, `is_empty_from_isr(IsrContext)`, `is_full_from_isr(IsrContext)`.
  - QueueSet Seam: `QueueSetMemberHandle_t raw_queue_set_member() const noexcept`.
- **`template <QueuePayload T> class [[nodiscard]] Queue`** (move-only RAII owner; stores `UBaseType_t capacity_{0}` + `bool delete_with_caps_{false}`):
  - `create(UBaseType_t capacity)` (`>= 1U`), `create_with_caps(UBaseType_t capacity, UBaseType_t memory_caps)`, `template <UBaseType_t Cap> create_static(StaticQueueStorage<T, Cap>&)`.
  - `capacity() const noexcept -> UBaseType_t`; `overwrite` & `overwrite_from_isr` validate `capacity_ == 1U` race-free (`Error::invalid_state()` otherwise!). Delegates all other Task/ISR ops to `view()`.
- **`concept QueueSetMember`, `class QueueSetReadyMember`, `class [[nodiscard]] QueueSet`:**
  - `QueueSet::create(UBaseType_t event_capacity)` (dynamic-only per `queue.h`).
  - `add(const QueueSetMember auto&) -> Status`, `remove(const QueueSetMember auto&) -> Status`, `select(Timeout) -> std::optional<QueueSetReadyMember>`, `select_from_isr(IsrContext) -> std::optional<QueueSetReadyMember>` (out-of-line + `IDF_CPP_IRAM_ATTR` in `.cpp`), `native_handle() -> QueueSetHandle_t` (`C02B` `RingBuffer` seam).
- **Queue Registry (`#if configQUEUE_REGISTRY_SIZE > 0`, `namespace queue_registry`):**
  - `class StaticLabel` (`consteval` string-literal constructor ONLY, preventing stack-dangling `const char*` in `vQueueAddToRegistry`).
  - `add(QueueHandle_t, StaticLabel)`, `remove(QueueHandle_t)`, `name(QueueHandle_t) -> std::optional<zstring_view>` (plus overloads accepting `Queue`, `QueueView`, `BinarySemaphore`, `CountingSemaphore`, `Mutex`, `RecursiveMutex` via `native_handle()`).

---

### Header 4: `include/idf_cpp/rtos/ipc.hpp`
- **Capability Constants:**
  - `kHasIpc` (`true` iff `defined(CONFIG_ESP_IPC_ENABLE) && CONFIG_ESP_IPC_ENABLE`).
  - `kHasIpcIsr` (`true` iff `defined(CONFIG_ESP_IPC_ISR_ENABLE) && CONFIG_ESP_IPC_ISR_ENABLE`).
  - `kMinSharedStackSize = Bytes{CONFIG_ESP_MINIMAL_SHARED_STACK_SIZE}` (typically `2048 B`).
- **`IpcCall` (`esp_ipc.h`):**
  - `static Status run_blocking(CoreId target, FunctionRef<void()> fn) noexcept;` (`esp_ipc_call_blocking`; safe for stack-capturing lambdas).
  - `static Status dispatch(CoreId target, void (*fn)(void *), void *arg = nullptr) noexcept;` (`esp_ipc_call`; rejects lambdas to prevent stack UAF; validates `fn != nullptr && is_pinned_core(target)`).
  - Returns `Error::not_supported()` when `!kHasIpc` (`esp32s2` / `CONFIG_FREERTOS_UNICORE=y`). *(`esp_ipc_call_nonblocking` is strictly excluded as private IDF API.)*
- **`IpcIsr` (`esp_ipc_isr.h`):**
  - `using AsmIsrFn = void (*)(void *);` *(defined unconditionally so `AsmIsrEntry` compiles cleanly on `esp32s2` where `esp_ipc_isr_func_t` is `#ifdef`'d out!)*.
  - `struct AsmIsrEntry { AsmIsrFn entry{nullptr}; };` (explicit opt-in; Tier-A documents Xtensa `.iram1` 4B-aligned `CALLX0` `a2/a3/a4`-only assembly contract).
  - `static Status call(AsmIsrEntry fn, void *arg = nullptr) noexcept;` / `static Status call_blocking(AsmIsrEntry fn, void *arg = nullptr) noexcept;` (`Error::not_supported()` when `!kHasIpcIsr`; `Error::invalid_arg()` when `fn.entry == nullptr`).
  - `class [[nodiscard]] ScopedOtherCpuStall` (non-copyable, non-movable; RAII `esp_ipc_isr_stall_other_cpu`/`release_other_cpu`; safe no-op when `!kHasIpcIsr`) + `stall_pause()`, `stall_resume()`, `stall_abort()` (panic-only).
- **`SharedStack` (`esp_expression_with_stack.h`):**
  - `using SharedStackFn = shared_stack_function;` (`void (*)(void)`).
  - `class [[nodiscard]] SharedStack` (move-only): `static Result<SharedStack> create(std::span<StackType_t> stack) noexcept;` — validates `stack.data() != nullptr`, `stack.size() >= CONFIG_ESP_MINIMAL_SHARED_STACK_SIZE`, and `portBYTE_ALIGNMENT` (`16 B`) alignment (`Error::invalid_arg()` / `Error::invalid_size()`).
  - `Status run(SharedStackFn fn) noexcept;` — validates `fn != nullptr`, serializes via a single process-wide internal static `StaticSemaphore_t` mutex in `src/ipc.cpp` before invoking `esp_execute_shared_stack_function` (eliminating global `xtensa_shared_stack_env` race!). Tier-A documents no TLS, no `vTaskDelete(nullptr)`, invalid backtraces, and Espressif deprecation notice.
- **`FreeRtosHooks` (`esp_freertos_hooks.h`):**
  - `using IdleCallbackFn = esp_freertos_idle_cb_t;` (`bool (*)(void)` — non-blocking) and `using TickCallbackFn = esp_freertos_tick_cb_t;` (`void (*)(void)` — MUST be `IDF_CPP_IRAM_ATTR`).
  - `class [[nodiscard]] IdleHookGuard` & `class [[nodiscard]] TickHookGuard` (move-only): `create(cb)` captures `xPortGetCoreID()` and uses `*_for_cpu` for BOTH register and deregister; `create_for_cpu(cb, CoreId)` validates `is_pinned_core(core)`. `create(std::nullptr_t) = delete(...)`.

---

## 5. Spot-Check Confirmation Sample

Independently confirmed sound in both drafts against raw ESP-IDF v6.1 sources:
1. **`portYIELD_FROM_ISR` isolation (`portmacro.h:461-481`):** Confirmed GNU `({...})` expansion and exact `== pdTRUE` check matching `IsrYieldToken::raw_woken_ptr()` (`int*` == `BaseType_t*`).
2. **`Mutex` / `RecursiveMutex` ISR & QueueSet exclusions (`semphr.h:647,771`, `queue.h:1492`):** Confirmed mutexes cannot be used in ISRs and break priority inheritance in QueueSets.
3. **`WithCaps` paired deletion (`idf_additions.c:152-354`):** Confirmed `*WithCaps` objects MUST use `v*DeleteWithCaps` and `vTaskDeleteWithCaps(NULL)` spawns an OOM-aborting helper task (proving non-detachable rule).
4. **S0 vs S1 IPC & Unicore Matrix (`esp_system/Kconfig:480-514`, `soc_caps.h`):** Confirmed `esp32s2` has `SOC_CPU_CORES_NUM=1`, `CONFIG_FREERTOS_UNICORE=y`, and lacks both `CONFIG_ESP_IPC_ENABLE` and `CONFIG_ESP_IPC_ISR_ENABLE`.
5. **Stack depth units (`freertos_idf.rst:92`, `task.h:314,1495`):** Confirmed IDF FreeRTOS uses **bytes** (not words) for `ulStackDepth` and `uxTaskGetStackHighWaterMark*`.
6. **TLSP index 0 reservation (`freertos/Kconfig:89`, `FreeRTOSConfig.h:120-124`):** Confirmed index `0` is reserved for `pthread` TLS and `configNUM_THREAD_LOCAL_STORAGE_POINTERS` doubles internally when `CONFIG_FREERTOS_TLSP_DELETION_CALLBACKS=y`.
7. **`QueueSet` dynamic-only (`queue.h:1522`):** Confirmed no `xQueueCreateSetStatic` exists in ESP-IDF v6.1.

---

## 6. Final Verdict

**`PASS_WITH_CHANGES`**

*(All `4 BLOCKER`, `2 MAJOR`, and `3 MINOR` findings above are definitively resolved in §4's Explicit Locked Contract Spec. Proceed to `phase2-blind-architect` to emit `idf_cpp/rtos/{task,sync,queue,ipc}.hpp` and `docs/phase2/C02A_design_report.md` strictly conforming to §4.)*
