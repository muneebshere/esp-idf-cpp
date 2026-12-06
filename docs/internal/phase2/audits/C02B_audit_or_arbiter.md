# C02B Tier-1 Arbitration & Independent Red-Team Audit Report (`idf_cpp_rtos` Part 2, `idf_cpp_event` [Seam #2], `idf_cpp_timer`)

---

## 1. Tool Verification Trace (Raw-First Phase 1 Proof)

Strictly **before** opening either `C02B_completeness.md` or `C02B_safety_draft.md`, I completed Phase 1 raw-source verification:
1. **Governance & Manifest:** `read_file` on `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`, `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`, `docs/phase1/01_CPP_CORE_CHARTER.md` (full), `docs/phase2/inputs/C02B_leg2_surface.json`.
2. **Raw ESP-IDF v6.1 Headers (21/21 + transitive `idf_additions.h`):**
   - `read_file`: `esp_event.h`, `esp_event_base.h`, `esp_event_loop.h`, `esp_timer.h`, `esp_pthread.h`, `mqueue.h`, `freertos_debug.h`, `task_snapshot.h`, `freertos/ringbuf.h`, `event_groups.h`, `stream_buffer.h`, `message_buffer.h`, `timers.h`, `FreeRTOSConfig.h`, `FreeRTOSConfig_arch.h`, `idf_additions.h`, `portmacro.h`, `projdefs.h`.
   - `codebase-memory-mcp` (`esp-idf-v61` `get_file_outline`): `atomic.h`, `list.h`, `portable.h`, `xtensa_rtos.h`.
3. **Raw ESP-IDF v6.1 Implementations, Kconfig, `.rst`, and `soc_caps.h`:**
   - `codebase-memory-mcp` (`search_code`) + `read_file` on `components/esp_ringbuf/ringbuf.c` (L320–575, 765–1065, 1250–1290), `components/esp_event/esp_event.c` (L95–210, 280–560, 665–1088), `components/esp_event/private_include/esp_event_internal.h`, `components/esp_timer/src/esp_timer.c` (L290–565), `components/pthread/pthread.c` (L140–225), `components/rt/FreeRTOS_POSIX_mqueue.c` (L403–630, 840–924), `components/freertos/FreeRTOS-Kernel/event_groups.c` (L485–575), `timers.c` (L945–1000), `stream_buffer.c` (L325–492), `idf_additions.c` (L363–403).
   - `read_file` on `components/esp_event/Kconfig`, `components/esp_timer/Kconfig`, `docs/en/api-reference/system/{esp_event,esp_timer,pthread}.rst`, and `search_code` on `components/soc/*/soc_caps.h`.
4. **Core & Tooling Gates:** `read_file` on `components/idf_cpp_core/include/idf_cpp/core/{handle,dma_and_event_concepts,callback_and_isr}.hpp`, `tools/phase1/strip_hpp_bodies.py`, `tools/lint_charter.py`.
5. **Phase 2:** Only after locking Phase 1 baseline notes did I read `C02B_completeness.md` and `C02B_safety_draft.md`.

---

## 2. Accounting Verification

| Scope | Input (`C02B_leg2_surface.json`) | Analyst 1 | Analyst 2 | Locked Spec | Delta |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Active S1 headers | `20` (`8,243` LOC) | `20` | `20` | `20` | `0` |
| Layer C included (`esp_pthread.h`) | `1` (`95` LOC) | `1` | `1` | `1` | `0` |
| **Total C02B Headers** | **`21 / 21`** | **`21 / 21`** | **`21 / 21`** | **`21 / 21`** | **Missing: `0`, Extra: `0`, Orphans: `0`** |

Component breakdown: `idf_cpp_rtos` Part 2 (`16` active + `1` Layer C = `17`), `idf_cpp_event` (`3` active), `idf_cpp_timer` (`1` active). Assigned `ADR-009` polyfills: `0`.

---

## 3. Prioritized Findings Table (Red-Team Audit of Both Blind Drafts)

| Finding ID | Severity | File / Header / Symbol | Independent Evidence (Raw C / Charter) | Draft Gap vs. Required Locked Correction |
| :--- | :--- | :--- | :--- | :--- |
| `AUD-001` | **`BLOCKER`** | `idf_cpp/timer/timer.hpp` (`HighResTimer` ISR destroy & `TimerControlBlock`) | `esp_timer.c:320-342, 377, 529`: `esp_timer_stop_blocking()` returns `ESP_ERR_NOT_FINISHED` if called from ISR or from a foreign `ESP_TIMER_TASK` callback while an `ESP_TIMER_ISR` timer is active. Calling `esp_timer_delete()` while `FL_CALLBACK_IS_RUNNING` races `timer->flags` across `s_timer_lock[TASK]` vs `s_timer_lock[ISR]`; freeing `TimerControlBlock` when ISR trampoline drops `refs -> 0` calls **`heap_caps_free()` inside an ISR (UB / crash with Flash cache disabled)**! | Analyst 2 §4.1 shares one refcount-freeing trampoline across Task & ISR timers and ignores `ESP_ERR_NOT_FINISHED`. **Fix:** Split teardown: `~HighResTimer()` asserts `!xPortInIsrContext()`. For `ESP_TIMER_ISR`, ISR trampoline is pure IRAM (`0` atomics, `0` heap frees); task teardown calls `esp_timer_stop_blocking(h, portMAX_DELAY)` and if `ESP_ERR_NOT_FINISHED` (foreign task callback), polls `while (esp_timer_is_active(h)) {}` before `esp_timer_delete(h)` and freeing `ctrl` in task context. Use refcounted deferred free **strictly** for `ESP_TIMER_TASK` self-destroy (which always frees on the `esp_timer` task). |
| `AUD-002` | **`BLOCKER`** | `idf_cpp/rtos/software_timer.hpp` (`StaticTimerStorage`, `pend_function_call_from_isr`) | `timers.c:962-975`: `xTimerDelete()` only enqueues `tmrCOMMAND_DELETE`; `Tmr Svc` executes it asynchronously. `timers.h:98,1173`: `xTimerPendFunctionCallFromISR` runs `PendedFunction_t` in **`Tmr Svc` task context** (no `IsrContext`!). | Analyst 2 §2.3: (a) `~StaticTimerStorage()` asserting deletion settled breaks immediately if `SoftwareTimer` + `StaticTimerStorage` are destroyed sequentially on stack before `Tmr Svc` runs; (b) `pend_function_call_from_isr` specifies `IsrSafeCallable` (wrong signature/context — pended fn runs in task context!). **Fix:** (a) Add `Status close_blocking(Duration)` / synchronous daemon barrier (pended notification/flag wait when not on `Tmr Svc` & scheduler running) so `StaticTimerStorage` teardown settles safely (still asserting if destroyed from `Tmr Svc` while armed); (b) `pend_function_call[_from_isr]` takes `void (*fn)(void*, uint32_t) noexcept, void*, uint32_t` (not `IsrSafeCallable`); (c) explicitly omit `vTimerSetTimerID` (`pvTimerID` reserved for `TimerCtrl*`). |
| `AUD-003` | **`BLOCKER`** | `idf_cpp/event/event.hpp` (`EventLoopView` null ambiguity, `EventPayload` alignment UB, wildcard `span`) | `esp_event_internal.h:94-101`: `esp_event_post_data_t::val` has 4-byte (`void*`) alignment on Xtensa; `reinterpret_cast<const Payload*>(event_data)` is **misaligned UB** for `alignof(Payload) > 4` when `CONFIG_ESP_EVENT_POST_FROM_ISR_SIZE >= 8`. `esp_event_base.h:22`: C handler receives no payload size (`void* event_data`). | (a) Analyst 1 §6 proposes `std::span<const std::byte>` in wildcard handlers — impossible without size (adopt Analyst 2's `const void*`); (b) Analyst 2 §3.1 encodes default loop as `handle_ == nullptr`, making default-constructed `EventLoopView{}` silently post to `DefaultEventLoop`! **Fix:** `EventLoopView` carries explicit `anchor_` non-null validity (`anchor_ == nullptr` => invalid; `DefaultEventLoop::view()` binds immortal default `ParentAnchor` + `handle_ = nullptr`); (c) Typed trampoline MUST `std::memcpy(&local_payload, event_data, sizeof(Payload))` into aligned stack storage before invoking `TaskCallback<void(const Payload&)>` (null-checked). |
| `AUD-004` | **`MAJOR`** | `idf_cpp/rtos/buffers.hpp` (`RingBuffer<NoSplit>::AcquiredSlot` drop policy) | `ringbuf.c:344, 518, 1262`: `esp_ringbuf` has NO cancel API; uncompleted `SendAcquire` stalls FIFO reads and fails `vRingbufferReset` (`ESP_ERR_INVALID_STATE`). | Analyst 2 §2.2 auto-calls `xRingbufferSendComplete` in `~AcquiredSlot()`, which **silently delivers uninitialized/partial garbage bytes** to consumers on early error return. **Fix (Arbiter Q4 Ruling):** `~AcquiredSlot()` MUST NOT silently commit garbage; assert `assert(ptr_ == nullptr)` on uncommitted drop, mark `AcquiredSlot` and `commit()` `[[nodiscard]]`, and document that fallible producers must use `send()`. |
| `AUD-005` | **`MAJOR`** | `idf_cpp/rtos/buffers.hpp` (`StreamBuffer::create_with_caps` & `MessageBuffer::create*`/`receive`) | `idf_additions.c:363-403` + `stream_buffer.c:346, 449`: `xStreamBufferGenericCreateWithCaps` calls `CreateStatic` directly **without `+1`**, hitting `configASSERT(xBufferSizeBytes > sizeof(size_t))`; `xMessageBufferCreate` also asserts `> sizeof(size_t)`. | Analyst 2 §2.2 only validated `> sizeof(size_t)` on `create_static`, missing `StreamBuffer::create_with_caps` and `MessageBuffer::create`/`create_with_caps`. Also `MessageBuffer::receive` must check `next_message_length() > out.size()` **after** `xMessageBufferReceive` returns `0` (not before, avoiding race when message arrives during wait), and reject `msg.empty()` in `send` with `Error::invalid_arg()`. |
| `AUD-006` | **`MAJOR`** | `idf_cpp/rtos/mqueue.hpp` vs `buffers.hpp`, class name, and `CLOCK_REALTIME` | `components/rt/include/mqueue.h` + `FreeRTOS_POSIX_mqueue.c:441,539`: separate `rt` component, `(mqd_t)-1` sentinel, `mq_timed*` uses absolute `CLOCK_REALTIME` `timespec`, closing last fd sets `xPendingUnlink = pdTRUE`. | Analyst 1 uses `PosixMessageQueue`; Analyst 2 uses `MessageQueue` (collides cognitively with `MessageBuffer`/`Queue<T>`). **Fix (Arbiter Q1 Ruling):** Dedicated `idf_cpp/rtos/mqueue.hpp` (re-exported by `rtos.hpp`), locked name **`idf_cpp::rtos::PosixMessageQueue`**, `send_for`/`receive_for` compute `clock_gettime(CLOCK_REALTIME)` + normalized duration, document `xPendingUnlink` quirk. |
| `AUD-007` | **`MAJOR`** | `idf_cpp/rtos/{time,config}.hpp` shared with C02A + finite timeout overflow clamp | `projdefs.h:46`: `pdMS_TO_TICKS` overflows 32-bit `TickType_t` at ~4.29M ms (1000 Hz); clamping large finite duration to `portMAX_DELAY` silently turns finite wait into infinite wait! | Analyst 2 §1.7 duplicates `detail` tick helpers per header and clamps to `portMAX_DELAY`. **Fix (Arbiter Q2 Ruling):** Single shared `idf_cpp/rtos/time.hpp` + `idf_cpp/rtos/config.hpp` for C02A & C02B; `to_ticks(d)` maps `<=0 -> 0`, `kWaitForever / Duration::max() -> portMAX_DELAY`, positive finite durations -> `uint64_t` ceiling ticks clamped to **`portMAX_DELAY - 1`**. Keep `idf_cpp_event` & `idf_cpp_timer` independent of `idf_cpp_rtos` (acyclic DAG) via out-of-line tick conversion in `src/{event,timer}.cpp`. |
| `AUD-008` | **`MAJOR`** | `idf_cpp/event/event.hpp` (`EventLoop` `ParentAnchor` ownership & `strip_hpp_bodies.py` hygiene) | `idf_cpp/core/handle.hpp:302`: `ParentAnchor` is non-movable; `Result<EventLoop>` (`std::expected`) requires movable `EventLoop`. `strip_hpp_bodies.py` strips `private:` and `namespace detail`. | Analyst 2 §3.1 exposes `NothrowDeleter` in `EventLoop`. **Fix (Arbiter Q3 Ruling):** Keep `EventLoop` move-only with `private: std::unique_ptr<core::ParentAnchor<EventLoopTag>> anchor_;` allocated via `new (std::nothrow)` strictly in `src/event.cpp` (default `noexcept` `std::default_delete`, zero public `detail::` leakage, `~EventLoop()` declared out-of-line checking `if (anchor_) assert(!anchor_->has_active_children())` before `handle_.reset()`). |
| `AUD-009` | **`MINOR`** | `idf_cpp/rtos/{pthread_config,event_group}.hpp` & `idf_cpp/event/event.hpp` (`core_id`, `EventWaitResult`, `thread_name`) | `pthread.c:204` maps `-1 -> tskNO_AFFINITY` (raw `-1` invalid in `esp_pthread_cfg_t::pin_to_core`!); `pthread.c:177` copies `thread_name` pointer verbatim (dangles if `inherit_cfg=true` + stack string); `xEventGroupWaitBits` returns pre-clear bits even on timeout. | Use `std::optional<uint8_t> core_id = std::nullopt` (`std::nullopt -> tskNO_AFFINITY`, bounds-checked `< idf_cpp::soc::caps::kCpuCores`) in both `PthreadConfig` and `EventLoopConfig`. Return `Result<EventWaitResult>` (`{EventMask bits; bool satisfied;}`) from `EventGroup::wait_bits`/`sync`. Document `ScopedPthreadConfig` restore-to-default asymmetry (`ESP_ERR_NOT_FOUND` -> `ESP_OK` with defaults) and `inherit_cfg` `thread_name` lifetime. |
| `AUD-010` | **`MINOR`** | `CHARTER-002` / `CHARTER-006` / `esp_timer` system init & `EventGroup` ISR timer gate | `lint_charter.py:272` flags any `.value()`/`->value()`; `lint_charter.py:366` enforces `"freertos/FreeRTOS.h" // IWYU pragma: keep` before any `"freertos/*"`; `FreeRTOSConfig.h:220` disables `INCLUDE_xTimerPendFunctionCall` if `CONFIG_FREERTOS_USE_TIMERS=n`. | Ban `.value()` member names on all C02B types (use `.bits()`, `.raw()`, `.get()`). Gate `EventGroup::set_bits_from_isr` / `clear_bits_from_isr` with `#if (configUSE_TIMERS == 1) && (INCLUDE_xTimerPendFunctionCall == 1)`. Explicitly omit `esp_timer_{early_init,init,deinit}` (system-owned) and `esp_timer_new_etm_alarm_event` (`Deferred-S2-S4`, zero `#include "esp_etm.h"`). |

---

## 4. Definitive Rulings on the 4 Architect Checkpoints

1. **Q1 (`mqueue.hpp` vs `buffers.hpp`):** **Dedicated `include/idf_cpp/rtos/mqueue.hpp`** (re-exported by `idf_cpp/rtos/rtos.hpp` with `// IWYU pragma: export`), naming the class **`idf_cpp::rtos::PosixMessageQueue`** (eliminating confusion with FreeRTOS `MessageBuffer` and `Queue<T>` and isolating POSIX `<mqueue.h>`/`<time.h>`/`<errno.h>` headers from `buffers.hpp`).
2. **Q2 (Shared `<chrono> -> TickType_t` between C02A & C02B):** **Single canonical `include/idf_cpp/rtos/time.hpp`** (+ `include/idf_cpp/rtos/config.hpp`) shared across C02A and C02B. `to_ticks(duration)` uses `uint64_t` ceiling math, maps `<= 0 -> 0`, `kWaitForever`/`Duration::max() -> portMAX_DELAY`, and clamps large finite durations to **`portMAX_DELAY - 1`**. `RingBuffer::add_to_queue_set` accepts `QueueSetHandle_t` (avoiding cyclic dependency on C02A `queue.hpp`). `idf_cpp_event` and `idf_cpp_timer` do **not** require `idf_cpp_rtos`; they perform tick conversion out-of-line in `src/{event,timer}.cpp`.
3. **Q3 (`EventLoop` `ParentAnchor` ownership):** **Movable `EventLoop`** holding `private: std::unique_ptr<core::ParentAnchor<EventLoopTag>> anchor_;` allocated via `new (std::nothrow)` in `src/event.cpp` (returns `Error::no_mem()` on OOM, uses standard `noexcept` `std::default_delete`). Keeps `Result<EventLoop> EventLoop::create(...)` fully movable, guarantees `ParentAnchor` stays address-pinned across moves, requires zero throwing `new`, and strips cleanly under `strip_hpp_bodies.py` (`private:` stripped; zero leaked `detail::` deleter in public API).
4. **Q4 (`RingBuffer<NoSplit>::AcquiredSlot` drop behavior):** **Strict assert (`assert(ptr_ == nullptr)`) — NEVER auto-commit in `~AcquiredSlot()`.** Auto-calling `xRingbufferSendComplete()` on early error return silently publishes uninitialized/corrupted memory to consumers. Enforce `[[nodiscard]]` on `AcquiredSlot` and `Status commit() noexcept`, assert in `~AcquiredSlot()` if still uncommitted, and document ESP-IDF's no-cancel FIFO deadlock rule so fallible producers use `send()`.

---

## 5. Explicit Locked Contract Spec (Binding for Phase 2 `.hpp`, CMake, & Tier-B Docs)

### Universal Gate & Hygiene Rules (All 3 Components)
- CMake anti-shadowing flags mandatory (`-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`).
- Every header/source including any `"freertos/*.h"` MUST place `#include "freertos/FreeRTOS.h" // IWYU pragma: keep` first.
- NEVER `#include "esp_event_loop.h"`, `"freertos/task_snapshot.h"` (emit `#warning`), or `"esp_etm.h"` (`Deferred-S2-S4`).
- `IDF_CPP_EXPORT` precedes `template <...>`; never `IDF_CPP_EXPORT static`, `IDF_CPP_EXPORT using namespace`, or inside `namespace detail`.
- Zero `.value()`, `throw`/`try`/`catch`/`dynamic_cast`/`typeid`, `<iostream>`/`<format>`, GNU `({...})`, or external-linkage `IRAM_ATTR` templates.
- `strip_hpp_bodies.py` Gate 6: explicit return types, balanced `#if` around complete declarations, private members & helpers in `private:` / `namespace detail`, non-template FFI bodies out-of-line in `src/*.cpp` (Phase 6).

---

### 5.1 `idf_cpp_rtos` Part 2 (`namespace idf_cpp::rtos`)
- **CMake `REQUIRES`:** `idf_cpp_core freertos esp_system pthread esp_ringbuf rt`.
- **Header Layout (acyclic DAG, all re-exported by `idf_cpp/rtos/rtos.hpp` with `// IWYU pragma: export`):**
  1. **`idf_cpp/rtos/config.hpp`** *(covers `FreeRTOSConfig.h`, `FreeRTOSConfig_arch.h`, `portmacro.h`, `projdefs.h`; documents `atomic.h` -> `<atomic>`, `list.h`/`portable.h`/`xtensa_rtos.h` -> Kernel-Internal-Skip)*:
     - `namespace idf_cpp::rtos::config`: `constexpr` traits `kTickRateHz`, `kMaxPriorities`, `kCoreCount`, `kMaxTaskNameLen`, `kMinimalStackSize`, `kIsrStackSize`, `kStackAlignment`, `kHasTimers`, `kHasPendFunctionCall`, `kHasTraceFacility`, `kHasStaticAllocation`, `kHasDynamicAllocation`, `kHasTlspDeletionCallbacks`, `kHasSmpKernel`.
     - Execution-context utilities: `in_isr_context()`, `interrupted_from_isr_context()`, `can_yield()`, `current_core_id()`, `yield_from_isr(core::IsrYieldToken&)`. *(Skip deprecated `xPortGetTickRateHz`, `portNUM_PROCESSORS`.)*
  2. **`idf_cpp/rtos/time.hpp`** *(shared C02A + C02B)*:
     - `using Milliseconds = std::chrono::milliseconds;`, `inline constexpr Milliseconds kNoWait{0};`, `inline constexpr Milliseconds kWaitForever = Milliseconds::max();`.
     - `template <typename Rep, typename Period> [[nodiscard]] constexpr TickType_t to_ticks(std::chrono::duration<Rep, Period> d) noexcept;` (`<=0 -> 0`, `max() -> portMAX_DELAY`, positive -> `uint64_t` ceiling clamped to `portMAX_DELAY - 1`).
     - `[[nodiscard]] constexpr Milliseconds ticks_to_ms(TickType_t ticks) noexcept;`.
  3. **`idf_cpp/rtos/event_group.hpp`** *(covers `freertos/event_groups.h` + `idf_additions.h` `*WithCaps`)*:
     - `inline constexpr EventBits_t kMaxEventBitsMask = (configUSE_16_BIT_TICKS == 1) ? 0x00FFU : 0x00FFFFFFU;`, `inline constexpr uint8_t kUsableEventBitCount = (configUSE_16_BIT_TICKS == 1) ? 8U : 24U;`.
     - `class EventMask`: `literal<Mask>()` (`consteval` static_assert), `from_raw(EventBits_t) -> Result<EventMask>`, `bit(uint8_t) -> Result<EventMask>`, `from_flags(core::Flags<E>) -> Result<EventMask>`, `bits()`, `empty()`, `any()`, bitwise `|`, `&`, `^`, `~` (auto-masked `& kMaxEventBitsMask`).
     - `enum class WaitMode : bool { Any = false, All = true };`, `enum class ClearOnExit : bool { Keep = false, Clear = true };`, `struct EventWaitResult { EventMask bits{}; bool satisfied{false}; };`.
     - `class StaticEventGroupStorage` (non-copyable, non-movable, wraps `StaticEventGroup_t` + atomic `in_use_` debug check).
     - `class [[nodiscard]] EventGroup` (`UniqueHandle<EventGroupTraits>` with `AllocKind { Dynamic, Static, WithCaps }` -> `vEventGroupDelete` vs `vEventGroupDeleteWithCaps`):
       - Factories: `create()`, `create_with_caps(uint32_t caps)`, `create_static(StaticEventGroupStorage&)`.
       - Task ops: `set_bits(EventMask)`, `clear_bits(EventMask)`, `bits()`, `wait_bits(EventMask, WaitMode, ClearOnExit, Milliseconds) -> Result<EventWaitResult>`, `sync(EventMask set, EventMask wait, Milliseconds) -> Result<EventWaitResult>`.
       - ISR ops: `bits_from_isr(core::IsrContext)`; gated `#if (configUSE_TIMERS == 1) && (INCLUDE_xTimerPendFunctionCall == 1)`: `set_bits_from_isr(core::IsrContext, EventMask) -> Status` (`raw_woken_ptr()`), `clear_bits_from_isr(core::IsrContext, EventMask) -> Status` (calls `ctx.request_yield()` on `pdPASS`!).
  4. **`idf_cpp/rtos/buffers.hpp`** *(covers `stream_buffer.h`, `message_buffer.h`, `freertos/ringbuf.h`, `idf_additions.h` `*WithCaps`)*:
     - `class StaticStreamBufferStorage` / `using StaticMessageBufferStorage = StaticStreamBufferStorage;` (non-movable, wraps `StaticStreamBuffer_t`).
     - `class [[nodiscard]] StreamBuffer` (`AllocKind`-aware teardown `vStreamBufferDelete` / `vStreamBufferDeleteWithCaps`):
       - `create(Bytes cap, Bytes trigger = Bytes{1})` (`cap > 0 && trigger <= cap`), `create_with_caps(Bytes cap, Bytes trigger, uint32_t caps)` (`cap > sizeof(size_t) && trigger <= cap`), `create_static(StaticStreamBufferStorage&, std::span<uint8_t> backing, Bytes trigger)` (`backing.size() > sizeof(size_t) && trigger <= backing.size()`). `#if (configUSE_SB_COMPLETED_CALLBACK == 1)` callback overloads.
       - Task: `send(std::span<const std::byte>, Milliseconds) -> std::size_t`, `receive(std::span<std::byte>, Milliseconds) -> std::span<std::byte>`, `reset() -> Status`, `set_trigger_level(Bytes) -> Status`, `spaces_available()`, `bytes_available()`, `is_full()`, `is_empty()`.
       - ISR: `send_from_isr`, `receive_from_isr`, `send_completed_from_isr`, `receive_completed_from_isr`.
     - `class [[nodiscard]] MessageBuffer` (distinct C++ type; `vMessageBufferDelete` / `vMessageBufferDeleteWithCaps`):
       - `create(Bytes cap)`, `create_with_caps(Bytes cap, uint32_t caps)`, `create_static(StaticMessageBufferStorage&, std::span<uint8_t> backing)` — ALL validate `cap > sizeof(std::size_t)`.
       - Task: `send(std::span<const std::byte>, Milliseconds) -> Status` (`Error::invalid_arg()` if empty, `Error::timeout()` if `0`), `receive(std::span<std::byte>, Milliseconds) -> Result<std::span<std::byte>>` (checks `next_message_length() > out.size()` AFTER `0` return -> `Error::invalid_size()` else `Error::timeout()`), `next_message_length()`, `reset() -> Status`, `spaces_available()`, `is_full()`, `is_empty()`.
       - ISR: `send_from_isr`, `receive_from_isr`, `send_completed_from_isr`, `receive_completed_from_isr`.
     - `enum class RingBufferMode : uint8_t { NoSplit = RINGBUF_TYPE_NOSPLIT, AllowSplit = RINGBUF_TYPE_ALLOWSPLIT, ByteBuf = RINGBUF_TYPE_BYTEBUF };`
     - `class StaticRingBufferStorage` (non-movable `StaticRingbuffer_t`), `struct RingBufferInfo { UBaseType_t free_pos, read_pos, write_pos, acquire_pos, items_waiting; };`.
     - Move-only RAII tokens: `ReceivedItem`, `IsrReceivedItem` (holds `IsrYieldToken*`, calls `vRingbufferReturnItemFromISR`), `ReceivedSplitItem`, `IsrReceivedSplitItem` (returns both `head` & non-null `tail`), `AcquiredSlot` (`NoSplit` only: `writable_bytes()`, `[[nodiscard]] Status commit() noexcept`, `~AcquiredSlot()` asserts `ptr_ == nullptr` — zero silent garbage commit!).
     - `template <RingBufferMode Mode> class [[nodiscard]] RingBuffer` (aliases `NoSplitRingBuffer`, `AllowSplitRingBuffer`, `ByteRingBuffer`; `AllocKind` -> `vRingbufferDelete` vs `vRingbufferDeleteWithCaps`):
       - Factories: `create(Bytes)`, `create_with_caps(Bytes, uint32_t)`, `create_static(StaticRingBufferStorage&, std::span<uint8_t>)` (`NoSplit`/`AllowSplit`: `size >= 16`, static requires `size % 4 == 0`); `NoSplit`-only `create_fixed(Bytes item_size, std::size_t item_count)` (`item_count > 0`, overflow-checked).
       - Mode-constrained methods (`requires`): `NoSplit` -> `acquire_slot(Bytes, Milliseconds) -> Result<AcquiredSlot>`, `receive` / `receive_from_isr`; `AllowSplit` -> `receive_split` / `receive_split_from_isr` (single `receive` rejected!); `ByteBuf` -> `receive_up_to` / `receive_up_to_from_isr` + `receive`.
       - Common: `send`, `send_from_isr`, `reset() -> Status`, `max_item_size()`, `cur_free_size()`, `info()`, `print_info()`, `add_to_queue_set(QueueSetHandle_t)`, `remove_from_queue_set(QueueSetHandle_t)`, `can_read(QueueSetMemberHandle_t)`.
  5. **`idf_cpp/rtos/software_timer.hpp`** *(covers `freertos/timers.h`, gated on `configUSE_TIMERS == 1`)*:
     - `enum class ReloadMode : uint8_t { OneShot = 0, AutoReload = 1 };`, `struct SoftwareTimerConfig { core::zstring_view name{"timer"}; Milliseconds period{1}; ReloadMode reload{ReloadMode::OneShot}; };`.
     - `class StaticTimerStorage` (non-movable `StaticTimer_t` + inline `TimerCtrl` + settled flag).
     - `class [[nodiscard]] SoftwareTimer` (`UniqueHandle` + `TimerCtrl` allocated via `new (std::nothrow)` in `create()`, `pvTimerID` reserved internally — `vTimerSetTimerID` intentionally omitted):
       - Factories: `create(const SoftwareTimerConfig&, core::TaskCallback<void(BorrowedSoftwareTimer)>)` (rejects `period <= 0` or empty callback), `create_static(StaticTimerStorage&, const SoftwareTimerConfig&, core::TaskCallback<...>)`.
       - Teardown: sets `cancelled=true`, `xTimerDelete(h, ticks)` (`0` if on `Tmr Svc` or scheduler not started), then FIFO `xTimerPendFunctionCall` to free `TimerCtrl` (or signal `settled` for `StaticTimerStorage`); plus explicit `Status close_blocking(Milliseconds wait = kWaitForever) noexcept;` for deterministic static-storage drain.
       - Task ops: `start`, `stop`, `reset`, `change_period`, `set_reload_mode`, `reload_mode`, `is_active`, `period`, `expiry_time`, `name`.
       - ISR ops (`core::IsrContext`): `start_from_isr`, `stop_from_isr`, `reset_from_isr`, `change_period_from_isr`.
       - Free helpers (`#if INCLUDE_xTimerPendFunctionCall == 1`): `timer_daemon_task()`, `pend_function_call(void(*fn)(void*, uint32_t) noexcept, void*, uint32_t, Milliseconds) -> Status`, `pend_function_call_from_isr(core::IsrContext, void(*fn)(void*, uint32_t) noexcept, void*, uint32_t) -> Status`.
  6. **`idf_cpp/rtos/pthread_config.hpp`** *(covers Layer C `esp_pthread.h`)*:
     - `struct PthreadConfig { std::size_t stack_size; std::size_t priority; bool inherit_cfg; std::optional<core::zstring_view> thread_name; std::optional<uint8_t> pin_to_core; uint32_t stack_alloc_caps; };` (`std::nullopt -> tskNO_AFFINITY`, `pin_to_core >= kCpuCores -> Error::invalid_arg()`).
     - `default_pthread_config()`, `current_pthread_config() -> Result<PthreadConfig>`, `set_pthread_config(const PthreadConfig&) -> Status`, `init_pthread() -> Status`.
     - `class [[nodiscard]] ScopedPthreadConfig` (`create(const PthreadConfig&) -> Result<ScopedPthreadConfig>`, move-only, LIFO same-task restore: restores `prev_` if `get_cfg == ESP_OK`, else `esp_pthread_get_default_config()`; Tier-A/B documents restore-to-default asymmetry and `inherit_cfg` `thread_name` lifetime!).
  7. **`idf_cpp/rtos/mqueue.hpp`** *(covers `rt/include/mqueue.h` — Task-context only)*:
     - `struct PosixMessageQueueAttr { long max_messages{10}; long max_message_size{64}; bool non_blocking{false}; };`, `enum class OpenMode : uint8_t { OpenExisting, CreateOrOpen, CreateExclusive };`.
     - `class [[nodiscard]] PosixMessageQueue` (`UniqueHandle` with `uintptr_t` sentinel `~uintptr_t{0}` matching `(mqd_t)-1` -> `mq_close`):
       - `open(core::zstring_view name, OpenMode, const PosixMessageQueueAttr& = {}) -> Result<PosixMessageQueue>` (validates leading `'/'`, length `<= NAME_MAX + 2`, `max_messages > 0 && max_message_size > 0`), `static Status unlink(core::zstring_view name) noexcept;`.
       - `send`, `try_send`, `send_for(std::span<const std::byte>, std::chrono::milliseconds)`, `receive`, `try_receive`, `receive_for(std::span<std::byte>, std::chrono::milliseconds) -> Result<std::span<std::byte>>`, `attributes() -> Result<PosixMessageQueueAttr>`.
       - Omits `mq_notify`/`mq_setattr` (`ENOSYS`). Maps `errno` to `idf_cpp::Error`.
  8. **`idf_cpp/rtos/debug.hpp`** *(covers `freertos/freertos_debug.h`; `task_snapshot.h` Deprecated-Skip)*:
     - `struct TaskSnapshot`, `class TaskSnapshotIterator` (zero-inits `TaskIterator_t{}`), `get_task_snapshot(TaskHandle_t)`, `get_all_task_snapshots(std::span<TaskSnapshot_t>, std::size_t* tcb_size_out = nullptr)`, `current_tcb_for_core(uint8_t core_id)` (`< kCpuCores`). Tier-A/B warns lock-free / panic-or-suspended-scheduler precondition (`vTaskSuspendAll` suspends current core only in SMP!).

---

### 5.2 `idf_cpp_event` (`namespace idf_cpp::event`) — **SEAM #2**
- **CMake `REQUIRES`:** `idf_cpp_core esp_event` *(no `idf_cpp_rtos` dependency!)*.
- **Header:** `include/idf_cpp/event/event.hpp` *(covers `esp_event.h`, `esp_event_base.h`; `esp_event_loop.h` Deprecated-Skip)*.
- **Key Constants & Concepts:**
  - `inline constexpr bool kSupportsIsrPost =` (`CONFIG_ESP_EVENT_POST_FROM_ISR`), `inline constexpr std::size_t kMaxIsrPayloadSize =` (`CONFIG_ESP_EVENT_POST_FROM_ISR_SIZE`, range `4..256`), `inline constexpr bool kIsrPostInIram =` (`CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR`), `inline constexpr bool kProfilingEnabled =` (`CONFIG_ESP_EVENT_LOOP_PROFILING`).
  - `template <typename B> concept EventBaseDescriptor = requires { { B::base() } noexcept -> std::convertible_to<esp_event_base_t>; };`
  - Uses `idf_cpp::core::EventDescriptor<E>` (both `idf_cpp::EventTag<Base, Id, Payload>` and C-base adapters wrapping `ESP_EVENT_DECLARE_BASE`).
  - `struct EventLoopTag {};`
- **Configuration & Ownership:**
  - `struct EventLoopConfig { int32_t queue_size{32}; std::optional<core::zstring_view> task_name{core::zstring_view{"evt_loop"}}; UBaseType_t task_priority{5}; uint32_t task_stack_size{3072}; std::optional<uint8_t> task_core_id{std::nullopt}; };` (`task_name == std::nullopt` => taskless loop; `task_core_id >= kCpuCores` => `Error::invalid_arg()`).
  - `class [[nodiscard]] EventSubscription`: move-only `core::ChildHandle<EventSubscriptionTraits, EventLoopTag>` owning `esp_event_handler_instance_t` + refcounted `CallbackBox` (`new (std::nothrow)` -> `Error::no_mem()`). Trampoline does `refs.fetch_add(1)` before invoking `TaskCallback` and `fetch_sub(1)` after (deleting at `0`); `reset()` unregisters FIRST then drops `refs` then decrements `ParentAnchor` -> **100% self-unregister UAF-safe**.
  - `class EventLoopView` (**Seam #2 non-owning handle**): copyable, default-constructed is **invalid** (`is_valid() == (anchor_ != nullptr)`). Carries `esp_event_loop_handle_t handle_` (`nullptr` only when `is_default()`) + `const core::ParentAnchor<EventLoopTag>* anchor_`.
    - `template <core::EventDescriptor E> requires (E::kId != ESP_EVENT_ANY_ID)` -> `subscribe<E>(TaskCallback<void()>)` (when `Payload` is `void`) / `subscribe<E>(TaskCallback<void(const Payload&)>)` (trampoline checks `event_data != nullptr` and `std::memcpy`s into aligned stack `Payload`!).
    - `template <EventBaseDescriptor B> subscribe_base<B>(TaskCallback<void(int32_t, const void*)>) -> Result<EventSubscription>` (hardcodes `ESP_EVENT_ANY_ID`).
    - `subscribe_any(TaskCallback<void(esp_event_base_t, int32_t, const void*)>) -> Result<EventSubscription>` (hardcodes `ESP_EVENT_ANY_BASE, ESP_EVENT_ANY_ID`). *(No `(ANY_BASE, specific_id)` overload exists — compile-time unrepresentable!)*
    - `template <core::EventDescriptor E> requires (E::kId != ESP_EVENT_ANY_ID)` -> `post<E>([const Payload&], std::chrono::milliseconds timeout = kWaitForever) -> Status` (`Error::timeout()` on full queue).
    - `#if CONFIG_ESP_EVENT_POST_FROM_ISR`: `template <core::EventDescriptor E> requires (E::kId != ESP_EVENT_ANY_ID && (std::is_void_v<typename E::Payload> || sizeof(typename E::Payload) <= kMaxIsrPayloadSize))` -> `post_from_isr<E>(core::IsrContext, [const Payload&]) -> Status` (`Error::fail()` on full queue!).
  - `class [[nodiscard]] EventLoop`: move-only; `create(const EventLoopConfig&) -> Result<EventLoop>`; private `std::unique_ptr<core::ParentAnchor<EventLoopTag>> anchor_` (`new (std::nothrow)` in `src/event.cpp`) + `UniqueHandle<EventLoopTraits>`; `view() const`, `has_active_subscriptions() const`, `active_subscriptions() const`, `run(std::chrono::milliseconds) -> Status` (`ESP_OK` on normal timeout), `close() -> Status` (`Error::invalid_state()` if active subscriptions), `~EventLoop()` asserts `!has_active_subscriptions()` before delete. Forwards `subscribe*`/`post*` to `view()`.
  - `class DefaultEventLoop`: static `create()`, `ensure_created()`, `destroy()` (`Error::invalid_state()` if active subscriptions), `view()`, `has_active_subscriptions()`, plus `ScopedDefaultEventLoop` RAII guard.
  - Free function: `Status dump(FILE* stream = stdout) noexcept;` (`esp_event_dump`).

---

### 5.3 `idf_cpp_timer` (`namespace idf_cpp::timer`)
- **CMake `REQUIRES`:** `idf_cpp_core esp_timer` *(no `idf_cpp_rtos` dependency!)*.
- **Header:** `include/idf_cpp/timer/timer.hpp` *(covers `esp_timer.h`; NO `#include "esp_etm.h"`; omits `esp_timer_new_etm_alarm_event` [S2-S4] and `esp_timer_{early_init,init,deinit}` [system-owned])*.
- **Key Constants & Clock:**
  - `inline constexpr bool kSupportsIsrDispatch =` (`CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD`), `inline constexpr bool kProfilingEnabled =` (`CONFIG_ESP_TIMER_PROFILING`), `inline constexpr bool kInIram =` (`CONFIG_ESP_TIMER_IN_IRAM`).
  - `struct SteadyClock`: `rep = int64_t`, `period = std::micro`, `duration = std::chrono::microseconds`, `time_point = std::chrono::time_point<SteadyClock>`, `is_steady = true`, `static time_point now() noexcept;` (`esp_timer_get_time()`, ISR-safe).
  - Global queries: `now()`, `next_alarm() -> std::optional<TimePoint>`, `next_alarm_for_wake_up() -> std::optional<TimePoint>` (`INT64_MAX -> std::nullopt`), `dump(FILE* stream = stdout) -> Status`.
- **`HighResTimer` (`UniqueHandle<TimerTraits>`, non-typestate due to async one-shot expiry):**
  - `struct TimerConfig { core::zstring_view name{"timer"}; bool skip_unhandled_events{false}; };` (`name` must outlive timer when profiling enabled).
  - **Compile-time Task vs ISR split:**
    - `static Result<HighResTimer> create(const TimerConfig&, core::TaskCallback<void()>) noexcept;` (always `ESP_TIMER_TASK`; rejects empty callback; `TaskTimerCtrl` refcounted `new (std::nothrow)` -> safe self-destroy on `esp_timer` task).
    - `static Result<HighResTimer> create_isr(const TimerConfig&, core::IsrCallback<void(core::IsrContext)>) noexcept requires (kSupportsIsrDispatch);` (rejects unbound callback; `IsrTimerCtrl` allocated in `MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT`; non-template `IDF_CPP_IRAM_ATTR` C trampoline invokes `cb.invoke(IsrContext{tok})` and calls `esp_timer_isr_dispatch_need_yield()` if `tok.yield_requested()` — **ZERO `portYIELD_FROM_ISR()`, ZERO heap free in ISR, ZERO COMDAT template hazard!**).
  - **Teardown Safety (`TimerTraits::destroy`):** Asserts `!xPortInIsrContext()`. Calls `esp_timer_stop_blocking(h, portMAX_DELAY)`; for `ESP_TIMER_ISR` if `ESP_ERR_NOT_FINISHED` (destroying active ISR timer from foreign `ESP_TIMER_TASK` callback), spins `while (esp_timer_is_active(h)) {}` before `esp_timer_delete(h)` and task-context free. For `ESP_TIMER_TASK`, `esp_timer_delete(h)` then atomic `refs.fetch_sub(1)` (self-callback defers free to `esp_timer` task trampoline exit).
  - **Operations:** `start_once(Microseconds)`, `start_once_at(TimePoint)`, `start_periodic(Microseconds)`, `start_periodic_at(Microseconds, TimePoint)`, `restart(Microseconds)`, `restart_at(Microseconds, TimePoint)` (reject negative durations/timepoints and `period <= 0` for periodic), `stop() -> Status`, `stop_blocking(std::chrono::milliseconds timeout = ...) -> Status`, `is_active() const`, `period() const -> Result<Microseconds>`, `expiry_time() const -> Result<TimePoint>` (`Error::not_supported()` on periodic), `dispatch_method() const`.

---

## 6. Spot-Check Confirmation Sample

1. **`esp_event_loop.h` & `freertos/task_snapshot.h` (`Deprecated-Skip`):** Independently verified both emit `#warning` directives (`L9` & `L8`) that break `-Werror` builds; both are 100% subsumed by `esp_event.h` and `freertos_debug.h`. Sound.
2. **`freertos/atomic.h` (`Defer-to-STD`):** Verified `Atomic_*_u32` uses critical sections (`ATOMIC_ENTER_CRITICAL`); superseded by ISO C++26 `<atomic>` (Xtensa `S32C1I`). Sound.
3. **`esp_event.h` / `esp_event.c` ISR Post Limit & Error Code:** Verified `CONFIG_ESP_EVENT_POST_FROM_ISR_SIZE` (`4..256`, `esp_event_internal.h:96`) overrides stale header doc (`4 B`) and `esp_event_isr_post_to` returns `ESP_FAIL` on full queue (`esp_event.c:1079`). Sound.
4. **`freertos/event_groups.h` `xEventGroupClearBitsFromISR`:** Verified `L353, 399` passes `NULL` for `pxHigherPriorityTaskWoken` and mandates yield on `pdPASS`. Sound.
5. **`esp_timer.h` / `Kconfig` / `esp_timer.rst` S0 vs S1 Deltas:** Verified `esp32` = `TG0_LAC` 64-bit IRQ `1..3` (no auto-suspend), `esp32s2` = `SYSTIMER` 64-bit 1-core (no auto-suspend), `esp32s3` = `SYSTIMER` 52-bit 2-core (auto-suspend supported); `SOC_ETM_SUPPORTED` absent on all three. Sound.
6. **`pthread/pthread.c` Restore Asymmetry:** Verified `esp_pthread_get_cfg` returns `ESP_ERR_NOT_FOUND` when unset (`L199`) and no clear/unset API exists. Sound.
7. **`esp_ringbuf/ringbuf.c` `SendAcquire` FIFO Lock:** Verified `prvCheckItemAvail` (`L518`) blocks reads until `rbITEM_WRITTEN_FLAG` is set and `vRingbufferReset` (`L1262`) fails with `ESP_ERR_INVALID_STATE`. Sound.
8. **`freertos/idf_additions.h` Paired `*WithCaps`:** Verified `EventGroup`, `StreamBuffer`, `MessageBuffer`, and `RingBuffer` all require matching `v*DeleteWithCaps` teardown. Sound.

---

## 7. Final Verdict

**`PASS_WITH_CHANGES`**

Both blind analyst drafts achieve `21 / 21` zero-gap accounting and strong architectural grounding, but require the `3 BLOCKER` (`AUD-001`–`AUD-003`) and `5 MAJOR` (`AUD-004`–`AUD-008`) fixes locked in **§4** and **§5** above before generating Phase 2 `.hpp` contracts, CMakeLists, and Tier-B guides.
