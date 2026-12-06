# `idf_cpp::timer` (`idf_cpp_timer`) — Self-Contained Developer Reference

> **Status & Verification Tiers (`ADR-008`):**
> - **Classic `esp32` (`S0`):** `Compile-verified [S1]` (`xtensa-esp32-elf-g++ -std=gnu++26`, `esp-clangd 21.1.3`, Charter lint gate). *(Pending Leg-4 Unity HIL/QEMU execution on S0.)*
> - **`esp32s2` / `esp32s3` (`S1`):** `Compile-verified [S1]` (`xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` + `esp-clangd 21.1.3`).

This guide is **self-contained**: it covers all ESP-IDF High-Resolution Timer (`esp_timer`) hardware/RTOS concepts, Task vs. ISR dispatch semantics, sleep-mode behavior, teardown safety, `S0`/`S1` silicon differences, and `CONFIG_ESP_TIMER_*` tuning alongside `idf_cpp::timer` C++26 primitives so application projects never need to consult Espressif's C documentation. Per-symbol deltas and exact error contracts live in [`include/idf_cpp/timer/timer.hpp`](../../components/idf_cpp_timer/include/idf_cpp/timer/timer.hpp) and are linked rather than duplicated here.

---

## 1. Component Integration & Scope

Add `idf_cpp_timer` to `REQUIRES` in your component or application `CMakeLists.txt`:

```cmake
idf_component_register(
    SRCS "app_main.cpp"
    REQUIRES idf_cpp_timer
)
```

Include [`idf_cpp/timer/timer.hpp`](../../components/idf_cpp_timer/include/idf_cpp/timer/timer.hpp). `idf_cpp_timer` depends **only** on `idf_cpp_core` and `esp_timer` — it has **zero dependency on `idf_cpp_rtos`**, preserving an acyclic component DAG.

### Intentionally Omitted C APIs
- **System-owned lifecycle (`esp_timer_early_init`, `esp_timer_init`, `esp_timer_deinit`):** Invoked automatically by ESP-IDF startup (`ESP_SYSTEM_INIT_FN`) before `app_main`; applications must not initialize or deinitialize the `esp_timer` subsystem manually.
- **ETM alarm events (`esp_timer_new_etm_alarm_event`):** Requires `SOC_ETM_SUPPORTED` + `SOC_SYSTIMER_SUPPORT_ETM` (absent on `esp32`, `esp32s2`, and `esp32s3`, deferred to `S2–S4`). `idf_cpp/timer/timer.hpp` never includes `esp_etm.h`.

---

## 2. Mental Model: `esp_timer` vs. FreeRTOS Timers vs. Hardware Peripherals

| Criterion | `idf_cpp::timer::HighResTimer` (`esp_timer`) | FreeRTOS Software Timer (`timers.h`) | Hardware Peripherals (`GPTimer` / `RMT`) |
| :--- | :--- | :--- | :--- |
| **Resolution** | **1 us** (64-bit / 52-bit counter) | 1 FreeRTOS tick (typically 1–10 ms) | Sub-microsecond (APB/XTAL clock) |
| **Callback Context** | High-priority `esp_timer` task **or** hardware ISR (`create_isr`) | Low-priority `Tmr Svc` daemon task only | Hardware ISR / DMA / peripheral |
| **DFS & Light Sleep** | Compensates clock scaling and advances across light sleep | Tickless idle compensated; tick granularity | Peripheral-dependent |
| **Best Use Cases** | Timeouts, periodic sensor polling, deferred wakeups, low-latency ISR ticks | Coarse portable RTOS timeouts | Waveform generation, bit-banging, input capture |

### Practical Minimum Timeouts
Because interrupt entry, list insertion, and task notification take finite CPU time (reference measurements on ESP32 at `240 MHz` with `Task` dispatch):
- **One-shot timers:** `~20 us` minimum practical timeout.
- **Periodic timers:** `~50 us` minimum practical period (shorter periods saturate the CPU; ESP-IDF clamps `period` upward to `esp_timer_impl_get_min_period_us()`).
- Lower CPU frequencies increase minimum achievable timeouts. Use `create_isr()` when lower dispatch jitter is required, or `GPTimer`/`RMT` for sub-`20 us` hardware timing.

---

## 3. Multi-SoC Hardware Matrix (`S0` / `S1`)

| Property | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) |
| :--- | :---: | :---: | :---: |
| **Verification Status** | `Compile-verified [S1]` | `Compile-verified [S1]` | `Compile-verified [S1]` |
| **Hardware Backing Timer** | `TG0_LAC` (`CONFIG_ESP_TIMER_IMPL_TG0_LAC`) | `SYSTIMER` (`CONFIG_ESP_TIMER_IMPL_SYSTIMER`) | `SYSTIMER` (`CONFIG_ESP_TIMER_IMPL_SYSTIMER`) |
| **Counter Bit Width** | **64-bit** | **64-bit** | **52-bit** |
| **Interrupt Priority Range** | Level `1..3` | Level `1` | Level `1` |
| **CPU Cores / Task Affinity** | 2 cores (`CPU0` default) | 1 core (`CPU0`) | 2 cores (`CPU0` default) |
| **SPI Flash Auto-Suspend** | No (`kInIram` mandatory) | No (`kInIram` mandatory) | Supported (`kInIram` required if `CONFIG_SPI_FLASH_AUTO_SUSPEND=n`) |
| **ETM Alarm Support** | No | No | No |

---

## 4. `SteadyClock` & Global Time Queries

`SteadyClock` wraps `esp_timer_get_time()` as a standard `std::chrono::Clock` (`rep = int64_t`, `period = std::micro`, `is_steady = true`), with convenience aliases `Microseconds`, `TimePoint`, and free function `idf_cpp::timer::now()`:

- **Monotonic & Lock-Free:** `now()` requires no locks and is safe from both tasks and ISRs (IRAM-resident when `kInIram == true`).
- **Timebase:** Counts microseconds since `esp_timer` startup (shortly before `app_main`). Unaffected by `gettimeofday()`, SNTP, or timezone changes.
- **Deep Sleep:** Counter restarts from `0` upon wakeup from deep sleep.
- **Global Queries:**
  - `next_alarm()` returns the earliest armed alarm across both `Task` and `Isr` timer lists (`std::nullopt` when no timers are armed).
  - `next_alarm_for_wake_up()` returns the earliest armed alarm excluding timers configured with `skip_unhandled_events = true`, used to determine light-sleep wakeup deadlines (`std::nullopt` when none).
  - `dump(FILE* stream = stdout)` prints active timers (or all created timers with execution counters when `kProfilingEnabled == true`). Allocates a temporary buffer (`Error::no_mem()` on OOM) so the internal spinlock is not held during UART output.

---

## 5. Compile-Time Task vs. ISR Dispatch Split

`HighResTimer` enforces dispatch-context safety at compile time via distinct factories:

### A. Task Dispatch (`HighResTimer::create`)
- Uses `ESP_TIMER_TASK` and stores a refcounted `TaskTimerCtrl` (`new (std::nothrow)`) holding `idf_cpp::TaskCallback<void()>`.
- **Serialized Execution:** All `Task` timer callbacks run sequentially on the single `esp_timer` FreeRTOS task. A slow callback delays all subsequent `Task` timers.
- **No Blocking / Yielding:** Callbacks should execute quickly and defer heavy work via queues, notifications, or event loops; never block or yield inside the `esp_timer` task.

### B. ISR Dispatch (`HighResTimer::create_isr`)
- Enabled via `requires (kSupportsIsrDispatch)` (`CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD=y`).
- Accepts `idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>` (rejecting capturing/polymorphic/heap callables at compile time) and allocates its control block in `MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT`.
- **Strict IRAM / ISR Rules:**
  1. Callback functions (`IsrCallback::from_function<fn>()`) and bound state (`IsrCallback::bind(dram_obj)`) **must** reside in IRAM / internal DRAM so SPI Flash operations (NVS, OTA) cannot trigger cache-disabled faults.
  2. **NEVER** call `portYIELD_FROM_ISR()`, `printf()`, blocking FreeRTOS calls, or heap allocation inside an ISR timer callback.
  3. To request a context switch, call **`ctx.request_yield()`**. The internal `IDF_CPP_IRAM_ATTR` trampoline invokes `esp_timer_isr_dispatch_need_yield()`, deferring `portYIELD_FROM_ISR()` until all due ISR timers have been serviced.
  4. For diagnostics inside ISR callbacks, use `idf_cpp::log::constrained_log(...)` with `IDF_CPP_DRAM_STR_LITERAL(...)`.

---

## 6. Lifecycle, Operations & Teardown Safety

`HighResTimer` is a move-only RAII handle (`UniqueHandle<TimerTraits>`) rather than a typestate handle because one-shot timers transition asynchronously from *armed* to *disarmed* upon expiration.

### Operations & Validation
- **One-shot:** `start_once(Microseconds)` / `start_once_at(TimePoint)` — requires disarmed timer (`Error::invalid_state()` if armed); rejects negative durations/timepoints (`Error::invalid_arg()`). `*_at` also rejects `alarm_time` in the past (`Error::invalid_arg()`).
- **Periodic:** `start_periodic(Microseconds)` / `start_periodic_at(Microseconds, TimePoint)` — requires disarmed timer; rejects `period <= 0` or negative `first_alarm` (`Error::invalid_arg()`).
- **Restart (Armed Timers Only):** `restart(Microseconds)` / `restart_at(Microseconds, TimePoint)` — requires an already-armed timer (`Error::invalid_state()` if stopped/expired); preserves one-shot vs. periodic mode (`period` argument in `restart_at` is ignored for one-shot timers).
- **Stopping:**
  - `stop()` disarms immediately without waiting for an already-dispatched callback (`Error::invalid_state()` if disarmed). Poll `is_active()` if synchronization is required.
  - `stop_blocking(timeout)` disarms and waits (with ceiling `uint64_t` tick conversion clamped at `portMAX_DELAY - 1` for finite timeouts, or `portMAX_DELAY` for `milliseconds::max()`) for any in-flight callback to finish. Returns `Error::timeout()` on finite expiration, or `Error::not_finished()` if called from an ISR or from a foreign `ESP_TIMER_TASK` callback while stopping an active `ESP_TIMER_ISR` timer.
- **Queries:** `is_active()` (armed **or** callback currently running), `period()` (`0us` for one-shot), `expiry_time()` (`Error::not_supported()` for periodic timers), `dispatch_method()`.

### Split Teardown Guarantees (`~HighResTimer()` / `reset()`)
1. **Task-Context Requirement:** Destroying an active `HighResTimer` from an ISR is forbidden (`assert(!xPortInIsrContext())`).
2. **Task Timer Self-Destruction:** If a `Task` timer destroys its own `HighResTimer` from inside its own callback, `TaskTimerCtrl`'s atomic reference count defers `delete` until the trampoline finishes on the `esp_timer` task — zero use-after-free.
3. **ISR Timer Cross-Context Teardown:** `TimerTraits::destroy()` calls `esp_timer_stop_blocking(h, portMAX_DELAY)`. If destroyed from a foreign `ESP_TIMER_TASK` callback while the `ESP_TIMER_ISR` callback is still running on the other core (`ESP_ERR_NOT_FINISHED`), it spins `while (esp_timer_is_active(h)) {}` until the short IRAM ISR completes before calling `esp_timer_delete(h)` and freeing `IsrTimerCtrl` in task context — zero `heap_caps_free()` in ISR and zero `timer->flags` spinlock race.

---

## 7. Light Sleep & Deep Sleep Behavior

- **Light Sleep:** `esp_timer` suspends hardware counting during light sleep and advances the counter by RTC elapsed sleep time upon wakeup. If a periodic timer expires multiple times during sleep, ESP-IDF dispatches all missed expirations on wakeup unless `TimerConfig::skip_unhandled_events = true`, which collapses all overdue expirations into a single callback on wakeup and excludes the timer from `next_alarm_for_wake_up()`.
- **Deep Sleep:** `esp_timer` is deactivated across deep sleep and restarts from `0` after reboot wakeup.

---

## 8. Complete `sdkconfig` (`CONFIG_ESP_TIMER_*`) Reference

| Option | Default | Effect on `idf_cpp::timer` & Hardware |
| :--- | :---: | :--- |
| `CONFIG_ESP_TIMER_IN_IRAM` | `y` (Mandatory if no auto-suspend) | Places `esp_timer` APIs and `now()` backing in IRAM (`kInIram`) |
| `CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD` | `n` | Enables `ESP_TIMER_ISR` dispatch & `HighResTimer::create_isr()` (`kSupportsIsrDispatch`) |
| `CONFIG_ESP_TIMER_PROFILING` | `n` | Tracks `Times_armed`, `Times_trigg`, `Times_skip`, `Cb_exec_time` for `dump()` (`kProfilingEnabled`); requires `TimerConfig::name` to outlive timer |
| `CONFIG_ESP_TIMER_TASK_STACK_SIZE` | `3584` (`2048..65536`) | Stack size of the `esp_timer` dispatch task (independent of FreeRTOS `Tmr Svc` stack) |
| `CONFIG_ESP_TIMER_INTERRUPT_LEVEL` | `1` (`1..3` on `esp32`, `1` on `S1`) | Hardware interrupt priority for `esp_timer` ISR |
| `CONFIG_ESP_TIMER_TASK_AFFINITY` | `CPU0` (`0x0`) | Core affinity of `esp_timer` task (`CPU1` / `NO_AFFINITY` require `ESP_TIMER_SHOW_EXPERIMENTAL` & `!UNICORE`) |
| `CONFIG_ESP_TIMER_ISR_AFFINITY` | `CPU0` | Core affinity of `esp_timer` interrupt (`NO_AFFINITY` installs ISR on all cores, N× overhead) |
| `CONFIG_ESP_TIMER_IMPL_TG0_LAC` / `SYSTIMER` | Target-selected | Auto-selects `TG0_LAC` on `esp32` and `SYSTIMER` on `esp32s2`/`esp32s3` |

---

## 9. Idiomatic C++26 Recipes

### Periodic & One-Shot Task Timers
```cpp
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/timer/timer.hpp"
#include <chrono>

using namespace std::chrono_literals;

idf_cpp::Status run_timers() noexcept {
    auto t_start = idf_cpp::timer::now();

    auto periodic = idf_cpp::timer::HighResTimer::create(
        {.name = "sensor_poll", .skip_unhandled_events = true},
        []() noexcept { /* signal worker task via notification or queue */ });
    if (!periodic) {
        return std::unexpected(periodic.error());
    }
    IDF_CPP_RETURN_IF_ERROR(periodic->start_periodic(100ms));

    auto oneshot = idf_cpp::timer::HighResTimer::create(
        {.name = "oneshot_delay"},
        []() noexcept { /* single delayed action */ });
    if (!oneshot) {
        return std::unexpected(oneshot.error());
    }
    IDF_CPP_RETURN_IF_ERROR(oneshot->start_once_at(t_start + 500ms));

    return {};
}
```

### Low-Latency ISR Timer (When `CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD=y`)
```cpp
#include "idf_cpp/timer/timer.hpp"
#include <atomic>
#include <chrono>

using namespace std::chrono_literals;

struct IsrPulseCounter {
    std::atomic<uint32_t> ticks{0};

    void IDF_CPP_IRAM_ATTR operator()(idf_cpp::IsrContext ctx) noexcept {
        const uint32_t n = ticks.fetch_add(1U, std::memory_order_relaxed) + 1U;
        if ((n % 100U) == 0U) {
            ctx.request_yield(); // routes to esp_timer_isr_dispatch_need_yield()
        }
    }
};

inline IDF_CPP_DRAM_ATTR IsrPulseCounter g_counter{};

idf_cpp::Result<idf_cpp::timer::HighResTimer> start_fast_isr_timer() noexcept {
    if constexpr (idf_cpp::timer::kSupportsIsrDispatch) {
        auto cb = idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(g_counter);
        auto timer = idf_cpp::timer::HighResTimer::create_isr({.name = "fast_isr"}, cb);
        if (!timer) {
            return std::unexpected(timer.error());
        }
        IDF_CPP_RETURN_IF_ERROR(timer->start_periodic(200us));
        return timer;
    } else {
        return std::unexpected(idf_cpp::Error::not_supported());
    }
}
```
