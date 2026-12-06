#pragma once

/**
 * @file timer.hpp
 * @brief High-resolution 64-bit microsecond timer (`esp_timer` C++26 wrapper).
 *
 * Enforces compile-time separation between serialized Task-dispatch timers
 * (`TaskCallback`) and IRAM-resident ISR-dispatch timers (`IsrCallback`),
 * guarantees UAF-free task-context teardown (including self-destruction from a
 * Task timer's own callback), and eliminates `idf_cpp_rtos` coupling.
 * System-owned init/deinit and S2-S4 ETM alarm events are intentionally omitted.
 */

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <ratio>
#include <utility>

#include "esp_timer.h"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::timer {

// ---------------------------------------------------------------------------
// Build-Time Capability Constants
// ---------------------------------------------------------------------------

#if defined(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD) && \
    (CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD)
IDF_CPP_EXPORT inline constexpr bool kSupportsIsrDispatch = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSupportsIsrDispatch = false;
#endif

#if defined(CONFIG_ESP_TIMER_PROFILING) && (CONFIG_ESP_TIMER_PROFILING)
IDF_CPP_EXPORT inline constexpr bool kProfilingEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kProfilingEnabled = false;
#endif

#if defined(CONFIG_ESP_TIMER_IN_IRAM) && (CONFIG_ESP_TIMER_IN_IRAM)
IDF_CPP_EXPORT inline constexpr bool kInIram = true;
#else
IDF_CPP_EXPORT inline constexpr bool kInIram = false;
#endif

// ---------------------------------------------------------------------------
// SteadyClock & Global Queries
// ---------------------------------------------------------------------------

/**
 * @brief Monotonic 1-us clock backed by esp_timer_get_time().
 *
 * Lock-free and ISR-safe (IRAM-resident when `kInIram` is true). Resets to 0 on
 * deep-sleep wakeup and is unaffected by system time-of-day or timezone changes.
 */
IDF_CPP_EXPORT struct SteadyClock {
    using rep = int64_t;                                       // NOLINT(readability-identifier-naming)
    using period = std::micro;                                 // NOLINT(readability-identifier-naming)
    using duration = std::chrono::microseconds;                // NOLINT(readability-identifier-naming)
    using time_point = std::chrono::time_point<SteadyClock>;   // NOLINT(readability-identifier-naming)
    static constexpr bool is_steady = true;                    // NOLINT(readability-identifier-naming)

    [[nodiscard]] IDF_CPP_FORCE_INLINE static time_point now() noexcept {
        return time_point{duration{esp_timer_get_time()}};
    }
};

static_assert(std::chrono::is_clock_v<SteadyClock>,
              "idf_cpp::timer::SteadyClock must satisfy std::chrono::Clock");

IDF_CPP_EXPORT using Microseconds = SteadyClock::duration;
IDF_CPP_EXPORT using TimePoint = SteadyClock::time_point;

/// ISR-safe microsecond timestamp since esp_timer startup.
IDF_CPP_EXPORT [[nodiscard]] IDF_CPP_FORCE_INLINE TimePoint now() noexcept {
    return SteadyClock::now();
}

/// Earliest armed alarm across both Task and ISR lists, or std::nullopt if none armed.
IDF_CPP_EXPORT [[nodiscard]] std::optional<TimePoint> next_alarm() noexcept;

/// Earliest armed alarm excluding `skip_unhandled_events` timers, or std::nullopt if none.
IDF_CPP_EXPORT [[nodiscard]] std::optional<TimePoint> next_alarm_for_wake_up() noexcept;

/// Allocates a temporary buffer (`Error::no_mem()` on OOM); without `kProfilingEnabled`, prints armed timers only.
IDF_CPP_EXPORT [[nodiscard]] core::Status dump(FILE *stream = stdout) noexcept;

// ---------------------------------------------------------------------------
// Dispatch Method, Config & RAII Handle Traits
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT enum class DispatchMethod : uint8_t {
    Task = ESP_TIMER_TASK,
#if defined(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD) && \
    (CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD)
    Isr = ESP_TIMER_ISR,
#else
    Isr = 1U,
#endif
};

/**
 * @brief Configuration aggregate for HighResTimer.
 *
 * `name` pointer is stored verbatim when `kProfilingEnabled` is true and must
 * outlive the timer (use a string literal or static storage).
 * `skip_unhandled_events` collapses overdue periodic expirations during light
 * sleep into a single callback on wakeup.
 */
IDF_CPP_EXPORT struct TimerConfig {
    core::zstring_view name{"timer"};
    bool skip_unhandled_events{false};
};

IDF_CPP_EXPORT struct TimerTraits {
    using Pointer = esp_timer_handle_t;

    void *ctrl{nullptr};
    DispatchMethod method{DispatchMethod::Task};

    constexpr TimerTraits() noexcept = default;
    constexpr TimerTraits(void *control_block, DispatchMethod dispatch) noexcept
        : ctrl(control_block), method(dispatch) {}

    TimerTraits(const TimerTraits &) =
        delete("TimerTraits owns the timer control block and cannot be copied");
    TimerTraits &operator=(const TimerTraits &) =
        delete("TimerTraits owns the timer control block and cannot be copied");

    constexpr TimerTraits(TimerTraits &&other) noexcept
        : ctrl(std::exchange(other.ctrl, nullptr)), method(other.method) {}
    constexpr TimerTraits &operator=(TimerTraits &&other) noexcept {
        if (this != &other) {
            ctrl = std::exchange(other.ctrl, nullptr);
            method = other.method;
        }
        return *this;
    }
    ~TimerTraits() noexcept = default;

    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }

    /// Task-context only (asserts `!xPortInIsrContext()`); drains in-flight callbacks before delete/free.
    void destroy(Pointer handle) noexcept;
};

static_assert(core::HandleTraits<TimerTraits>, "TimerTraits must satisfy core::HandleTraits");

IDF_CPP_EXPORT using BorrowedTimer = core::BorrowedHandle<TimerTraits>;

// ---------------------------------------------------------------------------
// HighResTimer (Move-Only RAII Timer)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII wrapper around an esp_timer instance.
 *
 * Must be destroyed from task context (`~HighResTimer()` asserts `!xPortInIsrContext()`).
 * Self-destruction from inside a Task timer's own callback is safe via atomic refcounting.
 */
IDF_CPP_EXPORT class [[nodiscard]] HighResTimer {
public:
    HighResTimer() noexcept = default;

    HighResTimer(const HighResTimer &) =
        delete("HighResTimer is move-only; use borrow() for non-owning access");
    HighResTimer &operator=(const HighResTimer &) =
        delete("HighResTimer is move-only; use borrow() for non-owning access");

    HighResTimer(HighResTimer &&) noexcept = default;
    HighResTimer &operator=(HighResTimer &&) noexcept = default;
    ~HighResTimer() noexcept = default;

    /// Serialized ESP_TIMER_TASK timer; rejects empty `callback` (`Error::invalid_arg()`) or OOM (`Error::no_mem()`).
    [[nodiscard]] static core::Result<HighResTimer>
    create(const TimerConfig &config, core::TaskCallback<void()> callback) noexcept;

    /**
     * @brief Direct ESP_TIMER_ISR timer (requires `kSupportsIsrDispatch`).
     *
     * Callback and bound state must be IRAM/DRAM-safe; request context switches
     * via `ctx.request_yield()` rather than `portYIELD_FROM_ISR()`.
     * Rejects unbound `callback` (`Error::invalid_arg()`) or internal-RAM OOM (`Error::no_mem()`).
     */
    template <bool Enabled = kSupportsIsrDispatch>
        requires(Enabled && kSupportsIsrDispatch)
    [[nodiscard]] static core::Result<HighResTimer>
    create_isr(const TimerConfig &config,
               core::IsrCallback<void(core::IsrContext)> callback) noexcept {
        return create_isr_impl(config, callback);
    }

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] esp_timer_handle_t native_handle() const noexcept { return handle_.get(); }
    [[nodiscard]] BorrowedTimer borrow() const noexcept { return handle_.borrow(); }
    [[nodiscard]] DispatchMethod dispatch_method() const noexcept { return handle_.traits().method; }

    /// Stops (blocking in task context), deletes the timer, and releases ownership.
    void reset() noexcept { handle_.reset(); }

    /// Timer must be disarmed (`Error::invalid_state()` if running); rejects `timeout < 0` (`Error::invalid_arg()`).
    [[nodiscard]] core::Status start_once(Microseconds timeout) noexcept;

    /// Timer must be disarmed (`Error::invalid_state()` if running); rejects negative or past `alarm_time` (`Error::invalid_arg()`).
    [[nodiscard]] core::Status start_once_at(TimePoint alarm_time) noexcept;

    /// Timer must be disarmed; rejects `period <= 0` (`Error::invalid_arg()`); IDF clamps below hardware minimum period.
    [[nodiscard]] core::Status start_periodic(Microseconds period) noexcept;

    /// Timer must be disarmed; rejects `period <= 0` or negative/past `first_alarm` (`Error::invalid_arg()`).
    [[nodiscard]] core::Status start_periodic_at(Microseconds period,
                                                 TimePoint first_alarm) noexcept;

    /// Timer must already be armed (`Error::invalid_state()`); rejects `< 0` (`Error::invalid_arg()`). Preserves one-shot vs. periodic mode.
    [[nodiscard]] core::Status restart(Microseconds timeout_or_period) noexcept;

    /// Timer must already be armed (`Error::invalid_state()`); rejects negative values or past `alarm_time` (`Error::invalid_arg()`).
    [[nodiscard]] core::Status restart_at(Microseconds period_or_unused,
                                          TimePoint alarm_time) noexcept;

    /// Disarms without waiting for any already-dispatched callback (`Error::invalid_state()` if disarmed).
    [[nodiscard]] core::Status stop() noexcept;

    /// Disarms and waits up to `timeout`; returns `Error::not_finished()` from ISR or foreign Task callback stopping an ISR timer.
    [[nodiscard]] core::Status
    stop_blocking(std::chrono::milliseconds timeout = std::chrono::milliseconds::max()) noexcept;

    /// True if armed or its callback is currently executing.
    [[nodiscard]] bool is_active() const noexcept;

    /// Returns `0us` for one-shot timers, or configured interval for periodic timers.
    [[nodiscard]] core::Result<Microseconds> period() const noexcept;

    /// Returns `Error::not_supported()` for periodic timers, or next alarm (0 if disarmed one-shot).
    [[nodiscard]] core::Result<TimePoint> expiry_time() const noexcept;

private:
    [[nodiscard]] static core::Result<HighResTimer>
    create_isr_impl(const TimerConfig &config,
                    core::IsrCallback<void(core::IsrContext)> callback) noexcept;

    explicit HighResTimer(core::UniqueHandle<TimerTraits> handle) noexcept
        : handle_(std::move(handle)) {}

    core::UniqueHandle<TimerTraits> handle_{};
};

} // namespace idf_cpp::timer
