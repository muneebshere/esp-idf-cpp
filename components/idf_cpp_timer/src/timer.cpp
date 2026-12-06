#include "idf_cpp/timer/timer.hpp"

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/portmacro.h"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <utility>

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::timer {

namespace {

struct TaskTimerCtrl {
    core::TaskCallback<void()> callback;
    std::atomic<uint32_t> refs{1U};
};

struct IsrTimerCtrl {
    core::IsrCallback<void(core::IsrContext)> callback;
};

void task_timer_trampoline(void *arg) noexcept {
    auto *ctrl = static_cast<TaskTimerCtrl *>(arg);
    ctrl->refs.fetch_add(1U, std::memory_order_acq_rel);
    if (ctrl->callback) {
        ctrl->callback();
    }
    if (ctrl->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
        delete ctrl;
    }
}

#if defined(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD) && \
    (CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD)
IDF_CPP_IRAM_ATTR void isr_timer_trampoline(void *arg) noexcept {
    auto *ctrl = static_cast<IsrTimerCtrl *>(arg);
    core::IsrYieldToken tok{};
    ctrl->callback.invoke(core::IsrContext{tok});
    if (tok.yield_requested()) {
        esp_timer_isr_dispatch_need_yield();
    }
}
#endif

constexpr TickType_t ms_to_ticks_ceil(std::chrono::milliseconds timeout) noexcept {
    if (timeout.count() <= 0) {
        return 0U;
    }
    if (timeout == std::chrono::milliseconds::max()) {
        return portMAX_DELAY;
    }
    constexpr uint64_t kMaxFiniteTicks = static_cast<uint64_t>(portMAX_DELAY) - 1ULL;
    constexpr uint64_t kTickHz = static_cast<uint64_t>(configTICK_RATE_HZ);
    const uint64_t ms = static_cast<uint64_t>(timeout.count());
    if (ms > (std::numeric_limits<uint64_t>::max() - 999ULL) / kTickHz) {
        return static_cast<TickType_t>(kMaxFiniteTicks);
    }
    const uint64_t ticks = (ms * kTickHz + 999ULL) / 1000ULL;
    if (ticks >= static_cast<uint64_t>(portMAX_DELAY)) {
        return static_cast<TickType_t>(kMaxFiniteTicks);
    }
    return static_cast<TickType_t>(ticks);
}

} // namespace

// ---------------------------------------------------------------------------
// Global Queries
// ---------------------------------------------------------------------------

std::optional<TimePoint> next_alarm() noexcept {
    const int64_t ts = esp_timer_get_next_alarm();
    if (ts == INT64_MAX) {
        return std::nullopt;
    }
    return TimePoint{Microseconds{ts}};
}

std::optional<TimePoint> next_alarm_for_wake_up() noexcept {
    const int64_t ts = esp_timer_get_next_alarm_for_wake_up();
    if (ts == INT64_MAX) {
        return std::nullopt;
    }
    return TimePoint{Microseconds{ts}};
}

core::Status dump(FILE *stream) noexcept {
    return core::make_status(esp_timer_dump(stream));
}

// ---------------------------------------------------------------------------
// TimerTraits::destroy (AUD-001 Split Teardown)
// ---------------------------------------------------------------------------

void TimerTraits::destroy(Pointer handle) noexcept {
    if (handle == nullptr) {
        return;
    }
    assert(!xPortInIsrContext() && "HighResTimer must be destroyed from task context");

    const esp_err_t stop_err = esp_timer_stop_blocking(handle, portMAX_DELAY);
    if (method == DispatchMethod::Isr) {
        if (stop_err == ESP_ERR_NOT_FINISHED) {
            // Destroyed from a foreign ESP_TIMER_TASK callback while ISR callback is active.
            while (esp_timer_is_active(handle)) {
            }
        }
        (void)esp_timer_delete(handle);
        if (ctrl != nullptr) {
            auto *isr_ctrl = static_cast<IsrTimerCtrl *>(ctrl);
            ctrl = nullptr;
            std::destroy_at(isr_ctrl);
            heap_caps_free(isr_ctrl);
        }
        return;
    }

    (void)stop_err;
    (void)esp_timer_delete(handle);
    if (ctrl != nullptr) {
        auto *task_ctrl = static_cast<TaskTimerCtrl *>(ctrl);
        ctrl = nullptr;
        if (task_ctrl->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
            delete task_ctrl;
        }
    }
}

// ---------------------------------------------------------------------------
// HighResTimer Factories & Operations
// ---------------------------------------------------------------------------

core::Result<HighResTimer> HighResTimer::create(const TimerConfig &config,
                                                core::TaskCallback<void()> callback) noexcept {
    if (!callback) {
        return std::unexpected(core::Error::invalid_arg());
    }
    auto *ctrl = new (std::nothrow) TaskTimerCtrl{std::move(callback), {1U}};
    if (ctrl == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }

    const esp_timer_create_args_t args{
        .callback = &task_timer_trampoline,
        .arg = ctrl,
        .dispatch_method = ESP_TIMER_TASK,
        .name = config.name.c_str(),
        .skip_unhandled_events = config.skip_unhandled_events,
    };

    esp_timer_handle_t raw = nullptr;
    const esp_err_t err = esp_timer_create(&args, &raw);
    if (err != ESP_OK) {
        delete ctrl;
        return std::unexpected(core::Error{err});
    }

    return HighResTimer{core::UniqueHandle<TimerTraits>{raw, TimerTraits{ctrl, DispatchMethod::Task}}};
}

core::Result<HighResTimer>
HighResTimer::create_isr_impl(const TimerConfig &config,
                              core::IsrCallback<void(core::IsrContext)> callback) noexcept {
#if defined(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD) && \
    (CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD)
    if (!callback.is_bound()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    void *mem = heap_caps_malloc(sizeof(IsrTimerCtrl), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (mem == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    auto *ctrl = new (mem) IsrTimerCtrl{callback};

    const esp_timer_create_args_t args{
        .callback = &isr_timer_trampoline,
        .arg = ctrl,
        .dispatch_method = ESP_TIMER_ISR,
        .name = config.name.c_str(),
        .skip_unhandled_events = config.skip_unhandled_events,
    };

    esp_timer_handle_t raw = nullptr;
    const esp_err_t err = esp_timer_create(&args, &raw);
    if (err != ESP_OK) {
        std::destroy_at(ctrl);
        heap_caps_free(ctrl);
        return std::unexpected(core::Error{err});
    }

    return HighResTimer{core::UniqueHandle<TimerTraits>{raw, TimerTraits{ctrl, DispatchMethod::Isr}}};
#else
    (void)config;
    (void)callback;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status HighResTimer::start_once(Microseconds timeout) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (timeout.count() < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        esp_timer_start_once(handle_.get(), static_cast<uint64_t>(timeout.count())));
}

core::Status HighResTimer::start_once_at(TimePoint alarm_time) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int64_t alarm_us = alarm_time.time_since_epoch().count();
    if (alarm_us < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        esp_timer_start_once_at(handle_.get(), static_cast<uint64_t>(alarm_us)));
}

core::Status HighResTimer::start_periodic(Microseconds period) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (period.count() <= 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        esp_timer_start_periodic(handle_.get(), static_cast<uint64_t>(period.count())));
}

core::Status HighResTimer::start_periodic_at(Microseconds period, TimePoint first_alarm) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int64_t alarm_us = first_alarm.time_since_epoch().count();
    if (period.count() <= 0 || alarm_us < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_timer_start_periodic_at(
        handle_.get(), static_cast<uint64_t>(period.count()), static_cast<uint64_t>(alarm_us)));
}

core::Status HighResTimer::restart(Microseconds timeout_or_period) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (timeout_or_period.count() < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        esp_timer_restart(handle_.get(), static_cast<uint64_t>(timeout_or_period.count())));
}

core::Status HighResTimer::restart_at(Microseconds period_or_unused,
                                      TimePoint alarm_time) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int64_t alarm_us = alarm_time.time_since_epoch().count();
    if (period_or_unused.count() < 0 || alarm_us < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_timer_restart_at(
        handle_.get(), static_cast<uint64_t>(period_or_unused.count()),
        static_cast<uint64_t>(alarm_us)));
}

core::Status HighResTimer::stop() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_timer_stop(handle_.get()));
}

core::Status HighResTimer::stop_blocking(std::chrono::milliseconds timeout) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_timer_stop_blocking(handle_.get(), ms_to_ticks_ceil(timeout)));
}

bool HighResTimer::is_active() const noexcept {
    return is_valid() && esp_timer_is_active(handle_.get());
}

core::Result<Microseconds> HighResTimer::period() const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    uint64_t raw_period = 0ULL;
    const esp_err_t err = esp_timer_get_period(handle_.get(), &raw_period);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (raw_period > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        return std::unexpected(core::Error::invalid_size());
    }
    return Microseconds{static_cast<int64_t>(raw_period)};
}

core::Result<TimePoint> HighResTimer::expiry_time() const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    uint64_t raw_expiry = 0ULL;
    const esp_err_t err = esp_timer_get_expiry_time(handle_.get(), &raw_expiry);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (raw_expiry > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        return std::unexpected(core::Error::invalid_size());
    }
    return TimePoint{Microseconds{static_cast<int64_t>(raw_expiry)}};
}

} // namespace idf_cpp::timer
