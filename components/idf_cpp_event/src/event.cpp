#include "idf_cpp/event/event.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <memory>
#include <new>
#include <utility>

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/task.h"

#include "esp_err.h"
#include "esp_event.h"
#include "esp_event_base.h"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::event {

namespace {

constinit const core::ParentAnchor<EventLoopTag> kDefaultLoopAnchor{};

[[nodiscard]] TickType_t ms_to_ticks(std::chrono::milliseconds timeout) noexcept {
    if (timeout <= std::chrono::milliseconds::zero()) {
        return 0U;
    }
    if (timeout == std::chrono::milliseconds::max()) {
        return portMAX_DELAY;
    }

    const uint64_t ms = static_cast<uint64_t>(timeout.count());
    constexpr uint64_t kHz = static_cast<uint64_t>(configTICK_RATE_HZ);
    constexpr uint64_t kMaxSafeMs = (UINT64_MAX - 999ULL) / kHz;
    if (ms > kMaxSafeMs) {
        return portMAX_DELAY - 1U;
    }

    const uint64_t ticks = (ms * kHz + 999ULL) / 1000ULL;
    constexpr uint64_t kMaxFiniteTicks = static_cast<uint64_t>(portMAX_DELAY) - 1ULL;
    if (ticks > kMaxFiniteTicks) {
        return static_cast<TickType_t>(kMaxFiniteTicks);
    }
    return static_cast<TickType_t>(ticks);
}

void event_trampoline(void *arg, esp_event_base_t event_base, int32_t event_id,
                      void *event_data) noexcept {
    auto *box = static_cast<detail::CallbackBoxBase *>(arg);
    if (box == nullptr) {
        return;
    }
    // Retain a dispatch ref across invoke() so self-unregister inside the handler cannot UAF `box`.
    box->refs.fetch_add(1U, std::memory_order_acq_rel);
    box->invoke(box, event_base, event_id, event_data);
    box->release_ref();
}

void invoke_any_event(detail::CallbackBoxBase *self, esp_event_base_t event_base,
                      int32_t event_id, void *event_data) noexcept {
    using CbType = core::TaskCallback<void(esp_event_base_t, int32_t, const void *)>;
    auto *box = static_cast<detail::CallbackBox<CbType> *>(self);
    box->callback(event_base, event_id, event_data);
}

} // namespace

namespace detail {

void CallbackBoxBase::release_ref() noexcept {
    if (refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
        destroy(this);
    }
}

void EventSubscriptionTraits::destroy(Pointer box) noexcept {
    if (box == nullptr) {
        return;
    }
    // Unregister from esp_event BEFORE dropping CallbackBox refcount (UAF-safe on self-unregister).
    if (box->instance != nullptr) {
        if (box->loop != nullptr) {
            (void)esp_event_handler_instance_unregister_with(
                box->loop, box->event_base, box->event_id, box->instance);
        } else {
            (void)esp_event_handler_instance_unregister(box->event_base, box->event_id,
                                                        box->instance);
        }
        box->instance = nullptr;
    }
    box->release_ref();
}

void EventLoopTraits::destroy(Pointer loop) noexcept {
    if (loop != nullptr) {
        (void)esp_event_loop_delete(loop);
    }
}

} // namespace detail

// ---------------------------------------------------------------------------
// EventSubscription
// ---------------------------------------------------------------------------

esp_event_handler_instance_t EventSubscription::native_handle() const noexcept {
    if (!handle_.is_valid()) {
        return nullptr;
    }
    return handle_.get()->instance;
}

// ---------------------------------------------------------------------------
// EventLoopView
// ---------------------------------------------------------------------------

core::Result<EventSubscription> EventLoopView::register_box(
    esp_event_base_t base, int32_t id, detail::CallbackBoxBase *box) const noexcept {
    if (box == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    if (anchor_ == nullptr) {
        box->release_ref();
        return std::unexpected(core::Error::invalid_state());
    }

    box->loop = handle_;
    box->event_base = base;
    box->event_id = id;

    esp_err_t err = ESP_OK;
    if (handle_ != nullptr) {
        err = esp_event_handler_instance_register_with(handle_, base, id, &event_trampoline, box,
                                                       &box->instance);
    } else {
        err = esp_event_handler_instance_register(base, id, &event_trampoline, box, &box->instance);
    }

    if (err != ESP_OK) {
        box->release_ref();
        return std::unexpected(core::Error{err});
    }

    return EventSubscription{*anchor_, box};
}

core::Result<EventSubscription> EventLoopView::subscribe_any(
    core::TaskCallback<void(esp_event_base_t, int32_t, const void *)> callback) const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!callback) {
        return std::unexpected(core::Error::invalid_arg());
    }

    using CbType = core::TaskCallback<void(esp_event_base_t, int32_t, const void *)>;
    auto *box = new (std::nothrow) detail::CallbackBox<CbType>(std::move(callback));
    if (box == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    box->invoke = &invoke_any_event;
    box->destroy = &detail::destroy_callback_box<CbType>;
    return register_box(ESP_EVENT_ANY_BASE, ESP_EVENT_ANY_ID, box);
}

core::Status EventLoopView::post_raw(esp_event_base_t base, int32_t id, const void *data,
                                     std::size_t size,
                                     std::chrono::milliseconds timeout) const noexcept {
    if (anchor_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (base == ESP_EVENT_ANY_BASE || id == ESP_EVENT_ANY_ID) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const TickType_t ticks = ms_to_ticks(timeout);
    if (handle_ != nullptr) {
        return core::make_status(esp_event_post_to(handle_, base, id, data, size, ticks));
    }
    return core::make_status(esp_event_post(base, id, data, size, ticks));
}

#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
#  if defined(CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR)
IDF_CPP_IRAM_ATTR
#  endif
core::Status EventLoopView::post_from_isr_raw(core::IsrContext ctx, esp_event_base_t base,
                                              int32_t id, const void *data,
                                              std::size_t size) const noexcept {
    if (anchor_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (base == ESP_EVENT_ANY_BASE || id == ESP_EVENT_ANY_ID) {
        return std::unexpected(core::Error::invalid_arg());
    }

    BaseType_t woken = pdFALSE;
    esp_err_t err = ESP_OK;
    if (handle_ != nullptr) {
        err = esp_event_isr_post_to(handle_, base, id, data, size, &woken);
    } else {
        err = esp_event_isr_post(base, id, data, size, &woken);
    }

    if (woken != pdFALSE) {
        ctx.request_yield();
    }
    if (err == ESP_OK) {
        return {};
    }
    return std::unexpected(core::Error{err});
}
#endif

// ---------------------------------------------------------------------------
// EventLoop
// ---------------------------------------------------------------------------

core::Result<EventLoop> EventLoop::create(const EventLoopConfig &config) noexcept {
    if (config.queue_size <= 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.task_name.has_value() && config.task_stack_size == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.task_core_id.has_value() &&
        static_cast<uint32_t>(*config.task_core_id) >= idf_cpp::soc::caps::kCpuCores) {
        return std::unexpected(core::Error::invalid_arg());
    }

    std::unique_ptr<core::ParentAnchor<EventLoopTag>> anchor{
        new (std::nothrow) core::ParentAnchor<EventLoopTag>{}};
    if (anchor == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }

    const esp_event_loop_args_t args{
        .queue_size = config.queue_size,
        .task_name = config.task_name.has_value() ? config.task_name->c_str() : nullptr,
        .task_priority = config.task_priority,
        .task_stack_size = config.task_stack_size,
        .task_core_id = config.task_core_id.has_value()
                            ? static_cast<BaseType_t>(*config.task_core_id)
                            : tskNO_AFFINITY,
    };

    esp_event_loop_handle_t raw_handle = nullptr;
    const esp_err_t err = esp_event_loop_create(&args, &raw_handle);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }

    return EventLoop{std::move(anchor),
                     core::UniqueHandle<detail::EventLoopTraits>{raw_handle}};
}

EventLoop &EventLoop::operator=(EventLoop &&other) noexcept {
    if (this != &other) {
        if (anchor_ != nullptr) {
            assert(!anchor_->has_active_children() &&
                   "EventLoop overwritten while EventSubscriptions remain active");
        }
        handle_ = std::move(other.handle_);
        anchor_ = std::move(other.anchor_);
    }
    return *this;
}

EventLoop::~EventLoop() noexcept {
    if (anchor_ != nullptr) {
        assert(!anchor_->has_active_children() &&
               "EventLoop destroyed while EventSubscriptions remain active");
    }
    handle_.reset();
    anchor_.reset();
}

core::Status EventLoop::run(std::chrono::milliseconds duration) const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_event_loop_run(handle_.get(), ms_to_ticks(duration)));
}

core::Status EventLoop::close() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (anchor_->has_active_children()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_event_loop_handle_t raw = handle_.release();
    const esp_err_t err = esp_event_loop_delete(raw);
    anchor_.reset();
    return core::make_status(err);
}

// ---------------------------------------------------------------------------
// DefaultEventLoop & ScopedDefaultEventLoop
// ---------------------------------------------------------------------------

core::Status DefaultEventLoop::create() noexcept {
    return core::make_status(esp_event_loop_create_default());
}

core::Status DefaultEventLoop::ensure_created() noexcept {
    const esp_err_t err = esp_event_loop_create_default();
    if (err == ESP_OK || err == ESP_ERR_INVALID_STATE) {
        return {};
    }
    return std::unexpected(core::Error{err});
}

core::Status DefaultEventLoop::destroy() noexcept {
    if (kDefaultLoopAnchor.has_active_children()) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_event_loop_delete_default());
}

#if defined(CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR) && CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR
IDF_CPP_IRAM_ATTR
#endif
EventLoopView DefaultEventLoop::view() noexcept {
    return EventLoopView{nullptr, &kDefaultLoopAnchor};
}

bool DefaultEventLoop::has_active_subscriptions() noexcept {
    return kDefaultLoopAnchor.has_active_children();
}

uint32_t DefaultEventLoop::active_subscriptions() noexcept {
    return kDefaultLoopAnchor.active_children();
}

core::Result<ScopedDefaultEventLoop> ScopedDefaultEventLoop::create() noexcept {
    const core::Status st = DefaultEventLoop::create();
    if (!st.has_value()) {
        return std::unexpected(st.error());
    }
    return ScopedDefaultEventLoop{true};
}

ScopedDefaultEventLoop &ScopedDefaultEventLoop::operator=(ScopedDefaultEventLoop &&other) noexcept {
    if (this != &other) {
        if (owns_) {
            assert(!DefaultEventLoop::has_active_subscriptions() &&
                   "ScopedDefaultEventLoop overwritten while EventSubscriptions remain active");
            const core::Status st = DefaultEventLoop::destroy();
            assert(st.has_value());
            (void)st;
            owns_ = false;
        }
        owns_ = std::exchange(other.owns_, false);
    }
    return *this;
}

ScopedDefaultEventLoop::~ScopedDefaultEventLoop() noexcept {
    if (owns_) {
        assert(!DefaultEventLoop::has_active_subscriptions() &&
               "ScopedDefaultEventLoop destroyed while EventSubscriptions remain active");
        const core::Status st = DefaultEventLoop::destroy();
        assert(st.has_value());
        (void)st;
        owns_ = false;
    }
}

core::Status ScopedDefaultEventLoop::close() noexcept {
    if (!owns_) {
        return std::unexpected(core::Error::invalid_state());
    }
    const core::Status st = DefaultEventLoop::destroy();
    if (st.has_value()) {
        owns_ = false;
    }
    return st;
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

core::Status dump(FILE *stream) noexcept {
    if (stream == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_event_dump(stream));
}

} // namespace idf_cpp::event
