#pragma once

/**
 * @file event.hpp
 * @brief Typed, UAF-safe C++26 event loop wrappers over ESP-IDF esp_event (Seam #2).
 *
 * Wraps user and default event loops with move-only RAII ownership, ParentAnchor/
 * ChildHandle subscription tracking, pointer-identity EventDescriptor safety,
 * aligned payload marshalling, and compile-time bounded ISR posting.
 */

#include <atomic>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <type_traits>
#include <utility>

#include "freertos/FreeRTOS.h" // IWYU pragma: keep

#include "esp_event_base.h"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/dma_and_event_concepts.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::event {

// ---------------------------------------------------------------------------
// Build Configuration Traits & Constants
// ---------------------------------------------------------------------------

#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
IDF_CPP_EXPORT inline constexpr bool kSupportsIsrPost = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSupportsIsrPost = false;
#endif

/// Inline ISR payload byte ceiling configured by CONFIG_ESP_EVENT_POST_FROM_ISR_SIZE (4..256 B).
#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR) && \
    defined(CONFIG_ESP_EVENT_POST_FROM_ISR_SIZE)
IDF_CPP_EXPORT inline constexpr std::size_t kMaxIsrPayloadSize =
    static_cast<std::size_t>(CONFIG_ESP_EVENT_POST_FROM_ISR_SIZE);
#elif defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
IDF_CPP_EXPORT inline constexpr std::size_t kMaxIsrPayloadSize = 4U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kMaxIsrPayloadSize = 0U;
#endif

#if defined(CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR)
IDF_CPP_EXPORT inline constexpr bool kIsrPostInIram = true;
#else
IDF_CPP_EXPORT inline constexpr bool kIsrPostInIram = false;
#endif

#if defined(CONFIG_ESP_EVENT_LOOP_PROFILING) && (CONFIG_ESP_EVENT_LOOP_PROFILING)
IDF_CPP_EXPORT inline constexpr bool kProfilingEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kProfilingEnabled = false;
#endif

/// Sentinel timeout mapped to FreeRTOS portMAX_DELAY (finite durations clamp to portMAX_DELAY - 1).
IDF_CPP_EXPORT inline constexpr std::chrono::milliseconds kWaitForever =
    std::chrono::milliseconds::max();

// ---------------------------------------------------------------------------
// Concepts, Tags & Configuration
// ---------------------------------------------------------------------------

/**
 * @brief Concept satisfied by C `ESP_EVENT_DECLARE_BASE` adapters and C++ `EventBaseStorage`/`EventTag`.
 *
 * `B::base()` must preserve canonical pointer identity across translation units
 * because `esp_event` compares bases by pointer address, not `strcmp`.
 */
IDF_CPP_EXPORT template <typename B>
concept EventBaseDescriptor = requires {
    { B::base() } noexcept -> std::convertible_to<esp_event_base_t>;
};

/// ParentAnchor tag binding `EventSubscription` instances to their owning `EventLoop` or default loop.
IDF_CPP_EXPORT struct EventLoopTag {};

/**
 * @brief Flat declaration-order configuration for `EventLoop::create()`.
 *
 * Set `task_name = std::nullopt` to create a taskless loop driven manually via `EventLoop::run()`.
 * `task_core_id == std::nullopt` maps to `tskNO_AFFINITY`; engaged values must be `< kCpuCores`.
 */
IDF_CPP_EXPORT struct EventLoopConfig {
    int32_t queue_size{32};
    std::optional<core::zstring_view> task_name{core::zstring_view{"evt_loop"}};
    UBaseType_t task_priority{5};
    uint32_t task_stack_size{3072};
    std::optional<uint8_t> task_core_id{std::nullopt};
};

// ---------------------------------------------------------------------------
// Internal Lifetime & Trampoline Machinery
// ---------------------------------------------------------------------------

namespace detail {

struct CallbackBoxBase {
    std::atomic<uint32_t> refs{1U};
    esp_event_loop_handle_t loop{nullptr};
    esp_event_base_t event_base{nullptr};
    int32_t event_id{0};
    esp_event_handler_instance_t instance{nullptr};
    void (*invoke)(CallbackBoxBase *self, esp_event_base_t base, int32_t id,
                   void *data) noexcept{nullptr};
    void (*destroy)(CallbackBoxBase *self) noexcept{nullptr};

    void release_ref() noexcept;
};

template <typename CallbackT>
struct CallbackBox final : CallbackBoxBase {
    CallbackT callback;

    explicit CallbackBox(CallbackT cb) noexcept : callback(std::move(cb)) {}
};

template <typename CallbackT>
void destroy_callback_box(CallbackBoxBase *self) noexcept {
    delete static_cast<CallbackBox<CallbackT> *>(self);
}

inline void invoke_void_event(CallbackBoxBase *self, esp_event_base_t, int32_t, void *) noexcept {
    auto *box = static_cast<CallbackBox<core::TaskCallback<void()>> *>(self);
    box->callback();
}

template <typename Payload>
void invoke_typed_event(CallbackBoxBase *self, esp_event_base_t, int32_t,
                        void *event_data) noexcept {
    // Legacy/foreign posters may omit payload; skip typed dispatch rather than dereferencing null.
    if (event_data == nullptr) {
        return;
    }
    auto *box = static_cast<CallbackBox<core::TaskCallback<void(const Payload &)>> *>(self);
    // esp_event_post_data_t::val has 4-byte alignment on Xtensa; copy into aligned stack storage.
    using MutablePayload = std::remove_const_t<Payload>;
    if constexpr (std::is_default_constructible_v<MutablePayload>) {
        MutablePayload local_payload{};
        std::memcpy(std::addressof(local_payload), event_data, sizeof(MutablePayload));
        box->callback(local_payload);
    } else {
        alignas(MutablePayload) std::byte storage[sizeof(MutablePayload)]{};
        std::memcpy(storage, event_data, sizeof(MutablePayload));
        box->callback(*std::launder(reinterpret_cast<const Payload *>(storage)));
    }
}

inline void invoke_base_event(CallbackBoxBase *self, esp_event_base_t, int32_t event_id,
                              void *event_data) noexcept {
    auto *box = static_cast<CallbackBox<core::TaskCallback<void(int32_t, const void *)>> *>(self);
    box->callback(event_id, event_data);
}

struct EventSubscriptionTraits {
    using Pointer = CallbackBoxBase *;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer box) noexcept;
};

struct EventLoopTraits {
    using Pointer = esp_event_loop_handle_t;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer loop) noexcept;
};

} // namespace detail

// ---------------------------------------------------------------------------
// EventSubscription (Move-Only Self-Unregister-Safe ChildHandle)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT class EventLoopView;

/**
 * @brief Move-only RAII subscription handle bound to an `EventLoop` or `DefaultEventLoop`.
 *
 * Teardown unregisters from `esp_event` first, then drops the `CallbackBox` refcount,
 * then decrements `ParentAnchor` — safe for handlers that `.reset()` or destroy themselves
 * during dispatch. No `.release()` is exposed so `EventLoop` child tracking cannot leak.
 */
IDF_CPP_EXPORT class [[nodiscard]] EventSubscription {
public:
    EventSubscription() noexcept = default;

    EventSubscription(const EventSubscription &) = delete("EventSubscription is move-only");
    EventSubscription &operator=(const EventSubscription &) =
        delete("EventSubscription is move-only");

    EventSubscription(EventSubscription &&) noexcept = default;
    EventSubscription &operator=(EventSubscription &&) noexcept = default;
    ~EventSubscription() noexcept = default;

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    void reset() noexcept { handle_.reset(); }

    [[nodiscard]] esp_event_handler_instance_t native_handle() const noexcept;

private:
    friend class EventLoopView;

    EventSubscription(const core::ParentAnchor<EventLoopTag> &anchor,
                      detail::CallbackBoxBase *box) noexcept
        : handle_(anchor, box) {}

    core::ChildHandle<detail::EventSubscriptionTraits, EventLoopTag> handle_{};
};

// ---------------------------------------------------------------------------
// EventLoopView (Seam #2 Non-Owning Copyable Handle)
// ---------------------------------------------------------------------------

/**
 * @brief Copyable non-owning view of an `EventLoop` or `DefaultEventLoop` (Seam #2).
 *
 * Default-constructed views are invalid (`is_valid() == false`, distinct from
 * `DefaultEventLoop::view()`). Callers must ensure the referenced `EventLoop`
 * outlives the view.
 */
IDF_CPP_EXPORT class EventLoopView {
public:
    constexpr EventLoopView() noexcept = default;
    constexpr EventLoopView(const EventLoopView &) noexcept = default;
    constexpr EventLoopView &operator=(const EventLoopView &) noexcept = default;
    constexpr EventLoopView(EventLoopView &&) noexcept = default;
    constexpr EventLoopView &operator=(EventLoopView &&) noexcept = default;
    ~EventLoopView() noexcept = default;

    [[nodiscard]] constexpr bool is_valid() const noexcept { return anchor_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] constexpr bool is_default() const noexcept {
        return anchor_ != nullptr && handle_ == nullptr;
    }

    [[nodiscard]] constexpr esp_event_loop_handle_t native_handle() const noexcept {
        return handle_;
    }

    [[nodiscard]] uint32_t active_subscriptions() const noexcept {
        return anchor_ != nullptr ? anchor_->active_children() : 0U;
    }

    [[nodiscard]] bool has_active_subscriptions() const noexcept {
        return active_subscriptions() != 0U;
    }

    /**
     * @brief Subscribe to a specific payload-less event (`E::kId != ESP_EVENT_ANY_ID`).
     *
     * Fails with `Error::invalid_state()` if the view is invalid, `Error::invalid_arg()` if
     * `callback` is empty or `E::base() == nullptr`, or `Error::no_mem()` on allocation failure.
     */
    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && std::is_void_v<typename E::Payload>)
    [[nodiscard]] core::Result<EventSubscription>
    subscribe(core::TaskCallback<void()> callback) const noexcept {
        if (!is_valid()) {
            return std::unexpected(core::Error::invalid_state());
        }
        if (!callback || E::base() == ESP_EVENT_ANY_BASE) {
            return std::unexpected(core::Error::invalid_arg());
        }
        auto *box = new (std::nothrow)
            detail::CallbackBox<core::TaskCallback<void()>>(std::move(callback));
        if (box == nullptr) {
            return std::unexpected(core::Error::no_mem());
        }
        box->invoke = &detail::invoke_void_event;
        box->destroy = &detail::destroy_callback_box<core::TaskCallback<void()>>;
        return register_box(E::base(), E::kId, box);
    }

    /**
     * @brief Subscribe to a specific typed-payload event (`E::kId != ESP_EVENT_ANY_ID`).
     *
     * Payload is copied into aligned stack storage before invoking `callback`; dispatches with
     * `event_data == nullptr` are ignored. Fails with `Error::invalid_state()`,
     * `Error::invalid_arg()`, or `Error::no_mem()`.
     */
    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && !std::is_void_v<typename E::Payload>)
    [[nodiscard]] core::Result<EventSubscription>
    subscribe(core::TaskCallback<void(const typename E::Payload &)> callback) const noexcept {
        if (!is_valid()) {
            return std::unexpected(core::Error::invalid_state());
        }
        if (!callback || E::base() == ESP_EVENT_ANY_BASE) {
            return std::unexpected(core::Error::invalid_arg());
        }
        using CbType = core::TaskCallback<void(const typename E::Payload &)>;
        auto *box = new (std::nothrow) detail::CallbackBox<CbType>(std::move(callback));
        if (box == nullptr) {
            return std::unexpected(core::Error::no_mem());
        }
        box->invoke = &detail::invoke_typed_event<typename E::Payload>;
        box->destroy = &detail::destroy_callback_box<CbType>;
        return register_box(E::base(), E::kId, box);
    }

    /// Subscribe to all event IDs (`ESP_EVENT_ANY_ID`) sharing base `B`.
    template <EventBaseDescriptor B>
    [[nodiscard]] core::Result<EventSubscription>
    subscribe_base(core::TaskCallback<void(int32_t, const void *)> callback) const noexcept {
        if (!is_valid()) {
            return std::unexpected(core::Error::invalid_state());
        }
        if (!callback || B::base() == ESP_EVENT_ANY_BASE) {
            return std::unexpected(core::Error::invalid_arg());
        }
        using CbType = core::TaskCallback<void(int32_t, const void *)>;
        auto *box = new (std::nothrow) detail::CallbackBox<CbType>(std::move(callback));
        if (box == nullptr) {
            return std::unexpected(core::Error::no_mem());
        }
        box->invoke = &detail::invoke_base_event;
        box->destroy = &detail::destroy_callback_box<CbType>;
        return register_box(B::base(), ESP_EVENT_ANY_ID, box);
    }

    /// Subscribe to all events (`ESP_EVENT_ANY_BASE, ESP_EVENT_ANY_ID`) dispatched on this loop.
    [[nodiscard]] core::Result<EventSubscription> subscribe_any(
        core::TaskCallback<void(esp_event_base_t, int32_t, const void *)> callback) const noexcept;

    /**
     * @brief Post a payload-less event from task context.
     *
     * Returns `Error::timeout()` when queue remains full past `timeout`, `Error::invalid_state()`
     * on invalid view or uncreated default loop, or `Error::no_mem()` on internal allocation failure.
     */
    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && std::is_void_v<typename E::Payload>)
    [[nodiscard]] core::Status
    post(std::chrono::milliseconds timeout = kWaitForever) const noexcept {
        return post_raw(E::base(), E::kId, nullptr, 0U, timeout);
    }

    /// Post a typed-payload event from task context (deep-copied by `esp_event` before queuing).
    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && !std::is_void_v<typename E::Payload>)
    [[nodiscard]] core::Status
    post(const typename E::Payload &payload,
         std::chrono::milliseconds timeout = kWaitForever) const noexcept {
        return post_raw(E::base(), E::kId, std::addressof(payload),
                        sizeof(typename E::Payload), timeout);
    }

#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
    /**
     * @brief Post a payload-less event from an ISR (`IDF_CPP_IRAM_ATTR` when `kIsrPostInIram`).
     *
     * Returns `Error::fail()` (not `Error::timeout()`) when the loop queue is full.
     */
    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && std::is_void_v<typename E::Payload>)
    [[nodiscard]] IDF_CPP_FORCE_INLINE core::Status
    post_from_isr(core::IsrContext ctx) const noexcept {
        return post_from_isr_raw(ctx, E::base(), E::kId, nullptr, 0U);
    }

    /**
     * @brief Post a typed-payload event from an ISR (`sizeof(Payload) <= kMaxIsrPayloadSize`).
     *
     * Returns `Error::fail()` (not `Error::timeout()`) when the loop queue is full.
     */
    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && !std::is_void_v<typename E::Payload> &&
                 sizeof(typename E::Payload) <= kMaxIsrPayloadSize)
    [[nodiscard]] IDF_CPP_FORCE_INLINE core::Status
    post_from_isr(core::IsrContext ctx, const typename E::Payload &payload) const noexcept {
        return post_from_isr_raw(ctx, E::base(), E::kId, std::addressof(payload),
                                 sizeof(typename E::Payload));
    }
#endif

    [[nodiscard]] friend constexpr bool operator==(const EventLoopView &,
                                                   const EventLoopView &) noexcept = default;

private:
    friend class EventLoop;
    friend class DefaultEventLoop;

    constexpr EventLoopView(esp_event_loop_handle_t handle,
                            const core::ParentAnchor<EventLoopTag> *anchor) noexcept
        : handle_(handle), anchor_(anchor) {}

    [[nodiscard]] core::Result<EventSubscription>
    register_box(esp_event_base_t base, int32_t id,
                 detail::CallbackBoxBase *box) const noexcept;

    [[nodiscard]] core::Status post_raw(esp_event_base_t base, int32_t id, const void *data,
                                        std::size_t size,
                                        std::chrono::milliseconds timeout) const noexcept;

#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
    [[nodiscard]] core::Status post_from_isr_raw(core::IsrContext ctx, esp_event_base_t base,
                                                 int32_t id, const void *data,
                                                 std::size_t size) const noexcept;
#endif

    esp_event_loop_handle_t handle_{nullptr};
    const core::ParentAnchor<EventLoopTag> *anchor_{nullptr};
};

// ---------------------------------------------------------------------------
// EventLoop (Move-Only User Event Loop Owner)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII owner for a user-created ESP-IDF event loop.
 *
 * `ParentAnchor` is heap-pinned (`new (std::nothrow)`) so moves remain valid while
 * subscriptions exist. Destroying or move-overwriting an `EventLoop` with active
 * subscriptions triggers an assertion; call `close()` for explicit checked teardown.
 */
IDF_CPP_EXPORT class [[nodiscard]] EventLoop {
public:
    EventLoop() noexcept = default;

    EventLoop(const EventLoop &) =
        delete("EventLoop is move-only; use view() for non-owning access");
    EventLoop &operator=(const EventLoop &) =
        delete("EventLoop is move-only; use view() for non-owning access");

    EventLoop(EventLoop &&) noexcept = default;
    EventLoop &operator=(EventLoop &&other) noexcept;
    ~EventLoop() noexcept;

    /// Fails with `Error::invalid_arg()` on invalid config, `Error::no_mem()` on OOM, or `Error::fail()`.
    [[nodiscard]] static core::Result<EventLoop>
    create(const EventLoopConfig &config = {}) noexcept;

    [[nodiscard]] IDF_CPP_FORCE_INLINE bool is_valid() const noexcept {
        return handle_.is_valid() && anchor_ != nullptr;
    }
    [[nodiscard]] IDF_CPP_FORCE_INLINE explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] esp_event_loop_handle_t native_handle() const noexcept {
        return handle_.get();
    }

    [[nodiscard]] IDF_CPP_FORCE_INLINE EventLoopView view() const noexcept {
        if (!is_valid()) {
            return EventLoopView{};
        }
        return EventLoopView{handle_.get(), anchor_.get()};
    }

    [[nodiscard]] uint32_t active_subscriptions() const noexcept {
        return anchor_ != nullptr ? anchor_->active_children() : 0U;
    }

    [[nodiscard]] bool has_active_subscriptions() const noexcept {
        return active_subscriptions() != 0U;
    }

    /// Dispatches events on a taskless loop (`task_name == std::nullopt`); normal timeout returns ok.
    [[nodiscard]] core::Status run(std::chrono::milliseconds duration) const noexcept;

    /// Returns `Error::invalid_state()` (leaving loop intact) if invalid or subscriptions remain active.
    [[nodiscard]] core::Status close() noexcept;

    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && std::is_void_v<typename E::Payload>)
    [[nodiscard]] core::Result<EventSubscription>
    subscribe(core::TaskCallback<void()> callback) const noexcept {
        return view().subscribe<E>(std::move(callback));
    }

    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && !std::is_void_v<typename E::Payload>)
    [[nodiscard]] core::Result<EventSubscription>
    subscribe(core::TaskCallback<void(const typename E::Payload &)> callback) const noexcept {
        return view().subscribe<E>(std::move(callback));
    }

    template <EventBaseDescriptor B>
    [[nodiscard]] core::Result<EventSubscription>
    subscribe_base(core::TaskCallback<void(int32_t, const void *)> callback) const noexcept {
        return view().subscribe_base<B>(std::move(callback));
    }

    [[nodiscard]] core::Result<EventSubscription> subscribe_any(
        core::TaskCallback<void(esp_event_base_t, int32_t, const void *)> callback) const noexcept {
        return view().subscribe_any(std::move(callback));
    }

    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && std::is_void_v<typename E::Payload>)
    [[nodiscard]] core::Status
    post(std::chrono::milliseconds timeout = kWaitForever) const noexcept {
        return view().post<E>(timeout);
    }

    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && !std::is_void_v<typename E::Payload>)
    [[nodiscard]] core::Status
    post(const typename E::Payload &payload,
         std::chrono::milliseconds timeout = kWaitForever) const noexcept {
        return view().post<E>(payload, timeout);
    }

#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && std::is_void_v<typename E::Payload>)
    [[nodiscard]] IDF_CPP_FORCE_INLINE core::Status
    post_from_isr(core::IsrContext ctx) const noexcept {
        return view().post_from_isr<E>(ctx);
    }

    template <core::EventDescriptor E>
        requires(E::kId != ESP_EVENT_ANY_ID && !std::is_void_v<typename E::Payload> &&
                 sizeof(typename E::Payload) <= kMaxIsrPayloadSize)
    [[nodiscard]] IDF_CPP_FORCE_INLINE core::Status
    post_from_isr(core::IsrContext ctx, const typename E::Payload &payload) const noexcept {
        return view().post_from_isr<E>(ctx, payload);
    }
#endif

private:
    EventLoop(std::unique_ptr<core::ParentAnchor<EventLoopTag>> anchor,
              core::UniqueHandle<detail::EventLoopTraits> handle) noexcept
        : anchor_(std::move(anchor)), handle_(std::move(handle)) {}

    // Declared before handle_ so handle_ destroys (and deletes C loop) before anchor_ is freed.
    std::unique_ptr<core::ParentAnchor<EventLoopTag>> anchor_{};
    core::UniqueHandle<detail::EventLoopTraits> handle_{};
};

// ---------------------------------------------------------------------------
// DefaultEventLoop & ScopedDefaultEventLoop
// ---------------------------------------------------------------------------

/**
 * @brief Static accessors and lifecycle management for the ESP-IDF system default event loop.
 */
IDF_CPP_EXPORT class DefaultEventLoop {
public:
    DefaultEventLoop() = delete;

    /// Creates the default loop; fails with `Error::invalid_state()` if already created.
    [[nodiscard]] static core::Status create() noexcept;

    /// Idempotent creation: succeeds whether newly created or already active.
    [[nodiscard]] static core::Status ensure_created() noexcept;

    /// Destroys the default loop; fails with `Error::invalid_state()` if subscriptions remain active.
    [[nodiscard]] static core::Status destroy() noexcept;

    [[nodiscard]] static EventLoopView view() noexcept;
    [[nodiscard]] static bool has_active_subscriptions() noexcept;
    [[nodiscard]] static uint32_t active_subscriptions() noexcept;
};

/**
 * @brief Move-only RAII lifetime guard owning creation/destruction of the default event loop.
 *
 * Asserts `!DefaultEventLoop::has_active_subscriptions()` on automatic destruction if active;
 * call `close()` for non-asserting checked teardown.
 */
IDF_CPP_EXPORT class [[nodiscard]] ScopedDefaultEventLoop {
public:
    ScopedDefaultEventLoop() noexcept = default;

    ScopedDefaultEventLoop(const ScopedDefaultEventLoop &) =
        delete("ScopedDefaultEventLoop is move-only");
    ScopedDefaultEventLoop &operator=(const ScopedDefaultEventLoop &) =
        delete("ScopedDefaultEventLoop is move-only");

    ScopedDefaultEventLoop(ScopedDefaultEventLoop &&other) noexcept
        : owns_(std::exchange(other.owns_, false)) {}

    ScopedDefaultEventLoop &operator=(ScopedDefaultEventLoop &&other) noexcept;
    ~ScopedDefaultEventLoop() noexcept;

    [[nodiscard]] static core::Result<ScopedDefaultEventLoop> create() noexcept;

    [[nodiscard]] bool is_active() const noexcept { return owns_; }
    [[nodiscard]] explicit operator bool() const noexcept { return owns_; }

    [[nodiscard]] EventLoopView view() const noexcept {
        return owns_ ? DefaultEventLoop::view() : EventLoopView{};
    }

    [[nodiscard]] core::Status close() noexcept;
    void release() noexcept { owns_ = false; }

private:
    explicit ScopedDefaultEventLoop(bool owns) noexcept : owns_(owns) {}

    bool owns_{false};
};

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

/// Dumps profiling statistics for all loops (`esp_event_dump`); no-op unless `kProfilingEnabled`.
IDF_CPP_EXPORT [[nodiscard]] core::Status dump(FILE *stream = stdout) noexcept;

} // namespace idf_cpp::event
