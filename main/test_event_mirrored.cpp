// Leg 3 Independent Blind Test Mirror (ADR-007) — C02B esp_event (`idf_cpp_event`)
//
// Mirrored Coverage Mapping (59 / 59 active S0-compatible esp_event TEST_CASEs):
// +--------+------------------------------------------+-----------------------------------------------------------------------+--------------------------------------------------+
// | ID     | Original ESP-IDF v6.1 Source             | Mirrored C++26 TEST_CASE / Static Proof                               | Tags                                             |
// +--------+------------------------------------------+-----------------------------------------------------------------------+--------------------------------------------------+
// | TC-001 | test_event_common.cpp:67                 | EventLoop lifecycle without and with task                             | [event][S0][QEMU][TC-001][TC-002]                |
// | TC-002 | test_event_common.cpp:77                 | EventLoop lifecycle without and with task                             | [event][S0][QEMU][TC-001][TC-002]                |
// | TC-003 | test_event_common.cpp:86                 | EventLoop queue capacity, timeout, and empty run                      | [event][S0][QEMU][TC-003][TC-004][TC-005]        |
// | TC-004 | test_event_common.cpp:104                | EventLoop queue capacity, timeout, and empty run                      | [event][S0][QEMU][TC-003][TC-004][TC-005]        |
// | TC-005 | test_event_common.cpp:116                | EventLoop queue capacity, timeout, and empty run                      | [event][S0][QEMU][TC-003][TC-004][TC-005]        |
// | TC-006 | test_event_common.cpp:131                | Event handler registration basics and multiple instances              | [event][S0][QEMU][TC-006][TC-007][TC-008]        |
// | TC-007 | test_event_common.cpp:154                | Event handler registration basics and multiple instances              | [event][S0][QEMU][TC-006][TC-007][TC-008]        |
// | TC-008 | test_event_common.cpp:186                | Event handler registration basics and multiple instances              | [event][S0][QEMU][TC-006][TC-007][TC-008]        |
// | TC-009 | test_event_common.cpp:215                | Compile-time static_assert + wildcard/specific matching               | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-010 | test_event_common.cpp:241                | Wildcard ANY_BASE/ANY_ID and specific event matching                  | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-011 | test_event_common.cpp:273                | Wildcard ANY_BASE/ANY_ID and specific event matching                  | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-012 | test_event_common.cpp:302                | Wildcard ANY_BASE/ANY_ID and specific event matching                  | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-013 | test_event_common.cpp:331                | Wildcard ANY_BASE/ANY_ID and specific event matching                  | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-014 | test_event_common.cpp:358                | Wildcard ANY_BASE/ANY_ID and specific event matching                  | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-015 | test_event_common.cpp:387                | Wildcard ANY_BASE/ANY_ID and specific event matching                  | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-016 | test_event_common.cpp:414                | Wildcard ANY_BASE/ANY_ID and specific event matching                  | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-017 | test_event_common.cpp:441                | Compile-time static_assert rejecting ANY_ID/ANY_BASE post             | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-018 | test_event_common.cpp:484                | Multiple registrations across loop/base/ID levels                     | [event][S0][QEMU][TC-009]..[TC-018]              |
// | TC-019 | test_event_common.cpp:552                | Compile-time static_assert + RAII unregistration isolation            | [event][S0][QEMU][TC-019]..[TC-025]              |
// | TC-020 | test_event_common.cpp:567                | Compile-time static_assert + empty EventSubscription reset            | [event][S0][QEMU][TC-019]..[TC-025]              |
// | TC-021 | test_event_common.cpp:578                | RAII EventSubscription unregistration and isolation                   | [event][S0][QEMU][TC-019]..[TC-025]              |
// | TC-022 | test_event_common.cpp:628                | RAII EventSubscription unregistration and isolation                   | [event][S0][QEMU][TC-019]..[TC-025]              |
// | TC-023 | test_event_common.cpp:684                | RAII EventSubscription unregistration and isolation                   | [event][S0][QEMU][TC-019]..[TC-025]              |
// | TC-024 | test_event_common.cpp:734                | RAII EventSubscription unregistration and isolation                   | [event][S0][QEMU][TC-019]..[TC-025]              |
// | TC-025 | test_event_common.cpp:766                | RAII EventSubscription unregistration and isolation                   | [event][S0][QEMU][TC-019]..[TC-025]              |
// | TC-026 | test_event_common.cpp:823                | Handler self-unregistration and UAF safety                            | [event][S0][QEMU][TC-026][TC-027]                |
// | TC-027 | test_event_common.cpp:867                | Handler self-unregistration and UAF safety                            | [event][S0][QEMU][TC-026][TC-027]                |
// | TC-028 | test_event_common.cpp:948                | Ordered dispatch across ID, base, and loop levels                     | [event][S0][QEMU][TC-028][TC-029][TC-030]        |
// | TC-029 | test_event_common.cpp:992                | Ordered dispatch across ID, base, and loop levels                     | [event][S0][QEMU][TC-028][TC-029][TC-030]        |
// | TC-030 | test_event_common.cpp:1036               | Ordered dispatch across ID, base, and loop levels                     | [event][S0][QEMU][TC-028][TC-029][TC-030]        |
// | TC-031 | test_event_common.cpp:1091               | Nested loop creation and posting from handlers                        | [event][S0][QEMU][TC-031][TC-032][TC-033][TC-034]|
// | TC-032 | test_event_common.cpp:1126               | Nested loop creation and posting from handlers                        | [event][S0][QEMU][TC-031][TC-032][TC-033][TC-034]|
// | TC-033 | test_event_common.cpp:1156               | Nested loop creation and posting from handlers                        | [event][S0][QEMU][TC-031][TC-032][TC-033][TC-034]|
// | TC-034 | test_event_common.cpp:1201               | Nested loop creation and posting from handlers                        | [event][S0][QEMU][TC-031][TC-032][TC-033][TC-034]|
// | TC-035 | test_event_common.cpp:1253               | Concurrent post while handler is executing (task vs taskless)         | [event][S0][QEMU][TC-035][TC-036]                |
// | TC-036 | test_event_common.cpp:1312               | Concurrent post while handler is executing (task vs taskless)         | [event][S0][QEMU][TC-035][TC-036]                |
// | TC-037 | test_event_common.cpp:1388               | Payload marshalling, copy-on-post, and alignof > 4 payloads           | [event][S0][QEMU][TC-037]..[TC-042]              |
// | TC-038 | test_event_common.cpp:1405               | Payload marshalling, copy-on-post, and alignof > 4 payloads           | [event][S0][QEMU][TC-037]..[TC-042]              |
// | TC-039 | test_event_common.cpp:1429               | Payload marshalling, copy-on-post, and alignof > 4 payloads           | [event][S0][QEMU][TC-037]..[TC-042]              |
// | TC-040 | test_event_common.cpp:1457               | Payload marshalling, copy-on-post, and alignof > 4 payloads           | [event][S0][QEMU][TC-037]..[TC-042]              |
// | TC-041 | test_event_common.cpp:1481               | Payload marshalling, copy-on-post, and alignof > 4 payloads           | [event][S0][QEMU][TC-037]..[TC-042]              |
// | TC-042 | test_event_common.cpp:1509               | Payload marshalling, copy-on-post, and alignof > 4 payloads           | [event][S0][QEMU][TC-037]..[TC-042]              |
// | TC-043 | test_event_common.cpp:1535               | DefaultEventLoop, EventLoopView{}, and ScopedDefaultEventLoop         | [event][S0][QEMU][TC-043][TC-044][TC-045][TC-046]|
// | TC-044 | test_event_common.cpp:1545               | DefaultEventLoop, EventLoopView{}, and ScopedDefaultEventLoop         | [event][S0][QEMU][TC-043][TC-044][TC-045][TC-046]|
// | TC-045 | test_event_common.cpp:1552               | DefaultEventLoop, EventLoopView{}, and ScopedDefaultEventLoop         | [event][S0][QEMU][TC-043][TC-044][TC-045][TC-046]|
// | TC-046 | test_event_common.cpp:1583               | DefaultEventLoop, EventLoopView{}, and ScopedDefaultEventLoop         | [event][S0][QEMU][TC-043][TC-044][TC-045][TC-046]|
// | TC-047 | test_event_common.cpp:1625               | Profiling dump and self-unregistered non-reinvocation                 | [event][S0][QEMU][TC-047][TC-048][TC-049]        |
// | TC-048 | test_event_common.cpp:1673               | Profiling dump and self-unregistered non-reinvocation                 | [event][S0][QEMU][TC-047][TC-048][TC-049]        |
// | TC-049 | test_event_common.cpp:1721               | Profiling dump and self-unregistered non-reinvocation                 | [event][S0][QEMU][TC-047][TC-048][TC-049]        |
// | TC-050 | test_event_target.c:173                  | Run duration exit, simultaneous subscribe, and simultaneous post      | [event][S0][QEMU][TC-050][TC-051][TC-052][TC-053]|
// | TC-051 | test_event_target.c:238                  | Run duration exit, simultaneous subscribe, and simultaneous post      | [event][S0][QEMU][TC-050][TC-051][TC-052][TC-053]|
// | TC-052 | test_event_target.c:359                  | Run duration exit, simultaneous subscribe, and simultaneous post      | [event][S0][QEMU][TC-050][TC-051][TC-052][TC-053]|
// | TC-053 | test_event_target.c:434                  | Run duration exit, simultaneous subscribe, and simultaneous post      | [event][S0][QEMU][TC-050][TC-051][TC-052][TC-053]|
// | TC-054 | test_event_target.c:642                  | Event loop dispatch throughput benchmark (dedicated and manual)       | [event][S0][QEMU][TC-054][TC-055]                |
// | TC-055 | test_event_target.c:647                  | Event loop dispatch throughput benchmark (dedicated and manual)       | [event][S0][QEMU][TC-054][TC-055]                |
// | TC-056 | test_event_target.c:653                  | ISR posting semantics, static bounds, and GPTimer ISR integration     | [event][S0][QEMU][TC-056][TC-057][TC-058]        |
// | TC-057 | test_event_target.c:675                  | ISR posting semantics, static bounds, and GPTimer ISR integration     | [event][S0][QEMU][TC-056][TC-057][TC-058]        |
// | TC-058 | test_event_target.c:719                  | ISR posting semantics, static bounds, and GPTimer ISR integration     | [event][S0][QEMU][TC-056][TC-057][TC-058]        |
// | TC-059 | test_event_target.c:767                  | Event loop external RAM allocation                                    | [event][S0][QEMU][TC-059]                        |
// +--------+------------------------------------------+-----------------------------------------------------------------------+--------------------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <type_traits>
#include <utility>

#include "driver/gptimer.h"
#include "esp_event_base.h"
#include "esp_timer.h"
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/event/event.hpp"
#include "sdkconfig.h"
#include "soc/soc_caps.h"
#include "unity.h"

#if defined(CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM) && (CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM) && \
    defined(CONFIG_SPIRAM) && (CONFIG_SPIRAM)
#include "esp_memory_utils.h"
#endif

namespace {

// ---------------------------------------------------------------------------
// Typed Event Descriptors & Fixtures
// ---------------------------------------------------------------------------

using Base1 = idf_cpp::EventBaseStorage<"TEST_BASE1">;
using Base2 = idf_cpp::EventBaseStorage<"TEST_BASE2">;

using Base1Ev1 = idf_cpp::EventTag<"TEST_BASE1", 0>;
using Base1Ev2 = idf_cpp::EventTag<"TEST_BASE1", 1>;
using Base2Ev1 = idf_cpp::EventTag<"TEST_BASE2", 0>;
using Base2Ev2 = idf_cpp::EventTag<"TEST_BASE2", 1>;

using Base1U8Ev = idf_cpp::EventTag<"TEST_BASE1", 10, uint8_t>;
using Base2U8Ev = idf_cpp::EventTag<"TEST_BASE2", 10, uint8_t>;
using Base1Bytes16Ev = idf_cpp::EventTag<"TEST_BASE1", 11, std::array<uint8_t, 16>>;
using Base1IntEv = idf_cpp::EventTag<"TEST_BASE1", 12, int>;

struct alignas(16) Aligned16Payload {
    uint64_t hi{0};
    uint64_t lo{0};
};
static_assert(alignof(Aligned16Payload) > 4U, "Payload must require >4B alignment");
using Base1Aligned16Ev = idf_cpp::EventTag<"TEST_BASE1", 13, Aligned16Payload>;

struct LargeNonIsrPayload {
    std::array<uint8_t, 32> bytes{};
};
using Base1LargeEv = idf_cpp::EventTag<"TEST_BASE1", 14, LargeNonIsrPayload>;

struct AnyIdVoidTag {
    using Payload = void;
    static constexpr int32_t kId = ESP_EVENT_ANY_ID;
    static constexpr const char *base() noexcept { return Base1::base(); }
};

struct AnyIdIntTag {
    using Payload = int;
    static constexpr int32_t kId = ESP_EVENT_ANY_ID;
    static constexpr const char *base() noexcept { return Base1::base(); }
};

struct BadNullBaseTag {
    using Payload = void;
    static constexpr int32_t kId = 0;
    static constexpr const char *base() noexcept { return nullptr; }
};

struct NonTrivialPayload {
    ~NonTrivialPayload() {} // NOLINT(modernize-use-equals-default)
    int x{0};
};

struct PolyPayload {
    virtual ~PolyPayload() = default;
    int x{0};
};

// ---------------------------------------------------------------------------
// Compile-Time Contract & Invalid-Arg/State Elimination Proofs
// ---------------------------------------------------------------------------

// Non-copyable RAII ownership; copyable non-owning EventLoopView; non-constructible DefaultEventLoop
static_assert(!std::is_copy_constructible_v<idf_cpp::event::EventSubscription>);
static_assert(!std::is_copy_assignable_v<idf_cpp::event::EventSubscription>);
static_assert(std::is_move_constructible_v<idf_cpp::event::EventSubscription>);
static_assert(std::is_move_assignable_v<idf_cpp::event::EventSubscription>);

static_assert(!std::is_copy_constructible_v<idf_cpp::event::EventLoop>);
static_assert(!std::is_copy_assignable_v<idf_cpp::event::EventLoop>);
static_assert(std::is_move_constructible_v<idf_cpp::event::EventLoop>);
static_assert(std::is_move_assignable_v<idf_cpp::event::EventLoop>);

static_assert(!std::is_copy_constructible_v<idf_cpp::event::ScopedDefaultEventLoop>);
static_assert(!std::is_copy_assignable_v<idf_cpp::event::ScopedDefaultEventLoop>);
static_assert(std::is_move_constructible_v<idf_cpp::event::ScopedDefaultEventLoop>);
static_assert(std::is_move_assignable_v<idf_cpp::event::ScopedDefaultEventLoop>);

static_assert(std::is_copy_constructible_v<idf_cpp::event::EventLoopView>);
static_assert(std::is_copy_assignable_v<idf_cpp::event::EventLoopView>);
static_assert(!std::is_default_constructible_v<idf_cpp::event::DefaultEventLoop>);

// EventSubscription exposes no .release() so ParentAnchor child tracking cannot leak
template <typename S>
concept CanReleaseSubscription = requires(S &sub) { sub.release(); };
static_assert(!CanReleaseSubscription<idf_cpp::event::EventSubscription>);

// TC-009: Compile-time elimination of (ESP_EVENT_ANY_BASE, specific_id) and ANY_ID on subscribe<E>
template <typename Loop, typename Ev>
concept CanSubscribeVoid = requires(const Loop &loop, idf_cpp::TaskCallback<void()> cb) {
    loop.template subscribe<Ev>(std::move(cb));
};
template <typename Loop, typename Ev>
concept CanSubscribeInt = requires(const Loop &loop, idf_cpp::TaskCallback<void(const int &)> cb) {
    loop.template subscribe<Ev>(std::move(cb));
};
template <typename Loop, typename Base>
concept CanSubscribeBaseWithId =
    requires(const Loop &loop, idf_cpp::TaskCallback<void(int32_t, const void *)> cb) {
        loop.template subscribe_base<Base>(0, std::move(cb));
    };
template <typename Loop>
concept CanSubscribeAnyWithBase = requires(
    const Loop &loop, idf_cpp::TaskCallback<void(esp_event_base_t, int32_t, const void *)> cb) {
    loop.subscribe_any(Base1::base(), std::move(cb));
};
template <typename Loop>
concept CanSubscribeAnyWithId = requires(
    const Loop &loop, idf_cpp::TaskCallback<void(esp_event_base_t, int32_t, const void *)> cb) {
    loop.subscribe_any(0, std::move(cb));
};

static_assert(!CanSubscribeVoid<idf_cpp::event::EventLoop, AnyIdVoidTag>);
static_assert(!CanSubscribeInt<idf_cpp::event::EventLoopView, AnyIdIntTag>);
static_assert(!CanSubscribeBaseWithId<idf_cpp::event::EventLoop, Base1>);
static_assert(!CanSubscribeAnyWithBase<idf_cpp::event::EventLoop>);
static_assert(!CanSubscribeAnyWithId<idf_cpp::event::EventLoop>);
static_assert(!CanSubscribeAnyWithId<idf_cpp::event::EventLoopView>);

// TC-017: Compile-time elimination of posting ESP_EVENT_ANY_ID / ESP_EVENT_ANY_BASE
template <typename Loop, typename Ev>
concept CanPostVoid = requires(const Loop &loop) { loop.template post<Ev>(); };
template <typename Loop, typename Ev>
concept CanPostInt = requires(const Loop &loop, const int &val) { loop.template post<Ev>(val); };

static_assert(!CanPostVoid<idf_cpp::event::EventLoop, AnyIdVoidTag>);
static_assert(!CanPostInt<idf_cpp::event::EventLoop, AnyIdIntTag>);
static_assert(!CanPostVoid<idf_cpp::event::EventLoopView, AnyIdVoidTag>);
static_assert(!CanPostInt<idf_cpp::event::EventLoopView, AnyIdIntTag>);

// TC-019 / TC-020: No raw unregister(base, id) or unregister(nullptr) C APIs exist
template <typename Loop>
concept CanRawUnregister = requires(const Loop &loop) { loop.unregister(); };

static_assert(!CanRawUnregister<idf_cpp::event::EventLoop>);
static_assert(!CanRawUnregister<idf_cpp::event::EventLoopView>);

// EventPayload concept rejects non-trivially-copyable and polymorphic payloads
static_assert(!idf_cpp::EventPayload<NonTrivialPayload>);
static_assert(!idf_cpp::EventPayload<PolyPayload>);
static_assert(idf_cpp::EventPayload<Aligned16Payload>);

// Compile-time ISR posting safety proofs (IsrContext requirement + payload ceiling)
template <typename Ctx>
concept CanDefaultConstructIsrCtx = requires { Ctx{}; };
static_assert(!CanDefaultConstructIsrCtx<idf_cpp::IsrContext>);

#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
struct OversizedIsrPayload {
    std::array<uint8_t, idf_cpp::event::kMaxIsrPayloadSize + 1U> bytes{};
};
using OversizedIsrEv = idf_cpp::EventTag<"TEST_BASE1", 99, OversizedIsrPayload>;

template <typename Loop, typename Ev>
concept CanPostIsrVoidNoCtx = requires(const Loop &loop) { loop.template post_from_isr<Ev>(); };
template <typename Loop, typename Ev>
concept CanPostIsrIntNoCtx =
    requires(const Loop &loop, const int &val) { loop.template post_from_isr<Ev>(val); };
template <typename Loop, typename Ev, typename P>
concept CanPostIsrPayload =
    requires(const Loop &loop, idf_cpp::IsrContext ctx, const P &p) {
        loop.template post_from_isr<Ev>(ctx, p);
    };
template <typename Loop, typename Ev>
concept CanPostIsrVoidWithCtx =
    requires(const Loop &loop, idf_cpp::IsrContext ctx) { loop.template post_from_isr<Ev>(ctx); };

static_assert(!CanPostIsrVoidNoCtx<idf_cpp::event::EventLoop, Base1Ev1>);
static_assert(!CanPostIsrIntNoCtx<idf_cpp::event::EventLoop, Base1IntEv>);
static_assert(!CanPostIsrVoidNoCtx<idf_cpp::event::EventLoopView, Base1Ev1>);
static_assert(!CanPostIsrPayload<idf_cpp::event::EventLoop, OversizedIsrEv, OversizedIsrPayload>);
static_assert(!CanPostIsrPayload<idf_cpp::event::EventLoopView, OversizedIsrEv, OversizedIsrPayload>);
static_assert(!CanPostIsrVoidWithCtx<idf_cpp::event::EventLoop, AnyIdVoidTag>);
#endif // CONFIG_ESP_EVENT_POST_FROM_ISR

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

constexpr std::chrono::milliseconds kZeroDelay{0};

UBaseType_t test_task_prio() noexcept {
    return uxTaskPriorityGet(nullptr);
}

uint8_t other_core_id() noexcept {
    return static_cast<uint8_t>((xPortGetCoreID() + 1) % CONFIG_FREERTOS_NUMBER_OF_CORES);
}

idf_cpp::event::EventLoopConfig make_taskless_cfg(int32_t queue_size = 32) noexcept {
    return idf_cpp::event::EventLoopConfig{
        .queue_size = queue_size,
        .task_name = std::nullopt,
        .task_priority = test_task_prio(),
        .task_stack_size = 3072U,
        .task_core_id = std::nullopt,
    };
}

idf_cpp::event::EventLoopConfig make_task_cfg(int32_t queue_size = 32) noexcept {
    return idf_cpp::event::EventLoopConfig{
        .queue_size = queue_size,
        .task_name = idf_cpp::zstring_view{"evt_test_loop"},
        .task_priority = test_task_prio(),
        .task_stack_size = 3072U,
        .task_core_id = other_core_id(),
    };
}

void wait_sem_taken_by_handler(SemaphoreHandle_t sem) noexcept {
    while (xSemaphoreTake(sem, 1) == pdTRUE) {
        xSemaphoreGive(sem);
        vTaskDelay(2);
    }
}

struct TaskPostArgs {
    idf_cpp::event::EventLoopView view{};
    int32_t count{0};
    bool post_forever{false};
    std::atomic<bool> stop{false};
    SemaphoreHandle_t start{nullptr};
    SemaphoreHandle_t done{nullptr};
    bool all_ok{true};
};

void post_worker_task(void *raw) {
    auto *args = static_cast<TaskPostArgs *>(raw);
    xSemaphoreTake(args->start, portMAX_DELAY);

    if (args->post_forever) {
        while (!args->stop.load(std::memory_order_acquire)) {
            if (!args->view.post<Base1Ev1>(std::chrono::milliseconds{10}).has_value()) {
                // Queue full while main task is not draining; yield and retry.
            }
            vTaskDelay(1);
        }
    } else {
        for (int32_t i = 0; i < args->count; ++i) {
            if (!args->view.post<Base1Ev1>().has_value()) {
                args->all_ok = false;
            }
            vTaskDelay(1);
        }
    }

    xSemaphoreGive(args->done);
    vTaskDelete(nullptr);
}

struct TaskManualRunArgs {
    idf_cpp::event::EventLoop *loop{nullptr};
    SemaphoreHandle_t start{nullptr};
    SemaphoreHandle_t done{nullptr};
    std::atomic<bool> stop{false};
};

void manual_run_worker_task(void *raw) {
    auto *args = static_cast<TaskManualRunArgs *>(raw);
    xSemaphoreTake(args->start, portMAX_DELAY);

    while (!args->stop.load(std::memory_order_acquire)) {
        if (!args->loop->run(std::chrono::milliseconds{20}).has_value()) {
            break;
        }
    }

    xSemaphoreGive(args->done);
    vTaskDelete(nullptr);
}

struct ConcurrentSubArgs {
    idf_cpp::event::EventLoopView view{};
    SemaphoreHandle_t start{nullptr};
    SemaphoreHandle_t phase1_done{nullptr};
    SemaphoreHandle_t proceed_unreg{nullptr};
    SemaphoreHandle_t done{nullptr};
    std::array<idf_cpp::event::EventSubscription, 5> subs{};
    bool all_ok{true};
};

void concurrent_sub_worker_task(void *raw) {
    auto *args = static_cast<ConcurrentSubArgs *>(raw);
    xSemaphoreTake(args->start, portMAX_DELAY);

    for (auto &sub : args->subs) {
        auto res = args->view.subscribe<Base1Ev1>([]() {});
        if (!res.has_value()) {
            args->all_ok = false;
        } else {
            sub = std::move(*res);
        }
        vTaskDelay(1);
    }

    xSemaphoreGive(args->phase1_done);
    xSemaphoreTake(args->proceed_unreg, portMAX_DELAY);

    for (auto &sub : args->subs) {
        sub.reset();
        vTaskDelay(1);
    }

    xSemaphoreGive(args->done);
    vTaskDelete(nullptr);
}

#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR) && \
    defined(SOC_GPTIMER_SUPPORTED) && (SOC_GPTIMER_SUPPORTED)
struct GptimerIsrCtx {
    int payload_val{0};
    bool post_ok{false};
};

bool IRAM_ATTR on_gptimer_alarm_post_event(gptimer_handle_t timer,
                                           const gptimer_alarm_event_data_t *edata,
                                           void *user_ctx) {
    (void)edata;
    auto *ctx_data = static_cast<GptimerIsrCtx *>(user_ctx);
    gptimer_stop(timer);

    idf_cpp::IsrYieldToken yield_token{};
    const idf_cpp::IsrContext isr_ctx{yield_token};
    const idf_cpp::Status st =
        idf_cpp::event::DefaultEventLoop::view().post_from_isr<Base1IntEv>(isr_ctx, ctx_data->payload_val);
    ctx_data->post_ok = st.has_value();
    return yield_token.yield_requested();
}
#endif

} // namespace

// ===========================================================================
// TC-001..TC-002: EventLoop lifecycle without and with task + close() guard
// ===========================================================================
TEST_CASE("event loop lifecycle without and with task [TC-001][TC-002]",
          "[event][S0][QEMU][TC-001][TC-002]") {
    // TC-001: Taskless loop create and close
    {
        auto res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
        TEST_ASSERT_TRUE(res.has_value());
        TEST_ASSERT_TRUE(res->is_valid());
        TEST_ASSERT_TRUE(static_cast<bool>(*res));
        TEST_ASSERT_NOT_NULL(res->native_handle());
        TEST_ASSERT_FALSE(res->has_active_subscriptions());

        const idf_cpp::Status closed = res->close();
        TEST_ASSERT_TRUE(closed.has_value());
        TEST_ASSERT_FALSE(res->is_valid());

        // Closing an already-closed loop returns Error::invalid_state()
        const idf_cpp::Status double_close = res->close();
        TEST_ASSERT_FALSE(double_close.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), double_close.error().code());
    }

    // TC-002: Dedicated-task loop create, move, and close + active-subscription close guard
    {
        auto res = idf_cpp::event::EventLoop::create(make_task_cfg());
        TEST_ASSERT_TRUE(res.has_value());
        idf_cpp::event::EventLoop moved_loop = std::move(*res);
        TEST_ASSERT_FALSE(res->is_valid());
        TEST_ASSERT_TRUE(moved_loop.is_valid());

        auto sub_res = moved_loop.subscribe<Base1Ev1>([]() {});
        TEST_ASSERT_TRUE(sub_res.has_value());
        TEST_ASSERT_TRUE(moved_loop.has_active_subscriptions());
        TEST_ASSERT_EQUAL_UINT32(1U, moved_loop.active_subscriptions());

        // close() with active subscriptions returns Error::invalid_state() and keeps loop intact
        const idf_cpp::Status blocked_close = moved_loop.close();
        TEST_ASSERT_FALSE(blocked_close.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), blocked_close.error().code());
        TEST_ASSERT_TRUE(moved_loop.is_valid());

        sub_res->reset();
        TEST_ASSERT_FALSE(moved_loop.has_active_subscriptions());
        TEST_ASSERT_TRUE(moved_loop.close().has_value());
    }
}

// ===========================================================================
// TC-003..TC-005: Queue capacity, full queue timeout, and run without handlers
// ===========================================================================
TEST_CASE("event loop queue capacity, timeout, and empty run [TC-003][TC-004][TC-005]",
          "[event][S0][QEMU][TC-003][TC-004][TC-005]") {
    // TC-003: Post up to max queue_size (2)
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg(2));
        TEST_ASSERT_TRUE(loop_res.has_value());
        TEST_ASSERT_TRUE(loop_res->post<Base1Ev1>(std::chrono::milliseconds{10}).has_value());
        TEST_ASSERT_TRUE(loop_res->post<Base1Ev1>(std::chrono::milliseconds{10}).has_value());
        TEST_ASSERT_TRUE(loop_res->close().has_value());
    }

    // TC-004: Posting to full queue (queue_size=1) returns Error::timeout()
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg(1));
        TEST_ASSERT_TRUE(loop_res.has_value());
        TEST_ASSERT_TRUE(loop_res->post<Base1Ev1>(kZeroDelay).has_value());

        const idf_cpp::Status full_0 = loop_res->post<Base1Ev1>(kZeroDelay);
        TEST_ASSERT_FALSE(full_0.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::timeout().code(), full_0.error().code());

        const idf_cpp::Status full_10 = loop_res->post<Base1Ev1>(std::chrono::milliseconds{10});
        TEST_ASSERT_FALSE(full_10.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::timeout().code(), full_10.error().code());
        TEST_ASSERT_TRUE(loop_res->close().has_value());
    }

    // TC-005: Post and run without registered handlers
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg(4));
        TEST_ASSERT_TRUE(loop_res.has_value());
        TEST_ASSERT_TRUE(loop_res->post<Base1Ev1>(std::chrono::milliseconds{10}).has_value());
        TEST_ASSERT_TRUE(loop_res->run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(loop_res->close().has_value());
    }
}

// ===========================================================================
// TC-006..TC-008: Registration basics, replacement, and multiple instances
// ===========================================================================
TEST_CASE("event handler registration basics and multiple instances [TC-006][TC-007][TC-008]",
          "[event][S0][QEMU][TC-006][TC-007][TC-008]") {
    auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
    TEST_ASSERT_TRUE(loop_res.has_value());
    idf_cpp::event::EventLoop loop = std::move(*loop_res);

    // Reject empty callback and null base
    const auto empty_cb_res = loop.subscribe<Base1Ev1>(idf_cpp::TaskCallback<void()>{});
    TEST_ASSERT_FALSE(empty_cb_res.has_value());
    TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), empty_cb_res.error().code());

    const auto null_base_res = loop.subscribe<BadNullBaseTag>([]() {});
    TEST_ASSERT_FALSE(null_base_res.has_value());
    TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), null_base_res.error().code());

    // TC-006: Register handler instance and dispatch
    {
        int count = 0;
        auto sub = loop.subscribe<Base1Ev1>([&count]() { ++count; });
        TEST_ASSERT_TRUE(sub.has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, count);
    }

    // TC-007: Re-subscribing by replacing EventSubscription updates callback/context cleanly
    {
        int count_first = 0;
        int count_second = 0;
        auto sub_res = loop.subscribe_any([&count_first](esp_event_base_t, int32_t, const void *) {
            ++count_first;
        });
        TEST_ASSERT_TRUE(sub_res.has_value());
        idf_cpp::event::EventSubscription sub = std::move(*sub_res);

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, count_first);

        auto sub2_res = loop.subscribe_any([&count_second](esp_event_base_t, int32_t, const void *) {
            ++count_second;
        });
        TEST_ASSERT_TRUE(sub2_res.has_value());
        sub = std::move(*sub2_res);

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, count_first);
        TEST_ASSERT_EQUAL(1, count_second);
    }

    // TC-008: Two simultaneous subscriptions on subscribe_any both fire
    {
        int count_1 = 0;
        int count_2 = 0;
        auto sub1 = loop.subscribe_any([&count_1](esp_event_base_t, int32_t, const void *) {
            ++count_1;
        });
        auto sub2 = loop.subscribe_any([&count_2](esp_event_base_t, int32_t, const void *) {
            ++count_2;
        });
        TEST_ASSERT_TRUE(sub1.has_value());
        TEST_ASSERT_TRUE(sub2.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>(std::chrono::milliseconds{10}).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, count_1);
        TEST_ASSERT_EQUAL(1, count_2);
    }

    TEST_ASSERT_TRUE(loop.close().has_value());
}

// ===========================================================================
// TC-009..TC-018: Wildcard matching, specific matching, and multi-level dispatch
// ===========================================================================
TEST_CASE("event wildcard and specific matching rules [TC-009][TC-010][TC-011][TC-012][TC-013]"
          "[TC-014][TC-015][TC-016][TC-017][TC-018]",
          "[event][S0][QEMU][TC-009][TC-010][TC-011][TC-012][TC-013][TC-014][TC-015][TC-016]"
          "[TC-017][TC-018]") {
    auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
    TEST_ASSERT_TRUE(loop_res.has_value());
    idf_cpp::event::EventLoop loop = std::move(*loop_res);

    // TC-009 & TC-017 compile-time proofs verified via static_assert above;
    // confirm runtime null-base guard on subscribe/post/post_from_isr leaves counters unchanged
    {
        int any_cnt = 0;
        int base_cnt = 0;
        int id_cnt = 0;
        auto s_any = loop.subscribe_any([&any_cnt](esp_event_base_t, int32_t, const void *) {
            ++any_cnt;
        });
        auto s_base = loop.subscribe_base<Base1>([&base_cnt](int32_t, const void *) {
            ++base_cnt;
        });
        auto s_id = loop.subscribe<Base1Ev1>([&id_cnt]() { ++id_cnt; });
        TEST_ASSERT_TRUE(s_any.has_value() && s_base.has_value() && s_id.has_value());

        const auto bad_sub = loop.subscribe<BadNullBaseTag>([]() {});
        TEST_ASSERT_FALSE(bad_sub.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), bad_sub.error().code());

        const idf_cpp::Status bad_post = loop.post<BadNullBaseTag>();
        TEST_ASSERT_FALSE(bad_post.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), bad_post.error().code());

        const idf_cpp::Status bad_view_post = loop.view().post<BadNullBaseTag>();
        TEST_ASSERT_FALSE(bad_view_post.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), bad_view_post.error().code());

#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
        idf_cpp::IsrYieldToken yield_tok{};
        const idf_cpp::IsrContext isr_ctx{yield_tok};
        const idf_cpp::Status bad_isr_post = loop.post_from_isr<BadNullBaseTag>(isr_ctx);
        TEST_ASSERT_FALSE(bad_isr_post.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), bad_isr_post.error().code());
#endif

        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(0, any_cnt);
        TEST_ASSERT_EQUAL(0, base_cnt);
        TEST_ASSERT_EQUAL(0, id_cnt);
    }

    // TC-010: ANY_BASE + ANY_ID always called across 2 bases x 2 IDs
    {
        int count_a = 0;
        int count_b = 0;
        auto sub_a = loop.subscribe_any([&count_a](esp_event_base_t, int32_t, const void *) {
            ++count_a;
        });
        auto sub_b = loop.subscribe_any([&count_b](esp_event_base_t, int32_t, const void *) {
            ++count_b;
        });
        TEST_ASSERT_TRUE(sub_a.has_value());
        TEST_ASSERT_TRUE(sub_b.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev2>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base2Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base2Ev2>().has_value());
        for (int i = 0; i < 4; ++i) {
            TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        }
        TEST_ASSERT_EQUAL(4, count_a);
        TEST_ASSERT_EQUAL(4, count_b);
    }

    // TC-011: ANY_ID not called from wrong base
    {
        int count = 0;
        auto sub = loop.subscribe_base<Base1>([&count](int32_t, const void *) { ++count; });
        TEST_ASSERT_TRUE(sub.has_value());

        TEST_ASSERT_TRUE(loop.post<Base2Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base2Ev2>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(0, count);
    }

    // TC-012: ANY_ID called from correct base
    {
        int count = 0;
        auto sub = loop.subscribe_base<Base1>([&count](int32_t, const void *) { ++count; });
        TEST_ASSERT_TRUE(sub.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev2>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(2, count);
    }

    // TC-013..TC-016: Specific event matching matrix
    {
        int count = 0;
        auto sub = loop.subscribe<Base1Ev1>([&count]() { ++count; });
        TEST_ASSERT_TRUE(sub.has_value());

        // TC-013: different base + different ID
        TEST_ASSERT_TRUE(loop.post<Base2Ev2>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(0, count);

        // TC-014: different base (same/different ID)
        TEST_ASSERT_TRUE(loop.post<Base2Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base2Ev2>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(0, count);

        // TC-015: same base + incorrect ID
        TEST_ASSERT_TRUE(loop.post<Base1Ev2>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(0, count);

        // TC-016: exact match
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, count);
    }

    // TC-018: Multiple registrations at every level (7 handlers across loop/base/ID)
    {
        std::array<int, 7> counts{};
        auto s0 = loop.subscribe_any([&counts](esp_event_base_t, int32_t, const void *) {
            ++counts[0];
        });
        auto s1 = loop.subscribe_any([&counts](esp_event_base_t, int32_t, const void *) {
            ++counts[1];
        });
        auto s2 = loop.subscribe_base<Base1>([&counts](int32_t, const void *) { ++counts[2]; });
        auto s3 = loop.subscribe_base<Base1>([&counts](int32_t, const void *) { ++counts[3]; });
        auto s4 = loop.subscribe<Base1Ev1>([&counts]() { ++counts[4]; });
        auto s5 = loop.subscribe<Base1Ev1>([&counts]() { ++counts[5]; });
        auto s6 = loop.subscribe<Base1Ev1>([&counts]() { ++counts[6]; });
        TEST_ASSERT_TRUE(s0.has_value() && s1.has_value() && s2.has_value() && s3.has_value() &&
                         s4.has_value() && s5.has_value() && s6.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        for (int c : counts) {
            TEST_ASSERT_EQUAL(1, c);
        }
    }

    TEST_ASSERT_TRUE(loop.close().has_value());
}

// ===========================================================================
// TC-019..TC-025: Unregistration and isolation across levels
// ===========================================================================
TEST_CASE("event unregistration and isolation [TC-019][TC-020][TC-021][TC-022][TC-023][TC-024]"
          "[TC-025]",
          "[event][S0][QEMU][TC-019][TC-020][TC-021][TC-022][TC-023][TC-024][TC-025]") {
    auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
    TEST_ASSERT_TRUE(loop_res.has_value());
    idf_cpp::event::EventLoop loop = std::move(*loop_res);

    // TC-019 & TC-020: Empty EventSubscription reset is safe no-op; invalid unregister forms static_asserted
    {
        idf_cpp::event::EventSubscription empty_sub{};
        TEST_ASSERT_FALSE(empty_sub.is_valid());
        TEST_ASSERT_FALSE(static_cast<bool>(empty_sub));
        empty_sub.reset();
        TEST_ASSERT_FALSE(empty_sub.is_valid());
    }

    // TC-021 / TC-022: Unregistered handlers across loop/base/ID levels are not executed
    {
        int loop_cnt = 0;
        int base_cnt = 0;
        int id_cnt = 0;
        auto s_loop = loop.subscribe_any([&loop_cnt](esp_event_base_t, int32_t, const void *) {
            ++loop_cnt;
        });
        auto s_base = loop.subscribe_base<Base1>([&base_cnt](int32_t, const void *) {
            ++base_cnt;
        });
        auto s_id = loop.subscribe<Base1Ev1>([&id_cnt]() { ++id_cnt; });
        TEST_ASSERT_TRUE(s_loop.has_value() && s_base.has_value() && s_id.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, loop_cnt);
        TEST_ASSERT_EQUAL(1, base_cnt);
        TEST_ASSERT_EQUAL(1, id_cnt);

        s_loop->reset();
        s_base->reset();
        s_id->reset();
        TEST_ASSERT_EQUAL_UINT32(0U, loop.active_subscriptions());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, loop_cnt);
        TEST_ASSERT_EQUAL(1, base_cnt);
        TEST_ASSERT_EQUAL(1, id_cnt);
    }

    // TC-023: Unregistering one handler does not influence other base/ID handlers
    {
        int unreg_cnt = 0;
        int diff_base_cnt = 0;
        int diff_id_cnt = 0;
        auto s1 = loop.subscribe<Base1Ev1>([&unreg_cnt]() { ++unreg_cnt; });
        auto s2 = loop.subscribe<Base2Ev1>([&diff_base_cnt]() { ++diff_base_cnt; });
        auto s3 = loop.subscribe<Base1Ev2>([&diff_id_cnt]() { ++diff_id_cnt; });
        TEST_ASSERT_TRUE(s1.has_value() && s2.has_value() && s3.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base2Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev2>().has_value());
        for (int i = 0; i < 3; ++i) {
            TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        }
        TEST_ASSERT_EQUAL(1, unreg_cnt);
        TEST_ASSERT_EQUAL(1, diff_base_cnt);
        TEST_ASSERT_EQUAL(1, diff_id_cnt);

        s1->reset();
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base2Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev2>().has_value());
        for (int i = 0; i < 3; ++i) {
            TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        }
        TEST_ASSERT_EQUAL(1, unreg_cnt);
        TEST_ASSERT_EQUAL(2, diff_base_cnt);
        TEST_ASSERT_EQUAL(2, diff_id_cnt);
    }

    // TC-024: Unregistering ANY_ID (subscribe_base) does not affect specific ID handler
    {
        int any_id_cnt = 0;
        int spec_cnt = 0;
        auto s_base = loop.subscribe_base<Base1>([&any_id_cnt](int32_t, const void *) {
            ++any_id_cnt;
        });
        auto s_id = loop.subscribe<Base1Ev1>([&spec_cnt]() { ++spec_cnt; });
        TEST_ASSERT_TRUE(s_base.has_value() && s_id.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, any_id_cnt);
        TEST_ASSERT_EQUAL(1, spec_cnt);

        s_base->reset();
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, any_id_cnt);
        TEST_ASSERT_EQUAL(2, spec_cnt);
    }

    // TC-025: Unregistering ANY_BASE (subscribe_any) does not affect specific-base handler
    {
        int any_base_cnt = 0;
        int any_id_cnt = 0;
        auto s_any = loop.subscribe_any([&any_base_cnt](esp_event_base_t, int32_t, const void *) {
            ++any_base_cnt;
        });
        auto s_base = loop.subscribe_base<Base1>([&any_id_cnt](int32_t, const void *) {
            ++any_id_cnt;
        });
        TEST_ASSERT_TRUE(s_any.has_value() && s_base.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, any_base_cnt);
        TEST_ASSERT_EQUAL(1, any_id_cnt);

        s_any->reset();
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, any_base_cnt);
        TEST_ASSERT_EQUAL(2, any_id_cnt);
    }

    TEST_ASSERT_TRUE(loop.close().has_value());
}

// ===========================================================================
// TC-026..TC-027: Handler self-unregistration & UAF safety
// ===========================================================================
TEST_CASE("handler self-unregistration UAF safety [TC-026][TC-027]",
          "[event][S0][QEMU][TC-026][TC-027]") {
    auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
    TEST_ASSERT_TRUE(loop_res.has_value());
    idf_cpp::event::EventLoop loop = std::move(*loop_res);

    // TC-026: Handler resets its own EventSubscription during dispatch
    {
        struct SelfResetState {
            idf_cpp::event::EventSubscription sub{};
            int count{0};
        } state{};

        auto sub_res = loop.subscribe<Base1Ev1>([&state]() {
            ++state.count;
            state.sub.reset();
        });
        TEST_ASSERT_TRUE(sub_res.has_value());
        state.sub = std::move(*sub_res);

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(1, state.count);
        TEST_ASSERT_FALSE(state.sub.is_valid());
        TEST_ASSERT_FALSE(loop.has_active_subscriptions());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(std::chrono::milliseconds{10}).has_value());
        TEST_ASSERT_EQUAL(1, state.count);
    }

    // TC-027: Handler destroys optional-owned EventSubscription mid-callback while reading payload/captures
    {
        struct SelfDestroyState {
            std::optional<idf_cpp::event::EventSubscription> sub{};
            int count{0};
            int last_payload{0};
            int post_reset_sentinel{0};
        };
        auto state = std::make_unique<SelfDestroyState>();

        auto sub_res = loop.subscribe<Base1IntEv>([st = state.get()](const int &val) {
            ++st->count;
            st->sub.reset(); // Destroys EventSubscription while callback frame is still executing
            st->last_payload = val;
            st->post_reset_sentinel = 0x5A5A;
        });
        TEST_ASSERT_TRUE(sub_res.has_value());
        state->sub = std::move(*sub_res);

        TEST_ASSERT_TRUE(loop.post<Base1IntEv>(1234).has_value());
        TEST_ASSERT_TRUE(loop.run(std::chrono::milliseconds{10}).has_value());
        TEST_ASSERT_EQUAL(1, state->count);
        TEST_ASSERT_EQUAL(1234, state->last_payload);
        TEST_ASSERT_EQUAL(0x5A5A, state->post_reset_sentinel);
        TEST_ASSERT_FALSE(loop.has_active_subscriptions());

        TEST_ASSERT_TRUE(loop.post<Base1IntEv>(5678).has_value());
        TEST_ASSERT_TRUE(loop.run(std::chrono::milliseconds{10}).has_value());
        TEST_ASSERT_EQUAL(1, state->count);
        TEST_ASSERT_EQUAL(1234, state->last_payload);
    }

    TEST_ASSERT_TRUE(loop.close().has_value());
}

// ===========================================================================
// TC-028..TC-030: Handler registration order dispatch
// ===========================================================================
TEST_CASE("event handler registration order dispatch [TC-028][TC-029][TC-030]",
          "[event][S0][QEMU][TC-028][TC-029][TC-030]") {
    auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
    TEST_ASSERT_TRUE(loop_res.has_value());
    idf_cpp::event::EventLoop loop = std::move(*loop_res);

    struct OrderedData {
        std::size_t counter{0};
        std::array<std::size_t, 4> order{};
    };
    const std::array<std::size_t, 4> expected{0U, 1U, 2U, 3U};

    // TC-028: Specific ID order
    {
        OrderedData data{};
        std::array<idf_cpp::event::EventSubscription, 4> subs{};
        for (std::size_t i = 0; i < 4U; ++i) {
            auto r = loop.subscribe<Base1Ev1>([&data, i]() { data.order[i] = data.counter++; });
            TEST_ASSERT_TRUE(r.has_value());
            subs[i] = std::move(*r);
        }
        TEST_ASSERT_TRUE(idf_cpp::event::dump(stdout).has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL_UINT32_ARRAY(expected.data(), data.order.data(), 4U);
    }

    // TC-029: Specific base order
    {
        OrderedData data{};
        std::array<idf_cpp::event::EventSubscription, 4> subs{};
        for (std::size_t i = 0; i < 4U; ++i) {
            auto r = loop.subscribe_base<Base1>(
                [&data, i](int32_t, const void *) { data.order[i] = data.counter++; });
            TEST_ASSERT_TRUE(r.has_value());
            subs[i] = std::move(*r);
        }
        TEST_ASSERT_TRUE(idf_cpp::event::dump(stdout).has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL_UINT32_ARRAY(expected.data(), data.order.data(), 4U);
    }

    // TC-030: Any-base order
    {
        OrderedData data{};
        std::array<idf_cpp::event::EventSubscription, 4> subs{};
        for (std::size_t i = 0; i < 4U; ++i) {
            auto r = loop.subscribe_any([&data, i](esp_event_base_t, int32_t, const void *) {
                data.order[i] = data.counter++;
            });
            TEST_ASSERT_TRUE(r.has_value());
            subs[i] = std::move(*r);
        }
        TEST_ASSERT_TRUE(idf_cpp::event::dump(stdout).has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL_UINT32_ARRAY(expected.data(), data.order.data(), 4U);
    }

    TEST_ASSERT_TRUE(loop.close().has_value());
}

// ===========================================================================
// TC-031..TC-034: Nested loop create/delete & posting from handlers
// ===========================================================================
TEST_CASE("nested loop creation and posting from handlers [TC-031][TC-032][TC-033][TC-034]",
          "[event][S0][QEMU][TC-031][TC-032][TC-033][TC-034]") {
    // TC-031: Create and delete secondary loop from inside handler
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);

        std::optional<idf_cpp::event::EventLoop> secondary{};
        bool created_ok = false;
        bool closed_ok = false;
        auto s1 = loop.subscribe<Base1Ev1>([&secondary, &created_ok]() {
            auto r = idf_cpp::event::EventLoop::create(make_task_cfg());
            created_ok = r.has_value();
            if (r.has_value()) {
                secondary = std::move(*r);
            }
        });
        auto s2 = loop.subscribe<Base1Ev2>([&secondary, &closed_ok]() {
            if (secondary.has_value()) {
                closed_ok = secondary->close().has_value();
                secondary.reset();
            }
        });
        TEST_ASSERT_TRUE(s1.has_value() && s2.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(created_ok);

        TEST_ASSERT_TRUE(loop.post<Base1Ev2>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(closed_ok);

        s1->reset();
        s2->reset();
        TEST_ASSERT_TRUE(loop.close().has_value());
    }

    // TC-032 & TC-033: Posting to same loop from handler via EventLoopView
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);
        const idf_cpp::event::EventLoopView view = loop.view();

        int primary_cnt = 0;
        int secondary_cnt = 0;
        bool post_ok = false;
        auto s1 = loop.subscribe<Base1Ev1>([view, &primary_cnt, &post_ok]() {
            post_ok = view.post<Base1Ev2>().has_value();
            ++primary_cnt;
        });
        auto s2 = loop.subscribe<Base1Ev2>([&secondary_cnt]() { ++secondary_cnt; });
        TEST_ASSERT_TRUE(s1.has_value() && s2.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(post_ok);
        TEST_ASSERT_EQUAL(1, primary_cnt);
        TEST_ASSERT_EQUAL(1, secondary_cnt);

        s1->reset();
        s2->reset();
        TEST_ASSERT_TRUE(loop.close().has_value());
    }

    // TC-034: Posting to queue_size=1 loop from handler times out on second post
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg(1));
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);
        const idf_cpp::event::EventLoopView view = loop.view();

        int primary_cnt = 0;
        int secondary_cnt = 0;
        bool first_ok = false;
        bool second_timed_out = false;
        auto s1 = loop.subscribe<Base1Ev1>([view, &primary_cnt, &first_ok, &second_timed_out]() {
            first_ok = view.post<Base1Ev2>().has_value();
            const idf_cpp::Status st2 = view.post<Base1Ev2>(std::chrono::milliseconds{10});
            second_timed_out = (!st2.has_value() && st2.error() == idf_cpp::Error::timeout());
            ++primary_cnt;
        });
        auto s2 = loop.subscribe<Base1Ev2>([&secondary_cnt]() { ++secondary_cnt; });
        TEST_ASSERT_TRUE(s1.has_value() && s2.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_TRUE(first_ok);
        TEST_ASSERT_TRUE(second_timed_out);
        TEST_ASSERT_EQUAL(1, primary_cnt);
        TEST_ASSERT_EQUAL(1, secondary_cnt);

        s1->reset();
        s2->reset();
        TEST_ASSERT_TRUE(loop.close().has_value());
    }
}

// ===========================================================================
// TC-035..TC-036: Concurrent posting while handler is executing
// ===========================================================================
TEST_CASE("concurrent post while handler executing [TC-035][TC-036]",
          "[event][S0][QEMU][TC-035][TC-036]") {
    // TC-035: Dedicated-task loop (queue_size=1) allows 1 queued post while handler blocks
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_task_cfg(1));
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);

        SemaphoreHandle_t ev1_sem = xSemaphoreCreateBinary();
        SemaphoreHandle_t ev2_sem = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(ev1_sem);
        TEST_ASSERT_NOT_NULL(ev2_sem);

        auto s1 = loop.subscribe<Base1Ev1>([ev1_sem]() { (void)xSemaphoreTake(ev1_sem, portMAX_DELAY); });
        auto s2 = loop.subscribe<Base1Ev2>([ev2_sem]() { (void)xSemaphoreGive(ev2_sem); });
        TEST_ASSERT_TRUE(s1.has_value() && s2.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        wait_sem_taken_by_handler(ev1_sem);

        const idf_cpp::Status queued_ok = loop.post<Base1Ev2>();
        const idf_cpp::Status overflow_to = loop.post<Base1Ev2>(std::chrono::milliseconds{10});
        xSemaphoreGive(ev1_sem);
        const BaseType_t ev2_done = xSemaphoreTake(ev2_sem, pdMS_TO_TICKS(1000));

        s1->reset();
        s2->reset();
        const idf_cpp::Status closed = loop.close();
        vSemaphoreDelete(ev1_sem);
        vSemaphoreDelete(ev2_sem);

        TEST_ASSERT_TRUE(queued_ok.has_value());
        TEST_ASSERT_FALSE(overflow_to.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::timeout().code(), overflow_to.error().code());
        TEST_ASSERT_EQUAL(pdTRUE, ev2_done);
        TEST_ASSERT_TRUE(closed.has_value());
    }

    // TC-036: Taskless loop driven by worker task blocks posting while handler is executing
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg(1));
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);

        SemaphoreHandle_t sem = xSemaphoreCreateBinary();
        SemaphoreHandle_t wait_done = xSemaphoreCreateBinary();
        SemaphoreHandle_t task_start = xSemaphoreCreateBinary();
        SemaphoreHandle_t task_done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(sem);
        TEST_ASSERT_NOT_NULL(wait_done);
        TEST_ASSERT_NOT_NULL(task_start);
        TEST_ASSERT_NOT_NULL(task_done);

        bool never_ran = true;
        auto s1 = loop.subscribe<Base1Ev1>([sem]() { (void)xSemaphoreTake(sem, portMAX_DELAY); });
        auto s2 = loop.subscribe<Base1Ev2>([&never_ran]() { never_ran = false; });
        auto s3 = loop.subscribe<Base2Ev1>([wait_done]() { (void)xSemaphoreGive(wait_done); });
        TEST_ASSERT_TRUE(s1.has_value() && s2.has_value() && s3.has_value());

        TaskManualRunArgs run_args{
            .loop = &loop,
            .start = task_start,
            .done = task_done,
            .stop = false,
        };
        const BaseType_t created = xTaskCreate(manual_run_worker_task, "evt_run", 3072U, &run_args,
                                               test_task_prio() + 1U, nullptr);
        TEST_ASSERT_EQUAL(pdPASS, created);
        xSemaphoreGive(task_start);

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        wait_sem_taken_by_handler(sem);

        const idf_cpp::Status blocked_post = loop.post<Base1Ev2>(std::chrono::milliseconds{10});
        xSemaphoreGive(sem);

        const idf_cpp::Status finish_post = loop.post<Base2Ev1>();
        const BaseType_t done_ok = xSemaphoreTake(wait_done, pdMS_TO_TICKS(1000));

        run_args.stop.store(true, std::memory_order_release);
        (void)xSemaphoreTake(task_done, pdMS_TO_TICKS(1000));

        s1->reset();
        s2->reset();
        s3->reset();
        const idf_cpp::Status closed = loop.close();

        vSemaphoreDelete(sem);
        vSemaphoreDelete(wait_done);
        vSemaphoreDelete(task_start);
        vSemaphoreDelete(task_done);

        TEST_ASSERT_FALSE(blocked_post.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::timeout().code(), blocked_post.error().code());
        TEST_ASSERT_TRUE(finish_post.has_value());
        TEST_ASSERT_EQUAL(pdTRUE, done_ok);
        TEST_ASSERT_TRUE(never_ran);
        TEST_ASSERT_TRUE(closed.has_value());
    }
}

// ===========================================================================
// TC-037..TC-042: Payload marshalling, copy-on-post, and alignof > 4 payloads
// ===========================================================================
TEST_CASE("event payload marshalling, copy-on-post, and over-aligned payloads [TC-037][TC-038]"
          "[TC-039][TC-040][TC-041][TC-042]",
          "[event][S0][QEMU][TC-037][TC-038][TC-039][TC-040][TC-041][TC-042]") {
    auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
    TEST_ASSERT_TRUE(loop_res.has_value());
    idf_cpp::event::EventLoop loop = std::move(*loop_res);

    // TC-037: Null event data on payload-less event
    {
        const void *observed_ptr = reinterpret_cast<const void *>(0x1U);
        auto sub = loop.subscribe_any([&observed_ptr](esp_event_base_t, int32_t, const void *data) {
            observed_ptr = data;
        });
        TEST_ASSERT_TRUE(sub.has_value());
        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_NULL(observed_ptr);
    }

    // TC-038: 1 nonzero byte
    {
        uint8_t received = 0U;
        const void *raw_ptr = nullptr;
        auto s_typed = loop.subscribe<Base1U8Ev>([&received](const uint8_t &v) { received = v; });
        auto s_raw = loop.subscribe_any([&raw_ptr](esp_event_base_t, int32_t, const void *data) {
            raw_ptr = data;
        });
        TEST_ASSERT_TRUE(s_typed.has_value() && s_raw.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1U8Ev>(47U).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_NOT_NULL(raw_ptr);
        TEST_ASSERT_EQUAL_UINT8(47U, received);
    }

    // TC-039: 1 zero byte overwrites pre-seeded state
    {
        uint8_t received = 47U;
        const void *raw_ptr = nullptr;
        auto s_typed = loop.subscribe<Base2U8Ev>([&received](const uint8_t &v) { received = v; });
        auto s_raw = loop.subscribe_any([&raw_ptr](esp_event_base_t, int32_t, const void *data) {
            raw_ptr = data;
        });
        TEST_ASSERT_TRUE(s_typed.has_value() && s_raw.has_value());

        TEST_ASSERT_TRUE(loop.post<Base2U8Ev>(0U).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_NOT_NULL(raw_ptr);
        TEST_ASSERT_EQUAL_UINT8(0U, received);
    }

    // TC-040: Many bytes (16-byte array)
    {
        const std::array<uint8_t, 16> expected{1U, 2U,  3U,  4U,  5U,  6U,  7U,  8U,
                                               9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U};
        std::array<uint8_t, 16> received{};
        auto sub = loop.subscribe<Base1Bytes16Ev>(
            [&received](const std::array<uint8_t, 16> &arr) { received = arr; });
        TEST_ASSERT_TRUE(sub.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Bytes16Ev>(expected).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), received.data(), 16U);
    }

    // TC-041: 1 byte is copied on post
    {
        uint8_t src = 47U;
        uint8_t received = 0U;
        auto sub = loop.subscribe<Base2U8Ev>([&received](const uint8_t &v) { received = v; });
        TEST_ASSERT_TRUE(sub.has_value());

        TEST_ASSERT_TRUE(loop.post<Base2U8Ev>(src).has_value());
        src = 42U;
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL_UINT8(47U, received);
    }

    // TC-042: Many bytes are copied on post
    {
        std::array<uint8_t, 16> src{1U, 2U,  3U,  4U,  5U,  6U,  7U,  8U,
                                    9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U};
        const std::array<uint8_t, 16> expected = src;
        std::array<uint8_t, 16> received{};
        auto sub = loop.subscribe<Base1Bytes16Ev>(
            [&received](const std::array<uint8_t, 16> &arr) { received = arr; });
        TEST_ASSERT_TRUE(sub.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Bytes16Ev>(src).has_value());
        src.fill(0U);
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), received.data(), 16U);
    }

    // Aligned (alignof > 4) payload marshalling proof
    {
        Aligned16Payload received{};
        uintptr_t observed_addr = 1U;
        auto sub = loop.subscribe<Base1Aligned16Ev>(
            [&received, &observed_addr](const Aligned16Payload &p) {
                observed_addr = reinterpret_cast<uintptr_t>(&p);
                received = p;
            });
        TEST_ASSERT_TRUE(sub.has_value());

        const Aligned16Payload sent{.hi = 0xCAFEBABE12345678ULL, .lo = 0xDEADBEEF87654321ULL};
        TEST_ASSERT_TRUE(loop.post<Base1Aligned16Ev>(sent).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(observed_addr % alignof(Aligned16Payload)));
        TEST_ASSERT_TRUE(received.hi == sent.hi);
        TEST_ASSERT_TRUE(received.lo == sent.lo);
    }

    TEST_ASSERT_TRUE(loop.close().has_value());
}

// ===========================================================================
// TC-043..TC-046: DefaultEventLoop, EventLoopView{}, and ScopedDefaultEventLoop
// ===========================================================================
TEST_CASE("default event loop lifecycle, view validity, and ScopedDefaultEventLoop "
          "[TC-043][TC-044][TC-045][TC-046]",
          "[event][S0][QEMU][TC-043][TC-044][TC-045][TC-046]") {
    // Ensure clean baseline
    const idf_cpp::Status pre_cleanup = idf_cpp::event::DefaultEventLoop::destroy();
    TEST_ASSERT_TRUE(pre_cleanup.has_value() ||
                     pre_cleanup.error() == idf_cpp::Error::invalid_state());

    // TC-043: Default-constructed EventLoopView{} is invalid; DefaultEventLoop::view() fails before create
    {
        const idf_cpp::event::EventLoopView empty_view{};
        TEST_ASSERT_FALSE(empty_view.is_valid());
        TEST_ASSERT_FALSE(static_cast<bool>(empty_view));
        TEST_ASSERT_FALSE(empty_view.is_default());

        const auto empty_sub = empty_view.subscribe<Base1Ev1>([]() {});
        TEST_ASSERT_FALSE(empty_sub.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), empty_sub.error().code());

        const idf_cpp::Status empty_post = empty_view.post<Base1Ev1>();
        TEST_ASSERT_FALSE(empty_post.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), empty_post.error().code());

        const idf_cpp::event::EventLoopView def_view = idf_cpp::event::DefaultEventLoop::view();
        TEST_ASSERT_TRUE(def_view.is_default());
        TEST_ASSERT_TRUE(def_view.is_valid());
        TEST_ASSERT_FALSE(def_view == empty_view);

        const auto uninit_sub = def_view.subscribe<Base1Ev1>([]() {});
        TEST_ASSERT_FALSE(uninit_sub.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), uninit_sub.error().code());

        const idf_cpp::Status uninit_post = def_view.post<Base1Ev1>();
        TEST_ASSERT_FALSE(uninit_post.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), uninit_post.error().code());
    }

    // TC-044: DefaultEventLoop create/ensure_created/destroy + ScopedDefaultEventLoop lifecycle
    {
        TEST_ASSERT_TRUE(idf_cpp::event::DefaultEventLoop::create().has_value());
        const idf_cpp::Status dup = idf_cpp::event::DefaultEventLoop::create();
        TEST_ASSERT_FALSE(dup.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), dup.error().code());
        TEST_ASSERT_TRUE(idf_cpp::event::DefaultEventLoop::ensure_created().has_value());
        TEST_ASSERT_TRUE(idf_cpp::event::DefaultEventLoop::destroy().has_value());

        auto scoped_res = idf_cpp::event::ScopedDefaultEventLoop::create();
        TEST_ASSERT_TRUE(scoped_res.has_value());
        TEST_ASSERT_TRUE(scoped_res->is_active());
        TEST_ASSERT_TRUE(static_cast<bool>(*scoped_res));
        TEST_ASSERT_TRUE(scoped_res->view().is_default());

        idf_cpp::event::ScopedDefaultEventLoop moved = std::move(*scoped_res);
        TEST_ASSERT_FALSE(scoped_res->is_active());
        TEST_ASSERT_TRUE(moved.is_active());
        TEST_ASSERT_TRUE(moved.close().has_value());
        TEST_ASSERT_FALSE(moved.is_active());

        // Verify release() transfers manual cleanup responsibility cleanly
        auto rel_res = idf_cpp::event::ScopedDefaultEventLoop::create();
        TEST_ASSERT_TRUE(rel_res.has_value());
        rel_res->release();
        TEST_ASSERT_FALSE(rel_res->is_active());
        TEST_ASSERT_TRUE(idf_cpp::event::DefaultEventLoop::destroy().has_value());
    }

    // TC-045: Register/post/unregister on default loop + close guard with active subscription
    {
        auto scoped_res = idf_cpp::event::ScopedDefaultEventLoop::create();
        TEST_ASSERT_TRUE(scoped_res.has_value());

        SemaphoreHandle_t waiter = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(waiter);

        auto sub = scoped_res->view().subscribe<Base1Ev1>(
            [waiter]() { (void)xSemaphoreGive(waiter); });
        TEST_ASSERT_TRUE(sub.has_value());
        TEST_ASSERT_TRUE(idf_cpp::event::DefaultEventLoop::has_active_subscriptions());
        TEST_ASSERT_EQUAL_UINT32(1U, idf_cpp::event::DefaultEventLoop::active_subscriptions());

        const idf_cpp::Status active_close = scoped_res->close();
        TEST_ASSERT_FALSE(active_close.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), active_close.error().code());

        TEST_ASSERT_TRUE(scoped_res->view().post<Base1Ev1>().has_value());
        const BaseType_t taken_before = xSemaphoreTake(waiter, pdMS_TO_TICKS(100));

        sub->reset();
        TEST_ASSERT_FALSE(idf_cpp::event::DefaultEventLoop::has_active_subscriptions());

        TEST_ASSERT_TRUE(scoped_res->view().post<Base1Ev1>().has_value());
        const BaseType_t taken_after = xSemaphoreTake(waiter, pdMS_TO_TICKS(50));

        const idf_cpp::Status closed = scoped_res->close();
        vSemaphoreDelete(waiter);

        TEST_ASSERT_EQUAL(pdTRUE, taken_before);
        TEST_ASSERT_EQUAL(pdFALSE, taken_after);
        TEST_ASSERT_TRUE(closed.has_value());
    }

    // TC-046: Wildcard registration on default loop
    {
        auto scoped_res = idf_cpp::event::ScopedDefaultEventLoop::create();
        TEST_ASSERT_TRUE(scoped_res.has_value());

        SemaphoreHandle_t waiter = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(waiter);

        auto sub = scoped_res->view().subscribe_any(
            [waiter](esp_event_base_t, int32_t, const void *) { (void)xSemaphoreGive(waiter); });
        TEST_ASSERT_TRUE(sub.has_value());
        TEST_ASSERT_TRUE(scoped_res->view().post<Base1Ev1>().has_value());
        const BaseType_t taken = xSemaphoreTake(waiter, pdMS_TO_TICKS(100));

        sub->reset();
        const idf_cpp::Status closed = scoped_res->close();
        vSemaphoreDelete(waiter);

        TEST_ASSERT_EQUAL(pdTRUE, taken);
        TEST_ASSERT_TRUE(closed.has_value());
    }
}

// ===========================================================================
// TC-047..TC-049: Profiling dump & self-unregistered non-reinvocation
// ===========================================================================
TEST_CASE("event loop profiling and self-unregister non-reinvocation [TC-047][TC-048][TC-049]",
          "[event][S0][QEMU][TC-047][TC-048][TC-049]") {
    const idf_cpp::Status pre_cleanup = idf_cpp::event::DefaultEventLoop::destroy();
    TEST_ASSERT_TRUE(pre_cleanup.has_value() ||
                     pre_cleanup.error() == idf_cpp::Error::invalid_state());

    // TC-047: Register across all 3 levels on default loop, post, dump(stdout), clean up
    {
        auto scoped_res = idf_cpp::event::ScopedDefaultEventLoop::create();
        TEST_ASSERT_TRUE(scoped_res.has_value());
        SemaphoreHandle_t sem = xSemaphoreCreateCounting(3, 0);
        TEST_ASSERT_NOT_NULL(sem);

        auto s_id = scoped_res->view().subscribe<Base1Ev1>([sem]() { (void)xSemaphoreGive(sem); });
        auto s_base = scoped_res->view().subscribe_base<Base1>(
            [sem](int32_t, const void *) { (void)xSemaphoreGive(sem); });
        auto s_any = scoped_res->view().subscribe_any(
            [sem](esp_event_base_t, int32_t, const void *) { (void)xSemaphoreGive(sem); });
        TEST_ASSERT_TRUE(s_id.has_value() && s_base.has_value() && s_any.has_value());

        TEST_ASSERT_TRUE(
            scoped_res->view().post<Base1Ev1>(std::chrono::milliseconds{1000}).has_value());
        int invoked = 0;
        for (int i = 0; i < 3; ++i) {
            if (xSemaphoreTake(sem, pdMS_TO_TICKS(500)) == pdTRUE) {
                ++invoked;
            }
        }
        const idf_cpp::Status dumped = idf_cpp::event::dump(stdout);

        s_any->reset();
        s_base->reset();
        s_id->reset();
        const idf_cpp::Status closed = scoped_res->close();
        vSemaphoreDelete(sem);

        TEST_ASSERT_EQUAL(3, invoked);
        TEST_ASSERT_TRUE(dumped.has_value());
        TEST_ASSERT_TRUE(closed.has_value());
    }

    // TC-048: Handler self-unregisters and registers replacement, then dump(stdout)
    {
        auto scoped_res = idf_cpp::event::ScopedDefaultEventLoop::create();
        TEST_ASSERT_TRUE(scoped_res.has_value());
        SemaphoreHandle_t done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(done);

        struct SwapState {
            idf_cpp::event::EventLoopView view{};
            idf_cpp::event::EventSubscription sub1{};
            idf_cpp::event::EventSubscription sub2{};
            SemaphoreHandle_t done{nullptr};
            bool replaced{false};
        } st{};
        st.view = scoped_res->view();
        st.done = done;

        auto r1 = st.view.subscribe<Base1Ev1>([&st]() {
            st.sub1.reset();
            auto r2 = st.view.subscribe<Base1Ev1>([]() {});
            st.replaced = r2.has_value();
            if (r2.has_value()) {
                st.sub2 = std::move(*r2);
            }
            (void)xSemaphoreGive(st.done);
        });
        TEST_ASSERT_TRUE(r1.has_value());
        st.sub1 = std::move(*r1);

        TEST_ASSERT_TRUE(st.view.post<Base1Ev1>(std::chrono::milliseconds{1000}).has_value());
        const BaseType_t taken = xSemaphoreTake(done, pdMS_TO_TICKS(500));
        const idf_cpp::Status dumped = idf_cpp::event::dump(stdout);

        st.sub1.reset();
        st.sub2.reset();
        const idf_cpp::Status closed = scoped_res->close();
        vSemaphoreDelete(done);

        TEST_ASSERT_EQUAL(pdTRUE, taken);
        TEST_ASSERT_TRUE(st.replaced);
        TEST_ASSERT_TRUE(dumped.has_value());
        TEST_ASSERT_TRUE(closed.has_value());
    }

    // TC-049: Two queued identical events while handler blocked; self-unregistered handler runs once
    {
        auto scoped_res = idf_cpp::event::ScopedDefaultEventLoop::create();
        TEST_ASSERT_TRUE(scoped_res.has_value());

        StaticSemaphore_t mutex_buf{};
        SemaphoreHandle_t mutex = xSemaphoreCreateMutexStatic(&mutex_buf);
        SemaphoreHandle_t entered = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(mutex);
        TEST_ASSERT_NOT_NULL(entered);

        struct OnceState {
            SemaphoreHandle_t mutex{nullptr};
            SemaphoreHandle_t entered{nullptr};
            idf_cpp::event::EventSubscription sub{};
            std::atomic<int> triggered{0};
        } st{};
        st.mutex = mutex;
        st.entered = entered;

        auto r = scoped_res->view().subscribe<Base1Ev1>([&st]() {
            (void)xSemaphoreGive(st.entered);
            (void)xSemaphoreTake(st.mutex, portMAX_DELAY);
            st.sub.reset();
            st.triggered.fetch_add(1, std::memory_order_acq_rel);
            (void)xSemaphoreGive(st.mutex);
        });
        TEST_ASSERT_TRUE(r.has_value());
        st.sub = std::move(*r);

        TEST_ASSERT_EQUAL(pdTRUE, xSemaphoreTake(mutex, portMAX_DELAY));
        TEST_ASSERT_TRUE(
            scoped_res->view().post<Base1Ev1>(std::chrono::milliseconds{1000}).has_value());
        TEST_ASSERT_TRUE(
            scoped_res->view().post<Base1Ev1>(std::chrono::milliseconds{1000}).has_value());
        (void)xSemaphoreTake(entered, pdMS_TO_TICKS(500));
        TEST_ASSERT_EQUAL(pdTRUE, xSemaphoreGive(mutex));

        vTaskDelay(pdMS_TO_TICKS(50));
        const int count = st.triggered.load(std::memory_order_acquire);

        st.sub.reset();
        const idf_cpp::Status closed = scoped_res->close();
        vSemaphoreDelete(mutex);
        vSemaphoreDelete(entered);

        TEST_ASSERT_EQUAL(1, count);
        TEST_ASSERT_TRUE(closed.has_value());
    }
}

// ===========================================================================
// TC-050..TC-053: Run exit timing, simultaneous subscribe, and simultaneous post
// ===========================================================================
TEST_CASE("event loop run duration and concurrent subscribe/post [TC-050][TC-051][TC-052][TC-053]",
          "[event][S0][QEMU][TC-050][TC-051][TC-052][TC-053]") {
    // TC-050: Running taskless loop exits after duration despite continuous posting
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);

        std::atomic<int> count{0};
        auto sub = loop.subscribe<Base1Ev1>(
            [&count]() { count.fetch_add(1, std::memory_order_relaxed); });
        TEST_ASSERT_TRUE(sub.has_value());

        SemaphoreHandle_t start = xSemaphoreCreateBinary();
        SemaphoreHandle_t done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(start);
        TEST_ASSERT_NOT_NULL(done);

        TaskPostArgs post_args{
            .view = loop.view(),
            .count = 0,
            .post_forever = true,
            .stop = false,
            .start = start,
            .done = done,
            .all_ok = true,
        };
        const BaseType_t created = xTaskCreatePinnedToCore(post_worker_task, "evt_post", 3072U,
                                                           &post_args, test_task_prio(), nullptr,
                                                           other_core_id());
        TEST_ASSERT_EQUAL(pdPASS, created);

        constexpr int64_t kRuntimeMs = 10;
        const int64_t t_start = esp_timer_get_time();
        xSemaphoreGive(start);
        const idf_cpp::Status run_st = loop.run(std::chrono::milliseconds{kRuntimeMs});
        const int64_t elapsed_us = esp_timer_get_time() - t_start;
        const BaseType_t still_running = xSemaphoreTake(done, pdMS_TO_TICKS(10));

        post_args.stop.store(true, std::memory_order_release);
        const BaseType_t joined = xSemaphoreTake(done, pdMS_TO_TICKS(1000));
        sub->reset();
        const idf_cpp::Status closed = loop.close();
        vSemaphoreDelete(start);
        vSemaphoreDelete(done);
        vTaskDelay(pdMS_TO_TICKS(30));

        std::printf("TC-050 run(10ms) elapsed=%lld us, handled=%d\n",
                    static_cast<long long>(elapsed_us), count.load());
        TEST_ASSERT_TRUE(run_st.has_value());
        TEST_ASSERT_TRUE(elapsed_us < 500000); // Bounded under QEMU host scheduling jitter
        TEST_ASSERT_EQUAL(pdFALSE, still_running);
        TEST_ASSERT_EQUAL(pdTRUE, joined);
        TEST_ASSERT_TRUE(closed.has_value());
    }

    // TC-051: Simultaneous registration and unregistration across 2 tasks
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_task_cfg());
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);

        std::array<ConcurrentSubArgs, 2> workers{};
        for (std::size_t i = 0; i < workers.size(); ++i) {
            workers[i].view = loop.view();
            workers[i].start = xSemaphoreCreateBinary();
            workers[i].phase1_done = xSemaphoreCreateBinary();
            workers[i].proceed_unreg = xSemaphoreCreateBinary();
            workers[i].done = xSemaphoreCreateBinary();
            TEST_ASSERT_NOT_NULL(workers[i].start);
            TEST_ASSERT_NOT_NULL(workers[i].phase1_done);
            TEST_ASSERT_NOT_NULL(workers[i].proceed_unreg);
            TEST_ASSERT_NOT_NULL(workers[i].done);

            const BaseType_t core = static_cast<BaseType_t>(i % CONFIG_FREERTOS_NUMBER_OF_CORES);
            const BaseType_t created = xTaskCreatePinnedToCore(
                concurrent_sub_worker_task, "evt_sub", 3072U, &workers[i], test_task_prio(),
                nullptr, core);
            TEST_ASSERT_EQUAL(pdPASS, created);
        }

        for (auto &w : workers) {
            xSemaphoreGive(w.start);
        }
        for (auto &w : workers) {
            TEST_ASSERT_EQUAL(pdTRUE, xSemaphoreTake(w.phase1_done, pdMS_TO_TICKS(5000)));
        }
        const uint32_t peak_subs = loop.active_subscriptions();

        for (auto &w : workers) {
            xSemaphoreGive(w.proceed_unreg);
        }
        for (auto &w : workers) {
            TEST_ASSERT_EQUAL(pdTRUE, xSemaphoreTake(w.done, pdMS_TO_TICKS(5000)));
        }
        const uint32_t final_subs = loop.active_subscriptions();
        const idf_cpp::Status closed = loop.close();

        bool all_workers_ok = true;
        for (auto &w : workers) {
            all_workers_ok = all_workers_ok && w.all_ok;
            vSemaphoreDelete(w.start);
            vSemaphoreDelete(w.phase1_done);
            vSemaphoreDelete(w.proceed_unreg);
            vSemaphoreDelete(w.done);
        }
        vTaskDelay(pdMS_TO_TICKS(30));

        TEST_ASSERT_TRUE(all_workers_ok);
        TEST_ASSERT_EQUAL_UINT32(10U, peak_subs);
        TEST_ASSERT_EQUAL_UINT32(0U, final_subs);
        TEST_ASSERT_TRUE(closed.has_value());
    }

    // TC-052 & TC-053: Concurrent posting from 2 tasks while draining on main task
    {
        constexpr int32_t kTasks = 2;
        constexpr int32_t kItemsPerTask = 5;
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg(kTasks * kItemsPerTask));
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);

        int count = 0;
        SemaphoreHandle_t mutex = xSemaphoreCreateMutex();
        TEST_ASSERT_NOT_NULL(mutex);

        auto sub = loop.subscribe<Base1Ev1>([&count, mutex]() {
            (void)xSemaphoreTake(mutex, portMAX_DELAY);
            ++count;
            (void)xSemaphoreGive(mutex);
        });
        TEST_ASSERT_TRUE(sub.has_value());

        std::array<TaskPostArgs, 2> workers{};
        for (std::size_t i = 0; i < workers.size(); ++i) {
            workers[i].view = loop.view();
            workers[i].count = kItemsPerTask;
            workers[i].post_forever = false;
            workers[i].start = xSemaphoreCreateBinary();
            workers[i].done = xSemaphoreCreateBinary();
            TEST_ASSERT_NOT_NULL(workers[i].start);
            TEST_ASSERT_NOT_NULL(workers[i].done);

            const BaseType_t core = static_cast<BaseType_t>(i % CONFIG_FREERTOS_NUMBER_OF_CORES);
            const BaseType_t created = xTaskCreatePinnedToCore(
                post_worker_task, "evt_post_n", 3072U, &workers[i], test_task_prio(), nullptr,
                core);
            TEST_ASSERT_EQUAL(pdPASS, created);
        }

        for (auto &w : workers) {
            xSemaphoreGive(w.start);
        }
        for (int32_t i = 0; i < (kTasks * kItemsPerTask) / 2; ++i) {
            TEST_ASSERT_TRUE(loop.run(std::chrono::milliseconds{10}).has_value());
        }
        for (auto &w : workers) {
            TEST_ASSERT_EQUAL(pdTRUE, xSemaphoreTake(w.done, pdMS_TO_TICKS(1000)));
        }
        for (int32_t i = 0; i < kTasks * kItemsPerTask; ++i) {
            TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        }

        sub->reset();
        const idf_cpp::Status closed = loop.close();
        bool all_posts_ok = true;
        for (auto &w : workers) {
            all_posts_ok = all_posts_ok && w.all_ok;
            vSemaphoreDelete(w.start);
            vSemaphoreDelete(w.done);
        }
        vSemaphoreDelete(mutex);
        vTaskDelay(pdMS_TO_TICKS(30));

        TEST_ASSERT_TRUE(all_posts_ok);
        TEST_ASSERT_EQUAL(kTasks * kItemsPerTask, count);
        TEST_ASSERT_TRUE(closed.has_value());
    }
}

// ===========================================================================
// TC-054..TC-055: Dispatch throughput benchmark (dedicated task vs manual)
// ===========================================================================
namespace {

using PerfBase0 = idf_cpp::EventBaseStorage<"PERF_B0">;
using PerfBase1 = idf_cpp::EventBaseStorage<"PERF_B1">;
using PerfBase2 = idf_cpp::EventBaseStorage<"PERF_B2">;
using PerfBase3 = idf_cpp::EventBaseStorage<"PERF_B3">;

void run_dispatch_benchmark(bool dedicated_task) {
    auto cfg = dedicated_task ? make_task_cfg(32) : make_taskless_cfg(32);
    auto loop_res = idf_cpp::event::EventLoop::create(cfg);
    TEST_ASSERT_TRUE(loop_res.has_value());
    idf_cpp::event::EventLoop loop = std::move(*loop_res);

    struct PerfState {
        std::atomic<int> performed{0};
        int expected{0};
        SemaphoreHandle_t done{nullptr};
    } perf{};
    perf.done = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(perf.done);

    auto make_cb = [&perf]() {
        return idf_cpp::TaskCallback<void(int32_t, const void *)>{
            [&perf](int32_t, const void *) {
                if (perf.performed.fetch_add(1, std::memory_order_acq_rel) + 1 >= perf.expected) {
                    (void)xSemaphoreGive(perf.done);
                }
            }};
    };

    std::array<idf_cpp::event::EventSubscription, 4> subs{};
    auto r0 = loop.subscribe_base<PerfBase0>(make_cb());
    auto r1 = loop.subscribe_base<PerfBase1>(make_cb());
    auto r2 = loop.subscribe_base<PerfBase2>(make_cb());
    auto r3 = loop.subscribe_base<PerfBase3>(make_cb());
    TEST_ASSERT_TRUE(r0.has_value() && r1.has_value() && r2.has_value() && r3.has_value());
    subs[0] = std::move(*r0);
    subs[1] = std::move(*r1);
    subs[2] = std::move(*r2);
    subs[3] = std::move(*r3);

    SemaphoreHandle_t runner_start = nullptr;
    SemaphoreHandle_t runner_done = nullptr;
    TaskManualRunArgs runner_args{};
    if (!dedicated_task) {
        runner_start = xSemaphoreCreateBinary();
        runner_done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(runner_start);
        TEST_ASSERT_NOT_NULL(runner_done);
        runner_args.loop = &loop;
        runner_args.start = runner_start;
        runner_args.done = runner_done;
        const BaseType_t created = xTaskCreate(manual_run_worker_task, "evt_bench_run", 3072U,
                                               &runner_args, test_task_prio(), nullptr);
        TEST_ASSERT_EQUAL(pdPASS, created);
        xSemaphoreGive(runner_start);
    }

    constexpr int kEventsPerBase = 4;
    perf.expected = 4 * kEventsPerBase;
    const int64_t t0 = esp_timer_get_time();

    for (int i = 0; i < kEventsPerBase; ++i) {
        TEST_ASSERT_TRUE((loop.post<idf_cpp::EventTag<"PERF_B0", 0>>().has_value()));
        TEST_ASSERT_TRUE((loop.post<idf_cpp::EventTag<"PERF_B1", 1>>().has_value()));
        TEST_ASSERT_TRUE((loop.post<idf_cpp::EventTag<"PERF_B2", 2>>().has_value()));
        TEST_ASSERT_TRUE((loop.post<idf_cpp::EventTag<"PERF_B3", 3>>().has_value()));
    }

    const BaseType_t finished = xSemaphoreTake(perf.done, pdMS_TO_TICKS(2000));
    const int64_t elapsed_us = esp_timer_get_time() - t0;

    if (!dedicated_task) {
        runner_args.stop.store(true, std::memory_order_release);
        (void)xSemaphoreTake(runner_done, pdMS_TO_TICKS(1000));
        vSemaphoreDelete(runner_start);
        vSemaphoreDelete(runner_done);
    }

    for (auto &s : subs) {
        s.reset();
    }
    const idf_cpp::Status closed = loop.close();
    vSemaphoreDelete(perf.done);
    vTaskDelay(pdMS_TO_TICKS(30));

    std::printf("TC-054/055 (%s): %d events in %lld us\n",
                dedicated_task ? "dedicated_task" : "manual_run", perf.expected,
                static_cast<long long>(elapsed_us));
    TEST_ASSERT_EQUAL(pdTRUE, finished);
    TEST_ASSERT_EQUAL(perf.expected, perf.performed.load());
    TEST_ASSERT_TRUE(elapsed_us >= 0);
    TEST_ASSERT_TRUE(closed.has_value());
}

} // namespace

TEST_CASE("event loop dispatch throughput benchmark [TC-054][TC-055]",
          "[event][S0][QEMU][TC-054][TC-055]") {
    run_dispatch_benchmark(true);  // TC-054
    run_dispatch_benchmark(false); // TC-055
}

// ===========================================================================
// TC-056..TC-058: ISR posting semantics, static bounds, and GPTimer ISR
// ===========================================================================
TEST_CASE("event ISR posting semantics, static bounds, and GPTimer ISR integration "
          "[TC-056][TC-057][TC-058]",
          "[event][S0][QEMU][TC-056][TC-057][TC-058]") {
    // TC-056: Normal task-context post with void vs large heap-copied payload
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg());
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);

        const void *void_ptr = reinterpret_cast<const void *>(0x1U);
        LargeNonIsrPayload large_recv{};
        auto s_void = loop.subscribe_any(
            [&void_ptr](esp_event_base_t, int32_t, const void *data) { void_ptr = data; });
        auto s_large = loop.subscribe<Base1LargeEv>(
            [&large_recv](const LargeNonIsrPayload &p) { large_recv = p; });
        TEST_ASSERT_TRUE(s_void.has_value() && s_large.has_value());

        TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_NULL(void_ptr);

        LargeNonIsrPayload large_sent{};
        large_sent.bytes[0] = 0xAAU;
        large_sent.bytes[31] = 0x55U;
        TEST_ASSERT_TRUE(loop.post<Base1LargeEv>(large_sent).has_value());
        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL_UINT8(0xAAU, large_recv.bytes[0]);
        TEST_ASSERT_EQUAL_UINT8(0x55U, large_recv.bytes[31]);

        s_void->reset();
        s_large->reset();
        TEST_ASSERT_TRUE(loop.close().has_value());
    }

    // TC-057: Inline ISR payload posting & queue-full Error::fail() contract
#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR)
    {
        auto loop_res = idf_cpp::event::EventLoop::create(make_taskless_cfg(1));
        TEST_ASSERT_TRUE(loop_res.has_value());
        idf_cpp::event::EventLoop loop = std::move(*loop_res);

        int received = -1;
        auto sub = loop.subscribe<Base1IntEv>([&received](const int &v) { received = v; });
        TEST_ASSERT_TRUE(sub.has_value());

        idf_cpp::IsrYieldToken tok{};
        const idf_cpp::IsrContext isr_ctx{tok};
        const int sample = 4242;
        TEST_ASSERT_TRUE(loop.post_from_isr<Base1IntEv>(isr_ctx, sample).has_value());

        // Queue is full: post_from_isr returns Error::fail() (not Error::timeout())
        const idf_cpp::Status full_st = loop.post_from_isr<Base1IntEv>(isr_ctx, 9999);
        TEST_ASSERT_FALSE(full_st.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::fail().code(), full_st.error().code());

        TEST_ASSERT_TRUE(loop.run(kZeroDelay).has_value());
        TEST_ASSERT_EQUAL(4242, received);

        sub->reset();
        TEST_ASSERT_TRUE(loop.close().has_value());
    }
#endif

    // TC-058: Real hardware/QEMU GPTimer ISR posting to DefaultEventLoop
#if defined(CONFIG_ESP_EVENT_POST_FROM_ISR) && (CONFIG_ESP_EVENT_POST_FROM_ISR) && \
    defined(SOC_GPTIMER_SUPPORTED) && (SOC_GPTIMER_SUPPORTED)
    {
        const idf_cpp::Status cleanup_st = idf_cpp::event::DefaultEventLoop::destroy();
        (void)cleanup_st;
        auto scoped_res = idf_cpp::event::ScopedDefaultEventLoop::create();
        TEST_ASSERT_TRUE(scoped_res.has_value());

        SemaphoreHandle_t sem = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(sem);

        constexpr int kExpectedMagic = 0x13572468;
        int received_magic = 0;
        auto sub = scoped_res->view().subscribe<Base1IntEv>(
            [sem, &received_magic](const int &val) {
                received_magic = val;
                (void)xSemaphoreGive(sem);
            });
        TEST_ASSERT_TRUE(sub.has_value());

        GptimerIsrCtx isr_data{.payload_val = kExpectedMagic, .post_ok = false};
        gptimer_handle_t gptimer = nullptr;
        gptimer_config_t cfg{};
        cfg.clk_src = GPTIMER_CLK_SRC_DEFAULT;
        cfg.direction = GPTIMER_COUNT_UP;
        cfg.resolution_hz = 1000000U;
        TEST_ESP_OK(gptimer_new_timer(&cfg, &gptimer));

        gptimer_alarm_config_t alarm_cfg{};
        alarm_cfg.reload_count = 0U;
        alarm_cfg.alarm_count = 50000U; // 50 ms

        gptimer_event_callbacks_t cbs{};
        cbs.on_alarm = on_gptimer_alarm_post_event;
        TEST_ESP_OK(gptimer_register_event_callbacks(gptimer, &cbs, &isr_data));
        TEST_ESP_OK(gptimer_set_alarm_action(gptimer, &alarm_cfg));
        TEST_ESP_OK(gptimer_enable(gptimer));
        TEST_ESP_OK(gptimer_start(gptimer));

        const BaseType_t taken = xSemaphoreTake(sem, pdMS_TO_TICKS(2000));

        (void)gptimer_disable(gptimer);
        (void)gptimer_del_timer(gptimer);
        sub->reset();
        const idf_cpp::Status closed = scoped_res->close();
        vSemaphoreDelete(sem);
        vTaskDelay(pdMS_TO_TICKS(30));

        TEST_ASSERT_EQUAL(pdTRUE, taken);
        TEST_ASSERT_TRUE(isr_data.post_ok);
        TEST_ASSERT_EQUAL(kExpectedMagic, received_magic);
        TEST_ASSERT_TRUE(closed.has_value());
    }
#endif
}

// ===========================================================================
// TC-059: Event loop external RAM allocation
// ===========================================================================
TEST_CASE("event loop external RAM allocation [TC-059]", "[event][S0][QEMU][TC-059]") {
    auto loop_res = idf_cpp::event::EventLoop::create(make_task_cfg());
    TEST_ASSERT_TRUE(loop_res.has_value());
    idf_cpp::event::EventLoop loop = std::move(*loop_res);

    SemaphoreHandle_t sem = xSemaphoreCreateCounting(2, 0);
    TEST_ASSERT_NOT_NULL(sem);
    int handler_called = 0;
    auto sub = loop.subscribe<Base1Ev1>([&handler_called, sem]() {
        ++handler_called;
        (void)xSemaphoreGive(sem);
    });
    TEST_ASSERT_TRUE(sub.has_value());

#if defined(CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM) && (CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM) && \
    defined(CONFIG_SPIRAM) && (CONFIG_SPIRAM)
    TEST_ASSERT_TRUE(esp_ptr_external_ram(loop.native_handle()));
    TEST_ASSERT_TRUE(esp_ptr_external_ram(sub->native_handle()));
#endif

    TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
    TEST_ASSERT_TRUE(loop.post<Base1Ev1>().has_value());
    int received = 0;
    for (int i = 0; i < 2; ++i) {
        if (xSemaphoreTake(sem, pdMS_TO_TICKS(500)) == pdTRUE) {
            ++received;
        }
    }

    sub->reset();
    const idf_cpp::Status closed = loop.close();
    vSemaphoreDelete(sem);
    vTaskDelay(pdMS_TO_TICKS(30));

    TEST_ASSERT_EQUAL(2, received);
    TEST_ASSERT_EQUAL(2, handler_called);
    TEST_ASSERT_TRUE(closed.has_value());
}
