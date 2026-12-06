// Leg 3 Independent Blind Test Mirror (ADR-007) — C02B esp_timer (`idf_cpp_timer`)
//
// Mirrored Coverage Mapping (35 / 35 active S0-compatible esp_timer TEST_CASEs + 1 S2-S4 deferred):
// +------------+------------------------------------------+-------------------------------------------------------------------+----------------------------------------------------+
// | ID         | Original ESP-IDF v6.1 Source             | Mirrored C++26 TEST_CASE / Static Proof                           | Tags                                               |
// +------------+------------------------------------------+-------------------------------------------------------------------+----------------------------------------------------+
// | TC-083     | test_esp_timer.c:37                      | Timer ordering in dump() and next_alarm()                         | [timer][S0][QEMU][TC-083]                          |
// | TC-084     | test_esp_timer.c:111                     | Multi-core alarm start/restart stress                             | [timer][S0][QEMU][TC-084]                          |
// | TC-085     | test_esp_timer.c:132                     | One-shot and periodic delay accuracy, period(), and expiry_time() | [timer][S0][QEMU][TC-085][TC-086]                  |
// | TC-086     | test_esp_timer.c:196                     | One-shot and periodic delay accuracy, period(), and expiry_time() | [timer][S0][QEMU][TC-085][TC-086]                  |
// | TC-087     | test_esp_timer.c:273                     | Multiple one-shot timers chained ordering                         | [timer][S0][QEMU][TC-087]                          |
// | TC-088     | test_esp_timer.c:362                     | Short-interval near-simultaneous timers                           | [timer][S0][QEMU][TC-088]                          |
// | TC-089     | test_esp_timer.c:405                     | SteadyClock::now() latency and multi-core monotonicity            | [timer][S0][QEMU][TC-089][TC-090]                  |
// | TC-090     | test_esp_timer.c:471                     | SteadyClock::now() latency and multi-core monotonicity            | [timer][S0][QEMU][TC-089][TC-090]                  |
// | TC-091     | test_esp_timer.c:502                     | Dump 200 named timers buffer growth                               | [timer][S0][QEMU][TC-091]                          |
// | TC-092     | test_esp_timer.c:543                     | Self-destruction from Task callback and cross-task destruction    | [timer][S0][QEMU][TC-092][TC-093]                  |
// | TC-093     | test_esp_timer.c:592                     | Self-destruction from Task callback and cross-task destruction    | [timer][S0][QEMU][TC-092][TC-093]                  |
// | TC-094     | test_esp_timer.c:618                     | TimePoint scheduling, past-alarm rejection, and zero-delay        | [timer][S0][QEMU][TC-094][TC-095][TC-099]          |
// | TC-095     | test_esp_timer.c:639                     | TimePoint scheduling, past-alarm rejection, and zero-delay        | [timer][S0][QEMU][TC-094][TC-095][TC-099]          |
// | TC-096     | test_esp_timer.c:700                     | Start/stop/stop_blocking from FreeRTOS tick ISR context           | [timer][S0][QEMU][TC-096]                          |
// | TC-097     | test_esp_timer.c:754                     | Monotonicity under dual-core stalls and re-arming contention      | [timer][S0][QEMU][TC-097][TC-098]                  |
// | TC-098     | test_esp_timer.c:804                     | Monotonicity under dual-core stalls and re-arming contention      | [timer][S0][QEMU][TC-097][TC-098]                  |
// | TC-099     | test_esp_timer.c:844                     | TimePoint scheduling, past-alarm rejection, and zero-delay        | [timer][S0][QEMU][TC-094][TC-095][TC-099]          |
// | TC-100     | test_esp_timer.c:867                     | Periodic timer callback latency against next_alarm()              | [timer][S0][QEMU][TC-100]                          |
// | TC-101     | test_esp_timer.c:917                     | Restarting periodic and one-shot timers + error contracts         | [timer][S0][QEMU][TC-101][TC-102]                  |
// | TC-102     | test_esp_timer.c:960                     | Restarting periodic and one-shot timers + error contracts         | [timer][S0][QEMU][TC-101][TC-102]                  |
// | TC-103     | test_esp_timer.c:1013                    | ISR dispatch method timers and Task/ISR coexistence               | [timer][S0][QEMU][TC-103]..[TC-108]                |
// | TC-104     | test_esp_timer.c:1073                    | ISR dispatch method timers and Task/ISR coexistence               | [timer][S0][QEMU][TC-103]..[TC-108]                |
// | TC-105     | test_esp_timer.c:1132                    | ISR dispatch method timers and Task/ISR coexistence               | [timer][S0][QEMU][TC-103]..[TC-108]                |
// | TC-106     | test_esp_timer.c:1188                    | ISR dispatch method timers and Task/ISR coexistence               | [timer][S0][QEMU][TC-103]..[TC-108]                |
// | TC-107     | test_esp_timer.c:1242                    | ISR dispatch method timers and Task/ISR coexistence               | [timer][S0][QEMU][TC-103]..[TC-108]                |
// | TC-108     | test_esp_timer.c:1305                    | ISR dispatch method timers and Task/ISR coexistence               | [timer][S0][QEMU][TC-103]..[TC-108]                |
// | TC-109     | test_esp_timer.c:1368                    | stop_blocking waits for callback and avoids self-deadlock         | [timer][S0][QEMU][TC-109][TC-110]                  |
// | TC-110     | test_esp_timer.c:1440                    | stop_blocking waits for callback and avoids self-deadlock         | [timer][S0][QEMU][TC-109][TC-110]                  |
// | TC-111     | test_esp_timer_dfs.c:129                 | Periodic timer under DFS and light sleep wake-up exclusion        | [timer][S0][QEMU][TC-111][TC-112][TC-113]          |
// | TC-112     | test_esp_timer_dfs.c:171                 | Periodic timer under DFS and light sleep wake-up exclusion        | [timer][S0][QEMU][TC-111][TC-112][TC-113]          |
// | TC-113     | test_esp_timer_light_sleep.c:24          | Periodic timer under DFS and light sleep wake-up exclusion        | [timer][S0][QEMU][TC-111][TC-112][TC-113]          |
// | TC-114     | test_ets_timer.c:27                      | Legacy ETSTimer parity via HighResTimer and IRAM SteadyClock      | [timer][S0][QEMU][TC-114][TC-115][TC-116][TC-117]  |
// | TC-115     | test_ets_timer.c:83                      | Legacy ETSTimer parity via HighResTimer and IRAM SteadyClock      | [timer][S0][QEMU][TC-114][TC-115][TC-116][TC-117]  |
// | TC-116     | test_ets_timer.c:146                     | Legacy ETSTimer parity via HighResTimer and IRAM SteadyClock      | [timer][S0][QEMU][TC-114][TC-115][TC-116][TC-117]  |
// | TC-117     | test_ets_timer.c:242                     | Legacy ETSTimer parity via HighResTimer and IRAM SteadyClock      | [timer][S0][QEMU][TC-114][TC-115][TC-116][TC-117]  |
// | TC-DEF-001 | test_esp_timer_etm.c:22 (S2-S4-deferred) | Deferred: SOC_ETM_SUPPORTED (S2-S4 only); !kHasEtm static_assert  | S2-S4-deferred (omitted in S0/S1 HighResTimer)     |
// +------------+------------------------------------------+-------------------------------------------------------------------+----------------------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

#include "esp_freertos_hooks.h"
#include "esp_heap_caps.h"
#include "esp_mac.h"
#include "esp_rom_sys.h"
#include "esp_sleep.h"
#include "esp_timer.h"
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/timer/timer.hpp"
#include "sdkconfig.h"
#include "soc/soc_caps.h"
#include "unity.h"
#include "unity_test_utils_cache.h"

#if !defined(CONFIG_FREERTOS_UNICORE) && defined(SOC_DPORT_WORKAROUND) && (SOC_DPORT_WORKAROUND)
#include "dport_access.h"
#endif

#if defined(CONFIG_PM_ENABLE) && (CONFIG_PM_ENABLE)
#include "esp_pm.h"
#endif

namespace {

using namespace std::chrono_literals;

// ---------------------------------------------------------------------------
// Compile-Time Contract, Clock, and Invalid-Arg/State Elimination Proofs
// ---------------------------------------------------------------------------

static_assert(std::chrono::is_clock_v<idf_cpp::timer::SteadyClock>);
static_assert(idf_cpp::timer::SteadyClock::is_steady);
static_assert(idf_cpp::HandleTraits<idf_cpp::timer::TimerTraits>);

// Move-only HighResTimer and TimerTraits; copyable non-owning BorrowedTimer
static_assert(!std::is_copy_constructible_v<idf_cpp::timer::HighResTimer>);
static_assert(!std::is_copy_assignable_v<idf_cpp::timer::HighResTimer>);
static_assert(std::is_move_constructible_v<idf_cpp::timer::HighResTimer>);
static_assert(std::is_move_assignable_v<idf_cpp::timer::HighResTimer>);

static_assert(!std::is_copy_constructible_v<idf_cpp::timer::TimerTraits>);
static_assert(!std::is_copy_assignable_v<idf_cpp::timer::TimerTraits>);
static_assert(std::is_copy_constructible_v<idf_cpp::timer::BorrowedTimer>);
static_assert(std::is_copy_assignable_v<idf_cpp::timer::BorrowedTimer>);

// Non-null-terminated string_view and mutable char[N] rejected for TimerConfig::name
static_assert(!std::is_constructible_v<idf_cpp::zstring_view, std::string_view>);
static_assert(!std::is_constructible_v<idf_cpp::zstring_view, char (&)[16]>);

// IsrSafeCallable & IsrCallback::bind safety proofs
struct ValidIsrCallable {
    int counter{0};
    void operator()(idf_cpp::IsrContext) noexcept { ++counter; }
};

struct NonTrivialIsrCallable {
    ~NonTrivialIsrCallable() {} // NOLINT(modernize-use-equals-default)
    void operator()(idf_cpp::IsrContext) noexcept {}
};

struct PolyIsrCallable {
    virtual ~PolyIsrCallable() = default;
    void operator()(idf_cpp::IsrContext) noexcept {}
};

struct ThrowingIsrCallable {
    void operator()(idf_cpp::IsrContext) {}
};

static_assert(idf_cpp::IsrSafeCallable<ValidIsrCallable, void>);
static_assert(!idf_cpp::IsrSafeCallable<NonTrivialIsrCallable, void>);
static_assert(!idf_cpp::IsrSafeCallable<PolyIsrCallable, void>);
static_assert(!idf_cpp::IsrSafeCallable<ThrowingIsrCallable, void>);

template <typename F>
concept CanBindIsrLvalue = requires(F &obj) {
    idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(obj);
};
template <typename F>
concept CanBindIsrPrvalue = requires {
    idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(F{});
};
template <typename F>
concept CanBindIsrRvalue = requires(F &&rval) {
    idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(std::move(rval));
};

static_assert(CanBindIsrLvalue<ValidIsrCallable>);
static_assert(!CanBindIsrLvalue<NonTrivialIsrCallable>);
static_assert(!CanBindIsrLvalue<PolyIsrCallable>);
static_assert(!CanBindIsrLvalue<ThrowingIsrCallable>);
static_assert(!CanBindIsrPrvalue<ValidIsrCallable>);
static_assert(!CanBindIsrRvalue<ValidIsrCallable>);

// create() rejects IsrCallback; create_isr() rejects TaskCallback and is gated on kSupportsIsrDispatch
template <typename T, typename Cb>
concept CanCreateTaskTimerWith =
    requires(const idf_cpp::timer::TimerConfig &cfg, Cb cb) { T::create(cfg, std::move(cb)); };
template <typename T, typename Cb>
concept CanCreateIsrTimerWith =
    requires(const idf_cpp::timer::TimerConfig &cfg, Cb cb) { T::create_isr(cfg, std::move(cb)); };

static_assert(
    !CanCreateTaskTimerWith<idf_cpp::timer::HighResTimer, idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>>);
static_assert(!CanCreateIsrTimerWith<idf_cpp::timer::HighResTimer, idf_cpp::TaskCallback<void()>>);
#if !defined(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD) || \
    !(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD)
static_assert(
    !CanCreateIsrTimerWith<idf_cpp::timer::HighResTimer, idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>>);
#endif

// TC-DEF-001 (S2-S4-deferred): ETM hardware is absent on S0/S1 targets
#if CONFIG_IDF_TARGET_ESP32 || CONFIG_IDF_TARGET_ESP32S2 || CONFIG_IDF_TARGET_ESP32S3
static_assert(!idf_cpp::caps::kHasEtm,
              "TC-DEF-001: SOC_ETM_SUPPORTED is S2-S4 deferred and must be false on S0/S1");
#endif

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

int64_t to_us(idf_cpp::timer::TimePoint tp) noexcept {
    return tp.time_since_epoch().count();
}

int64_t diff_ms(idf_cpp::timer::TimePoint end, idf_cpp::timer::TimePoint start) noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
}

struct AlarmStressArgs {
    SemaphoreHandle_t done{nullptr};
    bool ok{true};
};

void alarm_stress_worker(void *raw) {
    auto *args = static_cast<AlarmStressArgs *>(raw);
    auto t_res = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "stress", .skip_unhandled_events = false}, []() {});
    if (!t_res.has_value()) {
        args->ok = false;
        xSemaphoreGive(args->done);
        vTaskDelete(nullptr);
        return;
    }

#if defined(CONFIG_IDF_TARGET_ESP32S3)
    constexpr std::array<idf_cpp::timer::Microseconds, 3> kDelays{500us, 5000us, 10000000us};
#else
    constexpr std::array<idf_cpp::timer::Microseconds, 3> kDelays{50us, 5000us, 10000000us};
#endif
    const auto t_start = idf_cpp::timer::SteadyClock::now();
    std::size_t idx = 0U;
    while (idf_cpp::timer::SteadyClock::now() - t_start < 300ms) {
        const auto d = kDelays[idx % kDelays.size()];
        const idf_cpp::Status r_st = t_res->restart(d);
        if (!r_st.has_value()) {
            if (r_st.error() != idf_cpp::Error::invalid_state()) {
                args->ok = false;
                break;
            }
            const idf_cpp::Status s_st = t_res->start_once(d);
            if (!s_st.has_value() && s_st.error() != idf_cpp::Error::invalid_state()) {
                args->ok = false;
                break;
            }
        }
        (void)idf_cpp::timer::next_alarm();
        ++idx;
        if ((idx & 0x3FU) == 0U) {
            vTaskDelay(1);
        }
    }

    const idf_cpp::Status stop_st = t_res->stop_blocking();
    (void)stop_st;
    t_res->reset();
    xSemaphoreGive(args->done);
    vTaskDelete(nullptr);
}

struct MonotonicWorkerArgs {
    SemaphoreHandle_t done{nullptr};
    bool pass{true};
    int64_t samples{0};
};

void monotonic_worker_task(void *raw) {
    auto *args = static_cast<MonotonicWorkerArgs *>(raw);
    const auto t_begin = idf_cpp::timer::SteadyClock::now();
    auto prev = t_begin;
    while (prev - t_begin < 300ms) {
        const auto cur = idf_cpp::timer::SteadyClock::now();
        if (cur < prev) {
            args->pass = false;
            break;
        }
        prev = cur;
        ++args->samples;
    }
    xSemaphoreGive(args->done);
    vTaskDelete(nullptr);
}

// TC-096 Tick Hook State
struct TickHookState {
    idf_cpp::timer::HighResTimer *timer{nullptr};
    SemaphoreHandle_t done{nullptr};
    int step{0};
    bool all_ok{true};
    bool stop_blocking_from_isr_ok{false};
};

TickHookState g_tick_state{};

void test_tick_isr_hook() {
    constexpr int kIterations = 16;
    if (g_tick_state.timer == nullptr || g_tick_state.done == nullptr) {
        return;
    }
    if (g_tick_state.step >= kIterations) {
        BaseType_t woken = pdFALSE;
        (void)xSemaphoreGiveFromISR(g_tick_state.done, &woken);
        if (woken == pdTRUE) {
            portYIELD_FROM_ISR();
        }
        return;
    }

    ++g_tick_state.step;
    if ((g_tick_state.step & 1) != 0) {
        const idf_cpp::Status st = g_tick_state.timer->start_once(500ms);
        if (!st.has_value()) {
            g_tick_state.all_ok = false;
        }
        if (g_tick_state.step == 1) {
            const idf_cpp::Status blk = g_tick_state.timer->stop_blocking();
            if (blk.has_value() || blk.error() == idf_cpp::Error::not_finished()) {
                g_tick_state.stop_blocking_from_isr_ok = true;
                // Re-arm after stop_blocking() (which disarms in both outcomes) so step 2 stop() succeeds.
                if (!g_tick_state.timer->start_once(500ms).has_value()) {
                    g_tick_state.all_ok = false;
                }
            } else {
                g_tick_state.all_ok = false;
            }
        }
    } else {
        const idf_cpp::Status st = g_tick_state.timer->stop();
        if (!st.has_value()) {
            g_tick_state.all_ok = false;
        }
    }
}

// TC-117 Cache-disabled IRAM SteadyClock probe
struct CacheProbeArgs {
    idf_cpp::timer::TimePoint t0{};
    idf_cpp::timer::TimePoint t1{};
};

void IDF_CPP_IRAM_ATTR cache_disabled_now_probe(void *raw) {
    auto *probe = static_cast<CacheProbeArgs *>(raw);
    probe->t0 = idf_cpp::timer::SteadyClock::now();
    esp_rom_delay_us(50U);
    probe->t1 = idf_cpp::timer::now();
}

#if defined(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD) && \
    (CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD)
struct IsrDumpTaskArgs {
    std::atomic<bool> stop{false};
    SemaphoreHandle_t done{nullptr};
    bool ok{true};
};

void isr_dump_helper_task(void *raw) {
    auto *args = static_cast<IsrDumpTaskArgs *>(raw);
    while (!args->stop.load(std::memory_order_acquire)) {
        if (!idf_cpp::timer::dump(nullptr).has_value()) {
            args->ok = false;
        }
        vTaskDelay(1);
    }
    xSemaphoreGive(args->done);
    vTaskDelete(nullptr);
}
#endif

} // namespace

// ===========================================================================
// TC-083: Timer ordering in dump() and next_alarm()
// ===========================================================================
TEST_CASE("timer ordering in dump and next_alarm [TC-083]", "[timer][S0][QEMU][TC-083]") {
    constexpr std::array<uint64_t, 6> kTimeouts{10000ULL, 1000ULL, 10000ULL,
                                                5000ULL,  20000ULL, 1000ULL};
    constexpr std::array<std::size_t, 6> kIndices{3U, 0U, 4U, 2U, 5U, 1U};
    constexpr std::array<const char *, 6> kNames{"timer0", "timer1", "timer2",
                                                 "timer3", "timer4", "timer5"};

    std::array<idf_cpp::timer::HighResTimer, 6> timers{};
    std::array<esp_timer_handle_t, 6> handles{};

    for (std::size_t i = 0; i < timers.size(); ++i) {
        auto res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = idf_cpp::zstring_view::from_c_str(kNames[i]),
                                    .skip_unhandled_events = false},
            []() {});
        TEST_ASSERT_TRUE(res.has_value());
        timers[i] = std::move(*res);
        handles[i] = timers[i].native_handle();
        TEST_ASSERT_EQUAL_INT(static_cast<int>(idf_cpp::timer::DispatchMethod::Task),
                              static_cast<int>(timers[i].dispatch_method()));

        const auto us = std::chrono::microseconds{static_cast<int64_t>(kTimeouts[i] * 1000ULL)};
        TEST_ASSERT_TRUE(timers[i].start_once(us).has_value());
    }

    const auto next = idf_cpp::timer::next_alarm();
    TEST_ASSERT_TRUE(next.has_value());

    std::array<char, 2048> stream_buf{};
    FILE *stream = fmemopen(stream_buf.data(), stream_buf.size(), "r+");
    TEST_ASSERT_NOT_NULL(stream);
    const idf_cpp::Status dumped = idf_cpp::timer::dump(stream);

    for (auto &t : timers) {
        TEST_ASSERT_TRUE(t.stop().has_value());
        t.reset();
    }

    std::fflush(stream);
    std::fseek(stream, 0, SEEK_SET);

    std::array<char, 160> line{};
    const bool hdr1 = (std::fgets(line.data(), static_cast<int>(line.size()), stream) != nullptr);
    const bool hdr2 = (std::fgets(line.data(), static_cast<int>(line.size()), stream) != nullptr);

    bool order_ok = dumped.has_value() && hdr1 && hdr2;
    for (std::size_t i = 0; i < timers.size() && order_ok; ++i) {
        if (std::fgets(line.data(), static_cast<int>(line.size()), stream) == nullptr) {
            order_ok = false;
            break;
        }
        const std::string_view sv{line.data()};
        if constexpr (idf_cpp::timer::kProfilingEnabled) {
            if (!sv.starts_with("timer")) {
                order_ok = false;
                break;
            }
            std::size_t timer_id = 99U;
            const auto [ptr, ec] =
                std::from_chars(sv.data() + 5, sv.data() + sv.size(), timer_id);
            (void)ptr;
            if (ec != std::errc{} || timer_id >= kIndices.size() || kIndices[timer_id] != i) {
                order_ok = false;
                break;
            }
        } else {
            if (!sv.starts_with("timer@0x")) {
                order_ok = false;
                break;
            }
            uintptr_t parsed_addr = 0U;
            const auto [ptr, ec] =
                std::from_chars(sv.data() + 8, sv.data() + sv.size(), parsed_addr, 16);
            (void)ptr;
            if (ec != std::errc{}) {
                order_ok = false;
                break;
            }
            bool matched = false;
            for (std::size_t j = 0; j < handles.size(); ++j) {
                if (kIndices[j] == i &&
                    reinterpret_cast<esp_timer_handle_t>(parsed_addr) == handles[j]) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                order_ok = false;
                break;
            }
        }
    }

    std::fclose(stream);
    vTaskDelay(3);
    TEST_ASSERT_TRUE(order_ok);
}

// ===========================================================================
// TC-084: Multi-core alarm start/restart stress
// ===========================================================================
TEST_CASE("timer alarm stress across cores [TC-084]", "[timer][S0][QEMU][TC-084]") {
    SemaphoreHandle_t done = xSemaphoreCreateCounting(CONFIG_FREERTOS_NUMBER_OF_CORES, 0);
    TEST_ASSERT_NOT_NULL(done);

    std::array<AlarmStressArgs, CONFIG_FREERTOS_NUMBER_OF_CORES> args{};
    for (int core = 0; core < CONFIG_FREERTOS_NUMBER_OF_CORES; ++core) {
        args[static_cast<std::size_t>(core)].done = done;
        const BaseType_t created = xTaskCreatePinnedToCore(
            alarm_stress_worker, "tmr_stress", 4096U, &args[static_cast<std::size_t>(core)],
            uxTaskPriorityGet(nullptr), nullptr, core);
        TEST_ASSERT_EQUAL(pdPASS, created);
    }

    bool all_joined = true;
    for (int core = 0; core < CONFIG_FREERTOS_NUMBER_OF_CORES; ++core) {
        if (xSemaphoreTake(done, pdMS_TO_TICKS(5000)) != pdTRUE) {
            all_joined = false;
        }
    }
    vSemaphoreDelete(done);
    vTaskDelay(3);

    TEST_ASSERT_TRUE(all_joined);
    for (const auto &a : args) {
        TEST_ASSERT_TRUE(a.ok);
    }
}

// ===========================================================================
// TC-085..TC-086: One-shot & periodic delay accuracy, period(), expiry_time()
// ===========================================================================
TEST_CASE("timer one-shot and periodic delay accuracy and metadata [TC-085][TC-086]",
          "[timer][S0][QEMU][TC-085][TC-086]") {
    // TC-085: One-shot delays + period() == 0us + expiry_time()
    {
        std::atomic<int64_t> t_end_us{0};
        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "oneshot", .skip_unhandled_events = false},
            [&t_end_us]() {
                t_end_us.store(to_us(idf_cpp::timer::SteadyClock::now()), std::memory_order_release);
            });
        TEST_ASSERT_TRUE(t_res.has_value());
        idf_cpp::timer::HighResTimer timer = std::move(*t_res);

        const auto p_res = timer.period();
        TEST_ASSERT_TRUE(p_res.has_value());
        TEST_ASSERT_TRUE(p_res->count() == 0);

        const auto disarmed_exp = timer.expiry_time();
        TEST_ASSERT_TRUE(disarmed_exp.has_value());
        TEST_ASSERT_TRUE(to_us(*disarmed_exp) == 0);

        constexpr std::array<int64_t, 4> kDelaysMs{20, 100, 200, 250};
        for (int64_t d_ms : kDelaysMs) {
            t_end_us.store(0, std::memory_order_release);
            const auto t_start = idf_cpp::timer::SteadyClock::now();
            TEST_ASSERT_TRUE(
                timer.start_once(std::chrono::milliseconds{d_ms}).has_value());

            const auto armed_exp = timer.expiry_time();
            TEST_ASSERT_TRUE(armed_exp.has_value());
            TEST_ASSERT_TRUE(*armed_exp >= t_start);

            vTaskDelay(pdMS_TO_TICKS(static_cast<TickType_t>(d_ms * 2)));
            const int64_t end_val = t_end_us.load(std::memory_order_acquire);
            TEST_ASSERT_TRUE(end_val != 0);
            const idf_cpp::timer::TimePoint t_end{idf_cpp::timer::Microseconds{end_val}};
            const int64_t elapsed_ms = diff_ms(t_end, t_start);
            std::printf("TC-085 one-shot target=%lld ms actual=%lld ms\n",
                        static_cast<long long>(d_ms), static_cast<long long>(elapsed_ms));
            TEST_ASSERT_TRUE(elapsed_ms >= d_ms - portTICK_PERIOD_MS);
            TEST_ASSERT_TRUE(elapsed_ms <= d_ms + 100);
        }

        TEST_ASSERT_TRUE(idf_cpp::timer::dump(stdout).has_value());
        timer.reset();
        vTaskDelay(3);
    }

    // TC-086: Periodic 100ms timer x 16 intervals (10ms busy work in cb) + expiry_time() not_supported
    {
        constexpr std::size_t kNumIntervals = 16U;
        constexpr int64_t kPeriodMs = 100;

        struct PeriodicState {
            idf_cpp::timer::HighResTimer timer{};
            std::size_t cur{0};
            std::array<int64_t, kNumIntervals> intervals_ms{};
            idf_cpp::timer::TimePoint t_start{};
            SemaphoreHandle_t done{nullptr};
        } st{};
        st.done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(st.done);

        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "periodic16", .skip_unhandled_events = false},
            [&st]() {
                const auto now_tp = idf_cpp::timer::SteadyClock::now();
                if (st.cur < kNumIntervals) {
                    st.intervals_ms[st.cur++] = diff_ms(now_tp, st.t_start);
                }
                esp_rom_delay_us(10000U);
                if (st.cur == kNumIntervals) {
                    const idf_cpp::Status stop_st = st.timer.stop();
                    (void)stop_st;
                    (void)xSemaphoreGive(st.done);
                }
            });
        TEST_ASSERT_TRUE(t_res.has_value());
        st.timer = std::move(*t_res);

        st.t_start = idf_cpp::timer::SteadyClock::now();
        TEST_ASSERT_TRUE(st.timer.start_periodic(100ms).has_value());

        const auto p_res = st.timer.period();
        TEST_ASSERT_TRUE(p_res.has_value());
        TEST_ASSERT_TRUE(p_res->count() == 100000);

        const auto exp_res = st.timer.expiry_time();
        TEST_ASSERT_FALSE(exp_res.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::not_supported().code(), exp_res.error().code());

        const BaseType_t finished =
            xSemaphoreTake(st.done, pdMS_TO_TICKS(kPeriodMs * kNumIntervals * 2));
        TEST_ASSERT_TRUE(idf_cpp::timer::dump(stdout).has_value());
        st.timer.reset();
        vSemaphoreDelete(st.done);
        vTaskDelay(3);

        TEST_ASSERT_EQUAL(pdTRUE, finished);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(kNumIntervals),
                                 static_cast<uint32_t>(st.cur));
        for (std::size_t i = 0; i < kNumIntervals; ++i) {
            const int64_t expected_ms = static_cast<int64_t>(i + 1U) * kPeriodMs;
            TEST_ASSERT_TRUE(st.intervals_ms[i] >= expected_ms - portTICK_PERIOD_MS);
            TEST_ASSERT_TRUE(st.intervals_ms[i] <= expected_ms + 120);
        }
    }
}

// ===========================================================================
// TC-087: Multiple chained one-shot timers ordering
// ===========================================================================
TEST_CASE("multiple one-shot timers chained ordering [TC-087]", "[timer][S0][QEMU][TC-087]") {
    constexpr std::size_t kSteps = 5U;
    constexpr std::array<int, kSteps * 3U> kExpectedOrder{1, 2, 3, 2, 1, 3, 1, 2,
                                                          1, 3, 2, 1, 3, 3, 2};

    struct ChainNode {
        int id{0};
        std::array<int, kSteps> intervals_ms{};
        std::size_t step{0};
        idf_cpp::timer::HighResTimer timer{};
        bool pass{true};
    };

    SemaphoreHandle_t done = xSemaphoreCreateCounting(3, 0);
    TEST_ASSERT_NOT_NULL(done);

    std::size_t order_idx = 0U;
    std::array<ChainNode, 3> nodes{
        ChainNode{.id = 1, .intervals_ms = {30, 120, 60, 120, 90}},
        ChainNode{.id = 2, .intervals_ms = {60, 60, 180, 90, 120}},
        ChainNode{.id = 3, .intervals_ms = {90, 90, 180, 90, 30}},
    };

    for (std::size_t i = 0; i < nodes.size(); ++i) {
        ChainNode *node = &nodes[i];
        auto res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "chain", .skip_unhandled_events = false},
            [node, &order_idx, &kExpectedOrder, done]() {
                if (order_idx >= kExpectedOrder.size() || kExpectedOrder[order_idx] != node->id) {
                    node->pass = false;
                    const idf_cpp::Status stop_st = node->timer.stop();
                    (void)stop_st;
                    (void)xSemaphoreGive(done);
                    return;
                }
                ++order_idx;
                if (++node->step == kSteps) {
                    const idf_cpp::Status stop_st = node->timer.stop();
                    (void)stop_st;
                    (void)xSemaphoreGive(done);
                    return;
                }
                const idf_cpp::Status arm_st = node->timer.start_once(
                    std::chrono::milliseconds{node->intervals_ms[node->step]});
                if (!arm_st.has_value()) {
                    node->pass = false;
                }
            });
        TEST_ASSERT_TRUE(res.has_value());
        node->timer = std::move(*res);
    }

    for (auto &node : nodes) {
        TEST_ASSERT_TRUE(
            node.timer.start_once(std::chrono::milliseconds{node.intervals_ms[0]}).has_value());
    }

    int completed = 0;
    for (int i = 0; i < 3; ++i) {
        if (xSemaphoreTake(done, pdMS_TO_TICKS(2000)) == pdTRUE) {
            ++completed;
        }
    }

    TEST_ASSERT_TRUE(idf_cpp::timer::dump(stdout).has_value());
    for (auto &node : nodes) {
        node.timer.reset();
    }
    vSemaphoreDelete(done);
    vTaskDelay(3);

    TEST_ASSERT_EQUAL(3, completed);
    for (const auto &node : nodes) {
        TEST_ASSERT_TRUE(node.pass);
    }
    TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(kExpectedOrder.size()),
                             static_cast<uint32_t>(order_idx));
}

// ===========================================================================
// TC-088: Short intervals near-simultaneous expiry
// ===========================================================================
TEST_CASE("short-interval near-simultaneous timers [TC-088]", "[timer][S0][QEMU][TC-088]") {
    SemaphoreHandle_t sem = xSemaphoreCreateCounting(2, 0);
    TEST_ASSERT_NOT_NULL(sem);

    auto r1 = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "short1", .skip_unhandled_events = false},
        [sem]() { (void)xSemaphoreGive(sem); });
    auto r2 = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "short2", .skip_unhandled_events = false},
        [sem]() { (void)xSemaphoreGive(sem); });
    TEST_ASSERT_TRUE(r1.has_value() && r2.has_value());

    constexpr int64_t kBaseUs = 10000;
    bool all_ok = true;
    for (int delta = -150; delta < 150; delta += 5) {
        if (!r1->start_once(std::chrono::microseconds{kBaseUs}).has_value() ||
            !r2->start_once(std::chrono::microseconds{kBaseUs + delta}).has_value()) {
            all_ok = false;
            break;
        }
        const BaseType_t got1 = xSemaphoreTake(sem, pdMS_TO_TICKS(200));
        const BaseType_t got2 = xSemaphoreTake(sem, pdMS_TO_TICKS(200));
        if (got1 != pdTRUE || got2 != pdTRUE) {
            all_ok = false;
            break;
        }
        const idf_cpp::Status s1 = r1->stop();
        const idf_cpp::Status s2 = r2->stop();
        if (s1.has_value() || s1.error() != idf_cpp::Error::invalid_state() ||
            s2.has_value() || s2.error() != idf_cpp::Error::invalid_state()) {
            all_ok = false;
            break;
        }
    }

    r1->reset();
    r2->reset();
    vSemaphoreDelete(sem);
    vTaskDelay(3);
    TEST_ASSERT_TRUE(all_ok);
}

// ===========================================================================
// TC-089..TC-090: SteadyClock::now() latency & multi-core monotonicity
// ===========================================================================
TEST_CASE("SteadyClock::now() latency and multi-core monotonicity [TC-089][TC-090]",
          "[timer][S0][QEMU][TC-089][TC-090]") {
    // TC-089: 10000 calls to SteadyClock::now() / now()
    {
        constexpr int kIters = 10000;
        const auto begin = idf_cpp::timer::SteadyClock::now();
        auto prev = begin;
        bool mono = true;
        for (int i = 0; i < kIters; ++i) {
            const auto cur = idf_cpp::timer::now();
            if (cur < prev) {
                mono = false;
                break;
            }
            prev = cur;
        }
        const int64_t ns_per_call = ((prev - begin).count() * 1000) / kIters;
        std::printf("TC-089 SteadyClock::now() ~%lld ns/call\n",
                    static_cast<long long>(ns_per_call));
        TEST_ASSERT_TRUE(mono);
        TEST_ASSERT_TRUE(ns_per_call >= 0);
    }

    // TC-090: Multi-core monotonicity without disabling interrupts
    {
        SemaphoreHandle_t done = xSemaphoreCreateCounting(CONFIG_FREERTOS_NUMBER_OF_CORES, 0);
        TEST_ASSERT_NOT_NULL(done);
        std::array<MonotonicWorkerArgs, CONFIG_FREERTOS_NUMBER_OF_CORES> states{};
        for (int i = 0; i < CONFIG_FREERTOS_NUMBER_OF_CORES; ++i) {
            states[static_cast<std::size_t>(i)].done = done;
            const BaseType_t created = xTaskCreatePinnedToCore(
                monotonic_worker_task, "tmr_mono", 4096U, &states[static_cast<std::size_t>(i)], 6,
                nullptr, i);
            TEST_ASSERT_EQUAL(pdPASS, created);
        }

        bool all_joined = true;
        for (int i = 0; i < CONFIG_FREERTOS_NUMBER_OF_CORES; ++i) {
            if (xSemaphoreTake(done, pdMS_TO_TICKS(5000)) != pdTRUE) {
                all_joined = false;
            }
        }
        vSemaphoreDelete(done);

        TEST_ASSERT_TRUE(all_joined);
        for (const auto &s : states) {
            TEST_ASSERT_TRUE(s.pass);
            TEST_ASSERT_TRUE(s.samples > 0);
        }
    }
}

// ===========================================================================
// TC-091: Dump 200 named timers buffer growth
// ===========================================================================
TEST_CASE("dump 200 named timers buffer growth [TC-091]", "[timer][S0][QEMU][TC-091]") {
    constexpr std::size_t kNumTimers = 200U;
    // Heap-allocate name storage before timers so names outlive timers even with kProfilingEnabled.
    std::vector<std::array<char, 32>> names(kNumTimers);
    std::vector<idf_cpp::timer::HighResTimer> timers{};
    timers.reserve(kNumTimers);

    bool all_created = true;
    for (std::size_t i = 0; i < kNumTimers; ++i) {
        std::snprintf(names[i].data(), names[i].size(), "test_timer_number_%u",
                      static_cast<unsigned>(i));
        auto res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = idf_cpp::zstring_view::from_c_str(names[i].data()),
                                    .skip_unhandled_events = false},
            []() {});
        if (!res.has_value()) {
            all_created = false;
            break;
        }
        timers.push_back(std::move(*res));
    }

    const idf_cpp::Status dumped = idf_cpp::timer::dump(stdout);
    timers.clear();
    vTaskDelay(3);

    TEST_ASSERT_TRUE(all_created);
    TEST_ASSERT_TRUE(dumped.has_value());
}

// ===========================================================================
// TC-092..TC-093: Self-destruction from Task callback & cross-task teardown
// ===========================================================================
TEST_CASE("self-destruction from callback and cross-task destruction [TC-092][TC-093]",
          "[timer][S0][QEMU][TC-092][TC-093]") {
    // TC-092: Self-destruction from Task timer's own callback
    {
        struct SelfDestroyCtx {
            std::optional<idf_cpp::timer::HighResTimer> timer{};
            SemaphoreHandle_t done{nullptr};
            int post_reset_check{0};
        } ctx{};
        ctx.done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(ctx.done);

        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "self_del", .skip_unhandled_events = false},
            [&ctx]() {
                ctx.timer.reset();
                ctx.post_reset_check = 0xBEEF;
                (void)xSemaphoreGive(ctx.done);
            });
        TEST_ASSERT_TRUE(t_res.has_value());
        ctx.timer = std::move(*t_res);

        TEST_ASSERT_TRUE(ctx.timer->start_once(10ms).has_value());
        const BaseType_t taken = xSemaphoreTake(ctx.done, pdMS_TO_TICKS(1000));
        vSemaphoreDelete(ctx.done);
        vTaskDelay(3);

        TEST_ASSERT_EQUAL(pdTRUE, taken);
        TEST_ASSERT_FALSE(ctx.timer.has_value());
        TEST_ASSERT_EQUAL(0xBEEF, ctx.post_reset_check);
        TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
    }

    // TC-093: Delete timer from separate task triggered by callback (waits for drain)
    {
        struct CrossTaskDelCtx {
            SemaphoreHandle_t delete_start{nullptr};
            SemaphoreHandle_t test_done{nullptr};
            std::atomic<bool> cb_finished{false};
            bool drained_before_destroy{false};
            idf_cpp::timer::HighResTimer timer{};
        } ctx{};
        ctx.delete_start = xSemaphoreCreateBinary();
        ctx.test_done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(ctx.delete_start);
        TEST_ASSERT_NOT_NULL(ctx.test_done);

        auto deleter = [](void *raw) {
            auto *c = static_cast<CrossTaskDelCtx *>(raw);
            (void)xSemaphoreTake(c->delete_start, portMAX_DELAY);
            c->timer.reset(); // Blocks via esp_timer_stop_blocking until callback finishes
            c->drained_before_destroy = c->cb_finished.load(std::memory_order_acquire);
            (void)xSemaphoreGive(c->test_done);
            vTaskDelete(nullptr);
        };

        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "cross_del", .skip_unhandled_events = false},
            [&ctx]() {
                (void)xSemaphoreGive(ctx.delete_start);
                vTaskDelay(pdMS_TO_TICKS(30));
                ctx.cb_finished.store(true, std::memory_order_release);
            });
        TEST_ASSERT_TRUE(t_res.has_value());
        ctx.timer = std::move(*t_res);

        const BaseType_t created =
            xTaskCreate(deleter, "tmr_del_task", 4096U, &ctx, 5, nullptr);
        TEST_ASSERT_EQUAL(pdPASS, created);

        TEST_ASSERT_TRUE(ctx.timer.start_once(100us).has_value());
        const BaseType_t taken = xSemaphoreTake(ctx.test_done, pdMS_TO_TICKS(3000));

        vSemaphoreDelete(ctx.delete_start);
        vSemaphoreDelete(ctx.test_done);
        vTaskDelay(3);

        TEST_ASSERT_EQUAL(pdTRUE, taken);
        TEST_ASSERT_TRUE(ctx.drained_before_destroy);
        TEST_ASSERT_FALSE(ctx.timer.is_valid());
    }
}

// ===========================================================================
// TC-094..TC-095 & TC-099: TimePoint scheduling, past-alarm rejection, zero-delay
// ===========================================================================
TEST_CASE("time-point scheduling, past-alarm rejection, and zero-delay boundary "
          "[TC-094][TC-095][TC-099]",
          "[timer][S0][QEMU][TC-094][TC-095][TC-099]") {
    // TC-094 & TC-095: SteadyClock advancement & start_once_at / start_periodic_at / restart_at
    {
        SemaphoreHandle_t fired = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(fired);
        idf_cpp::timer::TimePoint cb_time{};

        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "tp_sched", .skip_unhandled_events = false},
            [&cb_time, fired]() {
                cb_time = idf_cpp::timer::SteadyClock::now();
                (void)xSemaphoreGive(fired);
            });
        TEST_ASSERT_TRUE(t_res.has_value());
        idf_cpp::timer::HighResTimer timer = std::move(*t_res);

        const auto t0 = idf_cpp::timer::SteadyClock::now();
        const auto target = t0 + 20ms;
        TEST_ASSERT_TRUE(timer.start_once_at(target).has_value());

        const auto exp_res = timer.expiry_time();
        TEST_ASSERT_TRUE(exp_res.has_value());
        TEST_ASSERT_TRUE(to_us(target) == to_us(*exp_res));

        const BaseType_t taken = xSemaphoreTake(fired, pdMS_TO_TICKS(500));
        TEST_ASSERT_EQUAL(pdTRUE, taken);
        TEST_ASSERT_TRUE(cb_time >= target);

        // start_periodic_at
        cb_time = idf_cpp::timer::TimePoint{};
        const auto p_first = idf_cpp::timer::SteadyClock::now() + 15ms;
        TEST_ASSERT_TRUE(timer.start_periodic_at(20ms, p_first).has_value());
        const BaseType_t p_taken = xSemaphoreTake(fired, pdMS_TO_TICKS(500));
        TEST_ASSERT_EQUAL(pdTRUE, p_taken);
        TEST_ASSERT_TRUE(cb_time >= p_first);
        TEST_ASSERT_TRUE(timer.stop_blocking().has_value());

        // TC-099: Reject past or negative TimePoint without arming an underflowed alarm; 0us fires
        const auto now_tp = idf_cpp::timer::SteadyClock::now();
        const auto past_tp = now_tp - 500us;
        const auto neg_tp = idf_cpp::timer::TimePoint{-1us};

        const idf_cpp::Status past_once = timer.start_once_at(past_tp);
        const idf_cpp::Status neg_once = timer.start_once_at(neg_tp);
        const idf_cpp::Status past_per = timer.start_periodic_at(10ms, past_tp);
        const idf_cpp::Status neg_per = timer.start_periodic_at(10ms, neg_tp);
        const idf_cpp::Status neg_rel = timer.start_once(-1us);
        const idf_cpp::Status zero_per = timer.start_periodic(0us);

        TEST_ASSERT_FALSE(past_once.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), past_once.error().code());
        TEST_ASSERT_FALSE(neg_once.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), neg_once.error().code());
        TEST_ASSERT_FALSE(past_per.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), past_per.error().code());
        TEST_ASSERT_FALSE(neg_per.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), neg_per.error().code());
        TEST_ASSERT_FALSE(neg_rel.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), neg_rel.error().code());
        TEST_ASSERT_FALSE(zero_per.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), zero_per.error().code());

        // Armed restart_at rejecting past alarm_time
        TEST_ASSERT_TRUE(timer.start_once(100ms).has_value());
        const idf_cpp::Status bad_restart_at =
            timer.restart_at(0us, idf_cpp::timer::SteadyClock::now() - 100us);
        TEST_ASSERT_FALSE(bad_restart_at.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), bad_restart_at.error().code());
        const idf_cpp::Status good_restart_at =
            timer.restart_at(0us, idf_cpp::timer::SteadyClock::now() + 10ms);
        TEST_ASSERT_TRUE(good_restart_at.has_value());
        TEST_ASSERT_EQUAL(pdTRUE, xSemaphoreTake(fired, pdMS_TO_TICKS(500)));

        // Zero-microsecond timeout fires immediately
        TEST_ASSERT_TRUE(timer.start_once(0us).has_value());
        const BaseType_t zero_taken = xSemaphoreTake(fired, pdMS_TO_TICKS(200));

        timer.reset();
        vSemaphoreDelete(fired);
        vTaskDelay(3);
        TEST_ASSERT_EQUAL(pdTRUE, zero_taken);
    }
}

// ===========================================================================
// TC-096: Start/stop/stop_blocking from FreeRTOS tick ISR hook
// ===========================================================================
TEST_CASE("start and stop timer from ISR context [TC-096]", "[timer][S0][QEMU][TC-096]") {
    auto t_res = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "isr_ctl", .skip_unhandled_events = false}, []() {});
    TEST_ASSERT_TRUE(t_res.has_value());
    idf_cpp::timer::HighResTimer timer = std::move(*t_res);

    SemaphoreHandle_t done = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(done);

    g_tick_state = TickHookState{
        .timer = &timer,
        .done = done,
        .step = 0,
        .all_ok = true,
        .stop_blocking_from_isr_ok = false,
    };

    TEST_ESP_OK(esp_register_freertos_tick_hook(test_tick_isr_hook));
    const BaseType_t taken = xSemaphoreTake(done, pdMS_TO_TICKS(2000));
    esp_deregister_freertos_tick_hook(test_tick_isr_hook);
    g_tick_state.timer = nullptr;
    g_tick_state.done = nullptr;

    timer.reset();
    vSemaphoreDelete(done);
    vTaskDelay(3);

    TEST_ASSERT_EQUAL(pdTRUE, taken);
    TEST_ASSERT_TRUE(g_tick_state.all_ok);
    TEST_ASSERT_TRUE(g_tick_state.stop_blocking_from_isr_ok);
}

// ===========================================================================
// TC-097..TC-098: Monotonicity under dual-core stalls & re-arming contention
// ===========================================================================
TEST_CASE("monotonicity under dual-core interrupt contention and alarm re-arming [TC-097][TC-098]",
          "[timer][S0][QEMU][TC-097][TC-098]") {
    std::atomic<bool> stop_flag{false};
    std::atomic<bool> time_jumped{false};

#if !defined(CONFIG_FREERTOS_UNICORE) && defined(SOC_DPORT_WORKAROUND) && (SOC_DPORT_WORKAROUND)
    constexpr UBaseType_t kWorkerCount = 2U;
#else
    constexpr UBaseType_t kWorkerCount = 1U;
#endif
    SemaphoreHandle_t done = xSemaphoreCreateCounting(kWorkerCount, 0);
    TEST_ASSERT_NOT_NULL(done);

    struct CheckTimeCtx {
        std::atomic<bool> *stop{nullptr};
        std::atomic<bool> *jumped{nullptr};
        SemaphoreHandle_t done{nullptr};
    } check_ctx{&stop_flag, &time_jumped, done};

    auto check_time_task = [](void *raw) {
        auto *ctx = static_cast<CheckTimeCtx *>(raw);
        auto t_prev = idf_cpp::timer::SteadyClock::now();
        while (!ctx->stop->load(std::memory_order_acquire)) {
            const auto t_cur = idf_cpp::timer::SteadyClock::now();
            if (t_cur < t_prev) {
                ctx->jumped->store(true, std::memory_order_release);
            }
            t_prev = t_cur;
            vTaskDelay(1);
        }
        (void)xSemaphoreGive(ctx->done);
        vTaskDelete(nullptr);
    };

    const BaseType_t check_ok =
        xTaskCreatePinnedToCore(check_time_task, "chk_mono", 3072U, &check_ctx, 5, nullptr, 0);
    if (check_ok != pdPASS) {
        vSemaphoreDelete(done);
        TEST_FAIL_MESSAGE("Failed to create check_time_task");
    }

#if !defined(CONFIG_FREERTOS_UNICORE) && defined(SOC_DPORT_WORKAROUND) && (SOC_DPORT_WORKAROUND)
    struct DportStallCtx {
        std::atomic<bool> *stop{nullptr};
        SemaphoreHandle_t done{nullptr};
    } dport_ctx{&stop_flag, done};

    auto dport_stall_task = [](void *raw) {
        auto *ctx = static_cast<DportStallCtx *>(raw);
        while (!ctx->stop->load(std::memory_order_acquire)) {
            DPORT_STALL_OTHER_CPU_START();
            esp_rom_delay_us(3U);
            DPORT_STALL_OTHER_CPU_END();
            vTaskDelay(1);
        }
        (void)xSemaphoreGive(ctx->done);
        vTaskDelete(nullptr);
    };
    const BaseType_t dport_ok =
        xTaskCreatePinnedToCore(dport_stall_task, "dport_stall", 3072U, &dport_ctx, 5, nullptr, 1);
    if (dport_ok != pdPASS) {
        stop_flag.store(true, std::memory_order_release);
        (void)xSemaphoreTake(done, pdMS_TO_TICKS(2000));
        vSemaphoreDelete(done);
        TEST_FAIL_MESSAGE("Failed to create dport_stall_task");
    }
#endif

    // TC-097: Two 9ms periodic timers
    auto p0 = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "p9_0", .skip_unhandled_events = false}, []() {});
    auto p1 = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "p9_1", .skip_unhandled_events = false}, []() {});
    TEST_ASSERT_TRUE(p0.has_value() && p1.has_value());
    TEST_ASSERT_TRUE(p0->start_periodic(9000us).has_value());
    TEST_ASSERT_TRUE(p1->start_periodic(9000us).has_value());

    // TC-098: 5ms periodic + self-rearming 9990us one-shot timer
    std::optional<idf_cpp::timer::HighResTimer> oneshot_opt{};
    auto o_res = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "rearm_1", .skip_unhandled_events = false},
        [&oneshot_opt, &stop_flag]() {
            if (!stop_flag.load(std::memory_order_acquire) && oneshot_opt.has_value()) {
                const idf_cpp::Status rearm_st = oneshot_opt->start_once(5000us);
                (void)rearm_st;
            }
        });
    TEST_ASSERT_TRUE(o_res.has_value());
    oneshot_opt = std::move(*o_res);
    TEST_ASSERT_TRUE(oneshot_opt->start_once(9990us).has_value());

    // Scaled 300ms contention run (mirrors 15s/20s ESP-IDF soak)
    vTaskDelay(pdMS_TO_TICKS(300));
    stop_flag.store(true, std::memory_order_release);

    const idf_cpp::Status sp0 = p0->stop_blocking();
    const idf_cpp::Status sp1 = p1->stop_blocking();
    const idf_cpp::Status so1 = oneshot_opt->stop_blocking();
    (void)sp0;
    (void)sp1;
    (void)so1;
    p0->reset();
    p1->reset();
    oneshot_opt.reset();

    bool all_joined = true;
    for (UBaseType_t i = 0; i < kWorkerCount; ++i) {
        if (xSemaphoreTake(done, pdMS_TO_TICKS(2000)) != pdTRUE) {
            all_joined = false;
        }
    }
    vSemaphoreDelete(done);
    vTaskDelay(3);

    TEST_ASSERT_TRUE(all_joined);
    TEST_ASSERT_FALSE(time_jumped.load(std::memory_order_acquire));
}

// ===========================================================================
// TC-100: Periodic timer callback latency against next_alarm()
// ===========================================================================
TEST_CASE("periodic timer callback latency against next_alarm [TC-100]",
          "[timer][S0][QEMU][TC-100]") {
    std::atomic<int64_t> cb_us{0};
    auto t_res = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "latency", .skip_unhandled_events = false},
        [&cb_us]() { cb_us.store(to_us(idf_cpp::timer::SteadyClock::now()), std::memory_order_release); });
    TEST_ASSERT_TRUE(t_res.has_value());
    idf_cpp::timer::HighResTimer timer = std::move(*t_res);

    TEST_ASSERT_TRUE(timer.start_periodic(50ms).has_value());
    for (int i = 0; i < 5; ++i) {
        const auto exp_opt = idf_cpp::timer::next_alarm();
        TEST_ASSERT_TRUE(exp_opt.has_value());
        const int64_t expected_us = to_us(*exp_opt);
        const int64_t prev_cb = cb_us.load(std::memory_order_acquire);
        int64_t cur_cb = prev_cb;
        for (int w = 0; w < 100 && cur_cb == prev_cb; ++w) {
            vTaskDelay(pdMS_TO_TICKS(10));
            cur_cb = cb_us.load(std::memory_order_acquire);
        }
        const int64_t latency_us = cur_cb - expected_us;
        std::printf("TC-100 tick %d latency=%lld us\n", i, static_cast<long long>(latency_us));
        TEST_ASSERT_TRUE(cur_cb != prev_cb);
        TEST_ASSERT_TRUE(latency_us >= 0);
        TEST_ASSERT_TRUE(latency_us < 100000); // Tolerates QEMU host scheduling jitter
    }

    TEST_ASSERT_TRUE(idf_cpp::timer::dump(stdout).has_value());
    TEST_ASSERT_TRUE(timer.stop_blocking().has_value());
    timer.reset();
    vTaskDelay(3);
}

// ===========================================================================
// TC-101..TC-102: Restarting periodic and one-shot timers + error contracts
// ===========================================================================
TEST_CASE("restarting periodic and one-shot timers [TC-101][TC-102]",
          "[timer][S0][QEMU][TC-101][TC-102]") {
    // Disarmed restart() returns Error::invalid_state(); negative duration returns Error::invalid_arg()
    {
        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "rst_err", .skip_unhandled_events = false}, []() {});
        TEST_ASSERT_TRUE(t_res.has_value());
        const idf_cpp::Status disarmed_rst = t_res->restart(10ms);
        TEST_ASSERT_FALSE(disarmed_rst.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), disarmed_rst.error().code());

        TEST_ASSERT_TRUE(t_res->start_once(100ms).has_value());
        const idf_cpp::Status neg_rst = t_res->restart(-1us);
        TEST_ASSERT_FALSE(neg_rst.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_arg().code(), neg_rst.error().code());
        TEST_ASSERT_TRUE(t_res->stop().has_value());
    }

    // TC-101: Periodic timer restart defers expiry & updates period
    {
        std::atomic<int> trig{0};
        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "rst_per", .skip_unhandled_events = false},
            [&trig]() { trig.fetch_add(1, std::memory_order_acq_rel); });
        TEST_ASSERT_TRUE(t_res.has_value());
        idf_cpp::timer::HighResTimer timer = std::move(*t_res);

        TEST_ASSERT_TRUE(timer.start_periodic(100ms).has_value());
        vTaskDelay(pdMS_TO_TICKS(50));
        TEST_ASSERT_EQUAL(0, trig.load());

        TEST_ASSERT_TRUE(timer.restart(100ms).has_value());
        vTaskDelay(pdMS_TO_TICKS(55));
        TEST_ASSERT_EQUAL(0, trig.load());

        vTaskDelay(pdMS_TO_TICKS(60));
        TEST_ASSERT_EQUAL(1, trig.load());

        trig.store(0);
        vTaskDelay(pdMS_TO_TICKS(110));
        TEST_ASSERT_EQUAL(1, trig.load());

        trig.store(0);
        TEST_ASSERT_TRUE(timer.restart(50ms).has_value());
        const auto p_res = timer.period();
        TEST_ASSERT_TRUE(p_res.has_value());
        TEST_ASSERT_TRUE(p_res->count() == 50000);

        vTaskDelay(pdMS_TO_TICKS(115));
        TEST_ASSERT_EQUAL(2, trig.load());

        TEST_ASSERT_TRUE(timer.stop_blocking().has_value());
        timer.reset();
        vTaskDelay(3);
    }

    // TC-102: One-shot timer restart defers expiry and stays one-shot
    {
        std::atomic<int> trig{0};
        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "rst_one", .skip_unhandled_events = false},
            [&trig]() { trig.fetch_add(1, std::memory_order_acq_rel); });
        TEST_ASSERT_TRUE(t_res.has_value());
        idf_cpp::timer::HighResTimer timer = std::move(*t_res);

        TEST_ASSERT_TRUE(timer.start_once(100ms).has_value());
        vTaskDelay(pdMS_TO_TICKS(50));
        TEST_ASSERT_EQUAL(0, trig.load());

        TEST_ASSERT_TRUE(timer.restart(100ms).has_value());
        vTaskDelay(pdMS_TO_TICKS(55));
        TEST_ASSERT_EQUAL(0, trig.load());

        vTaskDelay(pdMS_TO_TICKS(60));
        TEST_ASSERT_EQUAL(1, trig.load());

        trig.store(0);
        vTaskDelay(pdMS_TO_TICKS(200));
        TEST_ASSERT_EQUAL(0, trig.load());

        timer.reset();
        vTaskDelay(3);
    }
}

// ===========================================================================
// TC-103..TC-108: ISR dispatch method timers & Task/ISR coexistence
// ===========================================================================
TEST_CASE("ISR dispatch method timers and Task/ISR coexistence "
          "[TC-103][TC-104][TC-105][TC-106][TC-107][TC-108]",
          "[timer][S0][QEMU][TC-103][TC-104][TC-105][TC-106][TC-107][TC-108]") {
#if defined(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD) && \
    (CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD)
    // TC-103: ISR & TASK dispatch context verification
    {
        struct IsrCtxCheck {
            std::atomic<int> *count{nullptr};
            bool in_isr_ok{true};
            void operator()(idf_cpp::IsrContext) noexcept {
                if (xPortInIsrContext() == 0) {
                    in_isr_ok = false;
                }
                count->fetch_add(1, std::memory_order_relaxed);
            }
        };
        static_assert(idf_cpp::IsrSafeCallable<IsrCtxCheck, void>);
        static std::atomic<int> isr_state_count{0};
        isr_state_count.store(0, std::memory_order_release);
        static IsrCtxCheck isr_state{};
        isr_state.count = &isr_state_count;
        isr_state.in_isr_ok = true;

        std::atomic<int> task_count{0};
        bool in_task_ok = true;

        auto t_isr = idf_cpp::timer::HighResTimer::create_isr(
            idf_cpp::timer::TimerConfig{.name = "ISR", .skip_unhandled_events = false},
            idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(isr_state));
        auto t_task = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "TASK", .skip_unhandled_events = false},
            [&task_count, &in_task_ok]() {
                if (xPortInIsrContext() != 0) {
                    in_task_ok = false;
                }
                task_count.fetch_add(1, std::memory_order_relaxed);
            });
        TEST_ASSERT_TRUE(t_isr.has_value() && t_task.has_value());
        TEST_ASSERT_EQUAL_INT(static_cast<int>(idf_cpp::timer::DispatchMethod::Isr),
                              static_cast<int>(t_isr->dispatch_method()));
        TEST_ASSERT_EQUAL_INT(static_cast<int>(idf_cpp::timer::DispatchMethod::Task),
                              static_cast<int>(t_task->dispatch_method()));

        TEST_ASSERT_TRUE(t_isr->start_periodic(40ms).has_value());
        TEST_ASSERT_TRUE(t_task->start_periodic(50ms).has_value());
        vTaskDelay(pdMS_TO_TICKS(250));

        TEST_ASSERT_TRUE(t_isr->stop_blocking().has_value());
        TEST_ASSERT_TRUE(t_task->stop_blocking().has_value());
        TEST_ASSERT_TRUE(idf_cpp::timer::dump(stdout).has_value());
        t_isr->reset();
        t_task->reset();
        vTaskDelay(3);

        TEST_ASSERT_TRUE(isr_state.in_isr_ok);
        TEST_ASSERT_TRUE(in_task_ok);
        TEST_ASSERT_TRUE(isr_state.count->load(std::memory_order_acquire) > 0);
        TEST_ASSERT_TRUE(task_count.load() > 0);
    }

    // TC-104: ISR timer is not blocked while helper task continuously calls dump(nullptr)
    {
        struct IsrNoBlock {
            std::atomic<int> *count{nullptr};
            void operator()(idf_cpp::IsrContext) noexcept {
                count->fetch_add(1, std::memory_order_relaxed);
            }
        };
        static_assert(idf_cpp::IsrSafeCallable<IsrNoBlock, void>);
        static std::atomic<int> isr_cb_count{0};
        isr_cb_count.store(0, std::memory_order_release);
        static IsrNoBlock isr_cb{};
        isr_cb.count = &isr_cb_count;

        auto t_isr = idf_cpp::timer::HighResTimer::create_isr(
            idf_cpp::timer::TimerConfig{.name = "ISR_fast", .skip_unhandled_events = false},
            idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(isr_cb));
        auto t_task = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "TASK_5ms", .skip_unhandled_events = false}, []() {});
        TEST_ASSERT_TRUE(t_isr.has_value() && t_task.has_value());

        TEST_ASSERT_TRUE(t_isr->start_periodic(500us).has_value());
        TEST_ASSERT_TRUE(t_task->start_periodic(5ms).has_value());

        IsrDumpTaskArgs dump_args{.stop = false, .done = xSemaphoreCreateBinary(), .ok = true};
        TEST_ASSERT_NOT_NULL(dump_args.done);
        TEST_ASSERT_EQUAL(pdPASS,
                          xTaskCreatePinnedToCore(isr_dump_helper_task, "dump_isr", 4096U,
                                                  &dump_args, uxTaskPriorityGet(nullptr), nullptr, 0));
        vTaskDelay(pdMS_TO_TICKS(250));
        dump_args.stop.store(true, std::memory_order_release);
        const BaseType_t joined = xSemaphoreTake(dump_args.done, pdMS_TO_TICKS(1000));
        vSemaphoreDelete(dump_args.done);

        TEST_ASSERT_TRUE(t_isr->stop_blocking().has_value());
        TEST_ASSERT_TRUE(t_task->stop_blocking().has_value());
        t_isr->reset();
        t_task->reset();
        vTaskDelay(3);

        TEST_ASSERT_EQUAL(pdTRUE, joined);
        TEST_ASSERT_TRUE(dump_args.ok);
        TEST_ASSERT_TRUE(isr_cb.count->load(std::memory_order_acquire) > 0);
    }

    // TC-105 & TC-106: Stopping TASK/ISR timer preserves remaining list's alarm
    {
        struct YieldSemCb {
            SemaphoreHandle_t done{nullptr};
            void operator()(idf_cpp::IsrContext ctx) noexcept {
                BaseType_t woken = pdFALSE;
                (void)xSemaphoreGiveFromISR(done, &woken);
                if (woken == pdTRUE) {
                    ctx.request_yield();
                }
            }
        };
        static YieldSemCb ycb{};
        ycb.done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(ycb.done);

        bool stopped_task_never_ran = true;
        auto t_isr = idf_cpp::timer::HighResTimer::create_isr(
            idf_cpp::timer::TimerConfig{.name = "ISR_keep", .skip_unhandled_events = false},
            idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(ycb));
        auto t_task = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "TASK_stop", .skip_unhandled_events = false},
            [&stopped_task_never_ran]() { stopped_task_never_ran = false; });
        TEST_ASSERT_TRUE(t_isr.has_value() && t_task.has_value());

        TEST_ASSERT_TRUE(t_isr->start_periodic(100ms).has_value());
        TEST_ASSERT_TRUE(t_task->start_once(60ms).has_value());
        TEST_ASSERT_TRUE(t_task->stop().has_value());
        const BaseType_t tc105_ok = xSemaphoreTake(ycb.done, pdMS_TO_TICKS(500));
        TEST_ASSERT_TRUE(t_isr->stop_blocking().has_value());

        // TC-106: Stop ISR timer early, TASK timer fires
        SemaphoreHandle_t task_done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(task_done);
        bool stopped_isr_never_ran = true;
        struct NeverIsr {
            bool *flag{nullptr};
            void operator()(idf_cpp::IsrContext) noexcept { *flag = false; }
        };
        static NeverIsr never_isr{};
        never_isr.flag = &stopped_isr_never_ran;

        auto t_isr2 = idf_cpp::timer::HighResTimer::create_isr(
            idf_cpp::timer::TimerConfig{.name = "ISR_stop", .skip_unhandled_events = false},
            idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(never_isr));
        auto t_task2 = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "TASK_keep", .skip_unhandled_events = false},
            [task_done]() { (void)xSemaphoreGive(task_done); });
        TEST_ASSERT_TRUE(t_isr2.has_value() && t_task2.has_value());
        TEST_ASSERT_TRUE(t_isr2->start_once(60ms).has_value());
        TEST_ASSERT_TRUE(t_task2->start_periodic(100ms).has_value());
        TEST_ASSERT_TRUE(t_isr2->stop().has_value());
        const BaseType_t tc106_ok = xSemaphoreTake(task_done, pdMS_TO_TICKS(500));
        TEST_ASSERT_TRUE(t_task2->stop_blocking().has_value());

        t_isr->reset();
        t_task->reset();
        t_isr2->reset();
        t_task2->reset();
        vSemaphoreDelete(ycb.done);
        vSemaphoreDelete(task_done);
        vTaskDelay(3);

        TEST_ASSERT_EQUAL(pdTRUE, tc105_ok);
        TEST_ASSERT_TRUE(stopped_task_never_ran);
        TEST_ASSERT_EQUAL(pdTRUE, tc106_ok);
        TEST_ASSERT_TRUE(stopped_isr_never_ran);
    }

    // TC-107 & TC-108: CPU1 ISR handling when CPU0 blocked + ISR not blocked by slow TASK cb
    {
#if !defined(CONFIG_FREERTOS_UNICORE)
        struct CpuCountCb {
            std::atomic<int> *count{nullptr};
            std::atomic<int> *isr_core{nullptr};
            void operator()(idf_cpp::IsrContext) noexcept {
                count->fetch_add(1, std::memory_order_relaxed);
                isr_core->store(static_cast<int>(xPortGetCoreID()), std::memory_order_relaxed);
            }
        };
        static_assert(idf_cpp::IsrSafeCallable<CpuCountCb, void>);
        static std::atomic<int> cpu_cb_count{0};
        static std::atomic<int> cpu_cb_core{-1};
        cpu_cb_count.store(0, std::memory_order_release);
        cpu_cb_core.store(-1, std::memory_order_release);
        static CpuCountCb cpu_cb{};
        cpu_cb.count = &cpu_cb_count;
        cpu_cb.isr_core = &cpu_cb_core;

        auto t_cpu = idf_cpp::timer::HighResTimer::create_isr(
            idf_cpp::timer::TimerConfig{.name = "cpu1_isr", .skip_unhandled_events = false},
            idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(cpu_cb));
        TEST_ASSERT_TRUE(t_cpu.has_value());
        TEST_ASSERT_TRUE(t_cpu->start_periodic(10ms).has_value());
        portDISABLE_INTERRUPTS();
        const int stalled_core = static_cast<int>(xPortGetCoreID());
        esp_rom_delay_us(100000U);
        portENABLE_INTERRUPTS();
        TEST_ASSERT_EQUAL_INT(0, stalled_core);
        TEST_ASSERT_TRUE(t_cpu->stop_blocking().has_value());
        TEST_ASSERT_TRUE(idf_cpp::timer::dump(stdout).has_value());
        t_cpu->reset();
#if defined(CONFIG_ESP_TIMER_ISR_AFFINITY_NO_AFFINITY) || \
    defined(CONFIG_ESP_TIMER_ISR_AFFINITY_CPU1)
        TEST_ASSERT_EQUAL_INT(1, cpu_cb.isr_core->load(std::memory_order_acquire));
        TEST_ASSERT_TRUE(cpu_cb.count->load(std::memory_order_acquire) >= 5);
#endif
#endif

        struct SlowVsFastIsr {
            std::atomic<int> *count{nullptr};
            void operator()(idf_cpp::IsrContext) noexcept {
                count->fetch_add(1, std::memory_order_relaxed);
            }
        };
        static_assert(idf_cpp::IsrSafeCallable<SlowVsFastIsr, void>);
        static std::atomic<int> fast_isr_count{0};
        fast_isr_count.store(0, std::memory_order_release);
        static SlowVsFastIsr fast_isr{};
        fast_isr.count = &fast_isr_count;

        auto slow_task = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "slow_task", .skip_unhandled_events = true},
            []() { vTaskDelay(pdMS_TO_TICKS(100)); });
        auto fast = idf_cpp::timer::HighResTimer::create_isr(
            idf_cpp::timer::TimerConfig{.name = "fast_isr", .skip_unhandled_events = true},
            idf_cpp::IsrCallback<void(idf_cpp::IsrContext)>::bind(fast_isr));
        TEST_ASSERT_TRUE(slow_task.has_value() && fast.has_value());
        TEST_ASSERT_TRUE(slow_task->start_periodic(200ms).has_value());
        TEST_ASSERT_TRUE(fast->start_periodic(20ms).has_value());
        vTaskDelay(pdMS_TO_TICKS(250));
        TEST_ASSERT_TRUE(slow_task->stop_blocking().has_value());
        TEST_ASSERT_TRUE(fast->stop_blocking().has_value());
        slow_task->reset();
        fast->reset();
        vTaskDelay(3);

        TEST_ASSERT_TRUE(fast_isr.count->load(std::memory_order_acquire) >= 5);
    }
#else
    // When CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD is disabled, create_isr is gated out at
    // compile time (verified via static_assert above); confirm Task dispatch baseline here.
    TEST_ASSERT_FALSE(idf_cpp::timer::kSupportsIsrDispatch);
    auto t_task = idf_cpp::timer::HighResTimer::create(
        idf_cpp::timer::TimerConfig{.name = "task_only", .skip_unhandled_events = false}, []() {});
    TEST_ASSERT_TRUE(t_task.has_value());
    TEST_ASSERT_EQUAL_INT(static_cast<int>(idf_cpp::timer::DispatchMethod::Task),
                          static_cast<int>(t_task->dispatch_method()));
    t_task->reset();
#endif
}

// ===========================================================================
// TC-109..TC-110: stop_blocking waits for callback & avoids self-deadlock
// ===========================================================================
TEST_CASE("stop_blocking waits for callback and avoids self-deadlock [TC-109][TC-110]",
          "[timer][S0][QEMU][TC-109][TC-110]") {
    // TC-109: stop_blocking(100ms) returns Error::timeout() while callback blocks, then inactive
    {
        struct BlockingState {
            SemaphoreHandle_t started{nullptr};
            SemaphoreHandle_t can_finish{nullptr};
            SemaphoreHandle_t finished{nullptr};
            std::atomic<int> count{0};
        } st{};
        st.started = xSemaphoreCreateBinary();
        st.can_finish = xSemaphoreCreateBinary();
        st.finished = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(st.started);
        TEST_ASSERT_NOT_NULL(st.can_finish);
        TEST_ASSERT_NOT_NULL(st.finished);

        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "blk_wait", .skip_unhandled_events = false},
            [&st]() {
                st.count.fetch_add(1, std::memory_order_acq_rel);
                (void)xSemaphoreGive(st.started);
                (void)xSemaphoreTake(st.can_finish, portMAX_DELAY);
                (void)xSemaphoreGive(st.finished);
            });
        TEST_ASSERT_TRUE(t_res.has_value());
        idf_cpp::timer::HighResTimer timer = std::move(*t_res);

        TEST_ASSERT_TRUE(timer.start_once(1000us).has_value());
        const BaseType_t started_ok = xSemaphoreTake(st.started, pdMS_TO_TICKS(500));
        const bool active_during_cb = timer.is_active();
        const idf_cpp::Status to_st = timer.stop_blocking(100ms);

        xSemaphoreGive(st.can_finish);
        const BaseType_t finished_ok = xSemaphoreTake(st.finished, pdMS_TO_TICKS(500));
        const bool active_after_cb = timer.is_active();

        timer.reset();
        vSemaphoreDelete(st.started);
        vSemaphoreDelete(st.can_finish);
        vSemaphoreDelete(st.finished);
        vTaskDelay(3);

        TEST_ASSERT_EQUAL(pdTRUE, started_ok);
        TEST_ASSERT_TRUE(active_during_cb);
        TEST_ASSERT_FALSE(to_st.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::timeout().code(), to_st.error().code());
        TEST_ASSERT_EQUAL(pdTRUE, finished_ok);
        TEST_ASSERT_FALSE(active_after_cb);
        TEST_ASSERT_EQUAL(1, st.count.load());
    }

    // TC-110: stop_blocking() from timer's own Task callback returns ok without deadlocking
    {
        struct SelfStopState {
            SemaphoreHandle_t started{nullptr};
            SemaphoreHandle_t stop_returned{nullptr};
            SemaphoreHandle_t can_finish{nullptr};
            SemaphoreHandle_t finished{nullptr};
            idf_cpp::timer::HighResTimer timer{};
            idf_cpp::Status stop_result{std::unexpected(idf_cpp::Error::fail())};
            std::atomic<int> count{0};
        } st{};
        st.started = xSemaphoreCreateBinary();
        st.stop_returned = xSemaphoreCreateBinary();
        st.can_finish = xSemaphoreCreateBinary();
        st.finished = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(st.started);
        TEST_ASSERT_NOT_NULL(st.stop_returned);
        TEST_ASSERT_NOT_NULL(st.can_finish);
        TEST_ASSERT_NOT_NULL(st.finished);

        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "self_blk", .skip_unhandled_events = false},
            [&st]() {
                st.count.fetch_add(1, std::memory_order_acq_rel);
                (void)xSemaphoreGive(st.started);
                st.stop_result = st.timer.stop_blocking();
                (void)xSemaphoreGive(st.stop_returned);
                (void)xSemaphoreTake(st.can_finish, portMAX_DELAY);
                (void)xSemaphoreGive(st.finished);
            });
        TEST_ASSERT_TRUE(t_res.has_value());
        st.timer = std::move(*t_res);

        TEST_ASSERT_TRUE(st.timer.start_once(1000us).has_value());
        const BaseType_t started_ok = xSemaphoreTake(st.started, pdMS_TO_TICKS(500));
        const BaseType_t non_deadlock = xSemaphoreTake(st.stop_returned, pdMS_TO_TICKS(500));
        const bool active_while_running = st.timer.is_active();

        xSemaphoreGive(st.can_finish);
        const BaseType_t finished_ok = xSemaphoreTake(st.finished, pdMS_TO_TICKS(1000));
        const bool active_after = st.timer.is_active();

        st.timer.reset();
        vSemaphoreDelete(st.started);
        vSemaphoreDelete(st.stop_returned);
        vSemaphoreDelete(st.can_finish);
        vSemaphoreDelete(st.finished);
        vTaskDelay(3);

        TEST_ASSERT_EQUAL(pdTRUE, started_ok);
        TEST_ASSERT_EQUAL(pdTRUE, non_deadlock);
        TEST_ASSERT_TRUE(st.stop_result.has_value());
        TEST_ASSERT_TRUE(active_while_running);
        TEST_ASSERT_EQUAL(pdTRUE, finished_ok);
        TEST_ASSERT_FALSE(active_after);
        TEST_ASSERT_EQUAL(1, st.count.load());
    }
}

// ===========================================================================
// TC-111..TC-113: Periodic timer under DFS and light sleep wake-up exclusion
// ===========================================================================
TEST_CASE("periodic timer under DFS and light sleep wake-up exclusion [TC-111][TC-112][TC-113]",
          "[timer][S0][QEMU][TC-111][TC-112][TC-113]") {
    // TC-111 & TC-112: DFS timing check when PM + ISR dispatch enabled; baseline periodic jitter otherwise
    {
#if defined(CONFIG_PM_ENABLE) && (CONFIG_PM_ENABLE) && \
    defined(CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD) && \
    (CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD)
        esp_pm_config_t pm_cfg{};
        pm_cfg.max_freq_mhz = 240;
        pm_cfg.min_freq_mhz = 80;
        pm_cfg.light_sleep_enable = false;
        if (esp_pm_configure(&pm_cfg) == ESP_OK) {
            std::atomic<int> ticks{0};
            auto t_res = idf_cpp::timer::HighResTimer::create(
                idf_cpp::timer::TimerConfig{.name = "dfs_chk", .skip_unhandled_events = false},
                [&ticks]() { ticks.fetch_add(1, std::memory_order_relaxed); });
            TEST_ASSERT_TRUE(t_res.has_value());
            TEST_ASSERT_TRUE(t_res->start_periodic(20ms).has_value());
            vTaskDelay(pdMS_TO_TICKS(150));
            TEST_ASSERT_TRUE(t_res->stop_blocking().has_value());
            t_res->reset();
            TEST_ASSERT_TRUE(ticks.load() >= 4);
        }
#else
        std::atomic<int> ticks{0};
        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "dfs_base", .skip_unhandled_events = false},
            [&ticks]() { ticks.fetch_add(1, std::memory_order_relaxed); });
        TEST_ASSERT_TRUE(t_res.has_value());
        TEST_ASSERT_TRUE(t_res->start_periodic(20ms).has_value());
        vTaskDelay(pdMS_TO_TICKS(120));
        TEST_ASSERT_TRUE(t_res->stop_blocking().has_value());
        t_res->reset();
        TEST_ASSERT_TRUE(ticks.load() >= 3);
#endif
    }

    // TC-113: skip_unhandled_events excludes timer from next_alarm_for_wake_up() & light sleep
    {
        std::atomic<int> count_calls{0};
        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "skip_ls", .skip_unhandled_events = true},
            [&count_calls]() { count_calls.fetch_add(1, std::memory_order_relaxed); });
        TEST_ASSERT_TRUE(t_res.has_value());
        idf_cpp::timer::HighResTimer timer = std::move(*t_res);

        TEST_ASSERT_TRUE(timer.start_periodic(10ms).has_value());
        TEST_ASSERT_TRUE(idf_cpp::timer::next_alarm().has_value());
        // next_alarm_for_wake_up() excludes skip_unhandled_events timers
        TEST_ASSERT_FALSE(idf_cpp::timer::next_alarm_for_wake_up().has_value());

#if defined(SOC_LIGHT_SLEEP_SUPPORTED) && (SOC_LIGHT_SLEEP_SUPPORTED)
        // QEMU -M esp32 does not emulate RTC/PHY light-sleep registers (causes PIF panic);
        // detect physical hardware via valid non-zero factory eFuse MAC (zeroed in QEMU).
        uint8_t base_mac[6]{};
        bool has_hw_efuse_mac = (esp_efuse_mac_get_default(base_mac) == ESP_OK);
        if (has_hw_efuse_mac) {
            bool any_nonzero = false;
            for (uint8_t b : base_mac) {
                if (b != 0U) {
                    any_nonzero = true;
                }
            }
            has_hw_efuse_mac = any_nonzero;
        }
        if (has_hw_efuse_mac) {
            TEST_ESP_OK(esp_sleep_enable_timer_wakeup(50000ULL));
            for (int i = 0; i < 3; ++i) {
                count_calls.store(0, std::memory_order_release);
                TEST_ESP_OK(esp_light_sleep_start());
                esp_rom_delay_us(50000U);
                const int calls = count_calls.load(std::memory_order_acquire);
                std::printf("TC-113 light sleep cycle %d calls=%d\n", i, calls);
                TEST_ASSERT_INT_WITHIN(2, 5, calls);
            }
        }
#endif

        TEST_ASSERT_TRUE(idf_cpp::timer::dump(stdout).has_value());
        TEST_ASSERT_TRUE(timer.stop_blocking().has_value());
        timer.reset();
        vTaskDelay(3);
    }
}

// ===========================================================================
// TC-114..TC-117: Legacy ETSTimer behavioral parity via HighResTimer & IRAM SteadyClock
// ===========================================================================
TEST_CASE("legacy ETSTimer parity via HighResTimer and IRAM SteadyClock "
          "[TC-114][TC-115][TC-116][TC-117]",
          "[timer][S0][QEMU][TC-114][TC-115][TC-116][TC-117]") {
    // TC-114: One-shot delays {20, 100, 200, 250} ms
    {
        std::atomic<int64_t> t_end_us{0};
        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "ets_1s", .skip_unhandled_events = false},
            [&t_end_us]() {
                t_end_us.store(to_us(idf_cpp::timer::SteadyClock::now()), std::memory_order_release);
            });
        TEST_ASSERT_TRUE(t_res.has_value());

        constexpr std::array<int64_t, 4> kDelaysMs{20, 100, 200, 250};
        for (int64_t d_ms : kDelaysMs) {
            t_end_us.store(0, std::memory_order_release);
            const auto t_start = idf_cpp::timer::SteadyClock::now();
            TEST_ASSERT_TRUE(
                t_res->start_once(std::chrono::milliseconds{d_ms}).has_value());
            vTaskDelay(pdMS_TO_TICKS(static_cast<TickType_t>(d_ms * 2)));
            const int64_t end_val = t_end_us.load(std::memory_order_acquire);
            TEST_ASSERT_TRUE(end_val != 0);
            const idf_cpp::timer::TimePoint t_end{idf_cpp::timer::Microseconds{end_val}};
            const int64_t ms_diff = diff_ms(t_end, t_start);
            TEST_ASSERT_TRUE(ms_diff >= d_ms - portTICK_PERIOD_MS);
            TEST_ASSERT_TRUE(ms_diff <= d_ms + 100);
        }
        t_res->reset();
    }

    // TC-115: Periodic 100ms x 16 intervals with 10ms callback delay
    {
        constexpr std::size_t kIntervals = 16U;
        struct EtsPerState {
            idf_cpp::timer::HighResTimer timer{};
            std::size_t cur{0};
            std::array<int64_t, kIntervals> ms{};
            idf_cpp::timer::TimePoint t_start{};
            SemaphoreHandle_t done{nullptr};
        } st{};
        st.done = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(st.done);

        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "ets_per", .skip_unhandled_events = false},
            [&st]() {
                const auto now_tp = idf_cpp::timer::SteadyClock::now();
                if (st.cur < kIntervals) {
                    st.ms[st.cur++] = diff_ms(now_tp, st.t_start);
                }
                esp_rom_delay_us(10000U);
                if (st.cur == kIntervals) {
                    const idf_cpp::Status stop_st = st.timer.stop();
                    (void)stop_st;
                    (void)xSemaphoreGive(st.done);
                }
            });
        TEST_ASSERT_TRUE(t_res.has_value());
        st.timer = std::move(*t_res);
        st.t_start = idf_cpp::timer::SteadyClock::now();
        TEST_ASSERT_TRUE(st.timer.start_periodic(100ms).has_value());
        const BaseType_t taken = xSemaphoreTake(st.done, pdMS_TO_TICKS(3000));
        st.timer.reset();
        vSemaphoreDelete(st.done);

        TEST_ASSERT_EQUAL(pdTRUE, taken);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(kIntervals), static_cast<uint32_t>(st.cur));
        constexpr int64_t kPeriodMs = 100;
        for (std::size_t i = 0; i < kIntervals; ++i) {
            const int64_t expected_ms = static_cast<int64_t>(i + 1U) * kPeriodMs;
            TEST_ASSERT_TRUE(st.ms[i] >= expected_ms - portTICK_PERIOD_MS);
            TEST_ASSERT_TRUE(st.ms[i] <= expected_ms + 120);
        }
    }

    // TC-116: Multiple chained timers ordered correctly across 15 steps
    {
        constexpr std::size_t kSteps = 5U;
        constexpr std::array<int, kSteps * 3U> kOrder{1, 2, 3, 2, 1, 3, 1, 2,
                                                      1, 3, 2, 1, 3, 3, 2};
        struct Node {
            int id{0};
            std::array<int, kSteps> intervals_ms{};
            std::size_t step{0};
            idf_cpp::timer::HighResTimer timer{};
            bool pass{true};
        };
        SemaphoreHandle_t done = xSemaphoreCreateCounting(3, 0);
        TEST_ASSERT_NOT_NULL(done);
        std::size_t idx = 0U;
        std::array<Node, 3> nodes{
            Node{.id = 1, .intervals_ms = {30, 120, 60, 120, 90}},
            Node{.id = 2, .intervals_ms = {60, 60, 180, 90, 120}},
            Node{.id = 3, .intervals_ms = {90, 90, 180, 90, 30}},
        };
        for (auto &n : nodes) {
            Node *np = &n;
            auto r = idf_cpp::timer::HighResTimer::create(
                idf_cpp::timer::TimerConfig{.name = "ets_ord", .skip_unhandled_events = false},
                [np, &idx, &kOrder, done]() {
                    if (idx >= kOrder.size() || kOrder[idx] != np->id) {
                        np->pass = false;
                        const idf_cpp::Status stop_st = np->timer.stop();
                        (void)stop_st;
                        (void)xSemaphoreGive(done);
                        return;
                    }
                    ++idx;
                    if (++np->step == kSteps) {
                        const idf_cpp::Status stop_st = np->timer.stop();
                        (void)stop_st;
                        (void)xSemaphoreGive(done);
                        return;
                    }
                    const idf_cpp::Status arm_st = np->timer.start_once(
                        std::chrono::milliseconds{np->intervals_ms[np->step]});
                    if (!arm_st.has_value()) {
                        np->pass = false;
                    }
                });
            TEST_ASSERT_TRUE(r.has_value());
            np->timer = std::move(*r);
        }
        for (auto &n : nodes) {
            TEST_ASSERT_TRUE(
                n.timer.start_once(std::chrono::milliseconds{n.intervals_ms[0]}).has_value());
        }
        int joined = 0;
        for (int i = 0; i < 3; ++i) {
            if (xSemaphoreTake(done, pdMS_TO_TICKS(1000)) == pdTRUE) {
                ++joined;
            }
        }
        for (auto &n : nodes) {
            n.timer.reset();
        }
        vSemaphoreDelete(done);
        TEST_ASSERT_EQUAL(3, joined);
        for (const auto &n : nodes) {
            TEST_ASSERT_TRUE(n.pass);
        }
    }

    // TC-117: IRAM SteadyClock under disabled flash cache + arm/redundant-rearm/disarm semantics
    {
        if constexpr (idf_cpp::timer::kInIram) {
            CacheProbeArgs probe{};
            unity_utils_run_cache_disable_stub(cache_disabled_now_probe, &probe);
            TEST_ASSERT_TRUE(probe.t1 >= probe.t0);
            TEST_ASSERT_TRUE((probe.t1 - probe.t0).count() >= 0);
        }

        std::atomic<bool> flag{false};
        auto t_res = idf_cpp::timer::HighResTimer::create(
            idf_cpp::timer::TimerConfig{.name = "iram_arm", .skip_unhandled_events = false},
            [&flag]() { flag.store(true, std::memory_order_release); });
        TEST_ASSERT_TRUE(t_res.has_value());

        TEST_ASSERT_TRUE(t_res->start_once(10ms).has_value());
        // Redundant start_once while armed returns Error::invalid_state() (replaces silent C re-arm)
        const idf_cpp::Status dup_arm = t_res->start_once(10ms);
        TEST_ASSERT_FALSE(dup_arm.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::Error::invalid_state().code(), dup_arm.error().code());
        TEST_ASSERT_TRUE(t_res->stop().has_value());
        vTaskDelay(pdMS_TO_TICKS(20));
        TEST_ASSERT_FALSE(flag.load(std::memory_order_acquire));

        TEST_ASSERT_TRUE(t_res->start_once(5ms).has_value());
        vTaskDelay(pdMS_TO_TICKS(20));
        TEST_ASSERT_TRUE(flag.load(std::memory_order_acquire));
        t_res->reset();
    }
}
