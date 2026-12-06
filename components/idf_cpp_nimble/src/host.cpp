#include "idf_cpp/bt/nimble/host.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <optional>
#include <utility>

#include "host_internal.h"
#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

#if defined(CONFIG_SOC_BT_SUPPORTED) && (CONFIG_SOC_BT_SUPPORTED) && \
    defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_CONTROLLER_ENABLED) && (CONFIG_BT_CONTROLLER_ENABLED)
#include "esp_bt.h"
#include "esp_err.h"
#define IDF_CPP_NIMBLE_HAS_BT_CTRL_HDR 1
#else
#define IDF_CPP_NIMBLE_HAS_BT_CTRL_HDR 0
#endif

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/portmacro.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "esp_err.h"
#include "esp_log.h"
#include "esp_nimble_cfg.h"
extern "C" {
#include "os/queue.h"
#include "host/ble_hs_stop.h"
}
#include "host/ble_hs.h"
#include "host/ble_hs_id.h"
#include "host/ble_store.h"
#include "host/util/util.h"
#include "nimble/ble.h"
#include "nimble/nimble_npl.h"
#include "nimble/nimble_port.h"

#endif

namespace idf_cpp::bt::nimble {

core::Status ControllerMemory::release_classic_bt_impl() noexcept {
#if IDF_CPP_NIMBLE_HAS_BT_CTRL_HDR
    if (esp_bt_controller_get_status() != ESP_BT_CONTROLLER_STATUS_IDLE) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_SOC_BT_CLASSIC_SUPPORTED) && (CONFIG_SOC_BT_CLASSIC_SUPPORTED)
    const esp_err_t err = esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
#endif
    return {};
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status ControllerMemory::release_all_bt_impl() noexcept {
#if IDF_CPP_NIMBLE_HAS_BT_CTRL_HDR
    if (esp_bt_controller_get_status() != ESP_BT_CONTROLLER_STATUS_IDLE) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_SOC_BT_CLASSIC_SUPPORTED) && (CONFIG_SOC_BT_CLASSIC_SUPPORTED)
    const esp_err_t err = esp_bt_mem_release(ESP_BT_MODE_BTDM);
#else
    const esp_err_t err = esp_bt_mem_release(ESP_BT_MODE_BLE);
#endif
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return {};
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)

namespace {

constexpr const char *kLogTag = "idf_nimble";

struct HostSingletonState {
    portMUX_TYPE init_mux = portMUX_INITIALIZER_UNLOCKED;
    portMUX_TYPE cb_mux = portMUX_INITIALIZER_UNLOCKED;

    StaticSemaphore_t transition_mutex_buf{};
    SemaphoreHandle_t transition_mutex{nullptr};

    StaticSemaphore_t stop_done_sem_buf{};
    SemaphoreHandle_t stop_done_sem{nullptr};

    StaticSemaphore_t host_exit_sem_buf{};
    SemaphoreHandle_t host_exit_sem{nullptr};

    std::atomic<detail::SingletonPhase> phase{detail::SingletonPhase::Idle};
    std::atomic<bool> stack_alive{false};
    uint32_t next_generation{1U};
    std::atomic<uint32_t> active_token{0U};

    HostInitMode active_init_mode{HostInitMode::FullPort};
    std::size_t task_stack_size{HostConfig::kDefaultStackSize};
    uint32_t task_priority{HostConfig::kUseIdfDefaultPriority};
    std::optional<uint32_t> task_core_id{std::nullopt};
    std::atomic<TaskHandle_t> host_task{nullptr};

    // Static pinned teardown structures (ARB-NIM-005: immune to timeout stack-UAF / SLIST loops).
    struct ble_hs_stop_listener sync_stop_listener{};
    std::atomic<bool> sync_stop_armed{false};
    std::atomic<bool> sync_protocol_stopped{false};

    struct ble_hs_stop_listener async_stop_listener{};
    std::atomic<bool> async_stop_armed{false};

    struct ble_npl_event exit_event{};
    std::atomic<bool> exit_event_inited{false};
    std::atomic<bool> exit_event_posted{false};
    std::atomic<bool> host_exit_done{false};

    bool has_cfg_snapshot{false};
    struct ble_hs_cfg cfg_snapshot{};

    core::TaskCallback<void()> on_sync{};
    core::TaskCallback<void(HostError)> on_reset{};
    core::TaskCallback<HostError(const StoreStatusEvent &)> on_store_status{};
    core::TaskCallback<void(HostStatus)> on_async_stop{};
};

HostSingletonState s_state{};

void ensure_sync_primitives() noexcept {
    portENTER_CRITICAL(&s_state.init_mux);
    if (s_state.transition_mutex == nullptr) {
        s_state.transition_mutex = xSemaphoreCreateMutexStatic(&s_state.transition_mutex_buf);
    }
    if (s_state.stop_done_sem == nullptr) {
        s_state.stop_done_sem = xSemaphoreCreateBinaryStatic(&s_state.stop_done_sem_buf);
    }
    if (s_state.host_exit_sem == nullptr) {
        s_state.host_exit_sem = xSemaphoreCreateBinaryStatic(&s_state.host_exit_sem_buf);
    }
    portEXIT_CRITICAL(&s_state.init_mux);
}

void drain_semaphore(SemaphoreHandle_t sem) noexcept {
    if (sem == nullptr) {
        return;
    }
    while (xSemaphoreTake(sem, 0U) == pdTRUE) {
    }
}

[[nodiscard]] TickType_t ms_to_ticks_clamped(std::chrono::milliseconds duration) noexcept {
    if (duration <= std::chrono::milliseconds::zero()) {
        return 0U;
    }
    if (duration == std::chrono::milliseconds::max()) {
        return portMAX_DELAY;
    }
    const uint64_t ms = static_cast<uint64_t>(duration.count());
    constexpr uint64_t kTickHz = static_cast<uint64_t>(configTICK_RATE_HZ);
    constexpr uint64_t kMaxSafeMs = (std::numeric_limits<uint64_t>::max() - 999ULL) / kTickHz;
    if (ms > kMaxSafeMs) {
        return portMAX_DELAY - 1U;
    }
    const uint64_t ticks = ((ms * kTickHz) + 999ULL) / 1000ULL;
    constexpr uint64_t kMaxWait = static_cast<uint64_t>(portMAX_DELAY - 1U);
    if (ticks > kMaxWait) {
        return portMAX_DELAY - 1U;
    }
    return static_cast<TickType_t>(ticks);
}

[[nodiscard]] TickType_t remaining_ticks(TickType_t start_ticks,
                                         std::chrono::milliseconds budget) noexcept {
    if (budget <= std::chrono::milliseconds::zero()) {
        return 0U;
    }
    if (budget == std::chrono::milliseconds::max()) {
        return portMAX_DELAY;
    }
    const TickType_t total = ms_to_ticks_clamped(budget);
    const TickType_t elapsed = xTaskGetTickCount() - start_ticks;
    if (elapsed >= total) {
        return 0U;
    }
    return total - elapsed;
}

[[nodiscard]] HostError map_esp_err_to_host(esp_err_t err) noexcept {
    switch (err) {
    case ESP_OK:
        return HostError::ok();
    case ESP_ERR_NO_MEM:
        return HostError::from_code(HostError::Code::NoMem);
    case ESP_ERR_INVALID_ARG:
        return HostError::from_code(HostError::Code::Invalid);
    case ESP_ERR_INVALID_SIZE:
        return HostError::from_code(HostError::Code::MsgSize);
    case ESP_ERR_NOT_FOUND:
        return HostError::from_code(HostError::Code::NoEnt);
    case ESP_ERR_NOT_SUPPORTED:
        return HostError::from_code(HostError::Code::NotSupported);
    case ESP_ERR_TIMEOUT:
        return HostError::from_code(HostError::Code::Timeout);
    case ESP_ERR_INVALID_STATE:
        return HostError::from_code(HostError::Code::Already);
    default:
        return HostError::from_code(HostError::Code::Os);
    }
}

[[nodiscard]] BleAddress from_c_addr(const ble_addr_t &addr) noexcept {
    std::array<uint8_t, BleAddress::kAddressBytes> octets{};
    std::memcpy(octets.data(), addr.val, BleAddress::kAddressBytes);
    return BleAddress{static_cast<AddressType>(addr.type), octets};
}

void c_on_sync() noexcept {
    if (s_state.on_sync) {
        s_state.on_sync();
    }
}

void c_on_reset(int reason) noexcept {
    if (s_state.on_reset) {
        s_state.on_reset(HostError::from_raw(reason));
    }
}

int c_on_store_status(struct ble_store_status_event *ev, void * /*arg*/) noexcept {
    if (ev == nullptr || !s_state.on_store_status) {
        return BLE_HS_EUNKNOWN;
    }

    StoreStatusEvent out{};
    if (ev->event_code == BLE_STORE_EVENT_OVERFLOW) {
        out.kind = StoreStatusEventKind::Overflow;
        out.obj_type = static_cast<StoreObjectType>(ev->overflow.obj_type);
        if (ev->overflow.value != nullptr) {
            if (ev->overflow.obj_type == BLE_STORE_OBJ_TYPE_OUR_SEC ||
                ev->overflow.obj_type == BLE_STORE_OBJ_TYPE_PEER_SEC) {
                out.peer_addr = from_c_addr(ev->overflow.value->sec.peer_addr);
            } else if (ev->overflow.obj_type == BLE_STORE_OBJ_TYPE_CCCD) {
                out.peer_addr = from_c_addr(ev->overflow.value->cccd.peer_addr);
            } else if (ev->overflow.obj_type == BLE_STORE_OBJ_TYPE_CSFC) {
                out.peer_addr = from_c_addr(ev->overflow.value->csfc.peer_addr);
            }
        }
    } else if (ev->event_code == BLE_STORE_EVENT_FULL) {
        out.kind = StoreStatusEventKind::Full;
        out.obj_type = static_cast<StoreObjectType>(ev->full.obj_type);
        out.conn_handle = ev->full.conn_handle;
    } else {
        return BLE_HS_EUNKNOWN;
    }

    return s_state.on_store_status(out).raw();
}

void c_on_sync_stop(int /*status*/, void * /*arg*/) noexcept {
    s_state.sync_stop_armed.store(false, std::memory_order_release);
    s_state.sync_protocol_stopped.store(true, std::memory_order_release);
    if (s_state.stop_done_sem != nullptr) {
        (void)xSemaphoreGive(s_state.stop_done_sem);
    }
}

void c_on_async_stop(int status, void * /*arg*/) noexcept {
    s_state.async_stop_armed.store(false, std::memory_order_release);
    core::TaskCallback<void(HostStatus)> cb{};
    taskENTER_CRITICAL(&s_state.cb_mux);
    cb = std::move(s_state.on_async_stop);
    taskEXIT_CRITICAL(&s_state.cb_mux);

    if (cb) {
        if (status == 0) {
            cb(HostStatus{});
        } else {
            cb(HostStatus{std::unexpected(HostError::from_raw(status))});
        }
    }
}

void c_on_exit_event(struct ble_npl_event * /*ev*/) noexcept {}

IDF_CPP_NOINLINE void on_host_task_entry() noexcept {
    s_state.host_task.store(xTaskGetCurrentTaskHandle(), std::memory_order_release);
}

IDF_CPP_NOINLINE void finish_host_task_exit() noexcept {
    if (s_state.exit_event_inited.exchange(false, std::memory_order_acq_rel)) {
        ble_npl_event_deinit(&s_state.exit_event);
    }
    if (s_state.host_exit_sem != nullptr) {
        (void)xSemaphoreGive(s_state.host_exit_sem);
    }
    // ARB-NIM-006: suspend rather than self-deleting so external stopper synchronously deletes TCB/stack.
    vTaskSuspend(nullptr);
}

#if !MYNEWT_VAL(BLE_LOW_SPEED_MODE)
IDF_CPP_IRAM_ATTR
#endif
void c_nimble_host_task(void * /*arg*/) noexcept {
    on_host_task_entry();
    struct ble_npl_eventq *evq = nimble_port_get_dflt_eventq();
    while (evq != nullptr) {
        struct ble_npl_event *ev = ble_npl_eventq_get(evq, BLE_NPL_TIME_FOREVER);
        if (ev != nullptr) {
            ble_npl_event_run(ev);
            if (ev == &s_state.exit_event) {
                finish_host_task_exit();
            }
        }
    }
    finish_host_task_exit();
}

void clear_callbacks_locked() noexcept {
    s_state.on_sync = {};
    s_state.on_reset = {};
    s_state.on_store_status = {};
    taskENTER_CRITICAL(&s_state.cb_mux);
    s_state.on_async_stop = {};
    taskEXIT_CRITICAL(&s_state.cb_mux);
}

[[nodiscard]] HostStatus deinit_host_stack_and_reset_locked() noexcept {
    s_state.phase.store(detail::SingletonPhase::Stopping, std::memory_order_release);

    if constexpr (kGapServiceEnabled) {
        detail::reset_gap_service_state();
    }

    const esp_err_t err = (s_state.active_init_mode == HostInitMode::HostOnly)
                              ? esp_nimble_deinit()
                              : nimble_port_deinit();
    s_state.stack_alive.store(false, std::memory_order_release);

    if (s_state.has_cfg_snapshot) {
        ble_hs_cfg = s_state.cfg_snapshot;
    }
    clear_callbacks_locked();
    s_state.sync_stop_armed.store(false, std::memory_order_release);
    s_state.sync_protocol_stopped.store(false, std::memory_order_release);
    s_state.async_stop_armed.store(false, std::memory_order_release);
    s_state.exit_event_inited.store(false, std::memory_order_release);
    s_state.exit_event_posted.store(false, std::memory_order_release);
    s_state.host_exit_done.store(false, std::memory_order_release);
    s_state.host_task.store(nullptr, std::memory_order_release);
    s_state.active_token.store(0U, std::memory_order_release);
    s_state.phase.store(detail::SingletonPhase::Idle, std::memory_order_release);

    if (err != ESP_OK) {
        return std::unexpected(map_esp_err_to_host(err));
    }
    return {};
}

[[nodiscard]] HostStatus validate_host_config(const HostConfig &cfg) noexcept {
    if (cfg.init_mode != HostInitMode::FullPort && cfg.init_mode != HostInitMode::HostOnly) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    const std::size_t min_stack = std::max<std::size_t>(
        HostConfig::kMinStackSize, static_cast<std::size_t>(configMINIMAL_STACK_SIZE));
    if (cfg.host_task_stack_size < min_stack ||
        cfg.host_task_stack_size >
            static_cast<std::size_t>(std::numeric_limits<configSTACK_DEPTH_TYPE>::max())) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if (cfg.host_task_priority >= static_cast<uint32_t>(configMAX_PRIORITIES)) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if (cfg.host_task_core_id.has_value() &&
        *cfg.host_task_core_id >= static_cast<uint32_t>(idf_cpp::soc::caps::kCpuCores)) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if (cfg.store_status_policy != StoreStatusPolicy::RejectOnOverflow &&
        cfg.store_status_policy != StoreStatusPolicy::RoundRobinEvictOldest &&
        cfg.store_status_policy != StoreStatusPolicy::CustomCallback) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if (cfg.store_status_policy == StoreStatusPolicy::CustomCallback && !cfg.on_store_status) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if ((cfg.sm_sc.has_value() && *cfg.sm_sc && !kSmScEnabled) ||
        (cfg.sm_sc_only.has_value() && *cfg.sm_sc_only && !kSmScEnabled)) {
        return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
    }

    const bool has_sm_override =
        cfg.sm_io_cap.has_value() || cfg.sm_oob_data.has_value() || cfg.sm_bonding.has_value() ||
        cfg.sm_mitm.has_value() || cfg.sm_sc.has_value() || cfg.sm_sc_only.has_value() ||
        cfg.sm_sec_lvl.has_value() || cfg.sm_keypress.has_value() ||
        cfg.sm_our_key_dist.has_value() || cfg.sm_their_key_dist.has_value();
    if (has_sm_override && !kSmEnabled) {
        return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
    }

    if (cfg.sm_io_cap.has_value() &&
        static_cast<uint8_t>(*cfg.sm_io_cap) > BLE_HS_IO_KEYBOARD_DISPLAY) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if (cfg.sm_sec_lvl.has_value() && *cfg.sm_sec_lvl > 4U) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if (cfg.sm_static_passkey.has_value()) {
#if MYNEWT_VAL(STATIC_PASSKEY)
        if (*cfg.sm_static_passkey > 999999U) {
            return std::unexpected(HostError::from_code(HostError::Code::Invalid));
        }
#else
        return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
#endif
    }

    return {};
}

void apply_host_config(HostConfig &cfg) noexcept {
    if (s_state.has_cfg_snapshot) {
        ble_hs_cfg = s_state.cfg_snapshot;
    }

    if (cfg.sm_io_cap.has_value()) {
        ble_hs_cfg.sm_io_cap = static_cast<uint8_t>(*cfg.sm_io_cap);
    }
    if (cfg.sm_oob_data.has_value()) {
        ble_hs_cfg.sm_oob_data_flag = *cfg.sm_oob_data ? 1U : 0U;
    }
    if (cfg.sm_bonding.has_value()) {
        ble_hs_cfg.sm_bonding = *cfg.sm_bonding ? 1U : 0U;
    }
    if (cfg.sm_mitm.has_value()) {
        ble_hs_cfg.sm_mitm = *cfg.sm_mitm ? 1U : 0U;
    }
    if (cfg.sm_sc.has_value()) {
        ble_hs_cfg.sm_sc = *cfg.sm_sc ? 1U : 0U;
    }
    if (cfg.sm_sc_only.has_value()) {
        ble_hs_cfg.sm_sc_only = *cfg.sm_sc_only ? 1U : 0U;
    }
    if (cfg.sm_sec_lvl.has_value()) {
        ble_hs_cfg.sm_sec_lvl = *cfg.sm_sec_lvl;
    }
    if (cfg.sm_keypress.has_value()) {
        ble_hs_cfg.sm_keypress = *cfg.sm_keypress ? 1U : 0U;
    }
    if (cfg.eatt_channels.has_value()) {
        ble_hs_cfg.eatt = *cfg.eatt_channels;
    }
    if (cfg.sm_our_key_dist.has_value()) {
        ble_hs_cfg.sm_our_key_dist = cfg.sm_our_key_dist->bits();
    }
    if (cfg.sm_their_key_dist.has_value()) {
        ble_hs_cfg.sm_their_key_dist = cfg.sm_their_key_dist->bits();
    }
    if (cfg.gatt_use_cache.has_value()) {
        ble_hs_cfg.gatt_use_cache = *cfg.gatt_use_cache ? 1U : 0U;
    }
#if MYNEWT_VAL(STATIC_PASSKEY)
    if (cfg.sm_static_passkey.has_value()) {
        ble_hs_cfg.sm_static_passkey = 1U;
        ble_hs_cfg.sm_static_passkey_val = *cfg.sm_static_passkey;
    }
#endif

    s_state.on_sync = std::move(cfg.on_sync);
    s_state.on_reset = std::move(cfg.on_reset);
    s_state.on_store_status = std::move(cfg.on_store_status);

    ble_hs_cfg.sync_cb = s_state.on_sync ? c_on_sync : nullptr;
    ble_hs_cfg.reset_cb = s_state.on_reset ? c_on_reset : nullptr;

    switch (cfg.store_status_policy) {
    case StoreStatusPolicy::RejectOnOverflow:
        ble_hs_cfg.store_status_cb = nullptr;
        ble_hs_cfg.store_status_arg = nullptr;
        break;
    case StoreStatusPolicy::RoundRobinEvictOldest:
        ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
        ble_hs_cfg.store_status_arg = nullptr;
        break;
    case StoreStatusPolicy::CustomCallback:
        ble_hs_cfg.store_status_cb = c_on_store_status;
        ble_hs_cfg.store_status_arg = nullptr;
        break;
    }
}

[[nodiscard]] HostStatus stop_running_impl(std::chrono::milliseconds timeout,
                                           uint32_t expected_token) noexcept {
    if (expected_token == 0U || s_state.active_token.load(std::memory_order_acquire) != expected_token) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    if (xPortInIsrContext() != 0 ||
        (s_state.host_task.load(std::memory_order_acquire) != nullptr &&
         xTaskGetCurrentTaskHandle() == s_state.host_task.load(std::memory_order_acquire))) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    ensure_sync_primitives();
    if (s_state.transition_mutex == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::Os));
    }

    const TickType_t start_ticks = xTaskGetTickCount();
    if (xSemaphoreTake(s_state.transition_mutex, remaining_ticks(start_ticks, timeout)) != pdTRUE) {
        return std::unexpected(HostError::from_code(HostError::Code::Timeout));
    }

    const detail::SingletonPhase cur = s_state.phase.load(std::memory_order_acquire);
    if (s_state.active_token.load(std::memory_order_acquire) != expected_token ||
        (cur != detail::SingletonPhase::Running && cur != detail::SingletonPhase::Stopping)) {
        (void)xSemaphoreGive(s_state.transition_mutex);
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    s_state.phase.store(detail::SingletonPhase::Stopping, std::memory_order_release);

    if (!s_state.sync_protocol_stopped.load(std::memory_order_acquire)) {
        if (!s_state.sync_stop_armed.exchange(true, std::memory_order_acq_rel)) {
            drain_semaphore(s_state.stop_done_sem);
            const int stop_rc = ble_hs_stop(&s_state.sync_stop_listener, c_on_sync_stop, nullptr);
            if (stop_rc == BLE_HS_EALREADY) {
                s_state.sync_stop_armed.store(false, std::memory_order_release);
                s_state.sync_protocol_stopped.store(true, std::memory_order_release);
            } else if (stop_rc != 0) {
                s_state.sync_stop_armed.store(false, std::memory_order_release);
                (void)xSemaphoreGive(s_state.transition_mutex);
                return std::unexpected(HostError::from_raw(stop_rc));
            }
        }

        if (!s_state.sync_protocol_stopped.load(std::memory_order_acquire)) {
            if (xSemaphoreTake(s_state.stop_done_sem, remaining_ticks(start_ticks, timeout)) !=
                pdTRUE) {
                (void)xSemaphoreGive(s_state.transition_mutex);
                return std::unexpected(HostError::from_code(HostError::Code::Timeout));
            }
            s_state.sync_protocol_stopped.store(true, std::memory_order_release);
        }
    }

    if (!s_state.host_exit_done.load(std::memory_order_acquire) &&
        s_state.host_task.load(std::memory_order_acquire) != nullptr) {
        if (!s_state.exit_event_posted.exchange(true, std::memory_order_acq_rel)) {
            drain_semaphore(s_state.host_exit_sem);
            ble_npl_event_init(&s_state.exit_event, c_on_exit_event, nullptr);
            s_state.exit_event_inited.store(true, std::memory_order_release);
            struct ble_npl_eventq *evq = nimble_port_get_dflt_eventq();
            if (evq != nullptr) {
                ble_npl_eventq_put(evq, &s_state.exit_event);
            } else {
                s_state.host_exit_done.store(true, std::memory_order_release);
            }
        }

        if (!s_state.host_exit_done.load(std::memory_order_acquire)) {
            if (xSemaphoreTake(s_state.host_exit_sem, remaining_ticks(start_ticks, timeout)) !=
                pdTRUE) {
                (void)xSemaphoreGive(s_state.transition_mutex);
                return std::unexpected(HostError::from_code(HostError::Code::Timeout));
            }
            s_state.host_exit_done.store(true, std::memory_order_release);
        }
    }

    TaskHandle_t task = s_state.host_task.load(std::memory_order_acquire);
    if (task != nullptr) {
        // Wait for host task to reach vTaskSuspend(nullptr) before synchronous TCB/stack deletion.
        while (eTaskGetState(task) != eSuspended) {
            vTaskDelay(1U);
        }
        vTaskDelete(task);
        s_state.host_task.store(nullptr, std::memory_order_release);
    }

    const HostStatus deinit_st = deinit_host_stack_and_reset_locked();
    (void)xSemaphoreGive(s_state.transition_mutex);
    return deinit_st;
}

} // namespace

namespace detail {

SingletonPhase singleton_phase() noexcept {
    return s_state.phase.load(std::memory_order_acquire);
}

bool is_host_initialized() noexcept {
    return s_state.stack_alive.load(std::memory_order_acquire);
}

} // namespace detail

void HostSessionTraits::destroy(Pointer token) noexcept {
    if (token == invalid()) {
        return;
    }
    const detail::SingletonPhase phase = detail::singleton_phase();
    if (phase == detail::SingletonPhase::Initialized) {
        destroy(HostInitializedState{}, token);
    } else if (phase == detail::SingletonPhase::Running ||
               phase == detail::SingletonPhase::Stopping) {
        destroy(HostRunningState{}, token);
    }
}

void HostSessionTraits::destroy(HostInitializedState /*state*/, Pointer token) noexcept {
    if (token == invalid()) {
        return;
    }
    if (xPortInIsrContext() != 0) {
        return;
    }
    ensure_sync_primitives();
    if (s_state.transition_mutex == nullptr) {
        return;
    }
    if (xSemaphoreTake(s_state.transition_mutex, portMAX_DELAY) == pdTRUE) {
        if (s_state.active_token.load(std::memory_order_acquire) == token &&
            s_state.phase.load(std::memory_order_acquire) == detail::SingletonPhase::Initialized) {
            (void)deinit_host_stack_and_reset_locked();
        }
        (void)xSemaphoreGive(s_state.transition_mutex);
    }
}

void HostSessionTraits::destroy(HostRunningState /*state*/, Pointer token) noexcept {
    if (token == invalid() ||
        s_state.active_token.load(std::memory_order_acquire) != token) {
        return;
    }
    if (xPortInIsrContext() != 0) {
        ESP_LOGE(kLogTag, "HostSessionRunning destroyed from ISR; cannot safely stop NimBLE host");
        return;
    }
    const TaskHandle_t task = s_state.host_task.load(std::memory_order_acquire);
    if (task != nullptr && xTaskGetCurrentTaskHandle() == task) {
        ESP_LOGE(kLogTag, "HostSessionRunning destroyed from nimble_host task; deadlock avoided");
        return;
    }
    const HostStatus st = stop_running_impl(HostSessionRunning::kDefaultStopTimeout, token);
    if (!st.has_value()) {
        ESP_LOGE(kLogTag, "HostSessionRunning teardown failed rc=%d", st.error().raw());
    }
}

HostResult<HostSessionInitialized> HostSessionInitialized::create_impl(HostConfig config) noexcept {
    if (xPortInIsrContext() != 0) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if (const HostStatus val = validate_host_config(config); !val.has_value()) {
        return std::unexpected(val.error());
    }

    ensure_sync_primitives();
    if (s_state.transition_mutex == nullptr || s_state.stop_done_sem == nullptr ||
        s_state.host_exit_sem == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::Os));
    }

    if (xSemaphoreTake(s_state.transition_mutex, portMAX_DELAY) != pdTRUE) {
        return std::unexpected(HostError::from_code(HostError::Code::Os));
    }

    if (s_state.phase.load(std::memory_order_acquire) != detail::SingletonPhase::Idle) {
        (void)xSemaphoreGive(s_state.transition_mutex);
        return std::unexpected(HostError::from_code(HostError::Code::Already));
    }

    if (!s_state.has_cfg_snapshot) {
        s_state.cfg_snapshot = ble_hs_cfg;
        s_state.has_cfg_snapshot = true;
    }

    const esp_err_t init_err =
        (config.init_mode == HostInitMode::HostOnly) ? esp_nimble_init() : nimble_port_init();
    if (init_err != ESP_OK) {
        if (s_state.has_cfg_snapshot) {
            ble_hs_cfg = s_state.cfg_snapshot;
        }
        (void)xSemaphoreGive(s_state.transition_mutex);
        return std::unexpected(map_esp_err_to_host(init_err));
    }

    s_state.active_init_mode = config.init_mode;
    s_state.task_stack_size = config.host_task_stack_size;
    s_state.task_priority = config.host_task_priority;
    s_state.task_core_id = config.host_task_core_id;

    s_state.sync_stop_armed.store(false, std::memory_order_release);
    s_state.sync_protocol_stopped.store(false, std::memory_order_release);
    s_state.async_stop_armed.store(false, std::memory_order_release);
    s_state.exit_event_inited.store(false, std::memory_order_release);
    s_state.exit_event_posted.store(false, std::memory_order_release);
    s_state.host_exit_done.store(false, std::memory_order_release);
    s_state.host_task.store(nullptr, std::memory_order_release);
    drain_semaphore(s_state.stop_done_sem);
    drain_semaphore(s_state.host_exit_sem);

    const bool attach_store = config.init_bond_store_on_create;
    apply_host_config(config);

    uint32_t token = s_state.next_generation++;
    if (token == HostSessionTraits::invalid()) {
        token = s_state.next_generation++;
    }
    s_state.active_token.store(token, std::memory_order_release);
    s_state.stack_alive.store(true, std::memory_order_release);
    s_state.phase.store(detail::SingletonPhase::Initialized, std::memory_order_release);

    if (attach_store) {
        if (const HostStatus bs = detail::init_default_bond_store_impl(); !bs.has_value()) {
            (void)deinit_host_stack_and_reset_locked();
            (void)xSemaphoreGive(s_state.transition_mutex);
            return std::unexpected(bs.error());
        }
    }

    (void)xSemaphoreGive(s_state.transition_mutex);

    HostSessionInitialized session;
    session.handle_.reset(token);
    return session;
}

HostStatus HostSessionInitialized::init_gap_service_impl() noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return detail::gap_service_init_impl();
}

HostStatus HostSessionInitialized::set_gap_name_impl(core::zstring_view name) noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return detail::gap_service_set_name_impl(name);
}

HostStatus HostSessionInitialized::init_bond_store() noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return detail::init_default_bond_store_impl();
}

HostStatus
HostSessionInitialized::run_pre_start(core::FunctionRef<HostStatus() noexcept> hook) noexcept {
    if (!is_valid() || detail::singleton_phase() != detail::SingletonPhase::Initialized ||
        s_state.active_token.load(std::memory_order_acquire) != handle_.get()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return hook();
}

HostResult<HostSessionRunning> HostSessionInitialized::start() && noexcept {
    if (!is_valid() || xPortInIsrContext() != 0) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    ensure_sync_primitives();
    if (s_state.transition_mutex == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::Os));
    }

    if (xSemaphoreTake(s_state.transition_mutex, portMAX_DELAY) != pdTRUE) {
        return std::unexpected(HostError::from_code(HostError::Code::Os));
    }

    const uint32_t token = handle_.get();
    if (s_state.active_token.load(std::memory_order_acquire) != token ||
        s_state.phase.load(std::memory_order_acquire) != detail::SingletonPhase::Initialized) {
        (void)xSemaphoreGive(s_state.transition_mutex);
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    const UBaseType_t prio =
        (s_state.task_priority == HostConfig::kUseIdfDefaultPriority)
            ? ((configMAX_PRIORITIES > 4U) ? static_cast<UBaseType_t>(configMAX_PRIORITIES - 4U)
                                           : UBaseType_t{1U})
            : static_cast<UBaseType_t>(s_state.task_priority);

    const BaseType_t core = s_state.task_core_id.has_value()
                                ? static_cast<BaseType_t>(*s_state.task_core_id)
                                : tskNO_AFFINITY;

    drain_semaphore(s_state.host_exit_sem);
    drain_semaphore(s_state.stop_done_sem);
    s_state.sync_stop_armed.store(false, std::memory_order_release);
    s_state.sync_protocol_stopped.store(false, std::memory_order_release);
    s_state.exit_event_posted.store(false, std::memory_order_release);
    s_state.host_exit_done.store(false, std::memory_order_release);

    // Publish Running phase before task creation so an immediately scheduled host task observes Running.
    s_state.phase.store(detail::SingletonPhase::Running, std::memory_order_release);

    TaskHandle_t created = nullptr;
    const BaseType_t created_rc =
        xTaskCreatePinnedToCore(c_nimble_host_task, "nimble_host",
                                static_cast<configSTACK_DEPTH_TYPE>(s_state.task_stack_size),
                                nullptr, prio, &created, core);
    if (created_rc != pdPASS || created == nullptr) {
        s_state.host_task.store(nullptr, std::memory_order_release);
        s_state.phase.store(detail::SingletonPhase::Initialized, std::memory_order_release);
        (void)xSemaphoreGive(s_state.transition_mutex);
        return std::unexpected(HostError::from_code(HostError::Code::NoMem));
    }

    s_state.host_task.store(created, std::memory_order_release);
    (void)xSemaphoreGive(s_state.transition_mutex);

    return HostSessionRunning{
        core::TypestateHandle<HostSessionTraits, HostRunningState>{handle_.release()}};
}

bool HostSessionRunning::is_current_task_host_task() const noexcept {
    if (!is_valid()) {
        return false;
    }
    const TaskHandle_t task = s_state.host_task.load(std::memory_order_acquire);
    return (task != nullptr) && (xPortInIsrContext() == 0) && (xTaskGetCurrentTaskHandle() == task);
}

bool HostSessionRunning::is_enabled() const noexcept {
    if (!is_valid() || !detail::is_host_initialized()) {
        return false;
    }
    return ble_hs_is_enabled() != 0;
}

bool HostSessionRunning::is_synced() const noexcept {
    if (!is_valid() || !detail::is_host_initialized()) {
        return false;
    }
    return ble_hs_synced() != 0;
}

HostStatus HostSessionRunning::schedule_reset(HostError reason) noexcept {
    if (!is_valid() || !detail::is_host_initialized() ||
        s_state.active_token.load(std::memory_order_acquire) != handle_.get()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    ble_hs_sched_reset(reason.raw());
    return {};
}

HostStatus HostSessionRunning::request_stop_async(
    core::TaskCallback<void(HostStatus)> on_stopped) noexcept {
    if (!is_valid() || xPortInIsrContext() != 0 || is_current_task_host_task() ||
        s_state.active_token.load(std::memory_order_acquire) != handle_.get() ||
        detail::singleton_phase() != detail::SingletonPhase::Running) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    if (s_state.async_stop_armed.exchange(true, std::memory_order_acq_rel)) {
        return std::unexpected(HostError::from_code(HostError::Code::Busy));
    }

    taskENTER_CRITICAL(&s_state.cb_mux);
    s_state.on_async_stop = std::move(on_stopped);
    taskEXIT_CRITICAL(&s_state.cb_mux);

    const int rc = ble_hs_stop(&s_state.async_stop_listener, c_on_async_stop, nullptr);
    if (rc != 0) {
        taskENTER_CRITICAL(&s_state.cb_mux);
        s_state.on_async_stop = {};
        taskEXIT_CRITICAL(&s_state.cb_mux);
        s_state.async_stop_armed.store(false, std::memory_order_release);
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostStatus HostSessionRunning::stop(std::chrono::milliseconds timeout) && noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    const HostStatus st = stop_running_impl(timeout, handle_.get());
    if (st.has_value()) {
        (void)handle_.release();
    }
    return st;
}

HostStatus HostIdentity::ensure_address_impl(bool prefer_random) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    const int rc = ble_hs_util_ensure_addr(prefer_random ? 1 : 0);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostResult<BleAddress> HostIdentity::generate_random_impl(bool non_resolvable) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    ble_addr_t addr{};
    const int rc = ble_hs_id_gen_rnd(non_resolvable ? 1 : 0, &addr);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return from_c_addr(addr);
}

HostStatus HostIdentity::set_random_impl(const BleAddress &addr) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (addr.type() != AddressType::Random) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    const int rc = ble_hs_id_set_rnd(addr.le_bytes().data());
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostResult<IdentityAddressInfo> HostIdentity::copy_address_impl(AddressType type) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (type != AddressType::Public && type != AddressType::Random) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    std::array<uint8_t, BleAddress::kAddressBytes> octets{};
    int is_nrpa = 0;
    const int rc = ble_hs_id_copy_addr(static_cast<uint8_t>(type), octets.data(), &is_nrpa);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return IdentityAddressInfo{
        .address = BleAddress{type, octets},
        .is_nrpa = (is_nrpa != 0),
    };
}

HostResult<OwnAddressType> HostIdentity::infer_own_addr_impl(bool use_privacy) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    uint8_t own_addr_type = 0U;
    const int rc = ble_hs_id_infer_auto(use_privacy ? 1 : 0, &own_addr_type);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return static_cast<OwnAddressType>(own_addr_type);
}

#else

namespace detail {

SingletonPhase singleton_phase() noexcept {
    return SingletonPhase::Idle;
}

bool is_host_initialized() noexcept {
    return false;
}

} // namespace detail

void HostSessionTraits::destroy(Pointer /*token*/) noexcept {}
void HostSessionTraits::destroy(HostInitializedState /*state*/, Pointer /*token*/) noexcept {}
void HostSessionTraits::destroy(HostRunningState /*state*/, Pointer /*token*/) noexcept {}

HostResult<HostSessionInitialized>
HostSessionInitialized::create_impl(HostConfig /*config*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus HostSessionInitialized::init_gap_service_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus HostSessionInitialized::set_gap_name_impl(core::zstring_view /*name*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus HostSessionInitialized::init_bond_store() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus
HostSessionInitialized::run_pre_start(core::FunctionRef<HostStatus() noexcept> /*hook*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<HostSessionRunning> HostSessionInitialized::start() && noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

bool HostSessionRunning::is_current_task_host_task() const noexcept {
    return false;
}

bool HostSessionRunning::is_enabled() const noexcept {
    return false;
}

bool HostSessionRunning::is_synced() const noexcept {
    return false;
}

HostStatus HostSessionRunning::schedule_reset(HostError /*reason*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus HostSessionRunning::request_stop_async(
    core::TaskCallback<void(HostStatus)> /*on_stopped*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus HostSessionRunning::stop(std::chrono::milliseconds /*timeout*/) && noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus HostIdentity::ensure_address_impl(bool /*prefer_random*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<BleAddress> HostIdentity::generate_random_impl(bool /*non_resolvable*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus HostIdentity::set_random_impl(const BleAddress & /*addr*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<IdentityAddressInfo> HostIdentity::copy_address_impl(AddressType /*type*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<OwnAddressType> HostIdentity::infer_own_addr_impl(bool /*use_privacy*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

#endif

} // namespace idf_cpp::bt::nimble
