#include "idf_cpp/bt/nimble/gap_service.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <span>
#include <string_view>
#include <utility>

#include "host_internal.h"
#include "sdkconfig.h" // IWYU pragma: keep

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && \
    defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/portmacro.h"
#include "freertos/semphr.h"

#include "esp_nimble_cfg.h"
#include "services/gap/ble_svc_gap.h"

namespace idf_cpp::bt::nimble {

namespace {

portMUX_TYPE s_gap_init_mux = portMUX_INITIALIZER_UNLOCKED;
StaticSemaphore_t s_gap_cb_mutex_buf{};
SemaphoreHandle_t s_gap_cb_mutex{nullptr};
core::TaskCallback<void(uint16_t chr_uuid)> s_chr_changed_cb{};
bool s_gap_initialized{false};

[[nodiscard]] SemaphoreHandle_t ensure_gap_mutex() noexcept {
    portENTER_CRITICAL(&s_gap_init_mux);
    if (s_gap_cb_mutex == nullptr) {
        s_gap_cb_mutex = xSemaphoreCreateRecursiveMutexStatic(&s_gap_cb_mutex_buf);
    }
    SemaphoreHandle_t handle = s_gap_cb_mutex;
    portEXIT_CRITICAL(&s_gap_init_mux);
    return handle;
}

void c_on_gap_chr_changed(uint16_t uuid) noexcept {
    SemaphoreHandle_t mutex = ensure_gap_mutex();
    if (mutex == nullptr) {
        return;
    }
    if (xSemaphoreTakeRecursive(mutex, portMAX_DELAY) == pdTRUE) {
        if (s_chr_changed_cb) {
            s_chr_changed_cb(uuid);
        }
        (void)xSemaphoreGiveRecursive(mutex);
    }
}

} // namespace

namespace detail {

HostStatus gap_service_init_impl() noexcept {
    const SingletonPhase phase = singleton_phase();
    if (phase == SingletonPhase::Idle) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (phase != SingletonPhase::Initialized) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    SemaphoreHandle_t mutex = ensure_gap_mutex();
    if (mutex != nullptr) {
        (void)xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
    }
    if (!s_gap_initialized) {
        ble_svc_gap_init();
        s_gap_initialized = true;
    }
    if (mutex != nullptr) {
        (void)xSemaphoreGiveRecursive(mutex);
    }
    return {};
}

HostStatus gap_service_set_name_impl(core::zstring_view name) noexcept {
    if (name.size() > GapService::kMaxDeviceNameLen) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    const int rc = ble_svc_gap_device_name_set(name.c_str());
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

void reset_gap_service_state() noexcept {
    ble_svc_gap_set_chr_changed_cb(nullptr);
    SemaphoreHandle_t mutex = ensure_gap_mutex();
    if (mutex != nullptr) {
        (void)xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
    }
    s_chr_changed_cb = {};
    s_gap_initialized = false;
    if (mutex != nullptr) {
        (void)xSemaphoreGiveRecursive(mutex);
    }
}

} // namespace detail

HostStatus GapService::init_impl() noexcept {
    return detail::gap_service_init_impl();
}

HostStatus GapService::set_device_name_impl(core::zstring_view name) noexcept {
    return detail::gap_service_set_name_impl(name);
}

core::zstring_view GapService::device_name_impl() noexcept {
    const char *raw = ble_svc_gap_device_name();
    if (raw == nullptr) {
        return core::zstring_view{""};
    }
    return core::zstring_view::from_c_str(raw);
}

HostResult<std::size_t> GapService::copy_device_name_impl(std::span<char> out) noexcept {
    const char *raw = ble_svc_gap_device_name();
    const std::string_view view = (raw != nullptr) ? std::string_view{raw} : std::string_view{};
    if (out.empty()) {
        return std::unexpected(HostError::from_code(HostError::Code::MsgSize));
    }
    const std::size_t copy_len = std::min(view.size(), out.size() - 1U);
    if (copy_len > 0U) {
        std::memcpy(out.data(), view.data(), copy_len);
    }
    out[copy_len] = '\0';
    if (view.size() >= out.size()) {
        return std::unexpected(HostError::from_code(HostError::Code::MsgSize));
    }
    return view.size();
}

HostStatus GapService::set_appearance_impl(uint16_t appearance) noexcept {
    const int rc = ble_svc_gap_device_appearance_set(appearance);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

uint16_t GapService::appearance_impl() noexcept {
    return ble_svc_gap_device_appearance();
}

void GapService::set_chr_changed_impl(
    core::TaskCallback<void(uint16_t chr_uuid)> callback) noexcept {
    SemaphoreHandle_t mutex = ensure_gap_mutex();
    if (mutex != nullptr) {
        (void)xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
    }
    s_chr_changed_cb = std::move(callback);
    ble_svc_gap_set_chr_changed_cb(s_chr_changed_cb ? c_on_gap_chr_changed : nullptr);
    if (mutex != nullptr) {
        (void)xSemaphoreGiveRecursive(mutex);
    }
}

} // namespace idf_cpp::bt::nimble

#else

namespace idf_cpp::bt::nimble {

namespace detail {

HostStatus gap_service_init_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus gap_service_set_name_impl(core::zstring_view /*name*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

void reset_gap_service_state() noexcept {}

} // namespace detail

HostStatus GapService::init_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus GapService::set_device_name_impl(core::zstring_view /*name*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

core::zstring_view GapService::device_name_impl() noexcept {
    return core::zstring_view{""};
}

HostResult<std::size_t> GapService::copy_device_name_impl(std::span<char> out) noexcept {
    if (!out.empty()) {
        out[0] = '\0';
    }
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus GapService::set_appearance_impl(uint16_t /*appearance*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

uint16_t GapService::appearance_impl() noexcept {
    return 0U;
}

void GapService::set_chr_changed_impl(
    core::TaskCallback<void(uint16_t chr_uuid)> /*callback*/) noexcept {}

} // namespace idf_cpp::bt::nimble

#endif
