#include "idf_cpp/prov/ble_transport.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <span>

#include "esp_err.h"
#include "esp_event.h"
#include "esp_event_base.h"
#include "idf_cpp/core/result.hpp"
#include "sdkconfig.h"    // IWYU pragma: keep
#include "soc/soc_caps.h" // IWYU pragma: keep

#if defined(SOC_BT_SUPPORTED) && (SOC_BT_SUPPORTED) && defined(SOC_BLE_SUPPORTED) && \
    (SOC_BLE_SUPPORTED) && defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    ((defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)) || \
     (defined(CONFIG_BT_BLUEDROID_ENABLED) && (CONFIG_BT_BLUEDROID_ENABLED)))
#  define IDF_CPP_PROV_BLE_NATIVE_ENABLED 1
#else
#  define IDF_CPP_PROV_BLE_NATIVE_ENABLED 0
#endif

#if IDF_CPP_PROV_BLE_NATIVE_ENABLED
#  include <protocomm.h>
#  include <protocomm_ble.h>
#endif

namespace idf_cpp::prov {

BleNameUuidTable default_ble_endpoints() noexcept {
    return BleNameUuidTable::wifi_full();
}

#if IDF_CPP_PROV_BLE_NATIVE_ENABLED
static_assert(sizeof(BleEventData) == sizeof(protocomm_ble_event_t),
              "BleEventData size must match protocomm_ble_event_t");
static_assert(alignof(BleEventData) == alignof(protocomm_ble_event_t),
              "BleEventData alignment must match protocomm_ble_event_t");
static_assert(offsetof(BleEventData, evt_type) == offsetof(protocomm_ble_event_t, evt_type),
              "BleEventData::evt_type offset mismatch");
static_assert(offsetof(BleEventData, conn_handle) == offsetof(protocomm_ble_event_t, conn_handle),
              "BleEventData::conn_handle offset mismatch");
static_assert(offsetof(BleEventData, status_or_reason) ==
                  offsetof(protocomm_ble_event_t, conn_status),
              "BleEventData::status_or_reason offset mismatch vs conn_status");
static_assert(offsetof(BleEventData, status_or_reason) ==
                  offsetof(protocomm_ble_event_t, disconnect_reason),
              "BleEventData::status_or_reason offset mismatch vs disconnect_reason");
#endif

esp_event_base_t BleTransportEventBase::base() noexcept {
#if IDF_CPP_PROV_BLE_NATIVE_ENABLED
    return PROTOCOMM_TRANSPORT_BLE_EVENT;
#else
    return nullptr;
#endif
}

namespace detail {

#if IDF_CPP_PROV_BLE_NATIVE_ENABLED
namespace {

void ble_client_state_handler(void *arg, esp_event_base_t, int32_t event_id,
                              void *event_data) noexcept {
    auto *attached = static_cast<std::atomic<bool> *>(arg);
    if (attached == nullptr) {
        return;
    }
    if (event_id == PROTOCOMM_TRANSPORT_BLE_CONNECTED) {
        if (event_data != nullptr) {
            protocomm_ble_event_t evt{};
            std::memcpy(&evt, event_data, sizeof(evt));
            attached->store(evt.conn_status == 0U, std::memory_order_release);
        } else {
            attached->store(true, std::memory_order_release);
        }
    } else if (event_id == PROTOCOMM_TRANSPORT_BLE_DISCONNECTED) {
        attached->store(false, std::memory_order_release);
    }
}

} // namespace
#endif

core::Status ble_start_native(void *pc_raw, const BleTransportConfig &config,
                              std::atomic<bool> *attached_flag,
                              void **evt_instance_out) noexcept {
#if IDF_CPP_PROV_BLE_NATIVE_ENABLED
    IDF_CPP_RETURN_IF_ERROR(config.validate());

    attached_flag->store(false, std::memory_order_release);
    *evt_instance_out = nullptr;

    esp_event_handler_instance_t evt_inst = nullptr;
    const esp_err_t evt_err = esp_event_handler_instance_register(
        PROTOCOMM_TRANSPORT_BLE_EVENT, ESP_EVENT_ANY_ID, &ble_client_state_handler, attached_flag,
        &evt_inst);
    if (evt_err == ESP_OK) {
        *evt_instance_out = evt_inst;
    } else if (evt_err != ESP_ERR_INVALID_STATE) {
        return std::unexpected(core::Error{evt_err});
    }

    protocomm_ble_config_t raw_cfg{};
    std::memcpy(raw_cfg.device_name, config.device_name.data(), config.device_name.size());
    raw_cfg.device_name[config.device_name.size()] = '\0';
    std::memcpy(raw_cfg.service_uuid, config.service_uuid.data(), config.service_uuid.size());

    if (!config.manufacturer_data.empty()) {
        raw_cfg.manufacturer_data = const_cast<uint8_t *>(config.manufacturer_data.data());
        raw_cfg.manufacturer_data_len = static_cast<ssize_t>(config.manufacturer_data.size());
    }

    std::array<protocomm_ble_name_uuid_t, kMaxBleEndpoints> raw_lookup{};
    const auto entries = config.endpoints.entries();
    for (std::size_t i = 0U; i < entries.size(); ++i) {
        raw_lookup[i].name = entries[i].name.c_str();
        raw_lookup[i].uuid = entries[i].uuid;
    }
    raw_cfg.nu_lookup = raw_lookup.data();
    raw_cfg.nu_lookup_count = static_cast<ssize_t>(entries.size());

    raw_cfg.ble_bonding = config.bonding ? 1U : 0U;
    raw_cfg.ble_sm_sc = config.secure_connections ? 1U : 0U;
    raw_cfg.ble_link_encryption = config.link_encryption ? 1U : 0U;
    raw_cfg.keep_ble_on = config.keep_ble_on ? 1U : 0U;
    raw_cfg.ble_notify = config.notify ? 1U : 0U;

    std::array<uint8_t, BLE_ADDR_LEN> addr_buf{};
    if (config.ble_addr.has_value()) {
        addr_buf = config.ble_addr->bytes();
        raw_cfg.ble_addr = addr_buf.data();
    }

    const esp_err_t err = protocomm_ble_start(static_cast<protocomm_t *>(pc_raw), &raw_cfg);
    if (err != ESP_OK) {
        if (*evt_instance_out != nullptr) {
            (void)esp_event_handler_instance_unregister(
                PROTOCOMM_TRANSPORT_BLE_EVENT, ESP_EVENT_ANY_ID,
                static_cast<esp_event_handler_instance_t>(*evt_instance_out));
            *evt_instance_out = nullptr;
        }
        return std::unexpected(core::Error{err});
    }
    return {};
#else
    (void)pc_raw;
    (void)config;
    if (attached_flag != nullptr) {
        attached_flag->store(false, std::memory_order_release);
    }
    if (evt_instance_out != nullptr) {
        *evt_instance_out = nullptr;
    }
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status ble_stop_native(void *pc_raw, std::atomic<bool> *attached_flag,
                             void **evt_instance_io) noexcept {
#if IDF_CPP_PROV_BLE_NATIVE_ENABLED
    if (evt_instance_io != nullptr && *evt_instance_io != nullptr) {
        (void)esp_event_handler_instance_unregister(
            PROTOCOMM_TRANSPORT_BLE_EVENT, ESP_EVENT_ANY_ID,
            static_cast<esp_event_handler_instance_t>(*evt_instance_io));
        *evt_instance_io = nullptr;
    }
    if (attached_flag != nullptr) {
        attached_flag->store(false, std::memory_order_release);
    }
    return core::make_status(protocomm_ble_stop(static_cast<protocomm_t *>(pc_raw)));
#else
    (void)pc_raw;
    if (attached_flag != nullptr) {
        attached_flag->store(false, std::memory_order_release);
    }
    if (evt_instance_io != nullptr) {
        *evt_instance_io = nullptr;
    }
    return std::unexpected(core::Error::not_supported());
#endif
}

} // namespace detail

} // namespace idf_cpp::prov
