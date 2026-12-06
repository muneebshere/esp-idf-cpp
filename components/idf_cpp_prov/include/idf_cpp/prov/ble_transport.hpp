#pragma once

/**
 * @file ble_transport.hpp
 * @brief Bounded BLE GATT name/UUID table, validated BleTransportConfig, and BLE event descriptors.
 *
 * Compiles cleanly on BT-less targets (esp32s2) with zero NimBLE or Bluedroid header leakage.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>

#include "esp_event_base.h"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::prov {

IDF_CPP_EXPORT inline constexpr uint16_t kUuidProvCtrl = 0xFF4FU;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidProvScan = 0xFF50U;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidProvSession = 0xFF51U;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidProvConfig = 0xFF52U;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidProtoVer = 0xFF53U;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidCustomMin = 0xFF54U;

IDF_CPP_EXPORT inline constexpr std::size_t kMaxBleEndpoints = 16U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBleDeviceNameLen = 29U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBleMfgDataLen = 29U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBleScanRspLen = 31U;

/// Canonical 128-bit BLE provisioning service UUID (`network_provisioning/src/scheme_ble.c`).
IDF_CPP_EXPORT inline constexpr std::array<uint8_t, 16> kDefaultProvServiceUuid{
    0x07U, 0xedU, 0x9bU, 0x2dU, 0x0fU, 0x06U, 0x7cU, 0x87U,
    0x9bU, 0x43U, 0x43U, 0x6bU, 0x4dU, 0x24U, 0x75U, 0x17U,
};

IDF_CPP_EXPORT struct BleNameUuidEntry {
    core::zstring_view name{};
    uint16_t uuid{0U};
};

/**
 * @brief Fixed-capacity constexpr-capable endpoint-to-16-bit-UUID lookup table.
 *
 * Enforces non-empty unique endpoint names and non-zero unique 16-bit UUIDs.
 */
IDF_CPP_EXPORT class BleNameUuidTable {
public:
    constexpr BleNameUuidTable() noexcept = default;

    [[nodiscard]] static constexpr BleNameUuidTable wifi_standard() noexcept {
        BleNameUuidTable table{};
        table.append_preset("prov-scan", kUuidProvScan);
        table.append_preset("prov-session", kUuidProvSession);
        table.append_preset("prov-config", kUuidProvConfig);
        table.append_preset("proto-ver", kUuidProtoVer);
        return table;
    }

    [[nodiscard]] static constexpr BleNameUuidTable wifi_full() noexcept {
        BleNameUuidTable table = wifi_standard();
        table.append_preset("prov-ctrl", kUuidProvCtrl);
        return table;
    }

    [[nodiscard]] constexpr core::Status add(core::zstring_view name, uint16_t uuid) noexcept {
        if (name.empty() || uuid == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (count_ >= kMaxBleEndpoints) {
            return std::unexpected(core::Error::no_mem());
        }
        for (std::size_t i = 0U; i < count_; ++i) {
            if (entries_[i].uuid == uuid || entries_[i].name.view() == name.view()) {
                return std::unexpected(core::Error::invalid_arg());
            }
        }
        entries_[count_] = BleNameUuidEntry{.name = name, .uuid = uuid};
        ++count_;
        return {};
    }

    /// Adds a custom provisioning endpoint requiring `uuid >= kUuidCustomMin` (`0xFF54`).
    [[nodiscard]] constexpr core::Status add_custom(core::zstring_view name,
                                                    uint16_t uuid) noexcept {
        if (uuid < kUuidCustomMin) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return add(name, uuid);
    }

    [[nodiscard]] constexpr std::optional<uint16_t>
    find_uuid(std::string_view name) const noexcept {
        for (std::size_t i = 0U; i < count_; ++i) {
            if (entries_[i].name.view() == name) {
                return entries_[i].uuid;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] constexpr std::span<const BleNameUuidEntry> entries() const noexcept {
        return {entries_.data(), count_};
    }

    [[nodiscard]] constexpr std::size_t size() const noexcept { return count_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return count_ == 0U; }

    [[nodiscard]] constexpr core::Status validate() const noexcept {
        if (count_ == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        for (std::size_t i = 0U; i < count_; ++i) {
            if (entries_[i].name.empty() || entries_[i].uuid == 0U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            for (std::size_t j = i + 1U; j < count_; ++j) {
                if (entries_[i].uuid == entries_[j].uuid ||
                    entries_[i].name.view() == entries_[j].name.view()) {
                    return std::unexpected(core::Error::invalid_arg());
                }
            }
        }
        return {};
    }

private:
    constexpr void append_preset(core::zstring_view name, uint16_t uuid) noexcept {
        if (count_ < kMaxBleEndpoints) {
            entries_[count_] = BleNameUuidEntry{.name = name, .uuid = uuid};
            ++count_;
        }
    }

    std::array<BleNameUuidEntry, kMaxBleEndpoints> entries_{};
    std::size_t count_{0U};
};

/// Returns `BleNameUuidTable::wifi_full()` out-of-line so `BleTransportConfig` default-init works with stripped headers.
IDF_CPP_EXPORT [[nodiscard]] BleNameUuidTable default_ble_endpoints() noexcept;

/**
 * @brief Flat declaration-order configuration for BLE provisioning transport.
 *
 * `keep_ble_on` defaults to `false` so `ProtocommSession::stop()` tears down the BLE
 * host stack and reclaims heap for multi-cycle provisioning. `manufacturer_data` bytes
 * are copied synchronously by `protocomm_ble_start()`.
 */
IDF_CPP_EXPORT struct BleTransportConfig {
    core::zstring_view device_name{};
    std::array<uint8_t, 16> service_uuid{kDefaultProvServiceUuid};
    std::span<const uint8_t> manufacturer_data{};
    BleNameUuidTable endpoints{default_ble_endpoints()};
    bool keep_ble_on{false};
    bool bonding{false};
    bool secure_connections{false};
    bool link_encryption{false};
    bool notify{false};
    std::optional<core::MacAddress> ble_addr{std::nullopt};

    [[nodiscard]] constexpr core::Status validate() const noexcept {
        if (device_name.empty() || device_name.size() > kMaxBleDeviceNameLen) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (!manufacturer_data.empty() && manufacturer_data.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (manufacturer_data.size() > kMaxBleMfgDataLen) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const std::size_t adv_len =
            (device_name.size() + 2U) +
            (manufacturer_data.empty() ? 0U : (manufacturer_data.size() + 2U));
        if (adv_len > kMaxBleScanRspLen) {
            return std::unexpected(core::Error::invalid_size());
        }
        return endpoints.validate();
    }
};

// ---------------------------------------------------------------------------
// Seam #2: Typed Event Descriptors for `PROTOCOMM_TRANSPORT_BLE_EVENT`
// ---------------------------------------------------------------------------

/// Event base adapter returning `nullptr` when `!kBleSupported` (`esp32s2` / BT disabled).
IDF_CPP_EXPORT struct BleTransportEventBase {
    [[nodiscard]] static esp_event_base_t base() noexcept;
};

/// Payload matching `protocomm_ble_event_t` (`status_or_reason` maps `conn_status` / `disconnect_reason`).
IDF_CPP_EXPORT struct BleEventData {
    uint16_t evt_type{0U};
    uint16_t conn_handle{0U};
    uint16_t status_or_reason{0U};
};

IDF_CPP_EXPORT struct BleConnectedEvent {
    using Payload = BleEventData;
    static constexpr int32_t kId = 0;

    [[nodiscard]] static esp_event_base_t base() noexcept {
        return BleTransportEventBase::base();
    }
};

IDF_CPP_EXPORT struct BleDisconnectedEvent {
    using Payload = BleEventData;
    static constexpr int32_t kId = 1;

    [[nodiscard]] static esp_event_base_t base() noexcept {
        return BleTransportEventBase::base();
    }
};

} // namespace idf_cpp::prov
