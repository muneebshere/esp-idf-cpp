#pragma once

/**
 * @file config.hpp
 * @brief Compile-time Kconfig and SoC capability probes for idf_cpp::prov (ADR-008).
 *
 * Exposes uniform S0/S1 (esp32, esp32s2, esp32s3) feature gates without leaking
 * protocomm, BT stack, protobuf-c, or network_provisioning C headers.
 */

#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::prov {

/// True when the active SoC supports BT/BLE and NimBLE or Bluedroid is enabled.
IDF_CPP_EXPORT inline constexpr bool kBleSupported =
#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    ((defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)) || \
     (defined(CONFIG_BT_BLUEDROID_ENABLED) && (CONFIG_BT_BLUEDROID_ENABLED)))
    idf_cpp::soc::caps::kHasBt && idf_cpp::soc::caps::kHasBle;
#else
    false;
#endif

/// True when NimBLE is the active BLE host under protocomm_ble.
IDF_CPP_EXPORT inline constexpr bool kBleUsesNimble =
#if defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
    kBleSupported;
#else
    false;
#endif

/// Security version 0 (unencrypted) compiled into protocomm.
IDF_CPP_EXPORT inline constexpr bool kSupportsSec0 =
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0)
    true;
#else
    false;
#endif

/// Security version 1 (Curve25519 + AES-CTR + optional PoP) compiled into protocomm.
IDF_CPP_EXPORT inline constexpr bool kSupportsSec1 =
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    true;
#else
    false;
#endif

/// Security version 2 (SRP6a + AES-GCM) compiled into protocomm.
IDF_CPP_EXPORT inline constexpr bool kSupportsSec2 =
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    true;
#else
    false;
#endif

/// True when protocomm supports reporting security patch versions (actual value read via security_version()).
IDF_CPP_EXPORT inline constexpr bool kSupportsSecPatchVersion =
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_PATCH_VERSION) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_PATCH_VERSION)
    true;
#else
    false;
#endif

/// True when PROTOCOMM_SECURITY_SESSION_EVENT is defined by security1.c or security2.c.
IDF_CPP_EXPORT inline constexpr bool kSecurityEventsSupported = kSupportsSec1 || kSupportsSec2;

/// True when protocomm BLE terminates active connections on keep_ble_on stop.
IDF_CPP_EXPORT inline constexpr bool kBleDisconnectAfterStop =
#if defined(CONFIG_ESP_PROTOCOMM_DISCONNECT_AFTER_BLE_STOP) && \
    (CONFIG_ESP_PROTOCOMM_DISCONNECT_AFTER_BLE_STOP)
    kBleSupported;
#else
    false;
#endif

/// True when Wi-Fi provisioning handlers in network_provisioning are enabled.
IDF_CPP_EXPORT inline constexpr bool kWifiProvSupported =
#if defined(CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI) && (CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI)
    idf_cpp::soc::caps::kHasWifi;
#else
    false;
#endif

/// True when Thread provisioning handlers in network_provisioning are enabled.
IDF_CPP_EXPORT inline constexpr bool kThreadProvSupported =
#if defined(CONFIG_NETWORK_PROV_NETWORK_TYPE_THREAD) && (CONFIG_NETWORK_PROV_NETWORK_TYPE_THREAD)
    true;
#else
    false;
#endif

/// Maximum scan results permitted per prov-scan query by network_provisioning.
IDF_CPP_EXPORT inline constexpr uint16_t kScanMaxEntries =
#if defined(CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES)
    static_cast<uint16_t>(CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES);
#else
    16U;
#endif

} // namespace idf_cpp::prov
