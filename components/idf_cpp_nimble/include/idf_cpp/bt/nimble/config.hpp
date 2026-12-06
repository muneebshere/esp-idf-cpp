#pragma once

/**
 * @file config.hpp
 * @brief Normalized silicon capabilities and Kconfig build traits for idf_cpp::bt::nimble.
 *
 * Isolates public headers from esp_nimble_cfg.h (`MYNEWT_VAL`) and ESP-IDF BT headers;
 * zero BT/NimBLE headers are exposed on any target including BT-less esp32s2.
 */

#include <cstddef>
#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::bt::nimble {

IDF_CPP_EXPORT inline constexpr bool kSupported = idf_cpp::soc::caps::kHasBle;
IDF_CPP_EXPORT inline constexpr bool kHasClassicBt = idf_cpp::soc::caps::kHasBtClassic;

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_CONTROLLER_ENABLED) && (CONFIG_BT_CONTROLLER_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kControllerEnabled = idf_cpp::soc::caps::kHasBt;
#else
IDF_CPP_EXPORT inline constexpr bool kControllerEnabled = false;
#endif

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kEnabled = kSupported;
#else
IDF_CPP_EXPORT inline constexpr bool kEnabled = false;
#endif

/// Requires both CONFIG_BT_NIMBLE_GAP_SERVICE and CONFIG_BT_NIMBLE_GATT_SERVER (`ble_svc_gap.c`).
#if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && \
    defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)
IDF_CPP_EXPORT inline constexpr bool kGapServiceEnabled = kEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kGapServiceEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_GAP_DEVICE_NAME_MAX_LEN)
IDF_CPP_EXPORT inline constexpr std::size_t kMaxGapDeviceNameLen =
    kGapServiceEnabled ? static_cast<std::size_t>(CONFIG_BT_NIMBLE_GAP_DEVICE_NAME_MAX_LEN) : 0U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kMaxGapDeviceNameLen = kGapServiceEnabled ? 31U : 0U;
#endif

#if defined(CONFIG_BT_NIMBLE_SECURITY_ENABLE) && (CONFIG_BT_NIMBLE_SECURITY_ENABLE)
IDF_CPP_EXPORT inline constexpr bool kSmEnabled = kEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kSmEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_SM_SC) && (CONFIG_BT_NIMBLE_SM_SC)
IDF_CPP_EXPORT inline constexpr bool kSmScEnabled = kSmEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kSmScEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_SM_SC_ONLY) && (CONFIG_BT_NIMBLE_SM_SC_ONLY != 0)
IDF_CPP_EXPORT inline constexpr bool kSmScOnlyDefault = kSmEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kSmScOnlyDefault = false;
#endif

#if defined(CONFIG_BT_NIMBLE_STATIC_PASSKEY) && (CONFIG_BT_NIMBLE_STATIC_PASSKEY)
IDF_CPP_EXPORT inline constexpr bool kStaticPasskeyEnabled = kSmEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kStaticPasskeyEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_NVS_PERSIST) && (CONFIG_BT_NIMBLE_NVS_PERSIST)
IDF_CPP_EXPORT inline constexpr bool kNvsPersistEnabled = kSmEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kNvsPersistEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC) && (CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC)
IDF_CPP_EXPORT inline constexpr bool kStaticToDynamicEnabled = kEnabled;
#else
IDF_CPP_EXPORT inline constexpr bool kStaticToDynamicEnabled = false;
#endif

#if defined(CONFIG_BT_NIMBLE_MAX_BONDS)
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBonds =
    kSmEnabled ? static_cast<std::size_t>(CONFIG_BT_NIMBLE_MAX_BONDS) : 0U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBonds = 0U;
#endif

#if defined(CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE)
IDF_CPP_EXPORT inline constexpr std::size_t kDefaultHostTaskStackSize =
    kEnabled ? static_cast<std::size_t>(CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE) : 4096U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kDefaultHostTaskStackSize = 4096U;
#endif

#if defined(CONFIG_BT_NIMBLE_PINNED_TO_CORE)
IDF_CPP_EXPORT inline constexpr uint32_t kDefaultHostTaskCore =
    kEnabled ? static_cast<uint32_t>(CONFIG_BT_NIMBLE_PINNED_TO_CORE) : 0U;
#else
IDF_CPP_EXPORT inline constexpr uint32_t kDefaultHostTaskCore = 0U;
#endif

} // namespace idf_cpp::bt::nimble
