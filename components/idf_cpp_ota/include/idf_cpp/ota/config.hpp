#pragma once

/**
 * @file config.hpp
 * @brief Normalized S0/S1 silicon and Kconfig capability traits for idf_cpp::ota (Archetype 10).
 *
 * Only this header in idf_cpp/ota/ includes sdkconfig.h and soc/soc_caps.h; all other
 * public OTA headers remain free of raw ESP-IDF C headers.
 */

#include <cstddef>
#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "sdkconfig.h"    // IWYU pragma: keep
#include "soc/soc_caps.h" // IWYU pragma: keep

namespace idf_cpp::ota::caps {

#if defined(SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY) && (SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY)
IDF_CPP_EXPORT inline constexpr bool kHasSecureBootRevokeKey = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSecureBootRevokeKey = false;
#endif

#if defined(SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS)
IDF_CPP_EXPORT inline constexpr std::size_t kSecureBootKeyDigests =
    static_cast<std::size_t>(SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kSecureBootKeyDigests = 0U;
#endif

static_assert(!kHasSecureBootRevokeKey || (kSecureBootKeyDigests > 1U),
              "ESP-IDF requires SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS > 1 when key revocation is supported");

#if defined(CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE) && (CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE)
IDF_CPP_EXPORT inline constexpr bool kAppRollbackEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAppRollbackEnabled = false;
#endif

#if defined(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK) && (CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK)
IDF_CPP_EXPORT inline constexpr bool kAntiRollbackEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAntiRollbackEnabled = false;
#endif

#if defined(CONFIG_SECURE_BOOT_V2_ENABLED) && (CONFIG_SECURE_BOOT_V2_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kSecureBootV2Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureBootV2Enabled = false;
#endif

#if defined(CONFIG_SECURE_FLASH_ENC_ENABLED) && (CONFIG_SECURE_FLASH_ENC_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kFlashEncryptionEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kFlashEncryptionEnabled = false;
#endif

#if defined(CONFIG_SECURE_SIGNED_DATA_PARTITION) && (CONFIG_SECURE_SIGNED_DATA_PARTITION)
IDF_CPP_EXPORT inline constexpr bool kSignedDataPartitionEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSignedDataPartitionEnabled = false;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP) && (CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP)
IDF_CPP_EXPORT inline constexpr bool kOtaAllowHttp = true;
#else
IDF_CPP_EXPORT inline constexpr bool kOtaAllowHttp = false;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_DECRYPT_CB) && (CONFIG_ESP_HTTPS_OTA_DECRYPT_CB)
IDF_CPP_EXPORT inline constexpr bool kHttpsOtaDecryptCbEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHttpsOtaDecryptCbEnabled = false;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD) && (CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD)
IDF_CPP_EXPORT inline constexpr bool kHttpsOtaPartialDownloadEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHttpsOtaPartialDownloadEnabled = false;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_VERIFY_SPI_MODE) && (CONFIG_ESP_HTTPS_OTA_VERIFY_SPI_MODE)
IDF_CPP_EXPORT inline constexpr bool kVerifySpiModeEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kVerifySpiModeEnabled = false;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_EVENT_POST_TIMEOUT)
IDF_CPP_EXPORT inline constexpr std::int32_t kEventPostTimeoutMs =
    static_cast<std::int32_t>(CONFIG_ESP_HTTPS_OTA_EVENT_POST_TIMEOUT);
#else
IDF_CPP_EXPORT inline constexpr std::int32_t kEventPostTimeoutMs = 2000;
#endif

#if defined(CONFIG_APP_RETRIEVE_LEN_ELF_SHA)
IDF_CPP_EXPORT inline constexpr std::size_t kElfShaStrBufBytes =
    static_cast<std::size_t>(CONFIG_APP_RETRIEVE_LEN_ELF_SHA) + 1U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kElfShaStrBufBytes = 10U;
#endif

/// Satisfied only on SoCs with revocable Secure Boot v2 public key digests (e.g., S1, not S0).
IDF_CPP_EXPORT template <typename Tag = void>
concept HasSecureBootRevokeKey = kHasSecureBootRevokeKey;

} // namespace idf_cpp::ota::caps
