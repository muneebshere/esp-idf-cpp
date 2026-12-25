#pragma once

/**
 * @file config.hpp
 * @brief Build-time Kconfig and SoC capability normalization for idf_cpp_tls.
 *
 * Isolates all raw CONFIG_* and SOC_* preprocessor conditionals into typed
 * constexpr flags so downstream headers use `if constexpr` and C++26 `requires`
 * clauses without spreading `#ifdef` guards across API declarations.
 */

#include <cstddef>
#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "sdkconfig.h"    // IWYU pragma: keep
#include "soc/soc_caps.h" // IWYU pragma: keep

namespace idf_cpp::tls::caps {

#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
IDF_CPP_EXPORT inline constexpr bool kUsingMbedtls = true;
#else
IDF_CPP_EXPORT inline constexpr bool kUsingMbedtls = false;
#endif

#if defined(CONFIG_ESP_TLS_CUSTOM_STACK) && (CONFIG_ESP_TLS_CUSTOM_STACK)
IDF_CPP_EXPORT inline constexpr bool kCustomStackEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kCustomStackEnabled = false;
#endif

#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE) && (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
IDF_CPP_EXPORT inline constexpr bool kCrtBundleEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kCrtBundleEnabled = false;
#endif

#if defined(CONFIG_MBEDTLS_SSL_ALPN) && (CONFIG_MBEDTLS_SSL_ALPN)
IDF_CPP_EXPORT inline constexpr bool kAlpnEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAlpnEnabled = false;
#endif

#if defined(CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE) && \
    (CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE)
IDF_CPP_EXPORT inline constexpr bool kKeepPeerCertificateEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kKeepPeerCertificateEnabled = false;
#endif

#if defined(CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY) && (CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY)
IDF_CPP_EXPORT inline constexpr bool kSkipServerCertVerifyDefault = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSkipServerCertVerifyDefault = false;
#endif

#if defined(CONFIG_ESP_TLS_SERVER_SESSION_TICKETS) && (CONFIG_ESP_TLS_SERVER_SESSION_TICKETS)
IDF_CPP_EXPORT inline constexpr bool kServerSessionTicketsEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kServerSessionTicketsEnabled = false;
#endif

#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
IDF_CPP_EXPORT inline constexpr bool kClientSessionTicketsEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientSessionTicketsEnabled = false;
#endif

#if defined(CONFIG_ESP_TLS_SERVER_CERT_SELECT_HOOK) && (CONFIG_ESP_TLS_SERVER_CERT_SELECT_HOOK)
IDF_CPP_EXPORT inline constexpr bool kServerCertSelectHookEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kServerCertSelectHookEnabled = false;
#endif

#if defined(CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL) && \
    (CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL)
IDF_CPP_EXPORT inline constexpr bool kServerMinAuthOptionalEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kServerMinAuthOptionalEnabled = false;
#endif

#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION) && (CONFIG_ESP_TLS_PSK_VERIFICATION)
IDF_CPP_EXPORT inline constexpr bool kPskVerificationEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kPskVerificationEnabled = false;
#endif

#if defined(CONFIG_MBEDTLS_DYNAMIC_BUFFER) && (CONFIG_MBEDTLS_DYNAMIC_BUFFER)
IDF_CPP_EXPORT inline constexpr bool kDynamicBufferEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kDynamicBufferEnabled = false;
#endif

#if defined(CONFIG_MBEDTLS_DYNAMIC_FREE_CONFIG_DATA) && (CONFIG_MBEDTLS_DYNAMIC_FREE_CONFIG_DATA)
IDF_CPP_EXPORT inline constexpr bool kDynamicFreeConfigData = true;
#else
IDF_CPP_EXPORT inline constexpr bool kDynamicFreeConfigData = false;
#endif

/// When true, esp_tls_set_global_ca_store() fails unconditionally with ESP_FAIL in ESP-IDF v6.1.
#if defined(CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT) && (CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT)
IDF_CPP_EXPORT inline constexpr bool kDynamicFreeCaCertConflict = true;
#else
IDF_CPP_EXPORT inline constexpr bool kDynamicFreeCaCertConflict = false;
#endif

#if defined(CONFIG_MBEDTLS_SSL_PROTO_TLS1_3) && (CONFIG_MBEDTLS_SSL_PROTO_TLS1_3)
IDF_CPP_EXPORT inline constexpr bool kTls13Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kTls13Enabled = false;
#endif

#if defined(CONFIG_ESP_TLS_USE_DS_PERIPHERAL) && (CONFIG_ESP_TLS_USE_DS_PERIPHERAL)
IDF_CPP_EXPORT inline constexpr bool kUseDsPeripheral = true;
#else
IDF_CPP_EXPORT inline constexpr bool kUseDsPeripheral = false;
#endif

/// True on S1 targets (esp32s2, esp32s3); false on S0 (esp32).
IDF_CPP_EXPORT inline constexpr bool kHasDigSign = idf_cpp::soc::caps::kHasDigSign;

#if defined(SOC_ECDSA_SUPPORTED) && (SOC_ECDSA_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasEcdsaPeripheral = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEcdsaPeripheral = false;
#endif

#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && (SOC_ECDSA_SUPPORT_CURVE_P384)
IDF_CPP_EXPORT inline constexpr bool kHasEcdsaCurveP384 = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEcdsaCurveP384 = false;
#endif

#if (defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)) || \
    (defined(CONFIG_MBEDTLS_HARDWARE_SHA) && (CONFIG_MBEDTLS_HARDWARE_SHA)) || \
    (defined(CONFIG_ESP_TLS_CUSTOM_STACK) && (CONFIG_ESP_TLS_CUSTOM_STACK))
IDF_CPP_EXPORT inline constexpr bool kCryptoSha1Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kCryptoSha1Enabled = false;
#endif

#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
IDF_CPP_EXPORT inline constexpr bool kAppBuild2ndBoot = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAppBuild2ndBoot = false;
#endif

#if defined(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK) && (CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK)
IDF_CPP_EXPORT inline constexpr bool kAntiRollbackEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAntiRollbackEnabled = false;
#endif

#if defined(CONFIG_SECURE_FLASH_ENC_ENABLED) && (CONFIG_SECURE_FLASH_ENC_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kFlashEncryptionEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kFlashEncryptionEnabled = false;
#endif

#if defined(CONFIG_SECURE_SIGNED_ON_UPDATE) && (CONFIG_SECURE_SIGNED_ON_UPDATE)
IDF_CPP_EXPORT inline constexpr bool kSecureSignedOnUpdate = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureSignedOnUpdate = false;
#endif

#if defined(CONFIG_SECURE_BOOT_V1_ENABLED) && (CONFIG_SECURE_BOOT_V1_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kSecureBootV1Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureBootV1Enabled = false;
#endif

#if defined(CONFIG_SECURE_BOOT_V2_ENABLED) && (CONFIG_SECURE_BOOT_V2_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kSecureBootV2Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureBootV2Enabled = false;
#endif

#if defined(CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT) && (CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT)
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsNoSecureBoot = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsNoSecureBoot = false;
#endif

#if (defined(CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME) && (CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME)) || \
    (defined(CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME) && (CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME))
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsRsaOrEcdsaV2 = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsRsaOrEcdsaV2 = false;
#endif

#if defined(CONFIG_SECURE_SIGNED_APPS_ECDSA_SCHEME) && (CONFIG_SECURE_SIGNED_APPS_ECDSA_SCHEME)
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsEcdsaScheme = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsEcdsaScheme = false;
#endif

#if defined(SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY) && (SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY)
IDF_CPP_EXPORT inline constexpr bool kSecureBootRevokeKeySupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureBootRevokeKeySupported = false;
#endif

#ifdef SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS
IDF_CPP_EXPORT inline constexpr std::size_t kEfuseSecureBootKeyDigests =
    static_cast<std::size_t>(SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kEfuseSecureBootKeyDigests = 0U;
#endif

#if defined(SOC_SPI_MEM_SUPPORT_CACHE_32BIT_ADDR_MAP) && (SOC_SPI_MEM_SUPPORT_CACHE_32BIT_ADDR_MAP)
IDF_CPP_EXPORT inline constexpr bool kSpiMem32BitCacheAddrMap = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSpiMem32BitCacheAddrMap = false;
#endif

IDF_CPP_EXPORT inline constexpr std::uint32_t kDefaultHandshakeTimeoutMs = 10'000U;
IDF_CPP_EXPORT inline constexpr std::size_t kSha1DigestBytes = 20U;
IDF_CPP_EXPORT inline constexpr std::size_t kSha256DigestBytes = 32U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxImageSegments = 16U;
IDF_CPP_EXPORT inline constexpr std::size_t kPartitionTableMaxBytes = 0xC00U;

} // namespace idf_cpp::tls::caps
