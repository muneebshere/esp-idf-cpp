#pragma once

/**
 * @file config.hpp
 * @brief Compile-time SoC capability and Kconfig feature constants for idf_cpp::sec.
 *
 * Mirrors ESP-IDF SOC_* and CONFIG_* security capability flags into typed
 * constexpr constants and the SecSupported concept without exposing C headers.
 */

#include <cstddef>

#include "sdkconfig.h"
#include "soc/soc_caps.h"

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/soc_caps.hpp"

namespace idf_cpp::sec {

#if defined(SOC_AES_SUPPORTED) && (SOC_AES_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasAes = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasAes = false;
#endif

#if defined(SOC_SHA_SUPPORTED) && (SOC_SHA_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasSha = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSha = false;
#endif

#if defined(SOC_MPI_SUPPORTED) && (SOC_MPI_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasMpi = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasMpi = false;
#endif

#if (defined(SOC_SHA_CRYPTO_DMA) && (SOC_SHA_CRYPTO_DMA)) || \
    (defined(SOC_AES_CRYPTO_DMA) && (SOC_AES_CRYPTO_DMA))
IDF_CPP_EXPORT inline constexpr bool kHasCryptoDma = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasCryptoDma = false;
#endif

IDF_CPP_EXPORT inline constexpr bool kHasHmacHardware = idf_cpp::soc::caps::kHasHmac;
/// Software-controlled HMAC peripheral clock exists on S1 targets except esp32s2 (ROM clock control).
IDF_CPP_EXPORT inline constexpr bool kHasHmacPeriphClk =
    kHasHmacHardware && !idf_cpp::soc::caps::kIsEsp32S2;

IDF_CPP_EXPORT inline constexpr bool kHasDigSignHardware = idf_cpp::soc::caps::kHasDigSign;
/// Software-controlled DS peripheral clock exists on S1 targets except esp32s2 (ROM clock control).
IDF_CPP_EXPORT inline constexpr bool kHasDigSignPeriphClk =
    kHasDigSignHardware && !idf_cpp::soc::caps::kIsEsp32S2;

#if defined(SOC_ECC_SUPPORTED) && (SOC_ECC_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasEcc = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEcc = false;
#endif

#if defined(SOC_ECDSA_SUPPORTED) && (SOC_ECDSA_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasEcdsa = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEcdsa = false;
#endif

#if defined(SOC_KEY_MANAGER_SUPPORTED) && (SOC_KEY_MANAGER_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasKeyManager = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasKeyManager = false;
#endif

#if defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
IDF_CPP_EXPORT inline constexpr bool kHasPsaRsaDsDriver = kHasDigSignHardware;
#else
IDF_CPP_EXPORT inline constexpr bool kHasPsaRsaDsDriver = false;
#endif

/// ESP-IDF enables the PSA HMAC opaque driver unconditionally whenever SOC_HMAC_SUPPORTED is active.
IDF_CPP_EXPORT inline constexpr bool kHasPsaHmacOpaqueDriver = kHasHmacHardware;

#if defined(CONFIG_MBEDTLS_PSA_CRYPTO_STORAGE_C) && \
    (CONFIG_MBEDTLS_PSA_CRYPTO_STORAGE_C)
IDF_CPP_EXPORT inline constexpr bool kHasPsaStorage = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasPsaStorage = false;
#endif

#if defined(CONFIG_NVS_ENCRYPTION) && (CONFIG_NVS_ENCRYPTION)
IDF_CPP_EXPORT inline constexpr bool kHasNvsEncryption = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasNvsEncryption = false;
#endif

/// True unless CONFIG_NVS_SEC_KEY_PROTECT_NONE explicitly disables nvs_sec_provider compilation.
#if defined(CONFIG_NVS_SEC_KEY_PROTECT_NONE) && (CONFIG_NVS_SEC_KEY_PROTECT_NONE)
IDF_CPP_EXPORT inline constexpr bool kHasNvsSecProvider = false;
#else
IDF_CPP_EXPORT inline constexpr bool kHasNvsSecProvider = true;
#endif

#if defined(CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC) && \
    (CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC)
IDF_CPP_EXPORT inline constexpr bool kHasNvsSecFlashEnc = kHasNvsEncryption;
#else
IDF_CPP_EXPORT inline constexpr bool kHasNvsSecFlashEnc = false;
#endif

IDF_CPP_EXPORT inline constexpr bool kHasNvsSecHmac = kHasHmacHardware && kHasNvsSecProvider;

#if defined(SOC_DS_SIGNATURE_MAX_BIT_LEN)
IDF_CPP_EXPORT inline constexpr std::size_t kDsMaxSignatureBits =
    static_cast<std::size_t>(SOC_DS_SIGNATURE_MAX_BIT_LEN);
#elif defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && defined(SOC_RSA_MAX_BIT_LEN)
IDF_CPP_EXPORT inline constexpr std::size_t kDsMaxSignatureBits =
    static_cast<std::size_t>(SOC_RSA_MAX_BIT_LEN);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kDsMaxSignatureBits = 0U;
#endif

#if defined(SOC_DS_KEY_PARAM_MD_IV_LENGTH)
IDF_CPP_EXPORT inline constexpr std::size_t kDsIvBytes =
    static_cast<std::size_t>(SOC_DS_KEY_PARAM_MD_IV_LENGTH);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kDsIvBytes = 16U;
#endif

/// Encrypted parameter payload length matching esp_ds_data_t::c (1584 B when max RSA is 4096 bits).
IDF_CPP_EXPORT inline constexpr std::size_t kDsEncryptedParamBytes =
    (kDsMaxSignatureBits > 0U) ? (((kDsMaxSignatureBits * 3U) + 384U) / 8U) : 0U;

/// Concept constraining security templates to hardware/Kconfig features enabled on the active target.
IDF_CPP_EXPORT template <bool Cap>
concept SecSupported = Cap;

} // namespace idf_cpp::sec
