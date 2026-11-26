#pragma once

/**
 * @file soc_caps.hpp
 * @brief Normalized C++26 SoC capability traits and concepts (Archetype 10, ADR-008/009).
 *
 * Raw ESP-IDF soc_caps.h omits unsupported booleans and occasionally defines (0).
 * Every silicon capability is normalized via `#if defined(SOC_X) && (SOC_X)` into
 * typed inline constexpr traits under idf_cpp::soc::caps.
 */

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "idf_cpp/core/export.hpp"
#include "sdkconfig.h"    // IWYU pragma: keep
#include "soc/soc_caps.h" // IWYU pragma: keep

namespace idf_cpp::soc::caps {

// ---------------------------------------------------------------------------
// Target Identity (build target)
// ---------------------------------------------------------------------------
#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
IDF_CPP_EXPORT inline constexpr bool kIsEsp32 = true;
IDF_CPP_EXPORT inline constexpr bool kIsEsp32S2 = false;
IDF_CPP_EXPORT inline constexpr bool kIsEsp32S3 = false;
IDF_CPP_EXPORT inline constexpr std::string_view kTargetName = "esp32";
#elif defined(CONFIG_IDF_TARGET_ESP32S2) && (CONFIG_IDF_TARGET_ESP32S2)
IDF_CPP_EXPORT inline constexpr bool kIsEsp32 = false;
IDF_CPP_EXPORT inline constexpr bool kIsEsp32S2 = true;
IDF_CPP_EXPORT inline constexpr bool kIsEsp32S3 = false;
IDF_CPP_EXPORT inline constexpr std::string_view kTargetName = "esp32s2";
#elif defined(CONFIG_IDF_TARGET_ESP32S3) && (CONFIG_IDF_TARGET_ESP32S3)
IDF_CPP_EXPORT inline constexpr bool kIsEsp32 = false;
IDF_CPP_EXPORT inline constexpr bool kIsEsp32S2 = false;
IDF_CPP_EXPORT inline constexpr bool kIsEsp32S3 = true;
IDF_CPP_EXPORT inline constexpr std::string_view kTargetName = "esp32s3";
#else
IDF_CPP_EXPORT inline constexpr bool kIsEsp32 = false;
IDF_CPP_EXPORT inline constexpr bool kIsEsp32S2 = false;
IDF_CPP_EXPORT inline constexpr bool kIsEsp32S3 = false;
IDF_CPP_EXPORT inline constexpr std::string_view kTargetName = "unknown";
#endif

// ---------------------------------------------------------------------------
// CPU, Memory & Cache Geometry (SOC_* silicon + CONFIG_* build alignment)
// ---------------------------------------------------------------------------
IDF_CPP_EXPORT inline constexpr uint32_t kCpuCores = static_cast<uint32_t>(SOC_CPU_CORES_NUM);
IDF_CPP_EXPORT inline constexpr uint32_t kGpioPinCount = static_cast<uint32_t>(SOC_GPIO_PIN_COUNT);

#if defined(SOC_CPU_HAS_FPU) && (SOC_CPU_HAS_FPU)
IDF_CPP_EXPORT inline constexpr bool kHasFpu = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasFpu = false;
#endif

IDF_CPP_EXPORT inline constexpr bool kHasMultipleCores = (kCpuCores > 1U);

#if defined(SOC_RTC_MEM_SUPPORTED) && (SOC_RTC_MEM_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasRtcMem = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasRtcMem = false;
#endif

#if defined(SOC_SPIRAM_SUPPORTED) && (SOC_SPIRAM_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasSpiram = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSpiram = false;
#endif

#if defined(SOC_PSRAM_DMA_CAPABLE) && (SOC_PSRAM_DMA_CAPABLE)
IDF_CPP_EXPORT inline constexpr bool kHasSpiramDma = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSpiramDma = false;
#endif

/// Internal SRAM DMA alignment matching DRAM_DMA_ALIGNED_ATTR in esp_attr.h.
#if defined(CONFIG_SOC_CACHE_INTERNAL_MEM_VIA_L1CACHE) && (CONFIG_SOC_CACHE_INTERNAL_MEM_VIA_L1CACHE) && \
    defined(CONFIG_CACHE_L1_CACHE_LINE_SIZE)
IDF_CPP_EXPORT inline constexpr std::size_t kInternalDmaAlignment =
    static_cast<std::size_t>(CONFIG_CACHE_L1_CACHE_LINE_SIZE);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kInternalDmaAlignment = 4U;
#endif

/// External data cache line size (build-configured on S2/S3/P4; 32 B default on ESP32).
#if defined(CONFIG_CACHE_L1_CACHE_LINE_SIZE)
IDF_CPP_EXPORT inline constexpr std::size_t kDataCacheLineSize =
    static_cast<std::size_t>(CONFIG_CACHE_L1_CACHE_LINE_SIZE);
#elif defined(CONFIG_ESP32S3_DATA_CACHE_LINE_SIZE)
IDF_CPP_EXPORT inline constexpr std::size_t kDataCacheLineSize =
    static_cast<std::size_t>(CONFIG_ESP32S3_DATA_CACHE_LINE_SIZE);
#elif defined(CONFIG_ESP32S2_DATA_CACHE_LINE_16B) && (CONFIG_ESP32S2_DATA_CACHE_LINE_16B)
IDF_CPP_EXPORT inline constexpr std::size_t kDataCacheLineSize = 16U;
#elif defined(CONFIG_ESP32S2_DATA_CACHE_LINE_32B) && (CONFIG_ESP32S2_DATA_CACHE_LINE_32B)
IDF_CPP_EXPORT inline constexpr std::size_t kDataCacheLineSize = 32U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kDataCacheLineSize = 32U;
#endif

// ---------------------------------------------------------------------------
// ADR-009 Cross-Chip Unified Polyfill Capability Traits
// ---------------------------------------------------------------------------
// 1. idf_cpp::gpio::PinBundle
#if defined(SOC_DEDICATED_GPIO_SUPPORTED) && (SOC_DEDICATED_GPIO_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasDedicatedGpio = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasDedicatedGpio = false;
#endif

// 2. idf_cpp::hw::SignalRoute (S2+ RISC-V ETM forward trait; false on S0/S1)
#if defined(SOC_ETM_SUPPORTED) && (SOC_ETM_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasEtm = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEtm = false;
#endif

// 3. idf_cpp::parlio::ParallelTxStream (S2+ PARLIO forward trait + S0/S1 I2S/LCD_CAM backends)
#if defined(SOC_PARLIO_SUPPORTED) && (SOC_PARLIO_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasParlio = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasParlio = false;
#endif

#if defined(SOC_I2S_I80_LCD_SUPPORTED) && (SOC_I2S_I80_LCD_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasI2sI80Lcd = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasI2sI80Lcd = false;
#endif

#if defined(SOC_LCDCAM_I80_LCD_SUPPORTED) && (SOC_LCDCAM_I80_LCD_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasLcdcamI80Lcd = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasLcdcamI80Lcd = false;
#endif

#if defined(SOC_LCD_I80_SUPPORTED) && (SOC_LCD_I80_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasLcdI80 = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasLcdI80 = false;
#endif

#if defined(SOC_LCD_RGB_SUPPORTED) && (SOC_LCD_RGB_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasLcdRgb = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasLcdRgb = false;
#endif

// 4. idf_cpp::analog::AnalogOutput
#if defined(SOC_DAC_SUPPORTED) && (SOC_DAC_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasDac = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasDac = false;
#endif

#if defined(SOC_SDM_SUPPORTED) && (SOC_SDM_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasSdm = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSdm = false;
#endif

#if defined(SOC_LEDC_SUPPORTED) && (SOC_LEDC_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasLedc = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasLedc = false;
#endif

// 5. idf_cpp::dma::AsyncMemcpy
#if defined(SOC_ASYNC_MEMCPY_SUPPORTED) && (SOC_ASYNC_MEMCPY_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasAsyncMemcpy = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasAsyncMemcpy = false;
#endif

#if defined(SOC_GDMA_SUPPORTED) && (SOC_GDMA_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasGdma = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasGdma = false;
#endif

#if defined(SOC_CP_DMA_SUPPORTED) && (SOC_CP_DMA_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasCpDma = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasCpDma = false;
#endif

// 6. idf_cpp::sec::MacEngine / Signer (real IDF v6.1 macro: SOC_DIG_SIGN_SUPPORTED)
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasHmac = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasHmac = false;
#endif

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasDigSign = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasDigSign = false;
#endif

// 7. idf_cpp::rmt::ProtocolEncoder
#if defined(SOC_RMT_SUPPORTED) && (SOC_RMT_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasRmt = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasRmt = false;
#endif

// ---------------------------------------------------------------------------
// Core S0 / S1 Silicon Peripheral & Radio Capabilities
// ---------------------------------------------------------------------------
#if defined(SOC_WIFI_SUPPORTED) && (SOC_WIFI_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasWifi = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasWifi = false;
#endif

#if defined(SOC_BT_SUPPORTED) && (SOC_BT_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasBt = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasBt = false;
#endif

#if defined(SOC_BLE_SUPPORTED) && (SOC_BLE_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasBle = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasBle = false;
#endif

#if defined(SOC_BT_CLASSIC_SUPPORTED) && (SOC_BT_CLASSIC_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasBtClassic = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasBtClassic = false;
#endif

#if defined(SOC_USB_OTG_SUPPORTED) && (SOC_USB_OTG_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasUsbOtg = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasUsbOtg = false;
#endif

#if defined(SOC_USB_SERIAL_JTAG_SUPPORTED) && (SOC_USB_SERIAL_JTAG_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasUsbSerialJtag = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasUsbSerialJtag = false;
#endif

#if defined(SOC_EMAC_SUPPORTED) && (SOC_EMAC_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasEmac = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEmac = false;
#endif

#if defined(SOC_MCPWM_SUPPORTED) && (SOC_MCPWM_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasMcpwm = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasMcpwm = false;
#endif

#if defined(SOC_SDMMC_HOST_SUPPORTED) && (SOC_SDMMC_HOST_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasSdmmcHost = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSdmmcHost = false;
#endif

#if defined(SOC_SYSTIMER_SUPPORTED) && (SOC_SYSTIMER_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasSystimer = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSystimer = false;
#endif

#if defined(SOC_TEMP_SENSOR_SUPPORTED) && (SOC_TEMP_SENSOR_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasTempSensor = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasTempSensor = false;
#endif

#if defined(SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND) && (SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND)
IDF_CPP_EXPORT inline constexpr bool kHasSpiMemAutoSuspend = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSpiMemAutoSuspend = false;
#endif

#if defined(SOC_SUPPORT_COEXISTENCE) && (SOC_SUPPORT_COEXISTENCE)
IDF_CPP_EXPORT inline constexpr bool kHasCoexistence = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasCoexistence = false;
#endif

// ---------------------------------------------------------------------------
// C++26 Capability Concepts for `requires` Gating
// ---------------------------------------------------------------------------
IDF_CPP_EXPORT template <bool Cap>
concept Supported = Cap;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasDedicatedGpio = kHasDedicatedGpio;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasEtm = kHasEtm;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasParlio = kHasParlio;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasDac = kHasDac;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasAsyncMemcpy = kHasAsyncMemcpy;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasGdma = kHasGdma;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasHmac = kHasHmac;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasDigSign = kHasDigSign;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasRmt = kHasRmt;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasWifi = kHasWifi;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasBle = kHasBle;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasBtClassic = kHasBtClassic;

IDF_CPP_EXPORT template <typename Tag = void>
concept HasUsbSerialJtag = kHasUsbSerialJtag;

} // namespace idf_cpp::soc::caps

namespace idf_cpp {
namespace caps = soc::caps; // NOLINT(misc-unused-alias-decls)
} // namespace idf
