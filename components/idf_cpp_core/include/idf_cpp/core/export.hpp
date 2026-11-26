#pragma once

/**
 * @file export.hpp
 * @brief Module-readiness macros, version metadata, verification tiers, and placement attributes.
 *
 * Headers-First architecture (ADR-002): headers remain directly consumable by
 * Xtensa GCC 15.2.0, esp-clangd 21.1.3, and idf_component_register(), while
 * IDF_CPP_EXPORT enables thin C++20 module interface wrappers without duplicating
 * declarations.
 */

#include <compare>
#include <cstdint>
#include <string_view>

#include "esp_attr.h"        // IWYU pragma: export
#include "esp_idf_version.h" // IWYU pragma: export

#ifdef IDF_CPP_MODULE_INTERFACE
#  define IDF_CPP_EXPORT export
#else
#  define IDF_CPP_EXPORT
#endif

#define IDF_CPP_VERSION_MAJOR 0
#define IDF_CPP_VERSION_MINOR 1
#define IDF_CPP_VERSION_PATCH 0

/**
 * @brief Verification-tier markers documenting validation evidence per ADR-008.
 */
#define IDF_CPP_VERIFICATION_HIL_S0
#define IDF_CPP_VERIFICATION_COMPILE_S1
#define IDF_CPP_VERIFICATION_QEMU

/**
 * @brief Placement and compiler attribute wrappers over esp_attr.h.
 *
 * Note: IDF_CPP_FORCE_INLINE omits 'static' (unlike C FORCE_INLINE_ATTR) so it is
 * valid on C++ class member functions and inline free function templates.
 * IDF_CPP_DRAM_STR_LITERAL declares a statement-expression-free DRAM string array
 * suitable for cache-disabled and ISR logging.
 */
#define IDF_CPP_IRAM_ATTR IRAM_ATTR
#define IDF_CPP_FORCE_IRAM_ATTR FORCE_IRAM_ATTR
#define IDF_CPP_DRAM_ATTR DRAM_ATTR
#define IDF_CPP_DMA_ATTR DMA_ATTR
#define IDF_CPP_DRAM_DMA_ALIGNED_ATTR DRAM_DMA_ALIGNED_ATTR
#define IDF_CPP_RTC_DATA_ATTR RTC_DATA_ATTR
#define IDF_CPP_RTC_RODATA_ATTR RTC_RODATA_ATTR
#define IDF_CPP_RTC_NOINIT_ATTR RTC_NOINIT_ATTR
#define IDF_CPP_RTC_FAST_ATTR RTC_FAST_ATTR
#define IDF_CPP_RTC_SLOW_ATTR RTC_SLOW_ATTR
#define IDF_CPP_RTC_IRAM_ATTR RTC_IRAM_ATTR
#define IDF_CPP_NOINIT_ATTR __NOINIT_ATTR
#define IDF_CPP_EXT_RAM_BSS_ATTR EXT_RAM_BSS_ATTR
#define IDF_CPP_EXT_RAM_NOINIT_ATTR EXT_RAM_NOINIT_ATTR
#define IDF_CPP_DRAM_STR_LITERAL(name, str) static const IDF_CPP_DRAM_ATTR char name[] = str
#define IDF_CPP_FORCE_INLINE __attribute__((always_inline)) inline
#define IDF_CPP_NOINLINE NOINLINE_ATTR
#define IDF_CPP_PACKED_ATTR PACKED_ATTR

namespace idf_cpp::core {

/// Packs (major << 16) | (minor << 8) | patch for single-word comparisons.
IDF_CPP_EXPORT struct Version {
    uint8_t major{0};
    uint8_t minor{0};
    uint8_t patch{0};

    [[nodiscard]] constexpr uint32_t packed() const noexcept {
        return (static_cast<uint32_t>(major) << 16U) | (static_cast<uint32_t>(minor) << 8U) |
               static_cast<uint32_t>(patch);
    }

    [[nodiscard]] friend constexpr bool operator==(Version, Version) noexcept = default;
    [[nodiscard]] friend constexpr std::strong_ordering operator<=>(Version,
                                                                    Version) noexcept = default;
};

/// 3-tier verification classification per ADR-008.
IDF_CPP_EXPORT enum class VerificationTier : uint8_t {
    HilS0 = 0,
    CompileS1 = 1,
    Qemu = 2,
};

IDF_CPP_EXPORT [[nodiscard]] constexpr Version idf_version() noexcept {
    return Version{
        .major = static_cast<uint8_t>(ESP_IDF_VERSION_MAJOR),
        .minor = static_cast<uint8_t>(ESP_IDF_VERSION_MINOR),
        .patch = static_cast<uint8_t>(ESP_IDF_VERSION_PATCH),
    };
}

IDF_CPP_EXPORT [[nodiscard]] constexpr Version library_version() noexcept {
    return Version{
        .major = static_cast<uint8_t>(IDF_CPP_VERSION_MAJOR),
        .minor = static_cast<uint8_t>(IDF_CPP_VERSION_MINOR),
        .patch = static_cast<uint8_t>(IDF_CPP_VERSION_PATCH),
    };
}

/// Wraps esp_get_idf_version(); returns "UNKNOWN" if null.
IDF_CPP_EXPORT [[nodiscard]] std::string_view idf_version_string() noexcept;

} // namespace idf_cpp::core

namespace idf_cpp {

IDF_CPP_EXPORT using core::VerificationTier;
IDF_CPP_EXPORT using core::Version;
IDF_CPP_EXPORT using core::idf_version;
IDF_CPP_EXPORT using core::idf_version_string;
IDF_CPP_EXPORT using core::library_version;

} // namespace idf
