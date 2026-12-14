#pragma once

/**
 * @file error.hpp
 * @brief Strongly typed OTA domain error codes (`ESP_ERR_OTA_*`, `ESP_ERR_HTTPS_OTA_IN_PROGRESS`).
 */

#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::ota {

/// Domain error codes matching `esp_ota_ops.h` and `esp_https_ota.h` verbatim.
IDF_CPP_EXPORT enum class OtaErrc : std::int32_t {
    PartitionConflict = 0x1501,
    SelectInfoInvalid = 0x1502,
    ValidateFailed = 0x1503,
    SmallSecVer = 0x1504,
    RollbackFailed = 0x1505,
    RollbackInvalidState = 0x1506,
    AlreadyInProgress = 0x1507,
    SpiModeMismatch = 0x1508,
    HttpsOtaInProgress = 0x9001,
};

/// Typed `core::Error` constants for OTA domain errors matching `idf_cpp::core::errc`.
// NOLINTBEGIN(readability-identifier-naming)
namespace errc {

IDF_CPP_EXPORT inline constexpr core::Error partition_conflict{
    static_cast<std::int32_t>(OtaErrc::PartitionConflict)};
IDF_CPP_EXPORT inline constexpr core::Error select_info_invalid{
    static_cast<std::int32_t>(OtaErrc::SelectInfoInvalid)};
IDF_CPP_EXPORT inline constexpr core::Error validate_failed{
    static_cast<std::int32_t>(OtaErrc::ValidateFailed)};
IDF_CPP_EXPORT inline constexpr core::Error small_sec_ver{
    static_cast<std::int32_t>(OtaErrc::SmallSecVer)};
IDF_CPP_EXPORT inline constexpr core::Error rollback_failed{
    static_cast<std::int32_t>(OtaErrc::RollbackFailed)};
IDF_CPP_EXPORT inline constexpr core::Error rollback_invalid_state{
    static_cast<std::int32_t>(OtaErrc::RollbackInvalidState)};
IDF_CPP_EXPORT inline constexpr core::Error already_in_progress{
    static_cast<std::int32_t>(OtaErrc::AlreadyInProgress)};
IDF_CPP_EXPORT inline constexpr core::Error spi_mode_mismatch{
    static_cast<std::int32_t>(OtaErrc::SpiModeMismatch)};
IDF_CPP_EXPORT inline constexpr core::Error https_ota_in_progress{
    static_cast<std::int32_t>(OtaErrc::HttpsOtaInProgress)};

} // namespace errc
// NOLINTEND(readability-identifier-naming)

} // namespace idf_cpp::ota
