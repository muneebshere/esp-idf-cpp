#pragma once

/**
 * @file boot.hpp
 * @brief Boot/OTA partition introspection, rollback control, image verification, and S1 key revocation.
 */

#include <cstdint>
#include <optional>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/ota/config.hpp"
#include "idf_cpp/ota/description.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "idf_cpp/tls/image_verify.hpp"

namespace idf_cpp::ota {

/// `otadata` state values aliasing `tls::boot::OtaImageState` (`esp_ota_img_states_t`).
IDF_CPP_EXPORT using OtaImageState = tls::boot::OtaImageState;

/// S1 Secure Boot v2 eFuse public key digest slot index (`esp_ota_secure_boot_public_key_index_t`).
IDF_CPP_EXPORT enum class SecureBootPublicKeyIndex : std::uint8_t {
    Index0 = 0U,
    Index1 = 1U,
    Index2 = 2U,
};

/// Partition table, active boot slot, and `otadata` state queries.
IDF_CPP_EXPORT struct BootPartitionInfo final {
    /// Returns the currently executing application partition.
    [[nodiscard]] static core::Result<storage::Partition> running_partition() noexcept;

    /// Returns the configured boot partition (`otadata` or fallback primary app partition).
    [[nodiscard]] static core::Result<storage::Partition> boot_partition() noexcept;

    /// Finds the next round-robin passive OTA app slot (`Error::not_found()` on invalid `start_from` instead of C assert).
    [[nodiscard]] static core::Result<storage::Partition>
    next_update_partition(std::optional<storage::Partition> start_from = std::nullopt) noexcept;

    /// Returns the most recently invalidated/aborted OTA partition, or `std::nullopt` if none recorded.
    [[nodiscard]] static std::optional<storage::Partition> last_invalid_partition() noexcept;

    /// Counts configured OTA app slots (`AppOta0..AppOta15`) safely without hitting the C `AppTest` collision assert.
    [[nodiscard]] static std::uint8_t app_partition_count() noexcept;

    /// Queries the `otadata` state for `partition` (`Error::not_supported()` if non-OTA, `Error::not_found()` if absent).
    [[nodiscard]] static core::Result<OtaImageState>
    partition_state(const storage::Partition &partition) noexcept;

    /// Returns `true` iff at least one passive valid OTA slot satisfies anti-rollback requirements.
    [[nodiscard]] static bool is_rollback_possible() noexcept;
};

/**
 * @brief Validates the app image in `partition` and updates `otadata` to boot it on next restart.
 *
 * Passing the `AppFactory` partition erases `otadata`; an anti-rollback downgrade failure
 * (`errc::small_sec_ver`) erases `partition` inside ESP-IDF before returning the error.
 */
IDF_CPP_EXPORT [[nodiscard]] core::Status
set_boot_partition(const storage::Partition &partition) noexcept;

/// Updates `otadata` to boot `partition` without validating image signatures or checksums.
IDF_CPP_EXPORT [[nodiscard]] core::Status
set_boot_partition_skip_validate(const storage::Partition &partition) noexcept;

/// Confirms the currently running app as `OtaImageState::Valid`, cancelling bootloader rollback.
IDF_CPP_EXPORT [[nodiscard]] core::Status mark_app_valid_cancel_rollback() noexcept;

/// Marks running app invalid and switches `otadata` back to a valid previous partition without rebooting.
IDF_CPP_EXPORT [[nodiscard]] core::Status mark_app_invalid_rollback() noexcept;

/// Marks running app invalid and immediately reboots (`esp_restart()`) if rollback succeeds; returns error otherwise.
IDF_CPP_EXPORT [[nodiscard]] core::Status mark_app_invalid_rollback_and_reboot() noexcept;

/// Erases the inactive `otadata` slot for the previous boot partition without erasing the app partition itself.
IDF_CPP_EXPORT [[nodiscard]] core::Status invalidate_inactive_ota_data_slot() noexcept;

/// Erases both the previously booted app partition and its corresponding `otadata` entry.
IDF_CPP_EXPORT [[nodiscard]] core::Status erase_last_boot_app_partition() noexcept;

/**
 * @brief Verifies chip ID, chip revision range, and optional SPI flash mode before flashing.
 *
 * Accepts `PartitionType::App` or `PartitionType::Bootloader` (other types return `Error::invalid_arg()`).
 * Pass non-null `app_desc` for `App` images to enforce SPI flash mode compatibility (`errc::spi_mode_mismatch`).
 */
IDF_CPP_EXPORT [[nodiscard]] core::Status
check_image_validity(storage::PartitionType part_type,
                     const tls::boot::ImageHeader &img_hdr,
                     const AppDescription *app_desc = nullptr) noexcept;

namespace detail {

[[nodiscard]] core::Status
revoke_secure_boot_public_key_impl(SecureBootPublicKeyIndex index) noexcept;

} // namespace detail

/**
 * @brief Permanently revokes Secure Boot v2 eFuse key digest `index` (S1 only).
 *
 * Call **only after** `mark_app_valid_cancel_rollback()` confirms the current firmware and after
 * verifying both running app and bootloader pass under another non-revoked key. Returns
 * `Error::not_supported()` on S1 targets built with `CONFIG_SECURE_BOOT_V2_ENABLED=n`.
 */
IDF_CPP_EXPORT template <bool Enabled = caps::kHasSecureBootRevokeKey>
[[nodiscard]] inline core::Status
revoke_secure_boot_public_key(SecureBootPublicKeyIndex index) noexcept
    requires(Enabled && caps::kHasSecureBootRevokeKey) {
    return detail::revoke_secure_boot_public_key_impl(index);
}

} // namespace idf_cpp::ota
