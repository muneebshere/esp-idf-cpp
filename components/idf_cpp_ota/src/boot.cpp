#include "idf_cpp/ota/boot.hpp"

#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <utility>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/portmacro.h"
#include "freertos/semphr.h"
#pragma GCC diagnostic pop

#include "esp_app_desc.h"
#include "esp_app_format.h"
#include "esp_err.h"
#include "esp_flash_partitions.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "idf_cpp/ota/error.hpp"
#include "ota_mutex.hpp"
#include "sdkconfig.h"    // IWYU pragma: keep
#include "soc/soc_caps.h" // IWYU pragma: keep

namespace idf_cpp::ota {

// Compile-time ABI parity assertions vs esp_ota_ops.h & esp_flash_partitions.h (AUD-OTA-009)
static_assert(static_cast<std::int32_t>(OtaErrc::PartitionConflict) ==
              ESP_ERR_OTA_PARTITION_CONFLICT);
static_assert(static_cast<std::int32_t>(OtaErrc::SelectInfoInvalid) ==
              ESP_ERR_OTA_SELECT_INFO_INVALID);
static_assert(static_cast<std::int32_t>(OtaErrc::ValidateFailed) == ESP_ERR_OTA_VALIDATE_FAILED);
static_assert(static_cast<std::int32_t>(OtaErrc::SmallSecVer) == ESP_ERR_OTA_SMALL_SEC_VER);
static_assert(static_cast<std::int32_t>(OtaErrc::RollbackFailed) == ESP_ERR_OTA_ROLLBACK_FAILED);
static_assert(static_cast<std::int32_t>(OtaErrc::RollbackInvalidState) ==
              ESP_ERR_OTA_ROLLBACK_INVALID_STATE);
static_assert(static_cast<std::int32_t>(OtaErrc::AlreadyInProgress) ==
              ESP_ERR_OTA_ALREADY_IN_PROGRESS);
static_assert(static_cast<std::int32_t>(OtaErrc::SpiModeMismatch) == ESP_ERR_OTA_SPI_MODE_MISMATCH);

static_assert(errc::partition_conflict == ESP_ERR_OTA_PARTITION_CONFLICT);
static_assert(errc::select_info_invalid == ESP_ERR_OTA_SELECT_INFO_INVALID);
static_assert(errc::validate_failed == ESP_ERR_OTA_VALIDATE_FAILED);
static_assert(errc::small_sec_ver == ESP_ERR_OTA_SMALL_SEC_VER);
static_assert(errc::rollback_failed == ESP_ERR_OTA_ROLLBACK_FAILED);
static_assert(errc::rollback_invalid_state == ESP_ERR_OTA_ROLLBACK_INVALID_STATE);
static_assert(errc::already_in_progress == ESP_ERR_OTA_ALREADY_IN_PROGRESS);
static_assert(errc::spi_mode_mismatch == ESP_ERR_OTA_SPI_MODE_MISMATCH);

static_assert(static_cast<std::uint32_t>(OtaImageState::New) == ESP_OTA_IMG_NEW);
static_assert(static_cast<std::uint32_t>(OtaImageState::PendingVerify) ==
              ESP_OTA_IMG_PENDING_VERIFY);
static_assert(static_cast<std::uint32_t>(OtaImageState::Valid) == ESP_OTA_IMG_VALID);
static_assert(static_cast<std::uint32_t>(OtaImageState::Invalid) == ESP_OTA_IMG_INVALID);
static_assert(static_cast<std::uint32_t>(OtaImageState::Aborted) == ESP_OTA_IMG_ABORTED);
static_assert(static_cast<std::uint32_t>(OtaImageState::Undefined) == ESP_OTA_IMG_UNDEFINED);

#if defined(SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS) && (SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS > 1) && \
    defined(CONFIG_SECURE_BOOT_V2_ENABLED) && (CONFIG_SECURE_BOOT_V2_ENABLED)
static_assert(static_cast<std::uint8_t>(SecureBootPublicKeyIndex::Index0) ==
              SECURE_BOOT_PUBLIC_KEY_INDEX_0);
static_assert(static_cast<std::uint8_t>(SecureBootPublicKeyIndex::Index1) ==
              SECURE_BOOT_PUBLIC_KEY_INDEX_1);
static_assert(static_cast<std::uint8_t>(SecureBootPublicKeyIndex::Index2) ==
              SECURE_BOOT_PUBLIC_KEY_INDEX_2);
#endif

namespace {

portMUX_TYPE g_ota_mutex_init_mux = portMUX_INITIALIZER_UNLOCKED;
StaticSemaphore_t g_ota_mutex_storage{};
SemaphoreHandle_t g_ota_mutex_handle{nullptr};

[[nodiscard]] SemaphoreHandle_t get_ota_mutex() noexcept {
    if (g_ota_mutex_handle == nullptr) {
        portENTER_CRITICAL(&g_ota_mutex_init_mux);
        if (g_ota_mutex_handle == nullptr) {
            g_ota_mutex_handle = xSemaphoreCreateMutexStatic(&g_ota_mutex_storage);
        }
        portEXIT_CRITICAL(&g_ota_mutex_init_mux);
    }
    return g_ota_mutex_handle;
}

[[nodiscard]] core::Result<storage::Partition>
verify_partition_arg(const storage::Partition &partition) noexcept {
    if (!partition.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto verified = partition.verify();
    if (!verified.has_value()) {
        return std::unexpected(verified.error());
    }
    return *verified;
}

[[nodiscard]] esp_image_header_t to_c_image_header(const tls::boot::ImageHeader &hdr) noexcept {
    esp_image_header_t out{};
    out.magic = hdr.magic;
    out.segment_count = hdr.segment_count;
    out.spi_mode = std::to_underlying(hdr.spi_mode);
    out.spi_speed = static_cast<std::uint8_t>(std::to_underlying(hdr.spi_speed) & 0x0FU);
    out.spi_size = static_cast<std::uint8_t>(std::to_underlying(hdr.spi_size) & 0x0FU);
    out.entry_addr = hdr.entry_addr;
    out.wp_pin = hdr.wp_pin;
    std::memcpy(out.spi_pin_drv, hdr.spi_pin_drv.data(), sizeof(out.spi_pin_drv));
    out.chip_id = static_cast<esp_chip_id_t>(std::to_underlying(hdr.chip_id));
    out.min_chip_rev = hdr.min_chip_rev;
    out.min_chip_rev_full = hdr.min_chip_rev_full;
    out.max_chip_rev_full = hdr.max_chip_rev_full;
    out.hash_appended = hdr.hash_appended ? 1U : 0U;
    return out;
}

} // namespace

namespace detail {

void lock_ota_mutex() noexcept {
    if (SemaphoreHandle_t mtx = get_ota_mutex(); mtx != nullptr) {
        (void)xSemaphoreTake(mtx, portMAX_DELAY);
    }
}

void unlock_ota_mutex() noexcept {
    if (SemaphoreHandle_t mtx = get_ota_mutex(); mtx != nullptr) {
        (void)xSemaphoreGive(mtx);
    }
}

core::Status revoke_secure_boot_public_key_impl(SecureBootPublicKeyIndex index) noexcept {
#if defined(SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY) && (SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY) && \
    defined(SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS) && (SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS > 1) && \
    defined(CONFIG_SECURE_BOOT_V2_ENABLED) && (CONFIG_SECURE_BOOT_V2_ENABLED)
    const OtaMutexLockGuard lock;
    const auto c_index =
        static_cast<esp_ota_secure_boot_public_key_index_t>(std::to_underlying(index));
    return core::make_status(esp_ota_revoke_secure_boot_public_key(c_index));
#else
    (void)index;
    return std::unexpected(core::Error::not_supported());
#endif
}

} // namespace detail

core::Result<storage::Partition> BootPartitionInfo::running_partition() noexcept {
    const esp_partition_t *part = esp_ota_get_running_partition();
    if (part == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    return storage::Partition::from_native_handle(part);
}

core::Result<storage::Partition> BootPartitionInfo::boot_partition() noexcept {
    const esp_partition_t *part = esp_ota_get_boot_partition();
    if (part == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    return storage::Partition::from_native_handle(part);
}

core::Result<storage::Partition> BootPartitionInfo::next_update_partition(
    std::optional<storage::Partition> start_from) noexcept {
    const esp_partition_t *c_start = nullptr;
    if (start_from.has_value()) {
        if (!start_from->is_valid()) {
            return std::unexpected(core::Error::not_found());
        }
        const auto verified = start_from->verify();
        if (!verified.has_value()) {
            return std::unexpected(verified.error());
        }
        c_start = static_cast<const esp_partition_t *>(verified->native_handle());
    }

    const esp_partition_t *next = esp_ota_get_next_update_partition(c_start);
    if (next == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    return storage::Partition::from_native_handle(next);
}

std::optional<storage::Partition> BootPartitionInfo::last_invalid_partition() noexcept {
    const esp_partition_t *part = esp_ota_get_last_invalid_partition();
    if (part == nullptr) {
        return std::nullopt;
    }
    return storage::Partition::from_native_handle(part);
}

std::uint8_t BootPartitionInfo::app_partition_count() noexcept {
    std::uint8_t count = 0U;
    for (std::uint8_t i = 0U; i < 16U; ++i) {
        const auto subtype = static_cast<esp_partition_subtype_t>(
            static_cast<std::uint8_t>(ESP_PARTITION_SUBTYPE_APP_OTA_MIN) + i);
        if (esp_partition_find_first(ESP_PARTITION_TYPE_APP, subtype, nullptr) == nullptr) {
            break;
        }
        ++count;
    }
    return count;
}

core::Result<OtaImageState>
BootPartitionInfo::partition_state(const storage::Partition &partition) noexcept {
    if (!partition.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
    const esp_err_t err = esp_ota_get_state_partition(
        static_cast<const esp_partition_t *>(partition.native_handle()), &state);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return static_cast<OtaImageState>(static_cast<std::uint32_t>(state));
}

bool BootPartitionInfo::is_rollback_possible() noexcept {
    return esp_ota_check_rollback_is_possible();
}

core::Status set_boot_partition(const storage::Partition &partition) noexcept {
    const auto verified = verify_partition_arg(partition);
    if (!verified.has_value()) {
        return std::unexpected(verified.error());
    }
    if (verified->type() != storage::PartitionType::App) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto sub = verified->subtype();
    const bool is_ota_slot = (sub >= storage::PartitionSubtype::AppOtaMin) &&
                             (sub < storage::PartitionSubtype::AppOtaMax);
    if (sub != storage::PartitionSubtype::AppFactory && !is_ota_slot) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const detail::OtaMutexLockGuard lock;
    return core::make_status(
        esp_ota_set_boot_partition(static_cast<const esp_partition_t *>(verified->native_handle())));
}

core::Status set_boot_partition_skip_validate(const storage::Partition &partition) noexcept {
    const auto verified = verify_partition_arg(partition);
    if (!verified.has_value()) {
        return std::unexpected(verified.error());
    }
    if (verified->type() != storage::PartitionType::App) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto sub = verified->subtype();
    const bool is_ota_slot = (sub >= storage::PartitionSubtype::AppOtaMin) &&
                             (sub < storage::PartitionSubtype::AppOtaMax);
    if (sub != storage::PartitionSubtype::AppFactory && !is_ota_slot) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const detail::OtaMutexLockGuard lock;
    return core::make_status(esp_ota_set_boot_partition_skip_validate(
        static_cast<const esp_partition_t *>(verified->native_handle())));
}

core::Status mark_app_valid_cancel_rollback() noexcept {
    const detail::OtaMutexLockGuard lock;
    return core::make_status(esp_ota_mark_app_valid_cancel_rollback());
}

core::Status mark_app_invalid_rollback() noexcept {
    const detail::OtaMutexLockGuard lock;
    return core::make_status(esp_ota_mark_app_invalid_rollback());
}

core::Status mark_app_invalid_rollback_and_reboot() noexcept {
    {
        const detail::OtaMutexLockGuard lock;
        const esp_err_t err = esp_ota_mark_app_invalid_rollback();
        if (err != ESP_OK) {
            return std::unexpected(core::Error{err});
        }
    }
    esp_restart();
}

core::Status invalidate_inactive_ota_data_slot() noexcept {
    const detail::OtaMutexLockGuard lock;
    return core::make_status(esp_ota_invalidate_inactive_ota_data_slot());
}

core::Status erase_last_boot_app_partition() noexcept {
    const detail::OtaMutexLockGuard lock;
    return core::make_status(esp_ota_erase_last_boot_app_partition());
}

core::Status check_image_validity(storage::PartitionType part_type,
                                  const tls::boot::ImageHeader &img_hdr,
                                  const AppDescription *app_desc) noexcept {
    esp_partition_type_t c_type = ESP_PARTITION_TYPE_APP;
    if (part_type == storage::PartitionType::App) {
        c_type = ESP_PARTITION_TYPE_APP;
    } else if (part_type == storage::PartitionType::Bootloader) {
        c_type = ESP_PARTITION_TYPE_BOOTLOADER;
    } else {
        return std::unexpected(core::Error::invalid_arg());
    }

    const esp_image_header_t c_hdr = to_c_image_header(img_hdr);
    esp_app_desc_t c_desc{};
    const esp_app_desc_t *c_desc_ptr = nullptr;
    if (app_desc != nullptr) {
        static_assert(sizeof(esp_app_desc_t) == AppDescription::kBinarySizeBytes);
        std::memcpy(&c_desc, app_desc, sizeof(c_desc));
        c_desc_ptr = &c_desc;
    }

    return core::make_status(esp_ota_check_image_validity(c_type, &c_hdr, c_desc_ptr));
}

} // namespace idf_cpp::ota
