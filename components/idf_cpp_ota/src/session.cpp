#include "idf_cpp/ota/session.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <type_traits>
#include <utility>

#include "esp_efuse.h"
#include "esp_err.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/ota/config.hpp"
#include "idf_cpp/ota/error.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "ota_mutex.hpp"

namespace idf_cpp::ota {

static_assert(ErasePolicy::kSequentialSentinel == OTA_WITH_SEQUENTIAL_WRITES);
static_assert(ErasePolicy::kFullPartitionSentinel == OTA_SIZE_UNKNOWN);
static_assert(std::is_same_v<esp_ota_handle_t, std::uint32_t>);

namespace {

[[nodiscard]] core::Result<storage::Partition>
validate_staging(const storage::Partition &staging) noexcept {
    if (!staging.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto verified = staging.verify();
    if (!verified.has_value()) {
        return std::unexpected(verified.error());
    }
    const auto *verified_raw = static_cast<const esp_partition_t *>(verified->native_handle());
    const esp_partition_t *running = esp_ota_get_running_partition();
    const bool overlaps_running =
        (running != nullptr) &&
        ((verified_raw == running) ||
         ((verified_raw->flash_chip == running->flash_chip) &&
          (verified_raw->address < (running->address + running->size)) &&
          (running->address < (verified_raw->address + verified_raw->size))));
    if (overlaps_running) {
        return std::unexpected(idf_cpp::ota::errc::partition_conflict);
    }
    return *verified;
}

[[nodiscard]] core::Status validate_erase_policy(const ErasePolicy &policy,
                                                 const storage::Partition &staging) noexcept {
    if (policy.mode() == EraseMode::ExactSize) {
        if ((policy.size_bytes() == 0U) ||
            (policy.size_bytes() >= ErasePolicy::kSequentialSentinel)) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (policy.size_bytes() > staging.size()) {
            return std::unexpected(core::Error::invalid_size());
        }
    }
    return {};
}

} // namespace

OtaUpdateSession::OtaUpdateSession(OtaUpdateSession &&other) noexcept
    : handle_(std::exchange(other.handle_, 0U)),
      sequential_erase_(std::exchange(other.sequential_erase_, true)),
      bootloader_offset_modified_(std::exchange(other.bootloader_offset_modified_, false)),
      write_mode_(std::exchange(other.write_mode_, WriteMode::None)),
      prev_bootloader_offset_(std::exchange(other.prev_bootloader_offset_, 0U)),
      bytes_written_(std::exchange(other.bytes_written_, 0U)),
      staging_partition_(std::exchange(other.staging_partition_, storage::Partition{})),
      final_partition_(std::exchange(other.final_partition_, storage::Partition{})) {}

OtaUpdateSession &OtaUpdateSession::operator=(OtaUpdateSession &&other) noexcept {
    if (this != &other) {
        abort_quietly();
        handle_ = std::exchange(other.handle_, 0U);
        sequential_erase_ = std::exchange(other.sequential_erase_, true);
        bootloader_offset_modified_ = std::exchange(other.bootloader_offset_modified_, false);
        write_mode_ = std::exchange(other.write_mode_, WriteMode::None);
        prev_bootloader_offset_ = std::exchange(other.prev_bootloader_offset_, 0U);
        bytes_written_ = std::exchange(other.bytes_written_, 0U);
        staging_partition_ = std::exchange(other.staging_partition_, storage::Partition{});
        final_partition_ = std::exchange(other.final_partition_, storage::Partition{});
    }
    return *this;
}

OtaUpdateSession::~OtaUpdateSession() noexcept {
    abort_quietly();
}

void OtaUpdateSession::abort_quietly() noexcept {
    if (handle_ != 0U) {
        const detail::OtaMutexLockGuard lock;
        const esp_ota_handle_t raw = std::exchange(handle_, 0U);
        const bool restore_bl = std::exchange(bootloader_offset_modified_, false);
        const std::uint32_t prev_bl = std::exchange(prev_bootloader_offset_, 0U);
        write_mode_ = WriteMode::None;
        (void)esp_ota_abort(raw);
        if (restore_bl && (esp_image_bootloader_offset_get() != prev_bl)) {
            esp_image_bootloader_offset_set(prev_bl);
        }
    }
}

core::Result<OtaUpdateSession> OtaUpdateSession::begin(const storage::Partition &staging,
                                                       ErasePolicy erase_policy) noexcept {
    const auto verified = validate_staging(staging);
    if (!verified.has_value()) {
        return std::unexpected(verified.error());
    }
    IDF_CPP_RETURN_IF_ERROR(validate_erase_policy(erase_policy, *verified));

    const detail::OtaMutexLockGuard lock;
    const std::uint32_t prev_bl = esp_image_bootloader_offset_get();
    esp_ota_handle_t raw_handle = 0U;
    const esp_err_t err = esp_ota_begin(
        static_cast<const esp_partition_t *>(verified->native_handle()), erase_policy.size_bytes(),
        &raw_handle);
    if (err != ESP_OK) {
        // H-01: esp_ota_begin() inserts entry & adjusts bootloader offset before erase_range().
        if (raw_handle != 0U) {
            (void)esp_ota_abort(raw_handle);
        }
        if ((verified->type() == storage::PartitionType::Bootloader) &&
            (esp_image_bootloader_offset_get() != prev_bl)) {
            esp_image_bootloader_offset_set(prev_bl);
        }
        return std::unexpected(core::Error{err});
    }

    OtaUpdateSession session{};
    session.handle_ = raw_handle;
    session.sequential_erase_ = (erase_policy.mode() == EraseMode::Sequential);
    session.bootloader_offset_modified_ = (verified->type() == storage::PartitionType::Bootloader);
    session.prev_bootloader_offset_ = prev_bl;
    session.write_mode_ = WriteMode::None;
    session.bytes_written_ = 0U;
    session.staging_partition_ = *verified;
    session.final_partition_ = *verified;
    return session;
}

core::Result<OtaUpdateSession> OtaUpdateSession::resume(const storage::Partition &staging,
                                                        std::size_t image_offset,
                                                        ErasePolicy erase_policy) noexcept {
    const auto verified = validate_staging(staging);
    if (!verified.has_value()) {
        return std::unexpected(verified.error());
    }
    if (image_offset > verified->size()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    IDF_CPP_RETURN_IF_ERROR(validate_erase_policy(erase_policy, *verified));

    const detail::OtaMutexLockGuard lock;
    const std::uint32_t prev_bl = esp_image_bootloader_offset_get();
    esp_ota_handle_t raw_handle = 0U;
    const esp_err_t err = esp_ota_resume(
        static_cast<const esp_partition_t *>(verified->native_handle()), erase_policy.size_bytes(),
        image_offset, &raw_handle);
    if (err != ESP_OK) {
        if (raw_handle != 0U) {
            (void)esp_ota_abort(raw_handle);
        }
        if ((verified->type() == storage::PartitionType::Bootloader) &&
            (esp_image_bootloader_offset_get() != prev_bl)) {
            esp_image_bootloader_offset_set(prev_bl);
        }
        return std::unexpected(core::Error{err});
    }

    OtaUpdateSession session{};
    session.handle_ = raw_handle;
    session.sequential_erase_ = (erase_policy.mode() == EraseMode::Sequential);
    session.bootloader_offset_modified_ = (verified->type() == storage::PartitionType::Bootloader);
    session.prev_bootloader_offset_ = prev_bl;
    session.write_mode_ = WriteMode::None;
    session.bytes_written_ = image_offset;
    session.staging_partition_ = *verified;
    session.final_partition_ = *verified;
    return session;
}

core::Status OtaUpdateSession::set_final_partition(const storage::Partition &final_partition,
                                                   bool finalize_with_copy) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (write_mode_ != WriteMode::None) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!final_partition.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto verified = final_partition.verify();
    if (!verified.has_value()) {
        return std::unexpected(verified.error());
    }

    const detail::OtaMutexLockGuard lock;
    const esp_err_t err = esp_ota_set_final_partition(
        handle_, static_cast<const esp_partition_t *>(verified->native_handle()),
        finalize_with_copy);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (verified->type() == storage::PartitionType::Bootloader) {
        bootloader_offset_modified_ = true;
    }
    final_partition_ = *verified;
    return {};
}

core::Status OtaUpdateSession::write(std::span<const std::byte> data) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (write_mode_ == WriteMode::Offset) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (data.empty()) {
        return {};
    }
    if (data.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const detail::OtaMutexLockGuard lock;
    const esp_err_t err = esp_ota_write(handle_, data.data(), data.size());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    write_mode_ = WriteMode::Sequential;
    bytes_written_ += data.size();
    return {};
}

core::Status OtaUpdateSession::write_with_offset(std::span<const std::byte> data,
                                                 std::uint32_t offset) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (sequential_erase_ || (write_mode_ == WriteMode::Sequential)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (caps::kFlashEncryptionEnabled || esp_efuse_is_flash_encryption_enabled()) {
        if (((offset % 16U) != 0U) || ((data.size() % 16U) != 0U)) {
            return std::unexpected(core::Error::invalid_arg());
        }
    }
    if (data.empty()) {
        return {};
    }
    if (data.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const detail::OtaMutexLockGuard lock;
    const esp_err_t err = esp_ota_write_with_offset(handle_, data.data(), data.size(), offset);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    write_mode_ = WriteMode::Offset;
    bytes_written_ += data.size();
    return {};
}

core::Status OtaUpdateSession::end() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const detail::OtaMutexLockGuard lock;
    const esp_ota_handle_t raw = std::exchange(handle_, 0U);
    const bool restore_bl = std::exchange(bootloader_offset_modified_, false);
    const std::uint32_t prev_bl = std::exchange(prev_bootloader_offset_, 0U);
    write_mode_ = WriteMode::None;

    const esp_err_t err = esp_ota_end(raw);
    if (restore_bl && (esp_image_bootloader_offset_get() != prev_bl)) {
        esp_image_bootloader_offset_set(prev_bl);
    }
    return core::make_status(err);
}

core::Status OtaUpdateSession::abort() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const detail::OtaMutexLockGuard lock;
    const esp_ota_handle_t raw = std::exchange(handle_, 0U);
    const bool restore_bl = std::exchange(bootloader_offset_modified_, false);
    const std::uint32_t prev_bl = std::exchange(prev_bootloader_offset_, 0U);
    write_mode_ = WriteMode::None;

    const esp_err_t err = esp_ota_abort(raw);
    if (restore_bl && (esp_image_bootloader_offset_get() != prev_bl)) {
        esp_image_bootloader_offset_set(prev_bl);
    }
    return core::make_status(err);
}

} // namespace idf_cpp::ota
