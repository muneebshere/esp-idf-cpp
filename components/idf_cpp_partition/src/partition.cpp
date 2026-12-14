#include "idf_cpp/storage/partition.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "esp_err.h"
#include "esp_flash.h"
#include "esp_partition.h"
#include "spi_flash_mmap.h"

namespace idf_cpp::storage {

namespace {

[[nodiscard]] constexpr const esp_partition_t *as_c_part(const void *handle) noexcept {
    return static_cast<const esp_partition_t *>(handle);
}

[[nodiscard]] constexpr esp_partition_iterator_t as_c_iter(void *handle) noexcept {
    return static_cast<esp_partition_iterator_t>(handle);
}

[[nodiscard]] constexpr esp_partition_type_t as_c_type(PartitionType type) noexcept {
    return static_cast<esp_partition_type_t>(static_cast<uint8_t>(type));
}

[[nodiscard]] constexpr esp_partition_subtype_t as_c_subtype(PartitionSubtype subtype) noexcept {
    return static_cast<esp_partition_subtype_t>(static_cast<uint8_t>(subtype));
}

} // namespace

// ---------------------------------------------------------------------------
// Compile-Time ABI & Enum Parity Assertions
// ---------------------------------------------------------------------------

static_assert(static_cast<uint8_t>(PartitionType::App) == ESP_PARTITION_TYPE_APP);
static_assert(static_cast<uint8_t>(PartitionType::Data) == ESP_PARTITION_TYPE_DATA);
static_assert(static_cast<uint8_t>(PartitionType::Bootloader) == ESP_PARTITION_TYPE_BOOTLOADER);
static_assert(static_cast<uint8_t>(PartitionType::PartitionTable) ==
              ESP_PARTITION_TYPE_PARTITION_TABLE);
static_assert(static_cast<uint8_t>(PartitionType::Any) == ESP_PARTITION_TYPE_ANY);

static_assert(static_cast<uint8_t>(PartitionSubtype::BootloaderPrimary) ==
              ESP_PARTITION_SUBTYPE_BOOTLOADER_PRIMARY);
static_assert(static_cast<uint8_t>(PartitionSubtype::BootloaderOta) ==
              ESP_PARTITION_SUBTYPE_BOOTLOADER_OTA);
static_assert(static_cast<uint8_t>(PartitionSubtype::BootloaderRecovery) ==
              ESP_PARTITION_SUBTYPE_BOOTLOADER_RECOVERY);

static_assert(static_cast<uint8_t>(PartitionSubtype::PartitionTablePrimary) ==
              ESP_PARTITION_SUBTYPE_PARTITION_TABLE_PRIMARY);
static_assert(static_cast<uint8_t>(PartitionSubtype::PartitionTableOta) ==
              ESP_PARTITION_SUBTYPE_PARTITION_TABLE_OTA);

static_assert(static_cast<uint8_t>(PartitionSubtype::AppFactory) ==
              ESP_PARTITION_SUBTYPE_APP_FACTORY);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOtaMin) ==
              ESP_PARTITION_SUBTYPE_APP_OTA_MIN);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta0) == ESP_PARTITION_SUBTYPE_APP_OTA_0);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta1) == ESP_PARTITION_SUBTYPE_APP_OTA_1);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta2) == ESP_PARTITION_SUBTYPE_APP_OTA_2);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta3) == ESP_PARTITION_SUBTYPE_APP_OTA_3);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta4) == ESP_PARTITION_SUBTYPE_APP_OTA_4);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta5) == ESP_PARTITION_SUBTYPE_APP_OTA_5);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta6) == ESP_PARTITION_SUBTYPE_APP_OTA_6);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta7) == ESP_PARTITION_SUBTYPE_APP_OTA_7);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta8) == ESP_PARTITION_SUBTYPE_APP_OTA_8);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta9) == ESP_PARTITION_SUBTYPE_APP_OTA_9);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta10) == ESP_PARTITION_SUBTYPE_APP_OTA_10);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta11) == ESP_PARTITION_SUBTYPE_APP_OTA_11);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta12) == ESP_PARTITION_SUBTYPE_APP_OTA_12);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta13) == ESP_PARTITION_SUBTYPE_APP_OTA_13);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta14) == ESP_PARTITION_SUBTYPE_APP_OTA_14);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOta15) == ESP_PARTITION_SUBTYPE_APP_OTA_15);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppOtaMax) ==
              ESP_PARTITION_SUBTYPE_APP_OTA_MAX);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppTest) == ESP_PARTITION_SUBTYPE_APP_TEST);

static_assert(static_cast<uint8_t>(PartitionSubtype::AppTeeMin) ==
              ESP_PARTITION_SUBTYPE_APP_TEE_MIN);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppTee0) == ESP_PARTITION_SUBTYPE_APP_TEE_0);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppTee1) == ESP_PARTITION_SUBTYPE_APP_TEE_1);
static_assert(static_cast<uint8_t>(PartitionSubtype::AppTeeMax) ==
              ESP_PARTITION_SUBTYPE_APP_TEE_MAX);

static_assert(static_cast<uint8_t>(PartitionSubtype::DataOta) == ESP_PARTITION_SUBTYPE_DATA_OTA);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataPhy) == ESP_PARTITION_SUBTYPE_DATA_PHY);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataNvs) == ESP_PARTITION_SUBTYPE_DATA_NVS);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataCoredump) ==
              ESP_PARTITION_SUBTYPE_DATA_COREDUMP);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataNvsKeys) ==
              ESP_PARTITION_SUBTYPE_DATA_NVS_KEYS);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataEfuseEm) ==
              ESP_PARTITION_SUBTYPE_DATA_EFUSE_EM);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataUndefined) ==
              ESP_PARTITION_SUBTYPE_DATA_UNDEFINED);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataEspHttpd) ==
              ESP_PARTITION_SUBTYPE_DATA_ESPHTTPD);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataFat) == ESP_PARTITION_SUBTYPE_DATA_FAT);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataSpiffs) ==
              ESP_PARTITION_SUBTYPE_DATA_SPIFFS);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataLittlefs) ==
              ESP_PARTITION_SUBTYPE_DATA_LITTLEFS);
static_assert(static_cast<uint8_t>(PartitionSubtype::DataTeeOta) ==
              ESP_PARTITION_SUBTYPE_DATA_TEE_OTA);
static_assert(static_cast<uint8_t>(PartitionSubtype::Any) == ESP_PARTITION_SUBTYPE_ANY);

static_assert(static_cast<uint8_t>(ota_subtype(0U)) == ESP_PARTITION_SUBTYPE_OTA(0U));
static_assert(static_cast<uint8_t>(ota_subtype(1U)) == ESP_PARTITION_SUBTYPE_OTA(1U));
static_assert(static_cast<uint8_t>(ota_subtype(15U)) == ESP_PARTITION_SUBTYPE_OTA(15U));

static_assert(static_cast<uint32_t>(PartitionMmapMemory::Data) ==
              static_cast<uint32_t>(ESP_PARTITION_MMAP_DATA));
static_assert(static_cast<uint32_t>(PartitionMmapMemory::Inst) ==
              static_cast<uint32_t>(ESP_PARTITION_MMAP_INST));
static_assert(static_cast<uint32_t>(PartitionMmapFlag::BlocksWrite) ==
              static_cast<uint32_t>(ESP_PARTITION_MMAP_BLOCKS_WRITE));
static_assert(static_cast<uint32_t>(PartitionMmapMemory::Data) ==
              static_cast<uint32_t>(SPI_FLASH_MMAP_DATA));
static_assert(static_cast<uint32_t>(PartitionMmapMemory::Inst) ==
              static_cast<uint32_t>(SPI_FLASH_MMAP_INST));

static_assert(std::is_same_v<esp_partition_mmap_handle_t, uint32_t>);
static_assert(kMaxLabelLength + 1U == sizeof(esp_partition_t::label));
static_assert(std::is_trivially_copyable_v<Partition>);
static_assert(sizeof(Partition) == sizeof(const esp_partition_t *));
static_assert(!std::is_copy_constructible_v<PartitionMmapGuard> &&
              !std::is_copy_assignable_v<PartitionMmapGuard>);
static_assert(!std::is_copy_constructible_v<PartitionIterator> &&
              !std::is_copy_assignable_v<PartitionIterator>);
static_assert(!std::is_copy_constructible_v<ExternalPartition> &&
              !std::is_copy_assignable_v<ExternalPartition>);

// ---------------------------------------------------------------------------
// Table Lifecycle & Flash Geometry
// ---------------------------------------------------------------------------

uint32_t main_flash_sector_size() noexcept {
    return esp_partition_get_main_flash_sector_size();
}

void reload_table() noexcept {
    esp_partition_unload_all();
}

// ---------------------------------------------------------------------------
// PartitionMmapGuard
// ---------------------------------------------------------------------------

PartitionMmapGuard::PartitionMmapGuard(PartitionMmapGuard &&other) noexcept
    : ptr_(std::exchange(other.ptr_, nullptr)),
      size_(std::exchange(other.size_, 0U)),
      handle_(std::exchange(other.handle_, 0U)),
      memory_(std::exchange(other.memory_, PartitionMmapMemory::Data)),
      active_(std::exchange(other.active_, false)) {}

PartitionMmapGuard &PartitionMmapGuard::operator=(PartitionMmapGuard &&other) noexcept {
    if (this != &other) {
        unmap();
        ptr_ = std::exchange(other.ptr_, nullptr);
        size_ = std::exchange(other.size_, 0U);
        handle_ = std::exchange(other.handle_, 0U);
        memory_ = std::exchange(other.memory_, PartitionMmapMemory::Data);
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

PartitionMmapGuard::~PartitionMmapGuard() noexcept {
    unmap();
}

void PartitionMmapGuard::unmap() noexcept {
    if (active_) {
        const esp_partition_mmap_handle_t raw = handle_;
        ptr_ = nullptr;
        size_ = 0U;
        handle_ = 0U;
        memory_ = PartitionMmapMemory::Data;
        active_ = false;
        esp_partition_munmap(raw);
    }
}

// ---------------------------------------------------------------------------
// Partition Metadata Accessors
// ---------------------------------------------------------------------------

void *Partition::flash_chip() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    return part != nullptr ? static_cast<void *>(part->flash_chip) : nullptr;
}

bool Partition::is_main_flash() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    return part != nullptr && part->flash_chip == esp_flash_default_chip;
}

PartitionType Partition::type() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return PartitionType::Any;
    }
    return static_cast<PartitionType>(static_cast<uint8_t>(part->type));
}

PartitionSubtype Partition::subtype() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return PartitionSubtype::Any;
    }
    return static_cast<PartitionSubtype>(static_cast<uint8_t>(part->subtype));
}

uint32_t Partition::address() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    return part != nullptr ? part->address : 0U;
}

uint32_t Partition::size() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    return part != nullptr ? part->size : 0U;
}

uint32_t Partition::erase_size() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    return part != nullptr ? part->erase_size : 0U;
}

std::string_view Partition::label() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return {};
    }
    return std::string_view{part->label, strnlen(part->label, sizeof(part->label))};
}

bool Partition::is_encrypted() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    return part != nullptr ? part->encrypted : false;
}

bool Partition::is_readonly() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    return part != nullptr ? part->readonly : false;
}

// ---------------------------------------------------------------------------
// Partition I/O, Verification, Digest & MMU Mapping
// ---------------------------------------------------------------------------

core::Status Partition::read(std::size_t offset, std::span<std::byte> dst) const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (dst.empty()) {
        if (offset > part->size) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
    if (dst.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_partition_read(part, offset, dst.data(), dst.size()));
}

core::Status Partition::read_raw(std::size_t offset, std::span<std::byte> dst) const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (dst.empty()) {
        if (offset > part->size) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
    if (dst.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_partition_read_raw(part, offset, dst.data(), dst.size()));
}

core::Status Partition::write(std::size_t offset, std::span<const std::byte> src) const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (src.empty()) {
        if (part->readonly) {
            return std::unexpected(core::Error::not_allowed());
        }
        if (offset > part->size) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
    if (src.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_partition_write(part, offset, src.data(), src.size()));
}

core::Status Partition::write_raw(std::size_t offset,
                                  std::span<const std::byte> src) const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (src.empty()) {
        if (part->readonly) {
            return std::unexpected(core::Error::not_allowed());
        }
        if (offset > part->size) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
    if (src.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_partition_write_raw(part, offset, src.data(), src.size()));
}

core::Status Partition::erase_range(std::size_t offset, std::size_t size) const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_partition_erase_range(part, offset, size));
}

core::Status Partition::copy_from(Partition src, uint32_t dst_offset, uint32_t src_offset,
                                  std::size_t size) const noexcept {
    const esp_partition_t *dst_part = as_c_part(handle_);
    if (dst_part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_partition_t *src_part = as_c_part(src.handle_);
    if (src_part == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        esp_partition_copy(dst_part, dst_offset, src_part, src_offset, size));
}

core::Result<Partition> Partition::verify() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_partition_t *verified = nullptr;
    const esp_err_t err = esp_partition_verify_err(part, &verified);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (verified == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    return Partition{verified};
}

core::Result<std::array<uint8_t, kSha256Size>> Partition::sha256() const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    std::array<uint8_t, kSha256Size> digest{};
    const esp_err_t err = esp_partition_get_sha256(part, digest.data());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return digest;
}

bool Partition::check_identity(Partition other) const noexcept {
    const esp_partition_t *part_1 = as_c_part(handle_);
    const esp_partition_t *part_2 = as_c_part(other.handle_);
    if (part_1 == nullptr || part_2 == nullptr) {
        return false;
    }
    return esp_partition_check_identity(part_1, part_2);
}

core::Result<PartitionMmapGuard> Partition::mmap(std::size_t offset, std::size_t size,
                                                 PartitionMmapMemory memory,
                                                 core::Flags<PartitionMmapFlag> flags) const noexcept {
    const esp_partition_t *part = as_c_part(handle_);
    if (part == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (size == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const uint32_t raw_flags =
        static_cast<uint32_t>(memory) | (flags.bits() & static_cast<uint32_t>(PartitionMmapFlag::BlocksWrite));
    const void *mapped_ptr = nullptr;
    esp_partition_mmap_handle_t mmap_handle = 0U;
    const esp_err_t err = esp_partition_mmap(part, offset, size,
                                             static_cast<esp_partition_mmap_flag_t>(raw_flags),
                                             &mapped_ptr, &mmap_handle);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return PartitionMmapGuard{mapped_ptr, size, mmap_handle, memory};
}

uint32_t Partition::get_free_mmap_pages(PartitionMmapMemory memory) noexcept {
    return spi_flash_mmap_get_free_pages(static_cast<spi_flash_mmap_memory_t>(memory));
}

// ---------------------------------------------------------------------------
// PartitionIterator & Find Queries
// ---------------------------------------------------------------------------

PartitionIterator::PartitionIterator(PartitionIterator &&other) noexcept
    : handle_(std::exchange(other.handle_, nullptr)) {}

PartitionIterator &PartitionIterator::operator=(PartitionIterator &&other) noexcept {
    if (this != &other) {
        reset();
        handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
}

PartitionIterator::~PartitionIterator() noexcept {
    reset();
}

void PartitionIterator::reset() noexcept {
    void *old = std::exchange(handle_, nullptr);
    if (old != nullptr) {
        esp_partition_iterator_release(as_c_iter(old));
    }
}

Partition PartitionIterator::get() const noexcept {
    if (handle_ == nullptr) {
        return Partition{};
    }
    return Partition::from_native_handle(esp_partition_get(as_c_iter(handle_)));
}

bool PartitionIterator::next() noexcept {
    if (handle_ == nullptr) {
        return false;
    }
    // esp_partition_next() automatically releases the iterator and returns NULL at end.
    handle_ = esp_partition_next(as_c_iter(handle_));
    return handle_ != nullptr;
}

core::Result<Partition> find_first(PartitionType type, PartitionSubtype subtype,
                                   std::optional<core::zstring_view> label) noexcept {
    const esp_partition_t *found = nullptr;
    const char *raw_label = label.has_value() ? label->c_str() : nullptr;
    const esp_err_t err =
        esp_partition_find_first_err(as_c_type(type), as_c_subtype(subtype), raw_label, &found);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (found == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    return Partition::from_native_handle(found);
}

core::Result<PartitionIterator> find(PartitionType type, PartitionSubtype subtype,
                                     std::optional<core::zstring_view> label) noexcept {
    esp_partition_iterator_t iter = nullptr;
    const char *raw_label = label.has_value() ? label->c_str() : nullptr;
    const esp_err_t err =
        esp_partition_find_err(as_c_type(type), as_c_subtype(subtype), raw_label, &iter);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (iter == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    return PartitionIterator{iter};
}

// ---------------------------------------------------------------------------
// ExternalPartition
// ---------------------------------------------------------------------------

ExternalPartition::ExternalPartition(ExternalPartition &&other) noexcept
    : handle_(std::exchange(other.handle_, nullptr)) {}

ExternalPartition &ExternalPartition::operator=(ExternalPartition &&other) noexcept {
    if (this != &other) {
        reset_noexcept();
        handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
}

ExternalPartition::~ExternalPartition() noexcept {
    reset_noexcept();
}

void ExternalPartition::reset_noexcept() noexcept {
    if (handle_ != nullptr) {
        const esp_partition_t *part = as_c_part(std::exchange(handle_, nullptr));
        (void)esp_partition_deregister_external(part);
    }
}

core::Result<ExternalPartition>
ExternalPartition::create(const ExternalPartitionConfig &config) noexcept {
    if (config.flash_chip != nullptr && config.type == PartitionType::App) {
        return std::unexpected(core::Error::not_supported());
    }
    const esp_partition_t *out_part = nullptr;
    const esp_err_t err = esp_partition_register_external(
        static_cast<esp_flash_t *>(config.flash_chip), config.offset, config.size,
        config.label.c_str(), as_c_type(config.type), as_c_subtype(config.subtype), &out_part);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (out_part == nullptr) {
        return std::unexpected(core::Error::fail());
    }
    return ExternalPartition{out_part};
}

core::Status ExternalPartition::deregister() noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_partition_t *part = as_c_part(std::exchange(handle_, nullptr));
    return core::make_status(esp_partition_deregister_external(part));
}

Partition ExternalPartition::release() noexcept {
    return Partition::from_native_handle(std::exchange(handle_, nullptr));
}

} // namespace idf_cpp::storage
