#pragma once

/**
 * @file partition.hpp
 * @brief Non-throwing C++26 partition lookup, I/O, SHA-256 verification, and RAII mmap
 *        over ESP-IDF esp_partition (Seam #4 Micro-Slice).
 *
 * Isolates ESP-IDF C headers (`esp_partition.h`, `spi_flash_mmap.h`) inside the
 * compiled implementation so zero C macros leak into consumer translation units.
 * `Partition` is a lightweight 4-byte trivially copyable non-owning view (`nullptr` = invalid);
 * `PartitionMmapGuard`, `PartitionIterator`, and `ExternalPartition` are move-only RAII owners.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/core/traits_and_units.hpp"

namespace idf_cpp::storage {

// ---------------------------------------------------------------------------
// Constants & Table Lifecycle
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT inline constexpr std::size_t kSha256Size = 32U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxLabelLength = 16U;
IDF_CPP_EXPORT inline constexpr std::size_t kCopyAll = std::numeric_limits<std::size_t>::max();

/// Returns main SPI flash erase sector size in bytes (typically 4096 B).
IDF_CPP_EXPORT [[nodiscard]] uint32_t main_flash_sector_size() noexcept;

/**
 * @brief Unloads all cached partition table entries and external registrations.
 *
 * Invalidates every existing `Partition` view and detaches any active `ExternalPartition`
 * registrations from the internal table; the next `find()` / `find_first()` reloads
 * the partition table from flash lazily.
 */
IDF_CPP_EXPORT void reload_table() noexcept;

// ---------------------------------------------------------------------------
// Partition Types & Subtypes
// ---------------------------------------------------------------------------

/**
 * @brief Partition type matching `esp_partition_type_t`.
 *
 * Values `0x00..0x3F` are reserved for ESP-IDF; `0x40..0xFE` may be constructed
 * via `PartitionType{value}` for application-defined partition types.
 */
IDF_CPP_EXPORT enum class PartitionType : uint8_t {
    App = 0x00U,
    Data = 0x01U,
    Bootloader = 0x02U,
    PartitionTable = 0x03U,
    Any = 0xFFU,
};

/**
 * @brief Partition subtype matching `esp_partition_subtype_t`.
 *
 * Application-defined partition types (`0x40..0xFE`) may construct arbitrary
 * numeric subtypes via `PartitionSubtype{value}`.
 */
IDF_CPP_EXPORT enum class PartitionSubtype : uint8_t {
    BootloaderPrimary = 0x00U,
    BootloaderOta = 0x01U,
    BootloaderRecovery = 0x02U,

    PartitionTablePrimary = 0x00U,
    PartitionTableOta = 0x01U,

    AppFactory = 0x00U,
    AppOtaMin = 0x10U,
    AppOta0 = 0x10U,
    AppOta1 = 0x11U,
    AppOta2 = 0x12U,
    AppOta3 = 0x13U,
    AppOta4 = 0x14U,
    AppOta5 = 0x15U,
    AppOta6 = 0x16U,
    AppOta7 = 0x17U,
    AppOta8 = 0x18U,
    AppOta9 = 0x19U,
    AppOta10 = 0x1AU,
    AppOta11 = 0x1BU,
    AppOta12 = 0x1CU,
    AppOta13 = 0x1DU,
    AppOta14 = 0x1EU,
    AppOta15 = 0x1FU,
    AppOtaMax = 0x20U,
    AppTest = 0x20U,

    AppTeeMin = 0x30U,
    AppTee0 = 0x30U,
    AppTee1 = 0x31U,
    AppTeeMax = 0x31U,

    DataOta = 0x00U,
    DataPhy = 0x01U,
    DataNvs = 0x02U,
    DataCoredump = 0x03U,
    DataNvsKeys = 0x04U,
    DataEfuseEm = 0x05U,
    DataUndefined = 0x06U,

    DataEspHttpd = 0x80U,
    DataFat = 0x81U,
    DataSpiffs = 0x82U,
    DataLittlefs = 0x83U,

    DataTeeOta = 0x90U,

    Any = 0xFFU,
};

/// Returns OTA app subtype for slot `index` (`0..15`, masked modulo 16 like `ESP_PARTITION_SUBTYPE_OTA`).
IDF_CPP_EXPORT [[nodiscard]] constexpr PartitionSubtype ota_subtype(uint8_t index) noexcept {
    return static_cast<PartitionSubtype>(0x10U + (index & 0x0FU));
}

/// Checked variant returning `std::nullopt` when `index >= 16`.
IDF_CPP_EXPORT [[nodiscard]] constexpr std::optional<PartitionSubtype>
try_ota_subtype(uint8_t index) noexcept {
    if (index >= 16U) {
        return std::nullopt;
    }
    return ota_subtype(index);
}

// ---------------------------------------------------------------------------
// Memory Mapping Enums & RAII Guard
// ---------------------------------------------------------------------------

/**
 * @brief Target MMU address space for `Partition::mmap()`.
 *
 * `Data` maps to DROM/data space (byte-aligned access permitted).
 * `Inst` maps to IROM/instruction space (**only 4-byte aligned 32-bit reads permitted**).
 */
IDF_CPP_EXPORT enum class PartitionMmapMemory : uint32_t {
    Data = 0U,
    Inst = 1U,
};

/**
 * @brief Optional MMU mapping modifiers for `Partition::mmap()`.
 *
 * `BlocksWrite` acquires ESP-IDF's MMU write lock until unmap; do NOT call flash
 * write/erase APIs while a `BlocksWrite` guard is active.
 */
IDF_CPP_EXPORT enum class PartitionMmapFlag : uint32_t {
    None = 0U,
    BlocksWrite = 2U,
};

} // namespace idf_cpp::storage

namespace idf_cpp::core {
template <>
inline constexpr bool enable_bitmask_operators<storage::PartitionMmapFlag> = true; // NOLINT(readability-identifier-naming)
} // namespace idf_cpp::core

namespace idf_cpp::storage {

class Partition;

/**
 * @brief Move-only RAII owner for an MMU-mapped flash partition region.
 *
 * Calls `esp_partition_munmap()` on `unmap()` or destruction. Note that ESP-IDF
 * reference-counts shared 64 KB MMU pages internally, so physical unmapping occurs
 * when the last overlapping handle is released.
 */
IDF_CPP_EXPORT class [[nodiscard]] PartitionMmapGuard {
public:
    PartitionMmapGuard() noexcept = default;

    PartitionMmapGuard(const PartitionMmapGuard &) =
        delete("PartitionMmapGuard is move-only; mmap ownership cannot be shared");
    PartitionMmapGuard &operator=(const PartitionMmapGuard &) =
        delete("PartitionMmapGuard is move-only; mmap ownership cannot be shared");

    PartitionMmapGuard(PartitionMmapGuard &&other) noexcept;
    PartitionMmapGuard &operator=(PartitionMmapGuard &&other) noexcept;
    ~PartitionMmapGuard() noexcept;

    /// Releases the MMU mapping immediately; safe to call repeatedly (no-op if unmapped).
    void unmap() noexcept;

    [[nodiscard]] const void *data() const noexcept { return ptr_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] PartitionMmapMemory memory() const noexcept { return memory_; }

    /**
     * @brief Byte-span view over a `PartitionMmapMemory::Data` mapping.
     *
     * Returns an empty span when unmapped or when `memory() == PartitionMmapMemory::Inst`,
     * because instruction-space mappings fault on non-32-bit-aligned byte accesses;
     * use `data()` with 4-byte aligned 32-bit loads for `Inst` mappings.
     */
    [[nodiscard]] std::span<const std::byte> bytes() const noexcept {
        if (!active_ || ptr_ == nullptr || memory_ == PartitionMmapMemory::Inst) {
            return {};
        }
        return {static_cast<const std::byte *>(ptr_), size_};
    }
    [[nodiscard]] bool is_valid() const noexcept { return active_; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] uint32_t native_handle() const noexcept { return handle_; }

private:
    friend class Partition;

    PartitionMmapGuard(const void *ptr, std::size_t size, uint32_t handle,
                       PartitionMmapMemory memory) noexcept
        : ptr_(ptr), size_(size), handle_(handle), memory_(memory), active_(true) {}

    const void *ptr_{nullptr};
    std::size_t size_{0U};
    uint32_t handle_{0U};
    PartitionMmapMemory memory_{PartitionMmapMemory::Data};
    bool active_{false};
};

// ---------------------------------------------------------------------------
// Non-Owning Partition View
// ---------------------------------------------------------------------------

/**
 * @brief Lightweight, trivially copyable non-owning view over an `esp_partition_t`.
 *
 * Valid iff `native_handle() != nullptr`. Partition table entries live for the
 * lifetime of the application (until `reload_table()`), whereas views obtained from
 * `ExternalPartition` remain valid only until that `ExternalPartition` is deregistered.
 * All operations guard against invalid (`nullptr`) views without asserting.
 */
IDF_CPP_EXPORT class Partition {
public:
    constexpr Partition() noexcept = default;

    /// Wraps a raw `const esp_partition_t*` without taking ownership (`nullptr` = invalid).
    [[nodiscard]] static constexpr Partition from_native_handle(const void *handle) noexcept {
        return Partition{handle};
    }

    /// Returns underlying `const esp_partition_t*` as opaque `const void*` for C/OTA interop.
    [[nodiscard]] constexpr const void *native_handle() const noexcept { return handle_; }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] friend constexpr bool operator==(Partition lhs,
                                                   Partition rhs) noexcept = default;

    // Metadata accessors (return safe zero/empty/Any defaults when invalid)
    [[nodiscard]] void *flash_chip() const noexcept;
    [[nodiscard]] bool is_main_flash() const noexcept;
    [[nodiscard]] PartitionType type() const noexcept;
    [[nodiscard]] PartitionSubtype subtype() const noexcept;
    [[nodiscard]] uint32_t address() const noexcept;
    [[nodiscard]] uint32_t size() const noexcept;
    [[nodiscard]] uint32_t erase_size() const noexcept;
    /// Points into ESP-IDF's NUL-terminated partition entry label (empty view if invalid).
    [[nodiscard]] std::string_view label() const noexcept;
    [[nodiscard]] bool is_encrypted() const noexcept;
    [[nodiscard]] bool is_readonly() const noexcept;

    /**
     * @brief Reads and transparently decrypts bytes if `is_encrypted()` is true.
     *
     * An empty `dst` span succeeds as a no-op provided `*this` is valid and `offset <= size()`.
     * Encrypted reads require `CONFIG_SPI_FLASH_ENABLE_ENCRYPTED_READ_WRITE=y` on the
     * internal flash chip (`Error::not_supported()` otherwise). Returns `Error::invalid_state()`
     * if invalid, `Error::invalid_arg()` if `offset > size()`, or `Error::invalid_size()`
     * if `offset + dst.size() > size()`.
     */
    [[nodiscard]] core::Status read(std::size_t offset, std::span<std::byte> dst) const noexcept;

    /**
     * @brief Reads raw flash bytes without decryption.
     *
     * An empty `dst` span succeeds as a no-op provided `*this` is valid and `offset <= size()`.
     * Returns `Error::invalid_state()` if invalid.
     */
    [[nodiscard]] core::Status read_raw(std::size_t offset,
                                        std::span<std::byte> dst) const noexcept;

    /**
     * @brief Writes bytes to previously erased flash (auto-encrypts if `is_encrypted()`).
     *
     * An empty `src` span succeeds as a no-op provided `*this` is valid, not read-only
     * (`Error::not_allowed()`), and `offset <= size()` (`Error::invalid_arg()`).
     * Encrypted partitions require both `offset` and `src.size()` to be multiples of 16 bytes.
     * Returns `Error::not_allowed()` on read-only partitions and `Error::invalid_state()` if invalid.
     */
    [[nodiscard]] core::Status write(std::size_t offset,
                                     std::span<const std::byte> src) const noexcept;

    /**
     * @brief Writes raw bytes without encryption.
     *
     * An empty `src` span succeeds as a no-op provided `*this` is valid, not read-only
     * (`Error::not_allowed()`), and `offset <= size()` (`Error::invalid_arg()`).
     */
    [[nodiscard]] core::Status write_raw(std::size_t offset,
                                         std::span<const std::byte> src) const noexcept;

    /**
     * @brief Erases a sector-aligned flash range inside the partition.
     *
     * Both `offset` (`Error::invalid_arg()`) and `size` (`Error::invalid_size()`) must be
     * multiples of `erase_size()` (4096 B). Returns `Error::not_allowed()` if read-only.
     */
    [[nodiscard]] core::Status erase_range(std::size_t offset, std::size_t size) const noexcept;

    /**
     * @brief Erases destination range and copies bytes from `src` into `*this`.
     *
     * `dst_offset` must be sector-aligned (`erase_size()`), `src` must reside on internal
     * flash and differ from `*this`. Passing `size == kCopyAll` copies `src` from `src_offset`
     * to end and erases `*this` from `dst_offset` to end.
     */
    [[nodiscard]] core::Status copy_from(Partition src, uint32_t dst_offset = 0U,
                                         uint32_t src_offset = 0U,
                                         std::size_t size = kCopyAll) const noexcept;

    /// Verifies that `*this` matches a currently registered partition table entry.
    [[nodiscard]] core::Result<Partition> verify() const noexcept;

    /**
     * @brief Computes or retrieves SHA-256 digest of the partition.
     *
     * For `PartitionType::App`, verifies the app image and returns its appended SHA-256
     * (returning `ESP_ERR_IMAGE_INVALID` if corrupt) or hashes the image if none appended;
     * for other partition types, hashes the entire partition.
     */
    [[nodiscard]] core::Result<std::array<uint8_t, kSha256Size>> sha256() const noexcept;

    /// Compares SHA-256 digests of `*this` and `other`; returns `false` if either is invalid or invalid image.
    [[nodiscard]] bool check_identity(Partition other) const noexcept;

    /**
     * @brief Maps `[offset, offset + size)` into virtual address space via MMU.
     *
     * Only supported on the internal default flash chip (`Error::not_supported()` on external
     * flash). Rejects `size == 0` with `Error::invalid_arg()` and invalid views with
     * `Error::invalid_state()`. `offset` need not be 64 KB aligned; ESP-IDF aligns downward
     * and adjusts `data()`.
     */
    [[nodiscard]] core::Result<PartitionMmapGuard>
    mmap(std::size_t offset, std::size_t size, PartitionMmapMemory memory = PartitionMmapMemory::Data,
         core::Flags<PartitionMmapFlag> flags = PartitionMmapFlag::None) const noexcept;

    /// Returns number of free MMU pages available for mapping into `memory`.
    [[nodiscard]] static uint32_t
    get_free_mmap_pages(PartitionMmapMemory memory = PartitionMmapMemory::Data) noexcept;

private:
    constexpr explicit Partition(const void *handle) noexcept : handle_(handle) {}

    const void *handle_{nullptr};
};

/// Returns number of free MMU pages available for mapping into `memory`.
IDF_CPP_EXPORT [[nodiscard]] inline uint32_t
get_free_mmap_pages(PartitionMmapMemory memory = PartitionMmapMemory::Data) noexcept {
    return Partition::get_free_mmap_pages(memory);
}

// ---------------------------------------------------------------------------
// Partition Iterator & Queries
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII iterator over partitions matching `find()`.
 *
 * Supports both manual `get()` / `next()` stepping and single-pass `for (Partition p : it)`
 * range iteration. When `find()` was given a label, that label's backing string must outlive
 * the iterator (ESP-IDF stores the pointer without copying).
 */
IDF_CPP_EXPORT class [[nodiscard]] PartitionIterator {
public:
    struct Sentinel {};

    class Cursor {
    public:
        using value_type = Partition;          // NOLINT(readability-identifier-naming)
        using difference_type = std::ptrdiff_t; // NOLINT(readability-identifier-naming)

        [[nodiscard]] Partition operator*() const noexcept { return owner_->get(); }
        Cursor &operator++() noexcept {
            (void)owner_->next();
            return *this;
        }
        void operator++(int) noexcept { (void)owner_->next(); }
        [[nodiscard]] friend bool operator==(const Cursor &cursor, Sentinel) noexcept {
            return !cursor.owner_->is_valid();
        }

    private:
        friend class PartitionIterator;
        explicit Cursor(PartitionIterator *owner) noexcept : owner_(owner) {}
        PartitionIterator *owner_;
    };

    PartitionIterator() noexcept = default;

    PartitionIterator(const PartitionIterator &) =
        delete("PartitionIterator is move-only; iterator state cannot be copied");
    PartitionIterator &operator=(const PartitionIterator &) =
        delete("PartitionIterator is move-only; iterator state cannot be copied");

    PartitionIterator(PartitionIterator &&other) noexcept;
    PartitionIterator &operator=(PartitionIterator &&other) noexcept;
    ~PartitionIterator() noexcept;

    /// Releases the underlying ESP-IDF iterator handle immediately.
    void reset() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Returns the current `Partition` view, or invalid `Partition{}` if exhausted.
    [[nodiscard]] Partition get() const noexcept;

    /// Advances to the next matching partition; returns `false` (and releases handle) at end.
    bool next() noexcept;

    [[nodiscard]] Cursor begin() noexcept { return Cursor{this}; }
    [[nodiscard]] static constexpr Sentinel end() noexcept { return Sentinel{}; }

private:
    friend core::Result<PartitionIterator> find(PartitionType, PartitionSubtype,
                                                std::optional<core::zstring_view>) noexcept;

    explicit PartitionIterator(void *handle) noexcept : handle_(handle) {}

    void *handle_{nullptr};
};

/**
 * @brief Finds the first partition matching `(type, subtype, label)`.
 *
 * Returns `Error::invalid_arg()` if `type == PartitionType::Any && subtype != PartitionSubtype::Any`,
 * `Error::not_found()` if no partition matches, or table-load errors (`Error::invalid_state()` on MD5 mismatch).
 */
IDF_CPP_EXPORT [[nodiscard]] core::Result<Partition>
find_first(PartitionType type, PartitionSubtype subtype = PartitionSubtype::Any,
           std::optional<core::zstring_view> label = std::nullopt) noexcept;

/**
 * @brief Opens a `PartitionIterator` over all partitions matching `(type, subtype, label)`.
 *
 * If `label` is engaged, the referenced null-terminated string must remain alive for the
 * lifetime of the returned `PartitionIterator` (string literals are always safe).
 */
IDF_CPP_EXPORT [[nodiscard]] core::Result<PartitionIterator>
find(PartitionType type = PartitionType::Any, PartitionSubtype subtype = PartitionSubtype::Any,
     std::optional<core::zstring_view> label = std::nullopt) noexcept;

// ---------------------------------------------------------------------------
// External Partition Registration RAII Guard
// ---------------------------------------------------------------------------

/**
 * @brief Flat declaration-order configuration for `ExternalPartition::create()`.
 *
 * Leave `flash_chip = nullptr` to target the internal default flash chip
 * (`esp_flash_default_chip`); pass an `esp_flash_t*` for an external SPI flash chip.
 */
IDF_CPP_EXPORT struct ExternalPartitionConfig {
    std::size_t offset{0U};
    std::size_t size{0U};
    core::zstring_view label{};
    PartitionType type{PartitionType::Data};
    PartitionSubtype subtype{PartitionSubtype::DataUndefined};
    void *flash_chip{nullptr};
};

/**
 * @brief Move-only RAII guard registering a runtime/external flash region as a partition.
 *
 * Calls `esp_partition_deregister_external()` on `deregister()` or destruction unless
 * ownership was released via `release()`. Call `deregister()` or destroy this guard
 * before calling `reload_table()`.
 */
IDF_CPP_EXPORT class [[nodiscard]] ExternalPartition {
public:
    ExternalPartition() noexcept = default;

    ExternalPartition(const ExternalPartition &) =
        delete("ExternalPartition is move-only; external registration ownership cannot be shared");
    ExternalPartition &operator=(const ExternalPartition &) =
        delete("ExternalPartition is move-only; external registration ownership cannot be shared");

    ExternalPartition(ExternalPartition &&other) noexcept;
    ExternalPartition &operator=(ExternalPartition &&other) noexcept;
    ~ExternalPartition() noexcept;

    /**
     * @brief Registers a non-overlapping partition region on internal or external flash.
     *
     * Labels longer than `kMaxLabelLength` (16 bytes) are silently truncated by ESP-IDF.
     * Returns `Error::not_supported()` if `config.flash_chip != nullptr && config.type == PartitionType::App`
     * (applications cannot boot from external flash chips), `Error::invalid_arg()` on region
     * overlap, `Error::invalid_size()` if `offset + size` exceeds flash capacity, or
     * `Error::no_mem()` on allocation failure.
     */
    [[nodiscard]] static core::Result<ExternalPartition>
    create(const ExternalPartitionConfig &config) noexcept;

    [[nodiscard]] Partition partition() const noexcept {
        return Partition::from_native_handle(handle_);
    }
    [[nodiscard]] bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Deregisters the partition immediately (`Error::invalid_state()` if not active).
    [[nodiscard]] core::Status deregister() noexcept;

    /// Releases RAII ownership without deregistering; caller must manage via `reload_table()`.
    [[nodiscard]] Partition release() noexcept;

private:
    explicit ExternalPartition(const void *handle) noexcept : handle_(handle) {}
    void reset_noexcept() noexcept;

    const void *handle_{nullptr};
};

} // namespace idf_cpp::storage
