#pragma once

/**
 * @file description.hpp
 * @brief Application and bootloader image descriptors (`esp_app_desc_t`, `esp_bootloader_desc_t`).
 *
 * String accessors scan boundedly within fixed-size header arrays so malformed image headers never
 * overread. `BootloaderDescription::primary()` reads flashed bootloader metadata via
 * `esp_ota_get_bootloader_description(nullptr, ...)` instead of the weak app-build dummy struct.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/storage/partition.hpp"

namespace idf_cpp::ota {

/// 1-based SPI flash mode stored in `esp_app_desc_t` (`CONFIG_ESPTOOLPY_FLASHMODE_VAL`).
IDF_CPP_EXPORT enum class AppSpiFlashMode : std::uint8_t {
    Unknown = 0U,
    Qio = 1U,
    Qout = 2U,
    Dio = 3U,
    Dout = 4U,
    Opi = 5U,
};

namespace detail {

struct DescriptionAccess;

[[nodiscard]] constexpr std::string_view bounded_cstr(const char *ptr,
                                                      std::size_t capacity) noexcept {
    for (std::size_t i = 0U; i < capacity; ++i) {
        if (ptr[i] == '\0') {
            return std::string_view{ptr, i};
        }
    }
    return std::string_view{ptr, capacity};
}

} // namespace detail

/// Value wrapper over 256-byte `esp_app_desc_t` with bounded string accessors.
IDF_CPP_EXPORT class AppDescription final {
public:
    static constexpr std::uint32_t kMagicWord = 0xABCD'5432U;
    static constexpr std::size_t kBinarySizeBytes = 256U;
    static constexpr std::size_t kSha256Bytes = 32U;

    constexpr AppDescription() noexcept = default;

    /// Parses and validates `magic_word` from the first `>= 256` bytes (`Error::not_found()` on mismatch).
    [[nodiscard]] static core::Result<AppDescription>
    from_bytes(std::span<const std::byte> bytes) noexcept;

    /// Reads `AppDescription` from an `App` partition (`Error::not_supported()` if non-app).
    [[nodiscard]] static core::Result<AppDescription>
    from_partition(const storage::Partition &partition) noexcept;

    [[nodiscard]] constexpr bool has_valid_magic() const noexcept {
        return storage_.magic_word == kMagicWord;
    }
    [[nodiscard]] constexpr std::uint32_t magic_word() const noexcept {
        return storage_.magic_word;
    }
    [[nodiscard]] constexpr std::uint32_t secure_version() const noexcept {
        return storage_.secure_version;
    }
    [[nodiscard]] constexpr std::string_view version() const noexcept {
        return detail::bounded_cstr(storage_.version.data(), storage_.version.size());
    }
    [[nodiscard]] constexpr std::string_view project_name() const noexcept {
        return detail::bounded_cstr(storage_.project_name.data(), storage_.project_name.size());
    }
    [[nodiscard]] constexpr std::string_view time() const noexcept {
        return detail::bounded_cstr(storage_.time.data(), storage_.time.size());
    }
    [[nodiscard]] constexpr std::string_view date() const noexcept {
        return detail::bounded_cstr(storage_.date.data(), storage_.date.size());
    }
    [[nodiscard]] constexpr std::string_view idf_version() const noexcept {
        return detail::bounded_cstr(storage_.idf_ver.data(), storage_.idf_ver.size());
    }
    [[nodiscard]] constexpr std::span<const std::byte, kSha256Bytes>
    app_elf_sha256() const noexcept {
        return std::span<const std::byte, kSha256Bytes>{storage_.app_elf_sha256};
    }
    [[nodiscard]] constexpr std::uint16_t min_efuse_blk_rev_full() const noexcept {
        return storage_.min_efuse_blk_rev_full;
    }
    [[nodiscard]] constexpr std::uint16_t max_efuse_blk_rev_full() const noexcept {
        return storage_.max_efuse_blk_rev_full;
    }
    [[nodiscard]] constexpr std::uint8_t mmu_page_size_log2() const noexcept {
        return storage_.mmu_page_size;
    }
    [[nodiscard]] constexpr std::size_t mmu_page_size_bytes() const noexcept {
        return (storage_.mmu_page_size < 31U) ? (std::size_t{1U} << storage_.mmu_page_size) : 0U;
    }
    [[nodiscard]] constexpr std::uint8_t spi_flash_mode_raw() const noexcept {
        return storage_.spi_flash_mode;
    }
    /// Decodes `spi_flash_mode_raw()`, clamping values `> 5` safely to `AppSpiFlashMode::Unknown`.
    [[nodiscard]] constexpr AppSpiFlashMode spi_flash_mode() const noexcept {
        if (storage_.spi_flash_mode > static_cast<std::uint8_t>(AppSpiFlashMode::Opi)) {
            return AppSpiFlashMode::Unknown;
        }
        return static_cast<AppSpiFlashMode>(storage_.spi_flash_mode);
    }

    /// Formats `app_elf_sha256()` into `dst` as lowercase NUL-terminated hex (empty view if `dst.empty()`).
    [[nodiscard]] std::string_view format_elf_sha256(std::span<char> dst) const noexcept;

private:
    friend struct detail::DescriptionAccess;

    struct Storage {
        std::uint32_t magic_word{0U};
        std::uint32_t secure_version{0U};
        std::array<std::uint32_t, 2> reserv1{};
        std::array<char, 32> version{};
        std::array<char, 32> project_name{};
        std::array<char, 16> time{};
        std::array<char, 16> date{};
        std::array<char, 32> idf_ver{};
        std::array<std::byte, kSha256Bytes> app_elf_sha256{};
        std::uint16_t min_efuse_blk_rev_full{0U};
        std::uint16_t max_efuse_blk_rev_full{0U};
        std::uint8_t mmu_page_size{0U};
        std::uint8_t spi_flash_mode{0U};
        std::array<std::uint8_t, 2> reserv3{};
        std::array<std::uint32_t, 18> reserv2{};
    };

    Storage storage_{};
};

/// Value wrapper over 80-byte `esp_bootloader_desc_t` with bounded string accessors.
IDF_CPP_EXPORT class BootloaderDescription final {
public:
    static constexpr std::uint8_t kMagicByte = 80U;
    static constexpr std::size_t kBinarySizeBytes = 80U;

    constexpr BootloaderDescription() noexcept = default;

    /// Parses and validates `magic_byte` from the first `>= 80` bytes (`Error::not_found()` on mismatch).
    [[nodiscard]] static core::Result<BootloaderDescription>
    from_bytes(std::span<const std::byte> bytes) noexcept;

    /// Reads flashed bootloader metadata (`std::nullopt` reads primary bootloader offset; invalid engaged `Partition` returns `Error::invalid_arg()`).
    [[nodiscard]] static core::Result<BootloaderDescription>
    from_partition(const std::optional<storage::Partition> &bootloader_partition = std::nullopt) noexcept;

    /// Alias for `from_partition(std::nullopt)`.
    [[nodiscard]] static core::Result<BootloaderDescription> primary() noexcept {
        return from_partition(std::nullopt);
    }

    [[nodiscard]] constexpr bool has_valid_magic() const noexcept {
        return storage_.magic_byte == kMagicByte;
    }
    [[nodiscard]] constexpr std::uint8_t magic_byte() const noexcept { return storage_.magic_byte; }
    [[nodiscard]] constexpr std::uint8_t secure_version() const noexcept {
        return storage_.secure_version;
    }
    [[nodiscard]] constexpr std::uint32_t version() const noexcept { return storage_.version; }
    [[nodiscard]] constexpr std::string_view idf_version() const noexcept {
        return detail::bounded_cstr(storage_.idf_ver.data(), storage_.idf_ver.size());
    }
    [[nodiscard]] constexpr std::string_view date_time() const noexcept {
        return detail::bounded_cstr(storage_.date_time.data(), storage_.date_time.size());
    }

private:
    friend struct detail::DescriptionAccess;

    struct Storage {
        std::uint8_t magic_byte{0U};
        std::array<std::uint8_t, 2> reserved{};
        std::uint8_t secure_version{0U};
        std::uint32_t version{0U};
        std::array<char, 32> idf_ver{};
        std::array<char, 24> date_time{};
        std::array<std::uint8_t, 16> reserved2{};
    };

    Storage storage_{};
};

/// Returns the running application's `esp_app_desc_t` snapshot from DROM (volatile-safe `app_elf_sha256` copy).
IDF_CPP_EXPORT [[nodiscard]] AppDescription running_app_description() noexcept;

/// Formats running app ELF SHA-256 into `dst`; returns byte count written including trailing NUL (`0` if `dst.size() < 2`).
IDF_CPP_EXPORT [[nodiscard]] std::size_t running_app_elf_sha256(std::span<char> dst) noexcept;

/// Returns DRAM hex SHA-256 string (`caps::kElfShaStrBufBytes`), initializing it first if still empty.
IDF_CPP_EXPORT [[nodiscard]] core::zstring_view running_app_elf_sha256_str() noexcept;

} // namespace idf_cpp::ota
