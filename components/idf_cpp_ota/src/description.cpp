#include "idf_cpp/ota/description.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <span>
#include <string_view>

#include "esp_app_desc.h"
#include "esp_bootloader_desc.h"
#include "esp_err.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "idf_cpp/ota/config.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::ota {

namespace detail {

struct DescriptionAccess {
    static_assert(sizeof(AppDescription) == AppDescription::kBinarySizeBytes);
    static_assert(sizeof(AppDescription) == sizeof(esp_app_desc_t));
    static_assert(sizeof(AppDescription::Storage) == sizeof(esp_app_desc_t));
    static_assert(alignof(AppDescription::Storage) == alignof(esp_app_desc_t));
    static_assert(offsetof(AppDescription::Storage, magic_word) ==
                  offsetof(esp_app_desc_t, magic_word));
    static_assert(offsetof(AppDescription::Storage, secure_version) ==
                  offsetof(esp_app_desc_t, secure_version));
    static_assert(offsetof(AppDescription::Storage, reserv1) == offsetof(esp_app_desc_t, reserv1));
    static_assert(offsetof(AppDescription::Storage, version) == offsetof(esp_app_desc_t, version));
    static_assert(offsetof(AppDescription::Storage, project_name) ==
                  offsetof(esp_app_desc_t, project_name));
    static_assert(offsetof(AppDescription::Storage, time) == offsetof(esp_app_desc_t, time));
    static_assert(offsetof(AppDescription::Storage, date) == offsetof(esp_app_desc_t, date));
    static_assert(offsetof(AppDescription::Storage, idf_ver) == offsetof(esp_app_desc_t, idf_ver));
    static_assert(offsetof(AppDescription::Storage, app_elf_sha256) ==
                  offsetof(esp_app_desc_t, app_elf_sha256));
    static_assert(offsetof(AppDescription::Storage, min_efuse_blk_rev_full) ==
                  offsetof(esp_app_desc_t, min_efuse_blk_rev_full));
    static_assert(offsetof(AppDescription::Storage, max_efuse_blk_rev_full) ==
                  offsetof(esp_app_desc_t, max_efuse_blk_rev_full));
    static_assert(offsetof(AppDescription::Storage, mmu_page_size) ==
                  offsetof(esp_app_desc_t, mmu_page_size));
    static_assert(offsetof(AppDescription::Storage, spi_flash_mode) ==
                  offsetof(esp_app_desc_t, spi_flash_mode));
    static_assert(offsetof(AppDescription::Storage, reserv3) == offsetof(esp_app_desc_t, reserv3));
    static_assert(offsetof(AppDescription::Storage, reserv2) == offsetof(esp_app_desc_t, reserv2));

    static_assert(sizeof(BootloaderDescription) == BootloaderDescription::kBinarySizeBytes);
    static_assert(sizeof(BootloaderDescription) == sizeof(esp_bootloader_desc_t));
    static_assert(sizeof(BootloaderDescription::Storage) == sizeof(esp_bootloader_desc_t));
    static_assert(alignof(BootloaderDescription::Storage) == alignof(esp_bootloader_desc_t));
    static_assert(offsetof(BootloaderDescription::Storage, magic_byte) ==
                  offsetof(esp_bootloader_desc_t, magic_byte));
    static_assert(offsetof(BootloaderDescription::Storage, reserved) ==
                  offsetof(esp_bootloader_desc_t, reserved));
    static_assert(offsetof(BootloaderDescription::Storage, secure_version) ==
                  offsetof(esp_bootloader_desc_t, secure_version));
    static_assert(offsetof(BootloaderDescription::Storage, version) ==
                  offsetof(esp_bootloader_desc_t, version));
    static_assert(offsetof(BootloaderDescription::Storage, idf_ver) ==
                  offsetof(esp_bootloader_desc_t, idf_ver));
    static_assert(offsetof(BootloaderDescription::Storage, date_time) ==
                  offsetof(esp_bootloader_desc_t, date_time));
    static_assert(offsetof(BootloaderDescription::Storage, reserved2) ==
                  offsetof(esp_bootloader_desc_t, reserved2));

    static_assert(AppDescription::kMagicWord == ESP_APP_DESC_MAGIC_WORD);
    static_assert(BootloaderDescription::kMagicByte == ESP_BOOTLOADER_DESC_MAGIC_BYTE);
#if defined(CONFIG_APP_RETRIEVE_LEN_ELF_SHA)
    static_assert(caps::kElfShaStrBufBytes ==
                  static_cast<std::size_t>(CONFIG_APP_RETRIEVE_LEN_ELF_SHA) + 1U);
#endif

    static void copy_from_c(AppDescription &dst, const esp_app_desc_t &src) noexcept {
        std::memcpy(&dst.storage_, &src, sizeof(src));
    }

    static void copy_volatile_sha(AppDescription &dst, const esp_app_desc_t &src) noexcept {
        std::memcpy(&dst.storage_, &src, sizeof(src));
        // Under LTO/-O2, GCC may assume compile-time zero-initialized app_elf_sha256 is still 0
        // before esptool patches the binary post-link; copy through volatile per AUD-OTA-010.
        const volatile std::uint8_t *vsrc = src.app_elf_sha256;
        for (std::size_t i = 0U; i < AppDescription::kSha256Bytes; ++i) {
            dst.storage_.app_elf_sha256[i] = static_cast<std::byte>(vsrc[i]);
        }
    }

    static void copy_from_c(BootloaderDescription &dst,
                            const esp_bootloader_desc_t &src) noexcept {
        std::memcpy(&dst.storage_, &src, sizeof(src));
    }

    static void copy_bytes(AppDescription &dst, const std::byte *src) noexcept {
        std::memcpy(&dst.storage_, src, AppDescription::kBinarySizeBytes);
    }

    static void copy_bytes(BootloaderDescription &dst, const std::byte *src) noexcept {
        std::memcpy(&dst.storage_, src, BootloaderDescription::kBinarySizeBytes);
    }
};

} // namespace detail

core::Result<AppDescription> AppDescription::from_bytes(std::span<const std::byte> bytes) noexcept {
    if (bytes.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (bytes.size() < kBinarySizeBytes) {
        return std::unexpected(core::Error::invalid_size());
    }
    AppDescription out{};
    detail::DescriptionAccess::copy_bytes(out, bytes.data());
    if (!out.has_valid_magic()) {
        return std::unexpected(core::Error::not_found());
    }
    return out;
}

core::Result<AppDescription>
AppDescription::from_partition(const storage::Partition &partition) noexcept {
    if (!partition.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto verified = partition.verify();
    if (!verified.has_value()) {
        return std::unexpected(verified.error());
    }
    esp_app_desc_t raw{};
    const esp_err_t err = esp_ota_get_partition_description(
        static_cast<const esp_partition_t *>(verified->native_handle()), &raw);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    AppDescription out{};
    detail::DescriptionAccess::copy_from_c(out, raw);
    return out;
}

std::string_view AppDescription::format_elf_sha256(std::span<char> dst) const noexcept {
    if (dst.data() == nullptr || dst.empty()) {
        return {};
    }
    constexpr char kHexDigits[] = "0123456789abcdef";
    const std::size_t max_chars = std::min(dst.size() - 1U, kSha256Bytes * 2U);
    for (std::size_t i = 0U; i < max_chars; ++i) {
        const auto byte_val = static_cast<std::uint8_t>(storage_.app_elf_sha256[i / 2U]);
        const std::uint8_t nibble =
            ((i % 2U) == 0U) ? static_cast<std::uint8_t>((byte_val >> 4U) & 0x0FU)
                             : static_cast<std::uint8_t>(byte_val & 0x0FU);
        dst[i] = kHexDigits[nibble];
    }
    dst[max_chars] = '\0';
    return std::string_view{dst.data(), max_chars};
}

core::Result<BootloaderDescription>
BootloaderDescription::from_bytes(std::span<const std::byte> bytes) noexcept {
    if (bytes.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (bytes.size() < kBinarySizeBytes) {
        return std::unexpected(core::Error::invalid_size());
    }
    BootloaderDescription out{};
    detail::DescriptionAccess::copy_bytes(out, bytes.data());
    if (!out.has_valid_magic()) {
        return std::unexpected(core::Error::not_found());
    }
    return out;
}

core::Result<BootloaderDescription> BootloaderDescription::from_partition(
    const std::optional<storage::Partition> &bootloader_partition) noexcept {
    const esp_partition_t *c_part = nullptr;
    if (bootloader_partition.has_value()) {
        if (!bootloader_partition->is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const auto verified = bootloader_partition->verify();
        if (!verified.has_value()) {
            return std::unexpected(verified.error());
        }
        c_part = static_cast<const esp_partition_t *>(verified->native_handle());
    }

    esp_bootloader_desc_t raw{};
    const esp_err_t err = esp_ota_get_bootloader_description(c_part, &raw);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    BootloaderDescription out{};
    detail::DescriptionAccess::copy_from_c(out, raw);
    return out;
}

AppDescription running_app_description() noexcept {
    AppDescription out{};
    const esp_app_desc_t *raw = esp_app_get_description();
    if (raw != nullptr) {
        detail::DescriptionAccess::copy_volatile_sha(out, *raw);
    }
    return out;
}

std::size_t running_app_elf_sha256(std::span<char> dst) noexcept {
    if (dst.data() == nullptr || dst.size() < 2U) {
        return 0U;
    }
    const int written = esp_app_get_elf_sha256(dst.data(), dst.size());
    return (written > 0) ? static_cast<std::size_t>(written) : 0U;
}

core::zstring_view running_app_elf_sha256_str() noexcept {
    const char *str = esp_app_get_elf_sha256_str();
    if (str == nullptr || str[0] == '\0') {
        char init_buf[2]{};
        (void)esp_app_get_elf_sha256(init_buf, sizeof(init_buf));
        str = esp_app_get_elf_sha256_str();
    }
    return core::zstring_view::from_c_str(str);
}

} // namespace idf_cpp::ota
