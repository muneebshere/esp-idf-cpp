#pragma once

/**
 * @file image_verify.hpp
 * @brief App-runtime bootloader_support image verification, flash encryption, and security metadata.
 *
 * Isolates all bootloader_support C headers inside src/image_verify.cpp, strictly excludes
 * bootloader-only functions (load_image*, permanently_enable, generate_digest, clock/mem init,
 * erase_part_type_data, bootloader_memory_utils.h) and deprecated esp_flash_data_types.h.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/tls/config.hpp"

namespace idf_cpp::tls::boot {

IDF_CPP_EXPORT struct PartitionRange {
    std::uint32_t offset{0U};
    std::uint32_t size{0U};
};

IDF_CPP_EXPORT enum class ChipId : std::uint16_t {
    Esp32 = 0x0000U,
    Esp32S2 = 0x0002U,
    Esp32C3 = 0x0005U,
    Esp32S3 = 0x0009U,
    Esp32C2 = 0x000CU,
    Esp32C6 = 0x000DU,
    Esp32H2 = 0x0010U,
    Esp32P4 = 0x0012U,
    Esp32C61 = 0x0014U,
    Esp32C5 = 0x0017U,
    Esp32H21 = 0x0019U,
    Esp32H4 = 0x001CU,
    Esp32S31 = 0x0020U,
    Invalid = 0xFFFFU,
};

IDF_CPP_EXPORT enum class SpiFlashMode : std::uint8_t {
    Qio = 0,
    Qout,
    Dio,
    Dout,
    FastRead,
    SlowRead,
};

IDF_CPP_EXPORT enum class SpiFlashFreq : std::uint8_t {
    Div2 = 0,
    Div3 = 1,
    Div4 = 2,
    Div1 = 0x0FU,
};

IDF_CPP_EXPORT enum class SpiFlashSize : std::uint8_t {
    Size1MB = 0,
    Size2MB,
    Size4MB,
    Size8MB,
    Size16MB,
    Size32MB,
    Size64MB,
    Size128MB,
    Max,
};

IDF_CPP_EXPORT struct ImageHeader {
    std::uint8_t magic{0U};
    std::uint8_t segment_count{0U};
    SpiFlashMode spi_mode{SpiFlashMode::Dio};
    SpiFlashFreq spi_speed{SpiFlashFreq::Div2};
    SpiFlashSize spi_size{SpiFlashSize::Size2MB};
    std::uint32_t entry_addr{0U};
    std::uint8_t wp_pin{0xEEU};
    std::array<std::uint8_t, 3> spi_pin_drv{};
    ChipId chip_id{ChipId::Invalid};
    std::uint8_t min_chip_rev{0U};
    std::uint16_t min_chip_rev_full{0U};
    std::uint16_t max_chip_rev_full{0U};
    bool hash_appended{false};
};

IDF_CPP_EXPORT struct ImageSegmentHeader {
    std::uint32_t load_addr{0U};
    std::uint32_t data_len{0U};
};

IDF_CPP_EXPORT struct ImageMetadata {
    std::uint32_t start_addr{0U};
    ImageHeader image{};
    std::array<ImageSegmentHeader, caps::kMaxImageSegments> segments{};
    std::array<std::uint32_t, caps::kMaxImageSegments> segment_data_offsets{};
    std::uint32_t image_len{0U};
    std::array<std::byte, caps::kSha256DigestBytes> image_digest{};
    std::uint32_t secure_version{0U};
    std::uint32_t mmu_page_size{0U};
};

/// App-runtime image verification modes (bootloader-only LOAD modes excluded).
IDF_CPP_EXPORT enum class VerifyMode : std::uint8_t {
    Verify = 0,
    VerifySilent = 1,
};

IDF_CPP_EXPORT enum class ImageType : std::uint8_t {
    Bootloader = 0,
    Application = 1,
};

IDF_CPP_EXPORT enum class PartitionKind : std::uint8_t {
    App = 0,
    Data = 1,
    Bootloader = 2,
};

IDF_CPP_EXPORT enum class FlashEncryptionMode : std::uint8_t {
    Disabled = 0,
    Development = 1,
    Release = 2,
};

/// Mirrors `esp_ota_img_states_t` in esp_flash_partitions.h.
IDF_CPP_EXPORT enum class OtaImageState : std::uint32_t {
    New = 0x0U,
    PendingVerify = 0x1U,
    Valid = 0x2U,
    Invalid = 0x3U,
    Aborted = 0x4U,
    Undefined = 0xFFFF'FFFFU,
};

IDF_CPP_EXPORT struct OtaSelectEntry {
    std::uint32_t ota_seq{0U};
    std::array<std::byte, 20> seq_label{};
    OtaImageState ota_state{OtaImageState::Undefined};
    std::uint32_t crc{0U};
};

IDF_CPP_EXPORT inline constexpr std::size_t kMaxBootKeyDigests =
    caps::kEfuseSecureBootKeyDigests > 0U ? caps::kEfuseSecureBootKeyDigests : 3U;

IDF_CPP_EXPORT struct PublicKeyDigests {
    std::array<std::array<std::byte, caps::kSha256DigestBytes>, kMaxBootKeyDigests> digests{};
    std::size_t count{0U};

    [[nodiscard]] constexpr std::span<const std::array<std::byte, caps::kSha256DigestBytes>>
    valid_digests() const noexcept {
        const std::size_t bounded = count <= digests.size() ? count : digests.size();
        return std::span{digests}.first(bounded);
    }
};

// Image verification & metadata (requires CONFIG_APP_BUILD_TYPE_APP_2NDBOOT; else Error::not_supported())
IDF_CPP_EXPORT [[nodiscard]] core::Result<ImageMetadata> verify_image(
    PartitionRange part, VerifyMode mode = VerifyMode::Verify) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<ImageMetadata> get_image_metadata(
    PartitionRange part) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<std::uint32_t> verify_bootloader() noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<ImageMetadata> verify_bootloader_data() noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::uint32_t bootloader_offset() noexcept;
IDF_CPP_EXPORT void set_bootloader_offset(std::uint32_t offset) noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::optional<std::size_t> flash_size_bytes(
    SpiFlashSize spi_size) noexcept;

// Flash encryption inspection (safe read-only; irreversible release/efuse burn omitted from app API)
IDF_CPP_EXPORT [[nodiscard]] bool is_flash_encryption_enabled() noexcept;
IDF_CPP_EXPORT [[nodiscard]] FlashEncryptionMode flash_encryption_mode() noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool verify_flash_encryption_release_mode() noexcept;

// Secure boot inspection & update signature verification (app-runtime only)
IDF_CPP_EXPORT [[nodiscard]] bool is_secure_boot_enabled() noexcept;
IDF_CPP_EXPORT [[nodiscard]] core::zstring_view secure_boot_scheme_name() noexcept;
IDF_CPP_EXPORT [[nodiscard]] std::size_t secure_boot_sig_block_size() noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool verify_secure_boot_release_mode() noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Status verify_signature(
    std::uint32_t src_addr, std::uint32_t length) noexcept;

/**
 * @brief Verifies a precalculated image digest against a Secure Boot signature block.
 *
 * Requires exact sizes: 4096-byte `sig_block` for Secure Boot v2 (RSA / ECDSA v2) or 68-byte
 * `sig_block` for Secure Boot v1, and 32-byte (or 48-byte P-384) `image_digest`. Safely copies
 * unaligned `sig_block` spans via non-throwing heap buffer (`Error::no_mem()` on OOM).
 */
IDF_CPP_EXPORT [[nodiscard]] core::Status verify_signature_block(
    std::span<const std::byte> sig_block,
    std::span<const std::byte> image_digest) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<PublicKeyDigests> running_app_signature_key_digests(
    bool digest_public_keys) noexcept;

/// Instantiated across S1 targets (`SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY`); returns `Error::not_supported()` if `CONFIG_SECURE_BOOT_V2_ENABLED=n`.
IDF_CPP_EXPORT template <bool Supported = caps::kSecureBootRevokeKeySupported>
    requires(Supported && caps::kSecureBootRevokeKeySupported)
[[nodiscard]] core::Status verify_with_efuse_digest_index(
    int efuse_digest_index, PartitionRange part) noexcept;

// Partition & OTA metadata helpers (app-runtime safe)
IDF_CPP_EXPORT [[nodiscard]] core::Result<std::array<std::byte, caps::kSha256DigestBytes>>
partition_sha256(PartitionRange part, PartitionKind kind) noexcept;

IDF_CPP_EXPORT [[nodiscard]] bool check_chip_revision_validity(
    const ImageHeader& header, bool check_max_revision) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Status check_chip_validity(
    const ImageHeader& header, ImageType type) noexcept;

IDF_CPP_EXPORT template <bool Supported = !idf_cpp::soc::caps::kIsEsp32>
    requires(Supported && !idf_cpp::soc::caps::kIsEsp32)
[[nodiscard]] core::Status check_efuse_blk_validity(
    std::uint32_t min_rev_full, std::uint32_t max_rev_full) noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::uint32_t ota_select_crc(const OtaSelectEntry& entry) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_ota_select_valid(const OtaSelectEntry& entry) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_ota_select_invalid(const OtaSelectEntry& entry) noexcept;
IDF_CPP_EXPORT [[nodiscard]] std::optional<int> active_otadata(
    std::span<const OtaSelectEntry, 2> entries) noexcept;
IDF_CPP_EXPORT [[nodiscard]] std::optional<int> select_otadata(
    std::span<const OtaSelectEntry, 2> entries,
    std::span<const bool, 2> valid_mask,
    bool pick_max) noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::uint32_t chip_ver_pkg() noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool label_search(
    core::zstring_view comma_or_space_list, core::zstring_view label) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<std::size_t> verify_partition_table(
    std::span<const std::byte, caps::kPartitionTableMaxBytes> table_bytes,
    bool log_errors = false) noexcept;

IDF_CPP_EXPORT [[nodiscard]] bool is_flash_region_writable(
    std::uint32_t start_addr, std::size_t size) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_main_flash_region_safe(
    std::uint32_t start_addr, std::size_t size) noexcept;

/// Safe total half-open overlap predicate [start1, end1) vs [start2, end2) without C assert(end > start) abort.
IDF_CPP_EXPORT [[nodiscard]] constexpr bool regions_overlap(
    std::uint32_t start1,
    std::uint32_t end1,
    std::uint32_t start2,
    std::uint32_t end2) noexcept {
    if (end1 <= start1 || end2 <= start2) {
        return false;
    }
    return (start1 < end2) && (start2 < end1);
}

} // namespace idf_cpp::tls::boot
