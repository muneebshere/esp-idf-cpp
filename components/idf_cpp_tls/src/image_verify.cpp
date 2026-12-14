#include "idf_cpp/tls/image_verify.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <utility>

#include "bootloader_common.h"
#include "bootloader_util.h"
#include "esp_app_format.h"
#include "esp_efuse.h"
#include "esp_flash_encrypt.h"
#include "esp_flash_partitions.h"
#include "esp_image_format.h"
#include "esp_secure_boot.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"

namespace idf_cpp::tls::boot {

// Parity assertions vs bootloader_support headers (AUD-L3L4-003)
static_assert(caps::kMaxImageSegments == ESP_IMAGE_MAX_SEGMENTS);
static_assert(caps::kSha256DigestBytes == ESP_IMAGE_HASH_LEN);
static_assert(caps::kPartitionTableMaxBytes == ESP_PARTITION_TABLE_MAX_LEN);

static_assert(std::to_underlying(ChipId::Esp32) == ESP_CHIP_ID_ESP32);
static_assert(std::to_underlying(ChipId::Esp32S2) == ESP_CHIP_ID_ESP32S2);
static_assert(std::to_underlying(ChipId::Esp32C3) == ESP_CHIP_ID_ESP32C3);
static_assert(std::to_underlying(ChipId::Esp32S3) == ESP_CHIP_ID_ESP32S3);
static_assert(std::to_underlying(ChipId::Esp32C2) == ESP_CHIP_ID_ESP32C2);
static_assert(std::to_underlying(ChipId::Esp32C6) == ESP_CHIP_ID_ESP32C6);
static_assert(std::to_underlying(ChipId::Esp32H2) == ESP_CHIP_ID_ESP32H2);
static_assert(std::to_underlying(ChipId::Esp32P4) == ESP_CHIP_ID_ESP32P4);
static_assert(std::to_underlying(ChipId::Esp32C61) == ESP_CHIP_ID_ESP32C61);
static_assert(std::to_underlying(ChipId::Esp32C5) == ESP_CHIP_ID_ESP32C5);
static_assert(std::to_underlying(ChipId::Esp32H21) == ESP_CHIP_ID_ESP32H21);
static_assert(std::to_underlying(ChipId::Esp32H4) == ESP_CHIP_ID_ESP32H4);
static_assert(std::to_underlying(ChipId::Esp32S31) == ESP_CHIP_ID_ESP32S31);
static_assert(std::to_underlying(ChipId::Invalid) == ESP_CHIP_ID_INVALID);

static_assert(std::to_underlying(SpiFlashMode::Qio) == ESP_IMAGE_SPI_MODE_QIO);
static_assert(std::to_underlying(SpiFlashMode::Qout) == ESP_IMAGE_SPI_MODE_QOUT);
static_assert(std::to_underlying(SpiFlashMode::Dio) == ESP_IMAGE_SPI_MODE_DIO);
static_assert(std::to_underlying(SpiFlashMode::Dout) == ESP_IMAGE_SPI_MODE_DOUT);
static_assert(std::to_underlying(SpiFlashMode::FastRead) == ESP_IMAGE_SPI_MODE_FAST_READ);
static_assert(std::to_underlying(SpiFlashMode::SlowRead) == ESP_IMAGE_SPI_MODE_SLOW_READ);

static_assert(std::to_underlying(SpiFlashFreq::Div2) == ESP_IMAGE_SPI_SPEED_DIV_2);
static_assert(std::to_underlying(SpiFlashFreq::Div3) == ESP_IMAGE_SPI_SPEED_DIV_3);
static_assert(std::to_underlying(SpiFlashFreq::Div4) == ESP_IMAGE_SPI_SPEED_DIV_4);
static_assert(std::to_underlying(SpiFlashFreq::Div1) == ESP_IMAGE_SPI_SPEED_DIV_1);

static_assert(std::to_underlying(SpiFlashSize::Size1MB) == ESP_IMAGE_FLASH_SIZE_1MB);
static_assert(std::to_underlying(SpiFlashSize::Size2MB) == ESP_IMAGE_FLASH_SIZE_2MB);
static_assert(std::to_underlying(SpiFlashSize::Size4MB) == ESP_IMAGE_FLASH_SIZE_4MB);
static_assert(std::to_underlying(SpiFlashSize::Size8MB) == ESP_IMAGE_FLASH_SIZE_8MB);
static_assert(std::to_underlying(SpiFlashSize::Size16MB) == ESP_IMAGE_FLASH_SIZE_16MB);
static_assert(std::to_underlying(SpiFlashSize::Size32MB) == ESP_IMAGE_FLASH_SIZE_32MB);
static_assert(std::to_underlying(SpiFlashSize::Size64MB) == ESP_IMAGE_FLASH_SIZE_64MB);
static_assert(std::to_underlying(SpiFlashSize::Size128MB) == ESP_IMAGE_FLASH_SIZE_128MB);
static_assert(std::to_underlying(SpiFlashSize::Max) == ESP_IMAGE_FLASH_SIZE_MAX);

static_assert(std::to_underlying(VerifyMode::Verify) == ESP_IMAGE_VERIFY);
static_assert(std::to_underlying(VerifyMode::VerifySilent) == ESP_IMAGE_VERIFY_SILENT);

static_assert(std::to_underlying(ImageType::Bootloader) == ESP_IMAGE_BOOTLOADER);
static_assert(std::to_underlying(ImageType::Application) == ESP_IMAGE_APPLICATION);

static_assert(std::to_underlying(PartitionKind::App) == PART_TYPE_APP);
static_assert(std::to_underlying(PartitionKind::Data) == PART_TYPE_DATA);
static_assert(std::to_underlying(PartitionKind::Bootloader) == PART_TYPE_BOOTLOADER);

static_assert(std::to_underlying(FlashEncryptionMode::Disabled) == ESP_FLASH_ENC_MODE_DISABLED);
static_assert(std::to_underlying(FlashEncryptionMode::Development) ==
              ESP_FLASH_ENC_MODE_DEVELOPMENT);
static_assert(std::to_underlying(FlashEncryptionMode::Release) == ESP_FLASH_ENC_MODE_RELEASE);

static_assert(std::to_underlying(OtaImageState::New) == ESP_OTA_IMG_NEW);
static_assert(std::to_underlying(OtaImageState::PendingVerify) == ESP_OTA_IMG_PENDING_VERIFY);
static_assert(std::to_underlying(OtaImageState::Valid) == ESP_OTA_IMG_VALID);
static_assert(std::to_underlying(OtaImageState::Invalid) == ESP_OTA_IMG_INVALID);
static_assert(std::to_underlying(OtaImageState::Aborted) == ESP_OTA_IMG_ABORTED);
static_assert(std::to_underlying(OtaImageState::Undefined) == ESP_OTA_IMG_UNDEFINED);

static_assert(sizeof(OtaSelectEntry) == sizeof(esp_ota_select_entry_t));
static_assert(offsetof(OtaSelectEntry, ota_seq) == offsetof(esp_ota_select_entry_t, ota_seq));
static_assert(offsetof(OtaSelectEntry, seq_label) == offsetof(esp_ota_select_entry_t, seq_label));
static_assert(offsetof(OtaSelectEntry, ota_state) == offsetof(esp_ota_select_entry_t, ota_state));
static_assert(offsetof(OtaSelectEntry, crc) == offsetof(esp_ota_select_entry_t, crc));

static_assert(sizeof(PartitionRange) == sizeof(esp_partition_pos_t));
static_assert(sizeof(ImageSegmentHeader) == sizeof(esp_image_segment_header_t));

namespace {

[[nodiscard]] ImageMetadata convert_metadata(const esp_image_metadata_t& src) noexcept {
    ImageMetadata dst{};
    dst.start_addr = src.start_addr;
    dst.image.magic = src.image.magic;
    dst.image.segment_count = src.image.segment_count;
    dst.image.spi_mode = static_cast<SpiFlashMode>(src.image.spi_mode);
    dst.image.spi_speed = static_cast<SpiFlashFreq>(src.image.spi_speed);
    dst.image.spi_size = static_cast<SpiFlashSize>(src.image.spi_size);
    dst.image.entry_addr = src.image.entry_addr;
    dst.image.wp_pin = src.image.wp_pin;
    std::memcpy(dst.image.spi_pin_drv.data(), src.image.spi_pin_drv, dst.image.spi_pin_drv.size());
    dst.image.chip_id = static_cast<ChipId>(src.image.chip_id);
    dst.image.min_chip_rev = src.image.min_chip_rev;
    dst.image.min_chip_rev_full = src.image.min_chip_rev_full;
    dst.image.max_chip_rev_full = src.image.max_chip_rev_full;
    dst.image.hash_appended = (src.image.hash_appended != 0U);

    for (std::size_t i = 0U; i < dst.segments.size(); ++i) {
        dst.segments[i].load_addr = src.segments[i].load_addr;
        dst.segments[i].data_len = src.segments[i].data_len;
        dst.segment_data_offsets[i] = src.segment_data[i];
    }
    dst.image_len = src.image_len;
    std::memcpy(dst.image_digest.data(), src.image_digest, dst.image_digest.size());
    dst.secure_version = src.secure_version;
    dst.mmu_page_size = src.mmu_page_size;
    return dst;
}

[[nodiscard]] esp_image_header_t to_c_header(const ImageHeader& hdr) noexcept {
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

[[nodiscard]] esp_ota_select_entry_t to_c_ota_entry(const OtaSelectEntry& entry) noexcept {
    esp_ota_select_entry_t out{};
    out.ota_seq = entry.ota_seq;
    std::memcpy(out.seq_label, entry.seq_label.data(), sizeof(out.seq_label));
    out.ota_state = std::to_underlying(entry.ota_state);
    out.crc = entry.crc;
    return out;
}

} // namespace

core::Result<ImageMetadata> verify_image(PartitionRange part, VerifyMode mode) noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    if (part.size == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const esp_partition_pos_t pos{
        .offset = part.offset,
        .size = part.size,
    };
    esp_image_metadata_t raw_meta{};
    const esp_image_load_mode_t c_mode =
        (mode == VerifyMode::VerifySilent) ? ESP_IMAGE_VERIFY_SILENT : ESP_IMAGE_VERIFY;
    IDF_CPP_RETURN_IF_ESP_ERR(esp_image_verify(c_mode, &pos, &raw_meta));
    return convert_metadata(raw_meta);
#else
    (void)part;
    (void)mode;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<ImageMetadata> get_image_metadata(PartitionRange part) noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    if (part.size == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const esp_partition_pos_t pos{
        .offset = part.offset,
        .size = part.size,
    };
    esp_image_metadata_t raw_meta{};
    IDF_CPP_RETURN_IF_ESP_ERR(esp_image_get_metadata(&pos, &raw_meta));
    return convert_metadata(raw_meta);
#else
    (void)part;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<std::uint32_t> verify_bootloader() noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    std::uint32_t length = 0U;
    IDF_CPP_RETURN_IF_ESP_ERR(esp_image_verify_bootloader(&length));
    return length;
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<ImageMetadata> verify_bootloader_data() noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    esp_image_metadata_t raw_meta{};
    IDF_CPP_RETURN_IF_ESP_ERR(esp_image_verify_bootloader_data(&raw_meta));
    return convert_metadata(raw_meta);
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

std::uint32_t bootloader_offset() noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    return esp_image_bootloader_offset_get();
#else
    return UINT32_MAX;
#endif
}

void set_bootloader_offset(std::uint32_t offset) noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    esp_image_bootloader_offset_set(offset);
#else
    (void)offset;
#endif
}

std::optional<std::size_t> flash_size_bytes(SpiFlashSize spi_size) noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    const int sz =
        esp_image_get_flash_size(static_cast<esp_image_flash_size_t>(std::to_underlying(spi_size)));
    if (sz <= 0) {
        return std::nullopt;
    }
    return static_cast<std::size_t>(sz);
#else
    switch (spi_size) {
    case SpiFlashSize::Size1MB:
        return 1U * 1024U * 1024U;
    case SpiFlashSize::Size2MB:
        return 2U * 1024U * 1024U;
    case SpiFlashSize::Size4MB:
        return 4U * 1024U * 1024U;
    case SpiFlashSize::Size8MB:
        return 8U * 1024U * 1024U;
    case SpiFlashSize::Size16MB:
        return 16U * 1024U * 1024U;
    case SpiFlashSize::Size32MB:
        return 32U * 1024U * 1024U;
    case SpiFlashSize::Size64MB:
        return 64U * 1024U * 1024U;
    case SpiFlashSize::Size128MB:
        return 128U * 1024U * 1024U;
    case SpiFlashSize::Max:
        return std::nullopt;
    }
    return std::nullopt;
#endif
}

bool is_flash_encryption_enabled() noexcept {
    return esp_efuse_is_flash_encryption_enabled();
}

FlashEncryptionMode flash_encryption_mode() noexcept {
    switch (esp_get_flash_encryption_mode()) {
    case ESP_FLASH_ENC_MODE_DISABLED:
        return FlashEncryptionMode::Disabled;
    case ESP_FLASH_ENC_MODE_DEVELOPMENT:
        return FlashEncryptionMode::Development;
    case ESP_FLASH_ENC_MODE_RELEASE:
        return FlashEncryptionMode::Release;
    }
    return FlashEncryptionMode::Disabled;
}

bool verify_flash_encryption_release_mode() noexcept {
    return esp_flash_encryption_cfg_verify_release_mode();
}

bool is_secure_boot_enabled() noexcept {
    return esp_secure_boot_enabled();
}

core::zstring_view secure_boot_scheme_name() noexcept {
#if (defined(CONFIG_SECURE_BOOT) && (CONFIG_SECURE_BOOT)) || \
    (defined(CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT) && (CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT))
#if defined(ESP_SECURE_BOOT_SCHEME)
    return core::zstring_view::from_c_str(esp_secure_boot_get_scheme_name(ESP_SECURE_BOOT_SCHEME));
#else
    return core::zstring_view{"Unknown"};
#endif
#else
    return core::zstring_view{"None"};
#endif
}

std::size_t secure_boot_sig_block_size() noexcept {
    return static_cast<std::size_t>(esp_secure_boot_sig_block_size());
}

bool verify_secure_boot_release_mode() noexcept {
    return esp_secure_boot_cfg_verify_release_mode();
}

core::Status verify_signature(std::uint32_t src_addr, std::uint32_t length) noexcept {
#if defined(CONFIG_SECURE_SIGNED_ON_UPDATE) && (CONFIG_SECURE_SIGNED_ON_UPDATE) && \
    ((defined(CONFIG_SECURE_SIGNED_APPS_ECDSA_SCHEME) && (CONFIG_SECURE_SIGNED_APPS_ECDSA_SCHEME)) || \
     (defined(CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME) && (CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME)) || \
     (defined(CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME) && \
      (CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME)))
    return core::make_status(esp_secure_boot_verify_signature(src_addr, length));
#else
    (void)src_addr;
    (void)length;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status verify_signature_block(std::span<const std::byte> sig_block,
                                    std::span<const std::byte> image_digest) noexcept {
#if defined(CONFIG_SECURE_SIGNED_ON_UPDATE) && (CONFIG_SECURE_SIGNED_ON_UPDATE)
#if ((defined(CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME) && (CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME)) || \
     (defined(CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME) && \
      (CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME))) && \
    (!defined(CONFIG_IDF_TARGET_ESP32) || !(CONFIG_IDF_TARGET_ESP32) || \
     (defined(CONFIG_ESP32_REV_MIN_FULL) && (CONFIG_ESP32_REV_MIN_FULL >= 300))) && \
    ((defined(CONFIG_SECURE_BOOT_V2_ENABLED) && (CONFIG_SECURE_BOOT_V2_ENABLED)) || \
     (defined(CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT) && (CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT)))
    if (sig_block.data() == nullptr || image_digest.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (sig_block.size() != sizeof(ets_secure_boot_signature_t) ||
        image_digest.size() != ESP_SECURE_BOOT_DIGEST_LEN) {
        return std::unexpected(core::Error::invalid_size());
    }
    std::unique_ptr<ets_secure_boot_signature_t> heap_copy{};
    const ets_secure_boot_signature_t* sig_ptr = nullptr;
    if ((reinterpret_cast<std::uintptr_t>(sig_block.data()) %
         alignof(ets_secure_boot_signature_t)) == 0U) {
        sig_ptr = reinterpret_cast<const ets_secure_boot_signature_t*>(sig_block.data());
    } else {
        heap_copy.reset(new (std::nothrow) ets_secure_boot_signature_t{});
        if (!heap_copy) {
            return std::unexpected(core::Error::no_mem());
        }
        std::memcpy(heap_copy.get(), sig_block.data(), sizeof(ets_secure_boot_signature_t));
        sig_ptr = heap_copy.get();
    }
    return core::make_status(esp_secure_boot_verify_sbv2_signature_block(
        sig_ptr, reinterpret_cast<const std::uint8_t*>(image_digest.data()), nullptr));
#elif defined(CONFIG_SECURE_SIGNED_APPS_ECDSA_SCHEME) && (CONFIG_SECURE_SIGNED_APPS_ECDSA_SCHEME)
    if (sig_block.data() == nullptr || image_digest.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (sig_block.size() != sizeof(esp_secure_boot_sig_block_t) ||
        image_digest.size() != ESP_SECURE_BOOT_DIGEST_LEN) {
        return std::unexpected(core::Error::invalid_size());
    }
    esp_secure_boot_sig_block_t aligned_blk{};
    std::memcpy(&aligned_blk, sig_block.data(), sizeof(aligned_blk));
    std::array<std::uint8_t, ESP_SECURE_BOOT_DIGEST_LEN> verified_digest{};
    return core::make_status(esp_secure_boot_verify_ecdsa_signature_block(
        &aligned_blk,
        reinterpret_cast<const std::uint8_t*>(image_digest.data()),
        verified_digest.data()));
#else
    (void)sig_block;
    (void)image_digest;
    return std::unexpected(core::Error::not_supported());
#endif
#else
    (void)sig_block;
    (void)image_digest;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<PublicKeyDigests> running_app_signature_key_digests(
    bool digest_public_keys) noexcept {
#if defined(CONFIG_SECURE_SIGNED_ON_UPDATE) && (CONFIG_SECURE_SIGNED_ON_UPDATE) && \
    ((defined(CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME) && (CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME)) || \
     (defined(CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME) && \
      (CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME))) && \
    (!defined(CONFIG_IDF_TARGET_ESP32) || !(CONFIG_IDF_TARGET_ESP32) || \
     (defined(CONFIG_ESP32_REV_MIN_FULL) && (CONFIG_ESP32_REV_MIN_FULL >= 300)))
    esp_image_sig_public_key_digests_t raw{};
    IDF_CPP_RETURN_IF_ESP_ERR(
        esp_secure_boot_get_signature_blocks_for_running_app(digest_public_keys, &raw));
    PublicKeyDigests out{};
    const std::size_t n =
        raw.num_digests <= out.digests.size() ? raw.num_digests : out.digests.size();
    out.count = n;
    for (std::size_t i = 0U; i < n; ++i) {
        std::memcpy(out.digests[i].data(), raw.key_digests[i], caps::kSha256DigestBytes);
    }
    return out;
#else
    (void)digest_public_keys;
    return std::unexpected(core::Error::not_supported());
#endif
}

#if defined(SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY) && (SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY)
template <>
core::Status verify_with_efuse_digest_index<true>(int efuse_digest_index,
                                                  PartitionRange part) noexcept {
#if defined(CONFIG_SECURE_BOOT_V2_ENABLED) && (CONFIG_SECURE_BOOT_V2_ENABLED)
    if (part.size == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    esp_partition_pos_t pos{
        .offset = part.offset,
        .size = part.size,
    };
    return core::make_status(
        esp_secure_boot_verify_with_efuse_digest_index(efuse_digest_index, &pos));
#else
    (void)efuse_digest_index;
    (void)part;
    return std::unexpected(core::Error::not_supported());
#endif
}
#endif

core::Result<std::array<std::byte, caps::kSha256DigestBytes>> partition_sha256(
    PartitionRange part, PartitionKind kind) noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    if (part.size == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    int c_type = 0;
    switch (kind) {
    case PartitionKind::App:
        c_type = PART_TYPE_APP;
        break;
    case PartitionKind::Data:
        c_type = PART_TYPE_DATA;
        break;
    case PartitionKind::Bootloader:
        c_type = PART_TYPE_BOOTLOADER;
        break;
    default:
        return std::unexpected(core::Error::invalid_arg());
    }
    std::array<std::byte, caps::kSha256DigestBytes> digest{};
    IDF_CPP_RETURN_IF_ESP_ERR(bootloader_common_get_sha256_of_partition(
        part.offset, part.size, c_type, reinterpret_cast<std::uint8_t*>(digest.data())));
    return digest;
#else
    (void)part;
    (void)kind;
    return std::unexpected(core::Error::not_supported());
#endif
}

bool check_chip_revision_validity(const ImageHeader& header, bool check_max_revision) noexcept {
    const esp_image_header_t raw = to_c_header(header);
    return bootloader_common_check_chip_revision_validity(&raw, check_max_revision);
}

core::Status check_chip_validity(const ImageHeader& header, ImageType type) noexcept {
    const esp_image_header_t raw = to_c_header(header);
    const esp_image_type c_type =
        (type == ImageType::Bootloader) ? ESP_IMAGE_BOOTLOADER : ESP_IMAGE_APPLICATION;
    return core::make_status(bootloader_common_check_chip_validity(&raw, c_type));
}

#if !defined(CONFIG_IDF_TARGET_ESP32) || !(CONFIG_IDF_TARGET_ESP32)
template <>
core::Status check_efuse_blk_validity<true>(std::uint32_t min_rev_full,
                                            std::uint32_t max_rev_full) noexcept {
    return core::make_status(
        bootloader_common_check_efuse_blk_validity(min_rev_full, max_rev_full));
}
#endif

std::uint32_t ota_select_crc(const OtaSelectEntry& entry) noexcept {
    const esp_ota_select_entry_t raw = to_c_ota_entry(entry);
    return bootloader_common_ota_select_crc(&raw);
}

bool is_ota_select_valid(const OtaSelectEntry& entry) noexcept {
    const esp_ota_select_entry_t raw = to_c_ota_entry(entry);
    return bootloader_common_ota_select_valid(&raw);
}

bool is_ota_select_invalid(const OtaSelectEntry& entry) noexcept {
    const esp_ota_select_entry_t raw = to_c_ota_entry(entry);
    return bootloader_common_ota_select_invalid(&raw);
}

std::optional<int> active_otadata(std::span<const OtaSelectEntry, 2> entries) noexcept {
    esp_ota_select_entry_t tmp[2]{
        to_c_ota_entry(entries[0]),
        to_c_ota_entry(entries[1]),
    };
    const int idx = bootloader_common_get_active_otadata(tmp);
    if (idx < 0 || idx > 1) {
        return std::nullopt;
    }
    return idx;
}

std::optional<int> select_otadata(std::span<const OtaSelectEntry, 2> entries,
                                  std::span<const bool, 2> valid_mask,
                                  bool pick_max) noexcept {
    const esp_ota_select_entry_t tmp[2]{
        to_c_ota_entry(entries[0]),
        to_c_ota_entry(entries[1]),
    };
    bool tmp_valid[2]{valid_mask[0], valid_mask[1]};
    const int idx = bootloader_common_select_otadata(tmp, tmp_valid, pick_max);
    if (idx < 0 || idx > 1) {
        return std::nullopt;
    }
    return idx;
}

std::uint32_t chip_ver_pkg() noexcept {
    return bootloader_common_get_chip_ver_pkg();
}

bool label_search(core::zstring_view comma_or_space_list, core::zstring_view label) noexcept {
    if (comma_or_space_list.empty() || label.empty()) {
        return false;
    }
    if (label.size() < 64U) {
        char stack_buf[64]{};
        std::memcpy(stack_buf, label.c_str(), label.size() + 1U);
        return bootloader_common_label_search(comma_or_space_list.c_str(), stack_buf);
    }
    std::unique_ptr<char[]> heap_buf(new (std::nothrow) char[label.size() + 1U]);
    if (!heap_buf) {
        return false;
    }
    std::memcpy(heap_buf.get(), label.c_str(), label.size() + 1U);
    return bootloader_common_label_search(comma_or_space_list.c_str(), heap_buf.get());
}

core::Result<std::size_t> verify_partition_table(
    std::span<const std::byte, caps::kPartitionTableMaxBytes> table_bytes,
    bool log_errors) noexcept {
#if defined(CONFIG_APP_BUILD_TYPE_APP_2NDBOOT) && (CONFIG_APP_BUILD_TYPE_APP_2NDBOOT)
    if (table_bytes.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    static_assert((caps::kPartitionTableMaxBytes % sizeof(esp_partition_info_t)) == 0U);
    constexpr std::size_t kEntryCount =
        caps::kPartitionTableMaxBytes / sizeof(esp_partition_info_t);
    std::unique_ptr<esp_partition_info_t[]> aligned_copy{};
    const esp_partition_info_t* ptr = nullptr;
    if ((reinterpret_cast<std::uintptr_t>(table_bytes.data()) %
         alignof(esp_partition_info_t)) == 0U) {
        ptr = reinterpret_cast<const esp_partition_info_t*>(table_bytes.data());
    } else {
        aligned_copy.reset(new (std::nothrow) esp_partition_info_t[kEntryCount]);
        if (!aligned_copy) {
            return std::unexpected(core::Error::no_mem());
        }
        std::memcpy(aligned_copy.get(), table_bytes.data(), caps::kPartitionTableMaxBytes);
        ptr = aligned_copy.get();
    }
    int num_partitions = 0;
    IDF_CPP_RETURN_IF_ESP_ERR(esp_partition_table_verify(ptr, log_errors, &num_partitions));
    if (num_partitions < 0) {
        return std::unexpected(core::Error::invalid_state());
    }
    return static_cast<std::size_t>(num_partitions);
#else
    (void)table_bytes;
    (void)log_errors;
    return std::unexpected(core::Error::not_supported());
#endif
}

bool is_flash_region_writable(std::uint32_t start_addr, std::size_t size) noexcept {
    return esp_partition_is_flash_region_writable(start_addr, size);
}

bool is_main_flash_region_safe(std::uint32_t start_addr, std::size_t size) noexcept {
    return esp_partition_main_flash_region_safe(start_addr, size);
}

} // namespace idf_cpp::tls::boot
