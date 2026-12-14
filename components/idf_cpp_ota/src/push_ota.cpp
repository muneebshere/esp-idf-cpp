#include "idf_cpp/ota/push_ota.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <utility>

#include "esp_app_desc.h"
#include "esp_app_format.h"
#include "esp_efuse.h"
#include "esp_heap_caps.h"
#include "esp_image_format.h"
#include "idf_cpp/ota/boot.hpp"
#include "idf_cpp/ota/config.hpp"
#include "idf_cpp/ota/error.hpp"
#include "idf_cpp/ota/session.hpp"
#include "idf_cpp/tls/image_verify.hpp"

namespace idf_cpp::ota {

static_assert((sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t) +
               sizeof(esp_app_desc_t)) == kMinAppImageHeaderBytes);

namespace {

struct HeapCapsDeleter {
    void operator()(std::byte *ptr) const noexcept {
        if (ptr != nullptr) {
            heap_caps_free(ptr);
        }
    }
};

[[nodiscard]] tls::boot::ImageHeader parse_image_header(const std::byte *bytes) noexcept {
    esp_image_header_t raw{};
    std::memcpy(&raw, bytes, sizeof(raw));

    tls::boot::ImageHeader hdr{};
    hdr.magic = raw.magic;
    hdr.segment_count = raw.segment_count;
    hdr.spi_mode = static_cast<tls::boot::SpiFlashMode>(raw.spi_mode);
    hdr.spi_speed = static_cast<tls::boot::SpiFlashFreq>(raw.spi_speed);
    hdr.spi_size = static_cast<tls::boot::SpiFlashSize>(raw.spi_size);
    hdr.entry_addr = raw.entry_addr;
    hdr.wp_pin = raw.wp_pin;
    std::memcpy(hdr.spi_pin_drv.data(), raw.spi_pin_drv, hdr.spi_pin_drv.size());
    hdr.chip_id = static_cast<tls::boot::ChipId>(raw.chip_id);
    hdr.min_chip_rev = raw.min_chip_rev;
    hdr.min_chip_rev_full = raw.min_chip_rev_full;
    hdr.max_chip_rev_full = raw.max_chip_rev_full;
    hdr.hash_appended = (raw.hash_appended != 0U);
    return hdr;
}

[[nodiscard]] core::Result<std::size_t> recv_with_retries(http::HttpRequest &req,
                                                          std::span<std::byte> dst,
                                                          std::size_t max_timeouts) noexcept {
    std::size_t timeouts = 0U;
    while (true) {
        const auto rd = req.recv(dst);
        if (rd.has_value()) {
            return *rd;
        }
        if ((rd.error() == core::Error::timeout()) && (timeouts < max_timeouts)) {
            ++timeouts;
            continue;
        }
        return std::unexpected(rd.error());
    }
}

} // namespace

core::Result<OtaPushResult> receive_push_ota(http::HttpRequest req,
                                             const PushOtaConfig &cfg) noexcept {
    if (!req.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if ((cfg.chunk_buffer_size < kMinPushOtaChunkBufferBytes) ||
        (cfg.chunk_buffer_size > kMaxPushOtaChunkBufferBytes)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (!cfg.validate_image_header && cfg.app_desc_validator.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const auto running = BootPartitionInfo::running_partition();
    if (!running.has_value()) {
        return std::unexpected(running.error());
    }

    // AUD-OTA-008: Factory boot returns not_supported() from partition_state(); reject ONLY on Ok(PendingVerify).
    if (const auto state = BootPartitionInfo::partition_state(*running);
        state.has_value() && (*state == OtaImageState::PendingVerify)) {
        return std::unexpected(errc::rollback_invalid_state);
    }

    storage::Partition target{};
    if (cfg.target_partition.has_value()) {
        if (!cfg.target_partition->is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const auto ver = cfg.target_partition->verify();
        if (!ver.has_value()) {
            return std::unexpected(ver.error());
        }
        target = *ver;
    } else {
        const auto next = BootPartitionInfo::next_update_partition(*running);
        if (!next.has_value()) {
            return std::unexpected(next.error());
        }
        target = *next;
    }

    // AUD-OTA-008: Pre-flight reject target == running before touching socket or flash.
    if (target == *running) {
        return std::unexpected(errc::partition_conflict);
    }
    if (target.type() == storage::PartitionType::App) {
        const auto sub = target.subtype();
        if ((sub < storage::PartitionSubtype::AppOtaMin) ||
            (sub >= storage::PartitionSubtype::AppOtaMax)) {
            return std::unexpected(core::Error::invalid_arg());
        }
    } else if (cfg.set_boot_partition) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const std::size_t total_len = req.content_len();
    if ((total_len < kMinAppImageHeaderBytes) || (total_len > target.size()) ||
        ((cfg.max_image_size > 0U) && (total_len > cfg.max_image_size))) {
        return std::unexpected(core::Error::invalid_size());
    }

    std::unique_ptr<std::byte[], HeapCapsDeleter> buf(static_cast<std::byte *>(
        heap_caps_malloc(cfg.chunk_buffer_size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
    if (!buf) {
        return std::unexpected(core::Error::no_mem());
    }

    std::size_t total_received = 0U;
    std::size_t buffered = 0U;
    while (buffered < kMinAppImageHeaderBytes) {
        const std::size_t remaining_body = total_len - total_received;
        const std::size_t want = std::min(cfg.chunk_buffer_size - buffered, remaining_body);
        const auto rd = recv_with_retries(req, std::span<std::byte>{buf.get() + buffered, want},
                                          cfg.max_recv_timeouts);
        if (!rd.has_value()) {
            return std::unexpected(rd.error());
        }
        if (*rd == 0U) {
            // AUD-OTA-008: premature EOF indicates a truncated image.
            return std::unexpected(core::Error::invalid_size());
        }
        buffered += *rd;
        total_received += *rd;
    }

    std::optional<AppDescription> parsed_desc{};
    if (cfg.validate_image_header) {
        if (static_cast<std::uint8_t>(buf[0]) != ESP_IMAGE_HEADER_MAGIC) {
            return std::unexpected(errc::validate_failed);
        }

        const tls::boot::ImageHeader img_hdr = parse_image_header(buf.get());
        const storage::PartitionType check_type =
            (target.type() == storage::PartitionType::Bootloader)
                ? storage::PartitionType::Bootloader
                : storage::PartitionType::App;

        std::optional<AppDescription> local_desc{};
        if (check_type == storage::PartitionType::App) {
            constexpr std::size_t kAppDescOffset =
                sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t);
            const auto desc_res = AppDescription::from_bytes(std::span<const std::byte>{
                buf.get() + kAppDescOffset, AppDescription::kBinarySizeBytes});
            if (!desc_res.has_value()) {
                return std::unexpected(errc::validate_failed);
            }
            local_desc = *desc_res;
        }

        const AppDescription *spi_check_desc = local_desc.has_value() ? &(*local_desc) : nullptr;
        IDF_CPP_RETURN_IF_ERROR(check_image_validity(check_type, img_hdr, spi_check_desc));

        // H-09: pre-check eFuse secure_version BEFORE erasing a single flash sector.
        if constexpr (caps::kAntiRollbackEnabled) {
            if (local_desc.has_value() &&
                !esp_efuse_check_secure_version(local_desc->secure_version())) {
                return std::unexpected(errc::small_sec_ver);
            }
        }

        if (cfg.app_desc_validator.has_value() && local_desc.has_value()) {
            IDF_CPP_RETURN_IF_ERROR((*cfg.app_desc_validator)(*local_desc));
        }
        parsed_desc = local_desc;
    }

    auto session_res = OtaUpdateSession::begin(target, ErasePolicy::sequential());
    if (!session_res.has_value()) {
        return std::unexpected(session_res.error());
    }
    OtaUpdateSession session = std::move(*session_res);

    if (const auto wr = session.write(std::span<const std::byte>{buf.get(), buffered});
        !wr.has_value()) {
        (void)session.abort();
        return std::unexpected(wr.error());
    }
    if (cfg.progress_callback.has_value()) {
        (*cfg.progress_callback)(session.bytes_written(), total_len);
    }

    while (total_received < total_len) {
        const std::size_t rem = total_len - total_received;
        const std::size_t want = std::min(cfg.chunk_buffer_size, rem);
        const auto rd = recv_with_retries(req, std::span<std::byte>{buf.get(), want},
                                          cfg.max_recv_timeouts);
        if (!rd.has_value()) {
            (void)session.abort();
            return std::unexpected(rd.error());
        }
        if (*rd == 0U) {
            // AUD-OTA-008: abort session and return invalid_size() on premature EOF.
            (void)session.abort();
            return std::unexpected(core::Error::invalid_size());
        }
        total_received += *rd;

        if (const auto wr = session.write(std::span<const std::byte>{buf.get(), *rd});
            !wr.has_value()) {
            (void)session.abort();
            return std::unexpected(wr.error());
        }
        if (cfg.progress_callback.has_value()) {
            (*cfg.progress_callback)(session.bytes_written(), total_len);
        }
    }

    IDF_CPP_RETURN_IF_ERROR(session.end());

    bool boot_updated = false;
    if (cfg.set_boot_partition) {
        IDF_CPP_RETURN_IF_ERROR(set_boot_partition(target));
        boot_updated = true;
    }

    return OtaPushResult{
        .target_partition = target,
        .bytes_written = total_received,
        .app_description = parsed_desc,
        .boot_partition_updated = boot_updated,
    };
}

} // namespace idf_cpp::ota
