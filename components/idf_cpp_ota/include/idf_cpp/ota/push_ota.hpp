#pragma once

/**
 * @file push_ota.hpp
 * @brief Synchronous HTTP push-OTA receiver over `idf_cpp::http::HttpRequest`.
 *
 * Pre-flights `target != running`, `PendingVerify`, and `content_len`, buffers the first 288-byte
 * image header in internal RAM to validate `0xE9`, chip ID/revision, SPI flash mode, eFuse
 * `secure_version`, and optional `app_desc_validator` **before erasing a single flash sector**,
 * streams chunks via `ErasePolicy::sequential()`, and returns `OtaPushResult` without rebooting.
 */

#include <cstddef>
#include <optional>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/http/server.hpp"
#include "idf_cpp/ota/description.hpp"
#include "idf_cpp/storage/partition.hpp"

namespace idf_cpp::ota {

IDF_CPP_EXPORT inline constexpr std::size_t kMinAppImageHeaderBytes = 288U;
IDF_CPP_EXPORT inline constexpr std::size_t kMinPushOtaChunkBufferBytes = 1024U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxPushOtaChunkBufferBytes = 4096U;

/// Declaration-order designated-initializer configuration for `receive_push_ota()`.
IDF_CPP_EXPORT struct PushOtaConfig {
    /// Target passive OTA partition; `std::nullopt` selects `BootPartitionInfo::next_update_partition()`.
    std::optional<storage::Partition> target_partition{};
    /// Upper size guard in bytes (`0` disables extra limit beyond target partition size).
    std::size_t max_image_size{0U};
    /// Internal-RAM (`MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT`) scratch size; must lie in `[1024, 4096]`.
    std::size_t chunk_buffer_size{kMaxPushOtaChunkBufferBytes};
    /// Transient `Error::timeout()` retries per `req.recv()` call before aborting.
    std::size_t max_recv_timeouts{3U};
    /// Validates first 288 B (`0xE9` + `check_image_validity` + anti-rollback `secure_version`) before flash erase.
    bool validate_image_header{true};
    /// Calls `set_boot_partition(target)` after `OtaUpdateSession::end()` succeeds.
    bool set_boot_partition{true};
    /// Non-owning pre-erase app descriptor validator (must outlive `receive_push_ota()`).
    std::optional<core::FunctionRef<core::Status(const AppDescription &) const>>
        app_desc_validator{};
    /// Non-owning progress observer invoked after each flushed chunk (must outlive `receive_push_ota()`).
    std::optional<core::FunctionRef<void(std::size_t bytes_written, std::size_t total_bytes) const>>
        progress_callback{};
};

/// Result returned on push-OTA commit so caller sends HTTP `200 OK` prior to deferred `esp_restart()`.
IDF_CPP_EXPORT struct OtaPushResult {
    storage::Partition target_partition{};
    std::size_t bytes_written{0U};
    /// Engaged iff `PushOtaConfig::validate_image_header` parsed a valid `AppDescription`.
    std::optional<AppDescription> app_description{};
    bool boot_partition_updated{false};
};

/**
 * @brief Streams an HTTP push-OTA payload from `req` into flash using incremental erase.
 *
 * Pre-flight rejects invalid requests, `chunk_buffer_size` outside `[1024, 4096]`, `PendingVerify`
 * ONLY when `BootPartitionInfo::partition_state(running)` returns `Ok(PendingVerify)`,
 * `target == running` (`errc::partition_conflict`), and `content_len` `< 288` or exceeding limits
 * (`Error::invalid_size()`). Aborts the session and returns `Error::invalid_size()` on premature
 * EOF. Never calls `esp_restart()` and never sends an HTTP response itself.
 */
IDF_CPP_EXPORT [[nodiscard]] core::Result<OtaPushResult>
receive_push_ota(http::HttpRequest req, const PushOtaConfig &cfg = {}) noexcept;

} // namespace idf_cpp::ota
