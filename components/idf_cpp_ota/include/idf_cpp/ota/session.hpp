#pragma once

/**
 * @file session.hpp
 * @brief Move-only RAII OTA partition write/resume session with TWDT-safe incremental erase default.
 */

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/storage/partition.hpp"

namespace idf_cpp::ota {

/// Flash erase strategy for `OtaUpdateSession::begin()` / `resume()`.
IDF_CPP_EXPORT enum class EraseMode : std::uint8_t {
    Sequential = 0,    ///< Erase 4 KB sectors incrementally during `write()` (TWDT-safe default).
    ExactSize = 1,     ///< Synchronously pre-erase exact `size_bytes()` upfront.
    FullPartition = 2, ///< Synchronously pre-erase whole partition upfront (TWDT risk on S0!).
};

/// Validated erase policy avoiding C sentinel `0` / `0xFFFFFFFF` bulk-erase footguns.
IDF_CPP_EXPORT class ErasePolicy final {
public:
    static constexpr std::size_t kSequentialSentinel = 0xFFFF'FFFEUL;
    static constexpr std::size_t kFullPartitionSentinel = 0xFFFF'FFFFUL;

    /// Defaults to TWDT-safe incremental sector erase (`ErasePolicy::sequential()`).
    constexpr ErasePolicy() noexcept = default;

    [[nodiscard]] static constexpr ErasePolicy sequential() noexcept {
        return ErasePolicy{EraseMode::Sequential, kSequentialSentinel};
    }

    /// Rejects `0` and sentinel values `>= 0xFFFFFFFE` with `Error::invalid_arg()`.
    [[nodiscard]] static constexpr core::Result<ErasePolicy>
    exact(std::size_t image_size_bytes) noexcept {
        if ((image_size_bytes == 0U) || (image_size_bytes >= kSequentialSentinel)) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return ErasePolicy{EraseMode::ExactSize, image_size_bytes};
    }

    /// Explicit opt-in for full-partition synchronous erase (`OTA_SIZE_UNKNOWN`).
    [[nodiscard]] static constexpr ErasePolicy full_partition() noexcept {
        return ErasePolicy{EraseMode::FullPartition, kFullPartitionSentinel};
    }

    [[nodiscard]] constexpr EraseMode mode() const noexcept { return mode_; }
    [[nodiscard]] constexpr std::size_t size_bytes() const noexcept { return size_bytes_; }

private:
    constexpr ErasePolicy(EraseMode mode, std::size_t size_bytes) noexcept
        : mode_(mode), size_bytes_(size_bytes) {}

    EraseMode mode_{EraseMode::Sequential};
    std::size_t size_bytes_{kSequentialSentinel};
};

/**
 * @brief Move-only RAII owner of an `esp_ota_handle_t` update session.
 *
 * Guarantees serialized access across tasks, cleanup of partial-begin erase failures, bootloader
 * offset restoration across `abort()`/`end()`/destruction, write-mode mixing rejection, and
 * single-consumption semantics on `end()` (never double-aborts after `end()` fails).
 */
IDF_CPP_EXPORT class [[nodiscard]] OtaUpdateSession final {
public:
    constexpr OtaUpdateSession() noexcept = default;

    OtaUpdateSession(const OtaUpdateSession &) = delete("OtaUpdateSession is move-only");
    OtaUpdateSession &operator=(const OtaUpdateSession &) = delete("OtaUpdateSession is move-only");

    OtaUpdateSession(OtaUpdateSession &&other) noexcept;
    OtaUpdateSession &operator=(OtaUpdateSession &&other) noexcept;
    ~OtaUpdateSession() noexcept;

    /// Begins an OTA session on `staging` (`Error::invalid_size()` if `ExactSize > staging.size()`).
    [[nodiscard]] static core::Result<OtaUpdateSession>
    begin(const storage::Partition &staging, ErasePolicy erase_policy = {}) noexcept;

    /// Resumes an interrupted OTA session on `staging` at byte offset `image_offset`.
    [[nodiscard]] static core::Result<OtaUpdateSession>
    resume(const storage::Partition &staging,
           std::size_t image_offset,
           ErasePolicy erase_policy = {}) noexcept;

    /// Sets a separate final destination partition prior to any write call.
    [[nodiscard]] core::Status
    set_final_partition(const storage::Partition &final_partition,
                        bool finalize_with_copy) noexcept;

    /// Sequentially writes `data` to staging; empty spans are a no-op (`Error::invalid_state()` after `write_with_offset()`).
    [[nodiscard]] core::Status write(std::span<const std::byte> data) noexcept;

    /**
     * @brief Writes non-contiguous `data` at partition byte `offset`.
     *
     * Requires `EraseMode::ExactSize` or `EraseMode::FullPartition` and rejects mixing with
     * sequential `write()` (`Error::invalid_state()`). Under Flash Encryption, both `offset` and
     * `data.size()` must be 16-byte aligned (`Error::invalid_arg()`), checked even for empty spans.
     */
    [[nodiscard]] core::Status
    write_with_offset(std::span<const std::byte> data, std::uint32_t offset) noexcept;

    /// Finalizes, validates, optionally copies staging->final, and unconditionally consumes handle.
    [[nodiscard]] core::Status end() noexcept;

    /// Aborts active session, frees internal C entry, and restores bootloader offset if altered.
    [[nodiscard]] core::Status abort() noexcept;

    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != 0U; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] constexpr bool is_sequential_erase() const noexcept { return sequential_erase_; }
    [[nodiscard]] constexpr std::size_t bytes_written() const noexcept { return bytes_written_; }
    [[nodiscard]] constexpr storage::Partition staging_partition() const noexcept {
        return staging_partition_;
    }
    [[nodiscard]] constexpr storage::Partition final_partition() const noexcept {
        return final_partition_;
    }

private:
    enum class WriteMode : std::uint8_t {
        None = 0U,
        Sequential = 1U,
        Offset = 2U,
    };

    void abort_quietly() noexcept;

    std::uint32_t handle_{0U};
    bool sequential_erase_{true};
    bool bootloader_offset_modified_{false};
    WriteMode write_mode_{WriteMode::None};
    std::uint32_t prev_bootloader_offset_{0U};
    std::size_t bytes_written_{0U};
    storage::Partition staging_partition_{};
    storage::Partition final_partition_{};
};

} // namespace idf_cpp::ota
