#pragma once

/**
 * @file https_ota.hpp
 * @brief C++26 pull-OTA configuration composing `http::HttpClientConfig` and move-only RAII `HttpsOtaClient`.
 */

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <utility>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/http/client.hpp"
#include "idf_cpp/ota/description.hpp"
#include "idf_cpp/storage/partition.hpp"

namespace idf_cpp::ota {

/// Memory allocation preference for HTTPS OTA scratch buffer (avoids `esp_heap_caps.h` leakage).
IDF_CPP_EXPORT enum class OtaBufferCap : std::uint8_t {
    Default = 0,
    InternalRam = 1,
    Spiram = 2,
};

/// Key/value HTTP request header applied prior to starting the OTA HTTP transaction.
IDF_CPP_EXPORT struct HttpHeader {
    core::zstring_view key{};
    core::zstring_view value{};
};

/// Step status returned by `HttpsOtaClient::perform()` avoiding boolean polarity traps.
IDF_CPP_EXPORT enum class OtaPerformStatus : std::uint8_t {
    InProgress = 0,
    Complete = 1,
};

/// Non-owning post-init HTTP client customization callback invoked after `headers` are applied.
IDF_CPP_EXPORT using HttpClientInitCallback = core::TaskCallback<core::Status(http::HttpClientView)>;

/**
 * @brief Move-only external decryption callback for `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB`.
 *
 * Receives encrypted chunk `ciphertext` and pre-allocated `plaintext_out` buffer of at least
 * `ciphertext.size()` bytes; returns decrypted byte count (`0..plaintext_out.size()`).
 * The adapter owns heap `malloc`/`free` cleanly without leaking on `0`-byte output or error.
 */
IDF_CPP_EXPORT using DecryptCallback = core::TaskCallback<
    core::Result<std::size_t>(std::span<const std::byte> ciphertext,
                              std::span<std::byte> plaintext_out)>;

/**
 * @brief Declaration-order pull-OTA configuration composing `http::HttpClientConfig`.
 *
 * `http.is_async` must remain `false` (`Error::invalid_arg()` otherwise). Credential buffers
 * inside `http` (`ca_cert`, `client_cert`, `PemOrDerPrivateKey::key`) must outlive handshake/session.
 */
IDF_CPP_EXPORT struct HttpsOtaConfig {
    http::HttpClientConfig http{};
    std::span<const HttpHeader> headers{};
    HttpClientInitCallback http_client_init_cb{};
    bool bulk_flash_erase{false};
    bool partial_http_download{false};
    int max_http_request_size{0};
    OtaBufferCap buffer_caps{OtaBufferCap::Default};
    bool ota_resumption{false};
    std::size_t ota_image_bytes_written{0U};
    std::uint16_t enc_img_header_size{0U};
    std::optional<storage::Partition> staging_partition{};
    std::optional<storage::Partition> final_partition{};
    bool finalize_with_copy{false};
};

/**
 * @brief Move-only RAII pull-OTA client wrapping `esp_https_ota_handle_t`.
 *
 * Uses heap-pinned Pimpl `Impl` so move operations never relocate active `user_data` or
 * `decrypt_cb` context pointers. Mitigates `staging == final` NULL dereference, `finalize_with_copy`
 * boot switch mismatch, `get_bootloader_img_desc()` 176 B stack overflow, double header flash
 * reads, and `is_complete_data_received(NULL)`.
 */
IDF_CPP_EXPORT class [[nodiscard]] HttpsOtaClient final {
public:
    constexpr HttpsOtaClient() noexcept = default;

    HttpsOtaClient(const HttpsOtaClient &) = delete("HttpsOtaClient is move-only");
    HttpsOtaClient &operator=(const HttpsOtaClient &) = delete("HttpsOtaClient is move-only");

    HttpsOtaClient(HttpsOtaClient &&) noexcept = default;
    HttpsOtaClient &operator=(HttpsOtaClient &&) noexcept = default;
    ~HttpsOtaClient() noexcept = default;

    /// One-shot pull OTA using `begin()` -> `perform()` loop -> `finish()`. Caller must reboot separately.
    [[nodiscard]] static core::Status
    upgrade(HttpsOtaConfig config, DecryptCallback decrypt_cb = {}) noexcept;

    /// Connects to HTTP(S) server and prepares staging/final OTA state without bulk-erasing unless requested.
    [[nodiscard]] static core::Result<HttpsOtaClient>
    begin(HttpsOtaConfig config, DecryptCallback decrypt_cb = {}) noexcept;

    /// Fetches app descriptor prior to `perform()`; cached safely across calls (`Error::not_supported()` on Bootloader/Decrypt).
    [[nodiscard]] core::Result<AppDescription> get_img_desc() noexcept;

    /// Fetches bootloader descriptor prior to `perform()` only when target partition is `Bootloader` (prevents 176 B stack overflow).
    [[nodiscard]] core::Result<BootloaderDescription> get_bootloader_img_desc() noexcept;

    /// Executes one HTTP read + flash write chunk; returns `InProgress` until `Complete`.
    [[nodiscard]] core::Result<OtaPerformStatus> perform() noexcept;

    /// Returns `true` iff full payload expected by HTTP response has been downloaded (safe `false` when invalid).
    [[nodiscard]] bool is_complete_data_received() const noexcept;

    /// Returns total image payload bytes read so far (`Error::invalid_state()` before first `perform()`).
    [[nodiscard]] core::Result<std::size_t> image_len_read() const noexcept;

    /// Returns total image size if server supplied `Content-Length`, or `std::nullopt` for chunked encoding.
    [[nodiscard]] core::Result<std::optional<std::size_t>> image_size() const noexcept;

    /// Returns last HTTP response status code after `begin()`.
    [[nodiscard]] core::Result<int> status_code() const noexcept;

    /// Validates written image, closes connection, updates boot partition (including `final` when copied), and unconditionally consumes session.
    [[nodiscard]] core::Status finish() noexcept;

    /// Aborts active HTTPS OTA session, closes HTTP client, frees resources, and leaves boot slot untouched.
    [[nodiscard]] core::Status abort() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return impl_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

private:
    struct Impl;
    struct ImplDeleter {
        void operator()(Impl *ptr) const noexcept;
    };

    explicit HttpsOtaClient(std::unique_ptr<Impl, ImplDeleter> impl) noexcept
        : impl_(std::move(impl)) {}

    std::unique_ptr<Impl, ImplDeleter> impl_{nullptr};
};

} // namespace idf_cpp::ota
