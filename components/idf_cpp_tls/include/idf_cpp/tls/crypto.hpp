#pragma once

/**
 * @file crypto.hpp
 * @brief Non-throwing span wrappers for esp_tls_crypto (SHA-1 and Base64 encoding).
 *
 * Isolates esp_tls_crypto.h in src/crypto.cpp. Zero heap allocation via sha1_into() and
 * overflow-checked buffer sizing for WebSocket/HTTP callers.
 */

#include <array>
#include <cstddef>
#include <limits>
#include <optional>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/tls/config.hpp"

namespace idf_cpp::tls::crypto {

IDF_CPP_EXPORT [[nodiscard]] core::Status sha1_into(
    std::span<const std::byte> input,
    std::span<std::byte, caps::kSha1DigestBytes> out) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<std::array<std::byte, caps::kSha1DigestBytes>> sha1(
    std::span<const std::byte> input) noexcept;

/// Returns exact buffer size in bytes (including trailing NUL) required for Base64 output, or nullopt on overflow.
IDF_CPP_EXPORT [[nodiscard]] constexpr std::optional<std::size_t> base64_encoded_buffer_size(
    std::size_t src_bytes) noexcept {
    constexpr std::size_t kMaxSafe =
        ((std::numeric_limits<std::size_t>::max() - 1U) / 4U) * 3U - 2U;
    if (src_bytes > kMaxSafe) {
        return std::nullopt;
    }
    return ((src_bytes + 2U) / 3U) * 4U + 1U;
}

/// Encodes `src` into NUL-terminated Base64 inside `dst`; returns written character count excluding NUL.
IDF_CPP_EXPORT [[nodiscard]] core::Result<std::size_t> base64_encode(
    std::span<const std::byte> src, std::span<char> dst) noexcept;

} // namespace idf_cpp::tls::crypto
