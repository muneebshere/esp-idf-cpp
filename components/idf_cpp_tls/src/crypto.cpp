#include "idf_cpp/tls/crypto.hpp"

#include <array>
#include <cstddef>

#include "esp_err.h"
#include "esp_tls_crypto.h"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "sdkconfig.h"
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
#include "mbedtls/base64.h"
#include "mbedtls/error.h"
#endif

namespace idf_cpp::tls::crypto {

#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
static_assert(MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL == -0x008A);
#endif

namespace {

constexpr unsigned char kEmptyDummyByte = 0U;

} // namespace

core::Status sha1_into(std::span<const std::byte> input,
                       std::span<std::byte, caps::kSha1DigestBytes> out) noexcept {
    if constexpr (!caps::kCryptoSha1Enabled) {
        (void)input;
        (void)out;
        return std::unexpected(core::Error::not_supported());
    } else {
        if (!input.empty() && input.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (out.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
            return std::unexpected(psa_st.error().to_error());
        }

        const unsigned char* in_ptr =
            input.empty() ? &kEmptyDummyByte
                          : reinterpret_cast<const unsigned char*>(input.data());
        const int rc = esp_crypto_sha1(
            in_ptr, input.size(), reinterpret_cast<unsigned char*>(out.data()));
        if (rc == 0) {
            return {};
        }
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
        if (rc == MBEDTLS_ERR_PLATFORM_FEATURE_UNSUPPORTED) {
            return std::unexpected(core::Error::not_supported());
        }
#endif
        if (rc == ESP_ERR_NOT_SUPPORTED) {
            return std::unexpected(core::Error::not_supported());
        }
        return std::unexpected(core::Error::fail());
    }
}

core::Result<std::array<std::byte, caps::kSha1DigestBytes>> sha1(
    std::span<const std::byte> input) noexcept {
    std::array<std::byte, caps::kSha1DigestBytes> digest{};
    IDF_CPP_RETURN_IF_ERROR(sha1_into(input, digest));
    return digest;
}

core::Result<std::size_t> base64_encode(std::span<const std::byte> src,
                                        std::span<char> dst) noexcept {
    const auto required = base64_encoded_buffer_size(src.size());
    if (!required.has_value()) {
        return std::unexpected(core::Error::invalid_size());
    }
    if (!src.empty() && src.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (dst.size() < *required || dst.data() == nullptr) {
        return std::unexpected(core::Error::invalid_size());
    }

    const unsigned char* src_ptr =
        src.empty() ? &kEmptyDummyByte : reinterpret_cast<const unsigned char*>(src.data());
    std::size_t olen = 0U;
    const int rc = esp_crypto_base64_encode(
        reinterpret_cast<unsigned char*>(dst.data()), dst.size(), &olen, src_ptr, src.size());
    if (rc == 0) {
        return olen;
    }
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
    if (rc == MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL) {
        return std::unexpected(core::Error::invalid_size());
    }
#else
    if (rc == ESP_ERR_INVALID_SIZE || rc == -0x008A || rc == -0x002A) {
        return std::unexpected(core::Error::invalid_size());
    }
#endif
    if (rc == ESP_ERR_NOT_SUPPORTED) {
        return std::unexpected(core::Error::not_supported());
    }
    return std::unexpected(core::Error::fail());
}

} // namespace idf_cpp::tls::crypto
