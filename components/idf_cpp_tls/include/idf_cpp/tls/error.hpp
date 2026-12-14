#pragma once

/**
 * @file error.hpp
 * @brief TLS error codes, last-error capture, and non-blocking I/O result types.
 *
 * Isolates MbedTLS and esp_tls_errors.h completely inside src/<unit>.cpp (AUD-L3L4-003).
 * Exact numeric parity with ESP-IDF constants is enforced via static_assert in src/error.cpp.
 */

#include <cstddef>
#include <cstdint>
#include <expected>
#include <type_traits>

#include "esp_err.h"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::tls::errc {

IDF_CPP_EXPORT inline constexpr esp_err_t kEspTlsErrBase = 0x8000;

IDF_CPP_EXPORT inline constexpr esp_err_t kCannotResolveHostname = kEspTlsErrBase + 0x01;
IDF_CPP_EXPORT inline constexpr esp_err_t kCannotCreateSocket = kEspTlsErrBase + 0x02;
IDF_CPP_EXPORT inline constexpr esp_err_t kUnsupportedProtocolFamily = kEspTlsErrBase + 0x03;
IDF_CPP_EXPORT inline constexpr esp_err_t kFailedConnectToHost = kEspTlsErrBase + 0x04;
IDF_CPP_EXPORT inline constexpr esp_err_t kSocketSetoptFailed = kEspTlsErrBase + 0x05;
IDF_CPP_EXPORT inline constexpr esp_err_t kConnectionTimeout = kEspTlsErrBase + 0x06;
IDF_CPP_EXPORT inline constexpr esp_err_t kSeFailed = kEspTlsErrBase + 0x07;
IDF_CPP_EXPORT inline constexpr esp_err_t kTcpClosedFin = kEspTlsErrBase + 0x08;
IDF_CPP_EXPORT inline constexpr esp_err_t kServerHandshakeTimeout = kEspTlsErrBase + 0x09;

IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsCertPartlyOk = kEspTlsErrBase + 0x10;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsCtrDrbgSeedFailed = kEspTlsErrBase + 0x11;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslSetHostnameFailed = kEspTlsErrBase + 0x12;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslConfigDefaultsFailed = kEspTlsErrBase + 0x13;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslConfAlpnProtocolsFailed = kEspTlsErrBase + 0x14;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsX509CrtParseFailed = kEspTlsErrBase + 0x15;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslConfOwnCertFailed = kEspTlsErrBase + 0x16;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslSetupFailed = kEspTlsErrBase + 0x17;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslWriteFailed = kEspTlsErrBase + 0x18;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsPkParseKeyFailed = kEspTlsErrBase + 0x19;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslHandshakeFailed = kEspTlsErrBase + 0x1A;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslConfPskFailed = kEspTlsErrBase + 0x1B;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslTicketSetupFailed = kEspTlsErrBase + 0x1C;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslReadFailed = kEspTlsErrBase + 0x1D;

IDF_CPP_EXPORT inline constexpr esp_err_t kImageErrBase = 0x2000;
IDF_CPP_EXPORT inline constexpr esp_err_t kImageFlashFail = kImageErrBase + 0x01;
IDF_CPP_EXPORT inline constexpr esp_err_t kImageInvalid = kImageErrBase + 0x02;

} // namespace idf_cpp::tls::errc

namespace idf_cpp::tls {

/// Origin subsystem for captured TLS diagnostics (mirrors esp_tls_error_type_t without MbedTLS headers).
IDF_CPP_EXPORT enum class TlsErrorType : std::uint8_t {
    Unknown = 0,
    System,
    Mbedtls,
    MbedtlsCertFlags,
    Esp,
    CustomStack,
    CustomStackCertFlags,
};

/**
 * @brief Preserves ESP-IDF error, underlying TLS stack code, X.509 verify flags, and socket errno.
 *
 * Satisfies idf_cpp::core::DomainErrorConvertible. Failure returns guarantee `esp_err != ESP_OK`
 * (`ESP_FAIL` fallback when upstream ESP-TLS omits event-tracker capture). Intentionally NOT
 * convertible to `bool`; inspect via `is_ok()` / `is_error()`.
 */
IDF_CPP_EXPORT struct TlsLastError {
    esp_err_t esp_err{ESP_OK};
    int tls_stack_err{0};
    int cert_verify_flags{0};
    int sock_errno{0};
    TlsErrorType source{TlsErrorType::Unknown};

    [[nodiscard]] constexpr bool is_ok() const noexcept { return esp_err == ESP_OK; }
    [[nodiscard]] constexpr bool is_error() const noexcept { return esp_err != ESP_OK; }

    [[nodiscard]] constexpr idf_cpp::core::Error to_error() const noexcept {
        const auto status = idf_cpp::core::make_status(esp_err);
        return status ? idf_cpp::core::Error::ok() : status.error();
    }

    [[nodiscard]] friend constexpr bool operator==(const TlsLastError&,
                                                   const TlsLastError&) noexcept = default;
};

static_assert(!std::is_convertible_v<TlsLastError, bool>,
              "TlsLastError must not be convertible to bool");
static_assert(std::is_trivially_copyable_v<TlsLastError>);
static_assert(idf_cpp::core::DomainErrorConvertible<TlsLastError>);

IDF_CPP_EXPORT template <typename T>
using TlsResult = std::expected<T, TlsLastError>;

IDF_CPP_EXPORT using TlsStatus = std::expected<void, TlsLastError>;

/// Non-blocking TLS I/O outcome separating EOF and WANT_READ/WANT_WRITE from fatal errors.
IDF_CPP_EXPORT enum class IoStatus : std::uint8_t {
    Ok = 0,
    Eof,
    WantRead,
    WantWrite,
    Timeout,
};

IDF_CPP_EXPORT struct IoResult {
    IoStatus status{IoStatus::Ok};
    std::size_t bytes{0U};

    [[nodiscard]] constexpr bool transferred() const noexcept { return status == IoStatus::Ok; }
    [[nodiscard]] constexpr bool would_block() const noexcept {
        return status == IoStatus::WantRead || status == IoStatus::WantWrite;
    }
    [[nodiscard]] constexpr bool is_eof() const noexcept { return status == IoStatus::Eof; }
    [[nodiscard]] constexpr bool timed_out() const noexcept { return status == IoStatus::Timeout; }

    [[nodiscard]] friend constexpr bool operator==(const IoResult&,
                                                   const IoResult&) noexcept = default;
};

} // namespace idf_cpp::tls
