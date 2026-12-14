#pragma once

/**
 * @file error.hpp
 * @brief Strongly-typed PSA Crypto, RSA-DS, and NVS security error domains for idf_cpp::sec.
 *
 * Provides PsaCode / PsaError / PsaResult<T> / PsaStatus with bidirectional conversion to
 * idf_cpp::core::Error via DomainErrorConvertible without leaking psa/crypto.h or esp_ds_err.h.
 */

#include <cstdint>
#include <expected>
#include <type_traits>
#include <utility>

#include "esp_err.h"

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::sec {

/// Strongly-typed PSA Crypto status codes matching psa_status_t values in psa/crypto_values.h.
IDF_CPP_EXPORT enum class PsaCode : int32_t {
    Ok = 0,
    GenericError = -132,
    NotPermitted = -133,
    NotSupported = -134,
    InvalidArgument = -135,
    InvalidHandle = -136,
    BadState = -137,
    BufferTooSmall = -138,
    AlreadyExists = -139,
    DoesNotExist = -140,
    InsufficientMemory = -141,
    InsufficientStorage = -142,
    InsufficientData = -143,
    ServiceFailure = -144,
    CommunicationFailure = -145,
    StorageFailure = -146,
    HardwareFailure = -147,
    InsufficientEntropy = -148,
    InvalidSignature = -149,
    InvalidPadding = -150,
    CorruptionDetected = -151,
    DataCorrupt = -152,
    DataInvalid = -153,
};

/**
 * @brief Trivially-copyable PSA Crypto error wrapper satisfying core::DomainErrorConvertible.
 *
 * Non-convertible to bool so PsaError cannot be accidentally evaluated in boolean contexts.
 */
IDF_CPP_EXPORT class [[nodiscard]] PsaError final {
public:
    constexpr PsaError() noexcept = default;
    constexpr explicit PsaError(int32_t raw_status) noexcept : status_(raw_status) {}
    constexpr PsaError(PsaCode code) noexcept : status_(static_cast<int32_t>(code)) {}

    [[nodiscard]] static constexpr PsaError ok() noexcept { return PsaError{PsaCode::Ok}; }
    [[nodiscard]] static constexpr PsaError from_raw(int32_t raw_status) noexcept {
        return PsaError{raw_status};
    }

    [[nodiscard]] constexpr int32_t raw() const noexcept { return status_; }
    [[nodiscard]] constexpr PsaCode code() const noexcept {
        return static_cast<PsaCode>(status_);
    }
    [[nodiscard]] constexpr bool is_ok() const noexcept { return status_ == 0; }

    /// Converts PSA error status into a human-readable static string literal.
    [[nodiscard]] const char *name() const noexcept;

    /// Maps PSA error status to an idf_cpp::core::Error preserving domain semantics.
    [[nodiscard]] core::Error to_error() const noexcept;

    constexpr bool operator==(const PsaError &) const noexcept = default;

private:
    int32_t status_{0};
};

static_assert(!std::is_convertible_v<PsaError, bool>,
              "PsaError must not be implicitly or explicitly convertible to bool");
static_assert(std::is_trivially_copyable_v<PsaError>);
static_assert(core::DomainErrorConvertible<PsaError>);

IDF_CPP_EXPORT template <typename T>
using PsaResult = std::expected<T, PsaError>;

IDF_CPP_EXPORT using PsaStatus = std::expected<void, PsaError>;

IDF_CPP_EXPORT [[nodiscard]] constexpr PsaStatus make_psa_status(int32_t raw_status) noexcept {
    if (raw_status == 0) {
        return {};
    }
    return std::unexpected(PsaError::from_raw(raw_status));
}

IDF_CPP_EXPORT [[nodiscard]] inline core::Error to_idf_error(PsaError err) noexcept {
    return err.to_error();
}

IDF_CPP_EXPORT template <typename T>
[[nodiscard]] core::Result<T> to_idf_result(PsaResult<T> result) noexcept {
    if (result.has_value()) {
        return std::move(*result);
    }
    return std::unexpected(result.error().to_error());
}

IDF_CPP_EXPORT [[nodiscard]] inline core::Status to_idf_result(PsaStatus status) noexcept {
    if (status.has_value()) {
        return {};
    }
    return std::unexpected(status.error().to_error());
}

/// Hardware RSA Digital Signature peripheral error constants matching esp_ds_err.h.
IDF_CPP_EXPORT inline constexpr esp_err_t kErrDsHmacFail = ESP_ERR_HW_CRYPTO_BASE + 0x01;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrDsInvalidKey = ESP_ERR_HW_CRYPTO_BASE + 0x02;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrDsInvalidDigest = ESP_ERR_HW_CRYPTO_BASE + 0x04;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrDsInvalidPadding = ESP_ERR_HW_CRYPTO_BASE + 0x05;

/// NVS security provider error constants matching nvs_sec_provider.h.
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecBase = 0xF000;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecHmacKeyNotFound = kErrNvsSecBase + 0x01;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecHmacKeyBlkUsed = kErrNvsSecBase + 0x02;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecHmacKeyGenFail = kErrNvsSecBase + 0x03;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecHmacXtsDerivFail = kErrNvsSecBase + 0x04;

IDF_CPP_EXPORT [[nodiscard]] constexpr bool is_ds_error(esp_err_t err) noexcept {
    return (err == kErrDsHmacFail) || (err == kErrDsInvalidKey) ||
           (err == kErrDsInvalidDigest) || (err == kErrDsInvalidPadding);
}

IDF_CPP_EXPORT [[nodiscard]] constexpr bool is_nvs_sec_error(esp_err_t err) noexcept {
    return (err >= kErrNvsSecHmacKeyNotFound) && (err <= kErrNvsSecHmacXtsDerivFail);
}

} // namespace idf_cpp::sec
