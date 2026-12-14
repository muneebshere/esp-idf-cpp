#include "idf_cpp/sec/error.hpp"

#include <cstdint>
#include <type_traits>
#include <utility>

#include "esp_ds_err.h"
#include "esp_err.h"
#include "nvs_sec_provider.h"
#include "psa/crypto.h"
#include "soc/soc_caps.h"

namespace idf_cpp::sec {

static_assert(sizeof(PsaError) == sizeof(int32_t));
static_assert(std::is_same_v<psa_status_t, int32_t>);

static_assert(std::to_underlying(PsaCode::Ok) == PSA_SUCCESS);
static_assert(std::to_underlying(PsaCode::GenericError) == PSA_ERROR_GENERIC_ERROR);
static_assert(std::to_underlying(PsaCode::NotPermitted) == PSA_ERROR_NOT_PERMITTED);
static_assert(std::to_underlying(PsaCode::NotSupported) == PSA_ERROR_NOT_SUPPORTED);
static_assert(std::to_underlying(PsaCode::InvalidArgument) == PSA_ERROR_INVALID_ARGUMENT);
static_assert(std::to_underlying(PsaCode::InvalidHandle) == PSA_ERROR_INVALID_HANDLE);
static_assert(std::to_underlying(PsaCode::BadState) == PSA_ERROR_BAD_STATE);
static_assert(std::to_underlying(PsaCode::BufferTooSmall) == PSA_ERROR_BUFFER_TOO_SMALL);
static_assert(std::to_underlying(PsaCode::AlreadyExists) == PSA_ERROR_ALREADY_EXISTS);
static_assert(std::to_underlying(PsaCode::DoesNotExist) == PSA_ERROR_DOES_NOT_EXIST);
static_assert(std::to_underlying(PsaCode::InsufficientMemory) == PSA_ERROR_INSUFFICIENT_MEMORY);
static_assert(std::to_underlying(PsaCode::InsufficientStorage) == PSA_ERROR_INSUFFICIENT_STORAGE);
static_assert(std::to_underlying(PsaCode::InsufficientData) == PSA_ERROR_INSUFFICIENT_DATA);
static_assert(std::to_underlying(PsaCode::ServiceFailure) == PSA_ERROR_SERVICE_FAILURE);
static_assert(std::to_underlying(PsaCode::CommunicationFailure) == PSA_ERROR_COMMUNICATION_FAILURE);
static_assert(std::to_underlying(PsaCode::StorageFailure) == PSA_ERROR_STORAGE_FAILURE);
static_assert(std::to_underlying(PsaCode::HardwareFailure) == PSA_ERROR_HARDWARE_FAILURE);
static_assert(std::to_underlying(PsaCode::InvalidSignature) == PSA_ERROR_INVALID_SIGNATURE);
static_assert(std::to_underlying(PsaCode::InvalidPadding) == PSA_ERROR_INVALID_PADDING);
static_assert(std::to_underlying(PsaCode::CorruptionDetected) == PSA_ERROR_CORRUPTION_DETECTED);
static_assert(std::to_underlying(PsaCode::InsufficientEntropy) == PSA_ERROR_INSUFFICIENT_ENTROPY);
static_assert(std::to_underlying(PsaCode::DataCorrupt) == PSA_ERROR_DATA_CORRUPT);
static_assert(std::to_underlying(PsaCode::DataInvalid) == PSA_ERROR_DATA_INVALID);

static_assert(kErrDsHmacFail == ESP_ERR_HW_CRYPTO_DS_HMAC_FAIL);
static_assert(kErrDsInvalidKey == ESP_ERR_HW_CRYPTO_DS_INVALID_KEY);
static_assert(kErrDsInvalidDigest == ESP_ERR_HW_CRYPTO_DS_INVALID_DIGEST);
static_assert(kErrDsInvalidPadding == ESP_ERR_HW_CRYPTO_DS_INVALID_PADDING);

static_assert(kErrNvsSecBase == ESP_ERR_NVS_SEC_BASE);
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
static_assert(kErrNvsSecHmacKeyNotFound == ESP_ERR_NVS_SEC_HMAC_KEY_NOT_FOUND);
static_assert(kErrNvsSecHmacKeyBlkUsed == ESP_ERR_NVS_SEC_HMAC_KEY_BLK_ALREADY_USED);
static_assert(kErrNvsSecHmacKeyGenFail == ESP_ERR_NVS_SEC_HMAC_KEY_GENERATION_FAILED);
static_assert(kErrNvsSecHmacXtsDerivFail == ESP_ERR_NVS_SEC_HMAC_XTS_KEYS_DERIV_FAILED);
#endif

const char *PsaError::name() const noexcept {
    switch (code()) {
    case PsaCode::Ok:
        return "PSA_SUCCESS";
    case PsaCode::GenericError:
        return "PSA_ERROR_GENERIC_ERROR";
    case PsaCode::NotPermitted:
        return "PSA_ERROR_NOT_PERMITTED";
    case PsaCode::NotSupported:
        return "PSA_ERROR_NOT_SUPPORTED";
    case PsaCode::InvalidArgument:
        return "PSA_ERROR_INVALID_ARGUMENT";
    case PsaCode::InvalidHandle:
        return "PSA_ERROR_INVALID_HANDLE";
    case PsaCode::BadState:
        return "PSA_ERROR_BAD_STATE";
    case PsaCode::BufferTooSmall:
        return "PSA_ERROR_BUFFER_TOO_SMALL";
    case PsaCode::AlreadyExists:
        return "PSA_ERROR_ALREADY_EXISTS";
    case PsaCode::DoesNotExist:
        return "PSA_ERROR_DOES_NOT_EXIST";
    case PsaCode::InsufficientMemory:
        return "PSA_ERROR_INSUFFICIENT_MEMORY";
    case PsaCode::InsufficientStorage:
        return "PSA_ERROR_INSUFFICIENT_STORAGE";
    case PsaCode::InsufficientData:
        return "PSA_ERROR_INSUFFICIENT_DATA";
    case PsaCode::ServiceFailure:
        return "PSA_ERROR_SERVICE_FAILURE";
    case PsaCode::CommunicationFailure:
        return "PSA_ERROR_COMMUNICATION_FAILURE";
    case PsaCode::StorageFailure:
        return "PSA_ERROR_STORAGE_FAILURE";
    case PsaCode::HardwareFailure:
        return "PSA_ERROR_HARDWARE_FAILURE";
    case PsaCode::InvalidSignature:
        return "PSA_ERROR_INVALID_SIGNATURE";
    case PsaCode::InvalidPadding:
        return "PSA_ERROR_INVALID_PADDING";
    case PsaCode::CorruptionDetected:
        return "PSA_ERROR_CORRUPTION_DETECTED";
    case PsaCode::InsufficientEntropy:
        return "PSA_ERROR_INSUFFICIENT_ENTROPY";
    case PsaCode::DataCorrupt:
        return "PSA_ERROR_DATA_CORRUPT";
    case PsaCode::DataInvalid:
        return "PSA_ERROR_DATA_INVALID";
    default:
        return "PSA_ERROR_UNKNOWN";
    }
}

core::Error PsaError::to_error() const noexcept {
    switch (code()) {
    case PsaCode::Ok:
        return core::Error::ok();
    case PsaCode::NotSupported:
        return core::Error::not_supported();
    case PsaCode::NotPermitted:
        return core::Error::not_allowed();
    case PsaCode::InvalidArgument:
        return core::Error::invalid_arg();
    case PsaCode::InvalidHandle:
    case PsaCode::BadState:
        return core::Error::invalid_state();
    case PsaCode::BufferTooSmall:
    case PsaCode::InsufficientData:
        return core::Error::invalid_size();
    case PsaCode::DoesNotExist:
        return core::Error::not_found();
    case PsaCode::InsufficientMemory:
    case PsaCode::InsufficientStorage:
        return core::Error::no_mem();
    case PsaCode::InvalidSignature:
        return core::Error::invalid_mac();
    case PsaCode::InvalidPadding:
    case PsaCode::DataInvalid:
        return core::Error::invalid_response();
    case PsaCode::CorruptionDetected:
    case PsaCode::DataCorrupt:
        return core::Error::invalid_crc();
    case PsaCode::GenericError:
    case PsaCode::AlreadyExists:
    case PsaCode::ServiceFailure:
    case PsaCode::CommunicationFailure:
    case PsaCode::StorageFailure:
    case PsaCode::HardwareFailure:
    case PsaCode::InsufficientEntropy:
    default:
        return core::Error::fail();
    }
}

} // namespace idf_cpp::sec
