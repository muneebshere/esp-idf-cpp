#include "idf_cpp/tls/error.hpp"

#include <type_traits>
#include <utility>

#include "esp_image_format.h"
#include "esp_tls.h"
#include "esp_tls_errors.h"
#include "sdkconfig.h"

namespace idf_cpp::tls {

// Parity assertions vs esp_tls_errors.h & esp_image_format.h (AUD-L3L4-003)
static_assert(errc::kEspTlsErrBase == ESP_ERR_ESP_TLS_BASE);
static_assert(errc::kCannotResolveHostname == ESP_ERR_ESP_TLS_CANNOT_RESOLVE_HOSTNAME);
static_assert(errc::kCannotCreateSocket == ESP_ERR_ESP_TLS_CANNOT_CREATE_SOCKET);
static_assert(errc::kUnsupportedProtocolFamily == ESP_ERR_ESP_TLS_UNSUPPORTED_PROTOCOL_FAMILY);
static_assert(errc::kFailedConnectToHost == ESP_ERR_ESP_TLS_FAILED_CONNECT_TO_HOST);
static_assert(errc::kSocketSetoptFailed == ESP_ERR_ESP_TLS_SOCKET_SETOPT_FAILED);
static_assert(errc::kConnectionTimeout == ESP_ERR_ESP_TLS_CONNECTION_TIMEOUT);
static_assert(errc::kSeFailed == ESP_ERR_ESP_TLS_SE_FAILED);
static_assert(errc::kTcpClosedFin == ESP_ERR_ESP_TLS_TCP_CLOSED_FIN);
static_assert(errc::kServerHandshakeTimeout == ESP_ERR_ESP_TLS_SERVER_HANDSHAKE_TIMEOUT);

static_assert(errc::kMbedtlsCertPartlyOk == ESP_ERR_MBEDTLS_CERT_PARTLY_OK);
static_assert(errc::kMbedtlsCtrDrbgSeedFailed == ESP_ERR_MBEDTLS_CTR_DRBG_SEED_FAILED);
static_assert(errc::kMbedtlsSslSetHostnameFailed == ESP_ERR_MBEDTLS_SSL_SET_HOSTNAME_FAILED);
static_assert(errc::kMbedtlsSslConfigDefaultsFailed == ESP_ERR_MBEDTLS_SSL_CONFIG_DEFAULTS_FAILED);
static_assert(errc::kMbedtlsSslConfAlpnProtocolsFailed ==
              ESP_ERR_MBEDTLS_SSL_CONF_ALPN_PROTOCOLS_FAILED);
static_assert(errc::kMbedtlsX509CrtParseFailed == ESP_ERR_MBEDTLS_X509_CRT_PARSE_FAILED);
static_assert(errc::kMbedtlsSslConfOwnCertFailed == ESP_ERR_MBEDTLS_SSL_CONF_OWN_CERT_FAILED);
static_assert(errc::kMbedtlsSslSetupFailed == ESP_ERR_MBEDTLS_SSL_SETUP_FAILED);
static_assert(errc::kMbedtlsSslWriteFailed == ESP_ERR_MBEDTLS_SSL_WRITE_FAILED);
static_assert(errc::kMbedtlsPkParseKeyFailed == ESP_ERR_MBEDTLS_PK_PARSE_KEY_FAILED);
static_assert(errc::kMbedtlsSslHandshakeFailed == ESP_ERR_MBEDTLS_SSL_HANDSHAKE_FAILED);
static_assert(errc::kMbedtlsSslConfPskFailed == ESP_ERR_MBEDTLS_SSL_CONF_PSK_FAILED);
static_assert(errc::kMbedtlsSslTicketSetupFailed == ESP_ERR_MBEDTLS_SSL_TICKET_SETUP_FAILED);
static_assert(errc::kMbedtlsSslReadFailed == ESP_ERR_MBEDTLS_SSL_READ_FAILED);

static_assert(errc::kImageErrBase == ESP_ERR_IMAGE_BASE);
static_assert(errc::kImageFlashFail == ESP_ERR_IMAGE_FLASH_FAIL);
static_assert(errc::kImageInvalid == ESP_ERR_IMAGE_INVALID);

static_assert(std::to_underlying(TlsErrorType::Unknown) == ESP_TLS_ERR_TYPE_UNKNOWN);
static_assert(std::to_underlying(TlsErrorType::System) == ESP_TLS_ERR_TYPE_SYSTEM);
static_assert(std::to_underlying(TlsErrorType::Mbedtls) == ESP_TLS_ERR_TYPE_MBEDTLS);
static_assert(std::to_underlying(TlsErrorType::MbedtlsCertFlags) ==
              ESP_TLS_ERR_TYPE_MBEDTLS_CERT_FLAGS);
static_assert(std::to_underlying(TlsErrorType::Esp) == ESP_TLS_ERR_TYPE_ESP);
static_assert(std::to_underlying(TlsErrorType::CustomStack) == ESP_TLS_ERR_TYPE_CUSTOM_STACK);
static_assert(std::to_underlying(TlsErrorType::CustomStackCertFlags) ==
              ESP_TLS_ERR_TYPE_CUSTOM_STACK_CERT_FLAGS);

static_assert(std::is_trivially_copyable_v<TlsLastError>);
static_assert(!std::is_convertible_v<TlsLastError, bool>);

namespace detail {

TlsLastError capture_tls_last_error(esp_tls_t* tls,
                                    esp_err_t fallback_err,
                                    bool enforce_non_ok) noexcept {
    TlsLastError out{};
    esp_tls_error_handle_t err_handle = nullptr;
    if (tls != nullptr && esp_tls_get_error_handle(tls, &err_handle) == ESP_OK &&
        err_handle != nullptr) {
        int code_esp = 0;
        if (esp_tls_get_and_clear_error_type(err_handle, ESP_TLS_ERR_TYPE_ESP, &code_esp) ==
            ESP_OK) {
            out.esp_err = static_cast<esp_err_t>(code_esp);
        }

        int code_mbedtls = 0;
        int code_custom = 0;
        const bool has_mbedtls =
            (esp_tls_get_and_clear_error_type(
                 err_handle, ESP_TLS_ERR_TYPE_MBEDTLS, &code_mbedtls) == ESP_OK) &&
            (code_mbedtls != 0);
        const bool has_custom =
            (esp_tls_get_and_clear_error_type(
                 err_handle, ESP_TLS_ERR_TYPE_CUSTOM_STACK, &code_custom) == ESP_OK) &&
            (code_custom != 0);

        int flags_mbedtls = 0;
        int flags_custom = 0;
        const bool has_mbedtls_flags =
            (esp_tls_get_and_clear_error_type(
                 err_handle, ESP_TLS_ERR_TYPE_MBEDTLS_CERT_FLAGS, &flags_mbedtls) == ESP_OK) &&
            (flags_mbedtls != 0);
        const bool has_custom_flags =
            (esp_tls_get_and_clear_error_type(
                 err_handle, ESP_TLS_ERR_TYPE_CUSTOM_STACK_CERT_FLAGS, &flags_custom) == ESP_OK) &&
            (flags_custom != 0);

        int sys_errno = 0;
        if (esp_tls_get_and_clear_error_type(err_handle, ESP_TLS_ERR_TYPE_SYSTEM, &sys_errno) ==
            ESP_OK) {
            out.sock_errno = sys_errno;
        }

        if (has_custom) {
            out.tls_stack_err = code_custom;
        } else if (has_mbedtls) {
            out.tls_stack_err = code_mbedtls;
        }

        if (has_custom_flags) {
            out.cert_verify_flags = flags_custom;
        } else if (has_mbedtls_flags) {
            out.cert_verify_flags = flags_mbedtls;
        }

        if (has_custom_flags) {
            out.source = TlsErrorType::CustomStackCertFlags;
        } else if (has_mbedtls_flags) {
            out.source = TlsErrorType::MbedtlsCertFlags;
        } else if (has_custom) {
            out.source = TlsErrorType::CustomStack;
        } else if (has_mbedtls) {
            out.source = TlsErrorType::Mbedtls;
        } else if (out.sock_errno != 0) {
            out.source = TlsErrorType::System;
        } else if (out.esp_err != ESP_OK) {
            out.source = TlsErrorType::Esp;
        }
    }

    if (enforce_non_ok && out.esp_err == ESP_OK) {
        out.esp_err = (fallback_err != ESP_OK) ? fallback_err : ESP_FAIL;
        if (out.source == TlsErrorType::Unknown) {
            out.source = TlsErrorType::Esp;
        }
    }
    return out;
}

} // namespace detail

} // namespace idf_cpp::tls
