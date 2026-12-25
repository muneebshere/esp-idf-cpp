#pragma once

/**
 * @file https_server.hpp
 * @brief Non-throwing RAII HTTPS/WSS server wrapper over ESP-IDF `esp_https_server`.
 *
 * Isolates `esp_https_server.h` and `esp_tls.h` inside `src/https_server.cpp`.
 * Exposes `view()` returning Stage 1A `HttpServerView` so `register_uri`, `register_uri_scoped`,
 * `register_ws_uri`, `queue_work`, and `HttpRequest` handlers work identically over TLS.
 * Per ESP-IDF `esp_https_server`, `set_{recv,send,pending}_override` and
 * `{sess,global}_transport_ctx` are reserved by the TLS layer when `transport_mode == Ssl`.
 */

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>

#include "esp_http_server.h"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/http/server.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/session.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::http {

// ---------------------------------------------------------------------------
// Build Configuration Constants & Enumerations
// ---------------------------------------------------------------------------

#if defined(CONFIG_ESP_HTTPS_SERVER_ENABLE) && (CONFIG_ESP_HTTPS_SERVER_ENABLE)
IDF_CPP_EXPORT inline constexpr bool kHttpsServerEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHttpsServerEnabled = false;
#endif

#if defined(CONFIG_ESP_HTTPS_SERVER_EVENTS) && (CONFIG_ESP_HTTPS_SERVER_EVENTS)
IDF_CPP_EXPORT inline constexpr bool kHttpsServerEventsEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHttpsServerEventsEnabled = false;
#endif

#if defined(CONFIG_ESP_HTTPS_SERVER_CERT_SELECT_HOOK) && \
    (CONFIG_ESP_HTTPS_SERVER_CERT_SELECT_HOOK)
IDF_CPP_EXPORT inline constexpr bool kHttpsServerCertSelectHookEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHttpsServerCertSelectHookEnabled = false;
#endif

IDF_CPP_EXPORT inline constexpr bool kHttpsKeepPeerCertificateEnabled =
    tls::caps::kKeepPeerCertificateEnabled;

IDF_CPP_EXPORT inline constexpr std::size_t kMaxHttpsSessionCallbackSlots = 8U;

IDF_CPP_EXPORT enum class HttpsTransportMode : uint8_t {
    Ssl = 0U,
    Insecure = 1U,
};

IDF_CPP_EXPORT enum class HttpsSessionEvent : uint8_t {
    Create = 0U, // HTTPD_SSL_USER_CB_SESS_CREATE
    Close = 1U,  // HTTPD_SSL_USER_CB_SESS_CLOSE
    Error = 2U,  // HTTPD_SSL_USER_CB_SESS_ERROR
};

IDF_CPP_EXPORT enum class HttpsServerEventId : int {
    Error = 0,
    Start = 1,
    OnConnected = 2,
    OnData = 3,
    SentData = 4,
    Disconnected = 5,
    Stop = 6,
};

#if defined(CONFIG_ESP_HTTPS_SERVER_EVENTS) && (CONFIG_ESP_HTTPS_SERVER_EVENTS)
/// Adapter exposing `ESP_HTTPS_SERVER_EVENT` for `idf_cpp::event::EventBaseDescriptor` without coupling.
IDF_CPP_EXPORT struct HttpsServerEventBase {
    [[nodiscard]] static const char *base() noexcept;
};
#endif

// ---------------------------------------------------------------------------
// Configuration Aggregate
// ---------------------------------------------------------------------------

/**
 * @brief Flat declaration-order configuration for `HttpsServer::create()`.
 *
 * Defaults mirror `HTTPD_SSL_CONFIG_DEFAULT()` (`stack_size = 10240 B`,
 * `ctrl_port = kDefaultCtrlPort + 1`, `max_open_sockets = 4`, `lru_purge_enable = true`).
 * `httpd_ssl_start()` sets the active listening port from `port_secure` (`Ssl`) or
 * `port_insecure` (`Insecure`), overriding `httpd.server_port`.
 * When `transport_mode == Ssl`, both `server_cert` and `server_key` are required
 * (`PemOrDerPrivateKey::password` is unsupported by `esp_https_server`, returning
 * `Error::not_supported()`).
 */
IDF_CPP_EXPORT struct HttpsServerConfig {
    HttpServerConfig httpd{
        .server_port = 0U,
        .ctrl_port = static_cast<uint16_t>(kDefaultCtrlPort + 1U),
        .max_open_sockets = 4U,
        .stack_size = 10240U,
        .lru_purge_enable = true,
    };
    HttpsTransportMode transport_mode{HttpsTransportMode::Ssl};
    std::optional<tls::CertificateData> server_cert{std::nullopt};
    std::optional<tls::PrivateKeyCredential> server_key{std::nullopt};
    std::optional<tls::CertificateData> client_ca_cert{std::nullopt};
    uint16_t port_secure{443U};
    uint16_t port_insecure{80U};
    bool session_tickets{false};
    tls::TlsVersion tls_version{tls::TlsVersion::Any};
    bool client_cert_authmode_optional{false};
    std::span<const core::zstring_view> alpn_protocols{};
    std::chrono::milliseconds tls_handshake_timeout{
        std::chrono::milliseconds{tls::caps::kDefaultHandshakeTimeoutMs}};
    std::span<const int> ciphersuites{};
    void *ssl_userdata{nullptr};
};

// ---------------------------------------------------------------------------
// HttpsSessionView & Session Lifecycle Callback
// ---------------------------------------------------------------------------

namespace detail {
struct HttpsSessionViewAccess;
} // namespace detail

/**
 * @brief Non-owning view over an active TLS session delivered synchronously to
 *        `HttpsSessionCallback`. Valid ONLY for the duration of the callback.
 *
 * `peer_cert_der()` and `peer_cert_sha256()` require `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE=y`
 * (`kHttpsKeepPeerCertificateEnabled`) to retain the peer's leaf X.509 certificate post-handshake;
 * otherwise they safely return `std::nullopt` / `Error::not_found()`.
 */
IDF_CPP_EXPORT class HttpsSessionView {
public:
    constexpr HttpsSessionView() noexcept = default;
    constexpr HttpsSessionView(const HttpsSessionView &) noexcept = default;
    constexpr HttpsSessionView &operator=(const HttpsSessionView &) noexcept = default;

    [[nodiscard]] constexpr HttpsSessionEvent event() const noexcept { return event_; }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return tls_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    /// Returns the underlying socket FD, or `Error::invalid_state()` if unavailable.
    [[nodiscard]] core::Result<int> sock_fd() const noexcept;

    /// DER bytes of the peer's leaf certificate; valid only until the callback returns.
    /// Returns `std::nullopt` on `Error`, when no client cert was sent, or when
    /// `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE=n`.
    [[nodiscard]] std::optional<std::span<const std::byte>> peer_cert_der() const noexcept;

    /// Computes SHA-256 thumbprint of `peer_cert_der()` via PSA Crypto (`PSA_ALG_SHA_256`).
    /// Returns `Error::not_found()` when `peer_cert_der()` is absent.
    [[nodiscard]] core::Result<std::array<std::byte, 32U>> peer_cert_sha256() const noexcept;

    /// Negotiated TLS ciphersuite name, or `std::nullopt` if no ciphersuite was negotiated.
    [[nodiscard]] std::optional<core::zstring_view> ciphersuite() const noexcept;

    /// Opaque `esp_tls_t*` escape hatch for advanced diagnostics without leaking `esp_tls.h`.
    [[nodiscard]] constexpr void *native_tls_handle() const noexcept { return tls_; }

    /// Returns `HttpsServerConfig::ssl_userdata` supplied at `HttpsServer::create()`.
    [[nodiscard]] constexpr void *ssl_userdata() const noexcept { return ssl_userdata_; }

private:
    friend struct detail::HttpsSessionViewAccess;

    constexpr HttpsSessionView(HttpsSessionEvent event, void *tls,
                               void *ssl_userdata) noexcept
        : event_(event), tls_(tls), ssl_userdata_(ssl_userdata) {}

    HttpsSessionEvent event_{HttpsSessionEvent::Error};
    void *tls_{nullptr};
    void *ssl_userdata_{nullptr};
};

IDF_CPP_EXPORT using HttpsSessionCallback =
    core::TaskCallback<void(const HttpsSessionView &)>;

// ---------------------------------------------------------------------------
// HttpsServer (Move-Only RAII Owner)
// ---------------------------------------------------------------------------

namespace detail {

struct HttpsServerStorage;

struct HttpsServerStorageTraits {
    using Pointer = HttpsServerStorage *;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

} // namespace detail

/**
 * @brief Move-only RAII owner for an ESP-IDF `esp_https_server` instance.
 *
 * Calls `httpd_ssl_stop()` on `stop()` or destruction and purges all tracked C++ URI, error,
 * and queued-work callbacks from `idf_cpp::http`'s registry.
 */
IDF_CPP_EXPORT class [[nodiscard]] HttpsServer {
public:
    constexpr HttpsServer() noexcept = default;
    HttpsServer(const HttpsServer &) = delete("HttpsServer is move-only");
    HttpsServer &operator=(const HttpsServer &) = delete("HttpsServer is move-only");
    HttpsServer(HttpsServer &&) noexcept = default;
    HttpsServer &operator=(HttpsServer &&) noexcept = default;
    ~HttpsServer() = default;

    [[nodiscard]] static core::Result<HttpsServer>
    create(const HttpsServerConfig &config = {}) noexcept;

    /// Creates an HTTPS server with a TLS session lifecycle callback (`Ssl` mode only).
    /// Returns `Error::invalid_arg()` if `on_session` is non-empty and
    /// `config.transport_mode == HttpsTransportMode::Insecure`, or `Error::no_mem()` if
    /// all `kMaxHttpsSessionCallbackSlots` concurrent callback slots are occupied.
    [[nodiscard]] static core::Result<HttpsServer>
    create(const HttpsServerConfig &config, HttpsSessionCallback on_session) noexcept;

    [[nodiscard]] HttpServerView view() const noexcept;
    [[nodiscard]] httpd_handle_t native_handle() const noexcept;
    [[nodiscard]] bool is_valid() const noexcept;
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Stops the HTTPS server and releases all tracked C++ callback contexts.
    [[nodiscard]] core::Status stop() noexcept;

    [[nodiscard]] core::Status register_uri(const UriConfig &config,
                                            UriHandler handler) noexcept {
        return view().register_uri(config, std::move(handler));
    }

    [[nodiscard]] core::Result<UriRegistration>
    register_uri_scoped(const UriConfig &config, UriHandler handler) noexcept {
        return view().register_uri_scoped(config, std::move(handler));
    }

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    [[nodiscard]] core::Status register_ws_uri(const UriConfig &config, UriHandler handler,
                                               WsHandshakeCallbacks hs_cbs = {}) noexcept {
        return view().register_ws_uri(config, std::move(handler), std::move(hs_cbs));
    }

    [[nodiscard]] core::Result<UriRegistration>
    register_ws_uri_scoped(const UriConfig &config, UriHandler handler,
                           WsHandshakeCallbacks hs_cbs = {}) noexcept {
        return view().register_ws_uri_scoped(config, std::move(handler), std::move(hs_cbs));
    }
#endif

    [[nodiscard]] core::Status unregister_uri(core::zstring_view uri, HttpMethod method) noexcept {
        return view().unregister_uri(uri, method);
    }

    [[nodiscard]] core::Status unregister_uri(core::zstring_view uri) noexcept {
        return view().unregister_uri(uri);
    }

    [[nodiscard]] core::Status register_err_handler(HttpErrorCode code,
                                                    ErrHandler handler) noexcept {
        return view().register_err_handler(code, std::move(handler));
    }

    [[nodiscard]] core::Status unregister_err_handler(HttpErrorCode code) noexcept {
        return view().unregister_err_handler(code);
    }

    [[nodiscard]] core::Status queue_work(WorkCallback work) noexcept {
        return view().queue_work(std::move(work));
    }

    [[nodiscard]] core::Status sess_trigger_close(int sockfd) const noexcept {
        return view().sess_trigger_close(sockfd);
    }

    [[nodiscard]] core::Status sess_update_lru_counter(int sockfd) const noexcept {
        return view().sess_update_lru_counter(sockfd);
    }

    [[nodiscard]] core::Result<std::size_t>
    get_client_list(std::span<int> client_fds) const noexcept {
        return view().get_client_list(client_fds);
    }

    [[nodiscard]] void *sess_get_ctx(int sockfd) const noexcept {
        return view().sess_get_ctx(sockfd);
    }

    void sess_set_ctx(int sockfd, void *ctx,
                      httpd_free_ctx_fn_t free_fn = nullptr) const noexcept {
        view().sess_set_ctx(sockfd, ctx, free_fn);
    }

    [[nodiscard]] void *global_user_ctx() const noexcept { return view().global_user_ctx(); }

    [[nodiscard]] core::Result<std::size_t>
    socket_send(int sockfd, std::span<const std::byte> data, int flags = 0) const noexcept {
        return view().socket_send(sockfd, data, flags);
    }

    [[nodiscard]] core::Result<std::size_t>
    socket_recv(int sockfd, std::span<std::byte> buf, int flags = 0) const noexcept {
        return view().socket_recv(sockfd, buf, flags);
    }

    [[nodiscard]] HttpServerEventId state() const noexcept { return view().state(); }

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    [[nodiscard]] WsClientInfo ws_client_info(int sockfd) const noexcept {
        return view().ws_client_info(sockfd);
    }

    [[nodiscard]] core::Status ws_send_frame_async(int sockfd, WsFrameType type,
                                                   std::span<const std::byte> payload,
                                                   bool final = true,
                                                   bool fragmented = false) const noexcept {
        return view().ws_send_frame_async(sockfd, type, payload, final, fragmented);
    }

    [[nodiscard]] core::Status ws_send_data(int sockfd, WsFrameType type,
                                            std::span<const std::byte> payload,
                                            bool final = true,
                                            bool fragmented = false) const noexcept {
        return view().ws_send_data(sockfd, type, payload, final, fragmented);
    }

    [[nodiscard]] core::Status
    ws_send_data_async(int sockfd, WsFrameType type, std::span<const std::byte> payload,
                       core::TaskCallback<void(core::Status, int)> on_complete = {},
                       bool final = true, bool fragmented = false) const noexcept {
        return view().ws_send_data_async(sockfd, type, payload, std::move(on_complete), final,
                                         fragmented);
    }
#endif

private:
    explicit HttpsServer(detail::HttpsServerStorage *storage) noexcept : storage_(storage) {}
    core::UniqueHandle<detail::HttpsServerStorageTraits> storage_{};
};

} // namespace idf_cpp::http
