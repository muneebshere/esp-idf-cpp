#pragma once

/**
 * @file client.hpp
 * @brief Non-throwing RAII HTTP/HTTPS client wrappers over ESP-IDF `esp_http_client`.
 *
 * Isolates `esp_http_client.h` and `esp_tls.h` inside `src/client.cpp`.
 * `HttpClient::create()` deep-copies ALPN protocols, common_name, interface_name, key passwords,
 * and PSA key descriptors; `ca_cert`, `client_cert`, `PemOrDerPrivateKey::key` bytes,
 * `custom_transport`, and `set_post_field()` payload buffers must outlive requests using them.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/http/server.hpp"
#include "idf_cpp/http/transport.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/error.hpp"
#include "idf_cpp/tls/session.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

struct esp_http_client;

namespace idf_cpp::http {

// ---------------------------------------------------------------------------
// Build Configuration Constants & Error Vocabulary
// ---------------------------------------------------------------------------

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS) && (CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS)
IDF_CPP_EXPORT inline constexpr bool kClientHttpsSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientHttpsSupported = false;
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_BASIC_AUTH) && \
    (CONFIG_ESP_HTTP_CLIENT_ENABLE_BASIC_AUTH)
IDF_CPP_EXPORT inline constexpr bool kClientBasicAuthSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientBasicAuthSupported = false;
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_DIGEST_AUTH) && \
    (CONFIG_ESP_HTTP_CLIENT_ENABLE_DIGEST_AUTH)
IDF_CPP_EXPORT inline constexpr bool kClientDigestAuthSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientDigestAuthSupported = false;
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT) && \
    (CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT)
IDF_CPP_EXPORT inline constexpr bool kClientCustomTransportSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientCustomTransportSupported = false;
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_GET_CONTENT_RANGE) && \
    (CONFIG_ESP_HTTP_CLIENT_ENABLE_GET_CONTENT_RANGE)
IDF_CPP_EXPORT inline constexpr bool kClientContentRangeSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientContentRangeSupported = false;
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_SAVE_RESPONSE_HEADERS) && \
    (CONFIG_ESP_HTTP_CLIENT_SAVE_RESPONSE_HEADERS)
IDF_CPP_EXPORT inline constexpr bool kClientSaveResponseHeaders = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientSaveResponseHeaders = false;
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER) && \
    (CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER)
IDF_CPP_EXPORT inline constexpr bool kClientStrictHeaderBuffer = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientStrictHeaderBuffer = false;
#endif

IDF_CPP_EXPORT inline constexpr int kDefaultClientBufSize = 512;

// NOLINTBEGIN(readability-identifier-naming)
namespace errc {

IDF_CPP_EXPORT inline constexpr core::Error http_max_redirect{0x7001};
IDF_CPP_EXPORT inline constexpr core::Error http_connect{0x7002};
IDF_CPP_EXPORT inline constexpr core::Error http_write_data{0x7003};
IDF_CPP_EXPORT inline constexpr core::Error http_fetch_header{0x7004};
IDF_CPP_EXPORT inline constexpr core::Error http_invalid_transport{0x7005};
IDF_CPP_EXPORT inline constexpr core::Error http_connecting{0x7006};
IDF_CPP_EXPORT inline constexpr core::Error http_eagain{0x7007};
IDF_CPP_EXPORT inline constexpr core::Error http_connection_closed{0x7008};
IDF_CPP_EXPORT inline constexpr core::Error http_not_modified{0x7009};
IDF_CPP_EXPORT inline constexpr core::Error http_range_not_satisfiable{0x700a};
IDF_CPP_EXPORT inline constexpr core::Error http_read_timeout{0x700b};
IDF_CPP_EXPORT inline constexpr core::Error http_incomplete_data{0x700c};
IDF_CPP_EXPORT inline constexpr core::Error http_redirect_downgrade{0x700d};
IDF_CPP_EXPORT inline constexpr core::Error http_header_too_long{0x700e};

} // namespace errc
// NOLINTEND(readability-identifier-naming)

// ---------------------------------------------------------------------------
// Enumerations & Event Adapter
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT enum class HttpAuthType : uint8_t {
    None = 0U,
    Basic = 1U,
    Digest = 2U,
};

IDF_CPP_EXPORT enum class HttpTransportType : uint8_t {
    Unknown = 0U,
    OverTcp = 1U,
    OverSsl = 2U,
};

IDF_CPP_EXPORT enum class HttpClientEventId : int {
    Error = 0,
    OnConnected = 1,
    HeadersSent = 2,
    OnHeader = 3,
    OnHeadersComplete = 4,
    OnStatusCode = 5,
    OnData = 6,
    OnFinish = 7,
    Disconnected = 8,
    Redirect = 9,
};

IDF_CPP_EXPORT enum class HttpClientState : uint8_t {
    Uninit = 0U,
    Init = 1U,
    Connecting = 2U,
    Connected = 3U,
    ReqCompleteHeader = 4U,
    ReqCompleteData = 5U,
    ResCompleteHeader = 6U,
    ResOnDataStart = 7U,
    ResCompleteData = 8U,
    Close = 9U,
};

/// Adapter exposing `ESP_HTTP_CLIENT_EVENT` for `idf_cpp::event::EventBaseDescriptor` without coupling.
IDF_CPP_EXPORT struct HttpClientEventBase {
    [[nodiscard]] static const char *base() noexcept;
};

IDF_CPP_EXPORT class HttpClientView;

namespace detail {

struct ClientStorage;

struct ClientStorageTraits {
    using Pointer = ClientStorage *;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

} // namespace detail

// ---------------------------------------------------------------------------
// HttpClientView (Non-Owning Copyable View)
// ---------------------------------------------------------------------------

/**
 * @brief Copyable non-owning view over an `esp_http_client*` handle.
 *
 * Useful inside `HttpClientEvent` callbacks and `esp_https_ota` `http_client_init_cb` hooks.
 */
IDF_CPP_EXPORT class HttpClientView {
public:
    constexpr HttpClientView() noexcept = default;
    constexpr explicit HttpClientView(::esp_http_client *handle) noexcept : handle_(handle) {}

    [[nodiscard]] constexpr ::esp_http_client *native_handle() const noexcept { return handle_; }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] friend constexpr bool operator==(HttpClientView,
                                                   HttpClientView) noexcept = default;

    [[nodiscard]] core::Status set_url(core::zstring_view url) const noexcept;
    [[nodiscard]] core::Result<std::string_view> get_url(std::span<char> out) const noexcept;
    [[nodiscard]] core::Status set_method(HttpMethod method) const noexcept;

    [[nodiscard]] core::Status set_header(core::zstring_view key,
                                          core::zstring_view value) const noexcept;
    /// Sets `key` to `*value` when engaged, or deletes the header cleanly when `std::nullopt`.
    [[nodiscard]] core::Status set_header(core::zstring_view key,
                                          std::optional<core::zstring_view> value) const noexcept;
    [[nodiscard]] core::Status delete_header(core::zstring_view key) const noexcept;
    [[nodiscard]] core::Status delete_all_headers() const noexcept;
    /// Returned view points into client-owned request header storage until modified/destroyed.
    [[nodiscard]] core::Result<std::string_view>
    get_header(core::zstring_view key) const noexcept;
    /// Requires `CONFIG_ESP_HTTP_CLIENT_SAVE_RESPONSE_HEADERS=y` (`Error::not_supported()` otherwise).
    [[nodiscard]] core::Result<std::string_view>
    get_response_header(core::zstring_view key) const noexcept;

    [[nodiscard]] core::Status
    set_username(std::optional<core::zstring_view> username) const noexcept;
    [[nodiscard]] core::Result<std::optional<std::string_view>> get_username() const noexcept;
    [[nodiscard]] core::Status
    set_password(std::optional<core::zstring_view> password) const noexcept;
    [[nodiscard]] core::Result<std::optional<std::string_view>> get_password() const noexcept;
    [[nodiscard]] core::Status set_auth_type(HttpAuthType auth_type) const noexcept;

    /// Stores non-owning pointer; `data` MUST remain valid until `perform()`/`request_send()` finishes.
    [[nodiscard]] core::Status set_post_field(std::span<const std::byte> data) const noexcept;
    /// Stores non-owning pointer; `data` MUST remain valid until `perform()`/`request_send()` finishes.
    [[nodiscard]] core::Status set_post_field(std::string_view data) const noexcept;
    [[nodiscard]] core::Status clear_post_field() const noexcept;
    [[nodiscard]] core::Result<std::span<const std::byte>> get_post_field() const noexcept;

    [[nodiscard]] core::Status set_timeout(std::chrono::milliseconds timeout) const noexcept;

    [[nodiscard]] int status_code() const noexcept;
    /// Returns `-1` for chunked responses or when Content-Length is absent.
    [[nodiscard]] int64_t content_length() const noexcept;
    /// Requires `CONFIG_ESP_HTTP_CLIENT_ENABLE_GET_CONTENT_RANGE=y` (`Error::not_supported()` otherwise).
    [[nodiscard]] core::Result<int64_t> content_range() const noexcept;
    [[nodiscard]] bool is_chunked_response() const noexcept;
    [[nodiscard]] bool is_complete_data_received() const noexcept;
    [[nodiscard]] bool is_persistent_connection() const noexcept;
    [[nodiscard]] HttpClientState state() const noexcept;
    [[nodiscard]] HttpTransportType transport_type() const noexcept;
    [[nodiscard]] core::Result<int> get_errno() const noexcept;
    [[nodiscard]] int get_socket() const noexcept;
    [[nodiscard]] core::Result<tls::TlsLastError> last_tls_error() const noexcept;

private:
    ::esp_http_client *handle_{nullptr};
};

// ---------------------------------------------------------------------------
// HttpClientEvent & HttpClientConfig
// ---------------------------------------------------------------------------

/**
 * @brief Non-owning event view delivered synchronously to `HttpClientEventHandler`.
 */
IDF_CPP_EXPORT struct HttpClientEvent {
    HttpClientEventId id{HttpClientEventId::Error};
    HttpClientView client{};
    std::span<const std::byte> data{};
    std::string_view header_key{};
    std::string_view header_value{};
    int status_code{0};
    void *user_data{nullptr};
};

IDF_CPP_EXPORT using HttpClientEventHandler = core::TaskCallback<core::Status(const HttpClientEvent &)>;

/**
 * @brief Flat declaration-order configuration for `HttpClient::create()`.
 *
 * Supply either `url` or `host` (with optional `path`/`port`).
 * `custom_transport` requires `CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT=y` and MUST
 * outlive the created `HttpClient`.
 */
IDF_CPP_EXPORT struct HttpClientConfig {
    std::optional<core::zstring_view> url{std::nullopt};
    std::optional<core::zstring_view> host{std::nullopt};
    uint16_t port{0U};
    std::optional<core::zstring_view> username{std::nullopt};
    std::optional<core::zstring_view> password{std::nullopt};
    HttpAuthType auth_type{HttpAuthType::None};
    std::optional<core::zstring_view> path{std::nullopt};
    std::optional<core::zstring_view> query{std::nullopt};
    HttpMethod method{HttpMethod::Get};
    std::chrono::milliseconds timeout{std::chrono::milliseconds{5000}};
    int buffer_size{0};
    int buffer_size_tx{0};
    int max_redirection_count{0};
    bool disable_auto_redirect{false};
    bool keep_alive_enable{false};
    std::chrono::seconds keep_alive_idle{std::chrono::seconds{0}};
    std::chrono::seconds keep_alive_interval{std::chrono::seconds{0}};
    int keep_alive_count{0};
    bool use_global_ca_store{false};
    bool use_crt_bundle{false};
    std::optional<tls::CertificateData> ca_cert{std::nullopt};
    std::optional<tls::CertificateData> client_cert{std::nullopt};
    std::optional<tls::PrivateKeyCredential> client_key{std::nullopt};
    bool skip_cert_common_name_check{false};
    bool is_async{false};
    std::optional<core::zstring_view> user_agent{std::nullopt};
    HttpClientEventHandler event_handler{};
    TransportView custom_transport{};
    int max_authorization_retries{0};
    HttpTransportType transport_type{HttpTransportType::Unknown};
    std::optional<core::zstring_view> common_name{std::nullopt};
    std::optional<tls::RsaDsCredential> ds_data{std::nullopt};
    std::span<const core::zstring_view> alpn_protocols{};
    tls::TlsVersion tls_version{tls::TlsVersion::Any};
    tls::AddrFamily addr_type{tls::AddrFamily::Unspecified};
    std::optional<tls::DynamicBufferStrategy> dyn_buf_strategy{std::nullopt};
    bool save_client_session{false};
    std::optional<core::zstring_view> if_name{std::nullopt};
    void *user_data{nullptr};
};

// ---------------------------------------------------------------------------
// HttpClient (Move-Only RAII Owner)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII owner for an ESP-IDF `esp_http_client_handle_t` session.
 *
 * Supports both one-shot/persistent `perform()` (blocking or `is_async` non-blocking returning
 * `errc::http_eagain`) and manual streaming (`open()` -> `write()` / `chunk_write_*()` ->
 * `fetch_headers()` -> `read()` / `read_response()` -> `close()`).
 * Not thread-safe across concurrent tasks on the same `HttpClient` instance.
 */
IDF_CPP_EXPORT class [[nodiscard]] HttpClient {
public:
    constexpr HttpClient() noexcept = default;
    HttpClient(const HttpClient &) = delete("HttpClient is move-only");
    HttpClient &operator=(const HttpClient &) = delete("HttpClient is move-only");
    HttpClient(HttpClient &&) noexcept = default;
    HttpClient &operator=(HttpClient &&) noexcept = default;
    ~HttpClient() = default;

    [[nodiscard]] static core::Result<HttpClient> create(HttpClientConfig config = {}) noexcept;

    [[nodiscard]] HttpClientView view() const noexcept;
    [[nodiscard]] ::esp_http_client *native_handle() const noexcept;
    [[nodiscard]] bool is_valid() const noexcept { return storage_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    void reset() noexcept { storage_.reset(); }

    [[nodiscard]] core::Status perform() noexcept;
    [[nodiscard]] core::Status prepare() noexcept;
    [[nodiscard]] core::Status request_send(int write_len = 0) noexcept;
    [[nodiscard]] core::Status cancel_request() noexcept;

    /// Opens connection and sends request headers (`write_len = -1` selects chunked encoding).
    [[nodiscard]] core::Status open(int write_len = 0) noexcept;
    [[nodiscard]] core::Result<std::size_t> write(std::span<const std::byte> data) noexcept;
    [[nodiscard]] core::Result<std::size_t> write(std::string_view data) noexcept;
    [[nodiscard]] core::Status chunk_write_begin(std::size_t len) noexcept;
    [[nodiscard]] core::Status chunk_write_end(bool last_chunk = false) noexcept;

    [[nodiscard]] core::Result<int64_t> fetch_headers() noexcept;
    [[nodiscard]] core::Result<std::size_t> read(std::span<std::byte> buf) noexcept;
    [[nodiscard]] core::Result<std::size_t> read_response(std::span<std::byte> buf) noexcept;
    [[nodiscard]] core::Result<std::size_t> flush_response() noexcept;
    [[nodiscard]] core::Status clear_response_buffer() noexcept;
    [[nodiscard]] core::Status close() noexcept;

    [[nodiscard]] core::Status redirect() noexcept;
    [[nodiscard]] core::Status reset_redirect_counter() noexcept;
    [[nodiscard]] core::Status set_auth_data(std::string_view auth_data) noexcept;
    [[nodiscard]] core::Status add_auth() noexcept;

    [[nodiscard]] core::Status set_event_handler(HttpClientEventHandler handler) noexcept;
    [[nodiscard]] core::Status set_user_data(void *user_data) noexcept;
    [[nodiscard]] void *user_data() const noexcept;

    [[nodiscard]] core::Status set_url(core::zstring_view url) noexcept {
        return view().set_url(url);
    }
    [[nodiscard]] core::Result<std::string_view> get_url(std::span<char> out) const noexcept {
        return view().get_url(out);
    }
    [[nodiscard]] core::Status set_method(HttpMethod method) noexcept {
        return view().set_method(method);
    }
    [[nodiscard]] core::Status set_header(core::zstring_view key,
                                          core::zstring_view value) noexcept {
        return view().set_header(key, value);
    }
    [[nodiscard]] core::Status set_header(core::zstring_view key,
                                          std::optional<core::zstring_view> value) noexcept {
        return view().set_header(key, value);
    }
    [[nodiscard]] core::Status delete_header(core::zstring_view key) noexcept {
        return view().delete_header(key);
    }
    [[nodiscard]] core::Status delete_all_headers() noexcept {
        return view().delete_all_headers();
    }
    [[nodiscard]] core::Result<std::string_view>
    get_header(core::zstring_view key) const noexcept {
        return view().get_header(key);
    }
    [[nodiscard]] core::Result<std::string_view>
    get_response_header(core::zstring_view key) const noexcept {
        return view().get_response_header(key);
    }
    [[nodiscard]] core::Status
    set_username(std::optional<core::zstring_view> username) noexcept {
        return view().set_username(username);
    }
    [[nodiscard]] core::Result<std::optional<std::string_view>> get_username() const noexcept {
        return view().get_username();
    }
    [[nodiscard]] core::Status
    set_password(std::optional<core::zstring_view> password) noexcept {
        return view().set_password(password);
    }
    [[nodiscard]] core::Result<std::optional<std::string_view>> get_password() const noexcept {
        return view().get_password();
    }
    [[nodiscard]] core::Status set_auth_type(HttpAuthType auth_type) noexcept {
        return view().set_auth_type(auth_type);
    }
    [[nodiscard]] core::Status set_post_field(std::span<const std::byte> data) noexcept {
        return view().set_post_field(data);
    }
    [[nodiscard]] core::Status set_post_field(std::string_view data) noexcept {
        return view().set_post_field(data);
    }
    [[nodiscard]] core::Status clear_post_field() noexcept { return view().clear_post_field(); }
    [[nodiscard]] core::Result<std::span<const std::byte>> get_post_field() const noexcept {
        return view().get_post_field();
    }
    [[nodiscard]] core::Status set_timeout(std::chrono::milliseconds timeout) noexcept {
        return view().set_timeout(timeout);
    }

    [[nodiscard]] int status_code() const noexcept { return view().status_code(); }
    [[nodiscard]] int64_t content_length() const noexcept { return view().content_length(); }
    [[nodiscard]] core::Result<int64_t> content_range() const noexcept {
        return view().content_range();
    }
    [[nodiscard]] bool is_chunked_response() const noexcept {
        return view().is_chunked_response();
    }
    [[nodiscard]] bool is_complete_data_received() const noexcept {
        return view().is_complete_data_received();
    }
    [[nodiscard]] bool is_persistent_connection() const noexcept {
        return view().is_persistent_connection();
    }
    [[nodiscard]] HttpClientState state() const noexcept { return view().state(); }
    [[nodiscard]] HttpTransportType transport_type() const noexcept {
        return view().transport_type();
    }
    [[nodiscard]] core::Result<int> get_errno() const noexcept { return view().get_errno(); }
    [[nodiscard]] int get_socket() const noexcept { return view().get_socket(); }
    [[nodiscard]] core::Result<tls::TlsLastError> last_tls_error() const noexcept {
        return view().last_tls_error();
    }

private:
    explicit HttpClient(detail::ClientStorage *storage) noexcept : storage_(storage) {}
    core::UniqueHandle<detail::ClientStorageTraits> storage_{};
};

} // namespace idf_cpp::http
