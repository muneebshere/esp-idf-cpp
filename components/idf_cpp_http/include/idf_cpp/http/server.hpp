#pragma once

/**
 * @file server.hpp
 * @brief Non-throwing RAII HTTP/WebSocket server wrappers over ESP-IDF esp_http_server (Stage 1A).
 *
 * Provides move-only HttpServer, copyable non-owning HttpServerView (for external
 * handle borrowing such as idf_cpp::prov::HttpdTransport), leak-free URI/error/work
 * TaskCallback lifetime tracking, and non-owning HttpRequest response/header views.
 * Stage 1B extends idf_cpp::http with HTTPS, HTTP client, and tcp_transport without
 * breaking Stage 1A APIs.
 */

#include <chrono>
#include <climits> // IWYU pragma: keep
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "freertos/FreeRTOS.h" // IWYU pragma: keep

#include "esp_http_server.h"
#include "http_parser.h"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

#if defined(CONFIG_HTTPD_ENABLE_EVENTS) && (CONFIG_HTTPD_ENABLE_EVENTS)
#include "esp_event_base.h"
#endif

namespace idf_cpp::http {

// ---------------------------------------------------------------------------
// Build Configuration Traits & Constants
// ---------------------------------------------------------------------------

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
IDF_CPP_EXPORT inline constexpr bool kWsSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kWsSupported = false;
#endif

#if defined(CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT) && (CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT)
IDF_CPP_EXPORT inline constexpr bool kWsPreHandshakeCbSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kWsPreHandshakeCbSupported = false;
#endif

#if defined(CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT) && (CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT)
IDF_CPP_EXPORT inline constexpr bool kWsPostHandshakeCbSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kWsPostHandshakeCbSupported = false;
#endif

#if defined(CONFIG_HTTPD_QUEUE_WORK_BLOCKING) && (CONFIG_HTTPD_QUEUE_WORK_BLOCKING)
IDF_CPP_EXPORT inline constexpr bool kQueueWorkBlocking = true;
#else
IDF_CPP_EXPORT inline constexpr bool kQueueWorkBlocking = false;
#endif

#if defined(CONFIG_HTTPD_ENABLE_EVENTS) && (CONFIG_HTTPD_ENABLE_EVENTS)
IDF_CPP_EXPORT inline constexpr bool kEventsEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kEventsEnabled = false;
#endif

IDF_CPP_EXPORT inline constexpr std::size_t kDefaultMaxReqHdrLen =
    static_cast<std::size_t>(CONFIG_HTTPD_MAX_REQ_HDR_LEN);
IDF_CPP_EXPORT inline constexpr std::size_t kDefaultMaxUriLen =
    static_cast<std::size_t>(CONFIG_HTTPD_MAX_URI_LEN);
IDF_CPP_EXPORT inline constexpr uint16_t kDefaultCtrlPort =
    static_cast<uint16_t>(ESP_HTTPD_DEF_CTRL_PORT);

// ---------------------------------------------------------------------------
// Domain Error Constants & Enumerations
// ---------------------------------------------------------------------------

// NOLINTBEGIN(readability-identifier-naming)
namespace errc {

IDF_CPP_EXPORT inline constexpr core::Error handlers_full{ESP_ERR_HTTPD_HANDLERS_FULL};
IDF_CPP_EXPORT inline constexpr core::Error handler_exists{ESP_ERR_HTTPD_HANDLER_EXISTS};
IDF_CPP_EXPORT inline constexpr core::Error invalid_req{ESP_ERR_HTTPD_INVALID_REQ};
IDF_CPP_EXPORT inline constexpr core::Error result_trunc{ESP_ERR_HTTPD_RESULT_TRUNC};
IDF_CPP_EXPORT inline constexpr core::Error resp_hdr{ESP_ERR_HTTPD_RESP_HDR};
IDF_CPP_EXPORT inline constexpr core::Error resp_send{ESP_ERR_HTTPD_RESP_SEND};
IDF_CPP_EXPORT inline constexpr core::Error alloc_mem{ESP_ERR_HTTPD_ALLOC_MEM};
IDF_CPP_EXPORT inline constexpr core::Error task{ESP_ERR_HTTPD_TASK};

} // namespace errc
// NOLINTEND(readability-identifier-naming)

/// HTTP request method wrapping http_parser's `httpd_method_t` plus `Any` and `Unknown`.
IDF_CPP_EXPORT enum class HttpMethod : int {
    Unknown = -1,
    Delete = HTTP_DELETE,
    Get = HTTP_GET,
    Head = HTTP_HEAD,
    Post = HTTP_POST,
    Put = HTTP_PUT,
    Connect = HTTP_CONNECT,
    Options = HTTP_OPTIONS,
    Trace = HTTP_TRACE,
    Copy = HTTP_COPY,
    Lock = HTTP_LOCK,
    Mkcol = HTTP_MKCOL,
    Move = HTTP_MOVE,
    Propfind = HTTP_PROPFIND,
    Proppatch = HTTP_PROPPATCH,
    Search = HTTP_SEARCH,
    Unlock = HTTP_UNLOCK,
    Bind = HTTP_BIND,
    Rebind = HTTP_REBIND,
    Unbind = HTTP_UNBIND,
    Acl = HTTP_ACL,
    Report = HTTP_REPORT,
    Mkactivity = HTTP_MKACTIVITY,
    Checkout = HTTP_CHECKOUT,
    Merge = HTTP_MERGE,
    Msearch = HTTP_MSEARCH,
    Notify = HTTP_NOTIFY,
    Subscribe = HTTP_SUBSCRIBE,
    Unsubscribe = HTTP_UNSUBSCRIBE,
    Patch = HTTP_PATCH,
    Purge = HTTP_PURGE,
    Mkcalendar = HTTP_MKCALENDAR,
    Link = HTTP_LINK,
    Unlink = HTTP_UNLINK,
    Any = HTTP_ANY,
};

/// Clamps unrecognized raw method integers (including -1) to HttpMethod::Unknown.
IDF_CPP_EXPORT [[nodiscard]] constexpr HttpMethod from_httpd_method(int raw) noexcept {
    if (raw == HTTP_ANY) {
        return HttpMethod::Any;
    }
    if (raw >= static_cast<int>(HTTP_DELETE) && raw <= static_cast<int>(HTTP_UNLINK)) {
        return static_cast<HttpMethod>(raw);
    }
    return HttpMethod::Unknown;
}

/// HTTP error codes mapped to `httpd_err_code_t` (omits HTTPD_ERR_CODE_MAX sentinel).
IDF_CPP_EXPORT enum class HttpErrorCode : int {
    InternalServerError = HTTPD_500_INTERNAL_SERVER_ERROR,
    MethodNotImplemented = HTTPD_501_METHOD_NOT_IMPLEMENTED,
    VersionNotSupported = HTTPD_505_VERSION_NOT_SUPPORTED,
    BadRequest = HTTPD_400_BAD_REQUEST,
    Unauthorized = HTTPD_401_UNAUTHORIZED,
    Forbidden = HTTPD_403_FORBIDDEN,
    NotFound = HTTPD_404_NOT_FOUND,
    MethodNotAllowed = HTTPD_405_METHOD_NOT_ALLOWED,
    ReqTimeout = HTTPD_408_REQ_TIMEOUT,
    LengthRequired = HTTPD_411_LENGTH_REQUIRED,
    ContentTooLarge = HTTPD_413_CONTENT_TOO_LARGE,
    UriTooLong = HTTPD_414_URI_TOO_LONG,
    ReqHdrFieldsTooLarge = HTTPD_431_REQ_HDR_FIELDS_TOO_LARGE,
};

IDF_CPP_EXPORT inline constexpr std::size_t kHttpErrorCodeCount =
    static_cast<std::size_t>(HTTPD_ERR_CODE_MAX);

IDF_CPP_EXPORT [[nodiscard]] constexpr httpd_err_code_t to_httpd_err_code(HttpErrorCode code) noexcept {
    return static_cast<httpd_err_code_t>(static_cast<int>(code));
}

IDF_CPP_EXPORT [[nodiscard]] constexpr HttpErrorCode from_httpd_err_code(httpd_err_code_t code) noexcept {
    if (static_cast<int>(code) >= 0 &&
        static_cast<std::size_t>(code) < kHttpErrorCodeCount) {
        return static_cast<HttpErrorCode>(static_cast<int>(code));
    }
    return HttpErrorCode::InternalServerError;
}

IDF_CPP_EXPORT enum class HttpServerEventId : int {
    Error = HTTP_SERVER_EVENT_ERROR,
    Start = HTTP_SERVER_EVENT_START,
    OnConnected = HTTP_SERVER_EVENT_ON_CONNECTED,
    OnHeader = HTTP_SERVER_EVENT_ON_HEADER,
    HeadersSent = HTTP_SERVER_EVENT_HEADERS_SENT,
    OnData = HTTP_SERVER_EVENT_ON_DATA,
    SentData = HTTP_SERVER_EVENT_SENT_DATA,
    Disconnected = HTTP_SERVER_EVENT_DISCONNECTED,
    Stop = HTTP_SERVER_EVENT_STOP,
};

#if defined(CONFIG_HTTPD_ENABLE_EVENTS) && (CONFIG_HTTPD_ENABLE_EVENTS)
/// Adapter exposing `ESP_HTTP_SERVER_EVENT` for `idf_cpp::event::EventBaseDescriptor` without coupling.
IDF_CPP_EXPORT struct HttpServerEventBase {
    [[nodiscard]] static esp_event_base_t base() noexcept { return ESP_HTTP_SERVER_EVENT; }
};
#endif

namespace status {

IDF_CPP_EXPORT inline constexpr core::zstring_view kOk{HTTPD_200};
IDF_CPP_EXPORT inline constexpr core::zstring_view kNoContent{HTTPD_204};
IDF_CPP_EXPORT inline constexpr core::zstring_view kMultiStatus{HTTPD_207};
IDF_CPP_EXPORT inline constexpr core::zstring_view kBadRequest{HTTPD_400};
IDF_CPP_EXPORT inline constexpr core::zstring_view kNotFound{HTTPD_404};
IDF_CPP_EXPORT inline constexpr core::zstring_view kRequestTimeout{HTTPD_408};
IDF_CPP_EXPORT inline constexpr core::zstring_view kInternalServerError{HTTPD_500};

} // namespace status

namespace content_type {

IDF_CPP_EXPORT inline constexpr core::zstring_view kJson{HTTPD_TYPE_JSON};
IDF_CPP_EXPORT inline constexpr core::zstring_view kHtml{HTTPD_TYPE_TEXT};
IDF_CPP_EXPORT inline constexpr core::zstring_view kTextPlain{"text/plain"};
IDF_CPP_EXPORT inline constexpr core::zstring_view kOctetStream{HTTPD_TYPE_OCTET};

} // namespace content_type

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)

IDF_CPP_EXPORT enum class WsFrameType : uint8_t {
    Continue = HTTPD_WS_TYPE_CONTINUE,
    Text = HTTPD_WS_TYPE_TEXT,
    Binary = HTTPD_WS_TYPE_BINARY,
    Close = HTTPD_WS_TYPE_CLOSE,
    Ping = HTTPD_WS_TYPE_PING,
    Pong = HTTPD_WS_TYPE_PONG,
};

IDF_CPP_EXPORT enum class WsClientInfo : uint8_t {
    Invalid = HTTPD_WS_CLIENT_INVALID,
    Http = HTTPD_WS_CLIENT_HTTP,
    WebSocket = HTTPD_WS_CLIENT_WEBSOCKET,
};

/// Parsed WebSocket frame metadata and remaining byte count for partial reads.
IDF_CPP_EXPORT struct WsFrameInfo {
    WsFrameType type{WsFrameType::Text};
    bool final{true};
    std::size_t len{0U};
    std::size_t left_len{0U};
};

#endif // CONFIG_HTTPD_WS_SUPPORT

// ---------------------------------------------------------------------------
// Configuration Aggregates
// ---------------------------------------------------------------------------

/**
 * @brief Flat declaration-order configuration for `HttpServer::create()`.
 *
 * - `max_open_sockets`: server reserves 3 additional internal sockets (listen + 2 UDP ctrl),
 *   so `max_open_sockets + 3` must not exceed `CONFIG_LWIP_MAX_SOCKETS` (`Error::invalid_arg()`).
 * - `stack_size`: defaults to `4096 B` matching `HTTPD_DEFAULT_CONFIG()`; must be in `1..65535` B
 *   (`Error::invalid_arg()` otherwise, matching `esp_http_server`'s internal `uint16_t` `osal.h`
 *   limit). Increase to `6144–8192 B` when serving Sec2 SRP6a / `idf_cpp::prov` provisioning or TLS handlers.
 * - `core_id`: `std::nullopt` maps to `tskNO_AFFINITY`; engaged values must be `< kCpuCores`.
 * - `task_caps`: `std::nullopt` defaults to `MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT`.
 * - `if_name`: copied synchronously into stack `struct ifreq` inside `create()` (caller string
 *   only needs to survive `create()`; must be `1..IFNAMSIZ-1` chars if engaged).
 * - `custom_uri_match_fn`: if non-null, overrides `uri_match_wildcard`.
 */
IDF_CPP_EXPORT struct HttpServerConfig {
    uint16_t server_port{80U};
    uint16_t ctrl_port{kDefaultCtrlPort};
    uint16_t max_open_sockets{7U};
    uint16_t max_uri_handlers{8U};
    uint16_t max_resp_headers{8U};
    uint16_t backlog_conn{5U};
    std::size_t max_req_hdr_len{kDefaultMaxReqHdrLen};
    std::size_t max_uri_len{kDefaultMaxUriLen};
    std::size_t stack_size{4096U};
    unsigned task_priority{5U};
    std::optional<uint8_t> core_id{std::nullopt};
    std::optional<uint32_t> task_caps{std::nullopt};
    bool lru_purge_enable{false};
    std::chrono::seconds recv_wait_timeout{std::chrono::seconds{5}};
    std::chrono::seconds send_wait_timeout{std::chrono::seconds{5}};
    bool enable_so_linger{false};
    std::chrono::seconds linger_timeout{std::chrono::seconds{0}};
    bool keep_alive_enable{false};
    std::chrono::seconds keep_alive_idle{std::chrono::seconds{0}};
    std::chrono::seconds keep_alive_interval{std::chrono::seconds{0}};
    int keep_alive_count{0};
    std::optional<core::zstring_view> if_name{std::nullopt};
    bool uri_match_wildcard{false};
    httpd_uri_match_func_t custom_uri_match_fn{nullptr};
    httpd_open_func_t open_fn{nullptr};
    httpd_close_func_t close_fn{nullptr};
    void *global_user_ctx{nullptr};
    httpd_free_ctx_fn_t global_user_ctx_free_fn{nullptr};
};

/// Registration descriptor for `register_uri()` / `register_uri_scoped()`.
IDF_CPP_EXPORT struct UriConfig {
    core::zstring_view uri{};
    HttpMethod method{HttpMethod::Get};
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    bool is_websocket{false};
    bool handle_ws_control_frames{false};
    std::optional<core::zstring_view> supported_subprotocol{std::nullopt};
#endif
};

// ---------------------------------------------------------------------------
// Free Matching & Query Helpers
// ---------------------------------------------------------------------------

/**
 * @brief Tests whether `uri` matches wildcard template `tmpl` (`*`, `?`, `?*`).
 *
 * Safely copies non-NUL-terminated `tmpl` slices before delegating to
 * `httpd_uri_match_wildcard`; returns `false` on allocation failure.
 */
IDF_CPP_EXPORT [[nodiscard]] bool uri_match_wildcard(std::string_view tmpl,
                                                 std::string_view uri) noexcept;

/// Extracts `key` from `query` (`param1=val1&param2=val2`) without URL-decoding into `out`.
IDF_CPP_EXPORT [[nodiscard]] core::Result<std::string_view>
query_key_value(core::zstring_view query, core::zstring_view key, std::span<char> out) noexcept;

// ---------------------------------------------------------------------------
// Forward Declarations & Callback Aliases
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT class HttpServerView;
IDF_CPP_EXPORT class HttpRequest;
IDF_CPP_EXPORT class AsyncHttpRequest;
IDF_CPP_EXPORT class UriRegistration;

/**
 * @brief URI request callback; returning `Status{}` keeps the connection open, while
 *        returning an error closes the underlying client socket.
 */
IDF_CPP_EXPORT using UriHandler = core::TaskCallback<core::Status(HttpRequest)>;

/**
 * @brief Custom HTTP error callback; returning `Status{}` keeps the connection open
 *        (except `HttpErrorCode::InternalServerError`, which always closes the socket).
 */
IDF_CPP_EXPORT using ErrHandler = core::TaskCallback<core::Status(HttpRequest, HttpErrorCode)>;

IDF_CPP_EXPORT using WorkCallback = core::TaskCallback<void()>;

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
/// Optional WebSocket handshake callbacks (require `CONFIG_HTTPD_WS_{PRE,POST}_HANDSHAKE_CB_SUPPORT`).
IDF_CPP_EXPORT struct WsHandshakeCallbacks {
    UriHandler pre_handshake{};
    UriHandler post_handshake{};
};
#endif

// ---------------------------------------------------------------------------
// HttpRequest & AsyncHttpRequest
// ---------------------------------------------------------------------------

/**
 * @brief Non-owning view over `httpd_req_t*` valid for the duration of a URI/error handler.
 *
 * Response metadata methods (`set_status()`, `set_type()`, `set_hdr()`) store raw pointers
 * inside ESP-IDF without copying — passed strings MUST outlive the subsequent `send()` or
 * `send_chunk()` call and MUST NOT contain `\r` or `\n` (`Error::invalid_arg()`).
 * Calling `send()`, `send_chunk()`, or `send_err()` purges parsed request headers; read any
 * needed request headers before sending a response.
 */
IDF_CPP_EXPORT class HttpRequest {
public:
    constexpr HttpRequest() noexcept = default;
    constexpr explicit HttpRequest(httpd_req_t &req) noexcept : req_(&req) {}
    constexpr explicit HttpRequest(httpd_req_t *req) noexcept : req_(req) {}

    [[nodiscard]] constexpr bool is_valid() const noexcept { return req_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] constexpr httpd_req_t *native_handle() const noexcept { return req_; }

    [[nodiscard]] HttpServerView server() const noexcept;
    [[nodiscard]] std::string_view uri() const noexcept;
    [[nodiscard]] HttpMethod method() const noexcept;
    [[nodiscard]] std::size_t content_len() const noexcept;
    [[nodiscard]] int sock_fd() const noexcept;

    [[nodiscard]] void *sess_ctx() const noexcept;
    void set_sess_ctx(void *ctx, httpd_free_ctx_fn_t free_fn = nullptr,
                      bool ignore_changes = false) noexcept;
    [[nodiscard]] void *global_user_ctx() const noexcept;
    [[nodiscard]] void *global_transport_ctx() const noexcept;

    /// Returns bytes read (`0` on EOF/peer close or empty `buf`), or `timeout()`/`invalid_arg()`/`fail()`.
    [[nodiscard]] core::Result<std::size_t> recv(std::span<std::byte> buf) noexcept;

    [[nodiscard]] std::size_t get_hdr_value_len(core::zstring_view field) const noexcept;
    [[nodiscard]] core::Result<std::string_view> get_hdr_value(core::zstring_view field,
                                                               std::span<char> out) const noexcept;

    [[nodiscard]] std::size_t get_url_query_len() const noexcept;
    [[nodiscard]] core::Result<std::string_view> get_url_query(std::span<char> out) const noexcept;
    [[nodiscard]] core::Result<std::string_view>
    query_key_value(core::zstring_view key, std::span<char> out) const noexcept;
    [[nodiscard]] core::Result<std::string_view> get_cookie(core::zstring_view name,
                                                            std::span<char> out) const noexcept;

    [[nodiscard]] std::size_t raw_req_data_len() const noexcept;
    [[nodiscard]] core::Status raw_req_data(std::span<char> out) const noexcept;

    /// `status` MUST remain valid until `send()`/`send_chunk()` completes and reject `\r`/`\n`.
    [[nodiscard]] core::Status set_status(core::zstring_view status) noexcept;
    /// `content_type` MUST remain valid until `send()`/`send_chunk()` completes and reject `\r`/`\n`.
    [[nodiscard]] core::Status set_type(core::zstring_view content_type) noexcept;
    /// `field` and `value` MUST remain valid until `send()`/`send_chunk()` completes and reject `\r`/`\n`.
    [[nodiscard]] core::Status set_hdr(core::zstring_view field,
                                       core::zstring_view value) noexcept;

    [[nodiscard]] core::Status send(std::span<const std::byte> body) noexcept;
    [[nodiscard]] core::Status send(std::string_view body) noexcept;

    /// Sends one HTTP chunk; an empty span/string terminates the chunked response.
    [[nodiscard]] core::Status send_chunk(std::span<const std::byte> chunk) noexcept;
    [[nodiscard]] core::Status send_chunk(std::string_view chunk) noexcept;
    [[nodiscard]] core::Status end_chunks() noexcept;

    [[nodiscard]] core::Status send_err(HttpErrorCode code) noexcept;
    [[nodiscard]] core::Status send_err(HttpErrorCode code, core::zstring_view message) noexcept;
    /// `status` MUST NOT contain `\r` or `\n` (`Error::invalid_arg()`); purges request headers on send.
    [[nodiscard]] core::Status send_custom_err(core::zstring_view status,
                                               core::zstring_view message) noexcept;

    [[nodiscard]] core::Result<std::size_t> raw_send(std::span<const std::byte> raw) noexcept;
    [[nodiscard]] core::Status handle_err(HttpErrorCode code) noexcept;

    /// Clones request for async handling; pauses `select()` on this socket until `AsyncHttpRequest` completes.
    [[nodiscard]] core::Result<AsyncHttpRequest> begin_async() noexcept;

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    /// Inspects incoming WebSocket frame header (`type`, `final`, `len`) without consuming payload.
    /// Pair with 2-arg `recv_ws_frame(info, buf)` or `recv_ws_frame_part(info, buf)` (never 1-arg `recv_ws_frame(buf)`).
    [[nodiscard]] core::Result<WsFrameInfo> peek_ws_frame() noexcept;
    /// One-shot WebSocket frame receive (parses header and payload; DO NOT call after `peek_ws_frame()`).
    [[nodiscard]] core::Result<WsFrameInfo> recv_ws_frame(std::span<std::byte> buf) noexcept;
    /// Receives payload for a frame previously inspected with `peek_ws_frame()`; succeeds immediately when `info.len == 0` even if `buf.empty()`.
    [[nodiscard]] core::Result<WsFrameInfo> recv_ws_frame(WsFrameInfo info,
                                                          std::span<std::byte> buf) noexcept;
    [[nodiscard]] core::Result<WsFrameInfo> recv_ws_frame_part(WsFrameInfo state,
                                                               std::span<std::byte> buf) noexcept;
    [[nodiscard]] core::Status send_ws_frame(WsFrameType type, std::span<const std::byte> payload,
                                             bool final = true, bool fragmented = false) noexcept;
    [[nodiscard]] core::Status send_ws_text(std::string_view text, bool final = true,
                                            bool fragmented = false) noexcept;
#endif

private:
    httpd_req_t *req_{nullptr};
};

/**
 * @brief Move-only RAII owner for an asynchronously detached `httpd_req_t*`.
 *
 * Calls `httpd_req_async_handler_complete()` in `.complete()` or destructor to free
 * cloned request memory and re-enable `select()` on the client socket.
 */
IDF_CPP_EXPORT class [[nodiscard]] AsyncHttpRequest {
public:
    constexpr AsyncHttpRequest() noexcept = default;
    AsyncHttpRequest(const AsyncHttpRequest &) = delete("AsyncHttpRequest is move-only");
    AsyncHttpRequest &operator=(const AsyncHttpRequest &) =
        delete("AsyncHttpRequest is move-only");

    constexpr AsyncHttpRequest(AsyncHttpRequest &&other) noexcept
        : req_(std::exchange(other.req_, nullptr)) {}

    AsyncHttpRequest &operator=(AsyncHttpRequest &&other) noexcept {
        if (this != &other) {
            reset();
            req_ = std::exchange(other.req_, nullptr);
        }
        return *this;
    }

    ~AsyncHttpRequest() noexcept { reset(); }

    [[nodiscard]] constexpr bool is_valid() const noexcept { return req_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] constexpr HttpRequest request() const noexcept { return HttpRequest{req_}; }
    [[nodiscard]] constexpr httpd_req_t *native_handle() const noexcept { return req_; }

    void reset() noexcept;
    [[nodiscard]] core::Status complete() noexcept;
    [[nodiscard]] constexpr httpd_req_t *release() noexcept {
        return std::exchange(req_, nullptr);
    }

private:
    friend class HttpRequest;
    constexpr explicit AsyncHttpRequest(httpd_req_t *req) noexcept : req_(req) {}

    httpd_req_t *req_{nullptr};
};

// ---------------------------------------------------------------------------
// UriRegistration (Optional Move-Only Scoped URI Guard)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII token returned by `register_uri_scoped()`.
 *
 * Safely becomes a no-op on destruction if the parent `HttpServer` has already stopped
 * or if `unregister_uri()` already removed the handler. Call `release()` to transfer
 * ownership back to the server until `unregister_uri()` or `HttpServer::stop()`.
 */
IDF_CPP_EXPORT class [[nodiscard]] UriRegistration {
public:
    constexpr UriRegistration() noexcept = default;
    UriRegistration(const UriRegistration &) = delete("UriRegistration is move-only");
    UriRegistration &operator=(const UriRegistration &) = delete("UriRegistration is move-only");

    constexpr UriRegistration(UriRegistration &&other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)),
          id_(std::exchange(other.id_, 0ULL)) {}

    UriRegistration &operator=(UriRegistration &&other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
            id_ = std::exchange(other.id_, 0ULL);
        }
        return *this;
    }

    ~UriRegistration() noexcept { reset(); }

    [[nodiscard]] constexpr bool is_valid() const noexcept {
        return handle_ != nullptr && id_ != 0ULL;
    }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    void reset() noexcept;
    [[nodiscard]] core::Status unregister() noexcept;
    constexpr void release() noexcept {
        handle_ = nullptr;
        id_ = 0ULL;
    }

private:
    friend class HttpServerView;
    constexpr UriRegistration(httpd_handle_t handle, uint64_t id) noexcept
        : handle_(handle), id_(id) {}

    httpd_handle_t handle_{nullptr};
    uint64_t id_{0ULL};
};

// ---------------------------------------------------------------------------
// HttpServerView (Copyable Non-Owning External Handle Borrowing)
// ---------------------------------------------------------------------------

/**
 * @brief Copyable non-owning handle borrowing an active `httpd_handle_t`.
 *
 * Enables cross-domain external handle borrowing (e.g., `idf_cpp::prov::HttpdTransport`
 * sharing an application `HttpServer` via `server.view()` or wrapping a C handle).
 * All registered `TaskCallback` contexts are tracked internally and reclaimed cleanly
 * on `unregister_uri()`, `unregister_err_handler()`, or `HttpServer::stop()`.
 *
 * When borrowing an **externally C-owned** `httpd_handle_t` (not managed by `HttpServer`),
 * raw C `httpd_stop()` does not purge the C++ callback registry; callers MUST explicitly
 * unregister all C++-registered URI/error handlers (or destroy all `UriRegistration` guards)
 * prior to calling raw `httpd_stop()`.
 */
IDF_CPP_EXPORT class HttpServerView {
public:
    constexpr HttpServerView() noexcept = default;
    constexpr explicit HttpServerView(httpd_handle_t handle) noexcept : handle_(handle) {}

    [[nodiscard]] constexpr httpd_handle_t native_handle() const noexcept { return handle_; }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] friend constexpr bool operator==(HttpServerView,
                                                   HttpServerView) noexcept = default;

    /// Registers a server-owned URI handler; `handler` must be non-empty and `method != Unknown`.
    [[nodiscard]] core::Status register_uri(const UriConfig &config,
                                            UriHandler handler) const noexcept;
    /// Registers a URI handler managed by a move-only `UriRegistration` guard.
    [[nodiscard]] core::Result<UriRegistration>
    register_uri_scoped(const UriConfig &config, UriHandler handler) const noexcept;

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    [[nodiscard]] core::Status register_ws_uri(const UriConfig &config, UriHandler handler,
                                               WsHandshakeCallbacks hs_cbs = {}) const noexcept;
    [[nodiscard]] core::Result<UriRegistration>
    register_ws_uri_scoped(const UriConfig &config, UriHandler handler,
                           WsHandshakeCallbacks hs_cbs = {}) const noexcept;
#endif

    [[nodiscard]] core::Status unregister_uri(core::zstring_view uri,
                                              HttpMethod method) const noexcept;
    /// Unregisters all handlers matching `uri` across all HTTP methods.
    [[nodiscard]] core::Status unregister_uri(core::zstring_view uri) const noexcept;

    /// Registers (or unsets if `handler` is empty) an HTTP error handler for `code`.
    [[nodiscard]] core::Status register_err_handler(HttpErrorCode code,
                                                    ErrHandler handler) const noexcept;
    [[nodiscard]] core::Status unregister_err_handler(HttpErrorCode code) const noexcept;

    /**
     * @brief Queues `work` for execution on the HTTPD server task.
     *
     * Respects `kQueueWorkBlocking` (`CONFIG_HTTPD_QUEUE_WORK_BLOCKING`): fails immediately
     * with `Error::fail()` when the control UDP mbox is full unless blocking mode is enabled.
     */
    [[nodiscard]] core::Status queue_work(WorkCallback work) const noexcept;

    [[nodiscard]] core::Status sess_trigger_close(int sockfd) const noexcept;
    [[nodiscard]] core::Status sess_update_lru_counter(int sockfd) const noexcept;
    /// Populates `client_fds` with active socket FDs; `client_fds.size()` must fit all active sockets.
    [[nodiscard]] core::Result<std::size_t>
    get_client_list(std::span<int> client_fds) const noexcept;

    [[nodiscard]] void *sess_get_ctx(int sockfd) const noexcept;
    void sess_set_ctx(int sockfd, void *ctx, httpd_free_ctx_fn_t free_fn = nullptr) const noexcept;
    [[nodiscard]] void *sess_get_transport_ctx(int sockfd) const noexcept;
    void sess_set_transport_ctx(int sockfd, void *ctx,
                                httpd_free_ctx_fn_t free_fn = nullptr) const noexcept;
    [[nodiscard]] void *global_user_ctx() const noexcept;
    [[nodiscard]] void *global_transport_ctx() const noexcept;

    [[nodiscard]] core::Status set_recv_override(int sockfd,
                                                 httpd_recv_func_t fn) const noexcept;
    [[nodiscard]] core::Status set_send_override(int sockfd,
                                                 httpd_send_func_t fn) const noexcept;
    [[nodiscard]] core::Status set_pending_override(int sockfd,
                                                    httpd_pending_func_t fn) const noexcept;

    [[nodiscard]] core::Result<std::size_t>
    socket_send(int sockfd, std::span<const std::byte> data, int flags = 0) const noexcept;
    [[nodiscard]] core::Result<std::size_t>
    socket_recv(int sockfd, std::span<std::byte> buf, int flags = 0) const noexcept;

    [[nodiscard]] HttpServerEventId state() const noexcept;

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    [[nodiscard]] WsClientInfo ws_client_info(int sockfd) const noexcept;
    /// Sends a WebSocket frame from outside request context (intended for `queue_work()`).
    [[nodiscard]] core::Status ws_send_frame_async(int sockfd, WsFrameType type,
                                                   std::span<const std::byte> payload,
                                                   bool final = true,
                                                   bool fragmented = false) const noexcept;
    [[nodiscard]] core::Status ws_send_data(int sockfd, WsFrameType type,
                                            std::span<const std::byte> payload,
                                            bool final = true,
                                            bool fragmented = false) const noexcept;
    /// `payload` MUST remain valid until `on_complete` executes on the HTTPD task.
    [[nodiscard]] core::Status
    ws_send_data_async(int sockfd, WsFrameType type, std::span<const std::byte> payload,
                       core::TaskCallback<void(core::Status, int)> on_complete = {},
                       bool final = true, bool fragmented = false) const noexcept;
#endif

private:
    httpd_handle_t handle_{nullptr};
};

// ---------------------------------------------------------------------------
// HttpServer (Move-Only RAII Owner)
// ---------------------------------------------------------------------------

namespace detail {

struct HttpServerTraits {
    using Pointer = httpd_handle_t;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer handle) noexcept;
};

} // namespace detail

/**
 * @brief Move-only RAII owner for an ESP-IDF `httpd_handle_t` instance.
 *
 * Calls `httpd_stop()` on destruction or `stop()`, cleanly draining the server task
 * and freeing all registered C++ URI, error, and queued-work callback contexts.
 * Note: ESP-IDF HTTP server APIs are not generally thread-safe across tasks except
 * `queue_work()`, `sess_trigger_close()`, and `ws_send_data[_async]()`.
 */
IDF_CPP_EXPORT class [[nodiscard]] HttpServer {
public:
    constexpr HttpServer() noexcept = default;

    [[nodiscard]] static core::Result<HttpServer>
    create(const HttpServerConfig &config = {}) noexcept;

    [[nodiscard]] HttpServerView view() const noexcept { return HttpServerView{handle_.get()}; }
    [[nodiscard]] httpd_handle_t native_handle() const noexcept { return handle_.get(); }
    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Stops the server and releases all tracked C++ callback contexts.
    [[nodiscard]] core::Status stop() noexcept;

    /**
     * @brief Releases raw `httpd_handle_t` ownership without calling `httpd_stop()`.
     *
     * Caller assumes responsibility for calling `httpd_stop()` and unregistering any
     * C++-registered URI/error handlers prior to stopping so callback contexts are freed.
     */
    [[nodiscard]] httpd_handle_t release() noexcept { return handle_.release(); }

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

    [[nodiscard]] void *sess_get_transport_ctx(int sockfd) const noexcept {
        return view().sess_get_transport_ctx(sockfd);
    }

    void sess_set_transport_ctx(int sockfd, void *ctx,
                                httpd_free_ctx_fn_t free_fn = nullptr) const noexcept {
        view().sess_set_transport_ctx(sockfd, ctx, free_fn);
    }

    [[nodiscard]] void *global_user_ctx() const noexcept { return view().global_user_ctx(); }
    [[nodiscard]] void *global_transport_ctx() const noexcept {
        return view().global_transport_ctx();
    }

    [[nodiscard]] core::Status set_recv_override(int sockfd,
                                                 httpd_recv_func_t fn) const noexcept {
        return view().set_recv_override(sockfd, fn);
    }

    [[nodiscard]] core::Status set_send_override(int sockfd,
                                                 httpd_send_func_t fn) const noexcept {
        return view().set_send_override(sockfd, fn);
    }

    [[nodiscard]] core::Status set_pending_override(int sockfd,
                                                    httpd_pending_func_t fn) const noexcept {
        return view().set_pending_override(sockfd, fn);
    }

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
    explicit HttpServer(httpd_handle_t raw) noexcept : handle_(raw) {}

    core::UniqueHandle<detail::HttpServerTraits> handle_{};
};

} // namespace idf_cpp::http
