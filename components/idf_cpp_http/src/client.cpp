#include "idf_cpp/http/client.hpp"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <variant>

#include "esp_err.h"
#include "esp_event.h"
#include "esp_http_client.h"
#include "esp_key_config.h"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/sec/polyfill.hpp"
#include "idf_cpp/sec/zeroize.hpp"
#include "idf_cpp/tls/config.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/error.hpp"
#include "idf_cpp/tls/session.hpp"
#include "net/if.h"
#include "sdkconfig.h" // IWYU pragma: keep
#include "soc/soc_caps.h"

namespace idf_cpp::tls::detail {

void acquire_global_ca_session() noexcept;
void release_global_ca_session() noexcept;

} // namespace idf_cpp::tls::detail

namespace idf_cpp::http {

// Parity assertions vs esp_http_client.h
static_assert(errc::http_max_redirect == ESP_ERR_HTTP_MAX_REDIRECT);
static_assert(errc::http_connect == ESP_ERR_HTTP_CONNECT);
static_assert(errc::http_write_data == ESP_ERR_HTTP_WRITE_DATA);
static_assert(errc::http_fetch_header == ESP_ERR_HTTP_FETCH_HEADER);
static_assert(errc::http_invalid_transport == ESP_ERR_HTTP_INVALID_TRANSPORT);
static_assert(errc::http_connecting == ESP_ERR_HTTP_CONNECTING);
static_assert(errc::http_eagain == ESP_ERR_HTTP_EAGAIN);
static_assert(errc::http_connection_closed == ESP_ERR_HTTP_CONNECTION_CLOSED);
static_assert(errc::http_not_modified == ESP_ERR_HTTP_NOT_MODIFIED);
static_assert(errc::http_range_not_satisfiable == ESP_ERR_HTTP_RANGE_NOT_SATISFIABLE);
static_assert(errc::http_read_timeout == ESP_ERR_HTTP_READ_TIMEOUT);
static_assert(errc::http_incomplete_data == ESP_ERR_HTTP_INCOMPLETE_DATA);
static_assert(errc::http_redirect_downgrade == ESP_ERR_HTTP_REDIRECT_DOWNGRADE);
static_assert(errc::http_header_too_long == ESP_ERR_HTTP_HEADER_TOO_LONG);

static_assert(kDefaultClientBufSize == DEFAULT_HTTP_BUF_SIZE);

static_assert(static_cast<uint8_t>(HttpAuthType::None) == HTTP_AUTH_TYPE_NONE);
static_assert(static_cast<uint8_t>(HttpAuthType::Basic) == HTTP_AUTH_TYPE_BASIC);
static_assert(static_cast<uint8_t>(HttpAuthType::Digest) == HTTP_AUTH_TYPE_DIGEST);

static_assert(static_cast<uint8_t>(HttpTransportType::Unknown) == HTTP_TRANSPORT_UNKNOWN);
static_assert(static_cast<uint8_t>(HttpTransportType::OverTcp) == HTTP_TRANSPORT_OVER_TCP);
static_assert(static_cast<uint8_t>(HttpTransportType::OverSsl) == HTTP_TRANSPORT_OVER_SSL);

static_assert(static_cast<int>(HttpClientEventId::Error) == HTTP_EVENT_ERROR);
static_assert(static_cast<int>(HttpClientEventId::OnConnected) == HTTP_EVENT_ON_CONNECTED);
static_assert(static_cast<int>(HttpClientEventId::HeadersSent) == HTTP_EVENT_HEADERS_SENT);
static_assert(static_cast<int>(HttpClientEventId::OnHeader) == HTTP_EVENT_ON_HEADER);
static_assert(static_cast<int>(HttpClientEventId::OnHeadersComplete) ==
              HTTP_EVENT_ON_HEADERS_COMPLETE);
static_assert(static_cast<int>(HttpClientEventId::OnStatusCode) == HTTP_EVENT_ON_STATUS_CODE);
static_assert(static_cast<int>(HttpClientEventId::OnData) == HTTP_EVENT_ON_DATA);
static_assert(static_cast<int>(HttpClientEventId::OnFinish) == HTTP_EVENT_ON_FINISH);
static_assert(static_cast<int>(HttpClientEventId::Disconnected) == HTTP_EVENT_DISCONNECTED);
static_assert(static_cast<int>(HttpClientEventId::Redirect) == HTTP_EVENT_REDIRECT);

static_assert(static_cast<uint8_t>(HttpClientState::Uninit) == HTTP_STATE_UNINIT);
static_assert(static_cast<uint8_t>(HttpClientState::Init) == HTTP_STATE_INIT);
static_assert(static_cast<uint8_t>(HttpClientState::Connecting) == HTTP_STATE_CONNECTING);
static_assert(static_cast<uint8_t>(HttpClientState::Connected) == HTTP_STATE_CONNECTED);
static_assert(static_cast<uint8_t>(HttpClientState::ReqCompleteHeader) ==
              HTTP_STATE_REQ_COMPLETE_HEADER);
static_assert(static_cast<uint8_t>(HttpClientState::ReqCompleteData) ==
              HTTP_STATE_REQ_COMPLETE_DATA);
static_assert(static_cast<uint8_t>(HttpClientState::ResCompleteHeader) ==
              HTTP_STATE_RES_COMPLETE_HEADER);
static_assert(static_cast<uint8_t>(HttpClientState::ResOnDataStart) ==
              HTTP_STATE_RES_ON_DATA_START);
static_assert(static_cast<uint8_t>(HttpClientState::ResCompleteData) ==
              HTTP_STATE_RES_COMPLETE_DATA);
static_assert(static_cast<uint8_t>(HttpClientState::Close) == HTTP_STATE_CLOSE);

namespace detail {

struct ClientStorage {
    esp_http_client_handle_t client{nullptr};
    bool holds_global_ca_ref{false};
    HttpClientEventHandler event_handler{};
    void *user_data{nullptr};
    std::unique_ptr<char[]> common_name_buf{};
    std::unique_ptr<char[]> alpn_char_buf{};
    std::unique_ptr<const char *[]> alpn_ptrs{};
    esp_key_config_t key_cfg{};
    idf_cpp::sec::ZeroizedVector<char> key_password_buf{};
    idf_cpp::sec::RsaDsDataContext pinned_ds_ctx{};
};

void ClientStorageTraits::destroy(Pointer ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
    if (ptr->client != nullptr) {
        (void)esp_http_client_cleanup(ptr->client);
        ptr->client = nullptr;
    }
    const bool release_ca = ptr->holds_global_ca_ref;
    ptr->holds_global_ca_ref = false;
    delete ptr;
    if (release_ca) {
        idf_cpp::tls::detail::release_global_ca_session();
    }
}

} // namespace detail

namespace {

[[nodiscard]] core::Result<esp_http_client_method_t>
to_client_method(HttpMethod method) noexcept {
    switch (method) {
    case HttpMethod::Get:
        return HTTP_METHOD_GET;
    case HttpMethod::Post:
        return HTTP_METHOD_POST;
    case HttpMethod::Put:
        return HTTP_METHOD_PUT;
    case HttpMethod::Patch:
        return HTTP_METHOD_PATCH;
    case HttpMethod::Delete:
        return HTTP_METHOD_DELETE;
    case HttpMethod::Head:
        return HTTP_METHOD_HEAD;
    case HttpMethod::Notify:
        return HTTP_METHOD_NOTIFY;
    case HttpMethod::Subscribe:
        return HTTP_METHOD_SUBSCRIBE;
    case HttpMethod::Unsubscribe:
        return HTTP_METHOD_UNSUBSCRIBE;
    case HttpMethod::Options:
        return HTTP_METHOD_OPTIONS;
    case HttpMethod::Copy:
        return HTTP_METHOD_COPY;
    case HttpMethod::Move:
        return HTTP_METHOD_MOVE;
    case HttpMethod::Lock:
        return HTTP_METHOD_LOCK;
    case HttpMethod::Unlock:
        return HTTP_METHOD_UNLOCK;
    case HttpMethod::Propfind:
        return HTTP_METHOD_PROPFIND;
    case HttpMethod::Proppatch:
        return HTTP_METHOD_PROPPATCH;
    case HttpMethod::Mkcol:
        return HTTP_METHOD_MKCOL;
    case HttpMethod::Report:
        return HTTP_METHOD_REPORT;
    case HttpMethod::Unknown:
        return std::unexpected(core::Error::invalid_arg());
    default:
        return std::unexpected(core::Error::not_supported());
    }
}

[[nodiscard]] core::Result<esp_http_client_proto_ver_t>
to_client_tls_ver(tls::TlsVersion ver) noexcept {
    switch (ver) {
    case tls::TlsVersion::Any:
        return ESP_HTTP_CLIENT_TLS_VER_ANY;
    case tls::TlsVersion::Tls1_2:
        return ESP_HTTP_CLIENT_TLS_VER_TLS_1_2;
    case tls::TlsVersion::Tls1_3:
        if constexpr (!tls::caps::kTls13Enabled) {
            return std::unexpected(core::Error::not_supported());
        } else {
            return ESP_HTTP_CLIENT_TLS_VER_TLS_1_3;
        }
    }
    return std::unexpected(core::Error::invalid_arg());
}

[[nodiscard]] core::Result<esp_http_client_addr_type_t>
to_client_addr_type(tls::AddrFamily af) noexcept {
    switch (af) {
    case tls::AddrFamily::Unspecified:
        return HTTP_ADDR_TYPE_UNSPEC;
    case tls::AddrFamily::Ipv4:
        return HTTP_ADDR_TYPE_INET;
    case tls::AddrFamily::Ipv6:
        return HTTP_ADDR_TYPE_INET6;
    }
    return std::unexpected(core::Error::invalid_arg());
}

[[nodiscard]] bool starts_with_https_ci(std::string_view url) noexcept {
    if (url.size() < 8U) {
        return false;
    }
    constexpr std::string_view kPrefix = "https://";
    for (std::size_t i = 0U; i < kPrefix.size(); ++i) {
        char ch = url[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch + ('a' - 'A'));
        }
        if (ch != kPrefix[i]) {
            return false;
        }
    }
    return true;
}

esp_err_t client_event_trampoline(esp_http_client_event_t *evt) noexcept {
    if (evt == nullptr) {
        return ESP_FAIL;
    }
    auto *st = static_cast<detail::ClientStorage *>(evt->user_data);
    if (st == nullptr || !st->event_handler) {
        return ESP_OK;
    }

    HttpClientEvent cpp_ev{};
    cpp_ev.id = static_cast<HttpClientEventId>(static_cast<int>(evt->event_id));
    cpp_ev.client = HttpClientView{evt->client};
    cpp_ev.user_data = st->user_data;

    if (evt->data != nullptr && evt->data_len > 0) {
        cpp_ev.data = std::span<const std::byte>{static_cast<const std::byte *>(evt->data),
                                                 static_cast<std::size_t>(evt->data_len)};
    }
    if (cpp_ev.id == HttpClientEventId::OnStatusCode && evt->data != nullptr &&
        evt->data_len == static_cast<int>(sizeof(int))) {
        std::memcpy(&cpp_ev.status_code, evt->data, sizeof(int));
    }
    if (cpp_ev.id == HttpClientEventId::OnHeader) {
        if (evt->header_key != nullptr) {
            cpp_ev.header_key = std::string_view{evt->header_key};
        }
        if (evt->header_value != nullptr) {
            cpp_ev.header_value = std::string_view{evt->header_value};
        }
    }

    const core::Status res = st->event_handler(cpp_ev);
    if (res.has_value()) {
        return ESP_OK;
    }
    const esp_err_t code = res.error().code();
    return code != ESP_OK ? code : ESP_FAIL;
}

[[nodiscard]] core::Status copy_alpn_protocols(std::span<const core::zstring_view> protocols,
                                               std::unique_ptr<char[]> &out_chars,
                                               std::unique_ptr<const char *[]> &out_ptrs,
                                               const char **&cfg_slot) noexcept {
    if (protocols.empty()) {
        return {};
    }
    if constexpr (!tls::caps::kAlpnEnabled || !kClientHttpsSupported) {
        return std::unexpected(core::Error::not_supported());
    } else {
        std::size_t total_chars = 0U;
        for (const core::zstring_view p : protocols) {
            if (p.empty()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if (p.size() + 1U > std::numeric_limits<std::size_t>::max() - total_chars) {
                return std::unexpected(core::Error::invalid_size());
            }
            total_chars += p.size() + 1U;
        }
        std::unique_ptr<char[]> chars(new (std::nothrow) char[total_chars]);
        std::unique_ptr<const char *[]> ptrs(
            new (std::nothrow) const char *[protocols.size() + 1U]);
        if (!chars || !ptrs) {
            return std::unexpected(core::Error::no_mem());
        }
        std::size_t offset = 0U;
        for (std::size_t i = 0U; i < protocols.size(); ++i) {
            const std::size_t bytes = protocols[i].size() + 1U;
            std::memcpy(chars.get() + offset, protocols[i].c_str(), bytes);
            ptrs[i] = chars.get() + offset;
            offset += bytes;
        }
        ptrs[protocols.size()] = nullptr;
        out_chars = std::move(chars);
        out_ptrs = std::move(ptrs);
        cfg_slot = out_ptrs.get();
        return {};
    }
}

} // namespace

const char *HttpClientEventBase::base() noexcept {
    return ESP_HTTP_CLIENT_EVENT;
}

// ---------------------------------------------------------------------------
// HttpClientView
// ---------------------------------------------------------------------------

core::Status HttpClientView::set_url(core::zstring_view url) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (url.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_http_client_set_url(handle_, url.c_str()));
}

core::Result<std::string_view> HttpClientView::get_url(std::span<char> out) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (out.empty() || out.data() == nullptr ||
        out.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const esp_err_t err =
        esp_http_client_get_url(handle_, out.data(), static_cast<int>(out.size()));
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return std::string_view{out.data(), ::strnlen(out.data(), out.size())};
}

core::Status HttpClientView::set_method(HttpMethod method) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto c_method = to_client_method(method);
    if (!c_method) {
        return std::unexpected(c_method.error());
    }
    return core::make_status(esp_http_client_set_method(handle_, *c_method));
}

core::Status HttpClientView::set_header(core::zstring_view key,
                                        core::zstring_view value) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (key.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_http_client_set_header(handle_, key.c_str(), value.c_str()));
}

core::Status HttpClientView::set_header(core::zstring_view key,
                                        std::optional<core::zstring_view> value) const noexcept {
    if (!value.has_value()) {
        return delete_header(key);
    }
    return set_header(key, *value);
}

core::Status HttpClientView::delete_header(core::zstring_view key) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (key.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_http_client_delete_header(handle_, key.c_str()));
}

core::Status HttpClientView::delete_all_headers() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_delete_all_headers(handle_));
}

core::Result<std::string_view>
HttpClientView::get_header(core::zstring_view key) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (key.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    char *val = nullptr;
    const esp_err_t err = esp_http_client_get_header(handle_, key.c_str(), &val);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (val == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    return std::string_view{val};
}

core::Result<std::string_view>
HttpClientView::get_response_header(core::zstring_view key) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (key.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
#if defined(CONFIG_ESP_HTTP_CLIENT_SAVE_RESPONSE_HEADERS) && \
    (CONFIG_ESP_HTTP_CLIENT_SAVE_RESPONSE_HEADERS)
    char *val = nullptr;
    const esp_err_t err = esp_http_client_get_response_header(handle_, key.c_str(), &val);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (val == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    return std::string_view{val};
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status
HttpClientView::set_username(std::optional<core::zstring_view> username) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_set_username(
        handle_, username.has_value() ? username->c_str() : nullptr));
}

core::Result<std::optional<std::string_view>> HttpClientView::get_username() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    char *val = nullptr;
    const esp_err_t err = esp_http_client_get_username(handle_, &val);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (val == nullptr) {
        return std::optional<std::string_view>{std::nullopt};
    }
    return std::optional<std::string_view>{std::string_view{val}};
}

core::Status
HttpClientView::set_password(std::optional<core::zstring_view> password) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_set_password(
        handle_, password.has_value() ? password->c_str() : nullptr));
}

core::Result<std::optional<std::string_view>> HttpClientView::get_password() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    char *val = nullptr;
    const esp_err_t err = esp_http_client_get_password(handle_, &val);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (val == nullptr) {
        return std::optional<std::string_view>{std::nullopt};
    }
    return std::optional<std::string_view>{std::string_view{val}};
}

core::Status HttpClientView::set_auth_type(HttpAuthType auth_type) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_set_authtype(
        handle_, static_cast<esp_http_client_auth_type_t>(static_cast<uint8_t>(auth_type))));
}

core::Status HttpClientView::set_post_field(std::span<const std::byte> data) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        (!data.empty() && data.data() == nullptr)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (data.empty()) {
        const esp_err_t clr_err = esp_http_client_set_post_field(handle_, nullptr, 0);
        // ESP-IDF v6.1 regression: clearing post field calls http_header_delete("Content-Type"),
        // which returns ESP_ERR_NOT_FOUND when Content-Type was never set.
        if (clr_err == ESP_ERR_NOT_FOUND) {
            return {};
        }
        return core::make_status(clr_err);
    }
    esp_err_t err = esp_http_client_set_post_field(
        handle_, reinterpret_cast<const char *>(data.data()), static_cast<int>(data.size()));
    if (err == ESP_ERR_NOT_FOUND) {
        // ESP-IDF v6.1 regression: http_header_get() returns ESP_ERR_NOT_FOUND when
        // "Content-Type" is not yet set, causing esp_http_client_set_post_field() to
        // return early before setting its default Content-Type.
        const esp_err_t ct_err =
            esp_http_client_set_header(handle_, "Content-Type", "application/x-www-form-urlencoded");
        if (ct_err != ESP_OK) {
            return std::unexpected(core::Error{ct_err});
        }
        err = esp_http_client_set_post_field(
            handle_, reinterpret_cast<const char *>(data.data()), static_cast<int>(data.size()));
    }
    return core::make_status(err);
}

core::Status HttpClientView::set_post_field(std::string_view data) const noexcept {
    return set_post_field(std::as_bytes(std::span{data}));
}

core::Status HttpClientView::clear_post_field() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_err_t clr_err = esp_http_client_set_post_field(handle_, nullptr, 0);
    if (clr_err == ESP_ERR_NOT_FOUND) {
        return {};
    }
    return core::make_status(clr_err);
}

core::Result<std::span<const std::byte>> HttpClientView::get_post_field() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    char *ptr = nullptr;
    const int len = esp_http_client_get_post_field(handle_, &ptr);
    if (ptr == nullptr || len <= 0) {
        return std::span<const std::byte>{};
    }
    return std::span<const std::byte>{reinterpret_cast<const std::byte *>(ptr),
                                      static_cast<std::size_t>(len)};
}

core::Status HttpClientView::set_timeout(std::chrono::milliseconds timeout) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (timeout.count() < 0 ||
        timeout.count() > static_cast<int64_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        esp_http_client_set_timeout_ms(handle_, static_cast<int>(timeout.count())));
}

int HttpClientView::status_code() const noexcept {
    if (handle_ == nullptr) {
        return -1;
    }
    return esp_http_client_get_status_code(handle_);
}

int64_t HttpClientView::content_length() const noexcept {
    if (handle_ == nullptr) {
        return -1;
    }
    return esp_http_client_get_content_length(handle_);
}

core::Result<int64_t> HttpClientView::content_range() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_GET_CONTENT_RANGE) && \
    (CONFIG_ESP_HTTP_CLIENT_ENABLE_GET_CONTENT_RANGE)
    return esp_http_client_get_content_range(handle_);
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

bool HttpClientView::is_chunked_response() const noexcept {
    if (handle_ == nullptr) {
        return false;
    }
    return esp_http_client_is_chunked_response(handle_);
}

bool HttpClientView::is_complete_data_received() const noexcept {
    if (handle_ == nullptr) {
        return false;
    }
    return esp_http_client_is_complete_data_received(handle_);
}

bool HttpClientView::is_persistent_connection() const noexcept {
    if (handle_ == nullptr) {
        return false;
    }
    return esp_http_client_is_persistent_connection(handle_);
}

HttpClientState HttpClientView::state() const noexcept {
    if (handle_ == nullptr) {
        return HttpClientState::Uninit;
    }
    return static_cast<HttpClientState>(static_cast<uint8_t>(esp_http_client_get_state(handle_)));
}

HttpTransportType HttpClientView::transport_type() const noexcept {
    if (handle_ == nullptr) {
        return HttpTransportType::Unknown;
    }
    return static_cast<HttpTransportType>(
        static_cast<uint8_t>(esp_http_client_get_transport_type(handle_)));
}

core::Result<int> HttpClientView::get_errno() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int err = esp_http_client_get_errno(handle_);
    if (err < 0) {
        return std::unexpected(core::Error::invalid_state());
    }
    return err;
}

int HttpClientView::get_socket() const noexcept {
    if (handle_ == nullptr) {
        return -1;
    }
    return esp_http_client_get_socket(handle_);
}

core::Result<tls::TlsLastError> HttpClientView::last_tls_error() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    int stack_err = 0;
    int cert_flags = 0;
    const esp_err_t err =
        esp_http_client_get_and_clear_last_tls_error(handle_, &stack_err, &cert_flags);
    if (err == ESP_ERR_INVALID_STATE && stack_err == 0 && cert_flags == 0) {
        return std::unexpected(core::Error::invalid_state());
    }
    tls::TlsLastError out{};
    out.esp_err = err;
    out.tls_stack_err = stack_err;
    out.cert_verify_flags = cert_flags;
    if (cert_flags != 0) {
        out.source = tls::TlsErrorType::MbedtlsCertFlags;
    } else if (stack_err != 0) {
        out.source = tls::TlsErrorType::Mbedtls;
    } else if (err != ESP_OK) {
        out.source = tls::TlsErrorType::Esp;
    }
    return out;
}

// ---------------------------------------------------------------------------
// HttpClient
// ---------------------------------------------------------------------------

core::Result<HttpClient> HttpClient::create(HttpClientConfig config) noexcept {
    const bool has_url = config.url.has_value() && !config.url->empty();
    const bool has_host = config.host.has_value() && !config.host->empty();
    if (!has_url && !has_host) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.timeout.count() < 0 ||
        config.timeout.count() > static_cast<int64_t>(std::numeric_limits<int>::max()) ||
        config.buffer_size < 0 || config.buffer_size_tx < 0 || config.max_redirection_count < 0 ||
        config.keep_alive_idle.count() < 0 ||
        config.keep_alive_idle.count() > static_cast<int64_t>(std::numeric_limits<int>::max()) ||
        config.keep_alive_interval.count() < 0 ||
        config.keep_alive_interval.count() >
            static_cast<int64_t>(std::numeric_limits<int>::max()) ||
        config.keep_alive_count < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const int anchor_count = static_cast<int>(config.use_crt_bundle) +
                             static_cast<int>(config.use_global_ca_store) +
                             static_cast<int>(config.ca_cert.has_value());
    if (anchor_count > 1) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.skip_cert_common_name_check && config.common_name.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.common_name.has_value() && config.common_name->empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.client_key.has_value() && config.ds_data.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const bool has_client_priv = config.client_key.has_value() || config.ds_data.has_value();
    if (config.client_cert.has_value() != has_client_priv) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const bool wants_https =
        (config.transport_type == HttpTransportType::OverSsl) ||
        (has_url && starts_with_https_ci(config.url->view()));
    if (wants_https && !kClientHttpsSupported) {
        return std::unexpected(core::Error::not_supported());
    }

    if (config.use_crt_bundle && (!tls::caps::kCrtBundleEnabled ||
                                  tls::CrtBundle::native_attach_fn() == nullptr)) {
        return std::unexpected(core::Error::not_supported());
    }

    if (config.custom_transport.is_valid() &&
        (!kClientCustomTransportSupported || !kClientHttpsSupported)) {
        return std::unexpected(core::Error::not_supported());
    }

    const auto method = to_client_method(config.method);
    if (!method) {
        return std::unexpected(method.error());
    }
    const auto tls_ver = to_client_tls_ver(config.tls_version);
    if (!tls_ver) {
        return std::unexpected(tls_ver.error());
    }
    const auto addr_type = to_client_addr_type(config.addr_type);
    if (!addr_type) {
        return std::unexpected(addr_type.error());
    }

    struct ifreq ifr{};
    if (config.if_name.has_value()) {
        if (config.if_name->empty() || config.if_name->size() >= sizeof(ifr.ifr_name)) {
            return std::unexpected(core::Error::invalid_arg());
        }
        std::memcpy(ifr.ifr_name, config.if_name->data(), config.if_name->size());
        ifr.ifr_name[config.if_name->size()] = '\0';
    }

    std::unique_ptr<detail::ClientStorage> st(new (std::nothrow) detail::ClientStorage{});
    if (!st) {
        return std::unexpected(core::Error::no_mem());
    }
    st->event_handler = std::move(config.event_handler);
    st->user_data = config.user_data;

    esp_http_client_config_t c_cfg{};
    if (has_url) {
        c_cfg.url = config.url->c_str();
    }
    if (has_host) {
        c_cfg.host = config.host->c_str();
        c_cfg.path = config.path.has_value() ? config.path->c_str() : "/";
    } else if (config.path.has_value()) {
        c_cfg.path = config.path->c_str();
    }
    c_cfg.port = static_cast<int>(config.port);
    c_cfg.username = config.username.has_value() ? config.username->c_str() : nullptr;
    c_cfg.password = config.password.has_value() ? config.password->c_str() : nullptr;
    c_cfg.auth_type =
        static_cast<esp_http_client_auth_type_t>(static_cast<uint8_t>(config.auth_type));
    c_cfg.query = config.query.has_value() ? config.query->c_str() : nullptr;

    if (config.ca_cert.has_value()) {
        if (const auto *pem = std::get_if<tls::PemView>(&*config.ca_cert)) {
            c_cfg.cert_pem = pem->c_str();
            c_cfg.cert_len = 0U; // ESP-IDF interprets 0 as NUL-terminated PEM
        } else if (const auto *der = std::get_if<tls::DerView>(&*config.ca_cert)) {
            c_cfg.cert_der = reinterpret_cast<const char *>(der->bytes().data());
            c_cfg.cert_len = der->bytes().size();
        }
    }

    if (config.client_cert.has_value()) {
        if (const auto *pem = std::get_if<tls::PemView>(&*config.client_cert)) {
            c_cfg.client_cert_pem = pem->c_str();
            c_cfg.client_cert_len = 0U;
        } else if (const auto *der = std::get_if<tls::DerView>(&*config.client_cert)) {
            c_cfg.client_cert_der = reinterpret_cast<const char *>(der->bytes().data());
            c_cfg.client_cert_len = der->bytes().size();
        }
    }

    if (config.client_key.has_value()) {
        if (const auto *pem_or_der = std::get_if<tls::PemOrDerPrivateKey>(&*config.client_key)) {
            if (const auto *pem = std::get_if<tls::PemView>(&pem_or_der->key)) {
                c_cfg.client_key_pem = pem->c_str();
                c_cfg.client_key_len = 0U;
            } else if (const auto *der = std::get_if<tls::DerView>(&pem_or_der->key)) {
                c_cfg.client_key_pem = reinterpret_cast<const char *>(der->bytes().data());
                c_cfg.client_key_len = der->bytes().size();
            }
            if (pem_or_der->password.has_value()) {
                const core::zstring_view pwd = *pem_or_der->password;
                const std::span<const char> pwd_span{pwd.c_str(), pwd.size() + 1U};
                IDF_CPP_RETURN_IF_ERROR(st->key_password_buf.assign(pwd_span));
                c_cfg.client_key_password = st->key_password_buf.data();
                c_cfg.client_key_password_len = pwd.size();
            }
        } else if (const auto *psa_view = std::get_if<idf_cpp::sec::PsaKeyView>(&*config.client_key)) {
            if (!psa_view->is_valid()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if (auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
                return std::unexpected(psa_st.error().to_error());
            }
            st->key_cfg.source = ESP_KEY_SOURCE_PSA;
            st->key_cfg.psa.key_id = psa_view->id().raw();
            c_cfg.client_key = &st->key_cfg;
        } else if (const auto *ecdsa_ref =
                       std::get_if<tls::EcdsaEfuseKeyRef>(&*config.client_key)) {
            if constexpr (!tls::caps::kHasEcdsaPeripheral) {
                (void)ecdsa_ref;
                return std::unexpected(core::Error::not_supported());
            } else {
#if defined(CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN) && (CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN)
                c_cfg.use_ecdsa_peripheral = true;
                c_cfg.ecdsa_key_efuse_blk = ecdsa_ref->efuse_blk();
                c_cfg.ecdsa_key_efuse_blk_high = ecdsa_ref->efuse_blk_high();
                if (ecdsa_ref->curve() == tls::EcdsaCurve::Secp384r1) {
#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && (SOC_ECDSA_SUPPORT_CURVE_P384)
                    c_cfg.ecdsa_curve = ESP_HTTP_CLIENT_ECDSA_CURVE_SECP384R1;
#else
                    return std::unexpected(core::Error::not_supported());
#endif
                } else {
                    c_cfg.ecdsa_curve = ESP_HTTP_CLIENT_ECDSA_CURVE_SECP256R1;
                }
#else
                (void)ecdsa_ref;
                return std::unexpected(core::Error::not_supported());
#endif
            }
        }
    }

    c_cfg.tls_version = *tls_ver;
    c_cfg.user_agent = config.user_agent.has_value() ? config.user_agent->c_str() : nullptr;
    c_cfg.method = *method;
    c_cfg.timeout_ms = static_cast<int>(config.timeout.count());
    c_cfg.disable_auto_redirect = config.disable_auto_redirect;
    c_cfg.max_redirection_count = config.max_redirection_count;
    c_cfg.max_authorization_retries = config.max_authorization_retries;
    c_cfg.event_handler = &client_event_trampoline;
    c_cfg.transport_type =
        static_cast<esp_http_client_transport_t>(static_cast<uint8_t>(config.transport_type));
    c_cfg.buffer_size = config.buffer_size;
    c_cfg.buffer_size_tx = config.buffer_size_tx;
    c_cfg.user_data = st.get();
    c_cfg.is_async = config.is_async;
    c_cfg.use_global_ca_store = config.use_global_ca_store;
    c_cfg.skip_cert_common_name_check = config.skip_cert_common_name_check;

    if (config.common_name.has_value()) {
        st->common_name_buf.reset(new (std::nothrow) char[config.common_name->size() + 1U]);
        if (!st->common_name_buf) {
            return std::unexpected(core::Error::no_mem());
        }
        std::memcpy(st->common_name_buf.get(), config.common_name->c_str(),
                    config.common_name->size() + 1U);
        c_cfg.common_name = st->common_name_buf.get();
    }

    if (config.use_crt_bundle) {
        c_cfg.crt_bundle_attach = tls::CrtBundle::native_attach_fn();
    }

    c_cfg.keep_alive_enable = config.keep_alive_enable;
    c_cfg.keep_alive_idle = static_cast<int>(config.keep_alive_idle.count());
    c_cfg.keep_alive_interval = static_cast<int>(config.keep_alive_interval.count());
    c_cfg.keep_alive_count = config.keep_alive_count;
    c_cfg.if_name = config.if_name.has_value() ? &ifr : nullptr;

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS) && (CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS)
    IDF_CPP_RETURN_IF_ERROR(copy_alpn_protocols(config.alpn_protocols, st->alpn_char_buf,
                                            st->alpn_ptrs, c_cfg.alpn_protos));
#else
    if (!config.alpn_protocols.empty()) {
        return std::unexpected(core::Error::not_supported());
    }
#endif

    if (config.ds_data.has_value()) {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_ESP_TLS_USE_DS_PERIPHERAL) && (CONFIG_ESP_TLS_USE_DS_PERIPHERAL)
        if (!config.ds_data->is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
            return std::unexpected(psa_st.error().to_error());
        }
        st->pinned_ds_ctx = config.ds_data->context();
        const void *ds_ptr = st->pinned_ds_ctx.native_ds_data_ctx();
        if (ds_ptr == nullptr) {
            return std::unexpected(core::Error::not_supported());
        }
        c_cfg.ds_data = const_cast<void *>(ds_ptr);
#else
        return std::unexpected(core::Error::not_supported());
#endif
    }

#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    c_cfg.save_client_session = config.save_client_session;
#else
    if (config.save_client_session) {
        return std::unexpected(core::Error::not_supported());
    }
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS) && (CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS) && \
    defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT) && \
    (CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT)
    c_cfg.transport = config.custom_transport.native_handle();
#endif

    c_cfg.addr_type = *addr_type;

    if (config.dyn_buf_strategy.has_value()) {
#if defined(CONFIG_MBEDTLS_DYNAMIC_BUFFER) && (CONFIG_MBEDTLS_DYNAMIC_BUFFER)
        if (*config.dyn_buf_strategy != tls::DynamicBufferStrategy::RxStatic) {
            return std::unexpected(core::Error::invalid_arg());
        }
        c_cfg.tls_dyn_buf_strategy = HTTP_TLS_DYN_BUF_RX_STATIC;
#else
        return std::unexpected(core::Error::not_supported());
#endif
    }

    if (config.use_global_ca_store) {
        idf_cpp::tls::detail::acquire_global_ca_session();
        st->holds_global_ca_ref = true;
    }

    st->client = esp_http_client_init(&c_cfg);
    if (st->client == nullptr) {
        detail::ClientStorageTraits::destroy(st.release());
        return std::unexpected(core::Error::fail());
    }
    return HttpClient{st.release()};
}

HttpClientView HttpClient::view() const noexcept {
    const detail::ClientStorage *st = storage_.get();
    return HttpClientView{st != nullptr ? st->client : nullptr};
}

::esp_http_client *HttpClient::native_handle() const noexcept {
    return view().native_handle();
}

core::Status HttpClient::perform() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_perform(raw));
}

core::Status HttpClient::prepare() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_prepare(raw));
}

core::Status HttpClient::request_send(int write_len) noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_request_send(raw, write_len));
}

core::Status HttpClient::cancel_request() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_cancel_request(raw));
}

core::Status HttpClient::open(int write_len) noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_open(raw, write_len));
}

core::Result<std::size_t> HttpClient::write(std::span<const std::byte> data) noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        (!data.empty() && data.data() == nullptr)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const char *src = data.empty() ? "" : reinterpret_cast<const char *>(data.data());
    const int ret = esp_http_client_write(raw, src, static_cast<int>(data.size()));
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return static_cast<std::size_t>(ret);
}

core::Result<std::size_t> HttpClient::write(std::string_view data) noexcept {
    return write(std::as_bytes(std::span{data}));
}

core::Status HttpClient::chunk_write_begin(std::size_t len) noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (len == 0U || len > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (esp_http_client_chunk_write_begin(raw, static_cast<int>(len)) != 0) {
        return std::unexpected(core::Error::fail());
    }
    return {};
}

core::Status HttpClient::chunk_write_end(bool last_chunk) noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (esp_http_client_chunk_write_end(raw, last_chunk) != 0) {
        return std::unexpected(core::Error::fail());
    }
    return {};
}

core::Result<int64_t> HttpClient::fetch_headers() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int64_t ret = esp_http_client_fetch_headers(raw);
    if (ret == -ESP_ERR_HTTP_EAGAIN) {
        return std::unexpected(errc::http_eagain);
    }
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return ret;
}

core::Result<std::size_t> HttpClient::read(std::span<std::byte> buf) noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (buf.empty() || buf.data() == nullptr ||
        buf.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const int ret = esp_http_client_read(raw, reinterpret_cast<char *>(buf.data()),
                                         static_cast<int>(buf.size()));
    if (ret == -ESP_ERR_HTTP_EAGAIN) {
        return std::unexpected(errc::http_eagain);
    }
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return static_cast<std::size_t>(ret);
}

core::Result<std::size_t> HttpClient::read_response(std::span<std::byte> buf) noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (buf.empty() || buf.data() == nullptr ||
        buf.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const int ret = esp_http_client_read_response(raw, reinterpret_cast<char *>(buf.data()),
                                                  static_cast<int>(buf.size()));
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return static_cast<std::size_t>(ret);
}

core::Result<std::size_t> HttpClient::flush_response() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    int discarded = 0;
    const esp_err_t err = esp_http_client_flush_response(raw, &discarded);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return discarded >= 0 ? static_cast<std::size_t>(discarded) : 0U;
}

core::Status HttpClient::clear_response_buffer() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_clear_response_buffer(raw));
}

core::Status HttpClient::close() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_close(raw));
}

core::Status HttpClient::redirect() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_set_redirection(raw));
}

core::Status HttpClient::reset_redirect_counter() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_reset_redirect_counter(raw));
}

core::Status HttpClient::set_auth_data(std::string_view auth_data) noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (auth_data.empty() || auth_data.data() == nullptr ||
        auth_data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        esp_http_client_set_auth_data(raw, auth_data.data(), static_cast<int>(auth_data.size())));
}

core::Status HttpClient::add_auth() noexcept {
    ::esp_http_client *raw = native_handle();
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_http_client_add_auth(raw));
}

core::Status HttpClient::set_event_handler(HttpClientEventHandler handler) noexcept {
    detail::ClientStorage *st = storage_.get();
    if (st == nullptr || st->client == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    st->event_handler = std::move(handler);
    IDF_CPP_RETURN_IF_ESP_ERR(esp_http_client_set_user_data(st->client, st));
    return core::make_status(
        esp_http_client_set_event_handler(st->client, &client_event_trampoline));
}

core::Status HttpClient::set_user_data(void *user_data) noexcept {
    detail::ClientStorage *st = storage_.get();
    if (st == nullptr || st->client == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    st->user_data = user_data;
    return {};
}

void *HttpClient::user_data() const noexcept {
    const detail::ClientStorage *st = storage_.get();
    return st != nullptr ? st->user_data : nullptr;
}

} // namespace idf_cpp::http
