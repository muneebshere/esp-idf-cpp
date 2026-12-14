#include "idf_cpp/http/transport.hpp"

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
#include "esp_key_config.h"
#include "esp_tls.h"
#include "esp_tls_errors.h"
#include "esp_transport.h"
#if defined(CONFIG_LWIP_IPV4) && (CONFIG_LWIP_IPV4)
#include "esp_transport_socks_proxy.h"
#endif
#include "esp_transport_ssl.h"
#include "esp_transport_tcp.h"
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
#include "esp_transport_ws.h"
#endif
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

// Parity assertions vs esp_transport.h / esp_transport_ws.h / esp_transport_socks_proxy.h
static_assert(errc::tcp_transport_connection_timeout ==
              ESP_ERR_TCP_TRANSPORT_CONNECTION_TIMEOUT);
static_assert(errc::tcp_transport_connection_closed_by_fin ==
              ESP_ERR_TCP_TRANSPORT_CONNECTION_CLOSED_BY_FIN);
static_assert(errc::tcp_transport_connection_failed ==
              ESP_ERR_TCP_TRANSPORT_CONNECTION_FAILED);
static_assert(errc::tcp_transport_no_mem == ESP_ERR_TCP_TRANSPORT_NO_MEM);

static_assert(static_cast<int>(TcpTransportError::NoMem) ==
              static_cast<int>(ERR_TCP_TRANSPORT_NO_MEM));
static_assert(static_cast<int>(TcpTransportError::ConnectionFailed) ==
              static_cast<int>(ERR_TCP_TRANSPORT_CONNECTION_FAILED));
static_assert(static_cast<int>(TcpTransportError::ConnectionClosedByFin) ==
              static_cast<int>(ERR_TCP_TRANSPORT_CONNECTION_CLOSED_BY_FIN));
static_assert(static_cast<int>(TcpTransportError::ConnectionTimeout) ==
              static_cast<int>(ERR_TCP_TRANSPORT_CONNECTION_TIMEOUT));

#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
static_assert(static_cast<uint16_t>(WsTransportOpcode::Cont) == WS_TRANSPORT_OPCODES_CONT);
static_assert(static_cast<uint16_t>(WsTransportOpcode::Text) == WS_TRANSPORT_OPCODES_TEXT);
static_assert(static_cast<uint16_t>(WsTransportOpcode::Binary) == WS_TRANSPORT_OPCODES_BINARY);
static_assert(static_cast<uint16_t>(WsTransportOpcode::Close) == WS_TRANSPORT_OPCODES_CLOSE);
static_assert(static_cast<uint16_t>(WsTransportOpcode::Ping) == WS_TRANSPORT_OPCODES_PING);
static_assert(static_cast<uint16_t>(WsTransportOpcode::Pong) == WS_TRANSPORT_OPCODES_PONG);
static_assert(static_cast<uint16_t>(WsTransportOpcode::Fin) == WS_TRANSPORT_OPCODES_FIN);
static_assert(static_cast<uint16_t>(WsTransportOpcode::None) == WS_TRANSPORT_OPCODES_NONE);
#endif

#if defined(CONFIG_LWIP_IPV4) && (CONFIG_LWIP_IPV4)
static_assert(static_cast<uint8_t>(SocksVersion::Socks4) == SOCKS4);
static_assert(static_cast<uint8_t>(SocksProxyError::Success) == SOCKS_RESPONSE_SUCCESS);
static_assert(static_cast<uint8_t>(SocksProxyError::TargetNotFound) ==
              SOCKS_RESPONSE_TARGET_NOT_FOUND);
static_assert(static_cast<uint8_t>(SocksProxyError::ProxyUnreachable) ==
              SOCKS_RESPONSE_PROXY_UNREACHABLE);
static_assert(static_cast<uint8_t>(SocksProxyError::Timeout) == SOCKS_TIMEOUT);
#endif

namespace detail {

struct TransportAuxStorage {
    esp_transport_handle_t handle{nullptr};
    bool is_ws{false};
    bool holds_global_ca_ref{false};
    esp_transport_keep_alive_t keep_alive_cfg{};
    struct ifreq ifreq_cfg{};
    std::unique_ptr<char[]> common_name_buf{};
    std::unique_ptr<char[]> alpn_char_buf{};
    std::unique_ptr<const char *[]> alpn_ptrs{};
    std::unique_ptr<int[]> ciphersuites_buf{};
#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION) && (CONFIG_ESP_TLS_PSK_VERIFICATION)
    psk_hint_key_t psk_cfg{};
#endif
    std::unique_ptr<char[]> psk_hint_buf{};
    idf_cpp::sec::ZeroizedVector<uint8_t> psk_key_buf{};
    esp_key_config_t key_cfg{};
    idf_cpp::sec::ZeroizedVector<char> key_password_buf{};
    idf_cpp::sec::RsaDsDataContext pinned_ds_ctx{};
    WsHeaderHook ws_header_hook{};
    TransportAuxStorage *next{nullptr};
};

struct TransportListStorage {
    esp_transport_list_handle_t list{nullptr};
    TransportAuxStorage *aux_head{nullptr};
};

void TransportHandleTraits::destroy(Pointer handle) noexcept {
    if (handle != nullptr) {
        (void)esp_transport_destroy(handle);
    }
}

void TransportAuxTraits::destroy(Pointer ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
    const bool release_ca = ptr->holds_global_ca_ref;
    ptr->holds_global_ca_ref = false;
    delete ptr;
    if (release_ca) {
        idf_cpp::tls::detail::release_global_ca_session();
    }
}

void TransportListStorageTraits::destroy(Pointer ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
    if (ptr->list != nullptr) {
        (void)esp_transport_list_destroy(ptr->list);
        ptr->list = nullptr;
    }
    TransportAuxStorage *curr = ptr->aux_head;
    ptr->aux_head = nullptr;
    while (curr != nullptr) {
        TransportAuxStorage *next = curr->next;
        TransportAuxTraits::destroy(curr);
        curr = next;
    }
    delete ptr;
}

} // namespace detail

namespace {

[[nodiscard]] core::Result<int> to_timeout_ms(std::chrono::milliseconds timeout) noexcept {
    const auto count = timeout.count();
    if (count < -1 || count > static_cast<int64_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return static_cast<int>(count);
}

[[nodiscard]] core::Result<esp_tls_addr_family_t> to_tls_addr_family(tls::AddrFamily af) noexcept {
    switch (af) {
    case tls::AddrFamily::Unspecified:
        return ESP_TLS_AF_UNSPEC;
    case tls::AddrFamily::Ipv4:
        return ESP_TLS_AF_INET;
    case tls::AddrFamily::Ipv6:
        return ESP_TLS_AF_INET6;
    }
    return std::unexpected(core::Error::invalid_arg());
}

[[nodiscard]] core::Result<esp_tls_proto_ver_t> to_tls_proto_ver(tls::TlsVersion ver) noexcept {
    switch (ver) {
    case tls::TlsVersion::Any:
        return ESP_TLS_VER_ANY;
    case tls::TlsVersion::Tls1_2:
        return ESP_TLS_VER_TLS_1_2;
    case tls::TlsVersion::Tls1_3:
        if constexpr (!tls::caps::kTls13Enabled) {
            return std::unexpected(core::Error::not_supported());
        } else {
            return ESP_TLS_VER_TLS_1_3;
        }
    }
    return std::unexpected(core::Error::invalid_arg());
}

[[nodiscard]] core::Status populate_keep_alive(const TransportKeepAliveConfig &cfg,
                                               esp_transport_keep_alive_t &out) noexcept {
    if (cfg.idle.count() < 0 ||
        cfg.idle.count() > static_cast<int64_t>(std::numeric_limits<int>::max()) ||
        cfg.interval.count() < 0 ||
        cfg.interval.count() > static_cast<int64_t>(std::numeric_limits<int>::max()) ||
        cfg.retry_count < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    out.keep_alive_enable = cfg.enabled;
    out.keep_alive_idle = static_cast<int>(cfg.idle.count());
    out.keep_alive_interval = static_cast<int>(cfg.interval.count());
    out.keep_alive_count = cfg.retry_count;
    return {};
}

[[nodiscard]] core::Status populate_if_name(core::zstring_view if_name,
                                            struct ifreq &out) noexcept {
    if (if_name.empty() || if_name.size() >= sizeof(out.ifr_name)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    std::memset(&out, 0, sizeof(out));
    std::memcpy(out.ifr_name, if_name.data(), if_name.size());
    out.ifr_name[if_name.size()] = '\0';
    return {};
}

[[nodiscard]] tls::TlsLastError capture_tls_error_handle(esp_tls_error_handle_t err_handle) noexcept {
    tls::TlsLastError out{};
    if (err_handle == nullptr) {
        return out;
    }

    int code_esp = 0;
    if (esp_tls_get_and_clear_error_type(err_handle, ESP_TLS_ERR_TYPE_ESP, &code_esp) == ESP_OK) {
        out.esp_err = static_cast<esp_err_t>(code_esp);
    }

    int sys_errno = 0;
    if (esp_tls_get_and_clear_error_type(err_handle, ESP_TLS_ERR_TYPE_SYSTEM, &sys_errno) ==
        ESP_OK) {
        out.sock_errno = sys_errno;
    }

    if constexpr (tls::caps::kCustomStackEnabled) {
        int code_custom = 0;
        const bool has_custom =
            (esp_tls_get_and_clear_error_type(err_handle, ESP_TLS_ERR_TYPE_CUSTOM_STACK,
                                              &code_custom) == ESP_OK) &&
            (code_custom != 0);
        int flags_custom = 0;
        const bool has_custom_flags =
            (esp_tls_get_and_clear_error_type(err_handle, ESP_TLS_ERR_TYPE_CUSTOM_STACK_CERT_FLAGS,
                                              &flags_custom) == ESP_OK) &&
            (flags_custom != 0);
        if (has_custom) {
            out.tls_stack_err = code_custom;
        }
        if (has_custom_flags) {
            out.cert_verify_flags = flags_custom;
            out.source = tls::TlsErrorType::CustomStackCertFlags;
        } else if (has_custom) {
            out.source = tls::TlsErrorType::CustomStack;
        }
    } else {
        int code_mbedtls = 0;
        const bool has_mbedtls =
            (esp_tls_get_and_clear_error_type(err_handle, ESP_TLS_ERR_TYPE_MBEDTLS,
                                              &code_mbedtls) == ESP_OK) &&
            (code_mbedtls != 0);
        int flags_mbedtls = 0;
        const bool has_mbedtls_flags =
            (esp_tls_get_and_clear_error_type(err_handle, ESP_TLS_ERR_TYPE_MBEDTLS_CERT_FLAGS,
                                              &flags_mbedtls) == ESP_OK) &&
            (flags_mbedtls != 0);
        if (has_mbedtls) {
            out.tls_stack_err = code_mbedtls;
        }
        if (has_mbedtls_flags) {
            out.cert_verify_flags = flags_mbedtls;
            out.source = tls::TlsErrorType::MbedtlsCertFlags;
        } else if (has_mbedtls) {
            out.source = tls::TlsErrorType::Mbedtls;
        }
    }

    if (out.source == tls::TlsErrorType::Unknown) {
        if (out.sock_errno != 0) {
            out.source = tls::TlsErrorType::System;
        } else if (out.esp_err != ESP_OK) {
            out.source = tls::TlsErrorType::Esp;
        }
    }
    return out;
}

#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
void ws_header_hook_trampoline(void *user_context, const char *line, int line_len) {
    auto *aux = static_cast<detail::TransportAuxStorage *>(user_context);
    if (aux == nullptr || !aux->ws_header_hook || line == nullptr || line_len < 0) {
        return;
    }
    aux->ws_header_hook(std::string_view{line, static_cast<std::size_t>(line_len)});
}

template <typename Fn>
[[nodiscard]] core::Result<std::size_t>
with_mutable_ws_copy(std::span<const std::byte> payload, Fn &&fn) noexcept {
    if (payload.empty()) {
        return fn(nullptr, 0);
    }
    if (payload.data() == nullptr ||
        payload.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    char stack_buf[256]{};
    std::unique_ptr<char[]> heap_buf{};
    char *mutable_ptr = stack_buf;
    if (payload.size() > sizeof(stack_buf)) {
        heap_buf.reset(new (std::nothrow) char[payload.size()]);
        if (!heap_buf) {
            return std::unexpected(core::Error::no_mem());
        }
        mutable_ptr = heap_buf.get();
    }
    std::memcpy(mutable_ptr, payload.data(), payload.size());
    return fn(mutable_ptr, static_cast<int>(payload.size()));
}
#endif // CONFIG_WS_TRANSPORT

} // namespace

core::Error translate_transport_error(TcpTransportError err) noexcept {
    return core::Error{esp_transport_translate_error(
        static_cast<enum esp_tcp_transport_err_t>(static_cast<int>(err)))};
}

// ---------------------------------------------------------------------------
// TransportView
// ---------------------------------------------------------------------------

core::Status TransportView::connect(core::zstring_view host, uint16_t port,
                                    std::chrono::milliseconds timeout) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (host.empty() || port == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto tms = to_timeout_ms(timeout);
    if (!tms) {
        return std::unexpected(tms.error());
    }
    const int ret = esp_transport_connect(handle_, host.c_str(), static_cast<int>(port), *tms);
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return {};
}

core::Result<TransportAsyncConnectStatus>
TransportView::connect_async(core::zstring_view host, uint16_t port,
                             std::chrono::milliseconds timeout) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (host.empty() || port == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto tms = to_timeout_ms(timeout);
    if (!tms) {
        return std::unexpected(tms.error());
    }
    const int ret =
        esp_transport_connect_async(handle_, host.c_str(), static_cast<int>(port), *tms);
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    if (ret == 0) {
        return TransportAsyncConnectStatus::InProgress;
    }
    return TransportAsyncConnectStatus::Connected;
}

core::Result<std::size_t> TransportView::read(std::span<std::byte> buf,
                                              std::chrono::milliseconds timeout) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (buf.empty() || buf.data() == nullptr ||
        buf.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto tms = to_timeout_ms(timeout);
    if (!tms) {
        return std::unexpected(tms.error());
    }
    const int ret = esp_transport_read(handle_, reinterpret_cast<char *>(buf.data()),
                                       static_cast<int>(buf.size()), *tms);
    if (ret >= 0) {
        return static_cast<std::size_t>(ret);
    }
    if (ret == ERR_TCP_TRANSPORT_CONNECTION_CLOSED_BY_FIN ||
        ret == ERR_TCP_TRANSPORT_CONNECTION_FAILED || ret == ERR_TCP_TRANSPORT_NO_MEM) {
        return std::unexpected(
            translate_transport_error(static_cast<TcpTransportError>(ret)));
    }
    return std::unexpected(core::Error::fail());
}

core::Result<std::size_t> TransportView::write(std::span<const std::byte> data,
                                               std::chrono::milliseconds timeout) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        (!data.empty() && data.data() == nullptr)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto tms = to_timeout_ms(timeout);
    if (!tms) {
        return std::unexpected(tms.error());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    if (is_ws_) {
        return with_mutable_ws_copy(data, [&](char *buf, int len) noexcept -> core::Result<std::size_t> {
            const int ret = esp_transport_write(handle_, buf, len, *tms);
            if (ret < 0) {
                return std::unexpected(core::Error::fail());
            }
            return static_cast<std::size_t>(ret);
        });
    }
#endif
    const char *src = data.empty() ? "" : reinterpret_cast<const char *>(data.data());
    const int ret = esp_transport_write(handle_, src, static_cast<int>(data.size()), *tms);
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return static_cast<std::size_t>(ret);
}

core::Result<bool> TransportView::poll_read(std::chrono::milliseconds timeout) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto tms = to_timeout_ms(timeout);
    if (!tms) {
        return std::unexpected(tms.error());
    }
    const int ret = esp_transport_poll_read(handle_, *tms);
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return ret > 0;
}

core::Result<bool> TransportView::poll_write(std::chrono::milliseconds timeout) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto tms = to_timeout_ms(timeout);
    if (!tms) {
        return std::unexpected(tms.error());
    }
    const int ret = esp_transport_poll_write(handle_, *tms);
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return ret > 0;
}

core::Status TransportView::close() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int ret = esp_transport_close(handle_);
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return {};
}

core::Result<uint16_t> TransportView::default_port() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int port = esp_transport_get_default_port(handle_);
    if (port < 0 || port > static_cast<int>(std::numeric_limits<uint16_t>::max())) {
        return std::unexpected(core::Error::fail());
    }
    return static_cast<uint16_t>(port);
}

core::Status TransportView::set_default_port(uint16_t port) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_transport_set_default_port(handle_, static_cast<int>(port)));
}

core::Result<int> TransportView::get_errno() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int err = esp_transport_get_errno(handle_);
    if (err < 0) {
        return std::unexpected(core::Error::invalid_state());
    }
    return err;
}

int TransportView::get_socket() const noexcept {
    if (handle_ == nullptr) {
        return -1;
    }
    return esp_transport_get_socket(handle_);
}

core::Result<tls::TlsLastError> TransportView::last_tls_error() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return capture_tls_error_handle(esp_transport_get_error_handle(handle_));
}

TransportView TransportView::payload_transport() const noexcept {
    if (handle_ == nullptr) {
        return TransportView{};
    }
    return TransportView{esp_transport_get_payload_transport_handle(handle_)};
}

// ---------------------------------------------------------------------------
// TransportHandle
// ---------------------------------------------------------------------------

void TransportHandle::ensure_aux_storage() noexcept {
    if (!aux_.is_valid()) {
        aux_.reset(new (std::nothrow) detail::TransportAuxStorage{});
    }
}

// ---------------------------------------------------------------------------
// TransportTcp
// ---------------------------------------------------------------------------

core::Result<TransportTcp> TransportTcp::create() noexcept {
    esp_transport_handle_t raw = esp_transport_tcp_init();
    if (raw == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    auto *aux = new (std::nothrow) detail::TransportAuxStorage{};
    if (aux == nullptr) {
        (void)esp_transport_destroy(raw);
        return std::unexpected(core::Error::no_mem());
    }
    return TransportTcp{TransportHandle{raw, aux}};
}

core::Status TransportTcp::set_keep_alive(const TransportKeepAliveConfig &cfg) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    IDF_CPP_RETURN_IF_ERROR(populate_keep_alive(cfg, aux->keep_alive_cfg));
    esp_transport_tcp_set_keep_alive(native_handle(), &aux->keep_alive_cfg);
    return {};
}

core::Status TransportTcp::set_interface_name(core::zstring_view if_name) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    IDF_CPP_RETURN_IF_ERROR(populate_if_name(if_name, aux->ifreq_cfg));
    esp_transport_tcp_set_interface_name(native_handle(), &aux->ifreq_cfg);
    return {};
}

core::Status TransportTcp::set_addr_family(tls::AddrFamily addr_family) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto af = to_tls_addr_family(addr_family);
    if (!af) {
        return std::unexpected(af.error());
    }
    esp_transport_ssl_set_addr_family(native_handle(), *af);
    return {};
}

// ---------------------------------------------------------------------------
// TransportSsl
// ---------------------------------------------------------------------------

core::Result<TransportSsl> TransportSsl::create() noexcept {
    esp_transport_handle_t raw = esp_transport_ssl_init();
    if (raw == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    auto *aux = new (std::nothrow) detail::TransportAuxStorage{};
    if (aux == nullptr) {
        (void)esp_transport_destroy(raw);
        return std::unexpected(core::Error::no_mem());
    }
    return TransportSsl{TransportHandle{raw, aux}};
}

core::Status TransportSsl::set_ca_cert(const tls::CertificateData &cert) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (const auto *pem = std::get_if<tls::PemView>(&cert)) {
        if (pem->text_length() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(core::Error::invalid_size());
        }
        esp_transport_ssl_set_cert_data(native_handle(), pem->c_str(),
                                        static_cast<int>(pem->text_length()));
        return {};
    }
    if (const auto *der = std::get_if<tls::DerView>(&cert)) {
        const auto bytes = der->bytes();
        if (bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(core::Error::invalid_size());
        }
        esp_transport_ssl_set_cert_data_der(native_handle(),
                                            reinterpret_cast<const char *>(bytes.data()),
                                            static_cast<int>(bytes.size()));
        return {};
    }
    return std::unexpected(core::Error::invalid_arg());
}

core::Status TransportSsl::enable_crt_bundle() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const tls::CrtBundle::AttachFn attach = tls::CrtBundle::native_attach_fn();
    if constexpr (!tls::caps::kCrtBundleEnabled) {
        (void)attach;
        return std::unexpected(core::Error::not_supported());
    } else {
        if (attach == nullptr) {
            return std::unexpected(core::Error::not_supported());
        }
        esp_transport_ssl_crt_bundle_attach(native_handle(), attach);
        return {};
    }
}

core::Status TransportSsl::enable_global_ca_store() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    if (!aux->holds_global_ca_ref) {
        idf_cpp::tls::detail::acquire_global_ca_session();
        aux->holds_global_ca_ref = true;
    }
    esp_transport_ssl_enable_global_ca_store(native_handle());
    return {};
}

core::Status TransportSsl::set_client_cert(const tls::CertificateData &cert) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (const auto *pem = std::get_if<tls::PemView>(&cert)) {
        if (pem->text_length() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(core::Error::invalid_size());
        }
        esp_transport_ssl_set_client_cert_data(native_handle(), pem->c_str(),
                                               static_cast<int>(pem->text_length()));
        return {};
    }
    if (const auto *der = std::get_if<tls::DerView>(&cert)) {
        const auto bytes = der->bytes();
        if (bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(core::Error::invalid_size());
        }
        esp_transport_ssl_set_client_cert_data_der(native_handle(),
                                                   reinterpret_cast<const char *>(bytes.data()),
                                                   static_cast<int>(bytes.size()));
        return {};
    }
    return std::unexpected(core::Error::invalid_arg());
}

core::Status TransportSsl::set_client_key(const tls::PrivateKeyCredential &key) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }

    if (const auto *pem_or_der = std::get_if<tls::PemOrDerPrivateKey>(&key)) {
        if (const auto *pem = std::get_if<tls::PemView>(&pem_or_der->key)) {
            if (pem->text_length() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
                return std::unexpected(core::Error::invalid_size());
            }
            esp_transport_ssl_set_client_key_data(native_handle(), pem->c_str(),
                                                  static_cast<int>(pem->text_length()));
        } else if (const auto *der = std::get_if<tls::DerView>(&pem_or_der->key)) {
            const auto bytes = der->bytes();
            if (bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
                return std::unexpected(core::Error::invalid_size());
            }
            esp_transport_ssl_set_client_key_data_der(native_handle(),
                                                      reinterpret_cast<const char *>(bytes.data()),
                                                      static_cast<int>(bytes.size()));
        } else {
            return std::unexpected(core::Error::invalid_arg());
        }

        if (pem_or_der->password.has_value()) {
            const core::zstring_view pwd = *pem_or_der->password;
            if (pwd.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
                return std::unexpected(core::Error::invalid_size());
            }
            const std::span<const char> pwd_span{pwd.c_str(), pwd.size() + 1U};
            IDF_CPP_RETURN_IF_ERROR(aux->key_password_buf.assign(pwd_span));
            esp_transport_ssl_set_client_key_password(native_handle(), aux->key_password_buf.data(),
                                                      static_cast<int>(pwd.size()));
        }
        return {};
    }

    if (const auto *psa_view = std::get_if<idf_cpp::sec::PsaKeyView>(&key)) {
        if (!psa_view->is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
            return std::unexpected(psa_st.error().to_error());
        }
        aux->key_cfg = {};
        aux->key_cfg.source = ESP_KEY_SOURCE_PSA;
        aux->key_cfg.psa.key_id = psa_view->id().raw();
        esp_transport_ssl_set_client_key_config(native_handle(), &aux->key_cfg);
        return {};
    }

    if (const auto *ecdsa_ref = std::get_if<tls::EcdsaEfuseKeyRef>(&key)) {
        if constexpr (!tls::caps::kHasEcdsaPeripheral) {
            (void)ecdsa_ref;
            return std::unexpected(core::Error::not_supported());
        } else {
#if defined(CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN) && (CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN)
            if (ecdsa_ref->curve() == tls::EcdsaCurve::Secp384r1) {
#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && (SOC_ECDSA_SUPPORT_CURVE_P384)
                esp_transport_ssl_set_client_key_ecdsa_peripheral_extended(
                    native_handle(), ecdsa_ref->efuse_blk(), ecdsa_ref->efuse_blk_high());
                esp_transport_ssl_set_ecdsa_curve(native_handle(), ESP_TLS_ECDSA_CURVE_SECP384R1);
                return {};
#else
                return std::unexpected(core::Error::not_supported());
#endif
            }
            esp_transport_ssl_set_client_key_ecdsa_peripheral(native_handle(),
                                                              ecdsa_ref->efuse_blk());
            esp_transport_ssl_set_ecdsa_curve(native_handle(), ESP_TLS_ECDSA_CURVE_SECP256R1);
            return {};
#else
            (void)ecdsa_ref;
            return std::unexpected(core::Error::not_supported());
#endif
        }
    }

    return std::unexpected(core::Error::invalid_arg());
}

core::Status TransportSsl::set_ds_data(const tls::RsaDsCredential &ds_data) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_ESP_TLS_USE_DS_PERIPHERAL) && (CONFIG_ESP_TLS_USE_DS_PERIPHERAL)
    if (!ds_data.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
        return std::unexpected(psa_st.error().to_error());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    aux->pinned_ds_ctx = ds_data.context();
    const void *ds_ptr = aux->pinned_ds_ctx.native_ds_data_ctx();
    if (ds_ptr == nullptr) {
        return std::unexpected(core::Error::not_supported());
    }
    esp_transport_ssl_set_ds_data(native_handle(), const_cast<void *>(ds_ptr));
    return {};
#else
    (void)ds_data;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportSsl::set_psk(const tls::PskCredential &psk) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION) && (CONFIG_ESP_TLS_PSK_VERIFICATION)
    if (psk.hint.empty() || psk.key.empty() || psk.key.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }

    std::unique_ptr<char[]> hint_buf(new (std::nothrow) char[psk.hint.size() + 1U]);
    if (!hint_buf) {
        return std::unexpected(core::Error::no_mem());
    }
    std::memcpy(hint_buf.get(), psk.hint.c_str(), psk.hint.size() + 1U);

    const std::span<const uint8_t> key_bytes{
        reinterpret_cast<const uint8_t *>(psk.key.data()), psk.key.size()};
    IDF_CPP_RETURN_IF_ERROR(aux->psk_key_buf.assign(key_bytes));

    aux->psk_hint_buf = std::move(hint_buf);
    aux->psk_cfg.hint = aux->psk_hint_buf.get();
    aux->psk_cfg.key = aux->psk_key_buf.data();
    aux->psk_cfg.key_size = aux->psk_key_buf.size();
    esp_transport_ssl_set_psk_key_hint(native_handle(), &aux->psk_cfg);
    return {};
#else
    (void)psk;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status
TransportSsl::set_alpn_protocols(std::span<const core::zstring_view> protocols) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if constexpr (!tls::caps::kAlpnEnabled) {
        (void)protocols;
        return std::unexpected(core::Error::not_supported());
    } else {
        base_.ensure_aux_storage();
        detail::TransportAuxStorage *aux = base_.aux_storage();
        if (aux == nullptr) {
            return std::unexpected(core::Error::no_mem());
        }
        if (protocols.empty()) {
            aux->alpn_char_buf.reset();
            aux->alpn_ptrs.reset();
            esp_transport_ssl_set_alpn_protocol(native_handle(), nullptr);
            return {};
        }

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
        std::unique_ptr<const char *[]> ptrs(new (std::nothrow) const char *[protocols.size() + 1U]);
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

        aux->alpn_char_buf = std::move(chars);
        aux->alpn_ptrs = std::move(ptrs);
        esp_transport_ssl_set_alpn_protocol(native_handle(), aux->alpn_ptrs.get());
        return {};
    }
}

void TransportSsl::skip_common_name_check() noexcept {
    if (is_valid()) {
        esp_transport_ssl_skip_common_name_check(native_handle());
    }
}

core::Status TransportSsl::set_common_name(core::zstring_view common_name) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (common_name.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    std::unique_ptr<char[]> buf(new (std::nothrow) char[common_name.size() + 1U]);
    if (!buf) {
        return std::unexpected(core::Error::no_mem());
    }
    std::memcpy(buf.get(), common_name.c_str(), common_name.size() + 1U);
    aux->common_name_buf = std::move(buf);
    esp_transport_ssl_set_common_name(native_handle(), aux->common_name_buf.get());
    return {};
}

core::Status TransportSsl::set_ciphersuites(std::span<const int> suites) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    if (suites.empty()) {
        aux->ciphersuites_buf.reset();
        esp_transport_ssl_set_ciphersuites_list(native_handle(), nullptr);
        return {};
    }
    if (suites.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    for (const int id : suites) {
        if (id <= 0) {
            return std::unexpected(core::Error::invalid_arg());
        }
    }
    std::unique_ptr<int[]> buf(new (std::nothrow) int[suites.size() + 1U]);
    if (!buf) {
        return std::unexpected(core::Error::no_mem());
    }
    std::memcpy(buf.get(), suites.data(), suites.size() * sizeof(int));
    buf[suites.size()] = 0;
    aux->ciphersuites_buf = std::move(buf);
    esp_transport_ssl_set_ciphersuites_list(native_handle(), aux->ciphersuites_buf.get());
    return {};
}

core::Status TransportSsl::set_tls_version(tls::TlsVersion version) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto ver = to_tls_proto_ver(version);
    if (!ver) {
        return std::unexpected(ver.error());
    }
    esp_transport_ssl_set_tls_version(native_handle(), *ver);
    return {};
}

core::Status TransportSsl::set_dyn_buf_strategy(tls::DynamicBufferStrategy strategy) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_MBEDTLS_DYNAMIC_BUFFER) && (CONFIG_MBEDTLS_DYNAMIC_BUFFER)
    if (strategy != tls::DynamicBufferStrategy::RxStatic) {
        return std::unexpected(core::Error::invalid_arg());
    }
    esp_transport_ssl_set_esp_tls_dyn_buf_strategy(native_handle(),
                                                   ESP_TLS_DYN_BUF_RX_STATIC);
    return {};
#else
    (void)strategy;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportSsl::set_keep_alive(const TransportKeepAliveConfig &cfg) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    IDF_CPP_RETURN_IF_ERROR(populate_keep_alive(cfg, aux->keep_alive_cfg));
    esp_transport_ssl_set_keep_alive(native_handle(), &aux->keep_alive_cfg);
    return {};
}

core::Status TransportSsl::set_interface_name(core::zstring_view if_name) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    IDF_CPP_RETURN_IF_ERROR(populate_if_name(if_name, aux->ifreq_cfg));
    esp_transport_ssl_set_interface_name(native_handle(), &aux->ifreq_cfg);
    return {};
}

core::Status TransportSsl::set_addr_family(tls::AddrFamily addr_family) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto af = to_tls_addr_family(addr_family);
    if (!af) {
        return std::unexpected(af.error());
    }
    esp_transport_ssl_set_addr_family(native_handle(), *af);
    return {};
}

core::Status TransportSsl::session_ticket_init() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    return core::make_status(esp_transport_ssl_session_ticket_operation(
        native_handle(), ESP_TRANSPORT_SESSION_TICKET_INIT));
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportSsl::session_ticket_save() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    return core::make_status(esp_transport_ssl_session_ticket_operation(
        native_handle(), ESP_TRANSPORT_SESSION_TICKET_SAVE));
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportSsl::session_ticket_use() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    return core::make_status(esp_transport_ssl_session_ticket_operation(
        native_handle(), ESP_TRANSPORT_SESSION_TICKET_USE));
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportSsl::session_ticket_free() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    return core::make_status(esp_transport_ssl_session_ticket_operation(
        native_handle(), ESP_TRANSPORT_SESSION_TICKET_FREE));
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

// ---------------------------------------------------------------------------
// TransportWs
// ---------------------------------------------------------------------------

core::Result<TransportWs> TransportWs::create(TransportView parent,
                                              TransportWsConfig config) noexcept {
    if (!parent.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    esp_transport_handle_t raw = esp_transport_ws_init(parent.native_handle());
    if (raw == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    auto *aux = new (std::nothrow) detail::TransportAuxStorage{};
    if (aux == nullptr) {
        (void)esp_transport_destroy(raw);
        return std::unexpected(core::Error::no_mem());
    }
    TransportWs ws{TransportHandle{raw, aux, true}};
    const core::Status cfg_st = ws.set_config(std::move(config));
    if (!cfg_st) {
        return std::unexpected(cfg_st.error());
    }
    return ws;
#else
    (void)config;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportWs::set_path(core::zstring_view path) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (path.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    esp_transport_ws_set_path(native_handle(), path.c_str());
    return {};
#else
    (void)path;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportWs::set_subprotocol(std::optional<core::zstring_view> subprotocol) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    return core::make_status(esp_transport_ws_set_subprotocol(
        native_handle(), subprotocol.has_value() ? subprotocol->c_str() : nullptr));
#else
    (void)subprotocol;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportWs::set_user_agent(std::optional<core::zstring_view> user_agent) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    return core::make_status(esp_transport_ws_set_user_agent(
        native_handle(), user_agent.has_value() ? user_agent->c_str() : nullptr));
#else
    (void)user_agent;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportWs::set_headers(std::optional<core::zstring_view> headers) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    return core::make_status(esp_transport_ws_set_headers(
        native_handle(), headers.has_value() ? headers->c_str() : nullptr));
#else
    (void)headers;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportWs::set_auth(std::optional<core::zstring_view> auth) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    return core::make_status(esp_transport_ws_set_auth(
        native_handle(), auth.has_value() ? auth->c_str() : nullptr));
#else
    (void)auth;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportWs::set_header_hook(WsHeaderHook hook) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    aux->ws_header_hook = std::move(hook);
    return core::make_status(esp_transport_ws_set_header_hook(
        native_handle(), &ws_header_hook_trampoline, aux));
#else
    (void)hook;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportWs::set_response_headers(std::span<char> response_headers) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    if (response_headers.empty()) {
        return core::make_status(esp_transport_ws_set_response_headers(native_handle(), nullptr, 0U));
    }
    if (response_headers.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(esp_transport_ws_set_response_headers(
        native_handle(), response_headers.data(), response_headers.size()));
#else
    (void)response_headers;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status TransportWs::set_config(TransportWsConfig config) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    if (!config.response_headers.empty() && config.response_headers.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    base_.ensure_aux_storage();
    detail::TransportAuxStorage *aux = base_.aux_storage();
    if (aux == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    aux->ws_header_hook = std::move(config.header_hook);

    esp_transport_ws_config_t c_cfg{};
    c_cfg.ws_path = config.path.has_value() ? config.path->c_str() : nullptr;
    c_cfg.sub_protocol = config.subprotocol.has_value() ? config.subprotocol->c_str() : nullptr;
    c_cfg.user_agent = config.user_agent.has_value() ? config.user_agent->c_str() : nullptr;
    c_cfg.headers = config.headers.has_value() ? config.headers->c_str() : nullptr;
    c_cfg.header_hook = aux->ws_header_hook ? &ws_header_hook_trampoline : nullptr;
    c_cfg.header_user_context = aux->ws_header_hook ? aux : nullptr;
    c_cfg.auth = config.auth.has_value() ? config.auth->c_str() : nullptr;
    c_cfg.response_headers =
        config.response_headers.empty() ? nullptr : config.response_headers.data();
    c_cfg.response_headers_len = config.response_headers.size();
    c_cfg.propagate_control_frames = config.propagate_control_frames;
    return core::make_status(esp_transport_ws_set_config(native_handle(), &c_cfg));
#else
    (void)config;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<std::size_t> TransportWs::send_raw(WsTransportOpcode opcode,
                                                std::span<const std::byte> payload,
                                                std::chrono::milliseconds timeout) noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto tms = to_timeout_ms(timeout);
    if (!tms) {
        return std::unexpected(tms.error());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    return with_mutable_ws_copy(payload, [&](char *buf, int len) noexcept -> core::Result<std::size_t> {
        const int ret = esp_transport_ws_send_raw(
            native_handle(), static_cast<ws_transport_opcodes_t>(static_cast<uint16_t>(opcode)),
            buf, len, *tms);
        if (ret < 0) {
            return std::unexpected(core::Error::fail());
        }
        return static_cast<std::size_t>(ret);
    });
#else
    (void)opcode;
    (void)payload;
    return std::unexpected(core::Error::not_supported());
#endif
}

WsTransportOpcode TransportWs::get_read_opcode() const noexcept {
    if (!is_valid()) {
        return WsTransportOpcode::None;
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    return static_cast<WsTransportOpcode>(
        static_cast<uint16_t>(esp_transport_ws_get_read_opcode(native_handle())));
#else
    return WsTransportOpcode::None;
#endif
}

int TransportWs::get_read_payload_len() const noexcept {
    if (!is_valid()) {
        return -1;
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    return esp_transport_ws_get_read_payload_len(native_handle());
#else
    return -1;
#endif
}

bool TransportWs::get_fin_flag() const noexcept {
    if (!is_valid()) {
        return false;
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    return esp_transport_ws_get_fin_flag(native_handle());
#else
    return false;
#endif
}

core::Result<int> TransportWs::get_upgrade_request_status() const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    const int status = esp_transport_ws_get_upgrade_request_status(native_handle());
    if (status < 0) {
        return std::unexpected(core::Error::fail());
    }
    return status;
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

std::optional<std::string_view> TransportWs::get_redir_uri() const noexcept {
    if (!is_valid()) {
        return std::nullopt;
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    const char *uri = esp_transport_ws_get_redir_uri(native_handle());
    if (uri == nullptr) {
        return std::nullopt;
    }
    return std::string_view{uri};
#else
    return std::nullopt;
#endif
}

core::Result<bool>
TransportWs::poll_connection_closed(std::chrono::milliseconds timeout) const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto tms = to_timeout_ms(timeout);
    if (!tms) {
        return std::unexpected(tms.error());
    }
#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
    const int ret = esp_transport_ws_poll_connection_closed(native_handle(), *tms);
    if (ret < 0) {
        return std::unexpected(core::Error::fail());
    }
    return ret > 0;
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

// ---------------------------------------------------------------------------
// TransportSocksProxy
// ---------------------------------------------------------------------------

core::Result<TransportSocksProxy>
TransportSocksProxy::create(TransportView parent, const SocksProxyConfig &config) noexcept {
    if (!parent.is_valid() || config.address.empty() || config.port <= 0 ||
        config.port > static_cast<int>(std::numeric_limits<uint16_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
#if defined(CONFIG_LWIP_IPV4) && (CONFIG_LWIP_IPV4)
    const esp_transport_socks_proxy_config_t c_cfg{
        .version = static_cast<socks_version_t>(static_cast<uint8_t>(config.version)),
        .address = config.address.c_str(),
        .port = config.port,
    };
    esp_transport_handle_t raw = esp_transport_socks_proxy_init(parent.native_handle(), &c_cfg);
    if (raw == nullptr) {
        return std::unexpected(core::Error::fail());
    }
    return TransportSocksProxy{TransportHandle{raw, nullptr}};
#else
    (void)config;
    return std::unexpected(core::Error::not_supported());
#endif
}

// ---------------------------------------------------------------------------
// TransportList
// ---------------------------------------------------------------------------

core::Result<TransportList> TransportList::create() noexcept {
    auto *storage = new (std::nothrow) detail::TransportListStorage{};
    if (storage == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    storage->list = esp_transport_list_init();
    if (storage->list == nullptr) {
        delete storage;
        return std::unexpected(core::Error::no_mem());
    }
    return TransportList{storage};
}

core::Result<TransportView> TransportList::add(core::zstring_view scheme,
                                               TransportHandle transport) noexcept {
    detail::TransportListStorage *st = storage_.get();
    if (st == nullptr || st->list == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (scheme.empty() || !transport.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }

    esp_transport_handle_t raw = transport.native_handle();
    const bool is_ws = transport.is_ws_;
    if (is_ws) {
        transport.ensure_aux_storage();
        if (transport.aux_storage() == nullptr) {
            return std::unexpected(core::Error::no_mem());
        }
    }

    const esp_err_t err = esp_transport_list_add(st->list, raw, scheme.c_str());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }

    (void)transport.handle_.release();
    transport.is_ws_ = false;
    detail::TransportAuxStorage *aux = transport.aux_.release();
    if (aux != nullptr) {
        aux->handle = raw;
        aux->is_ws = is_ws;
        aux->next = st->aux_head;
        st->aux_head = aux;
    }
    return TransportView{raw, is_ws};
}

core::Result<TransportView> TransportList::add(core::zstring_view scheme,
                                               TransportTcp transport) noexcept {
    return add(scheme, std::move(transport).into_handle());
}

core::Result<TransportView> TransportList::add(core::zstring_view scheme,
                                               TransportSsl transport) noexcept {
    return add(scheme, std::move(transport).into_handle());
}

core::Result<TransportView> TransportList::add(core::zstring_view scheme,
                                               TransportWs transport) noexcept {
    return add(scheme, std::move(transport).into_handle());
}

core::Result<TransportView> TransportList::add(core::zstring_view scheme,
                                               TransportSocksProxy transport) noexcept {
    return add(scheme, std::move(transport).into_handle());
}

TransportView TransportList::get(core::zstring_view scheme) const noexcept {
    const detail::TransportListStorage *st = storage_.get();
    if (st == nullptr || st->list == nullptr || scheme.empty()) {
        return TransportView{};
    }
    esp_transport_handle_t raw = esp_transport_list_get_transport(st->list, scheme.c_str());
    bool is_ws = false;
    for (const detail::TransportAuxStorage *curr = st->aux_head; curr != nullptr;
         curr = curr->next) {
        if (curr->handle == raw) {
            is_ws = curr->is_ws;
            break;
        }
    }
    return TransportView{raw, is_ws};
}

core::Status TransportList::clean() noexcept {
    detail::TransportListStorage *st = storage_.get();
    if (st == nullptr || st->list == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_err_t err = esp_transport_list_clean(st->list);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    detail::TransportAuxStorage *curr = st->aux_head;
    st->aux_head = nullptr;
    while (curr != nullptr) {
        detail::TransportAuxStorage *next = curr->next;
        detail::TransportAuxTraits::destroy(curr);
        curr = next;
    }
    return {};
}

::esp_transport_list_t *TransportList::native_handle() const noexcept {
    const detail::TransportListStorage *st = storage_.get();
    return st != nullptr ? st->list : nullptr;
}

} // namespace idf_cpp::http
