#pragma once

/**
 * @file transport.hpp
 * @brief Non-throwing RAII wrappers over ESP-IDF tcp_transport (TCP, SSL/TLS, WebSocket, SOCKS4).
 *
 * Isolates all `esp_transport*.h` and `esp_tls.h` C headers inside `src/transport.cpp`.
 * `TransportSsl` deep-copies ALPN protocols, ciphersuites, common_name, keep-alive, interface_name,
 * PSK, and private-key passwords into internal transport storage; only `ca_cert`, `client_cert`,
 * and `PemOrDerPrivateKey::key` raw byte buffers must outlive connections using the transport.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/error.hpp"
#include "idf_cpp/tls/session.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

struct esp_transport_list_t;
struct esp_transport_item_t;

namespace idf_cpp::http {

// ---------------------------------------------------------------------------
// Build Configuration Constants & Error Vocabulary
// ---------------------------------------------------------------------------

#if defined(CONFIG_WS_TRANSPORT) && (CONFIG_WS_TRANSPORT)
IDF_CPP_EXPORT inline constexpr bool kWsTransportSupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kWsTransportSupported = false;
#endif

#if defined(CONFIG_LWIP_IPV4) && (CONFIG_LWIP_IPV4)
IDF_CPP_EXPORT inline constexpr bool kSocksProxySupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSocksProxySupported = false;
#endif

// NOLINTBEGIN(readability-identifier-naming)
namespace errc {

IDF_CPP_EXPORT inline constexpr core::Error tcp_transport_connection_timeout{0xe001};
IDF_CPP_EXPORT inline constexpr core::Error tcp_transport_connection_closed_by_fin{0xe002};
IDF_CPP_EXPORT inline constexpr core::Error tcp_transport_connection_failed{0xe003};
IDF_CPP_EXPORT inline constexpr core::Error tcp_transport_no_mem{0xe004};

} // namespace errc
// NOLINTEND(readability-identifier-naming)

/// Keep-alive configuration shared with `idf_cpp::tls::KeepAliveConfig`.
IDF_CPP_EXPORT using TransportKeepAliveConfig = tls::KeepAliveConfig;

/// Negative/zero error codes returned by raw `esp_transport_read()` and translated by `translate_transport_error()`.
IDF_CPP_EXPORT enum class TcpTransportError : int {
    NoMem = -3,
    ConnectionFailed = -2,
    ConnectionClosedByFin = -1,
    ConnectionTimeout = 0,
};

IDF_CPP_EXPORT [[nodiscard]] core::Error translate_transport_error(TcpTransportError err) noexcept;

/// Outcome of a non-blocking `connect_async()` poll step.
IDF_CPP_EXPORT enum class TransportAsyncConnectStatus : uint8_t {
    InProgress = 0,
    Connected = 1,
};

/// WebSocket transport frame opcode matching `ws_transport_opcodes_t`.
IDF_CPP_EXPORT enum class WsTransportOpcode : uint16_t {
    Cont = 0x00U,
    Text = 0x01U,
    Binary = 0x02U,
    Close = 0x08U,
    Ping = 0x09U,
    Pong = 0x0aU,
    Fin = 0x80U,
    None = 0x100U,
};

IDF_CPP_EXPORT [[nodiscard]] constexpr WsTransportOpcode operator|(WsTransportOpcode lhs,
                                                               WsTransportOpcode rhs) noexcept {
    return static_cast<WsTransportOpcode>(static_cast<uint16_t>(lhs) |
                                          static_cast<uint16_t>(rhs));
}

IDF_CPP_EXPORT enum class SocksVersion : uint8_t {
    Socks4 = 4U,
};

IDF_CPP_EXPORT enum class SocksProxyError : uint8_t {
    Success = 0x5aU,
    RequestRejected = 0x5bU,
    NotRunningIdentd = 0x5cU,
    CouldNotConfirmId = 0x5dU,
    TargetNotFound = 0xf0U,
    ProxyUnreachable = 0xf1U,
    Timeout = 0xf2U,
};

IDF_CPP_EXPORT using WsHeaderHook = core::TaskCallback<void(std::string_view line)>;

/// Flat declaration-order configuration for `TransportWs::create()` / `set_config()`.
IDF_CPP_EXPORT struct TransportWsConfig {
    std::optional<core::zstring_view> path{std::nullopt};
    std::optional<core::zstring_view> subprotocol{std::nullopt};
    std::optional<core::zstring_view> user_agent{std::nullopt};
    /// Additional `\r\n`-terminated HTTP upgrade header lines.
    std::optional<core::zstring_view> headers{std::nullopt};
    WsHeaderHook header_hook{};
    std::optional<core::zstring_view> auth{std::nullopt};
    /// Caller-owned buffer copied into during HTTP upgrade response (must outlive `connect()`).
    std::span<char> response_headers{};
    bool propagate_control_frames{false};
};

IDF_CPP_EXPORT struct SocksProxyConfig {
    SocksVersion version{SocksVersion::Socks4};
    core::zstring_view address{};
    int port{1080};
};

// ---------------------------------------------------------------------------
// Internal RAII Handle Traits
// ---------------------------------------------------------------------------

namespace detail {

struct TransportAuxStorage;
struct TransportListStorage;

struct TransportHandleTraits {
    using Pointer = ::esp_transport_item_t *;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer handle) noexcept;
};

struct TransportAuxTraits {
    using Pointer = TransportAuxStorage *;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

struct TransportListStorageTraits {
    using Pointer = TransportListStorage *;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

} // namespace detail

// ---------------------------------------------------------------------------
// TransportView (Non-Owning Copyable View)
// ---------------------------------------------------------------------------

/**
 * @brief Copyable non-owning view over an `esp_transport_item_t*` handle.
 *
 * Pass `std::chrono::milliseconds{-1}` for infinite wait where supported by `tcp_transport`.
 */
IDF_CPP_EXPORT class TransportView {
public:
    constexpr TransportView() noexcept = default;
    constexpr explicit TransportView(::esp_transport_item_t *handle,
                                     bool is_ws = false) noexcept
        : handle_(handle), is_ws_(is_ws) {}

    [[nodiscard]] constexpr ::esp_transport_item_t *native_handle() const noexcept {
        return handle_;
    }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] core::Status
    connect(core::zstring_view host, uint16_t port,
            std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept;

    [[nodiscard]] core::Result<TransportAsyncConnectStatus>
    connect_async(core::zstring_view host, uint16_t port,
                  std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept;

    /// Returns bytes read (`0` on timeout / handled WS control frame), or `errc::tcp_transport_*`.
    [[nodiscard]] core::Result<std::size_t>
    read(std::span<std::byte> buf,
         std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept;

    [[nodiscard]] core::Result<std::size_t>
    write(std::span<const std::byte> data,
          std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept;

    /// Returns `true` when readable, `false` on timeout, or error on failure.
    [[nodiscard]] core::Result<bool>
    poll_read(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept;

    /// Returns `true` when writable, `false` on timeout, or error on failure.
    [[nodiscard]] core::Result<bool>
    poll_write(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept;

    [[nodiscard]] core::Status close() const noexcept;

    [[nodiscard]] core::Result<uint16_t> default_port() const noexcept;
    [[nodiscard]] core::Status set_default_port(uint16_t port) const noexcept;

    /// Reads and clears last captured `SO_ERROR` errno on the underlying transport.
    [[nodiscard]] core::Result<int> get_errno() const noexcept;
    [[nodiscard]] int get_socket() const noexcept;
    /// Reads and clears last captured `esp_tls` error info (when backed by SSL/TCP transport).
    [[nodiscard]] core::Result<tls::TlsLastError> last_tls_error() const noexcept;
    [[nodiscard]] TransportView payload_transport() const noexcept;

private:
    ::esp_transport_item_t *handle_{nullptr};
    bool is_ws_{false};
};

IDF_CPP_EXPORT [[nodiscard]] constexpr bool operator==(TransportView lhs, TransportView rhs) noexcept {
    return lhs.native_handle() == rhs.native_handle();
}

// ---------------------------------------------------------------------------
// TransportHandle (Move-Only Generic RAII Transport)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII owner for a generic `esp_transport_item_t*` and its deep-copied storage.
 */
IDF_CPP_EXPORT class [[nodiscard]] TransportHandle {
public:
    constexpr TransportHandle() noexcept = default;
    TransportHandle(const TransportHandle &) = delete("TransportHandle is move-only");
    TransportHandle &operator=(const TransportHandle &) = delete("TransportHandle is move-only");
    TransportHandle(TransportHandle &&) noexcept = default;
    TransportHandle &operator=(TransportHandle &&other) noexcept {
        if (this != &other) {
            reset();
            aux_ = std::move(other.aux_);
            handle_ = std::move(other.handle_);
            is_ws_ = std::exchange(other.is_ws_, false);
        }
        return *this;
    }
    ~TransportHandle() = default;

    [[nodiscard]] TransportView view() const noexcept {
        return TransportView{handle_.get(), is_ws_};
    }
    [[nodiscard]] ::esp_transport_item_t *native_handle() const noexcept { return handle_.get(); }
    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    void reset() noexcept {
        handle_.reset();
        aux_.reset();
        is_ws_ = false;
    }

    [[nodiscard]] core::Status
    connect(core::zstring_view host, uint16_t port,
            std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return view().connect(host, port, timeout);
    }

    [[nodiscard]] core::Result<TransportAsyncConnectStatus>
    connect_async(core::zstring_view host, uint16_t port,
                  std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return view().connect_async(host, port, timeout);
    }

    [[nodiscard]] core::Result<std::size_t>
    read(std::span<std::byte> buf,
         std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return view().read(buf, timeout);
    }

    [[nodiscard]] core::Result<std::size_t>
    write(std::span<const std::byte> data,
          std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return view().write(data, timeout);
    }

    [[nodiscard]] core::Result<bool>
    poll_read(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return view().poll_read(timeout);
    }

    [[nodiscard]] core::Result<bool>
    poll_write(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return view().poll_write(timeout);
    }

    [[nodiscard]] core::Status close() const noexcept { return view().close(); }
    [[nodiscard]] core::Result<uint16_t> default_port() const noexcept {
        return view().default_port();
    }
    [[nodiscard]] core::Status set_default_port(uint16_t port) const noexcept {
        return view().set_default_port(port);
    }
    [[nodiscard]] core::Result<int> get_errno() const noexcept { return view().get_errno(); }
    [[nodiscard]] int get_socket() const noexcept { return view().get_socket(); }
    [[nodiscard]] core::Result<tls::TlsLastError> last_tls_error() const noexcept {
        return view().last_tls_error();
    }
    [[nodiscard]] TransportView payload_transport() const noexcept {
        return view().payload_transport();
    }

private:
    friend class TransportList;
    friend class TransportTcp;
    friend class TransportSsl;
    friend class TransportWs;
    friend class TransportSocksProxy;

    TransportHandle(::esp_transport_item_t *raw, detail::TransportAuxStorage *aux,
                    bool is_ws = false) noexcept
        : aux_(aux), handle_(raw), is_ws_(is_ws) {}

    [[nodiscard]] detail::TransportAuxStorage *aux_storage() const noexcept { return aux_.get(); }
    void ensure_aux_storage() noexcept;

    core::UniqueHandle<detail::TransportAuxTraits> aux_{};
    core::UniqueHandle<detail::TransportHandleTraits> handle_{};
    bool is_ws_{false};
};

// ---------------------------------------------------------------------------
// Typed Transports: TCP, SSL/TLS, WebSocket, SOCKS4 Proxy
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT class [[nodiscard]] TransportTcp {
public:
    constexpr TransportTcp() noexcept = default;
    TransportTcp(const TransportTcp &) = delete("TransportTcp is move-only");
    TransportTcp &operator=(const TransportTcp &) = delete("TransportTcp is move-only");
    TransportTcp(TransportTcp &&) noexcept = default;
    TransportTcp &operator=(TransportTcp &&) noexcept = default;
    ~TransportTcp() = default;

    [[nodiscard]] static core::Result<TransportTcp> create() noexcept;

    [[nodiscard]] TransportView view() const noexcept { return base_.view(); }
    [[nodiscard]] TransportHandle into_handle() && noexcept { return std::move(base_); }
    [[nodiscard]] ::esp_transport_item_t *native_handle() const noexcept {
        return base_.native_handle();
    }
    [[nodiscard]] bool is_valid() const noexcept { return base_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    void reset() noexcept { base_.reset(); }

    [[nodiscard]] core::Status set_keep_alive(const TransportKeepAliveConfig &cfg) noexcept;
    [[nodiscard]] core::Status set_interface_name(core::zstring_view if_name) noexcept;
    [[nodiscard]] core::Status set_addr_family(tls::AddrFamily addr_family) noexcept;

    [[nodiscard]] core::Status
    connect(core::zstring_view host, uint16_t port,
            std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.connect(host, port, timeout);
    }
    [[nodiscard]] core::Result<TransportAsyncConnectStatus>
    connect_async(core::zstring_view host, uint16_t port,
                  std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.connect_async(host, port, timeout);
    }
    [[nodiscard]] core::Result<std::size_t>
    read(std::span<std::byte> buf,
         std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.read(buf, timeout);
    }
    [[nodiscard]] core::Result<std::size_t>
    write(std::span<const std::byte> data,
          std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.write(data, timeout);
    }
    [[nodiscard]] core::Result<bool>
    poll_read(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.poll_read(timeout);
    }
    [[nodiscard]] core::Result<bool>
    poll_write(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.poll_write(timeout);
    }
    [[nodiscard]] core::Status close() const noexcept { return base_.close(); }
    [[nodiscard]] core::Result<uint16_t> default_port() const noexcept {
        return base_.default_port();
    }
    [[nodiscard]] core::Status set_default_port(uint16_t port) const noexcept {
        return base_.set_default_port(port);
    }
    [[nodiscard]] core::Result<int> get_errno() const noexcept { return base_.get_errno(); }
    [[nodiscard]] int get_socket() const noexcept { return base_.get_socket(); }

private:
    explicit TransportTcp(TransportHandle base) noexcept : base_(std::move(base)) {}
    TransportHandle base_{};
};

IDF_CPP_EXPORT class [[nodiscard]] TransportSsl {
public:
    constexpr TransportSsl() noexcept = default;
    TransportSsl(const TransportSsl &) = delete("TransportSsl is move-only");
    TransportSsl &operator=(const TransportSsl &) = delete("TransportSsl is move-only");
    TransportSsl(TransportSsl &&) noexcept = default;
    TransportSsl &operator=(TransportSsl &&) noexcept = default;
    ~TransportSsl() = default;

    [[nodiscard]] static core::Result<TransportSsl> create() noexcept;

    [[nodiscard]] TransportView view() const noexcept { return base_.view(); }
    [[nodiscard]] TransportHandle into_handle() && noexcept { return std::move(base_); }
    [[nodiscard]] ::esp_transport_item_t *native_handle() const noexcept {
        return base_.native_handle();
    }
    [[nodiscard]] bool is_valid() const noexcept { return base_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    void reset() noexcept { base_.reset(); }

    /// Caller must pin `cert` bytes until after connections using this transport close.
    [[nodiscard]] core::Status set_ca_cert(const tls::CertificateData &cert) noexcept;
    [[nodiscard]] core::Status enable_crt_bundle() noexcept;
    [[nodiscard]] core::Status enable_global_ca_store() noexcept;
    /// Caller must pin `cert` bytes until after connections using this transport close.
    [[nodiscard]] core::Status set_client_cert(const tls::CertificateData &cert) noexcept;
    /// Caller must pin `PemOrDerPrivateKey::key` bytes until after connections close.
    [[nodiscard]] core::Status set_client_key(const tls::PrivateKeyCredential &key) noexcept;
    [[nodiscard]] core::Status set_ds_data(const tls::RsaDsCredential &ds_data) noexcept;
    [[nodiscard]] core::Status set_psk(const tls::PskCredential &psk) noexcept;
    [[nodiscard]] core::Status
    set_alpn_protocols(std::span<const core::zstring_view> protocols) noexcept;
    void skip_common_name_check() noexcept;
    [[nodiscard]] core::Status set_common_name(core::zstring_view common_name) noexcept;
    [[nodiscard]] core::Status set_ciphersuites(std::span<const int> suites) noexcept;
    [[nodiscard]] core::Status set_tls_version(tls::TlsVersion version) noexcept;
    [[nodiscard]] core::Status set_dyn_buf_strategy(tls::DynamicBufferStrategy strategy) noexcept;
    [[nodiscard]] core::Status set_keep_alive(const TransportKeepAliveConfig &cfg) noexcept;
    [[nodiscard]] core::Status set_interface_name(core::zstring_view if_name) noexcept;
    [[nodiscard]] core::Status set_addr_family(tls::AddrFamily addr_family) noexcept;

    [[nodiscard]] core::Status session_ticket_init() noexcept;
    [[nodiscard]] core::Status session_ticket_save() noexcept;
    [[nodiscard]] core::Status session_ticket_use() noexcept;
    [[nodiscard]] core::Status session_ticket_free() noexcept;

    [[nodiscard]] core::Status
    connect(core::zstring_view host, uint16_t port,
            std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.connect(host, port, timeout);
    }
    [[nodiscard]] core::Result<TransportAsyncConnectStatus>
    connect_async(core::zstring_view host, uint16_t port,
                  std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.connect_async(host, port, timeout);
    }
    [[nodiscard]] core::Result<std::size_t>
    read(std::span<std::byte> buf,
         std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.read(buf, timeout);
    }
    [[nodiscard]] core::Result<std::size_t>
    write(std::span<const std::byte> data,
          std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.write(data, timeout);
    }
    [[nodiscard]] core::Result<bool>
    poll_read(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.poll_read(timeout);
    }
    [[nodiscard]] core::Result<bool>
    poll_write(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.poll_write(timeout);
    }
    [[nodiscard]] core::Status close() const noexcept { return base_.close(); }
    [[nodiscard]] core::Result<uint16_t> default_port() const noexcept {
        return base_.default_port();
    }
    [[nodiscard]] core::Status set_default_port(uint16_t port) const noexcept {
        return base_.set_default_port(port);
    }
    [[nodiscard]] core::Result<int> get_errno() const noexcept { return base_.get_errno(); }
    [[nodiscard]] int get_socket() const noexcept { return base_.get_socket(); }
    [[nodiscard]] core::Result<tls::TlsLastError> last_tls_error() const noexcept {
        return base_.last_tls_error();
    }

private:
    explicit TransportSsl(TransportHandle base) noexcept : base_(std::move(base)) {}
    TransportHandle base_{};
};

/**
 * @brief Move-only RAII WebSocket client transport layered over a parent TCP or SSL transport.
 *
 * `parent` MUST outlive `TransportWs` (either retained independently or registered on the same
 * `TransportList` before `TransportWs`).
 */
IDF_CPP_EXPORT class [[nodiscard]] TransportWs {
public:
    constexpr TransportWs() noexcept = default;
    TransportWs(const TransportWs &) = delete("TransportWs is move-only");
    TransportWs &operator=(const TransportWs &) = delete("TransportWs is move-only");
    TransportWs(TransportWs &&) noexcept = default;
    TransportWs &operator=(TransportWs &&) noexcept = default;
    ~TransportWs() = default;

    [[nodiscard]] static core::Result<TransportWs>
    create(TransportView parent, TransportWsConfig config = {}) noexcept;

    [[nodiscard]] TransportView view() const noexcept { return base_.view(); }
    [[nodiscard]] TransportHandle into_handle() && noexcept { return std::move(base_); }
    [[nodiscard]] ::esp_transport_item_t *native_handle() const noexcept {
        return base_.native_handle();
    }
    [[nodiscard]] bool is_valid() const noexcept { return base_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    void reset() noexcept { base_.reset(); }

    [[nodiscard]] core::Status set_path(core::zstring_view path) noexcept;
    [[nodiscard]] core::Status set_subprotocol(std::optional<core::zstring_view> subprotocol) noexcept;
    [[nodiscard]] core::Status set_user_agent(std::optional<core::zstring_view> user_agent) noexcept;
    [[nodiscard]] core::Status set_headers(std::optional<core::zstring_view> headers) noexcept;
    [[nodiscard]] core::Status set_auth(std::optional<core::zstring_view> auth) noexcept;
    [[nodiscard]] core::Status set_header_hook(WsHeaderHook hook) noexcept;
    [[nodiscard]] core::Status set_response_headers(std::span<char> response_headers) noexcept;
    [[nodiscard]] core::Status set_config(TransportWsConfig config) noexcept;

    [[nodiscard]] core::Result<std::size_t>
    send_raw(WsTransportOpcode opcode, std::span<const std::byte> payload,
             std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) noexcept;

    [[nodiscard]] WsTransportOpcode get_read_opcode() const noexcept;
    [[nodiscard]] int get_read_payload_len() const noexcept;
    [[nodiscard]] bool get_fin_flag() const noexcept;
    [[nodiscard]] core::Result<int> get_upgrade_request_status() const noexcept;
    [[nodiscard]] std::optional<std::string_view> get_redir_uri() const noexcept;
    [[nodiscard]] core::Result<bool>
    poll_connection_closed(std::chrono::milliseconds timeout) const noexcept;

    [[nodiscard]] core::Status
    connect(core::zstring_view host, uint16_t port,
            std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.connect(host, port, timeout);
    }
    [[nodiscard]] core::Result<std::size_t>
    read(std::span<std::byte> buf,
         std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.read(buf, timeout);
    }
    /// Sends binary WebSocket frame (or 0-byte PING); safely handles read-only Flash payloads.
    [[nodiscard]] core::Result<std::size_t>
    write(std::span<const std::byte> data,
          std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.write(data, timeout);
    }

    [[nodiscard]] core::Result<bool>
    poll_read(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.poll_read(timeout);
    }
    [[nodiscard]] core::Result<bool>
    poll_write(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.poll_write(timeout);
    }
    [[nodiscard]] core::Status close() const noexcept { return base_.close(); }
    [[nodiscard]] core::Result<uint16_t> default_port() const noexcept {
        return base_.default_port();
    }
    [[nodiscard]] core::Status set_default_port(uint16_t port) const noexcept {
        return base_.set_default_port(port);
    }
    [[nodiscard]] core::Result<int> get_errno() const noexcept { return base_.get_errno(); }
    [[nodiscard]] int get_socket() const noexcept { return base_.get_socket(); }
    [[nodiscard]] TransportView payload_transport() const noexcept {
        return base_.payload_transport();
    }

private:
    explicit TransportWs(TransportHandle base) noexcept : base_(std::move(base)) {}
    TransportHandle base_{};
};

/**
 * @brief Move-only RAII SOCKS4 proxy transport layered over a parent transport.
 *
 * `parent` MUST outlive `TransportSocksProxy` (requires `CONFIG_LWIP_IPV4=y`).
 */
IDF_CPP_EXPORT class [[nodiscard]] TransportSocksProxy {
public:
    constexpr TransportSocksProxy() noexcept = default;
    TransportSocksProxy(const TransportSocksProxy &) = delete("TransportSocksProxy is move-only");
    TransportSocksProxy &operator=(const TransportSocksProxy &) =
        delete("TransportSocksProxy is move-only");
    TransportSocksProxy(TransportSocksProxy &&) noexcept = default;
    TransportSocksProxy &operator=(TransportSocksProxy &&) noexcept = default;
    ~TransportSocksProxy() = default;

    [[nodiscard]] static core::Result<TransportSocksProxy>
    create(TransportView parent, const SocksProxyConfig &config) noexcept;

    [[nodiscard]] TransportView view() const noexcept { return base_.view(); }
    [[nodiscard]] TransportHandle into_handle() && noexcept { return std::move(base_); }
    [[nodiscard]] ::esp_transport_item_t *native_handle() const noexcept {
        return base_.native_handle();
    }
    [[nodiscard]] bool is_valid() const noexcept { return base_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    void reset() noexcept { base_.reset(); }

    [[nodiscard]] core::Status
    connect(core::zstring_view host, uint16_t port,
            std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.connect(host, port, timeout);
    }
    [[nodiscard]] core::Result<std::size_t>
    read(std::span<std::byte> buf,
         std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.read(buf, timeout);
    }
    [[nodiscard]] core::Result<std::size_t>
    write(std::span<const std::byte> data,
          std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.write(data, timeout);
    }
    [[nodiscard]] core::Result<bool>
    poll_read(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.poll_read(timeout);
    }
    [[nodiscard]] core::Result<bool>
    poll_write(std::chrono::milliseconds timeout = std::chrono::milliseconds{-1}) const noexcept {
        return base_.poll_write(timeout);
    }
    [[nodiscard]] core::Status close() const noexcept { return base_.close(); }
    [[nodiscard]] core::Result<int> get_errno() const noexcept { return base_.get_errno(); }
    [[nodiscard]] int get_socket() const noexcept { return base_.get_socket(); }

private:
    explicit TransportSocksProxy(TransportHandle base) noexcept : base_(std::move(base)) {}
    TransportHandle base_{};
};

// ---------------------------------------------------------------------------
// TransportList (Move-Only Scheme-Indexed Owner)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII container owning registered transports keyed by URL scheme (`http`, `https`, `ws`, `wss`).
 */
IDF_CPP_EXPORT class [[nodiscard]] TransportList {
public:
    constexpr TransportList() noexcept = default;
    TransportList(const TransportList &) = delete("TransportList is move-only");
    TransportList &operator=(const TransportList &) = delete("TransportList is move-only");
    TransportList(TransportList &&) noexcept = default;
    TransportList &operator=(TransportList &&) noexcept = default;
    ~TransportList() = default;

    [[nodiscard]] static core::Result<TransportList> create() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return storage_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    void reset() noexcept { storage_.reset(); }

    /// Transfers ownership of `transport` and its auxiliary storage into this list under `scheme`.
    [[nodiscard]] core::Result<TransportView> add(core::zstring_view scheme,
                                                  TransportHandle transport) noexcept;
    [[nodiscard]] core::Result<TransportView> add(core::zstring_view scheme,
                                                  TransportTcp transport) noexcept;
    [[nodiscard]] core::Result<TransportView> add(core::zstring_view scheme,
                                                  TransportSsl transport) noexcept;
    [[nodiscard]] core::Result<TransportView> add(core::zstring_view scheme,
                                                  TransportWs transport) noexcept;
    [[nodiscard]] core::Result<TransportView> add(core::zstring_view scheme,
                                                  TransportSocksProxy transport) noexcept;

    [[nodiscard]] TransportView get(core::zstring_view scheme) const noexcept;
    [[nodiscard]] core::Status clean() noexcept;
    [[nodiscard]] ::esp_transport_list_t *native_handle() const noexcept;

private:
    explicit TransportList(detail::TransportListStorage *storage) noexcept : storage_(storage) {}
    core::UniqueHandle<detail::TransportListStorageTraits> storage_{};
};

} // namespace idf_cpp::http
