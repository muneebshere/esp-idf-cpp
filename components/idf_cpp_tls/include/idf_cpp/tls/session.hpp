#pragma once

/**
 * @file session.hpp
 * @brief TlsConfig, TlsServerConfig, ticket RAII, and distinct Client/Server TLS sessions.
 *
 * Enforces socket-ownership asymmetry between TlsClientSession (closes sockfd via
 * esp_tls_conn_destroy) and TlsServerSession (preserves caller sockfd via esp_tls_server_session_delete),
 * and eliminates upstream ServerSessionTicketContext double-free / memory leaks.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/tls/config.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/error.hpp"

namespace idf_cpp::tls {

IDF_CPP_EXPORT enum class TlsVersion : std::uint8_t {
    Any = 0,
    Tls1_2 = 1, // NOLINT(readability-identifier-naming)
    Tls1_3 = 2, // NOLINT(readability-identifier-naming)
};

IDF_CPP_EXPORT enum class AddrFamily : std::uint8_t {
    Unspecified = 0,
    Ipv4 = 1,
    Ipv6 = 2,
};

IDF_CPP_EXPORT enum class DynamicBufferStrategy : std::uint8_t {
    RxStatic = 1,
};

IDF_CPP_EXPORT enum class TlsConnState : std::uint8_t {
    Init = 0,
    Connecting,
    Handshake,
    Fail,
    Done,
};

IDF_CPP_EXPORT enum class HandshakeProgress : std::uint8_t {
    Pending = 0,
    Complete = 1,
};

IDF_CPP_EXPORT struct KeepAliveConfig {
    bool enabled{false};
    std::chrono::seconds idle{0};
    std::chrono::seconds interval{0};
    int retry_count{0};
};

IDF_CPP_EXPORT struct ClientSessionTicketStorage;
IDF_CPP_EXPORT struct ServerTicketStorage;
IDF_CPP_EXPORT struct ClientSessionStorage;
IDF_CPP_EXPORT struct ServerSessionStorage;

namespace detail {

struct SessionStorageAccess;

} // namespace detail

IDF_CPP_EXPORT struct SocketFdTraits {
    using Pointer = int;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return -1; }
    static void destroy(Pointer fd) noexcept;
};

/// Move-only RAII wrapper for plain TCP socket descriptors returned by plain_tcp_connect().
IDF_CPP_EXPORT using OwnedSocketFd = core::UniqueHandle<SocketFdTraits>;

IDF_CPP_EXPORT struct ClientSessionTicketTraits {
    using Pointer = ClientSessionTicketStorage*;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

/// Move-only RAII wrapper owning an opaque client session resumption ticket (RFC 5077 / TLS 1.3).
IDF_CPP_EXPORT class [[nodiscard]] ClientSessionTicket final {
public:
    ClientSessionTicket() noexcept = default;
    ClientSessionTicket(const ClientSessionTicket&) =
        delete("ClientSessionTicket is move-only");
    ClientSessionTicket& operator=(const ClientSessionTicket&) =
        delete("ClientSessionTicket is move-only");
    ClientSessionTicket(ClientSessionTicket&&) noexcept = default;
    ClientSessionTicket& operator=(ClientSessionTicket&&) noexcept = default;
    ~ClientSessionTicket() = default;

    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }
    void reset() noexcept { handle_.reset(); }

private:
    friend class TlsClientSession;
    friend struct detail::SessionStorageAccess;
    explicit ClientSessionTicket(ClientSessionTicketStorage* storage) noexcept : handle_(storage) {}
    core::UniqueHandle<ClientSessionTicketTraits> handle_{};
};

IDF_CPP_EXPORT struct ServerTicketTraits {
    using Pointer = ServerTicketStorage*;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

/**
 * @brief Move-only RAII server session ticket key context (RFC 5077).
 *
 * Fixes upstream esp_tls.c bugs: clears dangling pointer on init failure and invokes
 * std::free() after esp_tls_cfg_server_session_tickets_free() in ServerTicketTraits::destroy().
 */
IDF_CPP_EXPORT class [[nodiscard]] ServerSessionTicketContext final {
public:
    ServerSessionTicketContext() noexcept = default;
    ServerSessionTicketContext(const ServerSessionTicketContext&) =
        delete("ServerSessionTicketContext is move-only");
    ServerSessionTicketContext& operator=(const ServerSessionTicketContext&) =
        delete("ServerSessionTicketContext is move-only");
    ServerSessionTicketContext(ServerSessionTicketContext&&) noexcept = default;
    ServerSessionTicketContext& operator=(ServerSessionTicketContext&&) noexcept = default;
    ~ServerSessionTicketContext() = default;

    [[nodiscard]] static core::Result<ServerSessionTicketContext> create() noexcept;

    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }
    void reset() noexcept { handle_.reset(); }

private:
    friend class TlsServerSession;
    friend struct detail::SessionStorageAccess;
    explicit ServerSessionTicketContext(ServerTicketStorage* storage) noexcept : handle_(storage) {}
    core::UniqueHandle<ServerTicketTraits> handle_{};
};

/**
 * @brief Client TLS configuration aggregate (declaration-order designated-initializer safe).
 *
 * Out-of-line session constructors deep-copy alpn_protocols, ciphersuites (appending 0 sentinel),
 * common_name, keep_alive, psk, interface_name, and client_key descriptor into session storage,
 * and retain a refcounted copy of `ds_data` (`idf_cpp::sec::RsaDsDataContext`). Only `ca_cert`,
 * `client_cert`, `PemOrDerPrivateKey::key` bytes, and `client_session` require caller-pinned
 * lifetimes through handshake completion.
 *
 * `ciphersuites` must contain positive IANA ciphersuite IDs without a trailing 0 sentinel.
 */
IDF_CPP_EXPORT struct TlsConfig {
    std::span<const core::zstring_view> alpn_protocols{};
    std::optional<CertificateData> ca_cert{};
    std::optional<CertificateData> client_cert{};
    std::optional<PrivateKeyCredential> client_key{};
    /// Keeps the underlying socket in O_NONBLOCK mode after TLS handshake establishment (`read`/`write` return WantRead/WantWrite instead of blocking).
    bool non_block{false};
    /// Note: if non_block == true and timeout == 0ms, esp-tls select() blocks until TCP connect completes.
    std::chrono::milliseconds timeout{std::chrono::milliseconds{caps::kDefaultHandshakeTimeoutMs}};
    bool use_global_ca_store{false};
    bool use_crt_bundle{false};
    std::optional<core::zstring_view> common_name{};
    /// CRITICAL: When true, skips BOTH certificate CN/SAN matching AND TLS SNI extension!
    bool skip_common_name{false};
    std::optional<KeepAliveConfig> keep_alive{};
    std::optional<PskCredential> psk{};
    std::optional<RsaDsCredential> ds_data{};
    bool plain_tcp{false};
    std::optional<core::FixedString<16>> interface_name{};
    const ClientSessionTicket* client_session{nullptr};
    AddrFamily addr_family{AddrFamily::Unspecified};
    std::span<const int> ciphersuites{};
    TlsVersion tls_version{TlsVersion::Any};
    std::optional<DynamicBufferStrategy> dyn_buf_strategy{};
};

/**
 * @brief Server TLS configuration aggregate (declaration-order designated-initializer safe).
 *
 * Per AUD-L3L4-003, raw MbedTLS `cert_select_cb` handshake hook is omitted from Wave 1B.1
 * public headers; servers must supply either `(server_cert, server_key)` or `psk`.
 * `ciphersuites` must contain positive IANA ciphersuite IDs without a trailing 0 sentinel.
 */
IDF_CPP_EXPORT struct TlsServerConfig {
    std::span<const core::zstring_view> alpn_protocols{};
    std::optional<CertificateData> client_ca_cert{};
    bool client_cert_authmode_optional{false};
    std::optional<CertificateData> server_cert{};
    std::optional<PrivateKeyCredential> server_key{};
    std::chrono::milliseconds handshake_timeout{
        std::chrono::milliseconds{caps::kDefaultHandshakeTimeoutMs}};
    const ServerSessionTicketContext* session_tickets{nullptr};
    std::optional<PskCredential> psk{};
    TlsVersion tls_version{TlsVersion::Any};
    std::span<const int> ciphersuites{};
    void* user_data{nullptr};
};

IDF_CPP_EXPORT struct ClientSessionHandleTraits {
    using Pointer = ClientSessionStorage*;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

/**
 * @brief Move-only RAII client TLS (or plain TCP) session.
 *
 * OWNERSHIP CONTRACT: Destroying or closing TlsClientSession destroys the TLS context AND CLOSES
 * the underlying socket FD via esp_tls_conn_destroy().
 */
IDF_CPP_EXPORT class [[nodiscard]] TlsClientSession final {
public:
    TlsClientSession() noexcept = default;
    TlsClientSession(const TlsClientSession&) = delete("TlsClientSession is move-only");
    TlsClientSession& operator=(const TlsClientSession&) =
        delete("TlsClientSession is move-only");
    TlsClientSession(TlsClientSession&&) noexcept = default;
    TlsClientSession& operator=(TlsClientSession&&) noexcept = default;
    ~TlsClientSession() = default;

    [[nodiscard]] static TlsResult<TlsClientSession> connect_sync(
        std::string_view host, std::uint16_t port, const TlsConfig& cfg = {}) noexcept;

    [[nodiscard]] static TlsResult<TlsClientSession> connect_http_sync(
        std::string_view url, const TlsConfig& cfg = {}) noexcept;

    /// Forces `non_block = true` internally; drive completion with `step_async()`.
    [[nodiscard]] static TlsResult<TlsClientSession> init_async(
        std::string_view host, std::uint16_t port, const TlsConfig& cfg = {}) noexcept;

    /// Parses URL port/host strictly and forces `non_block = true`; drive with `step_async()`.
    [[nodiscard]] static TlsResult<TlsClientSession> init_http_async(
        std::string_view url, const TlsConfig& cfg = {}) noexcept;

    [[nodiscard]] TlsResult<HandshakeProgress> step_async() noexcept;

    /**
     * @brief Reads decrypted application bytes into `buf` (must be non-empty).
     *
     * UPSTREAM QUIRK: On TLS 1.3 `NewSessionTicket` failures, ESP-IDF `esp_mbedtls_read()`
     * returns positive `ESP_ERR_NO_MEM` (0x101 = 257) or `ESP_ERR_MBEDTLS_SSL_HANDSHAKE_FAILED`
     * (0x801A). Values `> buf.size()` are mapped to `TlsLastError`; keep `buf.size() < 0x101`
     * on TLS 1.3 sessions if distinguishing OOM from a 257-byte read is critical.
     */
    [[nodiscard]] TlsResult<IoResult> read(std::span<std::byte> buf) noexcept;
    [[nodiscard]] TlsResult<IoResult> write(std::span<const std::byte> data) noexcept;
    [[nodiscard]] TlsResult<std::size_t> write_all(std::span<const std::byte> data) noexcept;

    [[nodiscard]] core::Result<std::size_t> bytes_available() const noexcept;
    [[nodiscard]] core::Result<int> sock_fd() const noexcept;
    [[nodiscard]] core::Result<TlsConnState> state() const noexcept;
    [[nodiscard]] core::Result<TlsLastError> take_last_error() noexcept;
    /// Returns `Error::not_found()` if no ticket has been received yet (e.g., TLS 1.3 pre-read).
    [[nodiscard]] core::Result<ClientSessionTicket> extract_session_ticket() const noexcept;

    void close() noexcept { handle_.reset(); }
    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }

private:
    explicit TlsClientSession(ClientSessionStorage* storage) noexcept : handle_(storage) {}
    core::UniqueHandle<ClientSessionHandleTraits> handle_{};
};

IDF_CPP_EXPORT struct ServerSessionHandleTraits {
    using Pointer = ServerSessionStorage*;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

/**
 * @brief Move-only RAII server TLS session bound to an externally accepted socket FD.
 *
 * OWNERSHIP CONTRACT: Destroying or closing TlsServerSession calls esp_tls_server_session_delete()
 * and does NOT close sockfd; the caller (e.g., httpd or accept loop) retains socket ownership.
 */
IDF_CPP_EXPORT class [[nodiscard]] TlsServerSession final {
public:
    TlsServerSession() noexcept = default;
    TlsServerSession(const TlsServerSession&) = delete("TlsServerSession is move-only");
    TlsServerSession& operator=(const TlsServerSession&) =
        delete("TlsServerSession is move-only");
    TlsServerSession(TlsServerSession&&) noexcept = default;
    TlsServerSession& operator=(TlsServerSession&&) noexcept = default;
    ~TlsServerSession() = default;

    [[nodiscard]] static TlsResult<TlsServerSession> create_sync(
        const TlsServerConfig& cfg, int sockfd) noexcept;

    [[nodiscard]] static TlsResult<TlsServerSession> init_async(
        const TlsServerConfig& cfg, int sockfd) noexcept;

    [[nodiscard]] TlsResult<IoStatus> continue_async() noexcept;

    /// See `TlsClientSession::read()` regarding the ESP-IDF TLS 1.3 `buf.size() >= 0x101` quirk.
    [[nodiscard]] TlsResult<IoResult> read(std::span<std::byte> buf) noexcept;
    [[nodiscard]] TlsResult<IoResult> write(std::span<const std::byte> data) noexcept;
    [[nodiscard]] TlsResult<std::size_t> write_all(std::span<const std::byte> data) noexcept;

    [[nodiscard]] core::Result<std::size_t> bytes_available() const noexcept;
    [[nodiscard]] core::Result<int> sock_fd() const noexcept;
    [[nodiscard]] core::Result<TlsConnState> state() const noexcept;
    [[nodiscard]] core::Result<TlsLastError> take_last_error() noexcept;

    void close() noexcept { handle_.reset(); }
    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }

private:
    explicit TlsServerSession(ServerSessionStorage* storage) noexcept : handle_(storage) {}
    core::UniqueHandle<ServerSessionHandleTraits> handle_{};
};

IDF_CPP_EXPORT [[nodiscard]] TlsResult<OwnedSocketFd> plain_tcp_connect(
    std::string_view host, std::uint16_t port, const TlsConfig& cfg = {}) noexcept;

/// Returns supported IANA ciphersuite IDs excluding the trailing C sentinel 0.
IDF_CPP_EXPORT [[nodiscard]] std::span<const int> supported_ciphersuites() noexcept;

} // namespace idf_cpp::tls
