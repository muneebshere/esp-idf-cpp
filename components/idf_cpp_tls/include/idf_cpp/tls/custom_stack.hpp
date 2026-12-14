#pragma once

/**
 * @file custom_stack.hpp
 * @brief Clean C++26 registration contract for CONFIG_ESP_TLS_CUSTOM_STACK.
 *
 * Hides raw esp_tls_custom_stack.h and esp_tls_t/esp_tls_cfg_t pointers completely inside
 * src/custom_stack.cpp (AUD-L3L4-003). Caller must guarantee pinned lifetime of ops.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/tls/config.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/error.hpp"
#include "idf_cpp/tls/session.hpp"

namespace idf_cpp::tls {

IDF_CPP_EXPORT struct CustomConnectionStorage;
IDF_CPP_EXPORT struct CustomClientConfigStorage;
IDF_CPP_EXPORT struct CustomServerConfigStorage;

/// Non-owning view over an in-flight esp_tls connection passed to custom stack callbacks.
IDF_CPP_EXPORT class CustomConnectionRef final {
public:
    constexpr CustomConnectionRef() noexcept = default;
    explicit constexpr CustomConnectionRef(CustomConnectionStorage* impl) noexcept : impl_(impl) {}

    [[nodiscard]] constexpr bool is_valid() const noexcept { return impl_ != nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] int sock_fd() const noexcept;
    [[nodiscard]] void* priv_ctx() const noexcept;
    void set_priv_ctx(void* ctx) noexcept;
    [[nodiscard]] void* ssl_context() const noexcept;
    void set_ssl_context(void* ssl_ctx) noexcept;
    [[nodiscard]] core::Result<TlsConnState> state() const noexcept;
    [[nodiscard]] core::Status set_state(TlsConnState conn_state) noexcept;
    void record_error(core::Error err, int stack_err, int cert_flags = 0) noexcept;

private:
    CustomConnectionStorage* impl_{nullptr};
};

/// Zero-allocation non-owning view over esp_tls_cfg_t passed to custom stack client callbacks.
IDF_CPP_EXPORT class CustomClientConfigView final {
public:
    constexpr CustomClientConfigView() noexcept = default;
    explicit constexpr CustomClientConfigView(const CustomClientConfigStorage* impl) noexcept
        : impl_(impl) {}

    [[nodiscard]] constexpr bool is_valid() const noexcept { return impl_ != nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] std::span<const char* const> alpn_protocols() const noexcept;
    [[nodiscard]] std::span<const std::byte> ca_cert() const noexcept;
    [[nodiscard]] std::span<const std::byte> client_cert() const noexcept;
    [[nodiscard]] std::span<const std::byte> client_key_bytes() const noexcept;
    [[nodiscard]] std::string_view client_key_password() const noexcept;
    [[nodiscard]] std::optional<std::uint32_t> psa_key_id() const noexcept;
    [[nodiscard]] bool non_block() const noexcept;
    [[nodiscard]] std::chrono::milliseconds timeout() const noexcept;
    [[nodiscard]] bool use_global_ca_store() const noexcept;
    [[nodiscard]] bool use_crt_bundle() const noexcept;
    [[nodiscard]] std::optional<std::string_view> common_name() const noexcept;
    [[nodiscard]] bool skip_common_name() const noexcept;
    [[nodiscard]] std::optional<KeepAliveConfig> keep_alive() const noexcept;
    [[nodiscard]] std::optional<PskCredential> psk() const noexcept;
    [[nodiscard]] const void* ds_data() const noexcept;
    [[nodiscard]] bool is_plain_tcp() const noexcept;
    /// Pointer to zero-terminated IANA ciphersuites array, or nullptr if unset.
    [[nodiscard]] const int* ciphersuites_list() const noexcept;
    [[nodiscard]] TlsVersion tls_version() const noexcept;
    [[nodiscard]] AddrFamily addr_family() const noexcept;

private:
    const CustomClientConfigStorage* impl_{nullptr};
};

/// Zero-allocation non-owning view over esp_tls_cfg_server_t passed to custom stack server callbacks.
IDF_CPP_EXPORT class CustomServerConfigView final {
public:
    constexpr CustomServerConfigView() noexcept = default;
    explicit constexpr CustomServerConfigView(const CustomServerConfigStorage* impl) noexcept
        : impl_(impl) {}

    [[nodiscard]] constexpr bool is_valid() const noexcept { return impl_ != nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] std::span<const char* const> alpn_protocols() const noexcept;
    [[nodiscard]] std::span<const std::byte> client_ca_cert() const noexcept;
    [[nodiscard]] bool client_cert_authmode_optional() const noexcept;
    [[nodiscard]] std::span<const std::byte> server_cert() const noexcept;
    [[nodiscard]] std::span<const std::byte> server_key_bytes() const noexcept;
    [[nodiscard]] std::string_view server_key_password() const noexcept;
    [[nodiscard]] std::optional<std::uint32_t> psa_key_id() const noexcept;
    [[nodiscard]] std::chrono::milliseconds handshake_timeout() const noexcept;
    [[nodiscard]] void* ticket_ctx() const noexcept;
    [[nodiscard]] void* user_data() const noexcept;
    [[nodiscard]] std::optional<PskCredential> psk() const noexcept;
    [[nodiscard]] TlsVersion tls_version() const noexcept;
    /// Pointer to zero-terminated IANA ciphersuites array, or nullptr if unset.
    [[nodiscard]] const int* ciphersuites_list() const noexcept;

private:
    const CustomServerConfigStorage* impl_{nullptr};
};

/**
 * @brief Function-pointer table for custom TLS stack backends (no raw esp_tls_t* exposure).
 *
 * All 13 required callbacks (`create_ssl_handle` through `get_ciphersuites_list`) must be non-null;
 * optional ticket, server, and crypto callbacks may remain nullptr if unused. The referenced
 * `ops` object MUST have static/pinned lifetime outliving all TLS sessions until unregister.
 */
IDF_CPP_EXPORT struct CustomTlsStackOps {
    void* user_ctx{nullptr};

    core::Status (*create_ssl_handle)(void* user_ctx,
                                      std::string_view hostname,
                                      CustomClientConfigView client_cfg,
                                      CustomServerConfigView server_cfg,
                                      CustomConnectionRef conn) noexcept {nullptr};
    TlsResult<HandshakeProgress> (*handshake)(void* user_ctx,
                                              CustomConnectionRef conn,
                                              CustomClientConfigView cfg) noexcept {nullptr};
    TlsResult<IoResult> (*read)(void* user_ctx,
                                CustomConnectionRef conn,
                                std::span<std::byte> dst) noexcept {nullptr};
    TlsResult<IoResult> (*write)(void* user_ctx,
                                 CustomConnectionRef conn,
                                 std::span<const std::byte> src) noexcept {nullptr};
    void (*conn_delete)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};
    void (*net_init)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};
    void* (*get_ssl_context)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};
    core::Result<std::size_t> (*get_bytes_avail)(void* user_ctx,
                                                 CustomConnectionRef conn) noexcept {nullptr};

    core::Status (*init_global_ca_store)(void* user_ctx) noexcept {nullptr};
    core::Status (*set_global_ca_store)(void* user_ctx,
                                        std::span<const std::byte> ca_bytes) noexcept {nullptr};
    void* (*get_global_ca_store)(void* user_ctx) noexcept {nullptr};
    void (*free_global_ca_store)(void* user_ctx) noexcept {nullptr};
    /// Must return a pointer to a static zero-terminated array of IANA ciphersuite IDs.
    const int* (*get_ciphersuites_list)(void* user_ctx) noexcept {nullptr};

    // Optional opaque session ticket callbacks
    void* (*get_client_session)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};
    void (*free_client_session)(void* user_ctx, void* client_session) noexcept {nullptr};
    core::Status (*server_session_ticket_ctx_init)(void* user_ctx,
                                                   void* ticket_cfg) noexcept {nullptr};
    void (*server_session_ticket_ctx_free)(void* user_ctx, void* ticket_cfg) noexcept {nullptr};

    // Optional server callbacks
    TlsResult<IoStatus> (*server_session_create)(void* user_ctx,
                                                 CustomServerConfigView cfg,
                                                 int sockfd,
                                                 CustomConnectionRef conn) noexcept {nullptr};
    core::Status (*server_session_init)(void* user_ctx,
                                        CustomServerConfigView cfg,
                                        int sockfd,
                                        CustomConnectionRef conn) noexcept {nullptr};
    TlsResult<IoStatus> (*server_session_continue_async)(void* user_ctx,
                                                          CustomConnectionRef conn) noexcept {
        nullptr};
    void (*server_session_delete)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};

    // Optional crypto callbacks (required if esp_http_server/WebSocket uses idf_cpp::tls::crypto)
    core::Status (*crypto_sha1)(void* user_ctx,
                                std::span<const std::byte> input,
                                std::span<std::byte, caps::kSha1DigestBytes> out) noexcept {
        nullptr};
    core::Result<std::size_t> (*crypto_base64_encode)(void* user_ctx,
                                                      std::span<const std::byte> src,
                                                      std::span<char> dst) noexcept {nullptr};
};

IDF_CPP_EXPORT [[nodiscard]] core::Status register_custom_stack(
    const CustomTlsStackOps& pinned_ops) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Status unregister_custom_stack() noexcept;

IDF_CPP_EXPORT [[nodiscard]] bool is_custom_stack_registered() noexcept;

/// Move-only RAII registration guard calling unregister_custom_stack() on destruction.
IDF_CPP_EXPORT class [[nodiscard]] ScopedCustomTlsStack final {
public:
    constexpr ScopedCustomTlsStack() noexcept = default;

    [[nodiscard]] static core::Result<ScopedCustomTlsStack> register_ops(
        const CustomTlsStackOps& pinned_ops) noexcept;

    ScopedCustomTlsStack(const ScopedCustomTlsStack&) =
        delete("ScopedCustomTlsStack is move-only");
    ScopedCustomTlsStack& operator=(const ScopedCustomTlsStack&) =
        delete("ScopedCustomTlsStack is move-only");
    ScopedCustomTlsStack(ScopedCustomTlsStack&& other) noexcept;
    ScopedCustomTlsStack& operator=(ScopedCustomTlsStack&& other) noexcept;
    ~ScopedCustomTlsStack();

    [[nodiscard]] core::Status reset() noexcept;
    [[nodiscard]] constexpr bool is_valid() const noexcept { return active_; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }

private:
    explicit constexpr ScopedCustomTlsStack(bool active) noexcept : active_(active) {}
    bool active_{false};
};

} // namespace idf_cpp::tls
