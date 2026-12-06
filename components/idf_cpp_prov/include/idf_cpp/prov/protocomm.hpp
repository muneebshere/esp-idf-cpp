#pragma once

/**
 * @file protocomm.hpp
 * @brief Typestate ProtocommSession engine, security configurations, and security events.
 *
 * Enforces transport-start-before-registration, heap-pinned endpoint/security storage,
 * Sec2 established-session short-ciphertext guarding, and transport-aware teardown ordering
 * (HTTPD/Console remove-before-stop vs BLE stop-before-remove).
 */

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <variant>

#include "esp_event_base.h"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/prov/buffer.hpp"
#include "idf_cpp/prov/config.hpp"

namespace idf_cpp::prov {

struct BleTransportConfig;
struct HttpdTransportConfig;
struct ConsoleTransportConfig;
class SrpSaltVerifier;

/// Typestate tag: `protocomm_new()` handle owned with no transport or loopback active.
IDF_CPP_EXPORT struct IdleState {};

/// Typestate tag: transport (`BLE`, `HTTPD`, or `Console`) started and active.
IDF_CPP_EXPORT struct StartedState {};

/// Typestate tag: transport-free loopback mode for in-process `handle_request()`.
IDF_CPP_EXPORT struct DirectState {};

IDF_CPP_EXPORT template <typename StateTag>
concept EndpointCapableState =
    std::same_as<StateTag, StartedState> || std::same_as<StateTag, DirectState>;

IDF_CPP_EXPORT enum class TransportKind : uint8_t {
    None = 0,
    Direct = 1,
    Ble = 2,
    HttpdStandalone = 3,
    HttpdBorrowed = 4,
    Console = 5,
};

IDF_CPP_EXPORT enum class SecurityVersion : uint8_t {
    Sec0 = 0,
    Sec1 = 1,
    Sec2 = 2,
};

IDF_CPP_EXPORT struct SecurityVersionInfo {
    SecurityVersion version{SecurityVersion::Sec0};
    uint8_t patch_version{0U};
};

/// Security configuration: unencrypted Sec0 (note: upstream `unset_security` leaves `pc->sec` set).
IDF_CPP_EXPORT struct Security0Config {};

/// Security configuration: Curve25519 + AES-CTR with optional PoP (copied on bind, max 65535 B).
IDF_CPP_EXPORT struct Security1Config {
    std::span<const std::byte> pop{};

    [[nodiscard]] static Security1Config from_string(std::string_view pop_text) noexcept {
        if (pop_text.empty() || pop_text.data() == nullptr) {
            return Security1Config{};
        }
        return Security1Config{.pop = std::as_bytes(std::span{pop_text.data(), pop_text.size()})};
    }
};

/// Security configuration: SRP6a + AES-GCM (non-empty salt & verifier copied on bind, max 65535 B each).
IDF_CPP_EXPORT struct Security2Config {
    std::span<const std::byte> salt{};
    std::span<const std::byte> verifier{};
};

IDF_CPP_EXPORT using SecurityConfig =
    std::variant<Security0Config, Security1Config, Security2Config>;

// ---------------------------------------------------------------------------
// Seam #2: Typed Event Descriptors for `PROTOCOMM_SECURITY_SESSION_EVENT`
// ---------------------------------------------------------------------------

/// Event base adapter returning `nullptr` when `!kSecurityEventsSupported` (Sec0-only builds).
IDF_CPP_EXPORT struct ProtocommSecurityEventBase {
    [[nodiscard]] static constexpr bool is_supported() noexcept {
        return kSecurityEventsSupported;
    }
    [[nodiscard]] static esp_event_base_t base() noexcept;
};

IDF_CPP_EXPORT struct SecuritySessionSetupOkEvent {
    using Payload = void;
    static constexpr int32_t kId = 0;

    [[nodiscard]] static esp_event_base_t base() noexcept {
        return ProtocommSecurityEventBase::base();
    }
};

IDF_CPP_EXPORT struct SecuritySessionInvalidParamsEvent {
    using Payload = void;
    static constexpr int32_t kId = 1;

    [[nodiscard]] static esp_event_base_t base() noexcept {
        return ProtocommSecurityEventBase::base();
    }
};

IDF_CPP_EXPORT struct SecuritySessionCredentialsMismatchEvent {
    using Payload = void;
    static constexpr int32_t kId = 2;

    [[nodiscard]] static esp_event_base_t base() noexcept {
        return ProtocommSecurityEventBase::base();
    }
};

/// Task-context callback signature for custom `protocomm` endpoints.
IDF_CPP_EXPORT using ProtocommRequestHandler = core::TaskCallback<core::Result<ProtocommBuffer>(
    uint32_t session_id, std::span<const std::byte> request)>;

namespace detail {

struct ProtocommImpl;
struct ProtocommImplDeleter {
    void operator()(ProtocommImpl *ptr) const noexcept;
};
using ProtocommImplPtr = std::unique_ptr<ProtocommImpl, ProtocommImplDeleter>;

struct ProtocommAccess;

[[nodiscard]] core::Result<ProtocommImplPtr> protocomm_create_impl() noexcept;
[[nodiscard]] core::Status protocomm_start_ble_impl(ProtocommImpl *impl,
                                                    const BleTransportConfig &config) noexcept;
[[nodiscard]] core::Status protocomm_start_httpd_impl(ProtocommImpl *impl,
                                                      const HttpdTransportConfig &config) noexcept;
[[nodiscard]] core::Status
protocomm_start_console_impl(ProtocommImpl *impl, const ConsoleTransportConfig &config) noexcept;
void protocomm_into_direct_impl(ProtocommImpl *impl) noexcept;
[[nodiscard]] core::Status protocomm_stop_impl(ProtocommImplPtr &impl) noexcept;
[[nodiscard]] bool protocomm_is_valid_impl(const ProtocommImpl *impl) noexcept;
[[nodiscard]] TransportKind protocomm_transport_kind_impl(const ProtocommImpl *impl) noexcept;
[[nodiscard]] bool protocomm_ble_has_client_impl(const ProtocommImpl *impl) noexcept;
[[nodiscard]] core::Status protocomm_set_security_impl(ProtocommImpl *impl,
                                                       core::zstring_view ep_name,
                                                       const SecurityConfig &security) noexcept;
[[nodiscard]] core::Status
protocomm_set_security_srp_impl(ProtocommImpl *impl, core::zstring_view ep_name,
                                const SrpSaltVerifier &credentials) noexcept;
[[nodiscard]] core::Status protocomm_unset_security_impl(ProtocommImpl *impl) noexcept;
[[nodiscard]] core::Status protocomm_set_version_impl(ProtocommImpl *impl,
                                                      core::zstring_view ep_name,
                                                      core::zstring_view version) noexcept;
[[nodiscard]] core::Status protocomm_unset_version_impl(ProtocommImpl *impl) noexcept;
[[nodiscard]] core::Result<SecurityVersionInfo>
protocomm_security_version_impl(const ProtocommImpl *impl) noexcept;
[[nodiscard]] core::Status protocomm_add_endpoint_impl(ProtocommImpl *impl,
                                                       core::zstring_view ep_name,
                                                       ProtocommRequestHandler handler) noexcept;
[[nodiscard]] core::Status protocomm_remove_endpoint_impl(ProtocommImpl *impl,
                                                          core::zstring_view ep_name) noexcept;
[[nodiscard]] core::Status protocomm_open_session_impl(ProtocommImpl *impl,
                                                       uint32_t session_id) noexcept;
[[nodiscard]] core::Status protocomm_close_session_impl(ProtocommImpl *impl,
                                                        uint32_t session_id) noexcept;
[[nodiscard]] core::Result<ProtocommBuffer>
protocomm_handle_request_impl(ProtocommImpl *impl, core::zstring_view ep_name, uint32_t session_id,
                              std::span<const std::byte> request) noexcept;

} // namespace detail

/**
 * @brief Typestate move-only RAII owner for an ESP-IDF `protocomm_t` instance.
 *
 * `IdleState` allows only transport startup (`start_*`) or `into_direct()`; registration and
 * dispatch require `StartedState` or `DirectState`. On `start_*` failure, `*this` remains intact
 * in `IdleState`.
 */
IDF_CPP_EXPORT template <typename StateTag>
class [[nodiscard]] ProtocommSession {
public:
    ProtocommSession() noexcept = default;

    ProtocommSession(const ProtocommSession &) = delete("ProtocommSession is move-only");
    ProtocommSession &operator=(const ProtocommSession &) = delete("ProtocommSession is move-only");

    ProtocommSession(ProtocommSession &&) noexcept = default;
    ProtocommSession &operator=(ProtocommSession &&) noexcept = default;
    ~ProtocommSession() noexcept = default;

    // --- Factories & Transitions ---

    [[nodiscard]] static core::Result<ProtocommSession<IdleState>> create() noexcept
        requires std::same_as<StateTag, IdleState>
    {
        auto impl_res = detail::protocomm_create_impl();
        if (!impl_res.has_value()) {
            return std::unexpected(impl_res.error());
        }
        return ProtocommSession<IdleState>{std::move(*impl_res)};
    }

    [[nodiscard]] static core::Result<ProtocommSession<DirectState>> create_direct() noexcept
        requires std::same_as<StateTag, DirectState>
    {
        auto impl_res = detail::protocomm_create_impl();
        if (!impl_res.has_value()) {
            return std::unexpected(impl_res.error());
        }
        detail::protocomm_into_direct_impl(impl_res->get());
        return ProtocommSession<DirectState>{std::move(*impl_res)};
    }

    [[nodiscard]] static core::Result<ProtocommSession<StartedState>>
    start_ble(const BleTransportConfig &config) noexcept
        requires std::same_as<StateTag, StartedState>
    {
        auto impl_res = detail::protocomm_create_impl();
        if (!impl_res.has_value()) {
            return std::unexpected(impl_res.error());
        }
        const core::Status st = detail::protocomm_start_ble_impl(impl_res->get(), config);
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
        return ProtocommSession<StartedState>{std::move(*impl_res)};
    }

    [[nodiscard]] static core::Result<ProtocommSession<StartedState>>
    start_httpd(const HttpdTransportConfig &config) noexcept
        requires std::same_as<StateTag, StartedState>
    {
        auto impl_res = detail::protocomm_create_impl();
        if (!impl_res.has_value()) {
            return std::unexpected(impl_res.error());
        }
        const core::Status st = detail::protocomm_start_httpd_impl(impl_res->get(), config);
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
        return ProtocommSession<StartedState>{std::move(*impl_res)};
    }

    [[nodiscard]] static core::Result<ProtocommSession<StartedState>>
    start_console(const ConsoleTransportConfig &config) noexcept
        requires std::same_as<StateTag, StartedState>
    {
        auto impl_res = detail::protocomm_create_impl();
        if (!impl_res.has_value()) {
            return std::unexpected(impl_res.error());
        }
        const core::Status st = detail::protocomm_start_console_impl(impl_res->get(), config);
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
        return ProtocommSession<StartedState>{std::move(*impl_res)};
    }

    [[nodiscard]] core::Result<ProtocommSession<StartedState>>
    start_ble(const BleTransportConfig &config) && noexcept
        requires std::same_as<StateTag, IdleState>
    {
        if (!is_valid()) {
            return std::unexpected(core::Error::invalid_state());
        }
        const core::Status st = detail::protocomm_start_ble_impl(impl_.get(), config);
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
        return ProtocommSession<StartedState>{std::move(impl_)};
    }

    auto start_ble(const BleTransportConfig &) &
        requires std::same_as<StateTag, IdleState>
    = delete("ProtocommSession::start_ble requires std::move(session) to consume IdleState");

    [[nodiscard]] core::Result<ProtocommSession<StartedState>>
    start_httpd(const HttpdTransportConfig &config) && noexcept
        requires std::same_as<StateTag, IdleState>
    {
        if (!is_valid()) {
            return std::unexpected(core::Error::invalid_state());
        }
        const core::Status st = detail::protocomm_start_httpd_impl(impl_.get(), config);
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
        return ProtocommSession<StartedState>{std::move(impl_)};
    }

    auto start_httpd(const HttpdTransportConfig &) &
        requires std::same_as<StateTag, IdleState>
    = delete("ProtocommSession::start_httpd requires std::move(session) to consume IdleState");

    [[nodiscard]] core::Result<ProtocommSession<StartedState>>
    start_console(const ConsoleTransportConfig &config) && noexcept
        requires std::same_as<StateTag, IdleState>
    {
        if (!is_valid()) {
            return std::unexpected(core::Error::invalid_state());
        }
        const core::Status st = detail::protocomm_start_console_impl(impl_.get(), config);
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
        return ProtocommSession<StartedState>{std::move(impl_)};
    }

    auto start_console(const ConsoleTransportConfig &) &
        requires std::same_as<StateTag, IdleState>
    = delete("ProtocommSession::start_console requires std::move(session) to consume IdleState");

    [[nodiscard]] ProtocommSession<DirectState> into_direct() && noexcept
        requires std::same_as<StateTag, IdleState>
    {
        detail::protocomm_into_direct_impl(impl_.get());
        return ProtocommSession<DirectState>{std::move(impl_)};
    }

    auto into_direct() &
        requires std::same_as<StateTag, IdleState>
    = delete("ProtocommSession::into_direct requires std::move(session) to consume IdleState");

    /// Tears down endpoints, security, version, transport, and handle in transport-safe order.
    [[nodiscard]] core::Status stop() noexcept
        requires std::same_as<StateTag, StartedState>
    {
        return detail::protocomm_stop_impl(impl_);
    }

    // --- Queries ---

    [[nodiscard]] bool is_valid() const noexcept {
        return detail::protocomm_is_valid_impl(impl_.get());
    }

    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] TransportKind transport_kind() const noexcept {
        return detail::protocomm_transport_kind_impl(impl_.get());
    }

    /// True while a BLE provisioning peer is attached; deterministically cleared on `stop()`.
    [[nodiscard]] bool ble_has_attached_client() const noexcept
        requires std::same_as<StateTag, StartedState>
    {
        return detail::protocomm_ble_has_client_impl(impl_.get());
    }

    // --- Registration (Forbidden on IdleState) ---

    [[nodiscard]] core::Status set_security(core::zstring_view ep_name,
                                            const SecurityConfig &security) noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_set_security_impl(impl_.get(), ep_name, security);
    }

    [[nodiscard]] core::Status set_security(core::zstring_view ep_name,
                                            const SrpSaltVerifier &credentials) noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_set_security_srp_impl(impl_.get(), ep_name, credentials);
    }

    [[nodiscard]] core::Status unset_security() noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_unset_security_impl(impl_.get());
    }

    [[nodiscard]] core::Status set_version(core::zstring_view ep_name,
                                           core::zstring_view version) noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_set_version_impl(impl_.get(), ep_name, version);
    }

    [[nodiscard]] core::Status unset_version() noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_unset_version_impl(impl_.get());
    }

    /// Guarded against `pc->sec == NULL` dereference (`Error::invalid_state()` if security is unset).
    [[nodiscard]] core::Result<SecurityVersionInfo> security_version() const noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_security_version_impl(impl_.get());
    }

    [[nodiscard]] core::Status add_endpoint(core::zstring_view ep_name,
                                            ProtocommRequestHandler handler) noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_add_endpoint_impl(impl_.get(), ep_name, std::move(handler));
    }

    [[nodiscard]] core::Status remove_endpoint(core::zstring_view ep_name) noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_remove_endpoint_impl(impl_.get(), ep_name);
    }

    // --- Session & In-Process Dispatch ---

    [[nodiscard]] core::Status open_session(uint32_t session_id) noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_open_session_impl(impl_.get(), session_id);
    }

    [[nodiscard]] core::Status close_session(uint32_t session_id) noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_close_session_impl(impl_.get(), session_id);
    }

    /// Dispatches request bytes; rejects `< 16 B` `REQ_EP` payloads when a Sec2 session is established (`Error::invalid_size()`).
    [[nodiscard]] core::Result<ProtocommBuffer>
    handle_request(core::zstring_view ep_name, uint32_t session_id,
                   std::span<const std::byte> request) noexcept
        requires EndpointCapableState<StateTag>
    {
        return detail::protocomm_handle_request_impl(impl_.get(), ep_name, session_id, request);
    }

private:
    template <typename OtherTag>
    friend class ProtocommSession;
    friend struct detail::ProtocommAccess;

    explicit ProtocommSession(detail::ProtocommImplPtr impl) noexcept : impl_{std::move(impl)} {}

    detail::ProtocommImplPtr impl_{};
};

namespace detail {

struct ProtocommAccess {
    template <typename StateTag>
    static ProtocommImpl *get(ProtocommSession<StateTag> &session) noexcept {
        return session.impl_.get();
    }
};

} // namespace detail

IDF_CPP_EXPORT using ProtocommIdle = ProtocommSession<IdleState>;
IDF_CPP_EXPORT using ProtocommStarted = ProtocommSession<StartedState>;
IDF_CPP_EXPORT using ProtocommDirect = ProtocommSession<DirectState>;

} // namespace idf_cpp::prov
