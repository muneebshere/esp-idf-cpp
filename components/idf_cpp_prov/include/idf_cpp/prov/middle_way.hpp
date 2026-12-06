#pragma once

/**
 * @file middle_way.hpp
 * @brief Middle Way 1 provisioning endpoints without network_prov_mgr_* linkage.
 *
 * Exposes zero-bloat `"proto-ver"` JSON generation, `"prov-config"` (`0xFF52`),
 * `"prov-scan"` (`0xFF50`), self-contained `"prov-ctrl"` (`0xFF4F`), and custom
 * (`0xFF54+`) endpoints over `ProtocommStarted` / `ProtocommDirect`.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/prov/buffer.hpp"
#include "idf_cpp/prov/protocomm.hpp"

namespace idf_cpp::prov {

IDF_CPP_EXPORT inline constexpr std::size_t kMaxWifiSsidLen = 32U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxWifiPassphraseLen = 63U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxIpv4TextLen = 15U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxProtoVerCaps = 8U;

/**
 * @brief Stack-allocated bounded NUL-terminated string accepting string literals `<= MaxLen`.
 */
IDF_CPP_EXPORT template <std::size_t MaxLen>
    requires(MaxLen >= 1U)
class ProvBoundedString {
public:
    constexpr ProvBoundedString() noexcept = default;

    template <std::size_t M>
        requires(M >= 1U && M <= MaxLen + 1U)
    constexpr ProvBoundedString(const char (&lit)[M]) noexcept : data_{}, length_{0U} {
        std::size_t n = 0U;
        while (n < M - 1U && lit[n] != '\0') {
            data_[n] = lit[n];
            ++n;
        }
        data_[n] = '\0';
        length_ = n;
    }

    [[nodiscard]] static constexpr core::Result<ProvBoundedString<MaxLen>>
    from_view(std::string_view text) noexcept {
        if (text.size() > MaxLen) {
            return std::unexpected(core::Error::invalid_size());
        }
        if (text.size() > 0U && text.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        ProvBoundedString<MaxLen> out{};
        for (std::size_t i = 0U; i < text.size(); ++i) {
            out.data_[i] = text[i];
        }
        out.data_[text.size()] = '\0';
        out.length_ = text.size();
        return out;
    }

    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return MaxLen; }
    [[nodiscard]] constexpr std::size_t size() const noexcept { return length_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return length_ == 0U; }
    [[nodiscard]] constexpr const char *c_str() const noexcept { return data_; }
    [[nodiscard]] constexpr std::string_view view() const noexcept {
        return std::string_view{data_, length_};
    }
    [[nodiscard]] constexpr operator std::string_view() const noexcept { return view(); }

private:
    char data_[MaxLen + 1U]{};
    std::size_t length_{0U};
};

IDF_CPP_EXPORT template <std::size_t MaxLen>
[[nodiscard]] constexpr bool operator==(const ProvBoundedString<MaxLen> &lhs,
                                        const ProvBoundedString<MaxLen> &rhs) noexcept {
    return lhs.view() == rhs.view();
}

IDF_CPP_EXPORT template <std::size_t MaxLen>
[[nodiscard]] constexpr bool operator==(const ProvBoundedString<MaxLen> &lhs,
                                        std::string_view rhs) noexcept {
    return lhs.view() == rhs;
}

// ---------------------------------------------------------------------------
// `"proto-ver"` (`0xFF53`) Zero-`<format>` JSON Builder
// ---------------------------------------------------------------------------

/**
 * @brief Descriptor for `"proto-ver"` JSON document; empty `app_name` omits the app object.
 *
 * Strings are read synchronously during `format_proto_ver_json()` /
 * `register_proto_ver_endpoint()` and do not need to outlive the call.
 */
IDF_CPP_EXPORT struct ProtoVerSpec {
    core::zstring_view app_name{};
    core::zstring_view app_version{"v1.0"};
    std::array<core::zstring_view, kMaxProtoVerCaps> app_caps{};
    std::size_t app_cap_count{0U};

    core::zstring_view prov_version{"netprov-v1.2"};
    std::optional<SecurityVersion> sec_version{};
    std::optional<uint8_t> sec_patch_version{};
    std::array<core::zstring_view, kMaxProtoVerCaps> prov_caps{};
    std::size_t prov_cap_count{0U};
};

IDF_CPP_EXPORT [[nodiscard]] core::Result<std::string_view>
format_proto_ver_json(const ProtoVerSpec &spec, std::span<char> out) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<ProtocommBuffer>
build_proto_ver_response(const ProtoVerSpec &spec) noexcept;

namespace detail {

[[nodiscard]] core::Status register_proto_ver_impl(ProtocommImpl *impl, const ProtoVerSpec &spec,
                                                   core::zstring_view ep_name) noexcept;

} // namespace detail

/// Attaches `"proto-ver"` (`auto`-queries `session.security_version()` when `sec_version`/`sec_patch_version` omitted).
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] inline core::Status
register_proto_ver_endpoint(ProtocommSession<StateTag> &session, const ProtoVerSpec &spec,
                            core::zstring_view ep_name = "proto-ver") noexcept {
    return detail::register_proto_ver_impl(detail::ProtocommAccess::get(session), spec, ep_name);
}

// ---------------------------------------------------------------------------
// `"prov-config"` (`0xFF52`) Wi-Fi Configuration Adapter
// ---------------------------------------------------------------------------

/// Matches `network_prov_wifi_sta_state_t` (`network_config.h`); translated explicitly to protobuf wire state.
IDF_CPP_EXPORT enum class WifiProvStationState : uint8_t {
    Connecting = 0,
    Connected = 1,
    Disconnected = 2,
    ConnAttemptFailed = 3,
};

IDF_CPP_EXPORT enum class WifiProvFailReason : uint8_t {
    AuthError = 0,
    NetworkNotFound = 1,
};

IDF_CPP_EXPORT enum class WifiProvAuthMode : uint8_t {
    Open = 0,
    Wep = 1,
    WpaPsk = 2,
    Wpa2Psk = 3,
    WpaWpa2Psk = 4,
    Wpa2Enterprise = 5,
    Wpa3Psk = 6,
    Wpa2Wpa3Psk = 7,
};

/**
 * @brief Wi-Fi connection status reported over `"prov-config"`.
 *
 * Upstream `espressif/network_provisioning v1.4.0` quirks (`network_config.c`):
 * (1) `bssid` is copied via `strndup(..., 6)`, truncating at any embedded `0x00` octet;
 * (2) `ConnAttemptFailed` cleanup omits freeing `attempt_failed`.
 */
IDF_CPP_EXPORT struct WifiProvStatus {
    WifiProvStationState state{WifiProvStationState::Disconnected};
    WifiProvFailReason fail_reason{WifiProvFailReason::AuthError};
    ProvBoundedString<kMaxIpv4TextLen> ip4_addr{};
    WifiProvAuthMode auth_mode{WifiProvAuthMode::Open};
    ProvBoundedString<kMaxWifiSsidLen> ssid{};
    std::array<uint8_t, 6> bssid{};
    uint8_t channel{0U};
    uint32_t attempts_remaining{0U};
};

IDF_CPP_EXPORT struct WifiProvCredentials {
    std::string_view ssid{};
    std::string_view password{};
    std::array<uint8_t, 6> bssid{};
    bool has_bssid{false};
    uint8_t channel{0U};
};

IDF_CPP_EXPORT struct WifiConfigHandlers {
    core::TaskCallback<core::Result<WifiProvStatus>()> get_status{};
    core::TaskCallback<core::Status(const WifiProvCredentials &)> set_config{};
    core::TaskCallback<core::Status()> apply_config{};
};

namespace detail {

[[nodiscard]] core::Status register_wifi_config_impl(ProtocommImpl *impl,
                                                     WifiConfigHandlers handlers,
                                                     core::zstring_view ep_name) noexcept;

} // namespace detail

/// Registers `"prov-config"` over `network_prov_config_data_handler`; all 3 callbacks must be non-empty.
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] inline core::Status
register_wifi_config_endpoint(ProtocommSession<StateTag> &session, WifiConfigHandlers handlers,
                              core::zstring_view ep_name = "prov-config") noexcept {
    return detail::register_wifi_config_impl(detail::ProtocommAccess::get(session),
                                             std::move(handlers), ep_name);
}

// ---------------------------------------------------------------------------
// `"prov-scan"` (`0xFF50`) Wi-Fi Scan Adapter
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT struct WifiScanStartRequest {
    bool blocking{true};
    bool passive{false};
    uint8_t group_channels{0U};
    uint32_t period_ms{120U};
};

IDF_CPP_EXPORT struct WifiScanStatus {
    bool scan_finished{false};
    uint16_t result_count{0U};
};

IDF_CPP_EXPORT struct WifiScanEntry {
    ProvBoundedString<kMaxWifiSsidLen> ssid{};
    std::array<uint8_t, 6> bssid{};
    uint8_t channel{0U};
    int8_t rssi{-127};
    WifiProvAuthMode auth{WifiProvAuthMode::Open};
};

IDF_CPP_EXPORT struct WifiScanHandlers {
    /// Must finish scan synchronously before returning `Status{}` when `req.blocking == true`.
    core::TaskCallback<core::Status(const WifiScanStartRequest &req)> scan_start{};
    core::TaskCallback<core::Result<WifiScanStatus>()> scan_status{};
    core::TaskCallback<core::Result<WifiScanEntry>(uint16_t index)> scan_result{};
};

namespace detail {

[[nodiscard]] core::Status register_wifi_scan_impl(ProtocommImpl *impl, WifiScanHandlers handlers,
                                                   core::zstring_view ep_name) noexcept;

} // namespace detail

/// Registers `"prov-scan"` over `network_prov_scan_handler`; all 3 callbacks non-empty, count clamped to `kScanMaxEntries`.
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] inline core::Status
register_wifi_scan_endpoint(ProtocommSession<StateTag> &session, WifiScanHandlers handlers,
                            core::zstring_view ep_name = "prov-scan") noexcept {
    return detail::register_wifi_scan_impl(detail::ProtocommAccess::get(session),
                                           std::move(handlers), ep_name);
}

// ---------------------------------------------------------------------------
// `"prov-ctrl"` (`0xFF4F`) Self-Contained Control Endpoint
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT struct WifiCtrlHandlers {
    core::TaskCallback<core::Status()> on_wifi_reset{};
    core::TaskCallback<core::Status()> on_wifi_reprov{};
};

namespace detail {

[[nodiscard]] core::Status register_wifi_ctrl_impl(ProtocommImpl *impl, WifiCtrlHandlers handlers,
                                                   core::zstring_view ep_name) noexcept;

[[nodiscard]] core::Status register_custom_endpoint_impl(ProtocommImpl *impl,
                                                         core::zstring_view ep_name,
                                                         ProtocommRequestHandler handler) noexcept;

} // namespace detail

/// Registers self-contained `"prov-ctrl"` (`0` `network_prov_mgr_*` symbols); requires at least one callback.
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] inline core::Status
register_wifi_ctrl_endpoint(ProtocommSession<StateTag> &session, WifiCtrlHandlers handlers,
                            core::zstring_view ep_name = "prov-ctrl") noexcept {
    return detail::register_wifi_ctrl_impl(detail::ProtocommAccess::get(session),
                                           std::move(handlers), ep_name);
}

/// Registers a user-defined endpoint (`0xFF54+` required on BLE; rejects reserved standard names).
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] inline core::Status
register_custom_endpoint(ProtocommSession<StateTag> &session, core::zstring_view ep_name,
                         ProtocommRequestHandler handler) noexcept {
    return detail::register_custom_endpoint_impl(detail::ProtocommAccess::get(session), ep_name,
                                                 std::move(handler));
}

} // namespace idf_cpp::prov
