#include "idf_cpp/prov/middle_way.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <sys/types.h>
#include <system_error>
#include <utility>

#include <esp_err.h>
#include <network_provisioning/network_config.h>
#include <network_provisioning/network_scan.h>

#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/prov/ble_transport.hpp"
#include "idf_cpp/prov/buffer.hpp"
#include "idf_cpp/prov/config.hpp"
#include "idf_cpp/prov/protocomm.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::prov {

namespace detail {

[[nodiscard]] std::optional<uint16_t> protocomm_ble_find_uuid_impl(const ProtocommImpl *impl,
                                                                   std::string_view ep_name) noexcept;

} // namespace detail

namespace {

class JsonSpanWriter {
public:
    JsonSpanWriter(char *buf, std::size_t cap) noexcept : buf_{buf}, cap_{cap} {}

    void append_char(char c) noexcept {
        if (buf_ != nullptr && pos_ < cap_) {
            buf_[pos_] = c;
        }
        ++pos_;
    }

    void append_raw(std::string_view sv) noexcept {
        for (const char ch : sv) {
            append_char(ch);
        }
    }

    void append_json_string(std::string_view sv) noexcept {
        static constexpr char kHex[] = "0123456789abcdef";
        append_char('"');
        for (const char ch : sv) {
            const unsigned char uch = static_cast<unsigned char>(ch);
            switch (ch) {
                case '"':
                    append_raw("\\\"");
                    break;
                case '\\':
                    append_raw("\\\\");
                    break;
                case '\b':
                    append_raw("\\b");
                    break;
                case '\f':
                    append_raw("\\f");
                    break;
                case '\n':
                    append_raw("\\n");
                    break;
                case '\r':
                    append_raw("\\r");
                    break;
                case '\t':
                    append_raw("\\t");
                    break;
                default:
                    if (uch < 0x20U) {
                        append_raw("\\u00");
                        append_char(kHex[(uch >> 4U) & 0x0FU]);
                        append_char(kHex[uch & 0x0FU]);
                    } else {
                        append_char(ch);
                    }
                    break;
            }
        }
        append_char('"');
    }

    void append_uint(uint32_t value) noexcept {
        std::array<char, 16> tmp{};
        const auto [ptr, ec] = std::to_chars(tmp.data(), tmp.data() + tmp.size(), value);
        if (ec == std::errc{}) {
            append_raw(std::string_view{tmp.data(), static_cast<std::size_t>(ptr - tmp.data())});
        }
    }

    [[nodiscard]] std::size_t written_size() const noexcept { return pos_; }

private:
    char *buf_{nullptr};
    std::size_t cap_{0U};
    std::size_t pos_{0U};
};

[[nodiscard]] core::Status validate_proto_ver_spec(const ProtoVerSpec &spec) noexcept {
    if (spec.app_cap_count > kMaxProtoVerCaps || spec.prov_cap_count > kMaxProtoVerCaps ||
        spec.prov_version.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (!spec.app_name.empty() && spec.app_name.view() == "prov") {
        return std::unexpected(core::Error::invalid_arg());
    }
    return {};
}

void write_proto_ver_json(const ProtoVerSpec &spec, JsonSpanWriter &w) noexcept {
    w.append_char('{');

    if (!spec.app_name.empty()) {
        w.append_json_string(spec.app_name.view());
        w.append_raw(":{\"ver\":");
        w.append_json_string(spec.app_version.view());
        w.append_raw(",\"cap\":[");
        for (std::size_t i = 0U; i < spec.app_cap_count; ++i) {
            if (i > 0U) {
                w.append_char(',');
            }
            w.append_json_string(spec.app_caps[i].view());
        }
        w.append_raw("]},");
    }

    w.append_raw("\"prov\":{\"ver\":");
    w.append_json_string(spec.prov_version.view());
    w.append_raw(",\"sec_ver\":");
    w.append_uint(static_cast<uint32_t>(spec.sec_version.value_or(SecurityVersion::Sec0)));
    if (spec.sec_patch_version.has_value()) {
        w.append_raw(",\"sec_patch_ver\":");
        w.append_uint(static_cast<uint32_t>(*spec.sec_patch_version));
    }
    w.append_raw(",\"cap\":[");
    for (std::size_t i = 0U; i < spec.prov_cap_count; ++i) {
        if (i > 0U) {
            w.append_char(',');
        }
        w.append_json_string(spec.prov_caps[i].view());
    }
    w.append_raw("]}}");
}

#if defined(CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI) && (CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI)

[[nodiscard]] network_prov_wifi_sta_state_t to_c_sta_state(WifiProvStationState state) noexcept {
    switch (state) {
        case WifiProvStationState::Connecting:
            return NETWORK_PROV_WIFI_STA_CONNECTING;
        case WifiProvStationState::Connected:
            return NETWORK_PROV_WIFI_STA_CONNECTED;
        case WifiProvStationState::Disconnected:
            return NETWORK_PROV_WIFI_STA_DISCONNECTED;
        case WifiProvStationState::ConnAttemptFailed:
            return NETWORK_PROV_WIFI_STA_CONN_ATTEMPT_FAILED;
    }
    return NETWORK_PROV_WIFI_STA_DISCONNECTED;
}

[[nodiscard]] network_prov_wifi_sta_fail_reason_t
to_c_fail_reason(WifiProvFailReason reason) noexcept {
    switch (reason) {
        case WifiProvFailReason::AuthError:
            return NETWORK_PROV_WIFI_STA_AUTH_ERROR;
        case WifiProvFailReason::NetworkNotFound:
            return NETWORK_PROV_WIFI_STA_AP_NOT_FOUND;
    }
    return NETWORK_PROV_WIFI_STA_AUTH_ERROR;
}

struct WifiConfigBinding {
    WifiConfigHandlers handlers{};
    network_prov_config_handlers_t c_handlers{};
};

esp_err_t wifi_get_status_trampoline(network_prov_config_get_wifi_data_t *resp_data,
                                     network_prov_ctx_t **ctx) noexcept {
    if (resp_data == nullptr || ctx == nullptr || *ctx == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    auto *binding = reinterpret_cast<WifiConfigBinding *>(*ctx);
    if (!binding->handlers.get_status) {
        return ESP_ERR_INVALID_STATE;
    }

    std::memset(resp_data, 0, sizeof(*resp_data));
    const core::Result<WifiProvStatus> st_res = binding->handlers.get_status();
    if (!st_res.has_value()) {
        const esp_err_t code = st_res.error().code();
        return code != ESP_OK ? code : ESP_FAIL;
    }

    const WifiProvStatus &st = *st_res;
    resp_data->wifi_state = to_c_sta_state(st.state);

    if (st.state == WifiProvStationState::Connected) {
        const std::string_view ip = st.ip4_addr.view();
        const std::size_t ip_len = std::min(ip.size(), sizeof(resp_data->conn_info.ip_addr) - 1U);
        if (ip_len > 0U) {
            std::memcpy(resp_data->conn_info.ip_addr, ip.data(), ip_len);
        }
        resp_data->conn_info.ip_addr[ip_len] = '\0';

        std::memcpy(resp_data->conn_info.bssid, st.bssid.data(),
                    sizeof(resp_data->conn_info.bssid));

        const std::string_view ssid = st.ssid.view();
        const std::size_t ssid_len = std::min(ssid.size(), sizeof(resp_data->conn_info.ssid) - 1U);
        if (ssid_len > 0U) {
            std::memcpy(resp_data->conn_info.ssid, ssid.data(), ssid_len);
        }
        resp_data->conn_info.ssid[ssid_len] = '\0';

        resp_data->conn_info.channel = st.channel;
        resp_data->conn_info.auth_mode = static_cast<uint8_t>(st.auth_mode);
    } else if (st.state == WifiProvStationState::Disconnected) {
        resp_data->fail_reason = to_c_fail_reason(st.fail_reason);
    } else if (st.state == WifiProvStationState::ConnAttemptFailed) {
        resp_data->connecting_info.attempts_remaining = st.attempts_remaining;
    }

    return ESP_OK;
}

esp_err_t wifi_set_config_trampoline(const network_prov_config_set_wifi_data_t *req_data,
                                     network_prov_ctx_t **ctx) noexcept {
    if (req_data == nullptr || ctx == nullptr || *ctx == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    auto *binding = reinterpret_cast<WifiConfigBinding *>(*ctx);
    if (!binding->handlers.set_config) {
        return ESP_ERR_INVALID_STATE;
    }

    WifiProvCredentials creds{};
    const std::size_t ssid_len = strnlen(req_data->ssid, kMaxWifiSsidLen);
    const std::size_t pass_len = strnlen(req_data->password, kMaxWifiPassphraseLen);
    creds.ssid = std::string_view{req_data->ssid, ssid_len};
    creds.password = std::string_view{req_data->password, pass_len};
    std::memcpy(creds.bssid.data(), req_data->bssid, creds.bssid.size());
    creds.has_bssid = std::any_of(creds.bssid.begin(), creds.bssid.end(),
                                  [](uint8_t octet) noexcept { return octet != 0U; });
    creds.channel = req_data->channel;

    const core::Status st = binding->handlers.set_config(creds);
    if (!st.has_value()) {
        const esp_err_t code = st.error().code();
        return code != ESP_OK ? code : ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t wifi_apply_config_trampoline(network_prov_ctx_t **ctx) noexcept {
    if (ctx == nullptr || *ctx == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    auto *binding = reinterpret_cast<WifiConfigBinding *>(*ctx);
    if (!binding->handlers.apply_config) {
        return ESP_ERR_INVALID_STATE;
    }
    const core::Status st = binding->handlers.apply_config();
    if (!st.has_value()) {
        const esp_err_t code = st.error().code();
        return code != ESP_OK ? code : ESP_FAIL;
    }
    return ESP_OK;
}

struct WifiScanBinding {
    WifiScanHandlers handlers{};
    network_prov_scan_handlers_t c_handlers{};
    uint16_t clamped_limit{kScanMaxEntries};
};

esp_err_t wifi_scan_start_trampoline(bool blocking, bool passive, uint8_t group_channels,
                                     uint32_t period_ms,
                                     network_prov_scan_ctx_t **ctx) noexcept {
    if (ctx == nullptr || *ctx == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    auto *binding = reinterpret_cast<WifiScanBinding *>(*ctx);
    if (!binding->handlers.scan_start) {
        return ESP_ERR_INVALID_STATE;
    }

    binding->clamped_limit = kScanMaxEntries;
    const WifiScanStartRequest req{
        .blocking = blocking,
        .passive = passive,
        .group_channels = group_channels,
        .period_ms = period_ms,
    };
    const core::Status st = binding->handlers.scan_start(req);
    if (!st.has_value()) {
        const esp_err_t code = st.error().code();
        return code != ESP_OK ? code : ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t wifi_scan_status_trampoline(bool *scan_finished, uint16_t *result_count,
                                      network_prov_scan_ctx_t **ctx) noexcept {
    if (scan_finished == nullptr || result_count == nullptr || ctx == nullptr || *ctx == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    auto *binding = reinterpret_cast<WifiScanBinding *>(*ctx);
    if (!binding->handlers.scan_status) {
        return ESP_ERR_INVALID_STATE;
    }

    const core::Result<WifiScanStatus> st_res = binding->handlers.scan_status();
    if (!st_res.has_value()) {
        const esp_err_t code = st_res.error().code();
        return code != ESP_OK ? code : ESP_FAIL;
    }

    *scan_finished = st_res->scan_finished;
    const uint16_t clamped = std::min(st_res->result_count, kScanMaxEntries);
    *result_count = clamped;
    if (st_res->scan_finished) {
        binding->clamped_limit = clamped;
    }
    return ESP_OK;
}

esp_err_t wifi_scan_result_trampoline(uint16_t result_index,
                                      network_prov_scan_wifi_result_t *result,
                                      network_prov_scan_ctx_t **ctx) noexcept {
    if (result == nullptr || ctx == nullptr || *ctx == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    auto *binding = reinterpret_cast<WifiScanBinding *>(*ctx);
    if (!binding->handlers.scan_result) {
        return ESP_ERR_INVALID_STATE;
    }
    if (result_index >= kScanMaxEntries || result_index >= binding->clamped_limit) {
        return ESP_ERR_INVALID_ARG;
    }

    std::memset(result, 0, sizeof(*result));
    const core::Result<WifiScanEntry> entry_res = binding->handlers.scan_result(result_index);
    if (!entry_res.has_value()) {
        const esp_err_t code = entry_res.error().code();
        return code != ESP_OK ? code : ESP_FAIL;
    }

    const WifiScanEntry &entry = *entry_res;
    const std::string_view ssid = entry.ssid.view();
    const std::size_t ssid_len = std::min(ssid.size(), sizeof(result->ssid) - 1U);
    if (ssid_len > 0U) {
        std::memcpy(result->ssid, ssid.data(), ssid_len);
    }
    result->ssid[ssid_len] = '\0';
    std::memcpy(result->bssid, entry.bssid.data(), sizeof(result->bssid));
    result->channel = entry.channel;
    const auto rssi_u8 = static_cast<uint8_t>(entry.rssi);
    result->rssi = (rssi_u8 < 0x80U) ? static_cast<int>(rssi_u8)
                                     : -static_cast<int>(0x100U - rssi_u8);
    result->auth = static_cast<uint8_t>(entry.auth);
    return ESP_OK;
}

#endif // CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI

[[nodiscard]] bool is_reserved_prov_endpoint(std::string_view name) noexcept {
    static constexpr std::array<std::string_view, 5> kReserved{
        "prov-ctrl", "prov-scan", "prov-session", "prov-config", "proto-ver",
    };
    return std::any_of(kReserved.begin(), kReserved.end(),
                       [name](std::string_view r) noexcept { return r == name; });
}

} // namespace

core::Result<std::string_view> format_proto_ver_json(const ProtoVerSpec &spec,
                                                     std::span<char> out) noexcept {
    IDF_CPP_RETURN_IF_ERROR(validate_proto_ver_spec(spec));
    if (out.size() > 0U && out.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }

    JsonSpanWriter writer{out.data(), out.size()};
    write_proto_ver_json(spec, writer);
    if (writer.written_size() > out.size()) {
        return std::unexpected(core::Error::invalid_size());
    }
    return std::string_view{out.data(), writer.written_size()};
}

core::Result<ProtocommBuffer> build_proto_ver_response(const ProtoVerSpec &spec) noexcept {
    IDF_CPP_RETURN_IF_ERROR(validate_proto_ver_spec(spec));

    JsonSpanWriter counter{nullptr, 0U};
    write_proto_ver_json(spec, counter);

    auto buf_res = ProtocommBuffer::allocate(counter.written_size());
    if (!buf_res.has_value()) {
        return std::unexpected(buf_res.error());
    }
    JsonSpanWriter writer{reinterpret_cast<char *>(buf_res->mutable_bytes().data()),
                          buf_res->size()};
    write_proto_ver_json(spec, writer);
    return buf_res;
}

namespace detail {

core::Status register_proto_ver_impl(ProtocommImpl *impl, const ProtoVerSpec &spec,
                                     core::zstring_view ep_name) noexcept {
    if (impl == nullptr || !protocomm_is_valid_impl(impl)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    IDF_CPP_RETURN_IF_ERROR(validate_proto_ver_spec(spec));

    ProtoVerSpec effective = spec;
    const bool need_sec_ver = !effective.sec_version.has_value();
    const bool need_patch_ver =
        kSupportsSecPatchVersion && !effective.sec_patch_version.has_value();
    if (need_sec_ver || need_patch_ver) {
        const auto sec_res = protocomm_security_version_impl(impl);
        if (!sec_res.has_value()) {
            return std::unexpected(sec_res.error());
        }
        if (need_sec_ver) {
            effective.sec_version = sec_res->version;
        }
        if (need_patch_ver) {
            effective.sec_patch_version = sec_res->patch_version;
        }
    }

    JsonSpanWriter counter{nullptr, 0U};
    write_proto_ver_json(effective, counter);

    auto zbuf = ProtocommBuffer::allocate(counter.written_size() + 1U);
    if (!zbuf.has_value()) {
        return std::unexpected(zbuf.error());
    }
    char *raw_chars = reinterpret_cast<char *>(zbuf->mutable_bytes().data());
    JsonSpanWriter writer{raw_chars, counter.written_size()};
    write_proto_ver_json(effective, writer);
    raw_chars[counter.written_size()] = '\0';

    return protocomm_set_version_impl(impl, ep_name, core::zstring_view::from_c_str(raw_chars));
}

core::Status register_wifi_config_impl(ProtocommImpl *impl, WifiConfigHandlers handlers,
                                       core::zstring_view ep_name) noexcept {
    if (impl == nullptr || !protocomm_is_valid_impl(impl)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (!kWifiProvSupported) {
        return std::unexpected(core::Error::not_supported());
    }
    if (!handlers.get_status || !handlers.set_config || !handlers.apply_config) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI) && (CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI)
    std::unique_ptr<WifiConfigBinding> binding{new (std::nothrow) WifiConfigBinding{}};
    if (binding == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    binding->handlers = std::move(handlers);
    binding->c_handlers.wifi_get_status_handler = &wifi_get_status_trampoline;
    binding->c_handlers.wifi_set_config_handler = &wifi_set_config_trampoline;
    binding->c_handlers.wifi_apply_config_handler = &wifi_apply_config_trampoline;
    binding->c_handlers.ctx = reinterpret_cast<network_prov_ctx_t *>(binding.get());

    return protocomm_add_endpoint_impl(
        impl, ep_name,
        [owned = std::move(binding)](uint32_t session_id,
                                     std::span<const std::byte> req) noexcept
            -> core::Result<ProtocommBuffer> {
            if (req.size() > 0U && req.data() == nullptr) {
                return std::unexpected(core::Error::invalid_arg());
            }
            static constexpr uint8_t kEmptyByte = 0U;
            const uint8_t *in_ptr =
                req.empty() ? &kEmptyByte : reinterpret_cast<const uint8_t *>(req.data());
            uint8_t *outbuf = nullptr;
            ssize_t outlen = 0;

            const esp_err_t err = network_prov_config_data_handler(
                session_id, in_ptr, static_cast<ssize_t>(req.size()), &outbuf, &outlen,
                &owned->c_handlers);
            if (err != ESP_OK) {
                std::free(outbuf);
                return std::unexpected(core::Error{err});
            }
            if (outlen < 0) {
                std::free(outbuf);
                return std::unexpected(core::Error::invalid_size());
            }
            return ProtocommBuffer::adopt_malloc(reinterpret_cast<std::byte *>(outbuf),
                                                 static_cast<std::size_t>(outlen));
        });
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status register_wifi_scan_impl(ProtocommImpl *impl, WifiScanHandlers handlers,
                                     core::zstring_view ep_name) noexcept {
    if (impl == nullptr || !protocomm_is_valid_impl(impl)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (!kWifiProvSupported) {
        return std::unexpected(core::Error::not_supported());
    }
    if (!handlers.scan_start || !handlers.scan_status || !handlers.scan_result) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI) && (CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI)
    std::unique_ptr<WifiScanBinding> binding{new (std::nothrow) WifiScanBinding{}};
    if (binding == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    binding->handlers = std::move(handlers);
    binding->c_handlers.wifi_scan_start = &wifi_scan_start_trampoline;
    binding->c_handlers.wifi_scan_status = &wifi_scan_status_trampoline;
    binding->c_handlers.wifi_scan_result = &wifi_scan_result_trampoline;
    binding->c_handlers.ctx = reinterpret_cast<network_prov_scan_ctx_t *>(binding.get());

    return protocomm_add_endpoint_impl(
        impl, ep_name,
        [owned = std::move(binding)](uint32_t session_id,
                                     std::span<const std::byte> req) noexcept
            -> core::Result<ProtocommBuffer> {
            if (req.size() > 0U && req.data() == nullptr) {
                return std::unexpected(core::Error::invalid_arg());
            }
            static constexpr uint8_t kEmptyByte = 0U;
            const uint8_t *in_ptr =
                req.empty() ? &kEmptyByte : reinterpret_cast<const uint8_t *>(req.data());
            uint8_t *outbuf = nullptr;
            ssize_t outlen = 0;

            const esp_err_t err = network_prov_scan_handler(
                session_id, in_ptr, static_cast<ssize_t>(req.size()), &outbuf, &outlen,
                &owned->c_handlers);
            if (err != ESP_OK) {
                std::free(outbuf);
                return std::unexpected(core::Error{err});
            }
            if (outlen < 0) {
                std::free(outbuf);
                return std::unexpected(core::Error::invalid_size());
            }
            return ProtocommBuffer::adopt_malloc(reinterpret_cast<std::byte *>(outbuf),
                                                 static_cast<std::size_t>(outlen));
        });
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status register_custom_endpoint_impl(ProtocommImpl *impl, core::zstring_view ep_name,
                                           ProtocommRequestHandler handler) noexcept {
    if (impl == nullptr || !protocomm_is_valid_impl(impl)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty() || !handler || is_reserved_prov_endpoint(ep_name.view())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (protocomm_transport_kind_impl(impl) == TransportKind::Ble) {
        const std::optional<uint16_t> uuid = protocomm_ble_find_uuid_impl(impl, ep_name.view());
        if (!uuid.has_value() || *uuid < kUuidCustomMin) {
            return std::unexpected(core::Error::invalid_arg());
        }
    }
    return protocomm_add_endpoint_impl(impl, ep_name, std::move(handler));
}

} // namespace detail

} // namespace idf_cpp::prov
