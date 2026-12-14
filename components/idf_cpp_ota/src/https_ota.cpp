#include "idf_cpp/ota/https_ota.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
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

#include "esp_app_desc.h"
#include "esp_app_format.h"
#include "esp_bootloader_desc.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_key_config.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "idf_cpp/http/server.hpp"
#include "idf_cpp/http/transport.hpp"
#include "idf_cpp/ota/boot.hpp"
#include "idf_cpp/ota/config.hpp"
#include "idf_cpp/ota/error.hpp"
#include "idf_cpp/ota/events.hpp"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/sec/polyfill.hpp"
#include "idf_cpp/sec/zeroize.hpp"
#include "idf_cpp/tls/config.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/image_verify.hpp"
#include "idf_cpp/tls/session.hpp"
#include "net/if.h"
#include "sdkconfig.h"    // IWYU pragma: keep
#include "soc/soc_caps.h" // IWYU pragma: keep

namespace idf_cpp::ota {

// Compile-time ABI parity assertions vs esp_https_ota.h, esp_app_format.h, esp_partition.h
static_assert(static_cast<std::int32_t>(OtaErrc::HttpsOtaInProgress) ==
              ESP_ERR_HTTPS_OTA_IN_PROGRESS);
static_assert(errc::https_ota_in_progress == ESP_ERR_HTTPS_OTA_IN_PROGRESS);

static_assert(sizeof(tls::boot::ChipId) == sizeof(esp_chip_id_t));
static_assert(sizeof(HttpsOtaBootPartitionEventData) == sizeof(esp_partition_subtype_t));

static_assert(static_cast<std::int32_t>(HttpsOtaEventId::Start) == ESP_HTTPS_OTA_START);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::Connected) == ESP_HTTPS_OTA_CONNECTED);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::GetImgDesc) == ESP_HTTPS_OTA_GET_IMG_DESC);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::VerifyChipId) ==
              ESP_HTTPS_OTA_VERIFY_CHIP_ID);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::VerifyChipRevision) ==
              ESP_HTTPS_OTA_VERIFY_CHIP_REVISION);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::DecryptCb) == ESP_HTTPS_OTA_DECRYPT_CB);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::WriteFlash) == ESP_HTTPS_OTA_WRITE_FLASH);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::UpdateBootPartition) ==
              ESP_HTTPS_OTA_UPDATE_BOOT_PARTITION);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::Finish) == ESP_HTTPS_OTA_FINISH);
static_assert(static_cast<std::int32_t>(HttpsOtaEventId::Abort) == ESP_HTTPS_OTA_ABORT);

namespace {

struct HeaderRef {
    const char *key{nullptr};
    const char *val{nullptr};
};

[[nodiscard]] core::Result<esp_http_client_method_t>
to_client_method(http::HttpMethod method) noexcept {
    switch (method) {
    case http::HttpMethod::Get:
        return HTTP_METHOD_GET;
    case http::HttpMethod::Post:
        return HTTP_METHOD_POST;
    case http::HttpMethod::Put:
        return HTTP_METHOD_PUT;
    case http::HttpMethod::Patch:
        return HTTP_METHOD_PATCH;
    case http::HttpMethod::Delete:
        return HTTP_METHOD_DELETE;
    case http::HttpMethod::Head:
        return HTTP_METHOD_HEAD;
    case http::HttpMethod::Notify:
        return HTTP_METHOD_NOTIFY;
    case http::HttpMethod::Subscribe:
        return HTTP_METHOD_SUBSCRIBE;
    case http::HttpMethod::Unsubscribe:
        return HTTP_METHOD_UNSUBSCRIBE;
    case http::HttpMethod::Options:
        return HTTP_METHOD_OPTIONS;
    case http::HttpMethod::Copy:
        return HTTP_METHOD_COPY;
    case http::HttpMethod::Move:
        return HTTP_METHOD_MOVE;
    case http::HttpMethod::Lock:
        return HTTP_METHOD_LOCK;
    case http::HttpMethod::Unlock:
        return HTTP_METHOD_UNLOCK;
    case http::HttpMethod::Propfind:
        return HTTP_METHOD_PROPFIND;
    case http::HttpMethod::Proppatch:
        return HTTP_METHOD_PROPPATCH;
    case http::HttpMethod::Mkcol:
        return HTTP_METHOD_MKCOL;
    case http::HttpMethod::Report:
        return HTTP_METHOD_REPORT;
    case http::HttpMethod::Unknown:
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
        if ((ch >= 'A') && (ch <= 'Z')) {
            ch = static_cast<char>(ch + ('a' - 'A'));
        }
        if (ch != kPrefix[i]) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] core::Result<std::uint32_t> to_c_buffer_caps(OtaBufferCap cap) noexcept {
    switch (cap) {
    case OtaBufferCap::Default:
        return 0U;
    case OtaBufferCap::InternalRam:
        return static_cast<std::uint32_t>(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    case OtaBufferCap::Spiram:
        return static_cast<std::uint32_t>(MALLOC_CAP_SPIRAM);
    }
    return std::unexpected(core::Error::invalid_arg());
}

[[nodiscard]] core::Status copy_alpn_protocols(std::span<const core::zstring_view> protocols,
                                               std::unique_ptr<char[]> &out_chars,
                                               std::unique_ptr<const char *[]> &out_ptrs,
                                               const char **&cfg_slot) noexcept {
    if (protocols.empty()) {
        return {};
    }
#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS) && (CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS)
    if constexpr (!tls::caps::kAlpnEnabled) {
        (void)out_chars;
        (void)out_ptrs;
        (void)cfg_slot;
        return std::unexpected(core::Error::not_supported());
    } else {
        std::size_t total_chars = 0U;
        for (const core::zstring_view p : protocols) {
            if (p.empty()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if ((p.size() + 1U) > (std::numeric_limits<std::size_t>::max() - total_chars)) {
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
#else
    (void)out_chars;
    (void)out_ptrs;
    (void)cfg_slot;
    return std::unexpected(core::Error::not_supported());
#endif
}

[[nodiscard]] core::Status copy_headers(std::span<const HttpHeader> headers,
                                        std::unique_ptr<char[]> &out_chars,
                                        std::unique_ptr<HeaderRef[]> &out_refs,
                                        std::size_t &out_count) noexcept {
    out_count = 0U;
    if (headers.empty()) {
        return {};
    }
    std::size_t total_chars = 0U;
    for (const HttpHeader &hdr : headers) {
        if (hdr.key.empty()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const std::size_t kv_bytes = hdr.key.size() + 1U + hdr.value.size() + 1U;
        if (kv_bytes > (std::numeric_limits<std::size_t>::max() - total_chars)) {
            return std::unexpected(core::Error::invalid_size());
        }
        total_chars += kv_bytes;
    }

    std::unique_ptr<char[]> chars(new (std::nothrow) char[total_chars]);
    std::unique_ptr<HeaderRef[]> refs(new (std::nothrow) HeaderRef[headers.size()]);
    if (!chars || !refs) {
        return std::unexpected(core::Error::no_mem());
    }

    std::size_t offset = 0U;
    for (std::size_t i = 0U; i < headers.size(); ++i) {
        const std::size_t klen = headers[i].key.size() + 1U;
        const std::size_t vlen = headers[i].value.size() + 1U;
        std::memcpy(chars.get() + offset, headers[i].key.c_str(), klen);
        refs[i].key = chars.get() + offset;
        offset += klen;
        std::memcpy(chars.get() + offset, headers[i].value.c_str(), vlen);
        refs[i].val = chars.get() + offset;
        offset += vlen;
    }

    out_chars = std::move(chars);
    out_refs = std::move(refs);
    out_count = headers.size();
    return {};
}

} // namespace

struct HttpsOtaClient::Impl {
    esp_https_ota_handle_t handle{nullptr};
    storage::Partition final_partition{};
    storage::PartitionType resolved_final_type{storage::PartitionType::App};
    bool staging_neq_final{false};
    bool finalize_with_copy{false};
    bool performed{false};
    std::optional<AppDescription> cached_app_desc{};
    std::optional<BootloaderDescription> cached_bootloader_desc{};

    http::HttpClientEventHandler http_event_handler{};
    void *http_user_data{nullptr};
    HttpClientInitCallback http_client_init_cb{};
    DecryptCallback decrypt_cb{};

    std::unique_ptr<char[]> hdr_char_buf{};
    std::unique_ptr<HeaderRef[]> hdr_refs{};
    std::size_t hdr_count{0U};

    std::unique_ptr<char[]> common_name_buf{};
    std::unique_ptr<char[]> alpn_char_buf{};
    std::unique_ptr<const char *[]> alpn_ptrs{};
    esp_key_config_t key_cfg{};
    idf_cpp::sec::ZeroizedVector<char> key_password_buf{};
    idf_cpp::sec::RsaDsDataContext pinned_ds_ctx{};

    static esp_err_t http_event_trampoline(esp_http_client_event_t *evt) noexcept {
        if (evt == nullptr) {
            return ESP_FAIL;
        }
        auto *impl = static_cast<Impl *>(evt->user_data);
        if ((impl == nullptr) || !impl->http_event_handler) {
            return ESP_OK;
        }

        http::HttpClientEvent cpp_ev{};
        cpp_ev.id = static_cast<http::HttpClientEventId>(static_cast<int>(evt->event_id));
        cpp_ev.client = http::HttpClientView{evt->client};
        cpp_ev.user_data = impl->http_user_data;

        if ((evt->data != nullptr) && (evt->data_len > 0)) {
            cpp_ev.data = std::span<const std::byte>{static_cast<const std::byte *>(evt->data),
                                                     static_cast<std::size_t>(evt->data_len)};
        }
        if ((cpp_ev.id == http::HttpClientEventId::OnStatusCode) && (evt->data != nullptr) &&
            (evt->data_len == static_cast<int>(sizeof(int)))) {
            std::memcpy(&cpp_ev.status_code, evt->data, sizeof(int));
        }
        if (cpp_ev.id == http::HttpClientEventId::OnHeader) {
            if (evt->header_key != nullptr) {
                cpp_ev.header_key = std::string_view{evt->header_key};
            }
            if (evt->header_value != nullptr) {
                cpp_ev.header_value = std::string_view{evt->header_value};
            }
        }

        const core::Status res = impl->http_event_handler(cpp_ev);
        if (res.has_value()) {
            return ESP_OK;
        }
        const esp_err_t code = res.error().code();
        return (code != ESP_OK) ? code : ESP_FAIL;
    }

    static esp_err_t http_client_init_trampoline(esp_http_client_handle_t client) noexcept {
        if (client == nullptr) {
            return ESP_ERR_INVALID_ARG;
        }
        void *raw_ud = nullptr;
        if ((esp_http_client_get_user_data(client, &raw_ud) != ESP_OK) || (raw_ud == nullptr)) {
            return ESP_FAIL;
        }
        auto *impl = static_cast<Impl *>(raw_ud);

        // If no event handler uses impl as user_data, restore caller's user_data before user init hook.
        if (!impl->http_event_handler) {
            (void)esp_http_client_set_user_data(client, impl->http_user_data);
        }

        for (std::size_t i = 0U; i < impl->hdr_count; ++i) {
            const esp_err_t err =
                esp_http_client_set_header(client, impl->hdr_refs[i].key, impl->hdr_refs[i].val);
            if (err != ESP_OK) {
                return err;
            }
        }

        if (impl->http_client_init_cb) {
            const core::Status st = impl->http_client_init_cb(http::HttpClientView{client});
            if (!st.has_value()) {
                const esp_err_t code = st.error().code();
                return (code != ESP_OK) ? code : ESP_FAIL;
            }
        }
        return ESP_OK;
    }

#if defined(CONFIG_ESP_HTTPS_OTA_DECRYPT_CB) && (CONFIG_ESP_HTTPS_OTA_DECRYPT_CB)
    static esp_err_t decrypt_trampoline(decrypt_cb_arg_t *args, void *user_ctx) noexcept {
        if ((args == nullptr) || (user_ctx == nullptr)) {
            return ESP_ERR_INVALID_ARG;
        }
        auto *impl = static_cast<Impl *>(user_ctx);
        if (!impl->decrypt_cb) {
            return ESP_ERR_INVALID_ARG;
        }

        const std::size_t out_cap = (args->data_in_len > 0U) ? args->data_in_len : 1U;
        char *out_buf = static_cast<char *>(std::malloc(out_cap));
        if (out_buf == nullptr) {
            args->data_out = nullptr;
            args->data_out_len = 0U;
            return ESP_ERR_NO_MEM;
        }

        std::span<const std::byte> in_span{};
        if ((args->data_in != nullptr) && (args->data_in_len > 0U)) {
            in_span = std::span<const std::byte>{reinterpret_cast<const std::byte *>(args->data_in),
                                                 args->data_in_len};
        }
        const std::span<std::byte> out_span{reinterpret_cast<std::byte *>(out_buf),
                                            args->data_in_len};

        const core::Result<std::size_t> res = impl->decrypt_cb(in_span, out_span);
        if (!res.has_value()) {
            std::free(out_buf);
            args->data_out = nullptr;
            args->data_out_len = 0U;
            const esp_err_t code = res.error().code();
            return (code != ESP_OK) ? code : ESP_FAIL;
        }
        if (*res > args->data_in_len) {
            std::free(out_buf);
            args->data_out = nullptr;
            args->data_out_len = 0U;
            return ESP_ERR_INVALID_SIZE;
        }
        if (*res == 0U) {
            // H-13: ESP-IDF does not free args->data_out when data_out_len == 0.
            std::free(out_buf);
            args->data_out = nullptr;
            args->data_out_len = 0U;
            return ESP_OK;
        }

        args->data_out = out_buf;
        args->data_out_len = *res;
        return ESP_OK;
    }
#endif
};

const char *HttpsOtaEventBase::base() noexcept {
    return ESP_HTTPS_OTA_EVENT;
}

void HttpsOtaClient::ImplDeleter::operator()(Impl *ptr) const noexcept {
    if (ptr != nullptr) {
        if (ptr->handle != nullptr) {
            (void)esp_https_ota_abort(std::exchange(ptr->handle, nullptr));
        }
        delete ptr;
    }
}

core::Status HttpsOtaClient::upgrade(HttpsOtaConfig config, DecryptCallback decrypt_cb) noexcept {
    if (config.ota_resumption) {
        return std::unexpected(core::Error::not_supported());
    }
    auto client_res = begin(std::move(config), std::move(decrypt_cb));
    if (!client_res.has_value()) {
        return std::unexpected(client_res.error());
    }
    HttpsOtaClient client = std::move(*client_res);
    while (true) {
        const auto step = client.perform();
        if (!step.has_value()) {
            (void)client.abort();
            return std::unexpected(step.error());
        }
        if (*step == OtaPerformStatus::Complete) {
            break;
        }
    }
    return client.finish();
}

core::Result<HttpsOtaClient> HttpsOtaClient::begin(HttpsOtaConfig config,
                                                   DecryptCallback decrypt_cb) noexcept {
    // AUD-OTA-003: esp_https_ota_begin() does not support non-blocking async HTTP clients.
    if (config.http.is_async) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const bool has_url = config.http.url.has_value() && !config.http.url->empty();
    const bool has_host = config.http.host.has_value() && !config.http.host->empty();
    if (!has_url && !has_host) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if ((config.http.timeout.count() < 0) ||
        (config.http.timeout.count() > static_cast<std::int64_t>(std::numeric_limits<int>::max())) ||
        (config.http.buffer_size < 0) || (config.http.buffer_size_tx < 0) ||
        (config.http.max_redirection_count < 0) || (config.http.keep_alive_idle.count() < 0) ||
        (config.http.keep_alive_idle.count() >
         static_cast<std::int64_t>(std::numeric_limits<int>::max())) ||
        (config.http.keep_alive_interval.count() < 0) ||
        (config.http.keep_alive_interval.count() >
         static_cast<std::int64_t>(std::numeric_limits<int>::max())) ||
        (config.http.keep_alive_count < 0) || (config.max_http_request_size < 0)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const int anchor_count = static_cast<int>(config.http.use_crt_bundle) +
                             static_cast<int>(config.http.use_global_ca_store) +
                             static_cast<int>(config.http.ca_cert.has_value());
    if (anchor_count > 1) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.http.skip_cert_common_name_check && config.http.common_name.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.http.common_name.has_value() && config.http.common_name->empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.http.client_key.has_value() && config.http.ds_data.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const bool has_client_priv =
        config.http.client_key.has_value() || config.http.ds_data.has_value();
    if (config.http.client_cert.has_value() != has_client_priv) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const bool wants_https =
        (config.http.transport_type == http::HttpTransportType::OverSsl) ||
        (has_url && starts_with_https_ci(config.http.url->view()));
    if (wants_https && !http::kClientHttpsSupported) {
        return std::unexpected(core::Error::not_supported());
    }
    if (config.http.use_crt_bundle &&
        (!tls::caps::kCrtBundleEnabled || (tls::CrtBundle::native_attach_fn() == nullptr))) {
        return std::unexpected(core::Error::not_supported());
    }
    if (config.http.custom_transport.is_valid() && !http::kClientCustomTransportSupported) {
        return std::unexpected(core::Error::not_supported());
    }
    if (config.partial_http_download && !caps::kHttpsOtaPartialDownloadEnabled) {
        return std::unexpected(core::Error::not_supported());
    }
    if constexpr (caps::kHttpsOtaDecryptCbEnabled) {
        if (!decrypt_cb) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (config.ota_resumption) {
            return std::unexpected(core::Error::not_supported());
        }
    } else {
        if (decrypt_cb || (config.enc_img_header_size > 0U)) {
            return std::unexpected(core::Error::not_supported());
        }
    }

    const auto c_buf_caps = to_c_buffer_caps(config.buffer_caps);
    if (!c_buf_caps.has_value()) {
        return std::unexpected(c_buf_caps.error());
    }
    const auto method = to_client_method(config.http.method);
    if (!method.has_value()) {
        return std::unexpected(method.error());
    }
    const auto tls_ver = to_client_tls_ver(config.http.tls_version);
    if (!tls_ver.has_value()) {
        return std::unexpected(tls_ver.error());
    }
    const auto addr_type = to_client_addr_type(config.http.addr_type);
    if (!addr_type.has_value()) {
        return std::unexpected(addr_type.error());
    }

    struct ifreq ifr{};
    if (config.http.if_name.has_value()) {
        if (config.http.if_name->empty() ||
            (config.http.if_name->size() >= sizeof(ifr.ifr_name))) {
            return std::unexpected(core::Error::invalid_arg());
        }
        std::memcpy(ifr.ifr_name, config.http.if_name->data(), config.http.if_name->size());
        ifr.ifr_name[config.http.if_name->size()] = '\0';
    }

    // Verify staging & final partition descriptors before connecting (AUD-OTA-005).
    std::optional<storage::Partition> verified_staging{};
    if (config.staging_partition.has_value()) {
        if (!config.staging_partition->is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const auto ver = config.staging_partition->verify();
        if (!ver.has_value()) {
            return std::unexpected(ver.error());
        }
        verified_staging = *ver;
    }

    std::optional<storage::Partition> verified_final{};
    if (config.final_partition.has_value()) {
        if (!config.final_partition->is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const auto ver = config.final_partition->verify();
        if (!ver.has_value()) {
            return std::unexpected(ver.error());
        }
        verified_final = *ver;
    }

    std::unique_ptr<Impl, ImplDeleter> impl(new (std::nothrow) Impl{});
    if (!impl) {
        return std::unexpected(core::Error::no_mem());
    }
    impl->http_event_handler = std::move(config.http.event_handler);
    impl->http_user_data = config.http.user_data;
    impl->http_client_init_cb = std::move(config.http_client_init_cb);
    impl->decrypt_cb = std::move(decrypt_cb);

    IDF_CPP_RETURN_IF_ERROR(
        copy_headers(config.headers, impl->hdr_char_buf, impl->hdr_refs, impl->hdr_count));

    esp_http_client_config_t c_http{};
    if (has_url) {
        c_http.url = config.http.url->c_str();
    }
    if (has_host) {
        c_http.host = config.http.host->c_str();
        c_http.path = config.http.path.has_value() ? config.http.path->c_str() : "/";
    } else if (config.http.path.has_value()) {
        c_http.path = config.http.path->c_str();
    }
    c_http.port = static_cast<int>(config.http.port);
    c_http.username = config.http.username.has_value() ? config.http.username->c_str() : nullptr;
    c_http.password = config.http.password.has_value() ? config.http.password->c_str() : nullptr;
    c_http.auth_type =
        static_cast<esp_http_client_auth_type_t>(static_cast<std::uint8_t>(config.http.auth_type));
    c_http.query = config.http.query.has_value() ? config.http.query->c_str() : nullptr;

    // H-14: esp_http_client treats cert_len == 0 as NUL-terminated PEM, >0 as DER.
    if (config.http.ca_cert.has_value()) {
        if (const auto *pem = std::get_if<tls::PemView>(&*config.http.ca_cert)) {
            c_http.cert_pem = pem->c_str();
            c_http.cert_len = 0U;
        } else if (const auto *der = std::get_if<tls::DerView>(&*config.http.ca_cert)) {
            c_http.cert_der = reinterpret_cast<const char *>(der->bytes().data());
            c_http.cert_len = der->bytes().size();
        }
    }

    if (config.http.client_cert.has_value()) {
        if (const auto *pem = std::get_if<tls::PemView>(&*config.http.client_cert)) {
            c_http.client_cert_pem = pem->c_str();
            c_http.client_cert_len = 0U;
        } else if (const auto *der = std::get_if<tls::DerView>(&*config.http.client_cert)) {
            c_http.client_cert_der = reinterpret_cast<const char *>(der->bytes().data());
            c_http.client_cert_len = der->bytes().size();
        }
    }

    if (config.http.client_key.has_value()) {
        if (const auto *pem_or_der =
                std::get_if<tls::PemOrDerPrivateKey>(&*config.http.client_key)) {
            if (const auto *pem = std::get_if<tls::PemView>(&pem_or_der->key)) {
                c_http.client_key_pem = pem->c_str();
                c_http.client_key_len = 0U;
            } else if (const auto *der = std::get_if<tls::DerView>(&pem_or_der->key)) {
                c_http.client_key_pem = reinterpret_cast<const char *>(der->bytes().data());
                c_http.client_key_len = der->bytes().size();
            }
            if (pem_or_der->password.has_value()) {
                const core::zstring_view pwd = *pem_or_der->password;
                const std::span<const char> pwd_span{pwd.c_str(), pwd.size() + 1U};
                IDF_CPP_RETURN_IF_ERROR(impl->key_password_buf.assign(pwd_span));
                c_http.client_key_password = impl->key_password_buf.data();
                c_http.client_key_password_len = pwd.size();
            }
        } else if (const auto *psa_view =
                       std::get_if<idf_cpp::sec::PsaKeyView>(&*config.http.client_key)) {
            if (!psa_view->is_valid()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if (const auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
                return std::unexpected(psa_st.error().to_error());
            }
            impl->key_cfg.source = ESP_KEY_SOURCE_PSA;
            impl->key_cfg.psa.key_id = psa_view->id().raw();
            c_http.client_key = &impl->key_cfg;
        } else if (const auto *ecdsa_ref =
                       std::get_if<tls::EcdsaEfuseKeyRef>(&*config.http.client_key)) {
            if constexpr (!tls::caps::kHasEcdsaPeripheral) {
                (void)ecdsa_ref;
                return std::unexpected(core::Error::not_supported());
            } else {
#if defined(CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN) && (CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN)
                c_http.use_ecdsa_peripheral = true;
                c_http.ecdsa_key_efuse_blk = ecdsa_ref->efuse_blk();
                c_http.ecdsa_key_efuse_blk_high = ecdsa_ref->efuse_blk_high();
                if (ecdsa_ref->curve() == tls::EcdsaCurve::Secp384r1) {
#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && (SOC_ECDSA_SUPPORT_CURVE_P384)
                    c_http.ecdsa_curve = ESP_HTTP_CLIENT_ECDSA_CURVE_SECP384R1;
#else
                    return std::unexpected(core::Error::not_supported());
#endif
                } else {
                    c_http.ecdsa_curve = ESP_HTTP_CLIENT_ECDSA_CURVE_SECP256R1;
                }
#else
                (void)ecdsa_ref;
                return std::unexpected(core::Error::not_supported());
#endif
            }
        }
    }

    c_http.tls_version = *tls_ver;
    c_http.user_agent =
        config.http.user_agent.has_value() ? config.http.user_agent->c_str() : nullptr;
    c_http.method = *method;
    c_http.timeout_ms = static_cast<int>(config.http.timeout.count());
    c_http.disable_auto_redirect = config.http.disable_auto_redirect;
    c_http.max_redirection_count = config.http.max_redirection_count;
    c_http.max_authorization_retries = config.http.max_authorization_retries;
    c_http.transport_type = static_cast<esp_http_client_transport_t>(
        static_cast<std::uint8_t>(config.http.transport_type));
    c_http.buffer_size = config.http.buffer_size;
    c_http.buffer_size_tx = config.http.buffer_size_tx;
    c_http.is_async = false;
    c_http.use_global_ca_store = config.http.use_global_ca_store;
    c_http.skip_cert_common_name_check = config.http.skip_cert_common_name_check;

    const bool need_init_trampoline =
        (impl->hdr_count > 0U) || static_cast<bool>(impl->http_client_init_cb);
    const bool need_event_trampoline = static_cast<bool>(impl->http_event_handler);
    if (need_event_trampoline) {
        c_http.event_handler = &Impl::http_event_trampoline;
        c_http.user_data = impl.get();
    } else if (need_init_trampoline) {
        c_http.user_data = impl.get();
    } else {
        c_http.user_data = impl->http_user_data;
    }

    if (config.http.common_name.has_value()) {
        impl->common_name_buf.reset(new (std::nothrow) char[config.http.common_name->size() + 1U]);
        if (!impl->common_name_buf) {
            return std::unexpected(core::Error::no_mem());
        }
        std::memcpy(impl->common_name_buf.get(), config.http.common_name->c_str(),
                    config.http.common_name->size() + 1U);
        c_http.common_name = impl->common_name_buf.get();
    }

    if (config.http.use_crt_bundle) {
        c_http.crt_bundle_attach = tls::CrtBundle::native_attach_fn();
    }

    c_http.keep_alive_enable = config.http.keep_alive_enable;
    c_http.keep_alive_idle = static_cast<int>(config.http.keep_alive_idle.count());
    c_http.keep_alive_interval = static_cast<int>(config.http.keep_alive_interval.count());
    c_http.keep_alive_count = config.http.keep_alive_count;
    c_http.if_name = config.http.if_name.has_value() ? &ifr : nullptr;

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS) && (CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS)
    IDF_CPP_RETURN_IF_ERROR(copy_alpn_protocols(config.http.alpn_protocols, impl->alpn_char_buf,
                                            impl->alpn_ptrs, c_http.alpn_protos));
#else
    if (!config.http.alpn_protocols.empty()) {
        return std::unexpected(core::Error::not_supported());
    }
#endif

    if (config.http.ds_data.has_value()) {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_ESP_TLS_USE_DS_PERIPHERAL) && (CONFIG_ESP_TLS_USE_DS_PERIPHERAL)
        if (!config.http.ds_data->is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (const auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
            return std::unexpected(psa_st.error().to_error());
        }
        impl->pinned_ds_ctx = config.http.ds_data->context();
        const void *ds_ptr = impl->pinned_ds_ctx.native_ds_data_ctx();
        if (ds_ptr == nullptr) {
            return std::unexpected(core::Error::not_supported());
        }
        c_http.ds_data = const_cast<void *>(ds_ptr);
#else
        return std::unexpected(core::Error::not_supported());
#endif
    }

#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    c_http.save_client_session = config.http.save_client_session;
#else
    if (config.http.save_client_session) {
        return std::unexpected(core::Error::not_supported());
    }
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT) && \
    (CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT)
    c_http.transport = config.http.custom_transport.native_handle();
#endif

    c_http.addr_type = *addr_type;

    if (config.http.dyn_buf_strategy.has_value()) {
#if defined(CONFIG_MBEDTLS_DYNAMIC_BUFFER) && (CONFIG_MBEDTLS_DYNAMIC_BUFFER)
        if (*config.http.dyn_buf_strategy != tls::DynamicBufferStrategy::RxStatic) {
            return std::unexpected(core::Error::invalid_arg());
        }
        c_http.tls_dyn_buf_strategy = HTTP_TLS_DYN_BUF_RX_STATIC;
#else
        return std::unexpected(core::Error::not_supported());
#endif
    }

    esp_https_ota_config_t c_ota{};
    c_ota.http_config = &c_http;
    c_ota.http_client_init_cb = need_init_trampoline ? &Impl::http_client_init_trampoline : nullptr;
    c_ota.bulk_flash_erase = config.bulk_flash_erase;
#if defined(CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD) && \
    (CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD)
    c_ota.partial_http_download = config.partial_http_download;
    c_ota.max_http_request_size = config.max_http_request_size;
#endif
    c_ota.buffer_caps = *c_buf_caps;
    c_ota.ota_resumption = config.ota_resumption;
    c_ota.ota_image_bytes_written = config.ota_image_bytes_written;
#if defined(CONFIG_ESP_HTTPS_OTA_DECRYPT_CB) && (CONFIG_ESP_HTTPS_OTA_DECRYPT_CB)
    c_ota.decrypt_cb = &Impl::decrypt_trampoline;
    c_ota.decrypt_user_ctx = impl.get();
    c_ota.enc_img_header_size = config.enc_img_header_size;
#endif

    // AUD-OTA-005 / H-11: normalize staging == final and guard invalid staging->App mixes.
    std::optional<storage::Partition> effective_staging = verified_staging;
    if (!effective_staging.has_value()) {
        if (const esp_partition_t *next_p = esp_ota_get_next_update_partition(nullptr);
            next_p != nullptr) {
            effective_staging = storage::Partition::from_native_handle(next_p);
        }
    }

    if (verified_staging.has_value()) {
        c_ota.partition.staging =
            static_cast<const esp_partition_t *>(verified_staging->native_handle());
    } else if (effective_staging.has_value()) {
        c_ota.partition.staging =
            static_cast<const esp_partition_t *>(effective_staging->native_handle());
    }

    if (verified_final.has_value()) {
        if (effective_staging.has_value() && (*effective_staging == *verified_final)) {
            c_ota.partition.final = nullptr;
            c_ota.partition.finalize_with_copy = false;
            impl->staging_neq_final = false;
            impl->finalize_with_copy = false;
            impl->final_partition = *effective_staging;
            impl->resolved_final_type = effective_staging->type();
        } else {
            if (effective_staging.has_value() &&
                (verified_final->type() == storage::PartitionType::App) &&
                (effective_staging->type() != storage::PartitionType::App)) {
                return std::unexpected(core::Error::not_supported());
            }
            c_ota.partition.final =
                static_cast<const esp_partition_t *>(verified_final->native_handle());
            c_ota.partition.finalize_with_copy = config.finalize_with_copy;
            impl->staging_neq_final = true;
            impl->finalize_with_copy = config.finalize_with_copy;
            impl->final_partition = *verified_final;
            impl->resolved_final_type = verified_final->type();
        }
    } else {
        c_ota.partition.final = nullptr;
        c_ota.partition.finalize_with_copy = false;
        impl->staging_neq_final = false;
        impl->finalize_with_copy = false;
        if (effective_staging.has_value()) {
            impl->final_partition = *effective_staging;
            impl->resolved_final_type = effective_staging->type();
        } else {
            impl->resolved_final_type = storage::PartitionType::App;
        }
    }

    // H-13: pre-zero handle before esp_https_ota_begin().
    esp_https_ota_handle_t raw_handle = nullptr;
    const esp_err_t err = esp_https_ota_begin(&c_ota, &raw_handle);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (raw_handle == nullptr) {
        return std::unexpected(core::Error::fail());
    }
    impl->handle = raw_handle;
    return HttpsOtaClient{std::move(impl)};
}

core::Result<AppDescription> HttpsOtaClient::get_img_desc() noexcept {
    if (!is_valid() || impl_->performed) {
        return std::unexpected(core::Error::invalid_state());
    }
    if constexpr (caps::kHttpsOtaDecryptCbEnabled) {
        return std::unexpected(core::Error::not_supported());
    }
    if (impl_->resolved_final_type != storage::PartitionType::App) {
        return std::unexpected(core::Error::not_supported());
    }
    if (impl_->cached_app_desc.has_value()) {
        return *impl_->cached_app_desc;
    }

    esp_app_desc_t raw{};
    const esp_err_t err = esp_https_ota_get_img_desc(impl_->handle, &raw);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    const auto parsed = AppDescription::from_bytes(
        std::span<const std::byte>{reinterpret_cast<const std::byte *>(&raw), sizeof(raw)});
    if (!parsed.has_value()) {
        return std::unexpected(parsed.error());
    }
    impl_->cached_app_desc = *parsed;
    return *parsed;
}

core::Result<BootloaderDescription> HttpsOtaClient::get_bootloader_img_desc() noexcept {
    if (!is_valid() || impl_->performed) {
        return std::unexpected(core::Error::invalid_state());
    }
    if constexpr (caps::kHttpsOtaDecryptCbEnabled) {
        return std::unexpected(core::Error::not_supported());
    }
    if (impl_->resolved_final_type != storage::PartitionType::Bootloader) {
        return std::unexpected(core::Error::not_supported());
    }
    if (impl_->cached_bootloader_desc.has_value()) {
        return *impl_->cached_bootloader_desc;
    }

    esp_bootloader_desc_t raw{};
    const esp_err_t err = esp_https_ota_get_bootloader_img_desc(impl_->handle, &raw);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    const auto parsed = BootloaderDescription::from_bytes(
        std::span<const std::byte>{reinterpret_cast<const std::byte *>(&raw), sizeof(raw)});
    if (!parsed.has_value()) {
        return std::unexpected(parsed.error());
    }
    impl_->cached_bootloader_desc = *parsed;
    return *parsed;
}

core::Result<OtaPerformStatus> HttpsOtaClient::perform() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    impl_->performed = true;
    const esp_err_t err = esp_https_ota_perform(impl_->handle);
    if (err == ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
        return OtaPerformStatus::InProgress;
    }
    if (err == ESP_OK) {
        return OtaPerformStatus::Complete;
    }
    return std::unexpected(core::Error{err});
}

bool HttpsOtaClient::is_complete_data_received() const noexcept {
    if (!is_valid()) {
        return false;
    }
    return esp_https_ota_is_complete_data_received(impl_->handle);
}

core::Result<std::size_t> HttpsOtaClient::image_len_read() const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int len = esp_https_ota_get_image_len_read(impl_->handle);
    if (len < 0) {
        return std::unexpected(core::Error::invalid_state());
    }
    return static_cast<std::size_t>(len);
}

core::Result<std::optional<std::size_t>> HttpsOtaClient::image_size() const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int sz = esp_https_ota_get_image_size(impl_->handle);
    if (sz < 0) {
        return std::optional<std::size_t>{std::nullopt};
    }
    return std::optional<std::size_t>{static_cast<std::size_t>(sz)};
}

core::Result<int> HttpsOtaClient::status_code() const noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const int code = esp_https_ota_get_status_code(impl_->handle);
    if (code < 0) {
        return std::unexpected(core::Error::invalid_state());
    }
    return code;
}

core::Status HttpsOtaClient::finish() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    auto owned = std::move(impl_);
    esp_https_ota_handle_t raw = std::exchange(owned->handle, nullptr);
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_err_t err = esp_https_ota_finish(raw);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }

    // AUD-OTA-005: esp_https_ota_finish() sets boot partition to staging even when copied to final.
    if (owned->staging_neq_final && owned->finalize_with_copy &&
        (owned->final_partition.type() == storage::PartitionType::App)) {
        const auto sub = owned->final_partition.subtype();
        if ((sub >= storage::PartitionSubtype::AppOtaMin) &&
            (sub < storage::PartitionSubtype::AppOtaMax)) {
            IDF_CPP_RETURN_IF_ERROR(set_boot_partition(owned->final_partition));
        }
    }
    return {};
}

core::Status HttpsOtaClient::abort() noexcept {
    if (!is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    auto owned = std::move(impl_);
    esp_https_ota_handle_t raw = std::exchange(owned->handle, nullptr);
    if (raw == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_https_ota_abort(raw));
}

} // namespace idf_cpp::ota
