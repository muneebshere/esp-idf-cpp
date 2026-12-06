#include "idf_cpp/prov/protocomm.hpp"

#include <atomic>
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
#include <sys/types.h>
#include <utility>
#include <variant>

#include <esp_err.h>
#include <esp_event_base.h>
#include <esp_log.h>
#include <protocomm.h>
#include <protocomm_security.h>

#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/prov/ble_transport.hpp"
#include "idf_cpp/prov/buffer.hpp"
#include "idf_cpp/prov/srp.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0)
#  include <protocomm_security0.h>
#endif

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
#  include <protocomm_security1.h>
#endif

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
#  include <protocomm_security2.h>
#  include "constants.pb-c.h"
#  include "sec2.pb-c.h"
#  include "session.pb-c.h"
#endif

namespace idf_cpp::prov {

esp_event_base_t ProtocommSecurityEventBase::base() noexcept {
#if (defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
     (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)) || \
    (defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
     (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2))
    return PROTOCOMM_SECURITY_SESSION_EVENT;
#else
    return nullptr;
#endif
}

namespace detail {

core::Status ble_start_native(void *pc_raw, const BleTransportConfig &config,
                              std::atomic<bool> *attached_flag, void **evt_instance_out) noexcept;
core::Status ble_stop_native(void *pc_raw, std::atomic<bool> *attached_flag,
                             void **evt_instance_io) noexcept;

core::Status httpd_start_native(void *pc_raw, const HttpdTransportConfig &config,
                                void **ext_httpd_storage, TransportKind *kind_out) noexcept;
core::Status httpd_stop_native(void *pc_raw, void **ext_httpd_storage) noexcept;

core::Status console_start_native(void *pc_raw, const ConsoleTransportConfig &config) noexcept;
core::Status console_stop_native(void *pc_raw) noexcept;

namespace {

inline constexpr const char *kLogTag = "idf_prov";
inline constexpr std::size_t kMaxUint16Size =
    static_cast<std::size_t>(std::numeric_limits<uint16_t>::max());
inline constexpr std::size_t kMaxSsizeT =
    static_cast<std::size_t>(std::numeric_limits<ssize_t>::max());
inline constexpr std::size_t kSec2GcmTagLen = 16U;

struct EndpointNode {
    char *ep_name{nullptr};
    ProtocommRequestHandler handler{};
    EndpointNode *next{nullptr};
};

[[nodiscard]] char *dup_zstring(core::zstring_view src) noexcept {
    const std::size_t len = src.size();
    char *copy = static_cast<char *>(std::malloc(len + 1U));
    if (copy == nullptr) {
        return nullptr;
    }
    if (len > 0U) {
        std::memcpy(copy, src.data(), len);
    }
    copy[len] = '\0';
    return copy;
}

esp_err_t cpp_endpoint_trampoline(uint32_t session_id, const uint8_t *inbuf, ssize_t inlen,
                                  uint8_t **outbuf, ssize_t *outlen, void *priv_data) noexcept {
    if (outbuf == nullptr || outlen == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    *outbuf = nullptr;
    *outlen = 0;

    auto *node = static_cast<EndpointNode *>(priv_data);
    if (node == nullptr || !node->handler) {
        return ESP_ERR_INVALID_STATE;
    }
    if (inlen < 0 || (inlen > 0 && inbuf == nullptr)) {
        return ESP_ERR_INVALID_ARG;
    }

    const std::span<const std::byte> req_span{
        inbuf != nullptr ? reinterpret_cast<const std::byte *>(inbuf) : nullptr,
        static_cast<std::size_t>(inlen)};

    core::Result<ProtocommBuffer> res = node->handler(session_id, req_span);
    if (!res.has_value()) {
        const esp_err_t code = res.error().code();
        return code != ESP_OK ? code : ESP_FAIL;
    }
    if (res->size() > kMaxSsizeT) {
        return ESP_ERR_INVALID_SIZE;
    }

    std::size_t out_sz = 0U;
    std::byte *raw_out = res->release(&out_sz);
    *outbuf = reinterpret_cast<uint8_t *>(raw_out);
    *outlen = static_cast<ssize_t>(out_sz);
    return ESP_OK;
}

} // namespace

struct ProtocommImpl {
    protocomm_t *pc{nullptr};
    TransportKind transport{TransportKind::None};
    EndpointNode *endpoints_head{nullptr};

    bool security_set{false};
    SecurityVersion sec_ver{SecurityVersion::Sec0};
    char *sec_ep_name{nullptr};
    uint8_t *sec1_pop_buf{nullptr};
    protocomm_security1_params_t sec1_params{};
    char *sec2_salt_buf{nullptr};
    char *sec2_verifier_buf{nullptr};
    protocomm_security2_params_t sec2_params{};
    bool sec2_established{false};
    uint32_t sec2_session_id{0U};

    bool version_set{false};
    char *ver_ep_name{nullptr};

    void *ext_httpd_storage{nullptr};

    BleNameUuidTable ble_table{};
    std::atomic<bool> ble_has_client{false};
    void *ble_evt_instance{nullptr};
};

namespace {

[[nodiscard]] bool has_endpoint_name(const ProtocommImpl *impl, std::string_view name) noexcept {
    if (impl->security_set && impl->sec_ep_name != nullptr && name == impl->sec_ep_name) {
        return true;
    }
    if (impl->version_set && impl->ver_ep_name != nullptr && name == impl->ver_ep_name) {
        return true;
    }
    for (const EndpointNode *cur = impl->endpoints_head; cur != nullptr; cur = cur->next) {
        if (cur->ep_name != nullptr && name == cur->ep_name) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool is_registered_req_ep(const ProtocommImpl *impl, std::string_view name) noexcept {
    for (const EndpointNode *cur = impl->endpoints_head; cur != nullptr; cur = cur->next) {
        if (cur->ep_name != nullptr && name == cur->ep_name) {
            return true;
        }
    }
    return false;
}

void free_security_storage(ProtocommImpl *impl) noexcept {
    std::free(impl->sec_ep_name);
    impl->sec_ep_name = nullptr;

    std::free(impl->sec1_pop_buf);
    impl->sec1_pop_buf = nullptr;
    impl->sec1_params = protocomm_security1_params_t{};

    std::free(impl->sec2_salt_buf);
    impl->sec2_salt_buf = nullptr;
    std::free(impl->sec2_verifier_buf);
    impl->sec2_verifier_buf = nullptr;
    impl->sec2_params = protocomm_security2_params_t{};

    impl->security_set = false;
    impl->sec2_established = false;
    impl->sec2_session_id = 0U;
}

void cleanup_all_endpoints(ProtocommImpl *impl) noexcept {
    EndpointNode *cur = impl->endpoints_head;
    impl->endpoints_head = nullptr;
    while (cur != nullptr) {
        EndpointNode *next = cur->next;
        if (impl->pc != nullptr && cur->ep_name != nullptr) {
            (void)protocomm_remove_endpoint(impl->pc, cur->ep_name);
        }
        std::free(cur->ep_name);
        delete cur;
        cur = next;
    }
}

[[nodiscard]] core::Status teardown_impl(ProtocommImpl *impl, bool is_explicit_stop) noexcept {
    if (impl == nullptr || impl->pc == nullptr) {
        return {};
    }

    if (impl->transport == TransportKind::Ble) {
        // BLE teardown order: unsubscribe & stop BLE BEFORE removing endpoints / deleting pc.
        const core::Status stop_st =
            ble_stop_native(impl->pc, &impl->ble_has_client, &impl->ble_evt_instance);
        if (!stop_st.has_value()) {
            // protocomm_nimble.c:1270 restores protoble_internal->pc_ble = pc on failure;
            // skipping protocomm_delete avoids UAF from a live nimble_host_task.
            ESP_LOGE(kLogTag, "protocomm_ble_stop failed (%d); skipping protocomm_delete",
                     stop_st.error().code());
            return stop_st;
        }
        cleanup_all_endpoints(impl);
        if (impl->security_set) {
            const core::Status sec_st = protocomm_unset_security_impl(impl);
            if (!sec_st.has_value()) {
                ESP_LOGW(kLogTag, "unset security during BLE teardown: %d", sec_st.error().code());
            }
        }
        if (impl->version_set) {
            const core::Status ver_st = protocomm_unset_version_impl(impl);
            if (!ver_st.has_value()) {
                ESP_LOGW(kLogTag, "unset version during BLE teardown: %d", ver_st.error().code());
            }
        }
        protocomm_delete(impl->pc);
        impl->pc = nullptr;
        impl->transport = TransportKind::None;
        return {};
    }

    // HTTPD (standalone & borrowed) and Console teardown order:
    // remove endpoints -> unset security -> unset version -> transport_stop -> protocomm_delete.
    cleanup_all_endpoints(impl);
    if (impl->security_set) {
        const core::Status sec_st = protocomm_unset_security_impl(impl);
        if (!sec_st.has_value()) {
            ESP_LOGW(kLogTag, "unset security during teardown: %d", sec_st.error().code());
        }
    }
    if (impl->version_set) {
        const core::Status ver_st = protocomm_unset_version_impl(impl);
        if (!ver_st.has_value()) {
            ESP_LOGW(kLogTag, "unset version during teardown: %d", ver_st.error().code());
        }
    }

    if (impl->transport == TransportKind::HttpdStandalone ||
        impl->transport == TransportKind::HttpdBorrowed) {
        const core::Status stop_st = httpd_stop_native(impl->pc, &impl->ext_httpd_storage);
        if (!stop_st.has_value() && is_explicit_stop) {
            return stop_st;
        }
    } else if (impl->transport == TransportKind::Console) {
        const core::Status stop_st = console_stop_native(impl->pc);
        if (!stop_st.has_value() && is_explicit_stop) {
            return stop_st;
        }
    }

    protocomm_delete(impl->pc);
    impl->pc = nullptr;
    impl->transport = TransportKind::None;
    return {};
}

} // namespace

void ProtocommImplDeleter::operator()(ProtocommImpl *ptr) const noexcept {
    if (ptr == nullptr) {
        return;
    }
    if (ptr->pc != nullptr) {
        const core::Status st = teardown_impl(ptr, false);
        if (!st.has_value() && ptr->transport == TransportKind::Ble) {
            // Preserve BLE-referenced backing storage rather than creating dangling pointers.
            return;
        }
    }
    delete ptr;
}

core::Result<ProtocommImplPtr> protocomm_create_impl() noexcept {
    ProtocommImplPtr impl{new (std::nothrow) ProtocommImpl{}};
    if (impl == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    impl->pc = protocomm_new();
    if (impl->pc == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    return impl;
}

core::Status protocomm_start_ble_impl(ProtocommImpl *impl,
                                      const BleTransportConfig &config) noexcept {
    if (impl == nullptr || impl->pc == nullptr || impl->transport != TransportKind::None) {
        return std::unexpected(core::Error::invalid_state());
    }
    IDF_CPP_RETURN_IF_ERROR(
        ble_start_native(impl->pc, config, &impl->ble_has_client, &impl->ble_evt_instance));
    impl->ble_table = config.endpoints;
    impl->transport = TransportKind::Ble;
    return {};
}

core::Status protocomm_start_httpd_impl(ProtocommImpl *impl,
                                        const HttpdTransportConfig &config) noexcept {
    if (impl == nullptr || impl->pc == nullptr || impl->transport != TransportKind::None) {
        return std::unexpected(core::Error::invalid_state());
    }
    TransportKind kind = TransportKind::None;
    IDF_CPP_RETURN_IF_ERROR(httpd_start_native(impl->pc, config, &impl->ext_httpd_storage, &kind));
    impl->transport = kind;
    return {};
}

core::Status protocomm_start_console_impl(ProtocommImpl *impl,
                                          const ConsoleTransportConfig &config) noexcept {
    if (impl == nullptr || impl->pc == nullptr || impl->transport != TransportKind::None) {
        return std::unexpected(core::Error::invalid_state());
    }
    IDF_CPP_RETURN_IF_ERROR(console_start_native(impl->pc, config));
    impl->transport = TransportKind::Console;
    return {};
}

void protocomm_into_direct_impl(ProtocommImpl *impl) noexcept {
    if (impl != nullptr && impl->pc != nullptr && impl->transport == TransportKind::None) {
        impl->transport = TransportKind::Direct;
    }
}

core::Status protocomm_stop_impl(ProtocommImplPtr &impl) noexcept {
    if (impl == nullptr || impl->pc == nullptr || impl->transport == TransportKind::None ||
        impl->transport == TransportKind::Direct) {
        return std::unexpected(core::Error::invalid_state());
    }
    IDF_CPP_RETURN_IF_ERROR(teardown_impl(impl.get(), true));
    impl.reset();
    return {};
}

bool protocomm_is_valid_impl(const ProtocommImpl *impl) noexcept {
    return impl != nullptr && impl->pc != nullptr;
}

TransportKind protocomm_transport_kind_impl(const ProtocommImpl *impl) noexcept {
    return impl != nullptr ? impl->transport : TransportKind::None;
}

bool protocomm_ble_has_client_impl(const ProtocommImpl *impl) noexcept {
    if (impl == nullptr || impl->transport != TransportKind::Ble) {
        return false;
    }
    return impl->ble_has_client.load(std::memory_order_acquire);
}

std::optional<uint16_t> protocomm_ble_find_uuid_impl(const ProtocommImpl *impl,
                                                     std::string_view ep_name) noexcept {
    if (impl == nullptr || impl->transport != TransportKind::Ble) {
        return std::nullopt;
    }
    return impl->ble_table.find_uuid(ep_name);
}

core::Status protocomm_set_security_impl(ProtocommImpl *impl, core::zstring_view ep_name,
                                         const SecurityConfig &security) noexcept {
    if (impl == nullptr || impl->pc == nullptr || impl->security_set) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (has_endpoint_name(impl, ep_name.view())) {
        return std::unexpected(core::Error::fail());
    }

    char *ep_copy = dup_zstring(ep_name);
    if (ep_copy == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }

    if (std::get_if<Security0Config>(&security) != nullptr) {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0)
        const esp_err_t err =
            protocomm_set_security(impl->pc, ep_copy, &protocomm_security0, nullptr);
        if (err != ESP_OK) {
            std::free(ep_copy);
            return std::unexpected(core::Error{err});
        }
        impl->sec_ep_name = ep_copy;
        impl->sec_ver = SecurityVersion::Sec0;
        impl->security_set = true;
        return {};
#else
        std::free(ep_copy);
        return std::unexpected(core::Error::not_supported());
#endif
    }

    if (const auto *sec1_cfg = std::get_if<Security1Config>(&security)) {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
        const auto &cfg = *sec1_cfg;
        if ((cfg.pop.size() > 0U && cfg.pop.data() == nullptr) ||
            cfg.pop.size() > kMaxUint16Size) {
            std::free(ep_copy);
            return std::unexpected(core::Error::invalid_arg());
        }

        uint8_t *pop_buf = nullptr;
        if (!cfg.pop.empty()) {
            pop_buf = static_cast<uint8_t *>(std::malloc(cfg.pop.size()));
            if (pop_buf == nullptr) {
                std::free(ep_copy);
                return std::unexpected(core::Error::no_mem());
            }
            std::memcpy(pop_buf, cfg.pop.data(), cfg.pop.size());
        }

        impl->sec1_pop_buf = pop_buf;
        impl->sec1_params = protocomm_security1_params_t{
            .data = pop_buf,
            .len = static_cast<uint16_t>(cfg.pop.size()),
        };

        const esp_err_t err =
            protocomm_set_security(impl->pc, ep_copy, &protocomm_security1, &impl->sec1_params);
        if (err != ESP_OK) {
            std::free(ep_copy);
            free_security_storage(impl);
            return std::unexpected(core::Error{err});
        }
        impl->sec_ep_name = ep_copy;
        impl->sec_ver = SecurityVersion::Sec1;
        impl->security_set = true;
        return {};
#else
        (void)sec1_cfg;
        std::free(ep_copy);
        return std::unexpected(core::Error::not_supported());
#endif
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    const auto *sec2_cfg = std::get_if<Security2Config>(&security);
    if (sec2_cfg == nullptr) {
        std::free(ep_copy);
        return std::unexpected(core::Error::invalid_state());
    }
    const auto &cfg = *sec2_cfg;
    if (cfg.salt.empty() || cfg.salt.data() == nullptr || cfg.verifier.empty() ||
        cfg.verifier.data() == nullptr || cfg.salt.size() > kMaxUint16Size ||
        cfg.verifier.size() > kMaxUint16Size) {
        std::free(ep_copy);
        return std::unexpected(core::Error::invalid_arg());
    }

    char *salt_buf = static_cast<char *>(std::malloc(cfg.salt.size()));
    char *verifier_buf = static_cast<char *>(std::malloc(cfg.verifier.size()));
    if (salt_buf == nullptr || verifier_buf == nullptr) {
        std::free(ep_copy);
        std::free(salt_buf);
        std::free(verifier_buf);
        return std::unexpected(core::Error::no_mem());
    }
    std::memcpy(salt_buf, cfg.salt.data(), cfg.salt.size());
    std::memcpy(verifier_buf, cfg.verifier.data(), cfg.verifier.size());

    impl->sec2_salt_buf = salt_buf;
    impl->sec2_verifier_buf = verifier_buf;
    impl->sec2_params = protocomm_security2_params_t{
        .salt = salt_buf,
        .salt_len = static_cast<uint16_t>(cfg.salt.size()),
        .verifier = verifier_buf,
        .verifier_len = static_cast<uint16_t>(cfg.verifier.size()),
    };

    const esp_err_t err =
        protocomm_set_security(impl->pc, ep_copy, &protocomm_security2, &impl->sec2_params);
    if (err != ESP_OK) {
        std::free(ep_copy);
        free_security_storage(impl);
        return std::unexpected(core::Error{err});
    }
    impl->sec_ep_name = ep_copy;
    impl->sec_ver = SecurityVersion::Sec2;
    impl->security_set = true;
    impl->sec2_established = false;
    impl->sec2_session_id = 0U;
    return {};
#else
    std::free(ep_copy);
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status protocomm_set_security_srp_impl(ProtocommImpl *impl, core::zstring_view ep_name,
                                             const SrpSaltVerifier &credentials) noexcept {
    if (!credentials.is_valid()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return protocomm_set_security_impl(
        impl, ep_name,
        Security2Config{.salt = credentials.salt(), .verifier = credentials.verifier()});
}

core::Status protocomm_unset_security_impl(ProtocommImpl *impl) noexcept {
    if (impl == nullptr || impl->pc == nullptr || !impl->security_set ||
        impl->sec_ep_name == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_err_t err = protocomm_unset_security(impl->pc, impl->sec_ep_name);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    free_security_storage(impl);
    return {};
}

core::Status protocomm_set_version_impl(ProtocommImpl *impl, core::zstring_view ep_name,
                                        core::zstring_view version) noexcept {
    if (impl == nullptr || impl->pc == nullptr || impl->version_set) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty() || version.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    // Pre-check collisions before protocomm_set_version() so protocomm.c:400 cannot leak pc->ver.
    if (has_endpoint_name(impl, ep_name.view())) {
        return std::unexpected(core::Error::fail());
    }

    char *ep_copy = dup_zstring(ep_name);
    if (ep_copy == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }

    const esp_err_t err = protocomm_set_version(impl->pc, ep_copy, version.c_str());
    if (err != ESP_OK) {
        std::free(ep_copy);
        return std::unexpected(core::Error{err});
    }
    impl->ver_ep_name = ep_copy;
    impl->version_set = true;
    return {};
}

core::Status protocomm_unset_version_impl(ProtocommImpl *impl) noexcept {
    if (impl == nullptr || impl->pc == nullptr || !impl->version_set ||
        impl->ver_ep_name == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_err_t err = protocomm_unset_version(impl->pc, impl->ver_ep_name);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    std::free(impl->ver_ep_name);
    impl->ver_ep_name = nullptr;
    impl->version_set = false;
    return {};
}

core::Result<SecurityVersionInfo> protocomm_security_version_impl(const ProtocommImpl *impl) noexcept {
    if (impl == nullptr || impl->pc == nullptr || !impl->security_set) {
        return std::unexpected(core::Error::invalid_state());
    }
    int raw_ver = 0;
    uint8_t patch_ver = 0U;
    const esp_err_t err = protocomm_get_sec_version(impl->pc, &raw_ver, &patch_ver);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }

    SecurityVersion mapped = SecurityVersion::Sec0;
    switch (raw_ver) {
        case 0:
            mapped = SecurityVersion::Sec0;
            break;
        case 1:
            mapped = SecurityVersion::Sec1;
            break;
        case 2:
            mapped = SecurityVersion::Sec2;
            break;
        default:
            return std::unexpected(core::Error::invalid_version());
    }
    return SecurityVersionInfo{.version = mapped, .patch_version = patch_ver};
}

core::Status protocomm_add_endpoint_impl(ProtocommImpl *impl, core::zstring_view ep_name,
                                         ProtocommRequestHandler handler) noexcept {
    if (impl == nullptr || impl->pc == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty() || !handler) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (has_endpoint_name(impl, ep_name.view())) {
        return std::unexpected(core::Error::fail());
    }

    auto *node = new (std::nothrow) EndpointNode{};
    if (node == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    node->ep_name = dup_zstring(ep_name);
    if (node->ep_name == nullptr) {
        delete node;
        return std::unexpected(core::Error::no_mem());
    }
    node->handler = std::move(handler);

    const esp_err_t err =
        protocomm_add_endpoint(impl->pc, node->ep_name, &cpp_endpoint_trampoline, node);
    if (err != ESP_OK) {
        std::free(node->ep_name);
        delete node;
        return std::unexpected(core::Error{err});
    }

    node->next = impl->endpoints_head;
    impl->endpoints_head = node;
    return {};
}

core::Status protocomm_remove_endpoint_impl(ProtocommImpl *impl,
                                            core::zstring_view ep_name) noexcept {
    if (impl == nullptr || impl->pc == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if ((impl->security_set && impl->sec_ep_name != nullptr &&
         ep_name.view() == impl->sec_ep_name) ||
        (impl->version_set && impl->ver_ep_name != nullptr &&
         ep_name.view() == impl->ver_ep_name)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    EndpointNode *prev = nullptr;
    EndpointNode *cur = impl->endpoints_head;
    while (cur != nullptr) {
        if (cur->ep_name != nullptr && ep_name.view() == cur->ep_name) {
            break;
        }
        prev = cur;
        cur = cur->next;
    }
    if (cur == nullptr) {
        return std::unexpected(core::Error::not_found());
    }

    const esp_err_t err = protocomm_remove_endpoint(impl->pc, cur->ep_name);
    if (prev != nullptr) {
        prev->next = cur->next;
    } else {
        impl->endpoints_head = cur->next;
    }
    std::free(cur->ep_name);
    delete cur;
    return core::make_status(err);
}

core::Status protocomm_open_session_impl(ProtocommImpl *impl, uint32_t session_id) noexcept {
    if (impl == nullptr || impl->pc == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (impl->security_set && impl->sec_ver == SecurityVersion::Sec2) {
        impl->sec2_established = false;
        impl->sec2_session_id = 0U;
    }
    return core::make_status(protocomm_open_session(impl->pc, session_id));
}

core::Status protocomm_close_session_impl(ProtocommImpl *impl, uint32_t session_id) noexcept {
    if (impl == nullptr || impl->pc == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_err_t err = protocomm_close_session(impl->pc, session_id);
    if (err == ESP_OK && impl->sec2_established && impl->sec2_session_id == session_id) {
        impl->sec2_established = false;
        impl->sec2_session_id = 0U;
    }
    return core::make_status(err);
}

core::Result<ProtocommBuffer>
protocomm_handle_request_impl(ProtocommImpl *impl, core::zstring_view ep_name, uint32_t session_id,
                              std::span<const std::byte> request) noexcept {
    if (impl == nullptr || impl->pc == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (request.size() > 0U && request.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (request.size() > kMaxSsizeT) {
        return std::unexpected(core::Error::invalid_size());
    }

    // Guard against security2.c:552 underflow (`inlen - 16`) strictly on established Sec2 REQ_EP calls.
    if (impl->security_set && impl->sec_ver == SecurityVersion::Sec2 && impl->sec2_established &&
        impl->sec2_session_id == session_id && is_registered_req_ep(impl, ep_name.view()) &&
        request.size() < kSec2GcmTagLen) {
        return std::unexpected(core::Error::invalid_size());
    }

    static constexpr uint8_t kDummyIn = 0U;
    const uint8_t *in_ptr =
        request.empty() ? &kDummyIn : reinterpret_cast<const uint8_t *>(request.data());

    uint8_t *outbuf = nullptr;
    ssize_t outlen = 0;
    const esp_err_t err =
        protocomm_req_handle(impl->pc, ep_name.c_str(), session_id, in_ptr,
                             static_cast<ssize_t>(request.size()), &outbuf, &outlen);
    if (err != ESP_OK) {
        std::free(outbuf);
        return std::unexpected(core::Error{err});
    }
    if (outlen < 0) {
        std::free(outbuf);
        return std::unexpected(core::Error::invalid_size());
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    if (impl->security_set && impl->sec_ver == SecurityVersion::Sec2 &&
        impl->sec_ep_name != nullptr && ep_name.view() == impl->sec_ep_name &&
        outbuf != nullptr && outlen > 0) {
        SessionData *resp =
            session_data__unpack(nullptr, static_cast<std::size_t>(outlen), outbuf);
        if (resp != nullptr) {
            if (resp->proto_case == SESSION_DATA__PROTO_SEC2 && resp->sec2 != nullptr &&
                resp->sec2->msg == SEC2_MSG_TYPE__S2Session_Response1 &&
                resp->sec2->payload_case == SEC2_PAYLOAD__PAYLOAD_SR1 &&
                resp->sec2->sr1 != nullptr && resp->sec2->sr1->status == STATUS__Success) {
                impl->sec2_established = true;
                impl->sec2_session_id = session_id;
            }
            session_data__free_unpacked(resp, nullptr);
        }
    }
#endif

    return ProtocommBuffer::adopt_malloc(reinterpret_cast<std::byte *>(outbuf),
                                         static_cast<std::size_t>(outlen));
}

} // namespace detail

} // namespace idf_cpp::prov
