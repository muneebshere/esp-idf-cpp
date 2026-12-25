#include "idf_cpp/http/https_server.hpp"

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <utility>
#include <variant>

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_key_config.h"
#include "esp_tls.h"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/sec/polyfill.hpp"
#include "idf_cpp/sec/types.hpp"
#include "idf_cpp/tls/config.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/session.hpp"
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#endif
#include "net/if.h"
#include "sdkconfig.h" // IWYU pragma: keep
#include "soc/soc_caps.h"

namespace idf_cpp::http {

// Parity assertions vs esp_https_server.h
static_assert(static_cast<uint8_t>(HttpsTransportMode::Ssl) == HTTPD_SSL_TRANSPORT_SECURE);
static_assert(static_cast<uint8_t>(HttpsTransportMode::Insecure) ==
              HTTPD_SSL_TRANSPORT_INSECURE);

static_assert(static_cast<uint8_t>(HttpsSessionEvent::Create) == HTTPD_SSL_USER_CB_SESS_CREATE);
static_assert(static_cast<uint8_t>(HttpsSessionEvent::Close) == HTTPD_SSL_USER_CB_SESS_CLOSE);
static_assert(static_cast<uint8_t>(HttpsSessionEvent::Error) == HTTPD_SSL_USER_CB_SESS_ERROR);

static_assert(static_cast<int>(HttpsServerEventId::Error) == HTTPS_SERVER_EVENT_ERROR);
static_assert(static_cast<int>(HttpsServerEventId::Start) == HTTPS_SERVER_EVENT_START);
static_assert(static_cast<int>(HttpsServerEventId::OnConnected) ==
              HTTPS_SERVER_EVENT_ON_CONNECTED);
static_assert(static_cast<int>(HttpsServerEventId::OnData) == HTTPS_SERVER_EVENT_ON_DATA);
static_assert(static_cast<int>(HttpsServerEventId::SentData) == HTTPS_SERVER_EVENT_SENT_DATA);
static_assert(static_cast<int>(HttpsServerEventId::Disconnected) ==
              HTTPS_SERVER_EVENT_DISCONNECTED);
static_assert(static_cast<int>(HttpsServerEventId::Stop) == HTTPS_SERVER_EVENT_STOP);

namespace detail {

void purge_server_callbacks(httpd_handle_t handle) noexcept;

struct HttpsSessionViewAccess {
    [[nodiscard]] static constexpr HttpsSessionView
    make(HttpsSessionEvent event, void *tls, void *ssl_userdata) noexcept {
        return HttpsSessionView{event, tls, ssl_userdata};
    }
};

constexpr std::size_t kInvalidSessionCbSlot = std::numeric_limits<std::size_t>::max();

void release_session_cb_slot(std::size_t slot) noexcept;

struct HttpsServerStorage {
    httpd_handle_t handle{nullptr};
    std::unique_ptr<char[]> alpn_char_buf{};
    std::unique_ptr<const char *[]> alpn_ptrs{};
    std::unique_ptr<int[]> ciphersuites_buf{};
    esp_key_config_t key_cfg{};
    HttpsSessionCallback session_cb{};
    void *ssl_userdata{nullptr};
    std::size_t session_cb_slot{kInvalidSessionCbSlot};

    ~HttpsServerStorage() noexcept {
        if (session_cb_slot != kInvalidSessionCbSlot) {
            release_session_cb_slot(std::exchange(session_cb_slot, kInvalidSessionCbSlot));
        }
    }
};

void HttpsServerStorageTraits::destroy(Pointer ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
    if (ptr->handle != nullptr) {
        const httpd_handle_t raw = std::exchange(ptr->handle, nullptr);
        if (httpd_ssl_stop(raw) == ESP_OK) {
            purge_server_callbacks(raw);
        }
    }
    delete ptr;
}

} // namespace detail

namespace {

void dispatch_session_cb(std::size_t slot, esp_https_server_user_cb_arg_t *arg) noexcept;

template <std::size_t Slot>
void session_cb_trampoline(esp_https_server_user_cb_arg_t *arg) noexcept {
    dispatch_session_cb(Slot, arg);
}

template <std::size_t... Is>
consteval std::array<esp_https_server_user_cb *, sizeof...(Is)>
make_session_cb_trampolines(std::index_sequence<Is...>) noexcept {
    return {&session_cb_trampoline<Is>...};
}

inline constexpr auto kSessionCbTrampolines =
    make_session_cb_trampolines(std::make_index_sequence<kMaxHttpsSessionCallbackSlots>{});

class SessionCallbackRegistry {
public:
    SessionCallbackRegistry() noexcept {
#if defined(configSUPPORT_STATIC_ALLOCATION) && (configSUPPORT_STATIC_ALLOCATION == 1)
        mutex_ = xSemaphoreCreateMutexStatic(&mutex_storage_);
#else
        mutex_ = xSemaphoreCreateMutex();
#endif
        assert(mutex_ != nullptr && "Failed to create idf_cpp::http HTTPS session callback mutex");
    }

    ~SessionCallbackRegistry() noexcept = default;
    SessionCallbackRegistry(const SessionCallbackRegistry &) = delete;
    SessionCallbackRegistry &operator=(const SessionCallbackRegistry &) = delete;

    struct SlotLease {
        std::size_t index{detail::kInvalidSessionCbSlot};
        esp_https_server_user_cb *trampoline{nullptr};
    };

    [[nodiscard]] SlotLease acquire(detail::HttpsServerStorage *st) noexcept {
        lock();
        for (std::size_t i = 0U; i < kMaxHttpsSessionCallbackSlots; ++i) {
            if (slots_[i].load(std::memory_order_relaxed) == nullptr) {
                slots_[i].store(st, std::memory_order_release);
                unlock();
                return SlotLease{.index = i, .trampoline = kSessionCbTrampolines[i]};
            }
        }
        unlock();
        return SlotLease{};
    }

    void release(std::size_t slot) noexcept {
        if (slot >= kMaxHttpsSessionCallbackSlots) {
            return;
        }
        lock();
        slots_[slot].store(nullptr, std::memory_order_release);
        unlock();
    }

    [[nodiscard]] detail::HttpsServerStorage *load(std::size_t slot) const noexcept {
        if (slot >= kMaxHttpsSessionCallbackSlots) {
            return nullptr;
        }
        return slots_[slot].load(std::memory_order_acquire);
    }

private:
    void lock() noexcept {
        if (mutex_ != nullptr) {
            (void)xSemaphoreTake(mutex_, portMAX_DELAY);
        }
    }

    void unlock() noexcept {
        if (mutex_ != nullptr) {
            (void)xSemaphoreGive(mutex_);
        }
    }

#if defined(configSUPPORT_STATIC_ALLOCATION) && (configSUPPORT_STATIC_ALLOCATION == 1)
    StaticSemaphore_t mutex_storage_{};
#endif
    SemaphoreHandle_t mutex_{nullptr};
    std::array<std::atomic<detail::HttpsServerStorage *>, kMaxHttpsSessionCallbackSlots> slots_{};
};

SessionCallbackRegistry &session_cb_registry() noexcept {
    static SessionCallbackRegistry s_registry{};
    return s_registry;
}

void dispatch_session_cb(std::size_t slot, esp_https_server_user_cb_arg_t *arg) noexcept {
    if (arg == nullptr) {
        return;
    }
    HttpsSessionEvent event{};
    switch (arg->user_cb_state) {
    case HTTPD_SSL_USER_CB_SESS_CREATE:
        event = HttpsSessionEvent::Create;
        break;
    case HTTPD_SSL_USER_CB_SESS_CLOSE:
        event = HttpsSessionEvent::Close;
        break;
    case HTTPD_SSL_USER_CB_SESS_ERROR:
        event = HttpsSessionEvent::Error;
        break;
    default:
        return;
    }
    detail::HttpsServerStorage *st = session_cb_registry().load(slot);
    if (st == nullptr || !static_cast<bool>(st->session_cb)) {
        return;
    }
    st->session_cb(detail::HttpsSessionViewAccess::make(event, arg->tls, st->ssl_userdata));
}

} // namespace

namespace detail {

void release_session_cb_slot(std::size_t slot) noexcept {
    session_cb_registry().release(slot);
}

} // namespace detail

namespace {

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

[[nodiscard]] core::Status copy_alpn_protocols(std::span<const core::zstring_view> protocols,
                                               std::unique_ptr<char[]> &out_chars,
                                               std::unique_ptr<const char *[]> &out_ptrs,
                                               const char **&cfg_slot) noexcept {
    if (protocols.empty()) {
        return {};
    }
    if constexpr (!tls::caps::kAlpnEnabled) {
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

[[nodiscard]] core::Status copy_ciphersuites(std::span<const int> suites,
                                             std::unique_ptr<int[]> &out_buf,
                                             const int *&cfg_slot) noexcept {
    if (suites.empty()) {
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

    out_buf = std::move(buf);
    cfg_slot = out_buf.get();
    return {};
}

} // namespace

#if defined(CONFIG_ESP_HTTPS_SERVER_EVENTS) && (CONFIG_ESP_HTTPS_SERVER_EVENTS)
const char *HttpsServerEventBase::base() noexcept {
    return ESP_HTTPS_SERVER_EVENT;
}
#endif

core::Result<int> HttpsSessionView::sock_fd() const noexcept {
    if (tls_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    int fd = -1;
    const esp_err_t err = esp_tls_get_conn_sockfd(static_cast<esp_tls_t *>(tls_), &fd);
    if (err != ESP_OK || fd < 0) {
        return std::unexpected(core::Error::invalid_state());
    }
    return fd;
}

std::optional<std::span<const std::byte>> HttpsSessionView::peer_cert_der() const noexcept {
    if (tls_ == nullptr) {
        return std::nullopt;
    }
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS) && \
    defined(MBEDTLS_X509_CRT_PARSE_C)
    const auto *ssl = static_cast<const mbedtls_ssl_context *>(
        esp_tls_get_ssl_context(static_cast<esp_tls_t *>(tls_)));
    if (ssl == nullptr) {
        return std::nullopt;
    }
    const mbedtls_x509_crt *cert = mbedtls_ssl_get_peer_cert(ssl);
    if (cert == nullptr || cert->raw.p == nullptr || cert->raw.len == 0U) {
        return std::nullopt;
    }
    return std::span<const std::byte>{reinterpret_cast<const std::byte *>(cert->raw.p),
                                      cert->raw.len};
#else
    return std::nullopt;
#endif
}

core::Result<std::array<std::byte, 32U>> HttpsSessionView::peer_cert_sha256() const noexcept {
    const auto der = peer_cert_der();
    if (!der.has_value()) {
        return std::unexpected(core::Error::not_found());
    }
    if (const auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
        return std::unexpected(psa_st.error().to_error());
    }
    std::array<std::byte, 32U> digest{};
    const auto hash_res =
        idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha256, *der, digest);
    if (!hash_res.has_value()) {
        return std::unexpected(hash_res.error().to_error());
    }
    if (*hash_res != digest.size()) {
        return std::unexpected(core::Error::invalid_size());
    }
    return digest;
}

std::optional<core::zstring_view> HttpsSessionView::ciphersuite() const noexcept {
    if (tls_ == nullptr) {
        return std::nullopt;
    }
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
    const auto *ssl = static_cast<const mbedtls_ssl_context *>(
        esp_tls_get_ssl_context(static_cast<esp_tls_t *>(tls_)));
    if (ssl == nullptr || mbedtls_ssl_get_ciphersuite_id_from_ssl(ssl) == 0) {
        return std::nullopt;
    }
    const char *name = mbedtls_ssl_get_ciphersuite(ssl);
    if (name == nullptr || name[0] == '\0') {
        return std::nullopt;
    }
    return core::zstring_view::from_c_str(name);
#else
    return std::nullopt;
#endif
}

core::Result<HttpsServer> HttpsServer::create(const HttpsServerConfig &config) noexcept {
    return create(config, HttpsSessionCallback{});
}

core::Result<HttpsServer> HttpsServer::create(const HttpsServerConfig &config,
                                              HttpsSessionCallback on_session) noexcept {
    const HttpServerConfig &h = config.httpd;
    if (h.stack_size == 0U ||
        h.stack_size > static_cast<std::size_t>(std::numeric_limits<uint16_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (h.core_id.has_value() && *h.core_id >= soc::caps::kCpuCores) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (h.recv_wait_timeout.count() < 0 ||
        h.recv_wait_timeout.count() > std::numeric_limits<uint16_t>::max() ||
        h.send_wait_timeout.count() < 0 ||
        h.send_wait_timeout.count() > std::numeric_limits<uint16_t>::max() ||
        h.linger_timeout.count() < 0 ||
        h.linger_timeout.count() > std::numeric_limits<int>::max() ||
        h.keep_alive_idle.count() < 0 ||
        h.keep_alive_idle.count() > std::numeric_limits<int>::max() ||
        h.keep_alive_interval.count() < 0 ||
        h.keep_alive_interval.count() > std::numeric_limits<int>::max() ||
        h.keep_alive_count < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.tls_handshake_timeout.count() < 0 ||
        config.tls_handshake_timeout.count() >
            static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }

    if (config.transport_mode == HttpsTransportMode::Ssl) {
        if (!config.server_cert.has_value() || !config.server_key.has_value()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (config.port_secure == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
    } else if (config.transport_mode == HttpsTransportMode::Insecure) {
        if (config.port_insecure == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (static_cast<bool>(on_session)) {
            return std::unexpected(core::Error::invalid_arg());
        }
    } else {
        return std::unexpected(core::Error::invalid_arg());
    }

    if (config.client_cert_authmode_optional && !config.client_ca_cert.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.client_cert_authmode_optional && !tls::caps::kServerMinAuthOptionalEnabled) {
        return std::unexpected(core::Error::not_supported());
    }
    if (config.session_tickets && !tls::caps::kServerSessionTicketsEnabled) {
        return std::unexpected(core::Error::not_supported());
    }

    const auto proto_ver = to_tls_proto_ver(config.tls_version);
    if (!proto_ver) {
        return std::unexpected(proto_ver.error());
    }

    struct ifreq ifr{};
    if (h.if_name.has_value()) {
        const core::zstring_view name = *h.if_name;
        if (name.empty() || name.size() >= sizeof(ifr.ifr_name)) {
            return std::unexpected(core::Error::invalid_arg());
        }
        std::memcpy(ifr.ifr_name, name.data(), name.size());
        ifr.ifr_name[name.size()] = '\0';
    }

    std::unique_ptr<detail::HttpsServerStorage> st(new (std::nothrow)
                                                       detail::HttpsServerStorage{});
    if (!st) {
        return std::unexpected(core::Error::no_mem());
    }

    httpd_ssl_config_t c_cfg{};
    c_cfg.httpd.task_priority = h.task_priority;
    c_cfg.httpd.stack_size = h.stack_size;
    c_cfg.httpd.core_id =
        h.core_id.has_value() ? static_cast<BaseType_t>(*h.core_id) : tskNO_AFFINITY;
    c_cfg.httpd.task_caps =
        h.task_caps.has_value() ? *h.task_caps
                                : static_cast<uint32_t>(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    c_cfg.httpd.max_req_hdr_len = h.max_req_hdr_len;
    c_cfg.httpd.max_uri_len = h.max_uri_len;
    c_cfg.httpd.server_port = h.server_port;
    c_cfg.httpd.ctrl_port = h.ctrl_port;
    c_cfg.httpd.max_open_sockets = h.max_open_sockets;
    c_cfg.httpd.max_uri_handlers = h.max_uri_handlers;
    c_cfg.httpd.max_resp_headers = h.max_resp_headers;
    c_cfg.httpd.backlog_conn = h.backlog_conn;
    c_cfg.httpd.lru_purge_enable = h.lru_purge_enable;
    c_cfg.httpd.recv_wait_timeout = static_cast<uint16_t>(h.recv_wait_timeout.count());
    c_cfg.httpd.send_wait_timeout = static_cast<uint16_t>(h.send_wait_timeout.count());
    c_cfg.httpd.global_user_ctx = h.global_user_ctx;
    c_cfg.httpd.global_user_ctx_free_fn = h.global_user_ctx_free_fn;
    c_cfg.httpd.global_transport_ctx = nullptr;
    c_cfg.httpd.global_transport_ctx_free_fn = nullptr;
    c_cfg.httpd.enable_so_linger = h.enable_so_linger;
    c_cfg.httpd.linger_timeout = static_cast<int>(h.linger_timeout.count());
    c_cfg.httpd.keep_alive_enable = h.keep_alive_enable;
    c_cfg.httpd.keep_alive_idle = static_cast<int>(h.keep_alive_idle.count());
    c_cfg.httpd.keep_alive_interval = static_cast<int>(h.keep_alive_interval.count());
    c_cfg.httpd.keep_alive_count = h.keep_alive_count;
    c_cfg.httpd.if_name = h.if_name.has_value() ? &ifr : nullptr;
    c_cfg.httpd.open_fn = h.open_fn;
    c_cfg.httpd.close_fn = h.close_fn;
    if (h.custom_uri_match_fn != nullptr) {
        c_cfg.httpd.uri_match_fn = h.custom_uri_match_fn;
    } else if (h.uri_match_wildcard) {
        c_cfg.httpd.uri_match_fn = &httpd_uri_match_wildcard;
    } else {
        c_cfg.httpd.uri_match_fn = nullptr;
    }

    c_cfg.transport_mode =
        static_cast<httpd_ssl_transport_mode_t>(static_cast<uint8_t>(config.transport_mode));
    c_cfg.port_secure = config.port_secure;
    c_cfg.port_insecure = config.port_insecure;
    c_cfg.session_tickets = config.session_tickets;
    c_cfg.ssl_userdata = config.ssl_userdata;
    c_cfg.tls_handshake_timeout_ms =
        static_cast<uint32_t>(config.tls_handshake_timeout.count());
    c_cfg.tls_version = *proto_ver;

    if (config.transport_mode == HttpsTransportMode::Ssl) {
        const tls::NativeBufferView cert_nb = tls::to_native_buffer(*config.server_cert);
        if (cert_nb.data == nullptr || cert_nb.size == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        c_cfg.servercert = reinterpret_cast<const uint8_t *>(cert_nb.data);
        c_cfg.servercert_len = cert_nb.size;

        if (config.client_ca_cert.has_value()) {
            const tls::NativeBufferView ca_nb = tls::to_native_buffer(*config.client_ca_cert);
            if (ca_nb.data == nullptr || ca_nb.size == 0U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            c_cfg.cacert_pem = reinterpret_cast<const uint8_t *>(ca_nb.data);
            c_cfg.cacert_len = ca_nb.size;
        }
#if defined(CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL) && \
    (CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL)
        c_cfg.client_cert_authmode_optional = config.client_cert_authmode_optional;
#endif

        if (const auto *pem_or_der =
                std::get_if<tls::PemOrDerPrivateKey>(&*config.server_key)) {
            if (pem_or_der->password.has_value()) {
                return std::unexpected(core::Error::not_supported());
            }
            const tls::NativeBufferView key_nb = tls::to_native_buffer(pem_or_der->key);
            if (key_nb.data == nullptr || key_nb.size == 0U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            c_cfg.prvtkey_pem = reinterpret_cast<const uint8_t *>(key_nb.data);
            c_cfg.prvtkey_len = key_nb.size;
        } else if (const auto *psa_view = std::get_if<idf_cpp::sec::PsaKeyView>(&*config.server_key)) {
            if (!psa_view->is_valid()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if (auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
                return std::unexpected(psa_st.error().to_error());
            }
            st->key_cfg.source = ESP_KEY_SOURCE_PSA;
            st->key_cfg.psa.key_id = psa_view->id().raw();
            c_cfg.server_key = &st->key_cfg;
        } else if (const auto *ecdsa_ref =
                       std::get_if<tls::EcdsaEfuseKeyRef>(&*config.server_key)) {
            if constexpr (!tls::caps::kHasEcdsaPeripheral) {
                (void)ecdsa_ref;
                return std::unexpected(core::Error::not_supported());
            } else {
                c_cfg.use_ecdsa_peripheral = true;
                c_cfg.ecdsa_key_efuse_blk = ecdsa_ref->efuse_blk();
                c_cfg.ecdsa_key_efuse_blk_high = ecdsa_ref->efuse_blk_high();
                if (ecdsa_ref->curve() == tls::EcdsaCurve::Secp384r1) {
#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && (SOC_ECDSA_SUPPORT_CURVE_P384)
                    c_cfg.ecdsa_curve = ESP_TLS_ECDSA_CURVE_SECP384R1;
#else
                    return std::unexpected(core::Error::not_supported());
#endif
                } else {
                    c_cfg.ecdsa_curve = ESP_TLS_ECDSA_CURVE_SECP256R1;
                }
            }
        }

        IDF_CPP_RETURN_IF_ERROR(copy_alpn_protocols(config.alpn_protocols, st->alpn_char_buf,
                                                st->alpn_ptrs, c_cfg.alpn_protos));
        IDF_CPP_RETURN_IF_ERROR(copy_ciphersuites(config.ciphersuites, st->ciphersuites_buf,
                                              c_cfg.ciphersuites_list));

        if (static_cast<bool>(on_session)) {
            st->session_cb = std::move(on_session);
            st->ssl_userdata = config.ssl_userdata;
            const auto lease = session_cb_registry().acquire(st.get());
            if (lease.trampoline == nullptr) {
                return std::unexpected(core::Error::no_mem());
            }
            st->session_cb_slot = lease.index;
            c_cfg.user_cb = lease.trampoline;
        }
    }

    httpd_handle_t raw = nullptr;
    const esp_err_t err = httpd_ssl_start(&raw, &c_cfg);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    st->handle = raw;
    return HttpsServer{st.release()};
}

HttpServerView HttpsServer::view() const noexcept {
    const detail::HttpsServerStorage *st = storage_.get();
    return HttpServerView{st != nullptr ? st->handle : nullptr};
}

httpd_handle_t HttpsServer::native_handle() const noexcept {
    return view().native_handle();
}

bool HttpsServer::is_valid() const noexcept {
    const detail::HttpsServerStorage *st = storage_.get();
    return st != nullptr && st->handle != nullptr;
}

core::Status HttpsServer::stop() noexcept {
    detail::HttpsServerStorage *st = storage_.get();
    if (st == nullptr || st->handle == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const httpd_handle_t raw = std::exchange(st->handle, nullptr);
    const esp_err_t err = httpd_ssl_stop(raw);
    if (err == ESP_OK) {
        detail::purge_server_callbacks(raw);
    }
    storage_.reset();
    return core::make_status(err);
}

} // namespace idf_cpp::http
