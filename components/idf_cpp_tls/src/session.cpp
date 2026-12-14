#include "idf_cpp/tls/session.hpp"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>
#include <variant>

#include "esp_key_config.h"
#include "esp_tls.h"
#if defined(CONFIG_ESP_TLS_CUSTOM_STACK) && (CONFIG_ESP_TLS_CUSTOM_STACK)
#include "esp_tls_custom_stack.h"
#endif
#include "http_parser.h"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/sec/zeroize.hpp"
#include "lwip/sockets.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"
#include <unistd.h>

namespace idf_cpp::tls {

// Parity assertions vs esp_tls.h (AUD-L3L4-003)
static_assert(std::to_underlying(TlsVersion::Any) == ESP_TLS_VER_ANY);
static_assert(std::to_underlying(TlsVersion::Tls1_2) == ESP_TLS_VER_TLS_1_2);
static_assert(std::to_underlying(TlsVersion::Tls1_3) == ESP_TLS_VER_TLS_1_3);

static_assert(std::to_underlying(AddrFamily::Unspecified) == ESP_TLS_AF_UNSPEC);
static_assert(std::to_underlying(AddrFamily::Ipv4) == ESP_TLS_AF_INET);
static_assert(std::to_underlying(AddrFamily::Ipv6) == ESP_TLS_AF_INET6);

static_assert(std::to_underlying(DynamicBufferStrategy::RxStatic) == ESP_TLS_DYN_BUF_RX_STATIC);

static_assert(std::to_underlying(TlsConnState::Init) == ESP_TLS_INIT);
static_assert(std::to_underlying(TlsConnState::Connecting) == ESP_TLS_CONNECTING);
static_assert(std::to_underlying(TlsConnState::Handshake) == ESP_TLS_HANDSHAKE);
static_assert(std::to_underlying(TlsConnState::Fail) == ESP_TLS_FAIL);
static_assert(std::to_underlying(TlsConnState::Done) == ESP_TLS_DONE);

static_assert(std::to_underlying(EcdsaCurve::Secp256r1) == ESP_TLS_ECDSA_CURVE_SECP256R1);
#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && (SOC_ECDSA_SUPPORT_CURVE_P384)
static_assert(std::to_underlying(EcdsaCurve::Secp384r1) == ESP_TLS_ECDSA_CURVE_SECP384R1);
#endif

namespace detail {

TlsLastError capture_tls_last_error(esp_tls_t* tls,
                                    esp_err_t fallback_err,
                                    bool enforce_non_ok) noexcept;
void acquire_global_ca_session() noexcept;
void release_global_ca_session() noexcept;

struct SessionStorageAccess {
    static const ClientSessionTicketStorage* ticket_storage(
        const ClientSessionTicket& ticket) noexcept {
        return ticket.handle_.get();
    }
    static const ServerTicketStorage* ticket_storage(
        const ServerSessionTicketContext& ctx) noexcept {
        return ctx.handle_.get();
    }
};

} // namespace detail

struct ClientSessionTicketStorage {
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    esp_tls_client_session_t* raw_ticket{nullptr};
#else
    void* raw_ticket{nullptr};
#endif
};

struct ServerTicketStorage {
#if defined(CONFIG_ESP_TLS_SERVER_SESSION_TICKETS) && (CONFIG_ESP_TLS_SERVER_SESSION_TICKETS)
    esp_tls_server_session_ticket_ctx_t* raw_ticket_ctx{nullptr};
#else
    void* raw_ticket_ctx{nullptr};
#endif
};

struct ClientSessionStorage {
    ClientSessionStorage() noexcept = default;
    ClientSessionStorage(const ClientSessionStorage&) = delete;
    ClientSessionStorage& operator=(const ClientSessionStorage&) = delete;
    ClientSessionStorage(ClientSessionStorage&&) = delete;
    ClientSessionStorage& operator=(ClientSessionStorage&&) = delete;
    ~ClientSessionStorage() noexcept {
        if (uses_global_ca_store) {
            detail::release_global_ca_session();
            uses_global_ca_store = false;
        }
    }

    esp_tls_t* tls{nullptr};
    bool uses_global_ca_store{false};
    std::uint16_t port{0U};
    std::size_t host_len{0U};
    esp_tls_cfg_t cfg{};

    std::unique_ptr<char[]> host_buf{};
    std::unique_ptr<char[]> common_name_buf{};
    std::unique_ptr<char[]> alpn_char_buf{};
    std::unique_ptr<const char*[]> alpn_ptrs{};
    std::unique_ptr<int[]> ciphersuites_buf{};
    tls_keep_alive_cfg_t keep_alive_cfg{};
#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION) && (CONFIG_ESP_TLS_PSK_VERIFICATION)
    psk_hint_key_t psk_cfg{};
#endif
    std::unique_ptr<char[]> psk_hint_buf{};
    idf_cpp::sec::ZeroizedVector<std::uint8_t> psk_key_buf{};
    struct ifreq ifreq_cfg{};
    esp_key_config_t key_cfg{};
    idf_cpp::sec::ZeroizedVector<char> key_password_buf{};
    idf_cpp::sec::RsaDsDataContext pinned_ds_ctx{};
};

struct ServerSessionStorage {
    esp_tls_t* tls{nullptr};
    esp_tls_cfg_server_t cfg{};

    std::unique_ptr<char[]> alpn_char_buf{};
    std::unique_ptr<const char*[]> alpn_ptrs{};
    std::unique_ptr<int[]> ciphersuites_buf{};
#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION) && (CONFIG_ESP_TLS_PSK_VERIFICATION)
    psk_hint_key_t psk_cfg{};
#endif
    std::unique_ptr<char[]> psk_hint_buf{};
    idf_cpp::sec::ZeroizedVector<std::uint8_t> psk_key_buf{};
    esp_key_config_t key_cfg{};
    idf_cpp::sec::ZeroizedVector<char> key_password_buf{};
};

namespace {

[[nodiscard]] TlsLastError make_err(esp_err_t code) noexcept {
    return TlsLastError{
        .esp_err = (code != ESP_OK) ? code : ESP_FAIL,
        .tls_stack_err = 0,
        .cert_verify_flags = 0,
        .sock_errno = 0,
        .source = TlsErrorType::Esp,
    };
}

[[nodiscard]] bool ascii_iequals(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (std::size_t i = 0U; i < lhs.size(); ++i) {
        auto to_lower = [](char ch) noexcept -> char {
            return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : ch;
        };
        if (to_lower(lhs[i]) != to_lower(rhs[i])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] core::Status copy_alpn_protocols(
    std::span<const core::zstring_view> protos,
    std::unique_ptr<char[]>& out_chars,
    std::unique_ptr<const char*[]>& out_ptrs,
    const char**& cfg_slot) noexcept {
    if (protos.empty()) {
        return {};
    }
    if (!caps::kAlpnEnabled && caps::kUsingMbedtls) {
        return std::unexpected(core::Error::not_supported());
    }
    std::size_t total_chars = 0U;
    for (const core::zstring_view p : protos) {
        if (p.empty()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (p.size() + 1U > std::numeric_limits<std::size_t>::max() - total_chars) {
            return std::unexpected(core::Error::invalid_size());
        }
        total_chars += p.size() + 1U;
    }

    std::unique_ptr<char[]> chars(new (std::nothrow) char[total_chars]);
    std::unique_ptr<const char*[]> ptrs(new (std::nothrow) const char*[protos.size() + 1U]);
    if (!chars || !ptrs) {
        return std::unexpected(core::Error::no_mem());
    }

    std::size_t offset = 0U;
    for (std::size_t i = 0U; i < protos.size(); ++i) {
        const std::size_t bytes = protos[i].size() + 1U;
        std::memcpy(chars.get() + offset, protos[i].c_str(), bytes);
        ptrs[i] = chars.get() + offset;
        offset += bytes;
    }
    ptrs[protos.size()] = nullptr;

    out_chars = std::move(chars);
    out_ptrs = std::move(ptrs);
    cfg_slot = out_ptrs.get();
    return {};
}

[[nodiscard]] core::Status copy_ciphersuites(std::span<const int> suites,
                                             std::unique_ptr<int[]>& out_buf,
                                             const int*& cfg_slot) noexcept {
    if (suites.empty()) {
        return {};
    }
    for (const int id : suites) {
        if (id == 0) {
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

[[nodiscard]] core::Status copy_cstr(std::string_view src,
                                     std::unique_ptr<char[]>& out_buf) noexcept {
    std::unique_ptr<char[]> buf(new (std::nothrow) char[src.size() + 1U]);
    if (!buf) {
        return std::unexpected(core::Error::no_mem());
    }
    if (!src.empty()) {
        std::memcpy(buf.get(), src.data(), src.size());
    }
    buf[src.size()] = '\0';
    out_buf = std::move(buf);
    return {};
}

[[nodiscard]] core::Status copy_password(std::optional<core::zstring_view> pwd,
                                         idf_cpp::sec::ZeroizedVector<char>& out_buf,
                                         const unsigned char*& out_ptr,
                                         unsigned int& out_len) noexcept {
    if (!pwd.has_value()) {
        out_ptr = nullptr;
        out_len = 0U;
        return {};
    }
    if (pwd->size() > std::numeric_limits<unsigned int>::max()) {
        return std::unexpected(core::Error::invalid_size());
    }
    const std::span<const char> raw_span{pwd->c_str(), pwd->size() + 1U};
    IDF_CPP_RETURN_IF_ERROR(out_buf.assign(raw_span));
    out_ptr = reinterpret_cast<const unsigned char*>(out_buf.data());
    out_len = static_cast<unsigned int>(pwd->size());
    return {};
}

template <typename CfgT>
[[nodiscard]] core::Status populate_psk(const PskCredential& psk,
                                        CfgT& storage) noexcept {
    if constexpr (!caps::kPskVerificationEnabled) {
        (void)psk;
        (void)storage;
        return std::unexpected(core::Error::not_supported());
    } else {
        if (psk.hint.empty() || psk.key.empty() || psk.key.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        IDF_CPP_RETURN_IF_ERROR(copy_cstr(psk.hint.view(), storage.psk_hint_buf));
        const auto byte_span = std::span<const std::uint8_t>{
            reinterpret_cast<const std::uint8_t*>(psk.key.data()), psk.key.size()};
        IDF_CPP_RETURN_IF_ERROR(storage.psk_key_buf.assign(byte_span));

        storage.psk_cfg.hint = storage.psk_hint_buf.get();
        storage.psk_cfg.key = storage.psk_key_buf.data();
        storage.psk_cfg.key_size = storage.psk_key_buf.size();
        storage.cfg.psk_hint_key = &storage.psk_cfg;
        return {};
    }
}

[[nodiscard]] core::Status validate_tls_version(TlsVersion ver,
                                                esp_tls_proto_ver_t& out_ver) noexcept {
    switch (ver) {
    case TlsVersion::Any:
        out_ver = ESP_TLS_VER_ANY;
        return {};
    case TlsVersion::Tls1_2:
        out_ver = ESP_TLS_VER_TLS_1_2;
        return {};
    case TlsVersion::Tls1_3:
        if (!caps::kTls13Enabled) {
            return std::unexpected(core::Error::not_supported());
        }
        out_ver = ESP_TLS_VER_TLS_1_3;
        return {};
    }
    return std::unexpected(core::Error::invalid_arg());
}

[[nodiscard]] core::Status validate_addr_family(AddrFamily af,
                                                esp_tls_addr_family_t& out_af) noexcept {
    switch (af) {
    case AddrFamily::Unspecified:
        out_af = ESP_TLS_AF_UNSPEC;
        return {};
    case AddrFamily::Ipv4:
        out_af = ESP_TLS_AF_INET;
        return {};
    case AddrFamily::Ipv6:
        out_af = ESP_TLS_AF_INET6;
        return {};
    }
    return std::unexpected(core::Error::invalid_arg());
}

[[nodiscard]] core::Status apply_private_key(const PrivateKeyCredential& cred,
                                             esp_key_config_t& out_key_cfg,
                                             idf_cpp::sec::ZeroizedVector<char>& out_pwd_buf,
                                             const unsigned char*& out_key_buf,
                                             unsigned int& out_key_bytes,
                                             const unsigned char*& out_pwd_ptr,
                                             unsigned int& out_pwd_len,
                                             const esp_key_config_t*& out_unified_key,
                                             bool& out_use_ecdsa,
                                             std::uint8_t& out_ecdsa_blk,
                                             std::uint8_t& out_ecdsa_blk_high,
                                             esp_tls_ecdsa_curve_t& out_ecdsa_curve) noexcept {
    if (const auto* pem_or_der = std::get_if<PemOrDerPrivateKey>(&cred)) {
        const NativeBufferView nb = to_native_buffer(pem_or_der->key);
        if (nb.data == nullptr || nb.size == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (nb.size > std::numeric_limits<unsigned int>::max()) {
            return std::unexpected(core::Error::invalid_size());
        }
        out_key_buf = reinterpret_cast<const unsigned char*>(nb.data);
        out_key_bytes = static_cast<unsigned int>(nb.size);
        IDF_CPP_RETURN_IF_ERROR(copy_password(pem_or_der->password, out_pwd_buf, out_pwd_ptr, out_pwd_len));
        return {};
    }

    if (const auto* psa_view = std::get_if<idf_cpp::sec::PsaKeyView>(&cred)) {
        if (!psa_view->is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
            return std::unexpected(psa_st.error().to_error());
        }
        out_key_cfg.source = ESP_KEY_SOURCE_PSA;
        out_key_cfg.psa.key_id = psa_view->id().raw();
        out_unified_key = &out_key_cfg;
        return {};
    }

    if (const auto* ecdsa_ref = std::get_if<EcdsaEfuseKeyRef>(&cred)) {
        if constexpr (!caps::kHasEcdsaPeripheral) {
            (void)ecdsa_ref;
            return std::unexpected(core::Error::not_supported());
        } else {
            out_use_ecdsa = true;
            out_ecdsa_blk = ecdsa_ref->efuse_blk();
            out_ecdsa_blk_high = ecdsa_ref->efuse_blk_high();
            if (ecdsa_ref->curve() == EcdsaCurve::Secp384r1) {
#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && (SOC_ECDSA_SUPPORT_CURVE_P384)
                out_ecdsa_curve = ESP_TLS_ECDSA_CURVE_SECP384R1;
#else
                return std::unexpected(core::Error::not_supported());
#endif
            } else {
                out_ecdsa_curve = ESP_TLS_ECDSA_CURVE_SECP256R1;
            }
            return {};
        }
    }

    return std::unexpected(core::Error::invalid_arg());
}

[[nodiscard]] core::Status populate_client_storage(std::string_view host,
                                                   std::uint16_t port,
                                                   const TlsConfig& cfg,
                                                   bool force_non_block,
                                                   ClientSessionStorage& st) noexcept {
    if (host.empty() || host.data() == nullptr || port == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (host.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected(core::Error::invalid_size());
    }
    if (cfg.timeout.count() < 0 || cfg.timeout.count() > std::numeric_limits<int>::max()) {
        return std::unexpected(core::Error::invalid_arg());
    }

    esp_tls_addr_family_t af = ESP_TLS_AF_UNSPEC;
    IDF_CPP_RETURN_IF_ERROR(validate_addr_family(cfg.addr_family, af));

    if (cfg.keep_alive.has_value() && cfg.keep_alive->enabled) {
        if (cfg.keep_alive->idle.count() < 0 ||
            cfg.keep_alive->idle.count() > std::numeric_limits<int>::max() ||
            cfg.keep_alive->interval.count() < 0 ||
            cfg.keep_alive->interval.count() > std::numeric_limits<int>::max() ||
            cfg.keep_alive->retry_count < 0) {
            return std::unexpected(core::Error::invalid_arg());
        }
    }

    if (cfg.interface_name.has_value()) {
        if (cfg.interface_name->empty() ||
            cfg.interface_name->size() >= sizeof(st.ifreq_cfg.ifr_name)) {
            return std::unexpected(core::Error::invalid_size());
        }
    }

    if (cfg.plain_tcp) {
        if (cfg.ca_cert.has_value() || cfg.client_cert.has_value() || cfg.client_key.has_value() ||
            cfg.use_global_ca_store || cfg.use_crt_bundle || cfg.common_name.has_value() ||
            cfg.skip_common_name || cfg.psk.has_value() || cfg.ds_data.has_value() ||
            !cfg.alpn_protocols.empty() || cfg.client_session != nullptr ||
            !cfg.ciphersuites.empty() || cfg.tls_version != TlsVersion::Any ||
            cfg.dyn_buf_strategy.has_value()) {
            return std::unexpected(core::Error::invalid_arg());
        }
    } else {
        esp_tls_proto_ver_t proto_ver = ESP_TLS_VER_ANY;
        IDF_CPP_RETURN_IF_ERROR(validate_tls_version(cfg.tls_version, proto_ver));
        st.cfg.tls_version = proto_ver;

        const int anchor_count = static_cast<int>(cfg.use_crt_bundle) +
                                 static_cast<int>(cfg.use_global_ca_store) +
                                 static_cast<int>(cfg.ca_cert.has_value()) +
                                 static_cast<int>(cfg.psk.has_value());
        if (anchor_count > 1) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (cfg.skip_common_name && cfg.common_name.has_value()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (cfg.common_name.has_value() && cfg.common_name->empty()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (cfg.client_key.has_value() && cfg.ds_data.has_value()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const bool has_client_priv = cfg.client_key.has_value() || cfg.ds_data.has_value();
        if (cfg.client_cert.has_value() != has_client_priv) {
            return std::unexpected(core::Error::invalid_arg());
        }

        if (cfg.use_crt_bundle) {
            const CrtBundle::AttachFn attach = CrtBundle::native_attach_fn();
            if (!caps::kCrtBundleEnabled || attach == nullptr) {
                return std::unexpected(core::Error::not_supported());
            }
            st.cfg.crt_bundle_attach = attach;
        }
        if (cfg.use_global_ca_store) {
            st.cfg.use_global_ca_store = true;
            st.uses_global_ca_store = true;
            detail::acquire_global_ca_session();
        }
        if (cfg.ca_cert.has_value()) {
            const NativeBufferView ca_nb = to_native_buffer(*cfg.ca_cert);
            if (ca_nb.data == nullptr || ca_nb.size == 0U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if (ca_nb.size > std::numeric_limits<unsigned int>::max()) {
                return std::unexpected(core::Error::invalid_size());
            }
            st.cfg.cacert_buf = reinterpret_cast<const unsigned char*>(ca_nb.data);
            st.cfg.cacert_bytes = static_cast<unsigned int>(ca_nb.size);
        }
        if (cfg.psk.has_value()) {
            IDF_CPP_RETURN_IF_ERROR(populate_psk(*cfg.psk, st));
        }

        if (cfg.client_cert.has_value()) {
            const NativeBufferView cert_nb = to_native_buffer(*cfg.client_cert);
            if (cert_nb.data == nullptr || cert_nb.size == 0U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            if (cert_nb.size > std::numeric_limits<unsigned int>::max()) {
                return std::unexpected(core::Error::invalid_size());
            }
            st.cfg.clientcert_buf = reinterpret_cast<const unsigned char*>(cert_nb.data);
            st.cfg.clientcert_bytes = static_cast<unsigned int>(cert_nb.size);
        }

        if (cfg.client_key.has_value()) {
            IDF_CPP_RETURN_IF_ERROR(apply_private_key(*cfg.client_key,
                                                  st.key_cfg,
                                                  st.key_password_buf,
                                                  st.cfg.clientkey_buf,
                                                  st.cfg.clientkey_bytes,
                                                  st.cfg.clientkey_password,
                                                  st.cfg.clientkey_password_len,
                                                  st.cfg.client_key,
                                                  st.cfg.use_ecdsa_peripheral,
                                                  st.cfg.ecdsa_key_efuse_blk,
                                                  st.cfg.ecdsa_key_efuse_blk_high,
                                                  st.cfg.ecdsa_curve));
        }

        if (cfg.ds_data.has_value()) {
            if constexpr (!caps::kHasDigSign || !caps::kUseDsPeripheral) {
                return std::unexpected(core::Error::not_supported());
            } else {
                if (!cfg.ds_data->is_valid()) {
                    return std::unexpected(core::Error::invalid_arg());
                }
                if (auto psa_st = idf_cpp::sec::ensure_psa_initialized(); !psa_st.has_value()) {
                    return std::unexpected(psa_st.error().to_error());
                }
                st.pinned_ds_ctx = cfg.ds_data->context();
                const void* ds_ptr = st.pinned_ds_ctx.native_ds_data_ctx();
                if (ds_ptr == nullptr) {
                    return std::unexpected(core::Error::not_supported());
                }
                st.cfg.ds_data = const_cast<void*>(ds_ptr);
            }
        }

        if (cfg.common_name.has_value()) {
            IDF_CPP_RETURN_IF_ERROR(copy_cstr(cfg.common_name->view(), st.common_name_buf));
            st.cfg.common_name = st.common_name_buf.get();
        }
        st.cfg.skip_common_name = cfg.skip_common_name;

        IDF_CPP_RETURN_IF_ERROR(
            copy_alpn_protocols(cfg.alpn_protocols, st.alpn_char_buf, st.alpn_ptrs, st.cfg.alpn_protos));
        IDF_CPP_RETURN_IF_ERROR(
            copy_ciphersuites(cfg.ciphersuites, st.ciphersuites_buf, st.cfg.ciphersuites_list));

        if (cfg.client_session != nullptr) {
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
            const ClientSessionTicketStorage* ticket_st =
                detail::SessionStorageAccess::ticket_storage(*cfg.client_session);
            if (ticket_st == nullptr || ticket_st->raw_ticket == nullptr) {
                return std::unexpected(core::Error::invalid_arg());
            }
            st.cfg.client_session = ticket_st->raw_ticket;
#else
            return std::unexpected(core::Error::not_supported());
#endif
        }

        if (cfg.dyn_buf_strategy.has_value()) {
#if defined(CONFIG_MBEDTLS_DYNAMIC_BUFFER) && (CONFIG_MBEDTLS_DYNAMIC_BUFFER)
            if (*cfg.dyn_buf_strategy != DynamicBufferStrategy::RxStatic) {
                return std::unexpected(core::Error::invalid_arg());
            }
            st.cfg.esp_tls_dyn_buf_strategy = ESP_TLS_DYN_BUF_RX_STATIC;
#else
            return std::unexpected(core::Error::not_supported());
#endif
        }
    }

    IDF_CPP_RETURN_IF_ERROR(copy_cstr(host, st.host_buf));
    st.host_len = host.size();
    st.port = port;
    st.cfg.non_block = force_non_block ? true : cfg.non_block;
    st.cfg.timeout_ms = static_cast<int>(cfg.timeout.count());
    st.cfg.is_plain_tcp = cfg.plain_tcp;
    st.cfg.addr_family = af;

    if (cfg.keep_alive.has_value() && cfg.keep_alive->enabled) {
        st.keep_alive_cfg.keep_alive_enable = true;
        st.keep_alive_cfg.keep_alive_idle = static_cast<int>(cfg.keep_alive->idle.count());
        st.keep_alive_cfg.keep_alive_interval = static_cast<int>(cfg.keep_alive->interval.count());
        st.keep_alive_cfg.keep_alive_count = cfg.keep_alive->retry_count;
        st.cfg.keep_alive_cfg = &st.keep_alive_cfg;
    }

    if (cfg.interface_name.has_value()) {
        std::memcpy(st.ifreq_cfg.ifr_name,
                    cfg.interface_name->c_str(),
                    cfg.interface_name->size() + 1U);
        st.cfg.if_name = &st.ifreq_cfg;
    }

    return {};
}

[[nodiscard]] core::Status populate_server_storage(const TlsServerConfig& cfg,
                                                   int sockfd,
                                                   ServerSessionStorage& st) noexcept {
    if (sockfd < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (cfg.handshake_timeout.count() < 0 ||
        cfg.handshake_timeout.count() >
            static_cast<std::int64_t>(std::numeric_limits<std::uint32_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (cfg.client_cert_authmode_optional && !cfg.client_ca_cert.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (cfg.client_cert_authmode_optional && !caps::kServerMinAuthOptionalEnabled &&
        !caps::kCustomStackEnabled) {
        return std::unexpected(core::Error::not_supported());
    }
    if (cfg.server_cert.has_value() != cfg.server_key.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (cfg.server_cert.has_value() && cfg.psk.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (!cfg.server_cert.has_value() && !cfg.psk.has_value()) {
        return std::unexpected(core::Error::invalid_arg());
    }

    esp_tls_proto_ver_t proto_ver = ESP_TLS_VER_ANY;
    IDF_CPP_RETURN_IF_ERROR(validate_tls_version(cfg.tls_version, proto_ver));
    st.cfg.tls_version = proto_ver;

    IDF_CPP_RETURN_IF_ERROR(
        copy_alpn_protocols(cfg.alpn_protocols, st.alpn_char_buf, st.alpn_ptrs, st.cfg.alpn_protos));
    IDF_CPP_RETURN_IF_ERROR(
        copy_ciphersuites(cfg.ciphersuites, st.ciphersuites_buf, st.cfg.ciphersuites_list));

    if (cfg.client_ca_cert.has_value()) {
        const NativeBufferView ca_nb = to_native_buffer(*cfg.client_ca_cert);
        if (ca_nb.data == nullptr || ca_nb.size == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (ca_nb.size > std::numeric_limits<unsigned int>::max()) {
            return std::unexpected(core::Error::invalid_size());
        }
        st.cfg.cacert_buf = reinterpret_cast<const unsigned char*>(ca_nb.data);
        st.cfg.cacert_bytes = static_cast<unsigned int>(ca_nb.size);
    }

#if defined(CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL) && \
    (CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL)
    st.cfg.client_cert_authmode_optional = cfg.client_cert_authmode_optional;
#endif

    if (cfg.server_cert.has_value()) {
        const NativeBufferView cert_nb = to_native_buffer(*cfg.server_cert);
        if (cert_nb.data == nullptr || cert_nb.size == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (cert_nb.size > std::numeric_limits<unsigned int>::max()) {
            return std::unexpected(core::Error::invalid_size());
        }
        st.cfg.servercert_buf = reinterpret_cast<const unsigned char*>(cert_nb.data);
        st.cfg.servercert_bytes = static_cast<unsigned int>(cert_nb.size);
    }

    if (cfg.server_key.has_value()) {
        IDF_CPP_RETURN_IF_ERROR(apply_private_key(*cfg.server_key,
                                              st.key_cfg,
                                              st.key_password_buf,
                                              st.cfg.serverkey_buf,
                                              st.cfg.serverkey_bytes,
                                              st.cfg.serverkey_password,
                                              st.cfg.serverkey_password_len,
                                              st.cfg.server_key,
                                              st.cfg.use_ecdsa_peripheral,
                                              st.cfg.ecdsa_key_efuse_blk,
                                              st.cfg.ecdsa_key_efuse_blk_high,
                                              st.cfg.ecdsa_curve));
    }

    if (cfg.psk.has_value()) {
        IDF_CPP_RETURN_IF_ERROR(populate_psk(*cfg.psk, st));
    }

    if (cfg.session_tickets != nullptr) {
#if defined(CONFIG_ESP_TLS_SERVER_SESSION_TICKETS) && (CONFIG_ESP_TLS_SERVER_SESSION_TICKETS)
        const ServerTicketStorage* ticket_st =
            detail::SessionStorageAccess::ticket_storage(*cfg.session_tickets);
        if (ticket_st == nullptr || ticket_st->raw_ticket_ctx == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        st.cfg.ticket_ctx = ticket_st->raw_ticket_ctx;
#else
        return std::unexpected(core::Error::not_supported());
#endif
    }

    st.cfg.tls_handshake_timeout_ms = static_cast<std::uint32_t>(cfg.handshake_timeout.count());
    st.cfg.userdata = cfg.user_data;
    return {};
}

[[nodiscard]] core::Result<std::pair<std::string_view, std::uint16_t>> parse_http_url(
    std::string_view url) noexcept {
    if (url.empty() || url.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    struct http_parser_url u {};
    http_parser_url_init(&u);
    if (http_parser_parse_url(url.data(), url.size(), 0, &u) != 0) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if ((u.field_set & (1U << UF_HOST)) == 0U || u.field_data[UF_HOST].len == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const std::string_view host = url.substr(u.field_data[UF_HOST].off, u.field_data[UF_HOST].len);
    std::uint16_t port = 0U;
    if ((u.field_set & (1U << UF_PORT)) != 0U) {
        port = u.port;
    } else if ((u.field_set & (1U << UF_SCHEMA)) != 0U) {
        const std::string_view schema =
            url.substr(u.field_data[UF_SCHEMA].off, u.field_data[UF_SCHEMA].len);
        if (ascii_iequals(schema, "http")) {
            port = 80U;
        } else if (ascii_iequals(schema, "https")) {
            port = 443U;
        }
    }
    if (port == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return std::pair<std::string_view, std::uint16_t>{host, port};
}

[[nodiscard]] TlsResult<IoResult> read_impl(esp_tls_t* tls, std::span<std::byte> buf) noexcept {
    if (tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_INVALID_STATE));
    }
    if (buf.empty() || buf.data() == nullptr) {
        return std::unexpected(make_err(ESP_ERR_INVALID_ARG));
    }
    if (buf.size() > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())) {
        return std::unexpected(make_err(ESP_ERR_INVALID_SIZE));
    }

    const ssize_t ret = esp_tls_conn_read(tls, buf.data(), buf.size());
    if (ret == 0) {
        return IoResult{.status = IoStatus::Eof, .bytes = 0U};
    }
    if (ret > 0) {
        // Guard against positive ESP_ERR_* values returned by TLS 1.3 NewSessionTicket error paths.
        if (ret > static_cast<ssize_t>(buf.size())) {
            return std::unexpected(
                detail::capture_tls_last_error(tls, static_cast<esp_err_t>(ret), true));
        }
        return IoResult{.status = IoStatus::Ok, .bytes = static_cast<std::size_t>(ret)};
    }
    if (ret == ESP_TLS_ERR_SSL_WANT_READ) {
        return IoResult{.status = IoStatus::WantRead, .bytes = 0U};
    }
    if (ret == ESP_TLS_ERR_SSL_WANT_WRITE) {
        return IoResult{.status = IoStatus::WantWrite, .bytes = 0U};
    }
    if (ret == ESP_TLS_ERR_SSL_TIMEOUT) {
        return IoResult{.status = IoStatus::Timeout, .bytes = 0U};
    }
    return std::unexpected(detail::capture_tls_last_error(tls, ESP_FAIL, true));
}

[[nodiscard]] TlsResult<IoResult> write_impl(esp_tls_t* tls,
                                             std::span<const std::byte> data) noexcept {
    if (tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_INVALID_STATE));
    }
    if (data.empty()) {
        return IoResult{.status = IoStatus::Ok, .bytes = 0U};
    }
    if (data.data() == nullptr) {
        return std::unexpected(make_err(ESP_ERR_INVALID_ARG));
    }

    const std::size_t max_chunk =
        static_cast<std::size_t>(std::numeric_limits<ssize_t>::max());
    const std::size_t chunk_len = data.size() < max_chunk ? data.size() : max_chunk;
    const ssize_t ret = esp_tls_conn_write(tls, data.data(), chunk_len);
    if (ret >= 0) {
        return IoResult{.status = IoStatus::Ok, .bytes = static_cast<std::size_t>(ret)};
    }
    if (ret == ESP_TLS_ERR_SSL_WANT_READ) {
        return IoResult{.status = IoStatus::WantRead, .bytes = 0U};
    }
    if (ret == ESP_TLS_ERR_SSL_WANT_WRITE) {
        return IoResult{.status = IoStatus::WantWrite, .bytes = 0U};
    }
    if (ret == ESP_TLS_ERR_SSL_TIMEOUT) {
        return IoResult{.status = IoStatus::Timeout, .bytes = 0U};
    }
    return std::unexpected(detail::capture_tls_last_error(tls, ESP_FAIL, true));
}

[[nodiscard]] TlsResult<std::size_t> write_all_impl(esp_tls_t* tls,
                                                    std::span<const std::byte> data) noexcept {
    if (tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_INVALID_STATE));
    }
    if (data.empty()) {
        return 0U;
    }
    if (data.data() == nullptr) {
        return std::unexpected(make_err(ESP_ERR_INVALID_ARG));
    }

    std::size_t written = 0U;
    while (written < data.size()) {
        auto step = write_impl(tls, data.subspan(written));
        if (!step.has_value()) {
            return std::unexpected(step.error());
        }
        if (step->status == IoStatus::Ok) {
            if (step->bytes == 0U) {
                return std::unexpected(detail::capture_tls_last_error(tls, ESP_FAIL, true));
            }
            written += step->bytes;
        } else if (step->status == IoStatus::Timeout) {
            return std::unexpected(detail::capture_tls_last_error(tls, ESP_ERR_TIMEOUT, true));
        } else {
            return std::unexpected(
                detail::capture_tls_last_error(tls, ESP_ERR_NOT_FINISHED, true));
        }
    }
    return written;
}

[[nodiscard]] core::Result<std::size_t> bytes_available_impl(esp_tls_t* tls) noexcept {
    if (tls == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const ssize_t avail = esp_tls_get_bytes_avail(tls);
    if (avail < 0) {
        return std::unexpected(core::Error::fail());
    }
    return static_cast<std::size_t>(avail);
}

[[nodiscard]] core::Result<int> sock_fd_impl(esp_tls_t* tls) noexcept {
    if (tls == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    int fd = -1;
    IDF_CPP_RETURN_IF_ESP_ERR(esp_tls_get_conn_sockfd(tls, &fd));
    if (fd < 0) {
        return std::unexpected(core::Error::invalid_state());
    }
    return fd;
}

[[nodiscard]] core::Result<TlsConnState> state_impl(esp_tls_t* tls) noexcept {
    if (tls == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    esp_tls_conn_state_t raw_state = ESP_TLS_INIT;
    IDF_CPP_RETURN_IF_ESP_ERR(esp_tls_get_conn_state(tls, &raw_state));
    return static_cast<TlsConnState>(raw_state);
}

[[nodiscard]] core::Result<TlsLastError> take_last_error_impl(esp_tls_t* tls) noexcept {
    if (tls == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return detail::capture_tls_last_error(tls, ESP_OK, false);
}

} // namespace

void SocketFdTraits::destroy(int fd) noexcept {
    if (fd >= 0) {
        (void)::close(fd);
    }
}

void ClientSessionTicketTraits::destroy(ClientSessionTicketStorage* ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    if (ptr->raw_ticket != nullptr) {
        esp_tls_free_client_session(ptr->raw_ticket);
        ptr->raw_ticket = nullptr;
    }
#endif
    delete ptr;
}

void ServerTicketTraits::destroy(ServerTicketStorage* ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
#if defined(CONFIG_ESP_TLS_SERVER_SESSION_TICKETS) && (CONFIG_ESP_TLS_SERVER_SESSION_TICKETS)
    if (ptr->raw_ticket_ctx != nullptr) {
        esp_tls_cfg_server_t tmp{};
        tmp.ticket_ctx = ptr->raw_ticket_ctx;
        esp_tls_cfg_server_session_tickets_free(&tmp);
        std::free(ptr->raw_ticket_ctx);
        ptr->raw_ticket_ctx = nullptr;
    }
#endif
    delete ptr;
}

core::Result<ServerSessionTicketContext> ServerSessionTicketContext::create() noexcept {
#if defined(CONFIG_ESP_TLS_SERVER_SESSION_TICKETS) && (CONFIG_ESP_TLS_SERVER_SESSION_TICKETS)
    auto* storage = new (std::nothrow) ServerTicketStorage{};
    if (storage == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    esp_tls_cfg_server_t tmp{};
    const esp_err_t err = esp_tls_cfg_server_session_tickets_init(&tmp);
    if (err != ESP_OK) {
        // Clear esp_tls.c's dangling pointer on failure without freeing twice.
        tmp.ticket_ctx = nullptr;
        delete storage;
        return std::unexpected(core::Error{err});
    }
    storage->raw_ticket_ctx = tmp.ticket_ctx;
    return ServerSessionTicketContext{storage};
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

void ClientSessionHandleTraits::destroy(ClientSessionStorage* ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
    if (ptr->tls != nullptr) {
        (void)esp_tls_conn_destroy(ptr->tls);
        ptr->tls = nullptr;
    }
    delete ptr;
}

void ServerSessionHandleTraits::destroy(ServerSessionStorage* ptr) noexcept {
    if (ptr == nullptr) {
        return;
    }
    if (ptr->tls != nullptr) {
        esp_tls_server_session_delete(ptr->tls);
        ptr->tls = nullptr;
    }
    delete ptr;
}

TlsResult<TlsClientSession> TlsClientSession::connect_sync(std::string_view host,
                                                           std::uint16_t port,
                                                           const TlsConfig& cfg) noexcept {
    std::unique_ptr<ClientSessionStorage, void (*)(ClientSessionStorage*)> guard(
        new (std::nothrow) ClientSessionStorage{}, &ClientSessionHandleTraits::destroy);
    if (!guard) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }

    if (auto st = populate_client_storage(host, port, cfg, false, *guard); !st.has_value()) {
        return std::unexpected(make_err(st.error().code()));
    }

    guard->tls = esp_tls_init();
    if (guard->tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }

    const int rc = esp_tls_conn_new_sync(guard->host_buf.get(),
                                         static_cast<int>(guard->host_len),
                                         static_cast<int>(guard->port),
                                         &guard->cfg,
                                         guard->tls);
    if (rc != 1) {
        return std::unexpected(detail::capture_tls_last_error(guard->tls, ESP_FAIL, true));
    }
    if (guard->cfg.is_plain_tcp) {
        (void)esp_tls_set_conn_state(guard->tls, ESP_TLS_DONE);
    }

    return TlsClientSession{guard.release()};
}

TlsResult<TlsClientSession> TlsClientSession::connect_http_sync(std::string_view url,
                                                                const TlsConfig& cfg) noexcept {
    const auto parsed = parse_http_url(url);
    if (!parsed.has_value()) {
        return std::unexpected(make_err(parsed.error().code()));
    }
    return connect_sync(parsed->first, parsed->second, cfg);
}

TlsResult<TlsClientSession> TlsClientSession::init_async(std::string_view host,
                                                         std::uint16_t port,
                                                         const TlsConfig& cfg) noexcept {
    std::unique_ptr<ClientSessionStorage, void (*)(ClientSessionStorage*)> guard(
        new (std::nothrow) ClientSessionStorage{}, &ClientSessionHandleTraits::destroy);
    if (!guard) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }

    if (auto st = populate_client_storage(host, port, cfg, true, *guard); !st.has_value()) {
        return std::unexpected(make_err(st.error().code()));
    }

    guard->tls = esp_tls_init();
    if (guard->tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }

    const int rc = esp_tls_conn_new_async(guard->host_buf.get(),
                                          static_cast<int>(guard->host_len),
                                          static_cast<int>(guard->port),
                                          &guard->cfg,
                                          guard->tls);
    if (rc < 0) {
        return std::unexpected(detail::capture_tls_last_error(guard->tls, ESP_FAIL, true));
    }
    if (rc == 1 && guard->cfg.is_plain_tcp) {
        (void)esp_tls_set_conn_state(guard->tls, ESP_TLS_DONE);
    }

    return TlsClientSession{guard.release()};
}

TlsResult<TlsClientSession> TlsClientSession::init_http_async(std::string_view url,
                                                              const TlsConfig& cfg) noexcept {
    const auto parsed = parse_http_url(url);
    if (!parsed.has_value()) {
        return std::unexpected(make_err(parsed.error().code()));
    }
    return init_async(parsed->first, parsed->second, cfg);
}

TlsResult<HandshakeProgress> TlsClientSession::step_async() noexcept {
    if (!handle_.is_valid() || handle_.get()->tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_INVALID_STATE));
    }
    ClientSessionStorage* st = handle_.get();
    esp_tls_conn_state_t conn_state = ESP_TLS_INIT;
    if (esp_tls_get_conn_state(st->tls, &conn_state) == ESP_OK) {
        if (conn_state == ESP_TLS_DONE) {
            return HandshakeProgress::Complete;
        }
        if (conn_state == ESP_TLS_FAIL) {
            return std::unexpected(detail::capture_tls_last_error(st->tls, ESP_FAIL, true));
        }
    }

    const int rc = esp_tls_conn_new_async(st->host_buf.get(),
                                          static_cast<int>(st->host_len),
                                          static_cast<int>(st->port),
                                          &st->cfg,
                                          st->tls);
    if (rc == 1) {
        if (st->cfg.is_plain_tcp) {
            (void)esp_tls_set_conn_state(st->tls, ESP_TLS_DONE);
        }
        return HandshakeProgress::Complete;
    }
    if (rc == 0) {
        return HandshakeProgress::Pending;
    }
    (void)esp_tls_set_conn_state(st->tls, ESP_TLS_FAIL);
    return std::unexpected(detail::capture_tls_last_error(st->tls, ESP_FAIL, true));
}

TlsResult<IoResult> TlsClientSession::read(std::span<std::byte> buf) noexcept {
    return read_impl(handle_.is_valid() ? handle_.get()->tls : nullptr, buf);
}

TlsResult<IoResult> TlsClientSession::write(std::span<const std::byte> data) noexcept {
    return write_impl(handle_.is_valid() ? handle_.get()->tls : nullptr, data);
}

TlsResult<std::size_t> TlsClientSession::write_all(std::span<const std::byte> data) noexcept {
    return write_all_impl(handle_.is_valid() ? handle_.get()->tls : nullptr, data);
}

core::Result<std::size_t> TlsClientSession::bytes_available() const noexcept {
    return bytes_available_impl(handle_.is_valid() ? handle_.get()->tls : nullptr);
}

core::Result<int> TlsClientSession::sock_fd() const noexcept {
    return sock_fd_impl(handle_.is_valid() ? handle_.get()->tls : nullptr);
}

core::Result<TlsConnState> TlsClientSession::state() const noexcept {
    return state_impl(handle_.is_valid() ? handle_.get()->tls : nullptr);
}

core::Result<TlsLastError> TlsClientSession::take_last_error() noexcept {
    return take_last_error_impl(handle_.is_valid() ? handle_.get()->tls : nullptr);
}

core::Result<ClientSessionTicket> TlsClientSession::extract_session_ticket() const noexcept {
    if (!handle_.is_valid() || handle_.get()->tls == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && (CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS)
    esp_tls_client_session_t* raw = esp_tls_get_client_session(handle_.get()->tls);
    if (raw == nullptr) {
        return std::unexpected(core::Error::not_found());
    }
    auto* ticket_storage = new (std::nothrow) ClientSessionTicketStorage{.raw_ticket = raw};
    if (ticket_storage == nullptr) {
        esp_tls_free_client_session(raw);
        return std::unexpected(core::Error::no_mem());
    }
    return ClientSessionTicket{ticket_storage};
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

TlsResult<TlsServerSession> TlsServerSession::create_sync(const TlsServerConfig& cfg,
                                                          int sockfd) noexcept {
    std::unique_ptr<ServerSessionStorage, void (*)(ServerSessionStorage*)> guard(
        new (std::nothrow) ServerSessionStorage{}, &ServerSessionHandleTraits::destroy);
    if (!guard) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }

    if (auto st = populate_server_storage(cfg, sockfd, *guard); !st.has_value()) {
        return std::unexpected(make_err(st.error().code()));
    }

    guard->tls = esp_tls_init();
    if (guard->tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }

#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
    const int rc = esp_tls_server_session_create(&guard->cfg, sockfd, guard->tls);
    if (rc == 0) {
        return TlsServerSession{guard.release()};
    }
    const esp_err_t fallback = (rc > 0) ? static_cast<esp_err_t>(rc) : ESP_FAIL;
    return std::unexpected(detail::capture_tls_last_error(guard->tls, fallback, true));
#elif defined(CONFIG_ESP_TLS_CUSTOM_STACK) && (CONFIG_ESP_TLS_CUSTOM_STACK)
    const int rc = esp_tls_server_session_create(&guard->cfg, sockfd, guard->tls);
    if (rc == 0 || rc == 1) {
        (void)esp_tls_set_conn_state(guard->tls, ESP_TLS_DONE);
        return TlsServerSession{guard.release()};
    }
    const esp_err_t fallback = (rc > 1) ? static_cast<esp_err_t>(rc) : ESP_FAIL;
    return std::unexpected(detail::capture_tls_last_error(guard->tls, fallback, true));
#else
    return std::unexpected(make_err(ESP_ERR_NOT_SUPPORTED));
#endif
}

TlsResult<TlsServerSession> TlsServerSession::init_async(const TlsServerConfig& cfg,
                                                         int sockfd) noexcept {
    std::unique_ptr<ServerSessionStorage, void (*)(ServerSessionStorage*)> guard(
        new (std::nothrow) ServerSessionStorage{}, &ServerSessionHandleTraits::destroy);
    if (!guard) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }

    if (auto st = populate_server_storage(cfg, sockfd, *guard); !st.has_value()) {
        return std::unexpected(make_err(st.error().code()));
    }

    guard->tls = esp_tls_init();
    if (guard->tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }

#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
    const esp_err_t err = esp_tls_server_session_init(&guard->cfg, sockfd, guard->tls);
#elif defined(CONFIG_ESP_TLS_CUSTOM_STACK) && (CONFIG_ESP_TLS_CUSTOM_STACK)
    const esp_err_t err =
        esp_tls_custom_stack_server_session_init(&guard->cfg, sockfd, guard->tls);
#else
    const esp_err_t err = ESP_ERR_NOT_SUPPORTED;
#endif
    if (err != ESP_OK) {
        return std::unexpected(detail::capture_tls_last_error(guard->tls, err, true));
    }

    (void)esp_tls_set_conn_state(guard->tls, ESP_TLS_HANDSHAKE);
    return TlsServerSession{guard.release()};
}

TlsResult<IoStatus> TlsServerSession::continue_async() noexcept {
    if (!handle_.is_valid() || handle_.get()->tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_INVALID_STATE));
    }
    esp_tls_t* tls = handle_.get()->tls;
    esp_tls_conn_state_t conn_state = ESP_TLS_INIT;
    if (esp_tls_get_conn_state(tls, &conn_state) == ESP_OK) {
        if (conn_state == ESP_TLS_DONE) {
            return IoStatus::Ok;
        }
        if (conn_state == ESP_TLS_FAIL) {
            return std::unexpected(detail::capture_tls_last_error(tls, ESP_FAIL, true));
        }
    }

#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
    const int rc = esp_tls_server_session_continue_async(tls);
#elif defined(CONFIG_ESP_TLS_CUSTOM_STACK) && (CONFIG_ESP_TLS_CUSTOM_STACK)
    const int rc = esp_tls_custom_stack_server_session_continue_async(tls);
#else
    const int rc = -1;
#endif
    if (rc == 0) {
        (void)esp_tls_set_conn_state(tls, ESP_TLS_DONE);
        return IoStatus::Ok;
    }
    if (rc == ESP_TLS_ERR_SSL_WANT_READ) {
        return IoStatus::WantRead;
    }
    if (rc == ESP_TLS_ERR_SSL_WANT_WRITE) {
        return IoStatus::WantWrite;
    }
    if (rc == ESP_TLS_ERR_SSL_TIMEOUT) {
        return IoStatus::Timeout;
    }
    const esp_err_t fallback = (rc > 0) ? static_cast<esp_err_t>(rc) : ESP_FAIL;
    (void)esp_tls_set_conn_state(tls, ESP_TLS_FAIL);
    return std::unexpected(detail::capture_tls_last_error(tls, fallback, true));
}

TlsResult<IoResult> TlsServerSession::read(std::span<std::byte> buf) noexcept {
    return read_impl(handle_.is_valid() ? handle_.get()->tls : nullptr, buf);
}

TlsResult<IoResult> TlsServerSession::write(std::span<const std::byte> data) noexcept {
    return write_impl(handle_.is_valid() ? handle_.get()->tls : nullptr, data);
}

TlsResult<std::size_t> TlsServerSession::write_all(std::span<const std::byte> data) noexcept {
    return write_all_impl(handle_.is_valid() ? handle_.get()->tls : nullptr, data);
}

core::Result<std::size_t> TlsServerSession::bytes_available() const noexcept {
    return bytes_available_impl(handle_.is_valid() ? handle_.get()->tls : nullptr);
}

core::Result<int> TlsServerSession::sock_fd() const noexcept {
    return sock_fd_impl(handle_.is_valid() ? handle_.get()->tls : nullptr);
}

core::Result<TlsConnState> TlsServerSession::state() const noexcept {
    return state_impl(handle_.is_valid() ? handle_.get()->tls : nullptr);
}

core::Result<TlsLastError> TlsServerSession::take_last_error() noexcept {
    return take_last_error_impl(handle_.is_valid() ? handle_.get()->tls : nullptr);
}

TlsResult<OwnedSocketFd> plain_tcp_connect(std::string_view host,
                                           std::uint16_t port,
                                           const TlsConfig& cfg) noexcept {
    TlsConfig tcp_cfg = cfg;
    tcp_cfg.plain_tcp = true;
    tcp_cfg.ca_cert.reset();
    tcp_cfg.client_cert.reset();
    tcp_cfg.client_key.reset();
    tcp_cfg.use_global_ca_store = false;
    tcp_cfg.use_crt_bundle = false;
    tcp_cfg.common_name.reset();
    tcp_cfg.skip_common_name = false;
    tcp_cfg.psk.reset();
    tcp_cfg.ds_data.reset();
    tcp_cfg.alpn_protocols = {};
    tcp_cfg.client_session = nullptr;
    tcp_cfg.ciphersuites = {};
    tcp_cfg.tls_version = TlsVersion::Any;
    tcp_cfg.dyn_buf_strategy.reset();

    ClientSessionStorage st{};
    if (auto pop = populate_client_storage(host, port, tcp_cfg, false, st); !pop.has_value()) {
        return std::unexpected(make_err(pop.error().code()));
    }

    esp_tls_t* tmp_tls = esp_tls_init();
    if (tmp_tls == nullptr) {
        return std::unexpected(make_err(ESP_ERR_NO_MEM));
    }
    esp_tls_error_handle_t err_handle = nullptr;
    (void)esp_tls_get_error_handle(tmp_tls, &err_handle);

    int sockfd = -1;
    const esp_err_t err = esp_tls_plain_tcp_connect(st.host_buf.get(),
                                                    static_cast<int>(st.host_len),
                                                    static_cast<int>(st.port),
                                                    &st.cfg,
                                                    err_handle,
                                                    &sockfd);
    if (err != ESP_OK || sockfd < 0) {
        const TlsLastError last = detail::capture_tls_last_error(tmp_tls, err, true);
        (void)esp_tls_conn_destroy(tmp_tls);
        return std::unexpected(last);
    }

    (void)esp_tls_conn_destroy(tmp_tls);
    return OwnedSocketFd{sockfd};
}

std::span<const int> supported_ciphersuites() noexcept {
#if defined(CONFIG_ESP_TLS_USING_MBEDTLS) && (CONFIG_ESP_TLS_USING_MBEDTLS)
    const int* list = esp_tls_get_ciphersuites_list();
#elif defined(CONFIG_ESP_TLS_CUSTOM_STACK) && (CONFIG_ESP_TLS_CUSTOM_STACK)
    const int* list = esp_tls_custom_stack_get_ciphersuites_list();
#else
    const int* list = nullptr;
#endif
    if (list == nullptr) {
        return {};
    }
    std::size_t count = 0U;
    while (list[count] != 0) {
        ++count;
    }
    return std::span<const int>{list, count};
}

} // namespace idf_cpp::tls
