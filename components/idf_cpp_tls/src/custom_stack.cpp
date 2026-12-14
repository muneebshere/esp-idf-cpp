#include "idf_cpp/tls/custom_stack.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <utility>

#include "esp_err.h"
#include "esp_key_config.h"
#include "esp_log.h"
#include "esp_tls.h"
#include "esp_tls_custom_stack.h"
#include "esp_tls_errors.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#pragma GCC diagnostic pop
#include "sdkconfig.h"

namespace idf_cpp::tls {

static_assert(ESP_TLS_STACK_OPS_VERSION == 1);
static_assert(sizeof(esp_tls_stack_ops_t) == 24U * sizeof(void*));

namespace {

portMUX_TYPE g_stack_init_mux = portMUX_INITIALIZER_UNLOCKED;
StaticSemaphore_t g_stack_mutex_buf{};
SemaphoreHandle_t g_stack_mutex{nullptr};

SemaphoreHandle_t stack_mutex() noexcept {
    if (g_stack_mutex == nullptr) {
        portENTER_CRITICAL(&g_stack_init_mux);
        if (g_stack_mutex == nullptr) {
            g_stack_mutex = xSemaphoreCreateMutexStatic(&g_stack_mutex_buf);
        }
        portEXIT_CRITICAL(&g_stack_init_mux);
    }
    return g_stack_mutex;
}

class StackMutexGuard final {
public:
    StackMutexGuard() noexcept : mtx_(stack_mutex()) {
        if (mtx_ != nullptr) {
            (void)xSemaphoreTake(mtx_, portMAX_DELAY);
        }
    }
    ~StackMutexGuard() noexcept {
        if (mtx_ != nullptr) {
            (void)xSemaphoreGive(mtx_);
        }
    }
    StackMutexGuard(const StackMutexGuard&) = delete;
    StackMutexGuard& operator=(const StackMutexGuard&) = delete;

private:
    SemaphoreHandle_t mtx_{nullptr};
};

struct ConnAuxNode {
    esp_tls_t* tls{nullptr};
    void* priv_ctx{nullptr};
    void* ssl_ctx{nullptr};
    ConnAuxNode* next{nullptr};
};

ConnAuxNode* g_aux_head{nullptr};

[[nodiscard]] ConnAuxNode* find_aux_locked(esp_tls_t* tls) noexcept {
    for (ConnAuxNode* cur = g_aux_head; cur != nullptr; cur = cur->next) {
        if (cur->tls == tls) {
            return cur;
        }
    }
    return nullptr;
}

[[nodiscard]] ConnAuxNode* get_or_create_aux_locked(esp_tls_t* tls) noexcept {
    if (ConnAuxNode* existing = find_aux_locked(tls); existing != nullptr) {
        return existing;
    }
    auto* node = new (std::nothrow) ConnAuxNode{.tls = tls, .priv_ctx = nullptr, .ssl_ctx = nullptr, .next = g_aux_head};
    if (node != nullptr) {
        g_aux_head = node;
    }
    return node;
}

void erase_aux(esp_tls_t* tls) noexcept {
    if (tls == nullptr) {
        return;
    }
    const StackMutexGuard lock;
    ConnAuxNode** link = &g_aux_head;
    while (*link != nullptr) {
        if ((*link)->tls == tls) {
            ConnAuxNode* doomed = *link;
            *link = doomed->next;
            delete doomed;
            return;
        }
        link = &(*link)->next;
    }
}

const CustomTlsStackOps* g_active_ops{nullptr};
esp_tls_stack_ops_t g_c_ops{};

[[nodiscard]] CustomConnectionRef wrap_conn(esp_tls_t* tls) noexcept {
    return CustomConnectionRef{reinterpret_cast<CustomConnectionStorage*>(tls)};
}

[[nodiscard]] esp_tls_t* unwrap_conn(CustomConnectionStorage* impl) noexcept {
    return reinterpret_cast<esp_tls_t*>(impl);
}

[[nodiscard]] TlsVersion map_proto_ver(esp_tls_proto_ver_t v) noexcept {
    switch (v) {
    case ESP_TLS_VER_TLS_1_2:
        return TlsVersion::Tls1_2;
    case ESP_TLS_VER_TLS_1_3:
        return TlsVersion::Tls1_3;
    default:
        return TlsVersion::Any;
    }
}

[[nodiscard]] AddrFamily map_addr_family(esp_tls_addr_family_t af) noexcept {
    switch (af) {
    case ESP_TLS_AF_INET:
        return AddrFamily::Ipv4;
    case ESP_TLS_AF_INET6:
        return AddrFamily::Ipv6;
    default:
        return AddrFamily::Unspecified;
    }
}

[[nodiscard]] std::span<const char* const> map_alpn(const char** alpn_protos) noexcept {
    if (alpn_protos == nullptr) {
        return {};
    }
    std::size_t count = 0U;
    while (alpn_protos[count] != nullptr) {
        ++count;
    }
    return std::span<const char* const>{alpn_protos, count};
}

void record_failure_if_empty(esp_tls_t* tls, const TlsLastError& err) noexcept {
    esp_tls_error_handle_t err_handle = nullptr;
    if (tls != nullptr && esp_tls_get_error_handle(tls, &err_handle) == ESP_OK &&
        err_handle != nullptr) {
        if (err_handle->last_error == ESP_OK) {
            err_handle->last_error = err.esp_err != ESP_OK ? err.esp_err : ESP_FAIL;
        }
        if (err_handle->esp_tls_error_code == 0 && err.tls_stack_err != 0) {
            err_handle->esp_tls_error_code = err.tls_stack_err;
        }
        if (err_handle->esp_tls_flags == 0 && err.cert_verify_flags != 0) {
            err_handle->esp_tls_flags = err.cert_verify_flags;
        }
    }
}

esp_err_t tramp_create_ssl_handle(void* user_ctx,
                                  const char* hostname,
                                  size_t hostlen,
                                  const void* cfg,
                                  esp_tls_t* tls,
                                  void* server_params) {
    if (g_active_ops == nullptr || g_active_ops->create_ssl_handle == nullptr) {
        return ESP_ERR_INVALID_STATE;
    }
    const std::string_view host =
        (hostname != nullptr && hostlen > 0U) ? std::string_view{hostname, hostlen} : std::string_view{};
    const CustomClientConfigView client_view =
        (server_params == nullptr)
            ? CustomClientConfigView{static_cast<const CustomClientConfigStorage*>(cfg)}
            : CustomClientConfigView{};
    const CustomServerConfigView server_view =
        (server_params != nullptr)
            ? CustomServerConfigView{static_cast<const CustomServerConfigStorage*>(cfg)}
            : CustomServerConfigView{};
    const core::Status st =
        g_active_ops->create_ssl_handle(user_ctx, host, client_view, server_view, wrap_conn(tls));
    return st.has_value() ? ESP_OK : st.error().code();
}

int tramp_handshake(void* user_ctx, esp_tls_t* tls, const esp_tls_cfg_t* cfg) {
    if (g_active_ops == nullptr || g_active_ops->handshake == nullptr) {
        return -1;
    }
    const CustomClientConfigView cfg_view{reinterpret_cast<const CustomClientConfigStorage*>(cfg)};
    const TlsResult<HandshakeProgress> res =
        g_active_ops->handshake(user_ctx, wrap_conn(tls), cfg_view);
    if (!res.has_value()) {
        record_failure_if_empty(tls, res.error());
        return -1;
    }
    return (*res == HandshakeProgress::Complete) ? 1 : 0;
}

ssize_t tramp_read(void* user_ctx, esp_tls_t* tls, char* data, size_t datalen) {
    if (g_active_ops == nullptr || g_active_ops->read == nullptr) {
        return -1;
    }
    const std::span<std::byte> dst{reinterpret_cast<std::byte*>(data), datalen};
    const TlsResult<IoResult> res = g_active_ops->read(user_ctx, wrap_conn(tls), dst);
    if (!res.has_value()) {
        record_failure_if_empty(tls, res.error());
        return -1;
    }
    switch (res->status) {
    case IoStatus::Ok:
        return static_cast<ssize_t>(res->bytes);
    case IoStatus::Eof:
        return 0;
    case IoStatus::WantRead:
        return ESP_TLS_ERR_SSL_WANT_READ;
    case IoStatus::WantWrite:
        return ESP_TLS_ERR_SSL_WANT_WRITE;
    case IoStatus::Timeout:
        return ESP_TLS_ERR_SSL_TIMEOUT;
    }
    return -1;
}

ssize_t tramp_write(void* user_ctx, esp_tls_t* tls, const char* data, size_t datalen) {
    if (g_active_ops == nullptr || g_active_ops->write == nullptr) {
        return -1;
    }
    const std::span<const std::byte> src{reinterpret_cast<const std::byte*>(data), datalen};
    const TlsResult<IoResult> res = g_active_ops->write(user_ctx, wrap_conn(tls), src);
    if (!res.has_value()) {
        record_failure_if_empty(tls, res.error());
        return -1;
    }
    switch (res->status) {
    case IoStatus::Ok:
        return static_cast<ssize_t>(res->bytes);
    case IoStatus::WantRead:
        return ESP_TLS_ERR_SSL_WANT_READ;
    case IoStatus::WantWrite:
        return ESP_TLS_ERR_SSL_WANT_WRITE;
    case IoStatus::Timeout:
        return ESP_TLS_ERR_SSL_TIMEOUT;
    case IoStatus::Eof:
        return 0;
    }
    return -1;
}

void tramp_conn_delete(void* user_ctx, esp_tls_t* tls) {
    if (g_active_ops != nullptr && g_active_ops->conn_delete != nullptr) {
        g_active_ops->conn_delete(user_ctx, wrap_conn(tls));
    }
    erase_aux(tls);
}

void tramp_net_init(void* user_ctx, esp_tls_t* tls) {
    if (g_active_ops != nullptr && g_active_ops->net_init != nullptr) {
        g_active_ops->net_init(user_ctx, wrap_conn(tls));
    }
}

void* tramp_get_ssl_context(void* user_ctx, esp_tls_t* tls) {
    if (g_active_ops != nullptr && g_active_ops->get_ssl_context != nullptr) {
        if (void* ctx = g_active_ops->get_ssl_context(user_ctx, wrap_conn(tls)); ctx != nullptr) {
            return ctx;
        }
    }
    const StackMutexGuard lock;
    if (const ConnAuxNode* node = find_aux_locked(tls); node != nullptr) {
        return node->ssl_ctx;
    }
    return nullptr;
}

ssize_t tramp_get_bytes_avail(void* user_ctx, esp_tls_t* tls) {
    if (g_active_ops == nullptr || g_active_ops->get_bytes_avail == nullptr) {
        return -1;
    }
    const core::Result<std::size_t> res = g_active_ops->get_bytes_avail(user_ctx, wrap_conn(tls));
    return res.has_value() ? static_cast<ssize_t>(*res) : -1;
}

esp_err_t tramp_init_global_ca_store(void* user_ctx) {
    if (g_active_ops == nullptr || g_active_ops->init_global_ca_store == nullptr) {
        return ESP_ERR_INVALID_STATE;
    }
    const core::Status st = g_active_ops->init_global_ca_store(user_ctx);
    return st.has_value() ? ESP_OK : st.error().code();
}

esp_err_t tramp_set_global_ca_store(void* user_ctx,
                                    const unsigned char* cacert_pem_buf,
                                    const unsigned int cacert_pem_bytes) {
    if (g_active_ops == nullptr || g_active_ops->set_global_ca_store == nullptr) {
        return ESP_ERR_INVALID_STATE;
    }
    const std::span<const std::byte> bytes =
        (cacert_pem_buf != nullptr && cacert_pem_bytes > 0U)
            ? std::span<const std::byte>{reinterpret_cast<const std::byte*>(cacert_pem_buf),
                                         cacert_pem_bytes}
            : std::span<const std::byte>{};
    const core::Status st = g_active_ops->set_global_ca_store(user_ctx, bytes);
    return st.has_value() ? ESP_OK : st.error().code();
}

void* tramp_get_global_ca_store(void* user_ctx) {
    if (g_active_ops == nullptr || g_active_ops->get_global_ca_store == nullptr) {
        return nullptr;
    }
    return g_active_ops->get_global_ca_store(user_ctx);
}

void tramp_free_global_ca_store(void* user_ctx) {
    if (g_active_ops != nullptr && g_active_ops->free_global_ca_store != nullptr) {
        g_active_ops->free_global_ca_store(user_ctx);
    }
}

const int* tramp_get_ciphersuites_list(void* user_ctx) {
    if (g_active_ops == nullptr || g_active_ops->get_ciphersuites_list == nullptr) {
        return nullptr;
    }
    return g_active_ops->get_ciphersuites_list(user_ctx);
}

void* tramp_get_client_session(void* user_ctx, esp_tls_t* tls) {
    if (g_active_ops == nullptr || g_active_ops->get_client_session == nullptr) {
        return nullptr;
    }
    return g_active_ops->get_client_session(user_ctx, wrap_conn(tls));
}

void tramp_free_client_session(void* user_ctx, void* client_session) {
    if (g_active_ops != nullptr && g_active_ops->free_client_session != nullptr) {
        g_active_ops->free_client_session(user_ctx, client_session);
    }
}

esp_err_t tramp_server_session_ticket_ctx_init(void* user_ctx, void* cfg) {
    if (g_active_ops == nullptr || g_active_ops->server_session_ticket_ctx_init == nullptr) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    const core::Status st = g_active_ops->server_session_ticket_ctx_init(user_ctx, cfg);
    return st.has_value() ? ESP_OK : st.error().code();
}

void tramp_server_session_ticket_ctx_free(void* user_ctx, void* cfg) {
    if (g_active_ops != nullptr && g_active_ops->server_session_ticket_ctx_free != nullptr) {
        g_active_ops->server_session_ticket_ctx_free(user_ctx, cfg);
    }
}

int tramp_server_session_create(void* user_ctx,
                                esp_tls_cfg_server_t* cfg,
                                int sockfd,
                                esp_tls_t* tls) {
    if (g_active_ops == nullptr || g_active_ops->server_session_create == nullptr) {
        return -1;
    }
    const CustomServerConfigView view{reinterpret_cast<const CustomServerConfigStorage*>(cfg)};
    const TlsResult<IoStatus> res =
        g_active_ops->server_session_create(user_ctx, view, sockfd, wrap_conn(tls));
    if (!res.has_value()) {
        record_failure_if_empty(tls, res.error());
        return -1;
    }
    switch (*res) {
    case IoStatus::Ok:
        return 1;
    case IoStatus::WantRead:
        return ESP_TLS_ERR_SSL_WANT_READ;
    case IoStatus::WantWrite:
        return ESP_TLS_ERR_SSL_WANT_WRITE;
    case IoStatus::Timeout:
        return ESP_TLS_ERR_SSL_TIMEOUT;
    case IoStatus::Eof:
        return -1;
    }
    return -1;
}

esp_err_t tramp_server_session_init(void* user_ctx,
                                    esp_tls_cfg_server_t* cfg,
                                    int sockfd,
                                    esp_tls_t* tls) {
    if (g_active_ops == nullptr || g_active_ops->server_session_init == nullptr) {
        return ESP_ERR_INVALID_STATE;
    }
    const CustomServerConfigView view{reinterpret_cast<const CustomServerConfigStorage*>(cfg)};
    const core::Status st =
        g_active_ops->server_session_init(user_ctx, view, sockfd, wrap_conn(tls));
    return st.has_value() ? ESP_OK : st.error().code();
}

int tramp_server_session_continue_async(void* user_ctx, esp_tls_t* tls) {
    if (g_active_ops == nullptr || g_active_ops->server_session_continue_async == nullptr) {
        return -1;
    }
    const TlsResult<IoStatus> res =
        g_active_ops->server_session_continue_async(user_ctx, wrap_conn(tls));
    if (!res.has_value()) {
        record_failure_if_empty(tls, res.error());
        return -1;
    }
    switch (*res) {
    case IoStatus::Ok:
        return 0;
    case IoStatus::WantRead:
        return ESP_TLS_ERR_SSL_WANT_READ;
    case IoStatus::WantWrite:
        return ESP_TLS_ERR_SSL_WANT_WRITE;
    case IoStatus::Timeout:
        return ESP_TLS_ERR_SSL_TIMEOUT;
    case IoStatus::Eof:
        return -1;
    }
    return -1;
}

void tramp_server_session_delete(void* user_ctx, esp_tls_t* tls) {
    if (g_active_ops != nullptr && g_active_ops->server_session_delete != nullptr) {
        g_active_ops->server_session_delete(user_ctx, wrap_conn(tls));
    }
    erase_aux(tls);
}

int tramp_crypto_sha1(void* user_ctx,
                      const unsigned char* input,
                      size_t ilen,
                      unsigned char output[20]) {
    if (g_active_ops == nullptr || g_active_ops->crypto_sha1 == nullptr) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    const std::span<const std::byte> in_span =
        (input != nullptr && ilen > 0U)
            ? std::span<const std::byte>{reinterpret_cast<const std::byte*>(input), ilen}
            : std::span<const std::byte>{};
    const std::span<std::byte, caps::kSha1DigestBytes> out_span{
        reinterpret_cast<std::byte*>(output), caps::kSha1DigestBytes};
    const core::Status st = g_active_ops->crypto_sha1(user_ctx, in_span, out_span);
    return st.has_value() ? 0 : -1;
}

int tramp_crypto_base64_encode(void* user_ctx,
                               unsigned char* dst,
                               size_t dlen,
                               size_t* olen,
                               const unsigned char* src,
                               size_t slen) {
    if (g_active_ops == nullptr || g_active_ops->crypto_base64_encode == nullptr) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    const std::span<const std::byte> src_span =
        (src != nullptr && slen > 0U)
            ? std::span<const std::byte>{reinterpret_cast<const std::byte*>(src), slen}
            : std::span<const std::byte>{};
    const std::span<char> dst_span =
        (dst != nullptr && dlen > 0U) ? std::span<char>{reinterpret_cast<char*>(dst), dlen}
                                      : std::span<char>{};
    const core::Result<std::size_t> res =
        g_active_ops->crypto_base64_encode(user_ctx, src_span, dst_span);
    if (res.has_value()) {
        if (olen != nullptr) {
            *olen = *res;
        }
        return 0;
    }
    if (res.error() == core::Error::invalid_size()) {
        return -0x002A;
    }
    return -1;
}

} // namespace

int CustomConnectionRef::sock_fd() const noexcept {
    esp_tls_t* tls = unwrap_conn(impl_);
    if (tls == nullptr) {
        return -1;
    }
    int fd = -1;
    if (esp_tls_get_conn_sockfd(tls, &fd) != ESP_OK) {
        return -1;
    }
    return fd;
}

void* CustomConnectionRef::priv_ctx() const noexcept {
    esp_tls_t* tls = unwrap_conn(impl_);
    if (tls == nullptr) {
        return nullptr;
    }
    const StackMutexGuard lock;
    const ConnAuxNode* node = find_aux_locked(tls);
    return node != nullptr ? node->priv_ctx : nullptr;
}

void CustomConnectionRef::set_priv_ctx(void* ctx) noexcept {
    esp_tls_t* tls = unwrap_conn(impl_);
    if (tls == nullptr) {
        return;
    }
    const StackMutexGuard lock;
    if (ConnAuxNode* node = get_or_create_aux_locked(tls); node != nullptr) {
        node->priv_ctx = ctx;
    }
}

void* CustomConnectionRef::ssl_context() const noexcept {
    esp_tls_t* tls = unwrap_conn(impl_);
    if (tls == nullptr) {
        return nullptr;
    }
    {
        const StackMutexGuard lock;
        if (const ConnAuxNode* node = find_aux_locked(tls);
            node != nullptr && node->ssl_ctx != nullptr) {
            return node->ssl_ctx;
        }
    }
    return esp_tls_get_ssl_context(tls);
}

void CustomConnectionRef::set_ssl_context(void* ssl_ctx) noexcept {
    esp_tls_t* tls = unwrap_conn(impl_);
    if (tls == nullptr) {
        return;
    }
    const StackMutexGuard lock;
    if (ConnAuxNode* node = get_or_create_aux_locked(tls); node != nullptr) {
        node->ssl_ctx = ssl_ctx;
    }
}

core::Result<TlsConnState> CustomConnectionRef::state() const noexcept {
    esp_tls_t* tls = unwrap_conn(impl_);
    if (tls == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    esp_tls_conn_state_t raw_state = ESP_TLS_INIT;
    IDF_CPP_RETURN_IF_ESP_ERR(esp_tls_get_conn_state(tls, &raw_state));
    return static_cast<TlsConnState>(raw_state);
}

core::Status CustomConnectionRef::set_state(TlsConnState conn_state) noexcept {
    esp_tls_t* tls = unwrap_conn(impl_);
    if (tls == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(
        esp_tls_set_conn_state(tls, static_cast<esp_tls_conn_state_t>(conn_state)));
}

void CustomConnectionRef::record_error(core::Error err, int stack_err, int cert_flags) noexcept {
    esp_tls_t* tls = unwrap_conn(impl_);
    if (tls == nullptr) {
        return;
    }
    esp_tls_error_handle_t err_handle = nullptr;
    if (esp_tls_get_error_handle(tls, &err_handle) == ESP_OK && err_handle != nullptr) {
        err_handle->last_error = err.code();
        err_handle->esp_tls_error_code = stack_err;
        err_handle->esp_tls_flags = cert_flags;
    }
}

std::span<const char* const> CustomClientConfigView::alpn_protocols() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr ? map_alpn(cfg->alpn_protos) : std::span<const char* const>{};
}

std::span<const std::byte> CustomClientConfigView::ca_cert() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    if (cfg == nullptr || cfg->cacert_buf == nullptr || cfg->cacert_bytes == 0U) {
        return {};
    }
    return std::span<const std::byte>{reinterpret_cast<const std::byte*>(cfg->cacert_buf),
                                      cfg->cacert_bytes};
}

std::span<const std::byte> CustomClientConfigView::client_cert() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    if (cfg == nullptr || cfg->clientcert_buf == nullptr || cfg->clientcert_bytes == 0U) {
        return {};
    }
    return std::span<const std::byte>{reinterpret_cast<const std::byte*>(cfg->clientcert_buf),
                                      cfg->clientcert_bytes};
}

std::span<const std::byte> CustomClientConfigView::client_key_bytes() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    if (cfg == nullptr) {
        return {};
    }
    if (cfg->clientkey_buf != nullptr && cfg->clientkey_bytes > 0U) {
        return std::span<const std::byte>{reinterpret_cast<const std::byte*>(cfg->clientkey_buf),
                                          cfg->clientkey_bytes};
    }
    if (cfg->client_key != nullptr && cfg->client_key->source == ESP_KEY_SOURCE_BUFFER &&
        cfg->client_key->buffer.data != nullptr && cfg->client_key->buffer.len > 0U) {
        return std::span<const std::byte>{
            reinterpret_cast<const std::byte*>(cfg->client_key->buffer.data),
            cfg->client_key->buffer.len};
    }
    return {};
}

std::string_view CustomClientConfigView::client_key_password() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    if (cfg == nullptr) {
        return {};
    }
    if (cfg->clientkey_password != nullptr && cfg->clientkey_password_len > 0U) {
        return std::string_view{reinterpret_cast<const char*>(cfg->clientkey_password),
                                cfg->clientkey_password_len};
    }
    if (cfg->client_key != nullptr && cfg->client_key->source == ESP_KEY_SOURCE_BUFFER &&
        cfg->client_key->buffer.password != nullptr && cfg->client_key->buffer.password_len > 0U) {
        return std::string_view{cfg->client_key->buffer.password,
                                cfg->client_key->buffer.password_len};
    }
    return {};
}

std::optional<std::uint32_t> CustomClientConfigView::psa_key_id() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    if (cfg != nullptr && cfg->client_key != nullptr && cfg->client_key->source == ESP_KEY_SOURCE_PSA) {
        return cfg->client_key->psa.key_id;
    }
    return std::nullopt;
}

bool CustomClientConfigView::non_block() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr && cfg->non_block;
}

std::chrono::milliseconds CustomClientConfigView::timeout() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return std::chrono::milliseconds{cfg != nullptr ? cfg->timeout_ms : 0};
}

bool CustomClientConfigView::use_global_ca_store() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr && cfg->use_global_ca_store;
}

bool CustomClientConfigView::use_crt_bundle() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr && cfg->crt_bundle_attach != nullptr;
}

std::optional<std::string_view> CustomClientConfigView::common_name() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    if (cfg == nullptr || cfg->common_name == nullptr) {
        return std::nullopt;
    }
    return std::string_view{cfg->common_name};
}

bool CustomClientConfigView::skip_common_name() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr && cfg->skip_common_name;
}

std::optional<KeepAliveConfig> CustomClientConfigView::keep_alive() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    if (cfg == nullptr || cfg->keep_alive_cfg == nullptr) {
        return std::nullopt;
    }
    return KeepAliveConfig{
        .enabled = cfg->keep_alive_cfg->keep_alive_enable,
        .idle = std::chrono::seconds{cfg->keep_alive_cfg->keep_alive_idle},
        .interval = std::chrono::seconds{cfg->keep_alive_cfg->keep_alive_interval},
        .retry_count = cfg->keep_alive_cfg->keep_alive_count,
    };
}

std::optional<PskCredential> CustomClientConfigView::psk() const noexcept {
#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION) && (CONFIG_ESP_TLS_PSK_VERIFICATION)
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    if (cfg != nullptr && cfg->psk_hint_key != nullptr) {
        return PskCredential{
            .hint = core::zstring_view::from_c_str(cfg->psk_hint_key->hint),
            .key = (cfg->psk_hint_key->key != nullptr && cfg->psk_hint_key->key_size > 0U)
                       ? std::span<const std::byte>{reinterpret_cast<const std::byte*>(
                                                      cfg->psk_hint_key->key),
                                                  cfg->psk_hint_key->key_size}
                       : std::span<const std::byte>{},
        };
    }
#endif
    return std::nullopt;
}

const void* CustomClientConfigView::ds_data() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr ? cfg->ds_data : nullptr;
}

bool CustomClientConfigView::is_plain_tcp() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr && cfg->is_plain_tcp;
}

const int* CustomClientConfigView::ciphersuites_list() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr ? cfg->ciphersuites_list : nullptr;
}

TlsVersion CustomClientConfigView::tls_version() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr ? map_proto_ver(cfg->tls_version) : TlsVersion::Any;
}

AddrFamily CustomClientConfigView::addr_family() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_t*>(impl_);
    return cfg != nullptr ? map_addr_family(cfg->addr_family) : AddrFamily::Unspecified;
}

std::span<const char* const> CustomServerConfigView::alpn_protocols() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    return cfg != nullptr ? map_alpn(cfg->alpn_protos) : std::span<const char* const>{};
}

std::span<const std::byte> CustomServerConfigView::client_ca_cert() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    if (cfg == nullptr || cfg->cacert_buf == nullptr || cfg->cacert_bytes == 0U) {
        return {};
    }
    return std::span<const std::byte>{reinterpret_cast<const std::byte*>(cfg->cacert_buf),
                                      cfg->cacert_bytes};
}

bool CustomServerConfigView::client_cert_authmode_optional() const noexcept {
#if defined(CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL) && \
    (CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL)
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    return cfg != nullptr && cfg->client_cert_authmode_optional;
#else
    return false;
#endif
}

std::span<const std::byte> CustomServerConfigView::server_cert() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    if (cfg == nullptr || cfg->servercert_buf == nullptr || cfg->servercert_bytes == 0U) {
        return {};
    }
    return std::span<const std::byte>{reinterpret_cast<const std::byte*>(cfg->servercert_buf),
                                      cfg->servercert_bytes};
}

std::span<const std::byte> CustomServerConfigView::server_key_bytes() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    if (cfg == nullptr) {
        return {};
    }
    if (cfg->serverkey_buf != nullptr && cfg->serverkey_bytes > 0U) {
        return std::span<const std::byte>{reinterpret_cast<const std::byte*>(cfg->serverkey_buf),
                                          cfg->serverkey_bytes};
    }
    if (cfg->server_key != nullptr && cfg->server_key->source == ESP_KEY_SOURCE_BUFFER &&
        cfg->server_key->buffer.data != nullptr && cfg->server_key->buffer.len > 0U) {
        return std::span<const std::byte>{
            reinterpret_cast<const std::byte*>(cfg->server_key->buffer.data),
            cfg->server_key->buffer.len};
    }
    return {};
}

std::string_view CustomServerConfigView::server_key_password() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    if (cfg == nullptr) {
        return {};
    }
    if (cfg->serverkey_password != nullptr && cfg->serverkey_password_len > 0U) {
        return std::string_view{reinterpret_cast<const char*>(cfg->serverkey_password),
                                cfg->serverkey_password_len};
    }
    if (cfg->server_key != nullptr && cfg->server_key->source == ESP_KEY_SOURCE_BUFFER &&
        cfg->server_key->buffer.password != nullptr && cfg->server_key->buffer.password_len > 0U) {
        return std::string_view{cfg->server_key->buffer.password,
                                cfg->server_key->buffer.password_len};
    }
    return {};
}

std::optional<std::uint32_t> CustomServerConfigView::psa_key_id() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    if (cfg != nullptr && cfg->server_key != nullptr && cfg->server_key->source == ESP_KEY_SOURCE_PSA) {
        return cfg->server_key->psa.key_id;
    }
    return std::nullopt;
}

std::chrono::milliseconds CustomServerConfigView::handshake_timeout() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    return std::chrono::milliseconds{cfg != nullptr ? cfg->tls_handshake_timeout_ms : 0U};
}

void* CustomServerConfigView::ticket_ctx() const noexcept {
#if defined(CONFIG_ESP_TLS_SERVER_SESSION_TICKETS) && (CONFIG_ESP_TLS_SERVER_SESSION_TICKETS)
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    return cfg != nullptr ? cfg->ticket_ctx : nullptr;
#else
    return nullptr;
#endif
}

void* CustomServerConfigView::user_data() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    return cfg != nullptr ? cfg->userdata : nullptr;
}

std::optional<PskCredential> CustomServerConfigView::psk() const noexcept {
#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION) && (CONFIG_ESP_TLS_PSK_VERIFICATION)
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    if (cfg != nullptr && cfg->psk_hint_key != nullptr) {
        return PskCredential{
            .hint = core::zstring_view::from_c_str(cfg->psk_hint_key->hint),
            .key = (cfg->psk_hint_key->key != nullptr && cfg->psk_hint_key->key_size > 0U)
                       ? std::span<const std::byte>{reinterpret_cast<const std::byte*>(
                                                      cfg->psk_hint_key->key),
                                                  cfg->psk_hint_key->key_size}
                       : std::span<const std::byte>{},
        };
    }
#endif
    return std::nullopt;
}

TlsVersion CustomServerConfigView::tls_version() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    return cfg != nullptr ? map_proto_ver(cfg->tls_version) : TlsVersion::Any;
}

const int* CustomServerConfigView::ciphersuites_list() const noexcept {
    const auto* cfg = reinterpret_cast<const esp_tls_cfg_server_t*>(impl_);
    return cfg != nullptr ? cfg->ciphersuites_list : nullptr;
}

core::Status register_custom_stack(const CustomTlsStackOps& pinned_ops) noexcept {
    if constexpr (!caps::kCustomStackEnabled) {
        (void)pinned_ops;
        return std::unexpected(core::Error::not_supported());
    } else {
        if (!pinned_ops.create_ssl_handle || !pinned_ops.handshake || !pinned_ops.read ||
            !pinned_ops.write || !pinned_ops.conn_delete || !pinned_ops.net_init ||
            !pinned_ops.get_ssl_context || !pinned_ops.get_bytes_avail ||
            !pinned_ops.init_global_ca_store || !pinned_ops.set_global_ca_store ||
            !pinned_ops.get_global_ca_store || !pinned_ops.free_global_ca_store ||
            !pinned_ops.get_ciphersuites_list) {
            return std::unexpected(core::Error::invalid_arg());
        }

        const StackMutexGuard lock;
        if (esp_tls_get_registered_stack() != nullptr || g_active_ops != nullptr) {
            return std::unexpected(core::Error::invalid_state());
        }

        esp_tls_stack_ops_t ops{};
        ops.version = ESP_TLS_STACK_OPS_VERSION;
        ops.create_ssl_handle = &tramp_create_ssl_handle;
        ops.handshake = &tramp_handshake;
        ops.read = &tramp_read;
        ops.write = &tramp_write;
        ops.conn_delete = &tramp_conn_delete;
        ops.net_init = &tramp_net_init;
        ops.get_ssl_context = &tramp_get_ssl_context;
        ops.get_bytes_avail = &tramp_get_bytes_avail;
        ops.init_global_ca_store = &tramp_init_global_ca_store;
        ops.set_global_ca_store = &tramp_set_global_ca_store;
        ops.get_global_ca_store = &tramp_get_global_ca_store;
        ops.free_global_ca_store = &tramp_free_global_ca_store;
        ops.get_ciphersuites_list = &tramp_get_ciphersuites_list;

        ops.get_client_session =
            pinned_ops.get_client_session ? &tramp_get_client_session : nullptr;
        ops.free_client_session =
            pinned_ops.free_client_session ? &tramp_free_client_session : nullptr;
        ops.server_session_ticket_ctx_init =
            pinned_ops.server_session_ticket_ctx_init ? &tramp_server_session_ticket_ctx_init
                                                      : nullptr;
        ops.server_session_ticket_ctx_free =
            pinned_ops.server_session_ticket_ctx_free ? &tramp_server_session_ticket_ctx_free
                                                      : nullptr;
        ops.server_session_create =
            pinned_ops.server_session_create ? &tramp_server_session_create : nullptr;
        ops.server_session_init =
            pinned_ops.server_session_init ? &tramp_server_session_init : nullptr;
        ops.server_session_continue_async =
            pinned_ops.server_session_continue_async ? &tramp_server_session_continue_async
                                                     : nullptr;
        ops.server_session_delete =
            pinned_ops.server_session_delete ? &tramp_server_session_delete : nullptr;
        ops.crypto_sha1 = pinned_ops.crypto_sha1 ? &tramp_crypto_sha1 : nullptr;
        ops.crypto_base64_encode =
            pinned_ops.crypto_base64_encode ? &tramp_crypto_base64_encode : nullptr;

        g_c_ops = ops;
        g_active_ops = &pinned_ops;
        const esp_err_t err = esp_tls_register_stack(&g_c_ops, pinned_ops.user_ctx);
        if (err != ESP_OK) {
            g_active_ops = nullptr;
            g_c_ops = esp_tls_stack_ops_t{};
            return std::unexpected(core::Error{err});
        }
        return {};
    }
}

core::Status unregister_custom_stack() noexcept {
    if constexpr (!caps::kCustomStackEnabled) {
        return std::unexpected(core::Error::not_supported());
    } else {
        const StackMutexGuard lock;
        const esp_err_t err = esp_tls_unregister_stack();
        if (err == ESP_OK) {
            g_active_ops = nullptr;
            g_c_ops = esp_tls_stack_ops_t{};
        }
        return core::make_status(err);
    }
}

bool is_custom_stack_registered() noexcept {
    if constexpr (!caps::kCustomStackEnabled) {
        return false;
    } else {
        return esp_tls_get_registered_stack() != nullptr;
    }
}

core::Result<ScopedCustomTlsStack> ScopedCustomTlsStack::register_ops(
    const CustomTlsStackOps& pinned_ops) noexcept {
    IDF_CPP_RETURN_IF_ERROR(register_custom_stack(pinned_ops));
    return ScopedCustomTlsStack{true};
}

ScopedCustomTlsStack::ScopedCustomTlsStack(ScopedCustomTlsStack&& other) noexcept
    : active_(std::exchange(other.active_, false)) {}

ScopedCustomTlsStack& ScopedCustomTlsStack::operator=(ScopedCustomTlsStack&& other) noexcept {
    if (this != &other) {
        if (const auto st = reset(); !st.has_value()) {
            ESP_LOGE("idf_tls", "CustomTlsStack unregister failed: 0x%x",
                     static_cast<unsigned>(st.error().code()));
            (void)st;
        }
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

ScopedCustomTlsStack::~ScopedCustomTlsStack() {
    if (const auto st = reset(); !st.has_value()) {
        ESP_LOGE("idf_tls", "CustomTlsStack destructor unregister failed: 0x%x",
                 static_cast<unsigned>(st.error().code()));
        (void)st;
    }
}

core::Status ScopedCustomTlsStack::reset() noexcept {
    if (!active_) {
        return {};
    }
    core::Status st = unregister_custom_stack();
    if (st.has_value()) {
        active_ = false;
    }
    return st;
}

} // namespace idf_cpp::tls
