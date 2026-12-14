#include "idf_cpp/http/server.hpp"

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <atomic>
#include <cassert>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "http_parser.h"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "net/if.h"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::http {

namespace {

[[nodiscard]] httpd_method_t to_httpd_method(HttpMethod method) noexcept {
    return static_cast<httpd_method_t>(static_cast<int>(method));
}

[[nodiscard]] esp_err_t status_to_esp_err(const core::Status &st) noexcept {
    if (st.has_value()) {
        return ESP_OK;
    }
    const esp_err_t code = st.error().code();
    return code != ESP_OK ? code : ESP_FAIL;
}

[[nodiscard]] core::Result<std::size_t> map_sock_result(int ret) noexcept {
    if (ret >= 0) {
        return static_cast<std::size_t>(ret);
    }
    if (ret == HTTPD_SOCK_ERR_TIMEOUT) {
        return std::unexpected(core::Error::timeout());
    }
    if (ret == HTTPD_SOCK_ERR_INVALID) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return std::unexpected(core::Error::fail());
}

[[nodiscard]] char *dup_zstring(core::zstring_view src) noexcept {
    const std::size_t len = src.size();
    char *copy = new (std::nothrow) char[len + 1U];
    if (copy == nullptr) {
        return nullptr;
    }
    if (len > 0U) {
        std::memcpy(copy, src.data(), len);
    }
    copy[len] = '\0';
    return copy;
}

struct UriHandlerBox {
    std::atomic<uint32_t> refs{1U};
    uintptr_t id{0U};
    httpd_handle_t handle{nullptr};
    HttpMethod method{HttpMethod::Get};
    char *uri{nullptr};
    UriHandler handler{};
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    UriHandler ws_pre_handshake{};
    UriHandler ws_post_handshake{};
#endif
    UriHandlerBox *next{nullptr};

    ~UriHandlerBox() noexcept { delete[] uri; }

    void release_ref() noexcept {
        if (refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
            delete this;
        }
    }
};

struct ErrHandlerBox {
    std::atomic<uint32_t> refs{1U};
    httpd_handle_t handle{nullptr};
    HttpErrorCode code{HttpErrorCode::InternalServerError};
    ErrHandler handler{};
    ErrHandlerBox *next{nullptr};

    void release_ref() noexcept {
        if (refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
            delete this;
        }
    }
};

struct WorkBox {
    httpd_handle_t handle{nullptr};
    WorkCallback callback{};
    WorkBox *next{nullptr};
};

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
struct WsAsyncBox {
    httpd_handle_t handle{nullptr};
    core::TaskCallback<void(core::Status, int)> callback{};
    WsAsyncBox *next{nullptr};
};
#endif

class Registry {
public:
    Registry() noexcept {
#if defined(configSUPPORT_STATIC_ALLOCATION) && (configSUPPORT_STATIC_ALLOCATION == 1)
        mutex_ = xSemaphoreCreateMutexStatic(&mutex_storage_);
#else
        mutex_ = xSemaphoreCreateMutex();
#endif
        assert(mutex_ != nullptr && "Failed to create idf_cpp::http callback registry mutex");
    }

    ~Registry() noexcept = default;
    Registry(const Registry &) = delete;
    Registry &operator=(const Registry &) = delete;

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

    uintptr_t add_uri(UriHandlerBox *box) noexcept {
        lock();
        if (next_id_ == 0U) {
            next_id_ = 1U;
        }
        const uintptr_t id = next_id_++;
        box->id = id;
        box->next = uri_head_;
        uri_head_ = box;
        unlock();
        return id;
    }

    UriHandlerBox *remove_uri(httpd_handle_t handle, const char *uri, HttpMethod method) noexcept {
        lock();
        UriHandlerBox **curr = &uri_head_;
        while (*curr != nullptr) {
            UriHandlerBox *node = *curr;
            if (node->handle == handle && node->method == method &&
                std::strcmp(node->uri, uri) == 0) {
                *curr = node->next;
                node->next = nullptr;
                unlock();
                return node;
            }
            curr = &node->next;
        }
        unlock();
        return nullptr;
    }

    UriHandlerBox *remove_uri_all_methods(httpd_handle_t handle, const char *uri) noexcept {
        UriHandlerBox *removed = nullptr;
        lock();
        UriHandlerBox **curr = &uri_head_;
        while (*curr != nullptr) {
            UriHandlerBox *node = *curr;
            if (node->handle == handle && std::strcmp(node->uri, uri) == 0) {
                *curr = node->next;
                node->next = removed;
                removed = node;
            } else {
                curr = &node->next;
            }
        }
        unlock();
        return removed;
    }

    UriHandlerBox *retain_uri_by_id(httpd_handle_t handle, uintptr_t id) noexcept {
        if (handle == nullptr || id == 0U) {
            return nullptr;
        }
        lock();
        UriHandlerBox *curr = uri_head_;
        while (curr != nullptr) {
            if (curr->handle == handle && curr->id == id) {
                curr->refs.fetch_add(1U, std::memory_order_acq_rel);
                unlock();
                return curr;
            }
            curr = curr->next;
        }
        unlock();
        return nullptr;
    }

    bool unlink_uri_ptr(UriHandlerBox *target) noexcept {
        lock();
        UriHandlerBox **curr = &uri_head_;
        while (*curr != nullptr) {
            if (*curr == target) {
                *curr = target->next;
                target->next = nullptr;
                unlock();
                return true;
            }
            curr = &(*curr)->next;
        }
        unlock();
        return false;
    }

    ErrHandlerBox *replace_err_handler(httpd_handle_t handle, HttpErrorCode code,
                                       ErrHandlerBox *replacement) noexcept {
        ErrHandlerBox *old = nullptr;
        lock();
        ErrHandlerBox **curr = &err_head_;
        while (*curr != nullptr) {
            ErrHandlerBox *node = *curr;
            if (node->handle == handle && node->code == code) {
                *curr = node->next;
                node->next = nullptr;
                old = node;
                break;
            }
            curr = &node->next;
        }
        if (replacement != nullptr) {
            replacement->next = err_head_;
            err_head_ = replacement;
        }
        unlock();
        return old;
    }

    bool rollback_err_handler(ErrHandlerBox *expected_box, ErrHandlerBox *old_box) noexcept {
        lock();
        ErrHandlerBox **curr = &err_head_;
        bool found = false;
        while (*curr != nullptr) {
            if (*curr == expected_box) {
                *curr = expected_box->next;
                expected_box->next = nullptr;
                if (old_box != nullptr) {
                    old_box->next = err_head_;
                    err_head_ = old_box;
                }
                found = true;
                break;
            }
            curr = &(*curr)->next;
        }
        unlock();
        return found;
    }

    ErrHandlerBox *retain_err_handler(httpd_handle_t handle, HttpErrorCode code) noexcept {
        lock();
        ErrHandlerBox *curr = err_head_;
        while (curr != nullptr) {
            if (curr->handle == handle && curr->code == code) {
                curr->refs.fetch_add(1U, std::memory_order_acq_rel);
                unlock();
                return curr;
            }
            curr = curr->next;
        }
        unlock();
        return nullptr;
    }

    void add_work(WorkBox *box) noexcept {
        lock();
        box->next = work_head_;
        work_head_ = box;
        unlock();
    }

    bool unlink_work(WorkBox *target) noexcept {
        lock();
        WorkBox **curr = &work_head_;
        while (*curr != nullptr) {
            if (*curr == target) {
                *curr = target->next;
                target->next = nullptr;
                unlock();
                return true;
            }
            curr = &(*curr)->next;
        }
        unlock();
        return false;
    }

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    void add_ws_async(WsAsyncBox *box) noexcept {
        lock();
        box->next = ws_async_head_;
        ws_async_head_ = box;
        unlock();
    }

    bool unlink_ws_async(WsAsyncBox *target) noexcept {
        lock();
        WsAsyncBox **curr = &ws_async_head_;
        while (*curr != nullptr) {
            if (*curr == target) {
                *curr = target->next;
                target->next = nullptr;
                unlock();
                return true;
            }
            curr = &(*curr)->next;
        }
        unlock();
        return false;
    }
#endif

    void purge_handle(httpd_handle_t handle) noexcept {
        UriHandlerBox *uris = nullptr;
        ErrHandlerBox *errs = nullptr;
        WorkBox *works = nullptr;
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
        WsAsyncBox *ws_asyncs = nullptr;
#endif

        lock();
        {
            UriHandlerBox **curr = &uri_head_;
            while (*curr != nullptr) {
                UriHandlerBox *node = *curr;
                if (node->handle == handle) {
                    *curr = node->next;
                    node->next = uris;
                    uris = node;
                } else {
                    curr = &node->next;
                }
            }
        }
        {
            ErrHandlerBox **curr = &err_head_;
            while (*curr != nullptr) {
                ErrHandlerBox *node = *curr;
                if (node->handle == handle) {
                    *curr = node->next;
                    node->next = errs;
                    errs = node;
                } else {
                    curr = &node->next;
                }
            }
        }
        {
            WorkBox **curr = &work_head_;
            while (*curr != nullptr) {
                WorkBox *node = *curr;
                if (node->handle == handle) {
                    *curr = node->next;
                    node->next = works;
                    works = node;
                } else {
                    curr = &node->next;
                }
            }
        }
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
        {
            WsAsyncBox **curr = &ws_async_head_;
            while (*curr != nullptr) {
                WsAsyncBox *node = *curr;
                if (node->handle == handle) {
                    *curr = node->next;
                    node->next = ws_asyncs;
                    ws_asyncs = node;
                } else {
                    curr = &node->next;
                }
            }
        }
#endif
        unlock();

        while (uris != nullptr) {
            UriHandlerBox *next = uris->next;
            uris->next = nullptr;
            uris->release_ref();
            uris = next;
        }
        while (errs != nullptr) {
            ErrHandlerBox *next = errs->next;
            errs->next = nullptr;
            errs->release_ref();
            errs = next;
        }
        while (works != nullptr) {
            WorkBox *next = works->next;
            delete works;
            works = next;
        }
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
        while (ws_asyncs != nullptr) {
            WsAsyncBox *next = ws_asyncs->next;
            delete ws_asyncs;
            ws_asyncs = next;
        }
#endif
    }

private:
#if defined(configSUPPORT_STATIC_ALLOCATION) && (configSUPPORT_STATIC_ALLOCATION == 1)
    StaticSemaphore_t mutex_storage_{};
#endif
    SemaphoreHandle_t mutex_{nullptr};
    uintptr_t next_id_{1U};
    UriHandlerBox *uri_head_{nullptr};
    ErrHandlerBox *err_head_{nullptr};
    WorkBox *work_head_{nullptr};
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    WsAsyncBox *ws_async_head_{nullptr};
#endif
};

Registry &callback_registry() noexcept {
    static Registry instance{};
    return instance;
}

esp_err_t uri_trampoline(httpd_req_t *req) noexcept {
    if (req == nullptr || req->handle == nullptr || req->user_ctx == nullptr) {
        return ESP_FAIL;
    }
    const auto id = reinterpret_cast<uintptr_t>(req->user_ctx);
    UriHandlerBox *box = callback_registry().retain_uri_by_id(req->handle, id);
    if (box == nullptr) {
        return ESP_FAIL;
    }
    const core::Status st =
        box->handler ? box->handler(HttpRequest{*req}) : std::unexpected(core::Error::fail());
    box->release_ref();
    return status_to_esp_err(st);
}

#if defined(CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT) && (CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT)
esp_err_t ws_pre_handshake_trampoline(httpd_req_t *req) noexcept {
    if (req == nullptr || req->handle == nullptr || req->user_ctx == nullptr) {
        return ESP_FAIL;
    }
    const auto id = reinterpret_cast<uintptr_t>(req->user_ctx);
    UriHandlerBox *box = callback_registry().retain_uri_by_id(req->handle, id);
    if (box == nullptr) {
        return ESP_FAIL;
    }
    const core::Status st = box->ws_pre_handshake
                                ? box->ws_pre_handshake(HttpRequest{*req})
                                : std::unexpected(core::Error::fail());
    box->release_ref();
    return status_to_esp_err(st);
}
#endif

#if defined(CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT) && (CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT)
esp_err_t ws_post_handshake_trampoline(httpd_req_t *req) noexcept {
    if (req == nullptr || req->handle == nullptr || req->user_ctx == nullptr) {
        return ESP_FAIL;
    }
    const auto id = reinterpret_cast<uintptr_t>(req->user_ctx);
    UriHandlerBox *box = callback_registry().retain_uri_by_id(req->handle, id);
    if (box == nullptr) {
        return ESP_FAIL;
    }
    const core::Status st = box->ws_post_handshake
                                ? box->ws_post_handshake(HttpRequest{*req})
                                : std::unexpected(core::Error::fail());
    box->release_ref();
    return status_to_esp_err(st);
}
#endif

esp_err_t err_trampoline(httpd_req_t *req, httpd_err_code_t err_code) noexcept {
    if (req == nullptr || req->handle == nullptr) {
        return ESP_FAIL;
    }
    const HttpErrorCode code = from_httpd_err_code(err_code);
    ErrHandlerBox *box = callback_registry().retain_err_handler(req->handle, code);
    if (box == nullptr) {
        return ESP_FAIL;
    }
    const core::Status st = box->handler(HttpRequest{*req}, code);
    box->release_ref();
    return status_to_esp_err(st);
}

[[nodiscard]] esp_err_t unregister_uri_by_id(httpd_handle_t hd, uint64_t id) noexcept {
    if (hd == nullptr || id == 0ULL ||
        id > static_cast<uint64_t>(std::numeric_limits<uintptr_t>::max())) {
        return ESP_OK;
    }
    UriHandlerBox *box =
        callback_registry().retain_uri_by_id(hd, static_cast<uintptr_t>(id));
    if (box == nullptr) {
        return ESP_OK;
    }

    const esp_err_t err =
        httpd_unregister_uri_handler(hd, box->uri, to_httpd_method(box->method));
    if (err == ESP_OK || err == ESP_ERR_NOT_FOUND) {
        if (callback_registry().unlink_uri_ptr(box)) {
            box->release_ref();
        }
    }
    box->release_ref();
    return err;
}

void work_trampoline(void *arg) noexcept {
    auto *box = static_cast<WorkBox *>(arg);
    if (box == nullptr) {
        return;
    }
    (void)callback_registry().unlink_work(box);
    if (box->callback) {
        box->callback();
    }
    delete box;
}

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
void ws_async_trampoline(esp_err_t err, int socket, void *arg) noexcept {
    auto *box = static_cast<WsAsyncBox *>(arg);
    if (box == nullptr) {
        return;
    }
    (void)callback_registry().unlink_ws_async(box);
    if (box->callback) {
        box->callback(core::make_status(err), socket);
    }
    delete box;
}
#endif

core::Result<uintptr_t> register_uri_impl(httpd_handle_t handle, const UriConfig &config,
                                          UriHandler handler
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
                                          ,
                                          WsHandshakeCallbacks hs_cbs
#endif
                                          ) noexcept {
    if (handle == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!handler || config.method == HttpMethod::Unknown) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    if (hs_cbs.pre_handshake && !kWsPreHandshakeCbSupported) {
        return std::unexpected(core::Error::not_supported());
    }
    if (hs_cbs.post_handshake && !kWsPostHandshakeCbSupported) {
        return std::unexpected(core::Error::not_supported());
    }
#endif

    char *uri_copy = dup_zstring(config.uri);
    if (uri_copy == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }

    auto *box = new (std::nothrow) UriHandlerBox{};
    if (box == nullptr) {
        delete[] uri_copy;
        return std::unexpected(core::Error::no_mem());
    }
    box->handle = handle;
    box->method = config.method;
    box->uri = uri_copy;
    box->handler = std::move(handler);
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    box->ws_pre_handshake = std::move(hs_cbs.pre_handshake);
    box->ws_post_handshake = std::move(hs_cbs.post_handshake);
#endif

    const uintptr_t box_id = callback_registry().add_uri(box);

    httpd_uri_t c_uri{};
    c_uri.uri = box->uri;
    c_uri.method = to_httpd_method(config.method);
    c_uri.handler = &uri_trampoline;
    // NOLINTNEXTLINE(performance-no-int-to-ptr)
    c_uri.user_ctx = reinterpret_cast<void *>(box_id);
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    c_uri.is_websocket = config.is_websocket;
    c_uri.handle_ws_control_frames = config.handle_ws_control_frames;
    c_uri.supported_subprotocol =
        config.supported_subprotocol.has_value() ? config.supported_subprotocol->c_str() : nullptr;
#if defined(CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT) && (CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT)
    c_uri.ws_pre_handshake_cb =
        box->ws_pre_handshake ? &ws_pre_handshake_trampoline : nullptr;
#endif
#if defined(CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT) && (CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT)
    c_uri.ws_post_handshake_cb =
        box->ws_post_handshake ? &ws_post_handshake_trampoline : nullptr;
#endif
#endif // CONFIG_HTTPD_WS_SUPPORT

    const esp_err_t err = httpd_register_uri_handler(handle, &c_uri);
    if (err != ESP_OK) {
        if (callback_registry().unlink_uri_ptr(box)) {
            box->release_ref();
        }
        return std::unexpected(core::Error{err});
    }

    return box_id;
}

[[nodiscard]] constexpr bool is_valid_http_error_code(HttpErrorCode code) noexcept {
    const int raw = static_cast<int>(code);
    return raw >= 0 && static_cast<std::size_t>(raw) < kHttpErrorCodeCount;
}

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
[[nodiscard]] constexpr httpd_ws_type_t to_httpd_ws_type(WsFrameType type) noexcept {
    return static_cast<httpd_ws_type_t>(static_cast<uint8_t>(type));
}

[[nodiscard]] constexpr WsFrameType from_httpd_ws_type(httpd_ws_type_t type) noexcept {
    return static_cast<WsFrameType>(static_cast<uint8_t>(type));
}
#endif

} // namespace

// ---------------------------------------------------------------------------
// Free Helpers
// ---------------------------------------------------------------------------

bool uri_match_wildcard(std::string_view tmpl, std::string_view uri) noexcept {
    char stack_buf[128]{};
    std::unique_ptr<char[]> heap_buf{};
    const char *tmpl_cstr = "";

    if (!tmpl.empty()) {
        if (tmpl.size() < sizeof(stack_buf)) {
            std::memcpy(stack_buf, tmpl.data(), tmpl.size());
            stack_buf[tmpl.size()] = '\0';
            tmpl_cstr = stack_buf;
        } else {
            heap_buf.reset(new (std::nothrow) char[tmpl.size() + 1U]);
            if (!heap_buf) {
                return false;
            }
            std::memcpy(heap_buf.get(), tmpl.data(), tmpl.size());
            heap_buf[tmpl.size()] = '\0';
            tmpl_cstr = heap_buf.get();
        }
    }

    const char *uri_ptr = uri.data() != nullptr ? uri.data() : "";
    return httpd_uri_match_wildcard(tmpl_cstr, uri_ptr, uri.size());
}

core::Result<std::string_view> query_key_value(core::zstring_view query, core::zstring_view key,
                                               std::span<char> out) noexcept {
    if (out.data() == nullptr || out.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const esp_err_t err =
        httpd_query_key_value(query.c_str(), key.c_str(), out.data(), out.size());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return std::string_view{out.data(), ::strnlen(out.data(), out.size())};
}

// ---------------------------------------------------------------------------
// HttpRequest
// ---------------------------------------------------------------------------

HttpServerView HttpRequest::server() const noexcept {
    return HttpServerView{req_ != nullptr ? req_->handle : nullptr};
}

std::string_view HttpRequest::uri() const noexcept {
    if (req_ == nullptr) {
        return {};
    }
    return std::string_view{req_->uri, ::strnlen(req_->uri, sizeof(req_->uri))};
}

HttpMethod HttpRequest::method() const noexcept {
    if (req_ == nullptr) {
        return HttpMethod::Unknown;
    }
    return from_httpd_method(req_->method);
}

std::size_t HttpRequest::content_len() const noexcept {
    return req_ != nullptr ? req_->content_len : 0U;
}

int HttpRequest::sock_fd() const noexcept {
    return httpd_req_to_sockfd(req_);
}

void *HttpRequest::sess_ctx() const noexcept {
    return req_ != nullptr ? req_->sess_ctx : nullptr;
}

void HttpRequest::set_sess_ctx(void *ctx, httpd_free_ctx_fn_t free_fn,
                               bool ignore_changes) noexcept {
    if (req_ != nullptr) {
        req_->sess_ctx = ctx;
        req_->free_ctx = free_fn;
        req_->ignore_sess_ctx_changes = ignore_changes;
    }
}

void *HttpRequest::global_user_ctx() const noexcept {
    if (req_ == nullptr || req_->handle == nullptr) {
        return nullptr;
    }
    return httpd_get_global_user_ctx(req_->handle);
}

void *HttpRequest::global_transport_ctx() const noexcept {
    if (req_ == nullptr || req_->handle == nullptr) {
        return nullptr;
    }
    return httpd_get_global_transport_ctx(req_->handle);
}

core::Result<std::size_t> HttpRequest::recv(std::span<std::byte> buf) noexcept {
    if (req_ == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    char dummy = '\0';
    char *dst = buf.data() != nullptr ? reinterpret_cast<char *>(buf.data()) : &dummy;
    const int ret = httpd_req_recv(req_, dst, buf.size());
    return map_sock_result(ret);
}

std::size_t HttpRequest::get_hdr_value_len(core::zstring_view field) const noexcept {
    return httpd_req_get_hdr_value_len(req_, field.c_str());
}

core::Result<std::string_view> HttpRequest::get_hdr_value(core::zstring_view field,
                                                          std::span<char> out) const noexcept {
    if (req_ == nullptr || out.data() == nullptr || out.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const esp_err_t err =
        httpd_req_get_hdr_value_str(req_, field.c_str(), out.data(), out.size());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return std::string_view{out.data(), ::strnlen(out.data(), out.size())};
}

std::size_t HttpRequest::get_url_query_len() const noexcept {
    return httpd_req_get_url_query_len(req_);
}

core::Result<std::string_view> HttpRequest::get_url_query(std::span<char> out) const noexcept {
    if (req_ == nullptr || out.data() == nullptr || out.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const esp_err_t err = httpd_req_get_url_query_str(req_, out.data(), out.size());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return std::string_view{out.data(), ::strnlen(out.data(), out.size())};
}

core::Result<std::string_view>
HttpRequest::query_key_value(core::zstring_view key, std::span<char> out) const noexcept {
    if (req_ == nullptr || out.data() == nullptr || out.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const std::size_t qry_len = httpd_req_get_url_query_len(req_);
    if (qry_len == 0U) {
        // Probe httpd_req_get_url_query_str to distinguish invalid request vs empty URI vs missing query.
        char probe[2]{};
        const esp_err_t probe_err = httpd_req_get_url_query_str(req_, probe, sizeof(probe));
        return std::unexpected(core::Error{probe_err != ESP_OK ? probe_err : ESP_ERR_NOT_FOUND});
    }

    char stack_qry[256]{};
    std::unique_ptr<char[]> heap_qry{};
    char *qry_buf = stack_qry;
    const std::size_t needed = qry_len + 1U;
    if (needed > sizeof(stack_qry)) {
        heap_qry.reset(new (std::nothrow) char[needed]);
        if (!heap_qry) {
            return std::unexpected(core::Error::no_mem());
        }
        qry_buf = heap_qry.get();
    }

    const esp_err_t qry_err = httpd_req_get_url_query_str(req_, qry_buf, needed);
    if (qry_err != ESP_OK) {
        return std::unexpected(core::Error{qry_err});
    }
    return idf_cpp::http::query_key_value(core::zstring_view::from_c_str(qry_buf), key, out);
}

core::Result<std::string_view> HttpRequest::get_cookie(core::zstring_view name,
                                                       std::span<char> out) const noexcept {
    if (req_ == nullptr || out.data() == nullptr || out.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    std::size_t val_size = out.size();
    const esp_err_t err = httpd_req_get_cookie_val(req_, name.c_str(), out.data(), &val_size);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return std::string_view{out.data(), ::strnlen(out.data(), out.size())};
}

std::size_t HttpRequest::raw_req_data_len() const noexcept {
    if (req_ == nullptr || req_->aux == nullptr) {
        return 0U;
    }
    return httpd_get_raw_req_data_len(req_);
}

core::Status HttpRequest::raw_req_data(std::span<char> out) const noexcept {
    if (req_ == nullptr || out.data() == nullptr || out.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(httpd_get_raw_req_data(req_, out.data(), out.size()));
}

core::Status HttpRequest::set_status(core::zstring_view status) noexcept {
    return core::make_status(httpd_resp_set_status(req_, status.c_str()));
}

core::Status HttpRequest::set_type(core::zstring_view content_type) noexcept {
    return core::make_status(httpd_resp_set_type(req_, content_type.c_str()));
}

core::Status HttpRequest::set_hdr(core::zstring_view field, core::zstring_view value) noexcept {
    return core::make_status(httpd_resp_set_hdr(req_, field.c_str(), value.c_str()));
}

core::Status HttpRequest::send(std::span<const std::byte> body) noexcept {
    if (body.size() > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const char *ptr =
        body.empty() ? nullptr : reinterpret_cast<const char *>(body.data());
    return core::make_status(
        httpd_resp_send(req_, ptr, static_cast<ssize_t>(body.size())));
}

core::Status HttpRequest::send(std::string_view body) noexcept {
    if (body.size() > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const char *ptr = body.empty() ? nullptr : body.data();
    return core::make_status(
        httpd_resp_send(req_, ptr, static_cast<ssize_t>(body.size())));
}

core::Status HttpRequest::send_chunk(std::span<const std::byte> chunk) noexcept {
    if (chunk.size() > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const char *ptr =
        chunk.empty() ? nullptr : reinterpret_cast<const char *>(chunk.data());
    return core::make_status(
        httpd_resp_send_chunk(req_, ptr, static_cast<ssize_t>(chunk.size())));
}

core::Status HttpRequest::send_chunk(std::string_view chunk) noexcept {
    if (chunk.size() > static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const char *ptr = chunk.empty() ? nullptr : chunk.data();
    return core::make_status(
        httpd_resp_send_chunk(req_, ptr, static_cast<ssize_t>(chunk.size())));
}

core::Status HttpRequest::end_chunks() noexcept {
    return core::make_status(httpd_resp_send_chunk(req_, nullptr, 0));
}

core::Status HttpRequest::send_err(HttpErrorCode code) noexcept {
    return core::make_status(httpd_resp_send_err(req_, to_httpd_err_code(code), nullptr));
}

core::Status HttpRequest::send_err(HttpErrorCode code, core::zstring_view message) noexcept {
    return core::make_status(
        httpd_resp_send_err(req_, to_httpd_err_code(code), message.c_str()));
}

core::Status HttpRequest::send_custom_err(core::zstring_view status,
                                          core::zstring_view message) noexcept {
    if (req_ == nullptr || status.view().find_first_of("\r\n") != std::string_view::npos) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        httpd_resp_send_custom_err(req_, status.c_str(), message.c_str()));
}

core::Result<std::size_t> HttpRequest::raw_send(std::span<const std::byte> raw) noexcept {
    if (req_ == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const char *dummy = "";
    const char *src =
        raw.data() != nullptr ? reinterpret_cast<const char *>(raw.data()) : dummy;
    const int ret = httpd_send(req_, src, raw.size());
    return map_sock_result(ret);
}

core::Status HttpRequest::handle_err(HttpErrorCode code) noexcept {
    if (req_ == nullptr || req_->handle == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(httpd_req_handle_err(req_, to_httpd_err_code(code)));
}

core::Result<AsyncHttpRequest> HttpRequest::begin_async() noexcept {
    if (req_ == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    httpd_req_t *async_req = nullptr;
    const esp_err_t err = httpd_req_async_handler_begin(req_, &async_req);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return AsyncHttpRequest{async_req};
}

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)

core::Result<WsFrameInfo> HttpRequest::peek_ws_frame() noexcept {
    httpd_ws_frame_t frame{};
    const esp_err_t err = httpd_ws_recv_frame(req_, &frame, 0U);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return WsFrameInfo{
        .type = from_httpd_ws_type(frame.type),
        .final = frame.final,
        .len = frame.len,
        .left_len = frame.left_len,
    };
}

core::Result<WsFrameInfo> HttpRequest::recv_ws_frame(std::span<std::byte> buf) noexcept {
    if (buf.empty() || buf.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    httpd_ws_frame_t frame{};
    frame.payload = reinterpret_cast<uint8_t *>(buf.data());
    const esp_err_t err = httpd_ws_recv_frame(req_, &frame, buf.size());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return WsFrameInfo{
        .type = from_httpd_ws_type(frame.type),
        .final = frame.final,
        .len = frame.len,
        .left_len = frame.left_len,
    };
}

core::Result<WsFrameInfo> HttpRequest::recv_ws_frame(WsFrameInfo info,
                                                     std::span<std::byte> buf) noexcept {
    if (req_ == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (info.len == 0U) {
        return WsFrameInfo{
            .type = info.type,
            .final = info.final,
            .len = 0U,
            .left_len = 0U,
        };
    }
    if (buf.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (buf.size() < info.len) {
        return std::unexpected(core::Error::invalid_size());
    }
    httpd_ws_frame_t frame{};
    frame.final = info.final;
    frame.type = to_httpd_ws_type(info.type);
    frame.payload = reinterpret_cast<uint8_t *>(buf.data());
    frame.len = info.len;
    frame.left_len = info.left_len;
    const esp_err_t err = httpd_ws_recv_frame(req_, &frame, buf.size());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return WsFrameInfo{
        .type = from_httpd_ws_type(frame.type),
        .final = frame.final,
        .len = frame.len,
        .left_len = frame.left_len,
    };
}

core::Result<WsFrameInfo> HttpRequest::recv_ws_frame_part(WsFrameInfo state,
                                                          std::span<std::byte> buf) noexcept {
    if (buf.empty() || buf.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    httpd_ws_frame_t frame{};
    frame.type = to_httpd_ws_type(state.type);
    frame.final = state.final;
    frame.len = state.len;
    frame.left_len = state.left_len;
    frame.payload = reinterpret_cast<uint8_t *>(buf.data());
    const esp_err_t err = httpd_ws_recv_frame_part(req_, &frame, buf.size());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return WsFrameInfo{
        .type = from_httpd_ws_type(frame.type),
        .final = frame.final,
        .len = frame.len,
        .left_len = frame.left_len,
    };
}

core::Status HttpRequest::send_ws_frame(WsFrameType type, std::span<const std::byte> payload,
                                        bool final, bool fragmented) noexcept {
    httpd_ws_frame_t frame{};
    frame.final = final;
    frame.fragmented = fragmented;
    frame.type = to_httpd_ws_type(type);
    frame.payload =
        payload.empty() ? nullptr
                        : const_cast<uint8_t *>(reinterpret_cast<const uint8_t *>(payload.data()));
    frame.len = payload.size();
    return core::make_status(httpd_ws_send_frame(req_, &frame));
}

core::Status HttpRequest::send_ws_text(std::string_view text, bool final,
                                       bool fragmented) noexcept {
    return send_ws_frame(WsFrameType::Text, std::as_bytes(std::span{text}), final, fragmented);
}

#endif // CONFIG_HTTPD_WS_SUPPORT

// ---------------------------------------------------------------------------
// AsyncHttpRequest
// ---------------------------------------------------------------------------

void AsyncHttpRequest::reset() noexcept {
    if (req_ != nullptr) {
        httpd_req_t *raw = std::exchange(req_, nullptr);
        (void)httpd_req_async_handler_complete(raw);
    }
}

core::Status AsyncHttpRequest::complete() noexcept {
    if (req_ == nullptr) {
        return {};
    }
    httpd_req_t *raw = std::exchange(req_, nullptr);
    return core::make_status(httpd_req_async_handler_complete(raw));
}

// ---------------------------------------------------------------------------
// UriRegistration
// ---------------------------------------------------------------------------

void UriRegistration::reset() noexcept {
    if (handle_ == nullptr || id_ == 0ULL) {
        return;
    }
    const httpd_handle_t hd = std::exchange(handle_, nullptr);
    const uint64_t id = std::exchange(id_, 0ULL);
    (void)unregister_uri_by_id(hd, id);
}

core::Status UriRegistration::unregister() noexcept {
    if (handle_ == nullptr || id_ == 0ULL) {
        return {};
    }
    const httpd_handle_t hd = std::exchange(handle_, nullptr);
    const uint64_t id = std::exchange(id_, 0ULL);
    return core::make_status(unregister_uri_by_id(hd, id));
}

// ---------------------------------------------------------------------------
// HttpServerView
// ---------------------------------------------------------------------------

core::Status HttpServerView::register_uri(const UriConfig &config,
                                          UriHandler handler) const noexcept {
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    auto res = register_uri_impl(handle_, config, std::move(handler), WsHandshakeCallbacks{});
#else
    auto res = register_uri_impl(handle_, config, std::move(handler));
#endif
    if (!res.has_value()) {
        return std::unexpected(res.error());
    }
    return {};
}

core::Result<UriRegistration>
HttpServerView::register_uri_scoped(const UriConfig &config, UriHandler handler) const noexcept {
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    auto res = register_uri_impl(handle_, config, std::move(handler), WsHandshakeCallbacks{});
#else
    auto res = register_uri_impl(handle_, config, std::move(handler));
#endif
    if (!res.has_value()) {
        return std::unexpected(res.error());
    }
    return UriRegistration{handle_, static_cast<uint64_t>(*res)};
}

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)

core::Status HttpServerView::register_ws_uri(const UriConfig &config, UriHandler handler,
                                             WsHandshakeCallbacks hs_cbs) const noexcept {
    auto res = register_uri_impl(handle_, config, std::move(handler), std::move(hs_cbs));
    if (!res.has_value()) {
        return std::unexpected(res.error());
    }
    return {};
}

core::Result<UriRegistration>
HttpServerView::register_ws_uri_scoped(const UriConfig &config, UriHandler handler,
                                       WsHandshakeCallbacks hs_cbs) const noexcept {
    auto res = register_uri_impl(handle_, config, std::move(handler), std::move(hs_cbs));
    if (!res.has_value()) {
        return std::unexpected(res.error());
    }
    return UriRegistration{handle_, static_cast<uint64_t>(*res)};
}

#endif // CONFIG_HTTPD_WS_SUPPORT

core::Status HttpServerView::unregister_uri(core::zstring_view uri,
                                            HttpMethod method) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (method == HttpMethod::Unknown) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const esp_err_t err =
        httpd_unregister_uri_handler(handle_, uri.c_str(), to_httpd_method(method));
    if (err == ESP_OK) {
        if (UriHandlerBox *box =
                callback_registry().remove_uri(handle_, uri.c_str(), method);
            box != nullptr) {
            box->release_ref();
        }
    }
    return core::make_status(err);
}

core::Status HttpServerView::unregister_uri(core::zstring_view uri) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const esp_err_t err = httpd_unregister_uri(handle_, uri.c_str());
    if (err == ESP_OK) {
        UriHandlerBox *removed =
            callback_registry().remove_uri_all_methods(handle_, uri.c_str());
        while (removed != nullptr) {
            UriHandlerBox *next = removed->next;
            removed->next = nullptr;
            removed->release_ref();
            removed = next;
        }
    }
    return core::make_status(err);
}

core::Status HttpServerView::register_err_handler(HttpErrorCode code,
                                                  ErrHandler handler) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!is_valid_http_error_code(code)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (!handler) {
        return unregister_err_handler(code);
    }

    auto *box = new (std::nothrow) ErrHandlerBox{};
    if (box == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    box->handle = handle_;
    box->code = code;
    box->handler = std::move(handler);

    ErrHandlerBox *old = callback_registry().replace_err_handler(handle_, code, box);
    const esp_err_t err =
        httpd_register_err_handler(handle_, to_httpd_err_code(code), &err_trampoline);
    if (err != ESP_OK) {
        if (callback_registry().rollback_err_handler(box, old)) {
            box->release_ref();
        } else if (old != nullptr) {
            old->release_ref();
        }
        return std::unexpected(core::Error{err});
    }
    if (old != nullptr) {
        old->release_ref();
    }
    return {};
}

core::Status HttpServerView::unregister_err_handler(HttpErrorCode code) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!is_valid_http_error_code(code)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const esp_err_t err =
        httpd_register_err_handler(handle_, to_httpd_err_code(code), nullptr);
    if (err == ESP_OK) {
        if (ErrHandlerBox *old =
                callback_registry().replace_err_handler(handle_, code, nullptr);
            old != nullptr) {
            old->release_ref();
        }
    }
    return core::make_status(err);
}

core::Status HttpServerView::queue_work(WorkCallback work) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!work) {
        return std::unexpected(core::Error::invalid_arg());
    }
    auto *box = new (std::nothrow) WorkBox{};
    if (box == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    box->handle = handle_;
    box->callback = std::move(work);
    callback_registry().add_work(box);

    const esp_err_t err = httpd_queue_work(handle_, &work_trampoline, box);
    if (err != ESP_OK) {
        if (callback_registry().unlink_work(box)) {
            delete box;
        }
        return std::unexpected(core::Error{err});
    }
    return {};
}

core::Status HttpServerView::sess_trigger_close(int sockfd) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(httpd_sess_trigger_close(handle_, sockfd));
}

core::Status HttpServerView::sess_update_lru_counter(int sockfd) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(httpd_sess_update_lru_counter(handle_, sockfd));
}

core::Result<std::size_t>
HttpServerView::get_client_list(std::span<int> client_fds) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (client_fds.data() == nullptr || client_fds.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    std::size_t fds = client_fds.size();
    const esp_err_t err = httpd_get_client_list(handle_, &fds, client_fds.data());
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return fds;
}

void *HttpServerView::sess_get_ctx(int sockfd) const noexcept {
    return handle_ != nullptr ? httpd_sess_get_ctx(handle_, sockfd) : nullptr;
}

void HttpServerView::sess_set_ctx(int sockfd, void *ctx,
                                  httpd_free_ctx_fn_t free_fn) const noexcept {
    if (handle_ != nullptr) {
        httpd_sess_set_ctx(handle_, sockfd, ctx, free_fn);
    }
}

void *HttpServerView::sess_get_transport_ctx(int sockfd) const noexcept {
    return handle_ != nullptr ? httpd_sess_get_transport_ctx(handle_, sockfd) : nullptr;
}

void HttpServerView::sess_set_transport_ctx(int sockfd, void *ctx,
                                            httpd_free_ctx_fn_t free_fn) const noexcept {
    if (handle_ != nullptr) {
        httpd_sess_set_transport_ctx(handle_, sockfd, ctx, free_fn);
    }
}

void *HttpServerView::global_user_ctx() const noexcept {
    return handle_ != nullptr ? httpd_get_global_user_ctx(handle_) : nullptr;
}

void *HttpServerView::global_transport_ctx() const noexcept {
    return handle_ != nullptr ? httpd_get_global_transport_ctx(handle_) : nullptr;
}

core::Status HttpServerView::set_recv_override(int sockfd, httpd_recv_func_t fn) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(httpd_sess_set_recv_override(handle_, sockfd, fn));
}

core::Status HttpServerView::set_send_override(int sockfd, httpd_send_func_t fn) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(httpd_sess_set_send_override(handle_, sockfd, fn));
}

core::Status HttpServerView::set_pending_override(int sockfd,
                                                  httpd_pending_func_t fn) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(httpd_sess_set_pending_override(handle_, sockfd, fn));
}

core::Result<std::size_t> HttpServerView::socket_send(int sockfd, std::span<const std::byte> data,
                                                      int flags) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const char *dummy = "";
    const char *src =
        data.data() != nullptr ? reinterpret_cast<const char *>(data.data()) : dummy;
    const int ret = httpd_socket_send(handle_, sockfd, src, data.size(), flags);
    return map_sock_result(ret);
}

core::Result<std::size_t> HttpServerView::socket_recv(int sockfd, std::span<std::byte> buf,
                                                      int flags) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    char dummy = '\0';
    char *dst = buf.data() != nullptr ? reinterpret_cast<char *>(buf.data()) : &dummy;
    const int ret = httpd_socket_recv(handle_, sockfd, dst, buf.size(), flags);
    return map_sock_result(ret);
}

HttpServerEventId HttpServerView::state() const noexcept {
    return static_cast<HttpServerEventId>(httpd_get_server_state(handle_));
}

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)

WsClientInfo HttpServerView::ws_client_info(int sockfd) const noexcept {
    if (handle_ == nullptr) {
        return WsClientInfo::Invalid;
    }
    return static_cast<WsClientInfo>(httpd_ws_get_fd_info(handle_, sockfd));
}

core::Status HttpServerView::ws_send_frame_async(int sockfd, WsFrameType type,
                                                 std::span<const std::byte> payload, bool final,
                                                 bool fragmented) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    httpd_ws_frame_t frame{};
    frame.final = final;
    frame.fragmented = fragmented;
    frame.type = to_httpd_ws_type(type);
    frame.payload =
        payload.empty() ? nullptr
                        : const_cast<uint8_t *>(reinterpret_cast<const uint8_t *>(payload.data()));
    frame.len = payload.size();
    return core::make_status(httpd_ws_send_frame_async(handle_, sockfd, &frame));
}

core::Status HttpServerView::ws_send_data(int sockfd, WsFrameType type,
                                          std::span<const std::byte> payload, bool final,
                                          bool fragmented) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    httpd_ws_frame_t frame{};
    frame.final = final;
    frame.fragmented = fragmented;
    frame.type = to_httpd_ws_type(type);
    frame.payload =
        payload.empty() ? nullptr
                        : const_cast<uint8_t *>(reinterpret_cast<const uint8_t *>(payload.data()));
    frame.len = payload.size();
    return core::make_status(httpd_ws_send_data(handle_, sockfd, &frame));
}

core::Status HttpServerView::ws_send_data_async(
    int sockfd, WsFrameType type, std::span<const std::byte> payload,
    core::TaskCallback<void(core::Status, int)> on_complete, bool final,
    bool fragmented) const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    httpd_ws_frame_t frame{};
    frame.final = final;
    frame.fragmented = fragmented;
    frame.type = to_httpd_ws_type(type);
    frame.payload =
        payload.empty() ? nullptr
                        : const_cast<uint8_t *>(reinterpret_cast<const uint8_t *>(payload.data()));
    frame.len = payload.size();

    if (!on_complete) {
        return core::make_status(
            httpd_ws_send_data_async(handle_, sockfd, &frame, nullptr, nullptr));
    }

    auto *box = new (std::nothrow) WsAsyncBox{};
    if (box == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    box->handle = handle_;
    box->callback = std::move(on_complete);
    callback_registry().add_ws_async(box);

    const esp_err_t err = httpd_ws_send_data_async(handle_, sockfd, &frame,
                                                   &ws_async_trampoline, box);
    if (err != ESP_OK) {
        if (callback_registry().unlink_ws_async(box)) {
            delete box;
        }
        return std::unexpected(core::Error{err});
    }
    return {};
}

#endif // CONFIG_HTTPD_WS_SUPPORT

// ---------------------------------------------------------------------------
// HttpServer
// ---------------------------------------------------------------------------

namespace detail {

void purge_server_callbacks(httpd_handle_t handle) noexcept {
    if (handle != nullptr) {
        callback_registry().purge_handle(handle);
    }
}

void HttpServerTraits::destroy(Pointer handle) noexcept {
    if (handle != nullptr) {
        if (httpd_stop(handle) == ESP_OK) {
            callback_registry().purge_handle(handle);
        }
    }
}

} // namespace detail

core::Result<HttpServer> HttpServer::create(const HttpServerConfig &config) noexcept {
    if (config.stack_size == 0U ||
        config.stack_size > static_cast<std::size_t>(std::numeric_limits<uint16_t>::max())) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.core_id.has_value() && *config.core_id >= soc::caps::kCpuCores) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (config.recv_wait_timeout.count() < 0 ||
        config.recv_wait_timeout.count() > std::numeric_limits<uint16_t>::max() ||
        config.send_wait_timeout.count() < 0 ||
        config.send_wait_timeout.count() > std::numeric_limits<uint16_t>::max() ||
        config.linger_timeout.count() < 0 ||
        config.linger_timeout.count() > std::numeric_limits<int>::max() ||
        config.keep_alive_idle.count() < 0 ||
        config.keep_alive_idle.count() > std::numeric_limits<int>::max() ||
        config.keep_alive_interval.count() < 0 ||
        config.keep_alive_interval.count() > std::numeric_limits<int>::max() ||
        config.keep_alive_count < 0) {
        return std::unexpected(core::Error::invalid_arg());
    }

    struct ifreq ifr{};
    if (config.if_name.has_value()) {
        const core::zstring_view name = *config.if_name;
        if (name.empty() || name.size() >= sizeof(ifr.ifr_name)) {
            return std::unexpected(core::Error::invalid_arg());
        }
        std::memcpy(ifr.ifr_name, name.data(), name.size());
        ifr.ifr_name[name.size()] = '\0';
    }

    httpd_config_t c_cfg{};
    c_cfg.task_priority = config.task_priority;
    c_cfg.stack_size = config.stack_size;
    c_cfg.core_id =
        config.core_id.has_value() ? static_cast<BaseType_t>(*config.core_id) : tskNO_AFFINITY;
    c_cfg.task_caps =
        config.task_caps.has_value()
            ? *config.task_caps
            : static_cast<uint32_t>(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    c_cfg.max_req_hdr_len = config.max_req_hdr_len;
    c_cfg.max_uri_len = config.max_uri_len;
    c_cfg.server_port = config.server_port;
    c_cfg.ctrl_port = config.ctrl_port;
    c_cfg.max_open_sockets = config.max_open_sockets;
    c_cfg.max_uri_handlers = config.max_uri_handlers;
    c_cfg.max_resp_headers = config.max_resp_headers;
    c_cfg.backlog_conn = config.backlog_conn;
    c_cfg.lru_purge_enable = config.lru_purge_enable;
    c_cfg.recv_wait_timeout = static_cast<uint16_t>(config.recv_wait_timeout.count());
    c_cfg.send_wait_timeout = static_cast<uint16_t>(config.send_wait_timeout.count());
    c_cfg.global_user_ctx = config.global_user_ctx;
    c_cfg.global_user_ctx_free_fn = config.global_user_ctx_free_fn;
    c_cfg.global_transport_ctx = nullptr;
    c_cfg.global_transport_ctx_free_fn = nullptr;
    c_cfg.enable_so_linger = config.enable_so_linger;
    c_cfg.linger_timeout = static_cast<int>(config.linger_timeout.count());
    c_cfg.keep_alive_enable = config.keep_alive_enable;
    c_cfg.keep_alive_idle = static_cast<int>(config.keep_alive_idle.count());
    c_cfg.keep_alive_interval = static_cast<int>(config.keep_alive_interval.count());
    c_cfg.keep_alive_count = config.keep_alive_count;
    c_cfg.if_name = config.if_name.has_value() ? &ifr : nullptr;
    c_cfg.open_fn = config.open_fn;
    c_cfg.close_fn = config.close_fn;
    if (config.custom_uri_match_fn != nullptr) {
        c_cfg.uri_match_fn = config.custom_uri_match_fn;
    } else if (config.uri_match_wildcard) {
        c_cfg.uri_match_fn = &httpd_uri_match_wildcard;
    } else {
        c_cfg.uri_match_fn = nullptr;
    }

    httpd_handle_t raw = nullptr;
    const esp_err_t err = httpd_start(&raw, &c_cfg);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return HttpServer{raw};
}

core::Status HttpServer::stop() noexcept {
    if (!handle_.is_valid()) {
        return std::unexpected(core::Error::invalid_state());
    }
    const httpd_handle_t raw = handle_.release();
    const esp_err_t err = httpd_stop(raw);
    if (err == ESP_OK) {
        callback_registry().purge_handle(raw);
    }
    return core::make_status(err);
}

} // namespace idf_cpp::http
