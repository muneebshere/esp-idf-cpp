#include "idf_cpp/tls/credentials.hpp"

#include <atomic>
#include <cstdint>
#include <limits>
#include <utility>

#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE) && (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
#include "esp_crt_bundle.h"
#endif
#include "esp_log.h"
#include "esp_tls.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#pragma GCC diagnostic pop
#include "sdkconfig.h"

namespace idf_cpp::tls {

namespace {

portMUX_TYPE g_ca_store_init_mux = portMUX_INITIALIZER_UNLOCKED;
StaticSemaphore_t g_ca_store_mutex_buf{};
SemaphoreHandle_t g_ca_store_mutex{nullptr};
std::atomic<std::uint32_t> g_global_ca_active_sessions{0U};

SemaphoreHandle_t ca_store_mutex() noexcept {
    if (g_ca_store_mutex == nullptr) {
        portENTER_CRITICAL(&g_ca_store_init_mux);
        if (g_ca_store_mutex == nullptr) {
            g_ca_store_mutex = xSemaphoreCreateMutexStatic(&g_ca_store_mutex_buf);
        }
        portEXIT_CRITICAL(&g_ca_store_init_mux);
    }
    return g_ca_store_mutex;
}

class CaStoreMutexGuard final {
public:
    CaStoreMutexGuard() noexcept : mtx_(ca_store_mutex()) {
        if (mtx_ != nullptr) {
            (void)xSemaphoreTake(mtx_, portMAX_DELAY);
        }
    }
    ~CaStoreMutexGuard() noexcept {
        if (mtx_ != nullptr) {
            (void)xSemaphoreGive(mtx_);
        }
    }
    CaStoreMutexGuard(const CaStoreMutexGuard&) = delete;
    CaStoreMutexGuard& operator=(const CaStoreMutexGuard&) = delete;

private:
    SemaphoreHandle_t mtx_{nullptr};
};

} // namespace

namespace detail {

void acquire_global_ca_session() noexcept {
    const CaStoreMutexGuard lock;
    g_global_ca_active_sessions.fetch_add(1U, std::memory_order_acq_rel);
}

void release_global_ca_session() noexcept {
    const CaStoreMutexGuard lock;
    const std::uint32_t cur = g_global_ca_active_sessions.load(std::memory_order_acquire);
    if (cur > 0U) {
        g_global_ca_active_sessions.fetch_sub(1U, std::memory_order_acq_rel);
    }
}

} // namespace detail

core::Status CrtBundle::set_custom(std::span<const std::byte> pinned_bundle) noexcept {
#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE) && (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
    if (pinned_bundle.empty() || pinned_bundle.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if ((reinterpret_cast<std::uintptr_t>(pinned_bundle.data()) % alignof(std::uint32_t)) != 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(
        esp_crt_bundle_set(reinterpret_cast<const std::uint8_t*>(pinned_bundle.data()),
                           pinned_bundle.size()));
#else
    (void)pinned_bundle;
    return std::unexpected(core::Error::not_supported());
#endif
}

void CrtBundle::reset_to_default() noexcept {
#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE) && (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
    esp_crt_bundle_detach(nullptr);
#endif
}

CrtBundle::AttachFn CrtBundle::native_attach_fn() noexcept {
#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE) && (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
    return &esp_crt_bundle_attach;
#else
    return nullptr;
#endif
}

core::Status GlobalCaStore::init() noexcept {
    const CaStoreMutexGuard lock;
    return core::make_status(esp_tls_init_global_ca_store());
}

core::Status GlobalCaStore::set(const CertificateData& ca_cert) noexcept {
    const NativeBufferView view = to_native_buffer(ca_cert);
    if (view.data == nullptr || view.size == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (view.size > std::numeric_limits<unsigned int>::max()) {
        return std::unexpected(core::Error::invalid_size());
    }
    const CaStoreMutexGuard lock;
    if (g_global_ca_active_sessions.load(std::memory_order_acquire) > 0U) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(esp_tls_set_global_ca_store(
        reinterpret_cast<const unsigned char*>(view.data),
        static_cast<unsigned int>(view.size)));
}

core::Status GlobalCaStore::free() noexcept {
    const CaStoreMutexGuard lock;
    if (g_global_ca_active_sessions.load(std::memory_order_acquire) > 0U) {
        return std::unexpected(core::Error::invalid_state());
    }
    esp_tls_free_global_ca_store();
    return {};
}

core::Result<ScopedGlobalCaStore> ScopedGlobalCaStore::create(
    const CertificateData& ca_cert) noexcept {
    IDF_CPP_RETURN_IF_ERROR(GlobalCaStore::set(ca_cert));
    return ScopedGlobalCaStore{true};
}

ScopedGlobalCaStore::ScopedGlobalCaStore(ScopedGlobalCaStore&& other) noexcept
    : active_(std::exchange(other.active_, false)) {}

ScopedGlobalCaStore& ScopedGlobalCaStore::operator=(ScopedGlobalCaStore&& other) noexcept {
    if (this != &other) {
        if (const auto st = reset(); !st.has_value()) {
            ESP_LOGE("idf_tls", "GlobalCaStore release failed: 0x%x",
                     static_cast<unsigned>(st.error().code()));
            (void)st;
        }
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

ScopedGlobalCaStore::~ScopedGlobalCaStore() {
    if (const auto st = reset(); !st.has_value()) {
        ESP_LOGE("idf_tls", "GlobalCaStore destructor release failed: 0x%x",
                 static_cast<unsigned>(st.error().code()));
        (void)st;
    }
}

core::Status ScopedGlobalCaStore::reset() noexcept {
    if (!active_) {
        return {};
    }
    core::Status st = GlobalCaStore::free();
    if (st.has_value()) {
        active_ = false;
    }
    return st;
}

} // namespace idf_cpp::tls
