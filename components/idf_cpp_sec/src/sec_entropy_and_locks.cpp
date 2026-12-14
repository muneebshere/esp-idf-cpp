#include "idf_cpp/sec/entropy_and_locks.hpp"

#include <cstdint>
#include <span>
#include <utility>

#include "bootloader_random.h"
#include "esp_crypto_lock.h"
#include "esp_crypto_periph_clk.h"
#include "esp_random.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#pragma GCC diagnostic pop
#include "sdkconfig.h"
#include "soc/soc_caps.h"

namespace idf_cpp::sec {

namespace {

portMUX_TYPE g_rng_init_mux = portMUX_INITIALIZER_UNLOCKED;
StaticSemaphore_t g_rng_mutex_buf{};
SemaphoreHandle_t g_rng_mutex{nullptr};
uint32_t g_bootloader_rng_refs{0U};

SemaphoreHandle_t rng_mutex() noexcept {
    if (g_rng_mutex == nullptr) {
        portENTER_CRITICAL(&g_rng_init_mux);
        if (g_rng_mutex == nullptr) {
            g_rng_mutex = xSemaphoreCreateMutexStatic(&g_rng_mutex_buf);
        }
        portEXIT_CRITICAL(&g_rng_init_mux);
    }
    return g_rng_mutex;
}

} // namespace

BootloaderRandomEntropyGuard::BootloaderRandomEntropyGuard(
    BootloaderRandomEntropyGuard &&other) noexcept
    : active_(std::exchange(other.active_, false)) {}

BootloaderRandomEntropyGuard &BootloaderRandomEntropyGuard::operator=(
    BootloaderRandomEntropyGuard &&other) noexcept {
    if (this != &other) {
        release();
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

BootloaderRandomEntropyGuard::~BootloaderRandomEntropyGuard() noexcept {
    release();
}

BootloaderRandomEntropyGuard BootloaderRandomEntropyGuard::acquire() noexcept {
    SemaphoreHandle_t mtx = rng_mutex();
    if (mtx != nullptr) {
        (void)xSemaphoreTake(mtx, portMAX_DELAY);
    }
    if (g_bootloader_rng_refs == 0U) {
        bootloader_random_enable();
    }
    ++g_bootloader_rng_refs;
    if (mtx != nullptr) {
        (void)xSemaphoreGive(mtx);
    }
    return BootloaderRandomEntropyGuard{true};
}

void BootloaderRandomEntropyGuard::release() noexcept {
    if (!active_) {
        return;
    }
    active_ = false;
    SemaphoreHandle_t mtx = rng_mutex();
    if (mtx != nullptr) {
        (void)xSemaphoreTake(mtx, portMAX_DELAY);
    }
    if (g_bootloader_rng_refs > 0U) {
        --g_bootloader_rng_refs;
        if (g_bootloader_rng_refs == 0U) {
            bootloader_random_disable();
        }
    }
    if (mtx != nullptr) {
        (void)xSemaphoreGive(mtx);
    }
}

void bootloader_fill_random(std::span<std::byte> out) noexcept {
    if (!out.empty()) {
        esp_fill_random(out.data(), out.size());
    }
}

#if (defined(SOC_SHA_SUPPORTED) && (SOC_SHA_SUPPORTED)) || \
    (defined(SOC_AES_SUPPORTED) && (SOC_AES_SUPPORTED))
template <>
CryptoLockGuard<CryptoLockKind::ShaAes>
CryptoLockGuard<CryptoLockKind::ShaAes>::acquire() noexcept {
    esp_crypto_sha_aes_lock_acquire();
    return CryptoLockGuard{true};
}

template <>
void CryptoLockGuard<CryptoLockKind::ShaAes>::release() noexcept {
    if (locked_) {
        locked_ = false;
        esp_crypto_sha_aes_lock_release();
    }
}
#endif

#if defined(SOC_MPI_SUPPORTED) && (SOC_MPI_SUPPORTED)
template <>
CryptoLockGuard<CryptoLockKind::Mpi> CryptoLockGuard<CryptoLockKind::Mpi>::acquire() noexcept {
    esp_crypto_mpi_lock_acquire();
    return CryptoLockGuard{true};
}

template <>
void CryptoLockGuard<CryptoLockKind::Mpi>::release() noexcept {
    if (locked_) {
        locked_ = false;
        esp_crypto_mpi_lock_release();
    }
}
#endif

#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
template <>
CryptoLockGuard<CryptoLockKind::Hmac> CryptoLockGuard<CryptoLockKind::Hmac>::acquire() noexcept {
    esp_crypto_hmac_lock_acquire();
    return CryptoLockGuard{true};
}

template <>
void CryptoLockGuard<CryptoLockKind::Hmac>::release() noexcept {
    if (locked_) {
        locked_ = false;
        esp_crypto_hmac_lock_release();
    }
}
#endif

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
template <>
CryptoLockGuard<CryptoLockKind::DigSign>
CryptoLockGuard<CryptoLockKind::DigSign>::acquire() noexcept {
    esp_crypto_ds_lock_acquire();
    return CryptoLockGuard{true};
}

template <>
void CryptoLockGuard<CryptoLockKind::DigSign>::release() noexcept {
    if (locked_) {
        locked_ = false;
        esp_crypto_ds_lock_release();
    }
}
#endif

#if (defined(SOC_SHA_CRYPTO_DMA) && (SOC_SHA_CRYPTO_DMA)) || \
    (defined(SOC_AES_CRYPTO_DMA) && (SOC_AES_CRYPTO_DMA))
template <>
CryptoLockGuard<CryptoLockKind::CryptoDma>
CryptoLockGuard<CryptoLockKind::CryptoDma>::acquire() noexcept {
    esp_crypto_dma_lock_acquire();
    return CryptoLockGuard{true};
}

template <>
void CryptoLockGuard<CryptoLockKind::CryptoDma>::release() noexcept {
    if (locked_) {
        locked_ = false;
        esp_crypto_dma_lock_release();
    }
}
#endif

#if defined(SOC_ECC_SUPPORTED) && (SOC_ECC_SUPPORTED)
template <>
CryptoLockGuard<CryptoLockKind::Ecc> CryptoLockGuard<CryptoLockKind::Ecc>::acquire() noexcept {
    esp_crypto_ecc_lock_acquire();
    return CryptoLockGuard{true};
}

template <>
void CryptoLockGuard<CryptoLockKind::Ecc>::release() noexcept {
    if (locked_) {
        locked_ = false;
        esp_crypto_ecc_lock_release();
    }
}
#endif

#if defined(SOC_ECDSA_SUPPORTED) && (SOC_ECDSA_SUPPORTED)
template <>
CryptoLockGuard<CryptoLockKind::Ecdsa>
CryptoLockGuard<CryptoLockKind::Ecdsa>::acquire() noexcept {
    esp_crypto_ecdsa_lock_acquire();
    return CryptoLockGuard{true};
}

template <>
void CryptoLockGuard<CryptoLockKind::Ecdsa>::release() noexcept {
    if (locked_) {
        locked_ = false;
        esp_crypto_ecdsa_lock_release();
    }
}
#endif

#if defined(SOC_KEY_MANAGER_SUPPORTED) && (SOC_KEY_MANAGER_SUPPORTED)
template <>
CryptoLockGuard<CryptoLockKind::KeyManager>
CryptoLockGuard<CryptoLockKind::KeyManager>::acquire() noexcept {
    esp_crypto_key_manager_lock_acquire();
    return CryptoLockGuard{true};
}

template <>
void CryptoLockGuard<CryptoLockKind::KeyManager>::release() noexcept {
    if (locked_) {
        locked_ = false;
        esp_crypto_key_manager_lock_release();
    }
}
#endif

// ---------------------------------------------------------------------------
// CryptoPeriphClockGuard Specializations
// ---------------------------------------------------------------------------

#if defined(SOC_AES_SUPPORTED) && (SOC_AES_SUPPORTED)
template <>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Aes>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Aes>::enable() noexcept {
    esp_crypto_aes_enable_periph_clk(true);
    return CryptoPeriphClockGuard{true};
}

template <>
void CryptoPeriphClockGuard<CryptoPeriphClockKind::Aes>::disable() noexcept {
    if (enabled_) {
        enabled_ = false;
        esp_crypto_aes_enable_periph_clk(false);
    }
}
#endif

#if defined(SOC_SHA_SUPPORTED) && (SOC_SHA_SUPPORTED)
template <>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Sha>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Sha>::enable() noexcept {
    esp_crypto_sha_enable_periph_clk(true);
    return CryptoPeriphClockGuard{true};
}

template <>
void CryptoPeriphClockGuard<CryptoPeriphClockKind::Sha>::disable() noexcept {
    if (enabled_) {
        enabled_ = false;
        esp_crypto_sha_enable_periph_clk(false);
    }
}
#endif

#if defined(SOC_MPI_SUPPORTED) && (SOC_MPI_SUPPORTED)
template <>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Mpi>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Mpi>::enable() noexcept {
    esp_crypto_mpi_enable_periph_clk(true);
    return CryptoPeriphClockGuard{true};
}

template <>
void CryptoPeriphClockGuard<CryptoPeriphClockKind::Mpi>::disable() noexcept {
    if (enabled_) {
        enabled_ = false;
        esp_crypto_mpi_enable_periph_clk(false);
    }
}
#endif

#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED) && !defined(CONFIG_IDF_TARGET_ESP32S2)
template <>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Hmac>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Hmac>::enable() noexcept {
    esp_crypto_hmac_enable_periph_clk(true);
    return CryptoPeriphClockGuard{true};
}

template <>
void CryptoPeriphClockGuard<CryptoPeriphClockKind::Hmac>::disable() noexcept {
    if (enabled_) {
        enabled_ = false;
        esp_crypto_hmac_enable_periph_clk(false);
    }
}
#endif

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    !defined(CONFIG_IDF_TARGET_ESP32S2)
template <>
CryptoPeriphClockGuard<CryptoPeriphClockKind::DigSign>
CryptoPeriphClockGuard<CryptoPeriphClockKind::DigSign>::enable() noexcept {
    esp_crypto_ds_enable_periph_clk(true);
    return CryptoPeriphClockGuard{true};
}

template <>
void CryptoPeriphClockGuard<CryptoPeriphClockKind::DigSign>::disable() noexcept {
    if (enabled_) {
        enabled_ = false;
        esp_crypto_ds_enable_periph_clk(false);
    }
}
#endif

#if defined(SOC_ECC_SUPPORTED) && (SOC_ECC_SUPPORTED)
template <>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Ecc>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Ecc>::enable() noexcept {
    esp_crypto_ecc_enable_periph_clk(true);
    return CryptoPeriphClockGuard{true};
}

template <>
void CryptoPeriphClockGuard<CryptoPeriphClockKind::Ecc>::disable() noexcept {
    if (enabled_) {
        enabled_ = false;
        esp_crypto_ecc_enable_periph_clk(false);
    }
}
#endif

#if defined(SOC_ECDSA_SUPPORTED) && (SOC_ECDSA_SUPPORTED)
template <>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Ecdsa>
CryptoPeriphClockGuard<CryptoPeriphClockKind::Ecdsa>::enable() noexcept {
    esp_crypto_ecdsa_enable_periph_clk(true);
    return CryptoPeriphClockGuard{true};
}

template <>
void CryptoPeriphClockGuard<CryptoPeriphClockKind::Ecdsa>::disable() noexcept {
    if (enabled_) {
        enabled_ = false;
        esp_crypto_ecdsa_enable_periph_clk(false);
    }
}
#endif

#if defined(SOC_KEY_MANAGER_SUPPORTED) && (SOC_KEY_MANAGER_SUPPORTED)
template <>
CryptoPeriphClockGuard<CryptoPeriphClockKind::KeyManager>
CryptoPeriphClockGuard<CryptoPeriphClockKind::KeyManager>::enable() noexcept {
    esp_crypto_key_mgr_enable_periph_clk(true);
    return CryptoPeriphClockGuard{true};
}

template <>
void CryptoPeriphClockGuard<CryptoPeriphClockKind::KeyManager>::disable() noexcept {
    if (enabled_) {
        enabled_ = false;
        esp_crypto_key_mgr_enable_periph_clk(false);
    }
}
#endif

} // namespace idf_cpp::sec
