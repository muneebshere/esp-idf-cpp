#pragma once

/**
 * @file entropy_and_locks.hpp
 * @brief Scoped RAII bootloader SAR-ADC entropy, crypto peripheral locks, and peripheral clocks.
 *
 * Isolates bootloader_random.h, esp_crypto_lock.h, and esp_crypto_periph_clk.h behind
 * SoC-capability-constrained RAII guards (S0 + S1 link-safe, non-ISR task context).
 */

#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/sec/config.hpp"

namespace idf_cpp::sec {

/**
 * @brief Refcounted move-only RAII guard enabling bootloader SAR-ADC true-entropy mixing.
 *
 * Hardware conflict invariant: calling acquire() configures SAR-ADC noise entropy. Do NOT
 * hold this guard active simultaneously with Wi-Fi, Bluetooth/NimBLE RF, IEEE 802.15.4,
 * SAR ADC drivers, or (on classic ESP32 S0 only) I2S. Never call from ISR context.
 */
IDF_CPP_EXPORT class [[nodiscard]] BootloaderRandomEntropyGuard {
public:
    BootloaderRandomEntropyGuard() noexcept = default;
    BootloaderRandomEntropyGuard(const BootloaderRandomEntropyGuard &) = delete;
    BootloaderRandomEntropyGuard &operator=(const BootloaderRandomEntropyGuard &) = delete;
    BootloaderRandomEntropyGuard(BootloaderRandomEntropyGuard &&other) noexcept;
    BootloaderRandomEntropyGuard &operator=(BootloaderRandomEntropyGuard &&other) noexcept;
    ~BootloaderRandomEntropyGuard() noexcept;

    [[nodiscard]] static BootloaderRandomEntropyGuard acquire() noexcept;
    void release() noexcept;
    [[nodiscard]] bool is_active() const noexcept { return active_; }

private:
    explicit BootloaderRandomEntropyGuard(bool active) noexcept : active_(active) {}

    bool active_{false};
};

/// Fills output span using esp_fill_random() / bootloader entropy source.
IDF_CPP_EXPORT void bootloader_fill_random(std::span<std::byte> out) noexcept;

// ---------------------------------------------------------------------------
// Scoped Crypto Peripheral Mutex Locks (Task-Context Only — Never Call from ISR)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT enum class CryptoLockKind {
    ShaAes,
    Mpi,
    Hmac,
    DigSign,
    CryptoDma,
    Ecc,
    Ecdsa,
    KeyManager,
};

IDF_CPP_EXPORT template <CryptoLockKind Kind>
    requires(((Kind == CryptoLockKind::ShaAes) && (kHasSha || kHasAes)) ||
             ((Kind == CryptoLockKind::Mpi) && kHasMpi) ||
             ((Kind == CryptoLockKind::Hmac) && kHasHmacHardware) ||
             ((Kind == CryptoLockKind::DigSign) && kHasDigSignHardware) ||
             ((Kind == CryptoLockKind::CryptoDma) && kHasCryptoDma) ||
             ((Kind == CryptoLockKind::Ecc) && kHasEcc) ||
             ((Kind == CryptoLockKind::Ecdsa) && kHasEcdsa) ||
             ((Kind == CryptoLockKind::KeyManager) && kHasKeyManager))
class [[nodiscard]] CryptoLockGuard {
public:
    CryptoLockGuard() noexcept = default;
    [[nodiscard]] static CryptoLockGuard acquire() noexcept;

    CryptoLockGuard(const CryptoLockGuard &) = delete;
    CryptoLockGuard &operator=(const CryptoLockGuard &) = delete;
    CryptoLockGuard(CryptoLockGuard &&other) noexcept : locked_(other.locked_) {
        other.locked_ = false;
    }
    CryptoLockGuard &operator=(CryptoLockGuard &&other) noexcept {
        if (this != &other) {
            release();
            locked_ = other.locked_;
            other.locked_ = false;
        }
        return *this;
    }
    ~CryptoLockGuard() noexcept { release(); }

    void release() noexcept;
    [[nodiscard]] bool is_locked() const noexcept { return locked_; }

private:
    explicit CryptoLockGuard(bool locked) noexcept : locked_(locked) {}

    bool locked_{false};
};

// ---------------------------------------------------------------------------
// Scoped Crypto Peripheral Clocks (Separate Taxonomy from Mutex Locks)
// ---------------------------------------------------------------------------

/// Separate clock taxonomy: AES/SHA are distinct clocks and S2 HMAC/DS use ROM clocks.
IDF_CPP_EXPORT enum class CryptoPeriphClockKind {
    Aes,
    Sha,
    Mpi,
    Hmac,
    DigSign,
    Ecc,
    Ecdsa,
    KeyManager,
};

IDF_CPP_EXPORT template <CryptoPeriphClockKind Kind>
    requires(((Kind == CryptoPeriphClockKind::Aes) && kHasAes) ||
             ((Kind == CryptoPeriphClockKind::Sha) && kHasSha) ||
             ((Kind == CryptoPeriphClockKind::Mpi) && kHasMpi) ||
             ((Kind == CryptoPeriphClockKind::Hmac) && kHasHmacPeriphClk) ||
             ((Kind == CryptoPeriphClockKind::DigSign) && kHasDigSignPeriphClk) ||
             ((Kind == CryptoPeriphClockKind::Ecc) && kHasEcc) ||
             ((Kind == CryptoPeriphClockKind::Ecdsa) && kHasEcdsa) ||
             ((Kind == CryptoPeriphClockKind::KeyManager) && kHasKeyManager))
class [[nodiscard]] CryptoPeriphClockGuard {
public:
    CryptoPeriphClockGuard() noexcept = default;
    [[nodiscard]] static CryptoPeriphClockGuard enable() noexcept;

    CryptoPeriphClockGuard(const CryptoPeriphClockGuard &) = delete;
    CryptoPeriphClockGuard &operator=(const CryptoPeriphClockGuard &) = delete;
    CryptoPeriphClockGuard(CryptoPeriphClockGuard &&other) noexcept : enabled_(other.enabled_) {
        other.enabled_ = false;
    }
    CryptoPeriphClockGuard &operator=(CryptoPeriphClockGuard &&other) noexcept {
        if (this != &other) {
            disable();
            enabled_ = other.enabled_;
            other.enabled_ = false;
        }
        return *this;
    }
    ~CryptoPeriphClockGuard() noexcept { disable(); }

    void disable() noexcept;
    [[nodiscard]] bool is_enabled() const noexcept { return enabled_; }

private:
    explicit CryptoPeriphClockGuard(bool enabled) noexcept : enabled_(enabled) {}

    bool enabled_{false};
};

IDF_CPP_EXPORT using CryptoShaAesLockGuard = CryptoLockGuard<CryptoLockKind::ShaAes>;
IDF_CPP_EXPORT using CryptoMpiLockGuard = CryptoLockGuard<CryptoLockKind::Mpi>;

IDF_CPP_EXPORT using CryptoAesClockGuard = CryptoPeriphClockGuard<CryptoPeriphClockKind::Aes>;
IDF_CPP_EXPORT using CryptoShaClockGuard = CryptoPeriphClockGuard<CryptoPeriphClockKind::Sha>;
IDF_CPP_EXPORT using CryptoMpiClockGuard = CryptoPeriphClockGuard<CryptoPeriphClockKind::Mpi>;

} // namespace idf_cpp::sec
