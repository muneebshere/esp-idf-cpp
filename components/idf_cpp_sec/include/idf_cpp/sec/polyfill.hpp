#pragma once

/**
 * @file polyfill.hpp
 * @brief Polyfill #6 (ADR-009): Unified cross-chip MacEngine & Signer plus S1 HMAC / RSA-DS APIs.
 *
 * Bridges S1 hardware (SOC_HMAC_SUPPORTED / SOC_DIG_SIGN_SUPPORTED) and S0 (esp32) PSA Crypto
 * fallback without exposing esp_hmac.h, esp_ds.h, or psa/crypto_driver_esp_* headers.
 */

#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/sec/config.hpp"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/sec/error.hpp"
#include "idf_cpp/sec/types.hpp"

namespace idf_cpp::sec {

// ---------------------------------------------------------------------------
// S1 eFuse HMAC Types & Direct Helpers (SOC_HMAC_SUPPORTED)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT enum class EfuseHmacKeyBlock : uint8_t {
    Key0 = 0U,
    Key1 = 1U,
    Key2 = 2U,
    Key3 = 3U,
    Key4 = 4U,
    Key5 = 5U,
};

IDF_CPP_EXPORT inline constexpr std::size_t kEspHmacResultBytes = 32U;
IDF_CPP_EXPORT inline constexpr std::size_t kJtagTokenBytes = 32U;

/// Typed key-import payload mirroring esp_hmac_opaque_key_t.
IDF_CPP_EXPORT struct EfuseHmacKeyRef {
    EfuseHmacKeyBlock efuse_key_id{EfuseHmacKeyBlock::Key0};
};

// ---------------------------------------------------------------------------
// S1 RSA Digital Signature (DS) Types (SOC_DIG_SIGN_SUPPORTED)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT enum class RsaDsKeyLength : uint16_t {
    Bits1024 = 1024U,
    Bits2048 = 2048U,
    Bits3072 = 3072U,
    Bits4096 = 4096U,
};

IDF_CPP_EXPORT enum class RsaDsEncryptKeyType : uint8_t {
    Hmac = 0U,
    Aes = 1U,
};

/// Plaintext RSA operands mirroring esp_ds_p_data_t (~1.5 KB); zeroized on drop/move-from/clear().
IDF_CPP_EXPORT class RsaDsPlaintextParams {
public:
    RsaDsPlaintextParams() noexcept = default;
    RsaDsPlaintextParams(const RsaDsPlaintextParams &) = delete;
    RsaDsPlaintextParams &operator=(const RsaDsPlaintextParams &) = delete;
    RsaDsPlaintextParams(RsaDsPlaintextParams &&other) noexcept;
    RsaDsPlaintextParams &operator=(RsaDsPlaintextParams &&other) noexcept;
    ~RsaDsPlaintextParams() noexcept;

    void clear() noexcept;

    /// Sets little-endian Y, M, Rb arrays and Montgomery M_prime for the target key length.
    [[nodiscard]] core::Status set_operands(RsaDsKeyLength length,
                                            std::span<const uint32_t> y_le,
                                            std::span<const uint32_t> m_le,
                                            std::span<const uint32_t> rb_le,
                                            uint32_t m_prime) noexcept;

    [[nodiscard]] RsaDsKeyLength length() const noexcept { return length_; }
    [[nodiscard]] std::span<const uint32_t> y_le() const noexcept { return y_; }
    [[nodiscard]] std::span<const uint32_t> m_le() const noexcept { return m_; }
    [[nodiscard]] std::span<const uint32_t> rb_le() const noexcept { return rb_; }
    [[nodiscard]] uint32_t m_prime() const noexcept { return m_prime_; }

private:
    static constexpr std::size_t kMaxWords =
        (kDsMaxSignatureBits > 0U) ? (kDsMaxSignatureBits / 32U) : 1U;
    std::array<uint32_t, kMaxWords> y_{};
    std::array<uint32_t, kMaxWords> m_{};
    std::array<uint32_t, kMaxWords> rb_{};
    uint32_t m_prime_{0U};
    RsaDsKeyLength length_{RsaDsKeyLength::Bits2048};
};

/// Encrypted Digital Signature flash-storable blob mirroring esp_ds_data_t (~1.6 KB).
IDF_CPP_EXPORT struct RsaDsEncryptedBlob {
    RsaDsKeyLength rsa_length{RsaDsKeyLength::Bits2048};
    std::array<uint32_t, 4U> iv{};
    std::array<uint8_t, (kDsEncryptedParamBytes > 0U) ? kDsEncryptedParamBytes : 1U> c{};
};

/// Typed option struct for S1 PSA RSA-DS hardware session timeout.
IDF_CPP_EXPORT struct RsaDsSignerOptions {
    std::chrono::milliseconds session_timeout{5000};
};

class RsaDsDataContext;

namespace detail {

struct RsaDsAccess;

[[nodiscard]] core::Result<std::array<std::byte, kEspHmacResultBytes>> hmac_calculate_efuse_impl(
    EfuseHmacKeyBlock key_id, std::span<const std::byte> message) noexcept;

[[nodiscard]] core::Status hmac_jtag_enable_impl(
    EfuseHmacKeyBlock key_id, std::span<const std::byte, kJtagTokenBytes> token) noexcept;

[[nodiscard]] core::Status hmac_jtag_disable_impl() noexcept;

[[nodiscard]] PsaResult<PsaKeyHandle> import_efuse_hmac_key_impl(
    const KeyAttributes &attrs, EfuseHmacKeyRef ref) noexcept;

[[nodiscard]] core::Status set_rsa_ds_session_timeout_impl(
    std::chrono::milliseconds timeout) noexcept;

[[nodiscard]] core::Status ds_encrypt_params_impl(
    RsaDsEncryptedBlob &out_blob,
    const RsaDsPlaintextParams &plaintext,
    std::span<const std::byte, kDsIvBytes> iv,
    std::span<const std::byte, 32U> raw_key,
    RsaDsEncryptKeyType key_type) noexcept;

[[nodiscard]] core::Status ds_sign_impl(
    const RsaDsEncryptedBlob &blob,
    EfuseHmacKeyBlock key_id,
    std::span<const std::byte> padded_message_le,
    std::span<std::byte> out_signature_le) noexcept;

[[nodiscard]] PsaResult<PsaKeyHandle> import_rsa_ds_volatile_key_impl(
    const KeyAttributes &attrs, const RsaDsDataContext &ctx) noexcept;

[[nodiscard]] PsaResult<PsaKeyHandle> import_rsa_ds_persistent_key_impl(
    const KeyAttributes &attrs, const RsaDsDataContext &ctx) noexcept;

} // namespace detail

/**
 * @brief Copyable 4-byte intrusive-refcounted handle owning heap `{esp_ds_data_t; esp_ds_data_ctx_t}`.
 *
 * Pinned inside DsSignSession, PsaKeyHandle (volatile RSA-DS), Signer, and Seam #5 idf_cpp_tls.
 */
IDF_CPP_EXPORT class RsaDsDataContext {
public:
    constexpr RsaDsDataContext() noexcept = default;
    RsaDsDataContext(const RsaDsDataContext &) noexcept = default;
    RsaDsDataContext &operator=(const RsaDsDataContext &) noexcept = default;
    RsaDsDataContext(RsaDsDataContext &&) noexcept = default;
    RsaDsDataContext &operator=(RsaDsDataContext &&) noexcept = default;
    ~RsaDsDataContext() noexcept = default;

    template <bool Enabled = kHasDigSignHardware>
    [[nodiscard]] static core::Result<RsaDsDataContext> create(
        const RsaDsEncryptedBlob &blob, EfuseHmacKeyBlock efuse_key_id) noexcept
        requires(Enabled && kHasDigSignHardware) {
        return create_impl(blob, efuse_key_id);
    }

    template <bool Enabled = kHasDigSignHardware>
    [[nodiscard]] static core::Result<RsaDsDataContext> encrypt_and_create(
        const RsaDsPlaintextParams &plaintext,
        std::span<const std::byte, kDsIvBytes> iv,
        std::span<const std::byte, 32U> raw_key,
        EfuseHmacKeyBlock efuse_key_id,
        RsaDsEncryptKeyType key_type = RsaDsEncryptKeyType::Hmac) noexcept
        requires(Enabled && kHasDigSignHardware) {
        return encrypt_and_create_impl(plaintext, iv, raw_key, efuse_key_id, key_type);
    }

    [[nodiscard]] bool is_valid() const noexcept { return static_cast<bool>(pin_); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Returns `const esp_ds_data_ctx_t *` when ESP_RSA_DS_DRIVER_ENABLED is active; else nullptr.
    [[nodiscard]] const void *native_ds_data_ctx() const noexcept;
    [[nodiscard]] RsaDsKeyLength rsa_length() const noexcept;
    [[nodiscard]] EfuseHmacKeyBlock efuse_key_id() const noexcept;

private:
    friend struct detail::RsaDsAccess;

    [[nodiscard]] static core::Result<RsaDsDataContext> create_impl(
        const RsaDsEncryptedBlob &blob, EfuseHmacKeyBlock efuse_key_id) noexcept;
    [[nodiscard]] static core::Result<RsaDsDataContext> encrypt_and_create_impl(
        const RsaDsPlaintextParams &plaintext,
        std::span<const std::byte, kDsIvBytes> iv,
        std::span<const std::byte, 32U> raw_key,
        EfuseHmacKeyBlock efuse_key_id,
        RsaDsEncryptKeyType key_type) noexcept;

    detail::RetentionPin pin_{};
};

namespace detail {

struct RsaDsAccess {
    static const RetentionPin &pin(const RsaDsDataContext &ctx) noexcept { return ctx.pin_; }
    static RsaDsDataContext from_pin(RetentionPin pin) noexcept {
        RsaDsDataContext out;
        out.pin_ = static_cast<RetentionPin &&>(pin);
        return out;
    }
};

} // namespace detail

// ---------------------------------------------------------------------------
// S1 Direct Hardware HMAC & DS Operations
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT template <bool Enabled = kHasHmacHardware>
[[nodiscard]] core::Result<std::array<std::byte, kEspHmacResultBytes>>
hmac_calculate_efuse(EfuseHmacKeyBlock key_id, std::span<const std::byte> message) noexcept
    requires(Enabled && kHasHmacHardware) {
    return detail::hmac_calculate_efuse_impl(key_id, message);
}

IDF_CPP_EXPORT template <bool Enabled = kHasHmacHardware>
[[nodiscard]] core::Status hmac_jtag_enable(
    EfuseHmacKeyBlock key_id, std::span<const std::byte, kJtagTokenBytes> token) noexcept
    requires(Enabled && kHasHmacHardware) {
    return detail::hmac_jtag_enable_impl(key_id, token);
}

IDF_CPP_EXPORT template <bool Enabled = kHasHmacHardware>
[[nodiscard]] core::Status hmac_jtag_disable() noexcept
    requires(Enabled && kHasHmacHardware) {
    return detail::hmac_jtag_disable_impl();
}

/// Imports an S1 hardware eFuse HMAC key into PSA Crypto (volatile or persistent).
IDF_CPP_EXPORT template <bool Enabled = kHasHmacHardware>
[[nodiscard]] PsaResult<PsaKeyHandle> import_efuse_hmac_key(
    const KeyAttributes &attrs, EfuseHmacKeyRef ref) noexcept
    requires(Enabled && kHasHmacHardware) {
    return detail::import_efuse_hmac_key_impl(attrs, ref);
}

/// Configures RSA-DS hardware lock session timeout via esp_rsa_ds_opaque_set_session_timeout().
IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] core::Status set_rsa_ds_session_timeout(
    std::chrono::milliseconds timeout) noexcept
    requires(Enabled && kHasDigSignHardware) {
    return detail::set_rsa_ds_session_timeout_impl(timeout);
}

IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] core::Status ds_encrypt_params(
    RsaDsEncryptedBlob &out_blob,
    const RsaDsPlaintextParams &plaintext,
    std::span<const std::byte, kDsIvBytes> iv,
    std::span<const std::byte, 32U> raw_key,
    RsaDsEncryptKeyType key_type = RsaDsEncryptKeyType::Hmac) noexcept
    requires(Enabled && kHasDigSignHardware) {
    return detail::ds_encrypt_params_impl(out_blob, plaintext, iv, raw_key, key_type);
}

IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] core::Status ds_sign(const RsaDsEncryptedBlob &blob,
                                   EfuseHmacKeyBlock key_id,
                                   std::span<const std::byte> padded_message_le,
                                   std::span<std::byte> out_signature_le) noexcept
    requires(Enabled && kHasDigSignHardware) {
    return detail::ds_sign_impl(blob, key_id, padded_message_le, out_signature_le);
}

/**
 * @brief Move-only RAII wrapper over esp_ds_start_sign() / esp_ds_finish_sign().
 *
 * Pins the supplied RsaDsDataContext until finish() completes or destruction drains the
 * peripheral and releases all hardware locks/clocks.
 */
IDF_CPP_EXPORT class [[nodiscard]] DsSignSession {
public:
    DsSignSession() noexcept = default;
    DsSignSession(const DsSignSession &) = delete;
    DsSignSession &operator=(const DsSignSession &) = delete;
    DsSignSession(DsSignSession &&other) noexcept;
    DsSignSession &operator=(DsSignSession &&other) noexcept;
    ~DsSignSession() noexcept;

    template <bool Enabled = kHasDigSignHardware>
    [[nodiscard]] static core::Result<DsSignSession> start(
        const RsaDsDataContext &ctx, std::span<const std::byte> padded_message_le) noexcept
        requires(Enabled && kHasDigSignHardware) {
        return start_impl(ctx, padded_message_le);
    }

    [[nodiscard]] bool is_busy() const noexcept;
    [[nodiscard]] core::Status finish(std::span<std::byte> out_signature_le) noexcept;
    [[nodiscard]] bool is_pending() const noexcept { return ctx_ != nullptr; }

private:
    [[nodiscard]] static core::Result<DsSignSession> start_impl(
        const RsaDsDataContext &ctx, std::span<const std::byte> padded_message_le) noexcept;

    DsSignSession(void *ctx, const RsaDsDataContext &pinned) noexcept
        : ctx_(ctx), pinned_ctx_(pinned) {}

    void *ctx_{nullptr};
    RsaDsDataContext pinned_ctx_{};
};

/// Imports a volatile S1 RSA-DS opaque key while pinning RsaDsDataContext inside PsaKeyHandle.
IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] PsaResult<PsaKeyHandle> import_rsa_ds_volatile_key(
    const KeyAttributes &attrs, const RsaDsDataContext &ctx) noexcept
    requires(Enabled && kHasDigSignHardware) {
    return detail::import_rsa_ds_volatile_key_impl(attrs, ctx);
}

/// Imports a persistent S1 RSA-DS opaque key (deep-copied into PSA ITS by ESP-IDF driver).
IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] PsaResult<PsaKeyHandle> import_rsa_ds_persistent_key(
    const KeyAttributes &attrs, const RsaDsDataContext &ctx) noexcept
    requires(Enabled && kHasDigSignHardware) {
    return detail::import_rsa_ds_persistent_key_impl(attrs, ctx);
}

// ---------------------------------------------------------------------------
// ADR-009 Polyfill #6: Unified Cross-Chip MacEngine & Signer
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT template <typename T>
concept MacBackend = requires(T &b, std::span<const std::byte> msg, std::span<std::byte> out) {
    { T::kIsHwAccelerated } -> std::convertible_to<bool>;
    { b.compute(msg, out) } noexcept -> std::same_as<core::Result<std::size_t>>;
};

IDF_CPP_EXPORT template <typename T>
concept SignerBackend = requires(T &b, std::span<const std::byte> digest, std::span<std::byte> out) {
    { T::kIsHwAccelerated } -> std::convertible_to<bool>;
    { b.sign_hash(digest, out) } noexcept -> std::same_as<core::Result<std::size_t>>;
};

/// S1 eFuse HMAC backend satisfying MacBackend (compile-time HW trait = true).
IDF_CPP_EXPORT class [[nodiscard]] EfuseMacBackend {
public:
    static constexpr bool kIsHwAccelerated = true;
    static constexpr bool kSupportsMultipart = false;

    explicit EfuseMacBackend(EfuseHmacKeyBlock key_id) noexcept : key_id_(key_id) {}

    template <bool Enabled = kHasHmacHardware>
    [[nodiscard]] core::Result<std::size_t> compute(std::span<const std::byte> message,
                                                    std::span<std::byte> out_mac) const noexcept
        requires(Enabled && kHasHmacHardware) {
        return compute_impl(key_id_, message, out_mac);
    }

private:
    [[nodiscard]] static core::Result<std::size_t> compute_impl(
        EfuseHmacKeyBlock key_id,
        std::span<const std::byte> message,
        std::span<std::byte> out_mac) noexcept;

    EfuseHmacKeyBlock key_id_;
};

/// Portable PSA Crypto MAC backend satisfying MacBackend (works across S0 and S1).
IDF_CPP_EXPORT class [[nodiscard]] PsaMacBackend {
public:
    static constexpr bool kIsHwAccelerated = false;
    static constexpr bool kSupportsMultipart = true;

    [[nodiscard]] static core::Result<PsaMacBackend> create_hmac_sha256(
        std::span<const std::byte> raw_key) noexcept;
    [[nodiscard]] static core::Result<PsaMacBackend> from_key(
        PsaKeyView key, MacAlg alg) noexcept {
        return PsaMacBackend{key, alg};
    }

    [[nodiscard]] core::Result<std::size_t> compute(std::span<const std::byte> message,
                                                    std::span<std::byte> out_mac) const noexcept;

private:
    PsaMacBackend(PsaKeyHandle owned_key, MacAlg alg) noexcept
        : owned_(static_cast<PsaKeyHandle &&>(owned_key)),
          view_(owned_.view()),
          alg_(alg) {}
    PsaMacBackend(PsaKeyView view, MacAlg alg) noexcept : view_(view), alg_(alg) {}

    PsaKeyHandle owned_{};
    PsaKeyView view_{};
    MacAlg alg_{MacAlg::hmac(HashAlg::Sha256)};
};

/// Portable PSA Crypto asymmetric digest signer backend satisfying SignerBackend.
IDF_CPP_EXPORT class [[nodiscard]] PsaSignerBackend {
public:
    static constexpr bool kIsHwAccelerated = false;

    [[nodiscard]] static core::Result<PsaSignerBackend> from_key(
        PsaKeyView key, AsymmetricSigAlg alg) noexcept {
        return PsaSignerBackend{key, alg};
    }
    [[nodiscard]] static core::Result<PsaSignerBackend> from_owned_key(
        PsaKeyHandle owned_key, AsymmetricSigAlg alg) noexcept {
        return PsaSignerBackend{static_cast<PsaKeyHandle &&>(owned_key), alg};
    }

    [[nodiscard]] core::Result<std::size_t> sign_hash(
        std::span<const std::byte> digest, std::span<std::byte> out_signature) const noexcept;

private:
    PsaSignerBackend(PsaKeyHandle owned_key, AsymmetricSigAlg alg) noexcept
        : owned_(static_cast<PsaKeyHandle &&>(owned_key)),
          view_(owned_.view()),
          alg_(alg) {}
    PsaSignerBackend(PsaKeyView view, AsymmetricSigAlg alg) noexcept : view_(view), alg_(alg) {}

    PsaKeyHandle owned_{};
    PsaKeyView view_{};
    AsymmetricSigAlg alg_{};
};

/**
 * @brief Unified Polyfill #6 MAC engine bridging S1 eFuse HMAC and S0/S1 PSA MAC.
 */
IDF_CPP_EXPORT class [[nodiscard]] MacEngine {
public:
    static constexpr bool kIsHwAccelerated = kHasHmacHardware;

    MacEngine() noexcept = default;
    MacEngine(const MacEngine &) = delete;
    MacEngine &operator=(const MacEngine &) = delete;
    MacEngine(MacEngine &&) noexcept = default;
    MacEngine &operator=(MacEngine &&) noexcept = default;
    ~MacEngine() noexcept = default;

    template <bool Enabled = kHasHmacHardware>
    [[nodiscard]] static core::Result<MacEngine> from_efuse(EfuseHmacKeyBlock key_id) noexcept
        requires(Enabled && kHasHmacHardware) {
        return from_efuse_impl(key_id);
    }

    [[nodiscard]] static core::Result<MacEngine> from_psa_key(
        PsaKeyView key, MacAlg alg) noexcept;
    [[nodiscard]] static core::Result<MacEngine> from_raw_hmac_sha256(
        std::span<const std::byte> raw_key) noexcept;

    [[nodiscard]] bool is_hw_accelerated() const noexcept { return hw_accelerated_; }
    [[nodiscard]] bool supports_multipart() const noexcept { return !efuse_opaque_; }

    [[nodiscard]] core::Result<std::size_t> compute(std::span<const std::byte> message,
                                                    std::span<std::byte> out_mac) const noexcept;
    [[nodiscard]] core::Status verify(std::span<const std::byte> message,
                                      std::span<const std::byte> expected_mac) const noexcept;

private:
    [[nodiscard]] static core::Result<MacEngine> from_efuse_impl(
        EfuseHmacKeyBlock key_id) noexcept;

    bool hw_accelerated_{false};
    bool efuse_opaque_{false};
    [[maybe_unused]] EfuseHmacKeyBlock efuse_key_{EfuseHmacKeyBlock::Key0};
    PsaKeyHandle owned_key_{};
    PsaKeyView view_{};
    MacAlg alg_{MacAlg::hmac(HashAlg::Sha256)};
};

/**
 * @brief Unified Polyfill #6 digital signer bridging S1 PSA RSA-DS hardware and portable PSA Crypto.
 */
IDF_CPP_EXPORT class [[nodiscard]] Signer {
public:
    /// True only when both S1 DS hardware and CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL are active.
    static constexpr bool kIsHwAccelerated = kHasPsaRsaDsDriver;

    Signer() noexcept = default;
    Signer(const Signer &) = delete;
    Signer &operator=(const Signer &) = delete;
    Signer(Signer &&) noexcept = default;
    Signer &operator=(Signer &&) noexcept = default;
    ~Signer() noexcept = default;

    /// S1 hardware RSA-DS factory routed exclusively via PSA RSA-DS (returns not_supported() if driver off).
    template <bool Enabled = kHasDigSignHardware>
    [[nodiscard]] static core::Result<Signer> from_rsa_ds(
        const RsaDsDataContext &ctx,
        AsymmetricSigAlg alg,
        RsaDsSignerOptions options = {}) noexcept
        requires(Enabled && kHasDigSignHardware) {
        return from_rsa_ds_impl(ctx, alg, options);
    }

    /// Portable PSA Crypto factory (S0 fallback & S1 software ECDSA/RSA).
    [[nodiscard]] static core::Result<Signer> from_psa_key(
        PsaKeyView key, AsymmetricSigAlg alg) noexcept;

    [[nodiscard]] static core::Result<Signer> from_owned_psa_key(
        PsaKeyHandle key, AsymmetricSigAlg alg) noexcept;

    [[nodiscard]] bool is_hw_accelerated() const noexcept { return hw_accelerated_; }

    [[nodiscard]] core::Result<std::size_t> sign_hash(
        std::span<const std::byte> hash, std::span<std::byte> out_signature) const noexcept;

private:
    [[nodiscard]] static core::Result<Signer> from_rsa_ds_impl(
        const RsaDsDataContext &ctx, AsymmetricSigAlg alg, RsaDsSignerOptions options) noexcept;

    bool hw_accelerated_{false};
    PsaKeyHandle owned_key_{};
    PsaKeyView view_{};
    AsymmetricSigAlg alg_{};
};

} // namespace idf_cpp::sec
