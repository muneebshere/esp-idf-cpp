#pragma once

/**
 * @file credentials.hpp
 * @brief PEM/DER credentials, Seam #5 hardware key bindings, CrtBundle, and GlobalCaStore.
 *
 * Eliminates the C len=0 / missing-NUL PEM certificate footgun, bridges Seam #5 hardware keys
 * (idf_cpp::sec::PsaKeyView, idf_cpp::sec::RsaDsDataContext) without MbedTLS or esp_key_config.h headers,
 * and prevents GlobalCaStore use-after-free while live TLS sessions are active.
 */

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <utility>
#include <variant>

#include "esp_err.h"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/sec/polyfill.hpp"
#include "idf_cpp/tls/config.hpp"

namespace idf_cpp::tls {

namespace detail {

void reject_empty_pem_literal();

} // namespace detail

/**
 * @brief Raw pointer/length pair formatted per ESP-IDF convention (PEM includes trailing NUL).
 *
 * Used inside src/<unit>.cpp and downstream Wave 1B.2 Seam #5 C adapters (idf_cpp_http, idf_cpp_ota)
 * so callers never re-introduce off-by-one PEM length bugs or pull MbedTLS headers.
 */
IDF_CPP_EXPORT struct NativeBufferView {
    const char* data{nullptr};
    std::size_t size{0U};
    bool is_pem{false};
};

/// Non-empty NUL-terminated PEM credential view; automatically adds trailing NUL byte for ESP-TLS/MbedTLS.
IDF_CPP_EXPORT class PemView final {
public:
    [[nodiscard]] static constexpr core::Result<PemView> from(core::zstring_view pem) noexcept {
        if (pem.empty()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return PemView{pem};
    }

    template <std::size_t N>
        requires(N > 1U)
    [[nodiscard]] static consteval PemView from_literal(const char (&lit)[N]) noexcept {
        const core::zstring_view zv{lit};
        if (zv.empty()) {
            detail::reject_empty_pem_literal();
        }
        return PemView{zv};
    }

    /// Wraps CMake `EMBED_TXTFILES` NUL-terminated byte span; rejects empty/non-NUL/empty-text spans.
    [[nodiscard]] static inline core::Result<PemView> from_embedded(
        std::span<const std::byte> embedded) noexcept {
        if (embedded.empty() || embedded.data() == nullptr || embedded.back() != std::byte{0}) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const auto zv =
            core::zstring_view::from_c_str(reinterpret_cast<const char*>(embedded.data()));
        if (zv.empty()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return PemView{zv};
    }

    [[nodiscard]] constexpr core::zstring_view zview() const noexcept { return pem_; }
    [[nodiscard]] constexpr const char* c_str() const noexcept { return pem_.c_str(); }
    [[nodiscard]] constexpr std::size_t text_length() const noexcept { return pem_.size(); }
    [[nodiscard]] constexpr std::size_t wire_bytes_with_nul() const noexcept {
        return pem_.size() + 1U;
    }

    [[nodiscard]] constexpr NativeBufferView native_buffer() const noexcept {
        return NativeBufferView{.data = pem_.c_str(), .size = pem_.size() + 1U, .is_pem = true};
    }

private:
    explicit constexpr PemView(core::zstring_view pem) noexcept : pem_(pem) {}
    core::zstring_view pem_;
};

/// Non-empty binary DER certificate or key view (passes exact byte length without +1).
IDF_CPP_EXPORT class DerView final {
public:
    [[nodiscard]] static constexpr core::Result<DerView> from(
        std::span<const std::byte> der) noexcept {
        if (der.empty() || der.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return DerView{der};
    }

    [[nodiscard]] constexpr std::span<const std::byte> bytes() const noexcept { return der_; }

    [[nodiscard]] inline NativeBufferView native_buffer() const noexcept {
        return NativeBufferView{
            .data = reinterpret_cast<const char*>(der_.data()),
            .size = der_.size(),
            .is_pem = false,
        };
    }

private:
    explicit constexpr DerView(std::span<const std::byte> der) noexcept : der_(der) {}
    std::span<const std::byte> der_;
};

IDF_CPP_EXPORT using CertificateData = std::variant<PemView, DerView>;

IDF_CPP_EXPORT [[nodiscard]] inline NativeBufferView to_native_buffer(
    const CertificateData& cert) noexcept {
    return std::visit([](const auto& view) noexcept { return view.native_buffer(); }, cert);
}

/**
 * @brief Seam #5 credential pinning S1 RSA Digital Signature context (esp32s2, esp32s3).
 *
 * Construction via `from()` requires `caps::kHasDigSign` so S0 (`esp32`) configurations are rejected
 * at compile time, while `std::optional<RsaDsCredential>` keeps `TlsConfig` layout identical.
 * Wraps copyable 4-byte intrusive-refcounted `idf_cpp::sec::RsaDsDataContext`.
 */
IDF_CPP_EXPORT class RsaDsCredential final {
public:
    constexpr RsaDsCredential() noexcept = default;

    template <bool Supported = caps::kHasDigSign>
        requires(Supported && caps::kHasDigSign)
    [[nodiscard]] static core::Result<RsaDsCredential> from(
        idf_cpp::sec::RsaDsDataContext ctx) noexcept {
        if (!ctx.is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return RsaDsCredential{std::move(ctx)};
    }

    [[nodiscard]] bool is_valid() const noexcept { return ctx_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] const idf_cpp::sec::RsaDsDataContext& context() const noexcept { return ctx_; }
    [[nodiscard]] const void* native_ds_data_ctx() const noexcept {
        return ctx_.native_ds_data_ctx();
    }

private:
    explicit RsaDsCredential(idf_cpp::sec::RsaDsDataContext ctx) noexcept : ctx_(std::move(ctx)) {}

    idf_cpp::sec::RsaDsDataContext ctx_{};
};

IDF_CPP_EXPORT enum class EcdsaCurve : std::uint8_t {
    Secp256r1 = 0,
    Secp384r1 = 1,
};

/// Hardware ECDSA eFuse key descriptor (unsupported on S0/S1 where SOC_ECDSA_SUPPORTED == 0).
IDF_CPP_EXPORT class EcdsaEfuseKeyRef final {
public:
    constexpr EcdsaEfuseKeyRef() noexcept = default;

    template <bool Supported = caps::kHasEcdsaPeripheral>
        requires(Supported && caps::kHasEcdsaPeripheral)
    [[nodiscard]] static constexpr core::Result<EcdsaEfuseKeyRef> from_efuse(
        std::uint8_t efuse_blk,
        EcdsaCurve curve = EcdsaCurve::Secp256r1,
        std::uint8_t efuse_blk_high = 0U) noexcept {
        if (curve == EcdsaCurve::Secp384r1 && !caps::kHasEcdsaCurveP384) {
            return std::unexpected(core::Error::not_supported());
        }
        return EcdsaEfuseKeyRef{efuse_blk, efuse_blk_high, curve};
    }

    [[nodiscard]] constexpr std::uint8_t efuse_blk() const noexcept { return efuse_blk_; }
    [[nodiscard]] constexpr std::uint8_t efuse_blk_high() const noexcept { return efuse_blk_high_; }
    [[nodiscard]] constexpr EcdsaCurve curve() const noexcept { return curve_; }

private:
    constexpr EcdsaEfuseKeyRef(std::uint8_t low, std::uint8_t high, EcdsaCurve curve) noexcept
        : efuse_blk_(low), efuse_blk_high_(high), curve_(curve) {}

    std::uint8_t efuse_blk_{0U};
    std::uint8_t efuse_blk_high_{0U};
    EcdsaCurve curve_{EcdsaCurve::Secp256r1};
};

IDF_CPP_EXPORT struct PemOrDerPrivateKey {
    CertificateData key;
    std::optional<core::zstring_view> password{};
};

/// Caller retains ownership of PSA key across session lifetime when using `idf_cpp::sec::PsaKeyView`.
IDF_CPP_EXPORT using PrivateKeyCredential =
    std::variant<PemOrDerPrivateKey, idf_cpp::sec::PsaKeyView, EcdsaEfuseKeyRef>;

IDF_CPP_EXPORT struct PskCredential {
    core::zstring_view hint;
    std::span<const std::byte> key;
};

/// Root CA bundle controller (excludes raw MbedTLS esp_crt_bundle_detach/in_use per AUD-L3L4-003).
IDF_CPP_EXPORT class CrtBundle final {
public:
    using AttachFn = esp_err_t (*)(void*);

    [[nodiscard]] static constexpr bool is_enabled() noexcept { return caps::kCrtBundleEnabled; }

    /**
     * @brief Registers a custom 4-byte-aligned certificate bundle for sessions with use_crt_bundle=true.
     *
     * CRITICAL LIFETIME CONTRACT: esp_crt_bundle_set() validates the bundle header/offsets and stores
     * the pointer WITHOUT copying. `pinned_bundle` MUST be 4-byte aligned and live in immutable
     * Flash/.rodata or static DRAM for the lifetime of every TLS session using CrtBundle.
     */
    [[nodiscard]] static core::Status set_custom(std::span<const std::byte> pinned_bundle) noexcept;

    /// Resets active custom bundle back to the sdkconfig-embedded default bundle.
    static void reset_to_default() noexcept;

    /// Returns `esp_crt_bundle_attach` when enabled (or nullptr) for Wave 1B.2 HTTP/OTA C bridges.
    [[nodiscard]] static AttachFn native_attach_fn() noexcept;
};

/**
 * @brief Thread-safe controller for ESP-TLS's shared process-wide X.509 CA store.
 *
 * Excludes esp_tls_get_global_ca_store() (raw X.509 store pointer leak per AUD-L3L4-003).
 * Both `set()` and `free()` return `Error::invalid_state()` while any active TLS client session
 * holds a reference (`use_global_ca_store == true`), preventing parse-failure / teardown UAF.
 */
IDF_CPP_EXPORT class GlobalCaStore final {
public:
    [[nodiscard]] static constexpr bool has_dynamic_free_conflict() noexcept {
        return caps::kDynamicFreeCaCertConflict;
    }

    [[nodiscard]] static core::Status init() noexcept;
    [[nodiscard]] static core::Status set(const CertificateData& ca_cert) noexcept;
    [[nodiscard]] static core::Status free() noexcept;
};

/// Move-only RAII guard ensuring GlobalCaStore is populated and deterministically freed on drop.
IDF_CPP_EXPORT class [[nodiscard]] ScopedGlobalCaStore final {
public:
    constexpr ScopedGlobalCaStore() noexcept = default;

    [[nodiscard]] static core::Result<ScopedGlobalCaStore> create(
        const CertificateData& ca_cert) noexcept;

    ScopedGlobalCaStore(const ScopedGlobalCaStore&) =
        delete("ScopedGlobalCaStore is move-only");
    ScopedGlobalCaStore& operator=(const ScopedGlobalCaStore&) =
        delete("ScopedGlobalCaStore is move-only");
    ScopedGlobalCaStore(ScopedGlobalCaStore&& other) noexcept;
    ScopedGlobalCaStore& operator=(ScopedGlobalCaStore&& other) noexcept;
    ~ScopedGlobalCaStore();

    [[nodiscard]] core::Status reset() noexcept;
    [[nodiscard]] constexpr bool is_valid() const noexcept { return active_; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }

private:
    explicit constexpr ScopedGlobalCaStore(bool active) noexcept : active_(active) {}
    bool active_{false};
};

} // namespace idf_cpp::tls
