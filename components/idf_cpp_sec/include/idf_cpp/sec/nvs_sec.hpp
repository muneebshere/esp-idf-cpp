#pragma once

/**
 * @file nvs_sec.hpp
 * @brief RAII wrappers over nvs_sec_provider (Flash-Encryption and S1 HMAC protection schemes).
 *
 * Prevents nvs_sec_provider_deregister() double-free, scrubs derived XTS keys via
 * ZeroizedArray<32>, and enforces Kconfig/SoC link guards cleanly across S0 and S1.
 */

#include <cstdint>
#include <optional>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/sec/config.hpp"
#include "idf_cpp/sec/zeroize.hpp"

namespace idf_cpp::sec {

/// NVS XTS AES-256 key pair (eky + tky), wiped automatically on destruction.
IDF_CPP_EXPORT struct NvsSecKeys {
    ZeroizedArray<32U, uint8_t> eky{};
    ZeroizedArray<32U, uint8_t> tky{};
};

/// Configuration for Flash-Encryption-based NVS security scheme.
IDF_CPP_EXPORT struct NvsSecFlashEncConfig {
    /// Partition label of subtype `nvs_keys`; std::nullopt selects the first `nvs_keys` partition.
    std::optional<core::zstring_view> nvs_keys_partition_label{std::nullopt};
};

/// Configuration for S1 HMAC-based NVS security scheme (eFuse key block 0..5).
IDF_CPP_EXPORT struct NvsSecHmacConfig {
    uint8_t hmac_key_id{0U};
};

/**
 * @brief Move-only RAII owner for a registered nvs_sec_scheme_t*.
 *
 * Calls nvs_sec_provider_deregister() on drop or explicit deregister(), freeing the
 * underlying C scheme object and clearing the active NVS security scheme registration.
 */
IDF_CPP_EXPORT class [[nodiscard]] NvsSecScheme {
public:
    NvsSecScheme() noexcept = default;
    NvsSecScheme(const NvsSecScheme &) = delete("NvsSecScheme is move-only");
    NvsSecScheme &operator=(const NvsSecScheme &) = delete("NvsSecScheme is move-only");
    NvsSecScheme(NvsSecScheme &&other) noexcept;
    NvsSecScheme &operator=(NvsSecScheme &&other) noexcept;
    ~NvsSecScheme() noexcept;

    /// Returns Error::not_supported() unless kHasNvsSecFlashEnc is true.
    [[nodiscard]] static core::Result<NvsSecScheme> register_flash_enc(
        const NvsSecFlashEncConfig &config = {}) noexcept;

    /// Available on S1 targets with hardware HMAC; constrained off at compile time on S0.
    template <bool Enabled = kHasHmacHardware>
    [[nodiscard]] static core::Result<NvsSecScheme> register_hmac(
        const NvsSecHmacConfig &config) noexcept
        requires(Enabled && kHasHmacHardware) {
        return register_hmac_impl(config);
    }

    [[nodiscard]] core::Result<NvsSecKeys> generate_keys() const noexcept;
    [[nodiscard]] core::Result<NvsSecKeys> read_security_cfg() const noexcept;

    [[nodiscard]] core::Status deregister() noexcept;
    [[nodiscard]] bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Opaque nvs_sec_scheme_t* bridge for idf_cpp_nvs (C10B) integration.
    [[nodiscard]] void *native_scheme() const noexcept { return handle_; }

private:
    explicit NvsSecScheme(void *handle) noexcept : handle_(handle) {}
    void deregister_quiet() noexcept;

    [[nodiscard]] static core::Result<NvsSecScheme> register_hmac_impl(
        const NvsSecHmacConfig &config) noexcept;

    void *handle_{nullptr};
};

} // namespace idf_cpp::sec
