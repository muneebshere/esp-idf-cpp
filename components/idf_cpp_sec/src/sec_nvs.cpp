#include "idf_cpp/sec/nvs_sec.hpp"

#include <cstring>
#include <expected>
#include <utility>

#include "esp_err.h"
#include "esp_partition.h"
#include "nvs_flash.h"
#include "nvs_sec_provider.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"

#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
#include "hal/hmac_types.h"
#endif

namespace idf_cpp::sec {

NvsSecScheme::NvsSecScheme(NvsSecScheme &&other) noexcept
    : handle_(std::exchange(other.handle_, nullptr)) {}

NvsSecScheme &NvsSecScheme::operator=(NvsSecScheme &&other) noexcept {
    if (this != &other) {
        deregister_quiet();
        handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
}

NvsSecScheme::~NvsSecScheme() noexcept {
    deregister_quiet();
}

core::Result<NvsSecScheme> NvsSecScheme::register_flash_enc(
    const NvsSecFlashEncConfig &config) noexcept {
#if defined(CONFIG_NVS_ENCRYPTION) && (CONFIG_NVS_ENCRYPTION) && \
    defined(CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC) && \
    (CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC)
    const char *label = config.nvs_keys_partition_label.has_value()
                            ? config.nvs_keys_partition_label->c_str()
                            : nullptr;
    const esp_partition_t *keys_part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS_KEYS, label);
    if (keys_part == nullptr) {
        return std::unexpected{core::Error::not_found()};
    }

    nvs_sec_config_flash_enc_t raw_cfg{};
    raw_cfg.nvs_keys_part = keys_part;

    nvs_sec_scheme_t *scheme_handle = nullptr;
    const esp_err_t err = nvs_sec_provider_register_flash_enc(&raw_cfg, &scheme_handle);
    if (err != ESP_OK) {
        return std::unexpected{core::Error{err}};
    }
    return NvsSecScheme{scheme_handle};
#else
    (void)config;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Result<NvsSecScheme> NvsSecScheme::register_hmac_impl(
    const NvsSecHmacConfig &config) noexcept {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED) && \
    !(defined(CONFIG_NVS_SEC_KEY_PROTECT_NONE) && (CONFIG_NVS_SEC_KEY_PROTECT_NONE))
    if (!kHasNvsSecProvider) {
        return std::unexpected{core::Error::not_supported()};
    }
    if (config.hmac_key_id > 5U) {
        return std::unexpected{core::Error::invalid_arg()};
    }

    nvs_sec_config_hmac_t raw_cfg{};
    raw_cfg.hmac_key_id = static_cast<hmac_key_id_t>(config.hmac_key_id);

    nvs_sec_scheme_t *scheme_handle = nullptr;
    const esp_err_t err = nvs_sec_provider_register_hmac(&raw_cfg, &scheme_handle);
    if (err != ESP_OK) {
        return std::unexpected{core::Error{err}};
    }
    return NvsSecScheme{scheme_handle};
#else
    (void)config;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Result<NvsSecKeys> NvsSecScheme::generate_keys() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected{core::Error::invalid_state()};
    }
    nvs_sec_cfg_t raw_cfg{};
    const esp_err_t err =
        nvs_flash_generate_keys_v2(static_cast<nvs_sec_scheme_t *>(handle_), &raw_cfg);
    if (err != ESP_OK) {
        zeroize_object(raw_cfg);
        return std::unexpected{core::Error{err}};
    }
    NvsSecKeys keys{};
    std::memcpy(keys.eky.data(), raw_cfg.eky, sizeof(raw_cfg.eky));
    std::memcpy(keys.tky.data(), raw_cfg.tky, sizeof(raw_cfg.tky));
    zeroize_object(raw_cfg);
    return keys;
}

core::Result<NvsSecKeys> NvsSecScheme::read_security_cfg() const noexcept {
    if (handle_ == nullptr) {
        return std::unexpected{core::Error::invalid_state()};
    }
    nvs_sec_cfg_t raw_cfg{};
    const esp_err_t err =
        nvs_flash_read_security_cfg_v2(static_cast<nvs_sec_scheme_t *>(handle_), &raw_cfg);
    if (err != ESP_OK) {
        zeroize_object(raw_cfg);
        return std::unexpected{core::Error{err}};
    }
    NvsSecKeys keys{};
    std::memcpy(keys.eky.data(), raw_cfg.eky, sizeof(raw_cfg.eky));
    std::memcpy(keys.tky.data(), raw_cfg.tky, sizeof(raw_cfg.tky));
    zeroize_object(raw_cfg);
    return keys;
}

core::Status NvsSecScheme::deregister() noexcept {
    if (handle_ == nullptr) {
        return {};
    }
    nvs_sec_scheme_t *scheme_handle = static_cast<nvs_sec_scheme_t *>(std::exchange(handle_, nullptr));
#if !(defined(CONFIG_NVS_SEC_KEY_PROTECT_NONE) && (CONFIG_NVS_SEC_KEY_PROTECT_NONE))
    return core::make_status(nvs_sec_provider_deregister(scheme_handle));
#else
    (void)scheme_handle;
    return {};
#endif
}

void NvsSecScheme::deregister_quiet() noexcept {
    if (handle_ == nullptr) {
        return;
    }
    nvs_sec_scheme_t *scheme_handle = static_cast<nvs_sec_scheme_t *>(std::exchange(handle_, nullptr));
#if !(defined(CONFIG_NVS_SEC_KEY_PROTECT_NONE) && (CONFIG_NVS_SEC_KEY_PROTECT_NONE))
    (void)nvs_sec_provider_deregister(scheme_handle);
#else
    (void)scheme_handle;
#endif
}

} // namespace idf_cpp::sec
