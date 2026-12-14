#include "idf_cpp/sec/polyfill.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <memory>
#include <new>
#include <span>
#include <utility>

#include "esp_err.h"
#include "psa/crypto.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"

#include "idf_cpp/sec/zeroize.hpp"

#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
#include "esp_hmac.h"
#include "hal/hmac_types.h"
#include "psa_crypto_driver_esp_hmac_opaque.h"
#endif

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
#include "esp_ds.h"
#include "esp_heap_caps.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/task.h"
#pragma GCC diagnostic pop
#include "mbedtls/platform_util.h"
#if defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
#include "psa_crypto_driver_esp_rsa_ds.h"
#endif
#endif

namespace idf_cpp::sec {

namespace {

[[nodiscard]] constexpr bool is_valid_hmac_block(EfuseHmacKeyBlock block) noexcept {
    return std::to_underlying(block) <= std::to_underlying(EfuseHmacKeyBlock::Key5);
}

[[nodiscard]] constexpr bool is_valid_rsa_ds_length(RsaDsKeyLength len) noexcept {
    return (len == RsaDsKeyLength::Bits1024) || (len == RsaDsKeyLength::Bits2048) ||
           (len == RsaDsKeyLength::Bits3072) || (len == RsaDsKeyLength::Bits4096);
}

struct RsaDsControlBlock {
    detail::RetentionBlock base{};
    EfuseHmacKeyBlock efuse_key_id{EfuseHmacKeyBlock::Key0};
    RsaDsKeyLength rsa_length{RsaDsKeyLength::Bits2048};
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    esp_ds_data_t ds_data{};
#if defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    esp_ds_data_ctx_t ds_data_ctx{};
#endif
#endif
};

static_assert(offsetof(RsaDsControlBlock, base) == 0U);

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
[[nodiscard]] esp_digital_signature_length_t to_esp_ds_length(RsaDsKeyLength len) noexcept {
    return static_cast<esp_digital_signature_length_t>(
        (static_cast<uint32_t>(len) / 32U) - 1U);
}

void destroy_rsa_ds_block(detail::RetentionBlock *blk) noexcept {
    auto *ctrl = reinterpret_cast<RsaDsControlBlock *>(blk);
    zeroize_object(ctrl->ds_data);
#if defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    zeroize_object(ctrl->ds_data_ctx);
#endif
    delete ctrl;
}

[[nodiscard]] const RsaDsControlBlock *get_ds_block(const RsaDsDataContext &ctx) noexcept {
    return reinterpret_cast<const RsaDsControlBlock *>(detail::RsaDsAccess::pin(ctx).get());
}

#if defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
[[nodiscard]] RsaDsControlBlock *get_ds_block_mut(const RsaDsDataContext &ctx) noexcept {
    return reinterpret_cast<RsaDsControlBlock *>(detail::RsaDsAccess::pin(ctx).get());
}
#endif

void populate_p_data(esp_ds_p_data_t *p_data, const RsaDsPlaintextParams &plaintext) noexcept {
    const std::size_t words = static_cast<std::size_t>(plaintext.length()) / 32U;
    std::memcpy(p_data->Y, plaintext.y_le().data(), words * sizeof(uint32_t));
    std::memcpy(p_data->M, plaintext.m_le().data(), words * sizeof(uint32_t));
    std::memcpy(p_data->Rb, plaintext.rb_le().data(), words * sizeof(uint32_t));
    p_data->M_prime = plaintext.m_prime();
    p_data->length = static_cast<uint32_t>(to_esp_ds_length(plaintext.length()));
}

[[nodiscard]] core::Status encrypt_into_ds_data(
    esp_ds_data_t *out_ds_data,
    const RsaDsPlaintextParams &plaintext,
    std::span<const std::byte, kDsIvBytes> iv,
    std::span<const std::byte, 32U> raw_key,
    RsaDsEncryptKeyType key_type) noexcept {
    if (!is_valid_rsa_ds_length(plaintext.length())) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    auto *p_data = static_cast<esp_ds_p_data_t *>(
        heap_caps_calloc(1U, sizeof(esp_ds_p_data_t), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    if (p_data == nullptr) {
        return std::unexpected{core::Error::no_mem()};
    }
    populate_p_data(p_data, plaintext);

    const esp_err_t err = esp_ds_encrypt_params_using_key_type(
        out_ds_data, iv.data(), p_data, raw_key.data(),
        static_cast<esp_ds_key_type_t>(std::to_underlying(key_type)));

    mbedtls_platform_zeroize(p_data, sizeof(*p_data));
    heap_caps_free(p_data);
    return core::make_status(err);
}
#endif

} // namespace

// ---------------------------------------------------------------------------
// Compile-Time Parity Checks
// ---------------------------------------------------------------------------

static_assert(sizeof(RsaDsDataContext) == sizeof(void *));
static_assert(MacBackend<PsaMacBackend>);
static_assert(MacBackend<MacEngine>);
static_assert(SignerBackend<PsaSignerBackend>);
static_assert(SignerBackend<Signer>);

#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
static_assert(MacBackend<EfuseMacBackend>);
static_assert(std::to_underlying(EfuseHmacKeyBlock::Key0) == HMAC_KEY0);
static_assert(std::to_underlying(EfuseHmacKeyBlock::Key1) == HMAC_KEY1);
static_assert(std::to_underlying(EfuseHmacKeyBlock::Key2) == HMAC_KEY2);
static_assert(std::to_underlying(EfuseHmacKeyBlock::Key3) == HMAC_KEY3);
static_assert(std::to_underlying(EfuseHmacKeyBlock::Key4) == HMAC_KEY4);
static_assert(std::to_underlying(EfuseHmacKeyBlock::Key5) == HMAC_KEY5);
static_assert(sizeof(EfuseHmacKeyRef) == sizeof(esp_hmac_opaque_key_t));
#endif

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
static_assert(((static_cast<uint32_t>(RsaDsKeyLength::Bits1024) / 32U) - 1U) == ESP_DS_RSA_1024);
static_assert(((static_cast<uint32_t>(RsaDsKeyLength::Bits2048) / 32U) - 1U) == ESP_DS_RSA_2048);
static_assert(((static_cast<uint32_t>(RsaDsKeyLength::Bits3072) / 32U) - 1U) == ESP_DS_RSA_3072);
static_assert(((static_cast<uint32_t>(RsaDsKeyLength::Bits4096) / 32U) - 1U) == ESP_DS_RSA_4096);
static_assert(std::to_underlying(RsaDsEncryptKeyType::Hmac) == ESP_DS_KEY_HMAC);
static_assert(std::to_underlying(RsaDsEncryptKeyType::Aes) == ESP_DS_KEY_AES);
static_assert(kDsIvBytes == ESP_DS_IV_LEN);
static_assert(kDsEncryptedParamBytes == ESP_DS_C_LEN);
static_assert(sizeof(esp_ds_data_t::iv) == sizeof(RsaDsEncryptedBlob::iv));
static_assert(sizeof(esp_ds_data_t::c) == sizeof(RsaDsEncryptedBlob::c));
#endif

// ---------------------------------------------------------------------------
// RsaDsPlaintextParams
// ---------------------------------------------------------------------------

RsaDsPlaintextParams::RsaDsPlaintextParams(RsaDsPlaintextParams &&other) noexcept
    : y_(other.y_),
      m_(other.m_),
      rb_(other.rb_),
      m_prime_(other.m_prime_),
      length_(other.length_) {
    other.clear();
}

RsaDsPlaintextParams &RsaDsPlaintextParams::operator=(RsaDsPlaintextParams &&other) noexcept {
    if (this != &other) {
        clear();
        y_ = other.y_;
        m_ = other.m_;
        rb_ = other.rb_;
        m_prime_ = other.m_prime_;
        length_ = other.length_;
        other.clear();
    }
    return *this;
}

RsaDsPlaintextParams::~RsaDsPlaintextParams() noexcept {
    clear();
}

void RsaDsPlaintextParams::clear() noexcept {
    zeroize(std::as_writable_bytes(std::span{y_}));
    zeroize(std::as_writable_bytes(std::span{m_}));
    zeroize(std::as_writable_bytes(std::span{rb_}));
    zeroize_object(m_prime_);
    length_ = RsaDsKeyLength::Bits2048;
}

core::Status RsaDsPlaintextParams::set_operands(RsaDsKeyLength length,
                                                std::span<const uint32_t> y_le,
                                                std::span<const uint32_t> m_le,
                                                std::span<const uint32_t> rb_le,
                                                uint32_t m_prime) noexcept {
    if (!is_valid_rsa_ds_length(length)) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    const std::size_t expected_words = static_cast<std::size_t>(length) / 32U;
    if ((expected_words > kMaxWords) || (y_le.size() != expected_words) ||
        (m_le.size() != expected_words) || (rb_le.size() != expected_words)) {
        return std::unexpected{core::Error::invalid_size()};
    }
    clear();
    length_ = length;
    m_prime_ = m_prime;
    std::memcpy(y_.data(), y_le.data(), expected_words * sizeof(uint32_t));
    std::memcpy(m_.data(), m_le.data(), expected_words * sizeof(uint32_t));
    std::memcpy(rb_.data(), rb_le.data(), expected_words * sizeof(uint32_t));
    return {};
}

// ---------------------------------------------------------------------------
// RsaDsDataContext
// ---------------------------------------------------------------------------

const void *RsaDsDataContext::native_ds_data_ctx() const noexcept {
    if (!is_valid()) {
        return nullptr;
    }
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    return &get_ds_block(*this)->ds_data_ctx;
#else
    return nullptr;
#endif
}

RsaDsKeyLength RsaDsDataContext::rsa_length() const noexcept {
    if (!is_valid()) {
        return RsaDsKeyLength::Bits2048;
    }
    const auto *ctrl = reinterpret_cast<const RsaDsControlBlock *>(pin_.get());
    return ctrl->rsa_length;
}

EfuseHmacKeyBlock RsaDsDataContext::efuse_key_id() const noexcept {
    if (!is_valid()) {
        return EfuseHmacKeyBlock::Key0;
    }
    const auto *ctrl = reinterpret_cast<const RsaDsControlBlock *>(pin_.get());
    return ctrl->efuse_key_id;
}

core::Result<RsaDsDataContext> RsaDsDataContext::create_impl(
    const RsaDsEncryptedBlob &blob, EfuseHmacKeyBlock efuse_key_id) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    if (!is_valid_rsa_ds_length(blob.rsa_length) || !is_valid_hmac_block(efuse_key_id)) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    auto *ctrl = new (std::nothrow) RsaDsControlBlock{};
    if (ctrl == nullptr) {
        return std::unexpected{core::Error::no_mem()};
    }
    ctrl->base.destroy = &destroy_rsa_ds_block;
    ctrl->efuse_key_id = efuse_key_id;
    ctrl->rsa_length = blob.rsa_length;
    ctrl->ds_data.rsa_length = to_esp_ds_length(blob.rsa_length);
    std::memcpy(ctrl->ds_data.iv, blob.iv.data(), sizeof(ctrl->ds_data.iv));
    std::memcpy(ctrl->ds_data.c, blob.c.data(), sizeof(ctrl->ds_data.c));
#if defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    ctrl->ds_data_ctx.esp_ds_data = &ctrl->ds_data;
    ctrl->ds_data_ctx.efuse_key_id = std::to_underlying(efuse_key_id);
    ctrl->ds_data_ctx.rsa_length_bits = std::to_underlying(blob.rsa_length);
#endif
    return detail::RsaDsAccess::from_pin(detail::RetentionPin{&ctrl->base});
#else
    (void)blob;
    (void)efuse_key_id;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Result<RsaDsDataContext> RsaDsDataContext::encrypt_and_create_impl(
    const RsaDsPlaintextParams &plaintext,
    std::span<const std::byte, kDsIvBytes> iv,
    std::span<const std::byte, 32U> raw_key,
    EfuseHmacKeyBlock efuse_key_id,
    RsaDsEncryptKeyType key_type) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    if (!is_valid_rsa_ds_length(plaintext.length()) || !is_valid_hmac_block(efuse_key_id)) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    auto *ctrl = new (std::nothrow) RsaDsControlBlock{};
    if (ctrl == nullptr) {
        return std::unexpected{core::Error::no_mem()};
    }
    ctrl->base.destroy = &destroy_rsa_ds_block;
    ctrl->efuse_key_id = efuse_key_id;
    ctrl->rsa_length = plaintext.length();

    detail::RetentionPin pin{&ctrl->base};
    if (auto st = encrypt_into_ds_data(&ctrl->ds_data, plaintext, iv, raw_key, key_type);
        !st.has_value()) {
        return std::unexpected{st.error()};
    }
#if defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    ctrl->ds_data_ctx.esp_ds_data = &ctrl->ds_data;
    ctrl->ds_data_ctx.efuse_key_id = std::to_underlying(efuse_key_id);
    ctrl->ds_data_ctx.rsa_length_bits = std::to_underlying(plaintext.length());
#endif
    return detail::RsaDsAccess::from_pin(std::move(pin));
#else
    (void)plaintext;
    (void)iv;
    (void)raw_key;
    (void)efuse_key_id;
    (void)key_type;
    return std::unexpected{core::Error::not_supported()};
#endif
}

// ---------------------------------------------------------------------------
// S1 Direct Hardware HMAC & DS Operations
// ---------------------------------------------------------------------------

namespace detail {

core::Result<std::array<std::byte, kEspHmacResultBytes>> hmac_calculate_efuse_impl(
    EfuseHmacKeyBlock key_id, std::span<const std::byte> message) noexcept {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
    if (!is_valid_hmac_block(key_id)) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    std::array<std::byte, kEspHmacResultBytes> out{};
    static constexpr std::byte kEmptyPlaceholder{0};
    const void *msg_ptr = message.empty() ? static_cast<const void *>(&kEmptyPlaceholder)
                                          : static_cast<const void *>(message.data());
    const esp_err_t err = esp_hmac_calculate(
        static_cast<hmac_key_id_t>(std::to_underlying(key_id)), msg_ptr, message.size(),
        reinterpret_cast<uint8_t *>(out.data()));
    if (err != ESP_OK) {
        zeroize(out);
        return std::unexpected{core::Error{err}};
    }
    return out;
#else
    (void)key_id;
    (void)message;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Status hmac_jtag_enable_impl(EfuseHmacKeyBlock key_id,
                                   std::span<const std::byte, kJtagTokenBytes> token) noexcept {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
    if (!is_valid_hmac_block(key_id)) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    return core::make_status(
        esp_hmac_jtag_enable(static_cast<hmac_key_id_t>(std::to_underlying(key_id)),
                             reinterpret_cast<const uint8_t *>(token.data())));
#else
    (void)key_id;
    (void)token;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Status hmac_jtag_disable_impl() noexcept {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
    return core::make_status(esp_hmac_jtag_disable());
#else
    return std::unexpected{core::Error::not_supported()};
#endif
}

PsaResult<PsaKeyHandle> import_efuse_hmac_key_impl(const KeyAttributes &attrs,
                                                   EfuseHmacKeyRef ref) noexcept {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
    if (!is_valid_hmac_block(ref.efuse_key_id)) {
        return std::unexpected{PsaError{PsaCode::InvalidArgument}};
    }
    esp_hmac_opaque_key_t raw_ref{};
    raw_ref.efuse_key_id = std::to_underlying(ref.efuse_key_id);
    return PsaKeyHandle::import_key(
        attrs, std::as_bytes(std::span<const esp_hmac_opaque_key_t, 1U>{&raw_ref, 1U}));
#else
    (void)attrs;
    (void)ref;
    return std::unexpected{PsaError{PsaCode::NotSupported}};
#endif
}

core::Status set_rsa_ds_session_timeout_impl(std::chrono::milliseconds timeout) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    const auto count = timeout.count();
    if ((count < 0) || (count > std::numeric_limits<int>::max())) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    esp_rsa_ds_opaque_set_session_timeout(static_cast<int>(count));
    return {};
#else
    (void)timeout;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Status ds_encrypt_params_impl(RsaDsEncryptedBlob &out_blob,
                                    const RsaDsPlaintextParams &plaintext,
                                    std::span<const std::byte, kDsIvBytes> iv,
                                    std::span<const std::byte, 32U> raw_key,
                                    RsaDsEncryptKeyType key_type) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    std::unique_ptr<esp_ds_data_t> tmp(new (std::nothrow) esp_ds_data_t{});
    if (!tmp) {
        return std::unexpected{core::Error::no_mem()};
    }
    if (auto st = encrypt_into_ds_data(tmp.get(), plaintext, iv, raw_key, key_type);
        !st.has_value()) {
        zeroize_object(*tmp);
        return st;
    }
    out_blob.rsa_length = plaintext.length();
    std::memcpy(out_blob.iv.data(), tmp->iv, sizeof(tmp->iv));
    std::memcpy(out_blob.c.data(), tmp->c, sizeof(tmp->c));
    zeroize_object(*tmp);
    return {};
#else
    (void)out_blob;
    (void)plaintext;
    (void)iv;
    (void)raw_key;
    (void)key_type;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Status ds_sign_impl(const RsaDsEncryptedBlob &blob,
                          EfuseHmacKeyBlock key_id,
                          std::span<const std::byte> padded_message_le,
                          std::span<std::byte> out_signature_le) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    if (!is_valid_rsa_ds_length(blob.rsa_length) || !is_valid_hmac_block(key_id)) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    const std::size_t expected_bytes = static_cast<std::size_t>(blob.rsa_length) / 8U;
    if ((padded_message_le.size() != expected_bytes) ||
        (out_signature_le.size() < expected_bytes)) {
        return std::unexpected{core::Error::invalid_size()};
    }
    std::unique_ptr<esp_ds_data_t> raw(new (std::nothrow) esp_ds_data_t{});
    if (!raw) {
        return std::unexpected{core::Error::no_mem()};
    }
    raw->rsa_length = to_esp_ds_length(blob.rsa_length);
    std::memcpy(raw->iv, blob.iv.data(), sizeof(raw->iv));
    std::memcpy(raw->c, blob.c.data(), sizeof(raw->c));

    const esp_err_t err = esp_ds_sign(padded_message_le.data(), raw.get(),
                                      static_cast<hmac_key_id_t>(std::to_underlying(key_id)),
                                      out_signature_le.data());
    zeroize_object(*raw);
    return core::make_status(err);
#else
    (void)blob;
    (void)key_id;
    (void)padded_message_le;
    (void)out_signature_le;
    return std::unexpected{core::Error::not_supported()};
#endif
}

PsaResult<PsaKeyHandle> import_rsa_ds_volatile_key_impl(const KeyAttributes &attrs,
                                                        const RsaDsDataContext &ctx) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    if (!ctx.is_valid()) {
        return std::unexpected{PsaError{PsaCode::InvalidArgument}};
    }
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    esp_rsa_ds_opaque_key_t opaque_key{};
    opaque_key.ds_data_ctx = &get_ds_block_mut(ctx)->ds_data_ctx;

    const auto *raw_attrs = reinterpret_cast<const psa_key_attributes_t *>(
        KeyAttributesAccess::storage(attrs).data());
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    const psa_status_t st =
        psa_import_key(raw_attrs, reinterpret_cast<const uint8_t *>(&opaque_key),
                       sizeof(opaque_key), &key_id);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return PsaKeyHandleAccess::make_pinned(KeyId{static_cast<uint32_t>(key_id)},
                                           RsaDsAccess::pin(ctx));
#else
    (void)attrs;
    (void)ctx;
    return std::unexpected{PsaError{PsaCode::NotSupported}};
#endif
}

PsaResult<PsaKeyHandle> import_rsa_ds_persistent_key_impl(const KeyAttributes &attrs,
                                                          const RsaDsDataContext &ctx) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    if (!ctx.is_valid()) {
        return std::unexpected{PsaError{PsaCode::InvalidArgument}};
    }
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    esp_rsa_ds_opaque_key_t opaque_key{};
    opaque_key.ds_data_ctx = &get_ds_block_mut(ctx)->ds_data_ctx;

    const auto *raw_attrs = reinterpret_cast<const psa_key_attributes_t *>(
        KeyAttributesAccess::storage(attrs).data());
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    const psa_status_t st =
        psa_import_key(raw_attrs, reinterpret_cast<const uint8_t *>(&opaque_key),
                       sizeof(opaque_key), &key_id);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return PsaKeyHandle::adopt(KeyId{static_cast<uint32_t>(key_id)});
#else
    (void)attrs;
    (void)ctx;
    return std::unexpected{PsaError{PsaCode::NotSupported}};
#endif
}

} // namespace detail

// ---------------------------------------------------------------------------
// DsSignSession
// ---------------------------------------------------------------------------

DsSignSession::DsSignSession(DsSignSession &&other) noexcept
    : ctx_(std::exchange(other.ctx_, nullptr)), pinned_ctx_(std::move(other.pinned_ctx_)) {}

DsSignSession &DsSignSession::operator=(DsSignSession &&other) noexcept {
    if (this != &other) {
        if (ctx_ != nullptr) {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
            while (esp_ds_is_busy()) {
                vTaskDelay(pdMS_TO_TICKS(10));
            }
            std::array<uint8_t, 512U> scratch{};
            (void)esp_ds_finish_sign(
                scratch.data(), static_cast<esp_ds_context_t *>(std::exchange(ctx_, nullptr)));
            zeroize(scratch);
#else
            ctx_ = nullptr;
#endif
        }
        pinned_ctx_ = {};
        ctx_ = std::exchange(other.ctx_, nullptr);
        pinned_ctx_ = std::move(other.pinned_ctx_);
    }
    return *this;
}

DsSignSession::~DsSignSession() noexcept {
    if (ctx_ != nullptr) {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
        while (esp_ds_is_busy()) {
            vTaskDelay(pdMS_TO_TICKS(10));
        }
        std::array<uint8_t, 512U> scratch{};
        (void)esp_ds_finish_sign(
            scratch.data(), static_cast<esp_ds_context_t *>(std::exchange(ctx_, nullptr)));
        zeroize(scratch);
#else
        ctx_ = nullptr;
#endif
    }
    pinned_ctx_ = {};
}

core::Result<DsSignSession> DsSignSession::start_impl(
    const RsaDsDataContext &ctx, std::span<const std::byte> padded_message_le) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    if (!ctx.is_valid()) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    const RsaDsControlBlock *ctrl = get_ds_block(ctx);
    const std::size_t expected_bytes = static_cast<std::size_t>(ctrl->rsa_length) / 8U;
    if (padded_message_le.size() != expected_bytes) {
        return std::unexpected{core::Error::invalid_size()};
    }
    esp_ds_context_t *raw_ctx = nullptr;
    const esp_err_t err = esp_ds_start_sign(
        padded_message_le.data(), &ctrl->ds_data,
        static_cast<hmac_key_id_t>(std::to_underlying(ctrl->efuse_key_id)), &raw_ctx);
    if (err != ESP_OK) {
        return std::unexpected{core::Error{err}};
    }
    return DsSignSession{raw_ctx, ctx};
#else
    (void)ctx;
    (void)padded_message_le;
    return std::unexpected{core::Error::not_supported()};
#endif
}

bool DsSignSession::is_busy() const noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    if (ctx_ == nullptr) {
        return false;
    }
    return esp_ds_is_busy();
#else
    return false;
#endif
}

core::Status DsSignSession::finish(std::span<std::byte> out_signature_le) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    if (ctx_ == nullptr) {
        return std::unexpected{core::Error::invalid_state()};
    }
    const std::size_t expected_bytes = static_cast<std::size_t>(pinned_ctx_.rsa_length()) / 8U;
    if (out_signature_le.size() < expected_bytes) {
        return std::unexpected{core::Error::invalid_size()};
    }
    const esp_err_t err = esp_ds_finish_sign(
        out_signature_le.data(), static_cast<esp_ds_context_t *>(std::exchange(ctx_, nullptr)));
    pinned_ctx_ = {};
    return core::make_status(err);
#else
    (void)out_signature_le;
    return std::unexpected{core::Error::not_supported()};
#endif
}

// ---------------------------------------------------------------------------
// ADR-009 Polyfill #6 Backends & Unified Engines
// ---------------------------------------------------------------------------

core::Result<std::size_t> EfuseMacBackend::compute_impl(EfuseHmacKeyBlock key_id,
                                                        std::span<const std::byte> message,
                                                        std::span<std::byte> out_mac) noexcept {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
    if (out_mac.size() < kEspHmacResultBytes) {
        return std::unexpected{core::Error::invalid_size()};
    }
    auto res = detail::hmac_calculate_efuse_impl(key_id, message);
    if (!res.has_value()) {
        return std::unexpected{res.error()};
    }
    std::memcpy(out_mac.data(), res->data(), kEspHmacResultBytes);
    zeroize(*res);
    return kEspHmacResultBytes;
#else
    (void)key_id;
    (void)message;
    (void)out_mac;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Result<PsaMacBackend> PsaMacBackend::create_hmac_sha256(
    std::span<const std::byte> raw_key) noexcept {
    KeyAttributes attrs;
    attrs.set_lifetime(KeyLifetime::volatile_local())
        .set_type(KeyType::hmac())
        .set_bits(raw_key.size() * 8U)
        .set_usage(KeyUsage::SignMessage | KeyUsage::VerifyMessage)
        .set_algorithm(MacAlg::hmac(HashAlg::Sha256));
    auto res = PsaKeyHandle::import_key(attrs, raw_key);
    if (!res.has_value()) {
        return std::unexpected{res.error().to_error()};
    }
    return PsaMacBackend{std::move(*res), MacAlg::hmac(HashAlg::Sha256)};
}

core::Result<std::size_t> PsaMacBackend::compute(std::span<const std::byte> message,
                                                 std::span<std::byte> out_mac) const noexcept {
    if (!view_.is_valid()) {
        return std::unexpected{core::Error::invalid_state()};
    }
    return to_idf_result(mac_compute(view_, alg_, message, out_mac));
}

core::Result<std::size_t> PsaSignerBackend::sign_hash(
    std::span<const std::byte> digest, std::span<std::byte> out_signature) const noexcept {
    if (!view_.is_valid()) {
        return std::unexpected{core::Error::invalid_state()};
    }
    return to_idf_result(sec::sign_hash(view_, alg_, digest, out_signature));
}

core::Result<MacEngine> MacEngine::from_efuse_impl(EfuseHmacKeyBlock key_id) noexcept {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
    if (!is_valid_hmac_block(key_id)) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    MacEngine eng;
    eng.hw_accelerated_ = true;
    eng.efuse_opaque_ = true;
    eng.efuse_key_ = key_id;
    return eng;
#else
    (void)key_id;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Result<MacEngine> MacEngine::from_psa_key(PsaKeyView key, MacAlg alg) noexcept {
    if (!key.is_valid()) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    MacEngine eng;
    eng.view_ = key;
    eng.alg_ = alg;
    return eng;
}

core::Result<MacEngine> MacEngine::from_raw_hmac_sha256(
    std::span<const std::byte> raw_key) noexcept {
    KeyAttributes attrs;
    attrs.set_lifetime(KeyLifetime::volatile_local())
        .set_type(KeyType::hmac())
        .set_bits(raw_key.size() * 8U)
        .set_usage(KeyUsage::SignMessage | KeyUsage::VerifyMessage)
        .set_algorithm(MacAlg::hmac(HashAlg::Sha256));
    auto res = PsaKeyHandle::import_key(attrs, raw_key);
    if (!res.has_value()) {
        return std::unexpected{res.error().to_error()};
    }
    MacEngine eng;
    eng.owned_key_ = std::move(*res);
    eng.view_ = eng.owned_key_.view();
    eng.alg_ = MacAlg::hmac(HashAlg::Sha256);
    return eng;
}

core::Result<std::size_t> MacEngine::compute(std::span<const std::byte> message,
                                             std::span<std::byte> out_mac) const noexcept {
    if (efuse_opaque_) {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
        if (out_mac.size() < kEspHmacResultBytes) {
            return std::unexpected{core::Error::invalid_size()};
        }
        auto res = detail::hmac_calculate_efuse_impl(efuse_key_, message);
        if (!res.has_value()) {
            return std::unexpected{res.error()};
        }
        std::memcpy(out_mac.data(), res->data(), kEspHmacResultBytes);
        zeroize(*res);
        return kEspHmacResultBytes;
#else
        return std::unexpected{core::Error::not_supported()};
#endif
    }
    if (!view_.is_valid()) {
        return std::unexpected{core::Error::invalid_state()};
    }
    return to_idf_result(mac_compute(view_, alg_, message, out_mac));
}

core::Status MacEngine::verify(std::span<const std::byte> message,
                               std::span<const std::byte> expected_mac) const noexcept {
    if (efuse_opaque_) {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
        if (expected_mac.size() != kEspHmacResultBytes) {
            return std::unexpected{core::Error::invalid_mac()};
        }
        auto res = detail::hmac_calculate_efuse_impl(efuse_key_, message);
        if (!res.has_value()) {
            return std::unexpected{res.error()};
        }
        const bool match = constant_time_equal(*res, expected_mac);
        zeroize(*res);
        if (!match) {
            return std::unexpected{core::Error::invalid_mac()};
        }
        return {};
#else
        return std::unexpected{core::Error::not_supported()};
#endif
    }
    if (!view_.is_valid()) {
        return std::unexpected{core::Error::invalid_state()};
    }
    return to_idf_result(mac_verify(view_, alg_, message, expected_mac));
}

core::Result<Signer> Signer::from_rsa_ds_impl(const RsaDsDataContext &ctx,
                                             AsymmetricSigAlg alg,
                                             RsaDsSignerOptions options) noexcept {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
    if (!ctx.is_valid()) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    if (auto timeout_st = detail::set_rsa_ds_session_timeout_impl(options.session_timeout);
        !timeout_st.has_value()) {
        return std::unexpected{timeout_st.error()};
    }
    KeyAttributes attrs;
    attrs.set_lifetime(KeyLifetime::esp_rsa_ds_volatile())
        .set_type(KeyType::rsa_key_pair())
        .set_bits(static_cast<std::size_t>(ctx.rsa_length()))
        .set_usage(KeyUsage::SignHash)
        .set_algorithm(alg);

    auto imported = detail::import_rsa_ds_volatile_key_impl(attrs, ctx);
    if (!imported.has_value()) {
        return std::unexpected{imported.error().to_error()};
    }
    Signer signer;
    signer.hw_accelerated_ = true;
    signer.owned_key_ = std::move(*imported);
    signer.view_ = signer.owned_key_.view();
    signer.alg_ = alg;
    return signer;
#else
    (void)ctx;
    (void)alg;
    (void)options;
    return std::unexpected{core::Error::not_supported()};
#endif
}

core::Result<Signer> Signer::from_psa_key(PsaKeyView key, AsymmetricSigAlg alg) noexcept {
    if (!key.is_valid()) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    Signer signer;
    signer.view_ = key;
    signer.alg_ = alg;
    return signer;
}

core::Result<Signer> Signer::from_owned_psa_key(PsaKeyHandle key,
                                                AsymmetricSigAlg alg) noexcept {
    if (!key.is_valid()) {
        return std::unexpected{core::Error::invalid_arg()};
    }
    Signer signer;
    signer.owned_key_ = std::move(key);
    signer.view_ = signer.owned_key_.view();
    signer.alg_ = alg;
    return signer;
}

core::Result<std::size_t> Signer::sign_hash(std::span<const std::byte> hash,
                                            std::span<std::byte> out_signature) const noexcept {
    if (!view_.is_valid()) {
        return std::unexpected{core::Error::invalid_state()};
    }
    return to_idf_result(sec::sign_hash(view_, alg_, hash, out_signature));
}

} // namespace idf_cpp::sec
