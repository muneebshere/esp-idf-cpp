#include "idf_cpp/sec/crypto_ops.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <new>
#include <span>
#include <type_traits>
#include <utility>

#include "mbedtls/platform_util.h"
#include "psa/crypto.h"
#include "sdkconfig.h"
#include "soc/soc_caps.h"

#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
#include "psa_crypto_driver_esp_hmac_opaque.h"
#endif

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
#include "psa_crypto_driver_esp_rsa_ds.h"
#endif

namespace idf_cpp::sec {

namespace {

[[nodiscard]] const uint8_t *as_cbytes(std::span<const std::byte> span) noexcept {
    return reinterpret_cast<const uint8_t *>(span.data());
}

[[nodiscard]] uint8_t *as_mut_bytes(std::span<std::byte> span) noexcept {
    return reinterpret_cast<uint8_t *>(span.data());
}

[[nodiscard]] psa_key_attributes_t *attrs_ptr(KeyAttributes &attrs) noexcept {
    return reinterpret_cast<psa_key_attributes_t *>(
        detail::KeyAttributesAccess::storage(attrs).data());
}

[[nodiscard]] const psa_key_attributes_t *attrs_ptr(const KeyAttributes &attrs) noexcept {
    return reinterpret_cast<const psa_key_attributes_t *>(
        detail::KeyAttributesAccess::storage(attrs).data());
}

} // namespace

// ---------------------------------------------------------------------------
// Compile-Time ABI & Constant Parity Checks Against TF-PSA-Crypto Headers
// ---------------------------------------------------------------------------

static_assert(sizeof(psa_key_attributes_t) <= 48U);
static_assert(alignof(psa_key_attributes_t) <= alignof(std::max_align_t));
static_assert(std::is_trivially_destructible_v<psa_key_attributes_t>);
static_assert(sizeof(PsaKeyHandle) == (sizeof(KeyId) + sizeof(detail::RetentionPin)));
static_assert(sizeof(HashOperation) == sizeof(void *));
static_assert(sizeof(MacOperation) == sizeof(void *));
static_assert(sizeof(CipherOperation) == sizeof(void *));
static_assert(sizeof(AeadOperation) == sizeof(void *));
static_assert(sizeof(KeyDerivation) == sizeof(void *));

static_assert(std::to_underlying(KeyUsage::None) == 0U);
static_assert(std::to_underlying(KeyUsage::Export) == PSA_KEY_USAGE_EXPORT);
static_assert(std::to_underlying(KeyUsage::Copy) == PSA_KEY_USAGE_COPY);
static_assert(std::to_underlying(KeyUsage::DerivePublic) == PSA_KEY_USAGE_DERIVE_PUBLIC);
static_assert(std::to_underlying(KeyUsage::Encrypt) == PSA_KEY_USAGE_ENCRYPT);
static_assert(std::to_underlying(KeyUsage::Decrypt) == PSA_KEY_USAGE_DECRYPT);
static_assert(std::to_underlying(KeyUsage::SignMessage) == PSA_KEY_USAGE_SIGN_MESSAGE);
static_assert(std::to_underlying(KeyUsage::VerifyMessage) == PSA_KEY_USAGE_VERIFY_MESSAGE);
static_assert(std::to_underlying(KeyUsage::SignHash) == PSA_KEY_USAGE_SIGN_HASH);
static_assert(std::to_underlying(KeyUsage::VerifyHash) == PSA_KEY_USAGE_VERIFY_HASH);
static_assert(std::to_underlying(KeyUsage::Derive) == PSA_KEY_USAGE_DERIVE);
static_assert(std::to_underlying(KeyUsage::VerifyDerivation) == PSA_KEY_USAGE_VERIFY_DERIVATION);

static_assert(std::to_underlying(KeyPersistence::Volatile) == PSA_KEY_PERSISTENCE_VOLATILE);
static_assert(std::to_underlying(KeyPersistence::Default) == PSA_KEY_PERSISTENCE_DEFAULT);
static_assert(std::to_underlying(KeyPersistence::ReadOnly) == PSA_KEY_PERSISTENCE_READ_ONLY);

static_assert(std::to_underlying(KeyLocation::LocalStorage) == PSA_KEY_LOCATION_LOCAL_STORAGE);
static_assert(KeyLifetime::volatile_local().raw() == PSA_KEY_LIFETIME_VOLATILE);
static_assert(KeyLifetime::persistent_local().raw() == PSA_KEY_LIFETIME_PERSISTENT);

#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
static_assert(std::to_underlying(KeyLocation::EspHmacOpaque) == PSA_KEY_LOCATION_ESP_HMAC);
static_assert(KeyLifetime::esp_hmac_volatile().raw() == PSA_KEY_LIFETIME_ESP_HMAC_VOLATILE);
static_assert(KeyLifetime::esp_hmac_persistent().raw() == PSA_KEY_LIFETIME_ESP_HMAC);
#endif

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
static_assert(std::to_underlying(KeyLocation::EspRsaDsOpaque) == PSA_KEY_LOCATION_ESP_RSA_DS);
static_assert(KeyLifetime::esp_rsa_ds_volatile().raw() == PSA_KEY_LIFETIME_ESP_RSA_DS_VOLATILE);
static_assert(KeyLifetime::esp_rsa_ds_persistent().raw() == PSA_KEY_LIFETIME_ESP_RSA_DS);
#endif

static_assert(KeyId::null().raw() == PSA_KEY_ID_NULL);
static_assert(KeyId::user(PSA_KEY_ID_USER_MIN).is_valid_user_id());
static_assert(KeyId::user(PSA_KEY_ID_USER_MAX).is_valid_user_id());

static_assert(std::to_underlying(EccFamily::SecpK1) == PSA_ECC_FAMILY_SECP_K1);
static_assert(std::to_underlying(EccFamily::SecpR1) == PSA_ECC_FAMILY_SECP_R1);
static_assert(std::to_underlying(EccFamily::SecpR2) == PSA_ECC_FAMILY_SECP_R2);
static_assert(std::to_underlying(EccFamily::SectK1) == PSA_ECC_FAMILY_SECT_K1);
static_assert(std::to_underlying(EccFamily::SectR1) == PSA_ECC_FAMILY_SECT_R1);
static_assert(std::to_underlying(EccFamily::SectR2) == PSA_ECC_FAMILY_SECT_R2);
static_assert(std::to_underlying(EccFamily::BrainpoolPR1) == PSA_ECC_FAMILY_BRAINPOOL_P_R1);
static_assert(std::to_underlying(EccFamily::Montgomery) == PSA_ECC_FAMILY_MONTGOMERY);
static_assert(std::to_underlying(EccFamily::TwistedEdwards) == PSA_ECC_FAMILY_TWISTED_EDWARDS);
static_assert(std::to_underlying(DhFamily::Rfc7919) == PSA_DH_FAMILY_RFC7919);

static_assert(KeyType::none().raw() == PSA_KEY_TYPE_NONE);
static_assert(KeyType::raw_data().raw() == PSA_KEY_TYPE_RAW_DATA);
static_assert(KeyType::hmac().raw() == PSA_KEY_TYPE_HMAC);
static_assert(KeyType::derive().raw() == PSA_KEY_TYPE_DERIVE);
static_assert(KeyType::password().raw() == PSA_KEY_TYPE_PASSWORD);
static_assert(KeyType::password_hash().raw() == PSA_KEY_TYPE_PASSWORD_HASH);
static_assert(KeyType::pepper().raw() == PSA_KEY_TYPE_PEPPER);
static_assert(KeyType::aes().raw() == PSA_KEY_TYPE_AES);
static_assert(KeyType::camellia().raw() == PSA_KEY_TYPE_CAMELLIA);
static_assert(KeyType::chacha20().raw() == PSA_KEY_TYPE_CHACHA20);
static_assert(KeyType::rsa_public_key().raw() == PSA_KEY_TYPE_RSA_PUBLIC_KEY);
static_assert(KeyType::rsa_key_pair().raw() == PSA_KEY_TYPE_RSA_KEY_PAIR);
static_assert(KeyType::ecc_key_pair(EccFamily::SecpR1).raw() ==
              PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
static_assert(KeyType::ecc_public_key(EccFamily::SecpR1).raw() ==
              PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
static_assert(KeyType::dh_key_pair(DhFamily::Rfc7919).raw() ==
              PSA_KEY_TYPE_DH_KEY_PAIR(PSA_DH_FAMILY_RFC7919));
static_assert(KeyType::dh_public_key(DhFamily::Rfc7919).raw() ==
              PSA_KEY_TYPE_DH_PUBLIC_KEY(PSA_DH_FAMILY_RFC7919));

static_assert(std::to_underlying(HashAlg::None) == PSA_ALG_NONE);
static_assert(std::to_underlying(HashAlg::Md5) == PSA_ALG_MD5);
static_assert(std::to_underlying(HashAlg::Sha1) == PSA_ALG_SHA_1);
static_assert(std::to_underlying(HashAlg::Sha224) == PSA_ALG_SHA_224);
static_assert(std::to_underlying(HashAlg::Sha256) == PSA_ALG_SHA_256);
static_assert(std::to_underlying(HashAlg::Sha384) == PSA_ALG_SHA_384);
static_assert(std::to_underlying(HashAlg::Sha512) == PSA_ALG_SHA_512);
static_assert(std::to_underlying(HashAlg::Sha3Bits224) == PSA_ALG_SHA3_224);
static_assert(std::to_underlying(HashAlg::Sha3Bits256) == PSA_ALG_SHA3_256);
static_assert(std::to_underlying(HashAlg::Sha3Bits384) == PSA_ALG_SHA3_384);
static_assert(std::to_underlying(HashAlg::Sha3Bits512) == PSA_ALG_SHA3_512);
static_assert(std::to_underlying(HashAlg::Any) == PSA_ALG_ANY_HASH);

static_assert(MacAlg::hmac(HashAlg::Sha256).raw() == PSA_ALG_HMAC(PSA_ALG_SHA_256));
static_assert(MacAlg::cmac().raw() == PSA_ALG_CMAC);
static_assert(MacAlg::hmac(HashAlg::Sha256).truncated(16U).raw() ==
              PSA_ALG_TRUNCATED_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 16U));
static_assert(MacAlg::hmac(HashAlg::Sha256).at_least(16U).raw() ==
              PSA_ALG_AT_LEAST_THIS_LENGTH_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 16U));

static_assert(std::to_underlying(CipherAlg::StreamCipher) == PSA_ALG_STREAM_CIPHER);
static_assert(std::to_underlying(CipherAlg::Ctr) == PSA_ALG_CTR);
static_assert(std::to_underlying(CipherAlg::Cfb) == PSA_ALG_CFB);
static_assert(std::to_underlying(CipherAlg::Ofb) == PSA_ALG_OFB);
static_assert(std::to_underlying(CipherAlg::EcbNoPadding) == PSA_ALG_ECB_NO_PADDING);
static_assert(std::to_underlying(CipherAlg::CbcNoPadding) == PSA_ALG_CBC_NO_PADDING);
static_assert(std::to_underlying(CipherAlg::CbcPkcs7) == PSA_ALG_CBC_PKCS7);

static_assert(AeadAlg::ccm().raw() == PSA_ALG_CCM);
static_assert(AeadAlg::gcm().raw() == PSA_ALG_GCM);
static_assert(AeadAlg::chacha20_poly1305().raw() == PSA_ALG_CHACHA20_POLY1305);
static_assert(AeadAlg::gcm().with_tag_length(12U).raw() ==
              PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 12U));
static_assert(AeadAlg::gcm().with_at_least_tag_length(12U).raw() ==
              PSA_ALG_AEAD_WITH_AT_LEAST_THIS_LENGTH_TAG(PSA_ALG_GCM, 12U));

static_assert(KdfAlg::hkdf(HashAlg::Sha256).raw() == PSA_ALG_HKDF(PSA_ALG_SHA_256));
static_assert(KdfAlg::hkdf_extract(HashAlg::Sha256).raw() ==
              PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_256));
static_assert(KdfAlg::hkdf_expand(HashAlg::Sha256).raw() ==
              PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256));
static_assert(KdfAlg::tls12_prf(HashAlg::Sha256).raw() == PSA_ALG_TLS12_PRF(PSA_ALG_SHA_256));
static_assert(KdfAlg::tls12_psk_to_ms(HashAlg::Sha256).raw() ==
              PSA_ALG_TLS12_PSK_TO_MS(PSA_ALG_SHA_256));
static_assert(KdfAlg::pbkdf2_hmac(HashAlg::Sha256).raw() ==
              PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256));

static_assert(KeyAgreementAlg::ffdh().raw() == PSA_ALG_FFDH);
static_assert(KeyAgreementAlg::ecdh().raw() == PSA_ALG_ECDH);
static_assert(KeyAgreementAlg::with_kdf(KeyAgreementAlg::ecdh(), KdfAlg::hkdf(HashAlg::Sha256)).raw() ==
              PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256)));

static_assert(AsymmetricSigAlg::rsa_pkcs1v15(HashAlg::Sha256).raw() ==
              PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256));
static_assert(AsymmetricSigAlg::rsa_pkcs1v15_raw().raw() == PSA_ALG_RSA_PKCS1V15_SIGN_RAW);
static_assert(AsymmetricSigAlg::rsa_pss(HashAlg::Sha256).raw() ==
              PSA_ALG_RSA_PSS(PSA_ALG_SHA_256));
static_assert(AsymmetricSigAlg::rsa_pss_any_salt(HashAlg::Sha256).raw() ==
              PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_SHA_256));
static_assert(AsymmetricSigAlg::ecdsa(HashAlg::Sha256).raw() ==
              PSA_ALG_ECDSA(PSA_ALG_SHA_256));
static_assert(AsymmetricSigAlg::ecdsa_any().raw() == PSA_ALG_ECDSA_ANY);
static_assert(AsymmetricSigAlg::deterministic_ecdsa(HashAlg::Sha256).raw() ==
              PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256));
static_assert(AsymmetricSigAlg::pure_eddsa().raw() == PSA_ALG_PURE_EDDSA);
static_assert(AsymmetricSigAlg::ed25519ph().raw() == PSA_ALG_ED25519PH);

static_assert(AsymmetricEncAlg::rsa_pkcs1v15().raw() == PSA_ALG_RSA_PKCS1V15_CRYPT);
static_assert(AsymmetricEncAlg::rsa_oaep(HashAlg::Sha256).raw() ==
              PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256));

static_assert(std::to_underlying(KdfStep::Secret) == PSA_KEY_DERIVATION_INPUT_SECRET);
static_assert(std::to_underlying(KdfStep::Password) == PSA_KEY_DERIVATION_INPUT_PASSWORD);
static_assert(std::to_underlying(KdfStep::OtherSecret) == PSA_KEY_DERIVATION_INPUT_OTHER_SECRET);
static_assert(std::to_underlying(KdfStep::Label) == PSA_KEY_DERIVATION_INPUT_LABEL);
static_assert(std::to_underlying(KdfStep::Salt) == PSA_KEY_DERIVATION_INPUT_SALT);
static_assert(std::to_underlying(KdfStep::Info) == PSA_KEY_DERIVATION_INPUT_INFO);
static_assert(std::to_underlying(KdfStep::Seed) == PSA_KEY_DERIVATION_INPUT_SEED);
static_assert(std::to_underlying(KdfStep::Cost) == PSA_KEY_DERIVATION_INPUT_COST);

static_assert(sizes::kHashMaxSize == PSA_HASH_MAX_SIZE);
static_assert(sizes::kMacMaxSize == PSA_MAC_MAX_SIZE);
static_assert(sizes::kAeadTagMaxSize == PSA_AEAD_TAG_MAX_SIZE);
static_assert(sizes::kAeadNonceMaxSize == PSA_AEAD_NONCE_MAX_SIZE);
static_assert(sizes::kBlockCipherMaxSize == PSA_BLOCK_CIPHER_BLOCK_MAX_SIZE);
static_assert(sizes::hash_length(HashAlg::Sha256) == PSA_HASH_LENGTH(PSA_ALG_SHA_256));
static_assert(sizes::hash_length(HashAlg::Sha512) == PSA_HASH_LENGTH(PSA_ALG_SHA_512));
static_assert(sizes::block_cipher_block_length(KeyType::aes()) ==
              PSA_BLOCK_CIPHER_BLOCK_LENGTH(PSA_KEY_TYPE_AES));
static_assert(sizes::block_cipher_block_length(KeyType::chacha20()) ==
              PSA_BLOCK_CIPHER_BLOCK_LENGTH(PSA_KEY_TYPE_CHACHA20));
static_assert(sizes::cipher_iv_length(KeyType::aes(), CipherAlg::Ctr) ==
              PSA_CIPHER_IV_LENGTH(PSA_KEY_TYPE_AES, PSA_ALG_CTR));
static_assert(sizes::cipher_iv_length(KeyType::chacha20(), CipherAlg::StreamCipher) ==
              PSA_CIPHER_IV_LENGTH(PSA_KEY_TYPE_CHACHA20, PSA_ALG_STREAM_CIPHER));
static_assert(sizes::cipher_update_output_size(KeyType::aes(), CipherAlg::CbcPkcs7, 17U) ==
              PSA_CIPHER_UPDATE_OUTPUT_SIZE(PSA_KEY_TYPE_AES, PSA_ALG_CBC_PKCS7, 17U));
static_assert(sizes::cipher_finish_output_size(KeyType::aes(), CipherAlg::CbcPkcs7) ==
              PSA_CIPHER_FINISH_OUTPUT_SIZE(PSA_KEY_TYPE_AES, PSA_ALG_CBC_PKCS7));
static_assert(sizes::cipher_encrypt_output_size(KeyType::aes(), CipherAlg::CbcPkcs7, 17U) ==
              PSA_CIPHER_ENCRYPT_OUTPUT_SIZE(PSA_KEY_TYPE_AES, PSA_ALG_CBC_PKCS7, 17U));
static_assert(sizes::aead_nonce_length(KeyType::aes(), AeadAlg::gcm()) ==
              PSA_AEAD_NONCE_LENGTH(PSA_KEY_TYPE_AES, PSA_ALG_GCM));
static_assert(sizes::aead_nonce_length(KeyType::aes(), AeadAlg::ccm()) ==
              PSA_AEAD_NONCE_LENGTH(PSA_KEY_TYPE_AES, PSA_ALG_CCM));
static_assert(sizes::aead_update_output_size(KeyType::aes(), AeadAlg::gcm(), 20U) ==
              PSA_AEAD_UPDATE_OUTPUT_SIZE(PSA_KEY_TYPE_AES, PSA_ALG_GCM, 20U));
static_assert(sizes::aead_finish_output_size(KeyType::aes(), AeadAlg::gcm()) ==
              PSA_AEAD_FINISH_OUTPUT_SIZE(PSA_KEY_TYPE_AES, PSA_ALG_GCM));
static_assert(sizes::aead_verify_output_size(KeyType::aes(), AeadAlg::gcm()) ==
              PSA_AEAD_VERIFY_OUTPUT_SIZE(PSA_KEY_TYPE_AES, PSA_ALG_GCM));
static_assert(sizes::aead_encrypt_output_size(KeyType::aes(), AeadAlg::gcm(), 20U) ==
              PSA_AEAD_ENCRYPT_OUTPUT_SIZE(PSA_KEY_TYPE_AES, PSA_ALG_GCM, 20U));
static_assert(sizes::aead_decrypt_output_size(KeyType::aes(), AeadAlg::gcm(), 36U) ==
              PSA_AEAD_DECRYPT_OUTPUT_SIZE(PSA_KEY_TYPE_AES, PSA_ALG_GCM, 36U));
static_assert(sizes::mac_length(KeyType::hmac(), 256U, MacAlg::hmac(HashAlg::Sha256)) ==
              PSA_MAC_LENGTH(PSA_KEY_TYPE_HMAC, 256U, PSA_ALG_HMAC(PSA_ALG_SHA_256)));
static_assert(sizes::export_public_key_output_size(KeyType::ecc_key_pair(EccFamily::SecpR1), 256U) ==
              PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1),
                                                256U));
static_assert(sizes::export_public_key_output_size(KeyType::rsa_key_pair(), 2048U) ==
              PSA_EXPORT_PUBLIC_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048U));
static_assert(sizes::export_key_output_size(KeyType::rsa_key_pair(), 2048U) ==
              PSA_EXPORT_KEY_OUTPUT_SIZE(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048U));

// ---------------------------------------------------------------------------
// Lifecycle & Key Management
// ---------------------------------------------------------------------------

PsaStatus ensure_psa_initialized() noexcept {
    return make_psa_status(psa_crypto_init());
}

PsaStatus PsaKeyView::purge() const noexcept {
    return make_psa_status(psa_purge_key(static_cast<psa_key_id_t>(id_.raw())));
}

KeyAttributes::KeyAttributes() noexcept {
    ::new (storage_.data()) psa_key_attributes_t(psa_key_attributes_init());
}

KeyAttributes::KeyAttributes(KeyAttributes &&other) noexcept {
    psa_key_attributes_t *dst = ::new (storage_.data()) psa_key_attributes_t(*attrs_ptr(other));
    (void)dst;
    psa_reset_key_attributes(attrs_ptr(other));
}

KeyAttributes &KeyAttributes::operator=(KeyAttributes &&other) noexcept {
    if (this != &other) {
        psa_reset_key_attributes(attrs_ptr(*this));
        *attrs_ptr(*this) = *attrs_ptr(other);
        psa_reset_key_attributes(attrs_ptr(other));
    }
    return *this;
}

KeyAttributes::~KeyAttributes() noexcept {
    psa_reset_key_attributes(attrs_ptr(*this));
}

PsaResult<KeyAttributes> KeyAttributes::from_key(PsaKeyView key) noexcept {
    KeyAttributes out;
    const psa_status_t st =
        psa_get_key_attributes(static_cast<psa_key_id_t>(key.id().raw()), attrs_ptr(out));
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out;
}

KeyAttributes &KeyAttributes::reset() noexcept {
    psa_reset_key_attributes(attrs_ptr(*this));
    return *this;
}

KeyAttributes &KeyAttributes::set_id(KeyId id) noexcept {
    psa_set_key_id(attrs_ptr(*this), static_cast<psa_key_id_t>(id.raw()));
    return *this;
}

KeyAttributes &KeyAttributes::set_lifetime(KeyLifetime lifetime) noexcept {
    psa_set_key_lifetime(attrs_ptr(*this), static_cast<psa_key_lifetime_t>(lifetime.raw()));
    return *this;
}

KeyAttributes &KeyAttributes::set_type(KeyType type) noexcept {
    psa_set_key_type(attrs_ptr(*this), static_cast<psa_key_type_t>(type.raw()));
    return *this;
}

KeyAttributes &KeyAttributes::set_bits(std::size_t bits) noexcept {
    psa_set_key_bits(attrs_ptr(*this), bits);
    return *this;
}

KeyAttributes &KeyAttributes::set_usage(KeyUsageFlags usage) noexcept {
    psa_set_key_usage_flags(attrs_ptr(*this), static_cast<psa_key_usage_t>(usage.bits()));
    return *this;
}

KeyAttributes &KeyAttributes::set_algorithm(Algorithm alg) noexcept {
    psa_set_key_algorithm(attrs_ptr(*this), static_cast<psa_algorithm_t>(alg.raw()));
    return *this;
}

KeyAttributes &KeyAttributes::set_enrollment_algorithm(Algorithm alg2) noexcept {
    psa_set_key_enrollment_algorithm(attrs_ptr(*this), static_cast<psa_algorithm_t>(alg2.raw()));
    return *this;
}

KeyId KeyAttributes::id() const noexcept {
    return KeyId{static_cast<uint32_t>(psa_get_key_id(attrs_ptr(*this)))};
}

KeyLifetime KeyAttributes::lifetime() const noexcept {
    return KeyLifetime{static_cast<uint32_t>(psa_get_key_lifetime(attrs_ptr(*this)))};
}

KeyType KeyAttributes::type() const noexcept {
    return KeyType{static_cast<uint16_t>(psa_get_key_type(attrs_ptr(*this)))};
}

std::size_t KeyAttributes::bits() const noexcept {
    return psa_get_key_bits(attrs_ptr(*this));
}

KeyUsageFlags KeyAttributes::usage() const noexcept {
    return KeyUsageFlags::from_bits(
        static_cast<uint32_t>(psa_get_key_usage_flags(attrs_ptr(*this))));
}

Algorithm KeyAttributes::algorithm() const noexcept {
    return Algorithm{static_cast<uint32_t>(psa_get_key_algorithm(attrs_ptr(*this)))};
}

Algorithm KeyAttributes::enrollment_algorithm() const noexcept {
    return Algorithm{static_cast<uint32_t>(psa_get_key_enrollment_algorithm(attrs_ptr(*this)))};
}

PsaKeyHandle &PsaKeyHandle::operator=(PsaKeyHandle &&other) noexcept {
    if (this != &other) {
        if (!id_.is_null()) {
            const auto raw = static_cast<psa_key_id_t>(id_.raw());
            id_ = KeyId::null();
            (void)psa_destroy_key(raw);
        }
        volatile_pin_.reset();
        id_ = std::exchange(other.id_, KeyId::null());
        volatile_pin_ = std::move(other.volatile_pin_);
    }
    return *this;
}

PsaKeyHandle::~PsaKeyHandle() noexcept {
    if (!id_.is_null()) {
        const auto raw = static_cast<psa_key_id_t>(id_.raw());
        id_ = KeyId::null();
        (void)psa_destroy_key(raw);
    }
    volatile_pin_.reset();
}

PsaResult<PsaKeyHandle> PsaKeyHandle::generate(const KeyAttributes &attrs) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    psa_key_id_t raw_id = PSA_KEY_ID_NULL;
    const psa_status_t st = psa_generate_key(attrs_ptr(attrs), &raw_id);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return adopt(KeyId{static_cast<uint32_t>(raw_id)});
}

PsaResult<PsaKeyHandle> PsaKeyHandle::import_key(const KeyAttributes &attrs,
                                                 std::span<const std::byte> material) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    psa_key_id_t raw_id = PSA_KEY_ID_NULL;
    const psa_status_t st =
        psa_import_key(attrs_ptr(attrs), as_cbytes(material), material.size(), &raw_id);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return adopt(KeyId{static_cast<uint32_t>(raw_id)});
}

PsaResult<PsaKeyHandle> PsaKeyHandle::copy(PsaKeyView source,
                                           const KeyAttributes &attrs) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    psa_key_id_t target_id = PSA_KEY_ID_NULL;
    const psa_status_t st =
        psa_copy_key(static_cast<psa_key_id_t>(source.id().raw()), attrs_ptr(attrs), &target_id);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return adopt(KeyId{static_cast<uint32_t>(target_id)});
}

PsaKeyHandle PsaKeyHandle::adopt(KeyId id) noexcept {
    return PsaKeyHandle{id, detail::RetentionPin{}};
}

KeyId PsaKeyHandle::release() noexcept {
    const KeyId detached = std::exchange(id_, KeyId::null());
    volatile_pin_.reset();
    return detached;
}

PsaStatus PsaKeyHandle::destroy() noexcept {
    psa_status_t st = PSA_SUCCESS;
    if (!id_.is_null()) {
        const psa_key_id_t raw = static_cast<psa_key_id_t>(id_.raw());
        id_ = KeyId::null();
        st = psa_destroy_key(raw);
    }
    volatile_pin_.reset();
    return make_psa_status(st);
}

PsaResult<std::size_t> PsaKeyHandle::export_key(std::span<std::byte> out) const noexcept {
    std::size_t out_len = 0U;
    const psa_status_t st = psa_export_key(static_cast<psa_key_id_t>(id_.raw()),
                                           as_mut_bytes(out), out.size(), &out_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<std::size_t> PsaKeyHandle::export_public_key(std::span<std::byte> out) const noexcept {
    std::size_t out_len = 0U;
    const psa_status_t st = psa_export_public_key(static_cast<psa_key_id_t>(id_.raw()),
                                                  as_mut_bytes(out), out.size(), &out_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

// ---------------------------------------------------------------------------
// HashOperation
// ---------------------------------------------------------------------------

struct HashOperation::Impl {
    psa_hash_operation_t raw PSA_HASH_OPERATION_INIT;
    bool active{false};
};

void HashOperation::ImplDeleter::operator()(Impl *ptr) const noexcept {
    if (ptr != nullptr) {
        if (ptr->active) {
            (void)psa_hash_abort(&ptr->raw);
            ptr->active = false;
        }
        mbedtls_platform_zeroize(ptr, sizeof(*ptr));
        delete ptr;
    }
}

HashOperation &HashOperation::operator=(HashOperation &&) noexcept = default;
HashOperation::~HashOperation() noexcept = default;

PsaResult<HashOperation> HashOperation::start(HashAlg alg) noexcept {
    HashOperation op;
    if (auto st = op.setup(alg); !st.has_value()) {
        return std::unexpected{st.error()};
    }
    return op;
}

PsaStatus HashOperation::setup(HashAlg alg) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    if (!impl_) {
        impl_.reset(new (std::nothrow) Impl{});
        if (!impl_) {
            return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
        }
    } else if (impl_->active) {
        (void)psa_hash_abort(&impl_->raw);
        impl_->active = false;
    }
    impl_->raw = psa_hash_operation_init();
    const psa_status_t st = psa_hash_setup(&impl_->raw, static_cast<psa_algorithm_t>(alg));
    if (st != PSA_SUCCESS) {
        impl_->raw = psa_hash_operation_init();
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    impl_->active = true;
    return {};
}

PsaStatus HashOperation::update(std::span<const std::byte> input) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    const psa_status_t st = psa_hash_update(&impl_->raw, as_cbytes(input), input.size());
    if (st != PSA_SUCCESS) {
        (void)psa_hash_abort(&impl_->raw);
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    return {};
}

PsaResult<std::size_t> HashOperation::finish(std::span<std::byte> out_hash) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t hash_len = 0U;
    const psa_status_t st =
        psa_hash_finish(&impl_->raw, as_mut_bytes(out_hash), out_hash.size(), &hash_len);
    if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
        if (st != PSA_SUCCESS) {
            (void)psa_hash_abort(&impl_->raw);
        }
        impl_->active = false;
    }
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return hash_len;
}

PsaStatus HashOperation::verify(std::span<const std::byte> expected_hash) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    const psa_status_t st =
        psa_hash_verify(&impl_->raw, as_cbytes(expected_hash), expected_hash.size());
    if (st != PSA_SUCCESS) {
        (void)psa_hash_abort(&impl_->raw);
    }
    impl_->active = false;
    return make_psa_status(st);
}

PsaResult<HashOperation> HashOperation::clone() const noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::unique_ptr<Impl, ImplDeleter> copy(new (std::nothrow) Impl{});
    if (!copy) {
        return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
    }
    copy->raw = psa_hash_operation_init();
    const psa_status_t st = psa_hash_clone(&impl_->raw, &copy->raw);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    copy->active = true;
    return HashOperation{std::move(copy)};
}

PsaStatus HashOperation::abort() noexcept {
    if (!impl_) {
        return {};
    }
    const psa_status_t st = impl_->active ? psa_hash_abort(&impl_->raw) : PSA_SUCCESS;
    impl_->raw = psa_hash_operation_init();
    impl_->active = false;
    return make_psa_status(st);
}

bool HashOperation::is_active() const noexcept {
    return impl_ && impl_->active;
}

// ---------------------------------------------------------------------------
// MacOperation
// ---------------------------------------------------------------------------

struct MacOperation::Impl {
    psa_mac_operation_t raw PSA_MAC_OPERATION_INIT;
    bool active{false};
};

void MacOperation::ImplDeleter::operator()(Impl *ptr) const noexcept {
    if (ptr != nullptr) {
        if (ptr->active) {
            (void)psa_mac_abort(&ptr->raw);
            ptr->active = false;
        }
        mbedtls_platform_zeroize(ptr, sizeof(*ptr));
        delete ptr;
    }
}

MacOperation &MacOperation::operator=(MacOperation &&) noexcept = default;
MacOperation::~MacOperation() noexcept = default;

PsaResult<MacOperation> MacOperation::start_sign(PsaKeyView key, MacAlg alg) noexcept {
    MacOperation op;
    if (auto st = op.sign_setup(key, alg); !st.has_value()) {
        return std::unexpected{st.error()};
    }
    return op;
}

PsaResult<MacOperation> MacOperation::start_verify(PsaKeyView key, MacAlg alg) noexcept {
    MacOperation op;
    if (auto st = op.verify_setup(key, alg); !st.has_value()) {
        return std::unexpected{st.error()};
    }
    return op;
}

PsaStatus MacOperation::sign_setup(PsaKeyView key, MacAlg alg) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    if (!impl_) {
        impl_.reset(new (std::nothrow) Impl{});
        if (!impl_) {
            return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
        }
    } else if (impl_->active) {
        (void)psa_mac_abort(&impl_->raw);
        impl_->active = false;
    }
    impl_->raw = psa_mac_operation_init();
    const psa_status_t st = psa_mac_sign_setup(&impl_->raw, static_cast<psa_key_id_t>(key.id().raw()),
                                               static_cast<psa_algorithm_t>(alg.raw()));
    if (st != PSA_SUCCESS) {
        impl_->raw = psa_mac_operation_init();
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    impl_->active = true;
    return {};
}

PsaStatus MacOperation::verify_setup(PsaKeyView key, MacAlg alg) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    if (!impl_) {
        impl_.reset(new (std::nothrow) Impl{});
        if (!impl_) {
            return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
        }
    } else if (impl_->active) {
        (void)psa_mac_abort(&impl_->raw);
        impl_->active = false;
    }
    impl_->raw = psa_mac_operation_init();
    const psa_status_t st =
        psa_mac_verify_setup(&impl_->raw, static_cast<psa_key_id_t>(key.id().raw()),
                             static_cast<psa_algorithm_t>(alg.raw()));
    if (st != PSA_SUCCESS) {
        impl_->raw = psa_mac_operation_init();
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    impl_->active = true;
    return {};
}

PsaStatus MacOperation::update(std::span<const std::byte> input) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    const psa_status_t st = psa_mac_update(&impl_->raw, as_cbytes(input), input.size());
    if (st != PSA_SUCCESS) {
        (void)psa_mac_abort(&impl_->raw);
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    return {};
}

PsaResult<std::size_t> MacOperation::sign_finish(std::span<std::byte> out_mac) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t mac_len = 0U;
    const psa_status_t st =
        psa_mac_sign_finish(&impl_->raw, as_mut_bytes(out_mac), out_mac.size(), &mac_len);
    if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
        if (st != PSA_SUCCESS) {
            (void)psa_mac_abort(&impl_->raw);
        }
        impl_->active = false;
    }
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return mac_len;
}

PsaStatus MacOperation::verify_finish(std::span<const std::byte> expected_mac) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    const psa_status_t st =
        psa_mac_verify_finish(&impl_->raw, as_cbytes(expected_mac), expected_mac.size());
    if (st != PSA_SUCCESS) {
        (void)psa_mac_abort(&impl_->raw);
    }
    impl_->active = false;
    return make_psa_status(st);
}

PsaStatus MacOperation::abort() noexcept {
    if (!impl_) {
        return {};
    }
    const psa_status_t st = impl_->active ? psa_mac_abort(&impl_->raw) : PSA_SUCCESS;
    impl_->raw = psa_mac_operation_init();
    impl_->active = false;
    return make_psa_status(st);
}

bool MacOperation::is_active() const noexcept {
    return impl_ && impl_->active;
}

// ---------------------------------------------------------------------------
// CipherOperation
// ---------------------------------------------------------------------------

struct CipherOperation::Impl {
    psa_cipher_operation_t raw PSA_CIPHER_OPERATION_INIT;
    bool active{false};
};

void CipherOperation::ImplDeleter::operator()(Impl *ptr) const noexcept {
    if (ptr != nullptr) {
        if (ptr->active) {
            (void)psa_cipher_abort(&ptr->raw);
            ptr->active = false;
        }
        mbedtls_platform_zeroize(ptr, sizeof(*ptr));
        delete ptr;
    }
}

CipherOperation &CipherOperation::operator=(CipherOperation &&) noexcept = default;
CipherOperation::~CipherOperation() noexcept = default;

PsaResult<CipherOperation> CipherOperation::start_encrypt(PsaKeyView key, CipherAlg alg) noexcept {
    CipherOperation op;
    if (auto st = op.encrypt_setup(key, alg); !st.has_value()) {
        return std::unexpected{st.error()};
    }
    return op;
}

PsaResult<CipherOperation> CipherOperation::start_decrypt(PsaKeyView key, CipherAlg alg) noexcept {
    CipherOperation op;
    if (auto st = op.decrypt_setup(key, alg); !st.has_value()) {
        return std::unexpected{st.error()};
    }
    return op;
}

PsaStatus CipherOperation::encrypt_setup(PsaKeyView key, CipherAlg alg) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    if (!impl_) {
        impl_.reset(new (std::nothrow) Impl{});
        if (!impl_) {
            return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
        }
    } else if (impl_->active) {
        (void)psa_cipher_abort(&impl_->raw);
        impl_->active = false;
    }
    impl_->raw = psa_cipher_operation_init();
    const psa_status_t st = psa_cipher_encrypt_setup(
        &impl_->raw, static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg));
    if (st != PSA_SUCCESS) {
        impl_->raw = psa_cipher_operation_init();
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    impl_->active = true;
    return {};
}

PsaStatus CipherOperation::decrypt_setup(PsaKeyView key, CipherAlg alg) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    if (!impl_) {
        impl_.reset(new (std::nothrow) Impl{});
        if (!impl_) {
            return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
        }
    } else if (impl_->active) {
        (void)psa_cipher_abort(&impl_->raw);
        impl_->active = false;
    }
    impl_->raw = psa_cipher_operation_init();
    const psa_status_t st = psa_cipher_decrypt_setup(
        &impl_->raw, static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg));
    if (st != PSA_SUCCESS) {
        impl_->raw = psa_cipher_operation_init();
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    impl_->active = true;
    return {};
}

PsaResult<std::size_t> CipherOperation::generate_iv(std::span<std::byte> out_iv) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t iv_len = 0U;
    const psa_status_t st =
        psa_cipher_generate_iv(&impl_->raw, as_mut_bytes(out_iv), out_iv.size(), &iv_len);
    if (st != PSA_SUCCESS) {
        if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
            (void)psa_cipher_abort(&impl_->raw);
            impl_->active = false;
        }
        return std::unexpected{PsaError::from_raw(st)};
    }
    return iv_len;
}

PsaStatus CipherOperation::set_iv(std::span<const std::byte> iv) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    const psa_status_t st = psa_cipher_set_iv(&impl_->raw, as_cbytes(iv), iv.size());
    if (st != PSA_SUCCESS) {
        (void)psa_cipher_abort(&impl_->raw);
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    return {};
}

PsaResult<std::size_t> CipherOperation::update(std::span<const std::byte> input,
                                               std::span<std::byte> out) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t out_len = 0U;
    const psa_status_t st = psa_cipher_update(&impl_->raw, as_cbytes(input), input.size(),
                                              as_mut_bytes(out), out.size(), &out_len);
    if (st != PSA_SUCCESS) {
        if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
            (void)psa_cipher_abort(&impl_->raw);
            impl_->active = false;
        }
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<std::size_t> CipherOperation::finish(std::span<std::byte> out) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t out_len = 0U;
    const psa_status_t st = psa_cipher_finish(&impl_->raw, as_mut_bytes(out), out.size(), &out_len);
    if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
        if (st != PSA_SUCCESS) {
            (void)psa_cipher_abort(&impl_->raw);
        }
        impl_->active = false;
    }
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaStatus CipherOperation::abort() noexcept {
    if (!impl_) {
        return {};
    }
    const psa_status_t st = impl_->active ? psa_cipher_abort(&impl_->raw) : PSA_SUCCESS;
    impl_->raw = psa_cipher_operation_init();
    impl_->active = false;
    return make_psa_status(st);
}

bool CipherOperation::is_active() const noexcept {
    return impl_ && impl_->active;
}

// ---------------------------------------------------------------------------
// AeadOperation
// ---------------------------------------------------------------------------

struct AeadOperation::Impl {
    psa_aead_operation_t raw PSA_AEAD_OPERATION_INIT;
    bool active{false};
};

void AeadOperation::ImplDeleter::operator()(Impl *ptr) const noexcept {
    if (ptr != nullptr) {
        if (ptr->active) {
            (void)psa_aead_abort(&ptr->raw);
            ptr->active = false;
        }
        mbedtls_platform_zeroize(ptr, sizeof(*ptr));
        delete ptr;
    }
}

AeadOperation &AeadOperation::operator=(AeadOperation &&) noexcept = default;
AeadOperation::~AeadOperation() noexcept = default;

PsaResult<AeadOperation> AeadOperation::start_encrypt(PsaKeyView key, AeadAlg alg) noexcept {
    AeadOperation op;
    if (auto st = op.encrypt_setup(key, alg); !st.has_value()) {
        return std::unexpected{st.error()};
    }
    return op;
}

PsaResult<AeadOperation> AeadOperation::start_decrypt(PsaKeyView key, AeadAlg alg) noexcept {
    AeadOperation op;
    if (auto st = op.decrypt_setup(key, alg); !st.has_value()) {
        return std::unexpected{st.error()};
    }
    return op;
}

PsaStatus AeadOperation::encrypt_setup(PsaKeyView key, AeadAlg alg) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    if (!impl_) {
        impl_.reset(new (std::nothrow) Impl{});
        if (!impl_) {
            return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
        }
    } else if (impl_->active) {
        (void)psa_aead_abort(&impl_->raw);
        impl_->active = false;
    }
    impl_->raw = psa_aead_operation_init();
    const psa_status_t st = psa_aead_encrypt_setup(
        &impl_->raw, static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()));
    if (st != PSA_SUCCESS) {
        impl_->raw = psa_aead_operation_init();
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    impl_->active = true;
    return {};
}

PsaStatus AeadOperation::decrypt_setup(PsaKeyView key, AeadAlg alg) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    if (!impl_) {
        impl_.reset(new (std::nothrow) Impl{});
        if (!impl_) {
            return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
        }
    } else if (impl_->active) {
        (void)psa_aead_abort(&impl_->raw);
        impl_->active = false;
    }
    impl_->raw = psa_aead_operation_init();
    const psa_status_t st = psa_aead_decrypt_setup(
        &impl_->raw, static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()));
    if (st != PSA_SUCCESS) {
        impl_->raw = psa_aead_operation_init();
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    impl_->active = true;
    return {};
}

PsaStatus AeadOperation::set_lengths(std::size_t ad_length,
                                     std::size_t plaintext_length) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    const psa_status_t st = psa_aead_set_lengths(&impl_->raw, ad_length, plaintext_length);
    if (st != PSA_SUCCESS) {
        (void)psa_aead_abort(&impl_->raw);
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    return {};
}

PsaResult<std::size_t> AeadOperation::generate_nonce(std::span<std::byte> out_nonce) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t nonce_len = 0U;
    const psa_status_t st =
        psa_aead_generate_nonce(&impl_->raw, as_mut_bytes(out_nonce), out_nonce.size(), &nonce_len);
    if (st != PSA_SUCCESS) {
        if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
            (void)psa_aead_abort(&impl_->raw);
            impl_->active = false;
        }
        return std::unexpected{PsaError::from_raw(st)};
    }
    return nonce_len;
}

PsaStatus AeadOperation::set_nonce(std::span<const std::byte> nonce) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    const psa_status_t st = psa_aead_set_nonce(&impl_->raw, as_cbytes(nonce), nonce.size());
    if (st != PSA_SUCCESS) {
        (void)psa_aead_abort(&impl_->raw);
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    return {};
}

PsaStatus AeadOperation::update_ad(std::span<const std::byte> ad) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    const psa_status_t st = psa_aead_update_ad(&impl_->raw, as_cbytes(ad), ad.size());
    if (st != PSA_SUCCESS) {
        (void)psa_aead_abort(&impl_->raw);
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    return {};
}

PsaResult<std::size_t> AeadOperation::update(std::span<const std::byte> input,
                                             std::span<std::byte> out) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t out_len = 0U;
    const psa_status_t st = psa_aead_update(&impl_->raw, as_cbytes(input), input.size(),
                                            as_mut_bytes(out), out.size(), &out_len);
    if (st != PSA_SUCCESS) {
        if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
            (void)psa_aead_abort(&impl_->raw);
            impl_->active = false;
        }
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<AeadFinishResult> AeadOperation::finish(std::span<std::byte> out_ciphertext,
                                                  std::span<std::byte> out_tag) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    AeadFinishResult result{};
    const psa_status_t st = psa_aead_finish(&impl_->raw, as_mut_bytes(out_ciphertext),
                                            out_ciphertext.size(), &result.ciphertext_length,
                                            as_mut_bytes(out_tag), out_tag.size(), &result.tag_length);
    if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
        if (st != PSA_SUCCESS) {
            (void)psa_aead_abort(&impl_->raw);
        }
        impl_->active = false;
    }
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return result;
}

PsaResult<std::size_t> AeadOperation::verify(std::span<std::byte> out_plaintext,
                                             std::span<const std::byte> tag) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t plaintext_len = 0U;
    const psa_status_t st = psa_aead_verify(&impl_->raw, as_mut_bytes(out_plaintext),
                                            out_plaintext.size(), &plaintext_len,
                                            as_cbytes(tag), tag.size());
    if (st != PSA_ERROR_BUFFER_TOO_SMALL) {
        if (st != PSA_SUCCESS) {
            (void)psa_aead_abort(&impl_->raw);
        }
        impl_->active = false;
    }
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return plaintext_len;
}

PsaStatus AeadOperation::abort() noexcept {
    if (!impl_) {
        return {};
    }
    const psa_status_t st = impl_->active ? psa_aead_abort(&impl_->raw) : PSA_SUCCESS;
    impl_->raw = psa_aead_operation_init();
    impl_->active = false;
    return make_psa_status(st);
}

bool AeadOperation::is_active() const noexcept {
    return impl_ && impl_->active;
}

// ---------------------------------------------------------------------------
// KeyDerivation
// ---------------------------------------------------------------------------

struct KeyDerivation::Impl {
    psa_key_derivation_operation_t raw PSA_KEY_DERIVATION_OPERATION_INIT;
    bool active{false};
};

void KeyDerivation::ImplDeleter::operator()(Impl *ptr) const noexcept {
    if (ptr != nullptr) {
        if (ptr->active) {
            (void)psa_key_derivation_abort(&ptr->raw);
            ptr->active = false;
        }
        mbedtls_platform_zeroize(ptr, sizeof(*ptr));
        delete ptr;
    }
}

KeyDerivation &KeyDerivation::operator=(KeyDerivation &&) noexcept = default;
KeyDerivation::~KeyDerivation() noexcept = default;

PsaResult<KeyDerivation> KeyDerivation::start(Algorithm alg) noexcept {
    KeyDerivation op;
    if (auto st = op.setup(alg); !st.has_value()) {
        return std::unexpected{st.error()};
    }
    return op;
}

PsaStatus KeyDerivation::setup(Algorithm alg) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    if (!impl_) {
        impl_.reset(new (std::nothrow) Impl{});
        if (!impl_) {
            return std::unexpected{PsaError{PsaCode::InsufficientMemory}};
        }
    } else if (impl_->active) {
        (void)psa_key_derivation_abort(&impl_->raw);
        impl_->active = false;
    }
    impl_->raw = psa_key_derivation_operation_init();
    const psa_status_t st =
        psa_key_derivation_setup(&impl_->raw, static_cast<psa_algorithm_t>(alg.raw()));
    if (st != PSA_SUCCESS) {
        impl_->raw = psa_key_derivation_operation_init();
        impl_->active = false;
        return std::unexpected{PsaError::from_raw(st)};
    }
    impl_->active = true;
    return {};
}

PsaResult<std::size_t> KeyDerivation::get_capacity() const noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    std::size_t cap = 0U;
    const psa_status_t st = psa_key_derivation_get_capacity(&impl_->raw, &cap);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return cap;
}

PsaStatus KeyDerivation::set_capacity(std::size_t capacity) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    return make_psa_status(psa_key_derivation_set_capacity(&impl_->raw, capacity));
}

PsaStatus KeyDerivation::input_bytes(KdfStep step, std::span<const std::byte> data) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    return make_psa_status(psa_key_derivation_input_bytes(
        &impl_->raw, static_cast<psa_key_derivation_step_t>(std::to_underlying(step)),
        as_cbytes(data), data.size()));
}

PsaStatus KeyDerivation::input_key(KdfStep step, PsaKeyView key) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    return make_psa_status(psa_key_derivation_input_key(
        &impl_->raw, static_cast<psa_key_derivation_step_t>(std::to_underlying(step)),
        static_cast<psa_key_id_t>(key.id().raw())));
}

PsaStatus KeyDerivation::input_integer(KdfStep step, uint64_t value) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    return make_psa_status(psa_key_derivation_input_integer(
        &impl_->raw, static_cast<psa_key_derivation_step_t>(std::to_underlying(step)), value));
}

PsaStatus KeyDerivation::key_agreement(KdfStep step,
                                       PsaKeyView private_key,
                                       std::span<const std::byte> peer_public_key) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    return make_psa_status(psa_key_derivation_key_agreement(
        &impl_->raw, static_cast<psa_key_derivation_step_t>(std::to_underlying(step)),
        static_cast<psa_key_id_t>(private_key.id().raw()),
        as_cbytes(peer_public_key), peer_public_key.size()));
}

PsaStatus KeyDerivation::output_bytes(std::span<std::byte> out) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    return make_psa_status(
        psa_key_derivation_output_bytes(&impl_->raw, as_mut_bytes(out), out.size()));
}

PsaResult<PsaKeyHandle> KeyDerivation::output_key(const KeyAttributes &attrs) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    psa_key_id_t raw_id = PSA_KEY_ID_NULL;
    const psa_status_t st =
        psa_key_derivation_output_key(attrs_ptr(attrs), &impl_->raw, &raw_id);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return PsaKeyHandle::adopt(KeyId{static_cast<uint32_t>(raw_id)});
}

PsaStatus KeyDerivation::verify_bytes(std::span<const std::byte> expected) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    return make_psa_status(
        psa_key_derivation_verify_bytes(&impl_->raw, as_cbytes(expected), expected.size()));
}

PsaStatus KeyDerivation::verify_key(PsaKeyView expected_key) noexcept {
    if (!impl_ || !impl_->active) {
        return std::unexpected{PsaError{PsaCode::BadState}};
    }
    return make_psa_status(psa_key_derivation_verify_key(
        &impl_->raw, static_cast<psa_key_id_t>(expected_key.id().raw())));
}

PsaStatus KeyDerivation::abort() noexcept {
    if (!impl_) {
        return {};
    }
    const psa_status_t st = impl_->active ? psa_key_derivation_abort(&impl_->raw) : PSA_SUCCESS;
    impl_->raw = psa_key_derivation_operation_init();
    impl_->active = false;
    return make_psa_status(st);
}

bool KeyDerivation::is_active() const noexcept {
    return impl_ && impl_->active;
}

// ---------------------------------------------------------------------------
// One-Shot PSA Crypto Free Functions
// ---------------------------------------------------------------------------

PsaStatus random_bytes(std::span<std::byte> out) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    return make_psa_status(psa_generate_random(as_mut_bytes(out), out.size()));
}

PsaResult<std::size_t> hash_compute(HashAlg alg,
                                    std::span<const std::byte> input,
                                    std::span<std::byte> out_hash) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t hash_len = 0U;
    const psa_status_t st = psa_hash_compute(static_cast<psa_algorithm_t>(alg), as_cbytes(input),
                                             input.size(), as_mut_bytes(out_hash), out_hash.size(),
                                             &hash_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return hash_len;
}

PsaStatus hash_compare(HashAlg alg,
                       std::span<const std::byte> input,
                       std::span<const std::byte> expected_hash) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    return make_psa_status(psa_hash_compare(static_cast<psa_algorithm_t>(alg), as_cbytes(input),
                                            input.size(), as_cbytes(expected_hash),
                                            expected_hash.size()));
}

PsaResult<std::size_t> mac_compute(PsaKeyView key,
                                   MacAlg alg,
                                   std::span<const std::byte> input,
                                   std::span<std::byte> out_mac) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t mac_len = 0U;
    const psa_status_t st = psa_mac_compute(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(input), input.size(), as_mut_bytes(out_mac), out_mac.size(), &mac_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return mac_len;
}

PsaStatus mac_verify(PsaKeyView key,
                     MacAlg alg,
                     std::span<const std::byte> input,
                     std::span<const std::byte> expected_mac) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    return make_psa_status(psa_mac_verify(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(input), input.size(), as_cbytes(expected_mac), expected_mac.size()));
}

PsaResult<std::size_t> cipher_encrypt(PsaKeyView key,
                                      CipherAlg alg,
                                      std::span<const std::byte> input,
                                      std::span<std::byte> out) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t out_len = 0U;
    const psa_status_t st = psa_cipher_encrypt(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg),
        as_cbytes(input), input.size(), as_mut_bytes(out), out.size(), &out_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<std::size_t> cipher_decrypt(PsaKeyView key,
                                      CipherAlg alg,
                                      std::span<const std::byte> input,
                                      std::span<std::byte> out) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t out_len = 0U;
    const psa_status_t st = psa_cipher_decrypt(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg),
        as_cbytes(input), input.size(), as_mut_bytes(out), out.size(), &out_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<std::size_t> aead_encrypt(PsaKeyView key,
                                    AeadAlg alg,
                                    std::span<const std::byte> nonce,
                                    std::span<const std::byte> ad,
                                    std::span<const std::byte> plaintext,
                                    std::span<std::byte> out_ciphertext_and_tag) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t out_len = 0U;
    const psa_status_t st = psa_aead_encrypt(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(nonce), nonce.size(), as_cbytes(ad), ad.size(), as_cbytes(plaintext),
        plaintext.size(), as_mut_bytes(out_ciphertext_and_tag), out_ciphertext_and_tag.size(),
        &out_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<std::size_t> aead_decrypt(PsaKeyView key,
                                    AeadAlg alg,
                                    std::span<const std::byte> nonce,
                                    std::span<const std::byte> ad,
                                    std::span<const std::byte> ciphertext_and_tag,
                                    std::span<std::byte> out_plaintext) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t out_len = 0U;
    const psa_status_t st = psa_aead_decrypt(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(nonce), nonce.size(), as_cbytes(ad), ad.size(), as_cbytes(ciphertext_and_tag),
        ciphertext_and_tag.size(), as_mut_bytes(out_plaintext), out_plaintext.size(), &out_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<std::size_t> sign_message(PsaKeyView key,
                                    AsymmetricSigAlg alg,
                                    std::span<const std::byte> message,
                                    std::span<std::byte> out_signature) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t sig_len = 0U;
    const psa_status_t st = psa_sign_message(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(message), message.size(), as_mut_bytes(out_signature), out_signature.size(),
        &sig_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return sig_len;
}

PsaStatus verify_message(PsaKeyView key,
                         AsymmetricSigAlg alg,
                         std::span<const std::byte> message,
                         std::span<const std::byte> signature) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    return make_psa_status(psa_verify_message(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(message), message.size(), as_cbytes(signature), signature.size()));
}

PsaResult<std::size_t> sign_hash(PsaKeyView key,
                                 AsymmetricSigAlg alg,
                                 std::span<const std::byte> hash,
                                 std::span<std::byte> out_signature) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t sig_len = 0U;
    const psa_status_t st = psa_sign_hash(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(hash), hash.size(), as_mut_bytes(out_signature), out_signature.size(), &sig_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return sig_len;
}

PsaStatus verify_hash(PsaKeyView key,
                      AsymmetricSigAlg alg,
                      std::span<const std::byte> hash,
                      std::span<const std::byte> signature) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return init_st;
    }
    return make_psa_status(psa_verify_hash(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(hash), hash.size(), as_cbytes(signature), signature.size()));
}

PsaResult<std::size_t> asymmetric_encrypt(PsaKeyView key,
                                          AsymmetricEncAlg alg,
                                          std::span<const std::byte> input,
                                          std::span<std::byte> out_ciphertext) noexcept {
    return asymmetric_encrypt(key, alg, input, {}, out_ciphertext);
}

PsaResult<std::size_t> asymmetric_encrypt(PsaKeyView key,
                                          AsymmetricEncAlg alg,
                                          std::span<const std::byte> input,
                                          std::span<const std::byte> salt,
                                          std::span<std::byte> out_ciphertext) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t out_len = 0U;
    const uint8_t *salt_ptr = salt.empty() ? nullptr : as_cbytes(salt);
    const psa_status_t st = psa_asymmetric_encrypt(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(input), input.size(), salt_ptr, salt.size(), as_mut_bytes(out_ciphertext),
        out_ciphertext.size(), &out_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<std::size_t> asymmetric_decrypt(PsaKeyView key,
                                          AsymmetricEncAlg alg,
                                          std::span<const std::byte> ciphertext,
                                          std::span<std::byte> out_plaintext) noexcept {
    return asymmetric_decrypt(key, alg, ciphertext, {}, out_plaintext);
}

PsaResult<std::size_t> asymmetric_decrypt(PsaKeyView key,
                                          AsymmetricEncAlg alg,
                                          std::span<const std::byte> ciphertext,
                                          std::span<const std::byte> salt,
                                          std::span<std::byte> out_plaintext) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t out_len = 0U;
    const uint8_t *salt_ptr = salt.empty() ? nullptr : as_cbytes(salt);
    const psa_status_t st = psa_asymmetric_decrypt(
        static_cast<psa_key_id_t>(key.id().raw()), static_cast<psa_algorithm_t>(alg.raw()),
        as_cbytes(ciphertext), ciphertext.size(), salt_ptr, salt.size(), as_mut_bytes(out_plaintext),
        out_plaintext.size(), &out_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return out_len;
}

PsaResult<std::size_t> key_agreement(KeyAgreementAlg alg,
                                     PsaKeyView private_key,
                                     std::span<const std::byte> peer_public_key,
                                     std::span<std::byte> out_shared_secret) noexcept {
    if (auto init_st = ensure_psa_initialized(); !init_st.has_value()) {
        return std::unexpected{init_st.error()};
    }
    std::size_t secret_len = 0U;
    const psa_status_t st = psa_raw_key_agreement(
        static_cast<psa_algorithm_t>(alg.raw()), static_cast<psa_key_id_t>(private_key.id().raw()),
        as_cbytes(peer_public_key), peer_public_key.size(), as_mut_bytes(out_shared_secret),
        out_shared_secret.size(), &secret_len);
    if (st != PSA_SUCCESS) {
        return std::unexpected{PsaError::from_raw(st)};
    }
    return secret_len;
}

} // namespace idf_cpp::sec
