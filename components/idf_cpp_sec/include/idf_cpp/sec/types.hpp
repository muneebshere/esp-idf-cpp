#pragma once

/**
 * @file types.hpp
 * @brief Strongly-typed PSA Crypto key attributes, algorithms, lifetimes, and buffer sizing helpers.
 *
 * Maps 1:1 to TF-PSA-Crypto crypto_values.h / crypto_sizes.h and ESP-IDF opaque driver
 * constants without exposing psa/ headers; verified via static_assert in src/sec_ops.cpp.
 */

#include <cstddef>
#include <cstdint>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/traits_and_units.hpp"

namespace idf_cpp::sec {

/// Key usage policy bitflags (opt-in to idf_cpp::core::Flags<KeyUsage>).
IDF_CPP_EXPORT enum class KeyUsage : uint32_t {
    None = 0x00000000U,
    Export = 0x00000001U,
    Copy = 0x00000002U,
    DerivePublic = 0x00000080U,
    Encrypt = 0x00000100U,
    Decrypt = 0x00000200U,
    SignMessage = 0x00000400U,
    VerifyMessage = 0x00000800U,
    SignHash = 0x00001000U,
    VerifyHash = 0x00002000U,
    Derive = 0x00004000U,
    VerifyDerivation = 0x00008000U,
};

} // namespace idf_cpp::sec

namespace idf_cpp::core {
template <>
inline constexpr bool enable_bitmask_operators<idf_cpp::sec::KeyUsage> = // NOLINT(readability-identifier-naming)
    true;
} // namespace idf_cpp::core

namespace idf_cpp::sec {

IDF_CPP_EXPORT using KeyUsageFlags = core::Flags<KeyUsage>;

using core::operator|;
using core::operator&;
using core::operator^;
using core::operator~;

IDF_CPP_EXPORT enum class KeyPersistence : uint8_t {
    Volatile = 0x00U,
    Default = 0x01U,
    ReadOnly = 0xffU,
};

IDF_CPP_EXPORT enum class KeyLocation : uint32_t {
    LocalStorage = 0x000000U,
    EspHmacOpaque = 0x800002U,
    EspRsaDsOpaque = 0x800003U,
};

IDF_CPP_EXPORT class KeyLifetime {
public:
    constexpr KeyLifetime() noexcept = default;
    constexpr explicit KeyLifetime(uint32_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr KeyLifetime make(KeyPersistence persistence,
                                                    KeyLocation location) noexcept {
        return KeyLifetime{(static_cast<uint32_t>(location) << 8U) |
                           static_cast<uint32_t>(persistence)};
    }

    [[nodiscard]] static constexpr KeyLifetime volatile_local() noexcept {
        return make(KeyPersistence::Volatile, KeyLocation::LocalStorage);
    }
    [[nodiscard]] static constexpr KeyLifetime persistent_local() noexcept {
        return make(KeyPersistence::Default, KeyLocation::LocalStorage);
    }
    [[nodiscard]] static constexpr KeyLifetime esp_hmac_volatile() noexcept {
        return make(KeyPersistence::Volatile, KeyLocation::EspHmacOpaque);
    }
    [[nodiscard]] static constexpr KeyLifetime esp_hmac_persistent() noexcept {
        return make(KeyPersistence::Default, KeyLocation::EspHmacOpaque);
    }
    [[nodiscard]] static constexpr KeyLifetime esp_rsa_ds_volatile() noexcept {
        return make(KeyPersistence::Volatile, KeyLocation::EspRsaDsOpaque);
    }
    [[nodiscard]] static constexpr KeyLifetime esp_rsa_ds_persistent() noexcept {
        return make(KeyPersistence::Default, KeyLocation::EspRsaDsOpaque);
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept { return raw_; }
    [[nodiscard]] constexpr KeyPersistence persistence() const noexcept {
        return static_cast<KeyPersistence>(raw_ & 0xffU);
    }
    [[nodiscard]] constexpr KeyLocation location() const noexcept {
        return static_cast<KeyLocation>(raw_ >> 8U);
    }
    [[nodiscard]] constexpr bool is_volatile() const noexcept {
        return persistence() == KeyPersistence::Volatile;
    }
    [[nodiscard]] constexpr bool is_persistent() const noexcept { return !is_volatile(); }

    [[nodiscard]] friend constexpr bool operator==(KeyLifetime, KeyLifetime) noexcept = default;

private:
    uint32_t raw_{0U};
};

IDF_CPP_EXPORT class KeyId {
public:
    constexpr KeyId() noexcept = default;
    constexpr explicit KeyId(uint32_t raw) noexcept : id_(raw) {}

    [[nodiscard]] static constexpr KeyId null() noexcept { return KeyId{0U}; }
    [[nodiscard]] static constexpr KeyId user(uint32_t id) noexcept { return KeyId{id}; }

    [[nodiscard]] constexpr uint32_t raw() const noexcept { return id_; }
    [[nodiscard]] constexpr bool is_null() const noexcept { return id_ == 0U; }
    [[nodiscard]] constexpr bool is_valid_user_id() const noexcept {
        return (id_ >= 0x00000001U) && (id_ <= 0x3fffffffU);
    }

    [[nodiscard]] friend constexpr bool operator==(KeyId, KeyId) noexcept = default;

private:
    uint32_t id_{0U};
};

IDF_CPP_EXPORT enum class EccFamily : uint8_t {
    SecpK1 = 0x17U,
    SecpR1 = 0x12U,
    SecpR2 = 0x1bU,
    SectK1 = 0x27U,
    SectR1 = 0x22U,
    SectR2 = 0x2bU,
    BrainpoolPR1 = 0x30U,
    Montgomery = 0x41U,
    TwistedEdwards = 0x42U,
};

IDF_CPP_EXPORT enum class DhFamily : uint8_t {
    Rfc7919 = 0x03U,
};

IDF_CPP_EXPORT class KeyType {
public:
    constexpr KeyType() noexcept = default;
    constexpr explicit KeyType(uint16_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr KeyType none() noexcept { return KeyType{0x0000U}; }
    [[nodiscard]] static constexpr KeyType raw_data() noexcept { return KeyType{0x1001U}; }
    [[nodiscard]] static constexpr KeyType hmac() noexcept { return KeyType{0x1100U}; }
    [[nodiscard]] static constexpr KeyType derive() noexcept { return KeyType{0x1200U}; }
    [[nodiscard]] static constexpr KeyType password() noexcept { return KeyType{0x1203U}; }
    [[nodiscard]] static constexpr KeyType password_hash() noexcept { return KeyType{0x1205U}; }
    [[nodiscard]] static constexpr KeyType pepper() noexcept { return KeyType{0x1206U}; }
    [[nodiscard]] static constexpr KeyType aes() noexcept { return KeyType{0x2400U}; }
    [[nodiscard]] static constexpr KeyType camellia() noexcept { return KeyType{0x2403U}; }
    [[nodiscard]] static constexpr KeyType chacha20() noexcept { return KeyType{0x2004U}; }
    [[nodiscard]] static constexpr KeyType rsa_public_key() noexcept { return KeyType{0x4001U}; }
    [[nodiscard]] static constexpr KeyType rsa_key_pair() noexcept { return KeyType{0x7001U}; }

    [[nodiscard]] static constexpr KeyType ecc_key_pair(EccFamily curve) noexcept {
        return KeyType{static_cast<uint16_t>(0x7100U | static_cast<uint16_t>(curve))};
    }
    [[nodiscard]] static constexpr KeyType ecc_public_key(EccFamily curve) noexcept {
        return KeyType{static_cast<uint16_t>(0x4100U | static_cast<uint16_t>(curve))};
    }
    [[nodiscard]] static constexpr KeyType dh_key_pair(DhFamily group) noexcept {
        return KeyType{static_cast<uint16_t>(0x7200U | static_cast<uint16_t>(group))};
    }
    [[nodiscard]] static constexpr KeyType dh_public_key(DhFamily group) noexcept {
        return KeyType{static_cast<uint16_t>(0x4200U | static_cast<uint16_t>(group))};
    }

    [[nodiscard]] constexpr uint16_t raw() const noexcept { return raw_; }
    [[nodiscard]] constexpr bool is_ecc_key_pair() const noexcept {
        return (raw_ & 0xff00U) == 0x7100U;
    }
    [[nodiscard]] constexpr bool is_ecc_public_key() const noexcept {
        return (raw_ & 0xff00U) == 0x4100U;
    }
    [[nodiscard]] constexpr bool is_ecc() const noexcept {
        return is_ecc_key_pair() || is_ecc_public_key();
    }
    [[nodiscard]] constexpr bool is_rsa() const noexcept {
        return (raw_ == 0x4001U) || (raw_ == 0x7001U);
    }
    [[nodiscard]] constexpr bool is_dh() const noexcept { return (raw_ & 0xcf00U) == 0x4200U; }
    [[nodiscard]] constexpr bool is_key_pair() const noexcept { return (raw_ & 0xf000U) == 0x7000U; }
    [[nodiscard]] constexpr bool is_public_key() const noexcept {
        return (raw_ & 0xf000U) == 0x4000U;
    }
    [[nodiscard]] constexpr KeyType public_type() const noexcept {
        return is_key_pair() ? KeyType{static_cast<uint16_t>((raw_ & 0x0fffU) | 0x4000U)} : *this;
    }

    [[nodiscard]] friend constexpr bool operator==(KeyType, KeyType) noexcept = default;

private:
    uint16_t raw_{0U};
};

IDF_CPP_EXPORT enum class HashAlg : uint32_t {
    None = 0U,
    Md5 = 0x02000003U,
    Sha1 = 0x02000005U,
    Sha224 = 0x02000008U,
    Sha256 = 0x02000009U,
    Sha384 = 0x0200000aU,
    Sha512 = 0x0200000bU,
    Sha3Bits224 = 0x02000010U,
    Sha3Bits256 = 0x02000011U,
    Sha3Bits384 = 0x02000012U,
    Sha3Bits512 = 0x02000013U,
    Any = 0x020000ffU,
};

IDF_CPP_EXPORT class MacAlg {
public:
    constexpr MacAlg() noexcept = default;
    constexpr explicit MacAlg(uint32_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr MacAlg hmac(HashAlg hash) noexcept {
        return MacAlg{0x03800000U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr MacAlg cmac() noexcept { return MacAlg{0x03c00200U}; }

    [[nodiscard]] constexpr MacAlg truncated(std::size_t mac_length) const noexcept {
        return MacAlg{(raw_ & ~0x003f8000U) |
                      ((static_cast<uint32_t>(mac_length) << 16U) & 0x003f0000U)};
    }
    [[nodiscard]] constexpr MacAlg at_least(std::size_t min_mac_length) const noexcept {
        return MacAlg{truncated(min_mac_length).raw() | 0x00008000U};
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept { return raw_; }
    [[nodiscard]] friend constexpr bool operator==(MacAlg, MacAlg) noexcept = default;

private:
    uint32_t raw_{0U};
};

IDF_CPP_EXPORT enum class CipherAlg : uint32_t {
    StreamCipher = 0x04800100U,
    Ctr = 0x04c01000U,
    Cfb = 0x04c01100U,
    Ofb = 0x04c01200U,
    EcbNoPadding = 0x04404400U,
    CbcNoPadding = 0x04404000U,
    CbcPkcs7 = 0x04404100U,
};

IDF_CPP_EXPORT class AeadAlg {
public:
    constexpr AeadAlg() noexcept = default;
    constexpr explicit AeadAlg(uint32_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr AeadAlg ccm() noexcept { return AeadAlg{0x05500100U}; }
    [[nodiscard]] static constexpr AeadAlg gcm() noexcept { return AeadAlg{0x05500200U}; }
    [[nodiscard]] static constexpr AeadAlg chacha20_poly1305() noexcept {
        return AeadAlg{0x05100500U};
    }

    [[nodiscard]] constexpr AeadAlg with_tag_length(std::size_t tag_length) const noexcept {
        return AeadAlg{(raw_ & ~0x003f8000U) |
                       ((static_cast<uint32_t>(tag_length) << 16U) & 0x003f0000U)};
    }
    [[nodiscard]] constexpr AeadAlg with_at_least_tag_length(
        std::size_t min_tag_length) const noexcept {
        return AeadAlg{with_tag_length(min_tag_length).raw() | 0x00008000U};
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept { return raw_; }
    [[nodiscard]] constexpr std::size_t tag_length() const noexcept {
        return static_cast<std::size_t>((raw_ & 0x003f0000U) >> 16U);
    }
    [[nodiscard]] friend constexpr bool operator==(AeadAlg, AeadAlg) noexcept = default;

private:
    uint32_t raw_{0U};
};

IDF_CPP_EXPORT class KdfAlg {
public:
    constexpr KdfAlg() noexcept = default;
    constexpr explicit KdfAlg(uint32_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr KdfAlg hkdf(HashAlg hash) noexcept {
        return KdfAlg{0x08000100U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr KdfAlg hkdf_extract(HashAlg hash) noexcept {
        return KdfAlg{0x08000400U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr KdfAlg hkdf_expand(HashAlg hash) noexcept {
        return KdfAlg{0x08000500U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr KdfAlg tls12_prf(HashAlg hash) noexcept {
        return KdfAlg{0x08000200U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr KdfAlg tls12_psk_to_ms(HashAlg hash) noexcept {
        return KdfAlg{0x08000300U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr KdfAlg pbkdf2_hmac(HashAlg hash) noexcept {
        return KdfAlg{0x08800100U | (std::to_underlying(hash) & 0x000000ffU)};
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept { return raw_; }
    [[nodiscard]] friend constexpr bool operator==(KdfAlg, KdfAlg) noexcept = default;

private:
    uint32_t raw_{0U};
};

IDF_CPP_EXPORT class KeyAgreementAlg {
public:
    constexpr KeyAgreementAlg() noexcept = default;
    constexpr explicit KeyAgreementAlg(uint32_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr KeyAgreementAlg ffdh() noexcept {
        return KeyAgreementAlg{0x09010000U};
    }
    [[nodiscard]] static constexpr KeyAgreementAlg ecdh() noexcept {
        return KeyAgreementAlg{0x09020000U};
    }
    [[nodiscard]] static constexpr KeyAgreementAlg with_kdf(KeyAgreementAlg base,
                                                            KdfAlg kdf) noexcept {
        return KeyAgreementAlg{base.raw() | kdf.raw()};
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept { return raw_; }
    [[nodiscard]] friend constexpr bool operator==(KeyAgreementAlg,
                                                   KeyAgreementAlg) noexcept = default;

private:
    uint32_t raw_{0U};
};

IDF_CPP_EXPORT class AsymmetricSigAlg {
public:
    constexpr AsymmetricSigAlg() noexcept = default;
    constexpr explicit AsymmetricSigAlg(uint32_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr AsymmetricSigAlg rsa_pkcs1v15(HashAlg hash) noexcept {
        return AsymmetricSigAlg{0x06000200U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr AsymmetricSigAlg rsa_pkcs1v15_raw() noexcept {
        return AsymmetricSigAlg{0x06000200U};
    }
    [[nodiscard]] static constexpr AsymmetricSigAlg rsa_pss(HashAlg hash) noexcept {
        return AsymmetricSigAlg{0x06000300U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr AsymmetricSigAlg rsa_pss_any_salt(HashAlg hash) noexcept {
        return AsymmetricSigAlg{0x06001300U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr AsymmetricSigAlg ecdsa(HashAlg hash) noexcept {
        return AsymmetricSigAlg{0x06000600U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr AsymmetricSigAlg ecdsa_any() noexcept {
        return AsymmetricSigAlg{0x06000600U};
    }
    [[nodiscard]] static constexpr AsymmetricSigAlg deterministic_ecdsa(HashAlg hash) noexcept {
        return AsymmetricSigAlg{0x06000700U | (std::to_underlying(hash) & 0x000000ffU)};
    }
    [[nodiscard]] static constexpr AsymmetricSigAlg pure_eddsa() noexcept {
        return AsymmetricSigAlg{0x06000800U};
    }
    [[nodiscard]] static constexpr AsymmetricSigAlg ed25519ph() noexcept {
        return AsymmetricSigAlg{0x0600090bU};
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept { return raw_; }
    [[nodiscard]] friend constexpr bool operator==(AsymmetricSigAlg,
                                                   AsymmetricSigAlg) noexcept = default;

private:
    uint32_t raw_{0U};
};

IDF_CPP_EXPORT class AsymmetricEncAlg {
public:
    constexpr AsymmetricEncAlg() noexcept = default;
    constexpr explicit AsymmetricEncAlg(uint32_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr AsymmetricEncAlg rsa_pkcs1v15() noexcept {
        return AsymmetricEncAlg{0x07000200U};
    }
    [[nodiscard]] static constexpr AsymmetricEncAlg rsa_oaep(HashAlg hash) noexcept {
        return AsymmetricEncAlg{0x07000300U | (std::to_underlying(hash) & 0x000000ffU)};
    }

    [[nodiscard]] constexpr uint32_t raw() const noexcept { return raw_; }
    [[nodiscard]] friend constexpr bool operator==(AsymmetricEncAlg,
                                                   AsymmetricEncAlg) noexcept = default;

private:
    uint32_t raw_{0U};
};

IDF_CPP_EXPORT class Algorithm {
public:
    constexpr Algorithm() noexcept = default;
    constexpr explicit Algorithm(uint32_t raw) noexcept : raw_(raw) {}
    constexpr Algorithm(HashAlg h) noexcept : raw_(std::to_underlying(h)) {}
    constexpr Algorithm(MacAlg m) noexcept : raw_(m.raw()) {}
    constexpr Algorithm(CipherAlg c) noexcept : raw_(std::to_underlying(c)) {}
    constexpr Algorithm(AeadAlg a) noexcept : raw_(a.raw()) {}
    constexpr Algorithm(KdfAlg k) noexcept : raw_(k.raw()) {}
    constexpr Algorithm(KeyAgreementAlg ka) noexcept : raw_(ka.raw()) {}
    constexpr Algorithm(AsymmetricSigAlg s) noexcept : raw_(s.raw()) {}
    constexpr Algorithm(AsymmetricEncAlg e) noexcept : raw_(e.raw()) {}

    [[nodiscard]] static constexpr Algorithm none() noexcept { return Algorithm{0U}; }
    [[nodiscard]] constexpr uint32_t raw() const noexcept { return raw_; }
    [[nodiscard]] constexpr uint32_t category() const noexcept { return raw_ & 0x7f000000U; }

    [[nodiscard]] constexpr bool is_hash() const noexcept { return category() == 0x02000000U; }
    [[nodiscard]] constexpr bool is_mac() const noexcept { return category() == 0x03000000U; }
    [[nodiscard]] constexpr bool is_cipher() const noexcept { return category() == 0x04000000U; }
    [[nodiscard]] constexpr bool is_aead() const noexcept { return category() == 0x05000000U; }
    [[nodiscard]] constexpr bool is_sign() const noexcept { return category() == 0x06000000U; }
    [[nodiscard]] constexpr bool is_kdf() const noexcept { return category() == 0x08000000U; }
    [[nodiscard]] constexpr bool is_key_agreement() const noexcept {
        return category() == 0x09000000U;
    }

    [[nodiscard]] friend constexpr bool operator==(Algorithm, Algorithm) noexcept = default;

private:
    uint32_t raw_{0U};
};

/**
 * @brief Compile-time buffer-sizing utilities mirroring psa/crypto_sizes.h.
 */
namespace sizes {

IDF_CPP_EXPORT inline constexpr std::size_t kHashMaxSize = 64U;
IDF_CPP_EXPORT inline constexpr std::size_t kMacMaxSize = kHashMaxSize;
IDF_CPP_EXPORT inline constexpr std::size_t kAeadTagMaxSize = 16U;
IDF_CPP_EXPORT inline constexpr std::size_t kAeadNonceMaxSize = 13U;
IDF_CPP_EXPORT inline constexpr std::size_t kBlockCipherMaxSize = 16U;
IDF_CPP_EXPORT inline constexpr std::size_t kCipherIvMaxSize = 16U;
IDF_CPP_EXPORT inline constexpr std::size_t kRsaMaxBits = 4096U;
IDF_CPP_EXPORT inline constexpr std::size_t kSignatureMaxSize = kRsaMaxBits / 8U;

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t bits_to_bytes(std::size_t bits) noexcept {
    return (bits + 7U) / 8U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t round_up_to_multiple(std::size_t block,
                                                                    std::size_t length) noexcept {
    return (block == 0U) ? 0U : (((length + block - 1U) / block) * block);
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t hash_length(HashAlg alg) noexcept {
    switch (alg) {
    case HashAlg::Md5:
        return 16U;
    case HashAlg::Sha1:
        return 20U;
    case HashAlg::Sha224:
    case HashAlg::Sha3Bits224:
        return 28U;
    case HashAlg::Sha256:
    case HashAlg::Sha3Bits256:
        return 32U;
    case HashAlg::Sha384:
    case HashAlg::Sha3Bits384:
        return 48U;
    case HashAlg::Sha512:
    case HashAlg::Sha3Bits512:
        return 64U;
    default:
        return 0U;
    }
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t block_cipher_block_length(KeyType type) noexcept {
    const uint16_t raw = type.raw();
    if ((raw & 0xf000U) == 0x2000U) {
        return std::size_t{1U} << ((raw >> 8U) & 0x07U);
    }
    return 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t cipher_iv_length(KeyType type,
                                                                CipherAlg alg) noexcept {
    const uint16_t raw_type = type.raw();
    if (alg == CipherAlg::EcbNoPadding) {
        return 0U;
    }
    if ((raw_type == KeyType::chacha20().raw()) && (alg == CipherAlg::StreamCipher)) {
        return 12U;
    }
    return block_cipher_block_length(type);
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t cipher_update_output_size(
    KeyType type, CipherAlg alg, std::size_t input_length) noexcept {
    const std::size_t blk = block_cipher_block_length(type);
    if (blk == 0U) {
        return 0U;
    }
    if ((alg == CipherAlg::CbcPkcs7) || (alg == CipherAlg::CbcNoPadding) ||
        (alg == CipherAlg::EcbNoPadding)) {
        return round_up_to_multiple(blk, input_length);
    }
    return input_length;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t cipher_finish_output_size(
    KeyType type, CipherAlg alg) noexcept {
    return (alg == CipherAlg::CbcPkcs7) ? block_cipher_block_length(type) : 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t cipher_encrypt_output_size(
    KeyType type, CipherAlg alg, std::size_t input_length) noexcept {
    if (alg == CipherAlg::CbcPkcs7) {
        const std::size_t blk = block_cipher_block_length(type);
        return (blk != 0U)
                   ? (round_up_to_multiple(blk, input_length + 1U) + cipher_iv_length(type, alg))
                   : 0U;
    }
    return input_length + cipher_iv_length(type, alg);
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t aead_nonce_length(KeyType type,
                                                                 AeadAlg alg) noexcept {
    const uint32_t base = alg.with_tag_length(0U).raw();
    if ((type == KeyType::aes()) || (type == KeyType::camellia())) {
        if (base == AeadAlg::gcm().with_tag_length(0U).raw()) {
            return 12U;
        }
        if (base == AeadAlg::ccm().with_tag_length(0U).raw()) {
            return 13U;
        }
    }
    if ((type == KeyType::chacha20()) &&
        (base == AeadAlg::chacha20_poly1305().with_tag_length(0U).raw())) {
        return 12U;
    }
    return 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t aead_update_output_size(
    KeyType type, AeadAlg alg, std::size_t input_length) noexcept {
    if (aead_nonce_length(type, alg) == 0U) {
        return 0U;
    }
    if ((alg.raw() & 0x7f400000U) == 0x05400000U) {
        return round_up_to_multiple(block_cipher_block_length(type), input_length);
    }
    return input_length;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t aead_finish_output_size(KeyType type,
                                                                       AeadAlg alg) noexcept {
    if ((aead_nonce_length(type, alg) != 0U) && ((alg.raw() & 0x7f400000U) == 0x05400000U)) {
        return block_cipher_block_length(type);
    }
    return 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t aead_verify_output_size(KeyType type,
                                                                       AeadAlg alg) noexcept {
    return aead_finish_output_size(type, alg);
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t aead_encrypt_output_size(
    KeyType type, AeadAlg alg, std::size_t plaintext_length) noexcept {
    return (aead_nonce_length(type, alg) != 0U) ? (plaintext_length + alg.tag_length()) : 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t aead_decrypt_output_size(
    KeyType type, AeadAlg alg, std::size_t ciphertext_length) noexcept {
    const std::size_t tag = alg.tag_length();
    return ((aead_nonce_length(type, alg) != 0U) && (ciphertext_length >= tag))
               ? (ciphertext_length - tag)
               : 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t mac_length(KeyType type,
                                                          std::size_t /*key_bits*/,
                                                          MacAlg alg) noexcept {
    if ((alg.raw() & 0x003f0000U) != 0U) {
        return static_cast<std::size_t>((alg.raw() & 0x003f0000U) >> 16U);
    }
    if ((alg.raw() & 0xffffff00U) == 0x03800000U) {
        return hash_length(static_cast<HashAlg>(0x02000000U | (alg.raw() & 0x000000ffU)));
    }
    if (alg == MacAlg::cmac()) {
        return block_cipher_block_length(type);
    }
    return 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t export_ecc_public_key_size(
    std::size_t key_bits, EccFamily curve = EccFamily::SecpR1) noexcept {
    if ((curve == EccFamily::Montgomery) || (curve == EccFamily::TwistedEdwards)) {
        return bits_to_bytes(key_bits);
    }
    return 1U + (2U * bits_to_bytes(key_bits));
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t export_public_key_output_size(
    KeyType type, std::size_t key_bits) noexcept {
    if (type.is_rsa()) {
        return (key_bits / 8U) + 16U;
    }
    if (type.is_ecc()) {
        return (2U * bits_to_bytes(key_bits)) + 1U;
    }
    if (type.is_dh()) {
        return bits_to_bytes(key_bits);
    }
    return 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t export_key_output_size(
    KeyType type, std::size_t key_bits) noexcept {
    if (type == KeyType::rsa_key_pair()) {
        return (9U * (((key_bits / 2U + 1U) / 8U) + 5U)) + 14U;
    }
    if (type == KeyType::rsa_public_key()) {
        return (key_bits / 8U) + 16U;
    }
    if (type.is_ecc_key_pair()) {
        return bits_to_bytes(key_bits);
    }
    if (type.is_ecc_public_key()) {
        return (2U * bits_to_bytes(key_bits)) + 1U;
    }
    return bits_to_bytes(key_bits);
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t sign_output_size(KeyType type,
                                                                  std::size_t key_bits) noexcept {
    if (type.is_rsa()) {
        return bits_to_bytes(key_bits);
    }
    if (type.is_ecc()) {
        return 2U * bits_to_bytes(key_bits);
    }
    return 0U;
}

} // namespace sizes

} // namespace idf_cpp::sec
