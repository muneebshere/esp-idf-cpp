#pragma once

/**
 * @file crypto_ops.hpp
 * @brief Non-destructive PSA Crypto lifecycle, RAII keys, and heap-pinned multi-part operations.
 *
 * Non-destructively initializes PSA Crypto without global teardown to protect shared system keystores.
 * Multi-part operations pin psa_*_operation_t state on the heap behind an incomplete Impl
 * + custom ImplDeleter so C++ moves never relocate active PSA contexts and FreeRTOS stack
 * footprint remains a single pointer.
 */

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/sec/error.hpp"
#include "idf_cpp/sec/types.hpp"

namespace idf_cpp::sec {

namespace detail {

struct RetentionBlock {
    using DestroyFn = void (*)(RetentionBlock *) noexcept;

    std::atomic<uint32_t> refs{1U};
    DestroyFn destroy{nullptr};
};

class RetentionPin final {
public:
    constexpr RetentionPin() noexcept = default;
    explicit RetentionPin(RetentionBlock *block) noexcept : block_(block) {}

    RetentionPin(const RetentionPin &other) noexcept : block_(other.block_) {
        if (block_ != nullptr) {
            block_->refs.fetch_add(1U, std::memory_order_relaxed);
        }
    }

    RetentionPin &operator=(const RetentionPin &other) noexcept {
        if (this != &other) {
            reset();
            block_ = other.block_;
            if (block_ != nullptr) {
                block_->refs.fetch_add(1U, std::memory_order_relaxed);
            }
        }
        return *this;
    }

    RetentionPin(RetentionPin &&other) noexcept
        : block_(std::exchange(other.block_, nullptr)) {}

    RetentionPin &operator=(RetentionPin &&other) noexcept {
        if (this != &other) {
            reset();
            block_ = std::exchange(other.block_, nullptr);
        }
        return *this;
    }

    ~RetentionPin() noexcept { reset(); }

    void reset() noexcept {
        if (block_ != nullptr) {
            RetentionBlock *blk = std::exchange(block_, nullptr);
            if ((blk->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) &&
                (blk->destroy != nullptr)) {
                blk->destroy(blk);
            }
        }
    }

    [[nodiscard]] RetentionBlock *get() const noexcept { return block_; }
    [[nodiscard]] explicit operator bool() const noexcept { return block_ != nullptr; }

private:
    RetentionBlock *block_{nullptr};
};

struct KeyAttributesAccess;
struct PsaKeyHandleAccess;

} // namespace detail

/// Idempotent, non-destructive PSA Crypto initialization without global keystore teardown.
IDF_CPP_EXPORT [[nodiscard]] PsaStatus ensure_psa_initialized() noexcept;

class PsaKeyHandle;

/**
 * @brief Non-owning lightweight reference to an active PSA key slot or persistent KeyId.
 */
IDF_CPP_EXPORT class PsaKeyView {
public:
    constexpr PsaKeyView() noexcept = default;
    constexpr explicit PsaKeyView(KeyId id) noexcept : id_(id) {}

    [[nodiscard]] static constexpr PsaKeyView persistent(KeyId id) noexcept {
        return PsaKeyView{id};
    }

    [[nodiscard]] constexpr KeyId id() const noexcept { return id_; }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return !id_.is_null(); }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    /// Evicts volatile RAM copies of a persistent key without erasing NVS/ITS storage.
    [[nodiscard]] PsaStatus purge() const noexcept;

private:
    KeyId id_{};
};

/**
 * @brief Value-stored RAII builder over psa_key_attributes_t (48-byte inline aligned storage).
 */
IDF_CPP_EXPORT class KeyAttributes {
public:
    KeyAttributes() noexcept;
    KeyAttributes(const KeyAttributes &) = delete("KeyAttributes is move-only");
    KeyAttributes &operator=(const KeyAttributes &) = delete("KeyAttributes is move-only");
    KeyAttributes(KeyAttributes &&other) noexcept;
    KeyAttributes &operator=(KeyAttributes &&other) noexcept;
    ~KeyAttributes() noexcept;

    [[nodiscard]] static PsaResult<KeyAttributes> from_key(PsaKeyView key) noexcept;

    KeyAttributes &reset() noexcept;
    KeyAttributes &set_id(KeyId id) noexcept;
    KeyAttributes &set_lifetime(KeyLifetime lifetime) noexcept;
    KeyAttributes &set_type(KeyType type) noexcept;
    KeyAttributes &set_bits(std::size_t bits) noexcept;
    KeyAttributes &set_usage(KeyUsageFlags usage) noexcept;
    KeyAttributes &set_algorithm(Algorithm alg) noexcept;
    KeyAttributes &set_enrollment_algorithm(Algorithm alg2) noexcept;

    [[nodiscard]] KeyId id() const noexcept;
    [[nodiscard]] KeyLifetime lifetime() const noexcept;
    [[nodiscard]] KeyType type() const noexcept;
    [[nodiscard]] std::size_t bits() const noexcept;
    [[nodiscard]] KeyUsageFlags usage() const noexcept;
    [[nodiscard]] Algorithm algorithm() const noexcept;
    [[nodiscard]] Algorithm enrollment_algorithm() const noexcept;

private:
    friend struct detail::KeyAttributesAccess;

    alignas(std::max_align_t) std::array<std::byte, 48U> storage_{};
};

/**
 * @brief Move-only RAII key slot owner; calls psa_destroy_key() on drop unless release()d.
 *
 * Guarantees psa_destroy_key() executes strictly before dropping any volatile opaque driver
 * context pin. Borrows PsaKeyView only from lvalues (`const &`).
 */
IDF_CPP_EXPORT class [[nodiscard]] PsaKeyHandle {
public:
    PsaKeyHandle() noexcept = default;
    PsaKeyHandle(const PsaKeyHandle &) =
        delete("PsaKeyHandle is move-only; use view() for non-owning access");
    PsaKeyHandle &operator=(const PsaKeyHandle &) =
        delete("PsaKeyHandle is move-only; use view() for non-owning access");

    PsaKeyHandle(PsaKeyHandle &&other) noexcept
        : id_(std::exchange(other.id_, KeyId::null())),
          volatile_pin_(std::move(other.volatile_pin_)) {}

    PsaKeyHandle &operator=(PsaKeyHandle &&other) noexcept;
    ~PsaKeyHandle() noexcept;

    [[nodiscard]] static PsaResult<PsaKeyHandle> generate(const KeyAttributes &attrs) noexcept;
    [[nodiscard]] static PsaResult<PsaKeyHandle> import_key(
        const KeyAttributes &attrs, std::span<const std::byte> material) noexcept;
    [[nodiscard]] static PsaResult<PsaKeyHandle> copy(PsaKeyView source,
                                                      const KeyAttributes &attrs) noexcept;

    /// Attaches an owning handle around an already-created key ID without a retention pin.
    [[nodiscard]] static PsaKeyHandle adopt(KeyId id) noexcept;

    [[nodiscard]] KeyId id() const noexcept { return id_; }
    [[nodiscard]] bool is_valid() const noexcept { return !id_.is_null(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] PsaKeyView view() const & noexcept { return PsaKeyView{id_}; }
    PsaKeyView view() const && = delete("Cannot borrow PsaKeyView from a temporary PsaKeyHandle");

    [[nodiscard]] operator PsaKeyView() const & noexcept { return view(); }
    operator PsaKeyView() const && =
        delete("Cannot convert temporary PsaKeyHandle to PsaKeyView");

    /// Detaches ownership without calling psa_destroy_key() (for persistent NVS/ITS keys).
    [[nodiscard]] KeyId release() noexcept;

    /// Evicts volatile RAM copies of a persistent key without erasing storage.
    [[nodiscard]] PsaStatus purge() const noexcept { return view().purge(); }

    /// Calls psa_destroy_key() first, then drops any volatile driver retention pin.
    [[nodiscard]] PsaStatus destroy() noexcept;

    [[nodiscard]] PsaResult<std::size_t> export_key(std::span<std::byte> out) const noexcept;
    [[nodiscard]] PsaResult<std::size_t> export_public_key(std::span<std::byte> out) const noexcept;

private:
    friend struct detail::PsaKeyHandleAccess;

    PsaKeyHandle(KeyId id, detail::RetentionPin pin) noexcept
        : id_(id), volatile_pin_(std::move(pin)) {}

    KeyId id_{};
    detail::RetentionPin volatile_pin_{};
};

namespace detail {

struct KeyAttributesAccess {
    static std::array<std::byte, 48U> &storage(KeyAttributes &attrs) noexcept {
        return attrs.storage_;
    }
    static const std::array<std::byte, 48U> &storage(const KeyAttributes &attrs) noexcept {
        return attrs.storage_;
    }
};

struct PsaKeyHandleAccess {
    static PsaKeyHandle make_pinned(KeyId id, RetentionPin pin) noexcept {
        return PsaKeyHandle{id, std::move(pin)};
    }
};

} // namespace detail

// ---------------------------------------------------------------------------
// Multi-Part PSA Operations (Move-Only, Abort-and-Zeroize-on-Drop, Heap-Pinned)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT class [[nodiscard]] HashOperation {
public:
    HashOperation() noexcept = default;
    HashOperation(const HashOperation &) = delete("HashOperation is move-only; use clone()");
    HashOperation &operator=(const HashOperation &) =
        delete("HashOperation is move-only; use clone()");
    HashOperation(HashOperation &&other) noexcept = default;
    HashOperation &operator=(HashOperation &&other) noexcept;
    ~HashOperation() noexcept;

    [[nodiscard]] static PsaResult<HashOperation> start(HashAlg alg) noexcept;
    [[nodiscard]] PsaStatus setup(HashAlg alg) noexcept;
    [[nodiscard]] PsaStatus update(std::span<const std::byte> input) noexcept;
    [[nodiscard]] PsaResult<std::size_t> finish(std::span<std::byte> out_hash) noexcept;
    [[nodiscard]] PsaStatus verify(std::span<const std::byte> expected_hash) noexcept;
    [[nodiscard]] PsaResult<HashOperation> clone() const noexcept;
    [[nodiscard]] PsaStatus abort() noexcept;
    [[nodiscard]] bool is_active() const noexcept;

private:
    struct Impl;
    struct ImplDeleter {
        void operator()(Impl *ptr) const noexcept;
    };

    explicit HashOperation(std::unique_ptr<Impl, ImplDeleter> impl) noexcept
        : impl_(std::move(impl)) {}

    std::unique_ptr<Impl, ImplDeleter> impl_{};
};

IDF_CPP_EXPORT class [[nodiscard]] MacOperation {
public:
    MacOperation() noexcept = default;
    MacOperation(const MacOperation &) = delete("MacOperation is move-only");
    MacOperation &operator=(const MacOperation &) = delete("MacOperation is move-only");
    MacOperation(MacOperation &&other) noexcept = default;
    MacOperation &operator=(MacOperation &&other) noexcept;
    ~MacOperation() noexcept;

    [[nodiscard]] static PsaResult<MacOperation> start_sign(PsaKeyView key, MacAlg alg) noexcept;
    [[nodiscard]] static PsaResult<MacOperation> start_verify(PsaKeyView key, MacAlg alg) noexcept;
    [[nodiscard]] PsaStatus sign_setup(PsaKeyView key, MacAlg alg) noexcept;
    [[nodiscard]] PsaStatus verify_setup(PsaKeyView key, MacAlg alg) noexcept;
    [[nodiscard]] PsaStatus update(std::span<const std::byte> input) noexcept;
    [[nodiscard]] PsaResult<std::size_t> sign_finish(std::span<std::byte> out_mac) noexcept;
    [[nodiscard]] PsaStatus verify_finish(std::span<const std::byte> expected_mac) noexcept;
    [[nodiscard]] PsaStatus abort() noexcept;
    [[nodiscard]] bool is_active() const noexcept;

private:
    struct Impl;
    struct ImplDeleter {
        void operator()(Impl *ptr) const noexcept;
    };

    explicit MacOperation(std::unique_ptr<Impl, ImplDeleter> impl) noexcept
        : impl_(std::move(impl)) {}

    std::unique_ptr<Impl, ImplDeleter> impl_{};
};

IDF_CPP_EXPORT class [[nodiscard]] CipherOperation {
public:
    CipherOperation() noexcept = default;
    CipherOperation(const CipherOperation &) = delete("CipherOperation is move-only");
    CipherOperation &operator=(const CipherOperation &) = delete("CipherOperation is move-only");
    CipherOperation(CipherOperation &&other) noexcept = default;
    CipherOperation &operator=(CipherOperation &&other) noexcept;
    ~CipherOperation() noexcept;

    [[nodiscard]] static PsaResult<CipherOperation> start_encrypt(PsaKeyView key,
                                                                  CipherAlg alg) noexcept;
    [[nodiscard]] static PsaResult<CipherOperation> start_decrypt(PsaKeyView key,
                                                                  CipherAlg alg) noexcept;
    [[nodiscard]] PsaStatus encrypt_setup(PsaKeyView key, CipherAlg alg) noexcept;
    [[nodiscard]] PsaStatus decrypt_setup(PsaKeyView key, CipherAlg alg) noexcept;
    [[nodiscard]] PsaResult<std::size_t> generate_iv(std::span<std::byte> out_iv) noexcept;
    [[nodiscard]] PsaStatus set_iv(std::span<const std::byte> iv) noexcept;
    [[nodiscard]] PsaResult<std::size_t> update(std::span<const std::byte> input,
                                                std::span<std::byte> out) noexcept;
    [[nodiscard]] PsaResult<std::size_t> finish(std::span<std::byte> out) noexcept;
    [[nodiscard]] PsaStatus abort() noexcept;
    [[nodiscard]] bool is_active() const noexcept;

private:
    struct Impl;
    struct ImplDeleter {
        void operator()(Impl *ptr) const noexcept;
    };

    explicit CipherOperation(std::unique_ptr<Impl, ImplDeleter> impl) noexcept
        : impl_(std::move(impl)) {}

    std::unique_ptr<Impl, ImplDeleter> impl_{};
};

/// Result returned by AeadOperation::finish() preserving exact tag and trailing ciphertext bytes.
IDF_CPP_EXPORT struct AeadFinishResult {
    std::size_t ciphertext_length{0U};
    std::size_t tag_length{0U};
};

IDF_CPP_EXPORT class [[nodiscard]] AeadOperation {
public:
    AeadOperation() noexcept = default;
    AeadOperation(const AeadOperation &) = delete("AeadOperation is move-only");
    AeadOperation &operator=(const AeadOperation &) = delete("AeadOperation is move-only");
    AeadOperation(AeadOperation &&other) noexcept = default;
    AeadOperation &operator=(AeadOperation &&other) noexcept;
    ~AeadOperation() noexcept;

    [[nodiscard]] static PsaResult<AeadOperation> start_encrypt(PsaKeyView key,
                                                                AeadAlg alg) noexcept;
    [[nodiscard]] static PsaResult<AeadOperation> start_decrypt(PsaKeyView key,
                                                                AeadAlg alg) noexcept;
    [[nodiscard]] PsaStatus encrypt_setup(PsaKeyView key, AeadAlg alg) noexcept;
    [[nodiscard]] PsaStatus decrypt_setup(PsaKeyView key, AeadAlg alg) noexcept;
    [[nodiscard]] PsaStatus set_lengths(std::size_t ad_length,
                                        std::size_t plaintext_length) noexcept;
    [[nodiscard]] PsaResult<std::size_t> generate_nonce(std::span<std::byte> out_nonce) noexcept;
    [[nodiscard]] PsaStatus set_nonce(std::span<const std::byte> nonce) noexcept;
    [[nodiscard]] PsaStatus update_ad(std::span<const std::byte> ad) noexcept;
    [[nodiscard]] PsaResult<std::size_t> update(std::span<const std::byte> input,
                                                std::span<std::byte> out) noexcept;
    [[nodiscard]] PsaResult<AeadFinishResult> finish(std::span<std::byte> out_ciphertext,
                                                     std::span<std::byte> out_tag) noexcept;
    [[nodiscard]] PsaResult<std::size_t> verify(std::span<std::byte> out_plaintext,
                                                std::span<const std::byte> tag) noexcept;
    [[nodiscard]] PsaStatus abort() noexcept;
    [[nodiscard]] bool is_active() const noexcept;

private:
    struct Impl;
    struct ImplDeleter {
        void operator()(Impl *ptr) const noexcept;
    };

    explicit AeadOperation(std::unique_ptr<Impl, ImplDeleter> impl) noexcept
        : impl_(std::move(impl)) {}

    std::unique_ptr<Impl, ImplDeleter> impl_{};
};

/// PSA KDF input step constants matching PSA_KEY_DERIVATION_INPUT_* in psa/crypto_values.h.
IDF_CPP_EXPORT enum class KdfStep : uint16_t {
    Secret = 0x0101U,
    Password = 0x0102U,
    OtherSecret = 0x0103U,
    Label = 0x0201U,
    Salt = 0x0202U,
    Info = 0x0203U,
    Seed = 0x0204U,
    Cost = 0x0205U,
};

IDF_CPP_EXPORT class [[nodiscard]] KeyDerivation {
public:
    KeyDerivation() noexcept = default;
    KeyDerivation(const KeyDerivation &) = delete("KeyDerivation is move-only");
    KeyDerivation &operator=(const KeyDerivation &) = delete("KeyDerivation is move-only");
    KeyDerivation(KeyDerivation &&other) noexcept = default;
    KeyDerivation &operator=(KeyDerivation &&other) noexcept;
    ~KeyDerivation() noexcept;

    /// Accepts either KdfAlg or combined KeyAgreementAlg::with_kdf(...) via Algorithm.
    [[nodiscard]] static PsaResult<KeyDerivation> start(Algorithm alg) noexcept;
    [[nodiscard]] PsaStatus setup(Algorithm alg) noexcept;
    [[nodiscard]] PsaResult<std::size_t> get_capacity() const noexcept;
    [[nodiscard]] PsaStatus set_capacity(std::size_t capacity) noexcept;
    [[nodiscard]] PsaStatus input_bytes(KdfStep step, std::span<const std::byte> data) noexcept;
    [[nodiscard]] PsaStatus input_key(KdfStep step, PsaKeyView key) noexcept;
    [[nodiscard]] PsaStatus input_integer(KdfStep step, uint64_t value) noexcept;
    [[nodiscard]] PsaStatus key_agreement(KdfStep step, PsaKeyView private_key,
                                          std::span<const std::byte> peer_public_key) noexcept;
    [[nodiscard]] PsaStatus output_bytes(std::span<std::byte> out) noexcept;
    [[nodiscard]] PsaResult<PsaKeyHandle> output_key(const KeyAttributes &attrs) noexcept;
    [[nodiscard]] PsaStatus verify_bytes(std::span<const std::byte> expected) noexcept;
    [[nodiscard]] PsaStatus verify_key(PsaKeyView expected_key) noexcept;
    [[nodiscard]] PsaStatus abort() noexcept;
    [[nodiscard]] bool is_active() const noexcept;

private:
    struct Impl;
    struct ImplDeleter {
        void operator()(Impl *ptr) const noexcept;
    };

    explicit KeyDerivation(std::unique_ptr<Impl, ImplDeleter> impl) noexcept
        : impl_(std::move(impl)) {}

    std::unique_ptr<Impl, ImplDeleter> impl_{};
};

// ---------------------------------------------------------------------------
// One-Shot PSA Crypto Free Functions
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT [[nodiscard]] PsaStatus random_bytes(std::span<std::byte> out) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> hash_compute(
    HashAlg alg, std::span<const std::byte> input, std::span<std::byte> out_hash) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaStatus hash_compare(HashAlg alg, std::span<const std::byte> input,
                                               std::span<const std::byte> expected_hash) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> mac_compute(PsaKeyView key, MacAlg alg,
                                                            std::span<const std::byte> input,
                                                            std::span<std::byte> out_mac) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaStatus mac_verify(PsaKeyView key, MacAlg alg,
                                              std::span<const std::byte> input,
                                              std::span<const std::byte> expected_mac) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> cipher_encrypt(
    PsaKeyView key, CipherAlg alg, std::span<const std::byte> input,
    std::span<std::byte> out) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> cipher_decrypt(
    PsaKeyView key, CipherAlg alg, std::span<const std::byte> input,
    std::span<std::byte> out) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> aead_encrypt(
    PsaKeyView key, AeadAlg alg, std::span<const std::byte> nonce,
    std::span<const std::byte> ad, std::span<const std::byte> plaintext,
    std::span<std::byte> out_ciphertext_and_tag) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> aead_decrypt(
    PsaKeyView key, AeadAlg alg, std::span<const std::byte> nonce,
    std::span<const std::byte> ad, std::span<const std::byte> ciphertext_and_tag,
    std::span<std::byte> out_plaintext) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> sign_message(
    PsaKeyView key, AsymmetricSigAlg alg, std::span<const std::byte> message,
    std::span<std::byte> out_signature) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaStatus verify_message(PsaKeyView key, AsymmetricSigAlg alg,
                                                  std::span<const std::byte> message,
                                                  std::span<const std::byte> signature) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> sign_hash(
    PsaKeyView key, AsymmetricSigAlg alg, std::span<const std::byte> hash,
    std::span<std::byte> out_signature) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaStatus verify_hash(PsaKeyView key, AsymmetricSigAlg alg,
                                               std::span<const std::byte> hash,
                                               std::span<const std::byte> signature) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> asymmetric_encrypt(
    PsaKeyView key, AsymmetricEncAlg alg, std::span<const std::byte> input,
    std::span<std::byte> out_ciphertext) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> asymmetric_encrypt(
    PsaKeyView key, AsymmetricEncAlg alg, std::span<const std::byte> input,
    std::span<const std::byte> salt, std::span<std::byte> out_ciphertext) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> asymmetric_decrypt(
    PsaKeyView key, AsymmetricEncAlg alg, std::span<const std::byte> ciphertext,
    std::span<std::byte> out_plaintext) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> asymmetric_decrypt(
    PsaKeyView key, AsymmetricEncAlg alg, std::span<const std::byte> ciphertext,
    std::span<const std::byte> salt, std::span<std::byte> out_plaintext) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> key_agreement(
    KeyAgreementAlg alg, PsaKeyView private_key, std::span<const std::byte> peer_public_key,
    std::span<std::byte> out_shared_secret) noexcept;

} // namespace idf_cpp::sec
