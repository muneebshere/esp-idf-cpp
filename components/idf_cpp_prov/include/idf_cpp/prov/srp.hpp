#pragma once

/**
 * @file srp.hpp
 * @brief RAII SRP6a salt/verifier generator and monotonic single-use handshake context (Sec2).
 *
 * Guards against esp_srp.c double-call heap leaks via strict Stage transitions
 * and wraps malloc-allocated salt/verifier buffers with C free() cleanup.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string_view>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov {

/// SRP prime/generator group parameter matching `esp_ng_type_t`.
IDF_CPP_EXPORT enum class SrpGroup : uint8_t {
    Ng3072 = 0,
};

/// SHA-512 proof byte size enforced by `esp_srp_exchange_proofs`.
IDF_CPP_EXPORT inline constexpr std::size_t kSrpProofSize = 64U;

namespace srp_detail {

struct CFreeDeleter {
    void operator()(std::byte *p) const noexcept;
};

struct SrpHandleTraits {
    using Pointer = void *;

    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer handle) noexcept;
};

} // namespace srp_detail

/**
 * @brief Move-only RAII container for `malloc`-allocated SRP6a salt and verifier buffers.
 */
IDF_CPP_EXPORT class [[nodiscard]] SrpSaltVerifier {
public:
    SrpSaltVerifier() noexcept = default;
    SrpSaltVerifier(std::unique_ptr<std::byte[], srp_detail::CFreeDeleter> salt,
                    std::size_t salt_len,
                    std::unique_ptr<std::byte[], srp_detail::CFreeDeleter> verifier,
                    std::size_t verifier_len) noexcept
        : salt_{std::move(salt)},
          salt_len_{salt_len},
          verifier_{std::move(verifier)},
          verifier_len_{verifier_len} {}

    SrpSaltVerifier(const SrpSaltVerifier &) = delete("SrpSaltVerifier is move-only");
    SrpSaltVerifier &operator=(const SrpSaltVerifier &) = delete("SrpSaltVerifier is move-only");

    SrpSaltVerifier(SrpSaltVerifier &&other) noexcept
        : salt_{std::move(other.salt_)},
          salt_len_{std::exchange(other.salt_len_, 0U)},
          verifier_{std::move(other.verifier_)},
          verifier_len_{std::exchange(other.verifier_len_, 0U)} {}

    SrpSaltVerifier &operator=(SrpSaltVerifier &&other) noexcept {
        if (this != &other) {
            salt_ = std::move(other.salt_);
            salt_len_ = std::exchange(other.salt_len_, 0U);
            verifier_ = std::move(other.verifier_);
            verifier_len_ = std::exchange(other.verifier_len_, 0U);
        }
        return *this;
    }

    ~SrpSaltVerifier() noexcept = default;

    /// Generates salt and verifier (`Error::invalid_arg()` on empty inputs/zero salt/bad group, `Error::not_supported()` when `!kSupportsSec2`).
    [[nodiscard]] static core::Result<SrpSaltVerifier>
    generate(std::string_view username, std::string_view password, std::size_t salt_len = 16U,
             SrpGroup group = SrpGroup::Ng3072) noexcept;

    [[nodiscard]] bool is_valid() const noexcept {
        return salt_ != nullptr && verifier_ != nullptr && salt_len_ > 0U && verifier_len_ > 0U;
    }

    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] std::span<const std::byte> salt() const noexcept {
        if (salt_ == nullptr || salt_len_ == 0U) {
            return {};
        }
        return {salt_.get(), salt_len_};
    }

    [[nodiscard]] std::span<const std::byte> verifier() const noexcept {
        if (verifier_ == nullptr || verifier_len_ == 0U) {
            return {};
        }
        return {verifier_.get(), verifier_len_};
    }

private:
    std::unique_ptr<std::byte[], srp_detail::CFreeDeleter> salt_{};
    std::size_t salt_len_{0U};
    std::unique_ptr<std::byte[], srp_detail::CFreeDeleter> verifier_{};
    std::size_t verifier_len_{0U};
};

/**
 * @brief Move-only RAII SRP6a server-side handshake state machine.
 *
 * Returned byte spans (`server_pubkey`, `session_key`, `EphemeralPubkey::salt`) borrow
 * context-owned memory valid until `*this` is destroyed, moved-from, or reset.
 */
IDF_CPP_EXPORT class [[nodiscard]] Srp6aContext {
public:
    enum class Stage : uint8_t {
        Uninitialized = 0,
        Initialized = 1,
        CredentialsLoaded = 2,
        ServerPubkeyReady = 3,
        SessionKeyReady = 4,
        Verified = 5,
    };

    /// Borrowed ephemeral salt and server public key `B` from `compute_server_pubkey_from_credentials()`.
    struct EphemeralPubkey {
        std::span<const std::byte> salt{};
        std::span<const std::byte> server_pubkey{};
    };

    Srp6aContext() noexcept = default;

    Srp6aContext(const Srp6aContext &) = delete("Srp6aContext is move-only");
    Srp6aContext &operator=(const Srp6aContext &) = delete("Srp6aContext is move-only");

    Srp6aContext(Srp6aContext &&other) noexcept
        : handle_{std::move(other.handle_)},
          stage_{std::exchange(other.stage_, Stage::Uninitialized)},
          pubkey_view_{std::exchange(other.pubkey_view_, {})},
          key_view_{std::exchange(other.key_view_, {})} {}

    Srp6aContext &operator=(Srp6aContext &&other) noexcept {
        if (this != &other) {
            handle_ = std::move(other.handle_);
            stage_ = std::exchange(other.stage_, Stage::Uninitialized);
            pubkey_view_ = std::exchange(other.pubkey_view_, {});
            key_view_ = std::exchange(other.key_view_, {});
        }
        return *this;
    }

    ~Srp6aContext() noexcept = default;

    /// Allocates an SRP6a context (`Error::not_supported()` when `!kSupportsSec2`, `Error::invalid_arg()` on invalid group).
    [[nodiscard]] static core::Result<Srp6aContext>
    create(SrpGroup group = SrpGroup::Ng3072) noexcept;

    [[nodiscard]] bool is_valid() const noexcept {
        return handle_.is_valid() && stage_ != Stage::Uninitialized;
    }

    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] Stage stage() const noexcept { return stage_; }

    /// Loads salt/verifier (`Stage::Initialized -> Stage::CredentialsLoaded`).
    [[nodiscard]] core::Status set_salt_verifier(std::span<const std::byte> salt,
                                                 std::span<const std::byte> verifier) noexcept;

    /// Computes server public key `B` from loaded salt/verifier (`Stage::CredentialsLoaded -> Stage::ServerPubkeyReady`).
    [[nodiscard]] core::Result<std::span<const std::byte>> compute_server_pubkey() noexcept;

    /// Generates ephemeral salt+verifier from credentials and returns `B` + borrowed salt (`Stage::Initialized -> Stage::ServerPubkeyReady`).
    [[nodiscard]] core::Result<EphemeralPubkey>
    compute_server_pubkey_from_credentials(std::string_view username, std::string_view password,
                                           std::size_t salt_len = 16U) noexcept;

    /// Computes shared session key from client public key `A` (`Stage::ServerPubkeyReady -> Stage::SessionKeyReady`).
    [[nodiscard]] core::Result<std::span<const std::byte>>
    compute_session_key(std::span<const std::byte> client_pubkey) noexcept;

    /// Verifies 64-byte client proof `M1` and emits 64-byte server proof `M2` (`Stage::SessionKeyReady -> Stage::Verified`).
    [[nodiscard]] core::Result<std::array<std::byte, kSrpProofSize>>
    exchange_proofs(std::string_view username,
                    std::span<const std::byte, kSrpProofSize> client_proof) noexcept;

    [[nodiscard]] std::span<const std::byte> server_pubkey() const noexcept { return pubkey_view_; }
    [[nodiscard]] std::span<const std::byte> session_key() const noexcept { return key_view_; }

private:
    explicit Srp6aContext(core::UniqueHandle<srp_detail::SrpHandleTraits> handle) noexcept
        : handle_{std::move(handle)}, stage_{Stage::Initialized} {}

    core::UniqueHandle<srp_detail::SrpHandleTraits> handle_{};
    Stage stage_{Stage::Uninitialized};
    std::span<const std::byte> pubkey_view_{};
    std::span<const std::byte> key_view_{};
};

} // namespace idf_cpp::prov
