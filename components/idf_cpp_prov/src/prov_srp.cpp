#include "idf_cpp/prov/srp.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <limits>
#include <memory>
#include <span>
#include <string_view>

#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
#  include "esp_err.h"
#  include "esp_srp.h"
#endif

namespace idf_cpp::prov {

namespace {

inline constexpr std::size_t kMaxIntSize =
    static_cast<std::size_t>(std::numeric_limits<int>::max());
inline constexpr std::size_t kMaxUint16Size =
    static_cast<std::size_t>(std::numeric_limits<uint16_t>::max());

} // namespace

namespace srp_detail {

void CFreeDeleter::operator()(std::byte *p) const noexcept {
    std::free(p);
}

void SrpHandleTraits::destroy(Pointer handle) noexcept {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    if (handle != nullptr) {
        esp_srp_free(static_cast<esp_srp_handle_t *>(handle));
    }
#else
    (void)handle;
#endif
}

} // namespace srp_detail

core::Result<SrpSaltVerifier> SrpSaltVerifier::generate(std::string_view username,
                                                        std::string_view password,
                                                        std::size_t salt_len,
                                                        SrpGroup group) noexcept {
    if (group != SrpGroup::Ng3072) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (username.empty() || username.data() == nullptr || password.empty() ||
        password.data() == nullptr || salt_len == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (username.size() > kMaxIntSize || password.size() > kMaxIntSize ||
        salt_len > kMaxIntSize) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    char *raw_salt = nullptr;
    char *raw_verifier = nullptr;
    int verifier_len = 0;

    const esp_err_t err = esp_srp_gen_salt_verifier(
        username.data(), static_cast<int>(username.size()), password.data(),
        static_cast<int>(password.size()), &raw_salt, static_cast<int>(salt_len), &raw_verifier,
        &verifier_len);
    if (err != ESP_OK) {
        std::free(raw_salt);
        std::free(raw_verifier);
        return std::unexpected(core::Error{err});
    }
    if (raw_salt == nullptr || raw_verifier == nullptr || verifier_len <= 0) {
        std::free(raw_salt);
        std::free(raw_verifier);
        return std::unexpected(core::Error::fail());
    }

    return SrpSaltVerifier{
        std::unique_ptr<std::byte[], srp_detail::CFreeDeleter>{
            reinterpret_cast<std::byte *>(raw_salt)},
        salt_len,
        std::unique_ptr<std::byte[], srp_detail::CFreeDeleter>{
            reinterpret_cast<std::byte *>(raw_verifier)},
        static_cast<std::size_t>(verifier_len),
    };
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<Srp6aContext> Srp6aContext::create(SrpGroup group) noexcept {
    if (group != SrpGroup::Ng3072) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    esp_srp_handle_t *raw = esp_srp_init(ESP_NG_3072);
    if (raw == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    return Srp6aContext{core::UniqueHandle<srp_detail::SrpHandleTraits>{raw}};
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status Srp6aContext::set_salt_verifier(std::span<const std::byte> salt,
                                             std::span<const std::byte> verifier) noexcept {
    if (!is_valid() || stage_ != Stage::Initialized) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (salt.empty() || salt.data() == nullptr || verifier.empty() ||
        verifier.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (salt.size() > kMaxIntSize || verifier.size() > kMaxIntSize) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    const esp_err_t err = esp_srp_set_salt_verifier(
        static_cast<esp_srp_handle_t *>(handle_.get()),
        reinterpret_cast<const char *>(salt.data()), static_cast<int>(salt.size()),
        reinterpret_cast<const char *>(verifier.data()), static_cast<int>(verifier.size()));
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    stage_ = Stage::CredentialsLoaded;
    return {};
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<std::span<const std::byte>> Srp6aContext::compute_server_pubkey() noexcept {
    if (!is_valid() || stage_ != Stage::CredentialsLoaded) {
        return std::unexpected(core::Error::invalid_state());
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    char *raw_pub = nullptr;
    int pub_len = 0;
    const esp_err_t err = esp_srp_srv_pubkey_from_salt_verifier(
        static_cast<esp_srp_handle_t *>(handle_.get()), &raw_pub, &pub_len);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (raw_pub == nullptr || pub_len <= 0) {
        return std::unexpected(core::Error::fail());
    }
    pubkey_view_ = std::span<const std::byte>{reinterpret_cast<const std::byte *>(raw_pub),
                                              static_cast<std::size_t>(pub_len)};
    stage_ = Stage::ServerPubkeyReady;
    return pubkey_view_;
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<Srp6aContext::EphemeralPubkey>
Srp6aContext::compute_server_pubkey_from_credentials(std::string_view username,
                                                     std::string_view password,
                                                     std::size_t salt_len) noexcept {
    if (!is_valid() || stage_ != Stage::Initialized) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (username.empty() || username.data() == nullptr || password.empty() ||
        password.data() == nullptr || salt_len == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (username.size() > kMaxIntSize || password.size() > kMaxIntSize ||
        salt_len > kMaxIntSize) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    char *raw_pub = nullptr;
    int pub_len = 0;
    char *raw_salt = nullptr; // Initialize to avoid free(garbage) in esp_srp_srv_pubkey error path.

    const esp_err_t err = esp_srp_srv_pubkey(
        static_cast<esp_srp_handle_t *>(handle_.get()), username.data(),
        static_cast<int>(username.size()), password.data(), static_cast<int>(password.size()),
        static_cast<int>(salt_len), &raw_pub, &pub_len, &raw_salt);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (raw_pub == nullptr || pub_len <= 0 || raw_salt == nullptr) {
        return std::unexpected(core::Error::fail());
    }

    pubkey_view_ = std::span<const std::byte>{reinterpret_cast<const std::byte *>(raw_pub),
                                              static_cast<std::size_t>(pub_len)};
    stage_ = Stage::ServerPubkeyReady;
    return EphemeralPubkey{
        .salt = std::span<const std::byte>{reinterpret_cast<const std::byte *>(raw_salt),
                                           salt_len},
        .server_pubkey = pubkey_view_,
    };
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<std::span<const std::byte>>
Srp6aContext::compute_session_key(std::span<const std::byte> client_pubkey) noexcept {
    if (!is_valid() || stage_ != Stage::ServerPubkeyReady) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (client_pubkey.empty() || client_pubkey.data() == nullptr ||
        client_pubkey.size() > kMaxIntSize) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    char *raw_key = nullptr;
    uint16_t key_len = 0U;
    const esp_err_t err = esp_srp_get_session_key(
        static_cast<esp_srp_handle_t *>(handle_.get()),
        const_cast<char *>(reinterpret_cast<const char *>(client_pubkey.data())),
        static_cast<int>(client_pubkey.size()), &raw_key, &key_len);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    if (raw_key == nullptr || key_len == 0U) {
        return std::unexpected(core::Error::fail());
    }

    key_view_ = std::span<const std::byte>{reinterpret_cast<const std::byte *>(raw_key),
                                           static_cast<std::size_t>(key_len)};
    stage_ = Stage::SessionKeyReady;
    return key_view_;
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<std::array<std::byte, kSrpProofSize>>
Srp6aContext::exchange_proofs(std::string_view username,
                              std::span<const std::byte, kSrpProofSize> client_proof) noexcept {
    if (!is_valid() || stage_ != Stage::SessionKeyReady) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (username.empty() || username.data() == nullptr || username.size() > kMaxUint16Size ||
        client_proof.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    std::array<char, kSrpProofSize> user_proof{};
    std::memcpy(user_proof.data(), client_proof.data(), kSrpProofSize);
    std::array<std::byte, kSrpProofSize> host_proof{};

    const esp_err_t err = esp_srp_exchange_proofs(
        static_cast<esp_srp_handle_t *>(handle_.get()), const_cast<char *>(username.data()),
        static_cast<uint16_t>(username.size()), user_proof.data(),
        reinterpret_cast<char *>(host_proof.data()));
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    stage_ = Stage::Verified;
    return host_proof;
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

} // namespace idf_cpp::prov
