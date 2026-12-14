# `idf_cpp_sec` — PSA Crypto, Zeroization, Entropy, Locks, NVS Encryption & Polyfill #6 Reference (`idf_cpp::sec`)

**Component:** `components/idf_cpp_sec/` (`REQUIRES idf_cpp_core soc`)  
**Umbrella Header:** `#include "idf_cpp/sec/sec.hpp"`  
**Namespace:** `idf_cpp::sec`  
**Verification Scope:** Target profile `esp32` (`S0`), `esp32s2` (`S1`), `esp32s3` (`S1`) under `-std=gnu++26 -fno-exceptions -fno-rtti`.  
*(Note: Physical S1 `esp32s2`/`esp32s3` paths are Compile-verified [S1]; runtime hardware execution on physical hardware requires S0 HIL [esp32] or physical S1 silicon for S1-only peripherals.)*

---

## 1. Module Map & Header Responsibilities

Every public header under `components/idf_cpp_sec/include/idf_cpp/sec/` intentionally hides ESP-IDF C headers (`psa/crypto.h`, `mbedtls/*.h`, `esp_hmac.h`, `esp_ds.h`, `esp_crypto_*.h`, `nvs_sec_provider.h`, `bootloader_random.h`) so consumer translation units remain macro-clean, module-ready (`IDF_CPP_EXPORT`), and strictly IWYU compliant.

| Header | Responsibility |
|---|---|
| `idf_cpp/sec/config.hpp` | Compile-time SoC & Kconfig capability flags (`kHasAes`, `kHasHmacHardware`, `kHasHmacPeriphClk`, `kHasDigSignHardware`, `kHasDigSignPeriphClk`, `kHasPsaRsaDsDriver`, `kHasNvsSec*`, `kDsMaxSignatureBits`, `SecSupported<Cap>`). |
| `idf_cpp/sec/error.hpp` | `PsaCode` (23 status codes), `PsaError` (`DomainErrorConvertible`, non-convertible to `bool`), `PsaResult<T>`, `PsaStatus`, `to_idf_error()`, `to_idf_result()`, `kErrDs*`, `kErrNvsSec*`. |
| `idf_cpp/sec/zeroize.hpp` | `zeroize()`, `zeroize_object()`, `constant_time_equal()`, `ZeroizedArray<N, T>`, non-throwing self-overlap-safe `ZeroizedVector<T>`. |
| `idf_cpp/sec/types.hpp` | Strongly typed `KeyUsage` (`Flags<KeyUsage>`), `KeyLifetime`, `KeyId`, `KeyType`, `HashAlg`, `MacAlg`, `CipherAlg`, `AeadAlg`, `KdfAlg`, `KeyAgreementAlg`, `AsymmetricSigAlg`, `AsymmetricEncAlg`, `Algorithm`, and `sizes::*`. |
| `idf_cpp/sec/crypto_ops.hpp` | Non-destructive `ensure_psa_initialized()`, `KeyAttributes`, `PsaKeyView`, `PsaKeyHandle`, heap-pinned multi-part ops (`HashOperation`, `MacOperation`, `CipherOperation`, `AeadOperation`, `KeyDerivation`), and one-shot PSA free functions. |
| `idf_cpp/sec/entropy_and_locks.hpp` | Mutex-refcounted `BootloaderRandomEntropyGuard`, `bootloader_fill_random()`, `CryptoLockGuard<CryptoLockKind>`, and `CryptoPeriphClockGuard<CryptoPeriphClockKind>`. |
| `idf_cpp/sec/nvs_sec.hpp` | `NvsSecKeys`, `NvsSecFlashEncConfig`, `NvsSecHmacConfig`, move-only `NvsSecScheme` (`nvs_sec_scheme_t *` RAII + `native_scheme()` bridge). |
| `idf_cpp/sec/polyfill.hpp` | S1 `hmac_*`, `ds_*`, `DsSignSession`, copyable 4-byte `RsaDsDataContext`, opaque RSA-DS/HMAC key import, and ADR-009 Polyfill #6 (`MacEngine`, `Signer`, `EfuseMacBackend`, `PsaMacBackend`, `PsaSignerBackend`). |
| `idf_cpp/sec/sec.hpp` | Umbrella re-export (`// IWYU pragma: export`) for all 8 public headers above. |

---

## 2. Core Architectural Rules & Lifetime Guarantees

### 2.1 Non-Destructive PSA Lifecycle (`ensure_psa_initialized()`)
In ESP-IDF (`v6.1` with TF-PSA-Crypto 1.x), the PSA keystore, driver state, and persistent NVS storage are global system-wide resources shared across TLS, Wi-Fi/BLE provisioning, Matter, and application components. Calling `mbedtls_psa_crypto_free()` wipes all volatile slots and tears down global crypto state under concurrent subsystems.

- **Rule:** `ensure_psa_initialized()` calls `psa_crypto_init()` idempotently and **strictly omits `mbedtls_psa_crypto_free()` anywhere in `idf_cpp_sec`**.
- Every key import/generation, one-shot helper, and multi-part operation calls `ensure_psa_initialized()` automatically, so standalone driver initialization boilerplate is optional unless callers wish to fail fast at boot.

### 2.2 PSA Key Lifetimes (`PsaKeyHandle` vs `PsaKeyView`) & Volatile Driver Pinning
`PsaKeyHandle` owns a key slot ID and (for volatile opaque hardware keys) an intrusive-refcounted `RetentionPin`:

- **Destruction vs Release vs Purge:**
  - `~PsaKeyHandle()` and `destroy()` invoke `psa_destroy_key()` first, and **strictly afterwards** drop any `volatile_pin_`. Calling `psa_destroy_key()` on a persistent key erases it from flash/NVS PSA ITS storage.
  - To keep a **persistent** key across scopes or reboots, call `const KeyId saved = handle.release();`. `release()` detaches the `KeyId` without calling `psa_destroy_key()`. Re-open it later via `PsaKeyView::persistent(saved)` or `PsaKeyHandle::adopt(saved)`.
  - Call `purge()` to evict volatile RAM copies of a persistent key while keeping its persistent NVS/ITS backing intact.
- **Anti-Dangling Borrowing:** `view()` and `operator PsaKeyView()` are `&`-qualified and explicitly deleted on rvalues (`const && = delete`). A temporary `PsaKeyHandle` expression cannot accidentally yield a dangling `PsaKeyView` (`PsaKeyHandle::generate(attrs)->view()` is rejected at compile time).
- **Volatile vs Persistent RSA-DS Keys (S1):**
  - **Volatile (`KeyLifetime::esp_rsa_ds_volatile()`):** The PSA RSA-DS driver retains only a pointer to `esp_ds_data_ctx_t` -> `esp_ds_data_t`. `import_rsa_ds_volatile_key(attrs, ctx)` pins the 4-byte copyable `RsaDsDataContext` inside `PsaKeyHandle`, guaranteeing the ~1.6 KB heap-allocated `{esp_ds_data_t; esp_ds_data_ctx_t}` outlives the PSA key slot until `psa_destroy_key()` finishes. Ideal when ciphertext stays in RAM or mmap'd storage without consuming NVS space.
  - **Persistent (`KeyLifetime::esp_rsa_ds_persistent()`):** The driver deep-copies the encrypted RSA-DS blob into PSA NVS ITS during `import_rsa_ds_persistent_key(attrs, ctx)`. Callers may drop `ctx` immediately after import and release the `KeyId` across reboots.

### 2.3 KeyAttributes Usage Auto-Extension
TF-PSA-Crypto's `psa_set_key_usage_flags()` automatically propagates hash signing/verification capabilities to message signing/verification:
- Setting `KeyUsage::SignHash` implies `KeyUsage::SignMessage`.
- Setting `KeyUsage::VerifyHash` implies `KeyUsage::VerifyMessage`.
Reading attributes back via `KeyAttributes::from_key(view)` reflects those extended flags.

### 2.4 Heap-Pinned Multi-Part PSA Operations
All five multi-part state machines (`HashOperation`, `MacOperation`, `CipherOperation`, `AeadOperation`, `KeyDerivation`) hold a single 4-byte `std::unique_ptr<Impl, ImplDeleter>` to a heap-allocated `psa_*_operation_t`:

1. **FreeRTOS Stack Safety:** Operations consume only 4 bytes on the task stack rather than 128–608 bytes of inline C structs (`mbedtls` contexts).
2. **PSA Address-Stability Across Moves:** TF-PSA-Crypto explicitly prohibits bitwise relocation (`memcpy`/move) of an active `psa_*_operation_t`. Heap-pinning makes `std::move(op)` unconditionally valid mid-stream.
3. **RAII Cleanup & Secret Scrubbing:** `ImplDeleter` calls `psa_*_abort()` if the operation is still active, scrubs `Impl` with `mbedtls_platform_zeroize()`, and deletes it.
4. **Reuse & Retry Semantics:** Calling `setup()` on an already-active operation aborts the previous state cleanly before re-initializing. If `finish()` / `sign_finish()` / `verify()` returns `PsaCode::BufferTooSmall`, the active operation remains valid so the caller can retry with a larger output span.
5. **Typed Multi-Part Contracts:**
   - `AeadOperation::finish()` returns `PsaResult<AeadFinishResult>` containing both `ciphertext_length` and `tag_length` produced by `psa_aead_finish()`.
   - `KeyDerivation::start(Algorithm)` / `setup(Algorithm)` accepts either `KdfAlg` or `KeyAgreementAlg::with_kdf(ka, kdf)`.
   - `KeyDerivation::key_agreement(KdfStep, PsaKeyView, std::span<const std::byte>)` uses the combined algorithm already configured on the derivation context.
   - `KdfStep` constants match PSA headers: `Secret = 0x0101`, `Password = 0x0102`, `OtherSecret = 0x0103`, `Label = 0x0201`, `Salt = 0x0202`, `Info = 0x0203`, `Seed = 0x0204`, `Cost = 0x0205`.

### 2.5 Non-Throwing Zeroized Buffers (`zeroize.hpp`)
Under `-fno-exceptions`, `std::vector` calls `std::abort()` on allocation failure, and `ZeroizingAllocator<T>` cannot preserve strong zeroize-before-drop guarantees across standard container reallocations.

- `zeroize()` and `zeroize_object()` delegate to compiler-barriered `mbedtls_platform_zeroize()`.
- `constant_time_equal()` short-circuits only on mismatched span lengths (`false`) and executes `mbedtls_ct_memcmp()` when lengths match (returning `true` for equal empty spans without dereferencing `nullptr`).
- `ZeroizedArray<N, T>` is non-copyable stack/member storage wiped automatically on move-from, `clear()`, and destruction.
- `ZeroizedVector<T>` is a non-throwing (`new (std::nothrow)` -> `Error::no_mem()`), move-only dynamic secret buffer that scrubs unused tails on shrink, scrubs old capacity before freeing on growth, and implements self-overlap-safe `assign(vec.span().subspan(...))` via allocation-before-free and `std::memmove`.

### 2.6 Bootloader Entropy, Crypto Mutexes & Peripheral Clocks (`entropy_and_locks.hpp`)
- **`BootloaderRandomEntropyGuard` (Task Context Only):** Uses a lazily-initialized `StaticSemaphore_t` FreeRTOS mutex around a process-wide reference count and `bootloader_random_enable()` / `bootloader_random_disable()`.
  - **Hardware Conflict Warning:** Enabling SAR-ADC noise entropy conflicts with Wi-Fi, Bluetooth/NimBLE RF, IEEE 802.15.4, direct SAR ADC sampling, and (on classic ESP32 `S0` only) I2S. Always drop the guard before initializing RF or ADC/I2S drivers.
- **Separate Lock vs Clock Taxonomies:**
  - `CryptoLockGuard<CryptoLockKind>` acquires/releases IDF driver mutexes (`ShaAes`, `Mpi`, `Hmac`, `DigSign`, `CryptoDma`, `Ecc`, `Ecdsa`, `KeyManager`).
  - `CryptoPeriphClockGuard<CryptoPeriphClockKind>` enables/disables hardware module clocks (`Aes`, `Sha`, `Mpi`, `Hmac`, `DigSign`, `Ecc`, `Ecdsa`, `KeyManager`).
  - Notice `CryptoLockKind::ShaAes` maps to a single shared mutex, whereas `Aes` and `Sha` clocks are independent. `CryptoLockKind::CryptoDma` is mutex-only (on `esp32s2`), while `Hmac` and `DigSign` peripheral clock controls exist on `esp32s3` and are ROM-managed (gated out by `!kIsEsp32S2`) on `esp32s2`.

### 2.7 NVS Encryption Security Provider (`nvs_sec.hpp`)
`NvsSecScheme` wraps `nvs_sec_scheme_t *`, ensuring single-owner RAII deregistration via `nvs_sec_provider_deregister()` and zeroized stack cleanup of `nvs_sec_cfg_t` into `NvsSecKeys`:

- `register_flash_enc(NvsSecFlashEncConfig)`: active when `kHasNvsSecFlashEnc` (`CONFIG_NVS_ENCRYPTION && CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC`). Resolves the `nvs_keys` partition via `esp_partition_find_first` (returning `Error::not_found()` if missing).
- `register_hmac(NvsSecHmacConfig)`: constrained by `requires(Enabled && kHasHmacHardware)`. Returns `Error::not_supported()` if `CONFIG_NVS_SEC_KEY_PROTECT_NONE=y` or on S0 (`esp32`, rejected at compile time). Validates eFuse key ID `0..5`.
- `native_scheme()` exposes the `nvs_sec_scheme_t *` handle as `void *` for `idf_cpp_nvs` (`C10B`).

### 2.8 S1 eFuse HMAC, Digital Signature (DS), `RsaDsDataContext` & Polyfill #6 (`polyfill.hpp`)
- **eFuse HMAC (`SOC_HMAC_SUPPORTED`):**
  - `hmac_calculate_efuse()` performs one-shot SHA-256 HMAC using eFuse blocks `Key0..Key5` (`EfuseHmacKeyBlock`). Empty `message` spans are safely marshaled with a non-null dummy pointer to avoid ESP-IDF's `ESP_ERR_INVALID_ARG` null-pointer guard on zero-length inputs.
  - Note: eFuse HMAC hardware supports one-shot computation only (`MacEngine::supports_multipart() == false`). Use `import_efuse_hmac_key()` with `KeyLifetime::esp_hmac_volatile()` / `esp_hmac_persistent()` when integrating with PSA-based subsystems.
- **Digital Signature (`SOC_DIG_SIGN_SUPPORTED`):**
  - `RsaDsPlaintextParams` holds little-endian `Y`, `M`, `Rb` operands and Montgomery `M_prime` (`1024/2048/3072/4096` bits), auto-zeroizing on move/clear/drop.
  - `ds_encrypt_params(out_blob, plaintext, iv, raw_key, key_type)` writes encrypted params (~1.6 KB) directly into caller storage (`out_blob`) and allocates temporary `esp_ds_p_data_t` in `MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT` DRAM to satisfy ESP32-S2/S3 ROM alignment/internal-memory assertions, wiping it immediately before freeing.
  - `RsaDsDataContext` is a **4-byte copyable intrusive-refcounted handle** owning a single heap allocation containing `{esp_ds_data_t; esp_ds_data_ctx_t}` (`RsaDsDataContext::create()` or `encrypt_and_create()`). Calling `native_ds_data_ctx()` returns `const esp_ds_data_ctx_t *` for Seam #5 consumers (`idf_cpp_tls`), or `nullptr` when `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL=n`.
  - `DsSignSession` pins `RsaDsDataContext` throughout `start()` -> `is_busy()` -> `finish()`. If dropped while an operation is still pending, `~DsSignSession()` polls `esp_ds_is_busy()` (`vTaskDelay`) and drains `esp_ds_finish_sign()` into a scrubbed 512-byte scratch buffer so all hardware locks (DS, HMAC, SHA, AES, MPI) and clocks are cleanly released.
- **Polyfill #6 Cross-Chip Abstractions (`MacEngine` & `Signer`):**
  - `MacBackend` and `SignerBackend` concepts check `T::kIsHwAccelerated` plus `compute(msg, out)` / `sign_hash(digest, out)`.
  - `MacEngine`: `from_efuse(key_id)` (`kHasHmacHardware`), `from_psa_key()`, `from_raw_hmac_sha256()`. Provides unified `compute()` and timing-safe `verify()` across `S0` and `S1`.
  - `Signer`: `from_rsa_ds(ctx, alg, opts)` (`kHasDigSignHardware`, pins `ctx` inside `PsaKeyHandle` and routes exclusively via TF-PSA-Crypto RSA-DS driver, returning `Error::not_supported()` if `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL=n`), `from_psa_key()`, `from_owned_psa_key()`. `Signer::kIsHwAccelerated == kHasPsaRsaDsDriver`.

---

## 3. Target SoC Capability Matrix (`S0` + `S1`)

| Capability / Constant | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Notes |
|---|---|---|---|---|
| `kHasAes`, `kHasSha`, `kHasMpi` | `true` | `true` | `true` | Shared across S0 & S1 |
| `kHasCryptoDma` | `false` | `true` | `false` | DMA lock (`CryptoLockKind::CryptoDma`) only |
| `kHasHmacHardware` | `false` | `true` | `true` | Gated by `requires(Enabled && kHasHmacHardware)` |
| `kHasHmacPeriphClk` | `false` | `false` | `true` | S2 HMAC clocks are ROM-managed |
| `kHasDigSignHardware` | `false` | `true` | `true` | Up to 4096-bit RSA (`kDsMaxSignatureBits = 4096`) |
| `kHasDigSignPeriphClk` | `false` | `false` | `true` | S2 DS clocks are ROM-managed |
| `kHasPsaHmacOpaqueDriver` | `false` | `true` | `true` | Enabled automatically when `SOC_HMAC_SUPPORTED` |
| `kHasPsaRsaDsDriver` | `false` | Kconfig | Kconfig | True iff `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL=y` |
| `Signer::kIsHwAccelerated` | `false` | Kconfig | Kconfig | Tracks `kHasPsaRsaDsDriver` |
| `MacEngine::kIsHwAccelerated` | `false` | `true` | `true` | Tracks `kHasHmacHardware` |
| `kHasEcc`, `kHasEcdsa`, `kHasKeyManager` | `false` | `false` | `false` | Reserved cleanly for `S2`–`S4` |

---

## 4. Kconfig Reference Table

| `sdkconfig` Symbol | Default (IDF `v6.1`) | Effect on `idf_cpp::sec` |
|---|---|---|
| `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL` | `n` (`y` optional on S1) | Enables `kHasPsaRsaDsDriver`, `import_rsa_ds_*`, `set_rsa_ds_session_timeout`, `RsaDsDataContext::native_ds_data_ctx()`, and `Signer::from_rsa_ds()`. When `n`, `Signer::from_rsa_ds()` returns `Error::not_supported()`. |
| `CONFIG_MBEDTLS_PSA_CRYPTO_STORAGE_C` | `n` (or app-enabled) | Enables `kHasPsaStorage` and PSA ITS key persistence backed by NVS (`ESP_PSA_ITS_AVAILABLE`). Persistent keys return `PsaCode::NotSupported` if storage is disabled. |
| `CONFIG_NVS_ENCRYPTION` | `n` | Sets `kHasNvsEncryption`. Required for NVS partition encryption and `kHasNvsSecFlashEnc`. |
| `CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC` | `y` (when `NVS_ENCRYPTION=y`) | Sets `kHasNvsSecFlashEnc` (alongside `NVS_ENCRYPTION=y`) and enables `NvsSecScheme::register_flash_enc()`. |
| `CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC` | `n` (`S1` choice) | Selects eFuse HMAC protection as the default NVS security scheme (`kHasNvsSecHmac`). Requires `CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID` set to `0..5` (default `-1` errors at compile time). |
| `CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID` | `-1` | eFuse HMAC key block index (`0..5`) used when `CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC=y`. |
| `CONFIG_NVS_SEC_KEY_PROTECT_NONE` | `n` | When `y`, disables `nvs_sec_provider` compilation (`kHasNvsSecProvider = false`). |

---

## 5. Error Mapping Summary (`PsaError` <-> `idf_cpp::core::Error`)

| `PsaCode` / `esp_err_t` | Underlying Value | Mapped `idf_cpp::core::Error` |
|---|---|---|
| `PsaCode::Ok` | `0` (`PSA_SUCCESS`) | `Error::ok()` |
| `PsaCode::NotSupported` | `-134` | `Error::not_supported()` |
| `PsaCode::NotPermitted` | `-133` | `Error::not_allowed()` |
| `PsaCode::InvalidArgument` | `-135` | `Error::invalid_arg()` |
| `PsaCode::InvalidHandle`, `BadState` | `-136`, `-137` | `Error::invalid_state()` |
| `PsaCode::BufferTooSmall`, `InsufficientData` | `-138`, `-143` | `Error::invalid_size()` |
| `PsaCode::DoesNotExist` | `-140` | `Error::not_found()` |
| `PsaCode::InsufficientMemory`, `InsufficientStorage` | `-141`, `-142` | `Error::no_mem()` |
| `PsaCode::InvalidSignature` | `-149` | `Error::invalid_mac()` |
| `PsaCode::InvalidPadding`, `DataInvalid` | `-150`, `-153` | `Error::invalid_response()` |
| `PsaCode::CorruptionDetected`, `DataCorrupt` | `-151`, `-152` | `Error::invalid_crc()` |
| `kErrDsHmacFail`..`kErrDsInvalidPadding` | `0xC001`..`0xC005` | Native DS `esp_err_t` (`is_ds_error(err) == true`) |
| `kErrNvsSecHmacKeyNotFound`..`XtsDerivFail` | `0xF001`..`0xF004` | Native NVS Sec `esp_err_t` (`is_nvs_sec_error(err) == true`) |

`PsaError` satisfies `idf_cpp::core::DomainErrorConvertible` and is intentionally **not** convertible to `bool`. Convert `PsaResult<T>` / `PsaStatus` into `idf_cpp::core::Result<T>` / `idf_cpp::core::Status` cleanly via `to_idf_result(...)` or `err.to_error()`.

---

## 6. Idiomatic C++26 Usage Recipes

### 6.1 AES-128-GCM Authenticated Encryption & Multi-Part `AeadOperation`
```cpp
#include "idf_cpp/sec/sec.hpp"

idf_cpp::sec::PsaStatus encrypt_packet(std::span<const std::byte> aad,
                                   std::span<const std::byte> plaintext) noexcept {
    using namespace idf_cpp::sec;

    KeyAttributes attrs;
    attrs.set_lifetime(KeyLifetime::volatile_local())
        .set_type(KeyType::aes())
        .set_bits(128U)
        .set_usage(KeyUsage::Encrypt | KeyUsage::Decrypt)
        .set_algorithm(AeadAlg::gcm());

    auto key = PsaKeyHandle::generate(attrs);
    if (!key) {
        return std::unexpected{key.error()};
    }

    auto op = AeadOperation::start_encrypt(key->view(), AeadAlg::gcm());
    if (!op) {
        return std::unexpected{op.error()};
    }

    std::array<std::byte, sizes::aead_nonce_length(KeyType::aes(), AeadAlg::gcm())> nonce{};
    if (auto nlen = op->generate_nonce(nonce); !nlen) {
        return std::unexpected{nlen.error()};
    }
    if (auto st = op->update_ad(aad); !st) {
        return st;
    }

    std::array<std::byte, 128U> ct_buf{};
    auto chunk = op->update(plaintext, ct_buf);
    if (!chunk) {
        return std::unexpected{chunk.error()};
    }

    std::array<std::byte, sizes::kAeadTagMaxSize> tag{};
    auto tail = op->finish(std::span{ct_buf}.subspan(*chunk), tag);
    if (!tail) {
        return std::unexpected{tail.error()};
    }
    const std::size_t total_ct = *chunk + tail->ciphertext_length;
    (void)total_ct;
    return {};
}
```

### 6.2 Combined ECDH + HKDF Key Derivation (`KeyDerivation`)
```cpp
#include "idf_cpp/sec/sec.hpp"

idf_cpp::sec::PsaResult<idf_cpp::sec::PsaKeyHandle> derive_session_aes_key(
    idf_cpp::sec::PsaKeyView local_ecdh_priv,
    std::span<const std::byte> peer_public_point,
    std::span<const std::byte> salt,
    std::span<const std::byte> info) noexcept {
    using namespace idf_cpp::sec;

    const auto alg = KeyAgreementAlg::with_kdf(
        KeyAgreementAlg::ecdh(), KdfAlg::hkdf(HashAlg::Sha256));

    auto kdf = KeyDerivation::start(alg);
    if (!kdf) {
        return std::unexpected{kdf.error()};
    }
    if (!salt.empty()) {
        if (auto st = kdf->input_bytes(KdfStep::Salt, salt); !st) {
            return std::unexpected{st.error()};
        }
    }
    if (auto st = kdf->key_agreement(KdfStep::Secret, local_ecdh_priv, peer_public_point); !st) {
        return std::unexpected{st.error()};
    }
    if (auto st = kdf->input_bytes(KdfStep::Info, info); !st) {
        return std::unexpected{st.error()};
    }

    KeyAttributes out_attrs;
    out_attrs.set_lifetime(KeyLifetime::volatile_local())
        .set_type(KeyType::aes())
        .set_bits(256U)
        .set_usage(KeyUsage::Encrypt | KeyUsage::Decrypt)
        .set_algorithm(AeadAlg::gcm());

    return kdf->output_key(out_attrs);
}
```

### 6.3 Persistent PSA Key Across Scopes (`release()`, `purge()`, `destroy()`)
```cpp
#include "idf_cpp/sec/sec.hpp"

idf_cpp::sec::PsaStatus manage_persistent_key() noexcept {
    using namespace idf_cpp::sec;
    constexpr KeyId kAppKeyId = KeyId::user(0x00001001U);

    {
        KeyAttributes attrs;
        attrs.set_id(kAppKeyId)
            .set_lifetime(KeyLifetime::persistent_local())
            .set_type(KeyType::ecc_key_pair(EccFamily::SecpR1))
            .set_bits(256U)
            .set_usage(KeyUsage::SignHash)
            .set_algorithm(AsymmetricSigAlg::ecdsa(HashAlg::Sha256));

        auto generated = PsaKeyHandle::generate(attrs);
        if (!generated) {
            return std::unexpected{generated.error()};
        }
        // Preserve in NVS/ITS storage instead of destroying on scope exit.
        const KeyId retained = generated->release();
        (void)retained;
    }

    // Reload non-owning reference, evict cached RAM copy, then delete permanently.
    const PsaKeyView persistent = PsaKeyView::persistent(kAppKeyId);
    if (auto st = persistent.purge(); !st) {
        return st;
    }
    return PsaKeyHandle::adopt(kAppKeyId).destroy();
}
```

### 6.4 Cross-Chip Polyfill #6 (`MacEngine` & `Signer` Across `S0` + `S1`)
```cpp
#include "idf_cpp/sec/sec.hpp"

template <bool HasHwHmac = idf_cpp::sec::kHasHmacHardware>
idf_cpp::core::Result<std::size_t> compute_device_mac(
    std::span<const std::byte> msg,
    std::span<const std::byte> sw_fallback_secret,
    std::span<std::byte> out_mac) noexcept {
    using namespace idf_cpp::sec;

    core::Result<MacEngine> engine = [&]() {
        if constexpr (HasHwHmac) {
            return MacEngine::from_efuse<HasHwHmac>(EfuseHmacKeyBlock::Key0);
        } else {
            return MacEngine::from_raw_hmac_sha256(sw_fallback_secret);
        }
    }();
    if (!engine) {
        return std::unexpected{engine.error()};
    }
    return engine->compute(msg, out_mac);
}
```
*GCC 15 Template Note:* When dispatching into `requires(Enabled && kCap)` APIs inside an `if constexpr` branch across `S0` and `S1`, always parameterize the template with the dependent boolean (`from_efuse<HasHwHmac>(...)`) so GCC does not type-check disabled S1 overloads on `S0` (`-Wtemplate-body`).

### 6.5 S1 Provisioned RSA-DS Signing & Async `DsSignSession`
```cpp
#include "idf_cpp/sec/sec.hpp"

template <bool HasDs = idf_cpp::sec::kHasDigSignHardware>
idf_cpp::core::Status run_ds_sign(const idf_cpp::sec::RsaDsEncryptedBlob &blob,
                              std::span<const std::byte> padded_msg_le,
                              std::span<std::byte> out_sig_le) noexcept
    requires(HasDs && idf_cpp::sec::kHasDigSignHardware) {
    using namespace idf_cpp::sec;

    auto ctx = RsaDsDataContext::create<HasDs>(blob, EfuseHmacKeyBlock::Key1);
    if (!ctx) {
        return std::unexpected{ctx.error()};
    }

    auto session = DsSignSession::start<HasDs>(*ctx, padded_msg_le);
    if (!session) {
        return std::unexpected{session.error()};
    }
    while (session->is_busy()) {
        // Yield or perform useful non-DS work between polls.
    }
    return session->finish(out_sig_le);
}
```

### 6.6 NVS Encryption Scheme Registration (`NvsSecScheme`)
```cpp
#include "idf_cpp/sec/sec.hpp"

idf_cpp::core::Status init_nvs_keys_with_flash_enc() noexcept {
    using namespace idf_cpp::sec;

    auto scheme = NvsSecScheme::register_flash_enc();
    if (!scheme) {
        return std::unexpected{scheme.error()};
    }
    auto keys = scheme->read_security_cfg();
    if (!keys) {
        keys = scheme->generate_keys();
    }
    if (!keys) {
        return std::unexpected{keys.error()};
    }
    // `keys` (`ZeroizedArray<32, uint8_t>` eky/tky) scrubs automatically on return,
    // and `~NvsSecScheme()` deregisters the security scheme once out of scope.
    return {};
}
```
