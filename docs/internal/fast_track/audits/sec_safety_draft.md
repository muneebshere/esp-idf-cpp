# `idf_cpp_sec` — Tier-1 Blind C++26 Safety & Architecture Design Draft (Chunk `C10A`, Seam #5)

- **Status:** Tier-1 Blind Leg-2 Design Draft (**Pending Independent Neon Arbiter Review — DO NOT create `components/idf_cpp_sec/` until locked**)
- **Fast-Track Wave:** Stage 1B / Wave 1B.1 (`ADR-015`, Seam #5)
- **Target Component:** `components/idf_cpp_sec/` (`namespace idf_cpp::sec`)
- **Active Target Scope (`ADR-008`):** Cumulative Level S1 (`esp32` [`S0`], `esp32s2` [`S1`], `esp32s3` [`S1`])
- **Authoritative Blind Inputs Audited:**
  - `docs/fast_track/inputs/sec_leg2_surface.json` (`7` active headers / `785` LOC + `11` Layer C headers / `11,980` LOC = `18` in-scope headers / `12,765` LOC)
  - `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md` (§1.3 `C10A`/`C10B` split, §2 rows 3–9 & 11–14, §3 `AUD-L3L4-002`, `AUD-L3L4-007`, `AUD-L3L4-008`)
  - `AGENTS.md`, `docs/DECISIONS.md` (`ADR-003`, `ADR-008`, `ADR-009` Polyfill #6, `ADR-010`, `ADR-015`), `docs/phase1/01_CPP_CORE_CHARTER.md`
  - Raw ESP-IDF `v6.1` (`${IDF_PATH}`) headers, Kconfigs, CMake files, `soc_caps.h` (`esp32`, `esp32s2`, `esp32s3`), and `.rst` reference docs (`hmac.rst`, `ds.rst`, `mbedtls.rst`, `random.rst`, `nvs_encryption.rst`)
- **Clean-Room Quarantine Attestation:** Zero reads of `docs/fast_track/audits/sec_completeness.md`, `docs/fast_track/ledgers/*`, or any `test_apps/` files.

---

## 1. Executive Summary & Raw C Hazards Eliminated

`idf_cpp_sec` (`namespace idf_cpp::sec`) delivers the **Layer-1 Cryptographic, Key-Management, Zeroization, Hardware Security, and Cross-Chip Polyfill #6** foundation for `esp-idf-cpp`. It isolates 12,765 LOC of raw TF-PSA-Crypto, MbedTLS utility, ESP-Security peripheral, NVS security provider, and bootloader entropy C headers behind clean, `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror` C++26 RAII interfaces, bridging S0 (`esp32`) and S1 (`esp32s2`, `esp32s3`) targets uniformly.

### 1.1 Twelve Raw C Hazards Eliminated

| ID | Raw C Source & Symptom | C++26 Elimination Strategy in `idf_cpp_sec` |
|---|---|---|
| **SEC-HZ-01** (`AUD-L3L4-002`) | **Global PSA Keystore Wipe (`mbedtls_psa_crypto_free()`):** Calling `mbedtls_psa_crypto_free()` tears down the process-wide PSA key-slot table and ITS cache, silently destroying concurrent Wi-Fi, TLS, Provisioning, and NimBLE keys, and is explicitly non-thread-safe. | **Zero `mbedtls_psa_crypto_free()` calls anywhere in the component.** Provide strictly idempotent, non-destructive `ensure_psa_initialized()` wrapping `psa_crypto_init()` (ESP-IDF also auto-initializes PSA via `ESP_SYSTEM_INIT_FN(mbedtls_psa_crypto_init_fn, SECONDARY, BIT(0), 104)`). |
| **SEC-HZ-02** | **S0 Hard `#error` Trap in `esp_hmac.h` & `esp_ds.h`:** `components/esp_security/include/esp_hmac.h:14` issues `#error` whenever `!SOC_HMAC_SUPPORTED`, and `esp_ds.h:10` unconditionally `#include "esp_hmac.h"` *before* its `#ifdef SOC_DIG_SIGN_SUPPORTED` guard. Including either header on `esp32` (`S0`) fails compilation immediately. | Isolate `esp_hmac.h`, `esp_ds.h`, `esp_ds_err.h`, and `hal/hmac_types.h` strictly inside `src/*.cpp` gated by `#if SOC_HMAC_SUPPORTED` / `#if SOC_DIG_SIGN_SUPPORTED`. Public `.hpp` headers define pure C++26 types (`EfuseHmacKeyBlock`, `RsaDsKeyLength`) validated via `static_assert` in `.cpp` on S1. |
| **SEC-HZ-03** | **`esp_ds_err.h` Missing `#include "esp_err.h"`:** `esp_ds_err.h` expands `ESP_ERR_HW_CRYPTO_BASE` without including `esp_err.h`, breaking standalone inclusion. | Never exposed publicly; included in `src/*.cpp` strictly after `esp_err.h`, with C++ error constants/predicates mapped through `idf_cpp::core::Error`. |
| **SEC-HZ-04** | **`esp_crypto_periph_clk.h` Link-Time Unimplemented Prototypes & S1 `esp32s2`-Only Crypto DMA Lock:** `esp_crypto_periph_clk.h` declares all 8 `esp_crypto_*_enable_periph_clk(bool)` functions unconditionally, even though `esp_crypto_periph_clk.c` compiles out `ecc`, `ecdsa`, and `key_mgr` on `esp32`/`esp32s2`/`esp32s3` (link-time `undefined reference`). Meanwhile, `esp_crypto_lock.h` declares `esp_crypto_dma_lock_acquire/release()` only under `SOC_SHA_CRYPTO_DMA \|\| SOC_AES_CRYPTO_DMA` (`esp32s2` only; `esp32` has none and `esp32s3` uses GDMA without `SOC_*_CRYPTO_DMA`). | Gate every lock guard and peripheral clock guard in `entropy_and_locks.hpp` via C++26 `requires` constraints against `idf_cpp::sec::config` SoC capabilities (`kHasAes`, `kHasSha`, `kHasMpi`, `kHasHmacHardware`, `kHasDigSignHardware`, `kHasCryptoDma`, `kHasEcc`, `kHasEcdsa`, `kHasKeyManager`). Unsupported targets fail cleanly at compile time instead of linker time. |
| **SEC-HZ-05** | **`psa/crypto.h` / `crypto_struct.h` Macro, C99 Initializer & ABI Leakage:** Including `psa/crypto.h` pulls ~12,000 LOC (`crypto_struct.h`, `crypto_driver_contexts_*.h`, `crypto_extra.h`, `mbedtls/esp_config.h`, `esp_mem.h`, and `esp_ds.h` + `rom/digital_signature.h` when `ESP_RSA_DS_DRIVER_ENABLED` is enabled), thousands of `PSA_*`/`MBEDTLS_*` macros, and C99 `{ 0, { 0 } }` union aggregate initializers (`PSA_*_OPERATION_INIT`). | Keep `psa/crypto*.h` and `mbedtls/*.h` **100% private inside `src/*.cpp`** (`PRIV_REQUIRES mbedtls`). Public `.hpp` headers expose clean C++26 strong types (`PsaError`, `KeyUsage`, `KeyType`, `Algorithm`, `HashAlg`, etc.) and ABI-checked opaque wrappers with zero macro leakage and zero C headers exposed to consumers. |
| **SEC-HZ-06** | **PSA Multi-Part Operation Leaks, Double-Abort & Relocation UB (PSA Spec §4.1.2):** Forgetting `psa_*_abort()` leaks heap-backed driver state (`esp_aes_operation_t::esp_aes_ctx`, `esp_hmac_transparent_operation_t::opad`, `psa_hkdf_key_derivation_t::info`, `esp_rsa_ds_opaque_sign_hash_operation_t`). Moving raw `psa_*_operation_t` structs by value (`memcpy`) while active violates PSA §4.1.2 (and risks 432–560 B FreeRTOS task stack bloat for AEAD/KDF). | Wrap `HashOperation`, `MacOperation`, `CipherOperation`, `AeadOperation`, and `KeyDerivation` as move-only RAII owners using **heap-pinned Pimpl state** (`new (std::nothrow)` -> `Error`/`PsaError::insufficient_memory()` on `setup()`, 4-byte stack handle, stable `psa_*_operation_t *` address across `std::move`, automatic `psa_*_abort()` + `delete` in destructor, reset on `finish`/`verify`/move). (See Section 7 Question 1 for inline opaque buffer alternative.) |
| **SEC-HZ-07** | **TF-PSA-Crypto Persistent Key Destruction Hazard (`psa_destroy_key` vs `psa_purge_key`):** TF-PSA-Crypto 1.x / MbedTLS 4 has **no** `psa_open_key()` / `psa_close_key()` (`crypto.h:437, 582` provide only `psa_purge_key()` and `psa_destroy_key()`). Calling `psa_destroy_key()` on a persistent key permanently deletes it from NVS/ITS storage! | Separate **owning** `PsaKeyHandle` (destroys key via `psa_destroy_key()` in `~PsaKeyHandle()`, offers `.release()` returning `KeyId` to detach persistent keys safely without erasing NVS/ITS, `.destroy()` for checked erasure, and `.purge()` for RAM cache eviction) from **non-owning** trivially copyable `PsaKeyView` (taken by all crypto operations and `PsaKeyView::persistent(KeyId)`). |
| **SEC-HZ-08** | **Volatile RSA-DS Opaque Key Dangling Pointers & DS Hardware Lock Deadlock:** `psa_crypto_driver_esp_rsa_ds_contexts.h:42-45` documents that `PSA_KEY_LIFETIME_ESP_RSA_DS_VOLATILE` stores **raw pointers** to `esp_ds_data_ctx_t` and `esp_ds_data_t` (which must outlive `psa_destroy_key()`). Separately, `esp_ds_start_sign()` locks `DS`+`HMAC`+`SHA`+`AES`+`MPI` until `esp_ds_finish_sign()` is called; early returns deadlock all hardware crypto peripherals. | `PsaKeyHandle` stores an internal `std::shared_ptr<const void> volatile_pin_` that pins `esp_ds_data_ctx_t` (and optional `std::shared_ptr<const RsaDsEncryptedBlob>`) and **guarantees `psa_destroy_key()` executes BEFORE `volatile_pin_.reset()`**. `DsSignSession` wraps `esp_ds_start_sign()` / `esp_ds_finish_sign()` as move-only RAII that drains & releases hardware locks on early drop. |
| **SEC-HZ-09** | **ESP-HMAC Opaque Driver One-Shot State Trap (`PSA_ERROR_BAD_STATE`) & Plaintext RSA Key Residue:** `hmac.rst:254` documents that S1 hardware HMAC opaque keys reject >1 non-empty `psa_mac_update()` with `PSA_ERROR_BAD_STATE`. Meanwhile, `esp_ds_p_data_t` (`1,544` B) holds plaintext RSA private exponent `Y` in RAM with no teardown wipe. | Expose `MacEngine::supports_multipart()` (and compile-time `EfuseMacBackend::kSupportsMultipart = false`), routing S1 hardware eFuse HMAC through safe single-shot compute. `RsaDsPlaintextParams` automatically calls `zeroize()` on its entire structure in `~RsaDsPlaintextParams()` and move-from. |
| **SEC-HZ-10** (`AUD-L3L4-007`) | **Dead-Store Elimination of `memset`, Heap Residue on Reallocation & `-fno-exceptions` `std::vector` Abort:** Compilers eliminate plain `memset` / `std::fill` before destructor exit; standard `std::vector` leaks old key bytes on capacity growth and aborts (`__throw_bad_alloc`) on OOM under `-fno-exceptions`. | `zeroize()` wraps `mbedtls_platform_zeroize()`. `ZeroizedArray<N, T>` wipes on clear/move/drop (`copy` deleted). `ZeroizedVector<T>` is a custom non-throwing container (`new (std::nothrow)` -> `Result`/`Status` with `Error::no_mem()`) that wipes every byte on resize shrink, reallocation before free, move-from, clear, and destruction. `ZeroizingAllocator<T>` is also provided. |
| **SEC-HZ-11** (`AUD-L3L4-008`) | **`mbedtls_ct_memcmp` Non-NULL Precondition & Timing Side-Channels:** `std::memcmp` / `std::ranges::equal` short-circuit on mismatch (timing side-channel), while `mbedtls_ct_memcmp(a, b, n)` requires non-NULL `a` and `b` even though empty `std::span` can have `data() == nullptr`. | `constant_time_equal()` checks `lhs.size() != rhs.size()` -> `false`, then `if (lhs.empty()) return true;`, and invokes `mbedtls_ct_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0` with non-NULL spans. |
| **SEC-HZ-12** | **`bootloader_random` RF/ADC Conflict + `nvs_sec_provider` Kconfig Link Traps & Heap-Freeing Deregister:** `bootloader_random_enable()` hijacks SAR ADC (breaking Wi-Fi/BT RF, ADC, and ESP32 I2S) and `bootloader_random_disable()` is unrefcounted. In `nvs_sec_provider`, `nvs_sec_provider.c` compiles 0 SRCS when `CONFIG_NVS_SEC_KEY_PROTECT_NONE` / `!CONFIG_NVS_ENCRYPTION`, and `nvs_sec_provider_register_flash_enc` compiles out unless `CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC=y`, while `nvs_sec_provider_deregister` frees `nvs_sec_scheme_t *` and clears the global scheme. | `BootloaderRandomEntropyGuard` enforces move-only RAII + process-wide atomic refcount around `bootloader_random_enable/disable()` and documents hardware conflict preconditions. `NvsSecScheme` wraps `nvs_sec_scheme_t *` in move-only RAII (zero double-free), exposes Kconfig-safe `register_hmac()` / `register_flash_enc()` returning `Error::not_supported()` (or `requires`) when compiled out, and uses `ZeroizedArray<32>` inside `NvsSecKeys`. |

---

### 1.2 Complete `sec_leg2_surface.json` Header Accounting Matrix (18 / 18 Headers Mapped)

| # | ESP-IDF v6.1 Header | LOC | Class (`sec_leg2_surface`) | C++26 Target Header | Exposed Surface / Exclusion Policy | S0 (`esp32`) | S1 (`s2`/`s3`) |
|---|---|---|---|---|---|---|---|
| 1 | `bootloader_support/.../bootloader_random.h` | 60 | Active | `entropy_and_locks.hpp` | `BootloaderRandomEntropyGuard`, `bootloader_fill_random()` | HIL-ready | Compile |
| 2 | `esp_security/.../esp_crypto_lock.h` | 141 | Active | `entropy_and_locks.hpp` | `CryptoShaAesLockGuard`, `CryptoMpiLockGuard`, `CryptoHmacLockGuard` (S1), `CryptoDsLockGuard` (S1), `CryptoDmaLockGuard` (`esp32s2` only) | Partial (`ShaAes`, `Mpi`) | Full (+`Dma` on S2) |
| 3 | `esp_security/.../esp_crypto_periph_clk.h` | 72 | Active | `entropy_and_locks.hpp` | `CryptoAesClockGuard`, `CryptoShaClockGuard`, `CryptoMpiClockGuard`, `CryptoHmacClockGuard` (S1), `CryptoDsClockGuard` (S1) | Partial (`Aes`, `Sha`, `Mpi`) | Full |
| 4 | `esp_security/.../esp_ds.h` | 289 | Active | `polyfill.hpp` | `RsaDsKeyLength`, `RsaDsEncryptKeyType`, `RsaDsPlaintextParams`, `RsaDsEncryptedBlob`, `DsSignSession`, `ds_sign()`, `ds_encrypt_params()` | `requires(kHasDigSignHardware)` | Compile (`S1`) |
| 5 | `esp_security/.../esp_ds_err.h` | 23 | Active | `error.hpp` | `kErrDsHmacFail`, `kErrDsInvalidKey`, `kErrDsInvalidDigest`, `kErrDsInvalidPadding`, `is_ds_error()` | `S0+S1` constants | Compile (`S1`) |
| 6 | `esp_security/.../esp_hmac.h` | 82 | Active | `polyfill.hpp` | `EfuseHmacKeyBlock`, `hmac_calculate_efuse()`, `hmac_jtag_enable()`, `hmac_jtag_disable()` | `requires(kHasHmacHardware)` | Compile (`S1`) |
| 7 | `nvs_sec_provider/.../nvs_sec_provider.h` | 118 | Active | `nvs_sec.hpp` | `NvsSecKeys`, `NvsSecFlashEncConfig`, `NvsSecHmacConfig`, `NvsSecScheme`, `kErrNvsSecHmac*` (`error.hpp`) | `FlashEnc` scheme (Kconfig) | `FlashEnc` + `Hmac` scheme |
| 8 | `mbedtls/.../mbedtls/constant_time.h` | 36 | Include-Micro | `zeroize.hpp` | `constant_time_equal()` (`std::span<const std::byte>`, `uint8_t`, `std::string_view`) | `S0+S1` | Compile |
| 9 | `mbedtls/.../mbedtls/platform_util.h` | 197 | Include-Bounded-PSA | `zeroize.hpp` | `zeroize()`, `zeroize_object()`, `ZeroizedArray<N, T>`, `ZeroizedVector<T>`, `ZeroizingAllocator<T>` | `S0+S1` | Compile |
| 10 | `mbedtls/.../psa/crypto.h` | 5999 | Include-Bounded-PSA | `crypto_ops.hpp` | `ensure_psa_initialized()`, `PsaKeyHandle`, `PsaKeyView`, 5 multi-part ops, `random_bytes`, `hash_*`, `mac_*`, `cipher_*`, `aead_*`, `sign_hash`, `verify_hash`, `key_agreement` (excludes PAKE/XOF/interruptible `_iop_`) | `S0+S1` | Compile |
| 11 | `mbedtls/.../psa/crypto_sizes.h` | 1301 | Include-Bounded-PSA | `types.hpp` (`namespace sizes`) | `constexpr` buffer-sizing helpers (`bits_to_bytes`, `hash_length`, `mac_length`, `cipher_encrypt_output_size`, `aead_encrypt_output_size`, `export_public_key_output_size`, `sign_output_size`, bounds) | `S0+S1` | Compile |
| 12 | `mbedtls/.../psa/crypto_struct.h` | 638 | Include-Bounded-PSA | `crypto_ops.hpp` + `src/*.cpp` | Backing for `KeyAttributes` (inline 48 B aligned buffer) and 5 heap-pinned multi-part operation classes | `S0+S1` | Compile |
| 13 | `mbedtls/.../psa/crypto_types.h` | 466 | Include-Bounded-PSA | `error.hpp`, `types.hpp` | `PsaError`, `KeyId`, `KeyType`, `Algorithm`, `KeyLifetime`, `EccFamily`, `DhFamily` | `S0+S1` | Compile |
| 14 | `mbedtls/.../psa/crypto_values.h` | 2827 | Include-Bounded-PSA | `error.hpp`, `types.hpp` | `PsaCode`, `KeyUsage` (`Flags`), `KeyPersistence`, `KeyLocation`, `HashAlg`, `MacAlg`, `CipherAlg`, `AeadAlg`, `KeyAgreementAlg`, `AsymmetricSigAlg`, `AsymmetricEncAlg`, `KdfAlg` | `S0+S1` | Compile |
| 15 | `mbedtls/port/psa_driver/.../psa_crypto_driver_esp_hmac_opaque.h` | 106 | Include-Opt1 | `types.hpp`, `polyfill.hpp` | `KeyLocation::EspHmacOpaque`, `KeyLifetime::esp_hmac_*()`, `MacEngine` / `EfuseMacBackend` S1 integration | `requires` / fallback | Compile (`S1`) |
| 16 | `mbedtls/port/psa_driver/.../psa_crypto_driver_esp_hmac_opaque_contexts.h` | 50 | Include-Opt1 | `polyfill.hpp` | `EfuseHmacKeyRef`, `kEspHmacResultBytes` (`32`), `import_efuse_hmac_key()` | `requires(kHasHmacHardware)` | Compile (`S1`) |
| 17 | `mbedtls/port/psa_driver/.../psa_crypto_driver_esp_rsa_ds.h` | 281 | Include-Opt1 | `types.hpp`, `polyfill.hpp` | `KeyLocation::EspRsaDsOpaque`, `KeyLifetime::esp_rsa_ds_*()`, `RsaDsSignerOptions`, `set_rsa_ds_session_timeout()`, `Signer`; excludes `esp_rsa_ds_{format,parse}_persistent_key_buffer` (`AUD-L3L4-008`) | `requires` / fallback | Compile (`S1` + Kconfig) |
| 18 | `mbedtls/port/psa_driver/.../psa_crypto_driver_esp_rsa_ds_contexts.h` | 79 | Include-Opt1 | `polyfill.hpp` | `RsaDsPadding`, `RsaDsDataContext`, `RsaDsOpaqueKeyRef`, `import_rsa_ds_volatile_key()`, `import_rsa_ds_persistent_key()` | `requires(kHasDigSignHardware)` | Compile (`S1` + Kconfig) |

---

## 2. Component Dependencies, CMake Build, & S0/S1 Target Gating

### 2.1 Proposed `components/idf_cpp_sec/CMakeLists.txt`

Per ESP-IDF Pass-1 early component expansion rules (verified in `idf_cpp_nimble/CMakeLists.txt`), `REQUIRES` and `PRIV_REQUIRES` are evaluated **before** `sdkconfig` `CONFIG_*` variables are loaded. Never place `if(CONFIG_...)` around `REQUIRES`/`PRIV_REQUIRES`. All six underlying ESP-IDF dependencies exist unconditionally in the component tree across `esp32`, `esp32s2`, and `esp32s3` (`nvs_sec_provider` gracefully compiles 0 `SRCS` when NVS encryption is off or `CONFIG_NVS_SEC_KEY_PROTECT_NONE=y`).

```cmake
# Note: ESP-IDF evaluates REQUIRES/PRIV_REQUIRES during Pass-1 early expansion
# before sdkconfig CONFIG_* variables exist. All PRIV_REQUIRES targets exist on
# esp32, esp32s2, and esp32s3 (`nvs_sec_provider` becomes header-only when disabled).
idf_component_register(
    SRCS
        "src/sec_error.cpp"
        "src/sec_zeroize.cpp"
        "src/sec_ops.cpp"
        "src/sec_entropy_and_locks.cpp"
        "src/sec_nvs.cpp"
        "src/sec_polyfill.cpp"
    INCLUDE_DIRS "include"
    REQUIRES
        idf_cpp_core
        soc
    PRIV_REQUIRES
        mbedtls
        esp_security
        nvs_flash
        nvs_sec_provider
        bootloader_support
        esp_partition
)

# Re-assert strict warnings after ESP-IDF's global -Wno-* relaxations (ADR-013).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
```

> **Note on `PRIV_REQUIRES` Hygiene:** Moving `mbedtls`, `esp_security`, `nvs_flash`, `nvs_sec_provider`, `bootloader_support`, and `esp_partition` into `PRIV_REQUIRES` ensures that downstream consumers (e.g., `idf_cpp_prov`, `idf_cpp_wifi`, user apps) never inherit TF-PSA-Crypto macros, `esp_hmac.h` S0 `#error` traps, or `nvs_sec_provider.h` C99 macros from `#include "idf_cpp/sec/sec.hpp"`. `REQUIRES` contains **only** `idf_cpp_core` and `soc` (needed by `idf_cpp/sec/config.hpp` for `soc/soc_caps.h` IWYU compliance).

### 2.2 Umbrella & Documentation Integration Plan (Deferred Until Arbiter Lock)

- `components/idf_cpp/CMakeLists.txt`: Add `idf_cpp_sec` to `REQUIRES` upon Stage 1B Wave 1B.1 completion.
- `components/idf_cpp/include/idf_cpp/idf_cpp.hpp`: Add `#include "idf_cpp/sec/sec.hpp" // IWYU pragma: export`.
- `docs/api/sec.md`: Author 100% self-contained Tier-B domain documentation (PSA key lifecycle, S0/S1 Polyfill #6 backend guide, `bootloader_random` RF/ADC conflict table, NVS encryption scheme guide, `CONFIG_*` table, recipes).

### 2.3 S0 / S1 / Kconfig Capability & Link-Completeness Matrix

Every symbol in `idf_cpp_sec` keeps unified verification (`main/`) **100% link-complete** on `esp32`, `esp32s2`, and `esp32s3` under default AND hardened `sdkconfig` combinations:

| Capability / API Surface | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Kconfig Interaction & Compile/Link Guard |
|---|---|---|---|---|
| `ensure_psa_initialized`, `KeyAttributes`, `PsaKeyHandle` (volatile), 5 multi-part ops, one-shot PSA, `zeroize`, `constant_time_equal` | Enabled (`HIL-verified [S0]` target) | Enabled (`Compile-verified [S1]`) | Enabled (`Compile-verified [S1]`) | Always linkable via `mbedtls` (`tfpsacrypto`). |
| Persistent PSA keys (`KeyLifetime::persistent_local`, `esp_hmac_persistent`, `esp_rsa_ds_persistent`) | Kconfig-gated | Kconfig-gated | Kconfig-gated | Requires `CONFIG_MBEDTLS_PSA_CRYPTO_STORAGE_C` (`ESP_PSA_ITS_AVAILABLE` auto-defined by `mbedtls` when `nvs_flash` is linked). Returns `PsaCode::NotSupported` if disabled. |
| `BootloaderRandomEntropyGuard`, `bootloader_fill_random()` | Enabled | Enabled | Enabled | Always linkable (`bootloader_support`). ESP32 additionally conflicts with I2S (`random.rst:87`). |
| `CryptoShaAesLockGuard`, `CryptoMpiLockGuard`, `CryptoAes/Sha/MpiClockGuard` | Enabled (`SOC_*_SUPPORTED=1`) | Enabled (`SOC_*_SUPPORTED=1`) | Enabled (`SOC_*_SUPPORTED=1`) | Compiled unconditionally across S0+S1. |
| `CryptoDmaLockGuard` (`esp_crypto_dma_lock_*`) | Disabled (`requires(kHasCryptoDma) == false`) | **Enabled** (`SOC_SHA_CRYPTO_DMA=1`, `SOC_AES_CRYPTO_DMA=1`) | Disabled (`requires(kHasCryptoDma) == false`; GDMA) | Strictly S2-only among S0+S1; compile-time `requires` eliminates `esp32`/`esp32s3` link errors. |
| `CryptoHmacLockGuard`, `CryptoHmacClockGuard`, `hmac_*_efuse()`, `EfuseMacBackend`, eFuse `MacEngine` | Disabled (`requires(kHasHmacHardware) == false`; `MacEngine` falls back to PSA) | **Enabled** (`SOC_HMAC_SUPPORTED=1`) | **Enabled** (`SOC_HMAC_SUPPORTED=1`) | `esp_hmac.h` & `psa_crypto_driver_esp_hmac_opaque.h` isolated in `#if SOC_HMAC_SUPPORTED` inside `.cpp`. |
| `CryptoDsLockGuard`, `CryptoDsClockGuard`, `ds_sign()`, `DsSignSession`, `RsaDsSignerBackend` (direct `esp_ds_sign`) | Disabled (`requires(kHasDigSignHardware) == false`; `Signer` uses PSA) | **Enabled** (`SOC_DIG_SIGN_SUPPORTED=1`) | **Enabled** (`SOC_DIG_SIGN_SUPPORTED=1`) | `esp_ds.h` isolated in `#if SOC_DIG_SIGN_SUPPORTED` inside `.cpp`. Works even when `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL=n`! |
| PSA RSA-DS opaque driver (`import_rsa_ds_*`, `set_rsa_ds_session_timeout()`, opaque `Signer`) | Disabled | Kconfig-gated (`kHasPsaRsaDsDriver`) | Kconfig-gated (`kHasPsaRsaDsDriver`) | `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL` defaults to `n` in IDF `v6.1`. Isolated inside `#if defined(ESP_RSA_DS_DRIVER_ENABLED)` in `.cpp`; runtime helper returns `NotSupported` when `n`. |
| `NvsSecScheme::register_flash_enc()` | Kconfig-gated (`kHasNvsSecFlashEnc`) | Kconfig-gated (`kHasNvsSecFlashEnc`) | Kconfig-gated (`kHasNvsSecFlashEnc`) | `nvs_sec_provider.c:28` wraps `nvs_sec_provider_register_flash_enc` in `#if CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC`! Returns `Error::not_supported()` in `.cpp` when that Kconfig is `n`. |
| `NvsSecScheme::register_hmac()` | Disabled (`requires(kHasHmacHardware)`) | Kconfig-gated (`kHasNvsSecHmac`) | Kconfig-gated (`kHasNvsSecHmac`) | `nvs_sec_provider.c:232` compiles inside `#if SOC_HMAC_SUPPORTED` whenever `NOT CONFIG_NVS_SEC_KEY_PROTECT_NONE`. Returns `Error::not_supported()` when `!CONFIG_NVS_ENCRYPTION \|\| CONFIG_NVS_SEC_KEY_PROTECT_NONE`. |

---

## 3. File & Header Topology + C Macro Isolation Strategy

### 3.1 Proposed Component Layout

```text
components/idf_cpp_sec/
├── CMakeLists.txt
├── include/
│   └── idf/
│       └── sec/
│           ├── sec.hpp                 # Umbrella header (IWYU pragma: export)
│           ├── config.hpp              # Build-time SoC & Kconfig capability constants/concepts
│           ├── error.hpp               # PsaCode, PsaError (DomainErrorConvertible), DS & NVS-sec errors
│           ├── zeroize.hpp             # zeroize, constant_time_equal, ZeroizedArray, ZeroizedVector, ZeroizingAllocator
│           ├── types.hpp               # KeyUsage (Flags), KeyType, KeyLifetime, KeyId, Algorithms, idf_cpp::sec::sizes
│           ├── crypto_ops.hpp          # ensure_psa_initialized, KeyAttributes, PsaKeyHandle/View, 5 ops, one-shot PSA
│           ├── entropy_and_locks.hpp   # BootloaderRandomEntropyGuard, Crypto*LockGuard, Crypto*ClockGuard
│           ├── nvs_sec.hpp             # NvsSecKeys, NvsSecFlashEncConfig, NvsSecHmacConfig, NvsSecScheme
│           └── polyfill.hpp            # Polyfill #6 (MacEngine, Signer, S1 eFuse HMAC & RSA-DS opaque/direct APIs)
└── src/
    ├── sec_error.cpp
    ├── sec_zeroize.cpp
    ├── sec_ops.cpp
    ├── sec_entropy_and_locks.cpp
    ├── sec_nvs.cpp
    └── sec_polyfill.cpp
```

### 3.2 Acyclic Header Include DAG

```text
                sec.hpp  (IWYU umbrella re-exporting all 8 headers below)
                   │
     ┌─────────────┼─────────────┬───────────────────┐
     ▼             ▼             ▼                   ▼
polyfill.hpp   nvs_sec.hpp  entropy_and_locks.hpp  crypto_ops.hpp
  │    │           │   │           │                 │     │
  │    ├───────────┼───┼───────────┼─────────────────┘     │
  │    │           ▼   │           │                       ▼
  │    └──────► zeroize.hpp        │                   types.hpp
  │                │               │                     │   │
  │                │               ▼                     ▼   │
  └────────────────┴──────────► error.hpp ◄──────────────┘   │
                                   │                         │
                                   ▼                         │
                               config.hpp ◄──────────────────┘
                                   │
                                   ▼
                 idf_cpp/core/{export,result,soc_caps}.hpp + soc/soc_caps.h + sdkconfig.h
```

Every edge is strictly downward and acyclic. Zero circular dependencies exist.

### 3.3 Storage & C Isolation Architecture

1. **`KeyAttributes` (Value-Stored Inline Aligned Opaque Buffer — 0 Heap):**
   - Empirically measured via `xtensa-esp32-elf-g++ -std=gnu++26`: `sizeof(psa_key_attributes_t) == 24`, `alignof == 4`.
   - Stored inline inside `KeyAttributes` as `alignas(std::max_align_t) std::array<std::byte, 48> storage_{}` (`48 >= 24`, 2× margin verified by `static_assert` inside `src/sec_ops.cpp`).
   - Constructor and move constructor call placement-new `psa_key_attributes_init()`; destructor and move-assignment call `psa_reset_key_attributes()`. Zero heap allocations; fluent builder methods remain strictly infallible (`KeyAttributes &`).
2. **`HashOperation`, `MacOperation`, `CipherOperation`, `AeadOperation`, `KeyDerivation` (Heap-Pinned Pimpl):**
   - Empirically measured via `xtensa-esp32-elf-g++ -std=gnu++26` on ESP-IDF `v6.1`:
     - Default `esp32` `sdkconfig`: `Hash=116 B (align 4)`, `Mac=108 B (align 4)`, `Cipher=84 B (align 4)`, `Aead=432 B (align 8)`, `KeyDerivation=264 B (align 8)`.
     - Full-builtin (`SHA512`/`SHA3`/`HKDF`/`TLS12_PRF`/`PBKDF2`): `Hash=232 B (align 8)`, `Mac=400 B (align 8)`, `Cipher=84 B (align 4)`, `Aead=432 B (align 8)`, `KeyDerivation=560 B (align 8)`.
   - **Design Choice:** Using a heap-pinned `psa_*_operation_t *` allocated via `new (std::nothrow)` on `start(...)` / `setup(...)` (freed + aborted in `~Op()`):
     - Keeps C++ stack footprint to **4 bytes** per operation (critical on 2–4 KB FreeRTOS task stacks where a 560 B `KeyDerivation` + 432 B `AeadOperation` + buffers would risk stack overflow).
     - Strictly obeys **PSA Cryptography Spec §4.1.2** ("never relocate/copy an active operation struct in memory"): moving `HashOperation` moves only the pointer (`4` bytes).
     - Eliminates `sizeof` fragility if downstream apps enable `PSA_WANT_ALG_SHA3_*`, `MBEDTLS_ECP_RESTARTABLE`, or custom PSA drivers in `sdkconfig`.
     - *(Alternate inline-opaque-buffer trade-off is surfaced explicitly in Section 7 Question 1 for Arbiter ruling.)*
3. **`RsaDsPlaintextParams` & `RsaDsEncryptedBlob`:**
   - Because `ESP_DS_SIGNATURE_MAX_BIT_LEN = 4096` makes `esp_ds_p_data_t` `1,544` B (`Y[128] + M[128] + Rb[128] + M_prime + length`) and `esp_ds_data_t` `1,604` B (`rsa_length + iv[4] + c[1584]`), `RsaDsPlaintextParams` and `RsaDsEncryptedBlob` provide fixed-capacity aligned value types (with explicit doc note on ~1.6 KB footprint for stack awareness) and `RsaDsPlaintextParams` guarantees full `zeroize()` in destructor and move-from.

---

## 4. Exact C++26 Public API Contracts

All declarations strictly conform to Charter §1.2–§2 (`-std=gnu++26 -fno-exceptions -fno-rtti`, `[[nodiscard]]`, `IDF_CPP_EXPORT` preceding `template <...>`, zero `IDF_CPP_EXPORT` inside `namespace detail`, zero `.value()`, zero `<iostream>`/`<format>`, zero `({...})`) and `.clang-tidy` (`CamelCase` types/enums/enumerators/concepts, `lower_case` functions/params/public fields, `lower_case_` private fields, `kCamelCase` constants).

### 4.1 `include/idf_cpp/sec/config.hpp`

```cpp
#pragma once

/**
 * @file config.hpp
 * @brief Compile-time SoC and Kconfig security capability traits for idf_cpp::sec.
 *
 * Isolates ESP-IDF soc_caps.h and sdkconfig.h feature checks behind typed
 * constexpr booleans and C++26 concepts across S0 (esp32) and S1 (esp32s2/s3).
 */

#include <cstddef>
#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "sdkconfig.h" // IWYU pragma: keep
#include "soc/soc_caps.h"

namespace idf_cpp::sec {

#if defined(SOC_AES_SUPPORTED) && (SOC_AES_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasAes = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasAes = false;
#endif

#if defined(SOC_SHA_SUPPORTED) && (SOC_SHA_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasSha = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSha = false;
#endif

#if defined(SOC_MPI_SUPPORTED) && (SOC_MPI_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasMpi = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasMpi = false;
#endif

#if (defined(SOC_SHA_CRYPTO_DMA) && (SOC_SHA_CRYPTO_DMA)) || \
    (defined(SOC_AES_CRYPTO_DMA) && (SOC_AES_CRYPTO_DMA))
IDF_CPP_EXPORT inline constexpr bool kHasCryptoDma = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasCryptoDma = false;
#endif

IDF_CPP_EXPORT inline constexpr bool kHasHmacHardware = idf_cpp::soc::caps::kHasHmac;
IDF_CPP_EXPORT inline constexpr bool kHasDigSignHardware = idf_cpp::soc::caps::kHasDigSign;

#if defined(SOC_ECC_SUPPORTED) && (SOC_ECC_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasEcc = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEcc = false;
#endif

#if defined(SOC_ECDSA_SUPPORTED) && (SOC_ECDSA_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasEcdsa = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEcdsa = false;
#endif

#if defined(SOC_KEY_MANAGER_SUPPORTED) && (SOC_KEY_MANAGER_SUPPORTED)
IDF_CPP_EXPORT inline constexpr bool kHasKeyManager = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasKeyManager = false;
#endif

#if defined(CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL) && \
    (CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL)
IDF_CPP_EXPORT inline constexpr bool kHasPsaRsaDsDriver = kHasDigSignHardware;
#else
IDF_CPP_EXPORT inline constexpr bool kHasPsaRsaDsDriver = false;
#endif

IDF_CPP_EXPORT inline constexpr bool kHasPsaHmacOpaqueDriver = kHasHmacHardware;

#if defined(CONFIG_MBEDTLS_PSA_CRYPTO_STORAGE_C) && \
    (CONFIG_MBEDTLS_PSA_CRYPTO_STORAGE_C)
IDF_CPP_EXPORT inline constexpr bool kHasPsaStorage = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasPsaStorage = false;
#endif

#if defined(CONFIG_NVS_ENCRYPTION) && (CONFIG_NVS_ENCRYPTION)
IDF_CPP_EXPORT inline constexpr bool kHasNvsEncryption = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasNvsEncryption = false;
#endif

#if defined(CONFIG_NVS_SEC_KEY_PROTECT_NONE) && (CONFIG_NVS_SEC_KEY_PROTECT_NONE)
IDF_CPP_EXPORT inline constexpr bool kHasNvsSecProvider = false;
#else
IDF_CPP_EXPORT inline constexpr bool kHasNvsSecProvider = kHasNvsEncryption;
#endif

#if defined(CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC) && \
    (CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC)
IDF_CPP_EXPORT inline constexpr bool kHasNvsSecFlashEnc = kHasNvsEncryption;
#else
IDF_CPP_EXPORT inline constexpr bool kHasNvsSecFlashEnc = false;
#endif

IDF_CPP_EXPORT inline constexpr bool kHasNvsSecHmac = kHasHmacHardware && kHasNvsSecProvider;

#if defined(SOC_DS_SIGNATURE_MAX_BIT_LEN)
IDF_CPP_EXPORT inline constexpr std::size_t kDsMaxSignatureBits =
    static_cast<std::size_t>(SOC_DS_SIGNATURE_MAX_BIT_LEN);
#elif defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && defined(SOC_RSA_MAX_BIT_LEN)
IDF_CPP_EXPORT inline constexpr std::size_t kDsMaxSignatureBits =
    static_cast<std::size_t>(SOC_RSA_MAX_BIT_LEN);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kDsMaxSignatureBits = 0U;
#endif

#if defined(SOC_DS_KEY_PARAM_MD_IV_LENGTH)
IDF_CPP_EXPORT inline constexpr std::size_t kDsIvBytes =
    static_cast<std::size_t>(SOC_DS_KEY_PARAM_MD_IV_LENGTH);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kDsIvBytes = 16U;
#endif

/// Total byte size of esp_ds_data_t encrypted parameter field 'c' on S1 (1584 B for 4096-bit RSA).
IDF_CPP_EXPORT inline constexpr std::size_t kDsEncryptedParamBytes =
    (kDsMaxSignatureBits > 0U) ? ((kDsMaxSignatureBits * 3U + 256U + 32U + 32U + 64U) / 8U) : 0U;

IDF_CPP_EXPORT template <bool Cap>
concept SecSupported = Cap;

} // namespace idf_cpp::sec
```

### 4.2 `include/idf_cpp/sec/error.hpp`

```cpp
#pragma once

/**
 * @file error.hpp
 * @brief Non-throwing PSA, Digital Signature, and NVS security error adapters.
 *
 * Implements core::DomainErrorConvertible for PsaError without leaking
 * psa/crypto*.h or esp_ds_err.h into public translation units.
 */

#include <concepts>
#include <cstdint>
#include <expected>
#include <string_view>
#include <type_traits>
#include <utility>

#include "esp_err.h" // IWYU pragma: export
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::sec {

/// Canonical PSA Crypto status codes matching psa/crypto_values.h (verified in .cpp).
IDF_CPP_EXPORT enum class PsaCode : int32_t {
    Ok = 0,
    GenericError = -132,
    NotPermitted = -133,
    NotSupported = -134,
    InvalidArgument = -135,
    InvalidHandle = -136,
    BadState = -137,
    BufferTooSmall = -138,
    AlreadyExists = -139,
    DoesNotExist = -140,
    InsufficientMemory = -141,
    InsufficientStorage = -142,
    InsufficientData = -143,
    ServiceFailure = -144,
    CommunicationFailure = -145,
    StorageFailure = -146,
    HardwareFailure = -147,
    InsufficientEntropy = -148,
    InvalidSignature = -149,
    InvalidPadding = -150,
    CorruptionDetected = -151,
    DataCorrupt = -152,
    DataInvalid = -153,
};

/**
 * @brief Trivially copyable value wrapper over psa_status_t (int32_t).
 *
 * Intentionally omits `operator bool()` to prevent polarity inversion with
 * std::expected<T, PsaError>. Satisfies core::DomainErrorConvertible.
 */
IDF_CPP_EXPORT class [[nodiscard]] PsaError {
public:
    constexpr PsaError() noexcept = default;
    constexpr explicit PsaError(int32_t raw_status) noexcept : code_(raw_status) {}
    constexpr explicit PsaError(PsaCode code) noexcept : code_(std::to_underlying(code)) {}

    [[nodiscard]] static constexpr PsaError ok() noexcept { return PsaError{PsaCode::Ok}; }
    [[nodiscard]] static constexpr PsaError not_supported() noexcept {
        return PsaError{PsaCode::NotSupported};
    }
    [[nodiscard]] static constexpr PsaError invalid_argument() noexcept {
        return PsaError{PsaCode::InvalidArgument};
    }
    [[nodiscard]] static constexpr PsaError bad_state() noexcept {
        return PsaError{PsaCode::BadState};
    }
    [[nodiscard]] static constexpr PsaError buffer_too_small() noexcept {
        return PsaError{PsaCode::BufferTooSmall};
    }
    [[nodiscard]] static constexpr PsaError insufficient_memory() noexcept {
        return PsaError{PsaCode::InsufficientMemory};
    }
    [[nodiscard]] static constexpr PsaError invalid_signature() noexcept {
        return PsaError{PsaCode::InvalidSignature};
    }

    [[nodiscard]] constexpr int32_t raw() const noexcept { return code_; }
    [[nodiscard]] constexpr bool is_ok() const noexcept { return code_ == 0; }
    [[nodiscard]] constexpr bool is_error() const noexcept { return code_ != 0; }

    /// Converts PSA status into idf_cpp::core::Error via canonical domain mapping.
    [[nodiscard]] core::Error to_error() const noexcept;

    /// Static ASCII diagnostic name (e.g., "PSA_ERROR_INVALID_ARGUMENT").
    [[nodiscard]] std::string_view name() const noexcept;

    [[nodiscard]] friend constexpr bool operator==(PsaError, PsaError) noexcept = default;
    [[nodiscard]] friend constexpr bool operator==(PsaError lhs, PsaCode rhs) noexcept {
        return lhs.code_ == std::to_underlying(rhs);
    }

private:
    int32_t code_{0};
};

static_assert(std::is_trivially_copyable_v<PsaError>);
static_assert(core::DomainErrorConvertible<PsaError>);

IDF_CPP_EXPORT template <typename T>
using PsaResult = std::expected<T, PsaError>;

IDF_CPP_EXPORT using PsaStatus = std::expected<void, PsaError>;

/// Converts PsaResult<T> to idf_cpp::core::Result<T> safely via has_value() (never throwing).
IDF_CPP_EXPORT template <typename T>
[[nodiscard]] core::Result<T> to_idf_result(PsaResult<T> &&res) noexcept {
    if (res.has_value()) {
        return std::move(*res);
    }
    return std::unexpected{res.error().to_error()};
}

/// Converts PsaStatus to idf_cpp::core::Status safely via has_value() (never throwing).
IDF_CPP_EXPORT [[nodiscard]] inline core::Status to_idf_status(PsaStatus res) noexcept {
    if (res.has_value()) {
        return {};
    }
    return std::unexpected{res.error().to_error()};
}

/// Hardware DS error codes (ESP_ERR_HW_CRYPTO_BASE = 0xC000; static_assert'd in .cpp).
IDF_CPP_EXPORT inline constexpr esp_err_t kErrDsHmacFail = ESP_ERR_HW_CRYPTO_BASE + 0x1;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrDsInvalidKey = ESP_ERR_HW_CRYPTO_BASE + 0x2;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrDsInvalidDigest = ESP_ERR_HW_CRYPTO_BASE + 0x4;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrDsInvalidPadding = ESP_ERR_HW_CRYPTO_BASE + 0x5;

/// NVS security provider HMAC error codes (ESP_ERR_NVS_SEC_BASE = 0xF000; static_assert'd in .cpp).
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecHmacKeyNotFound = 0xF000 + 0x01;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecHmacKeyBlkUsed = 0xF000 + 0x02;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecHmacKeyGenFailed = 0xF000 + 0x03;
IDF_CPP_EXPORT inline constexpr esp_err_t kErrNvsSecHmacXtsDerivFailed = 0xF000 + 0x04;

[[nodiscard]] IDF_CPP_EXPORT constexpr bool is_ds_error(core::Error err) noexcept {
    const esp_err_t c = err.code();
    return c == kErrDsHmacFail || c == kErrDsInvalidKey ||
           c == kErrDsInvalidDigest || c == kErrDsInvalidPadding;
}

[[nodiscard]] IDF_CPP_EXPORT constexpr bool is_nvs_sec_error(core::Error err) noexcept {
    const esp_err_t c = err.code();
    return c >= kErrNvsSecHmacKeyNotFound && c <= kErrNvsSecHmacXtsDerivFailed;
}

} // namespace idf_cpp::sec
```

### 4.3 `include/idf_cpp/sec/zeroize.hpp`

```cpp
#pragma once

/**
 * @file zeroize.hpp
 * @brief Compiler-barriered secret zeroization and constant-time comparison.
 *
 * Wraps mbedtls_platform_zeroize() and mbedtls_ct_memcmp() without leaking
 * mbedtls headers. Avoids std::vector's -fno-exceptions OOM abort path.
 */

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <new>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::sec {

/// Scrubs mutable byte span using compiler-barriered mbedtls_platform_zeroize(). No-op if empty.
IDF_CPP_EXPORT void zeroize(std::span<std::byte> buf) noexcept;

/// Convenience overload for uint8_t buffers.
IDF_CPP_EXPORT inline void zeroize(std::span<uint8_t> buf) noexcept {
    zeroize(std::as_writable_bytes(buf));
}

/// Scrubs a trivially copyable non-const object in place.
IDF_CPP_EXPORT template <typename T>
    requires(std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
inline void zeroize_object(T &obj) noexcept {
    zeroize(std::as_writable_bytes(std::span<T, 1>{&obj, 1U}));
}

/**
 * @brief Timing-safe comparison of equal-length spans via mbedtls_ct_memcmp().
 *
 * Length mismatch short-circuits immediately (`false`); empty equal-length
 * spans return `true` without invoking mbedtls_ct_memcmp(nullptr, nullptr, 0).
 */
IDF_CPP_EXPORT [[nodiscard]] bool constant_time_equal(std::span<const std::byte> lhs,
                                                  std::span<const std::byte> rhs) noexcept;

IDF_CPP_EXPORT [[nodiscard]] inline bool constant_time_equal(std::span<const uint8_t> lhs,
                                                         std::span<const uint8_t> rhs) noexcept {
    return constant_time_equal(std::as_bytes(lhs), std::as_bytes(rhs));
}

IDF_CPP_EXPORT [[nodiscard]] inline bool constant_time_equal(std::string_view lhs,
                                                         std::string_view rhs) noexcept {
    return constant_time_equal(std::as_bytes(std::span{lhs}), std::as_bytes(std::span{rhs}));
}

/**
 * @brief STL-compatible allocator that scrubs freed memory via zeroize() prior to deallocation.
 */
IDF_CPP_EXPORT template <typename T>
    requires(std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
struct ZeroizingAllocator {
    using value_type = T; // NOLINT(readability-identifier-naming)

    constexpr ZeroizingAllocator() noexcept = default;
    template <typename U>
    constexpr ZeroizingAllocator(const ZeroizingAllocator<U> &) noexcept {}

    [[nodiscard]] T *allocate(std::size_t n) noexcept {
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) {
            return nullptr;
        }
        return static_cast<T *>(::operator new(n * sizeof(T), std::align_val_t{alignof(T)},
                                               std::nothrow));
    }

    void deallocate(T *p, std::size_t n) noexcept {
        if (p != nullptr) {
            zeroize(std::as_writable_bytes(std::span<T>{p, n}));
            ::operator delete(p, std::align_val_t{alignof(T)});
        }
    }

    template <typename U>
    [[nodiscard]] friend constexpr bool operator==(const ZeroizingAllocator &,
                                                   const ZeroizingAllocator<U> &) noexcept {
        return true;
    }
};

/**
 * @brief Fixed-capacity secret buffer wiped automatically on destruction, move-from, or clear().
 *
 * Non-copyable to prevent untracked secret duplication across stack frames.
 */
IDF_CPP_EXPORT template <std::size_t N, typename T = std::byte>
    requires(std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
class ZeroizedArray {
public:
    using value_type = T; // NOLINT(readability-identifier-naming)

    constexpr ZeroizedArray() noexcept = default;

    ZeroizedArray(const ZeroizedArray &) =
        delete("ZeroizedArray is non-copyable to avoid untracked key material copies");
    ZeroizedArray &operator=(const ZeroizedArray &) =
        delete("ZeroizedArray is non-copyable to avoid untracked key material copies");

    ZeroizedArray(ZeroizedArray &&other) noexcept : data_(other.data_) { other.clear(); }

    ZeroizedArray &operator=(ZeroizedArray &&other) noexcept {
        if (this != &other) {
            clear();
            data_ = other.data_;
            other.clear();
        }
        return *this;
    }

    ~ZeroizedArray() noexcept { clear(); }

    void clear() noexcept { zeroize(std::as_writable_bytes(std::span<T, N>{data_})); }

    [[nodiscard]] constexpr std::size_t size() const noexcept { return N; }
    [[nodiscard]] constexpr bool empty() const noexcept { return N == 0U; }

    [[nodiscard]] constexpr T *data() noexcept { return data_.data(); }
    [[nodiscard]] constexpr const T *data() const noexcept { return data_.data(); }

    [[nodiscard]] constexpr std::span<T, N> span() noexcept { return data_; }
    [[nodiscard]] constexpr std::span<const T, N> span() const noexcept { return data_; }

    [[nodiscard]] std::span<std::byte, N * sizeof(T)> writable_bytes() noexcept {
        return std::as_writable_bytes(std::span<T, N>{data_});
    }
    [[nodiscard]] std::span<const std::byte, N * sizeof(T)> bytes() const noexcept {
        return std::as_bytes(std::span<const T, N>{data_});
    }

    [[nodiscard]] constexpr T &operator[](std::size_t idx) noexcept { return data_[idx]; }
    [[nodiscard]] constexpr const T &operator[](std::size_t idx) const noexcept { return data_[idx]; }

private:
    std::array<T, N> data_{};
};

/**
 * @brief Non-throwing, move-only dynamic secret buffer with zeroize-on-shrink/reallocate/drop.
 *
 * Uses `new (std::nothrow)` rather than throwing `std::vector` so OOM under
 * `-fno-exceptions` returns `Error::no_mem()` instead of calling `abort()`.
 */
IDF_CPP_EXPORT template <typename T = std::byte>
    requires(std::is_trivially_copyable_v<T> && !std::is_const_v<T>)
class [[nodiscard]] ZeroizedVector {
public:
    using value_type = T; // NOLINT(readability-identifier-naming)

    constexpr ZeroizedVector() noexcept = default;

    ZeroizedVector(const ZeroizedVector &) =
        delete("ZeroizedVector is move-only; use clone() for explicit copy");
    ZeroizedVector &operator=(const ZeroizedVector &) =
        delete("ZeroizedVector is move-only; use clone() for explicit copy");

    ZeroizedVector(ZeroizedVector &&other) noexcept
        : data_(std::exchange(other.data_, nullptr)),
          size_(std::exchange(other.size_, 0U)),
          cap_(std::exchange(other.cap_, 0U)) {}

    ZeroizedVector &operator=(ZeroizedVector &&other) noexcept {
        if (this != &other) {
            release_and_wipe();
            data_ = std::exchange(other.data_, nullptr);
            size_ = std::exchange(other.size_, 0U);
            cap_ = std::exchange(other.cap_, 0U);
        }
        return *this;
    }

    ~ZeroizedVector() noexcept { release_and_wipe(); }

    [[nodiscard]] static core::Result<ZeroizedVector> create(std::size_t count) noexcept {
        ZeroizedVector out;
        if (auto st = out.resize(count); !st.has_value()) {
            return std::unexpected{st.error()};
        }
        return out;
    }

    [[nodiscard]] static core::Result<ZeroizedVector> from_span(std::span<const T> src) noexcept {
        ZeroizedVector out;
        if (auto st = out.assign(src); !st.has_value()) {
            return std::unexpected{st.error()};
        }
        return out;
    }

    [[nodiscard]] core::Result<ZeroizedVector> clone() const noexcept { return from_span(span()); }

    [[nodiscard]] core::Status reserve(std::size_t new_cap) noexcept {
        if (new_cap <= cap_) {
            return {};
        }
        if (new_cap > std::numeric_limits<std::size_t>::max() / sizeof(T)) {
            return std::unexpected{core::Error::invalid_size()};
        }
        T *next = static_cast<T *>(
            ::operator new(new_cap * sizeof(T), std::align_val_t{alignof(T)}, std::nothrow));
        if (next == nullptr) {
            return std::unexpected{core::Error::no_mem()};
        }
        if (size_ > 0U && data_ != nullptr) {
            std::memcpy(next, data_, size_ * sizeof(T));
        }
        if (data_ != nullptr) {
            zeroize(std::as_writable_bytes(std::span<T>{data_, cap_}));
            ::operator delete(data_, std::align_val_t{alignof(T)});
        }
        data_ = next;
        cap_ = new_cap;
        return {};
    }

    [[nodiscard]] core::Status resize(std::size_t new_size) noexcept {
        if (new_size < size_) {
            zeroize(std::as_writable_bytes(std::span<T>{data_ + new_size, size_ - new_size}));
            size_ = new_size;
            return {};
        }
        if (new_size > cap_) {
            if (auto st = reserve(new_size); !st.has_value()) {
                return st;
            }
        }
        if (new_size > size_ && data_ != nullptr) {
            std::memset(data_ + size_, 0, (new_size - size_) * sizeof(T));
        }
        size_ = new_size;
        return {};
    }

    [[nodiscard]] core::Status assign(std::span<const T> src) noexcept {
        if (src.size() > cap_) {
            clear();
            if (auto st = reserve(src.size()); !st.has_value()) {
                return st;
            }
        }
        if (!src.empty()) {
            std::memcpy(data_, src.data(), src.size() * sizeof(T));
        }
        if (src.size() < size_) {
            zeroize(std::as_writable_bytes(std::span<T>{data_ + src.size(), size_ - src.size()}));
        }
        size_ = src.size();
        return {};
    }

    void clear() noexcept {
        if (data_ != nullptr && size_ > 0U) {
            zeroize(std::as_writable_bytes(std::span<T>{data_, size_}));
        }
        size_ = 0U;
    }

    [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }
    [[nodiscard]] constexpr std::size_t capacity() const noexcept { return cap_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return size_ == 0U; }

    [[nodiscard]] constexpr T *data() noexcept { return data_; }
    [[nodiscard]] constexpr const T *data() const noexcept { return data_; }

    [[nodiscard]] std::span<T> span() noexcept { return {data_, size_}; }
    [[nodiscard]] std::span<const T> span() const noexcept { return {data_, size_}; }

    [[nodiscard]] std::span<std::byte> writable_bytes() noexcept {
        return std::as_writable_bytes(span());
    }
    [[nodiscard]] std::span<const std::byte> bytes() const noexcept {
        return std::as_bytes(span());
    }

    [[nodiscard]] constexpr T &operator[](std::size_t idx) noexcept { return data_[idx]; }
    [[nodiscard]] constexpr const T &operator[](std::size_t idx) const noexcept { return data_[idx]; }

private:
    void release_and_wipe() noexcept {
        if (data_ != nullptr) {
            zeroize(std::as_writable_bytes(std::span<T>{data_, cap_}));
            ::operator delete(data_, std::align_val_t{alignof(T)});
            data_ = nullptr;
        }
        size_ = 0U;
        cap_ = 0U;
    }

    T *data_{nullptr};
    std::size_t size_{0U};
    std::size_t cap_{0U};
};

} // namespace idf_cpp::sec
```

### 4.4 `include/idf_cpp/sec/types.hpp`

```cpp
#pragma once

/**
 * @file types.hpp
 * @brief Strongly typed PSA key types, usage flags, algorithms, and constexpr sizes.
 *
 * All constants map 1:1 to TF-PSA-Crypto crypto_values.h / crypto_sizes.h /
 * ESP opaque driver headers, verified via static_assert in src/sec_ops.cpp.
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
inline constexpr bool enable_bitmask_operators<idf_cpp::sec::KeyUsage> = true;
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
        return id_ >= 0x00000001U && id_ <= 0x3fffffffU;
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
        return raw_ == 0x4001U || raw_ == 0x7001U;
    }
    [[nodiscard]] constexpr bool is_key_pair() const noexcept { return (raw_ & 0xf000U) == 0x7000U; }
    [[nodiscard]] constexpr bool is_public_key() const noexcept { return (raw_ & 0xf000U) == 0x4000U; }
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
IDF_CPP_EXPORT inline constexpr std::size_t kAeadTagMaxSize = 16U;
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
    if (raw == KeyType::aes().raw() || raw == KeyType::camellia().raw()) {
        return 16U;
    }
    return 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t cipher_iv_length(KeyType type,
                                                                CipherAlg alg) noexcept {
    const uint16_t raw_type = type.raw();
    if (alg == CipherAlg::EcbNoPadding) {
        return 0U;
    }
    if (raw_type == KeyType::chacha20().raw() && alg == CipherAlg::StreamCipher) {
        return 12U;
    }
    return block_cipher_block_length(type);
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
    if (type == KeyType::aes() || type == KeyType::camellia()) {
        if (base == AeadAlg::gcm().with_tag_length(0U).raw()) {
            return 12U;
        }
        if (base == AeadAlg::ccm().with_tag_length(0U).raw()) {
            return 13U;
        }
    }
    if (type == KeyType::chacha20() &&
        base == AeadAlg::chacha20_poly1305().with_tag_length(0U).raw()) {
        return 12U;
    }
    return 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t aead_encrypt_output_size(
    KeyType type, AeadAlg alg, std::size_t plaintext_length) noexcept {
    return (aead_nonce_length(type, alg) != 0U) ? (plaintext_length + alg.tag_length()) : 0U;
}

IDF_CPP_EXPORT [[nodiscard]] constexpr std::size_t aead_decrypt_output_size(
    KeyType type, AeadAlg alg, std::size_t ciphertext_length) noexcept {
    const std::size_t tag = alg.tag_length();
    return (aead_nonce_length(type, alg) != 0U && ciphertext_length >= tag)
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
    if (curve == EccFamily::Montgomery || curve == EccFamily::TwistedEdwards) {
        return bits_to_bytes(key_bits);
    }
    return 1U + (2U * bits_to_bytes(key_bits));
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
```

### 4.5 `include/idf_cpp/sec/crypto_ops.hpp`

```cpp
#pragma once

/**
 * @file crypto_ops.hpp
 * @brief Bounded PSA Crypto C++26 RAII subset (ADR-010, AUD-L3L4-002).
 *
 * Strictly omits mbedtls_psa_crypto_free() to protect shared system keystores.
 * Multi-part operations pin psa_*_operation_t state on the heap so C++ moves
 * never relocate active PSA contexts and FreeRTOS stack usage remains 4 bytes.
 */

#include <array>
#include <cstddef>
#include <memory>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/sec/error.hpp"
#include "idf_cpp/sec/types.hpp"

namespace idf_cpp::sec {

/// Idempotent, non-destructive PSA Crypto initialization. NEVER calls mbedtls_psa_crypto_free().
IDF_CPP_EXPORT [[nodiscard]] PsaStatus ensure_psa_initialized() noexcept;

class PsaKeyHandle;

/**
 * @brief Non-owning lightweight reference to a PSA key slot or persistent KeyId.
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

    /// Frees volatile RAM copies of a persistent key without erasing NVS/ITS storage.
    [[nodiscard]] PsaStatus purge() const noexcept;

private:
    KeyId id_{};
};

/**
 * @brief Value-stored RAII builder over psa_key_attributes_t (48-byte inline aligned buffer).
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

    /// Internal opaque storage accessor for src/*.cpp translation units.
    [[nodiscard]] std::span<std::byte, 48U> raw_storage() noexcept { return storage_; }
    [[nodiscard]] std::span<const std::byte, 48U> raw_storage() const noexcept { return storage_; }

private:
    alignas(std::max_align_t) std::array<std::byte, 48U> storage_{};
};

/**
 * @brief Move-only RAII key slot owner; calls psa_destroy_key() on drop unless release()d.
 *
 * Call release() when retaining a persistent key across scopes/reboots.
 * Guarantees psa_destroy_key() executes before dropping any volatile driver pin.
 */
IDF_CPP_EXPORT class [[nodiscard]] PsaKeyHandle {
public:
    PsaKeyHandle() noexcept = default;
    PsaKeyHandle(const PsaKeyHandle &) =
        delete("PsaKeyHandle is move-only; use view() for non-owning access");
    PsaKeyHandle &operator=(const PsaKeyHandle &) =
        delete("PsaKeyHandle is move-only; use view() for non-owning access");
    PsaKeyHandle(PsaKeyHandle &&other) noexcept = default;
    PsaKeyHandle &operator=(PsaKeyHandle &&other) noexcept;
    ~PsaKeyHandle() noexcept;

    [[nodiscard]] static PsaResult<PsaKeyHandle> generate(const KeyAttributes &attrs) noexcept;
    [[nodiscard]] static PsaResult<PsaKeyHandle> import_key(
        const KeyAttributes &attrs, std::span<const std::byte> material) noexcept;
    [[nodiscard]] static PsaResult<PsaKeyHandle> copy(PsaKeyView source,
                                                      const KeyAttributes &attrs) noexcept;

    /// Attaches an owning handle around an already-created key ID (optional driver retention pin).
    [[nodiscard]] static PsaKeyHandle adopt(KeyId id,
                                            std::shared_ptr<const void> retention_pin = {}) noexcept;

    [[nodiscard]] KeyId id() const noexcept { return id_; }
    [[nodiscard]] bool is_valid() const noexcept { return !id_.is_null(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] PsaKeyView view() const noexcept { return PsaKeyView{id_}; }
    [[nodiscard]] operator PsaKeyView() const noexcept { return view(); }

    /// Detaches ownership without calling psa_destroy_key() (essential for persistent NVS/ITS keys).
    [[nodiscard]] KeyId release() noexcept;

    /// Evicts non-essential RAM material for persistent keys without erasing storage.
    [[nodiscard]] PsaStatus purge() const noexcept { return view().purge(); }

    /// Explicitly destroys the key (then drops any retention pin) and returns PSA status.
    [[nodiscard]] PsaStatus destroy() noexcept;

    [[nodiscard]] PsaResult<std::size_t> export_key(std::span<std::byte> out) const noexcept;
    [[nodiscard]] PsaResult<std::size_t> export_public_key(std::span<std::byte> out) const noexcept;

private:
    KeyId id_{};
    std::shared_ptr<const void> volatile_pin_{};
};

// ---------------------------------------------------------------------------
// Multi-Part PSA Operations (Move-Only, Abort-on-Drop, Heap-Pinned State)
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
    std::unique_ptr<Impl> impl_{};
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
    std::unique_ptr<Impl> impl_{};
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
    std::unique_ptr<Impl> impl_{};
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
    [[nodiscard]] PsaResult<std::size_t> finish(std::span<std::byte> out_ciphertext,
                                                std::span<std::byte> out_tag) noexcept;
    [[nodiscard]] PsaResult<std::size_t> verify(std::span<std::byte> out_plaintext,
                                                std::span<const std::byte> tag) noexcept;
    [[nodiscard]] PsaStatus abort() noexcept;
    [[nodiscard]] bool is_active() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_{};
};

IDF_CPP_EXPORT enum class KdfStep : uint16_t {
    Secret = 0x0101U,
    OtherSecret = 0x0102U,
    InputKey = 0x0103U,
    Salt = 0x0201U,
    Info = 0x0202U,
    Seed = 0x0203U,
    Cost = 0x0205U,
    Password = 0x0104U,
    Label = 0x0204U,
};

IDF_CPP_EXPORT class [[nodiscard]] KeyDerivation {
public:
    KeyDerivation() noexcept = default;
    KeyDerivation(const KeyDerivation &) = delete("KeyDerivation is move-only");
    KeyDerivation &operator=(const KeyDerivation &) = delete("KeyDerivation is move-only");
    KeyDerivation(KeyDerivation &&other) noexcept = default;
    KeyDerivation &operator=(KeyDerivation &&other) noexcept;
    ~KeyDerivation() noexcept;

    [[nodiscard]] static PsaResult<KeyDerivation> start(KdfAlg alg) noexcept;
    [[nodiscard]] PsaStatus setup(KdfAlg alg) noexcept;
    [[nodiscard]] PsaResult<std::size_t> get_capacity() const noexcept;
    [[nodiscard]] PsaStatus set_capacity(std::size_t capacity) noexcept;
    [[nodiscard]] PsaStatus input_bytes(KdfStep step, std::span<const std::byte> data) noexcept;
    [[nodiscard]] PsaStatus input_key(KdfStep step, PsaKeyView key) noexcept;
    [[nodiscard]] PsaStatus input_integer(KdfStep step, uint64_t value) noexcept;
    [[nodiscard]] PsaStatus key_agreement(KdfStep step, PsaKeyView private_key,
                                          std::span<const std::byte> peer_public_key,
                                          KeyAgreementAlg alg) noexcept;
    [[nodiscard]] PsaStatus output_bytes(std::span<std::byte> out) noexcept;
    [[nodiscard]] PsaResult<PsaKeyHandle> output_key(const KeyAttributes &attrs) noexcept;
    [[nodiscard]] PsaStatus verify_bytes(std::span<const std::byte> expected) noexcept;
    [[nodiscard]] PsaStatus verify_key(PsaKeyView expected_key) noexcept;
    [[nodiscard]] PsaStatus abort() noexcept;
    [[nodiscard]] bool is_active() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_{};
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

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> sign_hash(
    PsaKeyView key, AsymmetricSigAlg alg, std::span<const std::byte> hash,
    std::span<std::byte> out_signature) noexcept;
IDF_CPP_EXPORT [[nodiscard]] PsaStatus verify_hash(PsaKeyView key, AsymmetricSigAlg alg,
                                               std::span<const std::byte> hash,
                                               std::span<const std::byte> signature) noexcept;

IDF_CPP_EXPORT [[nodiscard]] PsaResult<std::size_t> key_agreement(
    KeyAgreementAlg raw_alg, PsaKeyView private_key, std::span<const std::byte> peer_public_key,
    std::span<std::byte> out_shared_secret) noexcept;

} // namespace idf_cpp::sec
```

### 4.6 `include/idf_cpp/sec/entropy_and_locks.hpp`

```cpp
#pragma once

/**
 * @file entropy_and_locks.hpp
 * @brief Scoped RAII bootloader SAR-ADC entropy, crypto peripheral locks, and clocks.
 *
 * Isolates bootloader_random.h, esp_crypto_lock.h, and esp_crypto_periph_clk.h
 * behind SoC-capability-constrained RAII guards (S0 + S1 link-safe).
 */

#include <cstddef>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/sec/config.hpp"

namespace idf_cpp::sec {

/**
 * @brief Refcounted move-only RAII guard enabling bootloader SAR-ADC true-entropy mixing.
 *
 * WARNING (Hardware Conflict Precondition): Calling acquire() enables SAR ADC noise
 * entropy. Do NOT keep this guard alive while using Wi-Fi, Bluetooth/NimBLE RF,
 * IEEE 802.15.4, SAR ADC channels, or (on classic ESP32 only) I2S.
 */
IDF_CPP_EXPORT class [[nodiscard]] BootloaderRandomEntropyGuard {
public:
    BootloaderRandomEntropyGuard(const BootloaderRandomEntropyGuard &) = delete;
    BootloaderRandomEntropyGuard &operator=(const BootloaderRandomEntropyGuard &) = delete;
    BootloaderRandomEntropyGuard(BootloaderRandomEntropyGuard &&other) noexcept;
    BootloaderRandomEntropyGuard &operator=(BootloaderRandomEntropyGuard &&other) noexcept;
    ~BootloaderRandomEntropyGuard() noexcept;

    [[nodiscard]] static BootloaderRandomEntropyGuard acquire() noexcept;
    void release() noexcept;
    [[nodiscard]] bool is_active() const noexcept { return active_; }

private:
    explicit BootloaderRandomEntropyGuard(bool active) noexcept : active_(active) {}
    bool active_{false};
};

/// Fills buffer with hardware/bootloader RNG bytes (requires active entropy source for TRNG).
IDF_CPP_EXPORT void bootloader_fill_random(std::span<std::byte> out) noexcept;

// ---------------------------------------------------------------------------
// Scoped Crypto Peripheral Mutex Locks (Task-Context Only — Never Call from ISR)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT enum class CryptoLockKind {
    ShaAes,
    Mpi,
    Hmac,
    DigSign,
    CryptoDma,
    Ecc,
    Ecdsa,
    KeyManager,
};

IDF_CPP_EXPORT template <CryptoLockKind Kind>
    requires((Kind == CryptoLockKind::ShaAes && (kHasSha || kHasAes)) ||
             (Kind == CryptoLockKind::Mpi && kHasMpi) ||
             (Kind == CryptoLockKind::Hmac && kHasHmacHardware) ||
             (Kind == CryptoLockKind::DigSign && kHasDigSignHardware) ||
             (Kind == CryptoLockKind::CryptoDma && kHasCryptoDma) ||
             (Kind == CryptoLockKind::Ecc && kHasEcc) ||
             (Kind == CryptoLockKind::Ecdsa && kHasEcdsa) ||
             (Kind == CryptoLockKind::KeyManager && kHasKeyManager))
class [[nodiscard]] CryptoLockGuard {
public:
    [[nodiscard]] static CryptoLockGuard acquire() noexcept;

    CryptoLockGuard(const CryptoLockGuard &) = delete;
    CryptoLockGuard &operator=(const CryptoLockGuard &) = delete;
    CryptoLockGuard(CryptoLockGuard &&other) noexcept : locked_(other.locked_) {
        other.locked_ = false;
    }
    CryptoLockGuard &operator=(CryptoLockGuard &&other) noexcept {
        if (this != &other) {
            release();
            locked_ = other.locked_;
            other.locked_ = false;
        }
        return *this;
    }
    ~CryptoLockGuard() noexcept { release(); }

    void release() noexcept;
    [[nodiscard]] bool is_locked() const noexcept { return locked_; }

private:
    explicit CryptoLockGuard(bool locked) noexcept : locked_(locked) {}
    bool locked_{false};
};

IDF_CPP_EXPORT template <CryptoLockKind Kind>
    requires((Kind == CryptoLockKind::ShaAes && (kHasSha || kHasAes)) ||
             (Kind == CryptoLockKind::Mpi && kHasMpi) ||
             (Kind == CryptoLockKind::Hmac && kHasHmacHardware) ||
             (Kind == CryptoLockKind::DigSign && kHasDigSignHardware) ||
             (Kind == CryptoLockKind::CryptoDma && kHasCryptoDma) ||
             (Kind == CryptoLockKind::Ecc && kHasEcc) ||
             (Kind == CryptoLockKind::Ecdsa && kHasEcdsa) ||
             (Kind == CryptoLockKind::KeyManager && kHasKeyManager))
class [[nodiscard]] CryptoPeriphClockGuard {
public:
    [[nodiscard]] static CryptoPeriphClockGuard enable() noexcept;

    CryptoPeriphClockGuard(const CryptoPeriphClockGuard &) = delete;
    CryptoPeriphClockGuard &operator=(const CryptoPeriphClockGuard &) = delete;
    CryptoPeriphClockGuard(CryptoPeriphClockGuard &&other) noexcept : enabled_(other.enabled_) {
        other.enabled_ = false;
    }
    CryptoPeriphClockGuard &operator=(CryptoPeriphClockGuard &&other) noexcept {
        if (this != &other) {
            disable();
            enabled_ = other.enabled_;
            other.enabled_ = false;
        }
        return *this;
    }
    ~CryptoPeriphClockGuard() noexcept { disable(); }

    void disable() noexcept;
    [[nodiscard]] bool is_enabled() const noexcept { return enabled_; }

private:
    explicit CryptoPeriphClockGuard(bool enabled) noexcept : enabled_(enabled) {}
    bool enabled_{false};
};

IDF_CPP_EXPORT using CryptoShaAesLockGuard = CryptoLockGuard<CryptoLockKind::ShaAes>;
IDF_CPP_EXPORT using CryptoMpiLockGuard = CryptoLockGuard<CryptoLockKind::Mpi>;

} // namespace idf_cpp::sec
```

### 4.7 `include/idf_cpp/sec/nvs_sec.hpp`

```cpp
#pragma once

/**
 * @file nvs_sec.hpp
 * @brief RAII wrappers over nvs_sec_provider (HMAC and Flash-Encryption schemes).
 *
 * Prevents nvs_sec_provider_deregister() double-free, scrubs XTS key pairs via
 * ZeroizedArray<32>, and avoids Kconfig link traps when scheme symbols are off.
 */

#include <cstdint>
#include <optional>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/sec/config.hpp"
#include "idf_cpp/sec/zeroize.hpp"

namespace idf_cpp::sec {

/// NVS XTS AES-256 key pair (eky + tky), wiped automatically on drop.
IDF_CPP_EXPORT struct NvsSecKeys {
    ZeroizedArray<32U, uint8_t> eky{};
    ZeroizedArray<32U, uint8_t> tky{};
};

/// Configuration for Flash-Encryption-based NVS security scheme.
IDF_CPP_EXPORT struct NvsSecFlashEncConfig {
    /// Partition label of subtype `nvs_keys`; std::nullopt selects first `nvs_keys` partition.
    std::optional<core::zstring_view> nvs_keys_partition_label{std::nullopt};
};

/// Configuration for S1 HMAC-based NVS security scheme (eFuse key ID 0..5).
IDF_CPP_EXPORT struct NvsSecHmacConfig {
    uint8_t hmac_key_id{0U};
};

/**
 * @brief Move-only RAII owner for a registered nvs_sec_scheme_t*.
 *
 * Calls nvs_sec_provider_deregister() on drop/deregister(), which frees the
 * underlying C scheme object and deregisters the global NVS security scheme.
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

    /// Available when kHasHmacHardware; returns Error::not_supported() if NVS_ENCRYPTION is off.
    template <bool Enabled = kHasHmacHardware>
    [[nodiscard]] static core::Result<NvsSecScheme> register_hmac(
        const NvsSecHmacConfig &config) noexcept
        requires(Enabled);

    [[nodiscard]] core::Result<NvsSecKeys> generate_keys() const noexcept;
    [[nodiscard]] core::Result<NvsSecKeys> read_security_cfg() const noexcept;

    [[nodiscard]] core::Status deregister() noexcept;
    [[nodiscard]] bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Opaque nvs_sec_scheme_t* bridge for future idf_cpp_nvs (C10B) integration.
    [[nodiscard]] void *native_scheme() const noexcept { return handle_; }

private:
    explicit NvsSecScheme(void *handle) noexcept : handle_(handle) {}
    void *handle_{nullptr};
};

} // namespace idf_cpp::sec
```

### 4.8 `include/idf_cpp/sec/polyfill.hpp` (Polyfill #6 — `ADR-009` + S1 `esp_hmac`/`esp_ds` Opaque Drivers)

```cpp
#pragma once

/**
 * @file polyfill.hpp
 * @brief Polyfill #6 (ADR-009): Unified cross-chip MacEngine & Signer plus
 *        S1 eFuse HMAC and Digital Signature (DS) hardware wrappers.
 *
 * Bridges S1 hardware (SOC_HMAC_SUPPORTED / SOC_DIG_SIGN_SUPPORTED) and
 * S0 (esp32) PSA Crypto fallback without exposing esp_hmac.h or esp_ds.h.
 * Excludes esp_rsa_ds_{format,parse}_persistent_key_buffer helpers per AUD-L3L4-008.
 */

#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/sec/config.hpp"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/sec/error.hpp"
#include "idf_cpp/sec/types.hpp"
#include "idf_cpp/sec/zeroize.hpp"

namespace idf_cpp::sec {

// ---------------------------------------------------------------------------
// S1 eFuse HMAC Types & Direct Helpers (SOC_HMAC_SUPPORTED)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT enum class EfuseHmacKeyBlock : uint8_t {
    Key0 = 0U,
    Key1 = 1U,
    Key2 = 2U,
    Key3 = 3U,
    Key4 = 4U,
    Key5 = 5U,
};

IDF_CPP_EXPORT inline constexpr std::size_t kEspHmacResultBytes = 32U;
IDF_CPP_EXPORT inline constexpr std::size_t kJtagTokenBytes = 32U;

/// Typed key-import payload mirroring esp_hmac_opaque_key_t.
IDF_CPP_EXPORT struct EfuseHmacKeyRef {
    EfuseHmacKeyBlock efuse_key_id{EfuseHmacKeyBlock::Key0};
};

IDF_CPP_EXPORT template <bool Enabled = kHasHmacHardware>
[[nodiscard]] core::Result<std::array<std::byte, kEspHmacResultBytes>>
hmac_calculate_efuse(EfuseHmacKeyBlock key_id, std::span<const std::byte> message) noexcept
    requires(Enabled);

IDF_CPP_EXPORT template <bool Enabled = kHasHmacHardware>
[[nodiscard]] core::Status hmac_jtag_enable(
    EfuseHmacKeyBlock key_id, std::span<const std::byte, kJtagTokenBytes> token) noexcept
    requires(Enabled);

IDF_CPP_EXPORT template <bool Enabled = kHasHmacHardware>
[[nodiscard]] core::Status hmac_jtag_disable() noexcept
    requires(Enabled);

/// Imports an S1 hardware eFuse HMAC key into PSA Crypto (volatile or persistent).
IDF_CPP_EXPORT template <bool Enabled = kHasHmacHardware>
[[nodiscard]] PsaResult<PsaKeyHandle> import_efuse_hmac_key(
    const KeyAttributes &attrs, EfuseHmacKeyRef ref) noexcept
    requires(Enabled);

// ---------------------------------------------------------------------------
// S1 RSA Digital Signature (DS) Hardware & Opaque PSA Driver (SOC_DIG_SIGN_SUPPORTED)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT enum class RsaDsKeyLength : uint16_t {
    Bits1024 = 1024U,
    Bits2048 = 2048U,
    Bits3072 = 3072U,
    Bits4096 = 4096U,
};

IDF_CPP_EXPORT enum class RsaDsPadding : int8_t {
    Invalid = -1,
    Pkcs1V15 = 0,
    Pss = 1,
    Oaep = 2,
};

IDF_CPP_EXPORT enum class RsaDsEncryptKeyType : uint8_t {
    Hmac = 0U,
    Aes = 1U,
};

/// Plaintext RSA operands mirroring esp_ds_p_data_t (~1.5 KB); zeroized on drop/move-from.
IDF_CPP_EXPORT class RsaDsPlaintextParams {
public:
    RsaDsPlaintextParams() noexcept = default;
    RsaDsPlaintextParams(const RsaDsPlaintextParams &) = delete;
    RsaDsPlaintextParams &operator=(const RsaDsPlaintextParams &) = delete;
    RsaDsPlaintextParams(RsaDsPlaintextParams &&other) noexcept;
    RsaDsPlaintextParams &operator=(RsaDsPlaintextParams &&other) noexcept;
    ~RsaDsPlaintextParams() noexcept;

    void clear() noexcept;

    /// Set little-endian Y, M, Rb arrays and Montgomery M_prime for the target key length.
    [[nodiscard]] core::Status set_operands(RsaDsKeyLength length,
                                            std::span<const uint32_t> y_le,
                                            std::span<const uint32_t> m_le,
                                            std::span<const uint32_t> rb_le,
                                            uint32_t m_prime) noexcept;

    [[nodiscard]] RsaDsKeyLength length() const noexcept { return length_; }
    [[nodiscard]] std::span<const uint32_t> y_le() const noexcept { return y_; }
    [[nodiscard]] std::span<const uint32_t> m_le() const noexcept { return m_; }
    [[nodiscard]] std::span<const uint32_t> rb_le() const noexcept { return rb_; }
    [[nodiscard]] uint32_t m_prime() const noexcept { return m_prime_; }

private:
    static constexpr std::size_t kMaxWords =
        (kDsMaxSignatureBits > 0U) ? (kDsMaxSignatureBits / 32U) : 1U;
    std::array<uint32_t, kMaxWords> y_{};
    std::array<uint32_t, kMaxWords> m_{};
    std::array<uint32_t, kMaxWords> rb_{};
    uint32_t m_prime_{0U};
    RsaDsKeyLength length_{RsaDsKeyLength::Bits2048};
};

/// Encrypted Digital Signature flash-storable blob mirroring esp_ds_data_t (~1.6 KB).
IDF_CPP_EXPORT struct RsaDsEncryptedBlob {
    RsaDsKeyLength rsa_length{RsaDsKeyLength::Bits2048};
    std::array<uint32_t, 4U> iv{};
    std::array<uint8_t, (kDsEncryptedParamBytes > 0U) ? kDsEncryptedParamBytes : 1U> c{};
};

/// Lifetime-safe C++ wrapper over esp_ds_data_ctx_t.
IDF_CPP_EXPORT struct RsaDsDataContext {
    std::shared_ptr<const RsaDsEncryptedBlob> ds_data{};
    EfuseHmacKeyBlock efuse_key_id{EfuseHmacKeyBlock::Key0};
    RsaDsKeyLength rsa_length{RsaDsKeyLength::Bits2048};
};

/// Opaque PSA RSA-DS key reference mirroring esp_rsa_ds_opaque_key_t (scoped per AUD-L3L4-008).
IDF_CPP_EXPORT struct RsaDsOpaqueKeyRef {
    std::shared_ptr<const RsaDsDataContext> ds_data_ctx{};
};

/// Typed option struct for S1 PSA RSA-DS session behavior (scoped per AUD-L3L4-008).
IDF_CPP_EXPORT struct RsaDsSignerOptions {
    std::chrono::milliseconds session_timeout{5000};
};

/// Sets RSA-DS hardware lock session timeout via esp_rsa_ds_opaque_set_session_timeout().
IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] core::Status set_rsa_ds_session_timeout(
    std::chrono::milliseconds timeout) noexcept
    requires(Enabled);

IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] core::Result<RsaDsEncryptedBlob> ds_encrypt_params(
    const RsaDsPlaintextParams &plaintext,
    std::span<const std::byte, kDsIvBytes> iv,
    std::span<const std::byte, 32U> raw_key,
    RsaDsEncryptKeyType key_type = RsaDsEncryptKeyType::Hmac) noexcept
    requires(Enabled);

IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] core::Status ds_sign(const RsaDsEncryptedBlob &blob,
                                   EfuseHmacKeyBlock key_id,
                                   std::span<const std::byte> padded_message_le,
                                   std::span<std::byte> out_signature_le) noexcept
    requires(Enabled);

/// Move-only RAII wrapper over esp_ds_start_sign() / esp_ds_finish_sign() (drains locks on drop).
IDF_CPP_EXPORT class [[nodiscard]] DsSignSession {
public:
    DsSignSession() noexcept = default;
    DsSignSession(const DsSignSession &) = delete;
    DsSignSession &operator=(const DsSignSession &) = delete;
    DsSignSession(DsSignSession &&other) noexcept;
    DsSignSession &operator=(DsSignSession &&other) noexcept;
    ~DsSignSession() noexcept;

    template <bool Enabled = kHasDigSignHardware>
    [[nodiscard]] static core::Result<DsSignSession> start(
        const RsaDsEncryptedBlob &blob,
        EfuseHmacKeyBlock key_id,
        std::span<const std::byte> padded_message_le) noexcept
        requires(Enabled);

    [[nodiscard]] bool is_busy() const noexcept;
    [[nodiscard]] core::Status finish(std::span<std::byte> out_signature_le) noexcept;
    [[nodiscard]] bool is_pending() const noexcept { return ctx_ != nullptr; }

private:
    explicit DsSignSession(void *ctx, RsaDsKeyLength len) noexcept : ctx_(ctx), len_(len) {}
    void *ctx_{nullptr};
    RsaDsKeyLength len_{RsaDsKeyLength::Bits2048};
};

/**
 * @brief Imports a volatile S1 RSA-DS opaque key while pinning encrypted blob & context lifetimes.
 *
 * The returned PsaKeyHandle guarantees `psa_destroy_key()` executes before releasing `blob`.
 */
IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] PsaResult<PsaKeyHandle> import_rsa_ds_volatile_key(
    const KeyAttributes &attrs,
    std::shared_ptr<const RsaDsEncryptedBlob> blob,
    EfuseHmacKeyBlock efuse_key_id,
    RsaDsKeyLength rsa_length) noexcept
    requires(Enabled);

/// Imports a persistent S1 RSA-DS opaque key (deep-copied into PSA ITS by ESP-IDF driver).
IDF_CPP_EXPORT template <bool Enabled = kHasDigSignHardware>
[[nodiscard]] PsaResult<PsaKeyHandle> import_rsa_ds_persistent_key(
    const KeyAttributes &attrs,
    const RsaDsEncryptedBlob &blob,
    EfuseHmacKeyBlock efuse_key_id,
    RsaDsKeyLength rsa_length) noexcept
    requires(Enabled);

// ---------------------------------------------------------------------------
// ADR-009 Polyfill #6: Unified Cross-Chip MacEngine & Signer
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT template <typename T>
concept MacBackend = requires(T &b, std::span<const std::byte> msg, std::span<std::byte> out) {
    { T::kIsHwAccelerated } -> std::convertible_to<bool>;
    { b.compute(msg, out) } noexcept -> std::same_as<core::Result<std::size_t>>;
};

IDF_CPP_EXPORT template <typename T>
concept SignerBackend = requires(T &b, HashAlg hash, AsymmetricSigAlg alg,
                                 std::span<const std::byte> digest, std::span<std::byte> out) {
    { T::kIsHwAccelerated } -> std::convertible_to<bool>;
    { b.sign_hash(alg, hash, digest, out) } noexcept -> std::same_as<core::Result<std::size_t>>;
};

/// S1 eFuse HMAC backend (compile-time HW trait = true).
IDF_CPP_EXPORT class [[nodiscard]] EfuseMacBackend {
public:
    static constexpr bool kIsHwAccelerated = true;
    static constexpr bool kSupportsMultipart = false;

    explicit EfuseMacBackend(EfuseHmacKeyBlock key_id) noexcept : key_id_(key_id) {}

    template <bool Enabled = kHasHmacHardware>
    [[nodiscard]] core::Result<std::size_t> compute(std::span<const std::byte> message,
                                                    std::span<std::byte> out_mac) const noexcept
        requires(Enabled);

private:
    EfuseHmacKeyBlock key_id_;
};

/// Portable PSA Crypto MAC backend (works across S0 and S1; software/SHA-assisted).
IDF_CPP_EXPORT class [[nodiscard]] PsaMacBackend {
public:
    static constexpr bool kIsHwAccelerated = false;
    static constexpr bool kSupportsMultipart = true;

    [[nodiscard]] static core::Result<PsaMacBackend> create_hmac_sha256(
        std::span<const std::byte> raw_key) noexcept;
    [[nodiscard]] static core::Result<PsaMacBackend> from_key(PsaKeyView key, MacAlg alg) noexcept {
        return PsaMacBackend{key, alg};
    }

    [[nodiscard]] core::Result<std::size_t> compute(std::span<const std::byte> message,
                                                    std::span<std::byte> out_mac) const noexcept;

private:
    PsaMacBackend(PsaKeyHandle owned_key, MacAlg alg) noexcept
        : owned_(std::move(owned_key)), view_(owned_.view()), alg_(alg) {}
    PsaMacBackend(PsaKeyView view, MacAlg alg) noexcept : view_(view), alg_(alg) {}

    PsaKeyHandle owned_{};
    PsaKeyView view_{};
    MacAlg alg_{MacAlg::hmac(HashAlg::Sha256)};
};

/**
 * @brief Unified Polyfill #6 MAC engine bridging S1 eFuse HMAC and S0/S1 PSA MAC.
 */
IDF_CPP_EXPORT class [[nodiscard]] MacEngine {
public:
    /// Compile-time capability constant: true when S1 hardware HMAC peripheral is available.
    static constexpr bool kIsHwAccelerated = kHasHmacHardware;

    MacEngine() noexcept = default;
    MacEngine(const MacEngine &) = delete;
    MacEngine &operator=(const MacEngine &) = delete;
    MacEngine(MacEngine &&) noexcept = default;
    MacEngine &operator=(MacEngine &&) noexcept = default;
    ~MacEngine() noexcept = default;

    template <bool Enabled = kHasHmacHardware>
    [[nodiscard]] static core::Result<MacEngine> from_efuse(
        EfuseHmacKeyBlock key_id) noexcept
        requires(Enabled);

    [[nodiscard]] static core::Result<MacEngine> from_psa_key(PsaKeyView key, MacAlg alg) noexcept;
    [[nodiscard]] static core::Result<MacEngine> from_raw_hmac_sha256(
        std::span<const std::byte> raw_key) noexcept;

    [[nodiscard]] bool is_hw_accelerated() const noexcept { return hw_accelerated_; }
    [[nodiscard]] bool supports_multipart() const noexcept { return !efuse_opaque_; }

    [[nodiscard]] core::Result<std::size_t> compute(std::span<const std::byte> message,
                                                    std::span<std::byte> out_mac) const noexcept;
    [[nodiscard]] core::Status verify(std::span<const std::byte> message,
                                      std::span<const std::byte> expected_mac) const noexcept;

private:
    bool hw_accelerated_{false};
    bool efuse_opaque_{false};
    EfuseHmacKeyBlock efuse_key_{EfuseHmacKeyBlock::Key0};
    PsaKeyHandle owned_key_{};
    PsaKeyView view_{};
    MacAlg alg_{MacAlg::hmac(HashAlg::Sha256)};
};

/**
 * @brief Unified Polyfill #6 digital signer bridging S1 DS hardware and S0/S1 PSA Crypto.
 */
IDF_CPP_EXPORT class [[nodiscard]] Signer {
public:
    /// Compile-time capability constant: true when S1 Digital Signature peripheral is present.
    static constexpr bool kIsHwAccelerated = kHasDigSignHardware;

    Signer() noexcept = default;
    Signer(const Signer &) = delete;
    Signer &operator=(const Signer &) = delete;
    Signer(Signer &&) noexcept = default;
    Signer &operator=(Signer &&) noexcept = default;
    ~Signer() noexcept = default;

    /// S1 hardware RSA-DS opaque/direct factory using pinned encrypted DS key blob.
    template <bool Enabled = kHasDigSignHardware>
    [[nodiscard]] static core::Result<Signer> from_rsa_ds(
        std::shared_ptr<const RsaDsEncryptedBlob> blob,
        EfuseHmacKeyBlock efuse_key_id,
        RsaDsKeyLength rsa_length,
        RsaDsSignerOptions options = {}) noexcept
        requires(Enabled);

    /// Portable PSA Crypto factory (S0 fallback & S1 software ECDSA/RSA).
    [[nodiscard]] static core::Result<Signer> from_psa_key(
        PsaKeyView key, AsymmetricSigAlg alg) noexcept;

    [[nodiscard]] static core::Result<Signer> from_owned_psa_key(
        PsaKeyHandle key, AsymmetricSigAlg alg) noexcept;

    [[nodiscard]] bool is_hw_accelerated() const noexcept { return hw_accelerated_; }

    [[nodiscard]] core::Result<std::size_t> sign_hash(std::span<const std::byte> hash,
                                                      std::span<std::byte> out_signature) const noexcept;

private:
    bool hw_accelerated_{false};
    bool use_direct_ds_{false};
    std::shared_ptr<const RsaDsEncryptedBlob> ds_blob_{};
    EfuseHmacKeyBlock ds_efuse_key_{EfuseHmacKeyBlock::Key0};
    RsaDsKeyLength ds_len_{RsaDsKeyLength::Bits2048};
    PsaKeyHandle owned_key_{};
    PsaKeyView view_{};
    AsymmetricSigAlg alg_{};
};

} // namespace idf_cpp::sec
```

### 4.9 `include/idf_cpp/sec/sec.hpp`

```cpp
#pragma once

/**
 * @file sec.hpp
 * @brief Umbrella include for idf_cpp_sec (Seam #5 / Chunk C10A).
 */

#include "idf_cpp/sec/config.hpp"            // IWYU pragma: export
#include "idf_cpp/sec/crypto_ops.hpp"        // IWYU pragma: export
#include "idf_cpp/sec/entropy_and_locks.hpp" // IWYU pragma: export
#include "idf_cpp/sec/error.hpp"             // IWYU pragma: export
#include "idf_cpp/sec/nvs_sec.hpp"           // IWYU pragma: export
#include "idf_cpp/sec/polyfill.hpp"          // IWYU pragma: export
#include "idf_cpp/sec/types.hpp"             // IWYU pragma: export
#include "idf_cpp/sec/zeroize.hpp"           // IWYU pragma: export
```

---

## 5. Implementation Mechanics & Safety Invariants (`src/*.cpp`)

1. **`src/sec_ops.cpp` (`static_assert` ABI Proof + Heap-Pinned Operation State):**
   - Includes `"psa/crypto.h"` strictly inside the `.cpp` file (`static_assert(sizeof(psa_key_attributes_t) <= 48U)`, `static_assert(alignof(psa_key_attributes_t) <= alignof(std::max_align_t))`, and `static_assert` equality checks verifying every `PsaCode`, `KeyUsage`, `KeyType`, `HashAlg`, `CipherAlg`, `AeadAlg`, `KdfAlg`, `KeyAgreementAlg`, `AsymmetricSigAlg`, and `sizes::*` formula against TF-PSA-Crypto headers!).
   - **`ensure_psa_initialized()` (`AUD-L3L4-002`):** Calls `psa_crypto_init()` idempotently and returns `PsaStatus`. Contains **zero** references to `mbedtls_psa_crypto_free()` (enforced by CI grep check in future Wave 1B.1 gate).
   - **Multi-Part Operations (`HashOperation`, `MacOperation`, `CipherOperation`, `AeadOperation`, `KeyDerivation`):**
     - `struct Op::Impl { psa_*_operation_t raw{PSA_*_OPERATION_INIT}; bool active{false}; };`
     - `setup(...)`: if `impl_ != nullptr && impl_->active`, aborts previous state before resetting (`abort()`), ensuring safe reuse without leaked contexts; allocates `Impl` via `new (std::nothrow)` if null, returning `PsaError::insufficient_memory()` on OOM.
     - `update(...)` / `set_iv(...)` / `input_*`: returns `PsaError::bad_state()` cleanly if `!impl_ || !impl_->active` instead of calling C API on uninitialized/null pointer.
     - `finish(...)` / `verify(...)`: calls `psa_*_finish` / `psa_*_verify`, sets `impl_->active = false`, and resets `impl_->raw` (no double-abort).
     - `~Op()`: calls `abort()` (calling `psa_*_abort(&impl_->raw)` ONLY when `impl_ != nullptr && impl_->active`) and lets `std::unique_ptr<Impl>` free `impl_`.
   - **`PsaKeyHandle` Destruction Order:**
     - `~PsaKeyHandle()` and `destroy()` call `psa_destroy_key(id_.raw())` (setting `id_ = KeyId::null()`) **BEFORE** calling `volatile_pin_.reset()`. Thus `esp_ds_data_ctx_t` and `RsaDsEncryptedBlob` always outlive `psa_destroy_key()`.
2. **`src/sec_zeroize.cpp`:**
   - Includes `"mbedtls/platform_util.h"` and `"mbedtls/constant_time.h"`.
   - `zeroize(span)`: `if (!buf.empty()) { mbedtls_platform_zeroize(buf.data(), buf.size()); }`.
   - `constant_time_equal(lhs, rhs)`: `if (lhs.size() != rhs.size()) return false; if (lhs.empty()) return true; return mbedtls_ct_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;`.
3. **`src/sec_entropy_and_locks.cpp`:**
   - Process-wide `std::atomic<uint32_t> g_bootloader_rng_refs{0U}` paired with critical-section/mutex serialization (`portMUX_TYPE` or `std::atomic` loop/spinlock? Note: `bootloader_random_enable/disable` configure SAR ADC clocks/registers in task context — serialize via a small static mutex/spinlock so concurrent `acquire()` / `release()` cannot race between checking `count == 0` and calling `bootloader_random_enable()`/`disable()`!).
   - `CryptoLockGuard<Kind>` and `CryptoPeriphClockGuard<Kind>`: dispatch cleanly inside `.cpp` under `#if SOC_*` matching `config.hpp` `requires`.
4. **`src/sec_nvs.cpp`:**
   - Wraps `nvs_sec_provider.h` and `esp_partition.h`.
   - `register_flash_enc`: `#if CONFIG_NVS_ENCRYPTION && CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC` calls `esp_partition_find_first(...)` when label is set (returns `Error::not_found()` if missing) + `nvs_sec_provider_register_flash_enc(...)`; otherwise returns `std::unexpected{core::Error::not_supported()}`.
   - `register_hmac`: `#if SOC_HMAC_SUPPORTED && CONFIG_NVS_ENCRYPTION && !CONFIG_NVS_SEC_KEY_PROTECT_NONE` validates `hmac_key_id <= 5` -> `nvs_sec_provider_register_hmac(...)`; otherwise returns `Error::not_supported()`.
   - `generate_keys()` / `read_security_cfg()`: invokes `nvs_flash_generate_keys_v2` / `nvs_flash_read_security_cfg_v2` into a temporary `nvs_sec_cfg_t`, copies `eky`/`tky` into `NvsSecKeys`, and immediately calls `zeroize_object(raw_cfg)`.
   - `deregister()` / `~NvsSecScheme()`: `#if CONFIG_NVS_ENCRYPTION && !CONFIG_NVS_SEC_KEY_PROTECT_NONE` calls `nvs_sec_provider_deregister(static_cast<nvs_sec_scheme_t *>(handle_))` once, clearing `handle_ = nullptr`.
5. **`src/sec_polyfill.cpp` (Polyfill #6 — `ADR-009`):**
   - **`MacEngine::from_efuse(key_id)` (`#if SOC_HMAC_SUPPORTED`):**
     - Uses direct `esp_hmac_calculate(static_cast<hmac_key_id_t>(key_id), ...)` OR S1 PSA HMAC opaque driver (`PSA_KEY_LIFETIME_ESP_HMAC_VOLATILE`, `esp_hmac_opaque_key_t` verified by `static_assert`). Note: because `esp_hmac_calculate()` computes HMAC-SHA-256 directly in one shot without occupying a PSA persistent/volatile slot, `EfuseMacBackend::compute()` and `MacEngine::from_efuse()` can call `esp_hmac_calculate()` directly (fast, zero PSA slot consumption, zero multi-part state hazard) OR `import_efuse_hmac_key()` when a caller specifically requests a `PsaKeyHandle` for PSA TLS/mbedTLS interoperability!
     - *(C++26 S0/S1 Calling Note: Because GCC 15 `-Werror` enforces `-Wtemplate-body` on non-dependent calls even inside discarded `if constexpr` branches, cross-chip templates/lambdas should forward their dependent flag `from_efuse<H>(key)` or use `#if SOC_HMAC_SUPPORTED`, while direct `from_efuse(key)` on S0 cleanly triggers a compile-time constraint error.)*
   - **`Signer::from_rsa_ds(...)` (`#if SOC_DIG_SIGN_SUPPORTED`):**
     - When `kHasPsaRsaDsDriver` (`ESP_RSA_DS_DRIVER_ENABLED` is true, i.e., `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL=y`): configures `esp_rsa_ds_opaque_set_session_timeout`, imports volatile pinned `PsaKeyHandle` via `import_rsa_ds_volatile_key()`, and routes `sign_hash()` through `psa_sign_hash()`.
     - When `!kHasPsaRsaDsDriver` (`CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL=n`, the IDF `v6.1` default!): `use_direct_ds_ = true` builds the PKCS#1 v1.5 / PSS padded RSA digest or raw pre-padded block and dispatches directly through `esp_ds_sign()` on S1 hardware!
     - Wait: note `esp_ds_sign()` performs raw modular exponentiation (`Z = X^Y mod M` with little-endian input/output of `(rsa_length + 1) * 4` bytes, requiring caller or helper PKCS#1 v1.5 / PSS padding), whereas `psa_sign_hash()` applies PKCS#1 v1.5 or PSS padding internally! Let's ensure `Signer::from_rsa_ds()` explicitly documents `AsymmetricSigAlg` parameter vs raw `ds_sign()` so PKCS#1 v1.5 / PSS padding + endianness conversion is performed cleanly in `sec_polyfill.cpp` when `use_direct_ds_` runs! (Surfaced as Open Question 4 below!)

---

## 6. Explicit Non-Goals & Deferred `C10B` Boundaries

Per `ADR-008`, `ADR-010`, `04_LAYER_C_PER_HEADER_AUDIT.md`, and `AUD-L3L4-008`:

1. **Zero `mbedtls_psa_crypto_free()` (`AUD-L3L4-002`):** Strictly excluded across the entire component.
2. **Excluded PSA Experimental / Out-of-Scope Surfaces (`ADR-010`):**
   - PAKE (`psa_pake_*`), XOF (`psa_xof_*`), interruptible operations (`psa_*_iop_*` / `psa_interruptible_*`), MAC cloning (`psa_mac_operation_t` clone not standardized in TF-PSA-Crypto 1.x), and raw PSA ITS (`esp_psa_its.h` / `psa/storage_common.h`) wrappers.
3. **Excluded RSA-DS Custom ITS Serialization Helpers (`AUD-L3L4-008`):**
   - `esp_rsa_ds_persistent_key_buffer_size()`, `esp_rsa_ds_format_persistent_key_buffer()`, and `esp_rsa_ds_parse_persistent_key_buffer()` are explicitly omitted while PSA ITS remains deferred.
4. **Deferred to `C10B` (`idf_cpp_tls` / `idf_cpp_nvs`):**
   - Full `mbedtls` TLS/X.509/PK/CRT/SSL wrappers, `esp-tls`, `esp_https_ota`, `nvs_flash.hpp` (`NvsSecScheme::native_scheme()` bridges cleanly once `C10B` lands).
5. **Deferred SoCs (`ADR-008`):**
   - S2–S4 targets (`esp32c3`, `esp32c6`, `esp32h2`, `esp32p4` — ECDSA, ECC, Key Manager, DPA, SHA-3 HW) are kept cleanly extensible via `config.hpp` concepts, without unverified driver wrappers.
6. **Layer-2 Coroutines (`ADR-003`):**
   - Zero `<coroutine>` / sender dependencies; `DsSignSession` remains synchronous/non-blocking polling only.

---

## 7. Open Design Questions for the Independent Neon Arbiter

| # | Design Question | Proposed Default in Draft | Alternative / Trade-Off for Arbiter Ruling |
|---|---|---|---|
| **Q1** | **Multi-Part PSA Operation Storage (`HashOperation`, `MacOperation`, `CipherOperation`, `AeadOperation`, `KeyDerivation`)** | **Heap-Pinned Pimpl** (`std::unique_ptr<Impl>` via `new (std::nothrow)` -> 4-byte stack handle, PSA §4.1.2 address-stable on `std::move`, Kconfig-size-independent). | **Inline Opaque Aligned Buffers** (`alignas(8)` worst-case: `256/448/128/464/608` B) matches `sec_leg2_surface.json` `"value-stored"` wording with 0 wrapper `malloc`, at the cost of ~500 B FreeRTOS stack frames and relocations across `std::move`. Should `HashOperation`/`CipherOperation` be inline value-stored or all 5 Heap-Pinned? |
| **Q2** | **Polyfill #6 (`MacEngine` & `Signer`) Polymorphism Shape** | Concrete move-only runtime classes (`MacEngine`, `Signer`) with compile-time `kIsHwAccelerated` capability constants + concept-checked `EfuseMacBackend`/`PsaMacBackend` backends. | Pure template `MacEngine<Backend>` / `Signer<Backend>` vs unified runtime class. Unified concrete `MacEngine`/`Signer` lets `idf_cpp_prov` / `idf_cpp_wifi` store one member type uniformly across `S0` and `S1` without viral templating. Confirm concrete + concept backends? |
| **Q3** | **`Signer::from_rsa_ds()` when `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL=n` (Default in IDF `v6.1`)** | Fall back internally (`use_direct_ds_ = true`) to `esp_ds_sign()` + deterministic PKCS#1 v1.5 / PSS framing + LE byte-swap inside `sec_polyfill.cpp`, OR require `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL=y`? | Enabling direct `esp_ds_sign()` fallback makes `Signer::from_rsa_ds()` usable out-of-the-box on S1 under default IDF `sdkconfig`, whereas requiring `kHasPsaRsaDsDriver` (`ESP_RSA_DS_DRIVER_ENABLED`) avoids duplicating padding logic if consumers enable the Kconfig. Recommend Arbiter locks exact policy (plus `AsymmetricSigAlg` parameter in `from_rsa_ds`). |
| **Q4** | **`NvsSecScheme` Interop with Future `idf_cpp_nvs` (`C10B`) & Link Guard** | Exposes `void *native_scheme()` (`nvs_sec_scheme_t *`) in `PRIV_REQUIRES`, plus C++ `generate_keys()`/`read_security_cfg()`, returning `Error::not_supported()` when `CONFIG_NVS_ENCRYPTION=n` or `!CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC`. | Moving `nvs_flash` to `REQUIRES` would let `NvsSecScheme` return `nvs_sec_scheme_t *` strongly typed, at the cost of pulling `nvs_flash.h`/`esp_partition.h` into every `sec` consumer. Confirm `PRIV_REQUIRES` + `void *` opaque bridge until `C10B` (`idf_cpp_nvs`) consumes it? |
| **Q5** | **`BootloaderRandomEntropyGuard` Concurrency & `ZeroizedVector<T>` OOM Semantics** | Refcounted atomic mutex around `bootloader_random_enable/disable()`, and custom non-throwing `ZeroizedVector<T>` returning `Error::no_mem()`. | Confirm refcounted `BootloaderRandomEntropyGuard` (vs strict single-owner singleton failing `acquire()` if already enabled) and custom non-aborting `ZeroizedVector<T>` (vs `std::vector<T, ZeroizingAllocator<T>>` which aborts under `-fno-exceptions`). |
