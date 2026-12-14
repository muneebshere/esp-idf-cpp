# Wave 1B.1 Tier-1 Neon Arbitration & Seam #5 Lock — `idf_cpp_sec` (`namespace idf_cpp::sec`)

**Final Verdict:** **`PASS_WITH_CHANGES`** *(Both blind analyst drafts are reconciled against raw ESP-IDF v6.1 sources; **`7 BLOCKER`**, **`7 MAJOR`**, and **`3 MINOR`** defects are resolved below into the **Binding Locked Contract Spec & Seam #5 Lock** ready for `ft-leg2-implementer`.)*

---

## 1. Raw-First Tool Verification Trace

All authoritative rules and raw ESP-IDF v6.1 sources were inspected **strictly BEFORE** opening either `sec_completeness.md` or `sec_safety_draft.md` (with **zero** reads of any ESP-IDF `test_apps/` or `docs/fast_track/ledgers/*`):

1. **Governance & Manifests:** `INDEPENDENT_AUDIT_PLAYBOOK.md`, `MCP_TOOLING_PLAYBOOK.md`, `DECISIONS.md` (`ADR-008`, `ADR-009` Polyfill #6, `ADR-010`, `ADR-015`), `01_CPP_CORE_CHARTER.md`, `04_LAYER_C_PER_HEADER_AUDIT.md`, `10_STAGE_1A_1B_FAST_TRACK_PLAN.md`, `sec_leg2_surface.json`, `idf_cpp/core/{soc_caps,result,handle}.hpp`.
2. **Raw ESP-IDF v6.1 Sources:** All `7 / 7` active headers + all `11 / 11` approved Layer C headers + `CMakeLists.txt`/`Kconfig`/`.c`/`.rst` across `esp_security`, `nvs_sec_provider`, `nvs_flash`, `bootloader_support`, `mbedtls`, `esp-tls`, and `motivating-firmware-project`.
3. **Analyst Drafts Reconciled After Baseline:** `docs/fast_track/audits/sec_completeness.md` & `docs/fast_track/audits/sec_safety_draft.md`.

---

## 2. Accounting Verification (`18 / 18` In-Scope Headers — `0` Missing, `0` Option-2 Creep)

- `7 / 7` active headers (`785` LOC) + `11 / 11` approved Layer C headers (`11,980` LOC) = **`18 / 18` matched**.
- **`AUD-L3L4-002`:** 100% compliant — `ensure_psa_initialized()` only, **zero `mbedtls_psa_crypto_free()`** anywhere in `.hpp`/`.cpp`, zero `#include "psa/..."` or `"mbedtls/..."` in public `.hpp`.
- **`AUD-L3L4-007`:** `zeroize()`, `zeroize_object()`, `ZeroizedArray<N, T>`, non-throwing `ZeroizedVector<T>` (`ZeroizingAllocator` removed).
- **`AUD-L3L4-008`:** `constant_time_equal()` (`extern "C"` wrapped `mbedtls/constant_time.h` in `.cpp`); RSA-DS scoped strictly to opaque lifetimes + session timeout, excluding ITS format/parse helpers.

---

## 3. Prioritized Findings Table (`7 BLOCKER`, `7 MAJOR`, `3 MINOR`)

| Finding ID | Severity | File / Symbol | Independent Raw Evidence | Required Correction |
| :--- | :-: | :--- | :--- | :--- |
| **`ARB-SEC-001`** | **`BLOCKER`** | `crypto_ops.hpp` / `PsaKeyHandle(PsaKeyHandle&&)` | `KeyId` is a plain `uint32_t`; defaulted move ctor leaves `other.id_` live -> double `psa_destroy_key`. | Write explicit move ctor using `std::exchange(other.id_, KeyId::null())` and moving `volatile_pin_`; destroy PSA key strictly **before** dropping `volatile_pin_`. |
| **`ARB-SEC-002`** | **`BLOCKER`** | `crypto_ops.hpp` / `enum class KdfStep` | Raw `psa/crypto_values.h:2723-2786`: `Secret=0x0101`, `Password=0x0102`, `OtherSecret=0x0103`, `Label=0x0201`, `Salt=0x0202`, `Info=0x0203`, `Seed=0x0204`, `Cost=0x0205` (no `InputKey`). | Replace with exact raw hex constants and add `static_assert` parity checks in `src/sec_ops.cpp`. |
| **`ARB-SEC-003`** | **`BLOCKER`** | `config.hpp`, `entropy_and_locks.hpp` / `CryptoPeriphClockGuard` | `esp_crypto_periph_clk.c:118-142` gates `hmac`/`ds` on `SOC_* && !CONFIG_IDF_TARGET_ESP32S2`; `aes`/`sha` separate, no `dma` clock. | Add `kHasHmacPeriphClk` & `kHasDigSignPeriphClk` (`SOC_* && !kIsEsp32S2`) in `config.hpp` and dedicated `enum class CryptoPeriphClockKind { Aes, Sha, Mpi, Hmac, DigSign, Ecc, Ecdsa, KeyManager }`. |
| **`ARB-SEC-004`** | **`BLOCKER`** | `src/sec_zeroize.cpp` / `mbedtls/constant_time.h` | Raw `mbedtls/constant_time.h` lacks `extern "C"` guard -> C++ mangling link error. | Wrap `#include "mbedtls/constant_time.h"` inside `extern "C" { ... }` in `src/sec_zeroize.cpp`. |
| **`ARB-SEC-005`** | **`BLOCKER`** | `crypto_ops.hpp` / `AeadOperation::finish`, `KeyDerivation` | `psa_aead_finish` outputs two lengths (`ciphertext_length`, `tag_length`); `psa_key_derivation_key_agreement` takes no `alg` param (`PSA_ALG_KEY_AGREEMENT` goes to `setup`). | Return `PsaResult<AeadFinishResult>` (`{ciphertext_length, tag_length}`); accept `Algorithm` in `KeyDerivation::{start,setup}`; remove 4th arg from `key_agreement()`. |
| **`ARB-SEC-006`** | **`BLOCKER`** | `polyfill.hpp` / `DsSignSession::start` & `RsaDsDataContext` (Seam #5) | `esp_ds.c` holds `const ets_ds_data_t*` across `start`/`finish`; `esp_tls_mbedtls.c` requires pinned `esp_ds_data_ctx_t` (`rsa_length` = `(bits/32)-1`). | Make `RsaDsDataContext` an intrusive-refcounted pinned handle owning heap `{ esp_ds_data_t; esp_ds_data_ctx_t }` with `const void *native_ds_data_ctx() const noexcept` (Seam #5 bridge), pinned inside `DsSignSession`, `PsaKeyHandle`, and `Signer`. |
| **`ARB-SEC-007`** | **`BLOCKER`** | `zeroize.hpp`, `crypto_ops.hpp`, `polyfill.hpp` | `-fno-exceptions` forbids throwing `std::shared_ptr` control block; `ZeroizingAllocator` returning `nullptr` is UB; `ZeroizedVector::assign` self-aliasing bug. | Use single-alloc intrusive `detail::RetentionPin` (`new (std::nothrow)`, `sizeof == 4 B`); remove `ZeroizingAllocator`; make `ZeroizedVector::assign()` self-overlap-safe (`std::memmove` / alloc-before-wipe). |
| **`ARB-SEC-008`** | **`MAJOR`** | `nvs_sec.hpp`, `polyfill.hpp` | Bypassable `requires(Enabled)` allows `from_efuse<true>()` on S0. | Enforce `requires(Enabled && kCap)` on every gated template. |
| **`ARB-SEC-009`** | **`MAJOR`** | `config.hpp`, `src/sec_nvs.cpp` | `nvs_sec_provider.c` compiles when `!CONFIG_NVS_SEC_KEY_PROTECT_NONE`; `register_hmac` works on S1 even when `CONFIG_NVS_ENCRYPTION=n`. | Lock `kHasNvsSecProvider = !CONFIG_NVS_SEC_KEY_PROTECT_NONE`, `kHasNvsSecFlashEnc = kHasNvsEncryption && CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC`, `kHasNvsSecHmac = kHasHmacHardware && kHasNvsSecProvider`. |
| **`ARB-SEC-010`** | **`MAJOR`** | `polyfill.hpp` / `Signer::from_rsa_ds`, `SignerBackend` | `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL` defaults `n`; PSA RSA-DS owns audited padding; redundant `SignerBackend` signature. | Add `AsymmetricSigAlg alg` to `Signer::from_rsa_ds()`, set `Signer::kIsHwAccelerated = kHasPsaRsaDsDriver`, route exclusively via PSA RSA-DS (return `Error::not_supported()` if driver off; NO hand-rolled padding), tighten `SignerBackend` to `b.sign_hash(digest, out)`. |
| **`ARB-SEC-011`** | **`MAJOR`** | `src/sec_polyfill.cpp` / empty HMAC & S2 DRAM assert | `esp_hmac_calculate` rejects `nullptr` even for `len==0`; S2 `esp_ds.c:223` asserts internal DRAM + 4B alignment for `p_data`. | Pass `&kEmptyByte` when `message.empty()`; allocate temp `esp_ds_p_data_t` via `heap_caps_calloc(..., MALLOC_CAP_INTERNAL \| MALLOC_CAP_8BIT)` (zeroized before free); `ds_encrypt_params` writes into `RsaDsEncryptedBlob &out_blob` (+ `RsaDsDataContext::encrypt_and_create()`). |
| **`ARB-SEC-012`** | **`MAJOR`** | `crypto_ops.hpp` / rvalue borrowing & asym ops | Rvalue `PsaKeyHandle` can dangle into storing APIs; `AsymmetricEncAlg` lacked free functions. | Delete `PsaKeyHandle::view() const &&` & `operator PsaKeyView() const &&`; add `asymmetric_encrypt`, `asymmetric_decrypt`, `sign_message`, `verify_message`. |
| **`ARB-SEC-013`** | **`MAJOR`** | `error.hpp`, `crypto_ops.hpp` | `IDF_CPP_EXPORT` must precede `[[nodiscard]]`; `KeyAttributes::raw_storage()` leaks internals. | Fix to `IDF_CPP_EXPORT [[nodiscard]]`; hide `KeyAttributes::storage_` behind `friend struct detail::KeyAttributesAccess;`. |
| **`ARB-SEC-014`** | **`MAJOR`** | `src/sec_polyfill.cpp`, `src/sec_entropy_and_locks.cpp`, `CMakeLists.txt` | `~DsSignSession()` needs 512 B scratch drain + zeroize; `BootloaderRandomEntropyGuard` needs static mutex; `PRIV_REQUIRES` needs `freertos` & `heap`. | Poll `esp_ds_is_busy()` with `vTaskDelay(pdMS_TO_TICKS(10))`, call `esp_ds_finish_sign()` into 512 B scratch + zeroize; use `StaticSemaphore_t` + `xSemaphoreCreateMutexStatic`; add `freertos` and `heap` to `PRIV_REQUIRES`. |
| **`ARB-SEC-015`** | **`MINOR`** | `error.hpp`, `types.hpp` | Missing `PsaError` bool polarity `static_assert` and several `sizes::*` helpers. | Add `static_assert(!std::is_convertible_v<PsaError, bool>)` and `sizes::{kMacMaxSize, kAeadNonceMaxSize, aead_{update,finish,verify}_output_size, cipher_{update,finish}_output_size}`. |
| **`ARB-SEC-016`** | **`MINOR`** | `crypto_ops.hpp`, `src/sec_ops.cpp` | Pimpl destructor needs complete `Impl` + uniform wipe-before-free. | Use `std::unique_ptr<Impl, ImplDeleter>` with out-of-line `ImplDeleter::operator()` performing `psa_*_abort()` + `mbedtls_platform_zeroize()` + `delete`. |
| **`ARB-SEC-017`** | **`MINOR`** | `components/idf_cpp/include/idf_cpp/idf_cpp.hpp` | Defer umbrella wiring until integration. | Keep `idf_cpp/sec/sec.hpp` self-contained; wire root `idf_cpp/idf_cpp.hpp` at Wave 1B.1 / WS 1B.4 integration. |

---

## 4. Binding Rulings (`Q1`–`Q5`, `Esc 1`–`Esc 5`)

1. **Multi-Part PSA Ops (Q1):** LOCKED **Heap-Pinned Pimpl (`std::unique_ptr<Impl, ImplDeleter>` via `new (std::nothrow)`)** for all 5 multi-part ops; `KeyAttributes` inline 48 B aligned (`0` heap); all one-shot PSA free functions strictly stack (`0` heap).
2. **Polyfill #6 (Q2/Q3):** Concrete move-only `MacEngine` (`kIsHwAccelerated = kHasHmacHardware`; S1 `from_efuse` one-shot via `esp_hmac_calculate` + `constant_time_equal`, portable `from_psa_key`/`from_raw_hmac_sha256`) and `Signer` (`kIsHwAccelerated = kHasPsaRsaDsDriver`; S1 `from_rsa_ds(ctx, alg, opts)` routed via PSA RSA-DS driver returning `Error::not_supported()` if driver disabled, NO hand-rolled padding; portable `from_psa_key`/`from_owned_psa_key`).
3. **NVS Security Provider (Q4 / Esc 2):** `PRIV_REQUIRES nvs_flash nvs_sec_provider esp_partition`; expose `void *NvsSecScheme::native_scheme() const noexcept`; exact Kconfig linkage guards per `ARB-SEC-009`.
4. **Entropy & ZeroizedVector (Q5):** Static FreeRTOS mutex (`StaticSemaphore_t`) in `BootloaderRandomEntropyGuard`; custom non-throwing overlap-safe `ZeroizedVector<T>`; `ZeroizingAllocator<T>` removed.
5. **Header Isolation (Esc 1, 3, 4, 5):** ZERO `#include` of `psa/*`, `mbedtls/*`, `esp_hmac.h`, `esp_ds.h`, `esp_crypto_*`, `nvs_sec_provider.h`, or `bootloader_random.h` in `include/idf_cpp/sec/*.hpp`; ZERO occurrences of `mbedtls_psa_crypto_free` anywhere in `components/idf_cpp_sec/`.

---

## 5. Locked Seam #5 Interop & Component Spec (`components/idf_cpp_sec/`)

- **`CMakeLists.txt`:** `REQUIRES idf_cpp_core soc`, `PRIV_REQUIRES mbedtls esp_security nvs_flash nvs_sec_provider bootloader_support esp_partition freertos heap`, strict `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`.
- **Public Headers (`9`):** `idf_cpp/sec/{config,error,zeroize,types,crypto_ops,entropy_and_locks,nvs_sec,polyfill,sec}.hpp`.
- **Sources (`6`):** `src/sec_{error,zeroize,ops,entropy_and_locks,nvs,polyfill}.cpp`.
- **Tier-B Doc:** `docs/api/sec.md`.
- **Locked Seam #5 Exports for `idf_cpp_tls`:**
  1. `idf_cpp::sec::ensure_psa_initialized() -> PsaStatus`
  2. `idf_cpp::sec::PsaKeyHandle` & `idf_cpp::sec::PsaKeyView` (`id().raw() -> uint32_t`, rvalue `view() const && = delete`)
  3. `idf_cpp::sec::RsaDsDataContext` (copyable 4 B intrusive-refcounted handle owning pinned `{ esp_ds_data_t; esp_ds_data_ctx_t }`, exposing `const void *native_ds_data_ctx() const noexcept`, `rsa_length()`, `efuse_key_id()`, `is_valid()`)
  4. `idf_cpp::sec::zeroize()` / `ZeroizedArray` / `ZeroizedVector` & `PsaError`
