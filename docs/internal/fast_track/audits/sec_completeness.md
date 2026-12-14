# `idf_cpp_sec` (`namespace idf_cpp::sec`) — Tier-1 Blind Completeness Inventory

- **Component / Chunk / Seam / Wave:** `idf_cpp_sec` / `namespace idf_cpp::sec` / Chunk `C10A` / Seam #5 / Wave 1B.1
- **Clean-Room Status:** Strictly blind to all ESP-IDF `test_apps/` and any `sec` design draft. Derived exclusively from `docs/fast_track/inputs/sec_leg2_surface.json`, `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md`, `AGENTS.md`, `docs/DECISIONS.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`, `docs/fast_track/audits/nimble_completeness.md`, raw ESP-IDF v6.1 public headers, supporting `.rst` / `Kconfig` / `CMakeLists.txt` / `.c` / `soc_caps.h`, and `motivating-firmware-project` (`provisioning-security.cpp`, `wifi-nvs-store.cpp`).
- **Source Inventory Scope:**
  - **7 Active ESP-IDF Headers (`785 LOC`):**
    1. `components/bootloader_support/include/bootloader_random.h` (60 LOC)
    2. `components/esp_security/include/esp_crypto_lock.h` (141 LOC)
    3. `components/esp_security/include/esp_crypto_periph_clk.h` (72 LOC)
    4. `components/esp_security/include/esp_ds.h` (289 LOC)
    5. `components/esp_security/include/esp_ds_err.h` (23 LOC)
    6. `components/esp_security/include/esp_hmac.h` (82 LOC)
    7. `components/nvs_sec_provider/include/nvs_sec_provider.h` (118 LOC)
  - **11 Approved Layer C Headers (`11,980 LOC`):**
    1. `components/mbedtls/mbedtls/tf-psa-crypto/include/mbedtls/constant_time.h` (36 LOC — `Include-Micro`)
    2. `components/mbedtls/mbedtls/tf-psa-crypto/include/mbedtls/platform_util.h` (197 LOC — `Include-Bounded-PSA`)
    3. `components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto.h` (5,999 LOC — `Include-Bounded-PSA`, bounded v1.0 subset)
    4. `components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto_sizes.h` (1,301 LOC — `Include-Bounded-PSA`)
    5. `components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto_struct.h` (638 LOC — `Include-Bounded-PSA`)
    6. `components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto_types.h` (466 LOC — `Include-Bounded-PSA`)
    7. `components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto_values.h` (2,827 LOC — `Include-Bounded-PSA`)
    8. `components/mbedtls/port/psa_driver/include/psa_crypto_driver_esp_hmac_opaque.h` (106 LOC — `Include-Opt1`)
    9. `components/mbedtls/port/psa_driver/include/psa_crypto_driver_esp_hmac_opaque_contexts.h` (50 LOC — `Include-Opt1`)
    10. `components/mbedtls/port/psa_driver/include/psa_crypto_driver_esp_rsa_ds.h` (281 LOC — `Include-Opt1`, scoped per `AUD-L3L4-008`)
    11. `components/mbedtls/port/psa_driver/include/psa_crypto_driver_esp_rsa_ds_contexts.h` (79 LOC — `Include-Opt1`)

---

## 1. Exact C Symbol Inventory

### 1.1 Active Header 1: `bootloader_random.h` (`bootloader_support`)
Includes `<stddef.h>`. Guarded with `extern "C"`.

| Kind | Symbol | Signature / Value / Semantics |
|---|---|---|
| Function | `bootloader_random_enable` | `void bootloader_random_enable(void);` — enables SAR ADC entropy source when Wi-Fi/BT RF entropy is not running; stubbed only if `CONFIG_ESP_BRINGUP_BYPASS_RANDOM_SETTING` |
| Function | `bootloader_random_disable` | `void bootloader_random_disable(void);` — disables SAR ADC entropy source after bootloader RNG usage |
| Function | `bootloader_fill_random` | `void bootloader_fill_random(void *buffer, size_t length);` — weak symbol in `bootloader_random.c:18`; in app builds forwards directly to `esp_fill_random(buffer, length)` |

### 1.2 Active Header 2: `esp_crypto_lock.h` (`esp_security`)
Includes `"soc/soc_caps.h"`. Guarded with `extern "C"`.

| Kind | Guard | Symbols | Locking Behavior (`esp_crypto_lock.c`) |
|---|---|---|---|
| Functions | `#ifdef SOC_HMAC_SUPPORTED` | `esp_crypto_hmac_lock_{acquire,release}` | Acquires `s_crypto_hmac_lock` AND internally acquires SHA/AES lock (releases in reverse) |
| Functions | `#ifdef SOC_DIG_SIGN_SUPPORTED` | `esp_crypto_ds_lock_{acquire,release}` | Acquires `s_crypto_ds_lock` -> `hmac_lock` (-> `sha_aes_lock`) -> `mpi_lock`; releases in reverse |
| Functions | `#if defined(SOC_SHA_SUPPORTED) \|\| defined(SOC_AES_SUPPORTED)` | `esp_crypto_sha_aes_lock_{acquire,release}` | Protects shared SHA/AES hardware engines |
| Functions | `#if defined(SOC_SHA_CRYPTO_DMA) \|\| defined(SOC_AES_CRYPTO_DMA)` | `esp_crypto_dma_lock_{acquire,release}` | Shares `s_crypto_sha_aes_lock` on `esp32s2`; absent on `esp32` / `esp32s3` |
| Functions | `#ifdef SOC_MPI_SUPPORTED` | `esp_crypto_mpi_lock_{acquire,release}` | Protects RSA/MPI hardware accelerator |
| Functions | `#ifdef SOC_ECC_SUPPORTED` / `SOC_ECDSA_SUPPORTED` / `SOC_KEY_MANAGER_SUPPORTED` | `esp_crypto_{ecc,ecdsa,key_manager}_lock_*` | **Absent on all S0+S1 (`esp32`, `esp32s2`, `esp32s3`)** |

### 1.3 Active Header 3: `esp_crypto_periph_clk.h` (`esp_security`)
**WARNING (Header/Source Linkage Mismatch):** Declares all 8 functions unconditionally without `SOC_*` guards, whereas `esp_crypto_periph_clk.c` gates their definitions (`aes`/`sha`/`mpi` on all S0+S1; `hmac`/`ds` ONLY when `SOC_* && !CONFIG_IDF_TARGET_ESP32S2`; `ecc`/`ecdsa`/`key_mgr` absent on all S0+S1).

### 1.4 Active Header 4: `esp_ds_err.h` (`esp_security`)
Does NOT `#include "esp_err.h"` itself. Defines `ESP_ERR_HW_CRYPTO_DS_HMAC_FAIL` (`0xc001`), `ESP_ERR_HW_CRYPTO_DS_INVALID_KEY` (`0xc002`), `ESP_ERR_HW_CRYPTO_DS_INVALID_DIGEST` (`0xc004`), `ESP_ERR_HW_CRYPTO_DS_INVALID_PADDING` (`0xc005`).

### 1.5 Active Header 5: `esp_hmac.h` (`esp_security`)
**HARD TARGET GATE:** Line 14 `#if !SOC_HMAC_SUPPORTED && !CI_HEADER_CHECK` emits `#error`. Including on S0 (`esp32`) fails compilation. Exposes `hmac_key_id_t` (`HMAC_KEY0..HMAC_KEY5`, `HMAC_KEY_MAX=8`), `hmac_hal_output_t`, `esp_hmac_calculate`, `esp_hmac_jtag_enable`, `esp_hmac_jtag_disable`.

### 1.6 Active Header 6: `esp_ds.h` (`esp_security`)
**S0 INCLUDE BUG:** Line 10 `#include "esp_hmac.h"` is unguarded outside `#ifdef SOC_DIG_SIGN_SUPPORTED` (line 15), failing on S0 (`esp32`). Exposes `ESP_DS_*` constants (`ESP_DS_IV_LEN=16`, `ESP_DS_C_LEN=1584`, `ESP_DS_DATA_KEY_SIZE=32`), `esp_ds_key_type_t`, `esp_digital_signature_length_t` (`1024=31`, `2048=63`, `3072=95`, `4096=127`), `esp_ds_context_t`, `esp_ds_data_t`, `esp_ds_p_data_t`, `esp_ds_sign`, `esp_ds_start_sign`, `esp_ds_is_busy`, `esp_ds_finish_sign`, `esp_ds_encrypt_params`, `esp_ds_encrypt_params_using_key_type`.

### 1.7 Active Header 7: `nvs_sec_provider.h` (`nvs_sec_provider`)
Error base `0xF000` (`ESP_ERR_NVS_SEC_HMAC_*` on `SOC_HMAC_SUPPORTED`), `nvs_sec_scheme_id_t`, `nvs_sec_config_flash_enc_t`, `nvs_sec_config_hmac_t`, C99 `NVS_SEC_PROVIDER_CFG_*_DEFAULT()` macros, `nvs_sec_provider_register_flash_enc` (only compiled if `CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC`), `nvs_sec_provider_register_hmac` (only if `CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC`), `nvs_sec_provider_deregister` (omitted if `CONFIG_NVS_ENCRYPTION=n` or `CONFIG_NVS_SEC_KEY_PROTECT_NONE=y`).

### 1.8 Approved Layer C Headers (11 Headers)
- **`mbedtls/constant_time.h`:** Missing `extern "C"` guard! `int mbedtls_ct_memcmp(const void *a, const void *b, size_t n);`.
- **`mbedtls/platform_util.h`:** `void mbedtls_platform_zeroize(void *buf, size_t len);`.
- **`psa/crypto_{types,struct,values,sizes}.h` & `psa/crypto.h`:** Bounded v1.0 subset (`psa_crypto_init()`, `KeyAttributes`, `PsaKeyHandle`, Hash/MAC/Cipher/AEAD/KDF/Sign/Verify/KeyAgreement/Random). **WARNING:** `psa/crypto.h:5997` unconditionally `#include "crypto_extra.h"` (which declares `mbedtls_psa_crypto_free`!). Never include `psa/crypto.h` in public `.hpp`.
- **`psa_crypto_driver_esp_hmac_opaque[_contexts].h`:** `PSA_KEY_LOCATION_ESP_HMAC` (`0x800002`), `PSA_KEY_LIFETIME_ESP_HMAC[_VOLATILE]`, `esp_hmac_opaque_key_t` (gated on `ESP_HMAC_OPAQUE_DRIVER_ENABLED` / `SOC_HMAC_SUPPORTED`). Strictly **one-shot** (`psa_mac_update` fails with `PSA_ERROR_BAD_STATE` on second non-empty update).
- **`psa_crypto_driver_esp_rsa_ds[_contexts].h`:** Scoped per `AUD-L3L4-008` strictly to `PSA_KEY_LOCATION_ESP_RSA_DS` (`0x800003`), `PSA_KEY_LIFETIME_ESP_RSA_DS[_VOLATILE]`, `esp_ds_data_ctx_t`, `esp_rsa_ds_opaque_key_t`, and `esp_rsa_ds_opaque_set_session_timeout(int timeout_ms)` (monotonically increasing only). ITS format/parse helpers deferred. Volatile RSA-DS stores raw pointers only (buffers MUST outlive key handle). `RSA_PSS`/`RSA_OAEP` require `CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y`.

---

## 2. Kconfig & S0/S1 Capability Summary
- `SOC_HMAC_SUPPORTED` / `SOC_DIG_SIGN_SUPPORTED`: `0` on S0 (`esp32`), `1` on S1 (`esp32s2`, `esp32s3`).
- `SOC_SHA_CRYPTO_DMA` / `SOC_AES_CRYPTO_DMA`: `1` on `esp32s2` only (`esp_crypto_dma_lock_*`).
- `esp_crypto_{hmac,ds}_enable_periph_clk`: defined on `esp32s3` only (`!CONFIG_IDF_TARGET_ESP32S2`).
- `esp_ds_encrypt_params*` `p_data` on `esp32s2` asserts internal DRAM + 4-byte alignment.
- `CONFIG_NVS_ENCRYPTION` defaults `n` unless `SECURE_FLASH_ENC_ENABLED=y`; `nvs_sec_provider_*` must be Kconfig-gated so default builds link cleanly.
- `CONFIG_MBEDTLS_HARDWARE_RSA_DS_PERIPHERAL` defaults `n` (S1 only).
- **Zero ISR safety** across all `idf_cpp::sec` operations (FreeRTOS mutexes / flash / NVS).

---

## 3. Escalations for Neon Arbiter (`ESCALATION_REQUIRED`)
1. `esp_ds.h` unguarded `#include "esp_hmac.h"` breaks S0 -> isolate C headers in `src/*.cpp` behind `#if SOC_*`.
2. `nvs_sec_provider.h` vs `.c` Kconfig omission -> gate `NvsSecProvider` factories behind `CONFIG_NVS_ENCRYPTION && !CONFIG_NVS_SEC_KEY_PROTECT_NONE` and scheme macros.
3. `esp_crypto_periph_clk.h` header/source mismatch -> gate `hmac`/`ds` clocks on `SOC_* && !CONFIG_IDF_TARGET_ESP32S2`, omit S2+ `ecc`/`ecdsa`/`key_mgr`.
4. `psa/crypto.h:5997` unconditional `#include "crypto_extra.h"` -> keep `psa/crypto.h` strictly inside `src/*.cpp` (zero leakage of `mbedtls_psa_crypto_free` into public `.hpp`).
5. `bootloader_random.h` vs `psa_generate_random()` -> use `psa_generate_random()` for `idf_cpp::sec::random_bytes()` and wrap `bootloader_random.h` strictly as early/non-RF ADC entropy guard.
