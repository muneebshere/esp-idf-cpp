# Wave 1A.2 Leg-4 Independent Test Parity Re-Audit Report (`idf_cpp_nimble` + `idf_cpp_http` AUD-006)

**Overall Verdict:** **`PASS`** *(All `7 / 7` prior findings `AUD-001`–`AUD-007` verified completely resolved: `3 / 3 BLOCKER`, `2 / 2 MAJOR`, `2 / 2 MINOR`; `0` new defects introduced; `7 / 7` NimBLE ledger cases + `MEM-01` + `CPP-01..05` + `10 / 10` HTTP cases verified Charter-clean and IWYU-clean.)*

---

## 1. Raw-First Tool Verification Trace

Following `INDEPENDENT_AUDIT_PLAYBOOK.md`, all governance docs, manifests, raw ESP-IDF v6.1 C tests/headers/CMake files, and stripped public `.hpp` contracts were inspected **before** reading the prior audit report or remediated test files:

1. **Governance & Input Manifests (Step 1):**
   - `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`
   - `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`
   - `docs/phase1/01_CPP_CORE_CHARTER.md`
   - `docs/fast_track/ledgers/nimble_test_ledger.json` (`7` S0-compatible `bt` tests + `memory_release` harness)
   - `docs/fast_track/inputs/nimble_leg1_tests.json`, `nimble_leg2_surface.json`, `http_s1a_leg1_tests.json`, `http_s1a_leg2_surface.json`
2. **Raw ESP-IDF v6.1 C Tests, Headers & Stripped Public `.hpp` Contracts (Step 2 — independent baseline formed first):**
   - `${IDF_PATH}\components\bt\test_apps\basic_unit_test\main\{test_bt_common.c,test_bt_main.c,test_smp.c,test_tinycrypt_ecc.c}`
   - `${IDF_PATH}\components\bt\test_apps\basic_unit_test\{pytest_basic_unit_test.py,main\CMakeLists.txt}`
   - `${IDF_PATH}\components\bt\test_apps\memory_release\{main\test_app_main.c,pytest_memory_release.py}`
   - `${IDF_PATH}\components\bt\test_apps\.build-test-rules.yml`
   - `${IDF_PATH}\components\bt\common\tinycrypt\include\tinycrypt\ecc.h` (independently confirmed `static const struct uECC_Curve_t curve_secp256r1` at `:186` and `curve_secp192r1` at `:235`)
   - `build/stripped_headers/wave1a2_nimble/include/idf_cpp/bt/nimble/{nimble,config,error,types,host,mbuf,gap_service,bond_store}.hpp`
3. **Prior Audit Report & Remediated Files (Steps 3–4):**
   - `docs/fast_track/audits/wave1a2_leg4_parity_audit.md` (`AUD-001`–`AUD-007`)
   - `main/CMakeLists.txt`
   - `main/test_nimble_mirrored.cpp` (full `1,491` lines)
   - `main/test_http_mirrored.cpp` (full `919` lines)
4. **Adversarial Cross-Verification (Raw IDF CMake + Implementation Cross-Check + `beruang-lsp-mcp` + `codebase-memory-mcp`):**
   - Raw IDF CMake: `components/bt/CMakeLists.txt` (`:27, :98`), `components/bt/common/CMakeLists.txt` (`:176-180`), `components/bt/host/nimble/CMakeLists.txt`
   - Raw Unity macro expansion (`codebase-memory-mcp` `search_code` on `esp-idf-v61`): verified `UNITY_TEST_ASSERT_EQUAL_UINT8_ARRAY` (`unity_internals.h:999`) casts via `(UNITY_INTERNAL_PTR)`, safely accepting `const std::byte *`.
   - Cross-checked `components/idf_cpp_nimble/src/bond_store.cpp:166-176` (`NvsBondStore::init()` idempotency in `Initialized` phase) and `components/idf_cpp_nimble/src/host.cpp:57-72` (`release_classic_bt_memory()` S0/S3 behavior).
   - Live `beruang-lsp-mcp` `lsp_diagnostics` (`.clangd` `UnusedIncludes: Strict`):
     - `main/test_nimble_mirrored.cpp`: **`0` errors, `0` warnings, `0` `unused-includes`** (5 benign `info` `missing-includes` on Unity `TEST_CASE` macro).
     - `main/test_http_mirrored.cpp`: **`0` errors, `0` warnings, `0` `unused-includes`**.

---

## 2. Accounting & Parity Verification (`7 / 7` NimBLE Ledger + `MEM-01` + `CPP-01..05`)

| Ledger ID | Raw ESP-IDF v6.1 Source | Remediated C++26 Mirror (`main/test_nimble_mirrored.cpp`) | Status |
| :--- | :--- | :--- | :--- |
| `TC-001` | `basic_unit_test/main/test_bt_common.c:20` (`bt_controller_git_commit_check`) | `:456-463` (`CONFIG_IDF_TARGET_ESP32 && CONFIG_BT_ENABLED && CONFIG_BT_CONTROLLER_ENABLED`) | **Exact 1:1** |
| `TC-002` | `basic_unit_test/main/test_smp.c:55` (`ble_smp_public_key_check`) | `:468-494` (legacy `CONFIG_BT_SMP_CRYPTO_STACK_NATIVE`, inactive in v6.1 Kconfig) | **Exact 1:1** |
| `TC-003` | `basic_unit_test/main/test_smp.c:89` (`ble_smp_set_clear_static_passkey`) | `:499-543` (Bluedroid runtime assertions, now unblocked by `AUD-002`) + `:165-178, :545-600` (C++26 `HostConfig` `SmIoCap`/`KeyDistFlags`/`sm_static_passkey` + `static_assert(!requires{...})`) | **Exact 1:1 + C++26 parity** |
| `TC-004` | `basic_unit_test/main/test_tinycrypt_ecc.c:65` (`tinycrypt_ecc_p256_public_key_check`) | `:605-638` (now visible via `bt` `PRIV_REQUIRES` & clean under `-Werror` via `AUD-002`/`AUD-003`) | **Exact 1:1** |
| `TC-005` | `basic_unit_test/main/test_tinycrypt_ecc.c:96` (`tinycrypt_ecc_p256_vli_mmod_fast`) | `:640-651` | **Exact 1:1** |
| `TC-006` | `basic_unit_test/main/test_tinycrypt_ecc.c:114` (`tinycrypt_ecc_p192_public_key_check`) | `:653-684` (guarded on `#if uECC_SUPPORTS_secp192r1`) | **Exact 1:1** |
| `TC-007` | `basic_unit_test/main/test_tinycrypt_ecc.c:146` (`tinycrypt_ecc_p192_vli_mmod_fast`) | `:686-698` (guarded on `#if uECC_SUPPORTS_secp192r1`) | **Exact 1:1** |
| `MEM-01` | `memory_release/main/test_app_main.c:84` | `:1042-1489` (honest `TEST_IGNORE_MESSAGE` on QEMU, live NVS init, pre-cycle-0 `release_classic_bt_memory()`, 2-cycle `HostSession` + `GapService` + `NvsBondStore::init()` + `HostIdentity` + `UniqueMbuf` + `BondStore`, `longjmp`-safe teardown, `heap_caps_check_integrity_all(true)`) | **Verified Complete** |
| `CPP-01..05` | `idf_cpp/bt/nimble/{error,types,config,host,mbuf,gap_service,bond_store}.hpp` | `:98-376`, `:705-1037` (`HostError`/`BleHciError`, `BleAddress`, `BleUuid`, move-only/rvalue-only/S2/Kconfig `static_assert(!requires{...})` proofs, pre-init `Disabled`/empty `UniqueMbuf` runtime invariants) | **Verified Complete** |

---

## 3. Prior Findings Resolution Table (`AUD-001`–`AUD-007`)

| Finding ID | Prior Severity | Resolution Status | Exact File:Line Verification Evidence |
| :--- | :--- | :---: | :--- |
| `AUD-001` | **`BLOCKER`** | **RESOLVED** | `main/test_nimble_mirrored.cpp:1054-1058, :1084-1093, :1207-1224, :1398-1407`: `if constexpr (kGapServiceEnabled)` completely replaced with `#if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)` matching `config.hpp:40-45`. The only remaining `if constexpr` (`:1363`, `kSmEnabled`) touches solely unconditionally valid `HostResult`/`HostStatus`/`HostError::Code::NotSupported` expressions — zero `#if`-guarded or `requires`-gated symbols inside any `if constexpr`. |
| `AUD-002` | **`BLOCKER`** | **RESOLVED** | `main/CMakeLists.txt:1-4, :19`: defines `main_priv_requires` with unconditional `nvs_flash` and conditional `if(CONFIG_BT_ENABLED) list(APPEND main_priv_requires bt) endif()`, passed to `PRIV_REQUIRES ${main_priv_requires}`. Confirmed in raw `components/bt/CMakeLists.txt:27,98` and `components/bt/common/CMakeLists.txt:176-180` that `bt` exports `tinycrypt/include` and Bluedroid public headers via `INCLUDE_DIRS`, unblocking `ensure_nvs_ready()`, `TC-004`–`TC-007`, and Bluedroid `TC-003` while keeping BT-less `esp32s2` (`SOC_BT_SUPPORTED == 0`) builds clean. |
| `AUD-003` | **`BLOCKER`** | **RESOLVED** | `main/test_nimble_mirrored.cpp:81-88`: `#include "tinycrypt/ecc.h"` is wrapped in `#pragma GCC diagnostic push` / `#pragma GCC diagnostic ignored "-Wunused-const-variable"` / `#pragma GCC diagnostic pop`, cleanly neutralizing `static const struct uECC_Curve_t curve_secp256r1` / `curve_secp192r1` (`ecc.h:186,235`) under `main/CMakeLists.txt:23-30` `-Wall -Wextra -Werror` on both GCC 15.2.0 and `esp-clang` 21.1.3. |
| `AUD-004` | **`MAJOR`** | **RESOLVED** | `main/test_nimble_mirrored.cpp:1044-1047`: `if (!has_hw_efuse_mac())` now invokes `TEST_IGNORE_MESSAGE("QEMU omits BT controller/PHY hardware; requires physical S0/S3 HIL");` instead of `TEST_PASS(); return;`. Confirmed zero `TEST_PASS()` calls across both `test_nimble_mirrored.cpp` and `test_http_mirrored.cpp` (`ADR-008` compliant). |
| `AUD-005` | **`MAJOR`** | **RESOLVED** | `main/test_nimble_mirrored.cpp:1080-1483`: all cycle checks are captured into POD `CycleChecks checks{}` (`:1080-1159`) inside an isolated RAII block (`:1165-1389`) containing **zero** Unity assertions. Destruction order (`run_res` -> `init_res` -> `reset_count`) ensures stack captures outlive the host session; `vSemaphoreDelete(sync_sem)` runs at `:1391-1392` before any `TEST_ASSERT_*` at `:1395-1482`, making `MEM-01` 100% safe against Unity `longjmp` abort paths. |
| `AUD-006` | **`MINOR`** | **RESOLVED** | `main/test_http_mirrored.cpp:43-47` moved `<span>` and `"esp_heap_caps.h"` under `#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)`. `main/test_nimble_mirrored.cpp` deleted unused `<chrono>`, moved `<atomic>` and `"esp_heap_caps.h"` under `CONFIG_BT_ENABLED && CONFIG_BT_NIMBLE_ENABLED` (`:44-54`), and moved `<cstring>` and `"esp_random.h"` under the combined `NATIVE || TINYCRYPT` guard (`:56-64`). Live `beruang-lsp-mcp` `lsp_diagnostics` confirms **`0` `unused-includes` warnings** in both files. |
| `AUD-007` | **`MINOR`** | **RESOLVED** | (1) `NvsBondStore::init()` is now executed at runtime in `MEM-01` (`:1095-1099, :1229-1234, :1409-1413`) under `CONFIG_BT_NIMBLE_SECURITY_ENABLE && CONFIG_BT_NIMBLE_NVS_PERSIST && SOC_BLE_SUPPORTED` (verified idempotent in `src/bond_store.cpp:166-176`); (2) `release_classic_bt_memory()` is now exercised pre-cycle-0 (`:1069-1074`) with `free_after_classic_rel >= free_before_classic_rel` plus post-cycle idempotency & `heap_caps_check_integrity_all(true)` (`:1485-1488`); (3) header table lines `:14` and `:19` now match actual `TEST_CASE` tags (`[HIL][lifecycle][memory_release]` vs `[QEMU][lifecycle]`) exactly. |

---

## 4. New Findings & Charter Hygiene Check

- **New Findings (`BLOCKER` / `MAJOR` / `MINOR`):** **None (`0`).**
- **Charter Hygiene Confirmed Across Remediated Files:**
  - `0` `.value()` calls on `std::expected` / `Result` / `HostResult` / `Status` / `HostStatus`.
  - `0` `throw` / `try` / `catch` / `dynamic_cast` / `typeid` (`-fno-exceptions -fno-rtti`).
  - `0` `<iostream>` / `<format>` / `<print>` includes.
  - `"freertos/FreeRTOS.h" // IWYU pragma: keep` ordered first in both `test_nimble_mirrored.cpp:22` and `test_http_mirrored.cpp:21`.
  - All `CycleChecks` fields written in `MEM-01` are read in assertions (zero `-Wunused-*` traps); `expected_name` points strictly to string literals with static storage duration (zero dangling pointer).

---

## 5. Final Verdict

- **Verdict:** **`PASS`** — Wave 1A.2 (`idf_cpp_nimble` + `idf_cpp_http`) Leg-4 mirrored test parity is approved.
