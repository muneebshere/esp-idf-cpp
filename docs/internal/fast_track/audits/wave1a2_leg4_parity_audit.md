# Wave 1A.2 Leg-4 Independent Test Parity Audit Report (`idf_cpp_http` + `idf_cpp_nimble`)

**Overall Verdict:** **`FAIL`** *(Per-slice breakdown: **`idf_cpp_http` (Stage 1A Server Slice): `PASS`** [0 BLOCKER, 0 MAJOR, 1 MINOR]; **`idf_cpp_nimble`: `FAIL`** [3 BLOCKER, 2 MAJOR, 2 MINOR] — blocked on inactive `#if`/CMake branch bugs and `ADR-008` `TEST_PASS()` skip).*

---

## 1. Raw-First Tool Verification Trace

All authoritative rules, Leg-1 ledgers, and raw ESP-IDF v6.1 C test/header/CMake sources were inspected **strictly before** opening any stripped `.hpp` or mirrored `.cpp` file:

1. **Governance & Ledgers (Step 1):**
   - `${WORKSPACE_ROOT}\docs\playbooks\INDEPENDENT_AUDIT_PLAYBOOK.md`
   - `${WORKSPACE_ROOT}\docs\playbooks\MCP_TOOLING_PLAYBOOK.md`
   - `${WORKSPACE_ROOT}\docs\phase1\01_CPP_CORE_CHARTER.md`
   - `${WORKSPACE_ROOT}\docs\fast_track\ledgers\http_s1a_test_ledger.json` (`10` S0 tests)
   - `${WORKSPACE_ROOT}\docs\fast_track\ledgers\nimble_test_ledger.json` (`7` S0 tests + `memory_release` notes)
2. **Raw ESP-IDF v6.1 C Test Suites & Headers (Step 2 — formed independent baseline first):**
   - `${IDF_PATH}\components\esp_http_server\test_apps\main\test_http_server.c` & `pytest_esp_http_server_ut.py`
   - `${IDF_PATH}\components\esp_http_server\include\esp_http_server.h`
   - `${IDF_PATH}\components\bt\test_apps\basic_unit_test\main\{test_bt_common.c,test_smp.c,test_tinycrypt_ecc.c,test_bt_main.c}` & `pytest_basic_unit_test.py`
   - `${IDF_PATH}\components\bt\test_apps\memory_release\main\test_app_main.c` & `pytest_memory_release.py`
   - `${WORKSPACE_ROOT}\sdkconfig.defaults`
3. **Stripped `.hpp` Contracts & Mirrored C++26 Tests (Step 3 — opened only after baseline formed):**
   - `build/stripped_headers/wave1a2_http/include/idf_cpp/http/{http,server}.hpp`
   - `build/stripped_headers/wave1a2_nimble/include/idf_cpp/bt/nimble/{nimble,config,error,types,host,mbuf,gap_service,bond_store}.hpp`
   - `main/test_http_mirrored.cpp` & `main/test_nimble_mirrored.cpp`
4. **Adversarial Cross-Verification (Raw IDF internals + CMake + `beruang-lsp-mcp`):**
   - Raw IDF sources: `esp_http_server/src/esp_httpd_priv.h`, `bt/common/tinycrypt/include/tinycrypt/ecc.h`, `bt/host/nimble/nimble/porting/nimble/src/nimble_port.c`, `bt/controller/esp32/bt.c`, `bt/test_apps/basic_unit_test/main/CMakeLists.txt`, `bt/CMakeLists.txt`, `bt/common/CMakeLists.txt`, `unity/unity/src/{unity.h,unity_internals.h}`
   - Workspace CMake: `main/CMakeLists.txt`, `components/idf_cpp/CMakeLists.txt`, `components/idf_cpp_http/CMakeLists.txt`, `components/idf_cpp_nimble/CMakeLists.txt`
   - `beruang-lsp-mcp`: `lsp_wait_for_diagnostics` on `main/test_http_mirrored.cpp` (`0` errors, `2` `unused-includes` warnings) and `main/test_nimble_mirrored.cpp` (`0` errors, `5` `unused-includes` warnings).

---

## 2. Accounting Verification Table (`10 / 10` HTTP + `7 / 7` BT + `MEM-01` + C++26 Contracts)

### A. `idf_cpp_http` (`esp_http_server` — `10 / 10` matched, `0` missing, `0` extra)

| Ledger ID | Raw ESP-IDF v6.1 Source | Mirrored C++26 Test / Proof | Accounting & Parity Status |
| :--- | :--- | :--- | :--- |
| `TC-001` | `test_http_server.c:183` (`Leak Test`) | `test_http_mirrored.cpp:253` | **Exact 1:1** (2 concurrent `HttpServer`s, `uxTaskGetNumberOfTasks()` +1/-1 baseline) |
| `TC-002` | `test_http_server.c:226` (`Basic Functionality Tests`) | `test_http_mirrored.cpp:320` | **Exact 1:1** (8 max, 9th fail, unreg/double-unreg, re-reg/dup, full unreg + `#if CONFIG_HTTPD_WS_SUPPORT` 8x WS subprotocol heap leak check) |
| `TC-003` | `test_http_server.c:238` (`URI Wildcard Matcher Tests`) | `test_http_mirrored.cpp:420` | **Exact 1:1** (all `37 / 37` vectors verified entry-by-entry + non-NUL slice test) |
| `TC-004` | `test_http_server.c:303` (`Max Allowed Sockets Test`) | `test_http_mirrored.cpp:489` | **Exact 1:1 + C++26 bounds** (default ok, +1 fail, plus `stack_size == 0` and `> 65535` `invalid_arg`) |
| `TC-005` | `test_http_server.c:322` (`Interface Binding Test`) | `test_http_mirrored.cpp:534` | **Matched w/ documented C++26 contract** (`nullopt`, `"lo0"`, `""` → `invalid_arg` per `server.hpp:250`, `"nonex"` fail, 2 concurrent servers) |
| `TC-006` | `test_http_server.c:395` (`httpd_resp_set_hdr` CRLF) | `test_http_mirrored.cpp:601` | **Exact 1:1** (all 3 CRLF/LF value & field assertions → `ESP_ERR_INVALID_ARG`) |
| `TC-007` | `test_http_server.c:410` (`httpd_resp_set_status` CRLF) | `test_http_mirrored.cpp:622` | **Exact 1:1 + bonus** (`set_status` CRLF/LF + `send_custom_err` CRLF/LF) |
| `TC-008` | `test_http_server.c:420` (`httpd_resp_set_type` CRLF) | `test_http_mirrored.cpp:648` | **Exact 1:1** (`set_type` CRLF/LF → `ESP_ERR_INVALID_ARG`) |
| `TC-009` | `test_http_server.c:449` (`httpd_queue_work` saturation) | `test_http_mirrored.cpp:665` | **Exact 1:1 + leak proof** (ctrl mbox flood, `ESP_FAIL`, `0 < ok <= MBOX`, `runs == ok`, `live_callbacks == 0`, guarded for `CONFIG_HTTPD_QUEUE_WORK_BLOCKING`) |
| `TC-010` | `test_http_server.c:493` (`WS recv failure`) | `test_http_mirrored.cpp:740` | **Matched** (`WsFrameInfo`, 1-arg/2-arg `recv_ws_frame`, `ws_client_info`, `ws_send_frame_async`, `#if __has_include("esp_httpd_priv.h")` white-box check, `TEST_IGNORE_MESSAGE` when `CONFIG_HTTPD_WS_SUPPORT=n`) |
| `C++-01`/`02` | `server.hpp` contracts (`ADR-003`/`007`) | `test_http_mirrored.cpp:63-169, 827` | **Complete** (`HttpServerView` copyable/external C handle borrowing, `UriRegistration` move-only RAII/`release()`/`unregister()`, `AsyncHttpRequest` move-only, `zstring_view` negative proofs, `HttpMethod`/`HttpErrorCode` strong enums, `kWsSupported` `static_assert`) |

### B. `idf_cpp_nimble` (`bt` — `7 / 7` present in source, `MEM-01` + `CPP-01..05` present, **BUT `TC-004`–`TC-007` & `ensure_nvs_ready()` silently disabled by `main/CMakeLists.txt`**)

| Ledger ID | Raw ESP-IDF v6.1 Source | Mirrored C++26 Test / Proof | Accounting & Parity Status |
| :--- | :--- | :--- | :--- |
| `TC-001` | `test_bt_common.c:20` (`bt_controller_git_commit_check`) | `test_nimble_mirrored.cpp:445` | **Exact 1:1** (`CONFIG_IDF_TARGET_ESP32 && CONFIG_BT_ENABLED && CONFIG_BT_CONTROLLER_ENABLED`) |
| `TC-002` | `test_smp.c:55` (`ble_smp_public_key_check`) | `test_nimble_mirrored.cpp:456` | **Exact 1:1** (legacy `CONFIG_BT_SMP_CRYPTO_STACK_NATIVE`, inactive in v6.1 Kconfig) |
| `TC-003` | `test_smp.c:89` (`ble_smp_set_clear_static_passkey`) | `test_nimble_mirrored.cpp:490, 531, 152-164` | **Bluedroid branch blocked by `AUD-002`**; always-on C++26 `HostConfig` `SmIoCap`/`KeyDistFlags`/`sm_static_passkey` + `static_assert(!requires{...})` proofs **sound** |
| `TC-004` | `test_tinycrypt_ecc.c:65` (`p256_public_key_check`) | `test_nimble_mirrored.cpp:595` | **Body 1:1, BUT SILENTLY COMPILED OUT (`AUD-002`) + `-Werror=unused-const-variable` (`AUD-003`)** |
| `TC-005` | `test_tinycrypt_ecc.c:96` (`p256_vli_mmod_fast`) | `test_nimble_mirrored.cpp:626` | **Body 1:1, BUT SILENTLY COMPILED OUT (`AUD-002`) + `-Werror=unused-const-variable` (`AUD-003`)** |
| `TC-006` | `test_tinycrypt_ecc.c:114` (`p192_public_key_check`) | `test_nimble_mirrored.cpp:640` | **Body 1:1, BUT SILENTLY COMPILED OUT (`AUD-002`) + `-Werror=unused-const-variable` (`AUD-003`)** |
| `TC-007` | `test_tinycrypt_ecc.c:146` (`p192_vli_mmod_fast`) | `test_nimble_mirrored.cpp:672` | **Body 1:1, BUT SILENTLY COMPILED OUT (`AUD-002`) + `-Werror=unused-const-variable` (`AUD-003`)** |
| `MEM-01` | `memory_release/main/test_app_main.c:84` | `test_nimble_mirrored.cpp:1028` | **Broken in 4 ways:** `AUD-001` (`if constexpr` compile fail when GAP disabled), `AUD-002` (`ensure_nvs_ready()` silent no-op), `AUD-004` (false `TEST_PASS()` on QEMU), `AUD-005` (`longjmp` teardown leak) |
| `CPP-01..05` | `error/types/config/host/mbuf/gap_service/bond_store.hpp` | `test_nimble_mirrored.cpp:88-363, 691-1023` | **Strong coverage** of `HostError`/`BleHciError`, `BleAddress`, `BleUuid`, `UniqueMbuf`, `HostSessionInitialized`/`Running` rvalue-only transitions, `esp32s2` (`SOC_BT_SUPPORTED == 0`) & `<false>` template gates, `GapService`, `BondStore`/`NvsBondStore` (minor: `NvsBondStore::init()` not called at runtime in `MEM-01`) |

---

## 3. Prioritized Findings Table

| Finding ID | Severity | File / Header / Symbol | Independent Evidence (Raw C / CMake / LSP) | Author Implementation vs. Required Correction |
| :--- | :--- | :--- | :--- | :--- |
| `AUD-001` | **`BLOCKER`** | `main/test_nimble_mirrored.cpp:1093-1110` (`MEM-01` `if constexpr (kGapServiceEnabled)`) | `host.hpp:178-185` and `gap_service.hpp:46-75` gate `init_gap_service()`, `set_gap_device_name()`, `GapService::set_appearance()`, `appearance()`, and `copy_device_name()` via `requires(Enabled && kGapServiceEnabled)`. In C++20/26, inside a **non-template** function (`TEST_CASE(...)`), a discarded `if constexpr (false)` branch still performs overload resolution and constraint checking on non-dependent calls, causing a hard compile error whenever `CONFIG_BT_NIMBLE_ENABLED=y` with `CONFIG_BT_NIMBLE_GAP_SERVICE=n` or `CONFIG_BT_NIMBLE_GATT_SERVER=n`. | Replace `if constexpr (idf_cpp::bt::nimble::kGapServiceEnabled)` with `#if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)` (matching line 332) or a generic lambda with dependent `<GapEn>`. |
| `AUD-002` | **`BLOCKER`** | `main/CMakeLists.txt:12` & `main/test_nimble_mirrored.cpp:50-74, 419-428, 485-529, 591-686` | `main/CMakeLists.txt:12` specifies explicit `REQUIRES ...` omitting `bt` and `nvs_flash` (disabling ESP-IDF's implicit-all-components rule for `main`), while `components/idf_cpp_nimble/CMakeLists.txt:22` keeps `bt` and `nvs_flash` strictly in `PRIV_REQUIRES`. Thus `__has_include("nvs_flash.h")` (`:51,:420`), `__has_include("tinycrypt/ecc.h")` (`:72,:593`), and `__has_include("esp_gap_ble_api.h")` (`:64,:489`) **all evaluate to `0`** even when BT/NimBLE/TinyCrypt are enabled — silently making `ensure_nvs_ready()` a no-op (runtime NVS failure on HIL `MEM-01`) and silently compiling out `TC-004`–`TC-007` and Bluedroid `TC-003`. | In `main/CMakeLists.txt`, conditionally add `nvs_flash` and (when `CONFIG_BT_ENABLED` is set) `bt` to `PRIV_REQUIRES` (preserving `esp32s2` `SOC_BT_SUPPORTED == 0` build cleanliness), and test-compile `test_nimble_mirrored.cpp` under a BT/NimBLE+TinyCrypt sdkconfig. |
| `AUD-003` | **`BLOCKER`** | `main/test_nimble_mirrored.cpp:70-74` (`#include "tinycrypt/ecc.h"`) | Raw `components/bt/common/tinycrypt/include/tinycrypt/ecc.h:186` defines `static const struct uECC_Curve_t curve_secp256r1` (and `:235` `curve_secp192r1`). `components/bt/CMakeLists.txt:112` suppresses `-Wno-unused-const-variable` only on `bt`, whereas `main/CMakeLists.txt:16-23` enforces `-Wall -Wextra -Werror`. Once `bt` is visible (`AUD-002`), including `tinycrypt/ecc.h` in `main` fails with `-Werror=unused-const-variable`. | Wrap `#include "tinycrypt/ecc.h"` in `#pragma GCC diagnostic push` / `#pragma GCC diagnostic ignored "-Wunused-const-variable"` / `#pragma GCC diagnostic pop` (matching `test_http_mirrored.cpp:48-51`). |
| `AUD-004` | **`MAJOR`** | `main/test_nimble_mirrored.cpp:1030-1034` (`MEM-01` QEMU skip) | `if (!has_hw_efuse_mac()) { TEST_PASS(); return; }` reports a false **`PASS`** in Unity on QEMU without executing any NimBLE lifecycle assertions, violating `ADR-008` ("never claim hardware parity for compile-only/skipped paths"). Contrast `test_http_mirrored.cpp:819` (`TEST_IGNORE_MESSAGE`). | Replace `TEST_PASS(); return;` with `TEST_IGNORE_MESSAGE("QEMU omits BT controller/PHY hardware; requires physical S0/S3 HIL");`. |
| `AUD-005` | **`MAJOR`** | `main/test_nimble_mirrored.cpp:1053-1248` (`MEM-01` Unity `longjmp` cleanup) | Raw `unity_internals.h:785` implements `TEST_ASSERT_*` via `longjmp(Unity.AbortFrame, 1)`, skipping C++ destructors (`~HostSessionRunning()`, `~HostSessionInitialized()`) and `vSemaphoreDelete(sync_sem)` (`:1241`). Any failed mid-loop assertion leaves `nimble_host` running with dangling stack captures (`&reset_count`, `sync_sem`) and locks the singleton NimBLE host permanently. Contrast `test_http_mirrored.cpp:398-400, 717-724`. | Record failure state / stop `run_res` (or `init_res`) and call `vSemaphoreDelete(sync_sem)` **before** invoking Unity assertions that can `longjmp`. |
| `AUD-006` | **`MINOR`** | `main/test_http_mirrored.cpp:30, 36`; `main/test_nimble_mirrored.cpp:27, 28, 32, 41, 43` | `beruang-lsp-mcp` `lsp_wait_for_diagnostics` reported `2` `unused-includes` warnings in `test_http_mirrored.cpp` (`<span>`, `esp_heap_caps.h` — used only under `CONFIG_HTTPD_WS_SUPPORT`) and `5` in `test_nimble_mirrored.cpp` (`<chrono>` completely unused; `<atomic>`, `esp_heap_caps.h` only under `CONFIG_BT_NIMBLE_ENABLED`; `<cstring>`, `esp_random.h` only under `NATIVE`/`TINYCRYPT`). | Delete unused `<chrono>` from `test_nimble_mirrored.cpp` and move Kconfig-conditional includes under their matching `#if` guards (or add `// IWYU pragma: keep`). |
| `AUD-007` | **`MINOR`** | `main/test_nimble_mirrored.cpp:19, 1053-1248` (`MEM-01` `NvsBondStore` & `release_classic_bt_memory` ordering) | (1) `NvsBondStore::init()` is verified only via `static_assert`, not called at runtime in `MEM-01` under `#if CONFIG_BT_NIMBLE_NVS_PERSIST`. (2) Calling `release_classic_bt_memory()` at `:1245` *after* `HostInitMode::FullPort` (`nimble_port.c:299` already releases Classic BT on cycle 0) only hits the idempotent no-op path (`bt.c:1386-1389`); invoking it before cycle 0 on S0 with a `free_after >= free_before` check exercises real Classic BT DRAM release while preserving BLE cycles. (3) Header comment `:19` lists `[nimble][S0][QEMU][HIL][lifecycle]` for `CPP-05`, whereas actual macros cleanly split `[QEMU]` (`:938`) and `[HIL]` (`:1029`). | Add `#if defined(CONFIG_BT_NIMBLE_NVS_PERSIST) && (CONFIG_BT_NIMBLE_NVS_PERSIST)` runtime call to `NvsBondStore::init()` in `MEM-01`, exercise `release_classic_bt_memory()` before cycle 0 on S0, and align comment `:19`. |

---

## 4. Spot-Check Confirmation Sample (Verified Sound)

1. **Charter Hygiene (Both Suites):** `0` `.value()` calls, `0` `<iostream>`/`<format>`/`<print>` includes, `0` `throw`/`try`/`catch`/`dynamic_cast`/`typeid`, and `"freertos/FreeRTOS.h" // IWYU pragma: keep` placed first in both `test_http_mirrored.cpp:21` and `test_nimble_mirrored.cpp:22`.
2. **`test_http_mirrored.cpp` `TC-003` (`:420-484`):** Independently checked all `37 / 37` wildcard test vectors line-by-line against `test_http_server.c:247-290` — 100% exact match plus non-NUL-terminated slice check.
3. **`test_http_mirrored.cpp` `TC-006`–`TC-008` (`:601-660`):** Verified all CRLF/LF security rejections (`set_hdr`, `set_status`, `set_type`, plus `send_custom_err`) return `ESP_ERR_INVALID_ARG`, paired with compile-time `static_assert` proofs rejecting raw `std::string_view` / `nullptr` / mutable `char[N]`.
4. **`test_http_mirrored.cpp` `TC-009` & `C++-01` (`:665-735, 827-915`):** Verified `CallbackTracker` atomic lifetime counting proves zero leaked `WorkCallback`/`UriHandler`/`ErrHandler` allocations on mbox saturation, `~UriRegistration()`, `release()` + `server.stop()`, and externally C-owned `HttpServerView{raw_handle}` cleanup; server is stopped and semaphore deleted before Unity assertions.
5. **`test_nimble_mirrored.cpp` `CPP-01`–`CPP-03` (`:691-932`):** Verified `HostError::att(1)` (`0x101`) zero-collision against `idf_cpp::errc::no_mem`, `BleAddress` LE↔MSB `MacAddress` roundtrip and all 4 `RandomAddressSubtype` classifications, and `BleUuid` SIG-Base normalization (`operator==`) vs `identical_encoding()`.
6. **`test_nimble_mirrored.cpp` `CPP-04` (`:88-363`):** Verified dependent concept probes cleanly enforce move-only ownership, rvalue-only `start()`/`stop()`, `HostConfig` strong enum/bitmask/passkey safety, `<false>` explicit template gates across all 22 gated symbols, and `esp32s2` (`SOC_BT_SUPPORTED == 0`) compile-time gating of `ControllerMemory` / `release_*_bt_memory()`.
7. **`test_nimble_mirrored.cpp` `TC-005` / `TC-007` (`:636, 682`):** Verified against raw `bt/common/tinycrypt/include/tinycrypt/ecc.h:374` that `uECC_vli_isZero` returns `uECC_word_t` (`unsigned int`), so `!= 0U` has no `-Wsign-compare` issue, and `ecc.h:83-85` includes `extern "C"`.

---

## 5. Final Verdict

- **Overall Verdict:** **`FAIL`** *(must resolve `AUD-001`, `AUD-002`, `AUD-003` [`BLOCKER`] and `AUD-004`, `AUD-005` [`MAJOR`] before Wave 1A.2 Leg-4 sign-off; `AUD-006`/`AUD-007` recommended cleanup).*
- **`idf_cpp_http` (Stage 1A Server Slice):** **`PASS`** (`10 / 10` parity + C++26 contracts verified; only `1 MINOR` IWYU warning `AUD-006`).
- **`idf_cpp_nimble`:** **`FAIL`** (blocked on `AUD-001`–`AUD-005`; once fixed and compile-checked with a BT/NimBLE + TinyCrypt + GAP-disabled probe, ready for quick re-verification).
