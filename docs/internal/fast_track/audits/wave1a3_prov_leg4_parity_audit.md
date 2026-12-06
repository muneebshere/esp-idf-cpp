# Wave 1A.3 Leg-4 Independent Parity Audit Report — `idf_cpp_prov` (`main/test_prov_mirrored.cpp`)

- **Role:** Independent Leg-4 Parity Auditor (`ADR-004`, `ADR-007`, `ADR-008`, `ADR-015`)
- **Target Under Audit:** `${WORKSPACE_ROOT}\main\test_prov_mirrored.cpp` (`3,193` LOC) and `${WORKSPACE_ROOT}\main\CMakeLists.txt`
- **Final Verdict:** **`FAIL`** *(Blocked by `2` BLOCKERs and `3` MAJORs; remediate `AUD-PROV-L4-001`–`AUD-PROV-L4-005` and re-verify.)*

---

## 1. Raw-First Tool Verification Trace (Anti-Groupthink Compliance)

All governance rules, ledgers, raw ESP-IDF v6.1 `protocomm` test suites, stripped public headers, and arbiter specifications were inspected **strictly BEFORE** opening `main/test_prov_mirrored.cpp` or `main/CMakeLists.txt`:

1. **Governance & Charter (Step 0):**
   - `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`
   - `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`
   - `docs/phase1/01_CPP_CORE_CHARTER.md`
2. **Leg-1 Ledger & Leg-2 Surface Manifest (Step 1):**
   - `docs/fast_track/ledgers/prov_test_ledger.json` (`29` S0-compatible `TEST_CASE`s)
   - `docs/fast_track/inputs/prov_leg2_surface.json`
3. **Raw ESP-IDF v6.1 `protocomm` Test Suite & Component Sources (Step 2 — BEFORE opening mirrored tests):**
   - `${IDF_PATH}\components\protocomm\test_apps\main\app_main.c`
   - `${IDF_PATH}\components\protocomm\test_apps\main\test_protocomm.c` (`TC-001`–`TC-008`)
   - `${IDF_PATH}\components\protocomm\test_apps\main\test_security1.c` (`TC-009`–`TC-013`)
   - `${IDF_PATH}\components\protocomm\test_apps\main\test_security2.c` (`TC-014`–`TC-018`)
   - `${IDF_PATH}\components\protocomm\test_apps\main\test_srp.c` (`TC-019`–`TC-029`)
   - `${IDF_PATH}\components\protocomm\test_apps\{pytest_protocomm_ut.py, sdkconfig.defaults, main/CMakeLists.txt}`
   - `${IDF_PATH}\components\protocomm\{Kconfig, CMakeLists.txt, src/crypto/srp6a/esp_srp.c}`
   - `codebase-memory-mcp`: `search_code(project="esp-idf-v61", path_filter="components/protocomm/test_apps", pattern="TEST_CASE", mode="files")` -> independently confirmed `29` `TEST_CASE`s across exact `4` `.c` files (`0` omitted).
4. **Stripped Public Headers & Binding Locked Spec (Step 3 — BEFORE opening mirrored tests):**
   - `docs/fast_track/audits/prov_arbiter.md` (§1–§7, including §5 Binding Locked Contract Spec)
   - All `10` stripped headers under `build/stripped_headers/wave1a3_prov/include/idf_cpp/prov/`: `config.hpp`, `buffer.hpp`, `protobuf.hpp`, `srp.hpp`, `protocomm.hpp`, `ble_transport.hpp`, `httpd_transport.hpp`, `console_transport.hpp`, `middle_way.hpp`, `prov.hpp`
5. **Mirrored Test Suite & Post-Read Verification (Step 4 — OPENED LAST):**
   - `main/test_prov_mirrored.cpp` (lines 1–3193), `main/CMakeLists.txt`, `main/main.cpp`, `sdkconfig.defaults`, `sdkconfig`
   - Raw cross-checks after discovering defects: `managed_components/espressif__network_provisioning/proto/{network_config.proto, network_scan.proto, network_ctrl.proto}`, `managed_components/espressif__network_provisioning/src/network_scan.c`, `components/mbedtls/.../psa/crypto_struct.h`, `components/protocomm/src/transports/protocomm_nimble.c`, `components/idf_cpp_prov/src/prov_ble.cpp`, `components/unity/unity/src/unity.h`
   - `beruang-lsp-mcp`: `lsp_wait_for_diagnostics` + `lsp_diagnostics` on `main/test_prov_mirrored.cpp` -> `0` errors, `2` `unused-includes` warnings (`<atomic>`, `"esp_system.h"`).

---

## 2. Complete Parity Matrix (`TC-001`–`TC-029` & `CPP-01`–`CPP-10`)

### 2.1 Ledger Parity (`29 / 29` ESP-IDF v6.1 `protocomm` Test Cases)

| ID | Raw ESP-IDF Source | Mirrored Location | Kconfig Gate / Skip Honesty | Parity Status | Notes / Findings |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `TC-001` | `test_protocomm.c:1124` | `test_prov_mirrored.cpp:1569` | `SEC0 && SEC1` / `TEST_IGNORE_MESSAGE` | **PARTIAL** | Warmup + 7 subtests + exact `pre_start_mem == post_stop_mem`, but `r5`/`r6` inherit `AUD-PROV-L4-001` (`test-ep` never reached). |
| `TC-002` | `test_protocomm.c:1164` | `test_prov_mirrored.cpp:1601` | `SEC0` / `TEST_IGNORE_MESSAGE` | **PASS** | `test-ver` (`"<some version string>"`) + 512B random echo + `priv_ref == 1234U` verified on session 8. |
| `TC-003` | `test_protocomm.c:1169` | `test_prov_mirrored.cpp:1615` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | Full Curve25519 + SHA-256(`"test pop"`) + AES-256-CTR handshake + 512B encrypted echo on session 7. (`AUD-PROV-L4-008`: `close_session()` not exercised.) |
| `TC-004` | `test_protocomm.c:1174` | `test_prov_mirrored.cpp:1626` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | Completes Sec1 handshake on session 1, switches `sess.sec_ver = 0U`, sends plaintext to `test-ep`, verifies mismatch/rejection. |
| `TC-005` | `test_protocomm.c:1179` | `test_prov_mirrored.cpp:1635` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | Opens & handshakes session 2, verifies unopened session 3 handshake fails. |
| `TC-006` | `test_protocomm.c:1184` | `test_prov_mirrored.cpp:1644` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | Server PoP `"test pop"` vs client `"wrong pop"` on session 4 rejected. |
| `TC-007` | `test_protocomm.c:1189` | `test_prov_mirrored.cpp:1653` | `SEC1` / `TEST_IGNORE_MESSAGE` | **FAIL** | **`AUD-PROV-L4-001` (`BLOCKER`):** `run_sec1_req_endpoint()` fails at `psa_cipher_update` on uninitialized `ctx_aes` and returns `false` BEFORE ever calling `pc.handle_request("test-ep", ...)`. |
| `TC-008` | `test_protocomm.c:1194` | `test_prov_mirrored.cpp:1662` | `SEC1` / `TEST_IGNORE_MESSAGE` | **FAIL** | **`AUD-PROV-L4-001` (`BLOCKER`):** Same false-positive early return in `run_sec1_req_endpoint()` — `test-ep` is never invoked after weak all-zero pubkey rejection. |
| `TC-009` | `test_security1.c:88` | `test_prov_mirrored.cpp:1674` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | `Sec1Payload(msg=Command0, NOT_SET, sc0=NULL)` on session 200 rejected without NULL deref. (`AUD-PROV-L4-007` minor `longjmp` note.) |
| `TC-010` | `test_security1.c:159` | `test_prov_mirrored.cpp:1703` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | `Sec1Payload(msg=Command0, SC1, sc1=32B 0x55)` on session 201 rejected. |
| `TC-011` | `test_security1.c:223` | `test_prov_mirrored.cpp:1741` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | `Sec1Payload(msg=Command1, NOT_SET, sc1=NULL)` on session 202 rejected. |
| `TC-012` | `test_security1.c:294` | `test_prov_mirrored.cpp:1770` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | `Sec1Payload(msg=Command1, SC0, sc0=32B 0xAB)` on session 203 rejected. |
| `TC-013` | `test_security1.c:371` | `test_prov_mirrored.cpp:1808` | `SEC1` / `TEST_IGNORE_MESSAGE` | **PASS** | Cross-scheme `SessionData(sec_ver=1, PROTO_SEC2, S2SessionCmd0)` on session 204 rejected. |
| `TC-014` | `test_security2.c:151` | `test_prov_mirrored.cpp:1852` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | 65537B (`UINT16_MAX + 2`) `'A'` username + 384B pubkey on session 100 rejected + `heap_caps_check_integrity_all(true)`. (`AUD-PROV-L4-007` minor `longjmp` note.) |
| `TC-015` | `test_security2.c:224` | `test_prov_mirrored.cpp:1905` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | `Sec2Payload(msg=Command0, NOT_SET, sc0=NULL)` on session 101 rejected. |
| `TC-016` | `test_security2.c:302` | `test_prov_mirrored.cpp:1935` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | `Sec2Payload(msg=Command0, SC1, 64B 0x33 proof)` on session 102 rejected. |
| `TC-017` | `test_security2.c:383` | `test_prov_mirrored.cpp:1974` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | `Sec2Payload(msg=Command1, SC0, "alice" + 384B 0xAB)` on session 103 rejected. |
| `TC-018` | `test_security2.c:460` | `test_prov_mirrored.cpp:2016` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | Cross-scheme `SessionData(sec_ver=2, PROTO_SEC1, SessionCmd0)` on session 104 rejected. |
| `TC-019` | `test_srp.c:282` | `test_prov_mirrored.cpp:2058` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | `Srp6aContext::create(Ng3072)` + move semantics resetting moved-from `stage()` to `Uninitialized` + RAII teardown. |
| `TC-020` | `test_srp.c:287` | `test_prov_mirrored.cpp:2079` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | `SrpSaltVerifier::generate("wifiprov", "abcd1234", 16U)` + empty username/password/zero-salt negative checks. |
| `TC-021` | `test_srp.c:292` | `test_prov_mirrored.cpp:2097` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | `set_salt_verifier(kSec2Salt, kSec2Verifier)` + `compute_server_pubkey()` returning 384B `B` and `Stage::ServerPubkeyReady`. |
| `TC-022` | `test_srp.c:297` | `test_prov_mirrored.cpp:2122` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | `compute_server_pubkey_from_credentials("wifiprov", "abcd1234", 16U)` returning 16B salt and 384B `B`. |
| `TC-023` | `test_srp.c:302` | `test_prov_mirrored.cpp:2141` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | `compute_session_key(B)` returning 64B SHA-512 session key and `Stage::SessionKeyReady`. |
| `TC-024` | `test_srp.c:307` | `test_prov_mirrored.cpp:2163` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PARTIAL** | Subtest 1 mirrors zero-`M1` `ESP_FAIL` cleanly; Subtest 2 full SRP6a client/server flow has **`AUD-PROV-L4-005` (`MAJOR`)** ~1/256 flakiness when `A` has leading `0x00` bytes. |
| `TC-025` | `test_srp.c:312` | `test_prov_mirrored.cpp:321, 2219` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | Hybrid: compile-time `static_assert` rejects `nullptr` salt/verifier; runtime rejects empty spans and out-of-order stage calls. |
| `TC-026` | `test_srp.c:317` | `test_prov_mirrored.cpp:2251` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | Two `SrpSaltVerifier::generate()` calls produce distinct 16B salts and distinct verifiers. |
| `TC-027` | `test_srp.c:322` | `test_prov_mirrored.cpp:2271` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | Two `Srp6aContext` instances with same salt/verifier produce distinct 384B `B` keys + single-use anti-leak stage guard verified. |
| `TC-028` | `test_srp.c:404` | `test_prov_mirrored.cpp:2300` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | RFC 5054 2.5.4 `A=0` rejected with `ESP_ERR_INVALID_ARG` and empty `session_key()`. |
| `TC-029` | `test_srp.c:409` | `test_prov_mirrored.cpp:2320` | `SEC2` / `TEST_IGNORE_MESSAGE` | **PASS** | RFC 5054 2.5.4 `A=N` (exact 384B `test_N_3072`) rejected with `ESP_ERR_INVALID_ARG` and empty `session_key()`. |

### 2.2 C++26 Middle Way 1 & Transport Suites (`10 / 10` Suites)

| Suite | Scope | Location | Status | Notes / Findings |
| :--- | :--- | :--- | :---: | :--- |
| `CPP-01` | Compile-time typestate, move-only, `zstring_view`, `ProvBoundedString`, SRP `nullptr` proofs | `test_prov_mirrored.cpp:125–336` | **PASS** | Dependent concepts cleanly prove all `ProtocommIdle`/`Started`/`Direct` constraints, rvalue-only transitions, move-only RAII across all 7 types, `zstring_view` enforcement, and `ProvBoundedString<32>` literal bounds. |
| `CPP-02` | `ProtocommBuffer` & `UniqueProtobufMessage<T>` RAII contracts | `test_prov_mirrored.cpp:2342–2425` | **PASS** | Exercises `allocate(0)`, `adopt_malloc(nullptr,0)`, `copy_text`, `release`/`adopt_malloc`, `protobuf_c_version`, `protobuf_check`, `protobuf_packed_size`, `protobuf_pack_into` (too small + exact), `unpack`, self-reset no-op, `release`+re-wrap+`reset`. (`AUD-PROV-L4-007` minor raw-ptr window.) |
| `CPP-03` | `"proto-ver"` (`0xFF53`) JSON builder & auto-`security_version()` endpoint | `test_prov_mirrored.cpp:2430–2495` | **PARTIAL** | Empty `app_name` omission, RFC 8259 escaping, tiny-buffer rejection, and endpoint auto-query verified; **`AUD-PROV-L4-004` (`MAJOR`)** hardcodes `Security2Config` (fails when `SEC2=n`). |
| `CPP-04` | `"prov-config"` (`0xFF52`) Wi-Fi adapter & `ProvBoundedString` | `test_prov_mirrored.cpp:2500–2667` | **PARTIAL** | `ProvBoundedString` 32/63 bounds, empty-callback rejection, all 4 `WifiProvStationState` wire mappings, `CmdSetWifiConfig`, and `CmdApplyWifiConfig` verified; **`AUD-PROV-L4-003` (`MAJOR`)** breaks compilation when `WIFI=n`. |
| `CPP-05` | `"prov-scan"` (`0xFF50`) Wi-Fi adapter & `kScanMaxEntries` bounds/clamping | `test_prov_mirrored.cpp:2672–2786` | **FAIL** | **`AUD-PROV-L4-002` (`BLOCKER`):** Never parses `status_resp` to verify `RespScanWifiStatus.result_count == kScanMaxEntries` clamping; also **`AUD-PROV-L4-003` (`MAJOR`)** compile failure under `WIFI=n`. |
| `CPP-06` | Self-contained `"prov-ctrl"` (`0xFF4F`) codec | `test_prov_mirrored.cpp:2791–2868` | **PASS** | Rejects both-empty callbacks; verifies `CmdCtrlWifiReset`/`Reprov` wire dispatch, `STATUS__Success` and `STATUS__InternalError` for unset callback. (`AUD-PROV-L4-008` minor omitted/mismatched oneof note.) |
| `CPP-07` | Custom endpoint (`0xFF54+`) reserved-name rejection & echo | `test_prov_mirrored.cpp:2873–2911` | **PASS** | Rejects `""`, empty handler, and all 5 reserved names (`prov-ctrl`, `prov-scan`, `prov-session`, `prov-config`, `proto-ver`); echoes custom payload. |
| `CPP-08` | `HttpdTransport` standalone & borrowed `HttpServerView` | `test_prov_mirrored.cpp:2916–3039` | **PASS** | Verifies failed `start_httpd` leaves `ProtocommIdle` intact (`-> into_direct`), standalone lifecycle, and borrowed `HttpServerView` zero URI leaks (re-registers `/proto-ver` & `/custom-ep` post-`stop()`). Assertions properly deferred post-`stop()`. |
| `CPP-09` | `BleNameUuidTable`, `BleTransportConfig`, `ConsoleTransportConfig`, & Events | `test_prov_mirrored.cpp:3044–3112` | **PASS** | Verifies `wifi_standard`/`wifi_full`, custom UUID bounds/duplicates, device name/mfg length limits, `ConsoleTransportConfig`, and `ProtocommSecurityEventBase`/`BleTransportEventBase` Kconfig gating. |
| `CPP-10` | Multi-cycle `BleTransport` (`keep_ble_on=false`) HIL test | `test_prov_mirrored.cpp:3117–3193` | **PARTIAL** | Honest QEMU skip via `has_hw_efuse_mac()` + `TEST_IGNORE_MESSAGE`, `stop()` executed before all Unity assertions, heap delta `<= 1024 B`; **`AUD-PROV-L4-004` (`MAJOR`)** hardcodes `Security2Config` (fails when `BT=y, NIMBLE=y, SEC2=n`). |

---

## 3. Prioritized Findings Table (`AUD-PROV-L4-001`–`AUD-PROV-L4-008`)

| Finding ID | Severity | File & Lines | Independent Evidence (Raw C / Contract / Tooling) | Defect & Concrete Remediation |
| :--- | :---: | :--- | :--- | :--- |
| **`AUD-PROV-L4-001`** | **`BLOCKER`** | `main/test_prov_mirrored.cpp:1093–1114`, `1226–1260`, `1584–1585` | Raw `test_protocomm.c:557–588, 933–947, 994–1010` explicitly tests that `protocomm_req_handle("test-ep", ...)` rejects requests on an unopened session (`TC-007`) and after weak all-zero pubkey rejection (`TC-008`), guarding `psa_cipher_update` so `"test-ep"` is still called. | **Defect:** In `TC-007` and `TC-008`, `run_sec1_handshake()` fails at Transaction 0 before `psa_cipher_encrypt_setup()` runs, leaving `sess.ctx_aes = PSA_CIPHER_OPERATION_INIT`. `run_sec1_req_endpoint()` then calls `psa_cipher_update(&sess.ctx_aes, ...)` at line 1103, which fails immediately (`PSA_ERROR_BAD_STATE`) and returns `false` at line 1106 **before `pc.handle_request("test-ep", ...)` is ever called** — producing a false-positive pass for `!run_sec1_req_endpoint()` (and omitting `"test-ep"` coverage in `TC-001` as well).<br>**Fix:** Add `bool cipher_ready{false}` to `Sec1ClientSession` (set `true` only after `psa_cipher_encrypt_setup` + `psa_cipher_set_iv` succeed; reset `false` on abort). In `run_sec1_req_endpoint()`, encrypt only when `sess.sec_ver != 0U && sess.cipher_ready` (else copy `plain` into `wire_req`), ensuring `pc.handle_request("test-ep", sess.id, req_span)` is genuinely dispatched and verified to fail (`!resp.has_value()`). |
| **`AUD-PROV-L4-002`** | **`BLOCKER`** | `main/test_prov_mirrored.cpp:2751–2756` | `prov_arbiter.md` §5.1 (`middle_way.hpp` `"prov-scan"`) requires `WifiScanStatus::result_count` to be clamped to `kScanMaxEntries`. Raw `network_scan.proto:30–33, 92–100` encodes `RespScanWifiStatus` at field `13` (`scan_finished` = field `1`, `result_count` = field `2`, `msg` = field `1` = `3`, `status` = field `2` = `0`). | **Defect:** `CPP-05` returns `total_available = kScanMaxEntries + 8U` from `scan_status` and comments `// Query status (must clamp result_count to kScanMaxEntries)`, but only asserts `TEST_ASSERT_TRUE(status_resp.has_value())` without decoding `status_resp->bytes()`. An unclamped implementation would pass silently.<br>**Fix:** Add `parse_scan_status_response(std::span<const std::byte>, ...)` decoding `msg`, `status`, `RespScanWifiStatus.scan_finished`, and `RespScanWifiStatus.result_count`, and assert `msg == 3U`, `status == 0U`, `scan_finished == true`, and `result_count == idf_cpp::prov::kScanMaxEntries`. |
| **`AUD-PROV-L4-003`** | **`MAJOR`** | `main/test_prov_mirrored.cpp:687–784`, `2530`, `2674` | `main/CMakeLists.txt:23–30` enforces `-Wall -Wextra -Werror`. `parse_wifi_status_response` (line 687) and `count_scan_result_entries` (line 739) are non-template internal-linkage functions in anonymous namespace whose only call sites are inside discarded `if constexpr (!idf_cpp::prov::kWifiProvSupported) ... else` branches. | **Defect:** Compiling with `CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI=n` (e.g., Thread-only build) fails with `-Werror=unused-function` on both functions.<br>**Fix:** Annotate `parse_wifi_status_response`, `count_scan_result_entries`, and the new `parse_scan_status_response` with `[[maybe_unused]]` (or guard them with `#if defined(CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI) && (CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI)`). |
| **`AUD-PROV-L4-004`** | **`MAJOR`** | `main/test_prov_mirrored.cpp:2477–2494`, `3144–3149` | `components/protocomm/Kconfig:3–27` allows disabling `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2` independently of `Sec0`/`Sec1` and `BT_ENABLED`/`BT_NIMBLE_ENABLED`. | **Defect:** `CPP-03` subtest 4 (line 2478) and `CPP-10` (line 3145) unconditionally bind `Security2Config` and assert success (and `CPP-03` asserts `"sec_ver":2`), causing runtime failures in any `Sec2=n` Kconfig matrix.<br>**Fix:** Select the active security config via `if constexpr (idf_cpp::prov::kSupportsSec2)` / `else if constexpr (idf_cpp::prov::kSupportsSec1)` / `else if constexpr (idf_cpp::prov::kSupportsSec0)` and verify the matching `"sec_ver":N` string (or skip that sub-assertion cleanly with `TEST_IGNORE_MESSAGE` if no security scheme is compiled). |
| **`AUD-PROV-L4-005`** | **`MAJOR`** | `main/test_prov_mirrored.cpp:1424–1432`, `1516`, `1536`, `1553–1557`, `2201` | Raw `components/protocomm/src/crypto/srp6a/esp_srp.c:648–649, 825, 840` stores the exact `(bytes_A, len_A)` slice passed to `esp_srp_get_session_key()` and hashes those exact bytes into both `M1` and `M2`. | **Defect:** `run_srp6a_client_side()` hashes `a_span` of length `a_bin_len` (without leading zeros) into `M1` and `M2`, then right-shifts `out.client_pubkey_A` to 384 bytes by prepending `0x00` bytes when `a_bin_len < 384` (~1/256 runs). Line 2201 passes all 384 bytes to `srv.compute_session_key()`, causing server `M1` to include leading `0x00` byte(s) while client `M1` omitted them -> sporadic `ESP_FAIL` flakiness.<br>**Fix:** Write `big_a_mpi` directly into the full 384-byte big-endian `out.client_pubkey_A` via `mbedtls_mpi_write_binary(..., out.client_pubkey_A.size())` **before** creating `a_span` (so `a_span` is always all 384 bytes for `u`, `M1`, `M2`, and `compute_session_key()`), and delete lines 1553–1557. |
| **`AUD-PROV-L4-006`** | **`MINOR`** | `main/test_prov_mirrored.cpp:52`, `55`, `71`, `75–76` | `beruang-lsp-mcp` (`esp-clangd 21.1.3`) reports `unused-includes` warnings on `#include <atomic>` (line 52) and `#include "esp_system.h"` (line 71) under `.clangd` `UnusedIncludes: Strict`. | **Defect:** `<atomic>` and `<cstdlib>` are unused in all configs; `"esp_system.h"` is unused unless `SEC0 && SEC1`; `"mbedtls/private/bignum.h"` is unused when `SEC2=n`.<br>**Fix:** Remove `<atomic>` and `<cstdlib>`; guard `"esp_system.h"` under `#if SEC0 && SEC1` (or switch `TC-001` to `heap_caps_get_free_size(MALLOC_CAP_DEFAULT)` from `"esp_heap_caps.h"`); guard `"mbedtls/private/bignum.h"` under `#if CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2`. |
| **`AUD-PROV-L4-007`** | **`MINOR`** | `main/test_prov_mirrored.cpp:1678–2337`, `2358–2424`, `2473–2938` | `01_CPP_CORE_CHARTER.md` §2.2 notes `longjmp` skips C++ stack destructors. Unity `TEST_ASSERT_*` aborts via `longjmp`. | **Defect:** While `CPP-08(2–3)` and `CPP-10` properly defer assertions until after `stop()` (preventing global transport leaks), `TC-009`–`TC-029` (notably `TC-014` with 65 KB buffers) and `CPP-02`–`CPP-08(1)` hold live heap-owning RAII handles (and `CPP-02:2365–2370` holds an unowned `raw_ptr`) across `TEST_ASSERT_*` calls, leaking heap if an assertion fails.<br>**Fix:** Re-adopt `raw_ptr` before asserting in `CPP-02` and, for `TC-014` / `CPP-08(1)` / direct tests, prefer returning status out of a scoped helper before `TEST_ASSERT_*` (matching `TC-001`–`TC-008`). |
| **`AUD-PROV-L4-008`** | **`MINOR`** | `main/test_prov_mirrored.cpp` (`TC-003`, `CPP-03`, `CPP-06`, `CPP-09`) | `prov_arbiter.md` §4 Q2 & §5.1 lock `close_session()`, Sec2 established-session `REQ_EP` `< 16 B` -> `Error::invalid_size()`, `prov-ctrl` omitted/mismatched oneof tolerance, `build_proto_ver_response()`, `cap_count > kMaxProtoVerCaps`, and `BleTransportConfig` combined 31B scan-rsp overflow. | **Defect:** These secondary locked contracts have no direct runtime assertions in `test_prov_mirrored.cpp`.<br>**Fix:** Add concise assertions covering `close_session()`, Sec2 established-session `< 16 B` `REQ_EP` rejection, `prov-ctrl` omitted (`{0x08, 0x01}`) & mismatched (`{0x08, 0x01, 0x6A, 0x00}`) oneofs, `build_proto_ver_response()` / `cap_count` overflow, and `BleTransportConfig` scan-response 31B combined overflow. |

---

## 4. Kconfig Matrix, Unity Teardown & Charter/Isolation Audit

- **Kconfig Matrix Verification:**
  - `SEC0=n, SEC1=n, SEC2=y, BT=n, WIFI=y` (default): Compiles cleanly (`0` clangd errors; `2` `unused-includes` warnings per `AUD-PROV-L4-006`).
  - `SEC0=y, SEC1=y, SEC2=y, BT=y, NIMBLE=y, WIFI=y`: Compiles cleanly (all designated initializers in strict declaration order, all `PSA_*_INIT` field counts verified against `psa/crypto_struct.h`, `ensure_nvs_ready` gated cleanly), but `TC-007`/`TC-008` suffer `AUD-PROV-L4-001` false-positive pass.
  - `SEC2=n` (e.g., `SEC1=y` or `SEC0=y` or `BT=y, NIMBLE=y, SEC2=n`): Runtime failures in `CPP-03` & `CPP-10` (`AUD-PROV-L4-004`).
  - `WIFI=n`: Compile failure (`-Werror=unused-function`) on `parse_wifi_status_response` & `count_scan_result_entries` (`AUD-PROV-L4-003`).
- **Honest Gating:** Every disabled Kconfig and QEMU/HIL skip uses `TEST_IGNORE_MESSAGE(...)` — **`0` silent `TEST_PASS()` skips**.
- **Unity `longjmp` Teardown Safety:** Global transport suites (`CPP-08` subtests 2–3 and `CPP-10`) correctly defer all `TEST_ASSERT_*` calls until **after** `prov.stop()` / `server.stop()`, preventing leaked HTTPD sockets or NimBLE host state across tests. Non-transport heap-only RAII scopes noted in `AUD-PROV-L4-007`.
- **Charter & Isolation Compliance:**
  - `0` `throw`/`try`/`catch`/`dynamic_cast`/`typeid`/`<iostream>`/`<format>`/`<print>`/`<vector>`/`<string>` usages.
  - `0` `std::expected::value()` calls (only `.has_value()`, `*res`, `.value_or(0U)` on `std::optional`).
  - `0` `network_prov_mgr_*` references in `main/test_prov_mirrored.cpp` or `main/CMakeLists.txt`.
  - FreeRTOS header ordering compliant (`"freertos/FreeRTOS.h" // IWYU pragma: keep` precedes `"freertos/task.h"`).
  - `main/CMakeLists.txt` cleanly configures `REQUIRES`/`PRIV_REQUIRES` (conditional `bt` under `CONFIG_BT_ENABLED`) and full Charter §1.3 anti-shadowing flags (`-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`).

---

## 5. Spot-Check Confirmation Sample & Final Verdict

Independently confirmed accurate against raw ESP-IDF v6.1 / `espressif/network_provisioning v1.4.0`:
1. `kSec2Salt` (16B), `kSec2Verifier` (384B), and `kSrpPrimeN3072` (384B) match `test_security2.c:28–58` and `test_srp.c:20–49, 361–386` byte-for-byte.
2. `CPP-04` `kStateMap` (`Connected->0, Connecting->1, Disconnected->3, ConnAttemptFailed->1`) matches raw `network_config.proto` and `network_config.c`.
3. `CPP-05` `CmdScanWifiResult` rejection for `count > kScanMaxEntries` matches raw `network_scan.c:212–218` returning `ESP_ERR_INVALID_ARG`.
4. `CPP-06` raw wire vectors `{0x08, 0x01, 0x5A, 0x00}` (`CmdCtrlWifiReset`, field 11) and `{0x08, 0x03, 0x6A, 0x00}` (`CmdCtrlWifiReprov`, field 13) match raw `network_ctrl.proto:29–55`.
5. `CPP-08` borrowed `HttpServerView` test proves URI cleanup by re-registering `/proto-ver` and `/custom-ep` on the surviving `HttpServer` after `prov.stop()`.
6. `CPP-10` multi-cycle BLE HIL test verifies `keep_ble_on = false`, `ble_has_attached_client()` before/after `stop()`, heap integrity, and `<= 1024 B` cross-cycle heap delta with honest QEMU skip.

**Final Verdict:** **`FAIL`** — Do not close Leg-4 until `AUD-PROV-L4-001`, `AUD-PROV-L4-002` (`BLOCKER`s) and `AUD-PROV-L4-003`, `AUD-PROV-L4-004`, `AUD-PROV-L4-005` (`MAJOR`s) are resolved and re-verified.
