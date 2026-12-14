# Stage 1B Wave 1B.1 — Independent Leg-4 Parity Re-Audit (`idf_cpp_sec` & `idf_cpp_tls`)

- **Audit Role:** Independent Leg-4 Parity Re-Auditor (`ft-neon-auditor-arbiter`, ADR-004, ADR-007, ADR-015)
- **Scope:** Re-verification of `AUD-SEC-L4-001`..`012` (`idf_cpp_sec`), `AUD-TLS-L4-001`..`008` (`idf_cpp_tls`), post-fix additions (`TC-071` 6,400 B vector, `TC-033` `extern "C"` wrapper, `TC-011` 256 B LwIP `TIME_WAIT` tolerance, `ClientSessionStorage` RAII destructor), and component isolation invariants.
- **Target Scope:** Cumulative Level S1 (`esp32`, `esp32s2`, `esp32s3`); HIL target `S0` (`esp32`).
- **Final Verdict:** **`PASS`** (`20/20` prior findings resolved; `0` P0/BLOCKER, `0` P1/MAJOR, `1` non-blocking P2/MINOR).

---

## 1. Tool Verification Trace

Anti-groupthink ordering was enforced strictly:

1. **Step 1 — Authoritative Rules, Ledgers & Raw ESP-IDF v6.1 Baselines (Read First):**
   - Governance: `AGENTS.md`, `docs/DECISIONS.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`, `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`, `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`.
   - Leg-1 Ledgers: `docs/fast_track/ledgers/sec_test_ledger.json`, `docs/fast_track/ledgers/tls_test_ledger.json`.
   - Raw ESP-IDF `v6.1` headers & tests (via `read_file` and `codebase-memory-mcp` on `project="esp-idf-v61"`):
     - `${IDF_PATH}/components/mbedtls/mbedtls/tf-psa-crypto/include/mbedtls/psa_util.h` (verified no `extern "C"` guard; C linkage `mbedtls_psa_get_random` at L57-59).
     - `${IDF_PATH}/components/mbedtls/test_apps/mbedtls_ut/main/test_ecp.c` (L1-130; `TC-033` at L79-95).
     - `${IDF_PATH}/components/mbedtls/test_apps/mbedtls_ut/main/test_psa_aes.c` (L1-60, L1710-1900; `aes_ctr_alignment_test` at L1748-1845).
     - `${IDF_PATH}/components/mbedtls/test_apps/mbedtls_ut/main/test_aes_params.h` (L1-120, L800-825; `TEST_AES_CTR_DATA_LEN = 32 * 200 = 6400`, `expected_cipher_ctr` L11-817).
     - `${IDF_PATH}/components/esp-tls/esp_tls.h` (L45-90, L800-854), `esp_tls_mbedtls.c` (L1-120, L199-256), `test_apps/main/test_esp_tls.c` (L1-200), `test_apps/main/app_main.c` (L1-94).
2. **Step 2 — Prior Audit Reports, Mirrored Tests & Component Sources:**
   - Prior Leg-4 Audits: `docs/fast_track/audits/wave1b1_sec_leg4_parity_audit.md` (`AUD-SEC-L4-001`..`012`), `docs/fast_track/audits/wave1b1_tls_leg4_parity_audit.md` (`AUD-TLS-L4-001`..`008`).
   - Mirrored Test Suites: `main/test_sec_mirrored.cpp` (5,627 lines — all finding regions, `kExpectedCtrAlign`, `TC-033`, `TC-020..029`, `TC-071`, `TC-074/075`, `TC-078..081`, `TC-083..087`, `TC-091/094/098/099/101/113`, `CPP-02/06/10`) and `main/test_tls_mirrored.cpp` (2,361 lines — inspected in full L1-2361).
   - Component Sources & Public Headers (100% direct `read_file` inspection):
     - All 15 files in `components/idf_cpp_sec/`: `include/idf_cpp/sec/{sec,config,crypto_ops,entropy_and_locks,error,nvs_sec,polyfill,types,zeroize}.hpp` + `src/{sec_error,sec_zeroize,sec_ops,sec_entropy_and_locks,sec_nvs,sec_polyfill}.cpp`.
     - All 8 public headers in `components/idf_cpp_tls/include/idf_cpp/tls/{tls,config,credentials,crypto,custom_stack,error,image_verify,session}.hpp` + `src/{session,credentials}.cpp`.

---

## 2. Accounting Verification

| Metric / Invariant | Baseline / Requirement | Verified Result | Status |
| :--- | :--- | :--- | :--- |
| `idf_cpp_sec` Leg-1 Ledger active TCs (`S0+S1`) | `113` (`83` S0, `30` S1-only, `20` `static_assert` candidates) | `113/113` accounted for (`TC-034,038..042,044` mirrored in `main/test_tls_mirrored.cpp`; `TC-035..037,043` excluded per `ADR-010`) | PASS |
| `idf_cpp_sec` Prior Findings (`AUD-SEC-L4-001`..`012`) | `12` (`7` BLOCKER, `4` MAJOR, `1` MINOR) | `12/12` resolved | PASS |
| `idf_cpp_tls` Leg-1 Ledger active TCs (`S0`) | `13` (`TC-001..013`, `2` `static_assert` candidates) + `11` `CrtBundle` cross-referenced TCs | `13/13` primary + `7/7` in-scope `CrtBundle` mirrored (`4` raw-X.509 excluded per `ADR-010`) | PASS |
| `idf_cpp_tls` Prior Findings (`AUD-TLS-L4-001`..`008`) | `8` (`3` BLOCKER, `3` MAJOR, `2` MINOR) | `8/8` resolved | PASS |
| `mbedtls_psa_crypto_free()` in `components/idf_cpp_sec/` | `0` calls (and no `psa/crypto_extra.h` include) | `0` occurrences across all 15 files | PASS |
| Raw `mbedtls_*` / C TLS header leaks in `components/idf_cpp_tls/include/` | `0` raw `mbedtls/*`, `esp_tls*.h`, `esp_crt_bundle.h`, `esp_app_format.h` includes or symbols | `0` leaks across all 8 public headers | PASS |

---

## 3. Resolution Verification & Prioritized Findings

### 3.1 `idf_cpp_sec` Prior Findings (`AUD-SEC-L4-001`..`012`)

| ID | Prior Severity | Verification Evidence (Exact File & Lines) | Status |
| :--- | :--- | :--- | :--- |
| `AUD-SEC-L4-001` | BLOCKER | `main/test_sec_mirrored.cpp:857-899` — `if constexpr (idf_cpp::sec::kHasDigSignHardware)` verifies `Bits1024` creation & `ESP_ERR_INVALID_SIZE` on mismatched `Bits2048` 32-word inputs (`L866-876`), while `else` (`S0`) asserts `ESP_ERR_INVALID_SIZE` (`L877-880`). `assert_all_words_zero` (`L882-898`) checks every `uint32_t` word in `y_le()`, `m_le()`, `rb_le()` == `0U` plus `m_prime() == 0U` after move (`L896`) and `clear()` (`L898`). | **RESOLVED** |
| `AUD-SEC-L4-002` | BLOCKER | `main/test_sec_mirrored.cpp:5126-5134` (`CPP-02`) — calls `adopted.destroy()` (`L5132`) and asserts `!adopted.is_valid()` (`L5133`), replacing `adopted.purge()`. | **RESOLVED** |
| `AUD-SEC-L4-003` | BLOCKER | `main/test_sec_mirrored.cpp:3762-3787` (`rsa_loop_once`, `TC-084..087`) — odd modulus `"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFB"` (`L3776`) with exact hex match `"BBA1F5F56C4E5EC786A930B7FC441475"` (`L3778-3779`). | **RESOLVED** |
| `AUD-SEC-L4-004` | BLOCKER | `main/test_sec_mirrored.cpp:2710-2712` (`TC-058`) — phantom `CONFIG_MBEDTLS_CIPHER_PADDING_PKCS7` guard removed; gated solely on `CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CBC`. | **RESOLVED** |
| `AUD-SEC-L4-005` | BLOCKER | `main/test_sec_mirrored.cpp:40-50, 507-508, 1359-1369` — tautological `CrtSpanSink` mock removed; cross-references `main/test_tls_mirrored.cpp` for `TC-034, TC-038..042, TC-044` and documents `TC-035..037, TC-043` as `ADR-010` raw-X.509 exclusions. | **RESOLVED** |
| `AUD-SEC-L4-006` | BLOCKER | `main/test_sec_mirrored.cpp:1044-1049` (`TC-005` heap `pt`/`blob`), `L1420-1422` (`TC-048` heap `x_buf`), `L3704-3710` & `L3831-3837` (`TC-083..087` heap AES buffers + `8192 B` worker stacks), `L5529-5625` (`CPP-10` pre-generated 609 B `.rodata` `kRsa1024Pkcs1Der` imported via `PsaKeyHandle::import_key` inside `8192 B` worker task `L5621` with heap `ct`/`pt_out` `L5593-5594`). | **RESOLVED** |
| `AUD-SEC-L4-007` | BLOCKER | `main/test_sec_mirrored.cpp:653-677` (`apb_access_loop_task` at `tskIDLE_PRIORITY` `L676`, `vTaskDelay(1)` every 16 iterations `L660-661`), `L2509-2511` (`run_stream_sweep` `TC-065/066`), `L2664-2666` (`run_ctr_alignment_test` `TC-071`), `L5010, L5020` (`TC-113` between SHA-1/256/512 passes). | **RESOLVED** |
| `AUD-SEC-L4-008` | MAJOR | `main/test_sec_mirrored.cpp:1080-1292` — full `#if CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS` implementations for `TC-020..024` (wrong key purpose, eFuse write, async/blocking DS vs `kCase0Sig0`, 128-bit IV & ciphertext bit-flips asserting `kErrDsInvalidDigest` + 512 B zeroed sig) and `TC-025..029` (JTAG enable/disable, 32/64/128 B zeroes vs `kToken`/`kZeroExpected64`/`kZeroExpected128`, message slices 1/7/12, 16-iter wait-lock). *(See non-blocking P2 note `AUD-REAUDIT-001` below.)* | **RESOLVED** |
| `AUD-SEC-L4-009` | MAJOR | `main/test_sec_mirrored.cpp:3210-3212` (`TC-078..081`), `L4113-4115` (`TC-091`), `L4191-4193` & `L4201-4203` (`TC-094`), `L4308-4310` (`TC-098`), `L4338-4340` (`TC-099`) — all 6 tampered-tag/MAC checks assert exact `PsaCode::InvalidSignature`. | **RESOLVED** |
| `AUD-SEC-L4-010` | MAJOR | `main/test_sec_mirrored.cpp:2519-2611` (`run_ctr_stream_check_no_assert` has zero Unity macros), `L3029-3038` (`TC-074`) & `L3067-3076` (`TC-075`) — worker stores `bool` with `memory_order_release`, main Unity task asserts with `memory_order_acquire`. | **RESOLVED** |
| `AUD-SEC-L4-011` | MAJOR | `main/test_sec_mirrored.cpp:4470, 4486-4491` (`TC-101`) — joins all worker semaphores (`L4486-4488`) before asserting `states[i].ok.load(std::memory_order_acquire)` (`L4489-4491`), paired with `memory_order_release` (`L4470`). | **RESOLVED** |
| `AUD-SEC-L4-012` | MINOR | `main/test_sec_mirrored.cpp:573-576, 600-601` (`HasRsaDsDataContextCreate` positive control), `L3729-3747` (`sha512_loop_once` verifies both `esp_sha` and PSA SHA-512 vs `kExpectedSha512`; dead `kExpected` removed), `L5304-5321, L5362-5382` (`CPP-06` exercises `MacEngine::from_psa_key` and verifies `sig2` with exported/imported public key). | **RESOLVED** |

### 3.2 `idf_cpp_sec` Post-Fix Parity Checks (`TC-071` & `TC-033`)

- **`TC-071` 6,400-byte `kExpectedCtrAlign` (`main/test_sec_mirrored.cpp:1906-2307, 2613-2672`):** Full 6,400-byte (`400 × 16`) vector matches raw ESP-IDF v6.1 `test_aes_params.h:11-817` (`TEST_AES_CTR_DATA_LEN = 32 * 200 = 6400`; head 32 B `0xe8, 0x1d, ..., 0x56, 0x6e` and tail 32 B `0x93, 0xca, ..., 0xc6, 0x05` verified byte-for-byte). `run_ctr_alignment_test` compares all 6,400 bytes across all offsets `0..63` (`L2639-2667`) with `vTaskDelay(1)` every 16 offsets. **Full parity confirmed.**
- **`TC-033` `extern "C"` wrapper around `mbedtls/psa_util.h` (`main/test_sec_mirrored.cpp:174-176, 1345-1350`):** Raw ESP-IDF v6.1 `tf-psa-crypto/include/mbedtls/psa_util.h` has no internal `extern "C"` guard (`L1-60`). Wrapping `#include "mbedtls/psa_util.h"` in `extern "C"` in `test_sec_mirrored.cpp` preserves exact C symbol linkage for `mbedtls_psa_get_random` in `TC-033` without leaking into any public library header. **Full parity confirmed.**

### 3.3 `idf_cpp_tls` Prior Findings (`AUD-TLS-L4-001`..`008`)

| ID | Prior Severity | Verification Evidence (Exact File & Lines) | Status |
| :--- | :--- | :--- | :--- |
| `AUD-TLS-L4-001` | BLOCKER | `main/test_tls_mirrored.cpp:534, 584-622` (`kTlsWorkerStackBytes = 8192`, `run_in_tls_worker`), `L1825-1828` (heap `test_bundle` 1024 B), `L2332-2336` (heap `part_buf` 3072 B); all heavy TLS/RSA/loopback tests (`TC-008` L1026, `TC-010` L1147, `TC-011` L1333/1341, `TC-012` L1425, `TC-034` L1618/1625, `TC-044` L1765/1772, `CPP-05` L2267) execute inside `8192 B` worker tasks. | **RESOLVED** |
| `AUD-TLS-L4-002` | BLOCKER | `main/test_tls_mirrored.cpp:1136-1225` (`TC-010`: real `TlsServerSession::init_async(srv_cfg, 999)` → `esp_tls_init()`, verifies `is_valid()`, `sock_fd() == 999`, `state() == Handshake`, move, `close()`, strict `after_free >= before_free`); `L1414-1482` (`TC-012`: `create_sync(cfg, -1)` → `ESP_ERR_INVALID_ARG` and `create_sync(cfg, 999)` → `kMbedtlsSslHandshakeFailed`, strict zero-leak `L1479-1480`, FD ownership preserved via `ServerSessionHandleTraits::destroy` calling only `esp_tls_server_session_delete` in `session.cpp:934-943`); `L2267-2294` (`CPP-05`: `sockfd = 999` with `PsaKeyView`, asserts `esp_err != ESP_ERR_INVALID_ARG`). | **RESOLVED** |
| `AUD-TLS-L4-003` | BLOCKER | `main/test_tls_mirrored.cpp:135-191, 1548-1709` (`TC-034`: real 3-pass `127.0.0.1` loopback TLS handshake with 4-byte-aligned 328 B `kTestCertCustomBundle` — Pass 1 default bundle fails, Pass 2 `CrtBundle::set_custom()` reaches `TlsConnState::Done` + `"PING"`/`"PONG"`, Pass 3 `reset_to_default()` fails); `L1714-1805` (`TC-044`: Kconfig-guarded `CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_CROSS_SIGNED_VERIFY && CONFIG_MBEDTLS_HAVE_TIME_DATE` loopback test); `L22-24, 27` (`TC-035..037, TC-043` accounted for under `ADR-010`). | **RESOLVED** |
| `AUD-TLS-L4-004` | MAJOR | `main/test_tls_mirrored.cpp:197-432` — every negative `static_assert(!requires{...})` paired with positive exact-signature counterparts across `TlsClientSession`/`TlsServerSession` (`L215-253, 290-322`), both `const std::byte` and mutable `std::byte` spans (`L256-267`, fixing the duplicate), `CrtBundle::set_custom` (`L337-340`), custom stack (`L355-364`), `boot::label_search` (`L383-389`), `PemView::from` (`L414-418`), and `CanBoolConvert<idf_cpp::Status>` (`L423-424`). | **RESOLVED** |
| `AUD-TLS-L4-005` | MAJOR | `main/test_tls_mirrored.cpp:1017-1079` (`TC-008`) — exercises valid `TlsServerSession::init_async(srv_cfg, 999)` asserting `read({})` fails with `ESP_ERR_INVALID_ARG`, `write({})` returns `IoStatus::Ok` / `0U`, and `write_all({})` returns `0U`. | **RESOLVED** |
| `AUD-TLS-L4-006` | MAJOR | `main/test_tls_mirrored.cpp:1230-1409` (`TC-011`) — warmup + `heap_caps_check_integrity_all(true)` + heap-leak check (`L1247-1252, L1403-1407`), plus real loopback `ARB-TLS-010` UAF guard verifying `GlobalCaStore::set()` and `free()` both return `ESP_ERR_INVALID_STATE` while a `use_global_ca_store=true` session is active (`L1366-1379`), then succeed after `cli->close()` (`L1382-1389`). | **RESOLVED** |
| `AUD-TLS-L4-007` | MINOR | `main/test_tls_mirrored.cpp:1841-1853` (`TC-040`) — asserts `TEST_ASSERT_FALSE(*_res.has_value())` before every `.error().code()` access. | **RESOLVED** |
| `AUD-TLS-L4-008` | MINOR | `main/test_tls_mirrored.cpp:918-920` (`TC-003` asserts non-page-aligned `segment_data_offsets[0]`), `L1490-1502` (`TC-013` disabled branch asserts `!is_custom_stack_registered()` and `ESP_ERR_NOT_SUPPORTED`), `L2017-2161` (`CPP-02` covers all `ARB-TLS-011` client & server contradictions), `L466-467` (`CanCreateRsaDsCredential<idf_cpp::tls::RsaDsCredential> == idf_cpp::tls::caps::kHasDigSign`). | **RESOLVED** |

### 3.4 `idf_cpp_tls` Post-Fix Parity Checks (`TC-011` Tolerance & `ClientSessionStorage` RAII)

- **`TC-011` 256-byte LwIP `TIME_WAIT` PCB tolerance (`main/test_tls_mirrored.cpp:1398-1408`):** Sound. `before_free` is sampled before the `127.0.0.1` loopback handshake (`L1250`). Closing the client TCP socket leaves 1 LwIP `TIME_WAIT` PCB (~160–192 B, strictly `< 256 B`) for `2×MSL`, whereas any MbedTLS SSL context, certificate, or Global CA store leak exceeds `1.5–16 KB`. Combined with `heap_caps_check_integrity_all(true)` (`L1403`) and strict `0`-byte leak assertions in `TC-010`/`TC-012`, zero-leak parity is preserved.
- **`ClientSessionStorage` RAII destructor (`components/idf_cpp_tls/src/session.cpp:87-98, 464-468, 923-932, 948-975, 990-1018` + `src/credentials.cpp:63-75`):** Sound. `ClientSessionStorage` is non-copyable/non-movable and its destructor calls `detail::release_global_ca_session()` iff `uses_global_ca_store == true`.
  - **Normal teardown (`ClientSessionHandleTraits::destroy`, `session.cpp:923-932`):** Calls `esp_tls_conn_destroy(ptr->tls)` **before** `delete ptr`, ensuring `g_global_ca_active_sessions > 0` throughout MbedTLS teardown (eliminating any `GlobalCaStore::free()` UAF window).
  - **Partial-init / handshake failure (`session.cpp:948-975, 990-1018`):** `storage` is held by `std::unique_ptr<ClientSessionStorage> guard`; if `populate_client_storage`, `esp_tls_init`, or `esp_tls_conn_new_sync` fails, `guard` destroys `ClientSessionStorage` and automatically decrements `g_global_ca_active_sessions` exactly once (zero refcount leak, zero double-decrement).

### 3.5 Remaining Findings (Prioritized)

| ID | Severity | Location | Finding | Impact / Recommendation |
| :--- | :--- | :--- | :--- | :--- |
| `AUD-REAUDIT-001` | **P2 / MINOR** (Non-blocking) | `main/test_sec_mirrored.cpp:1100-1102` | In `TC-020` (`#if CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS`), the fallback branch `if (sess_wrong.has_value())` calls `fin.error().code()` without first asserting `TEST_ASSERT_FALSE(fin.has_value())`. | On real FPGA hardware `DsSignSession::start` rejects the wrong key purpose immediately (`else` branch executes), so this branch is defensive. Add `TEST_ASSERT_FALSE(fin.has_value());` before `fin.error().code()` on next touch to prevent UB under `-fno-exceptions` if `finish()` ever unexpectedly returned `has_value()`. |

---

## 4. Spot-Check Confirmation Sample

1. **Zero `mbedtls_psa_crypto_free()` in `components/idf_cpp_sec/`:** Confirmed across all 9 headers and 6 `.cpp` files (`sec_ops.cpp`, `sec_polyfill.cpp`, `sec_nvs.cpp`, `sec_entropy_and_locks.cpp`, `sec_zeroize.cpp`, `sec_error.cpp`); `psa/crypto_extra.h` is not included anywhere in the component.
2. **Zero raw `mbedtls_*` / C TLS leaks in `components/idf_cpp_tls/include/`:** Confirmed across all 8 public headers (`tls.hpp`, `config.hpp`, `credentials.hpp`, `crypto.hpp`, `custom_stack.hpp`, `error.hpp`, `image_verify.hpp`, `session.hpp`); includes are strictly stdlib, `esp_err.h`, `sdkconfig.h`, `soc/soc_caps.h`, `idf_cpp/core/*.hpp`, `idf_cpp/sec/*.hpp`, and `idf_cpp/tls/*.hpp`.
3. **`TC-071` reference vector parity:** Spot-checked first 32 bytes (`0xe8 0x1d 0x27 0x57 ... 0x56 0x6e`) and last 32 bytes (`0x93 0xca ... 0xc6 0x05`) of `kExpectedCtrAlign` (`main/test_sec_mirrored.cpp:1908-2307`) against raw ESP-IDF v6.1 `test_aes_params.h:11-817` — exact match, 6,400 bytes total.
4. **`TC-034` real loopback custom CA bundle (`main/test_tls_mirrored.cpp:1548-1709`):** Verified 4-byte alignment of `kTestCertCustomBundle` (328 B, `alignas(4)` at `L135`), 3-pass fail→pass→fail matrix with `"PING"`/`"PONG"` application data, and `CrtBundle::reset_to_default()` cleanup.
5. **`ClientSessionStorage` UAF & refcount invariant (`session.cpp:87-98, 923-932` & `credentials.cpp:63-75`):** Verified `acquire_global_ca_session()` / `release_global_ca_session()` pair symmetrically on both `init_async` and `connect_sync` failure/success paths and keep `g_global_ca_active_sessions > 0` until after `esp_tls_conn_destroy()` returns.
6. **Child-task Unity safety (`TC-074`, `TC-075`, `TC-101`):** Verified zero `TEST_ASSERT_*` invocations in child FreeRTOS tasks and proper `memory_order_release` / `memory_order_acquire` synchronization after semaphore joins (`main/test_sec_mirrored.cpp:2519-2611, 3029-3076, 4470-4491`).

---

## 5. Final Verdict

**`PASS`** — All `12/12` `idf_cpp_sec` findings (`AUD-SEC-L4-001`..`012`) and all `8/8` `idf_cpp_tls` findings (`AUD-TLS-L4-001`..`008`) are genuinely resolved, post-fix adjustments (`TC-071`, `TC-033`, `TC-011`, `ClientSessionStorage`) preserve full parity and memory/UAF safety, and both component isolation invariants (`0` `mbedtls_psa_crypto_free()`, `0` public TLS C-header leaks) pass cleanly. Stage 1B Wave 1B.1 Leg-4 Parity is cleared to proceed.
