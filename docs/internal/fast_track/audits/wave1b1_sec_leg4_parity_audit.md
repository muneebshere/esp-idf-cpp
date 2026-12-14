# Wave 1B.1 Independent Leg-4 Parity Audit — `idf_cpp_sec` (`main/test_sec_mirrored.cpp`)

- **Target Under Audit:** `main/test_sec_mirrored.cpp` (5,127 lines).
- **Authoritative Baseline:** `docs/fast_track/ledgers/sec_test_ledger.json` (`113` active S0+S1 tests, `20` `static_assert_candidates`), `docs/fast_track/audits/sec_arbiter.md`, `components/idf_cpp_sec/include/idf_cpp/sec/*.hpp`, and raw ESP-IDF v6.1 `test_apps/`.
- **Final Verdict:** **`FAIL`** *(7 `BLOCKER`, 4 `MAJOR`, 1 `MINOR` findings must be resolved before Leg-4 parity sign-off.)*

---

## 1. Accounting Verification
- Active S0+S1 ledger TCs: `113 / 113` syntactically present (`89 / 113` semantically sound; `24` affected by findings below).
- `static_assert_candidates`: `19 / 20` genuine (`TC-038` was a tautological local mock).
- C++26 RAII / Polyfill #6 (`CPP-01`..`CPP-10`): `8 / 10` sound (`CPP-02` & `CPP-10` have runtime/stack defects).
- Charter runtime hygiene: `PASS` (`0` `.value()`, `0` `<iostream>`/`<format>`/exceptions/RTTI, `0` `mbedtls_psa_crypto_free()`).

---

## 2. Prioritized Findings Table

| Finding ID | Severity | Location | Required Correction |
| :--- | :-: | :--- | :--- |
| **`AUD-SEC-L4-001`** | **`BLOCKER`** | `L846-L871` (`TC-001..004`, `TC-006..019` runtime body) | Gate `Bits1024` success on `if constexpr (idf_cpp::sec::kHasDigSignHardware)` (assert `ESP_ERR_INVALID_SIZE` on S0); expect `ESP_ERR_INVALID_SIZE` (not `INVALID_ARG`) on mismatched word lengths; assert every word in `y_le()`/`m_le()`/`rb_le()` == `0U` after move/`clear()` (not `.empty()`). |
| **`AUD-SEC-L4-002`** | **`BLOCKER`** | `L4733-L4741` (`CPP-02`) | Replace `adopted.purge()` with `adopted.destroy()` before `TEST_ASSERT_FALSE(adopted.is_valid())`. |
| **`AUD-SEC-L4-003`** | **`BLOCKER`** | `L3395-L3416` (`rsa_loop_once`, `TC-084..087`) | Replace even modulus `"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"` with an odd modulus (e.g., `"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFB"`) and verify `res` against its expected hex output. |
| **`AUD-SEC-L4-004`** | **`BLOCKER`** | `L2352-L2356` (`TC-058`) | Remove phantom `CONFIG_MBEDTLS_CIPHER_PADDING_PKCS7` from `#if` (gate only on `CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CBC`). |
| **`AUD-SEC-L4-005`** | **`BLOCKER`** | `L40-50`, `L503-508`, `L1119-1123` (`TC-034..044` handoff + `TC-038` mock) | Remove tautological `CrtSpanSink` mock for `TC-038`; cross-reference genuine `CrtBundle::set_custom` tests in `main/test_tls_mirrored.cpp` (Wave 1B.1, NOT Wave 1B.2); explicitly document `TC-034`/`TC-044` loopback TLS handoff and `TC-035..037`/`TC-043` `ADR-010` raw-X.509 exclusion. |
| **`AUD-SEC-L4-006`** | **`BLOCKER`** | `L971-976` (`TC-005`), `L1178` (`TC-048`), `L3344-3346` (`TC-083..087`), `L5095-5125` (`CPP-10`) | Heap-allocate `pt`/`blob` (`TC-005`), `x_buf` (`TC-048`), and `pt`/`ct`/`dec` (`aes_loop_once`, or use 8 KB worker stack); in `CPP-10`, import a pre-generated static RSA-2048/1024 keypair (or run in 8 KB worker task) instead of on-device RSA-2048 keygen on `main`'s 3.5 KB stack. |
| **`AUD-SEC-L4-007`** | **`BLOCKER`** | `L646-668` (`ApbDportAccessGuard`), `L2212-2251` (`TC-065/066`), `L2279-2309` (`TC-071`), `L4599-4639` (`TC-113`) | Add periodic `vTaskDelay(1)` (every 16–32 iters) in `apb_access_loop_task` (or run at `tskIDLE_PRIORITY`), `run_stream_sweep`, `run_ctr_alignment_test`, and between SHA algorithms in `TC-113` so dual-core 5 s TWDT never trips on QEMU/S0 HIL. |
| **`AUD-SEC-L4-008`** | **`MAJOR`** | `L997-1049` (`TC-020..029` FPGA tests) | Implement full FPGA bodies inside `#if CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS` (matching `test_ds.c` / `test_hmac.c`, incl. expected MAC compare in `TC-027` and IV/C bit-flip zeroed-sig check in `TC-024`) or split & explicitly label pending FPGA runner bring-up. |
| **`AUD-SEC-L4-009`** | **`MAJOR`** | `L2852, 3742, 3818, 3826, 3930, 3956` (`TC-078..081`, `TC-091`, `TC-094`, `TC-098`, `TC-099`) | Assert exact `TEST_ASSERT_EQUAL(idf_cpp::sec::PsaCode::InvalidSignature, ver.error().code())` at all 6 tampered-tag/MAC verification sites. |
| **`AUD-SEC-L4-010`** | **`MAJOR`** | `L2674, 2711` (`TC-074`, `TC-075`) | Replace child-task `TEST_ASSERT_*` calls in `aes_rtc_task`/`aes_psram_task` with a non-asserting `bool` return helper asserted on the Unity main task after semaphore take. |
| **`AUD-SEC-L4-011`** | **`MAJOR`** | `L4097-4100` (`TC-101`) | Split into two loops: take all 4 semaphore tokens first, then assert `states[i].ok.load(std::memory_order_acquire)` (paired with `memory_order_release` on stores). |
| **`AUD-SEC-L4-012`** | **`MINOR`** | `L421-428`, `L3336-3372`, `L4946-4952` | Add `HasRsaDsDataContextCreate` positive control for `TC-011`; verify actual SHA-512 output in `sha512_loop_once` and remove dead `kExpected`; verify `sig2` & exercise `MacEngine::from_psa_key` in `CPP-06`. |
