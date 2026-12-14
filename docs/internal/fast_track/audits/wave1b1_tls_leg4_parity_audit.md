# Independent Leg-4 Parity Audit — `idf_cpp_tls` (`main/test_tls_mirrored.cpp`, Wave 1B.1, `ADR-007`)

- **Target File:** `main/test_tls_mirrored.cpp` (`1,422` lines).
- **Final Verdict:** **`FAIL`** *(3 `BLOCKER`, 3 `MAJOR`, 2 `MINOR` findings must be resolved before Leg-4 parity sign-off.)*

---

## 1. Accounting Verification
- Primary ledger (`tls_test_ledger.json`): `13 / 13` IDs present (`5` full parity, `5` partial, `3` broken/vacuous: `TC-008`, `TC-010`, `TC-012`).
- `CrtBundle` handoff (`sec_test_ledger.json` `TC-034`..`TC-044`): `5 / 11` covered (`TC-038`..`TC-042`), `6 / 11` missing (`TC-034`..`TC-037`, `TC-043`, `TC-044`).

---

## 2. Prioritized Findings Table

| Finding ID | Severity | Location | Required Correction |
| :--- | :-: | :--- | :--- |
| **`AUD-TLS-L4-001`** | **`BLOCKER`** | `L1395` (`CPP-06`), `L972` (`TC-038..042`), `L866–L904` (`TC-012`) | Heap-allocate (`std::unique_ptr` w/ `std::nothrow`) or `static` DRAM-allocate `3072 B` `part_buf` and `1024 B` `test_bundle` (avoid `main`'s `3584 B` stack overflow); run heavy MbedTLS/RSA/loopback TLS tests (`TC-010`, `TC-012`, `TC-034`, `TC-044`) inside an `8192 B` worker task (`xTaskCreate` + binary semaphore). |
| **`AUD-TLS-L4-002`** | **`BLOCKER`** | `L778–L813` (`TC-010`), `L866–L904` (`TC-012`), `L1347–L1355` (`CPP-05`) | `TC-010`: exercise real `esp_tls_init()` + teardown via `TlsServerSession::init_async(cfg, nonneg_fd)` (`is_valid()`, `state() == Handshake`, move + `close()`, 0 leak). `TC-012`: keep `sockfd = -1 -> INVALID_ARG` AND test `TlsServerSession::create_sync(cfg, nonneg_unconnected_fd)` asserting `errc::kMbedtlsSslHandshakeFailed` + 0 leak + FD unclosed. `CPP-05`: pass non-negative `sockfd` with `PsaKeyView` asserting `esp_err != ESP_ERR_INVALID_ARG`. |
| **`AUD-TLS-L4-003`** | **`BLOCKER`** | `L3–L30`, `L955–L1026` (`CrtBundle` handoff) | Add real loopback TLS handshake test for **`TC-034`** (self-signed server cert/key + custom bundle blob: fail with default bundle, succeed after `CrtBundle::set_custom()`, round-trip `write_all`/`read`, fail again after `reset_to_default()`); add Kconfig-guarded **`TC-044`**; explicitly account for **`TC-035..037`, `TC-043`** (`AUD-L3L4-003` raw X.509 verify exclusion + optional loopback tamper/expired rejection). |
| **`AUD-TLS-L4-004`** | **`MAJOR`** | `L120–L278` (compile-time negative proofs) | Pair every negative `static_assert(!requires{...})` with a matching positive exact-signature counterpart (`TlsClientSession`/`TlsServerSession` `read`/`write`/`write_all`, `CrtBundle::set_custom`, `register_custom_stack`, `ScopedCustomTlsStack::register_ops`, `boot::label_search`, `PemView::from`, `CanBoolConvert<idf_cpp::Status>`); fix duplicate `L153–L154` to check `std::span<std::byte>`. |
| **`AUD-TLS-L4-005`** | **`MAJOR`** | `L696–L721` (`TC-008`) | Run `TC-008` on a valid session (`init_async` or connected loopback): assert `read({})` fails with `ESP_ERR_INVALID_ARG`, `write({})` returns `Ok{.bytes = 0U}`, and `write_all({})` returns `0U`. |
| **`AUD-TLS-L4-006`** | **`MAJOR`** | `L818–L861` (`TC-011`) | Add warmup + heap leak & integrity checks to `TC-011`, and test `ARB-TLS-010` active-session UAF guard (`GlobalCaStore::set()` & `free()` return `ESP_ERR_INVALID_STATE` while a `use_global_ca_store=true` session is active, and succeed after `close()`). |
| **`AUD-TLS-L4-007`** | **`MINOR`** | `L985–L994` (`TC-040`) | Check `TEST_ASSERT_FALSE(st.has_value())` before calling `st.error().code()` at `L986, L990, L994`. |
| **`AUD-TLS-L4-008`** | **`MINOR`** | `L311–L320`, `L568–L601`, `L909–L914`, `L1161–L1242` | Assert non-page-aligned `segment_data_offsets[0]` in `TC-003`; assert `!is_custom_stack_registered()` & `ESP_ERR_NOT_SUPPORTED` in `TC-013` disabled branch; add remaining `ARB-TLS-011` config contradiction checks in `CPP-02`; guard `L311` with `CanCreateRsaDsCredential<...> == caps::kHasDigSign`. |
