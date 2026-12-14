# Wave 1B.1 Tier-1 Neon Arbitration & Seam #5 Lock — `idf_cpp_tls` (`namespace idf_cpp::tls`, Chunk `C10B`)

**Final Verdict:** **`PASS_WITH_CHANGES`** *(Both blind analyst drafts are reconciled; **`7 BLOCKER`**, **`7 MAJOR`**, and **`3 MINOR`** defects are resolved below into the **Binding Locked Contract Spec** ready for `ft-leg2-implementer`.)*

---

## 1. Raw-First Tool Verification Trace

All authoritative rules and raw ESP-IDF v6.1 sources were inspected **strictly BEFORE** opening `tls_completeness.md` or `tls_safety_draft.md` (with **zero** reads of any `test_apps/` or `docs/fast_track/ledgers/*`):

1. **Governance & Manifests Read First:**
   - `INDEPENDENT_AUDIT_PLAYBOOK.md`, `MCP_TOOLING_PLAYBOOK.md`, `AGENTS.md`, `docs/DECISIONS.md` (`ADR-008`, `ADR-009`, `ADR-010`, `ADR-015`), `01_CPP_CORE_CHARTER.md`, `04_LAYER_C_PER_HEADER_AUDIT.md`, `10_STAGE_1A_1B_FAST_TRACK_PLAN.md`, `tls_leg2_surface.json`, `idf_cpp/core/soc_caps.hpp` (`idf_cpp::soc::caps::kHasDigSign`, `HasDigSign`, `namespace idf_cpp::caps = soc::caps;`).
2. **Raw ESP-IDF v6.1 Headers, C Sources, Kconfig & CMake Inspected Independently:**
   - All `16 / 16` in-scope headers (`esp_tls.h`, `esp_tls_errors.h`, `esp_tls_custom_stack.h`, `esp_tls_crypto.h`, `esp_crt_bundle.h`, and all 11 `bootloader_support/include/*.h`), plus transitive `esp_key_config.h`, `psa_crypto_driver_esp_rsa_ds_contexts.h`, `esp_tls_private.h`, and downstream `esp_https_server.h`, `esp_http_client.h`, `esp_transport_ssl.h`, `esp_https_ota.h`.
3. **Analyst Drafts Opened & Reconciled Only After Independent Baseline:**
   - `docs/fast_track/audits/tls_completeness.md` (Analyst 1) & `docs/fast_track/audits/tls_safety_draft.md` (Analyst 2), cross-checked with `sec_safety_draft.md`.

---

## 2. Accounting Verification (`16 / 16` In-Scope Headers — `0` Missing, `0` Option-2 Creep)

- **Wrap (`12` headers, `0` C header leakage in `.hpp`):** `esp_tls.h` (+ `esp_key_config.h`), `esp_tls_errors.h`, `esp_tls_custom_stack.h`, `esp_tls_crypto.h`, `esp_crt_bundle.h` (bounded per `AUD-L3L4-003`), `esp_app_format.h`, `esp_image_format.h` (app-runtime only), `esp_flash_encrypt.h` (read-only queries only), `esp_secure_boot.h` (app-runtime read/verify only), `esp_flash_partitions.h`, `bootloader_common.h` (app-runtime subset), `bootloader_util.h` (pure `constexpr regions_overlap`).
- **Exclude (`4` headers):** `esp_flash_data_types.h` (`#warning`), `bootloader_clock.h`, `bootloader_mem.h`, `bootloader_memory_utils.h` (`ARB-TLS-007`).

---

## 3. Prioritized Findings Table

| Finding ID | Severity | File / Symbol | Independent Raw Evidence | Required Correction |
| :--- | :-: | :--- | :--- | :--- |
| **`ARB-TLS-001`** | **`BLOCKER`** | `CMakeLists.txt`, `credentials.hpp` / `PsaKeyProvider`, `RsaDsContextProvider` | `sec_safety_draft.md` exposes `PsaKeyView::id()` (NOT `native_id()`) and `RsaDsDataContext` (NO `native_ds_context()`); `esp_ds.h` uses `(bits/32)-1`. | Set `REQUIRES idf_cpp_core idf_cpp_sec`. Use `idf_cpp::sec::PsaKeyView` directly in `PrivateKeyCredential`, call `idf_cpp::sec::ensure_psa_initialized()`, and replace `RsaDsContextRef` with `RsaDsCredential` wrapping `idf_cpp::sec::RsaDsDataContext` (marshaled in `src/session.cpp` into session-owned `esp_ds_data_t` + `esp_ds_data_ctx_t`). |
| **`ARB-TLS-002`** | **`BLOCKER`** | `error.hpp` / `TlsLastError` | `esp_tls_mbedtls.c:264-278` return `-1` without capturing `last_error`. Charter Archetype 1 (`AUD-015`). | Enforce non-`ESP_OK` invariant (`ESP_FAIL` fallback) on failure `TlsLastError` in `.cpp`; rename to `is_ok()`/`is_error()`; remove member `to_idf_error()`; add `is_trivially_copyable_v` and `!is_convertible_v<TlsLastError, bool>` `static_assert`s. |
| **`ARB-TLS-003`** | **`BLOCKER`** | `session.hpp`, `src/session.cpp` | `esp_tls_conn_http_new_async()` missing; `esp_mbedtls_server_session_continue_async()` does not set `ESP_TLS_DONE`; storage forward decls unexported. | Add `init_http_async()`, add `TlsServerSession::{write_all, state}`, force `non_block = true` in `init*_async()`, call `esp_tls_set_conn_state(tls, ESP_TLS_DONE)` when `continue_async() == 0`, mark opaque storage forward-decls `IDF_CPP_EXPORT`, use `friend` instead of public `native_storage()`. |
| **`ARB-TLS-004`** | **`BLOCKER`** | `src/session.cpp` / TLS 1.3 `read()` & `server_session_create()` | `esp_mbedtls_read()` can return positive `ESP_ERR_NO_MEM` (`0x101`) or `ESP_ERR_MBEDTLS_SSL_HANDSHAKE_FAILED` (`0x801A`); `esp_tls_server_session_create()` returns positive `+0x8009` on timeout. | In `read()`, treat `ret > static_cast<ssize_t>(buf.size())` as error (`esp_err = static_cast<esp_err_t>(ret)`) and document `buf.size() >= 0x101` quirk; in `TlsServerSession::create_sync()`, require `ret == 0` for success and map positive `ret` directly to `esp_err`. |
| **`ARB-TLS-005`** | **`BLOCKER`** | `credentials.hpp` / `PemView` | `zstring_view::from_c_str("\0abc")` bypasses non-empty check; `EMBED_TXTFILES` needs NUL-terminated span factory. | Validate `PemView::from_literal` via `consteval` `core::zstring_view{lit}` rejecting empty (`lit[0] == '\0'`), and add `PemView::from_embedded(std::span<const std::byte>)` validating `!s.empty() && s.back() == std::byte{0}` and non-empty PEM text. |
| **`ARB-TLS-006`** | **`BLOCKER`** | `config.hpp` | Missing IWYU-kept `sdkconfig.h` and `soc/soc_caps.h`; `#ifdef CONFIG_*` violates Archetype 10. | Add `#include "sdkconfig.h" // IWYU pragma: keep` and `#include "soc/soc_caps.h" // IWYU pragma: keep`; convert all boolean checks to `#if defined(X) && (X)`. |
| **`ARB-TLS-007`** | **`BLOCKER`** | `image_verify.hpp`, `src/image_verify.cpp` | `bootloader_memory_utils.h` is bootloader-only; S1 default builds fail link on `verify_with_efuse_digest_index<true>`; `verify_signature_block` needs aligned exact-size validation. | Exclude `bootloader_memory_utils.h`; always instantiate `verify_with_efuse_digest_index<true>` under `#if SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY` (returning `Error::not_supported()` if `!CONFIG_SECURE_BOOT_V2_ENABLED`); validate exact sizes & aligned copy in `verify_signature_block()`. |
| **`ARB-TLS-008`** | **`MAJOR`** | `custom_stack.hpp`, `src/custom_stack.cpp` | Reverse-translating C configs into `TlsConfig` is lossy; missing `priv_ctx`, 0-terminated `const int*` ciphersuites, and 4 optional ticket callbacks. | Use zero-alloc non-owning `CustomClientConfigView` / `CustomServerConfigView`, add `priv_ctx()`/`set_priv_ctx()`, return `const int*` from `get_ciphersuites_list`, and add 4 optional opaque `void*` ticket callbacks. |
| **`ARB-TLS-009`** | **`MAJOR`** | `credentials.hpp`, `src/credentials.cpp` | `esp_crt_bundle_set` requires 4-byte alignment; missing `reset_to_default()` and Wave 1B.2 `AttachFn` bridge. | Check 4-byte alignment in `CrtBundle::set_custom()`, add `CrtBundle::reset_to_default() noexcept` (`esp_crt_bundle_detach(nullptr)` in `.cpp`), and add `using AttachFn = esp_err_t (*)(void*); static AttachFn native_attach_fn() noexcept;`. |
| **`ARB-TLS-010`** | **`MAJOR`** | `credentials.hpp`, `src/credentials.cpp` | `esp_tls_set_global_ca_store()` frees/nulls `global_cacert` on parse failure -> UAF if live sessions active. | Reject BOTH `GlobalCaStore::set()` AND `GlobalCaStore::free()` with `Error::invalid_state()` while `g_global_ca_active_sessions > 0`; lock static mutex across `init`/`set`/`free` and client bind. |
| **`ARB-TLS-011`** | **`MAJOR`** | `session.hpp`, `src/session.cpp` | Silent client TLS 1.3 downgrade when `CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=n`; dead `TlsConfig::user_data`; missing config contradiction checks. | Remove `TlsConfig::user_data`; return `Error::not_supported()` for `Tls1_3` when `!caps::kTls13Enabled` on client & server; reject contradictory `plain_tcp`, unmatched `client_cert`/`client_key`, `client_cert_authmode_optional` without `client_ca_cert`, and out-of-range timeouts. |
| **`ARB-TLS-012`** | **`MAJOR`** | Seam #5 Wave 1B.2 boundary | `esp_https_server` belongs to Wave 1B.2 `idf_cpp_http`. | Keep `idf_cpp_tls` Seam #5 vocabulary neutral so Wave 1B.2 `http` can wrap `esp_https_server` or compose `HttpServer` + `TlsServerSession`. |
| **`ARB-TLS-013`** | **`MAJOR`** | `image_verify.hpp` | Missing `PartitionKind::Bootloader = 2` and typed `OtaImageState`. | Add `PartitionKind::Bootloader = 2` and `enum class OtaImageState : std::uint32_t` for `OtaSelectEntry::ota_state`. |
| **`ARB-TLS-014`** | **`MAJOR`** | `session.hpp`, `credentials.hpp`, `custom_stack.hpp` | Missing `[[nodiscard]]`, `P2573` copy-delete reasons, default ctors, `is_valid()`, and `operator bool()` on RAII classes. | Enforce `class [[nodiscard]]`, `= delete("... is move-only")`, default ctors, `is_valid()`, and `explicit operator bool() const noexcept` across all 6 RAII classes. |
| **`ARB-TLS-015`** | **`MINOR`** | `config.hpp` | `idf_cpp::caps` already exists in `idf_cpp/core/soc_caps.hpp`. | Reference `idf_cpp::soc::caps::kHasDigSign` canonically and expose `idf_cpp::tls::caps::kHasDigSign`. |
| **`ARB-TLS-016`** | **`MINOR`** | `custom_stack.hpp`, `session.hpp` | Unnecessary `esp_err.h` in `custom_stack.hpp`; `non_block` post-handshake note. | Use `core::Error` in `CustomConnectionRef::record_error()`; document `TlsConfig::non_block` post-handshake behavior. |
| **`ARB-TLS-017`** | **`MINOR`** | `src/crypto.cpp` | Empty `std::span` may have `data() == nullptr`; `esp_crypto_sha1` calls PSA SHA-1. | Guard empty spans with static dummy pointer, call `idf_cpp::sec::ensure_psa_initialized()` before `esp_crypto_sha1()`, map `MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL` to `Error::invalid_size()`. |

---

## 4. Definitive Binding Rulings (`Q1`–`Q7`, `Esc 1`–`Esc 4`)

1. **`cert_select_cb` (Q1 / Esc 3):** OMIT from Wave 1B.1 public `.hpp` (`AUD-L3L4-003`).
2. **`idf_cpp_sec` Coupling (Q2 / Q3):** LOCKED **`REQUIRES idf_cpp_core idf_cpp_sec`**. `PrivateKeyCredential` takes `idf_cpp::sec::PsaKeyView`; `RsaDsCredential` takes `idf_cpp::sec::RsaDsDataContext` (marshaled in `src/session.cpp` into session-owned `esp_ds_data_t` + `esp_ds_data_ctx_t`); call `idf_cpp::sec::ensure_psa_initialized()`.
3. **Wave 1B.2 Interop (Q4):** Expose `CrtBundle::native_attach_fn()` (`esp_err_t (*)(void*)`) and `NativeBufferView` / `to_native_buffer()`.
4. **`TlsConfig::ds_data` on S0 (Q5):** Keep `std::optional<RsaDsCredential> ds_data{};` on both S0 & S1 for uniform designated-initializer order; gate `RsaDsCredential::from(...)` on `requires(caps::kHasDigSign)`.
5. **App-Runtime `bootloader_support` (Q6 / Esc 1):** Include ONLY app-runtime read/verify/metadata APIs in `idf_cpp::tls::boot`; exclude `esp_flash_data_types.h`, `bootloader_clock.h`, `bootloader_mem.h`, `bootloader_memory_utils.h`, `BOOTLOADER_BUILD`-only APIs, `*_init_checks`, and irreversible eFuse burners / `abort()` calls.
6. **`kHasDigSign` (Q7):** Use `idf_cpp::soc::caps::kHasDigSign` canonically and expose `idf_cpp::tls::caps::kHasDigSign`.
7. **`esp_tls_custom_stack.h` & `esp_tls_crypto.h` (Esc 2):** Include BOTH (`custom_stack.hpp` with non-owning `Custom*ConfigView`, `priv_ctx`, 0-terminated `const int*`, 4 ticket callbacks; `crypto.hpp` with empty-span/PSA-init guards).
8. **`ServerSessionTicketContext` Upstream Leak (Esc 4):** Clear dangling pointer on init failure and call `esp_tls_cfg_server_session_tickets_free(&tmp)` + `std::free(raw_ticket_ctx)` in `destroy()`.

---

## 5. Binding Locked Contract Spec — `components/idf_cpp_tls/`

- **Headers (`include/idf_cpp/tls/`):** `config.hpp`, `error.hpp`, `credentials.hpp`, `session.hpp`, `custom_stack.hpp`, `crypto.hpp`, `image_verify.hpp`, `tls.hpp` (`// IWYU pragma: export`).
- **Sources (`src/`):** `error.cpp`, `credentials.cpp`, `session.cpp`, `custom_stack.cpp`, `crypto.cpp`, `image_verify.cpp`.
- **Tier-B Doc:** `docs/api/tls.md`.
- **`CMakeLists.txt`:** `REQUIRES idf_cpp_core idf_cpp_sec`, `PRIV_REQUIRES esp-tls mbedtls bootloader_support esp_security efuse esp_partition http_parser lwip freertos log`, strict `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`.
- **Hard `AUD-L3L4-003` Rule:** ZERO `#include` of `esp_tls*.h`, `esp_crt_bundle.h`, `esp_key_config.h`, `mbedtls/*.h`, `psa/*.h`, `esp_ds.h`, or `bootloader_support/*.h` in `include/idf_cpp/tls/*.hpp`. Mandatory parity `static_assert`s in `src/{error,session,image_verify}.cpp`.
