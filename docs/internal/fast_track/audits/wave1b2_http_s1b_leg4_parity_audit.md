# Stage 1B Wave 1B.2 (`idf_cpp_http` Completion) — Independent Leg-4 Parity Audit

- **Audit Scope:** Stage 1B Wave 1B.2 HTTP Completion (`HttpClient`, `HttpClientView`, `HttpsServer`, `TransportView`, `TransportHandle`, `TransportTcp`, `TransportSsl`, `TransportWs`, `TransportSocksProxy`, `TransportList`)
- **Targets & Evidence:** ESP-IDF `v6.1` raw sources + `components/idf_cpp_http/` + `main/test_http_s1b_mirrored.cpp` + `main/test_http_mirrored.cpp:503-511` + `docs/fast_track/ledgers/http_s1b_test_ledger.json`
- **Reported Harness Run:** 272/272 Unity tests passing, 0 failures on QEMU `esp32` and physical classic `esp32` S0 HIL (`<serial-port>`) *(note: see `AUD-HTTP1B-L4-002` regarding `TC-010` `TEST_IGNORE` under default `sdkconfig`)*
- **Verdict:** **`CHANGES_REQUESTED`** (`PASS_WITH_CHANGES` — `0 P0/BLOCKER`, `3 P1/MAJOR`, `3 P2/MINOR`)

---

## 1. Tool Verification Trace (Anti-Groupthink Step 1 → Step 2)

**Step 1 — Raw ESP-IDF `v6.1` Sources Inspected BEFORE Reading Author Artifacts:**
1. Governance & Rubric: `AGENTS.md`, `docs/DECISIONS.md` (`ADR-001`–`ADR-015`), `docs/phase1/01_CPP_CORE_CHARTER.md`, `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`, `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`.
2. `codebase-memory-mcp` (`project="esp-idf-v61"`) file discovery across `components/esp_http_client/test_apps`, `components/tcp_transport/test_apps`, `components/esp_https_server`, and `components/tcp_transport/include`.
3. Direct `read_file` of all upstream ESP-IDF v6.1 test sources & headers:
   - `components/esp_http_client/test_apps/main/test_http_client.c` (10 `TEST_CASE`s)
   - `components/esp_http_client/test_apps/main/test_http_header.c` (3 `TEST_CASE`s)
   - `components/esp_http_client/test_apps/sdkconfig.ci.strict_header` & `pytest_esp_http_client_ut.py`
   - `components/esp_http_client/Kconfig`
   - `components/tcp_transport/test_apps/main/{test_transport_basic.c, test_transport_connect.c, test_transport_fixtures.c, tcp_transport_fixtures.h, test_app_main.c}` (4 + 6 = 10 Unity Fixture `TEST(...)` cases)
   - `components/esp_https_server/include/esp_https_server.h` (confirmed 0 upstream `test_apps/`)
   - `components/tcp_transport/include/{esp_transport.h, esp_transport_tcp.h, esp_transport_ssl.h, esp_transport_ws.h, esp_transport_socks_proxy.h}`
4. `codebase-memory-mcp` (`project="esp-idf-v61"`) semantic verification of raw C implementations:
   - `esp_http_client.c`: `esp_http_client_set_post_field` (`:2038-2057`), `esp_http_client_get_header` (`:423-430`), `esp_http_client_set_header` (`:414-421`), `init_common_tcp_transport` (`:821-845`), `esp_http_client_init` (`client_key_len` `:975-1009`), `esp_http_client_get_and_clear_last_tls_error` (`:1349-1356`).
   - `lib/http_header.c`: `http_header_get` (`:63-76`), `http_header_set` (`:102-119`), `http_header_delete` (`:141-153`).
   - `tcp_transport/transport_ssl.c`: `esp_tls_connect_async` (`:62-98`), `tcp_connect` (`:150-165`), `base_get_socket` (`:521-528`), `esp_transport_ssl_enable_global_ca_store` (`:371-375`).
   - `tcp_transport/transport.c`: `esp_transport_list_add` (`:43-53`), `esp_transport_get_socket` (`:311-317`).
   - `tcp_transport/transport_ws.c`: `esp_transport_ws_set_config` (`:1017-1056`).
   - `esp_http_server/src/httpd_main.c`: `HTTPD_MAX_SOCKETS` check (`:24-29`, `:521-532`), `if_name` (`:389-415`).

**Step 2 — Author Artifacts Inspected AFTER Step 1 Baseline:**
- `docs/fast_track/ledgers/http_s1b_test_ledger.json`
- `components/idf_cpp_http/CMakeLists.txt`
- `components/idf_cpp_http/include/idf_cpp/http/{http.hpp, client.hpp, https_server.hpp, transport.hpp}`
- `components/idf_cpp_http/src/{client.cpp, transport.cpp, https_server.cpp}`
- `components/idf_cpp_tls/include/idf_cpp/tls/credentials.hpp` & `src/credentials.cpp`
- `main/test_http_s1b_mirrored.cpp`, `main/test_http_mirrored.cpp` (`:470-550`), `main/CMakeLists.txt`, `sdkconfig.defaults`, `sdkconfig`
- `beruang-lsp-mcp` live `lsp_wait_for_diagnostics` + `lsp_diagnostics` across `client.cpp`, `transport.cpp`, `https_server.cpp`, and `main/test_http_s1b_mirrored.cpp` (0 errors across all 4 TUs).

---

## 2. Accounting Verification

| Category | Upstream ESP-IDF v6.1 | Ledger (`http_s1b_test_ledger.json`) | Mirrored (`main/test_http_s1b_mirrored.cpp`) | Executed in Default `sdkconfig`? | Status |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `esp_http_client` `TEST_CASE`s | 13 (10 `test_http_client.c` + 3 `test_http_header.c`) | 13 (`TC-001`..`TC-013`) | 13 (`TC-001`..`TC-013`) | 12 executed, **1 ignored (`TC-010`)** | **13/13 mapped; `TC-010` skipped (`P1`)** |
| `tcp_transport` Unity Fixture `TEST`s | 10 (4 `basic` + 6 `connect`) | 10 (`UT-001`..`UT-010`) | 10 (`UT-001`..`UT-010`) | 10/10 executed | **10/10 matched** |
| `esp_https_server` upstream tests | 0 (no `test_apps/`) | 0 (noted) | `CPP-02` (Insecure) + `CPP-03` (SSL TLS) | 2/2 executed | **Covered** |
| C++26 Contracts & Regressions | N/A | N/A | `CPP-01`..`CPP-06` | 6/6 executed | **Covered (gaps in `AUD-HTTP1B-L4-001`, `-003`)** |
| **Total Missing / Extra** | — | **0 missing / 0 extra** | **0 missing / 0 extra** | — | — |

### Per-Test Parity Matrix Summary
- **`TC-001`..`TC-003`, `TC-005`..`TC-009`:** Exact behavioral & assertion parity (with `TC-007` additionally testing `delete_header()`). `TC-009` actively executes (`CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER=y`) and verifies exact `errc::http_header_too_long`.
- **`TC-004`:** Stronger post-update string equality assertions (`"user"` vs C `NOT_NULL`), with minor gap noted in `AUD-HTTP1B-L4-006` (not checking credential preservation between `set_url()` and `set_username()`).
- **`TC-010`:** Code mirrors upstream stub-transport mid-list oversized header test accurately, **but is compiled out & skipped via `TEST_IGNORE_MESSAGE`** because `CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT` is unset in `sdkconfig` (`AUD-HTTP1B-L4-002`).
- **`TC-011`..`TC-013`:** Sound scope accounting for private internal header `components/esp_http_client/lib/include/http_header.h`, paired with real public `HttpClient` header absence / multi-header overwrite / `delete_all_headers` + re-add tests.
- **`UT-001`..`UT-004`:** Exact RAII lifecycle + zero-byte heap leak + `heap_caps_check_integrity_all(true)` parity (including `WS` LIFO teardown in `UT-003` and 4-scheme list in `UT-004`).
- **`UT-005`..`UT-006`:** Loopback backlog saturation timeout (`200 ms`) for TCP & SSL transports; timing window `[150, 600] ms` (calibrated upward from C's `[160, 240] ms` for QEMU tick jitter while preserving the `150 ms` lower bound proving real timeout).
- **`UT-007`..`UT-010`:** Full `SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT` verification via `lwip_getsockopt()` for TCP (sync+async), SSL (list+async), WS (sync), and standalone SSL (async). `UT-008` and `UT-010` weaken `GlobalCaStore::free()` via `(void)` discard (`AUD-HTTP1B-L4-003`).
- **`CPP-01`..`CPP-06`:** Comprehensive `static_assert` move-only, exact-signature, `zstring_view`, span-I/O, and strong-enum proofs (`CPP-01`); real loopback HTTP/HTTPS GET roundtrips (`CPP-02`, `CPP-03`); `AUD-HTTP1B-001` WS default config regression (`CPP-04`); `HttpClientView` operations & pre-connect `last_tls_error() == invalid_state` (`CPP-05`); `into_handle()`, `TransportList::clean/get`, `TransportSocksProxy`, and all 4 `translate_transport_error()` mappings (`CPP-06`).

---

## 3. Runtime Fixes & Charter §1.2 Verification

1. **Runtime Fix (a) — `HttpClientView::set_post_field()` (`components/idf_cpp_http/src/client.cpp:492-510`):**
   - **Non-empty path (`:495-509`):** **VERIFIED CORRECT.** Raw ESP-IDF v6.1 `esp_http_client.c:2046` checks `if ((err = esp_http_client_get_header(client, "Content-Type", &value)) != ESP_OK) return err;`, and `http_header_get()` (`http_header.c:72`) returns `ESP_ERR_NOT_FOUND` whenever `"Content-Type"` is absent, prematurely aborting before line 2050 sets `"application/x-www-form-urlencoded"`. Setting the default `"Content-Type"` on `ESP_ERR_NOT_FOUND` and retrying restores intended behavior without clobbering any caller-provided `"Content-Type"`.
   - **Empty / Clear path (`:492-494`, `:516-521`):** **INCOMPLETE — BUG (`AUD-HTTP1B-L4-001`).** `esp_http_client_set_post_field(handle_, nullptr, 0)` calls `esp_http_client_set_header(client, "Content-Type", NULL)` → `http_header_delete()`, which ALSO returns `ESP_ERR_NOT_FOUND` when `"Content-Type"` is absent.
2. **Runtime Fix (b) — `run_keepalive_loopback_probe()` `vTaskDelay(1)` socket-poll (`main/test_http_s1b_mirrored.cpp:761-770`):**
   - **VERIFIED SOUND.** Raw `transport_ssl.c:83-85` initializes `ssl->sockfd = INVALID_SOCKET` and only writes `ssl->sockfd` via `esp_tls_get_conn_sockfd()` *after* `esp_tls_conn_new_async()` returns — after LwIP has already completed the TCP 3-way handshake and unblocked the listener's `lwip_accept()`. Polling `tv.get_socket()` up to 50 ticks cleanly eliminates that startup race. *(Separate binary-semaphore teardown race noted in `AUD-HTTP1B-L4-004`.)*
3. **Runtime Fix (c) — `main/test_http_mirrored.cpp:503-504` (`CONFIG_LWIP_MAX_SOCKETS - 2`):**
   - **VERIFIED EXACT.** Raw `httpd_main.c:526` enforces `HTTPD_MAX_SOCKETS < config->max_open_sockets + 3` (`max allowed = CONFIG_LWIP_MAX_SOCKETS - 3`). Passing `CONFIG_LWIP_MAX_SOCKETS - 2` tests the exact minimal +1 overflow boundary across any `CONFIG_LWIP_MAX_SOCKETS` value (including `16`).
4. **Charter §1.2 & `GlobalCaStore` Refcount Integrity:**
   - **Zero violations** of `-fno-exceptions -fno-rtti`: no `throw`/`try`/`catch`/`dynamic_cast`/`typeid`, no `<iostream>`/`<print>`/`<format>`, no `.value()` (`std::expected::value()`), no `virtual` methods/vtables, valid `IDF_CPP_EXPORT` placement, strict `FreeRTOS.h // IWYU pragma: keep` ordering, and `ZeroizedVector` used for key passwords and PSK keys.
   - **`GlobalCaStore` implementation refcount integrity (`credentials.cpp:63-74`, `transport.cpp:123-151,652-667,1404-1494`, `client.cpp:109-123,924-934`):** **IMPLEMENTATION-SOUND.** Teardown order always destroys the C transport/client handle *before* calling `release_global_ca_session()`; `TransportHandle` destroys `handle_` before `aux_`; `TransportList::add()` transfers `aux_` cleanly and destroys `list` before walking `aux_head` on `clean()`/`~TransportList()`; `HttpClient::create()` acquires only after all prior validation/allocations and releases via `ClientStorageTraits::destroy()` if `esp_http_client_init()` returns `nullptr`. **Test coverage is missing/weakened (`AUD-HTTP1B-L4-003`).**

---

## 4. Prioritized Findings Table

| Finding ID | Severity | File / Symbol | Independent Evidence (Raw C / MCP / Code) | Issue & Required Correction |
| :--- | :--- | :--- | :--- | :--- |
| **`AUD-HTTP1B-L4-001`** | **`P1` (`MAJOR`)** | `components/idf_cpp_http/src/client.cpp:492-494`, `516-521` (`HttpClientView::set_post_field`, `clear_post_field`); `main/test_http_s1b_mirrored.cpp:1954-1961` | Raw ESP-IDF v6.1 `esp_http_client.c:2052-2055` calls `esp_http_client_set_header(client, "Content-Type", NULL)` when `data == NULL`, which calls `http_header_delete()` (`lib/http_header.c:141-153`) and returns `ESP_ERR_NOT_FOUND` whenever `"Content-Type"` is not present. | Calling `clear_post_field()` on a fresh client, calling `clear_post_field()` twice, or calling `set_post_field("")` without a pre-existing `"Content-Type"` fails with `Error::not_found()` even though `post_data`/`post_len` were cleared. **Fix:** In `clear_post_field()` and the `data.empty()` branch of `set_post_field()`, treat `ESP_ERR_NOT_FOUND` as `ESP_OK`. Add `CPP-05` tests for default `"Content-Type"` insertion, custom `"Content-Type"` preservation, and idempotent double `clear_post_field()`. |
| **`AUD-HTTP1B-L4-002`** | **`P1` (`MAJOR`)** | `main/test_http_s1b_mirrored.cpp:163-171`, `1140-1228` (`TC-010`); `sdkconfig.defaults:21-24`; `sdkconfig:1001` | Upstream `esp_http_client/test_apps/pytest_esp_http_client_ut.py:9` runs `sdkconfig.ci.strict_header` enabling both `CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER=y` and `CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT=y`. In `esp-idf-cpp/sdkconfig:1001`, `# CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT is not set`. | `TC-010` takes `TEST_IGNORE_MESSAGE(...)` in the default build; its `#if IDF_CPP_TEST_HAS_CUSTOM_TRANSPORT_STUB` body and `HttpClientConfig::custom_transport` path were neither compiled nor executed in the 272/272 QEMU + S0 HIL run. **Fix:** Enable `CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT=y` in `sdkconfig.defaults` (or add a mandatory `strict_header` verification pass) and confirm `TC-010` passes with 0 ignored tests. |
| **`AUD-HTTP1B-L4-003`** | **`P1` (`MAJOR`)** | `main/test_http_s1b_mirrored.cpp:1658`, `1721` (`UT-008`, `UT-010`) | `idf_cpp_tls/src/credentials.cpp:131-138` returns `Error::invalid_state()` from `GlobalCaStore::free()` if any session refcount (`g_global_ca_active_sessions`) leaked. `beruang-lsp-mcp` flagged `(void)idf_cpp::tls::GlobalCaStore::free()` as `bugprone-unused-return-value`. | Discarding `GlobalCaStore::free()` with `(void)` silently masks refcount leaks, and no test verifies refcount locking (`invalid_state` while active) or release across `TransportSsl`, `TransportList` (`add`/`clean`/dtor), and `HttpClient` (`use_global_ca_store=true`). **Fix:** Replace `(void)` discards with `TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::free().has_value())`, and add assertions verifying `GlobalCaStore::free()` returns `ESP_ERR_INVALID_STATE` while each handle holds a reference and `ESP_OK` after teardown. |
| **`AUD-HTTP1B-L4-004`** | **`P2` (`MINOR`)** | `main/test_http_s1b_mirrored.cpp:691`, `709`, `742`, `775-777` (`run_keepalive_loopback_probe`) | `ctx.checked_sem` is a binary semaphore (`max=1`) waited on by both `ka_srv` (`:709`) and the client task (`:742`), released by two `Give` calls separated by `10 ms` (`1` tick at `CONFIG_FREERTOS_HZ=100`). Upstream `test_transport_fixtures.c:225` uses `EventGroupHandle_t` (`TCP_TEST_DONE`). | If the first woken worker (or `UT-009` WS client awaiting FIN after listener close) takes `>1` tick before taking `checked_sem`, the second `xSemaphoreGive` is silently dropped, stalling one worker for 5 s. **Fix:** Use `xSemaphoreCreateCounting(2, 0)`, two separate binary semaphores, or an `EventGroupHandle_t`. |
| **`AUD-HTTP1B-L4-005`** | **`P2` (`MINOR`)** | `components/idf_cpp_http/src/{client.cpp, transport.cpp, https_server.cpp}`; `main/test_http_s1b_mirrored.cpp` | Live `beruang-lsp-mcp` diagnostics report 0 errors, but warn on `unused-includes` (`esp_event.h`, `net/if.h`, `soc_caps.h`, `polyfill.hpp`), `bugprone-branch-clone` (`client.cpp:806`, `transport.cpp:751` when `CONFIG_MBEDTLS_HARDWARE_ECDSA_SIGN=n`), and `bugprone-unused-return-value` on `(void)` casts in `test_http_s1b_mirrored.cpp`. | Clean up unused includes (or annotate macro-gated headers with `// IWYU pragma: keep`), simplify the ECDSA `#if` branch to avoid `bugprone-branch-clone`, and check/assert return statuses instead of `(void)` discards in `test_http_s1b_mirrored.cpp`. |
| **`AUD-HTTP1B-L4-006`** | **`P2` (`MINOR`)** | `main/test_http_s1b_mirrored.cpp:978-981` (`TC-004`), `:1834` (`CPP-03`), `:1957-1960` (`CPP-05`) | Inspection of assertions vs upstream & API contracts. | Tighten minor assertions: in `TC-004`, assert credentials remain intact immediately after `set_url("http://httpbin.org/get")` before overwriting them; in `CPP-03`, assert `ESP_ERR_INVALID_ARG` on missing cert/key; in `CPP-05`, verify `get_post_field()` payload bytes equal `"payload=123"` (not only length). |

---

## 5. Spot-Check Confirmation Sample (Independently Verified Sound)

1. **`client.cpp:780-786` (`client_key_pem` vs `client_key_len` for PEM/DER):** Matches raw `esp_http_client.c:980-984` (`len == 0` → PEM `strlen`, `len > 0` → DER).
2. **`client.cpp:725-732, 866` & `https_server.cpp:233-241, 278` (stack `struct ifreq ifr`):** Matches raw `esp_http_client.c:831-838` (`calloc` + `memcpy`) and `httpd_main.c:394-410` (synchronous `SO_BINDTODEVICE` inside `httpd_start`); zero dangling-pointer hazard.
3. **`transport.hpp:249-271, 337-338` (`TransportHandle` member destruction order):** `aux_` declared before `handle_`, so `~TransportHandle()` destroys the C `esp_transport_handle_t` before freeing `TransportAuxStorage` and releasing `GlobalCaStore`.
4. **`transport.cpp:298-320, 417-425, 1260-1268` (`with_mutable_ws_copy`):** Safely copies immutable Flash/`.rodata` payloads into mutable stack/heap storage before `esp_transport_write` / `esp_transport_ws_send_raw` in-place XOR masking.
5. **`https_server.cpp:64-75, 391-403` (`HttpsServerStorageTraits::destroy` & `stop()`):** Always stops `httpd_ssl_stop(raw)` before purging C++ callback registry entries and freeing deep-copied ALPN/ciphersuites/PSA key storage.
6. **`test_http_s1b_mirrored.cpp:186-389` (`CPP-01` compile-time proofs):** All 8 RAII owners proven move-only + non-nullptr-constructible; paired positive `decltype(&...)` + negative `!Can...` concepts cleanly verify `zstring_view` and `std::span` FFI safety.
7. **`test_http_mirrored.cpp:503-511` (`TC-004` socket budget fix):** `CONFIG_LWIP_MAX_SOCKETS - 2` matches `httpd_main.c:526` (`max_open_sockets + 3 > HTTPD_MAX_SOCKETS`).

---

## 6. Final Verdict

**`CHANGES_REQUESTED`** (`PASS_WITH_CHANGES`)

No `P0` (`BLOCKER`) defects exist. Resolving the three `P1` items (`AUD-HTTP1B-L4-001` idempotent `clear_post_field()`, `AUD-HTTP1B-L4-002` enabling/executing `TC-010`, and `AUD-HTTP1B-L4-003` verifying `GlobalCaStore` refcount lock & release) will bring Stage 1B Wave 1B.2 HTTP Completion to full Leg-4 parity sign-off.
