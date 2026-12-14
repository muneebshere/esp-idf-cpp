# Tier-1 Blind Completeness Inventory — `idf_cpp_tls` (`namespace idf_cpp::tls`, Chunk `C10B`, Seam #5, Wave 1B.1)

- **Scope & Governance:** `ADR-004`, `ADR-008`, `ADR-010`, `ADR-015`, `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md` (§1.3 `C10A`/`C10B` split, §2 row 10, §3 `AUD-L3L4-003`), `docs/fast_track/inputs/tls_leg2_surface.json` (15 active headers + 1 Layer C header = 16 headers, 3,560 LOC), `docs/phase1/01_CPP_CORE_CHARTER.md` (§1.2–§1.5, §4 Archetypes 1–12).
- **Clean-Room Compliance:** Zero `test_apps/` files or `tls` design drafts read. All facts verified directly against ESP-IDF v6.1 public headers, `CMakeLists.txt`, `Kconfig*`, `.rst` docs, `soc/*/include/soc/soc_caps.h`, and `esp-tls` / `bootloader_support` / `esp_crt_bundle` C implementation sources.
- **Explicit Exclusion & `AUD-L3L4-003` Boundary:**
  1. **`AUD-L3L4-003` Hard Quarantine:** Public `include/idf_cpp/tls/*.hpp` headers **MUST NOT** `#include` `esp_tls.h`, `esp_tls_errors.h`, `esp_tls_custom_stack.h`, or `esp_crt_bundle.h`, and **MUST NOT** expose `mbedtls_ssl_config*`, `mbedtls_x509_crt*`, `mbedtls_ssl_context*`, `mbedtls_ssl_session`, `mbedtls_ssl_ticket_context`, or `mbedtls_ssl_hs_cb_t` in any public C++26 signature or type. All C includes and MbedTLS types are isolated inside `src/*.cpp`.
  2. **Bootloader-Only / Deprecated / Sync Headers Excluded from App Runtime Surface:** `esp_flash_data_types.h` (`#warning` redirect), `bootloader_clock.h`, `bootloader_mem.h`, `bootloader_memory_utils.h`, and bootloader-only symbols in `esp_flash_encrypt.h`, `esp_secure_boot.h`, `esp_image_format.h`, and `bootloader_common.h` are documented and excluded from app-runtime C++26 wrappers.

---

## 1. Exact C Symbol Inventory (`15` Active Headers + `1` Layer C Header = `16` Headers, `3,560` LOC)

### 1.1 `components/esp-tls/esp_tls.h` (854 LOC) — *Includes transitive `esp_security/include/esp_key_config.h` (69 LOC)*
- **Transitive `esp_key_config.h`:** `esp_key_format_t` (`AUTO`, `PEM`, `DER`, `RAW`), `esp_key_source_t` (`NONE`, `BUFFER`, `PSA`), `esp_key_config_t`.
- **Enums:** `esp_tls_conn_state_t`, `esp_tls_role_t`, `esp_tls_addr_family_t`, `esp_tls_proto_ver_t`, `esp_tls_dyn_buf_strategy_t`, `esp_tls_ecdsa_curve_t`.
- **Structs:** `psk_hint_key_t`, `esp_tls_client_session_t` (leaks `mbedtls_ssl_session`), `tls_keep_alive_cfg_t`, `esp_tls_cfg_t` (anonymous unions, conditional fields), `esp_tls_server_session_ticket_ctx_t` (leaks `mbedtls_ssl_ticket_context`), `esp_tls_handshake_callback` (aliases `mbedtls_ssl_hs_cb_t`), `esp_tls_cfg_server_t`, opaque `esp_tls_t`.
- **Functions (31 total):** Client lifecycle (`init`, `conn_new_{sync,async}`, `conn_http_new_{sync,async}`, `conn_destroy` [closes `sockfd`]), I/O (`conn_write`, `conn_read`, `get_bytes_avail`, `plain_tcp_connect`), accessors (`{get,set}_conn_sockfd`, `{get,set}_conn_state`, `get_ssl_context`), Global CA Store (`{init,set,free}_global_ca_store`; `get_global_ca_store` excluded per `AUD-L3L4-003`), error retrieval (`get_and_clear_last_error`, `get_and_clear_error_type`, `get_error_handle`), ciphersuites & session tickets, server sessions (`server_session_{init,continue_async,create,delete}` [does NOT close `sockfd`]).

### 1.2 `components/esp-tls/esp_tls_errors.h` (95 LOC)
- `ESP_ERR_ESP_TLS_BASE` (`0x8000`) + 9 generic TLS error codes + 14 MbedTLS-wrapped error codes (`+0x10..+0x1D`).
- Non-blocking sentinels: `ESP_TLS_ERR_SSL_WANT_READ` (`-0x6900`), `ESP_TLS_ERR_SSL_WANT_WRITE` (`-0x6880`), `ESP_TLS_ERR_SSL_TIMEOUT` (`-0x6800`).
- `esp_tls_error_type_t`, `esp_tls_error_handle_t`, `esp_tls_last_error_t`.

### 1.3 `components/esp-tls/esp-tls-crypto/esp_tls_crypto.h` (53 LOC)
- `esp_crypto_sha1`, `esp_crypto_base64_encode`. Zero `mbedtls/*` includes.

### 1.4 `components/esp-tls/esp_tls_custom_stack.h` (734 LOC)
- `ESP_TLS_STACK_OPS_VERSION` (`1`), `esp_tls_stack_ops_t` (13 required + 10 optional callbacks), public registration functions `esp_tls_register_stack`, `esp_tls_unregister_stack`, `esp_tls_get_registered_stack` (active only when `CONFIG_ESP_TLS_CUSTOM_STACK=y`). 23 internal `esp_tls_custom_stack_*` dispatchers excluded.

### 1.5 `components/mbedtls/esp_crt_bundle/include/esp_crt_bundle.h` (76 LOC — Layer C `Include-Opt1`)
- Only compiled & exported when `CONFIG_MBEDTLS_CERTIFICATE_BUNDLE=y`.
- `esp_crt_bundle_attach(void *conf)`, `esp_crt_bundle_set(const uint8_t*, size_t)` (stores raw pointer without copying!).
- `esp_crt_bundle_detach(mbedtls_ssl_config*)` and `esp_crt_bundle_in_use(const mbedtls_x509_crt*)` **EXCLUDED from public `.hpp` per `AUD-L3L4-003`**.

### 1.6–1.16 `components/bootloader_support/include/` (`11` Headers)
- **App-Runtime Callable:** `esp_app_format.h` (`esp_image_header_t`, `esp_image_segment_header_t`, `esp_chip_id_t`), `esp_flash_partitions.h` (`esp_ota_img_states_t`, `esp_partition_pos_t`, `esp_partition_table_verify`, `esp_partition_{is_flash_region_writable,main_flash_region_safe}`), `esp_image_format.h` (`esp_image_verify`, `esp_image_get_metadata`, `esp_image_verify_bootloader*`, `esp_image_get_flash_size`, `esp_image_bootloader_offset_{get,set}`), `esp_flash_encrypt.h` (`esp_get_flash_encryption_mode`, `esp_flash_encryption_cfg_verify_release_mode`, `esp_flash_encryption_enabled` [deprecated]), `esp_secure_boot.h` (`esp_secure_boot_enabled`, `esp_secure_boot_cfg_verify_release_mode`, `CONFIG_SECURE_SIGNED_ON_UPDATE`-gated verify helpers), `bootloader_common.h` (`bootloader_common_label_search`, `bootloader_common_get_sha256_of_partition`, `bootloader_common_ota_select_*`, `bootloader_common_check_chip_validity`, `rtc_retain_mem` when reserved), `bootloader_util.h` (`bootloader_util_regions_overlap`).
- **Excluded (Bootloader-Only / Deprecated / Internal):** `esp_flash_data_types.h` (`#warning`), `bootloader_clock.h`, `bootloader_mem.h`, `bootloader_memory_utils.h`, and all `BOOTLOADER_BUILD`-only functions (undefined refs in app builds).

---

## 2. Critical Hazards & S0/S1 Matrix
- **`SOC_DIG_SIGN_SUPPORTED` (`ds_data`):** S1 (`esp32s2`/`esp32s3`) only; S0 (`esp32`) returns `ESP_FAIL`.
- **`SOC_ECDSA_SUPPORTED`:** `0` on all S0+S1.
- **`SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY` & `bootloader_common_check_efuse_blk_validity`:** S1 only.
- **PEM NUL-termination bug:** `esp_key_config.h` claims `len=0` works for PEM, but `esp_tls_mbedtls.c:1054` passes `len` raw without `strlen()+1` -> C++26 must always pass `size() + 1` for PEM `zstring_view`.
- **Server session ticket leak (`esp_tls.c:708-735`):** `esp_tls_cfg_server_session_tickets_free` never calls `free(cfg->ticket_ctx)` -> C++26 RAII wrapper must free cleanly in `.cpp`.
- **Client vs Server `sockfd` asymmetry:** `esp_tls_conn_destroy` closes `sockfd`; `esp_tls_server_session_delete` does NOT close `sockfd` -> separate `TlsClientSession` vs `TlsServerSession`.
- **Return-value polarity bugs:** `esp_tls_server_session_create` can return positive `+0x8009`; `esp_tls_conn_read/write` can return positive `ESP_ERR_*` in TLS 1.3 NewSessionTicket paths.
- **Zero ISR safety** across all `idf_cpp::tls` and app-runtime `bootloader_support` APIs.

---

## 3. Escalations for Neon Arbiter (`ESCALATION_REQUIRED`)
1. Confirm app-runtime `bootloader_support` scope lock vs excluded bootloader-only headers/functions.
2. Confirm `esp_tls_custom_stack.h` and `esp_tls_crypto.h` placement/exposure in `idf_cpp::tls`.
3. Confirm `CONFIG_ESP_TLS_SERVER_CERT_SELECT_HOOK` omission/abstraction under `AUD-L3L4-003`.
4. Confirm `ServerSessionTicketCtx` explicit `free()` workaround for upstream `esp_tls_cfg_server_session_tickets_free` leak.
