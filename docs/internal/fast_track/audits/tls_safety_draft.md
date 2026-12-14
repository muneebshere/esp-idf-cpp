# `idf_cpp_tls` — Tier-1 Blind C++26 Safety & Architecture Design Draft

- **Component:** `idf_cpp_tls` (`namespace idf_cpp::tls`, `namespace idf_cpp::tls::boot`, `namespace idf_cpp::tls::crypto`, `namespace idf_cpp::tls::caps`, `namespace idf_cpp::tls::errc`)
- **Chunk / Wave:** `C10B` (`TLS & App Image Verification`), Seam `#5`, Stage 1B Wave 1B.1 (`ADR-015`)
- **Status:** **Draft — Awaiting Independent Neon Arbiter Ruling** (Do **NOT** create `components/idf_cpp_tls/` yet)
- **Target Scope & Verification Tiers (`ADR-008`, `ADR-009`):**
  - **S0 (`esp32`)**: Target for future `HIL-verified [S0]` / `QEMU-verified` execution.
  - **S1 (`esp32s2`, `esp32s3`)**: **`Compile-verified [S1]`** only (no physical S1 HIL execution).
- **Clean-Room Quarantine Notice:** Designed strictly from `docs/fast_track/inputs/tls_leg2_surface.json` (`15` active headers + `1` Layer-C `esp_crt_bundle.h`), `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md`, `AGENTS.md`, `docs/DECISIONS.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`, shipped `idf_cpp_core` / `idf_cpp_http` headers, and raw ESP-IDF `v6.1` public headers, `.rst` docs, `Kconfig`, `CMakeLists.txt`, and underlying `.c` implementations. Zero `test_apps/` files, Leg-1 ledgers, or completeness audits were read.

---

## §1 Executive Summary & Raw C Safety Hazards Mitigated

`idf_cpp_tls` provides the non-throwing C++26 transport security, certificate/CA-store, custom-stack registration, TLS crypto helper, and app-runtime `bootloader_support` verification layer required by Wave 1B.2 downstream components (`idf_cpp_http` and `idf_cpp_ota`) and Seam `#5` hardware-key integrations (`idf_cpp_sec`).

### 1.1 Concrete Raw C Safety Hazards, Leaks, and UB Mitigated

| # | Hazard in ESP-IDF v6.1 C Surface | Root Cause in ESP-IDF C Code | C++26 Compile-Time / RAII Mitigation in `idf_cpp_tls` |
|---|---|---|---|
| **H1** | **Unconditional MbedTLS Header & Struct Leakage (`AUD-L3L4-003`)** | `esp_tls.h` includes `esp_tls_errors.h`, `esp_key_config.h`, `mbedtls/ssl.h`, `mbedtls/x509_crt.h`, `mbedtls/ssl_ticket.h` and exposes `mbedtls_x509_crt*`, `mbedtls_ssl_session`, `mbedtls_ssl_ticket_context`, `mbedtls_ssl_context*`, `mbedtls_ssl_hs_cb_t`. `esp_crt_bundle.h` includes `mbedtls/ssl.h` and exposes `mbedtls_ssl_config*` / `const mbedtls_x509_crt*`. | Zero C/MbedTLS/esp-tls/esp_crt_bundle/bootloader headers in `include/idf_cpp/tls/*.hpp`. All C includes live strictly inside `src/<unit>.cpp`. Exclusions enforced (`esp_crt_bundle_detach`, `esp_crt_bundle_in_use`, `esp_tls_get_global_ca_store`, `mbedtls_ssl_hs_cb_t`). |
| **H2** | **PEM `len=0` & Missing Trailing NUL Footgun vs DER Binary Length** | `esp_tls_mbedtls.c` requires `bytes == strlen(pem) + 1` (including trailing `'\0'`) for PEM, whereas `esp_http_client` accepts `cert_len == 0` for NUL-terminated PEM and adds `+ 1` internally; `esp_tls.h` wraps buffer/size fields in anonymous backward-compat unions (`cacert_buf`/`cacert_pem_buf`). | Split into `PemView` (wraps `core::zstring_view`, guarantees non-empty NUL-terminated string, supplies `size() + 1` wire bytes; `from_literal` validates at compile time) and `DerView` (wraps non-empty `std::span<const std::byte>`, supplies exact `size()`). `NativeBufferView` preserves the exact `(data, size, is_pem)` invariant for Seam `#5` downstream C bridges. |
| **H3** | **Client vs Server Socket Closure Asymmetry (Double-Close / FD Leak)** | `esp_tls_conn_destroy(tls)` calls `_esp_tls_conn_delete` (closing `sockfd` via `mbedtls_net_free`) and `close(sockfd)` on plain TCP (`esp_tls.c:180-199`). Conversely, `esp_tls_server_session_delete(tls)` (`esp_tls_mbedtls.c:1280-1287`) frees TLS state **without** closing `sockfd`. Calling the wrong deleter leaks or double-closes FDs; `esp_tls_plain_tcp_connect()` returns a raw `int sockfd` that is easily leaked. | Distinct move-only RAII classes: `TlsClientSession` (deleter calls `esp_tls_conn_destroy`, closing `sockfd`), `TlsServerSession` (deleter calls `esp_tls_server_session_delete`, leaving `sockfd` owned by caller/httpd), and `OwnedSocketFd` (RAII handle returned by `plain_tcp_connect()`). |
| **H4** | **`esp_tls_cfg_server_session_tickets_free()` Memory Leak & Init-Failure Double-Free** | In `esp_tls.c:714-735`, if `_esp_tls_server_session_ticket_ctx_init` fails, `esp_tls_cfg_server_session_tickets_init` frees `cfg->ticket_ctx` **without nulling `cfg->ticket_ctx`**, causing a double-free if `tickets_free()` is called. Worse, `esp_tls_cfg_server_session_tickets_free` calls `_esp_tls_server_session_ticket_ctx_free` and **never calls `free(cfg->ticket_ctx)`** or nulls the pointer, leaking memory on every server teardown. | `ServerSessionTicketContext` is a move-only `UniqueHandle` RAII class managed in `src/session.cpp`. Failed init immediately nulls/frees without returning a handle, and `ServerTicketTraits::destroy()` invokes MbedTLS cleanup **plus** explicit `std::free()` on the outer allocation. |
| **H5** | **Diagnostic Loss (`esp_tls_error_code`, X.509 `esp_tls_flags`, `sock_errno`) on Handshake Failure** | When `esp_tls_conn_new_sync()` or `esp_tls_server_session_create()` fails, C callers must inspect `esp_tls_get_error_handle()` before calling destroy/delete; destroying the handle loses the MbedTLS error code and X.509 cert verification flags. | `TlsClientSession` / `TlsServerSession` factories capture `TlsLastError` (`esp_err`, `tls_stack_err`, `cert_verify_flags`, `sock_errno`, `TlsErrorType`) before cleanup and return `std::expected<Session, TlsLastError>`. `TlsLastError` satisfies `idf_cpp::core::DomainErrorConvertible` for seamless conversion to `idf_cpp::core::Error`. |
| **H6** | **NULL-Buffer Read UB, `(NULL, 0)` Write Failure, & Non-Blocking Return Overload** | `esp_tls_conn_read(tls, NULL, >0)` is unguarded in `esp_tls.c:143` (risking NULL deref inside MbedTLS), and `esp_tls_conn_read(tls, ptr, 0)` returns `0` (indistinguishable from EOF). `esp_tls_conn_write` rejects `(NULL, 0)` because `!data` is checked before `datalen == 0`. Raw `ssize_t` mixes byte counts with negative `ESP_TLS_ERR_SSL_WANT_READ`/`WANT_WRITE`/`TIMEOUT`. | `read(std::span<std::byte>)` rejects empty spans with `ESP_ERR_INVALID_ARG` and returns `TlsResult<IoResult>` separating `IoStatus::{Ok, Eof, WantRead, WantWrite, Timeout}` plus `bytes`. `write(std::span<const std::byte>)` short-circuits empty spans to `IoResult{IoStatus::Ok, 0}` and surfaces partial writes cleanly; `write_all()` handles sync chunking. |
| **H7** | **Dangling Config Pointers, Missing Sentinels, `%s` Log UB, & Unchecked URL Parse** | `mbedtls_ssl_conf_alpn_protocols` and `mbedtls_ssl_conf_ciphersuites` retain raw pointers to sentinel-terminated arrays (`nullptr` / `0`) for the entire session. `esp_tls_cfg_t::common_name`, `psk_hint_key`, `keep_alive_cfg`, `if_name`, `client_key` risk dangling in async sessions. `esp_tls.c:415` prints `host` with `%s` in `ESP_LOGD`; `esp_tls_conn_http_new_sync` ignores `http_parser_parse_url` failures / `port == 0`; `non_block == true && timeout_ms == 0` blocks indefinitely in `select()`. | Session storage deep-copies `host` (NUL-terminated), `common_name`, `alpn_protocols` (appending `nullptr`), `ciphersuites` (appending `0`), `keep_alive`, `psk`, `interface_name` (`FixedString<16>`), and `esp_key_config_t` into `ClientSessionStorage`/`ServerSessionStorage`. `connect_http_sync()` validates URL parsing and non-zero port before dialing. `timeout < 0ms` is rejected; `non_block && timeout == 0ms` caveat is documented. |
| **H8** | **Silent Trust-Anchor Precedence, `skip_common_name` SNI Loss, & Deprecated SE Flag** | Setting multiple trust anchors (`crt_bundle_attach`, `use_global_ca_store`, `cacert_buf`) triggers silent `if / else if` precedence in `esp_tls_mbedtls.c`. `skip_common_name = true` silently disables TLS SNI as well as CN/SAN matching (`esp_tls.h:210-217`). `use_secure_element` fails unconditionally with `ESP_ERR_NOT_SUPPORTED`. | Config validation rejects `> 1` active trust anchor or contradictory `skip_common_name && common_name` with `ESP_ERR_INVALID_ARG`. `use_secure_element` is omitted entirely; `skip_common_name` carries explicit Tier-A SNI loss warning. |
| **H9** | **`GlobalCaStore` Unprotected Global, `DYNAMIC_FREE_CA_CERT` Trap, & UAF** | `global_cacert` is an unprotected static pointer (`esp_tls_mbedtls.c:46`). Enabling `CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT` (default under `CONFIG_MBEDTLS_DYNAMIC_BUFFER && CONFIG_MBEDTLS_DYNAMIC_FREE_CONFIG_DATA`) makes `esp_tls_set_global_ca_store()` fail unconditionally with `ESP_FAIL`. Freeing `global_cacert` while live sessions hold `tls->cacert_ptr == global_cacert` causes use-after-free on handshake/cleanup. | `GlobalCaStore` serializes `init`/`set`/`free` with a static mutex in `src/credentials.cpp`, tracks atomic `g_global_ca_active_sessions` (returning `Error::invalid_state()` on `free()` if live sessions use it), exposes `caps::kDynamicFreeCaCertConflict`, and provides `ScopedGlobalCaStore` RAII. |
| **H10** | **`CrtBundle` Non-Copying Pointer Lifetime** | `esp_crt_bundle_set(buf, size)` (`esp_crt_bundle.c:623-626`) validates bundle bounds/alignment and assigns `s_crt_bundle` **without copying**. Stack/temporary buffers dangle across sessions. | `CrtBundle::set_custom(std::span<const std::byte>)` enforces explicit pinned `.rodata`/static lifetime contract and validates non-empty span. |
| **H11** | **`esp_tls_custom_stack` Raw Pointer Lifetime & Macro Coupling** | `esp_tls_register_stack(ops, user_ctx)` stores `ops` by pointer (requiring static/pinned lifetime); `esp_tls_custom_stack.h` embeds `esp_tls_t*`, `esp_tls_cfg_t*`, `esp_tls_cfg_server_t*`. | `CustomTlsStackOps` + `CustomConnectionRef` + `ScopedCustomTlsStack` decouple user callbacks from `esp_tls_private.h`/`esp_tls.h` via an internal static `esp_tls_stack_ops_t` trampoline in `src/custom_stack.cpp`. |
| **H12** | **`esp_tls_crypto` Raw Array Decay & Buffer-Too-Small Confusion** | `esp_crypto_sha1` takes raw `unsigned char[20]` (unbounded decay) and returns raw MbedTLS/custom error ints; `esp_crypto_base64_encode` returns `-0x002A` if undersized with no overflow-safe size estimator. | `idf_cpp::tls::crypto::sha1_into` enforces exact `std::span<std::byte, 20>`; `sha1` returns `Result<std::array<std::byte, 20>>`; `base64_encoded_buffer_size()` performs overflow-checked sizing; `base64_encode()` checks capacity and translates errors to `idf_cpp::core::Error`. |
| **H13** | **`bootloader_support` Linker Failures, `assert` Crash, Over-Read, & Non-Const Signature** | Mixing `BOOTLOADER_BUILD`-only functions (`esp_flash_encrypt_*` engine, `esp_secure_boot_permanently_enable`, `bootloader_load_image*`, `bootloader_clock_configure`, `bootloader_init_mem`, `bootloader_common_erase_part_type_data`) into apps causes undefined symbol link errors, PSRAM XIP crashes, or irreversible eFuse bricking. `bootloader_util_regions_overlap` `assert()`s on `end <= start`; `bootloader_common_label_search` takes non-const `char*`; `esp_partition_table_verify` requires `>= 0xC00` bytes; `esp_flash_encryption_enabled()` is deprecated; `esp_flash_data_types.h` and `esp_ptr_in_tcm` emit deprecation warnings. | `idf_cpp::tls::boot` includes ONLY app-runtime verification/inspection APIs (`VerifyMode` omits `ESP_IMAGE_LOAD*`), replaces `regions_overlap` with a total `constexpr` function, fixes `const`-correct `core::zstring_view` in `label_search`, enforces exact `std::span<const std::byte, 0xC00>` on `verify_partition_table`, delegates `is_flash_encryption_enabled()` to `esp_efuse_is_flash_encryption_enabled()`, gates S1-only `check_efuse_blk_validity` (`!kIsEsp32`), and excludes deprecated headers/symbols. |

### 1.2 Manifest Header Audit Matrix (`15` Active + `1` Layer-C Headers)

| ESP-IDF Header (Manifest `C10B`) | Disposition | Public C++26 Mapping | Key Exclusions / Constraints |
|---|---|---|---|
| `components/esp-tls/esp_tls.h` | Wrap (isolated in `.cpp`) | `TlsConfig`, `TlsServerConfig`, `TlsClientSession`, `TlsServerSession`, `ClientSessionTicket`, `ServerSessionTicketContext`, `OwnedSocketFd`, `supported_ciphersuites()` | Excludes `esp_tls_get_global_ca_store()`, deprecated `use_secure_element`, and raw `mbedtls_*` (`AUD-L3L4-003`). `cert_select_cb` deferred to Q1. |
| `components/esp-tls/esp_tls_errors.h` | Wrap (isolated in `.cpp`) | `TlsErrorType`, `TlsLastError`, `IoStatus`, `IoResult`, `idf_cpp::tls::errc::*` | Zero `mbedtls/error.h` or `mbedtls/ssl.h` in `.hpp`; parity `static_assert`s live in `src/error.cpp`. |
| `components/esp-tls/esp_tls_custom_stack.h` | Wrap (isolated in `.cpp`) | `CustomConnectionRef`, `CustomTlsStackOps`, `register_custom_stack()`, `unregister_custom_stack()`, `ScopedCustomTlsStack` | Hides `esp_tls_stack_ops_t` / `esp_tls_t*`; requires `CONFIG_ESP_TLS_CUSTOM_STACK` (returns `Error::not_supported()` if disabled). |
| `components/esp-tls/esp-tls-crypto/esp_tls_crypto.h` | Wrap (isolated in `.cpp`) | `idf_cpp::tls::crypto::{sha1, sha1_into, base64_encoded_buffer_size, base64_encode}` | Validates SHA-1 Kconfig (`CONFIG_MBEDTLS_SHA1_C \|\| CONFIG_MBEDTLS_HARDWARE_SHA \|\| CONFIG_ESP_TLS_CUSTOM_STACK`). |
| `components/mbedtls/esp_crt_bundle/include/esp_crt_bundle.h` *(Layer C `Include-Opt1`)* | Wrap (isolated in `.cpp`) | `TlsConfig::use_crt_bundle`, `CrtBundle::{is_enabled, set_custom}` | Excludes `esp_crt_bundle_detach()` and `esp_crt_bundle_in_use()` (`AUD-L3L4-003`). |
| `components/esp_security/include/esp_key_config.h` *(Pulled by `esp_tls.h`)* | Bridge via Seam `#5` | `PsaKeyRef`, `PsaKeyProvider` concept (hidden in `src/session.cpp`) | Never included in public `.hpp`; caller retains ownership of PSA key across session lifetime. |
| `bootloader_support/include/esp_app_format.h` | Wrap (isolated in `.cpp`) | `idf_cpp::tls::boot::{ChipId, SpiFlashMode, SpiFlashFreq, SpiFlashSize, ImageHeader, ImageSegmentHeader}` | Pure C++ value types without `__attribute__((packed))` bitfield hazards. |
| `bootloader_support/include/esp_image_format.h` | Wrap (app-runtime only) | `ImageMetadata`, `VerifyMode::{Verify, VerifySilent}`, `verify_image()`, `get_image_metadata()`, `verify_bootloader()`, `verify_bootloader_data()`, `bootloader_offset()`, `set_bootloader_offset()`, `flash_size_bytes()` | Excludes `ESP_IMAGE_LOAD*`, `bootloader_load_image*`, and `rtc_retain_mem_*` (bootloader/deep-sleep specific). Requires `CONFIG_APP_BUILD_TYPE_APP_2NDBOOT`. |
| `bootloader_support/include/esp_flash_encrypt.h` | Wrap (app inspection only) | `FlashEncryptionMode`, `is_flash_encryption_enabled()`, `flash_encryption_mode()`, `verify_flash_encryption_release_mode()` | Excludes `BOOTLOADER_BUILD` encryption engine, startup checks, and irreversible `esp_flash_encryption_set_release_mode()` (`abort()` hazard — Q6). |
| `bootloader_support/include/esp_secure_boot.h` | Wrap (app verification only) | `PublicKeyDigests`, `is_secure_boot_enabled()`, `secure_boot_scheme_name()`, `secure_boot_sig_block_size()`, `verify_secure_boot_release_mode()`, `verify_signature()`, `verify_signature_block()`, `running_app_signature_key_digests()`, `verify_with_efuse_digest_index()` | Excludes `esp_secure_boot_generate_digest`, `*permanently_enable`, `init_checks`, `esp_secure_boot_enable_secure_features`. |
| `bootloader_support/include/esp_flash_partitions.h` | Wrap (app helpers) | `PartitionRange`, `verify_partition_table()`, `is_flash_region_writable()`, `is_main_flash_region_safe()`, `OtaSelectEntry` | Enforces exact `0xC00`-byte span on `verify_partition_table()`. |
| `bootloader_support/include/esp_flash_data_types.h` | **Exclude** | *None* | Deprecated `#warning` stub superseded by `esp_flash_partitions.h`. |
| `bootloader_support/include/bootloader_common.h` | Wrap (app-runtime subset) | `label_search()`, `partition_sha256()`, `check_chip_revision_validity()`, `check_chip_validity()`, `check_efuse_blk_validity()`, `ota_select_crc()`, `is_ota_select_valid()`, `is_ota_select_invalid()`, `active_otadata()`, `select_otadata()`, `chip_ver_pkg()` | Excludes `bootloader_common_erase_part_type_data` (PSRAM XIP hazard), long-hold GPIO checks, `vddsdio_configure`, `bootloader_configure_spi_pins`, RTC retain helpers. |
| `bootloader_support/include/bootloader_util.h` | Pure C++ replacement | `constexpr bool regions_overlap(...)` | Replaces `assert(end > start)` abort with safe total `false` return on empty/inverted ranges. |
| `bootloader_support/include/bootloader_memory_utils.h` | Wrap (non-deprecated) | `dram_match_iram()`, `rtc_dram_match_rtc_iram()`, `is_in_iram()`, `is_in_dram()`, `is_in_diram_dram()`, `is_in_diram_iram()`, `is_in_rtc_iram_fast()`, `is_in_rtc_dram_fast()`, `is_in_rtc_slow()`, `is_in_extram()` | Excludes deprecated `esp_ptr_in_tcm()` and bootloader-internal address translators. |
| `bootloader_support/include/bootloader_clock.h` | **Exclude** | *None* | Bootloader/startup-only `bootloader_clock_configure()`. |
| `bootloader_support/include/bootloader_mem.h` | **Exclude** | *None* | Bootloader/startup-only `bootloader_init_mem()`. |

---

## §2 CMake, Dependency Graph, Kconfig & S0/S1 Target Gating

### 2.1 Proposed `components/idf_cpp_tls/CMakeLists.txt`

By isolating all C headers strictly inside `src/<unit>.cpp`, `idf_cpp_tls` keeps every IDF C dependency inside `PRIV_REQUIRES`, preventing transitive C/MbedTLS macro leakage into consumers (`main`, `idf_cpp_http`, `idf_cpp_ota`):

```cmake
idf_component_register(
    SRCS
        "src/error.cpp"
        "src/credentials.cpp"
        "src/session.cpp"
        "src/custom_stack.cpp"
        "src/crypto.cpp"
        "src/image_verify.cpp"
    INCLUDE_DIRS "include"
    REQUIRES idf_cpp_core
    PRIV_REQUIRES
        esp-tls
        mbedtls
        bootloader_support
        esp_security
        efuse
        esp_partition
        http_parser
        lwip
        freertos
        log
)

# Re-assert strict warnings after ESP-IDF's global -Wno-* relaxations (ADR-013 / Charter §1.2).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
```

> [!NOTE]
> Look at `tls_leg2_surface.json` listing `"idf_requires": ["idf_cpp_core", "idf_cpp_sec", "esp-tls", "mbedtls", "bootloader_support"]`: keeping `esp-tls`, `mbedtls`, `bootloader_support`, `esp_security`, `efuse`, `esp_partition` in **`PRIV_REQUIRES`** instead of `REQUIRES` is **mandatory** to enforce `AUD-L3L4-003` (zero transitive MbedTLS/bootloader header exposure in consumer translation units). Structural Seam `#5` concepts (`PsaKeyProvider`, `RsaDsContextProvider`) also avoid hard-requiring `idf_cpp_sec` until Wave 1B.1 `idf_cpp_sec` ships (see §6 Q2).

### 2.2 S0 vs S1 SoC Capability Matrix (`esp32` vs `esp32s2` / `esp32s3`)

| Capability / API Surface | S0 (`esp32`) | S1 (`esp32s2`, `esp32s3`) | C++26 Enforcement Mechanism |
|---|---|---|---|
| **Core TLS Client/Server, CrtBundle, GlobalCaStore, CustomStack, Crypto** | Supported (`HIL-verified [S0]` target) | Supported (`Compile-verified [S1]`) | Same API surface across S0 & S1. |
| **RSA Digital Signature Peripheral (`TlsConfig::ds_data`)** | **Unsupported** (`SOC_DIG_SIGN_SUPPORTED == 0`, `kHasDigSign == false`) | **Supported** (`SOC_DIG_SIGN_SUPPORTED == 1`, `kHasDigSign == true`, requires `CONFIG_ESP_TLS_USE_DS_PERIPHERAL`) | `RsaDsContextRef::borrow()` constrained with `requires(caps::kHasDigSign)`. Calling `borrow()` on S0 fails compilation; `std::optional<RsaDsContextRef>` keeps `TlsConfig` layout identical. |
| **ECDSA Peripheral (`EcdsaEfuseKeyRef::from_efuse`)** | **Unsupported** (`SOC_ECDSA_SUPPORTED == 0`) | **Unsupported** (`SOC_ECDSA_SUPPORTED == 0`; present on later S2+ RISC-V chips) | `EcdsaEfuseKeyRef::from_efuse()` is constrained on `template <bool Supported = caps::kHasEcdsaPeripheral> requires(Supported)`. |
| **`boot::check_efuse_blk_validity()`** | **Unsupported** (guarded `#if !CONFIG_IDF_TARGET_ESP32` in `bootloader_common.h:199`) | **Supported** (eFuse block rev check) | `template <bool Supported = !idf_cpp::soc::caps::kIsEsp32> requires(Supported)` with explicit instantiation in `src/image_verify.cpp` under `#if !CONFIG_IDF_TARGET_ESP32`. |
| **Secure Boot v1 / v2 & Key Revocation** | SB v1 (`ESP32`), SB v2 on `REV >= 3`; `SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS == 1` | SB v2 RSA/ECDSA; `SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS == 3`, `SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY` | `PublicKeyDigests` adapts capacity from `caps::kEfuseSecureBootKeyDigests` (min bound `3`); `verify_with_efuse_digest_index()` gated on `caps::kSecureBootRevokeKeySupported`. |
| **Flash Address Verification Limit (`verify_image`)** | Max `16 MB` (`0x1000000`), `SOC_SPI_MEM_SUPPORT_CACHE_32BIT_ADDR_MAP == 0` | Max `16 MB` (`0x1000000`), `SOC_SPI_MEM_SUPPORT_CACHE_32BIT_ADDR_MAP == 0` | `esp_image_verify` rejects partitions `> 0x1000000` with `ESP_ERR_IMAGE_INVALID`; `caps::kSpiMem32BitCacheAddrMap` documents limit cleanly. |
| **Classic ESP32 IRAM `sdkconfig` Invariants (`AGENTS.md` §3.7)** | Must keep `CONFIG_LOG_IN_IRAM=y`, `CONFIG_ESP_SYSTEM_IN_IRAM=y`, `CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM=y` | Auto-suspend / separate rules | No IRAM-placed templates or virtual dispatch; `bootloader_support` SPI flash operations run strictly in task context with SPI flash locks. |

### 2.3 Kconfig Feature-Gate Behavior

| Kconfig Option | C++26 Normalized Flag (`idf_cpp::tls::caps`) | Behavior When Disabled (`=n`) |
|---|---|---|
| `CONFIG_ESP_TLS_USING_MBEDTLS` | `kUsingMbedtls` | Built-in MbedTLS backend inactive; requires `kCustomStackEnabled`. |
| `CONFIG_ESP_TLS_CUSTOM_STACK` | `kCustomStackEnabled` | `register_custom_stack` / `unregister_custom_stack` return `Error::not_supported()`. |
| `CONFIG_MBEDTLS_CERTIFICATE_BUNDLE` | `kCrtBundleEnabled` | `TlsConfig::use_crt_bundle = true` and `CrtBundle::set_custom` return `Error::not_supported()`. |
| `CONFIG_MBEDTLS_DYNAMIC_BUFFER` + `CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT` | `kDynamicBufferEnabled`, `kDynamicFreeCaCertConflict` | When `kDynamicFreeCaCertConflict == true`, `GlobalCaStore::set()` fails unconditionally in ESP-IDF (`ESP_FAIL`); surfaced explicitly via `has_dynamic_free_conflict()`. |
| `CONFIG_ESP_TLS_SERVER_SESSION_TICKETS` | `kServerSessionTicketsEnabled` | `ServerSessionTicketContext::create()` returns `Error::not_supported()`. |
| `CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS` | `kClientSessionTicketsEnabled` | `extract_session_ticket()` / passing non-null `client_session` returns `Error::not_supported()`. |
| `CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL` | `kServerMinAuthOptionalEnabled` | Setting `TlsServerConfig::client_cert_authmode_optional = true` returns `ESP_ERR_NOT_SUPPORTED` instead of being silently ignored. |
| `CONFIG_ESP_TLS_PSK_VERIFICATION` | `kPskVerificationEnabled` | Passing `TlsConfig::psk` or `TlsServerConfig::psk` returns `ESP_ERR_NOT_SUPPORTED`. |
| `CONFIG_ESP_TLS_USE_DS_PERIPHERAL` | `kUseDsPeripheral` | Passing non-null `TlsConfig::ds_data` on S1 returns `ESP_ERR_NOT_SUPPORTED` if Kconfig option is disabled. |
| `CONFIG_MBEDTLS_SSL_PROTO_TLS1_3` | `kTls13Enabled` | Selecting `TlsVersion::Tls1_3` fails in MbedTLS/ESP-TLS with `ESP_ERR_NOT_SUPPORTED` / `ESP_ERR_INVALID_ARG`. |
| `CONFIG_MBEDTLS_SHA1_C \|\| CONFIG_MBEDTLS_HARDWARE_SHA \|\| CONFIG_ESP_TLS_CUSTOM_STACK` | `kCryptoSha1Enabled` | `crypto::sha1` / `sha1_into` return `Error::not_supported()`. |
| `CONFIG_APP_BUILD_TYPE_APP_2NDBOOT` | `kAppBuild2ndBoot` | `verify_image`, `get_image_metadata`, `verify_bootloader*`, `verify_partition_table`, `partition_sha256` return `Error::not_supported()`. |
| `CONFIG_SECURE_SIGNED_ON_UPDATE` | `kSecureSignedOnUpdate` | `boot::verify_signature` returns `Error::not_supported()`. |
| `CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME \|\| ECDSA_V2_SCHEME` | `kSecureSignedAppsRsaOrEcdsaV2` | `boot::running_app_signature_key_digests` returns `Error::not_supported()`. |

---

## §3 File Layout, Header Topology & Encapsulation Proof (`AUD-L3L4-003`)

### 3.1 Proposed Component Directory Tree

```text
components/idf_cpp_tls/
├── CMakeLists.txt
├── include/
│   └── idf/
│       └── tls/
│           ├── config.hpp        # Kconfig & SoC constexpr feature normalization
│           ├── error.hpp         # TlsLastError, IoStatus, IoResult, errc::*
│           ├── credentials.hpp   # PemView, DerView, Seam #5 keys, CrtBundle, GlobalCaStore
│           ├── session.hpp       # TlsConfig, TlsServerConfig, Tickets, TlsClientSession, TlsServerSession
│           ├── custom_stack.hpp  # CustomTlsStackOps, ScopedCustomTlsStack
│           ├── crypto.hpp        # sha1, sha1_into, base64_encode
│           ├── image_verify.hpp  # idf_cpp::tls::boot app-runtime verification & metadata
│           └── tls.hpp           # Umbrella header (// IWYU pragma: export)
└── src/
    ├── error.cpp                 # static_assert parity vs esp_tls_errors.h & esp_image_format.h
    ├── credentials.cpp           # CrtBundle & mutex-guarded GlobalCaStore + active-session counter
    ├── session.cpp               # Client/Server session storage, deep copies, ticket RAII leak fix
    ├── custom_stack.cpp          # Static esp_tls_stack_ops_t trampoline & registration guard
    ├── crypto.cpp                # esp_tls_crypto.h wrappers
    └── image_verify.cpp          # bootloader_support wrappers & explicit S1 template instantiations

docs/api/tls.md                   # Tier-B 100% self-contained documentation (authored on Wave 1B.1 impl)
```

### 3.2 Encapsulation, IWYU, Module & Compilation Invariants

1. **Zero C Header Leakage (`AUD-L3L4-003`):**
   - None of the 8 files under `include/idf_cpp/tls/*.hpp` include `esp_tls.h`, `esp_tls_errors.h`, `esp_tls_custom_stack.h`, `esp_tls_crypto.h`, `esp_crt_bundle.h`, `esp_key_config.h`, `mbedtls/*.h`, `net/if.h`, `http_parser.h`, or any `bootloader_support/*.h`.
   - `src/*.cpp` files verify numeric & ABI parity via `static_assert` against raw IDF C headers (e.g., `src/error.cpp` asserts all `idf_cpp::tls::errc::*` values match `ESP_ERR_ESP_TLS_*`, `ESP_ERR_MBEDTLS_*`, `ESP_ERR_IMAGE_*`; `src/image_verify.cpp` asserts `sizeof` / enum constant alignment against `esp_app_format.h`, `esp_image_format.h`, `esp_flash_partitions.h`).
2. **Module-Readiness (`IDF_CPP_EXPORT`):**
   - All namespace-level exported types, variables, templates, and functions place `IDF_CPP_EXPORT` first (e.g., `IDF_CPP_EXPORT struct ...`, `IDF_CPP_EXPORT [[nodiscard]] ...`, `IDF_CPP_EXPORT template <...> ...`), matching `idf_cpp/core/export.hpp`. Class/struct member functions omit redundant `IDF_CPP_EXPORT`.
   - Proposed `.hpp` contracts were already validated under `-fmodules-ts -DIDF_CPP_MODULE_INTERFACE=1` compiling `export module idf_cpp.tls;` with zero errors/warnings.
3. **Out-of-Line S1 Template Instantiations in `src/image_verify.cpp`:**
   - `boot::verify_with_efuse_digest_index<Supported>` and `boot::check_efuse_blk_validity<Supported>` use `template <bool Supported = ...> requires(Supported)` declarations in `image_verify.hpp` so calls on unsupported targets (e.g., `check_efuse_blk_validity` on S0 `esp32`) are cleanly rejected at compile time without `#ifdef` clutter.
   - `src/image_verify.cpp` provides explicit template instantiations (`template core::Status check_efuse_blk_validity<true>(std::uint32_t, std::uint32_t) noexcept;` under `#if !CONFIG_IDF_TARGET_ESP32`, and similarly for `verify_with_efuse_digest_index<true>` under `#if SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY && CONFIG_SECURE_BOOT_V2_ENABLED`).
4. **Header-Verification Evidence (Scratch Prototype — Pre-Implementation):**
   - All 8 proposed headers below were syntax-checked verbatim against `components/idf_cpp_core/include` and `build/config/sdkconfig.h` using:
     - `xtensa-esp32-elf-g++.exe` (`S0_ESP32=0`) with `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror -fsyntax-only`
     - `xtensa-esp32s3-elf-g++.exe` (`S1_ESP32S3=0`) overriding `CONFIG_IDF_TARGET_ESP32S3=1` & `CONFIG_ESP_TLS_USE_DS_PERIPHERAL=1` with `soc/esp32s3/include`
     - `xtensa-esp32-elf-g++.exe -fmodules-ts` (`MODULE_CHECK=0`) building `export module idf_cpp.tls;`
   - Preprocessor checks confirmed none of `_ESP_TLS_H_`, `_ESP_TLS_ERRORS_H_`, `_ESP_TLS_CUSTOM_STACK_H_`, `ESP_CRT_BUNDLE_H`, `MBEDTLS_SSL_H`, `_ESP_IMAGE_FORMAT_H_`, `_ESP_FLASH_ENCRYPT_H_`, or `_ESP_SECURE_BOOT_H_` are pulled transitively.

---

## §4 Exact C++26 Public API Contracts

### 4.1 `include/idf_cpp/tls/config.hpp`

```cpp
#pragma once

/**
 * @file config.hpp
 * @brief Build-time Kconfig and SoC capability normalization for idf_cpp_tls.
 *
 * Isolates all raw CONFIG_* and SOC_* preprocessor conditionals into typed
 * constexpr flags so downstream headers use `if constexpr` and C++26 `requires`
 * clauses without spreading `#ifdef` guards across API declarations.
 */

#include <cstddef>
#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/soc_caps.hpp"

namespace idf_cpp::tls::caps {

#ifdef CONFIG_ESP_TLS_USING_MBEDTLS
IDF_CPP_EXPORT inline constexpr bool kUsingMbedtls = true;
#else
IDF_CPP_EXPORT inline constexpr bool kUsingMbedtls = false;
#endif

#ifdef CONFIG_ESP_TLS_CUSTOM_STACK
IDF_CPP_EXPORT inline constexpr bool kCustomStackEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kCustomStackEnabled = false;
#endif

#ifdef CONFIG_MBEDTLS_CERTIFICATE_BUNDLE
IDF_CPP_EXPORT inline constexpr bool kCrtBundleEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kCrtBundleEnabled = false;
#endif

#ifdef CONFIG_ESP_TLS_SERVER_SESSION_TICKETS
IDF_CPP_EXPORT inline constexpr bool kServerSessionTicketsEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kServerSessionTicketsEnabled = false;
#endif

#ifdef CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS
IDF_CPP_EXPORT inline constexpr bool kClientSessionTicketsEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kClientSessionTicketsEnabled = false;
#endif

#ifdef CONFIG_ESP_TLS_SERVER_CERT_SELECT_HOOK
IDF_CPP_EXPORT inline constexpr bool kServerCertSelectHookEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kServerCertSelectHookEnabled = false;
#endif

#ifdef CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL
IDF_CPP_EXPORT inline constexpr bool kServerMinAuthOptionalEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kServerMinAuthOptionalEnabled = false;
#endif

#ifdef CONFIG_ESP_TLS_PSK_VERIFICATION
IDF_CPP_EXPORT inline constexpr bool kPskVerificationEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kPskVerificationEnabled = false;
#endif

#ifdef CONFIG_MBEDTLS_DYNAMIC_BUFFER
IDF_CPP_EXPORT inline constexpr bool kDynamicBufferEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kDynamicBufferEnabled = false;
#endif

#ifdef CONFIG_MBEDTLS_DYNAMIC_FREE_CONFIG_DATA
IDF_CPP_EXPORT inline constexpr bool kDynamicFreeConfigData = true;
#else
IDF_CPP_EXPORT inline constexpr bool kDynamicFreeConfigData = false;
#endif

/// When true, esp_tls_set_global_ca_store() fails unconditionally with ESP_FAIL in ESP-IDF v6.1.
#ifdef CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT
IDF_CPP_EXPORT inline constexpr bool kDynamicFreeCaCertConflict = true;
#else
IDF_CPP_EXPORT inline constexpr bool kDynamicFreeCaCertConflict = false;
#endif

#ifdef CONFIG_MBEDTLS_SSL_PROTO_TLS1_3
IDF_CPP_EXPORT inline constexpr bool kTls13Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kTls13Enabled = false;
#endif

#ifdef CONFIG_ESP_TLS_USE_DS_PERIPHERAL
IDF_CPP_EXPORT inline constexpr bool kUseDsPeripheral = true;
#else
IDF_CPP_EXPORT inline constexpr bool kUseDsPeripheral = false;
#endif

/// True on S1 targets (esp32s2, esp32s3); false on S0 (esp32).
IDF_CPP_EXPORT inline constexpr bool kHasDigSign = idf_cpp::soc::caps::kHasDigSign;

#if defined(SOC_ECDSA_SUPPORTED) && SOC_ECDSA_SUPPORTED
IDF_CPP_EXPORT inline constexpr bool kHasEcdsaPeripheral = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEcdsaPeripheral = false;
#endif

#if defined(SOC_ECDSA_SUPPORT_CURVE_P384) && SOC_ECDSA_SUPPORT_CURVE_P384
IDF_CPP_EXPORT inline constexpr bool kHasEcdsaCurveP384 = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasEcdsaCurveP384 = false;
#endif

#if defined(CONFIG_MBEDTLS_SHA1_C) || defined(CONFIG_MBEDTLS_HARDWARE_SHA) || \
    defined(CONFIG_ESP_TLS_CUSTOM_STACK)
IDF_CPP_EXPORT inline constexpr bool kCryptoSha1Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kCryptoSha1Enabled = false;
#endif

#ifdef CONFIG_APP_BUILD_TYPE_APP_2NDBOOT
IDF_CPP_EXPORT inline constexpr bool kAppBuild2ndBoot = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAppBuild2ndBoot = false;
#endif

#ifdef CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK
IDF_CPP_EXPORT inline constexpr bool kAntiRollbackEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAntiRollbackEnabled = false;
#endif

#ifdef CONFIG_SECURE_FLASH_ENC_ENABLED
IDF_CPP_EXPORT inline constexpr bool kFlashEncryptionEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kFlashEncryptionEnabled = false;
#endif

#ifdef CONFIG_SECURE_SIGNED_ON_UPDATE
IDF_CPP_EXPORT inline constexpr bool kSecureSignedOnUpdate = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureSignedOnUpdate = false;
#endif

#ifdef CONFIG_SECURE_BOOT_V1_ENABLED
IDF_CPP_EXPORT inline constexpr bool kSecureBootV1Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureBootV1Enabled = false;
#endif

#ifdef CONFIG_SECURE_BOOT_V2_ENABLED
IDF_CPP_EXPORT inline constexpr bool kSecureBootV2Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureBootV2Enabled = false;
#endif

#ifdef CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsNoSecureBoot = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsNoSecureBoot = false;
#endif

#if defined(CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME) || \
    defined(CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME)
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsRsaOrEcdsaV2 = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureSignedAppsRsaOrEcdsaV2 = false;
#endif

#if defined(SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY) && SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY
IDF_CPP_EXPORT inline constexpr bool kSecureBootRevokeKeySupported = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureBootRevokeKeySupported = false;
#endif

#ifdef SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS
IDF_CPP_EXPORT inline constexpr std::size_t kEfuseSecureBootKeyDigests =
    static_cast<std::size_t>(SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kEfuseSecureBootKeyDigests = 0U;
#endif

#if defined(SOC_SPI_MEM_SUPPORT_CACHE_32BIT_ADDR_MAP) && SOC_SPI_MEM_SUPPORT_CACHE_32BIT_ADDR_MAP
IDF_CPP_EXPORT inline constexpr bool kSpiMem32BitCacheAddrMap = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSpiMem32BitCacheAddrMap = false;
#endif

IDF_CPP_EXPORT inline constexpr std::uint32_t kDefaultHandshakeTimeoutMs = 10'000U;
IDF_CPP_EXPORT inline constexpr std::size_t kSha1DigestBytes = 20U;
IDF_CPP_EXPORT inline constexpr std::size_t kSha256DigestBytes = 32U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxImageSegments = 16U;
IDF_CPP_EXPORT inline constexpr std::size_t kPartitionTableMaxBytes = 0xC00U;

} // namespace idf_cpp::tls::caps
```

### 4.2 `include/idf_cpp/tls/error.hpp`

```cpp
#pragma once

/**
 * @file error.hpp
 * @brief TLS error codes, last-error capture, and non-blocking I/O result types.
 *
 * Isolates MbedTLS and esp_tls_errors.h completely inside src/<unit>.cpp (AUD-L3L4-003).
 * Exact numeric parity with ESP-IDF constants is enforced via static_assert in src/error.cpp.
 */

#include <cstddef>
#include <cstdint>
#include <expected>

#include "esp_err.h"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::tls::errc {

IDF_CPP_EXPORT inline constexpr esp_err_t kEspTlsErrBase = 0x8000;

IDF_CPP_EXPORT inline constexpr esp_err_t kCannotResolveHostname = kEspTlsErrBase + 0x01;
IDF_CPP_EXPORT inline constexpr esp_err_t kCannotCreateSocket = kEspTlsErrBase + 0x02;
IDF_CPP_EXPORT inline constexpr esp_err_t kUnsupportedProtocolFamily = kEspTlsErrBase + 0x03;
IDF_CPP_EXPORT inline constexpr esp_err_t kFailedConnectToHost = kEspTlsErrBase + 0x04;
IDF_CPP_EXPORT inline constexpr esp_err_t kSocketSetoptFailed = kEspTlsErrBase + 0x05;
IDF_CPP_EXPORT inline constexpr esp_err_t kConnectionTimeout = kEspTlsErrBase + 0x06;
IDF_CPP_EXPORT inline constexpr esp_err_t kSeFailed = kEspTlsErrBase + 0x07;
IDF_CPP_EXPORT inline constexpr esp_err_t kTcpClosedFin = kEspTlsErrBase + 0x08;
IDF_CPP_EXPORT inline constexpr esp_err_t kServerHandshakeTimeout = kEspTlsErrBase + 0x09;

IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsCertPartlyOk = kEspTlsErrBase + 0x10;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsCtrDrbgSeedFailed = kEspTlsErrBase + 0x11;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslSetHostnameFailed = kEspTlsErrBase + 0x12;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslConfigDefaultsFailed = kEspTlsErrBase + 0x13;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslConfAlpnProtocolsFailed = kEspTlsErrBase + 0x14;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsX509CrtParseFailed = kEspTlsErrBase + 0x15;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslConfOwnCertFailed = kEspTlsErrBase + 0x16;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslSetupFailed = kEspTlsErrBase + 0x17;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslWriteFailed = kEspTlsErrBase + 0x18;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsPkParseKeyFailed = kEspTlsErrBase + 0x19;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslHandshakeFailed = kEspTlsErrBase + 0x1A;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslConfPskFailed = kEspTlsErrBase + 0x1B;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslTicketSetupFailed = kEspTlsErrBase + 0x1C;
IDF_CPP_EXPORT inline constexpr esp_err_t kMbedtlsSslReadFailed = kEspTlsErrBase + 0x1D;

IDF_CPP_EXPORT inline constexpr esp_err_t kImageErrBase = 0x2000;
IDF_CPP_EXPORT inline constexpr esp_err_t kImageFlashFail = kImageErrBase + 0x01;
IDF_CPP_EXPORT inline constexpr esp_err_t kImageInvalid = kImageErrBase + 0x02;

} // namespace idf_cpp::tls::errc

namespace idf_cpp::tls {

/// Origin subsystem for captured TLS diagnostics (mirrors esp_tls_error_type_t without MbedTLS headers).
IDF_CPP_EXPORT enum class TlsErrorType : std::uint8_t {
    Unknown = 0,
    System,
    Mbedtls,
    MbedtlsCertFlags,
    Esp,
    CustomStack,
    CustomStackCertFlags,
};

/**
 * @brief Preserves ESP-IDF error, underlying TLS stack code, X.509 verify flags, and socket errno.
 *
 * Satisfies idf_cpp::core::DomainErrorConvertible so handshake failures preserve all four diagnostic
 * fields even after the underlying esp_tls_t handle is destroyed on failure.
 */
IDF_CPP_EXPORT struct TlsLastError {
    esp_err_t esp_err{ESP_OK};
    int tls_stack_err{0};
    int cert_verify_flags{0};
    int sock_errno{0};
    TlsErrorType source{TlsErrorType::Unknown};

    [[nodiscard]] constexpr bool ok() const noexcept { return esp_err == ESP_OK; }

    [[nodiscard]] constexpr idf_cpp::core::Error to_error() const noexcept {
        const auto status = idf_cpp::core::make_status(esp_err);
        return status ? idf_cpp::core::Error::ok() : status.error();
    }

    [[nodiscard]] constexpr idf_cpp::core::Error to_idf_error() const noexcept { return to_error(); }

    [[nodiscard]] friend constexpr bool operator==(const TlsLastError&,
                                                   const TlsLastError&) noexcept = default;
};

static_assert(idf_cpp::core::DomainErrorConvertible<TlsLastError>);

IDF_CPP_EXPORT template <typename T>
using TlsResult = std::expected<T, TlsLastError>;

IDF_CPP_EXPORT using TlsStatus = std::expected<void, TlsLastError>;

/// Non-blocking TLS I/O outcome separating EOF and WANT_READ/WANT_WRITE from fatal errors.
IDF_CPP_EXPORT enum class IoStatus : std::uint8_t {
    Ok = 0,
    Eof,
    WantRead,
    WantWrite,
    Timeout,
};

IDF_CPP_EXPORT struct IoResult {
    IoStatus status{IoStatus::Ok};
    std::size_t bytes{0};

    [[nodiscard]] constexpr bool transferred() const noexcept { return status == IoStatus::Ok; }
    [[nodiscard]] constexpr bool would_block() const noexcept {
        return status == IoStatus::WantRead || status == IoStatus::WantWrite;
    }
    [[nodiscard]] constexpr bool is_eof() const noexcept { return status == IoStatus::Eof; }
    [[nodiscard]] constexpr bool timed_out() const noexcept { return status == IoStatus::Timeout; }
};

} // namespace idf_cpp::tls
```

### 4.3 `include/idf_cpp/tls/credentials.hpp`

```cpp
#pragma once

/**
 * @file credentials.hpp
 * @brief PEM/DER credentials, hardware key references (Seam #5), CrtBundle, and GlobalCaStore.
 *
 * Eliminates the C len=0 / missing-NUL PEM certificate footgun, exposes Seam #5 hardware key
 * concepts without MbedTLS or esp_key_config.h headers, and prevents GlobalCaStore use-after-free.
 */

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <variant>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/tls/config.hpp"

namespace idf_cpp::tls {

/**
 * @brief Raw pointer/length pair formatted per ESP-IDF convention (PEM includes trailing NUL).
 *
 * Used inside src/<unit>.cpp and downstream Wave 1B.2 Seam #5 C adapters (idf_cpp_http, idf_cpp_ota)
 * so callers never re-introduce off-by-one PEM length bugs or pull MbedTLS headers.
 */
IDF_CPP_EXPORT struct NativeBufferView {
    const char* data{nullptr};
    std::size_t size{0};
    bool is_pem{false};
};

/// Non-empty NUL-terminated PEM credential view; automatically adds trailing NUL byte for ESP-TLS/MbedTLS.
IDF_CPP_EXPORT class PemView final {
public:
    [[nodiscard]] static constexpr core::Result<PemView> from(core::zstring_view pem) noexcept {
        if (pem.empty()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return PemView{pem};
    }

    template <std::size_t N>
        requires(N > 1U)
    [[nodiscard]] static consteval PemView from_literal(const char (&lit)[N]) noexcept {
        return PemView{core::zstring_view::from_c_str(lit)};
    }

    [[nodiscard]] constexpr core::zstring_view zview() const noexcept { return pem_; }
    [[nodiscard]] constexpr const char* c_str() const noexcept { return pem_.c_str(); }
    [[nodiscard]] constexpr std::size_t text_length() const noexcept { return pem_.size(); }
    [[nodiscard]] constexpr std::size_t wire_bytes_with_nul() const noexcept {
        return pem_.size() + 1U;
    }

    [[nodiscard]] constexpr NativeBufferView native_buffer() const noexcept {
        return NativeBufferView{.data = pem_.c_str(), .size = pem_.size() + 1U, .is_pem = true};
    }

private:
    explicit constexpr PemView(core::zstring_view pem) noexcept : pem_(pem) {}
    core::zstring_view pem_;
};

/// Non-empty binary DER certificate or key view (passes exact byte length without +1).
IDF_CPP_EXPORT class DerView final {
public:
    [[nodiscard]] static constexpr core::Result<DerView> from(
        std::span<const std::byte> der) noexcept {
        if (der.empty() || der.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return DerView{der};
    }

    [[nodiscard]] constexpr std::span<const std::byte> bytes() const noexcept { return der_; }

    [[nodiscard]] inline NativeBufferView native_buffer() const noexcept {
        return NativeBufferView{
            .data = reinterpret_cast<const char*>(der_.data()),
            .size = der_.size(),
            .is_pem = false,
        };
    }

private:
    explicit constexpr DerView(std::span<const std::byte> der) noexcept : der_(der) {}
    std::span<const std::byte> der_;
};

IDF_CPP_EXPORT using CertificateData = std::variant<PemView, DerView>;

IDF_CPP_EXPORT [[nodiscard]] inline NativeBufferView to_native_buffer(
    const CertificateData& cert) noexcept {
    return std::visit([](const auto& view) noexcept { return view.native_buffer(); }, cert);
}

/// Structural Seam #5 concept satisfied by idf_cpp::sec::PsaKeyHandle (key remains caller-owned across session).
IDF_CPP_EXPORT template <typename T>
concept PsaKeyProvider = requires(const T& handle) {
    { handle.native_id() } noexcept -> std::convertible_to<std::uint32_t>;
};

/// Non-owning reference to a caller-managed PSA opaque private key (must outlive session).
IDF_CPP_EXPORT class PsaKeyRef final {
public:
    constexpr PsaKeyRef() noexcept = default;

    [[nodiscard]] static constexpr core::Result<PsaKeyRef> from_id(
        std::uint32_t psa_key_id) noexcept {
        if (psa_key_id == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return PsaKeyRef{psa_key_id};
    }

    template <PsaKeyProvider T>
    [[nodiscard]] static constexpr core::Result<PsaKeyRef> borrow(const T& handle) noexcept {
        return from_id(static_cast<std::uint32_t>(handle.native_id()));
    }

    [[nodiscard]] constexpr std::uint32_t id() const noexcept { return key_id_; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return key_id_ != 0U; }

private:
    explicit constexpr PsaKeyRef(std::uint32_t key_id) noexcept : key_id_(key_id) {}
    std::uint32_t key_id_{0U};
};

/// Structural Seam #5 concept satisfied by S1 idf_cpp::sec::RsaDsDataContext (requires caps::kHasDigSign).
IDF_CPP_EXPORT template <typename T>
concept RsaDsContextProvider = requires(const T& ctx) {
    { ctx.native_ds_context() } noexcept;
};

/**
 * @brief Non-owning handle to an S1 RSA Digital Signature peripheral context (must outlive session).
 *
 * Construction from a live context is constrained on caps::kHasDigSign so S0 (esp32)
 * configurations fail at compile time when attempting to attach DS peripheral credentials.
 */
IDF_CPP_EXPORT class RsaDsContextRef final {
public:
    constexpr RsaDsContextRef() noexcept = default;

    template <RsaDsContextProvider T>
        requires(caps::kHasDigSign)
    [[nodiscard]] static core::Result<RsaDsContextRef> borrow(const T& ctx) noexcept {
        const void* ptr = static_cast<const void*>(ctx.native_ds_context());
        if (ptr == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return RsaDsContextRef{ptr};
    }

    [[nodiscard]] constexpr const void* raw() const noexcept { return raw_; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return raw_ != nullptr; }

private:
    explicit constexpr RsaDsContextRef(const void* raw) noexcept : raw_(raw) {}
    const void* raw_{nullptr};
};

IDF_CPP_EXPORT enum class EcdsaCurve : std::uint8_t {
    Secp256r1 = 0,
    Secp384r1 = 1,
};

/// Hardware ECDSA eFuse key descriptor (unsupported on S0/S1 where SOC_ECDSA_SUPPORTED == 0).
IDF_CPP_EXPORT class EcdsaEfuseKeyRef final {
public:
    constexpr EcdsaEfuseKeyRef() noexcept = default;

    template <bool Supported = caps::kHasEcdsaPeripheral>
        requires(Supported)
    [[nodiscard]] static constexpr core::Result<EcdsaEfuseKeyRef> from_efuse(
        std::uint8_t efuse_blk,
        EcdsaCurve curve = EcdsaCurve::Secp256r1,
        std::uint8_t efuse_blk_high = 0U) noexcept {
        if (curve == EcdsaCurve::Secp384r1 && !caps::kHasEcdsaCurveP384) {
            return std::unexpected(core::Error::not_supported());
        }
        return EcdsaEfuseKeyRef{efuse_blk, efuse_blk_high, curve};
    }

    [[nodiscard]] constexpr std::uint8_t efuse_blk() const noexcept { return efuse_blk_; }
    [[nodiscard]] constexpr std::uint8_t efuse_blk_high() const noexcept { return efuse_blk_high_; }
    [[nodiscard]] constexpr EcdsaCurve curve() const noexcept { return curve_; }

private:
    constexpr EcdsaEfuseKeyRef(std::uint8_t low, std::uint8_t high, EcdsaCurve curve) noexcept
        : efuse_blk_(low), efuse_blk_high_(high), curve_(curve) {}

    std::uint8_t efuse_blk_{0U};
    std::uint8_t efuse_blk_high_{0U};
    EcdsaCurve curve_{EcdsaCurve::Secp256r1};
};

IDF_CPP_EXPORT struct PemOrDerPrivateKey {
    CertificateData key;
    std::optional<core::zstring_view> password{};
};

IDF_CPP_EXPORT using PrivateKeyCredential =
    std::variant<PemOrDerPrivateKey, PsaKeyRef, EcdsaEfuseKeyRef>;

IDF_CPP_EXPORT struct PskCredential {
    core::zstring_view hint;
    std::span<const std::byte> key;
};

/// Root CA bundle controller (excludes raw MbedTLS esp_crt_bundle_detach/in_use per AUD-L3L4-003).
IDF_CPP_EXPORT class CrtBundle final {
public:
    [[nodiscard]] static constexpr bool is_enabled() noexcept { return caps::kCrtBundleEnabled; }

    /**
     * @brief Registers a custom certificate bundle binary for all sessions with use_crt_bundle=true.
     *
     * CRITICAL LIFETIME CONTRACT: esp_crt_bundle_set() validates the bundle header/offsets and stores
     * the pointer WITHOUT copying. `pinned_bundle` MUST point to immutable Flash/.rodata or static DRAM
     * that remains valid for the entire lifetime of every TLS session using CrtBundle.
     */
    [[nodiscard]] static core::Status set_custom(std::span<const std::byte> pinned_bundle) noexcept;
};

/**
 * @brief Thread-safe controller for ESP-TLS's shared process-wide X.509 CA store.
 *
 * Excludes esp_tls_get_global_ca_store() (raw mbedtls_x509_crt* leak per AUD-L3L4-003), tracks active
 * sessions so free() returns Error::invalid_state() instead of triggering a use-after-free, and detects
 * the CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT Kconfig conflict.
 */
IDF_CPP_EXPORT class GlobalCaStore final {
public:
    [[nodiscard]] static constexpr bool has_dynamic_free_conflict() noexcept {
        return caps::kDynamicFreeCaCertConflict;
    }

    [[nodiscard]] static core::Status init() noexcept;
    [[nodiscard]] static core::Status set(const CertificateData& ca_cert) noexcept;
    [[nodiscard]] static core::Status free() noexcept;
};

/// Move-only RAII guard ensuring GlobalCaStore is initialized before use and freed deterministically.
IDF_CPP_EXPORT class ScopedGlobalCaStore final {
public:
    [[nodiscard]] static core::Result<ScopedGlobalCaStore> create(
        const CertificateData& ca_cert) noexcept;

    ScopedGlobalCaStore(const ScopedGlobalCaStore&) = delete;
    ScopedGlobalCaStore& operator=(const ScopedGlobalCaStore&) = delete;
    ScopedGlobalCaStore(ScopedGlobalCaStore&& other) noexcept;
    ScopedGlobalCaStore& operator=(ScopedGlobalCaStore&& other) noexcept;
    ~ScopedGlobalCaStore();

    [[nodiscard]] core::Status reset() noexcept;
    [[nodiscard]] constexpr bool active() const noexcept { return active_; }

private:
    explicit constexpr ScopedGlobalCaStore(bool active) noexcept : active_(active) {}
    bool active_{false};
};

} // namespace idf_cpp::tls
```

### 4.4 `include/idf_cpp/tls/session.hpp`

```cpp
#pragma once

/**
 * @file session.hpp
 * @brief TlsConfig, TlsServerConfig, ticket RAII, and distinct Client/Server TLS sessions.
 *
 * Enforces the critical socket-ownership asymmetry between TlsClientSession (closes sockfd via
 * esp_tls_conn_destroy) and TlsServerSession (preserves sockfd via esp_tls_server_session_delete),
 * and eliminates upstream ServerSessionTicketContext double-free / memory leaks.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/tls/config.hpp"
#include "idf_cpp/tls/credentials.hpp"
#include "idf_cpp/tls/error.hpp"

namespace idf_cpp::tls {

IDF_CPP_EXPORT enum class TlsVersion : std::uint8_t {
    Any = 0,
    Tls1_2 = 1,
    Tls1_3 = 2,
};

IDF_CPP_EXPORT enum class AddrFamily : std::uint8_t {
    Unspecified = 0,
    Ipv4 = 1,
    Ipv6 = 2,
};

IDF_CPP_EXPORT enum class DynamicBufferStrategy : std::uint8_t {
    RxStatic = 1,
};

IDF_CPP_EXPORT enum class TlsConnState : std::uint8_t {
    Init = 0,
    Connecting,
    Handshake,
    Fail,
    Done,
};

IDF_CPP_EXPORT enum class HandshakeProgress : std::uint8_t {
    Pending = 0,
    Complete = 1,
};

IDF_CPP_EXPORT struct KeepAliveConfig {
    bool enabled{false};
    std::chrono::seconds idle{0};
    std::chrono::seconds interval{0};
    int retry_count{0};
};

struct ClientSessionTicketStorage;
struct ServerTicketStorage;
struct ClientSessionStorage;
struct ServerSessionStorage;

IDF_CPP_EXPORT struct SocketFdTraits {
    using Pointer = int;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return -1; }
    static void destroy(Pointer fd) noexcept;
};

/// Move-only RAII wrapper for plain TCP socket descriptors returned by plain_tcp_connect().
IDF_CPP_EXPORT using OwnedSocketFd = core::UniqueHandle<SocketFdTraits>;

IDF_CPP_EXPORT struct ClientSessionTicketTraits {
    using Pointer = ClientSessionTicketStorage*;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

/// Move-only RAII wrapper owning an opaque client session resumption ticket (RFC 5077 / TLS 1.3).
IDF_CPP_EXPORT class ClientSessionTicket final {
public:
    ClientSessionTicket() noexcept = default;
    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return static_cast<bool>(handle_);
    }
    void reset() noexcept { handle_.reset(); }

    [[nodiscard]] const ClientSessionTicketStorage* native_storage() const noexcept {
        return handle_.get();
    }

private:
    friend class TlsClientSession;
    explicit ClientSessionTicket(ClientSessionTicketStorage* storage) noexcept : handle_(storage) {}
    core::UniqueHandle<ClientSessionTicketTraits> handle_{};
};

IDF_CPP_EXPORT struct ServerTicketTraits {
    using Pointer = ServerTicketStorage*;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

/**
 * @brief Move-only RAII server session ticket key context (RFC 5077).
 *
 * Fixes two upstream bugs in esp_tls.c: dangling-pointer double-free on ticket init error and
 * the un-freed calloc() leak inside esp_tls_cfg_server_session_tickets_free().
 */
IDF_CPP_EXPORT class ServerSessionTicketContext final {
public:
    [[nodiscard]] static core::Result<ServerSessionTicketContext> create() noexcept;

    [[nodiscard]] const ServerTicketStorage* native_storage() const noexcept {
        return handle_.get();
    }
    void reset() noexcept { handle_.reset(); }

private:
    explicit ServerSessionTicketContext(ServerTicketStorage* storage) noexcept : handle_(storage) {}
    core::UniqueHandle<ServerTicketTraits> handle_{};
};

/**
 * @brief Client TLS configuration aggregate (declaration-order designated-initializer safe).
 *
 * Out-of-line session constructors deep-copy alpn_protocols, ciphersuites, common_name,
 * keep_alive, psk, interface_name, and client_key into session storage so caller temporaries do
 * not dangle across async handshakes or read/write calls. Only ca_cert/client_cert raw bytes,
 * client_session, and ds_data (when enabled) keep caller-pinned lifetimes.
 */
IDF_CPP_EXPORT struct TlsConfig {
    std::span<const core::zstring_view> alpn_protocols{};
    std::optional<CertificateData> ca_cert{};
    std::optional<CertificateData> client_cert{};
    std::optional<PrivateKeyCredential> client_key{};
    bool non_block{false};
    /// Note: if non_block == true and timeout == 0ms, esp-tls select() blocks until TCP connect completes.
    std::chrono::milliseconds timeout{std::chrono::milliseconds{caps::kDefaultHandshakeTimeoutMs}};
    bool use_global_ca_store{false};
    bool use_crt_bundle{false};
    std::optional<core::zstring_view> common_name{};
    /// CRITICAL: When true, skips BOTH certificate CN/SAN matching AND TLS SNI extension!
    bool skip_common_name{false};
    std::optional<KeepAliveConfig> keep_alive{};
    std::optional<PskCredential> psk{};
    std::optional<RsaDsContextRef> ds_data{};
    bool plain_tcp{false};
    std::optional<core::FixedString<16>> interface_name{};
    const ClientSessionTicket* client_session{nullptr};
    AddrFamily addr_family{AddrFamily::Unspecified};
    std::span<const int> ciphersuites{};
    TlsVersion tls_version{TlsVersion::Any};
    std::optional<DynamicBufferStrategy> dyn_buf_strategy{};
    void* user_data{nullptr};
};

/**
 * @brief Server TLS configuration aggregate (declaration-order designated-initializer safe).
 *
 * Note: Per AUD-L3L4-003, raw MbedTLS cert_select_cb (mbedtls_ssl_hs_cb_t) is omitted from
 * Layer-1 public headers to prevent leaking mbedtls_ssl_context*.
 */
IDF_CPP_EXPORT struct TlsServerConfig {
    std::span<const core::zstring_view> alpn_protocols{};
    std::optional<CertificateData> client_ca_cert{};
    bool client_cert_authmode_optional{false};
    std::optional<CertificateData> server_cert{};
    std::optional<PrivateKeyCredential> server_key{};
    std::chrono::milliseconds handshake_timeout{
        std::chrono::milliseconds{caps::kDefaultHandshakeTimeoutMs}};
    const ServerSessionTicketContext* session_tickets{nullptr};
    std::optional<PskCredential> psk{};
    TlsVersion tls_version{TlsVersion::Any};
    std::span<const int> ciphersuites{};
    void* user_data{nullptr};
};

IDF_CPP_EXPORT struct ClientSessionHandleTraits {
    using Pointer = ClientSessionStorage*;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

/**
 * @brief Move-only RAII client TLS (or plain TCP) session.
 *
 * OWNERSHIP CONTRACT: Destroying or closing TlsClientSession destroys the TLS context AND CLOSES
 * the underlying socket FD via esp_tls_conn_destroy().
 */
IDF_CPP_EXPORT class TlsClientSession final {
public:
    [[nodiscard]] static TlsResult<TlsClientSession> connect_sync(
        std::string_view host, std::uint16_t port, const TlsConfig& cfg = {}) noexcept;

    [[nodiscard]] static TlsResult<TlsClientSession> connect_http_sync(
        std::string_view url, const TlsConfig& cfg = {}) noexcept;

    [[nodiscard]] static TlsResult<TlsClientSession> init_async(
        std::string_view host, std::uint16_t port, const TlsConfig& cfg = {}) noexcept;

    [[nodiscard]] TlsResult<HandshakeProgress> step_async() noexcept;

    [[nodiscard]] TlsResult<IoResult> read(std::span<std::byte> buf) noexcept;
    [[nodiscard]] TlsResult<IoResult> write(std::span<const std::byte> data) noexcept;
    [[nodiscard]] TlsResult<std::size_t> write_all(std::span<const std::byte> data) noexcept;

    [[nodiscard]] core::Result<std::size_t> bytes_available() const noexcept;
    [[nodiscard]] core::Result<int> sock_fd() const noexcept;
    [[nodiscard]] core::Result<TlsConnState> state() const noexcept;
    [[nodiscard]] core::Result<TlsLastError> take_last_error() noexcept;
    [[nodiscard]] core::Result<ClientSessionTicket> extract_session_ticket() const noexcept;

    void close() noexcept { handle_.reset(); }
    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return static_cast<bool>(handle_);
    }

private:
    explicit TlsClientSession(ClientSessionStorage* storage) noexcept : handle_(storage) {}
    core::UniqueHandle<ClientSessionHandleTraits> handle_{};
};

IDF_CPP_EXPORT struct ServerSessionHandleTraits {
    using Pointer = ServerSessionStorage*;
    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer ptr) noexcept;
};

/**
 * @brief Move-only RAII server TLS session bound to an externally accepted socket FD.
 *
 * OWNERSHIP CONTRACT: Destroying or closing TlsServerSession calls esp_tls_server_session_delete()
 * and does NOT close sockfd; the caller (e.g., httpd or accept loop) retains socket ownership.
 */
IDF_CPP_EXPORT class TlsServerSession final {
public:
    [[nodiscard]] static TlsResult<TlsServerSession> create_sync(
        const TlsServerConfig& cfg, int sockfd) noexcept;

    [[nodiscard]] static TlsResult<TlsServerSession> init_async(
        const TlsServerConfig& cfg, int sockfd) noexcept;

    [[nodiscard]] TlsResult<IoStatus> continue_async() noexcept;

    [[nodiscard]] TlsResult<IoResult> read(std::span<std::byte> buf) noexcept;
    [[nodiscard]] TlsResult<IoResult> write(std::span<const std::byte> data) noexcept;

    [[nodiscard]] core::Result<std::size_t> bytes_available() const noexcept;
    [[nodiscard]] core::Result<int> sock_fd() const noexcept;
    [[nodiscard]] core::Result<TlsLastError> take_last_error() noexcept;

    void close() noexcept { handle_.reset(); }
    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return static_cast<bool>(handle_);
    }

private:
    explicit TlsServerSession(ServerSessionStorage* storage) noexcept : handle_(storage) {}
    core::UniqueHandle<ServerSessionHandleTraits> handle_{};
};

IDF_CPP_EXPORT [[nodiscard]] TlsResult<OwnedSocketFd> plain_tcp_connect(
    std::string_view host, std::uint16_t port, const TlsConfig& cfg = {}) noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::span<const int> supported_ciphersuites() noexcept;

} // namespace idf_cpp::tls
```

### 4.5 `include/idf_cpp/tls/custom_stack.hpp`

```cpp
#pragma once

/**
 * @file custom_stack.hpp
 * @brief Clean C++26 registration contract for CONFIG_ESP_TLS_CUSTOM_STACK.
 *
 * Hides raw esp_tls_custom_stack.h and esp_tls_t/esp_tls_cfg_t pointers completely inside
 * src/custom_stack.cpp (AUD-L3L4-003). Caller must guarantee pinned lifetime of ops.
 */

#include <cstddef>
#include <span>
#include <string_view>

#include "esp_err.h"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/tls/config.hpp"
#include "idf_cpp/tls/error.hpp"
#include "idf_cpp/tls/session.hpp"

namespace idf_cpp::tls {

struct CustomConnectionStorage;

/// Non-owning view over an in-flight esp_tls connection passed to custom stack callbacks.
IDF_CPP_EXPORT class CustomConnectionRef final {
public:
    explicit constexpr CustomConnectionRef(CustomConnectionStorage* impl) noexcept : impl_(impl) {}

    [[nodiscard]] int sock_fd() const noexcept;
    [[nodiscard]] void* ssl_context() const noexcept;
    void set_ssl_context(void* ssl_ctx) noexcept;
    void record_error(esp_err_t esp_err, int stack_err, int cert_flags = 0) noexcept;

private:
    CustomConnectionStorage* impl_{nullptr};
};

/**
 * @brief Function-pointer table for custom TLS stack backends (no raw esp_tls_t* exposure).
 *
 * All required client callbacks must be non-null when registering; optional server, ticket,
 * and crypto callbacks may remain nullptr if unused. The referenced ops object MUST have static
 * or otherwise pinned lifetime outliving all active TLS sessions until unregister_custom_stack().
 */
IDF_CPP_EXPORT struct CustomTlsStackOps {
    void* user_ctx{nullptr};

    core::Status (*create_ssl_handle)(void* user_ctx,
                                      std::string_view hostname,
                                      const TlsConfig* client_cfg,
                                      const TlsServerConfig* server_cfg,
                                      CustomConnectionRef conn) noexcept {nullptr};
    TlsResult<HandshakeProgress> (*handshake)(void* user_ctx,
                                              CustomConnectionRef conn,
                                              const TlsConfig& cfg) noexcept {nullptr};
    TlsResult<IoResult> (*read)(void* user_ctx,
                                CustomConnectionRef conn,
                                std::span<std::byte> dst) noexcept {nullptr};
    TlsResult<IoResult> (*write)(void* user_ctx,
                                 CustomConnectionRef conn,
                                 std::span<const std::byte> src) noexcept {nullptr};
    void (*conn_delete)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};
    void (*net_init)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};
    void* (*get_ssl_context)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};
    core::Result<std::size_t> (*get_bytes_avail)(void* user_ctx,
                                                 CustomConnectionRef conn) noexcept {nullptr};

    core::Status (*init_global_ca_store)(void* user_ctx) noexcept {nullptr};
    core::Status (*set_global_ca_store)(void* user_ctx,
                                        std::span<const std::byte> ca_bytes) noexcept {nullptr};
    void* (*get_global_ca_store)(void* user_ctx) noexcept {nullptr};
    void (*free_global_ca_store)(void* user_ctx) noexcept {nullptr};
    std::span<const int> (*get_ciphersuites_list)(void* user_ctx) noexcept {nullptr};

    // Optional server callbacks
    TlsResult<IoStatus> (*server_session_create)(void* user_ctx,
                                                 const TlsServerConfig& cfg,
                                                 int sockfd,
                                                 CustomConnectionRef conn) noexcept {nullptr};
    core::Status (*server_session_init)(void* user_ctx,
                                        const TlsServerConfig& cfg,
                                        int sockfd,
                                        CustomConnectionRef conn) noexcept {nullptr};
    TlsResult<IoStatus> (*server_session_continue_async)(void* user_ctx,
                                                          CustomConnectionRef conn) noexcept {nullptr};
    void (*server_session_delete)(void* user_ctx, CustomConnectionRef conn) noexcept {nullptr};

    // Optional crypto callbacks (required if esp_http_server/WebSocket uses idf_cpp::tls::crypto)
    core::Status (*crypto_sha1)(void* user_ctx,
                                std::span<const std::byte> input,
                                std::span<std::byte, caps::kSha1DigestBytes> out) noexcept {nullptr};
    core::Result<std::size_t> (*crypto_base64_encode)(void* user_ctx,
                                                      std::span<const std::byte> src,
                                                      std::span<char> dst) noexcept {nullptr};
};

IDF_CPP_EXPORT [[nodiscard]] core::Status register_custom_stack(
    const CustomTlsStackOps& pinned_ops) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Status unregister_custom_stack() noexcept;

IDF_CPP_EXPORT [[nodiscard]] bool is_custom_stack_registered() noexcept;

/// Move-only RAII registration guard calling unregister_custom_stack() on destruction.
IDF_CPP_EXPORT class ScopedCustomTlsStack final {
public:
    [[nodiscard]] static core::Result<ScopedCustomTlsStack> register_ops(
        const CustomTlsStackOps& pinned_ops) noexcept;

    ScopedCustomTlsStack(const ScopedCustomTlsStack&) = delete;
    ScopedCustomTlsStack& operator=(const ScopedCustomTlsStack&) = delete;
    ScopedCustomTlsStack(ScopedCustomTlsStack&& other) noexcept;
    ScopedCustomTlsStack& operator=(ScopedCustomTlsStack&& other) noexcept;
    ~ScopedCustomTlsStack();

    [[nodiscard]] core::Status reset() noexcept;
    [[nodiscard]] constexpr bool active() const noexcept { return active_; }

private:
    explicit constexpr ScopedCustomTlsStack(bool active) noexcept : active_(active) {}
    bool active_{false};
};

} // namespace idf_cpp::tls
```

### 4.6 `include/idf_cpp/tls/crypto.hpp`

```cpp
#pragma once

/**
 * @file crypto.hpp
 * @brief Non-throwing span wrappers for esp_tls_crypto (SHA-1 and Base64 encoding).
 *
 * Isolates esp_tls_crypto.h in src/crypto.cpp. Zero heap allocation via sha1_into() and
 * explicit dst capacity reporting for WebSocket/HTTP callers.
 */

#include <array>
#include <cstddef>
#include <limits>
#include <optional>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/tls/config.hpp"

namespace idf_cpp::tls::crypto {

IDF_CPP_EXPORT [[nodiscard]] core::Status sha1_into(
    std::span<const std::byte> input,
    std::span<std::byte, caps::kSha1DigestBytes> out) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<std::array<std::byte, caps::kSha1DigestBytes>> sha1(
    std::span<const std::byte> input) noexcept;

/// Returns exact buffer size in bytes (including trailing NUL) required for Base64 output, or nullopt on overflow.
IDF_CPP_EXPORT [[nodiscard]] constexpr std::optional<std::size_t> base64_encoded_buffer_size(
    std::size_t src_bytes) noexcept {
    constexpr std::size_t kMaxSafe =
        ((std::numeric_limits<std::size_t>::max() - 1U) / 4U) * 3U - 2U;
    if (src_bytes > kMaxSafe) {
        return std::nullopt;
    }
    return ((src_bytes + 2U) / 3U) * 4U + 1U;
}

/// Encodes `src` into NUL-terminated Base64 inside `dst`; returns written character count excluding NUL.
IDF_CPP_EXPORT [[nodiscard]] core::Result<std::size_t> base64_encode(
    std::span<const std::byte> src, std::span<char> dst) noexcept;

} // namespace idf_cpp::tls::crypto
```

### 4.7 `include/idf_cpp/tls/image_verify.hpp`

```cpp
#pragma once

/**
 * @file image_verify.hpp
 * @brief App-runtime bootloader_support image verification, flash encryption, and security metadata.
 *
 * Isolates all bootloader_support C headers inside src/image_verify.cpp, strictly excludes
 * bootloader-only functions (load_image*, permanently_enable, generate_digest, clock/mem init,
 * erase_part_type_data) and deprecated esp_flash_data_types.h / esp_ptr_in_tcm.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/tls/config.hpp"

namespace idf_cpp::tls::boot {

IDF_CPP_EXPORT struct PartitionRange {
    std::uint32_t offset{0U};
    std::uint32_t size{0U};
};

IDF_CPP_EXPORT enum class ChipId : std::uint16_t {
    Esp32 = 0x0000U,
    Esp32S2 = 0x0002U,
    Esp32C3 = 0x0005U,
    Esp32S3 = 0x0009U,
    Esp32C2 = 0x000CU,
    Esp32C6 = 0x000DU,
    Esp32H2 = 0x0010U,
    Esp32P4 = 0x0012U,
    Esp32C61 = 0x0014U,
    Esp32C5 = 0x0017U,
    Esp32H21 = 0x0019U,
    Esp32H4 = 0x001CU,
    Esp32S31 = 0x0020U,
    Invalid = 0xFFFFU,
};

IDF_CPP_EXPORT enum class SpiFlashMode : std::uint8_t {
    Qio = 0,
    Qout,
    Dio,
    Dout,
    FastRead,
    SlowRead,
};

IDF_CPP_EXPORT enum class SpiFlashFreq : std::uint8_t {
    Div2 = 0,
    Div3 = 1,
    Div4 = 2,
    Div1 = 0x0FU,
};

IDF_CPP_EXPORT enum class SpiFlashSize : std::uint8_t {
    Size1MB = 0,
    Size2MB,
    Size4MB,
    Size8MB,
    Size16MB,
    Size32MB,
    Size64MB,
    Size128MB,
    Max,
};

IDF_CPP_EXPORT struct ImageHeader {
    std::uint8_t magic{0U};
    std::uint8_t segment_count{0U};
    SpiFlashMode spi_mode{SpiFlashMode::Dio};
    SpiFlashFreq spi_speed{SpiFlashFreq::Div2};
    SpiFlashSize spi_size{SpiFlashSize::Size2MB};
    std::uint32_t entry_addr{0U};
    std::uint8_t wp_pin{0xEEU};
    std::array<std::uint8_t, 3> spi_pin_drv{};
    ChipId chip_id{ChipId::Invalid};
    std::uint8_t min_chip_rev{0U};
    std::uint16_t min_chip_rev_full{0U};
    std::uint16_t max_chip_rev_full{0U};
    bool hash_appended{false};
};

IDF_CPP_EXPORT struct ImageSegmentHeader {
    std::uint32_t load_addr{0U};
    std::uint32_t data_len{0U};
};

IDF_CPP_EXPORT struct ImageMetadata {
    std::uint32_t start_addr{0U};
    ImageHeader image{};
    std::array<ImageSegmentHeader, caps::kMaxImageSegments> segments{};
    std::array<std::uint32_t, caps::kMaxImageSegments> segment_data_offsets{};
    std::uint32_t image_len{0U};
    std::array<std::byte, caps::kSha256DigestBytes> image_digest{};
    std::uint32_t secure_version{0U};
    std::uint32_t mmu_page_size{0U};
};

/// App-runtime image verification modes (bootloader-only LOAD modes excluded).
IDF_CPP_EXPORT enum class VerifyMode : std::uint8_t {
    Verify = 0,
    VerifySilent = 1,
};

IDF_CPP_EXPORT enum class ImageType : std::uint8_t {
    Bootloader = 0,
    Application = 1,
};

IDF_CPP_EXPORT enum class PartitionKind : std::uint8_t {
    App = 0,
    Data = 1,
};

IDF_CPP_EXPORT enum class FlashEncryptionMode : std::uint8_t {
    Disabled = 0,
    Development = 1,
    Release = 2,
};

IDF_CPP_EXPORT struct OtaSelectEntry {
    std::uint32_t ota_seq{0U};
    std::array<std::byte, 20> seq_label{};
    std::uint32_t ota_state{0xFFFF'FFFFU};
    std::uint32_t crc{0U};
};

IDF_CPP_EXPORT inline constexpr std::size_t kMaxBootKeyDigests =
    caps::kEfuseSecureBootKeyDigests > 0U ? caps::kEfuseSecureBootKeyDigests : 3U;

IDF_CPP_EXPORT struct PublicKeyDigests {
    std::array<std::array<std::byte, caps::kSha256DigestBytes>, kMaxBootKeyDigests> digests{};
    std::size_t count{0U};

    [[nodiscard]] constexpr std::span<const std::array<std::byte, caps::kSha256DigestBytes>>
    valid_digests() const noexcept {
        const std::size_t bounded = count <= digests.size() ? count : digests.size();
        return std::span{digests}.first(bounded);
    }
};

// Image verification & metadata (requires CONFIG_APP_BUILD_TYPE_APP_2NDBOOT; else Error::not_supported())
IDF_CPP_EXPORT [[nodiscard]] core::Result<ImageMetadata> verify_image(
    PartitionRange part, VerifyMode mode = VerifyMode::Verify) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<ImageMetadata> get_image_metadata(
    PartitionRange part) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<std::uint32_t> verify_bootloader() noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<ImageMetadata> verify_bootloader_data() noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::uint32_t bootloader_offset() noexcept;
IDF_CPP_EXPORT void set_bootloader_offset(std::uint32_t offset) noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::optional<std::size_t> flash_size_bytes(
    SpiFlashSize spi_size) noexcept;

// Flash encryption inspection (safe read-only; irreversible release/efuse burn omitted from app API)
IDF_CPP_EXPORT [[nodiscard]] bool is_flash_encryption_enabled() noexcept;
IDF_CPP_EXPORT [[nodiscard]] FlashEncryptionMode flash_encryption_mode() noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool verify_flash_encryption_release_mode() noexcept;

// Secure boot inspection & update signature verification (app-runtime only)
IDF_CPP_EXPORT [[nodiscard]] bool is_secure_boot_enabled() noexcept;
IDF_CPP_EXPORT [[nodiscard]] core::zstring_view secure_boot_scheme_name() noexcept;
IDF_CPP_EXPORT [[nodiscard]] std::size_t secure_boot_sig_block_size() noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool verify_secure_boot_release_mode() noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Status verify_signature(
    std::uint32_t src_addr, std::uint32_t length) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Status verify_signature_block(
    std::span<const std::byte> sig_block,
    std::span<const std::byte> image_digest) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<PublicKeyDigests> running_app_signature_key_digests(
    bool digest_public_keys) noexcept;

IDF_CPP_EXPORT template <bool Supported = caps::kSecureBootRevokeKeySupported>
    requires(Supported)
[[nodiscard]] core::Status verify_with_efuse_digest_index(
    int efuse_digest_index, PartitionRange part) noexcept;

// Partition & OTA metadata helpers (app-runtime safe)
IDF_CPP_EXPORT [[nodiscard]] core::Result<std::array<std::byte, caps::kSha256DigestBytes>>
partition_sha256(PartitionRange part, PartitionKind kind) noexcept;

IDF_CPP_EXPORT [[nodiscard]] bool check_chip_revision_validity(
    const ImageHeader& header, bool check_max_revision) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Status check_chip_validity(
    const ImageHeader& header, ImageType type) noexcept;

IDF_CPP_EXPORT template <bool Supported = !idf_cpp::soc::caps::kIsEsp32>
    requires(Supported)
[[nodiscard]] core::Status check_efuse_blk_validity(
    std::uint32_t min_rev_full, std::uint32_t max_rev_full) noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::uint32_t ota_select_crc(const OtaSelectEntry& entry) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_ota_select_valid(const OtaSelectEntry& entry) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_ota_select_invalid(const OtaSelectEntry& entry) noexcept;
IDF_CPP_EXPORT [[nodiscard]] std::optional<int> active_otadata(
    std::span<const OtaSelectEntry, 2> entries) noexcept;
IDF_CPP_EXPORT [[nodiscard]] std::optional<int> select_otadata(
    std::span<const OtaSelectEntry, 2> entries,
    std::span<const bool, 2> valid_mask,
    bool pick_max) noexcept;

IDF_CPP_EXPORT [[nodiscard]] std::uint32_t chip_ver_pkg() noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool label_search(
    core::zstring_view comma_or_space_list, core::zstring_view label) noexcept;

IDF_CPP_EXPORT [[nodiscard]] core::Result<std::size_t> verify_partition_table(
    std::span<const std::byte, caps::kPartitionTableMaxBytes> table_bytes,
    bool log_errors = false) noexcept;

IDF_CPP_EXPORT [[nodiscard]] bool is_flash_region_writable(
    std::uint32_t start_addr, std::size_t size) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_main_flash_region_safe(
    std::uint32_t start_addr, std::size_t size) noexcept;

/// Safe total half-open overlap predicate [start1, end1) vs [start2, end2) without C assert(end > start) abort.
IDF_CPP_EXPORT [[nodiscard]] constexpr bool regions_overlap(
    std::uint32_t start1,
    std::uint32_t end1,
    std::uint32_t start2,
    std::uint32_t end2) noexcept {
    if (end1 <= start1 || end2 <= start2) {
        return false;
    }
    return (start1 < end2) && (start2 < end1);
}

// App-runtime memory region predicates (deprecated esp_ptr_in_tcm excluded)
IDF_CPP_EXPORT [[nodiscard]] bool dram_match_iram() noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool rtc_dram_match_rtc_iram() noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_in_iram(const void* ptr) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_in_dram(const void* ptr) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_in_diram_dram(const void* ptr) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_in_diram_iram(const void* ptr) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_in_rtc_iram_fast(const void* ptr) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_in_rtc_dram_fast(const void* ptr) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_in_rtc_slow(const void* ptr) noexcept;
IDF_CPP_EXPORT [[nodiscard]] bool is_in_extram(const void* ptr) noexcept;

} // namespace idf_cpp::tls::boot
```

### 4.8 `include/idf_cpp/tls/tls.hpp`

```cpp
#pragma once

/**
 * @file tls.hpp
 * @brief Umbrella public header for idf_cpp_tls.
 */

#include "idf_cpp/tls/config.hpp"       // IWYU pragma: export
#include "idf_cpp/tls/credentials.hpp"  // IWYU pragma: export
#include "idf_cpp/tls/crypto.hpp"       // IWYU pragma: export
#include "idf_cpp/tls/custom_stack.hpp" // IWYU pragma: export
#include "idf_cpp/tls/error.hpp"        // IWYU pragma: export
#include "idf_cpp/tls/image_verify.hpp" // IWYU pragma: export
#include "idf_cpp/tls/session.hpp"      // IWYU pragma: export
```

---

## §5 Downstream Seam #5 Interop & Explicit Non-Goals

### 5.1 Composition with `idf_cpp_sec` (`PsaKeyHandle`, `RsaDsDataContext`)

`idf_cpp_tls` introduces zero circular dependency on `idf_cpp_sec` while providing structural C++26 concepts (`PsaKeyProvider` and `RsaDsContextProvider`) that accept `idf_cpp::sec::PsaKeyHandle` and `idf_cpp::sec::RsaDsDataContext` directly:

```cpp
// Client TLS using S1 RSA Digital Signature peripheral (compile-error on S0 esp32!)
auto ds_ref = idf_cpp::tls::RsaDsContextRef::borrow(ds_ctx); // fails requires(caps::kHasDigSign) on S0
if (ds_ref) {
    idf_cpp::tls::TlsConfig cfg{
        .client_cert = idf_cpp::tls::PemView::from_literal(kClientCertPem),
        .use_crt_bundle = true,
        .ds_data = *ds_ref,
    };
}

// Client TLS using PSA opaque key (caller keeps PSA key alive across session)
auto psa_ref = idf_cpp::tls::PsaKeyRef::borrow(psa_key_handle);
```

### 5.2 Downstream Consumption by `idf_cpp_http` (Wave 1B.2)

1. **HTTPS Client (`esp_http_client` / `tcp_transport`):**
   - `HttpClientConfig` takes `std::optional<idf_cpp::tls::TlsConfig> tls{};`.
   - Inside `idf_cpp_http/src/http_client.cpp`, `idf_cpp::tls::to_native_buffer()` translates `PemView`/`DerView` into `(ptr, len)` with **guaranteed** trailing NUL inclusion (`wire_bytes_with_nul()`) for PEM and exact length for DER, preventing `cert_len == 0` confusion.
   - `use_crt_bundle`, `use_global_ca_store`, `common_name`, `skip_common_name`, `timeout`, `keep_alive`, `psk`, `ds_data`, `alpn_protocols`, and `tls_version` map directly into `esp_http_client_config_t` / `esp_transport_ssl` without exposing any MbedTLS types in `include/idf_cpp/http/*.hpp`.
2. **HTTPS Server (`HttpsServer` over Shipped `idf_cpp::http::HttpServer` + `idf_cpp::tls::TlsServerSession`):**
   - Shipped `idf_cpp::http::HttpServer` (`components/idf_cpp_http/include/idf_cpp/http/server.hpp`) already exposes `HttpServerConfig::open_fn`, `close_fn`, `global_user_ctx`, and `HttpServerView::{sess_get_transport_ctx, sess_set_transport_ctx, set_recv_override, set_send_override, set_pending_override}`.
   - Therefore, Wave 1B.2 `HttpsServer` can accept `idf_cpp::tls::TlsServerConfig` cleanly and drive `idf_cpp::tls::TlsServerSession::create_sync(cfg, sockfd)` inside `open_fn` + `sess_set_transport_ctx()` (storing `TlsServerSession` whose destructor calls `esp_tls_server_session_delete()` **without** closing `httpd`'s socket FD!). This completely avoids legacy `esp_https_server`'s session-ticket memory leak (`esp_tls_cfg_server_session_tickets_free`) and avoids exposing raw `esp_tls_t*` via `esp_https_server_user_cb_t`.

### 5.3 Downstream Consumption by `idf_cpp_ota` (Wave 1B.2)

- `HttpsOtaConfig` accepts `idf_cpp::tls::TlsConfig` (for `esp_https_ota`'s underlying HTTPS transport: `CrtBundle`, `GlobalCaStore`, client mTLS certs/keys, S1 `ds_data`, `skip_common_name`, ALPN/TLS version).
- Post-download / pre-switch verification calls `idf_cpp::tls::boot::{verify_image, get_image_metadata, partition_sha256, is_secure_boot_enabled, flash_encryption_mode, check_chip_validity, regions_overlap}` cleanly with zero `bootloader_support/*.h` headers leaked into `idf_cpp/ota/*.hpp`.

### 5.4 Explicit Non-Goals & Excluded Upstream Surfaces

| Excluded Symbol / Surface | Reason for Exclusion |
|---|---|
| `mbedtls_ssl_config*`, `mbedtls_x509_crt*`, `mbedtls_ssl_context*`, `mbedtls_ssl_session`, `mbedtls_ssl_ticket_context`, `mbedtls_ssl_hs_cb_t` | Explicitly prohibited in public `.hpp` by `AUD-L3L4-003`. |
| `esp_crt_bundle_detach()`, `esp_crt_bundle_in_use()`, `esp_tls_get_global_ca_store()` | Expose raw MbedTLS pointers (`AUD-L3L4-003`). |
| `esp_tls_cfg_t::use_secure_element` / `esp_tls_cfg_server_t::use_secure_element` | Deprecated in ESP-IDF v6.1; returns `ESP_ERR_NOT_SUPPORTED`. Replaced by `PsaKeyRef`. |
| `esp_tls_internal_event_tracker_*` | Internal event tracking lifecycle is encapsulated inside session error capture; not raw-handle API. |
| `ESP_IMAGE_LOAD`, `ESP_IMAGE_LOAD_NO_VALIDATE`, `bootloader_load_image*`, `rtc_retain_mem_*` | Bootloader-only / deep-sleep stub paths (`bootloader_load_image` returns `ESP_FAIL` in app builds). |
| `esp_flash_encrypt_check_and_update`, `esp_flash_encrypt_init`, `esp_flash_encrypt_contents`, `esp_flash_encrypt_enable`, `esp_flash_encrypt_region`, `esp_flash_encryption_init_checks`, `esp_flash_encryption_set_release_mode`, `esp_flash_write_protect_crypt_cnt` | Bootloader-only (`src/flash_encryption/flash_encrypt.c` excluded from app build) or dangerous irreversible eFuse burn / `abort()` calls (see Q6). |
| `esp_secure_boot_generate_digest`, `esp_secure_boot_permanently_enable`, `esp_secure_boot_v2_permanently_enable`, `esp_secure_boot_enable_secure_features`, `esp_secure_boot_init_checks` | Bootloader/startup-only or irreversible eFuse burners. |
| `bootloader_clock_configure`, `bootloader_init_mem`, `bootloader_common_erase_part_type_data`, `bootloader_common_vddsdio_configure`, `bootloader_configure_spi_pins`, `bootloader_common_check_long_hold_gpio*` | Bootloader-only; calling `erase_part_type_data` in app with PSRAM XIP risks crash (`bootloader_common.c:90`). |
| `esp_flash_data_types.h`, `esp_ptr_in_tcm()` | Deprecated ESP-IDF v6.1 headers/functions (`#warning` / `__attribute__((deprecated))`). |

---

## §6 Open Design Questions for Neon Arbiter

1. **Q1 — `CONFIG_ESP_TLS_SERVER_CERT_SELECT_HOOK` (`cert_select_cb`) vs `AUD-L3L4-003`:**
   `esp_tls_cfg_server_t::cert_select_cb` has MbedTLS signature `int (*)(mbedtls_ssl_context*)` with no per-callback `user_ctx` parameter, and `AUD-L3L4-003` forbids `mbedtls_ssl_context*` / `mbedtls_ssl_hs_cb_t` in public `.hpp`. Should Layer-1 `idf_cpp_tls` **(A)** omit `cert_select_cb` in Wave 1B.1 (current draft), or **(B)** add an opaque `ServerHandshakeView` (`requested_sni()`, `set_own_cert(CertificateData, PrivateKeyCredential)`) backed by `src/session.cpp` slot/TLS user-data indirection?
2. **Q2 — `idf_cpp_sec` Seam #5 Coupling (`REQUIRES` vs Structural Concepts):**
   `tls_leg2_surface.json` lists `"idf_requires": ["idf_cpp_core", "idf_cpp_sec", ...]`, while `components/idf_cpp_sec` is also Wave 1B.1 and does not exist yet on disk. Should `idf_cpp_tls` **(A)** keep `REQUIRES idf_cpp_core` + structural concepts `PsaKeyProvider` / `RsaDsContextProvider` (allowing parallel Wave 1B.1 development with zero coupling and full S0 `kHasDigSign` gating), or **(B)** add `REQUIRES idf_cpp_sec` and reference `idf_cpp::sec::PsaKeyHandle` / `RsaDsDataContext` directly once `idf_cpp_sec` lands?
3. **Q3 — `esp_key_config_t` Field Parity inside `PsaKeyRef`:**
   Confirm exact fields of `idf_cpp::sec::PsaKeyHandle` / `esp_key_config.h` (e.g., whether key type or hardware/SE flags beyond `psa_key_id_t` must be carried inside `PsaKeyRef` / `PsaKeyProvider`) when `idf_cpp_sec` draft is arbitrated.
4. **Q4 — Wave 1B.2 `idf_cpp_http` TLS Interop Path (`crt_bundle_attach` & `HttpsServer`):**
   - For **`HttpClient`**: when `HttpClientConfig::tls` has `use_crt_bundle = true`, should `idf_cpp_http/src/http_client.cpp` `PRIV_REQUIRES esp-tls mbedtls` to wire `esp_crt_bundle_attach`, or should `idf_cpp_tls` provide an explicit non-MbedTLS C-adapter function pointer helper for `esp_http_client` / `esp_https_ota`?
   - For **`HttpsServer`**: confirm implementing `HttpsServer` directly atop shipped `idf_cpp::http::HttpServer` (`open_fn`/`close_fn` + override hooks) + `idf_cpp::tls::TlsServerSession` (eliminating `esp_https_server`'s session-ticket leak and `esp_tls_t*` user_cb) rather than wrapping `httpd_ssl_start()`.
5. **Q5 — `TlsConfig::ds_data` Member Visibility on S0 (`esp32`):**
   Should `TlsConfig::ds_data` remain `std::optional<RsaDsContextRef>` across S0 & S1 (keeping identical designated-initializer field layout across chips while `RsaDsContextRef::borrow()` fails `requires(caps::kHasDigSign)` on S0), or should `.ds_data` be `#if SOC_DIG_SIGN_SUPPORTED`-removed on S0?
6. **Q6 — Irreversible Flash Encryption eFuse Mutation (`esp_flash_encryption_set_release_mode`, `esp_flash_write_protect_crypt_cnt`):**
   Confirm leaving both out of `idf_cpp::tls::boot` (where `set_release_mode` triggers `abort()` on error and both permanently burn chip eFuses) rather than exposing them behind an `unsafe_efuse` opt-in.
7. **Q7 — `idf_cpp::caps` vs `idf_cpp::soc::caps` Namespace Alias:**
   Prompt notes `idf_cpp::caps::kHasDigSign`, whereas shipped `idf_cpp_core/include/idf_cpp/core/soc_caps.hpp` defines `idf_cpp::soc::caps::kHasDigSign`. Confirm using `idf_cpp::soc::caps::kHasDigSign` / `idf_cpp::tls::caps::kHasDigSign` cleanly (without adding an extra `idf_cpp::caps` namespace alias inside `idf_cpp_tls`).
