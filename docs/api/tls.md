# `idf_cpp_tls` — TLS Sessions, Credentials, Custom Stacks, Crypto & App Image Verification (`namespace idf_cpp::tls`)

`idf_cpp_tls` provides zero-exception, zero-RTTI, MbedTLS-isolated C++26 wrappers over ESP-IDF `v6.1`'s `esp-tls`, `esp_crt_bundle`, `esp-tls-crypto`, and app-runtime `bootloader_support` subsystems. Public headers contain **zero** `#include`s of `esp_tls*.h`, `esp_crt_bundle.h`, `esp_key_config.h`, `mbedtls/*`, `psa/*`, `esp_ds.h`, or `bootloader_support/*`, and **zero** `mbedtls_*` symbols—preserving strict compile-time ABI isolation for application code and downstream Wave 1B.2 components (`idf_cpp_http`, `idf_cpp_ota`).

> **Verification Scope (ADR-009 3-Tier Discipline):**
> - **S0 (`esp32`):** Target for `HIL-verified [S0]` execution on physical ESP32 hardware.
> - **S1 (`esp32s2`, `esp32s3`):** `Compile-verified [S1]` only via `xtensa-esp32s2-elf-g++` / `xtensa-esp32s3-elf-g++` (`-std=gnu++26`) and `esp-clangd`; hardware RSA Digital Signature (`RsaDsCredential`) and eFuse key revocation (`verify_with_efuse_digest_index`) paths have not been executed on physical S1 silicon unless explicitly labeled `HIL-verified [S1]`.

---

## 1. Header & Namespace Map

Include the umbrella header `#include "idf_cpp/tls/tls.hpp"` or import individual headers strictly as needed:

| Public Header | Primary Namespace | Responsibility |
| --- | --- | --- |
| [`idf_cpp/tls/tls.hpp`](../../components/idf_cpp_tls/include/idf_cpp/tls/tls.hpp) | `idf_cpp::tls` | Umbrella export header (`// IWYU pragma: export`). |
| [`idf_cpp/tls/config.hpp`](../../components/idf_cpp_tls/include/idf_cpp/tls/config.hpp) | `idf_cpp::tls::caps` | Normalizes `CONFIG_*` and `SOC_*` capabilities into typed `inline constexpr bool` / `std::size_t` flags. |
| [`idf_cpp/tls/error.hpp`](../../components/idf_cpp_tls/include/idf_cpp/tls/error.hpp) | `idf_cpp::tls::errc`, `idf_cpp::tls` | ESP-TLS error constants (`kEspTlsErrBase`..`kImageInvalid`), `TlsErrorType`, `TlsLastError`, `TlsResult<T>`, `TlsStatus`, `IoStatus`, `IoResult`. |
| [`idf_cpp/tls/credentials.hpp`](../../components/idf_cpp_tls/include/idf_cpp/tls/credentials.hpp) | `idf_cpp::tls` | `PemView`, `DerView`, `CertificateData`, `RsaDsCredential` (Seam #5), `EcdsaEfuseKeyRef`, `PemOrDerPrivateKey`, `PrivateKeyCredential`, `PskCredential`, `CrtBundle`, `GlobalCaStore`, `ScopedGlobalCaStore`. |
| [`idf_cpp/tls/session.hpp`](../../components/idf_cpp_tls/include/idf_cpp/tls/session.hpp) | `idf_cpp::tls` | `TlsConfig`, `TlsServerConfig`, `ClientSessionTicket`, `ServerSessionTicketContext`, `OwnedSocketFd`, `TlsClientSession`, `TlsServerSession`, `plain_tcp_connect()`, `supported_ciphersuites()`. |
| [`idf_cpp/tls/custom_stack.hpp`](../../components/idf_cpp_tls/include/idf_cpp/tls/custom_stack.hpp) | `idf_cpp::tls` | `CustomConnectionRef`, `CustomClientConfigView`, `CustomServerConfigView`, `CustomTlsStackOps`, `register_custom_stack()`, `unregister_custom_stack()`, `ScopedCustomTlsStack`. |
| [`idf_cpp/tls/crypto.hpp`](../../components/idf_cpp_tls/include/idf_cpp/tls/crypto.hpp) | `idf_cpp::tls::crypto` | `sha1_into()`, `sha1()`, `base64_encoded_buffer_size()`, `base64_encode()`. |
| [`idf_cpp/tls/image_verify.hpp`](../../components/idf_cpp_tls/include/idf_cpp/tls/image_verify.hpp) | `idf_cpp::tls::boot` | App-runtime partition/image verification, OTA metadata CRCs, flash encryption & secure boot inspection, and `regions_overlap()`. |

---

## 2. Architecture, Ownership & Lifetime Contracts

### 2.1 Socket Ownership Asymmetry (Client vs. Server)

ESP-IDF manages client and server socket descriptors with opposite lifetimes. `idf_cpp_tls` encodes this directly into two distinct move-only RAII classes:

| Class | Destruction Behavior | Underlying C Call | Socket FD Ownership |
| --- | --- | --- | --- |
| `TlsClientSession` | Destroys TLS state **and closes `sock_fd()`** | `esp_tls_conn_destroy()` | **Owned by `TlsClientSession`.** Never manually `close(fd)` after constructing a client session. |
| `TlsServerSession` | Destroys TLS state **without closing `sockfd`** | `esp_tls_server_session_delete()` | **Borrowed from caller.** Your accept loop or HTTP server remains responsible for closing `sockfd`. |
| `OwnedSocketFd` | Closes `sockfd` if `>= 0` | `lwip_close()` / `close()` | **Owned by `OwnedSocketFd`** (returned by `plain_tcp_connect()`). |

Both `TlsClientSession` and `TlsServerSession` are default-constructible (representing a moved-from/closed invalid handle testable via `is_valid()` / `explicit operator bool()`), `[[nodiscard]]`, and move-only with explanatory `= delete(...)` diagnostics.

### 2.2 Credential & Config Lifetime Pinning

Out-of-line session constructors in `src/session.cpp` allocate deep copies of configuration metadata (`alpn_protocols`, `ciphersuites` with appended `0` sentinel, `common_name`, `keep_alive`, `psk`, `interface_name`, and `client_key` descriptors) inside session storage and pin an intrusive-refcounted copy of `ds_data` (`idf_cpp::sec::RsaDsDataContext`). However, raw credential byte buffers are **never copied by ESP-TLS** during `esp_tls_conn_init()`:

1. **Must remain pinned through handshake completion:** `ca_cert`, `client_cert`, `PemOrDerPrivateKey::key`, `PemOrDerPrivateKey::password`, `TlsServerConfig::client_ca_cert`, `TlsServerConfig::server_cert`, `TlsServerConfig::server_key`, `TlsConfig::client_session`, and `TlsServerConfig::session_tickets` (typically `.rodata` Flash literals, `EMBED_TXTFILES`, or task-scoped objects outliving `connect_sync()` / `step_async()` / `create_sync()` / `continue_async()`).
2. **`PemView` vs. `DerView` (Zero Off-by-One Bugs):**
   - ESP-IDF MbedTLS wrappers require PEM lengths **including** the trailing NUL byte (`pem.size() + 1U`), whereas passing `0` or a non-NUL-terminated string causes silent truncation or out-of-bounds reads.
   - `PemView::from(zstring_view)` guarantees non-empty, NUL-terminated text; `PemView::from_literal("...")` validates non-emptiness at compile time (`consteval`); `PemView::from_embedded(span)` validates CMake `EMBED_TXTFILES` blobs (`!empty()`, `back() == 0`, non-empty text).
   - `DerView::from(span<const std::byte>)` passes exact binary `size()` without `+1`.
3. **Mutually Exclusive TLS Server Credentials:** `TlsServerConfig` requires either `(server_cert, server_key)` **or** `psk`. Supplying both fails validation with `errc::kEspTlsErrBase` / `ESP_ERR_INVALID_ARG`. Raw MbedTLS `cert_select_cb` (`mbedtls_ssl_hs_cb_t`) is intentionally excluded from public headers (`AUD-L3L4-003`).

### 2.3 Seam #5 Hardware Key Integration (`idf_cpp::sec`)

`idf_cpp_tls` integrates directly with [`idf_cpp_sec`](sec.md) without exposing any PSA or DS C headers:

- **`idf_cpp::sec::PsaKeyView` (`PrivateKeyCredential` alternative):** Allows ECDSA/RSA client or server private keys backed by ESP-IDF's PSA Crypto keystore (`key_efuse` / ECDSA / PSA persistent key IDs). The caller retains ownership of the underlying PSA key lifetime across the session. Internally initializes PSA via `idf_cpp::sec::ensure_psa_initialized()`.
- **`RsaDsCredential` (`TlsConfig::ds_data`):** Wraps `idf_cpp::sec::RsaDsDataContext` (a 4-byte copyable, intrusive-refcounted pinned context owning `{esp_ds_data_t; esp_ds_data_ctx_t}`). `RsaDsCredential::from(ctx)` is constrained by `requires(Supported && caps::kHasDigSign)`, turning accidental usage on S0 (`esp32`, which lacks a DS peripheral) into a compile-time error while preserving identical `TlsConfig` ABI layout across S0 and S1 via `std::optional<RsaDsCredential>`.
  - `RsaDsCredential::native_ds_data_ctx()` and `context()` are exposed for Wave 1B.2 Seam #5 bridges (`idf_cpp_http`, `idf_cpp_ota`).
- **`EcdsaEfuseKeyRef`:** Constrained by `requires(Supported && caps::kHasEcdsaPeripheral)` (`false` on both S0 and S1; reserved for S2/S3+ targets with hardware ECDSA peripherals).

### 2.4 Certificate Bundle (`CrtBundle`) & Shared `GlobalCaStore` Safety

- **`CrtBundle`:**
  - `CrtBundle::set_custom(pinned_bundle)` checks `caps::kCrtBundleEnabled`, enforces non-empty and **4-byte alignment** (`reinterpret_cast<std::uintptr_t>(data) % 4 == 0`), and registers the bundle via `esp_crt_bundle_set()`.
  - **CRITICAL LIFETIME CONTRACT:** `esp_crt_bundle_set()` stores the raw pointer **without copying**. `pinned_bundle` must reside in immutable Flash (`.rodata`) or pinned static DRAM for the entire lifetime of every TLS session configured with `use_crt_bundle = true`. Call `CrtBundle::reset_to_default()` only when no session references the custom bundle.
  - `CrtBundle::native_attach_fn()` returns `esp_crt_bundle_attach` (or `nullptr` if disabled) for Wave 1B.2 HTTP/OTA C configuration bridges.
- **`GlobalCaStore` & `ScopedGlobalCaStore`:**
  - Protected by an internal FreeRTOS static mutex and an atomic active-session counter tracking live `TlsClientSession` instances configured with `use_global_ca_store = true`.
  - **UAF Guard:** Both `GlobalCaStore::set()` and `GlobalCaStore::free()` return `Error::invalid_state()` while any active `TlsClientSession` holds a reference to the global store, eliminating parse-failure and teardown use-after-free races.
  - **Kconfig Conflict Guard:** In ESP-IDF `v6.1`, enabling `CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT` causes upstream `esp_tls_set_global_ca_store()` to fail unconditionally with `ESP_FAIL`. Check `GlobalCaStore::has_dynamic_free_conflict()` (`caps::kDynamicFreeCaCertConflict`) or disable `CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT` when using `GlobalCaStore`.

### 2.5 Custom TLS Stack (`CustomTlsStackOps`)

When `CONFIG_ESP_TLS_CUSTOM_STACK=y` (`caps::kCustomStackEnabled`), applications can register a custom TLS stack backend using zero-MbedTLS C++ views:

- `CustomTlsStackOps` defines 13 required function pointers (`create_ssl_handle` through `get_ciphersuites_list`) plus optional ticket, server, and `crypto` callbacks (`crypto_sha1`, `crypto_base64_encode`).
- All views (`CustomConnectionRef`, `CustomClientConfigView`, `CustomServerConfigView`) are zero-allocation non-owning wrappers over the active C connection/config pointers. `CustomConnectionRef` attaches caller `priv_ctx` and `ssl_context` safely via an internal mutex-protected side table without exposing private ESP-TLS headers.
- **`ops` lifetime:** The caller must ensure the `CustomTlsStackOps` struct passed to `register_custom_stack()` / `ScopedCustomTlsStack::register_ops()` remains pinned in static/global memory until `unregister_custom_stack()` returns.
- Under `CONFIG_ESP_TLS_CUSTOM_STACK=y`, `supported_ciphersuites()` delegates to the registered `get_ciphersuites_list` callback (returning `{}` if no stack is registered or the callback returns null).

---

## 3. Target SoC Capability Matrix (S0 / S1)

| Capability / API | Constant (`idf_cpp::tls::caps`) | S0 (`esp32`) | S1 (`esp32s2`, `esp32s3`) | Notes & Verification Tier |
| --- | --- | --- | --- | --- |
| Client & Server TLS (MbedTLS / Custom) | `kUsingMbedtls` / `kCustomStackEnabled` | Supported | Supported | Client/Server sync+async, ALPN, SNI, PSK, keep-alive. `HIL-verified [S0]` / `Compile-verified [S1]` |
| RSA Digital Signature Peripheral | `kHasDigSign` | `false` | `true` | `RsaDsCredential::from()` compiles only when `kHasDigSign`. `Compile-verified [S1]` |
| Hardware ECDSA eFuse Peripheral | `kHasEcdsaPeripheral` | `false` | `false` | `EcdsaEfuseKeyRef::from_efuse()` compile-rejected on S0 & S1. |
| SHA-1 & Base64 Crypto Utilities | `kCryptoSha1Enabled` | `true` (default) | `true` (default) | `crypto::sha1_into()`, `sha1()`, `base64_encode()`. |
| Secure Boot Key Digest Revocation | `kSecureBootRevokeKeySupported` | `false` | `true` (3 digests) | `boot::verify_with_efuse_digest_index()` instantiated on S1 (`Compile-verified [S1]`). |
| eFuse Min/Max Chip Rev Blk Validity | `!idf_cpp::soc::caps::kIsEsp32` | `false` | `true` | `boot::check_efuse_blk_validity()` instantiated on S1 (`Compile-verified [S1]`). |
| 32-bit Flash Cache Mapping Flag | `kSpiMem32BitCacheAddrMap` | `false` | `false` | Reflected via `idf_cpp::tls::caps::kSpiMem32BitCacheAddrMap`. |

---

## 4. Configuration (`Kconfig`) Reference

All relevant build flags are normalized into `namespace idf_cpp::tls::caps`:

| `sdkconfig` Symbol | C++26 Flag (`idf_cpp::tls::caps`) | Effect / Behavior |
| --- | --- | --- |
| `CONFIG_ESP_TLS_USING_MBEDTLS` | `kUsingMbedtls` | Enables MbedTLS backend for `TlsClientSession`, `TlsServerSession`, tickets, and ciphersuites. |
| `CONFIG_ESP_TLS_CUSTOM_STACK` | `kCustomStackEnabled` | Enables `register_custom_stack()` / `ScopedCustomTlsStack`; mutually exclusive with MbedTLS backend. |
| `CONFIG_MBEDTLS_CERTIFICATE_BUNDLE` | `kCrtBundleEnabled` | Enables `CrtBundle` (`set_custom`, `reset_to_default`, `native_attach_fn`, `TlsConfig::use_crt_bundle`). |
| `CONFIG_MBEDTLS_SSL_ALPN` | `kAlpnEnabled` | Enables ALPN negotiation (`TlsConfig::alpn_protocols`, `TlsServerConfig::alpn_protocols`). |
| `CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY` | `kSkipServerCertVerifyDefault` | Upstream default server certificate skip flag (development only; disable in production). |
| `CONFIG_ESP_TLS_SERVER_SESSION_TICKETS` | `kServerSessionTicketsEnabled` | Enables `ServerSessionTicketContext::create()`. |
| `CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS` | `kClientSessionTicketsEnabled` | Enables `TlsClientSession::extract_session_ticket()` and `TlsConfig::client_session`. |
| `CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL` | `kServerMinAuthOptionalEnabled` | Enables `TlsServerConfig::client_cert_authmode_optional`. |
| `CONFIG_ESP_TLS_PSK_VERIFICATION` | `kPskVerificationEnabled` | Enables PSK authentication (`TlsConfig::psk`, `TlsServerConfig::psk`). |
| `CONFIG_MBEDTLS_DYNAMIC_BUFFER` | `kDynamicBufferEnabled` | Enables `TlsConfig::dyn_buf_strategy = DynamicBufferStrategy::RxStatic`. |
| `CONFIG_MBEDTLS_DYNAMIC_FREE_CONFIG_DATA` | `kDynamicFreeConfigData` | Frees dynamic MbedTLS config buffers post-handshake. |
| `CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT` | `kDynamicFreeCaCertConflict` | **Conflict:** When `y`, `GlobalCaStore::set()` fails at runtime (`ESP_FAIL`). |
| `CONFIG_MBEDTLS_SSL_PROTO_TLS1_3` | `kTls13Enabled` | Enables TLS 1.3 (`TlsVersion::Tls1_3`); see §6.1 `buf.size() >= 0x101` quirk. |
| `CONFIG_ESP_TLS_USE_DS_PERIPHERAL` | `kUseDsPeripheral` | Enables RSA DS peripheral integration in `esp-tls` (`TlsConfig::ds_data`). |
| `CONFIG_APP_BUILD_TYPE_APP_2NDBOOT` | `kAppBuild2ndBoot` | Enables app-runtime `boot::verify_image()`, `get_image_metadata()`, `verify_bootloader()`. |
| `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` | `kAntiRollbackEnabled` | Exposes eFuse anti-rollback `secure_version` checks in metadata. |
| `CONFIG_SECURE_FLASH_ENC_ENABLED` | `kFlashEncryptionEnabled` | Reflects active build-time flash encryption configuration. |
| `CONFIG_SECURE_SIGNED_ON_UPDATE` | `kSecureSignedOnUpdate` | Compiles `verify_signature()`, `verify_signature_block()`, `running_app_signature_key_digests()`. |
| `CONFIG_SECURE_BOOT_V1_ENABLED` / `V2_ENABLED` | `kSecureBootV1Enabled` / `V2Enabled` | Selects Secure Boot v1 (68B sig) vs. v2 (4096B sig) verification. |
| `CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT` | `kSecureSignedAppsNoSecureBoot` | Enables app update signature verification without eFuse Secure Boot enabled. |
| `CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME` / `ECDSA_V2_SCHEME` / `ECDSA_SCHEME` | `kSecureSignedAppsRsaOrEcdsaV2` / `EcdsaScheme` | Determines signature scheme name and digest length (32B SHA-256 or 48B ECDSA P-384). |

---

## 5. Error Handling & `TlsLastError`

TLS operations return `TlsResult<T>` (`std::expected<T, TlsLastError>`) or `TlsStatus` (`std::expected<void, TlsLastError>`), while configuration/inspection utilities return `idf_cpp::core::Result<T>` / `idf_cpp::core::Status`.

### `TlsLastError` Guarantees
- **Non-boolean:** `TlsLastError` satisfies `idf_cpp::core::DomainErrorConvertible` (`to_error()`), is trivially copyable, and is **not convertible to `bool`**. Inspect it via `.is_ok()` / `.is_error()`.
- **Non-`ESP_OK` on failure:** Whenever `TlsClientSession`, `TlsServerSession`, or `plain_tcp_connect()` returns `std::unexpected(err)`, `err.esp_err` is guaranteed `!= ESP_OK` (falling back to `ESP_FAIL` if upstream ESP-TLS failed without populating its event-tracker handle).
- **4-Part Diagnostic Payload:**
  1. `esp_err`: Top-level `esp_err_t` (e.g., constants in `idf_cpp::tls::errc::*` matching `ESP_ERR_ESP_TLS_*` and `ESP_ERR_MBEDTLS_*`).
  2. `tls_stack_err`: Raw MbedTLS/custom stack error code (negative MbedTLS code, e.g., `-0x2700`).
  3. `cert_verify_flags`: Bitmask of X.509 certificate verification failure flags (`BADCERT_EXPIRED`, `BADCERT_NOT_TRUSTED`, etc.).
  4. `sock_errno`: Captured `errno` when `source == TlsErrorType::System` or transport failure occurred.

### Non-Blocking `IoResult` (`read` / `write`)

| `IoStatus` | Meaning | `TlsClientSession` / `TlsServerSession` Semantics |
| --- | --- | --- |
| `IoStatus::Ok` | Bytes transferred (`res.bytes`) | `res.transferred() == true`. For `write_all()`, loops across short `IoStatus::Ok` writes until the full span completes, and returns `TlsLastError` (`ESP_ERR_TIMEOUT` on `Timeout`, `ESP_ERR_NOT_FINISHED` on `WantRead`/`WantWrite`/`Eof`). |
| `IoStatus::Eof` | Clean TLS `close_notify` or EOF | `res.is_eof() == true` (`res.bytes == 0`). Upstream C `esp_tls_conn_read() == 0`. |
| `IoStatus::WantRead` | Socket needs readable data | `res.would_block() == true`; retry when socket becomes readable. |
| `IoStatus::WantWrite` | Socket write buffer full | `res.would_block() == true`; retry when socket becomes writable. |
| `IoStatus::Timeout` | Socket `SO_RCVTIMEO`/`SO_SNDTIMEO` expired (`EAGAIN`/`EWOULDBLOCK` on blocking FD) | `res.timed_out() == true`. |

---

## 6. Upstream ESP-IDF Quirks & Hardening

1. **TLS 1.3 `buf.size() >= 0x101` Return Collision:**
   In ESP-IDF `v6.1`, `esp_mbedtls_read()` returns positive `ESP_ERR_NO_MEM` (`0x101` = `257`) or `ESP_ERR_MBEDTLS_SSL_HANDSHAKE_FAILED` (`0x801A`) when processing post-handshake TLS 1.3 `NewSessionTicket` fails. `idf_cpp_tls` maps any `ret > static_cast<ssize_t>(buf.size())` directly to `TlsLastError`. On TLS 1.3 sessions, use `buf.size() < 0x101` (256 bytes or less) if exact separation between `ESP_ERR_NO_MEM` and a 257-byte payload is required.
2. **`non_block == true` Combined with `timeout == 0ms`:**
   Setting `timeout == 0ms` causes ESP-IDF's underlying `select()` during TCP connect to pass a `NULL` `timeval*`, blocking until TCP SYN/ACK or OS timeout even when `non_block == true`. Keep a non-zero `timeout` (default `10'000ms`) or expect TCP connect blocking before non-blocking handshake/I/O takes over. Note also that `non_block = true` keeps the socket in `O_NONBLOCK` mode **after** TLS handshake completion.
3. **`skip_common_name == true` Disables Both Verification AND SNI:**
   Setting `skip_common_name = true` suppresses X.509 CN/SAN hostname checks **and disables sending the TLS SNI (`Server Name Indication`) extension**, which can cause virtual-hosted HTTPS servers or CDNs to serve the wrong certificate or reject the ClientHello. Only set `skip_common_name = true` on raw IP endpoints or private servers without SNI routing.
4. **URL Parsing Strictness (`connect_http_sync` / `init_http_async`):**
   Unlike raw ESP-TLS's non-strict URL handling, `idf_cpp_tls` validates the URL via `http_parser_parse_url()` using an ASCII case-insensitive scheme check, rejecting missing hosts, unknown schemes without an explicit port, and port strings outside `1..65535`.
5. **Server Session Ticket Memory Leak & Dangling Pointer Fix:**
   Upstream `esp_tls_cfg_server_session_tickets_init()` leaves a dangling `cfg->ticket_ctx` on partial init failure and `esp_tls_cfg_server_session_tickets_free()` leaks the outer `calloc` struct. `ServerSessionTicketContext` zeroes/frees cleanly on init failure and calls `std::free()` after `_free()`.
6. **Custom `plain_tcp_connect()` Error Storage Safety:**
   Passing a stack-allocated `esp_tls_last_error_t` directly to `esp_tls_plain_tcp_connect()` triggers UB inside ESP-IDF's `__containerof(..., esp_tls_error_storage_t, parent)`. `idf_cpp::tls::plain_tcp_connect()` creates a real temporary `esp_tls_t*` via `esp_tls_init()`, captures any error safely, and transfers socket ownership into `OwnedSocketFd` on success.

---

## 7. App-Runtime Bootloader Verification (`namespace idf_cpp::tls::boot`)

`idf_cpp/tls/image_verify.hpp` wraps the **app-runtime-safe** subset of ESP-IDF's `bootloader_support` component (`esp_app_format.h`, `esp_image_format.h`, `esp_flash_encrypt.h`, `esp_secure_boot.h`, `esp_flash_partitions.h`, `bootloader_common.h`, `bootloader_util.h`).

- **Strict Bootloader-Only Exclusions:** Functions capable of irreversible eFuse burns or only linked in the 2nd-stage bootloader binary are **deliberately omitted**: `esp_image_load()`, `esp_flash_encryption_enable_secure_features()`, `esp_flash_encrypt_check_and_update()`, `esp_secure_boot_permanently_enable()`, `esp_secure_boot_generate_digest()`, clock/memory init, `bootloader_common_erase_part_type_data()`, and `bootloader_memory_utils.h`.
- **Safe Alignment Handling:** `verify_signature_block()` and `verify_partition_table()` accept unaligned `std::span<const std::byte>` inputs and safely allocate a temporary heap buffer (`Error::no_mem()` on OOM) if the caller's span is not suitably aligned for the 4 KB `ets_secure_boot_signature_t` or 3 KB partition table structures.
- **Total `regions_overlap()`:** Unlike C `bootloader_common_regions_overlap()`, `idf_cpp::tls::boot::regions_overlap(start1, end1, start2, end2)` is `constexpr`, noexcept, overflow-safe, and returns `false` on empty/inverted ranges `[start, end)` instead of calling `assert(end > start)`.
- **Build Guarding:** Functions in `secure_boot_signatures_app.c` (`verify_signature`, `verify_signature_block`, `running_app_signature_key_digests`) require `CONFIG_SECURE_SIGNED_ON_UPDATE=y` (`caps::kSecureSignedOnUpdate`); when disabled in `sdkconfig`, they return `Error::not_supported()`.

---

## 8. Idiomatic C++26 Recipes

### Recipe 1: Synchronous HTTPS Client Using `CrtBundle`

```cpp
#include <array>
#include <cstddef>
#include <string_view>

#include "esp_log.h"
#include "idf_cpp/tls/tls.hpp"

void fetch_https_sync() noexcept {
    constexpr std::string_view kHost = "example.com";
    constexpr std::string_view kRequest =
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";

    idf_cpp::tls::TlsConfig cfg{
        .use_crt_bundle = idf_cpp::tls::CrtBundle::is_enabled(),
    };

    auto session = idf_cpp::tls::TlsClientSession::connect_sync(kHost, 443U, cfg);
    if (!session) {
        ESP_LOGE("tls_ex", "Connect failed: esp_err=0x%x tls=0x%x flags=0x%x errno=%d",
                 session.error().esp_err,
                 session.error().tls_stack_err,
                 session.error().cert_verify_flags,
                 session.error().sock_errno);
        return;
    }

    const std::span<const std::byte> req_bytes{
        reinterpret_cast<const std::byte*>(kRequest.data()), kRequest.size()};
    if (const auto wr = session->write_all(req_bytes); !wr) {
        ESP_LOGE("tls_ex", "Write failed: esp_err=0x%x", wr.error().esp_err);
        return;
    }

    std::array<std::byte, 256> rx_buf{}; // < 0x101 safe against TLS 1.3 positive error collision
    while (true) {
        const auto rd = session->read(rx_buf);
        if (!rd) {
            ESP_LOGE("tls_ex", "Read failed: esp_err=0x%x", rd.error().esp_err);
            break;
        }
        if (rd->is_eof()) {
            break;
        }
        if (rd->would_block()) {
            continue;
        }
        ESP_LOGI("tls_ex", "Read %u bytes", static_cast<unsigned>(rd->bytes));
    }
    // `session` closes socket FD automatically on scope exit.
}
```

### Recipe 2: Non-Blocking Async Client Handshake + `ScopedGlobalCaStore`

```cpp
#include "idf_cpp/tls/tls.hpp"

inline constexpr auto kRootCa = idf_cpp::tls::PemView::from_literal(
    "-----BEGIN CERTIFICATE-----\n"
    "...\n"
    "-----END CERTIFICATE-----\n");

idf_cpp::tls::TlsStatus connect_with_global_ca(std::string_view url) noexcept {
    if constexpr (idf_cpp::tls::GlobalCaStore::has_dynamic_free_conflict()) {
        return std::unexpected(idf_cpp::tls::TlsLastError{.esp_err = ESP_ERR_NOT_SUPPORTED});
    }

    auto ca_guard = idf_cpp::tls::ScopedGlobalCaStore::create(kRootCa);
    if (!ca_guard) {
        return std::unexpected(idf_cpp::tls::TlsLastError{.esp_err = ca_guard.error().code()});
    }

    const idf_cpp::tls::TlsConfig cfg{
        .non_block = true,
        .use_global_ca_store = true,
    };

    auto session = idf_cpp::tls::TlsClientSession::init_http_async(url, cfg);
    if (!session) {
        return std::unexpected(session.error());
    }

    while (true) {
        const auto progress = session->step_async();
        if (!progress) {
            return std::unexpected(progress.error());
        }
        if (*progress == idf_cpp::tls::HandshakeProgress::Complete) {
            break;
        }
    }

    // Must close/destroy `session` before `ca_guard` exits scope; otherwise ca_guard.reset() returns invalid_state().
    session->close();
    return {};
}
```

### Recipe 3: Mutual TLS with Seam #5 `RsaDsCredential` (GCC 15 `if constexpr` Template Pattern)

```cpp
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/tls/tls.hpp"

// GCC 15 parses non-dependent calls before discarding `if constexpr` branches; keep DS calls in a
// dependent template when sharing code across S0 (esp32) and S1 (esp32s2/s3).
template <bool HasDs = idf_cpp::tls::caps::kHasDigSign>
idf_cpp::tls::TlsConfig build_mtls_config(idf_cpp::tls::PemView ca_cert,
                                      idf_cpp::tls::PemView client_cert,
                                      const idf_cpp::sec::RsaDsDataContext* s1_ds_ctx) noexcept {
    idf_cpp::tls::TlsConfig cfg{
        .ca_cert = ca_cert,
        .client_cert = client_cert,
    };
    if constexpr (HasDs) {
        if (s1_ds_ctx != nullptr) {
            if (auto ds = idf_cpp::tls::RsaDsCredential::from<HasDs>(*s1_ds_ctx); ds) {
                cfg.ds_data = *ds;
            }
        }
    }
    return cfg;
}
```

### Recipe 4: TLS Server Session with RFC 5077 Tickets & Caller-Owned Socket

```cpp
#include "idf_cpp/tls/tls.hpp"
#include "lwip/sockets.h"

void serve_tls_client(int accepted_sockfd,
                      idf_cpp::tls::PemView server_cert,
                      idf_cpp::tls::PemOrDerPrivateKey server_key) noexcept {
    auto ticket_ctx = idf_cpp::tls::ServerSessionTicketContext::create();
    const idf_cpp::tls::TlsServerConfig srv_cfg{
        .server_cert = server_cert,
        .server_key = server_key,
        .session_tickets = ticket_ctx ? &(*ticket_ctx) : nullptr,
    };

    if (auto sess = idf_cpp::tls::TlsServerSession::create_sync(srv_cfg, accepted_sockfd); sess) {
        std::array<std::byte, 128> buf{};
        if (const auto rd = sess->read(buf); rd && rd->transferred()) {
            (void)sess->write_all(std::span{buf}.first(rd->bytes));
        }
    }
    // `sess` is destroyed here WITHOUT closing `accepted_sockfd`; caller closes socket explicitly:
    lwip_close(accepted_sockfd);
}
```

### Recipe 5: App-Runtime Partition SHA-256 & Boot Image Verification

```cpp
#include "idf_cpp/tls/image_verify.hpp"

idf_cpp::core::Result<idf_cpp::tls::boot::ImageMetadata> inspect_ota_partition(
    std::uint32_t offset, std::uint32_t size) noexcept {
    const idf_cpp::tls::boot::PartitionRange part{.offset = offset, .size = size};
    if constexpr (idf_cpp::tls::caps::kAppBuild2ndBoot) {
        return idf_cpp::tls::boot::verify_image(part, idf_cpp::tls::boot::VerifyMode::VerifySilent);
    }
    return std::unexpected(idf_cpp::core::Error::not_supported());
}
```
