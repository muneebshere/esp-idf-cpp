# `idf_cpp::http` (`idf_cpp_http`) — Self-Contained Developer Reference (Stage 1A + Stage 1B)

> **Status & Verification Tiers (`ADR-008`, `ADR-015` Stage 1A + Stage 1B):**
> - **Classic `esp32` (`S0`):** `Compile-verified [S1]` via strict `xtensa-esp32-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3` *(Stage 1A `HttpServer` verified in Wave 1A.2; Stage 1B `HttpsServer` / `HttpClient` / `Transport*` pending Wave 1B.2 Unity mirror + QEMU/HIL execution)*.
> - **`esp32s2` / `esp32s3` (`S1`):** `Compile-verified [S1]` via strict `xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3`.
> - **Stage Scope:** Stage 1A delivers `HttpServer` / `HttpServerView` (`esp_http_server`); Stage 1B extends `idf_cpp_http` with `HttpsServer` (`esp_https_server`), `HttpClient` (`esp_http_client`), and `Transport*` (`tcp_transport`), bridged cleanly to `idf_cpp::tls` (Seam #5) with zero raw `mbedtls_*` or `esp_tls*.h` leakage in public headers.

This guide is **100% self-contained**: it covers ESP-IDF's `esp_http_server`, `esp_https_server`, `esp_http_client`, and `tcp_transport` architectures, socket & stack budgeting, `HttpServerView` external handle borrowing, TLS credential lifetime rules, CRLF & header-purging rules, streaming/chunked transfers, `lru_purge_enable`, WebSocket framing, and `CONFIG_HTTPD_*` / `CONFIG_ESP_HTTPS_SERVER_*` / `CONFIG_ESP_HTTP_CLIENT_*` / `CONFIG_WS_*` tuning so downstream projects never need to consult Espressif's C documentation. Individual method contracts live in the Tier A headers and are linked rather than duplicated here.

---

## 1. Component Integration & Header Topology

Require `idf_cpp_http` in your component or application `CMakeLists.txt` and include [`idf_cpp/http/http.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/http.hpp) (or individual domain headers):

```cmake
idf_component_register(
    SRCS "app_main.cpp"
    REQUIRES idf_cpp_http
)
```

| Header | Primary Abstractions | Included by `http.hpp` |
| :--- | :--- | :---: |
| [`server.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/server.hpp) | `HttpServer`, `HttpServerView`, `HttpServerConfig`, `HttpRequest`, `AsyncHttpRequest`, `UriConfig`, `UriRegistration`, `HttpMethod`, `HttpErrorCode`, `WsFrameInfo`, `uri_match_wildcard`, `query_key_value` | Yes (`// IWYU pragma: export`) |
| [`https_server.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/https_server.hpp) | `HttpsServer`, `HttpsServerConfig`, `HttpsSessionView`, `HttpsSessionEvent`, `HttpsSessionCallback`, `HttpsTransportMode`, `HttpsServerEventId`, `HttpsServerEventBase` | Yes (`// IWYU pragma: export`) |
| [`client.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/client.hpp) | `HttpClient`, `HttpClientView`, `HttpClientConfig`, `HttpClientEvent`, `HttpClientEventHandler`, `HttpAuthType`, `HttpTransportType`, `HttpClientEventId`, `HttpClientState`, `HttpClientEventBase` | Yes (`// IWYU pragma: export`) |
| [`transport.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/transport.hpp) | `TransportList`, `TransportHandle`, `TransportView`, `TransportTcp`, `TransportSsl`, `TransportWs`, `TransportSocksProxy`, `TransportKeepAliveConfig`, `WsTransportOpcode`, `SocksProxyConfig` | Yes (`// IWYU pragma: export`) |

---

## 2. HTTP / HTTPS Server Architecture & Ownership

### Server Task & Socket Budget
Each `HttpServer` or `HttpsServer` runs a dedicated FreeRTOS task executing a `select()` loop over:
1. One **TCP listening socket** (`server_port`, default `80` for HTTP; `port_secure = 443` / `port_insecure = 80` for `HttpsServer`).
2. Two **UDP control sockets** (`ctrl_port`, default `32768` for `HttpServer` and `32769` for `HttpsServer`, loopback sender/receiver) used for stop signals, `queue_work()`, and `AsyncHttpRequest` wakeups.
3. Up to `max_open_sockets` active client session sockets (default `7` for `HttpServer`, `4` for `HttpsServer` because each active TLS session consumes ~40 KB RAM).

> [!IMPORTANT]
> **3 Reserved Internal Sockets:** Because each server consumes 3 sockets internally (`listen` + 2 UDP control sockets), `max_open_sockets + 3` **must not exceed `CONFIG_LWIP_MAX_SOCKETS`** (otherwise `create()` fails with `Error::invalid_arg()`). Multiple concurrent `HttpServer` / `HttpsServer` instances on the same chip **must use distinct `ctrl_port` values** (`32768`, `32769`, ...) as well as distinct listening ports.

### Ownership Primitives

| Type | Ownership | Copy / Move | Purpose & Lifetime Contract |
| :--- | :--- | :--- | :--- |
| **`HttpServer`** | Move-only RAII (`UniqueHandle`) | Move-only | Starts `esp_http_server`, calls `httpd_stop()` on `stop()` or destruction, and frees all tracked C++ URI/error/work callbacks. |
| **`HttpsServer`** | Move-only RAII (`UniqueHandle`) | Move-only | Starts `esp_https_server` (SSL or Insecure mode), calls `httpd_ssl_stop()` on `stop()` or destruction, and purges all tracked C++ callbacks. |
| **`HttpServerView`** | Non-owning handle (`httpd_handle_t`) | Copyable | Borrows an active `HttpServer` or `HttpsServer` handle (`server.view()`). All `register_uri*`, `queue_work`, and `HttpRequest` handlers work identically over HTTP or HTTPS. |
| **`HttpRequest`** | Non-owning view (`httpd_req_t*`) | Copyable | Valid only during URI/error handler execution (or while `AsyncHttpRequest` is alive). |
| **`UriRegistration`** | Move-only RAII guard | Move-only | Returned by `register_uri_scoped()`. Unregisters on drop; becomes a no-op if the server already stopped. |
| **`AsyncHttpRequest`** | Move-only RAII guard | Move-only | Returned by `HttpRequest::begin_async()`. Detaches a request for async completion and re-enables `select()` on `.complete()` or destruction. |

### `HttpServerView` Borrowing for `idf_cpp::prov::HttpdTransport` & Push-OTA
- Middleware such as `idf_cpp::prov::HttpdTransport` (`protocomm_httpd` with `ext_handle_provided = true`) or Push-OTA URI handlers can share an application-owned `HttpServer` or `HttpsServer` via `server.view()`.
- Any URI handlers, error handlers, or `queue_work()` tasks registered through `HttpServerView` are tracked in `idf_cpp::http`'s internal refcounted registry and cleanly reclaimed on `unregister_uri()`, `HttpServer::stop()`, or `HttpsServer::stop()`.

> [!WARNING]
> **Externally C-Owned `httpd_handle_t` Teardown Contract:** When `HttpServerView` wraps an externally C-owned handle (created with raw `httpd_start()` / `httpd_ssl_start()` or obtained via `HttpServer::release()`), raw C stop calls do **not** purge `idf_cpp::http`'s callback registry. Unregister all C++-registered URI/error handlers (or destroy all `UriRegistration` guards) **before** calling raw C `httpd_stop()` / `httpd_ssl_stop()`.

### `HttpsServer` Specifics & Reserved Overrides
1. **TLS Credentials (`idf_cpp::tls` Seam #5):** `HttpsServerConfig` takes `server_cert` (`PemView` or `DerView`), `server_key` (`PemOrDerPrivateKey`, `idf_cpp::sec::PsaKeyView`, or `tls::EcdsaEfuseKeyRef`), and optional `client_ca_cert` (enabling mutual TLS). Note that `esp_https_server` does **not** support encrypted PEM passwords (`PemOrDerPrivateKey::password` is rejected with `Error::not_supported()`).
2. **Port Precedence:** `httpd_ssl_start()` overwrites `config.httpd.server_port` with `config.port_secure` (when `transport_mode == HttpsTransportMode::Ssl`) or `config.port_insecure` (when `HttpsTransportMode::Insecure`).
3. **Reserved Transport Hooks:** When running in `HttpsTransportMode::Ssl`, `esp_https_server` uses `set_recv_override()`, `set_send_override()`, `set_pending_override()`, `sess_set_transport_ctx()`, and `global_transport_ctx()` internally for TLS framing — do **not** call those overrides on an SSL-mode `HttpsServer::view()`.
4. **Performance Note:** Initial TLS session handshake takes ~2 seconds (longer at lower CPU clocks or verbose logging); subsequent requests over persistent keep-alive TLS sockets drop below 100 ms.
5. **TLS Session Lifecycle Callback & Peer Certificate Inspection (`user_cb`):**
   - Pass an `HttpsSessionCallback` (`core::TaskCallback<void(const HttpsSessionView &)>`) to the 2-arg overload `HttpsServer::create(config, std::move(on_session))` to observe `HttpsSessionEvent::{Create, Close, Error}` without touching private `esp_https_server` structs. `HttpsServerConfig` stays copyable so existing `create(const HttpsServerConfig &)` callers remain source-compatible.
   - Because `esp_https_server_user_cb` receives no `httpd_handle_t`, `idf_cpp::http` routes callbacks through an internal 8-slot atomic-dispatch static trampoline pool (`kMaxHttpsSessionCallbackSlots`, lock-free on `esp32`/`esp32s3`). This preserves `HttpsServerConfig::ssl_userdata` untouched on `mbedtls_ssl_config`, handles all `SESS_ERROR` paths (including pre-handshake init failures where `tls->ssl` is cleared), and returns `Error::no_mem()` if all 8 concurrent callback slots are occupied.
   - Passing a non-empty `on_session` with `transport_mode == HttpsTransportMode::Insecure` fails closed with `Error::invalid_arg()` (ESP-IDF never creates an SSL context or invokes `user_cb` in insecure mode).
   - `HttpsSessionView` is valid **only** for the duration of the callback. `peer_cert_der()` and `peer_cert_sha256()` require `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE=y` (`kHttpsKeepPeerCertificateEnabled`) to retain the peer's leaf X.509 certificate post-handshake; when disabled or unavailable (e.g., on `Error` or anonymous sessions), they safely return `std::nullopt` / `Error::not_found()`. `ciphersuite()` returns `std::nullopt` when no ciphersuite was negotiated.
   - Callback storage and trampoline slots outlive all active sessions — including `SESS_CLOSE` callbacks fired synchronously by `httpd_ssl_stop()` during `stop()` or `~HttpsServer()` — and are released strictly after `httpd_ssl_stop()` returns.

### Thread Safety Rules
ESP-IDF's `esp_http_server` / `esp_https_server` APIs are **not generally thread-safe**:
- **Safe from foreign tasks:** `queue_work()`, `sess_trigger_close()`, `ws_send_data()`, and `ws_send_data_async()`.
- **HTTPD task / synchronized setup only:** `register_uri()`, `unregister_uri()`, `register_err_handler()`, and session context accessors should be called during startup before traffic or serialized onto the server task via `queue_work()`.
- **Single-thread teardown:** `stop()` waits until the server task exits before purging callback contexts.

---

## 3. Server Configuration, Request Lifetimes & WebSocket Server

### Stack Headroom (`stack_size`)
- `HttpServerConfig::stack_size` defaults to `4096 B` (`uint16_t` ceiling `1..65535 B`). Increase to **`6144–8192 B`** when serving `idf_cpp::prov` Sec2 (`SRP6a` + `AES-GCM`) handlers.
- `HttpsServerConfig::httpd.stack_size` defaults to **`10240 B`** (matching `HTTPD_SSL_CONFIG_DEFAULT()`) for MbedTLS handshake and certificate parsing headroom.

### Connection Exhaustion & `lru_purge_enable`
- When `lru_purge_enable == false` (default on `HttpServer`), once `max_open_sockets` sessions are open, `listen_fd` is temporarily removed from `select()` until an existing socket times out (`recv_wait_timeout`, default `5 s`) or closes.
- When `lru_purge_enable == true` (default on `HttpsServer`), incoming connections evict the **least recently used** idle session (excluding sockets currently detached in `AsyncHttpRequest`). Call `sess_update_lru_counter(fd)` to protect long-lived sockets (such as WebSockets).

### Interface Binding (`if_name`)
Leave `if_name = std::nullopt` to listen on all interfaces (`INADDR_ANY`). When engaged (`1..IFNAMSIZ - 1` bytes, i.e. `1..15`), `create()` copies the name into a stack `struct ifreq` (`SO_BINDTODEVICE`).

### `HttpRequest` Pointer Retention, CRLF Protection & Purging
1. **Pointer Retention:** `set_status()`, `set_type()`, and `set_hdr()` pass `const char*` pointers to ESP-IDF **without copying**. String literals (`idf_cpp::http::status::kOk`, `idf_cpp::http::content_type::kJson`) are always safe; stack/dynamic buffers MUST remain alive until `send()`, `send_chunk()`, or `send_err()` returns.
2. **CRLF Injection Rejection:** ESP-IDF rejects `\r` or `\n` in `set_status()`, `set_type()`, `set_hdr()`, and `send_custom_err()` with `Error::invalid_arg()`.
3. **Header Purging:** Calling `send()`, `send_chunk()`, or `send_err()` purges parsed incoming request headers. Read any required `get_hdr_value()` / `get_cookie()` fields **before** sending the response.
4. **Socket Keep-Alive vs. Close:** A `UriHandler` returning `idf_cpp::Status{}` keeps the persistent HTTP/1.1 connection open (draining unread request body bytes); returning an error closes the socket immediately.

### Wildcard Routing & WebSocket Server (`CONFIG_HTTPD_WS_SUPPORT=y`)
- Enable `uri_match_wildcard = true` for `*`, `/api/?`, `/api/*`, and `/api/?*` matching.
- For WebSocket endpoints (`CONFIG_HTTPD_WS_SUPPORT=y`): register with `register_ws_uri({.uri = "/ws", .method = HttpMethod::Get, .is_websocket = true}, handler)`. Use **either** one-shot `req.recv_ws_frame(buf)` **or** `req.peek_ws_frame()` followed by **2-arg** `req.recv_ws_frame(info, buf)` / `req.recv_ws_frame_part(info, buf)` (never mix `peek_ws_frame()` with 1-arg `recv_ws_frame(buf)`).

---

## 4. `HttpClient` (`esp_http_client`) Architecture & Workflows

### Lifecycle & Persistent Connections
`HttpClient` is a move-only RAII wrapper (`sizeof == sizeof(void*)`) supporting two execution models:
1. **High-Level `perform()` (One-Shot or Persistent Reuse):**
   - `perform()` opens the connection (or reuses an open persistent socket if the server did not send `Connection: close`), sends request headers + optional `set_post_field()` body, processes redirects/auth, dispatches `HttpClientEvent`s (`OnConnected`, `HeadersSent`, `OnHeader`, `OnStatusCode`, `OnData`, `OnFinish`, `Redirect`, `Disconnected`), and returns `Status{}` when complete.
   - **Non-blocking mode (`is_async = true`):** `perform()` returns `std::unexpected(errc::http_eagain)` (`0x7007`) while TCP/TLS connect or socket I/O would block; retry `perform()` until it returns `Status{}` or a terminal error. (Note: `esp_http_client` async mode supports HTTPS/SSL transport only — plain HTTP returns `Error::invalid_arg()`.)
   - **Carryover Note:** `set_post_field()` persists across `perform()` calls; call `clear_post_field()` before reusing the same `HttpClient` for a subsequent `GET`.
2. **Manual Streaming (`open()` → `write()` / `chunk_write_*()` → `fetch_headers()` → `read()` → `close()`):**
   - Fixed length: `open(total_bytes)` → `write(chunk)` ... → `fetch_headers()` → `read(buf)` ... → `close()`.
   - Read-only stream: `open(0)` → `fetch_headers()` → `read(buf)` ... → `close()`.
   - Chunked request upload (`Transfer-Encoding: chunked`): `open(-1)` → for each chunk: `chunk_write_begin(len)` → `write(chunk)` → `chunk_write_end(is_last)` → `fetch_headers()` → `read(buf)` ... → `close()`.

### Header & Credential Lifecycle Rules
- **Request Headers:** `set_header(key, value)` copies strings internally; `delete_header(key)` or `set_header(key, std::nullopt)` removes a header (returning `Error::not_found()` if absent).
- **Post Field Lifetime:** `set_post_field()` stores a **non-owning pointer**; the caller's payload buffer must stay valid until `perform()` or `request_send()` completes.
- **TLS Credential Lifetimes (`Seam #5`):** `HttpClient::create()` deep-copies `alpn_protocols`, `common_name`, `if_name`, `PemOrDerPrivateKey::password`, and `PsaKeyView` (`esp_key_config_t`), and retains a refcounted `RsaDsDataContext`. Only `ca_cert`, `client_cert`, and `PemOrDerPrivateKey::key` raw byte buffers (`PemView` / `DerView`) must outlive the `HttpClient`.
- **HTTPS Redirect Downgrade Guard:** ESP-IDF v6.1 rejects redirects from `https://` to non-`https://` targets with `errc::http_redirect_downgrade` (`0x700d`) unless `disable_auto_redirect = true` is set and handled manually via `HttpClientEventId::Redirect` + `redirect()`.
- **OTA Interop:** `HttpClient::native_handle()` and `HttpClientView` allow sharing or inspecting `esp_http_client_handle_t` inside `esp_https_ota` `http_client_init_cb` hooks.

---

## 5. `tcp_transport` (`Transport*`) Layer

`idf_cpp::http` exposes typed move-only RAII transports wrapping `esp_transport_handle_t`:
- **`TransportTcp`:** Plain TCP with deep-copied `set_keep_alive()`, `set_interface_name()`, and `set_addr_family()`.
- **`TransportSsl`:** TLS transport using `idf_cpp::tls` Seam #5 types (`CertificateData`, `CrtBundle`, `GlobalCaStore`, `PrivateKeyCredential`, `RsaDsCredential`, `PskCredential`, `TlsVersion`, `DynamicBufferStrategy`, and client session ticket operations).
- **`TransportWs`:** WebSocket client framing layered over a parent `TransportView` (`TransportTcp` or `TransportSsl`). `send_raw()` and `write()` automatically copy read-only payloads to a mutable scratch buffer before XOR masking so Flash `.rodata` spans never cause `StoreProhibited` faults.
- **`TransportSocksProxy`:** SOCKS4 proxy transport layered over a parent `TransportView` (requires `CONFIG_LWIP_IPV4=y`). *(Note: ESP-IDF v6.1 declares `esp_transport_socks_proxy_set_config()` in the C header without a C definition; configure via `TransportSocksProxy::create()`.)*
- **`TransportList`:** Owns transports keyed by URL scheme (`"http"`, `"https"`, `"ws"`, `"wss"`). `list.add("https", std::move(ssl))` transfers both the `esp_transport_handle_t` and its deep-copied auxiliary storage into `TransportList` and returns a `TransportView`.
- **Custom Transport Injection:** Pass `TransportView` into `HttpClientConfig::custom_transport` (requires both `CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS=y` and `CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT=y`); the caller must keep the owning `Transport*` or `TransportList` alive longer than `HttpClient`.

---

## 6. Multi-SoC Matrix (`esp32` / `esp32s2` / `esp32s3`)

| Feature / Property | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Verification Status (`ADR-008`)** | `Compile-verified [S1]` | `Compile-verified [S1]` | `Compile-verified [S1]` | Stage 1A `HttpServer` tested in Wave 1A.2; Stage 1B pending Wave 1B.2 mirror |
| **`kCpuCores` (`core_id` ceiling)** | `2` (`0..1`) | `1` (`0` only) | `2` (`0..1`) | `core_id >= kCpuCores` returns `Error::invalid_arg()` |
| **IPv6 Dual-Stack Listen/Client** | Supported | Supported | Supported | Controlled by `CONFIG_LWIP_IPV6` and `AddrFamily` |
| **RSA DS Peripheral (`RsaDsCredential`)** | Not supported | Supported (`SOC_DIG_SIGN_SUPPORTED`) | Supported (`SOC_DIG_SIGN_SUPPORTED`) | Compile-time gated in `idf_cpp::tls::RsaDsCredential::from()` |
| **WebSocket (`HttpServer` + `TransportWs`)** | Supported | Supported | Supported | Server: `CONFIG_HTTPD_WS_SUPPORT`; Client: `CONFIG_WS_TRANSPORT` |

---

## 7. Complete `sdkconfig` Reference

### A. `CONFIG_HTTPD_*` (`esp_http_server`)

| Option | Default | Trait / Effect on `idf_cpp::http` |
| :--- | :---: | :--- |
| `CONFIG_HTTPD_MAX_REQ_HDR_LEN` | `1024` | `kDefaultMaxReqHdrLen`; default `HttpServerConfig::max_req_hdr_len` (`128..65536`). Overflow returns `431`. |
| `CONFIG_HTTPD_MAX_URI_LEN` | `512` | `kDefaultMaxUriLen`; default `HttpServerConfig::max_uri_len`. Overflow returns `414`. |
| `CONFIG_HTTPD_ERR_RESP_NO_DELAY` | `y` | Enables `TCP_NODELAY` around `send_err()` before socket close. |
| `CONFIG_HTTPD_PURGE_BUF_LEN` | `32` | Stack buffer size used to drain unread request content after a handler returns `Status{}`. |
| `CONFIG_HTTPD_LOG_PURGE_DATA` | `n` | Logs discarded unread request bytes at Debug level. |
| `CONFIG_HTTPD_WS_SUPPORT` | `n` | `kWsSupported`; enables WebSocket handshake, framing APIs, and `register_ws_uri()`. |
| `CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT` | `n` | `kWsPreHandshakeCbSupported`; enables `WsHandshakeCallbacks::pre_handshake`. |
| `CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT` | `n` | `kWsPostHandshakeCbSupported`; enables `WsHandshakeCallbacks::post_handshake`. |
| `CONFIG_HTTPD_QUEUE_WORK_BLOCKING` | `n` | `kQueueWorkBlocking`; `n` = `queue_work()` fails fast (`Error::fail()`) when control mbox is full; `y` = blocks. |
| `CONFIG_HTTPD_ENABLE_EVENTS` | `y` | `kEventsEnabled`; enables `ESP_HTTP_SERVER_EVENT` (`HttpServerEventBase`). |
| `CONFIG_HTTPD_SERVER_EVENT_POST_TIMEOUT` | `2000` | Timeout (ms) for posting `ESP_HTTP_SERVER_EVENT` (`-1` = `portMAX_DELAY`). |
| `CONFIG_LWIP_MAX_SOCKETS` | `10` | Must be `>= max_open_sockets + 3` for every active `HttpServer` / `HttpsServer`. |

### B. `CONFIG_ESP_HTTPS_SERVER_*` (`esp_https_server`)

| Option | Default | Trait / Effect on `idf_cpp::http` |
| :--- | :---: | :--- |
| `CONFIG_ESP_HTTPS_SERVER_ENABLE` | `n` | `kHttpsServerEnabled` (depends on `ESP_TLS_USING_MBEDTLS && MBEDTLS_TLS_SERVER`). |
| `CONFIG_ESP_HTTPS_SERVER_EVENTS` | `y` | `kHttpsServerEventsEnabled`; depends on `CONFIG_ESP_HTTPS_SERVER_ENABLE` (`ESP_TLS_USING_MBEDTLS && MBEDTLS_TLS_SERVER`). Enables `ESP_HTTPS_SERVER_EVENT` (`HttpsServerEventBase`). |
| `CONFIG_ESP_HTTPS_SERVER_EVENT_POST_TIMEOUT` | `2000` | Timeout (ms) for posting `ESP_HTTPS_SERVER_EVENT` (`-1` = `portMAX_DELAY`). |
| `CONFIG_ESP_HTTPS_SERVER_CERT_SELECT_HOOK` | `n` | `kHttpsServerCertSelectHookEnabled`; selects `CONFIG_ESP_TLS_SERVER_CERT_SELECT_HOOK`. |
| `CONFIG_ESP_TLS_SERVER_MIN_AUTH_MODE_OPTIONAL` | `n` | Required when `HttpsServerConfig::client_cert_authmode_optional == true`. |
| `CONFIG_ESP_TLS_SERVER_SESSION_TICKETS` | `n` | Required when `HttpsServerConfig::session_tickets == true`. |
| `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE` | `n` *(auto `y` with TLS 1.3)* | `kHttpsKeepPeerCertificateEnabled` (`tls::caps::kKeepPeerCertificateEnabled`); required for `HttpsSessionView::peer_cert_der()` and `peer_cert_sha256()` post-handshake (~4 KB RAM per active session). |

### C. `CONFIG_ESP_HTTP_CLIENT_*` (`esp_http_client`) & `CONFIG_WS_*` (`tcp_transport`)

| Option | Default | Trait / Effect on `idf_cpp::http` |
| :--- | :---: | :--- |
| `CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS` | `y` | `kClientHttpsSupported`; links `esp-tls` and registers `"https"` transport in `HttpClient`. |
| `CONFIG_ESP_HTTP_CLIENT_ENABLE_BASIC_AUTH` | `n` | `kClientBasicAuthSupported`; enables HTTP Basic authentication challenge handling. |
| `CONFIG_ESP_HTTP_CLIENT_ENABLE_DIGEST_AUTH` | `n` | `kClientDigestAuthSupported`; enables HTTP Digest (MD5/SHA-256) authentication. |
| `CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT` | `n` | `kClientCustomTransportSupported`; requires `CONFIG_ESP_HTTP_CLIENT_ENABLE_HTTPS=y` to take effect in `esp_http_client_init()`, enabling `HttpClientConfig::custom_transport`. |
| `CONFIG_ESP_HTTP_CLIENT_ENABLE_GET_CONTENT_RANGE` | `n` | `kClientContentRangeSupported`; enables `HttpClient::content_range()` (`Content-Range` parsing). |
| `CONFIG_ESP_HTTP_CLIENT_EVENT_POST_TIMEOUT` | `2000` | Timeout (ms) for posting `ESP_HTTP_CLIENT_EVENT` (`-1` = `portMAX_DELAY`). |
| `CONFIG_ESP_HTTP_CLIENT_SAVE_RESPONSE_HEADERS` | `n` | `kClientSaveResponseHeaders`; enables `HttpClient::get_response_header()`. |
| `CONFIG_ESP_HTTP_CLIENT_MAX_SAVED_RESPONSE_HEADERS` | `10` | Max response headers cached per request when `SAVE_RESPONSE_HEADERS=y`. |
| `CONFIG_ESP_HTTP_CLIENT_MAX_RESPONSE_HEADER_SIZE` | `128` | Max key/value byte size for cached response headers (overhead `~= 2 * MAX_SAVED * MAX_SIZE` B). |
| `CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER` | `y` | `kClientStrictHeaderBuffer`; returns `errc::http_header_too_long` if a header exceeds `buffer_size_tx`. |
| `CONFIG_WS_TRANSPORT` | `y` | `kWsTransportSupported`; compiles `TransportWs` WebSocket transport backend. |
| `CONFIG_WS_BUFFER_SIZE` | `1024` | Buffer size used by `TransportWs` for HTTP upgrade request/response headers. |
| `CONFIG_WS_DYNAMIC_BUFFER` | `n` | Frees `TransportWs` upgrade buffer once handshake completes to save heap. |

---

## 8. Idiomatic C++26 Recipes

### 1. Provisioning-Ready HTTP Server (`lru_purge_enable` + Sec2 Stack + Wildcards)
```cpp
#include <array>
#include "idf_cpp/http/http.hpp"

void start_prov_http_server() noexcept {
    auto srv_res = idf_cpp::http::HttpServer::create({
        .server_port = 80,
        .max_open_sockets = 4, // Requires CONFIG_LWIP_MAX_SOCKETS >= 7
        .stack_size = 8192,    // Sec2 SRP6a + handler headroom
        .lru_purge_enable = true,
        .uri_match_wildcard = true,
    });
    if (!srv_res) {
        return;
    }
    auto server = std::move(*srv_res);

    (void)server.register_uri(
        {.uri = "/api/status", .method = idf_cpp::http::HttpMethod::Get},
        [](idf_cpp::http::HttpRequest req) -> idf_cpp::Status {
            std::array<char, 32> qval{};
            (void)req.query_key_value("format", qval);
            IDF_CPP_RETURN_IF_ERROR(req.set_type(idf_cpp::http::content_type::kJson));
            return req.send(R"({"ok":true})");
        });

    // Borrow non-owning handle for external middleware (e.g., idf_cpp::prov::HttpdTransport):
    idf_cpp::http::HttpServerView borrowed = server.view();
    (void)borrowed.queue_work([]() {
        // Executed safely on the httpd task loop
    });
}
```

### 2. HTTPS Server Sharing Stage 1A `HttpRequest` / Push-OTA Handlers
```cpp
#include "idf_cpp/http/http.hpp"

void start_tls_server(idf_cpp::tls::PemView cert, idf_cpp::tls::PemView key) noexcept {
    auto srv_res = idf_cpp::http::HttpsServer::create({
        .httpd = {.max_open_sockets = 4, .stack_size = 10240, .lru_purge_enable = true},
        .transport_mode = idf_cpp::http::HttpsTransportMode::Ssl,
        .server_cert = cert,
        .server_key = idf_cpp::tls::PemOrDerPrivateKey{.key = key},
        .port_secure = 443,
        .tls_version = idf_cpp::tls::TlsVersion::Tls1_2,
    });
    if (!srv_res) {
        return;
    }
    auto server = std::move(*srv_res);

    // Stage 1A HttpServerView URI registration works seamlessly over HTTPS:
    idf_cpp::http::HttpServerView view = server.view();
    (void)view.register_uri(
        {.uri = "/ota", .method = idf_cpp::http::HttpMethod::Post},
        [](idf_cpp::http::HttpRequest req) -> idf_cpp::Status {
            return req.send("OK");
        });
}
```

### 3. mTLS Client Certificate SHA-256 Thumbprint Revocation (`user_cb`)
Requires `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE=y` in `sdkconfig`.
```cpp
#include <array>
#include "idf_cpp/http/http.hpp"

void start_mtls_server(idf_cpp::tls::PemView srv_cert, idf_cpp::tls::PemView srv_key,
                       idf_cpp::tls::PemView client_ca,
                       bool (*is_revoked)(const std::array<std::byte, 32> &) noexcept) noexcept {
    idf_cpp::http::HttpsServerConfig cfg{
        .httpd = {.max_open_sockets = 4, .stack_size = 10240, .lru_purge_enable = true},
        .transport_mode = idf_cpp::http::HttpsTransportMode::Ssl,
        .server_cert = srv_cert,
        .server_key = idf_cpp::tls::PemOrDerPrivateKey{.key = srv_key},
        .client_ca_cert = client_ca,
        .port_secure = 443,
        .client_cert_authmode_optional = false, // Mandatory mTLS
    };

    auto srv_res = idf_cpp::http::HttpsServer::create(
        cfg, [is_revoked](const idf_cpp::http::HttpsSessionView &sess) noexcept {
            if (sess.event() != idf_cpp::http::HttpsSessionEvent::Create) {
                return;
            }
            const auto thumbprint = sess.peer_cert_sha256();
            if (!thumbprint.has_value() || is_revoked(*thumbprint)) {
                // Record FD as unauthorized or close session from app logic via sess.sock_fd().
            }
        });
    if (!srv_res) {
        return;
    }
    auto server = std::move(*srv_res);
    (void)server.stop();
}
```

### 4. HTTPS Client with `CrtBundle` & Event Streaming
```cpp
#include "idf_cpp/http/http.hpp"

idf_cpp::Status fetch_json_https() noexcept {
    auto client_res = idf_cpp::http::HttpClient::create({
        .url = "https://api.example.com/v1/status",
        .method = idf_cpp::http::HttpMethod::Get,
        .timeout = std::chrono::milliseconds{8000},
        .use_crt_bundle = true,
        .event_handler = [](const idf_cpp::http::HttpClientEvent &ev) -> idf_cpp::Status {
            if (ev.id == idf_cpp::http::HttpClientEventId::OnData) {
                // Process ev.data span chunk
            }
            return {};
        },
    });
    if (!client_res) {
        return std::unexpected(client_res.error());
    }
    IDF_CPP_RETURN_IF_ERROR(client_res->set_header("Accept", "application/json"));
    return client_res->perform();
}
```
