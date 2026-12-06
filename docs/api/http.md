# `idf_cpp::http` (`idf_cpp_http`) — Self-Contained Developer Reference (Stage 1A)

> **Status & Verification Tiers (`ADR-008`, `ADR-015` Stage 1A):**
> - **Classic `esp32` (`S0`):** `Compile-verified [S1]` via strict `xtensa-esp32-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3` *(pending Leg-3/Leg-4 Wave 1A.2 Unity mirror + QEMU/HIL execution)*.
> - **`esp32s2` / `esp32s3` (`S1`):** `Compile-verified [S1]` via strict `xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3`.
> - **Stage Scope:** Stage 1A delivers the HTTP/WebSocket server slice (`REQUIRES idf_cpp_core esp_http_server`). Stage 1B extends `idf_cpp_http` with `HttpsServer`, `HttpClient`, and `tcp_transport` without breaking Stage 1A APIs.

This guide is **100% self-contained**: it covers ESP-IDF's `esp_http_server` task architecture, socket & stack budgeting, `HttpServerView` external handle borrowing, CRLF & header-lifetime rules, `lru_purge_enable`, WebSocket framing, and `CONFIG_HTTPD_*` tuning so downstream projects never need to consult Espressif's C documentation. Individual method contracts live in [`server.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/server.hpp) and are linked rather than duplicated here.

---

## 1. Component Integration & Header Topology

Require `idf_cpp_http` in your component or application `CMakeLists.txt` and include [`idf_cpp/http/http.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/http.hpp) (or [`idf_cpp/http/server.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/server.hpp)):

```cmake
idf_component_register(
    SRCS "app_main.cpp"
    REQUIRES idf_cpp_http
)
```

| Header | Primary Abstractions | Included by `http.hpp` |
| :--- | :--- | :---: |
| [`server.hpp`](../../components/idf_cpp_http/include/idf_cpp/http/server.hpp) | `HttpServer`, `HttpServerView`, `HttpServerConfig`, `HttpRequest`, `AsyncHttpRequest`, `UriConfig`, `UriRegistration`, `HttpMethod`, `HttpErrorCode`, `WsFrameInfo`, `uri_match_wildcard`, `query_key_value` | Yes (`// IWYU pragma: export`) |

---

## 2. Architecture, Ownership & External Handle Borrowing

### Server Task & Socket Budget
Each `HttpServer` runs a dedicated FreeRTOS task executing a `select()` loop over:
1. One **TCP listening socket** (`server_port`, default `80`).
2. Two **UDP control sockets** (`ctrl_port`, default `32768`, loopback sender/receiver) used for `httpd_stop()` shutdown signals, `queue_work()`, and `AsyncHttpRequest` wakeups.
3. Up to `max_open_sockets` active client session sockets (default `7`).

> [!IMPORTANT]
> **3 Reserved Internal Sockets:** Because the server consumes 3 sockets internally (`listen` + 2 UDP control sockets), `max_open_sockets + 3` **must not exceed `CONFIG_LWIP_MAX_SOCKETS`** (otherwise `HttpServer::create()` fails with `Error::invalid_arg()`). Note also that multiple `HttpServer` instances on the same chip **must use distinct `ctrl_port` values** as well as distinct `server_port` values.

### Ownership Primitives

| Type | Ownership | Copy / Move | Purpose & Lifetime Contract |
| :--- | :--- | :--- | :--- |
| **`HttpServer`** | Move-only RAII (`UniqueHandle`) | Move-only | Starts server in `HttpServer::create()`, calls `httpd_stop()` on `stop()` or destruction, and frees all tracked C++ URI/error/work callbacks. |
| **`HttpServerView`** | Non-owning handle (`httpd_handle_t`) | Copyable | Borrows an active server handle (via `server.view()` or `HttpServerView{raw_handle}`). Default-constructed view is invalid (`is_valid() == false`). |
| **`HttpRequest`** | Non-owning view (`httpd_req_t*`) | Copyable | Valid only during URI/error handler execution (or while `AsyncHttpRequest` is alive). Constructible from `httpd_req_t&` for C interop/testing. |
| **`UriRegistration`** | Move-only RAII guard | Move-only | Returned by `register_uri_scoped()`. Unregisters on drop; safely becomes a no-op if `HttpServer` already stopped or `unregister_uri()` was called. |
| **`AsyncHttpRequest`** | Move-only RAII guard | Move-only | Returned by `HttpRequest::begin_async()`. Detaches a request for asynchronous completion and re-enables `select()` on `.complete()` or destruction. |

### `HttpServerView` Borrowing for `idf_cpp::prov::HttpdTransport`
Middleware such as `idf_cpp::prov::HttpdTransport` (`protocomm_httpd` with `ext_handle_provided = true`) can share an application-owned `HttpServer` rather than spawning a second HTTP server on port 80:

- The application creates and owns `HttpServer`, then passes `server.view()` to `HttpdTransport`.
- Any URI handlers, error handlers, or `queue_work()` tasks registered through `HttpServerView` are tracked in `idf_cpp::http`'s internal refcounted registry and cleanly reclaimed on `unregister_uri()` or `HttpServer::stop()` — zero leaked `TaskCallback` contexts even when the view does not own the server.

> [!WARNING]
> **Externally C-Owned `httpd_handle_t` Teardown Contract:** When `HttpServerView` wraps an externally C-owned handle (created with raw `httpd_start()` or obtained via `HttpServer::release()`), raw C `httpd_stop()` does **not** purge `idf_cpp::http`'s callback registry. All C++ URI and error handlers registered through that `HttpServerView` **MUST** be explicitly unregistered (via `unregister_uri()` / `unregister_err_handler()`, or by destroying all `UriRegistration` guards) **before** calling raw `httpd_stop()`.

### Thread Safety Rules
ESP-IDF's `esp_http_server` APIs are **not generally thread-safe**:
- **Safe from foreign tasks:** `queue_work()`, `sess_trigger_close()`, `ws_send_data()`, and `ws_send_data_async()`.
- **HTTPD task / synchronized setup only:** `register_uri()`, `unregister_uri()`, `register_err_handler()`, and session context accessors should be called during startup before traffic or serialized onto the server task via `queue_work()`.
- **Single-thread handler dispatch:** `HttpServer::stop()` waits until the server task exits (`THREAD_STOPPED`) before purging callback contexts.

---

## 3. Critical Configuration & Lifetime Rules

### Sec2 Stack Headroom & `uint16_t` Ceiling (`HttpServerConfig::stack_size`)
`HttpServerConfig::stack_size` defaults to `4096 B` matching `HTTPD_DEFAULT_CONFIG()`, which suffices for lightweight static/JSON endpoints. Because `esp_http_server`'s internal `osal.h` thread wrapper accepts a `uint16_t` stack size, `stack_size` MUST be in **`1..65535` bytes** (`0` or `> 65535` is rejected by `HttpServer::create()` with `Error::invalid_arg()`). When hosting **`idf_cpp::prov` Security 2 (`SRP6a` + `AES-GCM`)** provisioning handlers or Stage 1B TLS endpoints, **`4096 B` risks stack overflow** — configure **`stack_size = 6144` to `8192`** bytes.

### Connection Exhaustion & `lru_purge_enable`
HTTP clients (especially mobile OS captive-portal probes and browsers) frequently open multiple keep-alive TCP connections without closing them promptly:
- When `lru_purge_enable == false` (default), once `max_open_sockets` sessions are open, `listen_fd` is temporarily removed from `select()` and new clients stall until an existing socket times out (`recv_wait_timeout`, default `5 s`) or closes.
- When `lru_purge_enable == true`, incoming connections when full trigger closure of the **least recently used** idle session (excluding sockets currently detached in an `AsyncHttpRequest`). Enable `lru_purge_enable = true` for SoftAP provisioning and browser-facing UIs; call `sess_update_lru_counter(fd)` to protect long-lived sockets (such as WebSockets) from eviction.

### Interface Binding (`if_name`)
Leave `if_name = std::nullopt` to listen on all interfaces (`INADDR_ANY`). When engaged (e.g., `core::zstring_view{"st1"}` or `"ap1"`), `HttpServer::create()` copies the name into a stack `struct ifreq` (`SO_BINDTODEVICE`) during `httpd_start()`. The caller's string only needs to survive `create()`, and must be `1..IFNAMSIZ - 1` (`1..15`) bytes (`Error::invalid_arg()` otherwise).

### `HttpRequest` Pointer Retention, CRLF Protection & Purging
1. **Pointer Retention:** `set_status()`, `set_type()`, and `set_hdr()` pass `const char*` pointers to ESP-IDF **without copying**. String literals (`idf_cpp::http::status::kOk`, `idf_cpp::http::content_type::kJson`) are always safe; stack/dynamic buffers MUST remain alive until `send()`, `send_chunk()`, or `send_err()` returns.
2. **CRLF Injection Rejection:** ESP-IDF rejects `\r` or `\n` in `set_status()`, `set_type()`, and `set_hdr()` with `Error::invalid_arg()`, and `HttpRequest::send_custom_err()` likewise rejects `\r` or `\n` in `status` with `Error::invalid_arg()`.
3. **Header Purging:** Calling `send()`, `send_chunk()`, or `send_err()` purges parsed incoming request headers (`req_hdrs_count = 0`). Read any required `get_hdr_value()` / `get_cookie()` fields **before** sending the response.
4. **Socket Keep-Alive vs. Close:** A `UriHandler` returning `idf_cpp::Status{}` keeps the persistent HTTP/1.1 connection open (automatically draining any unread request body in `CONFIG_HTTPD_PURGE_BUF_LEN`-byte chunks); returning an error closes the client socket immediately.
5. **Socket Error Mapping:** `recv()`, `raw_send()`, `socket_recv()`, and `socket_send()` map `HTTPD_SOCK_ERR_TIMEOUT` → `Error::timeout()`, `HTTPD_SOCK_ERR_INVALID` → `Error::invalid_arg()`, and `HTTPD_SOCK_ERR_FAIL` → `Error::fail()`. Returning `0` bytes from `recv()` indicates peer close (EOF) or an empty span.

---

## 4. Wildcard Routing & WebSocket Support

### Wildcard Matching (`uri_match_wildcard`)
Enable `HttpServerConfig::uri_match_wildcard = true` (or call `idf_cpp::http::uri_match_wildcard(tmpl, uri)` directly) for trailing wildcard templates:
- `*` matches everything.
- `/api/?` matches `/api` and `/api/` (makes the preceding character optional).
- `/api/*` matches `/api/` and `/api/status`, **not** `/api`.
- `/api/?*` matches `/api`, `/api/`, and `/api/status`, **not** `/apix`.

### WebSocket Server (`CONFIG_HTTPD_WS_SUPPORT=y`)
When `CONFIG_HTTPD_WS_SUPPORT` is enabled (`idf_cpp::http::kWsSupported == true`):
- Register WebSocket endpoints with `register_ws_uri({.uri = "/ws", .method = HttpMethod::Get, .is_websocket = true}, handler)` (optionally passing `WsHandshakeCallbacks` when `CONFIG_HTTPD_WS_{PRE,POST}_HANDSHAKE_CB_SUPPORT=y`; `method` MUST be `HttpMethod::Get` for handshake upgrade).
- Inside the handler, choose **one** of two receive patterns (never mix `peek_ws_frame()` with 1-arg `recv_ws_frame(buf)`):
  1. **One-shot receive:** Call `req.recv_ws_frame(buf)` directly (without calling `peek_ws_frame()` first) into a pre-sized non-empty buffer.
  2. **Peek + receive (recommended for variable-length or empty frames):** Call `req.peek_ws_frame()` (zero-length header probe returning `WsFrameInfo::len` and `type`), followed by **2-arg** `req.recv_ws_frame(info, buf)` (which skips header re-parsing and succeeds immediately when `info.len == 0` even if `buf.empty()`) or `req.recv_ws_frame_part(info, buf)` for chunked reads. Calling 1-arg `recv_ws_frame(buf)` after `peek_ws_frame()` would attempt to re-parse the already-consumed WebSocket header from payload bytes.
- Reply with `req.send_ws_text()` / `req.send_ws_frame()`.
- Outside request handlers, push frames asynchronously via `server.queue_work(...)` + `view.ws_send_frame_async(...)`, or from another task via `server.ws_send_data(...)` / `server.ws_send_data_async(...)` (keeping `payload` alive until `on_complete` fires).

---

## 5. Multi-SoC Matrix (`esp32` / `esp32s2` / `esp32s3`)

| Feature / Property | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Verification Status (`ADR-008`)** | `Compile-verified [S1]` | `Compile-verified [S1]` | `Compile-verified [S1]` | Pending Wave 1A.2 Unity mirror + QEMU/HIL |
| **`kCpuCores` (`core_id` ceiling)** | `2` (`0..1`) | `1` (`0` only) | `2` (`0..1`) | `core_id >= kCpuCores` returns `Error::invalid_arg()` |
| **IPv6 Dual-Stack Listen** | Supported | Supported | Supported | Controlled by `CONFIG_LWIP_IPV6` inside `esp_http_server` |
| **WebSocket SHA-1 Handshake** | Supported | Supported | Supported | Uses PSA SHA-1 + MbedTLS Base64 when `CONFIG_HTTPD_WS_SUPPORT=y` |

---

## 6. Complete `sdkconfig` (`CONFIG_HTTPD_*`) Reference

| Option | Default | Trait / Effect on `idf_cpp::http` |
| :--- | :---: | :--- |
| `CONFIG_HTTPD_MAX_REQ_HDR_LEN` | `1024` | `kDefaultMaxReqHdrLen`; default `HttpServerConfig::max_req_hdr_len` (`128..65536`). Overflow returns `431`. |
| `CONFIG_HTTPD_MAX_URI_LEN` | `512` | `kDefaultMaxUriLen`; default `HttpServerConfig::max_uri_len` and `httpd_req_t::uri` buffer size. Overflow returns `414`. |
| `CONFIG_HTTPD_ERR_RESP_NO_DELAY` | `y` | Enables `TCP_NODELAY` around `send_err()` so error responses flush before socket close. |
| `CONFIG_HTTPD_PURGE_BUF_LEN` | `32` | Stack buffer size used to drain unread request content after a handler returns `Status{}`. |
| `CONFIG_HTTPD_LOG_PURGE_DATA` | `n` | Logs discarded unread request bytes at Debug level. |
| `CONFIG_HTTPD_WS_SUPPORT` | `n` | `kWsSupported`; enables WebSocket handshake, framing APIs, and `register_ws_uri()`. |
| `CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT` | `n` | `kWsPreHandshakeCbSupported`; enables `WsHandshakeCallbacks::pre_handshake` (requires `WS_SUPPORT`). |
| `CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT` | `n` | `kWsPostHandshakeCbSupported`; enables `WsHandshakeCallbacks::post_handshake` (requires `WS_SUPPORT`). |
| `CONFIG_HTTPD_QUEUE_WORK_BLOCKING` | `n` | `kQueueWorkBlocking`; `n` = `queue_work()` fails fast (`Error::fail()`) when control mbox is full; `y` = blocks until slot frees. |
| `CONFIG_HTTPD_ENABLE_EVENTS` | `y` | `kEventsEnabled`; enables `ESP_HTTP_SERVER_EVENT` (`HttpServerEventBase`) dispatch to default event loop. |
| `CONFIG_HTTPD_SERVER_EVENT_POST_TIMEOUT` | `2000` | Timeout (ms) for posting `ESP_HTTP_SERVER_EVENT` (`-1` = `portMAX_DELAY`). |
| `CONFIG_LWIP_MAX_SOCKETS` | `10` | Must be `>= max_open_sockets + 3` for every active `HttpServer`. |

---

## 7. Idiomatic C++26 Recipes

### Provisioning-Ready HTTP Server (`lru_purge_enable` + Sec2 Stack + Wildcards)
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
