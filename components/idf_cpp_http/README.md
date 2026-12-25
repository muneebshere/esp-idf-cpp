# `idf_cpp_http`

RAII HTTP/HTTPS server, HTTP client, and TCP/SSL/WebSocket/SOCKS transports for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_http^0.3.3"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Headers

Umbrella header: `#include "idf_cpp/http/http.hpp"` (namespace `idf_cpp::http`).

| Header | Contents |
| :--- | :--- |
| `idf_cpp/http/server.hpp` | Move-only RAII `HttpServer`, request/response wrappers, scoped URI handlers |
| `idf_cpp/http/https_server.hpp` | `HttpsServer`, `HttpsSessionView` (`user_cb`, peer cert DER/SHA-256, ciphersuite) over `esp_https_server` (`CONFIG_ESP_HTTPS_SERVER_ENABLE=y`) |
| `idf_cpp/http/client.hpp` | Move-only RAII `HttpClient`, streaming/buffered requests, header & status helpers |
| `idf_cpp/http/transport.hpp` | `esp_transport` RAII wrappers for TCP, SSL/TLS, WebSocket, and SOCKS transports |

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [HTTP API Guide (`docs/api/http.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/http.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
