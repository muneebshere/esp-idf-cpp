# `idf_cpp_tls`

RAII TLS client/server sessions, certificate bundles, key validation, and app image verification over ESP-IDF `esp-tls` / `mbedtls` (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_tls^0.3.3"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Headers

Umbrella header: `#include "idf_cpp/tls/tls.hpp"` (namespace `idf_cpp::tls`).

| Header | Contents |
| :--- | :--- |
| `idf_cpp/tls/session.hpp` | Move-only RAII `TlsClientSession` and `TlsServerSession` |
| `idf_cpp/tls/credentials.hpp` | `CrtBundle`, PEM/DER certificate and private-key credential views |
| `idf_cpp/tls/config.hpp` | Strongly-typed TLS client/server configuration structs |
| `idf_cpp/tls/image_verify.hpp` | Firmware/app image signature verification wrappers |
| `idf_cpp/tls/crypto.hpp`, `custom_stack.hpp`, `error.hpp` | TLS crypto helpers, custom stack hooks, and typed TLS error reporting |

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [TLS API Guide (`docs/api/tls.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/tls.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
