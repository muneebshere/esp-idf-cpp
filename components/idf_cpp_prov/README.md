# `idf_cpp_prov`

Modular `protocomm` and Wi-Fi provisioning endpoints (BLE, SoftAP, HTTP, Console) without shadow manager tasks for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_prov^0.3.2"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Headers

Umbrella header: `#include "idf_cpp/prov/prov.hpp"` (namespace `idf_cpp::prov`).

| Header | Contents |
| :--- | :--- |
| `idf_cpp/prov/protocomm.hpp` | Move-only RAII `Protocomm` instance and typed endpoint registration |
| `idf_cpp/prov/ble_transport.hpp` | BLE provisioning transport binding (NimBLE/Bluedroid) |
| `idf_cpp/prov/httpd_transport.hpp` | SoftAP/HTTP server provisioning transport binding |
| `idf_cpp/prov/console_transport.hpp` | Console provisioning transport for local testing |
| `idf_cpp/prov/srp.hpp`, `protobuf.hpp`, `buffer.hpp` | Security 1/2 SRP6a helpers, protobuf codecs, and bounded buffers |
| `idf_cpp/prov/middle_way.hpp`, `config.hpp` | Composable provisioning orchestration without forcing a monolithic manager task |

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [Provisioning API Guide (`docs/api/prov.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/prov.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
