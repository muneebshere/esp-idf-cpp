# `idf_cpp_nimble`

Typestate NimBLE host lifecycle, move-only `os_mbuf` RAII, GAP service, and NVS bond storage for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_nimble^0.3.3"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, `CONFIG_COMPILER_CXX_RTTI=n`, and `CONFIG_BT_NIMBLE_ENABLED=y`.

## Public Headers

Umbrella header: `#include "idf_cpp/bt/nimble/nimble.hpp"` (namespace `idf_cpp::bt::nimble`).

| Header | Contents |
| :--- | :--- |
| `idf_cpp/bt/nimble/host.hpp` | Typestate `HostSession` managing NimBLE init, sync, host task, and clean shutdown |
| `idf_cpp/bt/nimble/mbuf.hpp` | Move-only RAII `UniqueMbuf` over `os_mbuf` chains |
| `idf_cpp/bt/nimble/gap_service.hpp` | GAP device name, appearance, and advertising helpers |
| `idf_cpp/bt/nimble/bond_store.hpp` | `NvsBondStore` for persistent BLE pairing/bond records |
| `idf_cpp/bt/nimble/config.hpp`, `error.hpp` | Typed NimBLE configuration and host/HCI error mapping |

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [NimBLE API Guide (`docs/api/nimble.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/nimble.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
