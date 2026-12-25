# `idf_cpp_ota`

Pull HTTPS OTA, zero-pre-erase push OTA, dual-slot rollback, and image metadata wrappers for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_ota^0.3.3"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Headers

Umbrella header: `#include "idf_cpp/ota/ota.hpp"` (namespace `idf_cpp::ota`).

| Header | Contents |
| :--- | :--- |
| `idf_cpp/ota/https_ota.hpp` | Move-only `HttpsOtaClient` for pull-based HTTPS firmware updates |
| `idf_cpp/ota/push_ota.hpp`, `session.hpp` | `OtaUpdateSession` and push-based streaming OTA helpers |
| `idf_cpp/ota/boot.hpp` | `BootPartitionInfo`, dual-slot boot selection, and anti-rollback validation |
| `idf_cpp/ota/description.hpp` | `running_app_description()` and `esp_app_desc_t` inspection |
| `idf_cpp/ota/events.hpp`, `config.hpp`, `error.hpp` | Typed OTA event tags, configs, and error codes |

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [OTA API Guide (`docs/api/ota.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/ota.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
