# `idf_cpp_core`

Zero-overhead, `-fno-exceptions -fno-rtti` C++26 core primitives for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_core^0.3.2"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Headers

Umbrella header: `#include "idf_cpp/core/core.hpp"` (namespace `idf_cpp::core`, aliased into `idf_cpp`).

| Header | Contents |
| :--- | :--- |
| `idf_cpp/core/result.hpp` | `Error`, `Result<T>` (`std::expected<T, Error>`), `Status`, `IDF_CPP_RETURN_IF_ERROR` |
| `idf_cpp/core/handle.hpp` | `UniqueHandle<Tag>`, `BorrowedHandle<Tag>`, `TypestateHandle`, `ParentAnchor` / `ChildHandle`, `ScopeExit` |
| `idf_cpp/core/callback_and_isr.hpp` | IRAM-safe non-virtual `IsrCallback`, `IsrYieldToken`, `TaskCallback` |
| `idf_cpp/core/string_and_bytes.hpp` | Null-terminated `zstring_view`, `FixedString<N>`, `MacAddress`, `ByteSpan` helpers |
| `idf_cpp/core/traits_and_units.hpp` | `Flags<E>` bitmask enum wrapper, strong units & numeric traits |
| `idf_cpp/core/dma_and_event_concepts.hpp` | `EventTag`, DMA/cache-alignment concepts |
| `idf_cpp/core/soc_caps.hpp` | Normalized `idf_cpp::soc::caps` compile-time SoC capability queries |
| `idf_cpp/core/log.hpp` | Zero-bloat `idf_cpp::log::{error,warn,info,debug,verbose}` over `esp_log` |
| `idf_cpp/core/log_format.hpp` | Opt-in `std::format` logging helpers (excluded from `core.hpp` by default) |
| `idf_cpp/core/export.hpp` | `IDF_CPP_EXPORT`, version constants (`library_version()`), placement attributes |

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [Core API Guide (`docs/api/core.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/core.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
