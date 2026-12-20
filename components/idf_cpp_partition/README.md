# `idf_cpp_partition`

Type-safe flash partition discovery, bounds-checked read/write/erase, and RAII mmap guards for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_partition^0.3.2"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Header & Key Types

Header: `#include "idf_cpp/storage/partition.hpp"` (namespace `idf_cpp::storage`).

- `Partition` — non-owning handle with bounds-checked `read()`, `write()`, `erase_range()`, `verify_sha256()`, and metadata accessors (`label()`, `address()`, `size()`, `encrypted()`).
- `PartitionIterator` — RAII wrapper over `esp_partition_iterator_t` for discovering partitions by type/subtype/label.
- `MmapGuard` — move-only RAII wrapper over `esp_partition_mmap_handle_t` providing a typed `std::span<const std::byte>` view.

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [Partition API Guide (`docs/api/partition.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/partition.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
