# `idf_cpp_sec`

Bounded PSA Crypto, zeroizing `SecretBuffer`, hardware entropy/crypto locks, and NVS encryption wrappers for **ESP-IDF v6.1+** (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_sec^0.3.2"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Headers

Umbrella header: `#include "idf_cpp/sec/sec.hpp"` (namespace `idf_cpp::sec`).

| Header | Contents |
| :--- | :--- |
| `idf_cpp/sec/zeroize.hpp` | `secure_zero()`, `SecretBuffer<N>` (zeroizes on drop) |
| `idf_cpp/sec/crypto_ops.hpp` | Bounded PSA Crypto hashing, AEAD, symmetric cipher, and key management |
| `idf_cpp/sec/polyfill.hpp` | Cross-chip PSA `Signer` and `MacEngine` unified abstractions |
| `idf_cpp/sec/entropy_and_locks.hpp` | Hardware RNG (`esp_random` / `esp_fill_random`) and crypto peripheral lock guards |
| `idf_cpp/sec/nvs_sec.hpp` | NVS encryption key configuration and secure scheme wrappers |
| `idf_cpp/sec/error.hpp`, `types.hpp`, `config.hpp` | Security error mapping, strong key/buffer types, and config builders |

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [Security API Guide (`docs/api/sec.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/sec.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
