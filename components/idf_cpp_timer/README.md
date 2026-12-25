# `idf_cpp_timer`

High-resolution 64-bit microsecond timer and `std::chrono`-compatible `SteadyClock` over ESP-IDF `esp_timer` (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_timer^0.3.3"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Header & Key Types

Header: `#include "idf_cpp/timer/timer.hpp"` (namespace `idf_cpp::timer`).

- `HighResTimer` — move-only RAII wrapper over `esp_timer_handle_t` supporting both task-context callbacks (`TaskCallback`) and IRAM-safe ISR dispatch (`IsrCallback`, when `CONFIG_ESP_TIMER_SUPPORTS_ISR_DISPATCH_METHOD=y`), with `start_once()`, `start_periodic()`, `restart()`, `stop()`, and `reset()`.
- `SteadyClock` & `idf_cpp::timer::now()` — `std::chrono::TrivialClock` backed by `esp_timer_get_time()`.

## Quick Example

```cpp
#include <chrono>
#include "idf_cpp/timer/timer.hpp"

using namespace std::chrono_literals;

idf_cpp::Result<idf_cpp::timer::HighResTimer> make_heartbeat() noexcept {
    auto timer = idf_cpp::timer::HighResTimer::create(
        {.name = "heartbeat"},
        []() noexcept { idf_cpp::log::info("timer", "tick"); });
    IDF_CPP_RETURN_IF_ERROR(timer);
    IDF_CPP_RETURN_IF_ERROR(timer->start_periodic(1s));
    return timer;
}
```

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [Timer API Guide (`docs/api/timer.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/timer.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
