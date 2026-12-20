# `idf_cpp_event`

Typed, use-after-free-safe C++26 wrappers over ESP-IDF `esp_event` loops and subscriptions (part of [`esp-idf-cpp`](https://github.com/muneebshere/esp-idf-cpp)).

## Installation

```bash
idf.py add-dependency "muneebshere/idf_cpp_event^0.3.2"
```

Requires ESP-IDF `v6.1+`, `-std=gnu++26`, `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, and `CONFIG_COMPILER_CXX_RTTI=n`.

## Public Header & Key Types

Header: `#include "idf_cpp/event/event.hpp"` (namespace `idf_cpp::event`).

- `EventLoop` — move-only RAII custom `esp_event_loop_handle_t` with `create()`, `view()`, `subscribe<Tag>()`, `post<Tag>()`, and `close()`.
- `DefaultEventLoop` — typed facade over the ESP-IDF default system event loop.
- `EventSubscription` — scoped handler registration that safely supports self-unregistration and deterministic teardown.
- Compile-time payload binding via `idf_cpp::EventTag<Base, Id, Payload>`.

## Quick Example

```cpp
#include "idf_cpp/event/event.hpp"

struct Tick { std::uint32_t seq{}; };
using TickEvent = idf_cpp::EventTag<"APP", 1, Tick>;

idf_cpp::Status example() noexcept {
    auto loop = idf_cpp::event::EventLoop::create({.queue_size = 8, .task_name = "app_evt"});
    IDF_CPP_RETURN_IF_ERROR(loop);

    auto sub = loop->subscribe<TickEvent>([](const Tick &t) noexcept {
        idf_cpp::log::info("evt", "tick %u", static_cast<unsigned>(t.seq));
    });
    IDF_CPP_RETURN_IF_ERROR(sub);
    return loop->post<TickEvent>(Tick{.seq = 1});
}
```

## Targets & Verification

- **`esp32`:** `HIL-verified` (physical hardware) · `QEMU-verified`
- **`esp32s2`, `esp32s3`:** `Compile-verified` (`-std=gnu++26 -Wall -Wextra -Werror`)

## Documentation & Links

- [Event API Guide (`docs/api/event.md`)](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/api/event.md)
- [`esp-idf-cpp` Repository](https://github.com/muneebshere/esp-idf-cpp) · [Roadmap](https://github.com/muneebshere/esp-idf-cpp/blob/main/docs/ROADMAP.md) · [MIT License](https://github.com/muneebshere/esp-idf-cpp/blob/main/LICENSE)
