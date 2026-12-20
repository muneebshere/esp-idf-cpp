# `core_timer_events` Example

Minimal ESP-IDF v6.1+ C++26 example demonstrating `idf_cpp_core`, `idf_cpp_event`, and `idf_cpp_timer`:

- Non-throwing `idf_cpp::Status` / `IDF_CPP_RETURN_IF_ERROR` error handling (`-fno-exceptions -fno-rtti`)
- Typed `EventTag<"APP_EVT", 1, TickPayload>` with `EventLoop` and scoped `EventSubscription`
- Move-only RAII `HighResTimer` posting periodic events and cleanly tearing down in deterministic order

## Build

```bash
idf.py set-target esp32
idf.py build
```
