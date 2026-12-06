# `idf_cpp::event` (`idf_cpp_event`) — Self-Contained Developer Reference

> **Status & Verification Tiers (`ADR-008`, `ADR-015` Seam #2):**
> - **Classic `esp32` (`S0`):** `Compile-verified [S1]` via strict `xtensa-esp32-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3` *(pending Leg-3/Leg-4 Wave 1A.2 Unity mirror + HIL/QEMU execution)*.
> - **`esp32s2` / `esp32s3` (`S1`):** `Compile-verified [S1]` via strict `xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3`.
> - **Component Dependencies:** `REQUIRES idf_cpp_core esp_event` (**zero** dependency on `idf_cpp_rtos` — safe for acyclic DAG consumers such as `idf_cpp_netif` and `idf_cpp_wifi`).

This guide is **100% self-contained**: it documents the ESP-IDF `esp_event` execution model, pointer-identity event descriptors, Seam #2 lifetime guarantees, ISR payload limits, Kconfig tuning, and C++26 recipes so application and middleware projects never need to consult Espressif's C documentation. Individual method contracts and error-code deltas live in [`event.hpp`](../../components/idf_cpp_event/include/idf_cpp/event/event.hpp) and are linked rather than duplicated here.

---

## 1. Component Integration & Header Topology

Require `idf_cpp_event` in your component or application `CMakeLists.txt` and include [`idf_cpp/event/event.hpp`](../../components/idf_cpp_event/include/idf_cpp/event/event.hpp):

```cmake
idf_component_register(
    SRCS "app_main.cpp"
    REQUIRES idf_cpp_event
)
```

- **Namespace:** `idf_cpp::event` (uses core vocabulary from [`idf_cpp/core/core.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/core.hpp) such as `idf_cpp::Result`, `idf_cpp::Status`, `idf_cpp::EventTag`, `idf_cpp::TaskCallback`, `idf_cpp::IsrContext`).
- **Deprecated C Header Policy:** Never `#include "esp_event_loop.h"` (emits a `#warning` that breaks `-Werror`); `idf_cpp/event/event.hpp` covers all `esp_event.h` and `esp_event_base.h` functionality.
- **No `idf_cpp_rtos` Coupling:** Timeout conversion from `std::chrono::milliseconds` to FreeRTOS `TickType_t` is performed out-of-line inside [`src/event.cpp`](../../components/idf_cpp_event/src/event.cpp).

---

## 2. Mental Model: Pointer-Identity Events & Descriptors

Every ESP-IDF event is identified by a two-part key `(esp_event_base_t base, int32_t id)`:

1. **Pointer Identity (NOT `strcmp`):** Internally, `esp_event` compares event bases **by pointer address** (`base_node->base == post.base`). Two distinct `const char*` buffers containing `"WIFI_EVENT"` at different addresses do **not** match.
   - **C++26 Events (`idf_cpp::EventTag`):** Use `idf_cpp::EventTag<"MY_BASE", 1, MyPayload>` (from `idf_cpp/core/dma_and_event_concepts.hpp`). It stores the string inside `inline constexpr EventBaseStorage<"MY_BASE">::kValue`, guaranteeing identical `const char*` pointer identity across all IDs, payloads, and translation units.
   - **Existing ESP-IDF C Bases (`ESP_EVENT_DECLARE_BASE`):** Wrap legacy `extern esp_event_base_t const WIFI_EVENT` symbols in a tiny descriptor satisfying `idf_cpp::EventDescriptor` (for typed events) or `idf_cpp::event::EventBaseDescriptor` (for base-wide wildcard subscriptions):

```cpp
// Bridging an ESP-IDF C event base (e.g., WIFI_EVENT) without losing pointer identity:
struct WifiBase {
    static esp_event_base_t base() noexcept { return WIFI_EVENT; }
};

struct WifiStaConnectedEvent {
    using Payload = wifi_event_sta_connected_t;
    static constexpr int32_t kId = WIFI_EVENT_STA_CONNECTED;
    static esp_event_base_t base() noexcept { return WIFI_EVENT; }
};
```

2. **Compile-Time Wildcard Safety:** ESP-IDF supports three registration scopes and **rejects** `(ESP_EVENT_ANY_BASE, specific_id)`:
   - **Specific event:** `subscribe<E>(...)` (`requires E::kId != ESP_EVENT_ANY_ID`).
   - **All IDs of one base:** `subscribe_base<B>(...)` (hardcodes `ESP_EVENT_ANY_ID`; callback receives `(int32_t id, const void* data)`).
   - **All events on the loop:** `subscribe_any(...)` (hardcodes `ESP_EVENT_ANY_BASE, ESP_EVENT_ANY_ID`; callback receives `(esp_event_base_t base, int32_t id, const void* data)`).
   - `(ESP_EVENT_ANY_BASE, specific_id)` has no overload and is **unrepresentable at compile time**.
   - Note: Wildcard handlers (`subscribe_base`, `subscribe_any`) pass `const void*` rather than `std::span<const std::byte>` because `esp_event` C handlers do not receive payload byte lengths.

3. **Dispatch Order:** Within a single registering task, handlers matching an event execute in registration order (loop-wide `subscribe_any` handlers, base-wide `subscribe_base` handlers, and specific-ID `subscribe<E>` handlers). If multiple tasks register concurrently, execution order follows whichever task acquires the internal recursive loop mutex first.

---

## 3. Seam #2 Ownership, Lifetimes & Self-Unregister Safety

| Type | Ownership | Copy / Move | Purpose & Lifetime Contract |
| :--- | :--- | :--- | :--- |
| **`EventLoop`** | Owns C loop + heap-pinned `ParentAnchor<EventLoopTag>` | Move-only | User-created event loop. `close()` fails with `Error::invalid_state()` if subscriptions exist; `~EventLoop()` asserts `!has_active_subscriptions()`. |
| **`EventLoopView`** | Non-owning view (`handle_` + `anchor_`) | Copyable | **Seam #2 cross-domain handle.** Default-constructed `EventLoopView{}` is **invalid** (`is_valid() == false`), distinct from `DefaultEventLoop::view()`. |
| **`EventSubscription`** | Owns `ChildHandle` + refcounted `CallbackBox` | Move-only | Unregisters on `.reset()` or destruction. Deliberately omits `.release()` so child count cannot leak. |
| **`DefaultEventLoop`** | Process-wide singleton | Non-instantiable | Static `create()`, `ensure_created()`, `destroy()`, `view()`, `active_subscriptions()`. `destroy()` rejects active subscriptions with `Error::invalid_state()`. |
| **`ScopedDefaultEventLoop`** | RAII owner of default loop | Move-only | Calls `DefaultEventLoop::create()` / `destroy()`. Asserts no active subscriptions on automatic destruction; call `close()` or `release()` as needed. |

### Why Self-Unregistering Handlers Are 100% UAF-Safe
In ESP-IDF C, a handler is allowed to unregister **itself** during dispatch (calling other register/unregister operations on the same loop from inside a handler is discouraged/re-entrant). `EventSubscription` guarantees zero use-after-free (UAF) even when a callback calls `sub.reset()` or destroys the `EventSubscription` holding its own `TaskCallback`:

1. `EventSubscription` allocates a refcounted `CallbackBox` (`refs = 1`) via `new (std::nothrow)` (`Error::no_mem()` on OOM).
2. During dispatch, the C trampoline performs `refs.fetch_add(1)` (`refs -> 2`), invokes `TaskCallback`, and then calls `release_ref()` (`delete`s only when `refs` hits `0`).
3. Calling `EventSubscription::reset()` (or `~EventSubscription()`):
   - **Step 1:** Calls `esp_event_handler_instance_unregister[_with]` **first** (under `esp_event`'s recursive loop mutex, blocking any concurrent task until dispatch exits, or marking `unregistered = true` + queuing cleanup if called from inside the active handler).
   - **Step 2:** Drops `CallbackBox` `refs` (`2 -> 1` during self-unregister, `1 -> 0` externally).
   - **Step 3:** Decrements `ParentAnchor<EventLoopTag>`.
4. When the self-unregistering callback returns to the trampoline, `release_ref()` drops `refs` `1 -> 0` and frees `CallbackBox` safely **after** the callback stack frame has exited.

---

## 4. Payload Lifecycle, Alignment & ISR Posting Rules

### Task-Context `post<E>(...)`
- **Timeout Semantics:** Defaults to `kWaitForever` (`std::chrono::milliseconds::max()`, mapped to `portMAX_DELAY`). Values `<= 0 ms` map to `0` ticks (non-blocking). Positive finite durations use `uint64_t` ceiling tick math clamped to `portMAX_DELAY - 1` so large finite timeouts never silently turn into infinite waits.
- **Posting from the Loop's Own Task:** Internally, `esp_event_post_to` detects when the caller is the loop's own running task and forces `ticks_to_wait = 0` to prevent self-deadlock on a full queue, returning `Error::timeout()` immediately if full.
- **Data Copying & Alignment:** `esp_event` copies payload bytes before `post` returns (into inline `esp_event_post_data_t::val` when `<= kMaxIsrPayloadSize`, or a heap buffer when larger or when `CONFIG_ESP_EVENT_POST_FROM_ISR=n`). Because `esp_event_post_data_t::val` only has 4-byte (`void*`) alignment on Xtensa, `idf_cpp::event`'s typed trampoline null-checks `event_data` and `std::memcpy`s into aligned stack `Payload` storage before invoking `TaskCallback<void(const Payload&)>` — eliminating misaligned load UB when `kMaxIsrPayloadSize >= 8` and `alignof(Payload) > 4`.

### ISR-Context `post_from_isr<E>(core::IsrContext, ...)`
Available only when `kSupportsIsrPost == true` (`CONFIG_ESP_EVENT_POST_FROM_ISR=y`):

- **Zero Heap Allocation in ISR:** `requires` constrains non-void payloads at compile time to **`sizeof(Payload) <= kMaxIsrPayloadSize`** (`CONFIG_ESP_EVENT_POST_FROM_ISR_SIZE`, default `4 B`, configurable up to `256 B`). Oversized payloads fail compilation rather than hitting runtime `ESP_ERR_INVALID_ARG`.
- **Queue-Full Error Code Difference:** Unlike task `post()` (which returns **`Error::timeout()`**), `esp_event_isr_post[_to]` returns **`Error::fail()` (`ESP_FAIL`)** when the queue is full!
- **Context Yield:** Passes a local `BaseType_t woken` to `esp_event_isr_post[_to]` and calls `ctx.request_yield()` when `woken != pdFALSE`.
- **IRAM / Flash-Cache Safety:** When `kIsrPostInIram == true` (`CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR=y`), `EventLoopView::post_from_isr` (`IDF_CPP_FORCE_INLINE`) and its out-of-line `post_from_isr_raw` backend (`IDF_CPP_IRAM_ATTR`) plus `esp_event_isr_post[_to]` reside in IRAM and make zero Flash calls. Ensure `E::base()` returns a DRAM or non-Flash-dependent pointer if posting from an `ESP_INTR_FLAG_IRAM` handler while Flash cache is disabled on S0/S1 (string literals in `EventBaseStorage` live in `.rodata` unless Flash cache is active — only post from cache-disabled IRAM ISRs if the loop/base pointer itself is safe or cache is enabled).

---

## 5. Taskless Loops vs. Dedicated-Task Loops

- **Dedicated Task (Default):** Leave `EventLoopConfig::task_name` engaged (default `"evt_loop"`, priority `5`, stack `3072 B`, `task_core_id = std::nullopt` → `tskNO_AFFINITY`). `esp_event` spawns a FreeRTOS task that continuously calls `esp_event_loop_run(..., portMAX_DELAY)`.
- **Taskless Loop (`task_name = std::nullopt`):** No FreeRTOS task or stack is allocated. Drive dispatch explicitly from an application task via `loop.run(duration)`. Note that `esp_event_loop_run` returns `Status{}` (`ESP_OK`) when `duration` expires normally — normal timeout is **not** `Error::timeout()`. Do not call `run()` on a loop that already has a dedicated task.

---

## 6. Multi-SoC Matrix (`esp32` / `esp32s2` / `esp32s3`)

| Feature / Property | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Verification Status (`ADR-008`)** | `Compile-verified [S1]` | `Compile-verified [S1]` | `Compile-verified [S1]` | Pending Wave 1A.2 Unity mirror & S0 HIL/QEMU |
| **`kCpuCores` (`task_core_id` ceiling)** | `2` (`0..1`) | `1` (`0` only) | `2` (`0..1`) | `task_core_id >= kCpuCores` returns `Error::invalid_arg()` |
| **IRAM ISR Post (`kIsrPostInIram`)** | Supported | Supported | Supported | Required on `esp32`/`esp32s2` (no `SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND`), and on `esp32s3` when `CONFIG_SPI_FLASH_AUTO_SUSPEND=n` |
| **PSRAM Event Loop (`CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM`)** | Optional (if SPIRAM) | Optional (if SPIRAM) | Optional (if SPIRAM) | Queue stays in internal RAM whenever `CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR=y` |

---

## 7. Complete `sdkconfig` (`CONFIG_*`) Reference

| Option | Default | Trait / Effect on `idf_cpp::event` |
| :--- | :---: | :--- |
| `CONFIG_ESP_EVENT_POST_FROM_ISR` | `y` | `kSupportsIsrPost`; enables `post_from_isr<E>()` and inline queue payload storage |
| `CONFIG_ESP_EVENT_POST_FROM_ISR_SIZE` | `4` (`4..256`) | `kMaxIsrPayloadSize`; compile-time ceiling for `post_from_isr<E>()` payloads and task-post inline optimization |
| `CONFIG_ESP_EVENT_POST_FROM_IRAM_ISR` | `y` | `kIsrPostInIram`; places `esp_event_isr_post[_to]` (`linker.lf`), `post_from_isr_raw` (`IDF_CPP_IRAM_ATTR`), and loop queue in internal RAM |
| `CONFIG_ESP_EVENT_LOOP_PROFILING` | `n` | `kProfilingEnabled`; activates per-loop/handler runtime stats for `idf_cpp::event::dump()` (`no-op` when `n`) |
| `CONFIG_ESP_EVENT_LOOP_IN_EXT_RAM` | `n` | Places loop structs/tasks in PSRAM (requires `SPIRAM` & `FREERTOS_TASK_CREATE_ALLOW_EXT_MEM`; queue remains internal if IRAM ISR post is enabled) |
| `CONFIG_ESP_SYSTEM_EVENT_QUEUE_SIZE` | `32` | Queue depth used by `DefaultEventLoop::create()` / `ensure_created()` |
| `CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE` | `2304` | Base stack size for `DefaultEventLoop` (`"sys_evt"` task; `esp_task.h` adds `+512` unless nano formatting, and `+2048` if `CONFIG_LWIP_TCPIP_CORE_LOCKING`) |

---

## 8. Idiomatic C++26 Recipes

### Typed User Loop + Self-Unregistering Subscription
```cpp
#include "idf_cpp/event/event.hpp"

using SensorReady = idf_cpp::EventTag<"SENSOR", 1, int32_t>;

void run_sensor_demo() noexcept {
    auto loop_res = idf_cpp::event::EventLoop::create({
        .queue_size = 16,
        .task_name = idf_cpp::zstring_view{"sensor_evt"},
        .task_priority = 5,
        .task_stack_size = 3072,
        .task_core_id = std::nullopt,
    });
    if (!loop_res) {
        return;
    }
    auto loop = std::move(*loop_res);

    idf_cpp::event::EventSubscription sub;
    if (auto s = loop.subscribe<SensorReady>([&sub](const int32_t &sample) {
            (void)sample;
            sub.reset(); // 100% UAF-safe self-unregister during dispatch
        })) {
        sub = std::move(*s);
    }

    (void)loop.post<SensorReady>(42);
    sub.reset();
    (void)loop.close(); // Checked teardown; fails with invalid_state() if subscriptions remain
}
```

### Default Event Loop + Seam #2 `EventLoopView` + ISR Posting
```cpp
#include "idf_cpp/event/event.hpp"

using TickEvent = idf_cpp::EventTag<"TICK", 1>; // void payload

void init_system_events() noexcept {
    if (auto scoped = idf_cpp::event::ScopedDefaultEventLoop::create()) {
        idf_cpp::event::EventLoopView view = scoped->view(); // Seam #2 non-owning handle
        auto sub = view.subscribe<TickEvent>([]() { /* handle tick */ });
        // Pass `view` across component boundaries (e.g., Wi-Fi / Netif)
        (void)sub;
        scoped->release(); // Keep default loop alive for application lifetime
    }
}

void IDF_CPP_IRAM_ATTR timer_isr(idf_cpp::IsrYieldToken &token) noexcept {
    if constexpr (idf_cpp::event::kSupportsIsrPost) {
        idf_cpp::IsrContext ctx{token};
        if (auto st = idf_cpp::event::DefaultEventLoop::view().post_from_isr<TickEvent>(ctx); !st) {
            // Queue full yields Error::fail() (not Error::timeout())
        }
    }
}
```
