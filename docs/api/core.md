# `idf_cpp::core` (`idf_cpp_core`) — Self-Contained Developer Reference

> **Status & Verification Tiers (`ADR-008`):**
> - **Classic `esp32` (`S0`):** `HIL-verified [S0]` (`18 Tests 0 Failures 0 Ignored` on physical `ESP32-D0WD-V3`) & `QEMU-verified` (`18/18`).
> - **`esp32s2` / `esp32s3` (`S1`):** `Compile-verified [S1]` (strict `xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` + `esp-clangd 21.1.3`) & `QEMU-verified` (`esp32s3` `15/15` non-vprintf tests).
> - **Linked Static Footprint (`libidf_cpp_core.a`):** `723 B` total (`715 B` Flash `.text`, `8 B` `.rodata`, `0 B` DRAM `.data`/`.bss`, `0 B` IRAM).

This guide is **self-contained**: it covers all foundational ESP-IDF concepts (`esp_err`, `esp_attr` placement, SoC capability normalization, `esp_log` v2/v1 architecture, IRAM/Flash-cache hazards, and Kconfig tuning) alongside the `idf_cpp::core` C++26 primitives so application projects never need to consult Espressif's C documentation for core functionality. Individual method contracts live in the header files (`include/idf_cpp/core/*.hpp`) and are linked rather than duplicated here.

---

## 1. Component Integration & Header Topology

Add `components` via `EXTRA_COMPONENT_DIRS` in your project root `CMakeLists.txt`, and require either `idf_cpp_core` (just Core) or `idf_cpp` (the umbrella component re-exporting all enabled domain libraries):

```cmake
# Application CMakeLists.txt
idf_component_register(
    SRCS "app_main.cpp"
    REQUIRES idf_cpp_core
)
```

Include either [`idf_cpp/idf_cpp.hpp`](../../components/idf_cpp/include/idf_cpp/idf_cpp.hpp), [`idf_cpp/core/core.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/core.hpp), or individual leaf headers. Core primitives live in `namespace idf_cpp::core` and are re-exported into `namespace idf_cpp` (e.g., `idf_cpp::Error`, `idf_cpp::Result<T>`, `idf_cpp::UniqueHandle`).

| Header | Primary Abstractions | Included by `core.hpp` / `idf.hpp` |
| :--- | :--- | :---: |
| [`export.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/export.hpp) | `IDF_CPP_EXPORT`, `Version`, `VerificationTier`, memory/IRAM placement macros | Yes |
| [`soc_caps.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/soc_caps.hpp) | Normalized `idf_cpp::soc::caps` (`idf_cpp::caps`) traits & `Has*` concepts | Yes |
| [`result.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/result.hpp) | `Error`, `errc::*`, `Result<T>`, `Status`, `IDF_CPP_RETURN_IF_ERROR*` | Yes |
| [`traits_and_units.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/traits_and_units.hpp) | `Flags<E>`, `BitmaskEnum`, `StrongValue`, 10 strong units, `ScopeExit` | Yes |
| [`string_and_bytes.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/string_and_bytes.hpp) | `FixedString<N>`, `zstring_view`, `MacAddress` | Yes |
| [`handle.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/handle.hpp) | `HandleTraits`, `UniqueHandle`, `BorrowedHandle`, `TypestateHandle`, `ParentAnchor`, `ChildHandle` | Yes |
| [`callback_and_isr.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/callback_and_isr.hpp) | `FunctionRef`, `TaskCallback`, `IsrYieldToken`, `IsrContext`, `IsrCallback` | Yes |
| [`dma_and_event_concepts.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/dma_and_event_concepts.hpp) | `DmaSafePayload`, `CacheAlignedBuffer`, `AsyncTransferHandle`, `EventDescriptor`, `EventTag` | Yes |
| [`log.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/log.hpp) | `Level`, `LogConfig`, `error`/`warn`/`info`/`debug`/`verbose`, `Logger<Tag>`, `constrained_log`, buffer dumps, `ScopedVprintfRedirect`, timestamps | Yes |
| [`log_format.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/log_format.hpp) | `idf_cpp::log::fmt::*` (`std::format_to_n` + `FormatLogger<Tag>`) | **NO (Opt-in only)** |

> [!WARNING]
> Including [`idf_cpp/core/log_format.hpp`](../../components/idf_cpp_core/include/idf_cpp/core/log_format.hpp) pulls libstdc++ `<format>` (Unicode 16, Ryu float tables, `std::locale`), adding **~37.8 KB per TU object** and **~350 KB (~342 KB) linked Flash** on Xtensa GCC 15.2.0 (`-Os`). Keep it strictly opt-in for specific translation units.

---

## 2. Error Model (`idf_cpp/core/result.hpp`)

ESP-IDF C APIs signal success with `ESP_OK` (`0`), generic failure with `ESP_FAIL` (`-1`), and specific failures with positive subsystem codes (`0x101+`) defined in `esp_err_t`. `idf_cpp::core` enforces non-throwing propagation (`-fno-exceptions -fno-rtti`):

- **`Error` omits `operator bool()` deliberately:** In C (`if (err)`) and `std::error_code`, truthy means *error*; in `std::expected`, truthy means *success*. `Error` prevents polarity bugs by forcing explicit `err.is_ok()` / `err.is_error()`, while `Result<T>` (`std::expected<T, Error>`) and `Status` (`std::expected<void, Error>`) use `has_value()` / `operator bool()` where truthy means *success*.
- **Never call `.value()` on `Result<T>` / `Status`:** Under `-fno-exceptions`, `std::expected::value()` still compiles and emits a direct `callx8 abort()` on error. Always guard with `if (!res)` / `if (res.has_value())`, dereference `*res`, inspect `res.error()`, or chain `.and_then()`, `.transform()`, `.or_else()`, `.transform_error()`.
- **Propagation macros & C FFI bridging:**
  - `make_status(esp_err_t)` / `to_result(esp_err_t, val)` wrap C return codes.
  - `IDF_CPP_RETURN_IF_ERROR(expr)`, `IDF_CPP_RETURN_IF_ESP_ERR(expr)`, and `IDF_CPP_RETURN_IF_ERROR_CLEANUP(expr, ...)` use statement-expression-free `auto&&` binding so move-only `Result<UniqueHandle<...>>` values propagate cleanly without copying.
  - `error_name()` wraps `esp_err_to_name()` (requires `CONFIG_ESP_ERR_TO_NAME_LOOKUP=y` for full human names; otherwise returns `"UNKNOWN"` / generic format), and `error_name_to_buf()` wraps `esp_err_to_name_r()` safely with empty-span checks and `strnlen`.

```cpp
idf_cpp::Result<int> compute(esp_err_t raw_rc) noexcept {
    IDF_CPP_RETURN_IF_ESP_ERR(raw_rc);
    return 42;
}
```

---

## 3. Resource Ownership, Typestate FSMs & Parent–Child Lifetimes (`idf_cpp/core/handle.hpp`)

Manual `*_init()` / `*_del()` and `create`/`enable`/`disable`/`del` state-machine sequences are primary sources of hardware leaks in ESP-IDF firmware:

1. **`UniqueHandle<Traits>` & `BorrowedHandle<Traits>`:**
   - Implement a `HandleTraits` struct (`Pointer`, `static Pointer invalid() noexcept`, `void destroy(Pointer) noexcept`).
   - Empty `Traits` occupy `0 B` via `[[no_unique_address]]` (`sizeof(UniqueHandle<Traits>) == sizeof(Pointer)`).
   - Expose two-phase `static Result<MyDriver> create(...) noexcept` factories rather than partially initialized objects. Pass `handle.borrow()` (`BorrowedHandle`) to observers without transferring ownership.
2. **`TypestateHandle<Traits, StateTag>` (Compile-Time FSM):**
   - Parameterizes handle ownership by `StateTag` (e.g., `CreatedState`, `EnabledState`).
   - `std::move(h).transition<EnabledState>(fn)` consumes `h` **only on success**. If `fn` fails, `*this` remains intact in `StateTag` (`h` stays valid for inspection/cleanup; temporary rvalues destroy themselves automatically).
   - `std::move(h).transition_preserving<EnabledState>(fn)` unconditionally consumes `h` and returns `std::pair{old_handle, Error}` inside `std::unexpected` if `fn` fails.
   - `Traits` may optionally overload `destroy(StateTag{}, Pointer)` to automatically unwind multi-step state (e.g., `disable()` then `del()`) when destroyed mid-lifecycle.
3. **`ParentAnchor<ParentTag>` & `ChildHandle<Traits, ParentTag>` (Bus–Device Lifetimes):**
   - Embed a pinned (non-copyable, non-movable) `ParentAnchor<BusTag>` inside bus/controller objects (I2C master, SPI bus, GPIO controller).
   - Device handles hold `ChildHandle<DevTraits, BusTag>`, incrementing/decrementing the anchor's atomic reference count (`memory_order_acq_rel` / `acquire`). `ChildHandle::reset()` destroys the hardware child handle **before** decrementing `active_children()`, and move operations transfer the anchor pointer directly with zero transient `0`-count windows across CPU cores.

---

## 4. Bitmasks, Strong Units, Scope Guards & Null-Safe Strings

- **`Flags<E>` (`idf_cpp/core/traits_and_units.hpp`):** Opt unsigned enum classes into bitmask operators by specializing `template <> inline constexpr bool idf_cpp::core::enable_bitmask_operators<MyEnum> = true;`. All `|`, `&`, `^`, `~` operations return `Flags<E>` (never out-of-range raw enum values).
- **Strong Units & `<chrono>`:** Use canonical units (`Hz`, `KHz`, `MHz`, `Baud`, `Bytes`, `GpioPin`, `Millivolts`, `Microvolts`, `Percent`, `DecibelMilliwatts`) to prevent pin-number / frequency / voltage mixups at compile time (`GpioPin` disallows arithmetic; `GpioPin::nc()` equals `-1` matching `GPIO_NUM_NC`). Use `std::chrono` for timeouts and durations.
- **`ScopeExit<F>` (`make_scope_exit`):** Move-only `noexcept` RAII cleanup guard with `.release()` dismissal on commit.
- **`FixedString<N>` & `zstring_view` (`idf_cpp/core/string_and_bytes.hpp`):**
  - `zstring_view` guarantees trailing `'\0'` before any C FFI `.c_str()` call: constructs via `consteval` string literals (rejects uninitialized `char buf[N]` arrays), `FixedString<N>`, `std::string`-like types, or explicit `from_c_str()` / `try_from_c_str()`. Construction from `std::string_view`, `nullptr`, or `char (&)[N]` is deleted at compile time.
- **`MacAddress` (`idf_cpp/core/string_and_bytes.hpp`):** 6-byte trivially copyable IEEE 802 MAC address using integer `<charconv>` (`parse()`, `to_fixed_string()`, `format_to()`) with `0 B` `<format>` overhead.

---

## 5. Execution Contexts, Memory Placement & IRAM/ISR Safety (`export.hpp`, `callback_and_isr.hpp`)

### Why Classic ESP32 Requires Strict IRAM Discipline
On ESP32 (`S0`), accessing SPI Flash (NVS writes, OTA updates, `spi_flash_*`) **disables the Flash cache** (Classic ESP32 lacks `SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND`). During cache-disabled windows and `ESP_INTR_FLAG_IRAM` interrupts:
1. Code executed **must** reside in Internal SRAM (`IDF_CPP_IRAM_ATTR`), not Flash `.text`.
2. Constant data read by that code (logs, lookup tables, jump tables) **must** reside in DRAM (`IDF_CPP_DRAM_ATTR` / `IDF_CPP_DRAM_STR_LITERAL`), not Flash `.rodata`.
3. **Never use virtual functions or `TaskCallback` in ISRs:** C++ vtables live in Flash `.rodata`, and `TaskCallback` (`std::move_only_function`) may allocate on heap for captures `> 12 B`.

### Callable Selection Guide

| Primitive | Ownership & Size | ISR / Cache-Disabled Safe? | Notes |
| :--- | :--- | :---: | :--- |
| **`FunctionRef<Sig>`** | Non-owning view (`8 B`) | Synchronous only | Binds lvalues, temporaries (inline lambdas), and `idf_cpp::nontype<fn>` |
| **`TaskCallback<Sig>`** | Owning, move-only (`20 B`, `12 B` inline SBO) | **NO** (Task context only) | Captures `>= 16 B` call heap `operator new` |
| **`IsrCallback<R(IsrContext, Args...)>`** | Non-virtual 2-word C-ABI descriptor (`8 B`) | **YES** (IRAM-safe) | Rejects polymorphic types, rvalues, and non-trivially-copyable callables at compile time |

Use `IsrYieldToken` + `IsrContext` inside hardware ISRs to replace raw `BaseType_t* pxHigherPriorityTaskWoken` pointers. Call `ctx.request_yield()` and return `token.yield_requested()` to `portYIELD_FROM_ISR()`.

> [!CAUTION]
> **Xtensa GCC `IRAM_ATTR` Template COMDAT Hazard:** Never write `IDF_CPP_EXPORT` or `IRAM_ATTR` on external-linkage (`inline` or `class::static`) C++ function templates — GCC binds all instantiations in a TU under a single `__COUNTER__` COMDAT group and can resolve calls to `0x00000000`. Always route custom IRAM templates through internal-linkage `static IDF_CPP_IRAM_ATTR` free function templates in `namespace detail`, or wrap hardware callbacks via `IsrCallback::from_function<fn>()` / `IsrCallback::bind(dram_obj)`.

### Placement & Section Macros (`idf_cpp/core/export.hpp`)
- **IRAM / DRAM:** `IDF_CPP_IRAM_ATTR`, `IDF_CPP_FORCE_IRAM_ATTR`, `IDF_CPP_DRAM_ATTR`, `IDF_CPP_DRAM_STR_LITERAL(name, str)`
- **DMA & Cache Alignment:** `IDF_CPP_DMA_ATTR`, `IDF_CPP_DRAM_DMA_ALIGNED_ATTR`
- **RTC Slow/Fast Memory (Preserved across Deep Sleep):** `IDF_CPP_RTC_DATA_ATTR`, `IDF_CPP_RTC_RODATA_ATTR`, `IDF_CPP_RTC_NOINIT_ATTR`, `IDF_CPP_RTC_FAST_ATTR`, `IDF_CPP_RTC_SLOW_ATTR`, `IDF_CPP_RTC_IRAM_ATTR`
- **No-Init & External PSRAM:** `IDF_CPP_NOINIT_ATTR`, `IDF_CPP_EXT_RAM_BSS_ATTR`, `IDF_CPP_EXT_RAM_NOINIT_ATTR`
- **Inline / Layout:** `IDF_CPP_FORCE_INLINE` (`__attribute__((always_inline)) inline`, valid on C++ methods unlike C `FORCE_INLINE_ATTR`), `IDF_CPP_NOINLINE`, `IDF_CPP_PACKED_ATTR`.

---

## 6. DMA, Cache Alignment & Typed Events (`idf_cpp/core/dma_and_event_concepts.hpp`)

- **DMA & Cache Concepts:** Drivers in Phases 2–6 constrain buffers and payloads using `DmaSafePayload<T>` (standard-layout, trivially copyable, non-polymorphic, non-pointer) and `CacheAlignedBuffer<B>` (`kAlignment` power-of-two `>= idf_cpp::caps::kInternalDmaAlignment`), paired with move-only `AsyncTransferHandle<H>` tokens whose destructors MUST cancel or await hardware completion before freeing any buffer.
- **Typed Events (`EventTag` / `EventDescriptor`):** ESP-IDF's `esp_event` compares event bases **by pointer address**, not `strcmp`. `EventTag<"MY_BASE", 1, MyPayload>` stores the base string inside canonical `inline constexpr EventBaseStorage<"MY_BASE">::kValue`, guaranteeing identical `const char*` pointer identity across all event IDs and translation units while also remaining compatible with existing ESP-IDF C `ESP_EVENT_DECLARE_BASE` symbols.

---

## 7. Multi-SoC Capability Matrix (`idf_cpp/core/soc_caps.hpp`)

Raw `soc/soc_caps.h` omits unsupported capability macros and occasionally defines `(0)`. `idf_cpp::soc::caps` (aliased as `idf_cpp::caps`) normalizes every silicon trait (`SOC_*`) and build-configured geometry (`CONFIG_*`) into `inline constexpr` values and `Has*` concepts:

| Capability / Property | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Normalized Trait (`idf_cpp::caps`) |
| :--- | :---: | :---: | :---: | :--- |
| **Verification Status** | **`HIL-verified [S0]`** + `QEMU` | **`Compile-verified [S1]`** | **`Compile-verified [S1]`** + `QEMU` | `kIsEsp32` / `kIsEsp32S2` / `kIsEsp32S3` |
| **CPU Cores / FPU** | `2` / FPU | `1` / No FPU | `2` / FPU | `kCpuCores`, `kHasMultipleCores`, `kHasFpu` |
| **GPIO Pins** | `40` | `47` | `49` | `kGpioPinCount` |
| **Internal DMA / Data Cache Line** | `4 B` / `32 B` | `4 B` / `16 B` or `32 B` | `4 B` / `16`/`32`/`64 B` | `kInternalDmaAlignment`, `kDataCacheLineSize` |
| **SPI Flash Auto-Suspend** | `false` *(IRAM mandatory)* | `false` *(IRAM mandatory)* | `false` *(IRAM mandatory)* | `kHasSpiMemAutoSuspend` |
| **Dedicated GPIO (`PinBundle`)** | Fallback | Hardware | Hardware | `kHasDedicatedGpio` / `HasDedicatedGpio` |
| **Analog Output (`DAC` / `SDM` / `LEDC`)** | DAC + SDM + LEDC | DAC + SDM + LEDC | SDM + LEDC | `kHasDac`, `kHasSdm`, `kHasLedc` |
| **DMA Offload (`AsyncMemcpy`)** | Fallback | `CP_DMA` | `GDMA` (`esp_async_memcpy`) | `kHasAsyncMemcpy`, `kHasCpDma`, `kHasGdma` |
| **HW Security (`HMAC` / `DigSign`)** | PSA/NVS fallback | Hardware | Hardware | `kHasHmac`, `kHasDigSign` |
| **Wi-Fi / Classic BT / BLE** | Yes / Yes / Yes | Yes / No / No | Yes / No / Yes | `kHasWifi`, `kHasBtClassic`, `kHasBle` |
| **USB OTG / USB-Serial-JTAG** | No / No | Yes / No | Yes / Yes | `kHasUsbOtg`, `kHasUsbSerialJtag` |

---

## 8. Self-Contained Logging Guide (`idf_cpp/core/log.hpp` & `log_format.hpp`)

`idf_cpp::log` abstracts both **ESP-IDF Log v2** (recommended default in `sdkconfig.defaults`) and **Log v1** with zero ODR violations and compile-time `printf` checking:

1. **Level Filtering Pipeline (Zero Overhead When Compiled Out):**
   - Enum `Level`: `None (0)`, `Error (1)`, `Warn (2)`, `Info (3)`, `Debug (4)`, `Verbose (5)`. (Omits `ESP_LOG_MAX` to avoid off-by-one table reads.)
   - **Compile-time ceiling:** Global `CONFIG_LOG_MAXIMUM_LEVEL` (exposed as `idf_cpp::log::kGlobalMaxCompiledLevel`), plus per-TU `#define LOG_LOCAL_LEVEL ESP_LOG_DEBUG` **above header includes**. Every template frontend defaults `Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL`, so messages above `LocalMax` vanish completely (`if constexpr`) without ODR violations across translation units.
   - **Runtime control:** `set_level(tag, lvl)`, `set_all_levels(lvl)` (`"*"`), `get_level(tag)`, `default_level()`, and `set_master_level()` / `get_master_level()` (available when `idf_cpp::log::kHasMasterLevel` / `CONFIG_LOG_MASTER_LEVEL` is enabled).
2. **Task Context vs. Constrained Context (`ISR` / Cache-Disabled):**
   - `error`, `warn`, `info`, `debug`, `verbose`, `write`, `log_with_config`, and `Logger<Tag>` are **task-context only**.
   - Inside ISRs or cache-disabled flash handlers, use **`constrained_log(lvl, tag, fmt, ...)`** with DRAM strings declared via `IDF_CPP_DRAM_STR_LITERAL(...)`. It routes via `esp_log(constrained)` on Log v2 (`ESP_LOG_API_CONSTRAINED_ENV_SAFE`) or directly to ROM `esp_rom_printf` fallback on Log v1 without touching Flash `vprintf`.
3. **Large Buffer Dumps:** `log_hex`, `log_chars`, and `log_hexdump` accept `std::span<const std::byte>` and automatically chunk transfers at `65520 B` (`4095 * 16`) so ESP-IDF's `uint16_t` internal length parameter never wraps or truncates silently.
4. **Output Redirection (`ScopedVprintfRedirect`):** `ScopedVprintfRedirect::create(fn)` validates `fn != nullptr`, installs `esp_log_set_vprintf(fn)`, and restores the previous sink on destruction/`.restore()`. Callbacks MUST be re-entrant across tasks, and nested guards MUST follow LIFO destruction order. Note that constrained/ROM logs bypass `vprintf` when Flash cache is disabled.
5. **Opt-In `std::format` Logging (`idf_cpp/core/log_format.hpp`):** Formatted into a bounded stack buffer (`StackBufSize >= 2`, default `192 B`), cleanly truncated via `*res.out = '\0'` without buffer overflow, and forwarded through `idf_cpp::log`.

```cpp
#define LOG_LOCAL_LEVEL ESP_LOG_DEBUG
#include "idf_cpp/idf_cpp.hpp"

using AppLog = idf_cpp::log::Logger<"APP">;

extern "C" void app_main(void) {
    AppLog::info("Booted on %.*s (cores=%lu)",
                 static_cast<int>(idf_cpp::caps::kTargetName.size()),
                 idf_cpp::caps::kTargetName.data(),
                 static_cast<unsigned long>(idf_cpp::caps::kCpuCores));
}
```

---

## 9. Complete `sdkconfig` (`CONFIG_*`) Reference

| Option | Default / Required | Effect on `idf_cpp::core` & Hardware |
| :--- | :--- | :--- |
| `CONFIG_COMPILER_CXX_EXCEPTIONS` | **`n` (Mandatory)** | Disables C++ exceptions (`-fno-exceptions`) |
| `CONFIG_COMPILER_CXX_RTTI` | **`n` (Mandatory)** | Disables C++ RTTI (`-fno-rtti`, Flash vtable bloat) |
| `CONFIG_LOG_VERSION` | `2` recommended (`1` supported) | Selects structured Log v2 (`esp_log_va`) vs legacy Log v1 (`esp_log_writev`) |
| `CONFIG_LOG_MODE_TEXT_EN` | **`y` (Mandatory)** | Binary log mode triggers a `static_assert` in `log.hpp` |
| `CONFIG_LOG_DEFAULT_LEVEL` | `Info (3)` default | Initial runtime tag threshold returned by `default_level()` |
| `CONFIG_LOG_MAXIMUM_LEVEL` | `>= DEFAULT_LEVEL` | Global compile-time maximum (`idf_cpp::log::kGlobalMaxCompiledLevel`) |
| `CONFIG_LOG_MASTER_LEVEL` | `n` (optional `y`) | Enables global runtime ceiling via `set_master_level()` |
| `CONFIG_LOG_IN_IRAM` / `CONFIG_ESP_SYSTEM_IN_IRAM` / `CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM` | **`y` (Mandatory on S0)** | Required on chips lacking `SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND` |
| `CONFIG_HEAP_PLACE_FUNCTION_INTO_FLASH` | `y` recommended | Moves non-critical heap code to Flash to recover IRAM on S0 |
| `CONFIG_ESP_ERR_TO_NAME_LOOKUP` | `y` default | Enables full `error_name()` symbolic strings |
| `CONFIG_ESP32S2_DATA_CACHE_LINE_*` / `CONFIG_ESP32S3_DATA_CACHE_LINE_SIZE` | `32 B` / chip-specific | Populates `idf_cpp::caps::kDataCacheLineSize` |

---

## 10. Adopting the Consumer Static Lint Profile

Downstream projects using `esp-idf-cpp` can enforce all `-fno-exceptions -fno-rtti`, IRAM, and lifetime safety rules **without** adopting `esp-idf-cpp`'s internal naming (`kPascalCase`, `member_`) or `IDF_CPP_EXPORT` conventions:

- **Direct `clang-tidy` usage:** Reference [`lint/consumer.clang-tidy`](../../lint/consumer.clang-tidy) via `--config-file=.../esp-idf-cpp/lint/consumer.clang-tidy` (after filtering GCC-only Xtensa flags as shown in [`tools/lint_charter.py`](../../tools/lint_charter.py)).
- **Integrated script check:** Run:
  ```powershell
  python ${WORKSPACE_ROOT}\tools\lint_charter.py --profile consumer --paths main components
  ```
