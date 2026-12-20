# 01 — `esp-idf-cpp` 12-Archetype C++26 Core Charter (Rev 2 — APPROVED 2026-11-26)

> **Phase 1 Authoritative Governance Specification (Workstream 1.2).**
> **Status:** **APPROVED** — Inspected and fully approved by user on `2026-11-26`.
> Binding architectural contract for `idf_cpp_core` (Phase 1) and all downstream domain components (`C01`–`C18`, Phases 2–6).
> Grounded in [`AGENTS.md`](../../../AGENTS.md), [`docs/DECISIONS.md`](../../DECISIONS.md) (`ADR-001`–`ADR-014`), [`04_CPP_MODULES_POLYFILLS_AND_LAYER_C.md`](../planning/04_CPP_MODULES_POLYFILLS_AND_LAYER_C.md) §1, ESP-IDF `v6.1` public headers (`esp_common`, `log`, `soc`), empirical Xtensa GCC `15.2.0` / `esp-clangd 21.1.3` measurements in [`00_GCC15_CPP_PROBE_REPORT.md`](00_GCC15_CPP_PROBE_REPORT.md), and full resolution of all `20` findings (`7 BLOCKER`, `9 MAJOR`, `4 MINOR`) from the fresh zero-context Neon Red-Team Audit ([`charter_redteam_audit.md`](shards/charter_redteam_audit.md)).

---

## 1. Library Boundary, Packaging & Compiler Hygiene

### 1.1 Featherweight `idf_cpp_core` Component Boundary
- `components/idf_cpp_core/CMakeLists.txt` **MUST** declare **`REQUIRES esp_common log soc` ONLY**.
- `idf_cpp_core` provides zero-overhead C++26 vocabulary types, all 12 universal archetype primitives, `esp_common` error/attribute/version wrappers, normalized `idf_cpp::soc::caps`, and `idf_cpp::log`.
- Stateful/driver `C01` components (`esp_system`, `esp_task_wdt`, `efuse`, `console`, `esp_app_format`, `esp_bootloader_format`, `esp_stdio`, `esp_usb_cdc_rom_console`) remain strictly outside `idf_cpp_core` (Phase 2 Mode B+ Chunk `C01`).
- Umbrella component `components/idf_cpp/include/idf_cpp/idf_cpp.hpp` re-exports all enabled domain umbrellas using `// IWYU pragma: export`, **strictly excluding** opt-in heavy headers (`idf_cpp/core/log_format.hpp`).

### 1.2 Naming, Header/Source Split & Module-Readiness (`ADR-002`)
| Element | Convention | Example |
| :--- | :--- | :--- |
| Public header path | `#include "idf_cpp/<domain>/<header>.hpp"` | `#include "idf_cpp/core/result.hpp"` |
| Namespace | `idf_cpp::<domain>` (core vocabulary aliased into `namespace idf_cpp`) | `idf_cpp::core::Error` → `idf_cpp::Error` |
| Types, concepts, type tags, template type params | `PascalCase` | `UniqueHandle`, `DmaSafePayload`, `Hz` |
| Functions, methods, variables, namespaces | `snake_case` | `make_status()`, `error_name()`, `idf_cpp::soc::caps` |
| Compile-time constants & enum/trait constants | `kPascalCase` | `kInvalidArg`, `kCpuCores`, `kLevelCount` |
| Scoped enum enumerators | `PascalCase` | `Level::Error`, `VerificationTier::HilS0` |
| Private data members | Trailing underscore `member_` | `code_`, `handle_` |
| Macros (strictly minimized) | `IDF_UPPER_SNAKE_CASE` | `IDF_CPP_EXPORT`, `IDF_CPP_IRAM_ATTR`, `IDF_CPP_RETURN_IF_ERROR` |

- **Header/Source Separation:** Declarations, `constexpr` templates, and thin TU-sensitive/inline frontends live in `include/idf_cpp/<domain>/*.hpp`. Non-inline FFI wrappers (`error_name`, `error_name_to_buf`, `idf_version_string`, `idf_cpp::log::detail::*_impl` dispatchers and chunked buffer dumps) live out-of-line in `src/*.cpp`.
- **Module-Readiness (`IDF_CPP_EXPORT`) Grammar Rules (`AUD-008`):**
  Mark public namespace-scope declarations with `IDF_CPP_EXPORT` strictly adhering to C++20/26 `[module.interface]`:
  1. `IDF_CPP_EXPORT` **MUST precede** `template <...>` (`IDF_CPP_EXPORT template <typename T> ...`, never `template <...> IDF_CPP_EXPORT`).
  2. **NEVER** write `IDF_CPP_EXPORT using namespace ...;` (`using-directive` cannot be exported; use explicit `IDF_CPP_EXPORT using core::Sym;` declarations/aliases only).
  3. **NEVER** write `IDF_CPP_EXPORT static ...` (internal-linkage entities cannot be exported).
  4. **NEVER** place `IDF_CPP_EXPORT` on out-of-line member definitions or inside `namespace detail`.
- **Strict `.clangd` IWYU Hygiene:**
  - `.clangd` enforces `UnusedIncludes: Strict` and `MissingIncludes: Strict`.
  - Every header must be self-contained and pass the zero-tempfile `stdin` `#include` gate.
  - Umbrella headers (`idf_cpp/core/core.hpp`, `idf_cpp/idf_cpp.hpp`) MUST annotate re-exported includes with `// IWYU pragma: export`.
  - Any file including FreeRTOS headers MUST include `"freertos/FreeRTOS.h" // IWYU pragma: keep` **first**.

### 1.3 Anti-Shadowing CMake Flags & Stateless Compiler Gate (`ADR-013`)
Empirical Phase 0 calibration ([`01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`](../phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md) §3.2) proved ESP-IDF injects `-Wno-error=extra -Wno-unused-parameter -Wno-sign-compare -Wno-enum-conversion` globally.
- Every `idf_cpp_*` component and `main/CMakeLists.txt` **MUST** append:
  ```cmake
  target_compile_options(${COMPONENT_LIB} PRIVATE
      -Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror
  )
  ```
- Every stateless GCC gate invocation **MUST**:
  1. Strip ESP-IDF `-Wno-error=*`, `-Wno-unused-parameter`, `-Wno-sign-compare`, `-Wno-enum-conversion`.
  2. Convert ESP-IDF/sdkconfig `-I` include directories to `-isystem` (preserving workspace `-I` as normal `-I`).
  3. Preserve `-fno-jump-tables -fno-tree-switch-conversion` (required for IRAM safety) and `-specs=.../picolibc.specs` (required for `esp-clangd --query-driver`).
  4. Verify every `.hpp` via zero-tempfile `stdin` piping (`-x c++ -fsyntax-only -` with `#include "idf_cpp/..."\n`) across `esp32` (`S0`), `esp32s2` (`S1`), and `esp32s3` (`S1`).
- **`sdkconfig` Classic ESP32 Invariants (`AGENTS.md` §3.7):**
  - `CONFIG_COMPILER_CXX_EXCEPTIONS=n` and `CONFIG_COMPILER_CXX_RTTI=n` are mandatory.
  - Never disable `CONFIG_LOG_IN_IRAM`, `CONFIG_ESP_SYSTEM_IN_IRAM`, or `CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM` (Classic ESP32 lacks `SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND`).

### 1.4 Static & Compile-Time Charter Enforcement (Two-Layer Lint Architecture)
Charter invariants are enforced deterministically across a three-tier static stack using a **two-layer lint configuration**:

| Tier | Scope | Mechanism | Enforced Rules |
| :--- | :--- | :--- | :--- |
| **1. Compiler & Type System** | Layer 1 + Layer 2 | `-std=gnu++26 -fno-exceptions -fno-rtti`, anti-shadowing flags (§1.3), concepts, `static_assert` | Strict designated-initializer order, `[[nodiscard]]`, `= delete("reason")`, `IsrSafeCallable`, `DmaSafePayload`, `BitmaskEnum`, `HandleTraits`, text log mode guard |
| **2. Two-Layer `clang-tidy`** | Layer 1: [`lint/consumer.clang-tidy`](../../../lint/consumer.clang-tidy)<br>Layer 2: [`.clang-tidy`](../../../.clang-tidy) + [`main/.clang-tidy`](../../../main/.clang-tidy) | `esp-clang` `clang-tidy 21.1.3` + `esp-clangd 21.1.3` | **Layer 1 (Consumer-Safe):** `bugprone-*`, `cert-err52-cpp` (`setjmp`/`longjmp`), narrowing/init/slicing, `performance-*`, `modernize-*`, `readability-*` safety checks without imposing repo naming/export rules.<br>**Layer 2 (Repo-Internal):** Superset of Layer 1 (sync verified by CI) + §1.2 `readability-identifier-naming` + workspace header filtering |
| **3. Charter Static & Binary Gate** | Layer 1 (`--profile consumer`) / Layer 2 (`--profile repo --check-elf`) | [`tools/lint_charter.py`](../../../tools/lint_charter.py) + `xtensa-esp32-elf-{nm,objdump}` | Layer-1/2 `clang-tidy` runner, ban `.value()` (`abort()`), `<iostream>`/`<print>`/`<format>` outside opt-in, float `<charconv>`, external-linkage `IRAM_ATTR` templates (COMDAT hazard), GNU `({...})`, `FreeRTOS.h` ordering, `IDF_CPP_EXPORT` placement, Core acyclic DAG, `REQUIRES`/flag hygiene, Two-Tier Docs, and `0` `_ZTV`/Flash-reloc IRAM checks |

- **Downstream Adoption (`--profile consumer`):** External ESP-IDF v6.1+ firmware importing `esp-idf-cpp` can copy [`lint/consumer.clang-tidy`](../../../lint/consumer.clang-tidy) or run `python tools/lint_charter.py --profile consumer` to gain all embedded safety checks without adopting `esp-idf-cpp`'s internal naming (`kPascalCase`, trailing `member_`) or `IDF_CPP_EXPORT` module conventions.

### 1.5 Two-Tier Documentation Standard (Delta-Only + 100% Self-Contained)
Documentation in `esp-idf-cpp` obeys two strict invariants simultaneously:
1. **Self-Contained Invariant:** Any firmware project building on `esp-idf-cpp` MUST be able to rely completely on `esp-idf-cpp`'s own documentation for all ESP-IDF functionality, hardware constraints, Kconfig tuning, and error semantics — without having to navigate Espressif's C documentation or `.rst` guides.
2. **Delta-Only / Zero-Deduplication Invariant:** Never repeat information already self-evident from well-named C++26 symbols, parameter types, or return types, and never duplicate the same documentation across `.hpp`, `.cpp`, and Markdown files. Every fact has **one canonical home**:

- **Tier A — Inline `.hpp` Symbol Contracts (IDE Hover + Doxygen Source):**
  - **MUST document (only non-obvious deltas not conveyed by the C++26 signature):**
    1. Preconditions and postconditions not enforced by concepts/types (e.g., `"buf"` min size, DRAM string residency, non-null runtime assumptions).
    2. Ownership, pinning, lifetime, thread-safety, re-entrancy, and ordering contracts (e.g., LIFO nesting on `ScopedVprintfRedirect`, child teardown before parent decrement).
    3. Execution-context, IRAM, ISR, Flash-cache-disabled, and DMA/cache-line rules.
    4. Exact failure codes (`idf_cpp::Error`) and failure/rollback state (e.g., whether `*this` remains intact on failed transition).
    5. Non-obvious hardware side effects, required `CONFIG_*` flags, `S0` vs. `S1` differences, polyfill fallbacks, and Flash/RAM/SBO cliffs (`+350 KB` `<format>`, `12 B` SBO).
  - **MUST NOT document (forbidden boilerplate):**
    - Tautological `@brief` restating well-named functions/types (e.g., `@brief Get the code` on `code()`).
    - Redundant `@param` / `@return` tags repeating types or parameter names.
    - Narrative restatements of implementation bodies, or duplicating `.hpp` docstrings in `.cpp` files.
  - Every public `.hpp` MUST open with a concise `@file` contract summary.

- **Tier B — Per-Domain Self-Contained Reference Guides (`docs/api/<domain>.md`):**
  - Every implemented domain component `components/idf_cpp_<domain>/` **MUST** provide a canonical guide at `docs/api/<domain>.md` (modeled on [`docs/api/core.md`](../../api/core.md)).
  - Covers cross-symbol knowledge that does not fit on any single declaration: subsystem mental models & FSM lifecycles, hardware/pin/clock/ISR rules distilled from ESP-IDF `.rst` docs, `esp32`/`esp32s2`/`esp32s3` capability & polyfill matrices with explicit 3-tier verification labels (`ADR-008`), complete `sdkconfig` (`CONFIG_*`) tables, and idiomatic C++26 recipes linking to Tier A headers rather than duplicating API signatures.

---

## 2. Empirical Xtensa GCC `15.2.0` + `esp-clangd 21.1.3` Feature Policy

Derived directly from [`00_GCC15_CPP_PROBE_REPORT.md`](00_GCC15_CPP_PROBE_REPORT.md) (`__cplusplus == 202400L`):

### 2.1 Approved C++26 Features (Verified 100% Agreement Across `S0`/`S1` GCC + `esp-clangd`)
- Pack indexing (`P2662`, `Ts...[0]`, `args...[1]`)
- Deleted functions with explanatory reason strings (`P2573`, `= delete("reason")`)
- Deducing `this` (`P0847`) + `std::forward_like` (`__cpp_lib_forward_like`)
- Placeholder variables `_` (`P2169`, multiple `_` bindings in one scope)
- `constexpr` `void*` → `T*` `static_cast` (`P2738`)
- `constexpr` placement `new` into **union typed storage** (`P2747`)
- Structured bindings in `if`/`while`/`switch` conditions (`P0963R3`: `if (auto [a, b] = expr)`)
- `[[no_unique_address]]` zero-overhead layout (`sizeof(UniqueHandle<EmptyTraits>) == 4 B`)
- Stdlib headers: `<expected>`, `<functional>` (`std::move_only_function`), `<charconv>` (integer APIs), `<span>`, `<source_location>`, `<utility>`, `<bit>`, `<concepts>`, `<type_traits>`, `<array>`, `<chrono>`, `<atomic>`, `<cstdint>`, `<cstddef>`, `<optional>`, `<compare>`, `<cstring>`.

### 2.2 Prohibited Features, Traps & Binary-Size Rules
| Prohibited Pattern | Empirical Evidence (`00_GCC15_CPP_PROBE_REPORT.md`) | Mandatory Alternative |
| :--- | :--- | :--- |
| `throw`, `try`, `catch`, `dynamic_cast`, `typeid`, `std::stoi`/`stof` | `-fno-exceptions -fno-rtti` mandatory (`ADR-003`) | `idf_cpp::Result<T>` / `idf_cpp::Status`, `<charconv>` integer `from_chars` |
| `std::expected::value()` | Compiles under `-fno-exceptions` and emits direct `callx8 abort()` | `has_value()` + `*res`, `.error()`, `.and_then`/`.transform`/`.or_else`, `IDF_CPP_RETURN_IF_ERROR` |
| Structured-binding packs (`P1061R10`) | GCC 15.2.0 defines `__cpp_structured_bindings == 202403L` (lacks P1061), while `esp-clangd 21.1.3` defines `202411L` | Standard structured bindings or `std::apply` |
| `constexpr` placement `new` into `unsigned char[]` byte buffer | Rejected by both GCC 15.2.0 and `esp-clangd 21.1.3` | Union with typed active member |
| Out-of-order, nested, mixed, or array designated initializers | Hard compile error across all 3 GCC targets and `esp-clangd` | Declaration-order C++26 aggregate structs with default member initializers |
| `<iostream>`, `<print>`, or default `<format>` in Layer-1 headers | `<iostream>` ~200 KB; `<format>` `std::format_to_n` adds **`37,795 B` `.o`** and **`+350,108 B` (~342 KB) linked ELF** | Zero-bloat `idf_cpp/core/log.hpp`; isolate `<format>` strictly inside opt-in `idf_cpp/core/log_format.hpp` |
| Floating-point `<charconv>` (`float`/`double`) in Core headers | Links `fast_float` (`+41 KB`) and Ryu (`+147 KB`) | Integer `<charconv>` (`+412 B` / `+1,009 B`) in Core; keep float formatting opt-in |
| Missing headers (`<inplace_vector>`, `<debugging>`, `<scope>`, `<mdspan>`, `std::function_ref`) | Absent in Xtensa GCC 15.2.0 `libstdc++` | Use `idf_cpp::FunctionRef`, `idf_cpp::ScopeExit`, `idf_cpp::FixedString`, fixed `std::array` |
| **`IRAM_ATTR` on external-linkage (`inline` or `class::static`) C++ templates** | **CRITICAL LINKER HAZARD:** `__COUNTER__` expands once at template definition; GCC groups all instantiations in one TU under one COMDAT `.group`, causing multi-TU link to silently drop non-overlapping instantiations and resolve calls to **`0x00000000` (`ill`)** | Delegate to an **internal-linkage `static IDF_CPP_IRAM_ATTR` free function template** (`namespace detail`) — zero COMDAT groups, 100% instantiation retention |
| Virtual dispatch (`virtual`), heap allocation, or Flash `.rodata` jump tables inside `IRAM_ATTR` | C++ vtables live in Flash (`cplusplus.rst`); switches without `-fno-jump-tables -fno-tree-switch-conversion` emit `.rodata` relocs from `.iram1.*` | Non-virtual `IsrCallback` static trampoline + ESP-IDF `-fno-jump-tables -fno-tree-switch-conversion` |
| Raw `setjmp` / `longjmp` | Skips C++ destructors (`cplusplus.rst`) | `idf_cpp::Result<T>` / `idf_cpp::Status` + RAII |
| GNU statement expressions (`({...})`) in public C++ headers/macros | Non-standard extension; interacts poorly with C++ temporaries/lifetimes | `do { ... } while (false)` macros, `constexpr` inline helpers, or `IDF_CPP_DRAM_STR_LITERAL(name, str)` |

---

## 3. Core Platform Exports & Placement Attributes (`idf_cpp/core/export.hpp`)

`include/idf_cpp/core/export.hpp` is the root header of the `idf_cpp_core` DAG (depends only on `<compare>`, `<cstdint>`, `<string_view>`, `esp_attr.h`, `esp_idf_version.h`).

1. **Module Macro:**
   - `IDF_CPP_EXPORT` (`export` when `IDF_CPP_MODULE_INTERFACE` is defined; empty otherwise).
2. **Library & ESP-IDF Version:**
   - `IDF_CPP_VERSION_MAJOR`, `IDF_CPP_VERSION_MINOR`, `IDF_CPP_VERSION_PATCH`.
   - `struct Version { uint8_t major; uint8_t minor; uint8_t patch; }` with `constexpr uint32_t packed() const noexcept`, defaulted `operator<=>` and `operator==`.
   - `constexpr Version idf_version() noexcept` returning `{ESP_IDF_VERSION_MAJOR, ESP_IDF_VERSION_MINOR, ESP_IDF_VERSION_PATCH}`.
   - `constexpr Version library_version() noexcept` returning `{IDF_CPP_VERSION_MAJOR, IDF_CPP_VERSION_MINOR, IDF_CPP_VERSION_PATCH}`.
   - `[[nodiscard]] std::string_view idf_version_string() noexcept` (out-of-line in `src/core.cpp`, wrapping `esp_get_idf_version()`).
3. **3-Tier Verification Metadata (`ADR-008`):**
   - `enum class VerificationTier : uint8_t { HilS0, CompileS1, Qemu };`
   - Marker macros `IDF_CPP_VERIFICATION_HIL_S0`, `IDF_CPP_VERIFICATION_COMPILE_S1`, `IDF_CPP_VERIFICATION_QEMU`.
4. **Placement & Compiler Attribute Wrappers (`esp_attr.h`, `AUD-016`):**
   - `IDF_CPP_IRAM_ATTR` → `IRAM_ATTR`
   - `IDF_CPP_FORCE_IRAM_ATTR` → `FORCE_IRAM_ATTR`
   - `IDF_CPP_DRAM_ATTR` → `DRAM_ATTR`
   - `IDF_CPP_DMA_ATTR` → `DMA_ATTR`
   - `IDF_CPP_DRAM_DMA_ALIGNED_ATTR` → `DRAM_DMA_ALIGNED_ATTR`
   - `IDF_CPP_RTC_DATA_ATTR` → `RTC_DATA_ATTR`
   - `IDF_CPP_RTC_RODATA_ATTR` → `RTC_RODATA_ATTR`
   - `IDF_CPP_RTC_NOINIT_ATTR` → `RTC_NOINIT_ATTR`
   - `IDF_CPP_RTC_FAST_ATTR` → `RTC_FAST_ATTR`
   - `IDF_CPP_RTC_SLOW_ATTR` → `RTC_SLOW_ATTR`
   - `IDF_CPP_RTC_IRAM_ATTR` → `RTC_IRAM_ATTR` *(deep-sleep stub code)*
   - `IDF_CPP_NOINIT_ATTR` → `__NOINIT_ATTR`
   - `IDF_CPP_EXT_RAM_BSS_ATTR` → `EXT_RAM_BSS_ATTR`
   - `IDF_CPP_EXT_RAM_NOINIT_ATTR` → `EXT_RAM_NOINIT_ATTR`
   - `IDF_CPP_DRAM_STR_LITERAL(name, str)` → `static const IDF_CPP_DRAM_ATTR char name[] = str` *(statement-expression-free DRAM string declaration for ISR/cache-disabled logging, mirroring `ESP_LOG_ATTR_TAG_DRAM`)*
   - `IDF_CPP_FORCE_INLINE` → `__attribute__((always_inline)) inline` *(strips `static` from C `FORCE_INLINE_ATTR` so it works cleanly on C++ methods and inline templates)*
   - `IDF_CPP_NOINLINE` → `NOINLINE_ATTR`
   - `IDF_CPP_PACKED_ATTR` → `PACKED_ATTR`

---

## 4. Canonical Specifications for the 12 Universal C-to-C++26 Archetypes

### Archetype 1 — Error Model (`idf_cpp/core/result.hpp`, `src/core.cpp`)
- **`class [[nodiscard]] Error` (`AUD-015`):**
  - Layout invariants: `sizeof(Error) == sizeof(esp_err_t)`, `alignof(Error) == alignof(esp_err_t)`, `std::is_trivially_copyable_v<Error>`.
  - Constructors: `constexpr Error() noexcept = default;` (`ESP_OK`), `constexpr explicit Error(esp_err_t code) noexcept`.
  - **Locked Canonical Error Constants:**
    - Static `constexpr` factory methods on `Error`: `Error::ok()`, `Error::fail()`, `Error::no_mem()`, `Error::invalid_arg()`, `Error::invalid_state()`, `Error::invalid_size()`, `Error::not_found()`, `Error::not_supported()`, `Error::timeout()`, `Error::invalid_response()`, `Error::invalid_crc()`, `Error::invalid_version()`, `Error::invalid_mac()`, `Error::not_finished()`, `Error::not_allowed()`.
    - Namespace-level `inline constexpr Error` constants in `idf_cpp::core::errc` (`errc::ok`, `errc::fail`, `errc::no_mem`, `errc::invalid_arg`, `errc::invalid_state`, `errc::invalid_size`, `errc::not_found`, `errc::not_supported`, `errc::timeout`, `errc::invalid_response`, `errc::invalid_crc`, `errc::invalid_version`, `errc::invalid_mac`, `errc::not_finished`, `errc::not_allowed`).
  - **Polarity Safety (`AUD-015`):** **`Error` deliberately provides NO `operator bool()`** (avoiding fatal polarity inversion between `std::error_code` / C `if (err)` truthy-on-error vs. `expected` truthy-on-success). Inspect explicitly via `is_ok()` and `is_error()`, while `Result<T>` and `Status` retain standard `std::expected::operator bool()` (truthy = success).
  - Observers: `constexpr esp_err_t code() const noexcept`, `constexpr bool is_ok() const noexcept`, `constexpr bool is_error() const noexcept`, `std::string_view name() const noexcept`, `std::string_view name_to_buf(std::span<char> buf) const noexcept`.
  - Comparisons: `operator==(Error, Error) = default`, `operator==(Error, esp_err_t)`.
- **`Result<T>` & `Status`:**
  - `IDF_CPP_EXPORT template <typename T> using Result = std::expected<T, Error>;`
  - `IDF_CPP_EXPORT using Status = std::expected<void, Error>;`
  - **Prohibition:** Never call `.value()` on `Result<T>` or `Status`. Always inspect with `has_value()`/`operator bool()`, access `*res` or `res.error()`, or chain with `.and_then()`, `.transform()`, `.or_else()`, `.transform_error()`.
- **`DomainErrorConvertible` Concept:**
  - Satisfied by trivially copyable domain error types providing either ADL `to_idf_error(e)` or member `e.to_error()` returning `Error` (`noexcept`), with canonical `to_error(const DomainErrorConvertible auto& e) noexcept` dispatcher.
- **Conversion & Lookup Helpers (`AUD-020`):**
  - `[[nodiscard]] constexpr Status make_status(esp_err_t err) noexcept`
  - `template <typename T> [[nodiscard]] constexpr Result<std::remove_cvref_t<T>> to_result(esp_err_t err, T&& value) noexcept(...)`
  - `[[nodiscard]] std::string_view error_name(esp_err_t code) noexcept` (wraps `esp_err_to_name`, returning `"UNKNOWN"` if null).
  - `[[nodiscard]] std::string_view error_name_to_buf(esp_err_t code, std::span<char> buf) noexcept` (guards `if (buf.empty() || buf.data() == nullptr) return {};`, calls `esp_err_to_name_r`, and returns `std::string_view{out, strnlen(out, buf.size())}`).
- **Early-Return Macros (`AUD-014`):**
  - Strictly statement-expression-free, move-only-lvalue-safe (`auto&&`), and requiring the enclosing function to return `Status` or `Result<U>`:
    ```cpp
    #define IDF_CPP_DETAIL_CONCAT_IMPL(a, b) a##b
    #define IDF_CPP_DETAIL_CONCAT(a, b) IDF_CPP_DETAIL_CONCAT_IMPL(a, b)

    #define IDF_CPP_RETURN_IF_ERROR(expr)                                                \
        do {                                                                         \
            if (auto &&IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__) = (expr);               \
                !IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__).has_value()) {                \
                return std::unexpected(IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__).error()); \
            }                                                                        \
        } while (false)

    #define IDF_CPP_RETURN_IF_ESP_ERR(expr)                                              \
        do {                                                                         \
            if (const esp_err_t IDF_CPP_DETAIL_CONCAT(idf_raw_, __LINE__) = (expr);      \
                IDF_CPP_DETAIL_CONCAT(idf_raw_, __LINE__) != ESP_OK) {                   \
                return std::unexpected(                                              \
                    ::idf_cpp::core::Error{IDF_CPP_DETAIL_CONCAT(idf_raw_, __LINE__)});      \
            }                                                                        \
        } while (false)

    #define IDF_CPP_RETURN_IF_ERROR_CLEANUP(expr, ...)                                   \
        do {                                                                         \
            if (auto &&IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__) = (expr);               \
                !IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__).has_value()) {                \
                const ::idf_cpp::core::Error idf_err_ =                                  \
                    IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__).error();                   \
                (void)idf_err_;                                                      \
                __VA_ARGS__;                                                         \
                return std::unexpected(idf_err_);                                    \
            }                                                                        \
        } while (false)
    ```
    *(Note: `IDF_CPP_RETURN_IF_ERROR_CLEANUP` exposes `const idf_cpp::core::Error idf_err_` inside `__VA_ARGS__` and must not be nested inside another `IDF_CPP_RETURN_IF_ERROR_CLEANUP` block.)*

---

### Archetype 2 — Opaque Resource RAII (`idf_cpp/core/handle.hpp`)
- **`HandleTraits` Concept:**
  ```cpp
  IDF_CPP_EXPORT template <typename Traits>
  concept HandleTraits =
      std::default_initializable<Traits> &&
      std::is_nothrow_move_constructible_v<Traits> &&
      std::is_nothrow_move_assignable_v<Traits> &&
      requires(typename Traits::Pointer p, Traits &t) {
          typename Traits::Pointer;
          requires std::is_trivially_copyable_v<typename Traits::Pointer>;
          requires std::equality_comparable<typename Traits::Pointer>;
          { Traits::invalid() } noexcept -> std::same_as<typename Traits::Pointer>;
          { t.destroy(p) } noexcept;
      };
  ```
- **`UniqueHandle<Traits>`:**
  - Stores `Pointer handle_{Traits::invalid()};` and `[[no_unique_address]] Traits traits_{};`.
  - Layout guarantee: when `std::is_empty_v<Traits>`, `sizeof(UniqueHandle<Traits>) == sizeof(typename Traits::Pointer)`.
  - Move-only (copy ctor/assign deleted with `P2573` reason string). Destructor calls `reset()`.
  - Methods: `explicit operator bool() const noexcept`, `bool is_valid() const noexcept`, `Pointer get() const noexcept`, `[[nodiscard]] Pointer release() noexcept`, `void reset(Pointer next = Traits::invalid()) noexcept` (guards `next == handle_` self-reset!), `BorrowedHandle<Traits> borrow() const noexcept`, `Traits& traits() noexcept`, `const Traits& traits() const noexcept`, `swap()`.
  - Two-phase creation pattern mandatory for all Phases 2–6 drivers: private constructor + `static Result<T> create(...) noexcept`.
- **`BorrowedHandle<Traits>`:**
  - Non-owning, copyable, trivially copyable view (`sizeof == sizeof(Pointer)`). Never destroys the underlying handle.

---

### Archetype 3 — FSM / Typestate Lifecycle (`idf_cpp/core/handle.hpp`, `AUD-007`)
- **`TypestateHandle<Traits, StateTag>`:**
  - Move-only RAII handle parameterized by a compile-time `StateTag` (`CreatedState`, `EnabledState`, `RunningState`, etc.).
  - **Per-State Teardown Hook:** Destructor / `reset()` invokes:
    ```cpp
    if constexpr (requires(Traits &t, Pointer p) { { t.destroy(StateTag{}, p) } noexcept; }) {
        traits_.destroy(StateTag{}, old);
    } else {
        traits_.destroy(old);
    }
    ```
    *Driver Invariant:* Every `Traits` used with `TypestateHandle` MUST ensure teardown from `StateTag` cleanly unwinds hardware state (e.g., `disable()` + `del()`) so early error returns never leak active peripherals.
  - **Locked Transition Signatures:**
    1. `template <typename NextStateTag, typename Fn> [[nodiscard]] Result<TypestateHandle<Traits, NextStateTag>> transition(Fn&& fn) && noexcept`:
       - Checks `is_valid()` (returns `std::unexpected(Error::invalid_state())` if empty).
       - Calls `fn(get())` (accepts `Fn` returning `Status` or `esp_err_t`).
       - **Transfers ownership ONLY on success** (releasing `*this` into `TypestateHandle<Traits, NextStateTag>`). On failure, `*this` remains intact in `StateTag` (lvalue callers retain ownership for inspection/retry; prvalue temporaries automatically clean up via `~TypestateHandle()`).
    2. `template <typename NextStateTag, typename Fn> [[nodiscard]] std::expected<TypestateHandle<Traits, NextStateTag>, std::pair<TypestateHandle<Traits, StateTag>, Error>> transition_preserving(Fn&& fn) && noexcept`:
       - Unconditionally consumes `*this` (`std::move(*this)`). On failure, returns the still-owning `TypestateHandle<Traits, StateTag>` paired with `Error` inside `std::unexpected` so callers can recover without dangling state.
    3. **Lvalue Rejection (`P2573`):**
       - `transition(...) & = delete("TypestateHandle::transition requires std::move(handle) to consume the prior state");`
       - `transition_preserving(...) & = delete("TypestateHandle::transition_preserving requires std::move(handle) to consume the prior state");`
  - Observers/utilities: `get()`, `is_valid()`, `operator bool()`, `borrow()`, `release()`, `reset()`, `traits()`.

---

### Archetype 4 — Parent–Child & Bus–Device Lifetimes (`idf_cpp/core/handle.hpp`, `AUD-011`)
- **`ParentAnchor<ParentTag>`:**
  - Non-copyable and **non-movable** (`= delete("ParentAnchor must stay pinned in memory while ChildHandles reference it")`).
  - Tracks live child count via `mutable std::atomic<uint32_t> active_children_{0}` (4 bytes on Xtensa).
  - Exposes `uint32_t active_children() const noexcept` (`memory_order_acquire`), `bool has_active_children() const noexcept`.
  - Friend / internal increment/decrement helpers using `memory_order_acq_rel`.
- **`ChildHandle<Traits, ParentTag>`:**
  - Move-only RAII handle carrying `UniqueHandle<Traits> handle_` + `const ParentAnchor<ParentTag>* parent_{nullptr}`.
  - **Strict Coupling Invariant:** `parent_ != nullptr` **if and only if** `handle_.is_valid()`. Constructing with an invalid handle leaves `parent_ == nullptr` and performs zero atomic increment.
  - **Zero-Window Move Semantics:**
    - Move constructor steals `parent_` via `std::exchange(other.parent_, nullptr)` alongside `std::move(other.handle_)` with **zero atomic increment/decrement** (eliminating any transient `active_children_ == 0` cross-core race window!).
    - Move assignment guards `if (this == &other) return *this;`, calls `reset()` (decrementing the old parent if active), then steals `other.handle_` and `std::exchange(other.parent_, nullptr)` with zero atomic traffic on `other.parent_`.
  - **`release()`:** If `parent_ != nullptr`, decrements `parent_->active_children_` (`memory_order_acq_rel`), nulls `parent_`, and returns `handle_.release()`.
  - **`reset()`:** Destroys `handle_` first, then if `parent_ != nullptr`, decrements `parent_->active_children_` (`memory_order_acq_rel`) and nulls `parent_` (ensuring child teardown finishes before parent sees `active_children() == 0`).
  - Compile-time tag checking prevents attaching a `ChildHandle<SpiDevTraits, SpiBusTag>` to a `ParentAnchor<I2cBusTag>`.

---

### Archetype 5 — Type-Safe Config Aggregates, Bitmask Flags & Strong Units (`idf_cpp/core/traits_and_units.hpp`)
- **Config Aggregates Policy (Phases 2–6):**
  - Wrap every ESP-IDF C `*_config_t` struct in a flat C++26 aggregate struct with sensible default member initializers.
  - Initialize using **declaration-order designated initializers only**; never require C99 `*_DEFAULT_CONFIG()` macros.
- **`Flags<E>` & `BitmaskEnum` (`AUD-012`):**
  - Opt-in trait: `IDF_CPP_EXPORT template <typename E> inline constexpr bool enable_bitmask_operators = false;`.
  - Concept `BitmaskEnum`:
    ```cpp
    IDF_CPP_EXPORT template <typename E>
    concept BitmaskEnum =
        std::is_enum_v<E> &&
        std::is_unsigned_v<std::underlying_type_t<E>> &&
        enable_bitmask_operators<E>;
    ```
  - `class Flags<BitmaskEnum E>`: stores `using Underlying = std::underlying_type_t<E>; Underlying bits_{0};`. `sizeof(Flags<E>) == sizeof(Underlying)`, trivially copyable, `constexpr` throughout. All bit math occurs strictly in unsigned `Underlying` space (zero enum out-of-range UB).
  - Methods: `bits()`, `empty()`, `any()`, `test(E)`, `has_any(Flags)`, `has_all(Flags)`, `set(E)`, `clear(E)`, `toggle(E)`, `explicit operator bool()`, `from_bits(Underlying)`.
  - Free bitwise operators on `BitmaskEnum E`: `operator|(E, E)`, `operator&(E, E)`, `operator^(E, E)`, `operator~(E)` all return **`Flags<E>`** (never raw `E`!). Compound assignments `|=`, `&=`, `^=` operate on `Flags<E>&`.
- **`StrongValue<Tag, Rep>` (`AUD-018`):**
  - Arithmetic opt-in trait: `IDF_CPP_EXPORT template <typename Tag> inline constexpr bool enable_strong_arithmetic = false;`.
  - Uses **C++26 deducing `this` (`P0847`)** for value-category-aware `constexpr auto&& raw(this auto&& self) noexcept` and defaulted `operator<=>` / `operator==`.
  - `sizeof(StrongValue<Tag, Rep>) == sizeof(Rep)`, trivially copyable, explicit construction from `Rep` (rejects narrowing via constrained template or explicit exact-rep constructor + deleted narrowing overloads).
  - Same-unit `+`, `-`, `+=`, `-=` and scalar `*`, `/` enabled **only** when `enable_strong_arithmetic<Tag>` is `true` (`false` for `GpioPin`; `true` for `Hz`, `KHz`, `MHz`, `Baud`, `Bytes`, `Millivolts`, `Microvolts`, `Percent`, `DecibelMilliwatts`). Cross-unit arithmetic and implicit conversion to raw integers are forbidden at compile time.
- **Canonical Strong Units (`AUD-018`):**
  - `Hz` (`uint32_t`), `KHz` (`uint32_t`, with `constexpr uint64_t to_hz_u64() const noexcept` and `constexpr Hz to_hz() const noexcept` [valid up to `4'294'967 KHz`]), `MHz` (`uint32_t`, with `to_hz_u64()`, `to_khz()`, `to_hz()`), `Baud` (`uint32_t`), `Bytes` (`std::size_t`), `GpioPin` (`int32_t`, `enable_strong_arithmetic = false`, `static constexpr GpioPin nc()` = `-1`, `is_connected()`), `Millivolts` (`int32_t`), `Microvolts` (`int32_t`), `Percent` (`uint8_t`), `DecibelMilliwatts` (`int16_t`).
  - Timeouts and durations always use ISO `<chrono>`.
- **`ScopeExit<F>`:**
  - Move-only RAII scope guard requiring `std::is_nothrow_invocable_v<F&> && std::is_nothrow_move_constructible_v<F>`.
  - `make_scope_exit(F&&)` factory + CTAD, `release()` to dismiss cleanup on success, executes `func_()` once on scope exit if active.

---

### Archetype 6 — Buffers, DMA & Cache Safety (`idf_cpp/core/dma_and_event_concepts.hpp`)
- **`DmaSafePayload<T>`:**
  - `std::is_trivially_copyable_v<T> && std::is_standard_layout_v<T> && !std::is_polymorphic_v<T> && !std::is_pointer_v<T> && (sizeof(T) > 0)`.
- **`CacheAlignedBuffer<B>`:**
  - Satisfied by contiguous buffers exposing `data()`, `size()` (convertible to `std::size_t`), `std::remove_cvref_t<B>::kAlignment` (`std::size_t`, power of two via `std::has_single_bit`, `>= idf_cpp::soc::caps::kInternalDmaAlignment`), and DMA-safe element type (`std::byte`, `uint8_t`, or `DmaSafePayload`).
- **`AsyncTransferHandle<H>`:**
  - Move-only (`!std::copy_constructible<H> && !std::is_copy_assignable_v<H> && std::movable<H>`) RAII transfer token exposing:
    - `{ h.is_done() } noexcept -> std::same_as<bool>;`
    - `{ h.cancel() } noexcept -> std::same_as<Status>;`
    - `{ h.wait() } noexcept;`
  - **Lifetime Invariant:** Every DMA transfer handle MUST cancel or await hardware completion in its destructor before any referenced DMA buffer is freed or returned to the caller.

---

### Archetype 7 — ISR-Safe vs. Task-Context Callbacks (`idf_cpp/core/callback_and_isr.hpp`, `AUD-009`, `AUD-010`)
- **`nontype_t<V>` / `nontype<V>`:**
  - Standard-aligned compile-time tag for zero-state function/member-pointer binding in `FunctionRef`.
- **`FunctionRef<Sig>` (`AUD-009`, ISO `P0792`):**
  - 4 specializations: `R(Args...)`, `R(Args...) const`, `R(Args...) noexcept`, `R(Args...) const noexcept`.
  - Non-owning, trivially copyable, 2-pointer callable view (`sizeof == 2 * sizeof(void*) == 8 B` on Xtensa, `alignof == 4 B`).
  - **Non-null invariant:** `FunctionRef() = delete`, `FunctionRef(std::nullptr_t) = delete`.
  - **Synchronous parameter view:** Accepts lvalue AND synchronous temporary callables (enabling inline lambdas `for_each([&](int x) noexcept { ... })`), plus function pointers and `nontype<fn>`. `const` specializations bind safely to `const` callables without `const_cast` UB.
- **`TaskCallback<Sig>`:**
  - `IDF_CPP_EXPORT template <typename Sig> using TaskCallback = std::move_only_function<Sig>;`
  - **Empirical SBO Budget:** `sizeof == 20 B`, inline SBO ceiling = **`12 B`**. Strictly forbidden inside ISRs or cache-disabled sections.
- **`IsrYieldToken` & `IsrContext` (`AUD-010`):**
  - `IsrYieldToken`: non-copyable, non-movable, wraps `int woken_{0}` (directly compatible with FreeRTOS `BaseType_t*` via `int* raw_woken_ptr() noexcept` for Phase 2 seam). All methods marked **`IDF_CPP_FORCE_INLINE`**: `request_yield()`, `[[nodiscard]] bool yield_requested() const noexcept`, `int* raw_woken_ptr() noexcept`.
  - `IsrContext`: tiny non-default-constructible capability token (`IDF_CPP_FORCE_INLINE explicit IsrContext(IsrYieldToken& token) noexcept`) with `IDF_CPP_FORCE_INLINE` `yield_token()` and `request_yield()`.
- **`IsrCallback<R(IsrContext, Args...)>` & `IsrCallback<R(IsrContext, Args...) noexcept>` (`AUD-010`):**
  - Non-virtual, trivially copyable 2-word `{trampoline_fn_ptr, void* ctx}` (`sizeof == 8 B` on Xtensa).
  - Compile-time concept **`IsrSafeCallable<F, R, Args...>`**:
    - `std::is_trivially_copyable_v<std::remove_const_t<F>>`
    - `!std::is_polymorphic_v<std::remove_const_t<F>>`
    - `std::is_nothrow_invocable_r_v<R, F&, IsrContext, Args...>`
  - **Mandatory Anti-COMDAT IRAM Dispatch (`00_GCC15_CPP_PROBE_REPORT.md` §5.1 & `AUD-010`):**
    - **BOTH** `IsrCallback::from_function<Fn>()` AND `IsrCallback::bind(Callable&)` / `bind(const Callable&)` MUST delegate to **internal-linkage `static IDF_CPP_IRAM_ATTR` free function templates** inside `namespace detail`:
      - `template <auto Fn, typename R, typename... Args> static IDF_CPP_IRAM_ATTR R isr_fn_trampoline(void*, IsrContext, Args...) noexcept`
      - `template <typename Callable, typename R, typename... Args> static IDF_CPP_IRAM_ATTR R isr_obj_trampoline(void* ctx, IsrContext, Args...) noexcept`
      - `template <typename Callable, typename R, typename... Args> static IDF_CPP_IRAM_ATTR R isr_const_obj_trampoline(const void* ctx, IsrContext, Args...) noexcept` (stored via uniform `void*` / `const void*` union without `const_cast` UB!).
    - Never mark any `class::static` member template of `IsrCallback` with `IDF_CPP_IRAM_ATTR`!
    - Rvalue binding is explicitly deleted (`template <typename F> static auto bind(const F&&) = delete("IsrCallback::bind requires a DRAM/static lvalue whose lifetime outlives ISR registration");`).
    - All ISR-callable methods (`invoke`, `trampoline`, `context`, `is_bound`, `operator bool`) are marked **`IDF_CPP_FORCE_INLINE`** so `-Os` never emits weak out-of-line bodies into Flash `.text`.

---

### Archetype 8 — Typed Event Loops (`idf_cpp/core/dma_and_event_concepts.hpp`, `AUD-006`)
- **`EventPayload<T>` & `EventDescriptor<E>` Concepts:**
  ```cpp
  IDF_CPP_EXPORT template <typename T>
  concept EventPayload =
      std::is_void_v<T> ||
      (std::is_trivially_copyable_v<T> && !std::is_polymorphic_v<T>);

  IDF_CPP_EXPORT template <typename E>
  concept EventDescriptor =
      requires {
          { E::base() } noexcept -> std::convertible_to<const char *>;
          { E::kId } -> std::convertible_to<int32_t>;
          typename E::Payload;
          requires EventPayload<typename E::Payload>;
      };
  ```
  - Accepting `{ E::base() } noexcept -> std::convertible_to<const char*>` supports **both** existing ESP-IDF `extern esp_event_base_t const WIFI_EVENT` C bases (which are non-constexpr runtime pointers) and C++ `EventTag`s!
  - Allowing trivially copyable non-polymorphic pointers in `EventPayload` supports ESP-IDF events that post handle pointers (e.g., `esp_eth_handle_t`).
- **Canonical Pointer-Identity Base Storage (`AUD-006`):**
  ```cpp
  IDF_CPP_EXPORT template <FixedString Base>
  struct EventBaseStorage {
      static inline constexpr FixedString<Base.capacity() + 1> kValue = Base;
      [[nodiscard]] static constexpr const char *base() noexcept { return kValue.c_str(); }
  };

  IDF_CPP_EXPORT template <FixedString Base, int32_t Id, EventPayload PayloadT = void>
  struct EventTag {
      using Payload = PayloadT;
      static constexpr int32_t kId = Id;
      [[nodiscard]] static constexpr const char *base() noexcept {
          return EventBaseStorage<Base>::base();
      }
  };
  ```
  *Guarantee:* `EventTag<"APP", 1, int>::base() == EventTag<"APP", 2, void>::base()` is **pointer-equal** across all IDs, payloads, and translation units (`inline` variable storage), matching `esp_event.c`'s `base_node->base == post.base` pointer comparison!

---

### Archetype 9 — Concurrency & Execution Contexts (Core Contract for Phase 2 `idf_cpp_rtos`)
- `idf_cpp_core` stays FreeRTOS-header-free (`REQUIRES esp_common log soc` only) while establishing the compile-time execution-context split via `IsrContext` and `IsrYieldToken`.
- Layer-1 drivers are **100% coroutine-free** (`ADR-003`). Optional Layer-2 `idf_cpp::async` sits strictly above Layer 1.
- FreeRTOS headers always follow `"freertos/FreeRTOS.h" // IWYU pragma: keep`.

---

### Archetype 10 — Multi-SoC Capability Gating (`idf_cpp/core/soc_caps.hpp`, `AUD-016`)
- Raw `soc/soc_caps.h` omits unsupported booleans and occasionally defines `(0)` (`SOC_SUPPORT_COEXISTENCE`, `SOC_BLE_DEVICE_PRIVACY_SUPPORTED`).
- **Mandatory Normalization Rule:** Normalize every capability via `#if defined(SOC_X) && (SOC_X)` into `inline constexpr bool` / `uint32_t` traits inside `namespace idf_cpp::soc::caps` (aliased as `idf_cpp::caps`). Clearly distinguish **silicon capability** traits (`SOC_*`) from **build configuration** constants (`CONFIG_*`).
- **Cache & DMA Alignment Formula (`AUD-016`):**
  - `kInternalDmaAlignment`: `CONFIG_CACHE_L1_CACHE_LINE_SIZE` when `CONFIG_SOC_CACHE_INTERNAL_MEM_VIA_L1CACHE` is enabled, else `4U` (matching `DRAM_DMA_ALIGNED_ATTR` in `esp_attr.h`).
  - `kDataCacheLineSize`:
    1. `#if defined(CONFIG_CACHE_L1_CACHE_LINE_SIZE)` → `CONFIG_CACHE_L1_CACHE_LINE_SIZE`
    2. `#elif defined(CONFIG_ESP32S3_DATA_CACHE_LINE_SIZE)` → `CONFIG_ESP32S3_DATA_CACHE_LINE_SIZE`
    3. `#elif defined(CONFIG_ESP32S2_DATA_CACHE_LINE_16B) && CONFIG_ESP32S2_DATA_CACHE_LINE_16B` → `16U`
    4. `#elif defined(CONFIG_ESP32S2_DATA_CACHE_LINE_32B) && CONFIG_ESP32S2_DATA_CACHE_LINE_32B` → `32U`
    5. `#else` → `32U` (ESP32 default / fallback).
- **Mandatory Coverage in `idf_cpp/core/soc_caps.hpp`:**
  - Target identity: `kIsEsp32`, `kIsEsp32S2`, `kIsEsp32S3`, `kTargetName`.
  - CPU & memory geometry: `kCpuCores`, `kHasFpu`, `kHasMultipleCores`, `kGpioPinCount`, `kHasRtcMem`, `kHasSpiram`, `kHasSpiramDma`, `kInternalDmaAlignment`, `kDataCacheLineSize`.
  - All 7 `ADR-009` polyfill capability traits (`kHasDedicatedGpio`, `kHasEtm`, `kHasParlio`, `kHasI2sI80Lcd`, `kHasLcdcamI80Lcd`, `kHasLcdI80`, `kHasLcdRgb`, `kHasDac`, `kHasSdm`, `kHasLedc`, `kHasAsyncMemcpy`, `kHasGdma`, `kHasCpDma`, `kHasHmac`, `kHasDigSign` [`SOC_DIG_SIGN_SUPPORTED`], `kHasRmt`).
  - Core S0/S1 & forward traits: `kHasWifi`, `kHasBt`, `kHasBle`, `kHasBtClassic`, `kHasUsbOtg`, `kHasUsbSerialJtag`, `kHasEmac`, `kHasMcpwm`, `kHasSdmmcHost`, `kHasSystimer`, `kHasTempSensor`, `kHasSpiMemAutoSuspend`, `kHasCoexistence`.
  - Capability concepts: `Supported<bool Cap>`, `HasDedicatedGpio`, `HasDac`, `HasAsyncMemcpy`, `HasGdma`, `HasHmac`, `HasDigSign`, `HasBtClassic`, `HasBle`, `HasUsbSerialJtag`, `HasEtm`, `HasParlio`, `HasRmt`, `HasWifi`.

---

### Archetype 11 — Zero-Copy Strings, Views, MAC & Two-Header `idf_cpp::log`

#### A. `idf_cpp/core/string_and_bytes.hpp` (`AUD-013`)
- **`template <std::size_t N> requires (N >= 1) struct FixedString`:**
  - Structural NTTP class (`char data[N]{};`, invariant `data[N - 1] == '\0'`).
  - Constructible from `const char (&lit)[N]`. Exposes `size()` (`N - 1`), `capacity()` (`N - 1`), `c_str()`, `view()`, `operator==`, `operator<=>`.
- **`class zstring_view`:**
  - Non-owning null-terminated string view (`data_ != nullptr && data_[size_] == '\0'`).
  - Default-constructible to `""`.
  - **`consteval` literal constructor (`AUD-013`):** `template <std::size_t N> requires (N >= 1) consteval zstring_view(const char (&lit)[N]) noexcept` — enforces compile-time constant string literals (rejects runtime mutable `char buf[64]` arrays!), checks `lit[N - 1] == '\0'`, and computes exact length up to first `'\0'`.
  - **`constexpr` `FixedString` constructor:** `template <std::size_t N> constexpr zstring_view(const FixedString<N>& str) noexcept` (usable on runtime `FixedString` values such as `MacAddress::to_fixed_string()`).
  - **Constrained string-like constructor:** Accepts lvalue `const S&` where `S` provides `{ s.c_str() } -> std::same_as<const char*>` and `{ s.size() } -> std::convertible_to<std::size_t>` (e.g., `std::string` without pulling `<string>` into Core!).
  - **Deleted unsafe constructors (`P2573`):**
    - `zstring_view(std::string_view) = delete("std::string_view is not guaranteed null-terminated; pass a string literal, FixedString, or zstring_view::from_c_str()");`
    - `zstring_view(std::nullptr_t) = delete("zstring_view cannot be constructed from nullptr; use default zstring_view{} or try_from_c_str()");`
  - **Factories:** `static constexpr zstring_view from_c_str(const char* s) noexcept` (`nullptr` → `""`), `static constexpr std::optional<zstring_view> try_from_c_str(const char* s) noexcept` (`nullptr` → `std::nullopt`).
  - **Slicing safety:** `remove_prefix(std::size_t n)` preserves null-termination and returns `zstring_view`; `substr(...)` returns `std::string_view` (NOT `zstring_view`).
- **`class MacAddress`:**
  - 6-byte trivially copyable value type (`std::array<uint8_t, 6>`).
  - Zero `<format>` bloat: `parse(std::string_view)` uses integer `<charconv>` (`std::from_chars(..., 16)`), returning `Result<MacAddress>` (`Error::invalid_mac()` on malformed input).
  - `to_fixed_string(char sep = ':', bool uppercase = true) const noexcept -> FixedString<18>` and `format_to(std::span<char> out, ...) -> Result<std::size_t>`.

#### B. Two-Header `idf_cpp::log` (`idf_cpp/core/log.hpp`, `src/log.cpp`, opt-in `idf_cpp/core/log_format.hpp`) (`AUD-001`–`AUD-005`, `AUD-017`, `AUD-019`)
- **Binary Mode Guard (`AUD-002`):**
  - `static_assert(!ESP_LOG_MODE_BINARY_EN, "idf_cpp::log C++ printf wrappers require text log mode (CONFIG_LOG_MODE_TEXT_EN)");` — prevents immediate `LoadProhibited` crash from missing `ESP_LOG_ARGS_TYPE(...)`.
- **`enum class Level : uint8_t` (`AUD-004`):**
  - Strictly `None = 0`, `Error = 1`, `Warn = 2`, `Info = 3`, `Debug = 4`, `Verbose = 5` (NO `Max` enumerator — prevents OOB indexing into `s_lvl_name[ESP_LOG_MAX]`).
  - `inline constexpr std::size_t kLevelCount = static_cast<std::size_t>(ESP_LOG_MAX);`
  - `to_esp_level(Level)` and `from_esp_level(esp_log_level_t)` clamp values `> Verbose` safely to `Level::Verbose` / `ESP_LOG_VERBOSE`.
- **ODR-Safe Compile-Time Level Filtering (`AUD-003`):**
  - `inline constexpr Level kGlobalMaxCompiledLevel = from_esp_level(static_cast<esp_log_level_t>(CONFIG_LOG_MAXIMUM_LEVEL));` (ODR-safe across all TUs).
  - **Per-TU `LOG_LOCAL_LEVEL` Support:** Header-inline frontends (`write`, `error`, `warn`, `info`, `debug`, `verbose`, `Logger<Tag, LocalMax>`, `log_hex`, `log_chars`, `log_hexdump`, `constrained_log`) accept a defaulted NTTP `Level LocalMax = from_esp_level(static_cast<esp_log_level_t>(LOG_LOCAL_LEVEL))` (instantiating distinct ODR-safe specializations per TU `LocalMax`) and gate emission with `if constexpr (level <= LocalMax)` (or runtime `if (level <= LocalMax)`) **before** forwarding to out-of-line `detail::*_impl` in `src/log.cpp`!
  - Also provide a TU-local macro `IDF_CPP_LOG_LOCAL_LEVEL` expanding to `::idf_cpp::log::from_esp_level(static_cast<esp_log_level_t>(LOG_LOCAL_LEVEL))` and `constexpr bool is_level_enabled(Level level, Level local_max) noexcept` (zero ODR violation!).
- **`struct LogConfig` (`AUD-017`):**
  - Declaration-order aggregate (`Level level`, `bool constrained_env`, `bool require_formatting`, `bool disable_color`, `bool disable_timestamp`, `bool binary_mode`).
  - `constexpr esp_log_config_t to_esp_config() const noexcept` builds raw `uint32_t` bitmask using `ESP_LOG_CONFIG_*` masks and assigns `cfg.data = bits;` (zero union punning, zero GNU statement expressions; backed by `static_assert(sizeof(esp_log_config_t) == sizeof(uint32_t))`).
- **Log V1 + Log V2 Runtime Dispatch (`AUD-001`, `AUD-002`):**
  - Task-context `detail::write_impl(LogConfig cfg, const char* tag, const char* fmt, ...)`:
    - When `ESP_LOG_VERSION == 2`: calls `esp_log_va(cfg.to_esp_config(), tag, fmt, args)`.
    - When `ESP_LOG_VERSION == 1`: respects `esp_log_level_get(tag)` / master level and formats `[color][L] (ts) tag: <msg>[reset]\n` cleanly via `esp_log_write` / `esp_log_writev` (so downstream users on default IDF V1 Kconfig still work!).
  - **`log_with_config(LogConfig cfg, zstring_view tag, const char* fmt, ...)`:** Explicitly documented as **task-context only** unless routed through `constrained_log` (never misleads callers into calling a Flash function with cache disabled).
  - **`constrained_log<LocalMax>(Level level, const char* dram_tag, const char* dram_fmt, ...)` (`AUD-001`):**
    - Placed in **`IDF_CPP_IRAM_ATTR`** (and calls an `IDF_CPP_IRAM_ATTR` implementation!).
    - When `ESP_LOG_VERSION == 2 && ESP_LOG_API_CONSTRAINED_ENV_SAFE`: calls `esp_log_va` with `ESP_LOG_CONFIG_CONSTRAINED_ENV | ESP_LOG_CONFIG_DIS_COLOR | ESP_LOG_CONFIG_DIS_TIMESTAMP`.
    - When `ESP_LOG_VERSION == 1 || !ESP_LOG_API_CONSTRAINED_ENV_SAFE`: routes through `IDF_CPP_IRAM_ATTR` header-inline `esp_rom_printf` fallback (never calls `esp_log_va` into Flash `vprintf` and avoids pulling ~1.2 KB `esp_rom_vprintf` into IRAM!).
- **Runtime Level Control & Master Level:**
  - `set_level(zstring_view tag, Level)`, `set_all_levels(Level)` (`"*"`), `get_level(zstring_view tag)`, `default_level()`.
  - `inline constexpr bool kHasMasterLevel` (`#if defined(CONFIG_LOG_MASTER_LEVEL) && CONFIG_LOG_MASTER_LEVEL`); when enabled, exposes `set_master_level(Level)` and `get_master_level()`.
- **Buffer Dumps (`std::span<const std::byte>`):**
  - `log_hex<LocalMax>`, `log_chars<LocalMax>`, `log_hexdump<LocalMax>` check `LocalMax` in header, then forward to `detail::*_impl` in `src/log.cpp` which loops in `<= 65520`-byte (`4095 * 16`) chunks so `uint16_t` `esp_log_buffer_*_internal` never silently truncates.
- **`ScopedVprintfRedirect` (`AUD-005`):**
  - `ScopedVprintfRedirect() = delete;`
  - `ScopedVprintfRedirect(std::nullptr_t) = delete("vprintf redirect callback must be non-null");`
  - `[[nodiscard]] static Result<ScopedVprintfRedirect> create(vprintf_like_t fn) noexcept` — returns `std::unexpected(Error::invalid_arg())` if `fn == nullptr`; otherwise installs `fn` via `esp_log_set_vprintf(fn)` and stores non-null `prev_`.
  - Move-only: move ctor steals `std::exchange(other.prev_, nullptr)`; move assignment guards `this == &other`, calls `restore()`, then steals `other.prev_`.
  - `restore()` and `~ScopedVprintfRedirect()` guard `if (prev_ != nullptr) { esp_log_set_vprintf(std::exchange(prev_, nullptr)); }`.
  - Documented as requiring re-entrant callbacks and strict LIFO nesting.
- **Timestamps:** `timestamp_ms()`, `early_timestamp_ms()`, `system_timestamp()` (`zstring_view::from_c_str(esp_log_system_timestamp())`).
- **Opt-In Header `idf_cpp/core/log_format.hpp` (`AUD-019`, STRICTLY EXCLUDED from `core.hpp` and `idf_cpp/idf_cpp.hpp`):**
  - `template <std::size_t StackBufSize = 192, Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL, typename... Args> requires (StackBufSize >= 2) void log(Level level, zstring_view tag, std::format_string<Args...> fmt_str, Args&&... args) noexcept`:
    - Checks `if (level > LocalMax || level == Level::None) return;` BEFORE formatting.
    - Uses `const auto res = std::format_to_n(buf, StackBufSize - 1, fmt_str, std::forward<Args>(args)...); *res.out = '\0';` (**NEVER** `buf[res.size]`!).
    - Emits via `idf_cpp::log::detail::write_formatted_line(level, tag.c_str(), buf)`.
  - Convenience functions `error`, `warn`, `info`, `debug`, `verbose` and `template <FixedString Tag, std::size_t StackBufSize = 192> struct FormatLogger` (`FormatLogger<"MOD">::info("x={}", x)`).

---

### Archetype 12 — Wrap vs. Adapt vs. Defer Policy (Phases 2–6)

| Category | Policy | Concrete Examples |
| :--- | :--- | :--- |
| **Defer to ISO C++26** | Do **not** wrap C APIs that ISO C++ already models cleanly with zero overhead | `<atomic>`, `<chrono>`, `<bit>`, `<charconv>` (integer), `<span>`, `<filesystem>` (mounted via VFS adapter), `<thread>`/`<mutex>` (configured via `ScopedPthreadConfig`) |
| **Thin RAII Adapter** | Wrap lifecycle/ownership/lock/zeroization hazards without duplicating upstream APIs (`ADR-010`) | `ScopedVprintfRedirect`, `ScopedPthreadConfig`, `esp_vfs_fat` mount guard, NimBLE `HostSession` + `os_mbuf`, LwIP RAII socket + `SockAddr` + `TcpipCoreLock`, `PsaKeyHandle` + bounded PSA multi-part ops, `UniqueProtobufMessage` |
| **Rich C++26 Driver Wrapper** | Full 12-archetype wrap (two-phase `create()`, `TypestateHandle`, `ParentAnchor`/`ChildHandle`, `IsrCallback`, `DmaSafePayload`/`AsyncTransferHandle`, `ADR-009` polyfills) | GPIO/`PinBundle`, I2C, SPI, UART, RMT/`ProtocolEncoder`, LEDC/MCPWM, ADC/DAC/`AnalogOutput`, GDMA/`AsyncMemcpy`, Wi-Fi, Netif, NVS, OTA, Security/HMAC/DS |

---

## 5. `idf_cpp_core` File Manifest & Acyclic Include DAG (`AUD-020`)

**Acyclic Include DAG (strictly bottom-up; zero cycles):**
1. `export.hpp` ← *(ESP-IDF `esp_attr.h`, `esp_idf_version.h` + stdlib only)*
2. `soc_caps.hpp` ← `export.hpp` + `soc/soc_caps.h` + `sdkconfig.h`
3. `result.hpp` ← `export.hpp` + `esp_err.h`
4. `traits_and_units.hpp` ← `export.hpp`
5. `string_and_bytes.hpp` ← `export.hpp`, `result.hpp`
6. `handle.hpp` ← `export.hpp`, `result.hpp`
7. `callback_and_isr.hpp` ← `export.hpp`
8. `dma_and_event_concepts.hpp` ← `export.hpp`, `result.hpp`, `soc_caps.hpp`, `string_and_bytes.hpp`
9. `log.hpp` ← `export.hpp`, `result.hpp`, `string_and_bytes.hpp` + `esp_log*.h` + `esp_rom_sys.h`
10. `core.hpp` ← re-exports 1–9 (`// IWYU pragma: export`) + `namespace idf_cpp` aliases (**excludes `log_format.hpp`**)
11. `log_format.hpp` *(opt-in only)* ← `export.hpp`, `log.hpp`, `string_and_bytes.hpp`, `<format>`

| File | Responsibility | Included by `core.hpp` / `idf.hpp`? |
| :--- | :--- | :---: |
| `include/idf_cpp/core/export.hpp` | `IDF_CPP_EXPORT`, `Version`, `idf_version()`, `library_version()`, `idf_version_string()`, `VerificationTier`, placement/compiler macros (`IDF_CPP_RTC_IRAM_ATTR`, `IDF_CPP_DRAM_STR_LITERAL`, `IDF_CPP_FORCE_INLINE`) | Yes |
| `include/idf_cpp/core/soc_caps.hpp` | Normalized `idf_cpp::soc::caps` traits (`kInternalDmaAlignment`, S0/S2/S3 `kDataCacheLineSize`, all 7 `ADR-009` polyfills) & capability concepts | Yes |
| `include/idf_cpp/core/result.hpp` | `Error` (no `operator bool()`), `errc::*`, `Result<T>`, `Status`, `DomainErrorConvertible`, `make_status`, `to_result`, `error_name`, `error_name_to_buf`, move-safe `IDF_CPP_RETURN_IF_ERROR*` | Yes |
| `include/idf_cpp/core/traits_and_units.hpp` | `enable_bitmask_operators`, `BitmaskEnum` (unsigned), `Flags<E>`, `enable_strong_arithmetic`, `StrongValue<Tag, Rep>`, 10 strong units, `ScopeExit<F>` | Yes |
| `include/idf_cpp/core/string_and_bytes.hpp` | `FixedString<N>` (`N >= 1`), `zstring_view` (`consteval` literal ctor, deleted `string_view`/`nullptr_t`), `MacAddress` (`<charconv>`) | Yes |
| `include/idf_cpp/core/handle.hpp` | `HandleTraits`, `UniqueHandle<Traits>`, `BorrowedHandle<Traits>`, `TypestateHandle<Traits, StateTag>`, `ParentAnchor<Tag>`, `ChildHandle<Traits, ParentTag>` | Yes |
| `include/idf_cpp/core/callback_and_isr.hpp` | `nontype`, 4-spec `FunctionRef<Sig>`, `TaskCallback<Sig>`, `IsrYieldToken` (`int woken_`), `IsrContext`, `IsrSafeCallable`, `IsrCallback<Sig>` (internal-linkage `static IDF_CPP_IRAM_ATTR` trampolines for both `bind` & `from_function`) | Yes |
| `include/idf_cpp/core/dma_and_event_concepts.hpp` | `DmaSafePayload<T>`, `CacheAlignedBuffer<B>`, `AsyncTransferHandle<H>`, `EventPayload<T>`, `EventDescriptor<E>`, `EventBaseStorage<Base>`, `EventTag<Base, Id, Payload>` | Yes |
| `include/idf_cpp/core/log.hpp` | Zero-bloat `printf`-checked Log v2+v1 (`Level` without `Max`, `LogConfig`, ODR-safe `LocalMax` frontends, `Logger<Tag>`, `IDF_CPP_IRAM_ATTR` `constrained_log`, chunked `log_hex`/`chars`/`hexdump`, `ScopedVprintfRedirect::create()`, timestamps) | Yes |
| `include/idf_cpp/core/core.hpp` | Core umbrella (`// IWYU pragma: export`, re-exports into `namespace idf_cpp`) | Yes (via `idf_cpp/idf_cpp.hpp`) |
| `include/idf_cpp/core/log_format.hpp` | Opt-in stack-buffered `std::format_to_n` (`StackBufSize >= 2`, `*res.out = '\0'`, `FormatLogger<Tag>`) | **NO (Strictly Opt-In)** |
| `src/core.cpp` | Out-of-line `error_name`, `error_name_to_buf`, `idf_version_string` (`0` `<format>`/`__cxa_*` symbols) | Compiled lib |
| `src/log.cpp` | Out-of-line `idf_cpp::log::detail::*_impl` (V2+V1 text, `IDF_CPP_IRAM_ATTR` constrained path, chunked buffer dumps, `ScopedVprintfRedirect`, timestamps; `0` `<format>`/`__cxa_*` symbols) | Compiled lib |

---

## 6. Red-Team Audit Resolution Log (`charter_redteam_audit.md`)

All `20 / 20` findings (`7 BLOCKER`, `9 MAJOR`, `4 MINOR`) resolved in Rev 2 above:
- **BLOCKERs (`AUD-001`–`AUD-007`):** `AUD-001` (IRAM-safe `constrained_log` with `ESP_LOG_VERSION==2 && ESP_LOG_API_CONSTRAINED_ENV_SAFE` + ROM fallback; `log_with_config` task-only), `AUD-002` (`static_assert(!ESP_LOG_MODE_BINARY_EN)` + Log V1 fallback in `src/log.cpp`), `AUD-003` (ODR-safe `kGlobalMaxCompiledLevel` + per-TU `Level LocalMax` template frontends), `AUD-004` (removed `Level::Max`, added `kLevelCount` & clamping), `AUD-005` (`ScopedVprintfRedirect::create()` null rejection + guarded `std::exchange(prev_, nullptr)` restore/move), `AUD-006` (`EventDescriptor` `{ E::base() }`, canonical `EventBaseStorage<Base>`, relaxed `EventPayload`), `AUD-007` (locked `TypestateHandle::transition` / `transition_preserving` + per-state `t.destroy(StateTag{}, p)` hook).
- **MAJORs (`AUD-008`–`AUD-016`):** `AUD-008` (`IDF_CPP_EXPORT` `[module.interface]` grammar rules), `AUD-009` (ISO `P0792` 4-spec `FunctionRef` allowing synchronous temporaries + `nontype`), `AUD-010` (`detail::isr_fn_trampoline` static IRAM template + `IDF_CPP_FORCE_INLINE` + `int woken_` + `const Callable&`), `AUD-011` (`ParentAnchor`/`ChildHandle` zero-atomic-traffic move + `release()` decrement + `mutable std::atomic` `acq_rel`), `AUD-012` (unsigned `BitmaskEnum` + `Flags<E>` return types), `AUD-013` (`consteval` `zstring_view` literal ctor + `FixedString<N >= 1>` + `try_from_c_str`), `AUD-014` (`auto&&` move-only-safe `IDF_CPP_RETURN_IF_ERROR*` + `__LINE__` names), `AUD-015` (locked `Error` constants + removed inverted `operator bool()`), `AUD-016` (S2 16B/32B `kDataCacheLineSize` + `IDF_CPP_RTC_IRAM_ATTR` + `IDF_CPP_DRAM_STR_LITERAL`).
- **MINORs (`AUD-017`–`AUD-020`):** `AUD-017` (`LogConfig::to_esp_config()` `.data` bitmasks), `AUD-018` (`enable_strong_arithmetic` + `to_hz_u64()`), `AUD-019` (`StackBufSize >= 2` + `*res.out = '\0'` + `FormatLogger<Tag>`), `AUD-020` (`error_name_to_buf` null+`strnlen` + explicit acyclic DAG).
