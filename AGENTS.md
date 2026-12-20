# `esp-idf-cpp` — Agent Constitution & Development Guidelines

This document is the authoritative ruleset for all human developers, AI agents, subagents, auditors, and `/swarm` workers operating inside this repository. Every design, implementation, and test decision must comply with the rules below and the Architecture Decision Records in [docs/DECISIONS.md](docs/DECISIONS.md).

---

## 1. Project Identity & Reference Sources
- **Framework:** ESP-IDF `v6.1` (`$IDF_PATH`, git tag `v6.1`, 146 components).
- **Build Minimum:** CMake `3.22.1` (`cmake_minimum_required(VERSION 3.22.1)`).
- **Compiler:** `xtensa-esp32-elf-g++` `15.2.0` (`-std=gnu++26`), `esp-clang` / `esp-clangd` `21.1.3`.
- **Motivating Use Case:** Built to make real-world ESP-IDF v6.1+ firmware (Wi-Fi/BLE provisioning, TLS, OTA, mDNS, NVS) memory-safe and ergonomic in `-fno-exceptions -fno-rtti` C++26.
- **License:** MIT (`LICENSE`).

---

## 2. Multi-Component Library Layout & Naming Conventions
- **Component Structure:**
  - Domain libraries live under `components/idf_cpp_<domain>/` (e.g., `idf_cpp_core`, `idf_cpp_rtos`, `idf_cpp_gpio`, `idf_cpp_wifi`).
  - `components/idf_cpp/` is the umbrella meta-component re-exporting enabled domain packages via `#include "idf_cpp/idf_cpp.hpp"`.
  - Root `CMakeLists.txt` + `main/` serves as the unified Unity verification harness and generates a single root `compile_commands.json` (mirrored from `build/compile_commands.json` via `touch_sync`) so `esp-clangd` indexes the entire multi-component library cleanly.
- **Public Header & Namespace Convention (`ADR-002`):**
  - Public include path: `#include "idf_cpp/<domain>/<header>.hpp"` (e.g., `#include "idf_cpp/core/result.hpp"`).
  - Namespace: `idf_cpp::<domain>` (core primitives in `idf_cpp::core` are also aliased into `namespace idf_cpp`).
  - Header/source separation: Declarations live in `include/idf_cpp/<domain>/*.hpp`; non-inline / out-of-line implementations live in `src/*.cpp`.
  - **Module-Readiness (`IDF_CPP_EXPORT`):** Mark public API declarations with `IDF_CPP_EXPORT` (defined in `idf_cpp/core/export.hpp`) and avoid leaking C preprocessor macros out of public `.hpp` headers when avoidable so optional C++20 module wrappers (`export module idf_cpp.<domain>;`) remain straightforward.

---

## 3. Mandatory C++26 Embedded Constraints & Coding Standards (`ADR-003`)

1. **Zero-Overhead Non-Throwing Runtime (`-fno-exceptions -fno-rtti`):**
   - `CONFIG_COMPILER_CXX_EXCEPTIONS=n` and `CONFIG_COMPILER_CXX_RTTI=n` are mandatory defaults.
   - **NEVER** use `throw`, `try`, `catch`, `dynamic_cast`, `typeid`, or exception-throwing stdlib functions (`std::stoi`, `std::stol`, `std::stoul`, `std::stof`). Use `<charconv>` (`std::from_chars`) for numeric parsing.
   - All fallible APIs return `[[nodiscard]] idf_cpp::Result<T>` (`std::expected<T, idf_cpp::Error>`) or `[[nodiscard]] idf_cpp::Status` (`std::expected<void, idf_cpp::Error>`), or domain-typed error variants convertible/inspectable without exceptions.
2. **IRAM & ISR Safety (Critical — Flash Vtable Hazard):**
   - Per ESP-IDF's C++ guide (`docs/en/api-guides/cplusplus.rst`), C++ vtables reside in Flash and crash when Flash cache is disabled (e.g., SPI flash writes, NVS, OTA).
   - **NEVER** perform virtual dispatch, heap allocation, or exception/RTTI operations inside `IRAM_ATTR` or ISR-safe callbacks.
   - Separate ISR callbacks (`IsrCallback`: non-virtual static `IRAM_ATTR` trampoline + `IsrYieldToken`) from task-context callbacks (`TaskCallback`: `std::move_only_function` / `std::function_ref`).
3. **Coroutines & Async Policy:**
   - Layer-1 core wrappers must be **100% coroutine-free** (callbacks, RAII tokens, FreeRTOS primitives).
   - An optional Layer-2 `idf_cpp::async` coroutine/sender facade may sit strictly above Layer 1; never force coroutines into core drivers.
4. **C++26 Syntax & GCC 15.2.0 Rules:**
   - **Designated Initializers:** C++26 requires members to appear in **exact declaration order**, with **no** nested designators, array designators, or mixed designated/positional initializers. Wrap/abstract C `*_config_t` structs rather than forcing users to fight C99 `*_DEFAULT_CONFIG()` macros directly.
   - **Toolchain Reality:** C++26 Contracts (`P2900`) and Reflection (`P2996`) are not available in GCC 15.2.0; enforce contracts via C++20/26 `requires` concepts, strong types, typestate moves, `static_assert`, and `std::expected`.
   - **Avoid Binary Bloat:** Never include `<iostream>` in library headers or runtime paths (~200 KB binary bloat). Use `ESP_LOGx` macros (or thin `std::format` / `std::source_location` wrappers over `esp_log`) and `std::string_view` / `zstring_view`.
5. **Memory & Resource Ownership:**
   - **Zero Manual Ownership:** All opaque C handles (`*_handle_t`, `nvs_handle_t`, `psa_key_id_t`, `esp_timer_handle_t`, sockets/FDs) must be owned by move-only RAII classes (`UniqueHandle<Tag>`) with two-phase `static Result<T> create(...)` factories.
   - **Null-Termination Safety:** Never pass raw `std::string_view` directly to a C FFI expecting `const char *` unless null-termination is guaranteed by a `zstring_view` type or bounded copy.
   - **DMA & Cache Lifetimes:** Never allow an asynchronous DMA transfer to outlive the buffer it writes/reads; pair DMA transfers with RAII/pinned transfer tokens whose destructor cancels or awaits completion before buffer release, and honor `MALLOC_CAP_DMA` / `SOC_CACHE_LINE_SIZE` alignment.
6. **Clangd Strict IWYU & Flag Hygiene:**
   - `.clangd` enforces `UnusedIncludes: Strict` and `MissingIncludes: Strict`.
   - Always include `freertos/FreeRTOS.h` **before** any other FreeRTOS header with `// IWYU pragma: keep`:
     ```cpp
     #include "freertos/FreeRTOS.h" // IWYU pragma: keep
     #include "freertos/task.h"
     ```
   - Use `// IWYU pragma: export` inside umbrella headers like `include/idf_cpp/idf_cpp.hpp`.
7. **Classic ESP32 (`S0`) IRAM & Sdkconfig Constraints:**
   - Classic ESP32 lacks `SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND`. Never disable `CONFIG_LOG_IN_IRAM`, `CONFIG_ESP_SYSTEM_IN_IRAM`, or `CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM`. Use `CONFIG_HEAP_PLACE_FUNCTION_INTO_FLASH=y` for IRAM savings.
8. **Two-Tier Documentation Standard (Delta-Only + 100% Self-Contained):**
   - Follow [`01_CPP_CORE_CHARTER.md`](docs/internal/phase1/01_CPP_CORE_CHARTER.md) §1.5: Tier A (`.hpp` symbol contracts) documents **only** non-obvious contracts/invariants/IRAM/error semantics without tautological boilerplate or `.cpp` duplication; Tier B (`docs/api/<domain>.md`) gives complete self-contained ESP-IDF domain documentation (concepts, state machines, `CONFIG_*` tables, S0/S1 matrices, recipes) so downstream projects never need Espressif's docs.

---

## 4. Target SoC Scope & 3-Tier Verification Discipline (`ADR-008`, `ADR-009`)

- **Active Target Scope:** **Cumulative Level S1** (`esp32`, `esp32s2`, `esp32s3`). Newer RISC-V/multimedia targets (`S2`–`S4`) are deferred architecturally, while keeping `SOC_*_SUPPORTED` capability concepts cleanly extensible.
- **Cross-Chip Polyfills:** Always honor the 7 approved Cross-Chip Unified Polyfill abstractions (`PinBundle`, `SignalRoute`, `ParallelTxStream`, `AnalogOutput`, `AsyncMemcpy`, PSA `Signer`/`MacEngine`, `RmtProtocolEncoder`) so `S0` and `S1` share uniform C++26 ergonomics.
- **Mandatory 3-Tier Verification Labels:** Hardware-in-the-loop (HIL) is currently available **only for S0 (`esp32`)**. Every feature, driver, and mirrored test **MUST** carry an accurate verification-tier status—never claim hardware parity for compile-only S1 paths:
  1. **`HIL-verified [S0]`**: Compiled and executed on physical classic `esp32` hardware (plus self-tests).
  2. **`Compile-verified [S1]`**: Verified via `xtensa-esp32s2-elf-g++` / `xtensa-esp32s3-elf-g++` (`-std=gnu++26`) and `esp-clangd`, without physical S1 HIL execution.
  3. **`QEMU-verified`**: Verified under `qemu-xtensa` (`esp_develop_9.2.2_20260417`) where emulated peripherals/cores apply.

---

## 5. Code Intelligence, LSP & Compiler Gate Rules (`ADR-011`, `ADR-012`, `ADR-013`)

1. **Dual-Layer Tooling:**
   - **`codebase-memory-mcp`** (`cli` or MCP): Macro-level exploration across all 146 ESP-IDF components, 13 SoCs, and 98 `test_apps/` suites (`search_graph`, `trace_path`, `query_graph`, `get_file_outline`).
   - **LSP MCP:** Single locally extended `beruang/lsp-mcp` (`beruang-lsp-mcp`, globally linked as `beruang-lsp-mcp`) over `esp-clangd` 21.1.3 in read-only/preview-safe mode (`lsp_diagnostics`, `lsp_wait_for_diagnostics`, `lsp_hover`, `lsp_document_symbols`, `lsp_inlay_hints`, `lsp_find_definition_by_name`, `lsp_find_references_by_name`, `lsp_code_actions_preview`, `lsp_prepare_call_hierarchy`).
2. **Mandatory Coordinate Rule (`"Never guess coordinates, only derive them"`):**
   - **NEVER** guess `(line, column)` arguments for `hover`, `rename_symbol`, or `code_actions`. Always derive `line` from `get_file_outline` / `search_code` / `document_symbols` and exact 1-based `column` from regex match index (`Select-String` `.Index` or `rg --column`) first.
3. **Host RAM Discipline (7.7 GB Host RAM) & Authoritative Compile Gate:**
   - Minimize concurrent `clangd` processes: Path A direct `beruang-lsp-mcp → esp-clangd` is active (`1` shared `clangd.exe` across concurrent subagents verified in Phase 0, unconditionally locking Path A).
   - **LSP diagnostics are advisory only.** The authoritative syntax and compile gate for every `.hpp` contract, `.cpp` unit, and mirrored test is **`xtensa-esp32-elf-g++ -std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only`** (and `idf.py build`).
4. **Two-Layer Static Lint & Charter Gate:**
   - Maintain Layer 1 ([`lint/consumer.clang-tidy`](lint/consumer.clang-tidy), consumer-safe safety rules) synchronized with Layer 2 ([`.clang-tidy`](.clang-tidy) + [`main/.clang-tidy`](main/.clang-tidy), internal Charter §1.2 checks) and run `python tools/lint_charter.py --profile repo --check-elf` as part of every component gate.

---

## 6. Execution, Test-Mirroring & Hardware Protocols

- **Execution Model (`ADR-004`, `ADR-005`, `ADR-006`, `ADR-015`):**
  - **Active Consumer Fast-Track (`ADR-015`):** Execute full vertical Mode A slices (`Stage 1A → Stage 1B`) for `motivating-firmware-project` per [`docs/planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md`](docs/internal/planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md) with pre-locked cross-domain seams and `main` kept 100% link-complete, before resuming Mode B+ Hybrid across the remaining S1/Option 1 chunks.
  - **Mode B+ Hybrid Baseline (`ADR-006`):** `idf_cpp_core` implemented & tested in Phase 1 → syntax-verified `.hpp` contracts & Leg-1 test ledgers across remaining S1 chunks → **Option 4A Bounded Seam-Only `/swarm` Council** locking remaining cross-domain seams → strictly out-of-swarm Dual Global Audit → prioritized implementation + test waves.
  - **Mandatory Phase-0 Layer C Gate (`ADR-010`):** Before chunk design starts, an exhaustive per-header Option 2 audit must be presented and approved by the user to finalize exact Option 1 inclusions.
- **Anti-Groupthink Audit Invariant:**
  - Auditors and Arbiters **always** run in fresh, zero-shared-context conversations and **always read raw ESP-IDF C headers before reading the author's report**.
  - Phase 5 Global Auditors remain **strictly outside** the Phase 4 `/swarm`.
- **Contract-Anchored Three-Leg Test Mirroring (`ADR-007`):**
  - **Leg 1 (Blind Test Spec Extractor):** Sees only ESP-IDF `test_apps/*.c` → produces behavioral & assertion ledger.
  - **Leg 2 (Chunk Architect & Implementer):** Sees only public `.h`/`.rst` + Charter (never sees `test_apps/`).
  - **Leg 3 (Independent Mirror Author):** Sees Leg-1 ledger + C tests + **stripped public `.hpp` declarations only** (never implementation bodies). Runtime C invalid-arg/invalid-state tests whose failure modes are eliminated at compile time are mirrored as `static_assert(!requires{...})`.
  - **Leg 4 (Automated Compiler Gate + Independent Parity Auditor):** Compiles and audits parity chunk-by-chunk hand-in-hand.
- **Serial HIL Access Protocol (for physical `esp32` runs):**
  - The target serial port is exclusive. Headless flash/test-capture scripts must never run while an interactive monitor (`idf.py -p <serial-port> monitor`) is attached.
- **Signed Git Commit Policy:**
  - **No unsigned commits:** Never pass `--no-gpg-sign` or generate unsigned commits. Sign commits with your configured GPG/SSH signing key, and never amend or rebase commits already pushed to `origin`.
