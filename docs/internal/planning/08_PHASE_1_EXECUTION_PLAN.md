# 08 — Self-Contained Phase 1 Execution Plan (`idf_cpp_core` & Core Charter)

> [!IMPORTANT]
> **Fresh-Conversation Cold-Start Contract.**
> This document is the authoritative, self-contained **Phase 1 Execution Specification** for a fresh **Gemini 4 Neon (High)** coordinator session (preferred over `Orchestrator (Neon)` execution turns per empirical R1–R4 tier mapping in [`DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md) §1 so every `Model="inherit"` Red-Team Auditor unconditionally runs on `gemini-4-neon-high`). Read §1 orientation files first, execute Workstreams 1.1–1.4 in order, and **PAUSE cleanly at Workstream 1.5** to let the user plug in physical classic `esp32` hardware on `<serial-port>` for `HIL-verified [S0]` validation before creating the final Phase 1 GPG-signed commit.

---

## 0. Mission Statement, Locked `/grill-me` Decisions & Non-Goals

Phase 1 empirically probes Xtensa GCC `15.2.0` (`-std=gnu++26 -fno-exceptions -fno-rtti`), establishes and red-team-audits the universal **12-Archetype C++26 Core Charter**, implements and builds the complete **`idf_cpp_core`** component (`components/idf_cpp_core/` + `components/idf_cpp/`), mirrors all `esp_common` (`3`) + `log` (`6`) `TEST_CASE`s plus archetype/negative compile-time proofs via the **Contract-Anchored Three-Leg Method (`ADR-007`)**, and verifies across S0/S1 GCC, `esp-clangd`, `qemu-system-xtensa` (`esp32` & `esp32s3`), and physical `<serial-port>` `esp32` HIL (`ADR-008`).

### Locked Decisions From Phase 0 Closure & `/grill-me` Interview (2026-11-25)
1. **Phase 0 `ADR-010` & `ADR-013` Baseline Locked:**
   - **Option A** confirmed for OpenThread (all `110` headers stay `Out-of-S1`); all **`41` `Include-*`** headers (`20` `Include-Opt1`, `15` `Include-Micro`, `6` `Include-Bounded-PSA`) and `477` deferred/excluded/`Out-of-S1` rows in [`04_LAYER_C_PER_HEADER_AUDIT.md`](../phase0/04_LAYER_C_PER_HEADER_AUDIT.md) are approved.
   - **Path A** (`beruang-lsp-mcp` → shared single `esp-clangd 21.1.3`) is unconditionally locked (`clangd.exe == 1` across parallel subagents).
2. **Featherweight `idf_cpp_core` Boundary:**
   - `components/idf_cpp_core/CMakeLists.txt` declares **`REQUIRES esp_common log soc` ONLY**.
   - Implements all 12 universal C-to-C++26 archetypes, `esp_common` error/attr/version wrappers, normalized `idf_cpp::soc::caps`, and `idf_cpp::log`.
   - Stateful/driver `C01` components (`esp_system`, `esp_task_wdt`, `efuse`, `console`, `esp_app_format`, `esp_bootloader_format`, `esp_stdio`, `esp_usb_cdc_rom_console`) remain in Chunk `C01` for Phase 2 Mode B+.
3. **Two-Header `idf_cpp::log` Binary-Size Discipline:**
   - Default [`idf_cpp/core/log.hpp`](../../../components/idf_cpp_core/include/idf_cpp/core/log.hpp) (re-exported by `core.hpp` and umbrella `idf_cpp/idf_cpp.hpp`) uses zero-bloat `printf`-checked ESP-IDF Log v2 wrappers (`esp_log(esp_log_config_t, tag, fmt, ...)`, `0 KB` `<format>` overhead) + `std::span` buffer/hex dumps + `ScopedVprintfRedirect`.
   - Separate opt-in [`idf_cpp/core/log_format.hpp`](../../../components/idf_cpp_core/include/idf_cpp/core/log_format.hpp) provides stack-buffered `std::format_string<Args...>` / `std::format_to_n` logging (empirically measured at **`34,650 B` `.text`** on Xtensa GCC 15.2.0 `-Os` per TU instantiation) and is **strictly excluded** from `core.hpp` and `idf_cpp/idf_cpp.hpp`.
4. **Interactive `<serial-port>` Physical `esp32` HIL Pause (WS 1.5):**
   - Because no `COM*` hardware is attached during automated work, Phase 1 validates S0/S1 GCC, `esp-clangd`, QEMU (`esp32` + `esp32s3`), and Leg-4 Parity Audit first, then **pauses and prompts the user** to connect physical `esp32` on `<serial-port>` to execute `HIL-verified [S0]` immediately.

### Authoritative Outputs Produced in Phase 1
- **Tools (`tools/phase1/`):**
  - `tools/phase1/gcc15_cpp_probe.py`
  - `tools/phase1/strip_hpp_bodies.py` *(reusable across Phases 2–6 for `ADR-007` Leg 3 boundary)*
  - `tools/phase1/verify_phase1_gates.py`
- **Docs & Ledgers (`docs/phase1/`):**
  - `docs/phase1/00_GCC15_CPP_PROBE_REPORT.md`
  - `docs/phase1/01_CPP_CORE_CHARTER.md`
  - `docs/phase1/C01_core_test_ledger.json`
  - `docs/phase1/shards/charter_redteam_audit.md`
  - `docs/phase1/shards/leg4_parity_audit.md`
- **Library & Mirrored Tests (`components/` & `main/`):**
  - `components/idf_cpp_core/` (`CMakeLists.txt`, `include/idf_cpp/core/*.hpp`, `src/core.cpp`, `src/log.cpp`)
  - `components/idf_cpp/include/idf_cpp/idf_cpp.hpp`
  - `main/` (`CMakeLists.txt`, `main.cpp`, `test_core_mirrored.cpp`, `test_core_archetypes.cpp`, `test_core_log_format_optin.cpp`)

### Explicit Phase 1 Non-Goals (Strictly Out of Scope)
- **Do NOT** start Phase 2 Mode B+ chunk contracts (`C01` `efuse`/`console`/`esp_system`, `C02A`..`C18`) or `C02`–`C18` Leg-1 extractions.
- **Do NOT** modify read-only `${IDF_PATH}`, `${MOTIVATING_PROJECT_PATH}`, or `beruang-lsp-mcp`.

---

## 1. Cold-Start Orientation & Subagent Registration (Turn 1 Checklist)

1. **Read Essential Governance & Playbooks (Coordinator Direct):**
   - [`AGENTS.md`](../../../AGENTS.md)
   - [`docs/DECISIONS.md`](../../DECISIONS.md) (`ADR-001`–`ADR-014`)
   - [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md)
   - [`docs/playbooks/MCP_TOOLING_PLAYBOOK.md`](../playbooks/MCP_TOOLING_PLAYBOOK.md)
   - [`docs/playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md`](../playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md)
   - [`docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`](../playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md)
   - [`docs/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`](../phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md) *(Path A locked, GCC `-Wno-*` stripping, `stdin` `#include` `.hpp` gate, QEMU `esp32`/`esp32s3` invocations, `SOC_DIG_SIGN_SUPPORTED` / `SOC_ETM_SUPPORTED` facts)*
   - [`docs/planning/04_CPP_MODULES_POLYFILLS_AND_LAYER_C.md`](04_CPP_MODULES_POLYFILLS_AND_LAYER_C.md) §1 *(12 C-to-C++26 Archetypes)*

2. **Check `codebase-memory-mcp` Readiness:**
   - Call `list_projects` first; if `esp-idf-v61`, `esp-idf-cpp`, or `motivating-firmware-project` are missing after a daemon restart, re-index with `persistence: false` (CLI for `esp-idf-v61` per `01_MCP_CONCURRENCY_AND_QEMU_REPORT.md` §1).

3. **Register 4 Reusable Custom Subagent Roles (`define_subagent`):**
   Never use `.agents/agents/*.md` `tools:` lists or built-in `research` for MCP work:

| Custom Role `Name` | Permissions | Purpose |
| :--- | :--- | :--- |
| **`phase1-systems-engineer`** | `EnableWriteTools=True`, `EnableMCPTools=True`, `EnableSubagentTools=False` | GCC 15.2.0 C++26/IRAM probe, `strip_hpp_bodies.py`, `verify_phase1_gates.py`, QEMU/<serial-port> scripts |
| **`phase1-blind-test-extractor`** | `EnableWriteTools=False`, `EnableMCPTools=True`, `EnableSubagentTools=False` | Leg 1 blind `test_apps/*.c` spec extractor (`esp_common` + `log`) — zero access to C++ design/code |
| **`phase1-blind-mirror-author`** | `EnableWriteTools=True`, `EnableMCPTools=True`, `EnableSubagentTools=False` | Leg 3 mirrored Unity test author seeing *only* Leg-1 ledger + raw C tests + stripped `.hpp` declarations |
| **`phase1-redteam-auditor`** | `EnableWriteTools=False`, `EnableMCPTools=True`, `EnableSubagentTools=False` | Fresh zero-context `Model="inherit"` (`gemini-4-neon-high`) Charter Red-Team Auditor & Leg-4 Parity Auditor |

---

## 2. Workstream Specifications

### WS 1.1 — Xtensa GCC 15.2.0 C++26 & IRAM Empirical Probe (`phase1-systems-engineer`, `'pro'`)

Write and run `tools/phase1/gcc15_cpp_probe.py` across `xtensa-esp32-elf-g++`, `xtensa-esp32s2-elf-g++`, `xtensa-esp32s3-elf-g++` (`-std=gnu++26 -fno-exceptions -fno-rtti -Os -Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`) + `esp-clangd 21.1.3` + `xtensa-esp32-elf-{nm,objdump,size}`, persisting results to `docs/phase1/00_GCC15_CPP_PROBE_REPORT.md`:
1. **C++26 Core Language Matrix:** Pack indexing (`P2662`), `= delete("reason")` (`P2573`), deducing `this` (`P0847`), placeholder `_` (`P2169`), `constexpr` `void*` cast (`P2738`) & placement `new` (`P2747`), structured bindings in conditions, strict designated-initializer declaration-order & nested-designator rejection.
2. **Stdlib `-fno-exceptions -fno-rtti` & Size Audit:**
   - `std::expected<T, Error>` monadic `.and_then` / `.transform` / `.or_else` (`nm` proof of zero `__cxa_*` / `bad_expected_access` symbols when `.value()` is avoided).
   - `std::move_only_function<R(Args...) noexcept>` `sizeof` / SBO threshold / indirect-call overhead vs. custom 2-pointer `FunctionRef<Sig>` (`8` bytes on Xtensa; note `std::function_ref`, `<inplace_vector>`, and `<debugging>` are absent in GCC 15.2.0).
   - `<charconv>` integer & floating-point `from_chars` / `to_chars` `.text` size vs. `<format>` (`std::format_to_n` baseline `34,650 B` `.text`).
   - `[[no_unique_address]]` zero-overhead proof on `UniqueHandle<Traits>` (`sizeof == sizeof(pointer)`).
3. **IRAM / Flash-Cache Safety Disassembly Check:** Verify via `xtensa-esp32-elf-objdump -h -t` that `IDF_CPP_IRAM_ATTR` static C-trampoline templates emit into `.iram1.*` with **zero** Flash `.rodata` switch jump tables or `.rodata._ZTV*` vtables (`AGENTS.md` §3.2).

---

### WS 1.2 — 12-Archetype Core Charter & Fresh Red-Team Audit

1. **WS 1.2a Author Charter (`docs/phase1/01_CPP_CORE_CHARTER.md`):**
   Coordinator / `'pro'` architect codifies the binding Phases 1–6 rules for all 12 archetypes (`04` §1):
   - Naming (`snake_case` functions/methods, `PascalCase` types/concepts, `kPascalCase` constants), header/source split, `IDF_CPP_EXPORT` module readiness, `.clangd` strict IWYU rules (`// IWYU pragma: export`, `freertos/FreeRTOS.h` first with `// IWYU pragma: keep`).
   - Anti-shadowing CMake flags (`-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`) and zero-tempfile `stdin` `#include` `.hpp` gate (`01_MCP_CONCURRENCY_AND_QEMU_REPORT.md` §3.2).
   - Canonical specifications for Archetypes 1–12 (`Error`/`Result`/`Status`, `UniqueHandle`/`BorrowedHandle`/`TypestateHandle`, `ParentAnchor`/`ChildHandle`, ordered C++26 configs + `Flags<E>` + strong units, `ScopeExit`, `zstring_view`/`FixedString`/`MacAddress`, `FunctionRef`/`TaskCallback`/`IsrCallback` + `IsrYieldToken`/`IsrContext`, `DmaSafePayload`/`AsyncTransferHandle`, `EventDescriptor`, `idf_cpp::soc::caps`, `idf_cpp::log`).
2. **WS 1.2b Fresh Zero-Context Red-Team Audit (`phase1-redteam-auditor`, `Model="inherit"` → `gemini-4-neon-high`):**
   - Strictly follow `INDEPENDENT_AUDIT_PLAYBOOK.md`: inspect raw `esp_common/include/*.h`, `log/include/*.h`, `soc/*/soc_caps.h`, `docs/en/api-guides/cplusplus.rst`, and `00_GCC15_CPP_PROBE_REPORT.md` **BEFORE** opening `01_CPP_CORE_CHARTER.md`.
   - Persist report to `docs/phase1/shards/charter_redteam_audit.md`; resolve all `BLOCKER`/`MAJOR` findings before finalizing `idf_cpp_core`.

---

### WS 1.3 — Complete `idf_cpp_core` Implementation (`components/idf_cpp_core/` & `components/idf_cpp/`)

Build all core headers and sources cleanly (`REQUIRES esp_common log soc`):

| File | Exact Responsibilities & Key Symbols |
| :--- | :--- |
| `components/idf_cpp_core/CMakeLists.txt` | `SRCS "src/core.cpp" "src/log.cpp"`, `INCLUDE_DIRS "include"`, `REQUIRES esp_common log soc`, anti-shadowing `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror` |
| `main/CMakeLists.txt` | Add matching anti-shadowing `-Wunused-parameter -Wsign-compare -Wenum-conversion` flags + new `test_core_*.cpp` sources in WS 1.4 |
| `include/idf_cpp/core/export.hpp` | `IDF_CPP_EXPORT`, `Version`, `idf_version()` / `idf_version_string()` (`esp_idf_version.h`), `VerificationTier`, placement/compiler macros (`IDF_CPP_IRAM_ATTR`, `IDF_CPP_DRAM_ATTR`, `IDF_CPP_RTC_DATA_ATTR`, `IDF_CPP_RTC_RODATA_ATTR`, `IDF_CPP_NOINIT_ATTR`, `IDF_CPP_EXT_RAM_BSS_ATTR`, `IDF_CPP_FORCE_INLINE`, `IDF_CPP_PACKED_ATTR`) |
| `include/idf_cpp/core/result.hpp` + `src/core.cpp` | `Error` (`sizeof == sizeof(esp_err_t)`, `trivially_copyable`, named constants `ok`/`invalid_arg`/`invalid_state`/`no_mem`/`timeout`/`not_found`/`not_supported`), `Result<T>`, `Status`, `DomainErrorConvertible`, `make_status`, `to_result`, `error_name`, `error_name_to_buf`, `IDF_CPP_RETURN_IF_ERROR` (statement-expression-free) |
| `include/idf_cpp/core/traits_and_units.hpp` | `Flags<E>` (`enable_bitmask_operators`), `StrongValue<Tag, Rep>` (deducing `this`, `<=>`), units (`Hz`, `KHz`, `MHz`, `Baud`, `Bytes`, `GpioPin`, `Millivolts`, `Microvolts`, `Percent`, `DecibelMilliwatts`), `ScopeExit<F>` (`noexcept` move-only RAII guard) |
| `include/idf_cpp/core/string_and_bytes.hpp` | `zstring_view` (forbids implicit construction from `std::string_view`), structural NTTP `FixedString<N>`, `MacAddress` (`<charconv>` parse/format) |
| `include/idf_cpp/core/handle.hpp` | `HandleTraits` concept, `UniqueHandle<Traits>` (`sizeof == sizeof(pointer)`), `BorrowedHandle<Traits>`, consuming `TypestateHandle<Traits, StateTag>`, `ParentAnchor` / `ChildHandle<Traits, ParentTag>` |
| `include/idf_cpp/core/callback_and_isr.hpp` | `FunctionRef<R(Args...)>` & `FunctionRef<R(Args...) noexcept>` (8-byte non-virtual callable view), `TaskCallback<Sig>` (`std::move_only_function`), `IsrYieldToken`, `IsrContext`, `IsrCallback<R(IsrContext, Args...)>` (`trivially_copyable && !is_polymorphic` enforced at compile time via `IDF_CPP_IRAM_ATTR` static C trampoline) |
| `include/idf_cpp/core/dma_and_event_concepts.hpp` | `DmaSafePayload<T>`, `CacheAlignedBuffer<B>`, `AsyncTransferHandle<H>`, `EventDescriptor<E>` |
| `include/idf_cpp/core/soc_caps.hpp` | Normalized `idf_cpp::soc::caps` `inline constexpr bool`/`uint32_t` traits (`#if defined(SOC_X) && (SOC_X)`) + capability concepts across S0/S1 + all 7 `ADR-009` polyfills + S2–S4 forward traits (`SOC_DIG_SIGN_SUPPORTED`, S2+ `SOC_ETM_SUPPORTED`) |
| `include/idf_cpp/core/log.hpp` + `src/log.cpp` | Zero-bloat `printf`-checked Log v2 (`idf_cpp::log::Level`, `set_level`, `get_level`, `error`/`warn`/`info`/`debug`/`verbose`, `Logger<FixedString Tag>`, `constrained_log`, `log_hex`/`log_chars`/`log_hexdump` over `std::span<const std::byte>` with `uint16_t` chunking, `ScopedVprintfRedirect`, `timestamp_ms`, `system_timestamp`) |
| `include/idf_cpp/core/log_format.hpp` | **Opt-in only** (excluded from `core.hpp` and `idf_cpp/idf_cpp.hpp`): `idf_cpp::log::fmt::log<StackBufSize = 192>(Level, zstring_view tag, std::format_string<Args...>, Args&&...)` via stack-buffered `std::format_to_n` |
| `include/idf_cpp/core/core.hpp` + `components/idf_cpp/include/idf_cpp/idf_cpp.hpp` | Umbrella `// IWYU pragma: export` re-exports (excluding `log_format.hpp`) + `namespace idf_cpp` aliases |

---

### WS 1.4 — Contract-Anchored 3-Leg Test Mirroring (`ADR-007`) & Automated Gates

1. **Leg 1 (`phase1-blind-test-extractor`, `'pro'` — Blind to C++26 Design/Code):**
   - Inspects *only* `${IDF_PATH}\components\esp_common\test_apps\esp_common\main\*.c` (`3` `TEST_CASE`s) and `components\log\test_apps\main\*.c` (`6` `TEST_CASE`s).
   - Emits `docs/phase1/C01_core_test_ledger.json` capturing every `TEST_CASE` name, preconditions, stimuli, `TEST_ASSERT_*`, stack/perf assertions, and leak checks.
2. **Leg 2 Declaration Stripper (`tools/phase1/strip_hpp_bodies.py`):**
   - Strips function/method bodies (`{ ... }` → `;`), `private:` implementation details, and `.cpp` sources from `components/idf_cpp_core/include/idf_cpp/core/*.hpp` into a scratch directory `<scratch>/stripped_include/idf_cpp/core/*.hpp` while preserving namespaces, `IDF_CPP_EXPORT`, concepts, `requires` clauses, and public signatures.
3. **Leg 3 (`phase1-blind-mirror-author`, `'pro'` — Blind to `.cpp` & Private Bodies):**
   - Receives *only* `C01_core_test_ledger.json`, raw `esp_common`/`log` `.c` test files, and `<scratch>/stripped_include/idf_cpp/core/*.hpp`.
   - Authors:
     - `main/test_core_mirrored.cpp` (1:1 mirrors of all `9` `esp_common` + `log` `TEST_CASE`s, documenting PSRAM/cache-disabled environmental adaptations truthfully).
     - `main/test_core_archetypes.cpp` (comprehensive runtime + `constexpr` + `static_assert(!requires{...})` negative proofs for all 12 archetypes, `IsrCallback` `IRAM_ATTR` dispatch, zero-overhead `sizeof` checks, `UniqueHandle` move/reset, `TypestateHandle` compile-time rejection, `zstring_view` slice rejection, `Flags` enum safety).
     - `main/test_core_log_format_optin.cpp` (isolated TU exercising `idf_cpp/core/log_format.hpp` without pulling `<format>` into `core.cpp`/`log.cpp`).
     - Updates `main/main.cpp` to wrap `unity_run_all_tests()` inside `UNITY_BEGIN()` / `UNITY_END()` so exact test/failure summary lines print cleanly on UART.
4. **Leg 4 (`tools/phase1/verify_phase1_gates.py` + Fresh `phase1-redteam-auditor`, `Model="inherit"`):**
   - `verify_phase1_gates.py` enforces:
     1. 100% Leg-1 `TEST_CASE` parity (`9 / 9` mapped).
     2. `xtensa-esp32-elf-nm` check: **zero** `<format>` / `__cxa_*` / `bad_expected_access` symbols in `core.cpp.obj` and `log.cpp.obj`; `IsrCallback` trampolines placed in `.iram1.*` with zero `.rodata` vtables.
     3. Stripped-flag `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only` across `esp32` (`S0`), `esp32s2` (`S1`), and `esp32s3` (`S1`) on every `.hpp` (`stdin` `#include`) and every `.cpp` (`0` errors, `0` warnings).
     4. `beruang-lsp-mcp` diagnostics check (`0` errors, `0` strict-IWYU warnings on workspace C++ files).
     5. Clean workspace `idf.py build` on `esp32` (with synced root `compile_commands.json` and Flash/IRAM/DRAM size capture).
     6. Headless timer-guarded `qemu-system-xtensa` Unity execution on both `-M esp32` and `-M esp32s3` (`0 Failures`).
   - Fresh `Model="inherit"` (`gemini-4-neon-high`) Leg-4 Parity Auditor writes `docs/phase1/shards/leg4_parity_audit.md` verifying semantic fidelity against raw `test_apps/*.c` and resolving any `BLOCKER`/`MAJOR` findings before WS 1.5.

---

### WS 1.5 — Interactive Physical `<serial-port>` `esp32` HIL Verification & Final Commit

1. **Interactive Pause:** Present QEMU (`esp32` + `esp32s3`), `esp32s2` compile gate, and `verify_phase1_gates.py` results, then ask the user to plug in the physical classic `esp32` on `<serial-port>` (confirming no interactive serial monitor is attached per `AGENTS.md` §6).
2. **Physical `<serial-port>` Run (`HIL-verified [S0]`):**
   - Flash via `${IDF_TOOLS_PATH}\python\v6.1\venv\Scripts\python.exe ${IDF_PATH}\tools\idf.py -p <serial-port> flash` and capture UART Unity output via bounded `pyserial` (`0 Failures` across all Phase 1 `TEST_CASE`s).
3. **Final Closure:** Record exact `HIL-verified [S0]`, `QEMU-verified` (`esp32` + `esp32s3`), and `Compile-verified [S1]` (`esp32s2`) status + measured Flash/IRAM footprint, update `README.md` (`Phase 1` → **Completed (`HIL-verified [S0]`)**, `Phases 2–3` → **Next Up**), create a GPG-signed commit (`<GPG_KEY_ID>`), and emit the Phase 1 Walkthrough.
