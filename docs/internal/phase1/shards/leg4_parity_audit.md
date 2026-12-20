# Phase 1 Workstream 1.4 — Leg 4 Independent Parity Red-Team Audit (`C01_core`)

> **Auditor Role:** Independent Red-Team Parity Auditor (`AGENTS.md` §6, `ADR-007`, `INDEPENDENT_AUDIT_PLAYBOOK.md`, `Model="inherit"` → `gemini-4-neon-high`)  
> **Scope:** `main/main.cpp`, `main/CMakeLists.txt`, `main/test_core_mirrored.cpp`, `main/test_core_archetypes.cpp`, `main/test_core_log_format_optin.cpp`, `components/idf_cpp_core/*`, `components/idf_cpp/include/idf_cpp/idf_cpp.hpp`

---

## 1. Tool Verification Trace (Raw-First Anti-Groupthink Ordering)

**Step 1 — Raw Sources & Governance Read FIRST (before opening any file under `main/`, `components/`, or `01_CPP_CORE_CHARTER.md`):**
1. Governance & Playbooks: `AGENTS.md`, `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`, `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`, `docs/phase1/C01_core_test_ledger.json` (lines 1–960).
2. Raw ESP-IDF v6.1 `test_apps` sources:
   - `${IDF_PATH}\components\esp_common\test_apps\esp_common\main\test_attr.c` (146 lines)
   - `${IDF_PATH}\components\esp_common\test_apps\esp_common\main\test_esp_check.c` (72 lines)
   - `${IDF_PATH}\components\esp_common\test_apps\esp_common\main\test_esp_macro.c` (21 lines)
   - `${IDF_PATH}\components\log\test_apps\main\test_log.c` (77 lines)
   - `${IDF_PATH}\components\log\test_apps\main\test_log_level.c` (235 lines)
   - `${IDF_PATH}\components\log\test_apps\main\test_log_perf.c` (360 lines)
3. Raw ESP-IDF v6.1 public headers & implementations:
   - `components/log/include/esp_log.h`, `esp_log_level.h`, `esp_log_write.h`, `esp_log_config.h`
   - `components/esp_common/include/esp_check.h`, `esp_attr.h`
   - `components/log/src/log_format_text.c`, `components/log/src/os/log_write.c`, `components/log/src/log_print.c`
   - `components/esp_rom/include/esp_rom_sys.h`
4. Independent baseline checklist of `TC-01`..`TC-10`, `NU-01`/`NU-02`, IRAM/cache-disabled rules, ROM `putc`/`vprintf` hooks, and Unity `longjmp` hazards formed prior to Step 2.

**Step 2 — Author Deliverables & Live MCP Verification:**
1. Direct reads of `main/main.cpp`, `main/CMakeLists.txt`, `main/test_core_mirrored.cpp`, `main/test_core_archetypes.cpp`, `main/test_core_log_format_optin.cpp`, `docs/phase1/01_CPP_CORE_CHARTER.md`, `sdkconfig.defaults`, `build/config/sdkconfig.h`, `components/idf_cpp/include/idf_cpp/idf_cpp.hpp`, `components/idf_cpp_core/CMakeLists.txt`, all 11 headers under `components/idf_cpp_core/include/idf_cpp/core/*.hpp`, and `src/{core,log}.cpp`.
2. `beruang-lsp-mcp` (`esp-clangd 21.1.3`) `lsp_diagnostics` across `main/*.cpp`, `components/idf_cpp_core/src/{core,log}.cpp`, and `components/idf_cpp_core/include/idf_cpp/core/log.hpp`.
3. `codebase-memory-mcp` `search_code` against `esp-idf-v61` (`constrained_env`, `esp_log_vprintf`, `esp_rom_printf`) and `esp-idf-cpp` (`.value(`, `<format>`, `IRAM_ATTR`).

---

## 2. Accounting / Coverage Verification

| Ledger Category | Input Count (`C01_core_test_ledger.json`) | Mirrored / Accounted Count | Missing / Extra | Status |
| :--- | :---: | :---: | :---: | :--- |
| `esp_common` Unity `TEST_CASE`s (`TC-01`–`TC-04`) | 4 (`3` standard + `1` multi-stage) | 4 / 4 (`main/test_core_mirrored.cpp`) | 0 / 0 | Matched (`TC-02`/`TC-03` have guarded PSRAM + non-PSRAM fallback) |
| `log` Unity `TEST_CASE`s (`TC-05`–`TC-10`) | 6 | 6 / 6 (`main/test_core_mirrored.cpp`) | 0 / 0 | Matched (with `AUD-001`–`AUD-004` defects to fix) |
| Embedded Compile-Time Non-Unity (`NU-01`) | 1 (`test_esp_macro.c`) | 1 / 1 (`main/test_core_mirrored.cpp:91-105`) | 0 / 0 | Matched (all 3 C++26 `static_assert` branches active) |
| Host-Only Non-Unity (`NU-02`) | 1 (`section_macros`, `IDF_TARGET == linux`) | 1 / 1 (Out-of-target Linux/macOS host app) | 0 / 0 | Properly excluded from Xtensa harness (recommend 1-line note in header table) |
| Additional C++26 Contract & Opt-In Suites | — | 8 Unity `TEST_CASE`s (`1` `main.cpp` + `6` `test_core_archetypes.cpp` + `1` `test_core_log_format_optin.cpp`) | — | 18 total Unity `TEST_CASE`s registered |

**Build / Harness & Global Hygiene Checks:**
- `main/CMakeLists.txt`: `WHOLE_ARCHIVE` present (`line 9`); all 4 `.cpp` TUs registered (`lines 3-6`); strict `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror` applied (`lines 12-19`). **CONFIRMED.**
- `main/main.cpp`: `UNITY_BEGIN()` / `UNITY_END()` wraps `unity_run_all_tests()` (`lines 35-39`). **CONFIRMED.**
- `components/idf_cpp_core/CMakeLists.txt`: Strictly `REQUIRES esp_common log soc` (`line 6`) + strict warning flags (`lines 10-17`). **CONFIRMED.**
- Zero `std::expected::value()` calls anywhere in `components/` or `main/`. **CONFIRMED.**
- Zero `<iostream>` includes anywhere in `components/` or `main/`. **CONFIRMED.**
- Zero `<format>` leakage into `idf.hpp`, `core.hpp`, `core.cpp`, `log.cpp`, `test_core_mirrored.cpp`, or `test_core_archetypes.cpp` (`<format>` strictly isolated in `log_format.hpp` + `test_core_log_format_optin.cpp`). **CONFIRMED.**
- `freertos/FreeRTOS.h // IWYU pragma: keep` included first before `semphr.h`/`task.h` in `main/test_core_mirrored.cpp:23-25`; zero FreeRTOS headers in `idf_cpp_core`. **CONFIRMED.**
- Zero `IRAM_ATTR` COMDAT violations on external-linkage C++ templates (`callback_and_isr.hpp:278-305` uses internal-linkage `static IDF_CPP_IRAM_ATTR` free templates). **CONFIRMED.**

---

## 3. Prioritized Findings Table

| Finding ID | Severity | File / Header / Symbol | Independent Evidence (Raw C / MCP / Build Config) | Author Implementation vs. Required Correction |
| :--- | :--- | :--- | :--- | :--- |
| `AUD-001` | **`BLOCKER`** | `components/idf_cpp_core/include/idf_cpp/core/log.hpp:52-69, 90-93, 117-149, 293-308` (`idf_cpp::log::constrained_log` & callees) + `main/test_core_mirrored.cpp:300-305` (`TC-08`) | `build/config/sdkconfig.h:279` sets `CONFIG_COMPILER_OPTIMIZATION_DEBUG=1` (`-Og`). `AGENTS.md` §3.2 and `01_CPP_CORE_CHARTER.md` §4 (`AUD-001`, `AUD-010`) forbid any Flash `.text` call while Flash cache is disabled. `constrained_log` (`log.hpp:294`) is marked `IDF_CPP_FORCE_INLINE`, **but** the 5 helpers it calls—`is_level_enabled` (`line 90`), `LogConfig::constrained` (`line 117`), `LogConfig::to_esp_config` (`line 128`, 5 branches + struct return), `to_esp_level` (`line 52`), and `from_esp_level` (`line 61`, `#else` branch)—are only `constexpr` (weak `inline` emitted to Flash `.text`), **not** `IDF_CPP_FORCE_INLINE`. Under `-Og` or `-Os`, especially when `level` is a runtime variable, GCC may emit out-of-line Flash calls from an `IRAM_ATTR` callback, causing an immediate hardware cache-disabled fault on Classic ESP32 (`S0`). Furthermore, `TC-08` (`test_core_mirrored.cpp:304`) passes only compile-time constant `Level::Info`, allowing constant folding to mask this hazard. | **Author:** Omitted `IDF_CPP_FORCE_INLINE` on `constrained_log`'s helper callees; `TC-08` tests only constant `Level::Info`.<br>**Required Correction:** (1) Mark `to_esp_level`, `from_esp_level`, `is_level_enabled`, `LogConfig::constrained`, and `LogConfig::to_esp_config` with `IDF_CPP_FORCE_INLINE` in `log.hpp` so zero Flash calls can ever be emitted from `constrained_log` under `-Og`/`-Os`. (2) Strengthen `TC-08` (`test_log_cache_disabled_cb`) to also invoke `constrained_log` with a runtime `arg`-supplied `idf_cpp::log::Level` so constant propagation cannot mask Flash calls. |
| `AUD-002` | **`MAJOR`** | `main/test_core_mirrored.cpp:1009-1032` (`TC-10`) | Raw ESP-IDF v6.1 `components/esp_rom/include/esp_rom_sys.h:40` explicitly documents on `esp_rom_printf`: `@note float and long long data are not supported!`. Raw C `components/log/test_apps/main/test_log_perf.c:353-359` prints `int` values with `%d`. On 32-bit Xtensa, passing `static_cast<long long>(...)` with `%lld` to `esp_rom_printf` causes ROM `ets_printf` to misparse the format string and misalign 64-bit variadic arguments, corrupting the printed `TC-10` benchmark table. | **Author:** Uses `esp_rom_printf("... %lld ...", static_cast<long long>(...))` on lines 1009–1032.<br>**Required Correction:** Cast durations to `int` (with `%d`, matching `test_log_perf.c:353-359`) or `long` (`%ld`) for `esp_rom_printf`, or print via `std::printf` since interrupts were already restored at line 1005. |
| `AUD-003` | **`MAJOR`** | `main/test_core_mirrored.cpp:711-743` (`TC-05`) | Raw C `components/log/test_apps/main/test_log.c:46-76` asserts tight microsecond timing ceilings proving that master/wildcard `ESP_LOG_NONE` actually suppresses log formatting/UART emission. While relaxing silicon microsecond bounds for QEMU jitter is legitimate, `test_core_mirrored.cpp:724, 728, 736` asserts only `>= 0` (monotonicity of `esp_timer_get_time()`), which would still pass even if `set_master_level(Level::None)` or `set_all_levels(Level::None)` completely failed to suppress output and emitted all 1,000 log lines! Additionally, `set_all_levels(Level::Info)` and `set_master_level(orig_master)` (`lines 738-741`) run *after* the assertions, so any failure skips restoration via Unity `longjmp` and silences logging for subsequent tests. | **Author:** Weakened assertions to `>= 0` with no suppression proof and restores levels after asserting.<br>**Required Correction:** (1) Restore `set_all_levels(Level::Info)` and `orig_master` *before* asserting. (2) Verify suppression actually occurred (e.g., install a `ScopedVprintfRedirect` byte-counter guard on a suppressed pass and assert `0` bytes emitted, while keeping timing measurement + documented QEMU vs. ESP32 silicon reference bounds). |
| `AUD-004` | **`MAJOR`** | `main/test_core_mirrored.cpp:764-813` (`TC-06` Part A), `924-958` (`TC-09`); `main/test_core_archetypes.cpp:1089-1111` | Under `-fno-exceptions`, Unity `TEST_ASSERT_*` invokes `longjmp`, which skips C++ destructors (`01_CPP_CORE_CHARTER.md` §2.2). The author correctly restored hooks before asserting in `TC-06` Part B (`lines 854-870`), `TC-07` (`lines 899-907`), and `test_core_log_format_optin.cpp` (`lines 91-102`), but missed 3 sites: (1) `TC-06` Part A (`lines 771-810`) runs 11 assertions *before* `redirect_res->restore()` (`line 812`) and `set_all_levels(Info)` (`line 813`); (2) `TC-09` (`lines 951-952`) asserts inside the task loop *before* `vSemaphoreDelete(args.done)` (`line 958`), leaking the semaphore on failure and risking stack use-after-return UB if a timed-out `log_stack_usage_task` still dereferences stack-local `&args`; (3) `test_core_archetypes.cpp:1091-1106` asserts *before* `cap_moved.restore()` (`line 1107`), leaving `arch_vprintf_capture` globally installed on failure. | **Author:** Relies on post-assert manual `restore()` / `vSemaphoreDelete()` and stack-local `PerfLogTestArgs` across Unity `TEST_ASSERT_*` calls.<br>**Required Correction:** Capture check results into locals and execute `restore()` / level restoration *before* asserting in `TC-06` Part A and `test_core_archetypes.cpp`. In `TC-09`, make `PerfLogTestArgs` `static` (or track worker `TaskHandle_t` and clean up on timeout) and call `vSemaphoreDelete(args.done)` *before* asserting loop outcomes. |
| `AUD-005` | **`MINOR`** | `components/idf_cpp_core/src/core.cpp:4, 31`; `components/idf_cpp_core/src/log.cpp:12, 84, 111` | Live `beruang-lsp-mcp` (`esp-clangd 21.1.3`) `lsp_diagnostics` reports strict IWYU warnings (`AGENTS.md` §3.6): `src/core.cpp:4` `warning [unused-includes]` (`<cstring>`) + `line 31` `info [missing-includes]` (`strnlen` is POSIX `<string.h>`); `src/log.cpp:12` `warning [unused-includes]` (`esp_log_color.h` is only used under `#if ESP_LOG_VERSION == 1`). Additionally, `src/log.cpp:84, 111` use `PRIu32` inside `#if ESP_LOG_VERSION == 1` without directly including `<cinttypes>`. | **Author:** Unconditional `<cstring>` in `core.cpp` and unconditional `esp_log_color.h` (plus transitive `PRIu32`) in `log.cpp`.<br>**Required Correction:** Replace `#include <cstring>` with `#include <string.h>` in `src/core.cpp`; guard `#include "esp_log_color.h"` and `#include <cinttypes>` inside `#if ESP_LOG_VERSION == 1` in `src/log.cpp`. |
| `AUD-006` | **`MINOR`** | `main/test_core_mirrored.cpp:622-638, 798`; `main/test_core_archetypes.cpp:225, 229, 279-281`; `main/test_core_log_format_optin.cpp:18-28` | Several small parity/proof tightenings identified during line-by-line review: (1) `TC-03` (`test_core_mirrored.cpp:622`) keeps the literal name `"Test variables placed in external .bss segment"` in the non-PSRAM `#else` branch (unlike `TC-02`, which truthfully appends `(non-PSRAM fallback adaptation)`); (2) `TC-06` (`line 798`) passes explicit `Level::Debug` to `Logger<"ESP_LOG", Level::Debug>::debug(...)`, skipping verification of `Logger`'s default `LocalMax = IDF_CPP_LOG_LOCAL_LEVEL` pickup; (3) `CanConstructUnit` (`test_core_archetypes.cpp:225`) uses brace-init `Unit{v}`, which rejects `double` via standard C++11 narrowing even without `StrongValue`'s deleted `explicit StrongValue(U)` ctor (`Unit(v)` tests the deleted ctor directly); (4) `test_core_archetypes.cpp:279-281` omits `static_assert(!CanConstructZsv<char (&)[16]>);` despite `string_and_bytes.hpp:120-122` explicitly defining `zstring_view(char (&)[N]) = delete(...)`; (5) `test_core_log_format_optin.cpp:18-28` lacks adjacent positive `static_assert(CanFmtInfoN<2U> && CanFmtLogN<2U> && CanFmtLoggerN<2U>);` proofs (currently proven indirectly at lines 67/73/87); (6) `test_core_mirrored.cpp` header table omits a 1-line accounting note for host-only `NU-02`. | **Author:** Minor test-naming and proof-tightening omissions.<br>**Required Correction:** Rename `TC-03` `#else` case with `(non-PSRAM fallback adaptation)`, test default `Logger<"ESP_LOG">::debug(...)` at `TC-06:798`, add `Unit(v)` + `!CanConstructZsv<char (&)[16]>` + `CanFmt*N<2U>` positive counterparts, and add `NU-02` (host-only Linux/macOS) to the mapping table comment in `test_core_mirrored.cpp`. |

---

## 4. Spot-Check Confirmation Sample (Verified Sound)

1. **`TC-01` (`main/test_core_mirrored.cpp:110-141, 553-597` vs. `test_attr.c:40-89`):** All linker symbol checks (`_noinit_*`, `_rtc_noinit_*`, `_rtc_data_*` for both `s_rtc_data` and `s_rtc_rodata`, `_rtc_force_fast_*`, `_rtc_force_slow_*`, guarded `_ext_ram_noinit_*`) and `SOC_RTC_DRAM`/`SOC_RTC_DATA` address range checks match raw C 1:1 with proper `extern "C"` linkage and unsigned `uintptr_t` bounds.
2. **`TC-04` (`main/test_core_mirrored.cpp:182-238, 644-706` vs. `test_esp_check.c:14-72`):** Faithfully mirrors all 4 `IDF_CPP_RETURN_IF_ERROR_CLEANUP` forms (0-arg, 1-arg, multi-arg comma with `idf_err_`, compound `do...while(0)` block) plus pass-through, and strengthens raw C by asserting exact cleanup side-effect call counts and `IDF_CPP_RETURN_IF_ERROR` move-only propagation.
3. **`TC-06` Part B (`main/test_core_mirrored.cpp:815-871` vs. `test_log_level.c:123-155`):** Bounds-checks `putc_to_buffer` (fixing raw C's unchecked buffer write), mirrors all 9 `EARLY_LOG` assertions, and restores both `esp_rom_install_channel_putc(1, esp_rom_output_putc)` and `esp_rom_install_uart_printf()` *before* asserting.
4. **`TC-07` (`main/test_core_mirrored.cpp:876-908` vs. `test_log_level.c:177-205`):** Genuinely verifies both `idf_cpp::log::kConstrainedEnvSafe` branches via `log_with_config(LogConfig::constrained(...))` AND proves `constrained_log()` bypasses Flash `vprintf` in both configurations, with clean pre-assert restoration.
5. **`NU-01` (`main/test_core_mirrored.cpp:91-105` vs. `test_esp_macro.c:8-21`):** Verifies 0-arg, 1-arg, and 2-arg `CHOOSE_MACRO_VA_ARG` dispatch with C++26 `__VA_OPT__(,)` at compile time.
6. **Negative Compile-Time Proofs (`main/test_core_archetypes.cpp`):** Independently verified non-vacuous against exact header signatures for `Error` (no `operator bool()`), `DomainErrorConvertible` (rejects non-trivial & non-`noexcept`), `BitmaskEnum`/`Flags<E>` (rejects non-opted & signed enums), `TypestateHandle` (rejects lvalue & non-`noexcept` transitions), `ParentAnchor`/`ChildHandle` (rejects mismatched tag & anchor move), `FunctionRef` (rejects mutable-to-const & throwing-to-noexcept), `IsrCallback` (rejects polymorphic, non-trivial, non-`noexcept`, and rvalue bindings), `DmaSafePayload`/`CacheAlignedBuffer`/`AsyncTransferHandle`, and `EventTag` pointer identity.
7. **Opt-In `<format>` Isolation & Truncation Safety (`main/test_core_log_format_optin.cpp` + `log_format.hpp`):** Confirmed `<format>` is strictly excluded from `idf.hpp`/`core.hpp`/`core.cpp`/`log.cpp`, `StackBufSize < 2` is rejected at compile time, and `std::format_to_n` safely terminates at `*res.out = '\0'` (`"0123456789ABCDE"` without `'F'`).

---

## 5. Final Verdict

**`FAIL`**

*(Blocked by 1 `BLOCKER` — `AUD-001` missing `IDF_CPP_FORCE_INLINE` on `constrained_log`'s helper callees creating a Flash-cache-disabled crash hazard under `-Og`/`-Os` — and 3 `MAJOR` findings: `AUD-002` `esp_rom_printf` `%lld` format/vararg bug in `TC-10`, `AUD-003` tautological `>= 0` assertion in `TC-05`, and `AUD-004` Unity `longjmp` hook/semaphore/stack cleanup hazards in `TC-06` Part A, `TC-09`, and `test_core_archetypes.cpp`. All 4 are small, surgical fixes; once remediated and re-verified, Phase 1 parity will be clean.)*

---

## 6. Post-Remediation Resolution & Re-Verification Addendum (2026-11-25)

All `6 / 6` findings (`1 BLOCKER`, `3 MAJOR`, `2 MINOR`) from the Leg-4 Red-Team Audit above were remediated and re-verified across GCC 15.2.0 (`esp32`/`esp32s2`/`esp32s3`), `esp-clangd 21.1.3` (`beruang-lsp-mcp`), `xtensa-esp32-elf-{nm,objdump}`, and headless QEMU (`-M esp32` + `-M esp32s3`):

- **`AUD-001` (`BLOCKER` — Resolved):** Marked `to_esp_level`, `from_esp_level`, `is_level_enabled`, `LogConfig::defaults`, `LogConfig::constrained`, and `LogConfig::to_esp_config` with `IDF_CPP_FORCE_INLINE` in `components/idf_cpp_core/include/idf_cpp/core/log.hpp`, and strengthened `TC-08` (`test_log_cache_disabled_cb`) to invoke `constrained_log` with both compile-time `Level::Info` and DRAM runtime-supplied `Level::Warn`. Re-verified on QEMU `-M esp32` (`TC-08:PASS`, zero cache-error panics, `0` Flash `.text` calls from `.iram1.*`).
- **`AUD-002` (`MAJOR` — Resolved):** Replaced `esp_rom_printf` `%lld` / `long long` formatting in `TC-10` (`main/test_core_mirrored.cpp`) with 32-bit `int` (`%d`), matching raw `components/log/test_apps/main/test_log_perf.c:353-359`.
- **`AUD-003` (`MAJOR` — Resolved):** Updated `TC-05` (`main/test_core_mirrored.cpp`) to restore `set_all_levels(Level::Info)` and `orig_master` *before* asserting, and added an explicit `ScopedVprintfRedirect` suppression check verifying `0` bytes emitted under `Level::None` (and `> 0` bytes emitted prior to suppression on `esp32`).
- **`AUD-004` (`MAJOR` — Resolved):** Moved all hook/level/semaphore restorations *before* `TEST_ASSERT_*` calls in `TC-06` Part A, `TC-09` (with `static PerfLogTestArgs s_args` + worker timeout cleanup), and `test_core_archetypes.cpp` (`cap_moved.restore()`).
- **`AUD-005` (`MINOR` — Resolved):** Replaced `<cstring>` with `<string.h>` in `src/core.cpp`, guarded `"esp_log_color.h"` and `<cinttypes>` under `#if ESP_LOG_VERSION == 1` in `src/log.cpp`, and cleared all `7` `beruang-lsp-mcp` warnings across all 18 workspace C++ files (`0` errors, `0` warnings).
- **`AUD-006` (`MINOR` — Resolved):** Renamed `TC-03` non-PSRAM fallback to match `TC-02`, exercised default `Logger<"ESP_LOG">::debug(...)` in `TC-06`, added `CanConstructUnitParen`, `!CanConstructZsv<char (&)[16]>`, positive `CanFmt*N<2U>` proofs, and `NU-02` accounting row in `test_core_mirrored.cpp`.
- **Post-Remediation Verification Status:** **ALL 6 AUTOMATED GATES PASS** (`QEMU -M esp32`: `18 Tests 0 Failures 0 Ignored`; `QEMU -M esp32s3`: `18 Tests 0 Failures 3 Ignored` [truthfully noting QEMU 9.2.2 unemulated `EXTMEM_DCACHE_CTRL_REG` `vprintf` bypass]; `S0/S1` strict GCC 15.2.0: `54/54` `0 err / 0 warn`; `esp-clangd 21.1.3`: `0 err / 0 warn`). Ready for WS 1.5 physical `<serial-port>` `esp32` `HIL-verified [S0]`.

---

## 7. Workstream 1.5 Physical `<serial-port>` `esp32` HIL Closure (`HIL-verified [S0]`)

- **Hardware:** Classic `ESP32-D0WD-V3` (revision `v3.1`, Dual Core `240 MHz`, `40 MHz` XTAL, MAC `d4:8a:fc:a6:a1:14`) on `<serial-port>`.
- **Flash & Capture:** `idf.py -p <serial-port> flash` (`460800` baud, `esp-idf-cpp.bin` = `0x78270` B, `53%` free) + bounded `pyserial` (`115200` baud, hardware reset pulse).
- **Result:** **`18 Tests 0 Failures 0 Ignored` (`OK`, `I (975) main_task: Returned from app_main()`)**.
- **Physical Silicon Highlights:**
  - `TC-08` (SPI flash cache physically disabled): emitted both `I test: cache_off 99` (compile-time `Level::Info`) and `W test: cache_off 100` (DRAM runtime `Level::Warn`) cleanly with zero cache-error panics.
  - `TC-05` suppressed logging: `14.16`–`14.17 us/invocation` (within ESP-IDF's `11 +/- 5 us` physical silicon window).
  - `TC-09` stack usage (`esp32`): `esp_rom_printf` `128 B`, `esp_rom_vprintf` `208 B`, `constrained_log` `432 B`, `printf` `320 B`, `vprintf` `368 B`, `idf_log_info` `768 B`, `idf_logger_info` `736 B`.
  - `TC-10` interrupt-disabled min latency (`esp32`): `constrained_log` `18 + 3 us` (w/o output) / `1,735 us` (w/ output); `idf_cpp::log::info` & `Logger::info` `21 + 39 us` (w/o output) / `2,093`–`2,119 us` (w/ output).
