# `C01_rem` Tier-1 Independent Arbitration Report & Locked Contract Spec (`idf_cpp_sys`, `idf_cpp_efuse`, `idf_cpp_console`)

> **Role:** Fresh Zero-Context Independent Neon Tier-1 Arbiter (`AGENTS.md` §6, `ADR-004`, `INDEPENDENT_AUDIT_PLAYBOOK.md`).
> **Scope:** `C01_rem` (`sys`, `efuse`, `console`) — `25` active S1 headers (`5,061` LOC) + `26` core-excluded headers (`4,449` LOC) = `51` manifest headers (`9,510` LOC).

---

## 1. Tool Verification Trace (Strict Raw-First Ordering)

1. **Governance & Manifest Baseline (Phase 1 — BEFORE opening either analyst draft):**
   - `read_file`: `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`, `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`, `docs/planning/09_PHASE_2_EXECUTION_PLAN.md`, `tools/phase1/strip_hpp_bodies.py`, `docs/phase2/inputs/C01_rem_leg2_surface.json`, `docs/phase0/idf_v61_header_manifest.json` (`L30555-30695`).
2. **Raw ESP-IDF v6.1 Headers & Implementations Inspected First (Phase 1 — 25/25 active headers + core/impl files):**
   - `read_file` on all 25 active raw headers: `esp_system.h`, `esp_task.h`, `esp_task_wdt.h`, `esp_debug_helpers.h`, `libunwind.h`, `esp_app_desc.h`, `esp_bootloader_desc.h`, `esp_stdio.h`, `esp_stdio_cli_config.h`, `esp_system_console.h`, `esp_vfs_cdcacm.h`, `soc/{esp32,esp32s2,esp32s3}/include/soc/clk_tree_defs.h`, `esp_efuse.h`, `efuse/{esp32,esp32s2,esp32s3}/include/esp_efuse_{chip,table}.h`, `efuse/esp32s2/include/esp_efuse_rtc_table.h`, `efuse/esp32s3/include/esp_efuse_rtc_calib.h`, `hal/efuse_hal.h`, `esp_console.h`.
   - `read_file` on raw C/CMake/SoC sources: `esp_system.c`, `task_wdt.c` (`L1-300,570-825`), `esp_app_desc.c`, `esp_bootloader_desc.c`, `esp_bootloader_format/CMakeLists.txt`, `esp_usb_cdc_rom_console/CMakeLists.txt`, `esp_efuse_api.c`, `with_key_purposes/esp_efuse_api_key.c`, `without_key_purposes/three_key_blocks/esp_efuse_api_key.c`, `esp32s2/esp_efuse_rtc_table.c`, `esp32s3/esp_efuse_rtc_calib.c`, `console/{commands.c,esp_console_common.c,esp_console_repl_internal.c,esp_console_repl_chip.c}`, `soc/{esp32,esp32s2,esp32s3}/include/soc/soc_caps.h`, `esp_fault.h`, `esp_rom_sys.h`.
   - `codebase-memory-mcp` (`esp-idf-v61` & `esp-idf-cpp`): `search_graph(".*breakpoint_if_jtag.*")` (`0` matches), `search_code` on `components/esp_system` (`esp_set_breakpoint_if_jtag` only at `esp_debug_helpers.h:44`, `esp_task_wdt_print_triggered_tasks` at `task_wdt.c:783-825`), `search_graph` on `esp_usb_cdc_rom_console`, `esp_console_.*repl.*`, `efuse/src/*`, `search_code` on `docs/phase0` confirming `esp_chip_info.h` (`L30565`) and `esp_mac.h` (`L30675`) belong to `C04`.
3. **Phase 2 Draft Diffing (ONLY AFTER Phase 1 baseline locked):**
   - `read_file`: Analyst 1 `C01_rem_completeness.md`, Analyst 2 `C01_rem_safety_draft.md`, plus `components/idf_cpp_core/include/idf_cpp/core/soc_caps.hpp` (`L200-320`) for concept convention alignment.

---

## 2. Accounting Verification

| Category | Input Manifest (`C01_rem_leg2_surface.json`) | Analyst 1 | Analyst 2 | Arbiter Verified | Missing / Extra |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `idf_cpp_sys` active headers | `14` (`2,479` LOC) | `14` (`2,479`) | `14` | **`14 / 14`** | `0 / 0` |
| `idf_cpp_efuse` active headers | `10` (`2,116` LOC) | `10` (`2,116`) | `10` | **`10 / 10`** | `0 / 0` |
| `idf_cpp_console` active headers | `1` (`466` LOC) | `1` (`466`) | `1` | **`1 / 1`** | `0 / 0` |
| **Active S1 Subtotal** | **`25` (`5,061` LOC)** | **`25`** | **`25`** | **`25 / 25`** | **`0 / 0`** |
| `already_in_core` (`idf_cpp_core`) | `26` (`4,449` LOC) | `26` (`4,449`) | *(excl.)* | **`26 / 26`** | `0 / 0` |
| Layer C headers | `0` (`0` LOC) | `0` | `0` | **`0 / 0`** | `0 / 0` |
| **Grand Total (`C01`)** | **`51` (`9,510` LOC)** | **`51`** | **`25 active`** | **`51 / 51`** | **`0 / 0`** |

---

## 3. Prioritized Arbitration Findings & Discrepancy Rulings

| Finding ID | Severity | File / Header / Symbol | Independent Evidence (Raw C / MCP) | Discrepancy & Required Resolution |
| :--- | :--- | :--- | :--- | :--- |
| **`ARB-001`** | **`BLOCKER`** | `esp_debug_helpers.h:44` (`esp_set_breakpoint_if_jtag`) | `search_graph(".*breakpoint_if_jtag.*")` = `0` nodes; `search_code` finds ONLY decl at `esp_debug_helpers.h:44`. Orphan symbol with zero definition in ESP-IDF v6.1. | Analyst 2 proposed `break_if_jtag(void*)` in `debug.hpp` (guaranteed Phase 6 link failure); Analyst 1 flagged `Deprecated-Skip`. **RULING:** `Deprecated-Skip`. Remove `break_if_jtag` from `idf_cpp/sys/debug.hpp`; point users to `C04` (`esp_cpu.h`). |
| **`ARB-002`** | **`BLOCKER`** | `esp_efuse_api.c:176-183,210` (`esp_efuse_read_reg`) | `esp_efuse_read_reg` delegates to `esp_efuse_read_block` then `assert(err == ESP_OK)`; `read_block:210` rejects `blk == EFUSE_BLK0` AND rejects out-of-range offsets for `3/4` (192b/6 regs) & `Repeat` (128b/4 regs). | Analyst 2 only checked `reg_idx < 8`, missing `Block0` & coding-scheme `assert()` aborts! **RULING:** `read_reg()` MUST reject `Block0` and delegate directly to `esp_efuse_read_block(to_esp(blk), &val, reg_idx * 32U, 32U)` returning `Result<uint32_t>` (never call `esp_efuse_read_reg()`). |
| **`ARB-003`** | **`BLOCKER`** | `efuse/{esp32,s2,s3}/esp_efuse_table.h`, `esp32s3/esp_efuse_rtc_calib.h` | All 4 headers lack `#pragma once`/`#ifndef` guards; `esp_efuse_table.h` leaks ~50 `#define` aliases & `#include "esp_efuse.h"` inside `extern "C"`. | Analyst 2 proposed `#include "esp_efuse_table.h"` and `esp_efuse_rtc_calib.h` inside public `.hpp`s (module-readiness & double-include hazard); Analyst 1 escalated hiding them in `.cpp`. **RULING:** Public `table.hpp` & `hal_and_calib.hpp` MUST NOT include `esp_efuse_table.h` or `esp_efuse_rtc_calib.h`; expose out-of-line `FieldDesc` / calibration getters implemented in Phase 6 `src/*.cpp` (private include once). |
| **`ARB-004`** | **`BLOCKER`** | `task_wdt.c:785` (`esp_task_wdt_print_triggered_tasks`), `task_wdt.c:186` (`add_user`), `CONFIG_ESP_TASK_WDT_EN` | `task_wdt.c:785` derefs `p_twdt_obj->entries_slist` with NO null check (crash if uninitialized); `task_wdt.c:186` stores raw `user_name` ptr uncopied; `task_wdt.c` compiles only if `CONFIG_ESP_TASK_WDT_EN=y`. | Analyst 2 omitted the `p_twdt_obj == NULL` guard and `CONFIG_ESP_TASK_WDT_EN` trait. **RULING:** Guard task-context `print_triggered_tasks*` via `esp_task_wdt_status(nullptr) == ESP_ERR_INVALID_STATE` -> `Error::invalid_state()`; provide `kHasTaskWdt` trait; accept `FunctionRef<void(std::string_view) noexcept>`; keep `TaskWdtUser::create<FixedString Name>()` (static DRAM storage) + documented persistent-lifetime overload. |
| **`ARB-005`** | **`BLOCKER`** | `esp_console_repl_internal.c:102-160`, `esp_console_common.c:30,224`, `commands.c:134-162` | (1) `esp_console_stop_repl` is a linker opt-in pulling strong eventfd/`state_mux` overrides (and compiles ONLY if `CONFIG_VFS_SUPPORT_SELECT=y`); calling `repl->del()` directly causes task UAF! (2) Destroying unstarted `ReplInitializedState` leaks the task blocked in `ulTaskNotifyTake`. (3) Re-registering a command switching `func` <-> `func_w_context` fails to clear the old slot -> `esp_console_run` invokes BOTH! | Analyst 2 omitted `CONFIG_VFS_SUPPORT_SELECT` gating (`kHasStoppableRepl`) and the `commands.c:156-162` dual-dispatch bug. **RULING:** `Repl` teardown calls `esp_console_stop_repl` under `CONFIG_VFS_SUPPORT_SELECT` (documented fallback/caveat if disabled & unstarted-REPL warning); `ConsoleSession::register_command` ALWAYS dispatches via `func_w_context` uniformly (or deregisters before re-registering) and validates `max_cmdline_length > 0 && max_cmdline_args > 0`. |
| **`ARB-006`** | **`BLOCKER`** | `esp_efuse_api.c:248,266,285` (`esp_efuse_batch_write_*`) & `esp_efuse_api.c:148` (`write_field_bit`) | `batch_write_begin` acquires recursive `_lock_t` on EVERY nested call, while `cancel()`/`commit()` release it ONLY when `--s_batch_writing_mode == 0` -> **nested batches permanently leak the recursive lock** (deadlocking other tasks)! Also `write_field_bit:148` derefs `field[0]->bit_count` without checking `field[0] != NULL`. | Neither analyst caught the recursive lock leak in `esp_efuse_api.c:248 vs 266/285`! **RULING:** Prohibit nested `BatchBurnGuard` (track active batch state in Phase 6 `.cpp` returning `Error::invalid_state()` on re-entry; document never calling `write_key`/`write_keys`/`destroy_key_block` inside an active `BatchBurnGuard`). Validate `table != nullptr && table[0] != nullptr` in `FieldDesc::from_c_table`. |
| **`ARB-007`** | **`MAJOR`** | `esp_task.h:47-58` (`CONFIG_LWIP_*`, `CONFIG_ESP_TIMER_*`) under `MINIMAL_BUILD ON` | `esp_task.h` macros expand `CONFIG_LWIP_TCPIP_TASK_PRIO`, `CONFIG_LWIP_TCPIP_TASK_STACK_SIZE`, `CONFIG_ESP_TIMER_TASK_STACK_SIZE`, `CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE`. | Unconditional `inline constexpr` definitions in `idf_cpp/sys/system.hpp` will FAIL Gate 3 under `MINIMAL_BUILD ON` when `lwip`/`esp_timer` aren't required! **RULING:** Guard each Kconfig-backed constant in `idf_cpp::sys::task_defaults` with `#if defined(CONFIG_...)`. |
| **`ARB-008`** | **`MAJOR`** | `esp32s2/clk_tree_defs.h:422-439`, `esp_efuse_rtc_{table,calib}.c` | Raw `esp32s2/clk_tree_defs.h:422-439` **DOES define `SOC_LEDC_CLKS` & `soc_periph_ledc_clk_src_legacy_t`** (contrary to Analyst 1 §4C L352-356!). Also `esp_efuse_rtc_table.c:99,133,147` & `esp_efuse_rtc_calib.c:30-33,73` assert/OOB-index on bad `adc_unit`/`atten`/`tag`. | Correct S2 LEDC table in Tier-B `docs/api/sys.md`; gate `SystimerClockSource` on `idf_cpp::caps::kHasSystimer` (even though `esp32/clk_tree_defs.h` declares it). Wrap S2/S3 RTC calib with strong bounded enums (`AdcUnit`, `AdcAtten`, `RtcCalibTag`) returning `Result<...>`. |
| **`ARB-009`** | **`MAJOR`** | `esp_vfs_cdcacm.h:23-25`, `esp_usb_cdc_rom_console/CMakeLists.txt:15`, `esp_console.h:356-416` | Empty C structs (`sizeof == 0` C vs `1` C++) for USB-CDC / USB-Serial-JTAG; `vfs_cdcacm.c` compiles only if `CONFIG_VFS_SUPPORT_IO && CONFIG_ESP_CONSOLE_USB_CDC`; `new_repl_usb_{cdc,serial_jtag}` ignore `dev_config` (`(void)dev_config`). | Analyst 2 duplicated `UartConsoleConfig`/`Usb*ConsoleConfig` across `sys/stdio.hpp` AND `console/types.hpp`. **RULING:** Keep `idf_cpp_console` independent (`REQUIRES idf_cpp_core console`). In `sys/stdio.hpp`: `StdioDriverGuard`, `LineEnding` (no `esp_vfs_common.h` include), `CdcAcmVfs` (gated `CONFIG_VFS_SUPPORT_IO && CONFIG_ESP_CONSOLE_USB_CDC`), `put_console_char`. In `console`: `Repl::create_stdio` is canonical; `create_usb_cdc` / `create_usb_serial_jtag` take ONLY `const ReplConfig&` (no empty-struct ABI hazard); `UartDevConfig` lives solely in `console/types.hpp`. |
| **`ARB-010`** | **`MAJOR`** | `libunwind.h:13-24,71-79` (`UNW_UNKNOWN_TARGET`, `unw_getcontext`) | On Xtensa S0+S1, `UNW_UNKNOWN_TARGET == 1`, `UNW_GET_CONTEXT` is undefined, `unw_getcontext` uses prohibited GNU `({...})`, and 0 `unw_*` functions compile. | Both analysts agreed on gating. **RULING:** Do NOT `#include "libunwind.h"` on Xtensa S0+S1. Expose `kHasLibunwind = false` & `IDF_CPP_EXPORT template <typename Tag = void> concept HasLibunwind = kHasLibunwind;` in `idf_cpp/sys/debug.hpp` (zero `unw_getcontext` / `({...})` leakage). |
| **`ARB-011`** | **`MAJOR`** | `esp_chip_info.h`, `esp_mac.h` (`C04`) vs `hal/efuse_hal.h` (`C01_rem`) | Manifest (`idf_v61_header_manifest.json:30565,30675`) assigns `esp_chip_info.h` & `esp_mac.h` to `C04` (`idf_cpp_pm`). `efuse_hal_get_mac` writes `uint32_t`+`uint16_t` (4B alignment needed). | **RULING:** `esp_chip_info.h` & `esp_mac.h` remain strictly in `C04` (`idf_cpp_pm`). Raw eFuse HAL getters live in `idf_cpp::efuse::hal` (`idf_cpp_efuse`); Phase 6 `get_factory_mac()` uses `alignas(4) uint8_t buf[8]{}` before copying to `idf_cpp::MacAddress`. |
| **`ARB-012`** | **`MINOR`** | `esp_app_desc.h`, `esp_bootloader_desc.h`, `esp_console.h:153` (`argtable`) | `AppDescView::from_bytes` via `reinterpret_cast` risks alignment/aliasing UB; `esp_console_cmd_t::argtable` is `void*` (often `&struct_of_ptrs`, not `void* const*`). | **RULING:** `AppDescView`/`BootloaderDescView` wrap `const esp_*_desc_t&` (zero-copy, magic-checked), plus alignment-safe `parse_app_desc`/`parse_bootloader_desc(std::span<const std::byte, sizeof(...)>) -> Result<esp_*_desc_t>` (memcpy). `Command` factories take `void* argtable = nullptr`. |
| **`ARB-013`** | **`MINOR`** | `already_in_core`: `esp_fault.h` & `esp_rom_sys.h` non-log APIs | `ESP_FAULT_ASSERT` and `esp_rom_delay_us` / `esp_rom_get_reset_reason` / `esp_rom_route_intr_matrix` / `esp_rom_{get,set}_cpu_ticks_per_us` sit in `already_in_core` without `idf_cpp_core` wrappers. | **RULING:** Do NOT touch `idf_cpp_core` in Phase 2 (Gate 7 non-regression). Record explicitly in `docs/phase2/C01_rem_design_report.md` as a Phase 4 / follow-up seam item. |

---

## 4. Locked Contract Specification (Binding Blueprint for Author)

### Universal Gate 6 (`strip_hpp_bodies.py`) & Charter §1.2–§1.5 Rules
1. Every `.hpp` starts with `#pragma once`, Tier-A `@file` block tagged `Contract-Verified [Mode B+]`, and strict Delta-Only docstrings (no tautological `@brief`/`@param`/`@return`).
2. `IDF_CPP_EXPORT` ALWAYS precedes `template <...>`; NEVER `IDF_CPP_EXPORT static`, NEVER inside `namespace detail`, NEVER `IDF_CPP_EXPORT using namespace ...`.
3. Any header including `esp_task.h`, `esp_task_wdt.h`, `esp_console.h`, or `freertos/task.h` MUST place `#include "freertos/FreeRTOS.h" // IWYU pragma: keep` FIRST.
4. **Gate 6 (`strip_hpp_bodies.py`):** All non-inline driver methods and `UniqueHandle`/`TypestateHandle` `Traits::destroy()` methods are declared out-of-line (bodies land in Phase 6 `src/*.cpp`). Public signatures, default template arguments, and `requires` clauses MUST NOT reference `private:` members or `namespace detail`. NEVER place `static_assert` calling a same-header `constexpr` function (its body is stripped in Gate 6!).
5. **No `.value()`**, no exceptions/RTTI, no `<iostream>`/`<format>`, no GNU `({...})`, no `virtual` in IRAM/ISR paths.

---

### A. Component 1: `components/idf_cpp_sys/` (`namespace idf_cpp::sys`)

- **`CMakeLists.txt` (`INTERFACE`):**
  - Base `REQUIRES`: `idf_cpp_core esp_system esp_app_format esp_bootloader_format esp_stdio`
  - Conditional: `if(CONFIG_SOC_USB_OTG_CONSOLE_SUPPORTED AND CONFIG_ESP_CONSOLE_USB_CDC)` → append `esp_usb_cdc_rom_console` (and `vfs` if `CONFIG_VFS_SUPPORT_IO`).
- **Headers (`include/idf_cpp/sys/`):**
  1. **`system.hpp`** (`esp_system.h`, `esp_task.h`):
     - `enum class ResetReason : uint8_t` (all 16 `esp_reset_reason_t` values; `Ext` noted N/A on S0).
     - `using ShutdownHandlerFn = void (*)() noexcept;`
     - `inline constexpr std::size_t kMaxShutdownHandlers = 5U;`
     - `class [[nodiscard]] ShutdownHandlerGuard` (move-only; `register_handler(ShutdownHandlerFn) -> Result<ShutdownHandlerGuard>`; `register_handler(std::nullptr_t) = delete(...)`; `unregister() -> Status`; `release() -> ShutdownHandlerFn`; `is_registered()`; `~ShutdownHandlerGuard()`).
     - Free functions: `reset_reason() -> ResetReason`, `constexpr to_string(ResetReason) -> std::string_view`, `[[noreturn]] restart()`, `[[noreturn]] system_abort(zstring_view details)` (Tier-A: `details` must be DRAM-resident if Flash cache may be disabled), `free_heap_size() -> Bytes`, `free_internal_heap_size() -> Bytes`, `minimum_free_heap_size() -> Bytes`.
     - `namespace task_defaults`: `kPrioMin`, `kPrioMax`, `kExtraStackBytes`, `kBtControllerPrio`, `kBtControllerStackBytes`, `kPingStackBytes`, plus `#if defined(CONFIG_...)`-guarded `kTimerPrio`/`kTimerStackBytes`, `kEventPrio`/`kEventStackBytes`, `kTcpipPrio`/`kTcpipStackBytes`, `kMainPrio`/`kMainStackBytes`/`kMainCoreAffinity`.
  2. **`task_wdt.hpp`** (`esp_task_wdt.h`):
     - `inline constexpr bool kHasTaskWdt` (`CONFIG_ESP_TASK_WDT_EN`).
     - `inline constexpr uint32_t kAllCoresMask = (1U << idf_cpp::caps::kCpuCores) - 1U;`
     - `IDF_CPP_EXPORT template <uint32_t... CoreIds> requires ((CoreIds < idf_cpp::caps::kCpuCores) && ...) inline constexpr uint32_t kCoreMask = ((1U << CoreIds) | ... | 0U);`
     - `struct TaskWdtConfig { std::chrono::milliseconds timeout{5000}; uint32_t idle_core_mask{0U}; bool trigger_panic{false}; };`
     - `struct TaskWdtUserTraits` (`Pointer = esp_task_wdt_user_handle_t`, `invalid() = nullptr`, out-of-line `destroy(Pointer) noexcept`).
     - `class [[nodiscard]] TaskWdtSubscription` (move-only RAII: `subscribe_current()`, `subscribe(TaskHandle_t)` rejecting `nullptr`, `feed()` checking calling task matches stored handle, `unsubscribe()`, `native_handle()`).
     - `class [[nodiscard]] TaskWdtUser` (backed by `UniqueHandle<TaskWdtUserTraits>`: `template <FixedString Name> static Result<TaskWdtUser> create() noexcept` storing static DRAM `FixedString`, `static Result<TaskWdtUser> create(zstring_view persistent_name) noexcept` with Tier-A DRAM/lifetime contract, `feed()`, `unsubscribe()`, `native_handle()`).
     - `struct TaskWdt`: `init(const TaskWdtConfig&)`, `reconfigure(const TaskWdtConfig&)`, `deinit()`, `is_task_subscribed(TaskHandle_t = nullptr) -> Result<bool>`, `print_triggered_tasks(FunctionRef<void(std::string_view) noexcept>, int* cpus_fail = nullptr) -> Status` (guards uninitialized `p_twdt_obj == NULL` -> `Error::invalid_state()`), `print_triggered_tasks_early_log(int* cpus_fail = nullptr) -> Status`. Tier-A note on weak C hook `esp_task_wdt_isr_user_handler`.
  3. **`image_desc.hpp`** (`esp_app_desc.h`, `esp_bootloader_desc.h`):
     - `kAppDescMagicWord`, `kBootloaderDescMagicByte`.
     - `class AppDescView` (non-owning view of `const esp_app_desc_t&`; `current()` [cache-enabled only], `from_struct(const esp_app_desc_t&) -> Result<AppDescView>`, `parse_bytes(std::span<const std::byte, sizeof(esp_app_desc_t)>) -> Result<esp_app_desc_t>`, bounded `strnlen` accessors `version()`, `project_name()`, `compile_time()`, `compile_date()`, `idf_version()`, `secure_version()`, `app_elf_sha256() -> std::span<const uint8_t, 32>`, `min_efuse_blk_rev_full()`, `max_efuse_blk_rev_full()`, `mmu_page_size_log2()`, `spi_flash_mode()`, DRAM-safe `elf_sha256_str() -> zstring_view`, `copy_elf_sha256_hex(std::span<char>) -> Result<std::string_view>` rejecting `size < 2`).
     - `class BootloaderDescView` (`current_compiled()` with Tier-A app-build weak-symbol warning vs `esp_ota_get_bootloader_description()`, `from_struct`, `parse_bytes`, `version()`, `secure_version()`, `idf_version()`, `date_time()`).
  4. **`stdio.hpp`** (`esp_stdio.h`, `esp_stdio_cli_config.h`, `esp_system_console.h`, `esp_vfs_cdcacm.h`):
     - `inline constexpr zstring_view kConsoleVfsPath{"/dev/console"};`
     - `enum class LineEnding : uint8_t { CrLf = 0, Cr = 1, Lf = 2 };`
     - `register_stdio() -> Status`, `put_console_char(char) noexcept`.
     - `class [[nodiscard]] StdioDriverGuard` (move-only RAII: `install() -> Result<StdioDriverGuard>`, `uninstall()`, `~StdioDriverGuard()`).
     - `inline constexpr bool kHasCdcAcmVfs` (`CONFIG_VFS_SUPPORT_IO && CONFIG_ESP_CONSOLE_USB_CDC`).
     - Under `#if defined(CONFIG_VFS_SUPPORT_IO) && (CONFIG_VFS_SUPPORT_IO) && defined(CONFIG_ESP_CONSOLE_USB_CDC) && (CONFIG_ESP_CONSOLE_USB_CDC)`: `struct CdcAcmVfs` (`register_driver() -> Status`, `set_rx_line_endings(LineEnding)`, `set_tx_line_endings(LineEnding)` — Tier-A non-thread-safe warning; NO `esp_vfs_cdcacm.h` or empty-struct exposure in public `.hpp`!).
  5. **`debug.hpp`** (`esp_debug_helpers.h`, `libunwind.h`):
     - `struct BacktraceFrame` (wrapping `esp_backtrace_frame_t`; Tier-A scope lifetime note).
     - `IDF_CPP_FORCE_INLINE void capture_backtrace_start(BacktraceFrame& out) noexcept;`
     - `next_backtrace_frame(BacktraceFrame&) -> bool`, `print_backtrace(int max_depth = 32) -> Status`, `print_from_frame(int max_depth, const BacktraceFrame&, bool panic = false) -> Status`, `print_all_tasks_backtrace(int max_depth = 32) -> Status` (Tier-A strictly task-context, no concurrent task create/delete).
     - **ZERO `break_if_jtag`**, **ZERO deprecated watchpoint wrappers**, **ZERO `#include "libunwind.h"` on Xtensa S0+S1**.
     - `inline constexpr bool kHasLibunwind = false;` (on Xtensa) + `IDF_CPP_EXPORT template <typename Tag = void> concept HasLibunwind = kHasLibunwind;`.
  6. **`clk_tree_defs.hpp`** (`soc/{esp32,esp32s2,esp32s3}/include/soc/clk_tree_defs.h`):
     - `kRcFastApproxFreq`, `kRcSlowApproxFreq`, `kRcFastD256ApproxFreq`, `kXtal32kApproxFreq` (`idf_cpp::Hz`).
     - Normalized scoped enums: `RootClock`, `RootClockCircuit`, `CpuClockSource`, `RtcSlowClockSource`, `RtcFastClockSource` (omit deprecated `XTAL_DIV`), `ModuleClock`, `XtalFreqMHz`, `ClockCalSource` (normalizing `0` vs `-1`), `ClockOutSignal`, plus peripheral clock enums gated cleanly (`SystimerClockSource` on `idf_cpp::caps::kHasSystimer`, `Mcpwm*` on `kHasMcpwm`, `Dac*` on `kHasDac`, `Sdmmc` on `kHasSdmmcHost`, `TempSensor` on `kHasTempSensor`, `Cam` on `SOC_LCDCAM_CAM_SUPPORTED`, `GlitchFilter` on `SOC_GPIO_SUPPORT_PIN_GLITCH_FILTER`, and `LedcClockSource` active on ALL 3 chips `esp32`/`esp32s2`/`esp32s3`).
     - `constexpr bool is_supported(ModuleClock) noexcept` & `constexpr Result<soc_module_clk_t> to_soc(ModuleClock) noexcept` (remember: NO `static_assert` calling these in the same header!).
  7. **`sys.hpp`**: Umbrella re-exporting 1–6 with `// IWYU pragma: export`.

---

### B. Component 2: `components/idf_cpp_efuse/` (`namespace idf_cpp::efuse`)

- **`CMakeLists.txt` (`INTERFACE`):** `REQUIRES idf_cpp_core efuse hal`.
- **Headers (`include/idf_cpp/efuse/`):**
  1. **`types.hpp`** (`esp_efuse.h`, `esp_efuse_chip.h`):
     - Traits: `kKeyBlockCount` (`3U` S0 / `6U` S1), `kHasKeyPurposeField` (`SOC_EFUSE_KEY_PURPOSE_FIELD`), `kHasSecureBootRevokeKey` (`SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY`), `kHasBlock9KeyPurposeQuirk` (`SOC_EFUSE_BLOCK9_KEY_PURPOSE_QUIRK`), `kHasSecureDlMode` (`SOC_SUPPORTS_SECURE_DL_MODE`), `kHasSecureBootKeyDigests` (`CONFIG_ESP32_REV_MIN_FULL >= 300 || !CONFIG_IDF_TARGET_ESP32`), `kSecureBootKeyDigestCount` (`SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS`).
     - Concepts: `HasKeyPurposeField`, `HasSecureBootRevokeKey`, `HasSecureDlMode` (same `template <typename Tag = void>` pattern as `idf_cpp/core/soc_caps.hpp`).
     - `namespace errc`: `kCntIsFull`, `kRepeatedProg`, `kCoding`, `kNotEnoughUnusedKeyBlocks`, `kBurnWrDis` (`idf_cpp::Error` constants).
     - Enums: `BlockId` (S0 `Block0..Block3`; S1 `Block0..Block10`, no `MAX` sentinel), `KeyBlock` (`Key0..Key2` + S1 `Key3..Key5`, `is_valid(KeyBlock)`, `to_esp_block(KeyBlock) -> Result<esp_efuse_block_t>`), `CodingScheme` (`None`, `ThreeFour`, `Repeat`, `ReedSolomon`), `KeyPurpose` (omits `MAX` sentinel; S0 fixed vs S1 programmable; `constexpr bool is_purpose_allowed_on_block(KeyBlock, KeyPurpose)` enforcing S0 fixed slots & S3 `BLK9` errata), `RomLogScheme`, `DigestSlot { Slot0 = 0, Slot1 = 1, Slot2 = 2 }`.
  2. **`field.hpp`** (`esp_efuse.h`):
     - `class FieldDesc` (non-null; `FieldDesc() = delete`, `FieldDesc(std::nullptr_t) = delete`; `from_c_table(const esp_efuse_desc_t* const*) -> Result<FieldDesc>` validating `table != nullptr && table[0] != nullptr && bit_size > 0`).
     - Out-of-line methods: `bit_size() -> std::size_t`, `read_bit() -> Result<bool>` (routes via `read_field_blob`, NEVER `esp_efuse_read_field_bit`), `read_blob(std::span<std::byte>, std::size_t dst_bits = 0) -> Status`, `read_set_bit_count() -> Result<std::size_t>`, `write_blob(std::span<const std::byte>, std::size_t src_bits) -> Status`, `write_cnt(std::size_t) -> Status`, `write_bit() -> Status`.
     - Header template `template <typename T> requires (std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>) Result<T> read_value() const noexcept;` delegating to `read_blob`.
  3. **`table.hpp`** (isolates unguarded `esp_efuse_table.h` — **MUST NOT `#include "esp_efuse_table.h"` in `.hpp`!**):
     - `namespace idf_cpp::efuse::fields`: out-of-line `IDF_CPP_EXPORT [[nodiscard]] FieldDesc <canonical_field>() noexcept;` accessors for common S0+S1 fields (`mac()`, `custom_mac()`, `secure_version()`, `wr_dis()`, `rd_dis()`, `uart_download_dis()`/`dis_download_mode()`, etc.) + `#if CONFIG_IDF_TARGET_*`-gated target fields; custom tables use `FieldDesc::from_c_table(...)`.
  4. **`hal_and_calib.hpp`** (`hal/efuse_hal.h`, `esp32s2/esp_efuse_rtc_table.h`, `esp32s3/esp_efuse_rtc_calib.h` — **MUST NOT include unguarded `esp_efuse_rtc_calib.h` in `.hpp`!**):
     - `namespace idf_cpp::efuse::hal`: `get_factory_mac() -> MacAddress`, `chip_revision() -> uint32_t`, `major_chip_version()`, `minor_chip_version()`, `block_version()`, `chip_package_version()`, `is_flash_encryption_enabled() -> bool`, `disable_wafer_version_major() -> bool`, `disable_blk_version_major() -> bool` (IRAM-safe documented per symbol).
     - `enum class AdcUnit : uint8_t { Unit1 = 0, Unit2 = 1 };`, `enum class AdcAtten : uint8_t { Db0 = 0, Db2_5 = 1, Db6 = 2, Db12 = 3 };`.
     - Under `#if defined(CONFIG_IDF_TARGET_ESP32S2) && (CONFIG_IDF_TARGET_ESP32S2)`: `namespace s2_rtc_calib` (`read_calib_version() -> int`, `get_tag(...) -> Result<uint8_t>`, `read_raw_value(uint8_t tag) -> Result<int>`, `read_parsed_value(uint8_t tag, bool skip_efuse_reading = false) -> Result<int>` — all bounds-checked `1..33`, zero `assert()`!).
     - Under `#if defined(CONFIG_IDF_TARGET_ESP32S3) && (CONFIG_IDF_TARGET_ESP32S3)`: `namespace s3_rtc_calib` (`struct CalibVoltage { uint32_t digital_code; uint32_t voltage_mv; };`, `version() -> int`, `init_code(int version, AdcUnit, AdcAtten) -> Result<uint32_t>`, `cal_voltage(int version, AdcUnit, AdcAtten) -> Result<CalibVoltage>` — zero `assert()`!).
  5. **`efuse.hpp`** (operations + umbrella `// IWYU pragma: export` of `types.hpp`, `field.hpp`, `table.hpp`, `hal_and_calib.hpp`):
     - `class [[nodiscard]] BatchBurnGuard` (move-only, non-nestable — `begin() -> Result<BatchBurnGuard>`, `commit() -> Status`, `cancel() -> Status`, `~BatchBurnGuard()` cancels if active; Tier-A documents non-nesting lock-leak rule, same-task affinity, no uncommitted-read visibility, no `write_key`/`destroy_key_block` inside batch).
     - Block/register ops: `read_reg(BlockId, unsigned reg_idx) -> Result<uint32_t>` (rejects `Block0`, uses `read_block`), `write_reg(BlockId, unsigned, uint32_t) -> Status`, `read_block(...)`, `write_block(...)`, `is_block_empty(BlockId) -> Result<bool>`, `coding_scheme(BlockId) -> CodingScheme`, `set_write_protect(BlockId)`, `set_read_protect(BlockId)`, `reset_staged_writes()`.
     - Key ops (all bounds-checked, zero `assert()`): `get_key_dis_read(KeyBlock) -> Result<bool>`, `set_key_dis_read(KeyBlock)`, `get_key_dis_write(KeyBlock) -> Result<bool>`, `set_key_dis_write(KeyBlock)`, `get_keypurpose_dis_write(KeyBlock) -> Result<bool>`, `is_key_block_unused(KeyBlock) -> Result<bool>`, `get_key_purpose(KeyBlock) -> Result<KeyPurpose>`, `find_purpose(KeyPurpose) -> std::optional<KeyBlock>`, `write_key(KeyBlock, KeyPurpose, std::span<const uint8_t>) -> Status`, `write_keys(std::span<const KeyPurpose>, std::span<const std::array<uint8_t, 32>>) -> Status`, `destroy_key_block(KeyBlock) -> Status`.
     - S1-gated (`requires HasKeyPurposeField<>` / `#if SOC_EFUSE_KEY_PURPOSE_FIELD`): `purpose_field(KeyBlock) -> Result<FieldDesc>`, `key_field(KeyBlock) -> Result<FieldDesc>`, `set_key_purpose(KeyBlock, KeyPurpose)`, `set_keypurpose_dis_write(KeyBlock)`, `find_unused_key_block() -> std::optional<KeyBlock>`, `count_unused_key_blocks() -> std::size_t`.
     - S1-gated (`requires HasSecureBootRevokeKey<>` / `#if SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY`): `is_digest_revoked(DigestSlot) -> bool`, `revoke_digest(DigestSlot) -> Status`, `is_digest_revoke_write_protected(DigestSlot) -> bool`, `write_protect_digest_revoke(DigestSlot) -> Status`.
     - Secure boot digests (`#if CONFIG_ESP32_REV_MIN_FULL >= 300 || !CONFIG_IDF_TARGET_ESP32`): `struct SecureBootKeyDigests`, `read_secure_boot_key_digests() -> Result<SecureBootKeyDigests>`.
     - Misc/security: `package_version() -> uint32_t`, `read_secure_version() -> uint32_t`, `check_secure_version(uint32_t) -> bool`, `update_secure_version(uint32_t) -> Status`, `is_flash_encryption_enabled() -> bool` (Tier-A warns not IRAM-safe under `CONFIG_EFUSE_VIRTUAL_KEEP_IN_FLASH`), `disable_rom_download_mode() -> Status`, `set_rom_log_scheme(RomLogScheme) -> Status`, `check_block0_errors() -> Status`, S0 `#if defined(CONFIG_IDF_TARGET_ESP32)` `disable_basic_rom_console()`, S1 `requires HasSecureDlMode<>` `enable_rom_secure_download_mode()`, `#if defined(CONFIG_EFUSE_VIRTUAL_KEEP_IN_FLASH)` `init_virtual_mode_in_flash(uint32_t offset, uint32_t size)`.

---

### C. Component 3: `components/idf_cpp_console/` (`namespace idf_cpp::console`)

- **`CMakeLists.txt` (`INTERFACE`):** `REQUIRES idf_cpp_core console`.
- **Headers (`include/idf_cpp/console/`):**
  1. **`types.hpp`** (`esp_console.h` — `#include "freertos/FreeRTOS.h" // IWYU pragma: keep` first):
     - `inline constexpr bool kHasStoppableRepl` (`CONFIG_VFS_SUPPORT_SELECT`).
     - `enum class HelpVerboseLevel : uint8_t { Brief = 0, Detailed = 1 };` (omits `MAX_NUM`).
     - `struct ConsoleConfig` (`Bytes max_cmdline_length{256U}`, `std::size_t max_cmdline_args{32U}`, `uint32_t heap_alloc_caps{MALLOC_CAP_DEFAULT}`, `int hint_color{39}`, `bool hint_bold{false}`).
     - `struct ReplConfig` (`uint32_t max_history_len{32U}`, `std::optional<zstring_view> history_save_path{}`, `Bytes task_stack_size{4096U}`, `UBaseType_t task_priority{2U}`, `BaseType_t task_core_id{tskNO_AFFINITY}`, `std::optional<zstring_view> prompt{}`, `std::size_t max_cmdline_length{0U}`, `std::size_t max_cmdline_args{0U}` — Tier-A notes `CONSOLE_PROMPT_MAX_LEN == 32`).
     - Under `#if (defined(CONFIG_ESP_CONSOLE_UART_DEFAULT) && (CONFIG_ESP_CONSOLE_UART_DEFAULT)) || (defined(CONFIG_ESP_CONSOLE_UART_CUSTOM) && (CONFIG_ESP_CONSOLE_UART_CUSTOM))`: `struct UartDevConfig { int channel; Baud baud_rate; GpioPin tx_pin; GpioPin rx_pin; static constexpr UartDevConfig defaults() noexcept; };`.
  2. **`command.hpp`**:
     - `using CommandFn = int (*)(int argc, char** argv) noexcept;`
     - `using ContextCommandFn = int (*)(void* context, int argc, char** argv) noexcept;`
     - `class Command` (private ctor; compile-time mutual exclusion of `func` vs `func_w_context`):
       - `stateless(zstring_view name, CommandFn fn, zstring_view help = {}, std::optional<zstring_view> hint = std::nullopt, void* argtable = nullptr)` (+ deleted `nullptr` overload).
       - `with_context(zstring_view name, ContextCommandFn fn, void* context, zstring_view help = {}, std::optional<zstring_view> hint = std::nullopt, void* argtable = nullptr)` (+ deleted `nullptr` overload).
       - `template <typename Ctx, int (*Fn)(Ctx&, int, char**) noexcept> static constexpr Command typed(zstring_view name, Ctx& ctx, zstring_view help = {}, std::optional<zstring_view> hint = std::nullopt, void* argtable = nullptr) noexcept;`
       - Tier-A **CRITICAL LIFETIME CONTRACT**: `name`, `help`, `context`, AND `argtable` MUST remain valid until deregistration / session teardown (`commands.c:154,288` dereferences `argtable` during `help`!).
     - `class [[nodiscard]] ScopedCommand` (move-only RAII deregistering command on destruction).
  3. **`console.hpp`** (umbrella `// IWYU pragma: export` of `types.hpp`, `command.hpp`):
     - `class [[nodiscard]] ConsoleSession` (move-only singleton RAII; mutually exclusive with `Repl`):
       - `create(const ConsoleConfig& = {}) -> Result<ConsoleSession>` (validates `max_cmdline_length > 0 && max_cmdline_args > 0`).
       - `register_command(const Command&) -> Status`, `register_scoped_command(const Command&) -> Result<ScopedCommand>`, `deregister_command(zstring_view name) -> Status`, `register_help_command() -> Status`, `deregister_help_command() -> Status`, `set_help_verbose_level(HelpVerboseLevel) -> Status`, `run(zstring_view cmdline) -> Result<int>` (Tier-A: non-thread-safe global `s_tmp_line_buf`), `static split_argv(std::span<char> mutable_line, std::span<char*> argv_out) -> std::span<char*>`, `static get_completion(zstring_view buf, linenoiseCompletions* lc) noexcept`, `static get_hint(zstring_view buf) -> std::optional<HintView>`.
     - Typestate `Repl`:
       - `struct ReplInitializedState {};`, `struct ReplRunningState {};`
       - `struct ReplTraits` (`Pointer = esp_console_repl_t*`, `invalid() = nullptr`, out-of-line `destroy(ReplInitializedState, Pointer) noexcept` and `destroy(ReplRunningState, Pointer) noexcept` — Phase 6 `.cpp` ALWAYS links `esp_console_stop_repl()` under `CONFIG_VFS_SUPPORT_SELECT`).
       - `template <typename StateTag> class [[nodiscard]] Repl` (backed by `TypestateHandle<ReplTraits, StateTag>`):
         - Factories returning `Result<Repl<ReplInitializedState>>`: `create_stdio(const ReplConfig& = {})`, gated `create_uart(const UartDevConfig&, const ReplConfig& = {})`, gated `create_usb_cdc(const ReplConfig& = {})` (no empty-struct arg!), gated `create_usb_serial_jtag(const ReplConfig& = {})` (no empty-struct arg!).
         - `Repl<ReplInitializedState>::start() && -> Result<Repl<ReplRunningState>>` (`start() & = delete(...)`).
         - `Repl<ReplRunningState>::stop() && -> Status` (`stop() & = delete(...)`).
         - Tier-A documents `CONFIG_VFS_SUPPORT_SELECT` requirement for clean stop & warns against abandoning unstarted `Repl<ReplInitializedState>`.

---

## 5. Spot-Check Confirmation Sample

1. `esp_system.h` (`L1-125`) & `esp_system.c` (`L12-57`) — confirmed 16 reset reasons, `SHUTDOWN_HANDLERS_NO == 5`, LIFO teardown, `NULL` duplicate-slot quirk.
2. `esp_task_wdt.h` & `task_wdt.c` (`L186,785`) — confirmed uncopied `entry->user_name` pointer and unchecked `p_twdt_obj` dereference in `esp_task_wdt_print_triggered_tasks`.
3. `esp_app_desc.h` & `esp_app_desc.c` (`L26,81-120`) — confirmed `.rodata_desc` Flash placement vs DRAM `app_elf_sha256_str` and `size < 2` returning `0`.
4. `esp_bootloader_desc.h` & `esp_bootloader_desc.c` (`L13-40`) — confirmed weak compile-time symbol in app builds.
5. `esp_efuse.h`, `esp_efuse_api.c`, `esp_efuse_api_key.c` — confirmed `assert()` traps in `read_field_bit`, `read_reg` (including `BLK0`), `get_key_dis_{read,write}`, `get_digest_revoke`, plus recursive lock leak in nested `batch_write_begin`/`cancel`/`commit`.
6. `soc/{esp32,esp32s2,esp32s3}/include/soc/soc_caps.h` — confirmed S0 vs S1 deltas (`SOC_EFUSE_KEY_PURPOSE_FIELD`, `SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY`, `SOC_EFUSE_BLOCK9_KEY_PURPOSE_QUIRK`, `SOC_SUPPORTS_SECURE_DL_MODE`, `SOC_USB_OTG_CONSOLE_SUPPORTED`, `SOC_USB_SERIAL_JTAG_SUPPORTED`, `SOC_RECOVERY_BOOTLOADER_SUPPORTED` absent on S0+S1).
7. `soc/esp32s2/include/soc/clk_tree_defs.h` (`L422-439`) — independently caught Analyst 1's misstatement (S2 DOES define `SOC_LEDC_CLKS` & `soc_periph_ledc_clk_src_legacy_t`).
8. `console/commands.c` (`L134-162,288`) & `esp_console_repl_internal.c` (`L102-160`) — confirmed `argtable` retained for `help`, re-register `func`/`func_w_context` dual-dispatch bug, and `esp_console_stop_repl` weak/strong linker opt-in.

---

## 6. Final Verdict

**`PASS_WITH_CHANGES`** — All `51/51` headers (`25` active + `26` core-excluded) are cleanly accounted; apply `ARB-001`–`ARB-013` per the Locked Contract Spec above when emitting `components/idf_cpp_{sys,efuse,console}/`, `docs/api/{sys,efuse,console}.md`, and `docs/phase2/C01_rem_design_report.md`.
