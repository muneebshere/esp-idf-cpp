# 09 — Self-Contained Phase 2 Execution Plan (Lower-Stack Mode B+ Contracts, Tier-B Guides & Leg-1 Ledgers)

> [!WARNING]
> **Active Sequencing Override (`ADR-015`, Amended 2026-11-28):** Execution of the remaining lower-stack Mode B+ contract waves in this document is **paused** while the **Stage 1A → Stage 1B Consumer Vertical Fast-Track** runs per [`10_STAGE_1A_1B_FAST_TRACK_PLAN.md`](10_STAGE_1A_1B_FAST_TRACK_PLAN.md).
> - **Preserved on `main`:** WS 2.0 (`tools/phase2/prepare_phase2_inputs.py`, `tools/lint_charter.py --compile-commands`, `tools/phase2/verify_phase2_gates.py`, `docs/phase2/inputs/*.json`), `5` Leg-1 test ledgers (`C01_rem`, `C02A`, `C02B`, `C03`, `C04` in `docs/phase2/ledgers/`), and `3` Wave 2A Neon arbitrations (`C01_rem`, `C02A`, `C02B` in `docs/phase2/audits/`).
> - **Promoted vs. Parked:** `idf_cpp_event` (Seam #2) and `idf_cpp_timer` from `C02B` are promoted immediately to full vertical Mode A implementation in **Stage 1A** using the locked `C02B_audit_or_arbiter.md` specification. Unfinished header-only Wave 2A contracts (`idf_cpp_sys`, `idf_cpp_efuse`, `idf_cpp_console`, partial `idf_cpp_rtos`, `C01_rem_design_report.md`) are parked cleanly on branch `wip/phase2-wave2a-contracts` and will resume alongside the remaining S1/Option 1 scope after `v0.3.0-stage1b` ships.

> [!IMPORTANT]
> **Fresh-Conversation Cold-Start Contract.**
> This document is the authoritative, self-contained **Phase 2 Execution Specification** for a fresh **Gemini 4 Neon (High)** `/goal` coordinator session (preferred over `Orchestrator (Neon)` execution turns per empirical R1–R4 tier mapping in [`DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md) §1 so every `Model="inherit"` Red-Team Auditor and Arbiter unconditionally runs on `gemini-4-neon-high`).
> Read §1 orientation files first, execute **WS 2.0 → Wave 2A → Wave 2B → Wave 2C → Wave 2D → WS 2.5** in order with full gate checkpoints after every wave, and stop cleanly after creating the Phase 2 GPG-signed commit. **Do NOT start Phase 3 (`C09`–`C17B`).**

---

## 0. Mission Statement, Locked `/grill-me` Decisions & Non-Goals

Phase 2 executes the **lower-stack half (`10` chunks: `C01_rem`, `C02A`, `C02B`, `C03`–`C08`, `C18`)** of Mode B+ (`ADR-006`) + Strategy D (`ADR-004`) + Contract-Anchored Leg 1 (`ADR-007`) across cumulative target scope **S1** (`esp32`, `esp32s2`, `esp32s3`, `ADR-008`), authoring syntax-verified `.hpp` contracts, self-contained Tier-B `docs/api/<domain>.md` guides (`01_CPP_CORE_CHARTER.md` §1.5), independent Neon audit/arbiter reports, and blind Leg-1 test ledgers.

### Locked Decisions From `/grill-me` Interview & Plan Approval (2026-11-27)
1. **Lower-Stack Half Boundary (`10` Chunks):**
   - **Tier 1 (`5` chunks, Dual-Blind + Fresh Neon Arbiter):** `C01_rem`, `C02A`, `C02B`, `C03`, `C04`.
   - **Tier 2 (`5` chunks, Author + Fresh Neon Red-Team Auditor with auto-escalation to Tier 1):** `C05`, `C06`, `C07`, `C08`, `C18`.
   - **Quantitative Surface:** `309` manifest chunk headers (`62,654` LOC; `26` already covered in `idf_cpp_core` [`esp_common` 10 + `log` 11 + `esp_rom_sys.h` 1 + `soc_caps.h` 3 + `soc_caps_eval.h` 1], leaving **`283` remaining first-party S1 headers**) + **`1` approved Layer C header** (`components/pthread/include/esp_pthread.h`, `95` LOC in `C02B`), **`6` of `7` Cross-Chip Unified Polyfills (`ADR-009`)**, and **`1,198` remaining active S0+S1 `TEST_CASE`s** (`1,109` `S0-compatible` + `89` `S1-only` after subtracting Phase 1's `9` core `esp_common`/`log` tests; plus `75` `S2-S4-deferred` accounted explicitly and `162` Unity Fixture / multi-stage macros).
2. **Balanced Domain-Modular Component Packaging (`27` `INTERFACE` Components):**
   - Partition Phase 2's 10 chunks into `27` cohesive header-only `components/idf_cpp_<domain>/` `INTERFACE` packages so downstream consumers link/configure only required ESP-IDF modules and target-conditional `REQUIRES` (`usb_serial`, `tsens`, `esp_driver_dac`, `ulp`, etc.).
3. **Immediate Two-Tier Self-Contained Documentation (`Contract-Verified [Mode B+]`):**
   - Author both **Tier-A `.hpp` Delta-Only inline contracts** and **Tier-B `docs/api/<domain>.md` self-contained developer guides** (labeled `Contract-Verified [Mode B+]`) during Phase 2 while Leg-2 architects hold ESP-IDF `.rst` docs in warm context — keeping `CHARTER-105` (`tools/lint_charter.py`) green continuously.
4. **Link-Safe `idf_cpp/idf_cpp.hpp` Umbrella & Harness Isolation During Phases 2–5:**
   - Keep [`components/idf_cpp/include/idf_cpp/idf_cpp.hpp`](../../../components/idf_cpp/include/idf_cpp/idf_cpp.hpp), [`components/idf_cpp/CMakeLists.txt`](../../../components/idf_cpp/CMakeLists.txt), and `main/` strictly limited to link-complete components (`idf_cpp_core` now; Phase 2 components join `idf_cpp/idf_cpp.hpp` as their `.cpp` bodies land in Phase 6).
   - Verify all `27` Phase 2 contract components across `esp32`, `esp32s2`, and `esp32s3` via isolated `%TEMP%` verification projects in `tools/phase2/verify_phase2_gates.py` + `tools/lint_charter.py --compile-commands ...`.

### Explicit Phase 2 Non-Goals (Strictly Out of Scope)
- **Do NOT** start Phase 3 upper-stack chunks (`C09`–`C17B`: Storage/VFS, Security/PSA/TLS, Wi-Fi, Netif/LwIP, Protocols/Prov/Registry, BT/BLE/Mesh/NimBLE).
- **Do NOT** write `.cpp` driver implementations, Leg-3 mirrored test `.cpp` files, or Phase 4 `/swarm` seam edits (capture cross-domain seam requests in design reports and `00_PHASE_2_MASTER_SUMMARY_AND_SEAM_INPUTS.md`).
- **Do NOT** modify read-only external repos (`${IDF_PATH}`, `${MOTIVATING_PROJECT_PATH}`, `beruang-lsp-mcp`).
- **Do NOT** run physical `<serial-port>` HIL flashing (Phase 2 emits header-only contracts with no new compiled drivers; Phase 1 `18/18` regression gate uses build + QEMU).

---

## 1. Cold-Start Orientation & Subagent Registration (Turn 1 Checklist)

1. **Read Essential Governance, Charter & Playbooks (Coordinator Direct):**
   - [`AGENTS.md`](../../../AGENTS.md)
   - [`docs/DECISIONS.md`](../../DECISIONS.md) (`ADR-001`–`ADR-014`)
   - [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md)
   - [`docs/phase1/01_CPP_CORE_CHARTER.md`](../phase1/01_CPP_CORE_CHARTER.md) *(especially §1.2–1.5 Lint & Documentation Standards and §4 Archetypes 1–12)*
   - [`docs/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`](../phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md) *(Path A locked, GCC flag stripping, `stdin` `#include` `.hpp` gate)*
   - [`docs/playbooks/MCP_TOOLING_PLAYBOOK.md`](../playbooks/MCP_TOOLING_PLAYBOOK.md)
   - [`docs/playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md`](../playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md)
   - [`docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`](../playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md)
   - Sample canonical guides/tooling: [`docs/api/core.md`](../../api/core.md), [`tools/lint_charter.py`](../../../tools/lint_charter.py), [`tools/phase1/strip_hpp_bodies.py`](../../../tools/phase1/strip_hpp_bodies.py)

2. **Check `codebase-memory-mcp` Readiness:**
   - Call `list_projects` first; if `esp-idf-v61`, `esp-idf-cpp`, or `motivating-firmware-project` are missing after a restart, re-index with `persistence: false` (using CLI for `esp-idf-v61` per `01_MCP_CONCURRENCY_AND_QEMU_REPORT.md` §1).

3. **Register 5 Reusable Custom Subagent Roles (`define_subagent`):**
   Never use `.agents/agents/*.md` `tools:` lists or built-in `research` for MCP/shell work:

| Custom Role `Name` | Default `Model` | Permissions | Standing Role & Isolation Boundary |
| :--- | :---: | :--- | :--- |
| **`phase2-systems-engineer`** | `'pro'` | `Write=True`, `MCP=True`, `Subagents=False` | Python tooling (`prepare_phase2_inputs.py`, `lint_charter.py` update, `verify_phase2_gates.py`), isolated S0/S1 CMake verification builds |
| **`phase2-leg1-extractor`** | `'pro'` | `Write=False`, `MCP=True`, `Subagents=False` | Blind Leg-1 `test_apps/` extractor: inspects **only** `<Chunk>_leg1_tests.json` & ESP-IDF `test_apps/**`; **forbidden** from reading `components/idf_cpp*` or Phase 2 design docs |
| **`phase2-blind-completeness`** | `'pro'` | `Write=False`, `MCP=True`, `Subagents=False` | Tier-1 Analyst 1: bottom-up symbol/flag/error/`S0`/`S1` inventory from `<Chunk>_leg2_surface.json`, raw `.h`, `.rst`, `soc_caps.h`; **forbidden** from reading `test_apps/` |
| **`phase2-blind-architect`** | `'pro'` | `Write=True`, `MCP=True`, `Subagents=False` | Tier-1 Analyst 2 (safety spec draft) or Arbiter-approved `.hpp`/`docs/api/*.md` writer, and Tier-2 Author: emits `CMakeLists.txt`, `.hpp` contracts, Tier-B `docs/api/<domain>.md`, and `<Chunk>_design_report.md`; **forbidden** from reading `test_apps/` |
| **`phase2-neon-auditor-arbiter`** | **`'inherit'`** (`gemini-4-neon-high`) | `Write=False`, `MCP=True`, `Subagents=False` | Fresh zero-context Tier-1 Arbiter & Tier-2 Red-Team Auditor: strictly reads raw ESP-IDF `.h`/`.rst`/`soc_caps.h` **BEFORE** opening any author draft (`INDEPENDENT_AUDIT_PLAYBOOK.md`) |

- **Host RAM Discipline (7.7 GB Host RAM, `ADR-013`):** Path A shares `1` `clangd.exe` (`~166 MB` private); cap active concurrent subagents at **max `3`–`4` per wave turn**, and use `xtensa-esp32*-elf-g++ -fsyntax-only` rather than concurrent heavy `clangd` queries inside parallel fan-outs.
- **Artifact Persistence Note:** Read-only roles (`Write=False`) return their JSON/Markdown outputs in their completion reply, and Coordinator persists them cleanly to `docs/phase2/ledgers/` or `docs/phase2/audits/`.

---

## 2. Workstream & Wave Specifications

```mermaid
flowchart TD
    S0["Cold Start & define_subagent (5 roles)"] --> WS20["WS 2.0: prepare_phase2_inputs.py + lint_charter.py update + verify_phase2_gates.py"]
    WS20 --> W2A["Wave 2A (Tier 1): C01_rem, C02A, C02B -> sys, efuse, console, rtos, event, timer"]
    W2A --> G2A["Checkpoint Gate 2A"] --> W2B["Wave 2B (Tier 1): C03, C04 -> mem, dma (+AsyncMemcpy), pm (+SignalRoute), ulp, diag"]
    W2B --> G2B["Checkpoint Gate 2B"] --> W2C["Wave 2C (Tier 2): C05, C06 -> gpio (+PinBundle), analog (+AnalogOutput), sens, uart, i2c, spi, twai, usb_serial"]
    W2C --> G2C["Checkpoint Gate 2C"] --> W2D["Wave 2D (Tier 2): C07, C08, C18 -> gptimer, pwm, pcnt, rmt (+ProtocolEncoder), parlio (+ParallelTxStream), i2s, lcd, test (+driver ledger)"]
    W2D --> G2D["Checkpoint Gate 2D"] --> WS25["WS 2.5: Full 7-Gate Run + 00_PHASE_2_MASTER_SUMMARY_AND_SEAM_INPUTS.md + README.md + GPG Commit"]
```

### WS 2.0 — Tooling & Multi-Component Harness Preparation (`phase2-systems-engineer`, `'pro'`)

1. **`tools/phase2/prepare_phase2_inputs.py`:**
   - Reads `docs/phase0/idf_v61_header_manifest.json`, `docs/phase0/idf_v61_test_manifest.json`, `docs/phase0/layer_c_decisions.json`, and `docs/phase1/C01_core_test_ledger.json`.
   - Generates **clean-room segregated inputs** per chunk under `docs/phase2/inputs/`:
     - `<Chunk>_leg2_surface.json`: active S1 header paths, LOC, matching `.rst` paths, Layer C `esp_pthread.h` (for `C02B`), domain assignments, and assigned `ADR-009` polyfills — **zero `test_apps/` paths**.
     - `<Chunk>_leg1_tests.json`: `test_apps/` root paths, `.c`/`.cpp` test files, `pytest_*.py` scripts, expected `TEST_CASE`/multi/fixture counts, and `S0`/`S1`/`S2-S4-deferred` tags (excluding Phase 1's `9` already-covered `esp_common`+`log` `TEST_CASE`s from `C01_rem`) — **zero `components/idf_cpp*` paths**.
   - Asserts exact accounting: `309` chunk headers (`283` new non-core + `26` already in `idf_cpp_core`) + `1` `esp_pthread.h` and `1,198` remaining active S0+S1 `TEST_CASE`s (`1,109` `S0` + `89` `S1`) + `75` `S2-S4-deferred` + `162` multi/fixture.

2. **`tools/lint_charter.py` Extension:**
   - Add `--compile-commands <path>` (defaulting to root `compile_commands.json`) so isolated multi-component verification builds run Layer-1 and Layer-2 `clang-tidy` cleanly without mutating root `main/` or `idf_cpp/idf_cpp.hpp`.
   - Guard chip-specific public headers in synthetic `__all_repo_headers__.cpp` generation where needed and confirm `CHARTER-105` validates every new `components/idf_cpp_<domain>/` header (`@file` present, no empty tags) and `docs/api/<domain>.md` guide (`>= 100` B).
   - Keep `lint/consumer.clang-tidy` and `.clang-tidy` Layer-1/2 sync intact.

3. **`tools/phase2/verify_phase2_gates.py`:**
   - Implements `--wave {2A,2B,2C,2D,all}` enforcing all 7 automated gates (§4) via an isolated `%TEMP%` ESP-IDF verification project across **`esp32` (`S0`)**, **`esp32s2` (`S1`)**, and **`esp32s3` (`S1`)**.

---

### Authoritative 10-Chunk → 27-Component Mapping & Design Contracts

| Chunk | Tier | Component (`idf_cpp_*`) | Namespace | IDF `REQUIRES` (`*` = target-conditional) | Raw Active Hdrs (LOC) + Layer C | Key C++26 Abstractions & Polyfills |
| :--- | :-: | :--- | :--- | :--- | :--- | :--- |
| **`C01_rem`** | 1 | `sys` | `idf_cpp::sys` | `esp_system esp_app_format esp_bootloader_format esp_stdio` *(+`esp_usb_cdc_rom_console`\*)* | `10` (`935`) + `3` `clk_tree_defs` | Reset/restart/MAC/chip-id/shutdown hooks, `TaskWdt` user/subscription RAII, `AppDesc` / `BootloaderDesc`, stdio/CDC-ACM console config, `Libunwind` guard |
| **`C01_rem`** | 1 | `efuse` | `idf_cpp::efuse` | `efuse` | `10` (`2,116`) *(incl. `efuse_hal.h`)* | `EfuseField` descriptors, `BatchBurnGuard` (fail-safe rollback/commit), read/write/coding-scheme `Result` APIs, S0 vs S1 block/purpose enums |
| **`C01_rem`** | 1 | `console` | `idf_cpp::console` | `console` | `1` (`466`) | `Repl` RAII session, `ConsoleCommand` argtable-safe wrapper, history/prompt config |
| **`C02A` / `C02B`** | 1 | `rtos` | `idf_cpp::rtos` | `freertos esp_system pthread` *(S1 IPC/IPC-ISR\*)* | `23` (`14,818`) + **`esp_pthread.h` (`95`)** | `Task`/`PinnedTask`, `Mutex`/`RecursiveMutex`/`Semaphore`/`Queue<T>`/`RingBuffer<T>`/`StreamBuffer`/`MessageBuffer`/`EventGroup`/`SoftwareTimer`, **`IsrContext` ISR-safe vs Task-only overloads**, `IpcCall`/`Spinlock`, `ScopedPthreadConfig` *(Note: all FreeRTOS headers MUST include `freertos/FreeRTOS.h // IWYU pragma: keep` first)* |
| **`C02B`** | 1 | `event` | `idf_cpp::event` | `esp_event` | `3` (`553`) | **`EventLoop` (Seam #2)**, `EventSubscription` RAII token, typed `post<EventDescriptor>(payload)` & `register_handler` |
| **`C02B`** | 1 | `timer` | `idf_cpp::timer` | `esp_timer` | `1` (`463`) | `HighResTimer` (`std::chrono`, `TypestateHandle`, `TaskCallback` vs `IsrCallback` dispatch method guard), `now()` time point |
| **`C03`** | 1 | `mem` | `idf_cpp::mem` | `heap esp_mm esp_psram` | `10` (`1,968`) | `CapsAllocator<Caps>` / `DmaBuffer<T>`, `MmuRegion` / `CacheSync` (`esp_cache_msync`), `PsramInfo` / S0 `HimemWindow` RAII, heap trace/info guards |
| **`C03`** | 1 | `dma` | `idf_cpp::dma` | `esp_driver_dma` *(S1 GDMA/CRC/AsyncMemcpy\*)* | `3` (`380`) | **`Seam #1` DMA Channel/Descriptors/Buffer Alignment**, **`AsyncMemcpy` Polyfill #5** (GDMA/CP_DMA on S1, transparent SW fallback on S0 w/ `is_hw_accelerated()`), `AsyncCrc` (`S1` concepts) |
| **`C04`** | 1 | `pm` | `idf_cpp::pm` | `esp_pm esp_hw_support esp_coex` | `29` (`4,678` + `clk_tree_defs`) | **`PmLock` & Sleep/Wakeup (`Seam #6`)**, `IntrHandle` (`esp_intr_alloc`), `ClkTree`, `Brownout`, `Random`, `Crc`, **`SignalRoute` Polyfill #2** (`S0`+`S1` GPIO-Matrix internal loopback; ETM-ready concept), `Coex` |
| **`C04`** | 1 | `ulp` | `idf_cpp::ulp` | `ulp` | `18` (`3,996`) | `UlpFsm` (`S0`+`S1`) vs `UlpRiscv` (`S1` `esp32s2`/`esp32s3` gated via `SOC_ULP_RISCV_SUPPORTED`), `RtcWakeStub`, shared-lock/ADC helpers |
| **`C04`** | 1 | `diag` | `idf_cpp::diag` | `app_trace esp_trace espcoredump perfmon esp_gdbstub` | `19` (`1,891`) | `AppTrace` host/SYSVIEW, `EspTrace`, `CoreDump` summary reader, Xtensa `Perfmon` counters, `GdbStub` |
| **`C05`** | 2 | `gpio` | `idf_cpp::gpio` | `esp_driver_gpio` | `13` (`2,049`) | `DigitalOut`/`DigitalIn`/`InterruptPin` (`IsrCallback`), `RtcGpio`, `GlitchFilter`, **`PinBundle` Polyfill #1** (`dedic_gpio` CSR on S1 / atomic `GPIO.out_w1ts`/`w1tc`/`in` on S0) |
| **`C05`** | 2 | `analog` | `idf_cpp::analog` | `esp_adc esp_driver_sdm` *(+`esp_driver_dac` on S0/`esp32s2`\*)* | `19` (`2,163`) | `AdcOneshot`, `AdcContinuous` (DMA `AsyncTransferHandle`), `AdcCalibration` (LineFit/CurveFit S0/S1 schemes), `AdcFilter`/`Monitor`, `DacChannel` (`HasDac`), `SdmChannel`, **`AnalogOutput` Polyfill #4** (`DAC`/`SDM`/`LEDC`) |
| **`C05`** | 2 | `sens` | `idf_cpp::sens` | `esp_driver_touch_sens` *(+`esp_driver_tsens` on S1\*)* | `5` (`1,306`) | `TouchController` / `TouchChannel` (unifying v1 `esp32` & v2 `esp32s2`/`s3`), `TemperatureSensor` (`S1` `HasTempSensor`) |
| **`C06`** | 2 | `uart` | `idf_cpp::uart` | `esp_driver_uart` | `11` (`1,812`) | `UartPort` (`UniqueHandle`), `UartEventQueue`, RS485/wakeup/VFS/select adapters, `UhciController` (`S1` DMA UART) |
| **`C06`** | 2 | `i2c` | `idf_cpp::i2c` | `esp_driver_i2c` | `4` (`798`) | **`I2cMasterBus` (`ParentAnchor<I2cBusTag>`) + `I2cDevice` (`ChildHandle`)**, `I2cSlaveDevice`, typed probing & `std::chrono` timeouts |
| **`C06`** | 2 | `spi` | `idf_cpp::spi` | `esp_driver_spi` | `5` (`1,153`) | **`SpiBus` (`ParentAnchor<SpiBusTag>`) + `SpiDevice` (`ChildHandle`)**, DMA transaction lifetime pinning, `SpiSlave` / `SpiSlaveHd` |
| **`C06`** | 2 | `twai` | `idf_cpp::twai` | `esp_driver_twai` | `4` (`560`) | `TwaiNode` (`TypestateHandle`), `TwaiFrame`, bit-timing calculator, error/bus-off recovery handlers |
| **`C06`** | 2 | `usb_serial` | `idf_cpp::usb_serial` | `esp_driver_usb_serial_jtag`\* (`S1` `esp32s3`) | `3` (`251`) | `UsbSerialJtag` driver/VFS/select guards strictly concept-gated on `HasUsbSerialJtag` (`false` on S0/`s2`, active on `s3`) |
| **`C07`** | 2 | `gptimer` | `idf_cpp::gptimer` | `esp_driver_gptimer` | `3` (`363`) | `GpTimer` (`TypestateHandle`: Created→Enabled→Running), alarm `IsrCallback`, resolution/count units |
| **`C07`** | 2 | `pwm` | `idf_cpp::pwm` | `esp_driver_ledc esp_driver_mcpwm` | `12` (`2,446`) | `LedcTimer` + `LedcChannel` (HW fade/duty), `McpwmTimer` → `Operator` → `Comparator`/`Generator`/`Capture`/`Fault`/`Sync` (`ParentAnchor`/`ChildHandle`) |
| **`C07`** | 2 | `pcnt` | `idf_cpp::pcnt` | `esp_driver_pcnt` | `2` (`486`) | `PcntUnit` (`ParentAnchor`) + `PcntChannel` (`ChildHandle`), watchpoints, glitch filter |
| **`C07`** | 2 | `rmt` | `idf_cpp::rmt` | `esp_driver_rmt` | `6` (`782`) | `RmtTxChannel`/`RmtRxChannel` (`TypestateHandle`), `IsrCallback` RX, **`ProtocolEncoder` Polyfill #7** (`constexpr` OneWire/WS2812/DShot/IR combinator) |
| **`C07`/`C08`** | 2 | `parlio` | `idf_cpp::parlio` | `esp_driver_i2s esp_lcd` | `0` extra C hdrs | **`ParallelTxStream` Polyfill #3**: portable byte-stream concept over `I2S` Parallel DMA (`esp32`/`esp32s2`) & `LCD_CAM` I80 (`esp32s3`; `parlio` HW `S3+` extensible) |
| **`C08`** | 2 | `i2s` | `idf_cpp::i2s` | `esp_driver_i2s` | `6` (`2,032`) | `I2sChannel` (`Std`/`Pdm`/`Tdm` modes via `TypestateHandle`), full-duplex slot pairs, DMA callbacks |
| **`C08`** | 2 | `lcd` | `idf_cpp::lcd` | `esp_lcd` | `18` (`2,100`) | `LcdPanelIo` (`Spi`/`I80`/`I2c`, `ParentAnchor`), `LcdPanel` (`ChildHandle`, ST7789/SSD1306/RGB on `S1` `esp32s3`; `MIPI_DSI` explicitly `Deferred (S4)`) |
| **`C18`** | 2 | `test` | `idf_cpp::cxx`, `idf_cpp::test` | `cxx unity cmock` | `39` (`5,582`) | C++26 Unity helpers, cache/memory leak guards, `esp_pthread`/exception/RTTI assertions, **`driver` legacy C deprecation ledger** (`components/driver/*`, zero new wrappers; `linux/*` out-of-target ledger) |

### Canonical Header-Only Component & Contract Pattern
- **`CMakeLists.txt` (Phase 2 `INTERFACE` Component):**
  ```cmake
  set(_reqs idf_cpp_core idf_cpp_rtos)
  if(CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED)
      list(APPEND _reqs esp_driver_usb_serial_jtag)
  endif()

  idf_component_register(
      INCLUDE_DIRS "include"
      REQUIRES ${_reqs}
  )
  ```
- **Contract Headers (`include/idf_cpp/<domain>/*.hpp`):** Every public `.hpp` header starts with `#pragma once`, a Tier-A `@file` block (`Contract-Verified [Mode B+]`), strict Charter §1.2 naming (`IDF_CPP_EXPORT` before `template <...>`, zero `namespace detail` exports, `snake_case`/`PascalCase`/`kPascalCase`/`member_`), Charter §1.5 Delta-Only docstrings, and `strip_hpp_bodies.py`-compatible out-of-line declarations for non-inline driver methods whose `.cpp` bodies land in Phase 6.

### Per-Wave Execution Loop (`Waves 2A`–`2D`)

For each wave (`2A`: `C01_rem`, `C02A`, `C02B`; `2B`: `C03`, `C04`; `2C`: `C05`, `C06`; `2D`: `C07`, `C08`, `C18`):
1. **Parallel Fan-Out (Max `3`–`4` Subagents Active):**
   - Launch `phase2-leg1-extractor` (`'pro'`, blind to C++) per chunk → Coordinator persists `docs/phase2/ledgers/<Chunk>_test_ledger.json`.
   - **For Tier-1 chunks (`2A`, `2B`):** Launch `phase2-blind-completeness` (`'pro'`) AND `phase2-blind-architect` (`'pro'`, returning draft spec in reply first) in parallel → Fresh `phase2-neon-auditor-arbiter` (`'inherit'`) reads raw `.h`/`.rst` first, reconciles completeness + safety into `docs/phase2/audits/<Chunk>_audit_or_arbiter.md` → `phase2-blind-architect` writes the arbiter-locked `.hpp` contracts, `CMakeLists.txt`, Tier-B `docs/api/<domain>.md`, and `docs/phase2/<Chunk>_design_report.md`.
   - **For Tier-2 chunks (`2C`, `2D`):** Launch `phase2-blind-architect` (`'pro'`) to emit `.hpp` contracts, `CMakeLists.txt`, Tier-B `docs/api/<domain>.md`, and `docs/phase2/<Chunk>_design_report.md` → Spawn **fresh** `phase2-neon-auditor-arbiter` (`'inherit'`) reading raw `.h`/`.rst` first (`audits/<Chunk>_audit_or_arbiter.md`); escalate to Tier 1 if architectural ambiguity surfaces, and iterate via `send_message` with the author until `0` open `BLOCKER`/`MAJOR` findings remain.
2. **Mandatory Wave Checkpoint Gate:**
   Run `tools/phase2/verify_phase2_gates.py --wave <WaveId>` + `tools/lint_charter.py` and fix 100% of warnings/errors before starting the next wave.

### WS 2.5 — Master Synthesis, Full 7-Gate Run & GPG-Signed Commit
1. Author `docs/phase2/00_PHASE_2_MASTER_SUMMARY_AND_SEAM_INPUTS.md` consolidating accounting (`283` remaining S1 + `1` `esp_pthread.h`, `27` components, `27` `docs/api/*.md`, `1,198` active S0+S1 `TEST_CASE`s), verification status (`Contract-Verified [Mode B+]`), and cross-domain Phase 4 `/swarm` seam collision inputs (Seam #1 `DMA/Cache`, Seam #2 `EventLoop`, Seam #6 `PM/Sleep/Interrupts`, plus `gpio`/`spi`/`i2s`/`lcd` ↔ Phase 3 consumers).
2. Run full `tools/phase2/verify_phase2_gates.py --wave all`, `tools/lint_charter.py --profile repo` & `--profile consumer`, and `tools/phase1/verify_phase1_gates.py`.
3. Update `README.md` (`Phase 2` → **Completed (`Contract-Verified [Mode B+]`)**, `Phase 3` → **Next Up**), emit the Phase 2 walkthrough artifact, check GPG cache (`gpg-connect-agent "keyinfo <GPG_KEYGRIP>" /bye`, pausing to ask user to unlock if uncached), and create the signed commit.

---

## 3. Concise 3-Layer Subagent Prompt Templates

### Template A — Blind Leg-1 Extractor (`phase2-leg1-extractor`, `'pro'`)
```text
[LAYER 1 — PLAYBOOKS: read_file BEFORE STARTING]
1. ${WORKSPACE_ROOT}\docs\playbooks\MCP_TOOLING_PLAYBOOK.md

[LAYER 3 — TASK DELTA FOR <ChunkId> LEG-1 EXTRACTION]
- Scope Input JSON: ${WORKSPACE_ROOT}\docs\phase2\inputs\<ChunkId>_leg1_tests.json
- Schema Exemplar: ${WORKSPACE_ROOT}\docs\phase1\C01_core_test_ledger.json
- Blindness Rule: Strictly DO NOT read components/idf_cpp* or docs/phase2/<ChunkId>_design_report.md. Inspect ONLY ESP-IDF test_apps/** listed in <ChunkId>_leg1_tests.json.
- Output: Return complete JSON matching C01_core_test_ledger.json accounting for 100% of active S0/S1 TEST_CASEs, S2-S4-deferred tags, and Unity Fixture / multi-stage macros, noting compile-time static_assert(!requires{...}) candidates for invalid-arg/invalid-state tests.
```

### Template B — Blind Leg-2 Completeness / Safety Architect (`phase2-blind-*`, `'pro'`)
```text
[LAYER 1 — PLAYBOOKS: read_file BEFORE STARTING]
1. ${WORKSPACE_ROOT}\docs\playbooks\MCP_TOOLING_PLAYBOOK.md
2. ${WORKSPACE_ROOT}\docs\phase1\01_CPP_CORE_CHARTER.md (§1.2-§1.5, §4)
3. ${WORKSPACE_ROOT}\docs\api\core.md (Tier-B self-contained guide exemplar)

[LAYER 3 — TASK DELTA FOR <ChunkId> (<ComponentList>)]
- Scope Input JSON: ${WORKSPACE_ROOT}\docs\phase2\inputs\<ChunkId>_leg2_surface.json
- Blindness Rule: Strictly DO NOT search or read any test_apps/** directory.
- Deliverables: Emit CMakeLists.txt, Charter-compliant .hpp contracts (Contract-Verified [Mode B+]), Tier-B docs/api/<domain>.md guide(s), and docs/phase2/<ChunkId>_design_report.md (6-part schema, 03 §3). Use core primitives (`idf_cpp::Error`, `UniqueHandle`, `TypestateHandle`, `ParentAnchor`/`ChildHandle`, `IsrCallback`/`IsrContext`, `DmaSafePayload`, `idf_cpp::caps`), and flag seam collisions explicitly for Phase 4.
```

### Template C — Fresh Neon Auditor / Arbiter (`phase2-neon-auditor-arbiter`, `'inherit'`)
```text
[LAYER 1 — PLAYBOOKS: read_file BEFORE STARTING]
1. ${WORKSPACE_ROOT}\docs\playbooks\INDEPENDENT_AUDIT_PLAYBOOK.md
2. ${WORKSPACE_ROOT}\docs\playbooks\MCP_TOOLING_PLAYBOOK.md
3. ${WORKSPACE_ROOT}\docs\phase1\01_CPP_CORE_CHARTER.md

[LAYER 3 — AUDIT / ARBITRATION SCOPE FOR <ChunkId>]
- Phase 1 (DO FIRST, BEFORE opening author contracts or design report): Inspect raw ESP-IDF headers and .rst docs in docs/phase2/inputs/<ChunkId>_leg2_surface.json and raw soc_caps.h via read_file / codebase-memory-mcp to build your independent checklist of symbols, ISR/DMA invariants, and S0/S1 gaps.
- Phase 2 (ONLY AFTER Phase 1): Audit components/idf_cpp_<domain>/include/**, docs/api/<domain>.md, and docs/phase2/<ChunkId>_design_report.md for completeness, Charter §1.2-§1.5 compliance, Flash-vtable/COMDAT/DMA/lifetime UB, and seam consistency.
- Output: Markdown audit/arbitration report (INDEPENDENT_AUDIT_PLAYBOOK.md §3) ending with PASS, PASS_WITH_CHANGES, or FAIL.
```

---

## 4. Seven Automated Verification Gates (`tools/phase2/verify_phase2_gates.py`)

Run after each wave (`--wave <WaveId>`) and at final closure (`--wave all`):

```powershell
${IDF_TOOLS_PATH}\python\v6.1\venv\Scripts\python.exe tools\phase2\verify_phase2_gates.py --wave all
```

1. **Gate 1 — 100% Header & Component Accounting:** All `309` chunk headers (`283` new non-core + `26` in `idf_cpp_core`) + `1` `esp_pthread.h` cleanly accounted (`0` orphans, `0` `S2-S4` leakage).
2. **Gate 2 — 100% Leg-1 Test Ledger Parity:** All `1,198` remaining active S0+S1 `TEST_CASE`s, `75` `S2-S4-deferred`, and `162` multi/fixture macros verified in `docs/phase2/ledgers/*.json`.
3. **Gate 3 — Stateless Strict S0+S1 GCC `15.2.0` (`esp32`, `esp32s2`, `esp32s3`):** Isolated `%TEMP%` reconfigures per chip + zero-tempfile `stdin` `#include` compile checks on every `.hpp` contract with `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror -fsyntax-only` (`0` errors, `0` warnings).
4. **Gate 4 — Two-Layer Charter Lint & `clang-tidy 21.1.3` (`CHARTER-001`..`105`):**
   - `lint_charter.py --profile repo --compile-commands <isolated_esp32_cc_json>` → `PASS` (`0` warnings, all 27 `docs/api/*.md` present and non-empty).
   - `lint_charter.py --profile consumer --compile-commands <isolated_esp32_cc_json>` → `PASS`.
5. **Gate 5 — `esp-clangd 21.1.3` Strict IWYU Check:** `clangd.exe --check` across umbrella contract TUs on all 3 chips (`0` errors, `0` warnings).
6. **Gate 6 — `strip_hpp_bodies.py` Round-Trip Proof:** [`tools/phase1/strip_hpp_bodies.py`](../phase1/strip_hpp_bodies.py) strips all 27 Phase 2 `include/` trees and verifies stripped headers compile cleanly under strict GCC `-fsyntax-only` (proving Phase 6 Leg-3 readiness).
7. **Gate 7 — Workspace Link-Safety & Phase 1 Non-Regression:** Confirms `idf_cpp/idf_cpp.hpp`, `sdkconfig`, `libidf_cpp_core.a`, and `tools/phase1/verify_phase1_gates.py` pass unchanged (`18/18` QEMU `esp32`).
