# 01 — MCP Indexing, LSP Concurrency Verdict & QEMU / GCC Calibration Report

> **Phase 0 Authoritative Deliverable (Workstreams 0.1, 0.3 & 0.4).**
> Consolidates empirical verification results gathered on 2026-11-24 against this Windows 11 host (**7.7 GB RAM**, `7,892.7 MB` visible physical RAM), `codebase-memory-mcp v0.11.0`, `beruang-lsp-mcp` → `esp-clangd 21.1.3`, `xtensa-esp32{,s2,s3}-elf-g++ 15.2.0`, and `qemu-system-xtensa 9.2.2 (esp_develop_9.2.2_20260417)`.

---

## 1. Workstream 0.1 — Triple-Repo `codebase-memory-mcp` Indexing (`persistence: false`)

All three project repositories were indexed in `full` mode with **`persistence: false`**, guaranteeing zero `.codebase-memory/` files or directories inside read-only upstream trees.

| Canonical Project Name | Repository Path | Access Policy | Nodes | Edges | Skipped | Parse Partial / Unusable | `.codebase-memory` on Disk |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- | :---: |
| **`esp-idf-v61`** | `${IDF_PATH}` | **Read-Only** | **1,092,665** | **1,807,035** | `0` | `2,859` partial / `307` unusable *(mostly `.inc`, `.rst`, internal `library/*.c`, `sockets.h`, `pbuf.h`)* | `False` |
| **`esp-idf-cpp`** | `${WORKSPACE_ROOT}` | Read/Write | **282** | **321** | `0` | `2` partial / `0` unusable | `False` |
| **`motivating-firmware-project`** | `${MOTIVATING_PROJECT_PATH}` | **Read-Only** | **1,213** | **4,156** | `0` | `4` partial / `0` unusable | `False` |

### Indexing & Coverage Notes
1. **CLI Indexing for Large Trees:** Indexing `esp-idf-v61` via the MCP RPC client exceeded the 3-minute MCP call timeout (`3m0s`). Running `codebase-memory-mcp.exe cli --progress index_repository --repo-path "${IDF_PATH}" --name "esp-idf-v61" --mode full --persistence false` completed cleanly in **`244,540 ms` (~4m05s)**.
2. **Scoped Coverage Check (`check_index_coverage`):**
   - `components/lwip/include`: `no_recorded_issue` (`0` gaps).
   - `components/bt/porting/nimble/include`: `no_recorded_issue` (`0` gaps).
   - `components/mbedtls`: `known_gaps` (`685` entries, concentrated in internal `mbedtls/library/*.c` and `drivers/pqcp/mldsa-native` macro-heavy sources).
   - Notable Tree-Sitter `parse_unusable` headers include `lwip/sockets.h`, `lwip/pbuf.h`, and `ble_esp_gattc_cache.h`, reinforcing `ADR-010`'s requirement to combine deterministic Python filesystem enumeration with `beruang-lsp-mcp` / raw header reads rather than relying solely on Tree-Sitter.
3. **3-Repo Sanity Queries Verified:**
   - `trace_path(project="esp-idf-v61", function_name="protocomm_ble_start")` immediately resolved both NimBLE (`protocomm_nimble.c`) and Bluedroid (`protocomm_ble.c`) implementations.
   - `search_code(project="motivating-firmware-project", pattern="mbedtls_platform_zeroize")` located all 5 call sites in `ProvisioningSecurity::destroy_key_and_zeroize` (`provisioning-security.cpp:68–73`).

---

## 2. Workstream 0.3 — Concurrent Subagent MCP Spawn & Host RAM Verdict (`ADR-013`)

### Experimental Protocol
1. **Baseline (`t=00s` before LSP calls):** Host Total RAM = `7,892.7 MB`, Free RAM = `882.5 MB`. Existing MCP processes: 1× `beruang-lsp-mcp` (`node.exe`, PID `18508`, `2.4 MB WS / 36.1 MB Priv`), `0`× `clangd.exe` (lazy-spawned on first C++ LSP request).
2. **Phase A (Cold Concurrent Spawn):** Two `phase0-mcp-analyst` (`Model="flash"`) subagents launched simultaneously in one turn; both called `lsp_health_check()` and `lsp_find_definition_by_name(symbolName="idf_cpp::core::Error", includeSnippet=false, language="cpp")` while a 30-second PowerShell sampler recorded process counts and RAM every 1 second.
3. **Phase B (Warm-AST Concurrent Parsing):** Both subagents simultaneously invoked `lsp_diagnostics` on `components/idf_cpp_core/src/core.cpp` and `main/main.cpp` followed by `lsp_find_definition_by_name(symbolName="Error", language="cpp")` while a 15-second sampler recorded peak AST-parsing memory.

### Measured Process & Memory Telemetry

| Test Phase | `node.exe` (`mcp-lsp-v3`) Count & PIDs | `node.exe` Peak WS / Priv | `clangd.exe` Count & PIDs | `clangd.exe` Peak WS / Priv | `clangd.exe` Settled WS / Priv | Host Free RAM Range |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline (Pre-LSP)** | `1` (`[18508]`) | `2.4 MB / 36.1 MB` | `0` (`[]`) | `0 MB / 0 MB` | `0 MB / 0 MB` | `882.5 MB` |
| **Phase A (Cold Dual Subagent)** | **`1`** (`[18508]`) | `19.8 MB / 69.9 MB` | **`1`** (`[1052]`) | `11.6 MB / 19.2 MB` | `10.6 MB / 19.1 MB` | `796.7–968.5 MB` |
| **Phase B (Warm-AST Dual Subagent)** | **`1`** (`[18508]`) | `24.2 MB / 71.3 MB` | **`1`** (`[1052]`) | **`214.0 MB / 252.3 MB`** | **`122.5 MB / 165.7 MB`** | `768.5–841.9 MB` |

- Both subagents reported `0` compile errors (`core.cpp`: `0` diagnostics; `main.cpp`: `0` errors / `3` include-cleaner notices) and resolved `Error` to `components/idf_cpp_core/include/idf_cpp/core/result.hpp:17` (`line_0based: 16`).

### Orchestrator Concurrency Verdict (`ADR-013`)

> [!IMPORTANT]
> **VERDICT: CASE 1 — PATH A LOCKED UNCONDITIONALLY (`lspmux` Path B NOT Needed).**
> - Antigravity **shares a single stdio `beruang-lsp-mcp` (`node.exe`) and single `esp-clangd` (`clangd.exe`) instance across all concurrent subagents** (`clangd.exe` count remained strictly `1` across both cold and warm-AST parallel waves).
> - Peak combined footprint under concurrent C++26 AST parsing was **`234.8 MB WS / 322.9 MB Priv`** (settling to `146.4 MB WS / 236.7 MB Priv`), safely below the `350 MB` Case-1 ceiling with `768–968 MB` free physical RAM and zero swap pressure.
> - **Operational Policy for Phases 0–6:** Parallel Stage B/C/D and Phase 2–5 subagents may freely share `beruang-lsp-mcp` alongside `codebase-memory-mcp` without needing a `1`-worker LSP semaphore or a patched `lspmux` daemon. `xtensa-esp32*-elf-g++ -fsyntax-only` remains the authoritative compile gate.

---

## 3. Workstream 0.4 — S0/S1 Stateless Cross-Compiler Gate & QEMU Calibration

### 3.1 Executive Pass/Fail Ledger

| Gate / Verification Check | Scope | Result | Measured Metric / Evidence |
| :--- | :--- | :--- | :--- |
| **Xtensa GCC 15.2.0 (`S0` + `S1`) Version Check** | `esp32`, `esp32s2`, `esp32s3` | **PASS** | All 3 cross-compilers report `xtensa-esp-elf-g++.exe (crosstool-NG esp-15.2.0_20251204) 15.2.0` |
| **Isolated S1 CMake Flag Extraction (`reconfigure`)** | `esp32s2`, `esp32s3` | **PASS** | `32,785.2 ms` (`esp32s2`), `28,681.4 ms` (`esp32s3`) via `-B <scratch> -DSDKCONFIG=<scratch> -DIDF_TARGET=...`; workspace `sdkconfig` SHA256 unchanged |
| **Stateless C++26 `-fsyntax-only` Gate (`core.cpp`, `main.cpp`, `soc_caps_probe.cpp`)** | `esp32`, `esp32s2`, `esp32s3` | **PASS (0 err / 0 warn)** | Passed under strict flags (`-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror`) with IDF `-Wno-*` relaxations stripped & `-isystem` applied (`341.5`–`538.7 ms`/TU) |
| **Stateless `.hpp` Header Gate (`export.hpp`, `result.hpp`, `idf.hpp`)** | `esp32`, `esp32s2`, `esp32s3` | **PASS (0 err / 0 warn)** | Passed via synthetic `#include` on `stdin` (`-x c++ -fsyntax-only -`, `100.5`–`422.8 ms`/header) and direct `-Wno-pragma-once-outside-header` (`68.0`–`415.6 ms`) |
| **`<soc/soc_caps.h>` S0/S1 Capability Probe** | `esp32`, `esp32s2`, `esp32s3` | **PASS (2 macro clarifications)** | Confirmed Digital Signature macro is **`SOC_DIG_SIGN_SUPPORTED`** (not `SOC_DS_SUPPORTED`), and **`SOC_ETM_SUPPORTED`** is S2+ RISC-V only (absent on `esp32s3`) |
| **QEMU Supported Machines (`-machine help`)** | `qemu-system-xtensa.exe 9.2.2` | **VERIFIED** | Supports **`esp32`** and **`esp32s3`** only; **`esp32s2` is NOT supported** (`Compile-verified [S1]` only) |
| **QEMU Merged Flash + eFuse Smoke Boot (`-M esp32`)** | `S0` (`esp32`) | **PASS (`QEMU-verified`)** | Booted ROM → Bootloader → `app_main()` → Unity `:PASS` → `Returned from app_main()` in **`1,885.4 ms` wall-clock** (`I (4022)` guest log) |
| **QEMU Merged Flash + eFuse Smoke Boot (`-M esp32s3`)** | `S1` (`esp32s3`) | **PASS (`QEMU-verified`)** | Isolated `ninja` build (`99.0 s`, skipped `touch_sync`), booted to Unity `:PASS` → `Returned from app_main()` in **`498.7 ms` wall-clock** (`I (176)` guest log) |
| **Workspace Cleanliness Invariant** | `${WORKSPACE_ROOT}` | **PASS** | `sdkconfig` (`721bfe87...`) and root/build `compile_commands.json` (`12ec4097...`) SHA256 byte-identical pre/post |

### 3.2 Stateless S0/S1 GCC 15.2.0 Compile-Gate Rules

All three targets (`esp32`, `esp32s2`, `esp32s3`) share the identical baseline `sdkconfig`: `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, `CONFIG_COMPILER_CXX_RTTI=n`, `CONFIG_HEAP_PLACE_FUNCTION_INTO_FLASH=y`, `CONFIG_LOG_VERSION=2`, `CONFIG_ESPTOOLPY_FLASHSIZE="4MB"`.

Three mandatory calibration rules were discovered empirically:
1. **Strip ESP-IDF Global `-Wno-*` Relaxations:** ESP-IDF globally injects `-Wno-error=extra -Wno-unused-parameter -Wno-sign-compare -Wno-enum-conversion` after `-Wall -Werror`, which causes CMake's `target_compile_options(... PRIVATE -Wall -Wextra -Werror)` to be deduplicated and silently lose strictness (verified with a deliberate `unused-parameter` + `sign-compare` snippet returning `rc=0` unstripped vs `rc=1` when stripped). The stateless GCC gate **must** strip `-Wno-error=*`, `-Wno-unused-parameter`, `-Wno-sign-compare`, and `-Wno-enum-conversion`, convert ESP-IDF/config `-I` dirs to `-isystem`, and append `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only`. *(Phase 1 action: also append explicit `-Wunused-parameter -Wsign-compare -Wenum-conversion -Werror` to `idf_cpp_*` component `CMakeLists.txt` targets.)*
2. **Zero-Tempfile `.hpp` Syntax Gate:** Passing `#pragma once` headers directly to `g++` triggers `-Werror=pragma-once-outside-header`. Pipe a synthetic `#include "<header>"\n` on `stdin` via `-x c++ -fsyntax-only -` (verifying true consumer self-containment in `100`–`423 ms` with zero temporary files).
3. **Isolated S1 Probe Builds:** Always invoke `idf.py -B <short_scratch>\build_<target> -DSDKCONFIG=<short_scratch>\sdkconfig.<target> -DIDF_TARGET=<target> reconfigure` (and `ninja.exe -C ... bootloader partition_table app` without `all` to skip `touch_sync`), keeping a short temp path (e.g. `C:\Temp\...`) if building all 146 components to avoid Windows `CMAKE_OBJECT_PATH_MAX` warnings.

| Source / Header Under Test | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) |
| :--- | :--- | :--- | :--- |
| `components/idf_cpp_core/src/core.cpp` | **PASS** (`538.7 ms`) | **PASS** (`471.9 ms`) | **PASS** (`341.5 ms`) |
| `main/main.cpp` | **PASS** (`433.0 ms`) | **PASS** (`424.1 ms`) | **PASS** (`479.5 ms`) |
| `soc_caps_probe.cpp` | **PASS** (`420.6 ms`) | **PASS** (`407.6 ms`) | **PASS** (`357.1 ms`) |
| `idf_cpp/core/export.hpp` (`stdin` `#include`) | **PASS** (`277.8 ms`) | **PASS** (`149.9 ms`) | **PASS** (`100.5 ms`) |
| `idf_cpp/core/result.hpp` (`stdin` `#include`) | **PASS** (`422.8 ms`) | **PASS** (`390.9 ms`) | **PASS** (`359.0 ms`) |
| `idf_cpp/idf_cpp.hpp` (`stdin` `#include`) | **PASS** (`340.6 ms`) | **PASS** (`327.4 ms`) | **PASS** (`370.8 ms`) |

### 3.3 `<soc/soc_caps.h>` S0/S1 Macro Matrix & Corrections

| Capability Macro | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Phase 1 / Polyfill Implication |
| :--- | :---: | :---: | :---: | :--- |
| `SOC_DEDICATED_GPIO_SUPPORTED` | *undef* | `1` | `1` | `PinBundle`: `dedic_gpio` on S1, atomic GPIO bitmasks on S0 |
| `SOC_GDMA_SUPPORTED` | *undef* | *undef* | `1` | `esp32s2` uses `SOC_CP_DMA_SUPPORTED`, not GDMA |
| `SOC_DAC_SUPPORTED` | `1` | `1` | *undef* | `AnalogOutput`: DAC on S0/S2, SDM/PWM on S3 |
| `SOC_BT_CLASSIC_SUPPORTED` | `(1)` | *undef* | *undef* | Classic BT (`C16`) strictly S0-gated |
| `SOC_USB_SERIAL_JTAG_SUPPORTED` | *undef* | *undef* | `1` | USB Serial/JTAG driver gated to S3 (plus S2+ RISC-V) |
| `SOC_HMAC_SUPPORTED` | *undef* | `1` | `1` | HW HMAC peripheral on S1; PSA fallback on S0 (`ADR-009`) |
| **`SOC_DIG_SIGN_SUPPORTED`** *(not `SOC_DS_SUPPORTED`)* | *undef* | `1` | `1` | Real ESP-IDF v6.1 DS macro (`SOC_DS_SUPPORTED` has 0 matches) |
| **`SOC_ETM_SUPPORTED`** | *undef* | *undef* | *undef* | **S2+ RISC-V only** (`c5/c6/c61/h2/h21/h4/p4/s31`); **all S0+S1 targets use GPIO-Matrix fallback** for `idf_cpp::hw::SignalRoute` |

*(C++26 Normalization Rule: Because `soc_caps.h` omits unsupported booleans rather than defining `0`, Phase 1 `idf_cpp_core` must normalize them via `#if defined(SOC_FOO) && (SOC_FOO)` into `inline constexpr bool` traits under `idf_cpp::soc::caps`.)*

### 3.4 QEMU Smoke Execution (`esp32` & `esp32s3`) & Peripheral Verification Boundaries

- **Binary:** `${IDF_TOOLS_PATH}\qemu-xtensa\esp_develop_9.2.2_20260417\qemu\bin\qemu-system-xtensa.exe` (`9.2.2`).
- **Flash Merge & eFuse Provisioning:**
  ```powershell
  & "${IDF_TOOLS_PATH}\python\v6.1\venv\Scripts\python.exe" -m esptool `
    --chip=<esp32|esp32s3> merge-bin --output=<flash.bin> --pad-to-size=4MB "@flash_args"
  ```
  Paired with default eFuse binaries (`124 B` chip rev `v3.0` for `esp32`; `1,024 B` chip rev `v0.3` for `esp32s3`, matching `tools/idf_py_actions/qemu_ext.py`).
- **Verified Non-Hanging CLI Invocation:**
  ```powershell
  & "${IDF_TOOLS_PATH}\qemu-xtensa\esp_develop_9.2.2_20260417\qemu\bin\qemu-system-xtensa.exe" `
    -M <esp32|esp32s3> -m <4M|32M> `
    -drive file=<flash.bin>,if=mtd,format=raw `
    -drive file=<efuse.bin>,if=none,format=raw,id=efuse `
    -global driver=nvram.<esp32|esp32s3>.efuse,property=drive,value=efuse `
    -global driver=timer.<esp32|esp32s3>.timg,property=wdt_disable,value=true `
    -nic user,model=open_eth -nographic -serial file:<uart.log> -monitor none
  ```
  *(Always redirect `-serial file:<uart.log>` instead of raw Windows pipes, poll for test completion markers, and terminate QEMU explicitly under a hard Python `timeout` because FreeRTOS enters the idle task after `app_main()` returns.)*
- **Captured Unity Pass Proof:**
  - **`-M esp32 -m 4M` (`1,885.4 ms` wall-clock):** `./main/main.cpp:22:idf_cpp::core::Error and Status zero-overhead smoke check:PASS` → `I (4022) main_task: Returned from app_main()`.
  - **`-M esp32s3 -m 32M` (`498.7 ms` wall-clock):** `./main/main.cpp:22:idf_cpp::core::Error and Status zero-overhead smoke check:PASS` → `I (176) main_task: Returned from app_main()`.

#### Emulated vs. Unemulated Peripherals (`info qtree` / `info mtree` Ground Truth)

| Subsystem / Peripheral | `-M esp32` (`QEMU 9.2.2`) | `-M esp32s3` (`QEMU 9.2.2`) | Approved Verification Tier (`ADR-008`) |
| :--- | :--- | :--- | :--- |
| **Xtensa Dual-Core CPU, Cache, IntMatrix, FreeRTOS, C++26 Core, Heap, EventLoop** | Emulated | Emulated | **`QEMU-verified`** (S0 & S3) + **`HIL-verified [S0]`** + **`Compile-verified [S1]`** (S2) |
| **SPI Flash / Partitions / NVS / VFS Flash / PSRAM** | Emulated (`4 MB` MTD + `4 MB` PSRAM) | Emulated (`4 MB` MTD + `32 MB` PSRAM) | **`QEMU-verified`** (S0 & S3) + **`HIL-verified [S0]`** |
| **UART (×3), eFuse, Timers (TIMG/FRC/systimer), SDMMC, TWAI** | Emulated | Emulated (+ `usb_serial_jtag` on S3) | **`QEMU-verified`** (logic/register); exact timing requires **`HIL-verified [S0]`** |
| **Hardware Crypto & TRNG** | Emulated (`aes/sha/rsa/rng`) | Emulated (`aes/sha/rsa/ds/hmac/rng`) | **`QEMU-verified`** (S0 & S3, incl. S3 HMAC/DS!) + **`HIL-verified [S0]`** |
| **GDMA (`esp32s3.gdma`, 5 ch)** | *N/A on S0* | Emulated | **`QEMU-verified`** (S3 `AsyncMemcpy` / M2M DMA) |
| **I2C & LEDC (PWM)** | Emulated | **NOT mapped** | **`QEMU-verified`** (S0 only); **`Compile-verified [S1]`** (S2/S3) + **`HIL-verified [S0]`** |
| **GPIO Matrix (vs. IOMUX/RTCIO)** | Matrix emulated; IOMUX/RTCIO stub | Matrix emulated; IOMUX stub | **`QEMU-verified`** (ISR/matrix logic only); pad/sleep electricals require **`HIL-verified [S0]`** |
| **Virtual `open_eth` & `display.esp.rgb`** | Virtual QEMU devices | Virtual QEMU devices | Useful for LwIP TCP/IP stack tests only — **NOT** ESP32 EMAC/LCD_CAM hardware parity |
| **RMT, PCNT, I2S, SDIO Slave** | `unimplemented-device` stubs | `rmt` stub; I2S/PCNT/LCD_CAM absent | **`HIL-verified [S0]`** + **`Compile-verified [S1]`** (never `QEMU-verified`) |
| **Wi-Fi RF, BT/BLE RF, ADC, DAC, Touch, MCPWM, ULP, USB-OTG** | Absent / Unemulated | Absent / Unemulated | **`HIL-verified [S0]`** + **`Compile-verified [S1]`** only |
