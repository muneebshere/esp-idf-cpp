# Workstream 0.4 — QEMU & S0/S1 GCC Gate Calibration Draft

> **Phase 0 Deliverable Shard (`docs/phase0/shards/ws04_qemu_gcc_draft.md`).**
> Prepared by `phase0-manifest-engineer` for integration into `docs/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`.
> All compiler, capability macro, flash-image, boot-latency, and QEMU device-tree facts below were empirically verified on 2026-11-24 without mutating workspace `esp32` `sdkconfig`, `build/`, or root `compile_commands.json`.

---

## 1. Executive Summary & Pass/Fail Ledger

| Gate / Verification Check | Scope | Result | Measured Metric / Evidence |
| :--- | :--- | :--- | :--- |
| **Xtensa GCC 15.2.0 (`S0` + `S1`) Version Check** | `esp32`, `esp32s2`, `esp32s3` | **PASS** | All 3 cross-compilers report `xtensa-esp-elf-g++.exe (crosstool-NG esp-15.2.0_20251204) 15.2.0` |
| **Isolated S1 CMake Flag Extraction (`reconfigure`)** | `esp32s2`, `esp32s3` | **PASS** | `32,785.2 ms` (`esp32s2`), `28,681.4 ms` (`esp32s3`) via `-B <scratch> -DSDKCONFIG=<scratch> -DIDF_TARGET=...`; workspace `sdkconfig` SHA256 unchanged |
| **Stateless C++26 `-fsyntax-only` Gate (`core.cpp`, `main.cpp`, `soc_caps_probe.cpp`)** | `esp32`, `esp32s2`, `esp32s3` | **PASS (0 err / 0 warn)** | Passed under strict flags (`-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror`) with IDF `-Wno-*` relaxations stripped & `-isystem` applied (`341.5`–`538.7 ms`/TU) |
| **Stateless `.hpp` Header Gate (`export.hpp`, `result.hpp`, `idf.hpp`)** | `esp32`, `esp32s2`, `esp32s3` | **PASS (0 err / 0 warn)** | Passed via synthetic `#include` on `stdin` (`-x c++ -fsyntax-only -`, `100.5`–`422.8 ms`/header) and direct `-Wno-pragma-once-outside-header` (`68.0`–`415.6 ms`) |
| **`<soc/soc_caps.h>` S0/S1 Capability Probe** | `esp32`, `esp32s2`, `esp32s3` | **PASS (with 2 doc findings)** | Caught 2 real ESP-IDF v6.1 macro facts: Digital Signature is `SOC_DIG_SIGN_SUPPORTED` (not `SOC_DS_SUPPORTED`), and `SOC_ETM_SUPPORTED` is `S2+` only (absent on `esp32s3`) |
| **QEMU Supported Machines (`-machine help`)** | `qemu-system-xtensa.exe` `9.2.2` | **VERIFIED** | Supports `esp32` and `esp32s3`; **`esp32s2` is NOT supported** (`Compile-verified [S1]` only) |
| **QEMU Merged Flash + eFuse Smoke Boot (`-M esp32`)** | `S0` (`esp32`) | **PASS (`QEMU-verified`)** | Booted ROM → Bootloader → `app_main()` → Unity `:PASS` → `Returned from app_main()` in **`1,885.4 ms` wall-clock** (`I (4022)` guest log) |
| **QEMU Merged Flash + eFuse Smoke Boot (`-M esp32s3`)** | `S1` (`esp32s3`) | **PASS (`QEMU-verified`)** | Isolated `ninja` build (`99.0 s`, skipped `touch_sync`), booted to Unity `:PASS` → `Returned from app_main()` in **`498.7 ms` wall-clock** (`I (176)` guest log) |
| **Workspace Cleanliness Invariant** | `${WORKSPACE_ROOT}` | **PASS** | `sdkconfig` (`721bfe87...`) and root/build `compile_commands.json` (`12ec4097...`) SHA256 identical pre/post; `git status` clean except `docs/phase0/` |

---

## 2. Stateless S0 & S1 Cross-Compiler C++26 Gate Calibration

### 2.1 Verified Cross-Compiler Binaries & Target `sdkconfig` Baseline

All three target compilers live under `${IDF_TOOLS_PATH}\xtensa-esp-elf\esp-15.2.0_20251204\xtensa-esp-elf\bin\`:

| Tier | Target | Compiler Binary | Reported Version String | Verified `sdkconfig` Flags |
| :--- | :--- | :--- | :--- | :--- |
| **`S0`** | `esp32` | `xtensa-esp32-elf-g++.exe` | `xtensa-esp-elf-g++.exe (crosstool-NG esp-15.2.0_20251204) 15.2.0` | `CONFIG_COMPILER_CXX_EXCEPTIONS=n`, `CONFIG_COMPILER_CXX_RTTI=n`, `CONFIG_HEAP_PLACE_FUNCTION_INTO_FLASH=y`, `CONFIG_LOG_VERSION=2`, `CONFIG_ESPTOOLPY_FLASHSIZE="4MB"` |
| **`S1`** | `esp32s2` | `xtensa-esp32s2-elf-g++.exe` | `xtensa-esp-elf-g++.exe (crosstool-NG esp-15.2.0_20251204) 15.2.0` | Identical baseline (`CONFIG_IDF_TARGET="esp32s2"`) |
| **`S1`** | `esp32s3` | `xtensa-esp32s3-elf-g++.exe` | `xtensa-esp-elf-g++.exe (crosstool-NG esp-15.2.0_20251204) 15.2.0` | Identical baseline (`CONFIG_IDF_TARGET="esp32s3"`) |

### 2.2 Isolated Multi-Target CMake Extraction Protocol (Workspace-Safe)

To extract real CMake include paths, `@.../toolchain/cxxflags` (containing `-fno-rtti`, `-mlongcalls`, `-specs=.../specs/picolibc.specs`), and target defines for `esp32s2` and `esp32s3` **without** switching workspace `sdkconfig` or overwriting root `compile_commands.json` (`touch_sync`):

1. **Configure only (`reconfigure`):**
   ```powershell
   & "${IDF_TOOLS_PATH}\python\v6.1\venv\Scripts\python.exe" `
     "${IDF_PATH}\tools\idf.py" `
     -C ${WORKSPACE_ROOT} `
     -B <scratch>\build_<target> `
     -DSDKCONFIG=<scratch>\sdkconfig.<target> `
     -DIDF_TARGET=<target> `
     reconfigure
   ```
   *(Confirmed: when building an isolated `esp32s3` image for QEMU, invoke `ninja.exe -C <scratch>\build_esp32s3 bootloader partition_table app` rather than `all` so the root `CMakeLists.txt` `touch_sync` target is NOT triggered.)*
2. **Windows Path Length Caution (`CMAKE_OBJECT_PATH_MAX`):** When `<scratch>` sits deep under `${USER_HOME}\brain\<id>\scratch\...`, CMake emits a `CMAKE_OBJECT_PATH_MAX` (250-char) warning on `components/mbedtls/mbedtls/tf-psa-crypto/core/`. Minimal builds (`MINIMAL_BUILD ON`) still built cleanly here, but future full-component S1 probe builds should use a short build root (e.g., `C:\Temp\idf_s3_probe`) if building all 146 components.

### 2.3 Three Critical GCC 15.2.0 Compile-Gate Calibrations Discovered

1. **ESP-IDF Global `-Wno-*` Relaxation Shadowing (High-Impact Finding):**
   - Inspecting `build/compile_commands.json` revealed that ESP-IDF v6.1 globally injects:
     `-Wall -Werror -Wno-error=unused-function -Wno-error=unused-variable -Wno-error=unused-but-set-variable -Wno-error=deprecated-declarations -Wextra -Wno-error=extra -Wno-unused-parameter -Wno-sign-compare -Wno-enum-conversion`
     alongside `@"build/toolchain/cxxflags"` (`-fno-rtti`, `-mlongcalls`, `-specs=.../picolibc.specs`) and `-std=gnu++26 -fno-exceptions`.
   - Even though `components/idf_cpp_core/CMakeLists.txt` specifies `target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)`, CMake deduplicates flags that already appeared earlier—leaving `-Wno-error=extra -Wno-unused-parameter -Wno-sign-compare -Wno-enum-conversion` active.
   - **Empirically verified with a deliberate `unused_param` + `sign-compare` snippet:** Simply *appending* `-Wall -Wextra -Werror` to the extracted `compile_commands.json` command exited **`0` (silent pass)**! Only after **stripping** `-Wno-error=*`, `-Wno-unused-parameter`, `-Wno-sign-compare`, and `-Wno-enum-conversion` (while converting ESP-IDF `-I` include directories to `-isystem` so upstream C headers stay clean) did GCC reject the snippet with `-Werror=sign-compare` and `-Werror=unused-parameter` (`rc=1`).
   - **Rule for Phase 1+ Stateless Gate:** Always strip IDF's `-Wno-error=*` / `-Wno-unused-parameter` / `-Wno-sign-compare` / `-Wno-enum-conversion` tokens and convert IDF/build-config `-I` paths to `-isystem` before appending `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only`.

2. **Direct `.hpp` Syntax Checking (`-Werror=pragma-once-outside-header`):**
   - Passing any `#pragma once` `.hpp` file directly as the main translation unit to `xtensa-esp32*-elf-g++.exe` (under both `-x c++` and `-x c++-header`) fails with:
     `error: '#pragma once' in main file [-Werror=pragma-once-outside-header]`.
   - **Recommended Stateless `.hpp` Gate Pattern (Zero Temp Files):** Pipe a synthetic `#include` via `stdin`:
     ```text
     xtensa-esp32*-elf-g++.exe <cleaned_flags> -std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only -x c++ -
     <stdin>: #include "idf_cpp/core/result.hpp"\n
     ```
     This validates real consumer `#include` self-containment under `#pragma once` without needing temporary `.cpp` files (fallback: pass `-x c++ -Wno-pragma-once-outside-header`).

3. **Measured Stateless GCC Gate Results (Stripped Strict Flags + `-isystem`):**

| Source / Header Under Test | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) |
| :--- | :--- | :--- | :--- |
| `components/idf_cpp_core/src/core.cpp` | **PASS** (`rc=0`, `538.7 ms`) | **PASS** (`rc=0`, `471.9 ms`) | **PASS** (`rc=0`, `341.5 ms`) |
| `main/main.cpp` | **PASS** (`rc=0`, `433.0 ms`) | **PASS** (`rc=0`, `424.1 ms`) | **PASS** (`rc=0`, `479.5 ms`) |
| `ws04_probes/soc_caps_probe.cpp` | **PASS** (`rc=0`, `420.6 ms`) | **PASS** (`rc=0`, `407.6 ms`) | **PASS** (`rc=0`, `357.1 ms`) |
| `idf_cpp/core/export.hpp` (`stdin` `#include`) | **PASS** (`rc=0`, `277.8 ms`) | **PASS** (`rc=0`, `149.9 ms`) | **PASS** (`rc=0`, `100.5 ms`) |
| `idf_cpp/core/result.hpp` (`stdin` `#include`) | **PASS** (`rc=0`, `422.8 ms`) | **PASS** (`rc=0`, `390.9 ms`) | **PASS** (`rc=0`, `359.0 ms`) |
| `idf_cpp/idf_cpp.hpp` (`stdin` `#include`) | **PASS** (`rc=0`, `340.6 ms`) | **PASS** (`rc=0`, `327.4 ms`) | **PASS** (`rc=0`, `370.8 ms`) |

*(All 9 header checks also passed `rc=0` under direct `-x c++ -Wno-pragma-once-outside-header` in `68.0`–`415.6 ms`.)*

### 2.4 `<soc/soc_caps.h>` S0/S1 Macro Matrix & Critical Naming Findings

Verified directly against `${IDF_PATH}\components\soc\{esp32,esp32s2,esp32s3}\include\soc\soc_caps.h` and compiled via `consteval` checks in `soc_caps_probe.cpp`:

| Capability Macro | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Notes & C++26 Design Implication |
| :--- | :--- | :--- | :--- | :--- |
| `SOC_DEDICATED_GPIO_SUPPORTED` | *undefined* | `1` | `1` | `PinBundle` uses `dedic_gpio` on S1, atomic GPIO bitmasks on S0 |
| `SOC_GDMA_SUPPORTED` | *undefined* | *undefined* | `1` | `esp32s2` uses `SOC_CP_DMA_SUPPORTED` (`1`), not GDMA |
| `SOC_DAC_SUPPORTED` | `1` | `1` | *undefined* | `AnalogOutput` polyfill uses SDM/PWM on S3 |
| `SOC_BT_CLASSIC_SUPPORTED` | `(1)` | *undefined* | *undefined* | Classic BT / SPP / HFP strictly S0-gated |
| `SOC_USB_SERIAL_JTAG_SUPPORTED` | *undefined* | *undefined* | `1` | Console / JTAG driver gated to S3 (plus S2+ RISC-V) |
| `SOC_HMAC_SUPPORTED` | *undefined* | `1` | `1` | Hardware HMAC key-block engine on S1+ |
| `SOC_DS_SUPPORTED` | *undefined* | *undefined* | *undefined* | **NOT in ESP-IDF v6.1 (`0` codebase matches)!** See below |
| **`SOC_DIG_SIGN_SUPPORTED`** *(real name)* | *undefined* | `1` | `1` | Actual ESP-IDF v6.1 Digital Signature macro in `soc_caps.h` |
| `SOC_ETM_SUPPORTED` | *undefined* | *undefined* | *undefined* | **S2+ only** (`esp32c5/c6/c61/h2/h21/h4/p4/s31`); **NOT on `esp32s3`** |

> [!IMPORTANT]
> **Two Normative / Planning Clarifications Identified by `<soc/soc_caps.h>` Probe:**
> 1. **Undefined-vs-Zero Rule:** Per `soc_caps.h` lines 15–20, unsupported boolean capabilities are **omitted (undefined)** rather than defined as `0`. In C++26, bare `constexpr bool x = SOC_FOO;` or `static_assert(SOC_FOO == 0);` fails to compile when undefined. Phase 1 `idf_cpp_core` should normalize capabilities via `#if defined(SOC_FOO) && (SOC_FOO)` into `inline constexpr bool` traits (`idf_cpp::soc::caps`).
> 2. **Macro & ADR Wording Corrections:** `07_PHASE_0_EXECUTION_PLAN.md` §4 line 170 cites `SOC_DS_SUPPORTED`; the actual macro across ESP-IDF v6.1 is **`SOC_DIG_SIGN_SUPPORTED`**. Likewise, `ADR-009` (`docs/DECISIONS.md` line 87) mentions `esp_etm on S3+`—empirically `SOC_ETM_SUPPORTED` is absent on `esp32s3` (S1) and starts on `S2+` RISC-V (`esp32c6`/`h2`/`p4`/`c5`/`s31`), meaning **all three S0/S1 targets (`esp32`, `esp32s2`, `esp32s3`) use the GPIO-Matrix fallback for `idf_cpp::hw::SignalRoute`**.

---

## 3. QEMU Smoke Verification (`esp32` & `esp32s3` ONLY)

### 3.1 Supported Machine Matrix (`qemu-system-xtensa.exe`)

Binary: `${IDF_TOOLS_PATH}\qemu-xtensa\esp_develop_9.2.2_20260417\qemu\bin\qemu-system-xtensa.exe` (`QEMU emulator version 9.2.2 (esp_develop_9.2.2_20260417)`).

`-machine help` reports Espressif machines **`esp32`** and **`esp32s3`** only (plus generic Xtensa boards `kc705`, `lx60`, `lx200`, `ml605`, `sim`, `virt`, `none`). **`esp32s2` is NOT supported** by QEMU and remains **`Compile-verified [S1]`** only (confirmed identically in `${IDF_PATH}\tools\idf_py_actions\qemu_ext.py`).

### 3.2 Working Flash Merge, eFuse Provisioning & CLI Invocations

1. **Generate 4 MB Merged Raw Flash Image (per `qemu_ext.py` + `flash_args`):**
   ```powershell
   # Executed with working directory = build dir (${WORKSPACE_ROOT}\build for esp32, or isolated <scratch>\build_esp32s3 for esp32s3)
   & "${IDF_TOOLS_PATH}\python\v6.1\venv\Scripts\python.exe" -m esptool `
     --chip=<esp32|esp32s3> merge-bin --output=<output_flash.bin> --pad-to-size=4MB "@flash_args"
   ```
   - `esp32` offsets (`esptool v5.6.0`, `327.9 ms`): `0x1000 bootloader/bootloader.bin`, `0x8000 partition_table/partition-table.bin`, `0x10000 esp-idf-cpp.bin` (`dio`, `40m`, `4,194,304` bytes).
   - `esp32s3` offsets (`esptool v5.6.0`, `501.5 ms`): `0x0 bootloader/bootloader.bin`, `0x8000 partition_table/partition-table.bin`, `0x10000 esp-idf-cpp.bin` (`dio`, `80m`, `4,194,304` bytes).
2. **Default eFuse Binary Image (Required for Chip Revision / `efuse_init`):**
   - `esp32`: `124`-byte raw file encoding chip revision `v3.0` (matches `qemu_ext.py` `QEMU_TARGETS['esp32'].default_efuse`).
   - `esp32s3`: `1,024`-byte raw file encoding chip revision `v0.3` (matches `qemu_ext.py` `QEMU_TARGETS['esp32s3'].default_efuse`).
3. **Timer-Guarded Headless QEMU Invocation (`subprocess.Popen` + `20 s` hard wall-clock ceiling):**
   - **For `esp32` (`S0`):**
     ```powershell
     & "${IDF_TOOLS_PATH}\qemu-xtensa\esp_develop_9.2.2_20260417\qemu\bin\qemu-system-xtensa.exe" `
       -M esp32 -m 4M `
       -drive file=<esp32_qemu_flash.bin>,if=mtd,format=raw `
       -drive file=<esp32_qemu_efuse.bin>,if=none,format=raw,id=efuse `
       -global driver=nvram.esp32.efuse,property=drive,value=efuse `
       -global driver=timer.esp32.timg,property=wdt_disable,value=true `
       -nic user,model=open_eth -nographic -serial file:<uart.log> -monitor none
     ```
   - **For `esp32s3` (`S1`):** Identical pattern substituting `-M esp32s3 -m 32M`, `nvram.esp32s3.efuse`, and `timer.esp32s3.timg` *(plus `-global driver=ssi_psram,property=is_octal,value=true` whenever `CONFIG_SPIRAM_MODE_OCT=y`)*.
   - **Important Pipe/Exit Rule:** QEMU does **not** self-exit when `app_main()` returns (FreeRTOS enters the idle task). Always redirect `-serial file:<log>` (avoiding Windows `PIPE` deadlocks), poll for test completion markers or enforce a hard Python `timeout`, and terminate QEMU explicitly. Note also that `main/main.cpp` calls `unity_run_all_tests()` without `UNITY_BEGIN()`/`UNITY_END()`, so Unity prints per-test `:PASS` and `main_task: Returned from app_main()` rather than a multi-test `"1 Tests 0 Failures 0 Ignored"` summary banner.

### 3.3 Captured QEMU UART Boot Logs & Latency

- **`esp32` (`-M esp32 -m 4M`) — Wall-clock to `:PASS` & `Returned from app_main()`: `1,885.4 ms`**
  ```text
  ets Jul 29 2019 12:21:46
  rst:0x1 (POWERON_RESET),boot:0x12 (SPI_FAST_FLASH_BOOT)
  ...
  I (866) boot: ESP-IDF v6.1 2nd stage bootloader
  I (1006) boot: chip revision: v3.0
  ...
  I (2098) cpu_start: Multicore app
  I (3830) app_init: Project name:     esp-idf-cpp
  I (3833) app_init: ESP-IDF:          v6.1
  I (3835) efuse_init: Chip rev:         v3.0
  I (3942) spi_flash: detected chip: gd
  I (4012) main_task: Started on CPU0
  I (4022) main_task: Calling app_main()
  Running idf_cpp::core::Error and Status zero-overhead smoke check...
  ./main/main.cpp:22:idf_cpp::core::Error and Status zero-overhead smoke check:PASS
  I (4022) main_task: Returned from app_main()
  ```
- **`esp32s3` (`-M esp32s3 -m 32M`) — Wall-clock to `:PASS` & `Returned from app_main()`: `498.7 ms`**
  ```text
  ESP-ROM:esp32s3-20210327
  rst:0x1 (POWERON_RESET),boot:0x4 (SPI_FLASH_BOOT)
  ...
  I (26) boot: ESP-IDF v6.1 2nd stage bootloader
  I (33) boot: chip revision: v0.3
  I (34) boot: efuse block revision: v0.0
  ...
  W (242) rtcinit: o_code calibration fail
  I (129) cpu_start: Multicore app
  I (150) app_init: Project name:     esp-idf-cpp
  I (150) app_init: ESP-IDF:          v6.1
  I (150) efuse_init: Chip rev:         v0.3
  I (159) spi_flash: detected chip: gd
  I (166) main_task: Started on CPU0
  I (176) main_task: Calling app_main()
  Running idf_cpp::core::Error and Status zero-overhead smoke check...
  ./main/main.cpp:22:idf_cpp::core::Error and Status zero-overhead smoke check:PASS
  I (176) main_task: Returned from app_main()
  ```
  *(Note: `W (242) rtcinit: o_code calibration fail` on `esp32s3` is benign under default all-zero analog eFuse calibration blocks.)*

---

## 4. Empirically Verified QEMU Peripheral Boundaries & 3-Tier Tagging Guide

Inspected directly via QEMU Monitor `info qtree` and `info mtree` on `-M esp32` and `-M esp32s3`:

| Subsystem / Peripheral | `-M esp32` (`QEMU 9.2.2`) | `-M esp32s3` (`QEMU 9.2.2`) | Recommended Verification Tier Tag (`ADR-008`) |
| :--- | :--- | :--- | :--- |
| **Dual-Core Xtensa CPU, Cache, IntMatrix, FreeRTOS, C++26 Core (`idf_cpp::Error`/`Result`), Heap, EventLoop** | **Emulated** (`cpu0`/`cpu1`, `misc.esp32.intmatrix`, `crosscoreint`, IRAM/DRAM/RTC RAM) | **Emulated** (`cpu0`/`cpu1`, `misc.esp32s3.intmatrix`, `esp32s3.icache`, `pms`) | **`QEMU-verified`** (S0 & S3) + **`HIL-verified [S0]`** + **`Compile-verified [S1]`** (S2) |
| **SPI Flash / Partitions / NVS / VFS Flash** | **Emulated** (`ssi.esp32.spi` + `gd25q32` 4 MB MTD, `flash_encryption`) | **Emulated** (`ssi.esp32s3.spi` + `gd25q32` 4 MB MTD, `xts_aes`) | **`QEMU-verified`** (S0 & S3) + **`HIL-verified [S0]`** |
| **PSRAM (`esp_psram`)** | **Emulated** (`cpu0-dram1` alias `@psram` 4 MB) | **Emulated** (`ssi_psram` 32 MB Quad/Octal) | **`QEMU-verified`** (S0 & S3) |
| **UART (`uart_driver`, Console)** | **Emulated** (`esp_soc.uart` ×3: `0x3ff40000`, `0x3ff50000`, `0x3ff6e000`) | **Emulated** (`esp_soc.uart` ×3: `0x60000000`, `0x60010000`, `0x6002e000`) | **`QEMU-verified`** (S0 & S3) + **`HIL-verified [S0]`** |
| **USB Serial/JTAG** | *N/A on S0* | **Emulated** (`misc.esp32c3.usb_serial_jtag` @ `0x60038000`) | **`QEMU-verified`** (S3) / **`Compile-verified [S1]`** (USB-OTG absent) |
| **eFuse (`nvram.*.efuse`)** | **Emulated** (file-backed `124` B) | **Emulated** (file-backed `1,024` B) | **`QEMU-verified`** (with isolated `.bin` eFuse images) |
| **Timers (`gptimer`, `esp_timer`, Watchdogs)** | **Emulated** (`timer.esp32.timg` ×2, `timer.esp32.frc` ×2, `rtc_cntl`) | **Emulated** (`timer.esp.timg` ×2, `esp.systimer` @ `0x60023000`, `rtc_cntl`) | **`QEMU-verified`** (functional logic); timing precision requires **`HIL-verified [S0]`** |
| **Hardware Crypto & TRNG** | **Emulated** (`misc.esp32.{aes,rsa,sha,rng}`) | **Emulated** (`misc.esp.{aes,sha,rsa,ds,hmac}`, `misc.esp32s3.rng`) | **`QEMU-verified`** (S0 & S3 — enables S3 HMAC/DS logic tests!) + **`HIL-verified [S0]`** |
| **GPIO Matrix & Interrupts** | **Emulated** (`esp32.gpio`); **`esp32.iomux` / `rtcio` are `unimplemented-device` stubs** | **Emulated** (`esp32.gpio`, `strap_mode`); **`esp32s3.iomux` is `unimplemented-device`** | **`QEMU-verified`** (software logic/ISR wiring only); pad drive/pull/sleep hold require **`HIL-verified [S0]`** |
| **SDMMC Host & TWAI (CAN)** | **Emulated** (`dwc_sdmmc`, `esp32.twai`) | **Emulated** (`dwc_sdmmc`, `esp32.twai`) | **`QEMU-verified`** (register/loopback); bus timing requires **`HIL-verified [S0]`** |
| **I2C & LEDC (PWM)** | **Emulated** (`esp32.i2c` ×2, `misc.esp32.ledc`) | **NOT mapped** (`0x60013000`/`0x60019000` fall through to `esp32s3.iomem` catch-all) | **`QEMU-verified`** on S0 only; **`Compile-verified [S1]`** on S2/S3 + **`HIL-verified [S0]`** |
| **GDMA (`esp32s3.gdma`)** | *N/A on S0* | **Emulated** (`esp32s3.gdma` @ `0x6003f000`, 5 IN/OUT channels) | **`QEMU-verified`** (S3 `AsyncMemcpy` / M2M DMA) |
| **Virtual Networking & Display** | `open_eth` virtual MAC + `display.esp.rgb` (QEMU-only, non-ESP hardware) | `open_eth` virtual MAC + `display.esp.rgb` (QEMU-only, non-ESP hardware) | Useful **only** for LwIP TCP/IP stack (`open_eth` LwIP harness) — **NOT** ESP32 EMAC/LCD_CAM parity |
| **RMT, PCNT, I2S, SDIO Slave (`slc`/`hinf`)** | **`unimplemented-device`** stubs | `rmt` = **`unimplemented-device`**; I2S/PCNT/LCD_CAM **absent** | **`HIL-verified [S0]`** + **`Compile-verified [S1]`** (never `QEMU-verified`) |
| **Wi-Fi RF/MAC/PHY, BT Classic, BLE Baseband/RF, ADC, DAC, Touch, MCPWM, ULP, USB-OTG** | **Absent / Unemulated** (`esp32.analog` = `unimplemented-device`) | **Absent / Unemulated** | **`HIL-verified [S0]`** + **`Compile-verified [S1]`** only |

---

## 5. `ESCALATION_REQUIRED` & Orchestrator Action Items

**`ESCALATION_REQUIRED`: None blocking WS 0.4.** All S0/S1 GCC gates and `esp32`/`esp32s3` QEMU smoke boots passed cleanly. Three empirical findings are flagged below for Orchestrator disposition before Phase 1 / WS 0.2 finalization:

1. **Flag-Deduplication Shadow in Component `CMakeLists.txt`:** ESP-IDF's global `-Wno-error=extra -Wno-unused-parameter -Wno-sign-compare -Wno-enum-conversion` silently overrides `target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)`.
   - *Options:* (a) Also append `-Werror=extra -Wunused-parameter -Wsign-compare -Wenum-conversion` to `idf_cpp_*` `CMakeLists.txt` targets, OR (b) keep CMake defaults untouched and enforce strict stripped-flag checks in the stateless GCC gate (`tools/`).
   - *Recommendation:* **(a) + (b)** — add `-Wunused-parameter -Wsign-compare -Wenum-conversion -Werror` explicitly in `idf_cpp_*` component `CMakeLists.txt` AND enforce stripped strict flags in the stateless GCC gate.
2. **`SOC_DS_SUPPORTED` Typo in `07_PHASE_0_EXECUTION_PLAN.md` §4:** Replace `SOC_DS_SUPPORTED` with **`SOC_DIG_SIGN_SUPPORTED`** in WS 0.2 manifest checks (`build_test_manifest.py` / `build_idf_manifest.py`).
3. **`ADR-009` `idf_cpp::hw::SignalRoute` (`esp_etm` Target Tier):** Clarify in Phase 1 Core Charter that `SOC_ETM_SUPPORTED` begins at `S2+` RISC-V (`esp32c6` et al.), not `esp32s3` (`S1`), so `S0` and `S1` uniformly use the GPIO-Matrix fallback.
