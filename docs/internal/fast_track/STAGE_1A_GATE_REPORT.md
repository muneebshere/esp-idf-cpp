# Stage 1A (`v0.2.0-stage1a`) Release Gate & Verification Report

- **Release Tag:** `v0.2.0-stage1a`
- **Plan Reference:** `docs/planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md` (`ADR-015`)
- **Framework / Toolchain:** ESP-IDF `v6.1` | `xtensa-esp32-elf-g++` `15.2.0` (`-std=gnu++26 -fno-exceptions -fno-rtti`) | `esp-clang` / `esp-clangd` `21.1.3` | `qemu-xtensa` `esp_develop_9.2.2_20260417`
- **Overall Gate Verdict:** **`PASS`** (All Gates A–F, Leg-4 Audits, QEMU `esp32` & `esp32s3`, and physical classic `esp32` S0 HIL on `<serial-port>` passed with `0` failures).

---

## 1. Delivered Components & Verification Tier Matrix (`ADR-008`, `ADR-009`)

| Component | Tier-B Docs | Leg-4 Parity Audit | S0 (`esp32`) | S1 (`esp32s2`) | S1 (`esp32s3`) |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `idf_cpp_core` | `docs/api/core.md` | `PASS` (Phase 1) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_event` (Seam #2) | `docs/api/event.md` | `PASS` (`wave1a1_leg4_parity_reaudit.md`) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_timer` | `docs/api/timer.md` | `PASS` (`wave1a1_leg4_parity_reaudit.md`) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_http` (Stage 1A Server Slice) | `docs/api/http.md` | `PASS` (`wave1a2_leg4_parity_audit.md` + `reaudit.md`) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_nimble` (Tier 1 Lifecycle/Buffers) | `docs/api/nimble.md` | `PASS` (`wave1a2_leg4_parity_reaudit.md`) | `HIL-verified [S0]` (`MEM-01` 2-cycle BLE) + `QEMU-verified` | `Compile-verified [S1]` (`SOC_BT_SUPPORTED=0`) | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_prov` (Tier 1 Elevated, Middle Way 1) | `docs/api/prov.md` | `PASS` (`wave1a3_prov_leg4_parity_reaudit.md`) | `HIL-verified [S0]` (Sec0/1/2 + `CPP-10` 2-cycle BLE) + `QEMU-verified` | `Compile-verified [S1]` (`SOC_BT_SUPPORTED=0`) | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp` (Umbrella `idf_cpp/idf_cpp.hpp`) | — | — | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |

---

## 2. Automated Gate Summary (`verify_fast_track_gates.py --stage 1A --check-elf --size-report`)

Structured telemetry archived in `docs/fast_track/stage1a_gate_telemetry.json`.

| Gate | Description | Result | Evidence |
| :--- | :--- | :---: | :--- |
| **Gate A** | Isolated `%TEMP%` S0+S1 GCC 15.2.0 (`-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror`) | **PASS** | `esp32`: 34/34 headers (`0` err/`0` warn); `esp32s2` (`SOC_BT_SUPPORTED=0`): 34/34; `esp32s3` (`SOC_BT_SUPPORTED=1`): 34/34 |
| **Gate B** | Two-Layer Charter Lint (`tools/lint_charter.py`) | **PASS** | `--profile repo --check-elf`: `PASS` (61 C++ files, `clang-tidy` + ELF/IRAM); `--profile consumer`: `PASS` |
| **Gate C** | `esp-clangd 21.1.3` Strict IWYU Check | **PASS** | `esp32`, `esp32s2`, `esp32s3` umbrella (34 headers): `0` errors, `0` warnings on all 3 targets |
| **Gate D** | `strip_hpp_bodies.py` Clean-Room Round-Trip | **PASS** | `--self-test` PASS; 34 headers stripped & verified idempotent |
| **Gate E** | `xtensa-esp32-elf-nm` Dead-Strip Proof (`0` `network_prov_mgr_*`) | **PASS** | Default `esp32` ELF (`8,409` symbols): **`0` `network_prov_mgr_*`**; BT/NimBLE + Sec0/1/2 HIL ELF: **`0` `network_prov_mgr_*`** |
| **Gate F** | `idf.py size-components` Flash & IRAM Report | **PASS** | See Section 3 below |

---

## 3. Flash & IRAM Size Breakdown (`esp32` Default Stage 1A Verification Harness)

- **Linked Test Image (`build/esp-idf-cpp.bin`):** `974,118 B` (`0xeddc0`, 7% free in 1 MB factory partition)
- **Delta vs Phase 1 Core-Only Harness Baseline (`esp32`):**
  - `total_image_bytes`: `+482,100 B` (includes `libmain.a` test suite `165,375 B`, `lwip`, `mbedtls`, `esp_http_server`, `protocomm`, `network_provisioning`)
  - `used_iram_bytes`: `+6,576 B` (`45,627 B` total used)
  - `used_dram_bytes`: `+7,260 B` (`27,441 B` total used)

### Per-Archive Contributions (`esp_idf_size --archives --format csv build/esp-idf-cpp.map`)

| Archive | Total (B) | Flash Code (B) | Flash Data (B) | IRAM (B) | DRAM (B) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `libidf_cpp_core.a` | 787 | 779 | 8 | 0 | 0 |
| `libidf_cpp_timer.a` | 1,830 | 1,830 | 0 | 0 | 0 |
| `libidf_cpp_event.a` | 2,186 | 1,981 | 0 | 201 | 4 |
| `libidf_cpp_http.a` | 4,205 | 4,093 | 0 | 0 | 112 |
| `libidf_cpp_nimble.a` | 5,218 | 4,370 | 848 | 0 | 0 |
| `libidf_cpp_prov.a` | 14,261 | 12,528 | 1,733 | 0 | 0 |
| **All 6 `idf_cpp_*` Libraries Combined** | **28,487** | **25,581** | **2,589** | **201** | **116** |
| `libprotocomm.a` (ESP-IDF C) | 15,524 | 11,261 | 4,242 | 0 | 21 |
| `libespressif__network_provisioning.a` (Middle Way 1 codecs only, `0` `network_prov_mgr_*`) | 12,579 | 4,215 | 8,364 | 0 | 0 |
| `libesp_http_server.a` (ESP-IDF C) | 10,714 | 10,237 | 477 | 0 | 0 |
| `libmain.a` (105 Unity mirrored tests) | 165,375 | 136,583 | 22,311 | 378 | 6,083 |

> **Consumer Headroom Check (`~122 KB` Flash / `~17 KB` IRAM baseline):** All 6 C++26 wrapper libraries combined add only **27.8 KB Flash** and **201 B IRAM** (`DefaultEventLoop::view()` IRAM anchor), leaving ample headroom for `motivating-firmware-project` Milestone 1.

---

## 4. QEMU & Physical Classic ESP32 S0 HIL (`<serial-port>`) Results

| Run | Target / Config | Result | Details |
| :--- | :--- | :---: | :--- |
| **QEMU `esp32`** | Default Stage 1A (`Sec2=y`) | **PASS** | `105 Tests, 0 Failures, 15 Ignored` (`41.4 s`, `Returned from app_main()`; 15 ignored = Kconfig-disabled `WS` / `Sec0` / `Sec1` / `BT` tests) |
| **QEMU `esp32s3`** | Isolated `%TEMP%` `esp32s3` (`Sec2=y`) | **PASS** | `105 Tests, 0 Failures, 18 Ignored` (`23.6 s`, `Returned from app_main()`; 18 ignored = same 15 Kconfig + 3 documented `esp32s3` QEMU `EXTMEM_DCACHE_CTRL_REG` log tests) |
| **S0 HIL Run #1 (`<serial-port>`)** | Physical classic `esp32` (default `build/`) | **PASS** | `105 Tests, 0 Failures, 15 Ignored` (`19.4 s`, `Returned from app_main()`, incl. real hardware `TC-113` light sleep wakeup `calls=6` x 3 cycles, timers, events, HTTP, Sec2/SRP6a, Middle Way 1) |
| **S0 HIL Run #2 (`<serial-port>`)** | Physical classic `esp32` (isolated `%TEMP%` `BT=y`, `NIMBLE=y`, `Sec0+Sec1+Sec2`, `WS=y`, `MAIN_TASK_STACK=12288`) | **PASS** | `47 Tests, 0 Failures, 0 Ignored` (`47.4 s`, `Returned from app_main()`, `0` `network_prov_mgr_*` symbols) — **9/9 `[nimble]`** (incl. `MEM-01` 2-cycle `HostSession` + `UniqueMbuf` + `GapService` + `NvsBondStore` + `release_classic_bt_memory()`) + **38/38 `[prov]`** (incl. `TC-001`–`TC-029` Sec0/Sec1/Sec2/SRP6a, `CPP-02`–`CPP-09` Middle Way 1 + `HttpdTransport`, and `CPP-10` 2-cycle `BleTransport` `keep_ble_on=false` heap reclamation `<= 1024 B`) |
