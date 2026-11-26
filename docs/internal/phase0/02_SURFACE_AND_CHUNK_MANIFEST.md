# Phase 0 Workstream 0.2 — Deterministic ESP-IDF v6.1 Surface, Chunk & Test Manifest

> **Generated deterministically from read-only `${IDF_PATH}` (tag `v6.1`)** by:
> - [`tools/phase0/build_idf_manifest.py`](../../../tools/phase0/build_idf_manifest.py) → [`idf_v61_header_manifest.json`](idf_v61_header_manifest.json)
> - [`tools/phase0/build_test_manifest.py`](../../../tools/phase0/build_test_manifest.py) → [`idf_v61_test_manifest.json`](idf_v61_test_manifest.json)
> - [`tools/phase0/extract_layer_c_inventory.py`](../../../tools/phase0/extract_layer_c_inventory.py) → [`shards/L1_input.json`](shards/L1_input.json)–[`shards/L4_input.json`](shards/L4_input.json)

---

## 1. Exact Totals vs. Empirical Baseline (`02_EMPIRICAL_IDF_V61_SURFACE_AND_EFFORT.md`)

| Metric | Planning Baseline (`02` §1–3) | Deterministic Measured Value | Verification / Delta Note |
| :--- | :---: | :---: | :--- |
| **Total IDF Components** | `146` | **`146`** | Exact match (`110` in Doxyfile + `36` non-Doxyfile) |
| **Doxyfile Input Entries** | `447` (`356` base + 13 target files) | **`447`** (`356` base + 13 target files) | Exact match (`436` concrete + `11` `$(IDF_TARGET)` templates) |
| **Doxyfile Concrete LOC** | `129,372` LOC | **`129,372`** LOC | Exact match (`527` target-resolved paths across all 13 SoCs) |
| **API Reference `.rst` Files** | `235` (`45,571` LOC) | **`235`** (`45,571` LOC) | Exact match (`system`: 92, `peripherals`: 65, `bluetooth`: 29, `storage`: 16, `protocols`: 13, `network`: 12, `provisioning`: 3, root: 5) |
| **`components/*/include/**` `.h`/`.hpp`** | `836` (`295` Doxyfile, `141` private, `184` HAL/SOC/ROM, `216` gap) | **`836`** (`295` concrete Doxyfile, `141` private, `184` HAL/SOC/ROM, `216` other) | Exact match (see §4 for disposition of all `216` gap headers) |
| **Full Enumerated Header Universe** | *(Include + outside `INCLUDE_DIRS`)* | **`5,369`** headers (`3,058,030` LOC) | Includes all `836` `include/` headers + `Doxyfile*` + all CMake `INCLUDE_DIRS` (`bt`, `lwip`, `mbedtls`, `openthread`, `freertos`, `soc/*/register`, `esp_rom`, `hal`, etc.) |
| **`SOC_*_SUPPORTED` Cumulative (`S0`→`S4`)** | `66` / `98` / `102` / `147` / `190` | **`66` / `98` / `102` / `147` / `190`** | Exact match (`S0`: 66, `S1`: +32, `S2`: +4, `S3`: +45, `S4`: +43) |
| **Components with `test_apps/`** | `98` | **`98`** (`178` sub-apps) | Exact match |
| **Test Source Files (`.c`/`.cpp`)** | `709` | **`709`** | Exact match |
| **`pytest_*.py` Scripts** | `161` | **`161`** | Exact match |
| **Unity `TEST_CASE(...)` Count** | `2,157` | **`2,157`** baseline / **`2,156`** AST-clean | Exact delta explained in §5 (`-2` in `#define` macro bodies + `+1` `IRAM_ATTR TEST_CASE` = `-1`); plus `159` Unity Fixture `TEST(...)`, `230` `TEST_CASE_MULTIPLE_*`/`*_FLASH*`, and `140` `test_stdatomic.c` macro expansions |

---

## 2. 100% Header Accounting Invariant & `codebase-memory-mcp` Cross-Check

### Header Accounting Invariant (`idf_v61_header_manifest.json`)
Every enumerated header across `components/*/include/**`, `docs/doxygen/Doxyfile*` (concrete + `$(IDF_TARGET)`-resolved), and component CMake `INCLUDE_DIRS` maps into **exactly one** mutually exclusive bucket (`0` orphans, `0` duplicates):

| Mutually-Exclusive Bucket | Headers | Total LOC | Scope Disposition |
| :--- | :---: | :---: | :--- |
| **`Assigned_Active_S1`** | **`526`** | `134,420` | Active `C01`–`C18` (`20` chunks after Option A splits `C02A`/`C02B` & `C17A`/`C17B`) first-party S0/S1 + Linux/test/legacy ledger headers |
| **`Deferred_S2_S4`** | **`307`** | `59,893` | Deferred `esp32c2/c3/c5/c6/c61/h2/h21/h4/p4/s31`, `riscv`, `esp_tee`, `ieee802154`, ETM, PARLIO, CAM/ISP/JPEG/PPA, LP-Core, BLE Audio/ISO |
| **`LayerC_Pending_Gate`** | **`518`** | `139,541` | Queued for Phase 0 Stage C/D `ADR-010` per-header gate: `bt/host/nimble` (`104`, incl. 2 `nimble_port_freertos.h` variants added per `AUD-L1L2-001`), `lwip` (`171`), `mbedtls` (`93`, incl. `esp_psa_its.h` + `esp_psa_key_file.h` added per `AUD-L3L4-001`), `openthread` (`110`, tagged `S2–S4`), `fatfs` (`9`), `protobuf-c` (`1`), `http_parser` (`1`), `pthread` (`1`), `esp_libc` (`28`) |
| **`Excluded_Internal_HAL_ROM_Private`** | **`4,018`** | `2,724,176` | `private`/`esp_private`, `soc/*/register/**`, `esp_rom/**`, `hal/**`, `esp_hal_*` internals, `xtensa/**`, `bt/common`/`porting`/`ble_mesh` internal stack (excl. `nimble_port_freertos.h`), `mbedtls` internal/ROM/builtin drivers, `lwip/port`, `freertos` MPU/internal macros, `heap/tlsf`, `protocomm/proto-c`, `bootloader_flash` |
| **Total (`invariant_passed == true`)** | **`5,369`** | **`3,058,030`** | `526 + 307 + 518 + 4,018 = 5,369` (`orphan_count = 0`, `duplicate_count = 0`) |

### `codebase-memory-mcp` Coverage Cross-Check (`esp-idf-v61`)
`build_idf_manifest.py` executed `codebase-memory-mcp.exe cli check_index_coverage --args-file ...` across all **`146`** `components/<comp>` scopes on index generation `2026-11-24T18:07:29Z` (`recording_status: complete`, `hash_records_complete: true`):
- **Checked Component Scopes:** **`146` / `146`**
- **`no_recorded_issue`:** **`21`** components
- **`known_gaps`:** **`125`** components (reflecting Tree-Sitter partial-parse ranges in macro-heavy C/asm headers/sources such as `mbedtls` [`685` flagged files], `openthread` [`397`], `bt` [`314`], `esp_hw_support` [`176`], `lwip` [`170`], `freertos` [`92`], `esp_wifi` [`85`])
- **Tooling Confirmation:** Validates `MCP_TOOLING_PLAYBOOK.md` §2 (`ADR-010`): `codebase-memory-mcp` is authoritative for cross-repo dependency queries, while deterministic Python filesystem scanning guarantees 0% missed headers across macro-heavy components.

---

## 3. `C01`–`C18` (20 Active Chunks) LOC & `TEST_CASE` Balance Table

Target active header size per chunk: **3K–11K LOC** (`> 11,000` LOC warning; **`> 12,000` LOC hard cap**). Following Orchestrator approval of Option A splits for `C02` and `C17`, **0 chunks exceed `11,000` LOC or `12,000` LOC** (maximum chunk size: `10,565` LOC in `C04`).

| Chunk | Domain / Namespaces | Tier | Active S1 Headers | Active S1 LOC | Cap Status | Layer C Pending Hdrs | Active `TEST_CASE`s | Layer C `TEST_CASE`s | Other Unity Macros (`TEST()` / Multi) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **C01** | Core, System, Errors, Log, Console (`idf_cpp::core`, `idf_cpp::sys`) | 1 | 51 | 9,510 | `OK` | 0 | 114 | 0 | 31 |
| **C02A** | FreeRTOS Core, Queues, Sync & IPC (`idf_cpp::rtos`) | 1 | 9 | 8,304 | `OK` | 0 | 107 | 0 | 1 |
| **C02B** | FreeRTOS Timers/Buffers, Events, `esp_timer`, RT & Pthreads (`idf_cpp::rtos`, `idf_cpp::event`, `idf_cpp::timer`) | 1 | 20 | 8,243 | `OK` | 1 (`pthread`) | 148 | 93 | 0 |
| **C03** | Memory, Heap, MMU, PSRAM, Cache & DMA (`idf_cpp::mem`, `idf_cpp::dma`) | 1 | 13 | 2,348 | `OK` | 0 | 114 | 0 | 0 |
| **C04** | PM, Clocks, Interrupts, Sleep, WDT, ULP & Diag (`idf_cpp::pm`, `idf_cpp::ulp`, `idf_cpp::diag`) | 1 | 63 | 10,565 | `OK` | 0 | 183 | 0 | 64 |
| **C05** | GPIO, Analog & Sensors (`idf_cpp::gpio`, `idf_cpp::adc`, `idf_cpp::sens`) | 2 | 40 | 5,318 | `OK` | 0 | 84 | 0 | 3 |
| **C06** | Serial & Buses (`idf_cpp::uart`, `idf_cpp::i2c`, `idf_cpp::spi`, `idf_cpp::bus`) | 2 | 27 | 4,574 | `OK` | 0 | 116 | 0 | 46 |
| **C07** | Timers, PWM, Pulse & Waveforms (`idf_cpp::pwm`, `idf_cpp::rmt`, `idf_cpp::parlio`) | 2 | 23 | 4,078 | `OK` | 0 | 116 | 0 | 2 |
| **C08** | Audio & Display (`idf_cpp::media`, `idf_cpp::lcd`) | 2 | 24 | 4,132 | `OK` | 0 | 65 | 0 | 7 |
| **C09** | Flash, SD/MMC, BlockDev, NVS, VFS & OTA (`idf_cpp::storage`, `idf_cpp::nvs`, `idf_cpp::vfs`) | 1 | 52 | 9,949 | `OK` | 9 (`fatfs`) | 247 | 85 | 66 |
| **C10** | Security, Crypto & TLS (`idf_cpp::sec`, `idf_cpp::tls`) | 1 | 22 | 4,269 | `OK` | 93 (`mbedtls`) | 56 | 128 | 0 |
| **C11** | Wi-Fi, Mesh, ESP-NOW, NAN, DPP, SmartConfig & PHY (`idf_cpp::wifi`) | 1 | 32 | 9,500 | `OK` | 0 | 37 | 0 | 10 |
| **C12** | Ethernet, Netif & LwIP Extensions (`idf_cpp::net`, `idf_cpp::eth`) | 1 | 25 | 5,492 | `OK` | 281 (`lwip` 171 + `openthread` 110) | 32 | 0 | 38 (`lwip` `TEST()`) |
| **C13** | Protocols, Provisioning & Transports (`idf_cpp::http`, `idf_cpp::ota`, `idf_cpp::prov`) | 2 | 19 | 6,071 | `OK` | 2 (`protobuf-c` + `http_parser`) | 56 | 0 | 10 |
| **C14** | BT Common, Controller, VHCI & BluFi (`idf_cpp::bt::core`) | 2 | 9 | 3,271 | `OK` | 0 | 7 | 0 | 0 |
| **C15** | Bluedroid BLE Host (`idf_cpp::bt::ble`) | 1 | 5 | 7,761 | `OK` | 0 | 0 | 0 | 0 |
| **C16** | Bluedroid Classic BT & Profiles (`idf_cpp::bt::classic`, `idf_cpp::bt::hid`) | 2 | 25 | 8,435 | `OK` | 0 | 8 | 0 | 0 |
| **C17A** | ESP-BLE-Mesh v1.0 (`idf_cpp::bt::mesh`) | 1 | 14 | 10,386 | `OK` | 0 | 0 | 0 | 0 |
| **C17B** | ESP-BLE-Mesh v1.1 & NimBLE Integration (`idf_cpp::bt::mesh::v1_1`, `idf_cpp::bt::nimble`) | 1 | 14 | 6,632 | `OK` | 104 (`nimble`) | 0 | 0 | 0 |
| **C18** | C++ Runtime, Linux Target, Testing & Legacy Ledger (`idf_cpp::cxx`, `idf_cpp::test`) | 2 | 39 | 5,582 | `OK` | 28 (`esp_libc`) | 83 | 59 (+140 macro) | 8 |
| **Total** | **20 Active Chunks** | — | **526** | **134,420** | **0 > 11K / 0 > 12K** | **518** | **1,573** | **365** | **286** |

> [!NOTE]
> **Zero open escalations (`Escalations: 0`).** Both `> 12,000` LOC escalations (`ESC-C02-LOC-CAP` and `ESC-C17-LOC-CAP`) were resolved by Orchestrator ruling (Option A approved) and applied cleanly across `idf_v61_header_manifest.json` and `idf_v61_test_manifest.json`.

### Orchestrator Resolutions Applied (Zero Open Escalations)

1. **`ESC-C02-LOC-CAP` — RESOLVED (Option A Approved):**
   - Original `C02` (`16,547` LOC across `29` active S1 headers + `1` pending `pthread` header) split into:
     - **`C02A`** (`idf_cpp::rtos` core: `FreeRTOS.h`, `task.h`, `queue.h`, `semphr.h`, `idf_additions.h`, `esp_ipc*`, `esp_freertos_hooks.h`, `esp_expression_with_stack.h`, Tier 1) → **`9` headers, `8,304` LOC (`OK`)**, **`107` active `TEST_CASE`s**.
     - **`C02B`** (`idf_cpp::rtos`, `idf_cpp::timer`, `idf_cpp::event`: `timers.h`, `event_groups.h`, `stream_buffer.h`, `message_buffer.h`, `esp_ringbuf`, `esp_event`, `esp_timer`, `rt/mqueue.h`, `portmacro.h`/`FreeRTOSConfig*`, plus pending `esp_pthread.h`, Tier 1) → **`20` headers, `8,243` LOC (`OK`)**, **`148` active `TEST_CASE`s + `93` Layer C `TEST_CASE`s**.
2. **`ESC-C17-LOC-CAP` — RESOLVED (Option A Approved):**
   - Original `C17` (`17,018` LOC across `28` active S1 headers + `104` pending `nimble` headers) split into:
     - **`C17A`** (`idf_cpp::bt::mesh`: BLE Mesh v1.0 `bt/esp_ble_mesh/api/**`, Tier 1) → **`14` headers, `10,386` LOC (`OK`)**.
     - **`C17B`** (`idf_cpp::bt::mesh::v1_1` + `idf_cpp::bt::nimble`: BLE Mesh v1.1 `bt/esp_ble_mesh/v1.1/api/**` + `esp_ble_mesh_blob_model_api.h` + pending `nimble` Opt-1/Micro, Tier 1) → **`14` headers, `6,632` LOC (`OK`)** + `104` pending NimBLE headers (`29,469` LOC).

---

## 4. Non-Doxyfile `216` Public Include Gap & `36` Component Dispositions

### Disposition of the `216` Non-Doxyfile `components/*/include/**` Gap Headers
Out of **`836`** `.h`/`.hpp` files under `components/*/include/**`:
- **`295`** are concrete `Doxyfile*` entries.
- **`541`** are not in concrete `Doxyfile*`:
  - **`141`** are `private` / `esp_private` → `Excluded_Internal_HAL_ROM_Private`.
  - **`184`** belong to `hal`, `soc`, `esp_rom`, `esp_hal_*` → `Excluded_Internal_HAL_ROM_Private` (except `Doxyfile`-resolved target headers).
  - **`216`** remaining headers resolve cleanly into:
    - **`129`** **`Assigned_Active_S1`**: `esp_hw_support` (`clk_ctrl_os.h`, `esp_memprot*.h`, `esp_memory_utils.h`, `esp_wake_stub.h`, `rtc_wdt.h`, `spinlock.h`, `dport_access.h`, `esp_clock_output.h`, `esp_rtc_time.h`), `spi_flash/esp_flash_chips/*` (`11`), `bootloader_support` (`9` active incl. `esp_secure_boot.h`, `esp_image_format.h`), `esp_hid` (`9`), `esp_common` (`7`), `esp_trace` (`7`), `linux` (`6`), `unity` (`6` non-priv), `log` (`5`), `tcp_transport` (`5`), `esp_netif` (`5`), `app_trace` (`4`), `esp_eth` (`4`), `esp_security` (`4` S1: `esp_hmac.h`, `esp_ds_err.h`, `esp_crypto_lock.h`, `esp_crypto_periph_clk.h`), `esp_driver_usb_serial_jtag` (`3`), `esp_stdio` (`3`), `esp_pm` (`3` S0/S1 `pm.h`), `bt` (`2` `esp32` resolved), `esp_adc` (`2`: `adc_filter.h`, `adc_monitor.h`), `esp_blockdev_util` (`2`), `sdmmc` (`2`), `espcoredump` (`2` S1), `esp_driver_dma` (`esp_dma_utils.h`), `esp_driver_mcpwm` (`mcpwm_prelude.h`), `esp_driver_uart` (`uart_select.h`), `esp_event` (`esp_event_loop.h`), `esp_gdbstub` (`esp_gdbstub.h`), `esp_lcd` (`esp_lcd_panel_commands.h`), `esp_phy` (`esp_phy.h`), `esp_psram` (`esp_psram.h`), `esp_system` (`libunwind.h`), `esp_usb_cdc_rom_console` (`esp_vfs_cdcacm.h`), `esp_wifi` (`smartconfig_ack.h`), `heap` (`heap_memory_layout.h`), `nvs_flash` (`nvs_handle.hpp`), `perfmon` (`perfmon.h`), `rt` (`mqueue.h`), `spiffs` (`spiffs_config.h`), `vfs` (`esp_vfs_common.h`).
    - **`46`** **`Excluded_Internal_HAL_ROM_Private`**: `xtensa` (`32`), `esp_hw_support/{hal,soc,linux}` (`10`), `wpa_supplicant/include/utils` (`2`), `heap/soc` (`1`), `unity/include/priv` (`1`).
    - **`30`** **`Deferred_S2_S4`**: `riscv` (`11`), `bt/{c2,c5,h4}` (`4`), `esp_pm/{c2,c3,c6}` (`3`), `esp_security` S3 (`esp_dpa_protection.h`, `esp_key_config.h`), `bootloader_support` TEE (`2`), `esp_asrc_adapter` (`1`), `esp_coex_i154.h` (`1`), `esp_driver_i2s/i2s_etm.h` (`1`), `esp_driver_isp/isp_wbg.h` (`1`), `esp_driver_parlio/parlio_bitscrambler.h` (`1`), `esp_hw_support/soc/esp32c3` (`1`), `esp_system/esp_xt_wdt.h` (`1`), `espcoredump/port/riscv` (`1`).
    - **`11`** **`LayerC_Pending_Gate`**: `lwip` (`5`) and `openthread` (`6`).

### Dispositions of All `36` Non-Doxyfile Components
- **Active S1 (`12` components):** `esp_blockdev_util` (`C09`), `esp_driver_usb_serial_jtag` (`C06`), `esp_gdbstub` (`C04`), `esp_hid` (`C16`), `esp_stdio` (`C01`/`C18`), `esp_trace` (`C04`), `esp_usb_cdc_rom_console` (`C01`), `espcoredump` (`C04` + S2–S4 `riscv`), `rt` (`C02B`), `tcp_transport` (`C13`), `linux` (`C18`), `driver` (`C18` legacy ledger), plus runtime/meta/test (`cxx` [`C18`], `esp_netif_stack` [`C12`], `unity` [`C18`], `cmock` [`C18`]).
- **Layer C Pending Gate (`3` components):** `esp_libc` (`28` hdrs → `C18`), `http_parser` (`1` hdr → `C13`), `protobuf-c` (`1` pub + `14` host tool → `C13`).
- **Deferred S2–S4 (`2` components):** `esp_asrc_adapter` (`1`), `riscv` (`11` pub + `5` priv).
- **Excluded Internal / HAL / Build Tool (`15` components):** `11` HAL components (`esp_hal_ana_cmpr`, `esp_hal_asrc`, `esp_hal_clock`, `esp_hal_ieee802154`, `esp_hal_pmu`, `esp_hal_regi2c`, `esp_hal_rtc_timer`, `esp_hal_systimer`, `esp_hal_touch_sens`, `esp_hal_usb`, `esp_hal_wdt`), `xtensa` (`70` arch/port internals), `bootloader`, `esptool_py`, `partition_table`.

---

## 5. Test Suite & `mbedtls/test_apps` Breakdown (`idf_v61_test_manifest.json`)

### Exact `TEST_CASE` Baseline Reconciliation (`2,157` vs. `2,156`)
- Naive `\bTEST_CASE\s*\(` regex across the `709` `.c`/`.cpp` files yields `2,163` hits.
- `^\s*TEST_CASE\(` line-start baseline yields **`2,157`**.
- AST-clean comment-stripped, `#define`-excluded parsing yields **`2,156`** invocations (`-2` `#define TEST_RACE_OPERATION*` macro definitions in `components/esp_libc/test_apps/newlib/main/test_stdatomic.c` L259/L294, `+1` `IRAM_ATTR TEST_CASE(...)` in `components/esp_timer/test_apps/main/test_ets_timer.c` L242 = net `-1`).
- Separately tracked Unity macros: `159` Unity Fixture `TEST(group, name)`, `116` `TEST_CASE_MULTIPLE_DEVICES`, `86` `TEST_CASE_MULTIPLE_STAGES`, `28` `TEST_CASE_*FLASH*`, and `140` macro-instantiated `TEST_EXCLUSION` / `TEST_RACE_OPERATION*` tests in `test_stdatomic.c`.

### `S0` / `S1` / `S2–S4` / `non-S0-HW-crypto-excluded` Breakdown (`2,156` `TEST_CASE`s)
| Compatibility Tag | `TEST_CASE` Count | Suite Count | Notes |
| :--- | :---: | :---: | :--- |
| **`S0-compatible`** | **`1,708`** | `81` | Active S0+S1 tests + functional Layer C tests runnable on classic `esp32` |
| **`S1-only`** | **`124`** | `6` | `esp_security` DS/HMAC (`30`), `driver` legacy S2/S3 (`19`), `esp_lcd` RGB/I80 (`13`), `ulp` RISC-V (`12`), `esp_driver_dma` async memcpy/CRC (`10`), `esp_driver_gpio` dedic (`9`), `esp_adc` S1 cal/filter/mon (`8`), `esp_driver_uart` UHCI (`7`), `esp_driver_tsens` (`6`), `esp_driver_usb_serial_jtag` (`6`), `esp_hw_support` USB-OTG (`5`), `esp_rom`/`esp_hal_systimer`/`esp_coex` (`6`) — note `Compile-verified [S1]` / `QEMU [S3]` |
| **`S2-S4-deferred`** | **`252`** | `10` | `esp_driver_*` S2–S4 (`119`), `esp_tee` (`59`), `ulp/lp_core` (`29`), `esp_security` ECDSA/KeyMgr (`13`), `esp_lcd` MIPI-DSI (`12`), `esp_driver_dma` DMA2D (`12`), ETM & `SOC_*` S2–S4 guards |
| **`non-S0-HW-crypto-excluded`** | **`72`** | `1` | `mbedtls` (`45` — see below) + `esp_hal_security` internal crypto HAL (`27`) |

### `components/mbedtls/test_apps` (`128` `TEST_CASE`s)
Per `ADR-010`, **`83`** functional PSA/CRT/AES/SHA/MPI/CMAC/HMAC tests are `S0-compatible`, while **`45`** tests are `non-S0-HW-crypto-excluded`:
- `test_psa_ecdsa.c`: **`17`** (`SOC_ECDSA_SUPPORTED` / `SOC_ECC_SUPPORTED` — S2–S4 only)
- `test_ds_sign_and_decrypt.c`: **`5`** (`SOC_DIG_SIGN_SUPPORTED` — S1 only, absent on S0)
- `test_ecp.c`: **`4`** HW ECC (`CONFIG_MBEDTLS_HARDWARE_ECC`, S2–S4; `3` functional ECP remain `S0-compatible`)
- `persistent_storage_format/test_persistent_format.c`: **`4`** (`esp32c3`/`esp32h2` HW crypto NVS fixture)
- `test_psa_cipher.c` + `test_psa_gcm.c`: **`3`** (`esp32s3`-only ARIA)
- `test_psa_aes.c`: **`2`** (`#if 0` disabled CFB-8 cases; `22` `S0-compatible`)
- `test_psa_hmac.c`: **`2`** (`ESP_HMAC_OPAQUE_DRIVER_ENABLED` eFuse HMAC S1+; `5` `S0-compatible`)
- `test_psa_sha.c`: **`2`** (`1` `#if 0` SHA512/t + `1` `SOC_SHA_SUPPORT_DMA` S1+; `12` `S0-compatible`)
- `test_psa_aes_gcm.c` (`2` perf), `test_psa_aes_perf.c` (`1`), `test_sha_perf.c` (`1`), `test_md5.c` (`1` perf), `test_psa_rsa.c` (`1` perf): **`6`** HW crypto performance benchmarks.

---

## 6. Stage C Pre-Step: Layer C Per-Header Shard Extraction (`L1`–`L4`)

[`tools/phase0/extract_layer_c_inventory.py`](../../../tools/phase0/extract_layer_c_inventory.py) partitions **100% (`518` / `518`)** of `LayerC_Pending_Gate` headers (`0` missing, `0` duplicated; updated from `514` after Stage D audit remediations `AUD-L1L2-001` & `AUD-L3L4-001`) into 4 domain-isolated shard inputs for per-header `ADR-010` gating:

| Shard File | Domains & Sub-Area Counts | Headers | Total LOC | `esp_wireless_ref` Hits | Key Evidence / Cross-Check Highlights |
| :--- | :--- | :---: | :---: | :---: | :--- |
| [`shards/L1_input.json`](shards/L1_input.json) | NimBLE (`nimble_core`: 5, `nimble_host`: 27, `nimble_mesh`: 19, `nimble_port`: 32, `nimble_services`: 18, `nimble_store_util`: 3) | **`104`** | `29,469` | **`7`** | `provisioning-client.cpp` consumes `ble_hs.h`, `ble_hs_stop.h`, `ble_store.h`, `ble_svc_gap.h`, `nimble_port.h`, and `nimble_port_freertos.h` (`freertos` + `esp-idf` NPL variants added per `AUD-L1L2-001`) |
| [`shards/L2_input.json`](shards/L2_input.json) | LwIP (`lwip_upstream`: 164, `lwip_esp_apps`: 7), `http_parser` (`1`), `openthread` (`openthread_upstream`: 99, `openthread_port`: 11) | **`282`** | `66,400` | **`0`** | Embeds `metadata.openthread_s1_gating`: `SOC_IEEE802154_SUPPORTED` is `false` on `esp32`/`esp32s2`/`esp32s3` and `true` on `c5`/`c6`/`h2`/`h21`/`h4`/`s31`; `idf_esp_sntp` probe confirms `esp_netif_sntp.c` |
| [`shards/L3_input.json`](shards/L3_input.json) | MbedTLS/TF-PSA-Crypto (`mbedtls_upstream`: 18, `tf_psa_crypto`: 32, `mbedtls_port`: 43), `protobuf_c` (`1`) | **`94`** | `40,388` | **`4`** | `provisioning-security.cpp`/`.hpp`, `wifi-nvs-store.cpp`, `WifiControllerTest.cpp`, `main.cpp` consume `mbedtls/platform_util.h` (`mbedtls_platform_zeroize`), `psa/crypto.h`, `psa/crypto_types.h`, `psa/crypto_values.h`; includes `esp_psa_its.h` + `esp_psa_key_file.h` added per `AUD-L3L4-001` |
| [`shards/L4_input.json`](shards/L4_input.json) | `esp_libc` (`28`), `fatfs` (`9`), `pthread` (`1`) | **`38`** | `3,284` | **`0`** | Clean baseline for `esp_libc`/`fatfs`/`pthread` Option 1/2/3 classification |
| **Total** | **4 Shards** (`104 + 282 + 94 + 38 == 518`) | **`518`** | **`139,541`** | **`11`** | All 9 `codebase-memory-mcp` CLI probes exited with `status=ok` |
