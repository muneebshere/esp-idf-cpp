# 02 — Empirical ESP-IDF v6.1 Surface Audit & Effort Matrix

> **Part of the [`esp-idf-cpp` Planning & Research Archive](../../DECISIONS.md).**
> Contains all ground-truth measurements gathered directly from `${IDF_PATH}` (git tag `v6.1`) and the quantitative/qualitative effort matrices across Layer C scopes and cumulative SoC levels.

---

## 1. Local ESP-IDF v6.1 Baseline Measurements

Because the complete ESP-IDF v6.1 tree is installed locally (`${IDF_PATH}`), zero web scraping was needed for in-tree API discovery:

| Metric | Measured Value | Key Finding |
| :--- | :--- | :--- |
| **Total Components** | **146** directories in `components/` | Encompasses first-party drivers, system/HAL/SOC internals, bundled third-party stacks, and test utilities. |
| **Doxyfile Input Headers** | **447** unique entries across `Doxyfile` (356) + 13 `Doxyfile_esp32*` target files: **436 concrete paths** (**129,372 LOC**, **5,641.1 KB**) + **11 `$(IDF_TARGET)` templates** across **110 components** | Covers all 13 targets (`esp32`, `s2`, `s3`, `c2`, `c3`, `c5`, `c6`, `c61`, `h2`, `h21`, `h4`, `p4`, `s31`); e.g., `Doxyfile_esp32p4` adds 55 headers, `Doxyfile_esp32s31` adds 31, `Doxyfile_esp32c5` adds 24. |
| **API Reference `.rst` Docs** | **235** files in `docs/en/api-reference/` (**45,571 LOC**, **2,637.7 KB**): `system` (92, incl. 52 generated eFuse/PM SoC tables), `peripherals` (65), `bluetooth` (29), `storage` (16), `protocols` (13), `network` (12), `provisioning` (3), plus 5 root files (`api-conventions.rst`, `error-codes.rst`, `kconfig-reference.rst`, `index.rst`, `template.rst`) | Crucial source for ISR safety, DMA/cache, concurrency, and lifetime contracts not visible in C declarations. |
| **API Guides `.rst` Docs** | **111** files in `docs/en/api-guides/` (incl. `cplusplus.rst`) | Defines ESP-IDF C++26 defaults, Flash vtable limits, `<iostream>` bloat, and designated-initializer caveats. |
| **Public Include Gap (Critical Discovery)** | **836** `.h`/`.hpp` files under `components/*/include`: **295** in `Doxyfile*`, **541** not in `Doxyfile*` (**141** `private`/`esp_private`, **184** HAL/SOC/ROM, **216 other non-HAL, non-private public headers**) | Relying on `docs/en/api-reference` or `Doxyfile*` alone would silently miss **216** compiler-exposed public headers (e.g., `esp_driver_usb_serial_jtag`, `esp_hid`, `tcp_transport`, `esp_blockdev_util`, `esp_trace`, `espcoredump`, `esp_common` extras, `esp_hw_support` extras). |
| **Non-Doxyfile Components** | **36** total (`11` HAL/SOC/ROM + `25` other: `bootloader`, `cmock`, `cxx`, `driver` legacy, `esp_asrc_adapter`, `esp_blockdev_util`, `esp_driver_usb_serial_jtag`, `esp_gdbstub`, `esp_hid`, `esp_libc`, `esp_netif_stack`, `esp_stdio`, `esp_trace`, `esp_usb_cdc_rom_console`, `espcoredump`, `esptool_py`, `http_parser`, `linux`, `partition_table`, `protobuf-c`, `riscv`, `rt`, `tcp_transport`, `unity`, `xtensa`) | Must be explicitly classified as Layer B, Layer C, or Excluded-with-Rationale in Phase 0. |
| **Registry-Extracted Stubs** | `mqtt` (`espressif/mqtt`), `mdns` (`espressif/mdns`), `modbus`, `asio`, `network_provisioning` | Moved out of core ESP-IDF in v6.0+; handled via the Registry Integration Annex in Chunk `C13`. |

### Extreme Size Skew Across Doxyfile Headers
A single naive split by the 7 `api-reference/` folders would severely overload context windows:
- **`bt`:** 81 files / **47,364 LOC (36.6% of all Doxyfile LOC)**
  - Internal BT split: `bt/controller+common` (16 `.h`, 7,655 LOC), `bt/bluedroid/api` (27 `.h`, 16,758 LOC), `bt/esp_ble_mesh/api` (14 `.h`, 10,386 LOC), `bt/nimble/host` (27 `.h`, 10,558 LOC), `bt/nimble/services` (18 `.h`, 1,406 LOC), `bt/nimble/port` (26 `.h`, 6,283 LOC).
- **`freertos`:** 8 files / **10,109 LOC (7.8%)**
- **`esp_wifi`:** 15 files / **8,185 LOC (6.3%)**
- Next largest: `esp_hw_support` (2,915 LOC), `esp_eth` (2,394 LOC), `esp_driver_i2s` (2,283 LOC), `ulp` (2,226 LOC), `esp_netif` (2,025 LOC), `esp_http_server` (1,929 LOC), `esp_driver_isp` (1,856 LOC), `esp-tls` (1,683 LOC), `esp_driver_touch_sens` (1,548 LOC), `esp_driver_gpio` (1,501 LOC).

---

## 2. Official ESP-IDF v6.1 Test Suite Inventory (`components/*/test_apps`)

- **Components with `test_apps/`:** **98** of 146 components
- **Total test source files (`.c`/`.cpp`):** **709**
- **Total Unity `TEST_CASE(...)` blocks:** **2,157**
- **Total `pytest_*.py` HIL/QEMU orchestration scripts:** **161**

Top components by `TEST_CASE` count:
`mbedtls` (128), `esp_hw_support` (110), `freertos` (106), `pthread` (93), `fatfs` (85), `spi_flash` (65), `esp_libc` (61), `esp_event` (59), `esp_tee` (59), `esp_system` (55), `heap` (55), `vfs` (50), `ulp` (49), `efuse` (43), `esp_security` (43), `driver` (41), `esp_driver_spi` (40), `esp_lcd` (39), `esp_driver_mcpwm` (39), `esp_driver_gpio` (36), `esp_driver_dma` (35), `esp_timer` (35), `esp_driver_sdmmc` (35), `cxx` (34), `protocomm` (29), `wpa_supplicant` (29), `esp_driver_uart` (29), `esp_driver_ledc` (27), `esp_hal_security` (27), `esp_driver_i2s` (26).

---

## 3. Cumulative SoC Levels & Empirical Capability Deltas

### Cumulative SoC Levels Defined
- **S0 (`esp32`):** Classic Xtensa LX6 dual-core (Wi-Fi 4, BT 4.2 Classic+BLE, DAC, EMAC, SDMMC, ULP-FSM).
- **S1 (`S0 + esp32s2, esp32s3`):** Xtensa S-series (adds USB-OTG/Serial-JTAG, GDMA/Async Memcpy, Dedicated GPIO, Temp Sensor, HMAC/DS/Security, RGB LCD, RISC-V ULP, BLE 5.0, Touch v2, Cache Writeback/PSRAM XIP).
- **S2 (`S1 + esp32c2, esp32c3`):** Mainstream RISC-V (`riscv` arch, ECC, Assist Debug, XT_WDT).
- **S3 (`S2 + esp32c5, esp32c6, esp32c61, esp32h2, esp32h21, esp32h4`):** Wi-Fi 6 HE/5 GHz, 802.15.4/OpenThread, ETM, PARLIO, LP-Core, ESP-TEE/APM, ECDSA/KeyMgr/HUK, Analog Comparator, BitScrambler, TWAI-FD, BLE Audio/ISO/CTE, CLIC/PLIC, Touch v3, ASRC.
- **S4 (`S3 + esp32p4, esp32s31`):** All 13 ESP-IDF v6.1 SoCs (MIPI-CSI Camera, 17-header ISP, MIPI-DSI LCD, HW JPEG, 2D PPA, H.264, I3C Master, CORDIC, LP-I2S/VAD/SPI, On-Chip LDO, 2D/AXI-GDMA, EMAC IEEE 1588v2 PTP, SDMMC UHS-I).

### Measured Cumulative Doxyfile & `SOC_*_SUPPORTED` Growth
| Level | Doxyfile Headers (Delta) | Doxyfile Header LOC (Delta) | `SOC_*_SUPPORTED` Caps (Delta) |
| :--- | :--- | :--- | :--- |
| **S0** (`esp32`) | **367** (+367) | **116,252** (+116,252) | **66** (+66) |
| **S1** (`+s2, s3`) | **387** (+20) | **120,942** (+4,690) | **98** (+32) |
| **S2** (`+c2, c3`) | **400** (+13) | **123,206** (+2,264) | **102** (+4) |
| **S3** (`+c5/6/61, h2/21/4`) | **463** (+63) | **136,496** (+13,290) | **147** (+45) |
| **S4** (`+p4, s31`) | **514** (+51) | **146,231** (+9,735) | **190** (+43) |

*(Note: Comparing `Doxyfile_esp32*` + `soc_caps.h` across all 13 targets showed **75 public headers** and **124 `SOC_*_SUPPORTED` flags** absent on classic `esp32`, while classic `esp32` uniquely retains capabilities missing on most newer chips such as `SOC_BT_CLASSIC_SUPPORTED` [only `esp32`, `esp32s31`], `SOC_DAC_SUPPORTED` [only `esp32`, `esp32s2`], and `SOC_ULP_FSM_SUPPORTED` [only `esp32`, `s2`, `s3`]. Additionally, within base `Doxyfile`, several chip-gated component headers are `#if SOC_*_SUPPORTED`-disabled on `esp32`: 15 S1-gated headers [2,048 LOC], 17 S3-gated headers [3,484 LOC], and 10 S4-gated headers [1,405 LOC].)*

### Measured Layer C Bundled Third-Party Surfaces
| Component Area | Public `.h` Files | Header LOC | `test_apps` `TEST_CASE`s |
| :--- | :---: | :---: | :---: |
| `nimble` host (`bt/host/nimble`) | 27 | 10,558 | 7 (`bt`) |
| `nimble` ESP port (`porting/nimble/include`) | 26 | 6,283 | (incl. above) |
| `lwip` upstream (`lwip/src/include`) | 164 | 30,594 | 0 |
| `lwip` ESP apps (`lwip/include`) | 7 | 1,007 | 0 |
| `mbedtls` upstream (`mbedtls/include`) | 18 | 11,054 | 128 (`mbedtls`) |
| `mbedtls` TF-PSA-Crypto (`tf-psa-crypto/include`) | 32 | 21,148 | (incl. above) |
| `mbedtls` ESP port (`port/include`) | 20 | 4,928 | (incl. above) |
| `openthread` upstream | 99 | 33,066 | 0 |
| `openthread` ESP port | 11 | 1,371 | 0 |
| `fatfs` (upstream + VFS) | 10 | 1,849 | 85 (+ 22 `spiffs`, 50 `vfs`) |
| `protobuf-c` | 1 | 1,110 | 0 |
| `http_parser` | 1 | 362 | 0 |
| `pthread` (ESP port) | 1 | 95 | 93 |
| `esp_libc` (`platform_include`) | 28 | 1,484 | 61 |

---

## 4. Effort / Work-Required Matrix: Layer C Scope × Cumulative SoC Level

*(Estimates below reflect full Strategy D execution including audited design + C++26 implementation + Contract-Anchored 3-Leg mirrored Unity test suites; Design-Only takes ~35–40% of full Impl+Test totals.)*

### Table 2A — Quantitative Work-Required Matrix

| Cumulative SoC Level | **Option 3** *(First-Party `esp_*` + FreeRTOS Only)* | **Option 1** *(Option 3 + Third-Party Port/Boundary Facades + Registry Annex)* | **Option 2** *(Option 1 + Full Native Wrapping of All Bundled 3rd-Party Stacks)* |
| :--- | :--- | :--- | :--- |
| **S0**<br>`esp32` | • **~455 hdrs / ~118K LOC**<br>• **~1,550 `TEST_CASE`s**<br>• 15 chunks / ~28 components<br>• ~95 agents (Design: ~44)<br>• **1.00× baseline** *(Design ~3–4h; Full ~14–18h)* | • **~500 hdrs / ~126K LOC** *(+7%)*<br>• **~1,670 `TEST_CASE`s**<br>• 15 chunks / ~32 components<br>• ~105 agents (Design: ~48)<br>• **~1.12×** *(Design ~3.5–4.5h; Full ~16–20h)* | • **~796 hdrs / ~206K LOC** *(+75%)*<br>• **~1,990 `TEST_CASE`s**<br>• 21 chunks / ~39 components<br>• ~148 agents (Design: ~66)<br>• **~1.75×** *(Design ~5.5–7h; Full ~26–34h)* |
| **S1** *(Approved — ADR-008)*<br>S0 + `s2`, `s3` | • **~490 hdrs / ~125K LOC**<br>• **~1,641 `TEST_CASE`s**<br>• 16 chunks / ~33 components<br>• ~103 agents (Design: ~47)<br>• **~1.08×** *(Design ~3.5–4.5h; Full ~15–20h)* | • **~535 hdrs / ~133K LOC**<br>• **~1,761 `TEST_CASE`s**<br>• 16 chunks / ~37 components<br>• ~113 agents (Design: ~51)<br>• **~1.20×** *(Design ~4–5h; Full ~17–22h)* | • **~831 hdrs / ~213K LOC**<br>• **~2,081 `TEST_CASE`s**<br>• 22 chunks / ~44 components<br>• ~156 agents (Design: ~69)<br>• **~1.83×** *(Design ~6–7.5h; Full ~27–36h)* |
| **S2**<br>S1 + `c2`, `c3` | • **~503 hdrs / ~127K LOC**<br>• **~1,645 `TEST_CASE`s**<br>• 16 chunks / ~34 components<br>• ~105 agents (Design: ~48)<br>• **~1.10×** *(Design ~3.5–4.5h; Full ~16–20h)* | • **~548 hdrs / ~135K LOC**<br>• **~1,765 `TEST_CASE`s**<br>• 16 chunks / ~38 components<br>• ~115 agents (Design: ~52)<br>• **~1.22×** *(Design ~4–5h; Full ~18–22h)* | • **~844 hdrs / ~215K LOC**<br>• **~2,085 `TEST_CASE`s**<br>• 22 chunks / ~45 components<br>• ~158 agents (Design: ~70)<br>• **~1.85×** *(Design ~6–7.5h; Full ~28–36h)* |
| **S3**<br>S2 + `c5/6/61`, `h2/21/4` | • **~583 hdrs / ~144K LOC**<br>• **~1,745 `TEST_CASE`s**<br>• 17 chunks / ~41 components<br>• ~120 agents (Design: ~54)<br>• **~1.28×** *(Design ~4.5–5.5h; Full ~19–24h)* | • **~639 hdrs / ~154K LOC**<br>• **~1,875 `TEST_CASE`s**<br>• 18 chunks / ~46 components<br>• ~132 agents (Design: ~58)<br>• **~1.42×** *(Design ~5–6h; Full ~21–27h)* | • **~1,034 hdrs / ~267K LOC** *(+126%)*<br>• **~2,225 `TEST_CASE`s**<br>• 25 chunks / ~54 components<br>• ~184 agents (Design: ~80)<br>• **~2.25×** *(Design ~7.5–9.5h; Full ~34–44h)* |
| **S4 (All 13)**<br>S3 + `p4`, `s31` | • **~644 hdrs / ~155K LOC**<br>• **~1,806 `TEST_CASE`s**<br>• 18 chunks / ~47 components<br>• ~130 agents (Design: ~57)<br>• **~1.40×** *(Design ~5–6h; Full ~21–27h)* | • **~700 hdrs / ~165K LOC**<br>• **~1,936 `TEST_CASE`s**<br>• 18 chunks / ~52 components<br>• ~142 agents (Design: ~62)<br>• **~1.55×** *(Design ~5.5–6.5h; Full ~23–30h)* | • **~1,095 hdrs / ~278K LOC** *(+136%)*<br>• **~2,286 `TEST_CASE`s**<br>• 26 chunks / ~60 components<br>• ~196 agents (Design: ~84)<br>• **~2.40×** *(Design ~8–10h; Full ~37–48h)* |

**Crucial Decision Insight:** `S4 + Option 1` (~1.55×) was smaller than `S0 + Option 2` (~1.75×), while `Option 1` adds only ~12–15% over `Option 3` compared to +55–85% for `Option 2`. Combining **`S1 + Option 1` (plus cherry-picked micro-items & bounded PSA)** gives high real-world leverage at ~1.25× baseline.

---

### Table 2B — Comprehensive Qualitative Extra-Work Breakdown

#### Axis 1: Cumulative SoC Deltas (`S0` → `S4`)
- **S0 (Baseline):** Core (`esp_common`, `esp_system`, `log`, `efuse`, `console`, `esp_stdio`, `esp_app_format`, `esp_bootloader_format`), Concurrency (`freertos`, `esp_event`, `esp_timer`, `esp_ringbuf`, `rt`, IPC/shared-stack), Memory (`heap`, `esp_mm`, `esp_psram`), Power/Diag (`esp_pm`, `sleep`, `clk_tree`, `intr_alloc`, `wdt`, `ulp_fsm`, `app_trace`, `esp_trace`, `espcoredump`, `perfmon`, `esp_gdbstub`, `esp_coex`), Peripherals (`gpio`, `adc` oneshot/cont, `dac`, `touch_sens` v1, `sdm`, `uart`, `i2c`, `spi`, `twai`, `gptimer`, `ledc`, `mcpwm`, `pcnt`, `rmt`, `i2s`, `esp_lcd` SPI/I80/I2C), Storage (`spi_flash`, `esp_partition`, `esp_blockdev`/`util`, `sdmmc`/`sdspi`/`sdio`/`sd_intf`, `nvs_flash`, `nvs_sec_provider`, `wear_levelling`, `vfs`, `spiffs`, `app_update`), Security (`esp-tls`, `bootloader_support` secure-boot/flash-enc, RNG), Net/Proto (`esp_wifi` Wi-Fi 4/Mesh/ESP-NOW/NAN/DPP/SmartConfig, `wpa_supplicant`, `esp_phy`, `esp_eth` EMAC, `esp_netif`, `esp_http_client`, `esp_http_server`, `esp_https_server`, `esp_https_ota`, `esp_local_ctrl`, `protocomm`, `tcp_transport`), BT (`bt` controller/VHCI, Bluedroid Classic + BLE 4.2 + BluFi + BLE-Mesh, `esp_hid`), C++/Test (`cxx`, `linux`, `unity`, `cmock`) + all 7 cross-chip polyfills.
- **+ S1 (`esp32s2`, `esp32s3`):** `esp_driver_usb_serial_jtag` (3 hdrs, 6 tests), `esp_driver_tsens` (2 hdrs, 7 tests), `esp_driver_dma` GDMA + `esp_async_memcpy`/`esp_async_crc` (4 hdrs, 35 tests), `dedic_gpio.h`, `uhci.h`, `esp_lcd_panel_rgb.h`, Touch v2, `esp_hmac.h`, `esp_ds.h`, `esp_security` (8 hdrs, 43 tests), XTS-AES Flash Enc, `SOC_MEMPROT`, `ulp_riscv` (4 hdrs), BLE 5.0 (`s3`), ADC calib/arbiter/monitor/IIR, Cache Writeback / SPIRAM XIP, SIMD (`s3`), USB-OTG/DFU hooks, Xtensa LX7 compile verification. *(Active scope per ADR-008.)*
- **+ S2 (`esp32c2`, `esp32c3`) *(Deferred)*:** `riscv` arch/CSR/memprot & `riscv32-esp-elf-g++` build verification, HW ECC, Assist Debug, `XT_WDT`, BLE 5.0 privacy/periodic adv.
- **+ S3 (`esp32c5/6/61`, `h2/21/4`) *(Deferred)*:** Wi-Fi 6 HE/5 GHz, `ieee802154`, `openthread`, BLE Audio/ISO/CTE, `esp_driver_parlio`, `esp_etm.h` + 6 peripheral ETM adapters, `esp_driver_ana_cmpr`, `esp_driver_bitscrambler`, `esp_asrc_adapter`, `TWAI-FD`, `LEDC` gamma fade, Touch v3, `esp_tee` (17 hdrs, 59 tests), `SOC_APM`, `esp_ecdsa.h`, `esp_key_mgr.h`, `HUK`, DPA protection, `ulp_lp_core` (14 hdrs), PMU/PAU, CLIC/PLIC nested interrupts.
- **+ S4 (`esp32p4`, `esp32s31`) *(Deferred)*:** `esp_driver_cam` (CSI/ISP-DVP), `esp_driver_isp` (17 hdrs), `esp_lcd_mipi_dsi.h`, `esp_driver_jpeg`, `esp_driver_ppa`, H.264, `esp_driver_i3c`, `esp_driver_cordic` (20 tests), DMA2D/AXI-GDMA/DW-GDMA, EMAC IEEE 1588v2 PTP, SDMMC UHS-I, `lp_i2s`/`lp_vad`/`lp_core_spi`, `esp_ldo_regulator.h`, DCDC, LP-ADC, Diff-ADC (`s31`), `SOC_WIRELESS_HOST` (`p4`).

#### Axis 2: Layer C Scope Deltas
- **Option 1 (+~12–15% over Opt 3):** MbedTLS/PSA ESP boundary (`PsaKeyHandle`, `ZeroizedArray`/`Vector`, `CrtBundle`, opaque HW keys), NimBLE port/lifecycle (`HostSession`), LwIP ESP extensions (`Ipv4Address`/`Ipv6Address`, `Sntp`, `IcmpPing`, `UniqueFd`), `esp_vfs_fat` mount guards, `ScopedPthreadConfig`, OpenThread ESP port *(S3+)*, and Registry Annex (`network_provisioning` Middle Way 1, `mqtt`, `mdns`, `esp-modbus`).
- **Option 2 (+~55–85% over Opt 1):** Full native Apache NimBLE GATT/GAP/L2CAP/mbuf wrappers (45 hdrs / 12.0K LOC), full upstream LwIP PCB/`pbuf`/`netconn`/BSD stack (164 hdrs / 30.6K LOC), full MbedTLS + TF-PSA-Crypto hierarchy (50 hdrs / 32.2K LOC, 128 `TEST_CASE`s), full upstream FatFS/`protobuf-c`/`http_parser`/POSIX wrappers (37 hdrs / 4.8K LOC, ~190 tests), full upstream OpenThread *(S3+, 99 hdrs / 33.1K LOC)*.
