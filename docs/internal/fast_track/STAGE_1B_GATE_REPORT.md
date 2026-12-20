# Stage 1B (`v0.3.0-stage1b`) Release Gate & Verification Report

- **Release Tag:** `v0.3.0-stage1b`
- **Plan Reference:** `docs/planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md` (`ADR-015` — Consumer Fast-Track Milestone 2: Secure OTA & LAN Discovery)
- **Framework / Toolchain:** ESP-IDF `v6.1` | `xtensa-esp32-elf-g++` `15.2.0` (`-std=gnu++26 -fno-exceptions -fno-rtti`) | `esp-clang` / `esp-clangd` `21.1.3` | `qemu-xtensa` `esp_develop_9.2.2_20260417`
- **Overall Gate Verdict:** **`PASS`** (All Automated Gates A–F, Independent `Neon (High)` Arbiter & Leg-4 Audits + Remediation Pass, QEMU `esp32` `272/272`, QEMU `esp32s3` `176/176` pre-GDMA-limit, and Physical Classic `esp32` S0 HIL on `<serial-port>` `272/272` passed with `0` failures).

---

## 1. Delivered Components & Verification Tier Matrix (`ADR-008`, `ADR-009`)

> **Honest 3-Tier Verification Discipline:** Physical HIL is executed on classic `esp32` (`S0`) only. `esp32s2` is `Compile-verified [S1]`; `esp32s3` is `QEMU-verified` + `Compile-verified [S1]` (physical S1 hardware parity is never claimed without `HIL-verified [S1]`). Multi-stage reboot tests (`UM-001` S2–S4 deferred; `UM-002..UM-018` requiring `pytest-embedded` reset orchestration) are explicitly documented as deferred rather than claimed HIL-verified across resets.

| Component | Wave / Tier | Tier-B Docs | Audit / Leg-4 Parity Status | S0 (`esp32`) | S1 (`esp32s2`) | S1 (`esp32s3`) |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| `idf_cpp_core` | Phase 1 | `docs/api/core.md` | `PASS` (Phase 1) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_event` (Seam #2) | Stage 1A | `docs/api/event.md` | `PASS` (Stage 1A) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_timer` | Stage 1A | `docs/api/timer.md` | `PASS` (Stage 1A) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_nimble` | Stage 1A | `docs/api/nimble.md` | `PASS` (Stage 1A) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` (`SOC_BT_SUPPORTED=0`) | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_prov` | Stage 1A | `docs/api/prov.md` | `PASS` (Stage 1A) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` (`SOC_BT_SUPPORTED=0`) | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_sec` (`C10A`, Seam #5, Polyfill #6) | **1B.1 / Tier 1** | `docs/api/sec.md` | `PASS` (`sec_arbiter.md` + `wave1b1_sec_tls_leg4_reaudit.md`, `12/12` + `AUD-REAUDIT-001` fixed) | `HIL-verified [S0]` (HW PSA AES/SHA/MPI/RSA/ECP/CMAC/HMAC/GCM) + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` (`TC-001..112`) + `Compile-verified [S1]` |
| `idf_cpp_tls` (`C10B`, Seam #5) | **1B.1 / Tier 1** | `docs/api/tls.md` | `PASS` (`tls_arbiter.md` + `wave1b1_sec_tls_leg4_reaudit.md`, `8/8` fixed) | `HIL-verified [S0]` (loopback `CrtBundle`, `GlobalCaStore` UAF guard, `TlsClientSession`/`TlsServerSession`) + `QEMU-verified` | `Compile-verified [S1]` | `Compile-verified [S1]` |
| `idf_cpp_partition` (`C09`, Seam #4) | **1B.2 / Tier 2** | `docs/api/partition.md` | `PASS` (Tier-2 Red-Team `AUD-001..007` fixed) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `Compile-verified [S1]` |
| `idf_cpp_http` (Complete: `HttpsServer`, `HttpClient`, `Transport*`) | **1B.2 / Tier 2** | `docs/api/http.md` | `PASS` (`wave1b2_http_s1b_leg4_parity_audit.md`, `3/3` P1 + `3/3` P2 remediated & re-verified) | `HIL-verified [S0]` (`TC-001..013` incl. `TC-010`, `UT-001..010`, `HttpsServer` SSL+Insecure loopback) + `QEMU-verified` | `Compile-verified [S1]` | `QEMU-verified` + `Compile-verified [S1]` |
| `idf_cpp_ota` (`C09`+`C13`) | **1B.2 / Tier 1** | `docs/api/ota.md` | `PASS` (`ota_arbiter.md` + `wave1b2_ota_leg4_parity_audit.md`, `1/1` P0 + `4/4` P1 + `3/3` P2 remediated & re-verified) | `HIL-verified [S0]` (dual-OTA `ota_0`/`ota_1`, Push-OTA pre-erase rejection, staged copy-back, corruption & rollback guards) + `QEMU-verified` | `Compile-verified [S1]` | `Compile-verified [S1]` |
| `idf_cpp_ip` (`C12`, Seam #3) | **1B.3 / Tier 2** | `docs/api/ip.md` | `PASS` (Tier-2 Red-Team `AUD-001..003` + GCC 15.2.0 Xtensa `-Os` parse fix) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `Compile-verified [S1]` |
| `idf_cpp_mdns` (`C13`, `espressif/mdns ^1.15.1`) | **1B.3 / Tier 2** | `docs/api/mdns.md` | `PASS` (Tier-2 Red-Team `AUD-001..005` + `port == 0` guard) | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `Compile-verified [S1]` |
| `idf_cpp` (Umbrella `idf_cpp/idf_cpp.hpp`) | **1B.4** | — | — | `HIL-verified [S0]` + `QEMU-verified` | `Compile-verified [S1]` | `Compile-verified [S1]` |

---

## 2. Automated Gate Summary (`verify_fast_track_gates.py --stage 1B --check-elf --size-report`)

Structured telemetry archived in [`docs/fast_track/stage1b_gate_telemetry.json`](stage1b_gate_telemetry.json).

| Gate | Description | Result | Evidence |
| :--- | :--- | :---: | :--- |
| **Gate A** | Isolated `%TEMP%` S0+S1 GCC 15.2.0 (`-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror`) | **PASS** | `esp32`: `66/66` headers (`0` err/`0` warn); `esp32s2` (`SOC_BT_SUPPORTED=0`): `66/66`; `esp32s3` (`SOC_BT_SUPPORTED=1`): `66/66` |
| **Gate B** | Two-Layer Charter Lint (`tools/lint_charter.py`) | **PASS** | `--profile repo --check-elf`: `PASS` (`395.78 s`, `clang-tidy 21.1.3` + ELF/IRAM checks); `--profile consumer`: `PASS` (`227.44 s`) |
| **Gate C** | `esp-clangd 21.1.3` Strict IWYU Check | **PASS** | `esp32`, `esp32s2`, `esp32s3` umbrella (`71` headers): **`0` errors, `0` warnings** on all 3 targets |
| **Gate D** | `strip_hpp_bodies.py` Clean-Room Round-Trip | **PASS** | `--self-test` PASS (`236 ms`); `71` headers stripped, tokenized, and verified idempotent |
| **Gate E** | `xtensa-esp32-elf-nm` Dead-Strip Proof (`0` `network_prov_mgr_*`) | **PASS** | `build/esp-idf-cpp.elf` (`11,698` symbols): **`0` `network_prov_mgr_*`** (`308 ms`) |
| **Gate F** | `idf.py size-components` Flash & IRAM Delta Report | **PASS** | See Section 3 below |

### Key Stage 1B Isolation Invariants Verified
- **`AUD-L3L4-002` (`idf_cpp_sec`):** **`0`** `mbedtls_psa_crypto_free()` calls across all 9 headers and 6 sources (`ensure_psa_initialized()` is strictly non-destructive and idempotent).
- **`AUD-L3L4-003` (`idf_cpp_tls`):** **`0`** leaked `mbedtls_*`, `esp_tls*.h`, `esp_crt_bundle.h`, or `esp_app_format.h` headers/symbols in `components/idf_cpp_tls/include/`.
- **Registry Dependency Hygiene:** `espressif/mdns: "^1.15.1"` lives exclusively in `components/idf_cpp_mdns/idf_component.yml`, and `espressif/network_provisioning: "^1.4.0"` lives exclusively in `components/idf_cpp_prov/idf_component.yml`; umbrella `idf_cpp/idf_cpp.hpp` guards optional registry components with `__has_include(...)`.
- **`OTA-AUD-001` (`idf_cpp_ota`):** `validate_staging()` checks O(1) physical slot/range overlap `(flash_chip, address, size)` against `esp_ota_get_running_partition()` rather than `esp_partition_check_identity()` (SHA-256 content compare), preventing false-positive `partition_conflict` on passive OTA slots carrying identical firmware images and avoiding redundant full-flash hashing.

---

## 3. Flash & IRAM Size Breakdown (`esp32` Unified Stage 1B Verification Harness)

- **Partition Layout (`partitions_stage1b.csv`):** 4 MB Flash, dual `1728K` OTA slots (`ota_0` @ `0x20000`, `ota_1` @ `0x1d0000`) + `otadata` (`0xf000`) + ~512 KB unused tail flash (`0x380000`) for non-destructive `ExternalPartition` OTA tests.
- **Linked Test Image (`build/esp-idf-cpp.bin`):** `1,566,624 B` (`0x17e7a0`, `11%` free in `1728K` `ota_0` slot; `idf.py size` total `1,566,482 B` = `993,830 B` Flash code + `503,520 B` Flash data + `47,971 B` IRAM + `39,793 B` DRAM).
- **Delta vs Stage 1A Harness Baseline (`974,118 B` total, `45,627 B` IRAM, `27,441 B` DRAM):**
  - `total_image_bytes`: `+592,364 B` (includes `libmain.a` growth `+209,757 B` across 167 new Stage 1B Unity tests + `espressif/mdns`, `esp_http_client`, `tcp_transport`, `esp_https_server`, `esp_https_ota`, `app_update`, `esp-tls`, MbedTLS/PSA suites)
  - `used_iram_bytes`: `+2,344 B` (entirely from ESP-IDF C crypto/flash drivers; **`+0 B` IRAM from all 7 Stage 1B `idf_cpp_*` C++26 libraries!**)
  - `used_dram_bytes`: `+12,352 B` (LwIP `CONFIG_LWIP_MAX_SOCKETS=16`, `espressif/mdns`, test harness fixtures; only `+678 B` DRAM from Stage 1B `idf_cpp_*` wrappers)
- **Delta vs Phase 1 Core-Only Harness Baseline (`esp32`):**
  - `total_image_bytes`: `+1,074,464 B` | `used_iram_bytes`: `+8,920 B` | `used_dram_bytes`: `+19,612 B` | `flash_code_bytes`: `+736,736 B` | `flash_rodata_bytes`: `+318,228 B`

### Per-Archive Contributions (`esp_idf_size --archives --format csv build/esp-idf-cpp.map`)

| Archive | Stage | Total (B) | Flash Code (B) | Flash Data (B) | IRAM (B) | DRAM (B) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| `libidf_cpp_core.a` | Phase 1 | 803 | 795 | 8 | 0 | 0 |
| `libidf_cpp_timer.a` | 1A | 1,858 | 1,858 | 0 | 0 | 0 |
| `libidf_cpp_event.a` | 1A | 2,296 | 2,091 | 0 | 201 | 4 |
| `libidf_cpp_nimble.a` | 1A | 5,222 | 4,374 | 848 | 0 | 0 |
| `libidf_cpp_prov.a` | 1A | 14,349 | 12,616 | 1,733 | 0 | 0 |
| `libidf_cpp_http.a` *(Stage 1A + 1B Complete)* | 1A+1B | 16,710 | 16,390 | 208 | 0 | 112 |
| `libidf_cpp_sec.a` | **1B.1** | 10,046 | 9,946 | 0 | 0 | 100 |
| `libidf_cpp_tls.a` | **1B.1** | 12,263 | 11,946 | 217 | 0 | 100 |
| `libidf_cpp_partition.a` | **1B.2** | 1,864 | 1,864 | 0 | 0 | 0 |
| `libidf_cpp_ota.a` | **1B.2** | 12,707 | 12,419 | 192 | 0 | 96 |
| `libidf_cpp_ip.a` | **1B.3** | 13 | 13 | 0 | 0 | 0 |
| `libidf_cpp_mdns.a` | **1B.3** | 11,340 | 10,958 | 0 | 0 | 382 |
| **All 12 `idf_cpp_*` Libraries Combined** | **All** | **89,471** | **85,270** | **3,206** | **201** | **794** |
| **Stage 1B Wrapper Delta vs Stage 1A (`28,487 B`)** | **1B Δ** | **+60,984** | **+59,689** | **+617** | **+0** | **+678** |
| `libespressif__mdns.a` (ESP-IDF Registry C) | 1B.3 | 46,902 | 41,722 | 1,653 | 0 | 3,527 |
| `libespressif__network_provisioning.a` (`0` `network_prov_mgr_*`) | 1A | 12,599 | 4,235 | 8,364 | 0 | 0 |
| `libesp_http_server.a` + `libesp_https_server.a` (ESP-IDF C) | 1A+1B | 12,867 | 12,275 | 592 | 0 | 0 |
| `libesp_http_client.a` + `libtcp_transport.a` (ESP-IDF C) | 1B.2 | 20,405 | 19,857 | 548 | 0 | 0 |
| `libesp-tls.a` + `libapp_update.a` + `libesp_https_ota.a` + `libesp_partition.a` | 1B.1–1B.2 | 18,160 | 17,637 | 499 | 0 | 24 |
| `libmain.a` (272 mirrored Unity tests) | All | 375,132 | 253,658 | 108,976 | 378 | 12,100 |

> **Consumer Headroom Check:** All 7 Stage 1B C++26 wrapper components combined add only **59.6 KB Flash**, **0 B IRAM**, and **678 B DRAM** — and `idf_cpp_ip` adds only **13 B** (`constexpr` IPv4/IPv6 parse & format).

---

## 4. QEMU & Physical Classic ESP32 S0 HIL (`<serial-port>`) Results

| Run | Target / Config | Result | Details |
| :--- | :--- | :---: | :--- |
| **QEMU `esp32`** | Unified Stage 1A+1B (`partitions_stage1b.csv`, `open_eth`, `ROLLBACK=y`, `CUSTOM_TRANSPORT=y`) | **PASS** | **`272 Tests, 0 Failures, 31 Ignored` (`OK`)** — covers `core`, `event`, `timer`, `http` (1A+1B incl. `TC-010`, `UT-001..010`, `HttpsServer` SSL+Insecure loopback), `nimble`, `prov`, `sec` (`88` `TEST_CASE`s), `tls` (loopback `CrtBundle`, `GlobalCaStore` UAF guard), `partition`, `ota` (dual-OTA, Push-OTA loopback, staged copy-back, `OTA-AUD-001` identical-SHA regression, rollback guards), `ip`, and `mdns` |
| **QEMU `esp32s3`** | Isolated `%TEMP%` `esp32s3` build (`0` warnings/errors, `0x184610` B, 10% free) | **PASS (partial)** | **`176 PASS, 0 Failures, 35 Ignored`** through `sec` `TC-112` before hitting an ESP32-S3 QEMU GDMA 1 MB flash-mmap emulator crash in `TC-113` (not a firmware bug; `TC-113` passes on `esp32` QEMU and physical `esp32` HIL) |
| **Physical S0 HIL (`<serial-port>`)** | Classic `ESP32-D0WD-V3 (rev v3.1)` (`4 MB`, `partitions_stage1b.csv`, `ota_0` @ `0x20000`) | **PASS** | **`272 Tests, 0 Failures, 31 Ignored` (`OK`, `1m 48s` incl. flash)** — real hardware PSA AES/SHA/MPI/RSA/ECP/CMAC/HMAC/GCM + real flash `ExternalPartition` OTA sequential/offset/resume/staged copy-back + dual-OTA `ota_0`/`ota_1` SHA-256 & corruption validation + loopback HTTPS/TLS/Push-OTA + `ip` + `mdns` |

> **Ignored Tests Breakdown (`31 Ignored`):** Exclusively compile-time Kconfig/hardware-feature skips (`CONFIG_SPIRAM_USE_MALLOC=n` PSRAM tests, `CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS=n` eFuse-burning DS/HMAC tests, `CONFIG_ESP_TLS_CUSTOM_STACK=n` mutually exclusive with MbedTLS, `CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_CROSS_SIGNED_VERIFY=n`, `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0/1=n`, `CONFIG_BT_ENABLED=n` runtime BLE tests already HIL-verified in Stage 1A Run #2, and `TC-034..044` cross-reference pointer from `test_sec_mirrored.cpp` to `test_tls_mirrored.cpp`). Zero skipped tests due to defects.
