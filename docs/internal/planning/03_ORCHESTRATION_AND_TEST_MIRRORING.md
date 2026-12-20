# 03 — Orchestration Evolution, Seam Council & Test Mirroring

> **Part of the [`esp-idf-cpp` Planning & Research Archive](../../DECISIONS.md).**
> Records the full design evolution across Strategies A–D, the 18-chunk LOC-balanced taxonomy, Phase 4 Option 4A `/swarm`, Mode A/B/B+ tradeoffs, and the Contract-Anchored Three-Leg Test-Mirroring Method.

---

## 1. Orchestration Strategy Comparison (Strategies A–D)

Four candidate architectures were evaluated before selecting **Strategy D**:

| Dimension | Strategy A: Dual-Blind `run_workflow` | Strategy B: Hybrid + `/swarm` Councils | Strategy C: Lean Adversarial `invoke_subagent` | **Strategy D: Risk-Weighted Adaptive Hybrid *(Approved — ADR-004)*** |
| :--- | :--- | :--- | :--- | :--- |
| **Engine** | Python `run_workflow` waves | Isolated waves + `/swarm` (Phases 1 & 4) | Native `invoke_subagent` waves | Native `invoke_subagent` waves + Phase 4 `/swarm` |
| **Per-Chunk Verification** | **3 agents/chunk:** 2 orthogonal blind analysts + 1 fresh arbiter | 2 or 3 agents/chunk (strictly outside swarm) | **2 agents/chunk:** 1 author + 1 blind red-team auditor | **Tier 1 (10 chunks):** 3 agents Dual-Blind + Arbiter<br>**Tier 2 (8 chunks):** 2 agents Author + Red-Team Auditor (+ escalation rule) |
| **Cross-Domain Alignment** | Post-hoc Phase 4 synthesis | Live `/swarm` board (Phases 1 & 4) | Sequential Phase 4 synthesis | **Option 4A Bounded Seam-Only `/swarm` Council** in Phase 4 + audited Phase 1 Charter |
| **Phase 5 Global Audit** | 2 independent global auditors | 2 strictly out-of-swarm auditors | 2 independent global auditors | **2 strictly out-of-swarm global auditors** |
| **Windows `python3` PATH Pitfall** | Blocked by `WindowsApps\python3.exe` stub shadowing Python 3.14 | None (if waves use `invoke_subagent`) | None (works immediately) | **None** (runs immediately; deterministic scripts call explicit Python path) |
| **Failure / Quota Resilience** | Moderate (`parallel()` cancels sibling wave on 1 failure) | High | **Highest** (per-subagent retry without cancelling siblings) | **Highest** (per-subagent retry + checkpointed waves on disk) |

```mermaid
flowchart TD
    P0["Phase 0: Deterministic Python/Clang Manifest + 2,157 TEST_CASE Ledger\n+ Granular Option 2 Header Gate + codebase-memory-mcp Index"]
    P1["Phase 1: GCC 15.2.0 Probe + Audited C++26 Core Charter\n+ Full idf_cpp_core Implementation & Mirrored Tests"]
    subgraph P23["Phases 2–3 (Mode B+): Checkpointed Subagent Waves (S1 Scope)"]
        T1["Tier-1 Chunks (High Risk): Blind Completeness + Blind Safety\n-> Fresh Independent Arbiter -> Syntax-Checked .hpp + Leg-1 Test Ledger"]
        T2["Tier-2 Chunks (Pattern-Uniform): Author\n-> Fresh Blind Red-Team Auditor (+ Auto-Escalation to Tier 1) -> .hpp + Leg-1 Ledger"]
    end
    SW["Phase 4 (Option 4A): Bounded Seam-Only /swarm Council\n(4 Domain Leads + 1 Editor locking 6 Cross-Domain Seam Headers)"]
    GA["Phase 5: Strictly Out-of-Swarm Dual Independent Global Audit\n(1: Manifest Exhaustiveness, 2: C++26 Safety & Uniformity)"]
    IW["Prioritized Bottom-Up Impl + 3-Leg Mirrored Unity Test Waves\n(HIL S0 / Compile S1 / QEMU Verification)"]

    P0 --> P1 --> P23 --> SW --> GA --> IW
```

### Orthogonal Dual-Blind Personas (Why Two Blind Analysts Don't Share Identical Blind Spots)
For Tier-1 chunks, Analyst 1 and Analyst 2 receive distinct missions rather than cloned prompts:
- **Analyst 1 (Completeness Specialist):** Works strictly bottom-up from the Phase-0 symbol manifest and `.rst` docs to guarantee 0% missed functions, flags, error codes, or `S0`/`S1` variants.
- **Analyst 2 (C++26 Systems Architect):** Works top-down from headers to invent zero-overhead typestate, ownership, DMA/ISR-safe abstractions and spot subtle UB traps.
- **Arbiter (Fresh Context):** Reads raw headers + script coverage diff first, then synthesizes Analyst 1's completeness with Analyst 2's architectural safety.

---

## 2. LOC-Balanced 18-Chunk Semantic Taxonomy

Target chunk size: **3K–11K header LOC** (hard cap **12K LOC**, auto-split by Phase 0 if exceeded). Under **ADR-008 (Cumulative Scope S1)**, S2–S4 components inside any chunk are tagged `Deferred (S2–S4)` while `S0`/`S1` and cross-chip polyfill surfaces remain active:

| Chunk | Domain / Namespace | Key Components | Tier | S1 Status |
| :--- | :--- | :--- | :---: | :--- |
| **C01** | Core, System, Errors, Log, Console (`idf_cpp::core`, `idf_cpp::sys`) | `esp_common`, `esp_system`, `log`, `efuse`, `soc_caps`, `esp_app_format`, `esp_bootloader_format`, `esp_stdio`, `console` | 1 | Active (`S0+S1`) |
| **C02** | FreeRTOS, Events, Timers, Pthreads (`idf_cpp::rtos`, `idf_cpp::event`, `idf_cpp::timer`) | `freertos`, `esp_event`, `esp_timer`, `esp_ringbuf`, `pthread`, `rt`, IPC/shared-stack | 1 | Active (`S0+S1`) |
| **C03** | Memory, Heap, MMU, PSRAM, Cache & DMA (`idf_cpp::mem`, `idf_cpp::dma`) | `heap`, `esp_mm`, `esp_psram`, `esp_driver_dma` (S1), async memcpy/crc (S1 + S0 polyfill) | 1 | Active (`S0+S1` + Polyfill) |
| **C04** | PM, Clocks, Interrupts, Sleep, WDT, ULP & Diag (`idf_cpp::pm`, `idf_cpp::ulp`, `idf_cpp::diag`) | `esp_pm`, sleep/clk_tree/intr_alloc, `ulp` (FSM S0 + RISC-V S1), trace/coredump/perfmon/gdbstub/coex *(ETM/LDO S3/S4 deferred, GPIO-matrix SignalRoute polyfill active)* | 1 | Active (`S0+S1` + Polyfill) |
| **C05** | GPIO, Analog & Sensors (`idf_cpp::gpio`, `idf_cpp::adc`, `idf_cpp::sens`) | `esp_driver_gpio` (+ `dedic_gpio` S1 + `PinBundle` polyfill), `esp_adc`, `esp_driver_dac`, `esp_driver_touch_sens` (v1+v2), `esp_driver_tsens` (S1), `esp_driver_sdm` (`AnalogOutput` polyfill) *(`ana_cmpr` S3 deferred)* | 2 | Active (`S0+S1` + Polyfills) |
| **C06** | Serial & Buses (`idf_cpp::uart`, `idf_cpp::i2c`, `idf_cpp::spi`, `idf_cpp::bus`) | `esp_driver_uart` (+ `uhci` S1), `esp_driver_i2c`, `esp_driver_spi`, `esp_driver_twai`, `esp_driver_usb_serial_jtag` (S1 `s3`) *(`i3c`, `bitscrambler`, `cordic` S3/S4 deferred)* | 2 | Active (`S0+S1`) |
| **C07** | Timers, PWM, Pulse & Waveforms (`idf_cpp::pwm`, `idf_cpp::rmt`, `idf_cpp::parlio`) | `esp_driver_gptimer`, `esp_driver_ledc`, `esp_driver_mcpwm`, `esp_driver_pcnt`, `esp_driver_rmt` (+ `RmtProtocolEncoder` polyfill) + `ParallelTxStream` polyfill *(HW `parlio` S3 deferred)* | 2 | Active (`S0+S1` + Polyfills) |
| **C08** | Audio & Display (`idf_cpp::media`, `idf_cpp::lcd`) | `esp_driver_i2s`, `esp_lcd` (SPI/I80/I2C S0 + RGB S1 `s3`) *(`cam`, `isp`, `jpeg`, `ppa`, `dsi`, `asrc` S3/S4 deferred)* | 2* | Active (`S0+S1`) |
| **C09** | Flash, SD/MMC, BlockDev, NVS, VFS & OTA (`idf_cpp::storage`, `idf_cpp::nvs`, `idf_cpp::vfs`) | `spi_flash`, `esp_partition`, `esp_blockdev`/`util`, `sdmmc`/`sdspi`/`sdio`/`sd_intf`, `nvs_flash`, `wear_levelling`, `vfs`, `fatfs` (Opt 1 mount guards), `spiffs`, `app_update` | 1 | Active (`S0+S1`) |
| **C10** | Security, Crypto & TLS (`idf_cpp::sec`, `idf_cpp::tls`) | `esp_security` (S1), `esp-tls`, `nvs_sec_provider`, `esp_hw_support` (DS/HMAC S1 + `MacEngine`/`Signer` polyfill), bounded PSA Crypto + Opt 1 `PsaKeyHandle`/`Zeroized*`, `bootloader_support` *(`esp_tee`/`ecdsa`/`key_mgr` S3 deferred)* | 1 | Active (`S0+S1` + Polyfill) |
| **C11** | Wi-Fi, Mesh, ESP-NOW, NAN, DPP, SmartConfig & PHY (`idf_cpp::wifi`) | `esp_wifi` (Wi-Fi 4 `S0+S1`), `wpa_supplicant` public, `esp_phy` *(`esp_wifi_he` S3 deferred)* | 1 | Active (`S0+S1`) |
| **C12** | Ethernet, Netif & LwIP Extensions (`idf_cpp::net`, `idf_cpp::eth`) | `esp_eth` (S0 EMAC + SPI eth), `esp_netif`, `esp_netif_stack`, LwIP Opt 1 + approved micro-items (RAII socket/`SockAddr`/`TcpipCoreLock`) *(`ieee802154`/`openthread` S3 deferred)* | 1 | Active (`S0+S1`) |
| **C13** | Protocols, Provisioning & Transports (`idf_cpp::http`, `idf_cpp::ota`, `idf_cpp::prov`) | `esp_http_client`, `esp_http_server`, `esp_https_server`, `esp_https_ota`, `esp_local_ctrl`, `protocomm` (+ `constexpr nu_lookup`), `tcp_transport`, `UniqueProtobufMessage`, Registry Annex (`network_provisioning`, `mqtt`, `mdns`, `modbus`) | 2* | Active (`S0+S1`) |
| **C14** | BT Common, Controller, VHCI & BluFi (`idf_cpp::bt::core`) | `bt/include/{esp32,esp32c3}` (`esp32`/`esp32s3`), `esp_bt_defs.h`, `esp_bt_main.h`, `esp_bt_device.h`, `esp_blufi_api.h` | 2 | Active (`S0+S1`) |
| **C15** | Bluedroid BLE Host (`idf_cpp::bt::ble`) | `esp_gap_ble_api.h`, `esp_gatts_api.h`, `esp_gattc_api.h`, `esp_gatt_defs.h` *(BLE Audio/ISO S3 deferred)* | 1 | Active (`S0+S1`) |
| **C16** | Bluedroid Classic BT & Profiles (`idf_cpp::bt::classic`, `idf_cpp::bt::hid`) | `esp_gap_bt_api.h`, `esp_a2dp_api.h`, `esp_avrc_api.h`, `esp_hf_*`, `esp_spp_api.h`, `esp_sdp_api.h`, `esp_l2cap_bt_api.h`, `esp_hidd`/`esp_hidh`, `esp_hid` | 2 | Active (`S0`; Classic BT S0-only) |
| **C17** | ESP-BLE-Mesh & NimBLE Integration (`idf_cpp::bt::mesh`, `idf_cpp::bt::nimble`) | `bt/esp_ble_mesh/*` + NimBLE port/lifecycle `HostSession` + `os_mbuf` RAII *(raw GATT table builder deferred)* | 1 | Active (`S0+S1`) |
| **C18** | C++ Runtime, Linux Target, Testing & Legacy Ledger (`idf_cpp::cxx`, `idf_cpp::test`) | `cxx`, `esp_libc`, `linux`, `unity`, `cmock`, `components/driver` legacy deprecation ledger | 2 | Active (`S0+S1`) |

---

## 3. Anti-Groupthink Audit & Output Contract

### Standardized 6-Part Chunk Output Schema
1. **Header & Symbol Coverage Table** (`Wrapped`, `Thin-Adapter`, `Defer-to-STD`, `Deprecated-Skip`, `SoC-Conditional`, `Deferred-S2-S4`).
2. **Domain Resource & Ownership Graph** (Mermaid + parent–child / FSM / ISR boundaries).
3. **Syntax-Verified C++26 `.hpp` Contract + Usage Snippets** (under Mode B+).
4. **Embedded Safety & Footgun Register** (IRAM/ISR, DMA alignment/lifetime, stack, C++26 designator traps).
5. **Cross-Chunk Seams & Core Primitive Requests** (input to Phase 4 `/swarm`).
6. **Multi-SoC (`S0` vs. `S1`) Delta & Verification-Tier Notes**.

### 4 Mandatory Independent Audit Rules
1. **Zero Shared Context:** Auditors spawn fresh—never forked from author context.
2. **Read-Raw-Headers-First:** Auditors inspect raw C headers & Phase-0 manifest *before* reading the draft report to avoid anchoring bias.
3. **Dual Mechanical + Semantic Gates:** Deterministic Python scripts verify 100% header/symbol accounting; LLM auditors verify UB/ISR/DMA/C++26 soundness.
4. **Closure Loop:** `CRITICAL`/`HIGH` findings force bounded remediation + independent re-verification.

---

## 4. Phase 4 Synthesis (Option 4A) & Execution Mode (Mode B+ Hybrid)

### Why Option 4A (Bounded Seam-Only `/swarm` Council) Won
- **Option 4A** convenes 4 Domain Leads (`core-rtos-lead`, `peripherals-lead`, `storage-security-lead`, `net-bt-lead`) + 1 `architecture-editor` on a shared `/swarm` board **strictly** to negotiate and lock the 6 Cross-Domain Seam Interface Headers:
  1. DMA & Cache Alignment (`C03 ↔ C06/C08/C09`)
  2. Typed Event Loop (`C02 ↔ C11/C12/C13/C15`)
  3. Netif & Socket/Transport Boundary (`C12 ↔ C11/C13`)
  4. Storage/BlockDev/Partition/VFS/NVS Composition (`C09 ↔ C18`)
  5. Security/PSA Keys/TLS (`C10 ↔ C09/C11/C13/C15`)
  6. PM Locks, Sleep & Interrupts (`C04 ↔ C05–C08`)
- Meanwhile, Phases 2–3 and the **Phase 5 Dual Global Auditors** stay strictly out-of-swarm, capturing peer design refinement where interfaces collide without introducing groupthink into auditing.

### Why Mode B+ Hybrid Beat Mode A and Mode B
- **Mode A (Vertical Wave-by-Wave)** suffers cascading rework if late chunks (`Wi-Fi`, `BT`) require changes to early `idf_cpp::event` or `idf_cpp::dma` interfaces after `.cpp` implementations and mirrored tests are already written.
- **Mode B (Pure Markdown Blueprint First)** risks "paper-architecture illusion"—designs that fail GCC 15.2.0 concepts, macro hygiene, or C++26 syntax when actually compiled.
- **Mode B+ Hybrid** combines the benefits of both: Phase 1 builds & tests `idf_cpp_core` completely; Phases 2–3 emit **compiler/clangd-checked `.hpp` public contracts** + Leg-1 test ledgers; Phase 4 `/swarm` locks all 6 seams before `.cpp` bodies or ~1,761 mirrored tests are generated; Phase 5 signs off; and prioritized waves implement + test chunk-by-chunk with zero upstream churn.

---

## 5. Evolution of the Test-Mirroring Strategy (`ADR-007`)

### The Paradox & Why Naive Three-Leg Fails
Two valid requirements seem to pull in opposite directions:
1. Mirrored C++ tests must be **faithful** to ESP-IDF's original `test_apps/` (requiring independence from the C++ implementer so tests don't paper over missing features or bugs).
2. Mirrored tests must **compile cleanly** against the implemented C++26 API.

In a naive three-leg split (Leg 1 translates C tests to fictional C++ without seeing the API; Leg 2 sees only C++ API; Leg 3 merges), Leg 1 wastes tokens inventing incompatible API names that Leg 3 must throw away and rewrite.

### Solution: The Contract-Anchored Three-Leg Method (Chunk-Synchronized)
1. **Leg 1 (Blind Test-Spec & Assertion Extractor):** Reads **only** ESP-IDF's `components/*/test_apps/*.c` (zero access to C++ design/code) → emits `Cxx_test_ledger.json` recording every `TEST_CASE` name, preconditions, stimuli, `TEST_ASSERT_*`, and leak checks.
2. **Leg 2 (Chunk Architect & Implementer):** Reads **only** public `.h` + `.rst` + Charter (**never sees `test_apps/`**, eliminating "teaching to the test") → produces public `.hpp` contracts and `.cpp` implementation bodies.
3. **Leg 3 (Independent C++26 Test Mirror Author):** Receives Leg-1 ledger + raw `test_apps/*.c` + **stripped public `.hpp` declarations only** (a deterministic script strips all inline/private bodies and implementation `.cpp` files) → writes `test_*.cpp`.
   - **Compile-Compatibility on Try #1:** Leg 3 uses the exact real C++26 signatures, namespaces, and concepts.
   - **True Independence:** Leg 3 never sees implementation logic or author rationales, so bugs cannot be rationalized away.
   - **Runtime Error → Compile-Time `static_assert(!requires{...})` Parity Rule:** When a C `TEST_CASE` passes invalid state/null args expecting `ESP_ERR_INVALID_ARG` / `ESP_ERR_INVALID_STATE` that our C++26 type system forbids at compile time (e.g., calling `.start()` on an unenabled typestate handle), Leg 3 mirrors that assertion as a compile-time `static_assert(!requires { ... })` negative test—preserving 100% behavioral equivalence.
4. **Leg 4 (Deterministic Gate + Compiler + Independent Parity Auditor):** Script asserts 100% of Leg-1 `TEST_CASE`s exist in `test_*.cpp`; `xtensa-esp32-elf-g++ -std=gnu++26` compiles implementation + tests; fresh Parity Auditor verifies semantic fidelity. Failures feed directly back to Leg 2 chunk-by-chunk (never deferred to one giant end-of-project test phase).
