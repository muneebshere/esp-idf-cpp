# `idf-cpp`

**A paradigmatically sound, zero-overhead, memory-safe C++26 multi-component library making modern C++ a first-class language for ESP-IDF v6.1+.**

> [!IMPORTANT]
> **Key Project Governance & Planning Documents**
> - **[Approved Architecture & Workflow Decisions (`docs/DECISIONS.md`)](docs/DECISIONS.md)** — Prominent master ADR ledger (`ADR-001`–`ADR-015`) governing every approved, deferred, and gated design choice.
> - **[Agent Constitution & Coding Standards (`AGENTS.md`)](AGENTS.md)** — Mandatory C++26 ABI, IRAM/ISR safety, IWYU, coordinate-derivation, Two-Tier Documentation Standard, verification-tier, and orchestration rules.
> - **[`idf_cpp::core` Self-Contained Developer Reference (`docs/api/core.md`)](docs/api/core.md)** — Self-contained user & developer documentation for `idf_cpp_core` (eliminating reliance on Espressif's docs for Core primitives).
> - **[Static Charter Lint & Two-Layer `clang-tidy` Gate (`tools/lint_charter.py`)](tools/lint_charter.py)** — Layer 1 consumer-safe ([`lint/consumer.clang-tidy`](lint/consumer.clang-tidy)) and Layer 2 repo-internal ([`.clang-tidy`](.clang-tidy)) static enforcement.
> - **[Multi-Agent Delegation Strategy & Guidelines (`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`)](docs/internal/DELEGATION_STRATEGY_AND_GUIDELINES.md)** — Antigravity tier mapping (`inherit`/`pro`/`flash`/`flash_lite` vs. `swarm`), escalation protocol, context-pollution isolation, and modular playbook architecture.
> - **[Modular Subagent Playbooks (`docs/playbooks/`)](docs/internal/playbooks/MCP_TOOLING_PLAYBOOK.md)** — Composable Level-1 instruction modules: [`MCP_TOOLING_PLAYBOOK.md`](docs/internal/playbooks/MCP_TOOLING_PLAYBOOK.md), [`ENVIRONMENT_AND_SHELL_PLAYBOOK.md`](docs/internal/playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md), [`LAYER_C_AUDIT_RUBRIC.md`](docs/internal/playbooks/LAYER_C_AUDIT_RUBRIC.md), and [`INDEPENDENT_AUDIT_PLAYBOOK.md`](docs/internal/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md).
> - **[Full Planning & Research Archive (`docs/planning/`)](docs/internal/planning/01_ORIGIN_MOTIVATIONS_AND_GOALS.md)** — Detailed record of the empirical ESP-IDF v6.1 audit (`01`–`05`), [`06_LSP_TRIAL_REPORT.md`](docs/internal/planning/06_LSP_TRIAL_REPORT.md) (Path A trial), and cold-start execution specs ([`07` Phase 0](docs/internal/planning/07_PHASE_0_EXECUTION_PLAN.md), [`08` Phase 1](docs/internal/planning/08_PHASE_1_EXECUTION_PLAN.md), [`09` Phase 2](docs/internal/planning/09_PHASE_2_EXECUTION_PLAN.md), [`10` Stage 1A/1B Fast-Track](docs/internal/planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md)).

---

## 1. Vision & Scope

`idf-cpp` grew out of real-world ESP32 firmware work in `motivating-firmware-project` (`WifiController`, `WifiOrchestrator`, `NvsWifiStore`, `NvsStore`, and provisioning over `protocomm` / `espressif/network_provisioning`) paired with a systematic review of the **entire exposed ESP-IDF v6.1 public API surface** (`${IDF_PATH}`: **146 components**, **447 Doxyfile entries**, **836 `components/*/include` headers**, **235 API Reference `.rst` files**, and **2,157 Unity `TEST_CASE`s** across 98 `test_apps/` suites).

Core engineering commitments:
- **Zero-Overhead `-fno-exceptions -fno-rtti` C++26:** Built around `std::expected<T, idf_cpp::Error>`, move-only RAII handles, compile-time typestate lifecycles, `std::span`, `std::chrono`, `zstring_view`, and C++20/26 concepts (`-std=gnu++26` under GCC 15.2.0).
- **Embedded Hardware Safety by Construction:** Eliminates Flash-vtable crashes inside IRAM-safe ISRs, DMA buffer use-after-free, null-termination bugs, out-of-order C++26 designated initializers, and parent–child driver teardown races at compile time.
- **Multi-Component Packaging:** Independent domain packages under `components/idf_cpp_<domain>/` aggregated via the `components/idf_cpp/` umbrella component (`#include "idf_cpp/<domain>/<header>.hpp"`, `namespace idf_cpp::<domain>`), ready for both standard header consumption and optional C++20 module wrappers (`IDF_CPP_EXPORT`).
- **7 Cross-Chip Unified Polyfills:** Unified abstractions bridging chip-gated peripherals (`PinBundle`, `SignalRoute`, `ParallelTxStream`, `AnalogOutput`, `AsyncMemcpy`, PSA `Signer`/`MacEngine`, `RmtProtocolEncoder`) across classic `esp32` (`S0`) and `esp32s2`/`esp32s3` (`S1`).
- **Independently Audited Implementation & Contract-Anchored 3-Leg Test Mirroring:** Every chunk pairs independent blind/red-team architectural audit with a mirrored Unity C++26 test suite matching ESP-IDF's official `test_apps/` (plus `static_assert(!requires{...})` proofs for compile-time-eliminated error states).

---

## 2. Current Repository Status & Roadmap

| Stage | Description | Status |
| :--- | :--- | :--- |
| **Stage 0** | Git init (`main`), MIT license, CMake `3.22.1` + C++26 harness, `.agents/` MCP setup, `idf_cpp_core` skeleton, `compile_commands.json` build verification, and full decision/planning persistence | **Completed** |
| **Pre-Phase 0** | Upfront LSP trial (**Path A** direct `beruang-lsp-mcp → esp-clangd` 21.1.3 verified; stock `lspmux` deferred; `ADR-011`, `ADR-013`, [`06_LSP_TRIAL_REPORT.md`](docs/internal/planning/06_LSP_TRIAL_REPORT.md)) | **Completed** |
| **Phase 0** | Completed Workstreams 0.1–0.5 ([`01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`](docs/internal/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md), [`02_SURFACE_AND_CHUNK_MANIFEST.md`](docs/internal/phase0/02_SURFACE_AND_CHUNK_MANIFEST.md), [`03_C13_REGISTRY_SEAM_ANNEX.md`](docs/internal/phase0/03_C13_REGISTRY_SEAM_ANNEX.md), [`04_LAYER_C_PER_HEADER_AUDIT.md`](docs/internal/phase0/04_LAYER_C_PER_HEADER_AUDIT.md)): triple-repo graph index, Path A concurrency lock (`clangd=1`), 100% surface/test manifest (`146` comps / `5,369` hdrs / `2,157` baseline `TEST_CASE`s, `20` balanced `<11K` chunks), QEMU `esp32`/`esp32s3` & S0/S1 GCC calibration, and independently audited **`518`-header Layer C gate** (`41` recommended for inclusion, `0` open `BLOCKER`s; Option A confirmed) | **Completed (`ADR-010` Approved)** |
| **Phase 1** | Completed Workstreams 1.1–1.5 ([`00_GCC15_CPP_PROBE_REPORT.md`](docs/internal/phase1/00_GCC15_CPP_PROBE_REPORT.md), [`01_CPP_CORE_CHARTER.md`](docs/internal/phase1/01_CPP_CORE_CHARTER.md), [`C01_core_test_ledger.json`](docs/internal/phase1/C01_core_test_ledger.json)): GCC `15.2.0` `-std=gnu++26` & IRAM probe, Neon red-team-audited & user-approved 12-Archetype Core Charter (2026-11-26), featherweight `idf_cpp_core` (`REQUIRES esp_common log soc`, `723 B` linked ELF footprint, zero `<format>`/`__cxa_*` bloat), Contract-Anchored 3-Leg mirrored Unity suite (`18` tests), `54/54` strict S0/S1 GCC (`esp32`/`esp32s2`/`esp32s3`) + `0`-warning `esp-clangd 21.1.3`, `QEMU-verified` (`esp32` `18/18` + `esp32s3` `15/15` non-vprintf), and physical `<serial-port>` `ESP32-D0WD-V3` **`18 Tests 0 Failures 0 Ignored`** | **Completed (`HIL-verified [S0]`, Charter Approved)** |
| **Stage 1A (`ADR-015`)** | **Consumer Fast-Track — Milestone 1 (Middle Way 1 Provisioning):** Link-complete vertical delivery (`idf_cpp_event`, `idf_cpp_timer`, `idf_cpp_nimble` lifecycle/buffers, `idf_cpp_http` server slice, `idf_cpp_prov` over `protocomm` + `espressif/network_provisioning ^1.4.0` BLE/SoftAP) + 3-Leg tests + ELF/Flash/IRAM gates (`v0.2.0-stage1a`) per [`10_STAGE_1A_1B_FAST_TRACK_PLAN.md`](docs/internal/planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md) | **Next Up (Active Priority)** |
| **Stage 1B (`ADR-015`)** | **Consumer Fast-Track — Milestone 2 (Secure OTA & LAN Discovery):** Link-complete vertical delivery (`idf_cpp_sec` Bounded PSA + Polyfill #6, `idf_cpp_tls`, `idf_cpp_partition`, `idf_cpp_http` HTTPS/client, `idf_cpp_ota`, `idf_cpp_ip`, `idf_cpp_mdns ^1.15.1`) + 3-Leg tests + QEMU/S0 HIL (`v0.3.0-stage1b`) | **Queued After Stage 1A** |
| **Phase 2** | **Mode B+ Lower-Stack Remainder** (`10` chunks: `C01_rem`–`C08`, `C18`; WS 2.0 + `5` Leg-1 ledgers + Wave 2A arbitrations preserved on `main`; Wave 2A header-only contracts parked on `wip/phase2-wave2a-contracts`; [`09_PHASE_2_EXECUTION_PLAN.md`](docs/internal/planning/09_PHASE_2_EXECUTION_PLAN.md)) | **Paused Until `v0.3.0-stage1b`** |
| **Phase 3** | **Mode B+ Upper-Stack Remainder** (remaining `C09`–`C17B` surfaces not shipped in Stage 1A/1B: SPI flash/SDMMC/VFS/FatFS/NVS, Wi-Fi, Netif/Eth/Sockets, `local_ctrl`/`mqtt`/`modbus`, BT/BLE/Mesh/deferred NimBLE GATT builders) | Pending |
| **Phase 4** | **Option 4A Bounded Seam-Only `/swarm` Council** locking the 6 cross-domain seam headers (`DMA`, `EventLoop`, `Netif`, `VFS`, `Security`, `PM/Intr`) | Pending |
| **Phase 5** | Strictly out-of-swarm Dual Independent Global Audit of the unified blueprint | Pending |
| **Impl Waves** | Prioritized bottom-up `.cpp` implementation + **Contract-Anchored 3-Leg Mirrored Unity Tests** + `HIL [S0]` / `Compile [S1]` / `QEMU` verification | Pending |

---

## 3. Repository Structure

```text
idf-cpp/
├── .agents/                  # Workspace MCP config & ESP-IDF v6.1 environment runner
├── components/
│   ├── idf_cpp_core/       # Foundational C++26 core component (idf_cpp::core / idf_cpp::)
│   └── idf_cpp/            # Umbrella meta-component (REQUIRES all enabled domain packages)
├── docs/
│   ├── DECISIONS.md                          # Prominent Master Architecture Decision Records (ADR-001..015)
│   ├── DELEGATION_STRATEGY_AND_GUIDELINES.md # Multi-agent cognitive allocation, escalation & context isolation rules
│   ├── phase0/                               # Phase 0 reports, manifests, audited Layer C ledger & shard provenance
│   ├── phase1/                               # Phase 1 GCC15 probe, 12-Archetype Core Charter, C01 test ledger & audits
│   ├── playbooks/                            # Modular Layer-1 subagent instructions (MCP, shell, Layer C, audit)
│   └── planning/                             # Detailed archival record (01..05), LSP trial (06) & execution plans (07..10)
├── lint/                     # Layer 1 consumer-safe clang-tidy profile (consumer.clang-tidy)
├── main/                     # Root Unity verification harness & single compile_commands.json anchor
├── tools/
│   ├── lint_charter.py       # Deterministic Charter static lint + two-layer clang-tidy + ELF gate
│   ├── phase0/               # Deterministic Phase 0 manifest, inventory & 5-gate verification scripts
│   └── phase1/               # Phase 1 GCC15 probe, ADR-007 header stripper & 6-gate verification runner
├── .clangd                   # esp-clangd 21.1.3 Xtensa flag filter & strict IWYU rules
├── .clang-tidy               # Layer 2 repo-internal clang-tidy profile (Layer 1 + §1.2 naming)
├── AGENTS.md                 # Authoritative agent rules & coding standards
├── CMakeLists.txt            # CMake >= 3.22.1, -std=gnu++26, touch_sync -> root compile_commands.json
├── LICENSE                   # MIT License
└── sdkconfig.defaults        # -fno-exceptions, -fno-rtti, classic ESP32 IRAM & flash defaults
```

---

## 4. Building & Verifying (ESP-IDF v6.1+)

Activate the ESP-IDF v6.1 environment and build the root verification harness:

```powershell
. "${IDF_TOOLS_PATH}\Microsoft.v6.1.PowerShell_profile.ps1"
idf.py build
```

Every successful build runs the `touch_sync` target to mirror `build/compile_commands.json` to the repository root for `esp-clangd`.

---

## 5. License

Released under the [MIT License](LICENSE).
