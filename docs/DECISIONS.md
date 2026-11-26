# Master Architecture & Workflow Decisions (`idf-cpp`)

> [!IMPORTANT]
> **Authoritative Decisions Ledger.** All architecture, scope, orchestration, verification, and tooling decisions established during project inception (2026-11-22) are recorded below. No phase may override an `APPROVED` decision without explicit user approval and an ADR update.
>
> Detailed empirical measurements, comparative matrices, and discussion history supporting these decisions live in [`docs/planning/`](internal/planning/01_ORIGIN_MOTIVATIONS_AND_GOALS.md).

---

## Executive Decision Summary

| ID | Topic | Decision Summary | Status |
| :--- | :--- | :--- | :--- |
| **ADR-001** | **Repository & Packaging Topology** | Standalone multi-component repo at `${WORKSPACE_ROOT}/` (`components/idf_cpp_<domain>/` + umbrella `components/idf_cpp/` + root `main/` Unity harness + root `compile_commands.json` sync) | **APPROVED** |
| **ADR-002** | **Headers, Modules & Naming** | Headers-First (`#include "idf_cpp/<domain>/<header>.hpp"`, `namespace idf_cpp::<domain>`) with `IDF_CPP_EXPORT` macros for optional C++20 module units; pure modules rejected | **APPROVED** |
| **ADR-003** | **C++26 Runtime & Async Baseline** | `-std=gnu++26 -fno-exceptions -fno-rtti`, `std::expected<T, idf_cpp::Error>`, non-virtual IRAM ISR split, coroutine-free Layer 1 + optional Layer-2 `idf_cpp::async` | **APPROVED (Core Charter Signed Off 2026-11-26)** |
| **ADR-004** | **Review & Audit Strategy** | **Strategy D (Risk-Weighted Adaptive Hybrid)**: Phase 0 deterministic ledger + `20` balanced `<11K` LOC chunks (`C02` → `C02A`/`C02B`, `C17` → `C17A`/`C17B`: `12` Tier-1 Dual-Blind/Arbiter + `8` Tier-2 Author/Red-Team + escalation) | **APPROVED** |
| **ADR-005** | **Cross-Domain Synthesis** | **Option 4A**: Bounded Seam-Only `/swarm` Council (4 domain leads + 1 editor) locking the 6 cross-domain seam headers, followed by strictly out-of-swarm Global Auditors | **APPROVED** |
| **ADR-006** | **Execution Mode** | **Mode B+ Hybrid**: Code/test `idf_cpp_core` in Phase 1 → emit syntax-verified `.hpp` contracts & Leg-1 test ledgers for all chunks → lock seams → prioritized impl/test waves | **APPROVED** |
| **ADR-007** | **Test-Suite Mirroring** | **Contract-Anchored Three-Leg Method** (chunk-synchronized, stripped `.hpp` interface boundary) + Runtime-Error-to-Compile-Time `static_assert(!requires{...})` parity | **APPROVED** |
| **ADR-008** | **Target SoC Breadth** | **Cumulative Level S1** (`esp32`, `esp32s2`, `esp32s3`) with explicit 3-Tier Verification Labels (`HIL [S0]`, `Compile [S1]`, `QEMU`); S2–S4 deferred | **APPROVED** |
| **ADR-009** | **Cross-Chip Unified Polyfills** | Include all **7 Cross-Chip Polyfill Abstractions** (`PinBundle`, `SignalRoute`, `ParallelTxStream`, `AnalogOutput`, `AsyncMemcpy`, PSA `Signer`/`MacEngine`, `RmtProtocolEncoder`) | **APPROVED** |
| **ADR-010** | **Layer C Third-Party Scope** | **Option 1** + approved micro-items + bounded PSA Crypto: **`41` `Include-*`** (`20` `Include-Opt1`, `15` `Include-Micro`, `6` `Include-Bounded-PSA`), `52` `Defer-Opt3`, `311` `Exclude-Forever`, `114` `Out-of-S1` (Option A confirmed for all `110` OpenThread headers) | **APPROVED (518-Header Gate Signed Off 2026-11-25)** |
| **ADR-011** | **Code Intelligence & LSP Stack** | `codebase-memory-mcp` macro graph + single locally extended `beruang/lsp-mcp` fork over `esp-clangd` 21.1.3 (`isaacphi`, `axivo`, `mpsm/mcp-cpp`, `serena` rejected/abandoned) | **APPROVED** |
| **ADR-012** | **LSP Coordinate Discipline** | `"Never guess coordinates, only derive them"` (derive line/column from graph/outline/grep instead of blind guessing or banning `hover`) | **APPROVED** |
| **ADR-013** | **LSP Multiplexing & RAM Budget** | Upfront LSP trial settled on **Path A** (direct `beruang-lsp-mcp → esp-clangd`, `lspmux` deferred); Phase-0 spawn-count check verified `1` shared `clangd.exe` across concurrent subagents; GCC `-fsyntax-only` authoritative gate | **APPROVED (Path A Unconditionally Locked — clangd=1 Shared)** |
| **ADR-014** | **Build Baseline, License & Toolchain** | `cmake_minimum_required(VERSION 3.22.1)`, **MIT License**, vanilla host tools (`cmake`/`ninja`/`ccache`) upgradable vs. Espressif-forked target compilers/LSP | **APPROVED** |

---

## Detailed Architecture Decision Records

### ADR-001: Standalone Multi-Component Repository Topology
- **Context:** The review and resulting C++26 library are general-purpose for ESP-IDF v6.1, independent of `motivating-firmware-project`. Consumers need to import individual domain libraries (`idf_cpp_wifi`, `idf_cpp_nvs`, etc.) or the full umbrella without monolithic coupling, while `esp-clangd` and HIL testing need a single unified build database.
- **Alternatives Considered:** (1) Single monolithic `idf-cpp` component; (2) Isolated per-component `test_apps/` with no root project; (3) Multi-component `components/idf_cpp_<domain>/` + umbrella `components/idf_cpp/` + root verification harness.
- **Decision:** Adopt **(3)**. Every domain lives in `components/idf_cpp_<domain>/`, `components/idf_cpp/` acts as an umbrella meta-component, and root `CMakeLists.txt` + `main/` compiles/links all active components and copies `build/compile_commands.json` to the repo root via `touch_sync`.
- **Consequences:** Single unified `compile_commands.json` for `esp-clangd` and `codebase-memory-mcp`, while external projects (like `motivating-firmware-project`) can depend selectively on individual domain components.

### ADR-002: Headers-First (`idf_cpp/<domain>/<header>.hpp`) + `IDF_CPP_EXPORT` C++20 Module-Readiness
- **Context:** Evaluated whether to build the library around C++20 Modules (`export module idf_cpp.<domain>;`) vs. classic header files.
- **Empirical Findings:** GCC 15.2.0 supports `-fmodules` (`__cpp_modules == 201810L`, ships `g++-mapper-server.exe` and `bits/std.cc`), and ESP-IDF bundles CMake 4.0.3. However, `${IDF_PATH}/tools/cmake/*.cmake` has **zero** `CXX_MODULES` / `CMAKE_CXX_SCAN_FOR_MODULES` wiring in `idf_component_register()`, `ldgen` does not expect `_ZW...` module-mangled symbols, GCC `.gcm` BMIs are binary-incompatible with `esp-clangd`'s Clang `.pcm` BMIs, and pure modules break stateless single-file `xtensa-esp32-elf-g++ -fsyntax-only` verification across parallel agent waves.
- **Decision:** **Headers-First** (`#include "idf_cpp/<domain>/<header>.hpp"`, `namespace idf_cpp::<domain>`, core re-exported to `idf_cpp::`) with `IDF_CPP_EXPORT` annotations in `idf_cpp/core/export.hpp` and clean C-include boundaries so optional thin `.cppm` module interface units can be layered later without duplicating declarations.

### ADR-003: C++26 Runtime Baseline (`-fno-exceptions -fno-rtti`) & Optional Layer-2 `idf_cpp::async`
- **Context:** ESP-IDF defaults to `-fno-exceptions -fno-rtti` and places vtables in Flash (unsafe when Flash cache is disabled during SPI flash / NVS / OTA operations).
- **Decision:**
  - Compile with `-std=gnu++26 -fno-exceptions -fno-rtti`.
  - Universal `idf_cpp::Error` + `std::expected<T, Error>` (`idf_cpp::Result<T>`, `idf_cpp::Status`), `[[nodiscard]]`, `<charconv>` parsing, no `throw`/`try`/`catch`/`<iostream>`, strict declaration-order designated initializers.
  - Strict compile-time/type-level split between ISR-safe non-virtual callbacks (`IsrCallback` + `IsrYieldToken`) and task callbacks (`TaskCallback`).
  - Layer-1 drivers are strictly coroutine-free; an optional Layer-2 `idf_cpp::async` coroutine/`std::execution` facade sits strictly above Layer 1.

### ADR-004: Execution Strategy D — Risk-Weighted Adaptive Hybrid
- **Context:** Compared Strategy A (all-chunk Dual-Blind via `run_workflow`), Strategy B (Hybrid + `/swarm` in Phases 1 & 4), Strategy C (2-agent Lean Adversarial), and Strategy D. Also noted Windows `WindowsApps/python3.exe` shadows Python 3.14 on `PATH`, complicating `run_workflow`.
- **Decision:** Adopt **Strategy D** over isolated `invoke_subagent` waves:
  - **Phase 0:** Deterministic Python/Clang manifest establishing `Assigned + Excluded == Total_Public_Headers` (closing the 216-header `Doxyfile*` blind spot).
  - **Phase 1:** GCC 15.2.0 C++26 probe + 12-archetype Core Charter + Independent Red-Team Charter Audit.
  - **Phases 2–3:** **Tier-1 High-Risk Chunks** (Core, FreeRTOS/Events, Memory/DMA, PM/Intr/ULP, Storage/VFS, Security/TEE/TLS, Wi-Fi, Netif/LwIP, BLE GATT/GAP, BLE Mesh/NimBLE) use **3 agents** (Blind Completeness Specialist + Blind C++26 Safety Architect + Fresh Independent Arbiter reading raw headers first). **Tier-2 Pattern-Uniform Chunks** (GPIO/ADC, Serial/Bus, PWM/RMT, Media/LCD, Protocols/Prov, BT Common, Classic BT/HID, CXX/Test) use **2 agents** (Author + Fresh Blind Red-Team Auditor) with an automatic escalation rule to Tier 1 if architectural ambiguity surfaces.

### ADR-005: Phase 4 Synthesis via Option 4A (Bounded Seam-Only `/swarm` Council)
- **Context:** Evaluated Option 4A (`/swarm` council of 4 domain leads + 1 editor) vs. Option 4B (sequential single-synthesizer pass).
- **Decision:** **Option 4A**, strictly bounded to negotiating and locking the **6 Cross-Domain Seam Interfaces** (DMA/Cache, EventLoop, Netif/Transport, Storage/VFS/BlockDev, Security/Crypto/TLS, PM/Interrupts). To eliminate groupthink, Phases 2–3 and the **Phase 5 Dual Global Auditors** remain strictly outside the `/swarm`.

### ADR-006: Execution Mode B+ Hybrid
- **Context:** Evaluated Mode A (full vertical implementation + tests wave-by-wave), Mode B (pure markdown blueprint first), and Mode B+ Hybrid.
- **Decision:** **Mode B+ Hybrid**:
  1. Phase 1 implements and tests `idf_cpp_core` completely.
  2. Phases 2–3 produce audited chunk designs + **compiler/clangd-checked `.hpp` public contracts** + Leg-1 test ledgers across all active chunks.
  3. Phase 4 `/swarm` locks all 6 cross-domain seams before `.cpp` bodies or ~1,700+ mirrored tests are written (eliminating late-wave cascading rework and "paper-only" uncompilable designs).
  4. Phase 5 out-of-swarm Dual Global Auditors sign off on the blueprint.
  5. Prioritized bottom-up waves implement `.cpp` bodies + mirrored 3-Leg Unity suites chunk-by-chunk.

### ADR-007: Contract-Anchored Three-Leg Test-Mirroring Method
- **Context:** ESP-IDF v6.1 contains 98 `test_apps/` directories (709 `.c`/`.cpp` files, 2,157 Unity `TEST_CASE`s, 161 `pytest_*.py`). Naive independent test writing causes compile incompatibility or ignores ESP-IDF's hardware race/stress cases.
- **Decision:** Run a 4-stage **per-chunk synchronized** pipeline:
  - **Leg 1 (Blind Test Spec Extractor):** Reads only ESP-IDF `test_apps/` → emits `Cxx_test_ledger.json`.
  - **Leg 2 (Architect & Implementer):** Reads only public `.h`/`.rst` + Charter (never `test_apps/`).
  - **Leg 3 (Independent Mirror Author):** Reads Leg-1 ledger + C tests + **stripped public `.hpp` declarations only** (bodies hidden by script) → writes `test_*.cpp`. C invalid-arg/state tests eliminated at compile time by C++26 types are mirrored as **`static_assert(!requires{...})`** negative proofs.
  - **Leg 4 (Compiler Gate + Independent Parity Auditor):** Script enforces 100% Leg-1 test coverage; `xtensa-esp32-elf-g++` compiles; independent auditor verifies semantic parity.

### ADR-008: Cumulative SoC Scope S1 with 3-Tier Verification Labels
- **Context:** Empirical data shows `S1` (`esp32`, `esp32s2`, `esp32s3`) adds only +20 Doxyfile headers (+4,690 LOC, +32 `SOC_*` capabilities, ~8% marginal effort over `S0`), whereas hardware-in-the-loop (HIL) testing is currently available only on classic `esp32` (`S0`).
- **Decision:** Target **S1** (`esp32`, `esp32s2`, `esp32s3`) now while keeping `S2`–`S4` (`c2/c3`, `c5/c6/h2/h4`, `p4/s31`) cleanly extensible via `SOC_*` concepts. Every API and test carries an explicit verification tier: `HIL-verified [S0]`, `Compile-verified [S1]`, or `QEMU-verified`. Phase 0 will inspect `qemu-xtensa` S3/S0 support.

### ADR-009: Inclusion of All 7 Cross-Chip Unified Polyfill Abstractions
- **Decision:** Regardless of SoC tier, implement all 7 unified C++26 abstractions bridging ESP-IDF's chip-gated modules:
  1. `idf_cpp::gpio::PinBundle` (`dedic_gpio` CSR on S1+ / atomic `GPIO.out_w1ts`/`w1tc` bitmasks on S0)
  2. `idf_cpp::hw::SignalRoute` (`esp_etm` on S3+ / GPIO-Matrix internal loopback across all chips)
  3. `idf_cpp::parlio::ParallelTxStream` (`parlio_tx` on S3+ / I2S-Parallel & LCD_CAM DMA on S0/S1)
  4. `idf_cpp::analog::AnalogOutput` (`DacChannel` on `esp32`/`s2` + `SdmChannel` / `PwmDacChannel` everywhere)
  5. `idf_cpp::dma::AsyncMemcpy` (`esp_async_memcpy` GDMA on S1+ / transparent fallback + `is_hw_accelerated()` trait on S0)
  6. `idf_cpp::sec::MacEngine` / `Signer` (HW eFuse HMAC/DS on S1+ / PSA Crypto + Flash-encrypted NVS fallback on S0)
  7. `idf_cpp::rmt::ProtocolEncoder` (zero-alloc `constexpr` RMT waveform combinator framework)
- **Phase-0 Empirical Calibration Note (WS 0.4, 2026-11-24):** Direct `<soc/soc_caps.h>` probing confirmed the actual ESP-IDF v6.1 Digital Signature macro is **`SOC_DIG_SIGN_SUPPORTED`** (not `SOC_DS_SUPPORTED`), and **`SOC_ETM_SUPPORTED`** begins at `S2+` RISC-V (`esp32c5/c6/h2/h4/p4/s31`, absent on `esp32s3`), so all three `S0`+`S1` targets (`esp32`, `esp32s2`, `esp32s3`) use the GPIO-Matrix fallback for `idf_cpp::hw::SignalRoute`.

### ADR-010: Layer C Scope (Option 1 + Selected Micro-Items + Phase-0 Per-Header Gate)
- **Context:** Empirical measurement proved `S4 + Option 1` (~1.55×) is smaller than `S0 + Option 2` (~1.75×), and `protocomm_ble.h` revealed that `network_provisioning` uses `protocomm_ble_name_uuid_t` flat `{name, uuid16}` lookup tables rather than raw NimBLE `ble_gatt_svc_def` tables. Meanwhile, `mbedtls/test_apps` contains S1/S3 hardware-crypto tests irrelevant to S0.
- **Decision:**
  - **Approved Component-Level Baseline:** Option 1 (first-party + ESP-IDF porting/integration layers for NimBLE lifecycle, LwIP ESP extensions, PSA key handle & zeroization, `esp_vfs_fat`, `esp_pthread`, and ESP Component Registry seam annex for `network_provisioning`, `mqtt`, `mdns`, `modbus`) **plus**:
    - Micro-items: `os_mbuf` RAII owner, LwIP RAII socket + `SockAddr` + `TcpipCoreLock`, `UniqueProtobufMessage` (`protobuf-c` unpack/free).
    - **Bounded PSA Crypto Subset** (MbedTLS 4 / TF-PSA-Crypto key-attribute builder, multi-part hash/MAC/cipher/AEAD RAII, sign/verify, key agreement, RNG), included on an as-needed basis.
    - **Excluded / Deferred:** Raw NimBLE GATT table builder (deferred — not needed for `network_provisioning`/`protocomm`), raw LwIP `pbuf`/PCB/`netconn`, legacy MbedTLS X.509/SSL (`esp-tls` covers it), `http_parser`, full POSIX/FatFS native wrappers, non-S0 crypto HW-acceleration tests, and S3+ OpenThread.
  - **Phase-0 Gate Outcome (Approved 2026-11-25):** Completed exhaustive 518-header Option 2 audit across Shards `L1`–`L4` + 2 fresh Neon Red-Team Audits in [`docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md`](internal/phase0/04_LAYER_C_PER_HEADER_AUDIT.md) and [`docs/phase0/layer_c_decisions.json`](internal/phase0/layer_c_decisions.json). User approved **`41` `Include-*` headers** (`20` `Include-Opt1`, `15` `Include-Micro`, `6` `Include-Bounded-PSA`) across `C02B`, `C09`, `C10`, `C12`, `C13`, `C17B`, **`52` `Defer-Opt3`**, **`311` `Exclude-Forever`** (including `psa/crypto_extra.h` to prevent `mbedtls_psa_crypto_free()` global keystore wipe and `espressif/asio` out-of-core), and **`114` `Out-of-S1`** (confirming **Option A** keeping all `110` OpenThread headers `Out-of-S1`).

### ADR-011: Dual-Layer Code Intelligence Stack (`codebase-memory-mcp` + `beruang/lsp-mcp`)
- **Context:** Evaluated `codebase-memory-mcp` (v0.11.0, locally installed) alongside `mpsm/mcp-cpp` and LSP-to-MCP servers (`isaacphi/mcp-language-server`, `ktnyt/cclsp`, `felipeerias/clangd-mcp-server`, `axivo/mcp-lsp`, `Tritlo/lsp-mcp`, `beruang/lsp-mcp`; `oraios/serena` dropped). During the upfront Windows trial, `isaacphi/mcp-language-server` failed due to 19 unescaped `"file://" + path` sites, and `@axivo/mcp-lsp v1.0.5` crashed on Node v26.12.1 (`TypeError: find.default is not a function`).
- **Decision:** Pair **`codebase-memory-mcp`** (repo-wide Tree-Sitter macro graph across all 146 components + `test_apps/`) with a single locally extended **`beruang/lsp-mcp`** fork (`beruang-lsp-mcp`, globally linked as `beruang-lsp-mcp`) over `esp-clangd` 21.1.3 (`--resource-dir`, `--query-driver`), adding `cpp` config, `LSP_ENABLED_LANGUAGES`, `LSP_EXTRA_READONLY_ROOTS`, `lsp_inlay_hints`, 1-step `lsp_find_definition_by_name` / `lsp_find_references_by_name`, and `outside_workspace` validation fixes.

### ADR-012: LSP Coordinate Rule (`"Never guess coordinates, only derive them"`)
- **Decision:** Instead of banning coordinate-based tools (which would eliminate `hover`) or giving up `hover`/`inlay_hints` for fuzzy resolution, enforce a strict agent rule: derive line numbers from `get_file_outline` / `search_code` / `document_symbols` and exact 1-based column offsets from regex match indices before calling `hover`, `rename_symbol`, or `code_actions`.

### ADR-013: Host RAM Constraint (7.7 GB) & Upfront LSP Trial Outcome (Path A Verified)
- **Context:** Measured host hardware: **7.7 GB total RAM (~0.8–1.0 GB free)**. Running duplicate `clangd` background indices or spawning per-subagent `clangd` processes would trigger severe memory swapping.
- **Decision:**
  - **Path A Selected (Direct `beruang-lsp-mcp → esp-clangd`):** Stock `lspmux v0.3.0` drops duplicate `textDocument/didOpen` across concurrent clients without caching/replaying `publishDiagnostics`, while `esp-clangd` 21.1.3 lacks pull diagnostics. Direct `beruang-lsp-mcp → esp-clangd` passed Gates 3–5 cleanly (`109.9 MB` WS / `252.4 MB` Private for `clangd.exe` + `8.1 MB` WS / `80.5 MB` Private for `node.exe`).
  - **Phase-0 Spawn-Count Outcome (2026-11-24):** Concurrent `phase0-mcp-analyst` subagents share **`1` `beruang-lsp-mcp` (`node.exe`)** and **`1` `esp-clangd` (`clangd.exe`)** instance (peaking at `214.0 MB WS / 252.3 MB Priv` and settling at `122.5 MB WS / 165.7 MB Priv` with `769–969 MB` free host RAM), unconditionally locking **Path A** ([`01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`](internal/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md)).
  - **Authoritative Compile Gate:** `xtensa-esp32-elf-g++ -std=gnu++26 -fsyntax-only` remains stateless, parallel-safe, and authoritative over LSP diagnostics.

### ADR-014: Build Minimum, MIT License & Toolchain In-Place Upgrade Policy
- **Decision:**
  - Use **`cmake_minimum_required(VERSION 3.22.1)`** for ESP-IDF v6.1+ compatibility.
  - License the library under the **MIT License**.
  - Host tools (`cmake` 4.0.3, `ninja` 1.12.1, `ccache` 4.12.1) are vanilla upstream binaries and can be upgraded in-place if needed; Espressif-patched target compilers (`xtensa-esp-elf` 15.2.0) and `esp-clangd` (21.1.3) must stay on Espressif's custom Xtensa/ESP-IDF forks.
