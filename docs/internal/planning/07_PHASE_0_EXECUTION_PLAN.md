# 07 — Self-Contained Phase 0 Execution Plan (`Gemini 4 Neon (High)` Goal Specification)

> [!IMPORTANT]
> **Fresh-Conversation Cold-Start Contract.**
> This document is written as an authoritative, self-contained **Phase 0 Execution Goal** for a fresh **Gemini 4 Neon (High)** coordinator session (preferred over `Orchestrator (Neon)` per empirical calibration R1–R4 so `'inherit'` Red-Team Auditors unconditionally run on `gemini-4-neon-high`) with **zero reliance on prior conversation history**. Read the orientation files in Section 1 first, obey [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md), and **HALT cleanly at Section 4 Stage E (Mandatory `ADR-010` User Approval Gate)** before touching Phase 1 (`idf_cpp_core`) or chunk design.

---

## 0. Mission Statement, Deliverables & Non-Goals

Phase 0 establishes verified code intelligence indexes, empirical tooling/RAM/QEMU limits, 100%-exact ESP-IDF v6.1 header and test inventories, `C13` external component seam specs, and an independently audited **per-header Layer C (`ADR-010` Option 2) classification ledger** awaiting explicit user sign-off.

### Authoritative Outputs Produced in Phase 0
- **Tools (`tools/phase0/`):**
  - `tools/phase0/build_idf_manifest.py`
  - `tools/phase0/build_test_manifest.py`
  - `tools/phase0/extract_layer_c_inventory.py`
  - `tools/phase0/verify_phase0_gates.py`
- **Reports & Ledgers (`docs/phase0/`):**
  - `docs/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md` *(Workstreams 0.1, 0.3 & 0.4 verdict)*
  - `docs/phase0/02_SURFACE_AND_CHUNK_MANIFEST.md` *(Human summary + `C01`–`C18` LOC balance)*
  - `docs/phase0/03_C13_REGISTRY_SEAM_ANNEX.md` *(`espressif/network_provisioning`, `mqtt`, `mdns`, `esp-modbus`)*
  - `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md` *(Master `ADR-010` executive summary + full per-header table)*
  - `docs/phase0/idf_v61_header_manifest.json` & `docs/phase0/idf_v61_test_manifest.json`
  - `docs/phase0/layer_c_decisions.json` + intermediate shard artifacts in `docs/phase0/shards/`

### Explicit Phase 0 Non-Goals (Strictly Out of Scope)
- **Do NOT** start Phase 1 (`idf_cpp_core` GCC probe, Core Charter, or `.hpp`/`.cpp` component implementation) before the user approves `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md`.
- **Do NOT** modify any file inside read-only `${IDF_PATH}` or `${MOTIVATING_PROJECT_PATH}`.
- **Do NOT** modify `beruang-lsp-mcp` unless Stage A Workstream 0.3 triggers an escalated Path B decision from the user.

---

## 1. Cold-Start Orientation & Subagent Registration (Turn 1 Checklist)

On Turn 1, the **Coordinator (`Gemini 4 Neon (High)`)** reads only the essential governance and playbook constellation (avoid loading all unrelated archive docs into coordinator context unnecessarily):

1. [`AGENTS.md`](../../../AGENTS.md) — Project rules, `-fno-exceptions -fno-rtti`, Flash-vtable/IRAM constraints, S1 scope, 3-tier verification labels, coordinate rule.
2. [`docs/DECISIONS.md`](../../DECISIONS.md) — Master `ADR-001`–`ADR-014` ledger.
3. [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md) — Antigravity model/effort mapping (`inherit` / `pro` / `flash` / `flash_lite` vs. `swarm`), escalation protocol, context-pollution isolation, reuse vs. fresh rules.
4. [`docs/playbooks/MCP_TOOLING_PLAYBOOK.md`](../playbooks/MCP_TOOLING_PLAYBOOK.md) — MCP-first usage & exact tool parameters.
5. [`docs/playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md`](../playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md) — Verified host paths, watchdogs, compiler/QEMU flags.
6. Targeted reference tables as needed from [`02_EMPIRICAL_IDF_V61_SURFACE_AND_EFFORT.md`](02_EMPIRICAL_IDF_V61_SURFACE_AND_EFFORT.md) (`C` baselines), [`03_ORCHESTRATION_AND_TEST_MIRRORING.md`](03_ORCHESTRATION_AND_TEST_MIRRORING.md) §2 (`C01`–`C18` taxonomy), [`04_CPP_MODULES_POLYFILLS_AND_LAYER_C.md`](04_CPP_MODULES_POLYFILLS_AND_LAYER_C.md) §3–4, and [`06_LSP_TRIAL_REPORT.md`](06_LSP_TRIAL_REPORT.md).

### Register 3 Reusable Custom Subagent Roles (`define_subagent`)
Per [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md) §1, do **not** use `.agents/agents/*.md` `tools:` lists or built-in `research` (no MCP/shell). Register via `define_subagent`:

| Custom Role `Name` | Permissions | Purpose | Standing `SystemPrompt` Core |
| :--- | :--- | :--- | :--- |
| **`phase0-manifest-engineer`** | `EnableWriteTools=True`, `EnableMCPTools=True`, `EnableSubagentTools=False` | Python 3.14 manifest scripts, GCC/QEMU verification, deterministic gate runner | Read assigned `docs/playbooks/*.md` first; use explicit Python 3.14 & Xtensa binary paths; never alter read-only repos; set `schedule` watchdogs on backgrounded commands; escalate policy ambiguities via `ESCALATION_REQUIRED`. |
| **`phase0-mcp-analyst`** | `EnableWriteTools=False`, `EnableMCPTools=True`, `EnableSubagentTools=False` | Read-only MCP spawn test, `C13` registry recon, sharded Layer C option-2 analysis (writes nothing itself or writes only if explicitly given a scratch file when permitted — note: for Stage C shards requiring JSON disk emission, either assign `phase0-manifest-engineer` or collect structured JSON from subagent reply via Orchestrator/script) | Read assigned `docs/playbooks/*.md` first; `read_file` lazy MCP JSON schemas before first call; use `codebase-memory-mcp` + `beruang-lsp-mcp` strictly read-only; resolve factual symbols locally; never guess on unsettled policy boundaries (`ESCALATION_REQUIRED`). |
| **`phase0-redteam-auditor`** | `EnableWriteTools=False`, `EnableMCPTools=True`, `EnableSubagentTools=False` | Fresh zero-context Stage D Red-Team Audit & Clean-Room Arbiter | Read `INDEPENDENT_AUDIT_PLAYBOOK.md`, `MCP_TOOLING_PLAYBOOK.md`, `LAYER_C_AUDIT_RUBRIC.md` first; strictly inspect raw ESP-IDF headers & MCP consumer edges BEFORE opening author outputs; output prioritized findings table & verdict. |

*(Practical artifact-writing note: because `phase0-mcp-analyst` and `phase0-redteam-auditor` intentionally set `EnableWriteTools=False` so they can never mutate codebase files, have them return their structured JSON/Markdown report directly in their completion response and let the Orchestrator persist `docs/phase0/shards/*` cleanly via `write_file`, OR use a validated schema extractor script.)*

---

## 2. Orchestrator-Retained Decisions vs. Delegated Allocation

### Decisions Strictly Retained at Orchestrator Level
1. **Stage A Path A Concurrency Verdict (`ADR-013`):** Interpreting `clangd.exe` process count and RAM delta under concurrent MCP calls — locking full parallel Path A, setting a `1`-worker `beruang-lsp-mcp` semaphore for Stage C/D while parallelizing `codebase-memory-mcp`, or halting to propose Path B (`lspmux`) to the user.
2. **18-Chunk LOC Re-Balancing (`03` §2):** If Workstream 0.2 discovers any chunk in `C01`–`C18` exceeds the **12K header LOC hard cap**, deciding the clean split boundary before Phase 1.
3. **Resolving `ESCALATION_REQUIRED` & Audit Disputes:** Deciding borderline Layer C inclusions/exclusions or delegating a genuine policy tie-break to a clean-room `'inherit'` Arbiter subagent (context-subtraction rule).
4. **Final Gate Readiness & Halting at User Approval (`ADR-010`).**

### Workstream-to-Tier Allocation Matrix

| Stage / Workstream | Worker / Engine | `Model` Tier | Clean-Room Context Given |
| :--- | :--- | :--- | :--- |
| **0.1 Triple-Repo Graph Indexing** | Orchestrator Direct | Neon (Direct) | `MCP_TOOLING_PLAYBOOK.md` (`persistence: false`) |
| **0.3 Concurrent MCP Spawn Test** | 2× `phase0-mcp-analyst` (parallel) + Orchestrator RAM sampler | `'flash'` | Only `MCP_TOOLING_PLAYBOOK.md` + 2-call `beruang-lsp-mcp` ping brief |
| **0.2 Deterministic Surface & Test Manifest** | `phase0-manifest-engineer` | `'pro'` | `ENVIRONMENT_AND_SHELL_PLAYBOOK.md` + `MCP_TOOLING_PLAYBOOK.md` + `02` & `03` §2 taxonomy |
| **0.2 `C13` Registry Seam Annex** | `phase0-mcp-analyst` | `'flash'` | `MCP_TOOLING_PLAYBOOK.md` + list of 4 registry packages + `04` §4 (`protocomm_ble`) note |
| **0.4 QEMU & S0/S1 GCC Gate Calibration** | `phase0-manifest-engineer` (reuse or fresh `'flash'`/`'pro'`) | `'pro'` *(stepped up per asymmetric rule for multi-target CMake/QEMU diagnostics)* | `ENVIRONMENT_AND_SHELL_PLAYBOOK.md` + `AGENTS.md` §4–5 |
| **0.5 Pre-Step: Layer C Inventory Extract** | `phase0-manifest-engineer` (or existing 0.2 worker via `send_message`) | `'pro'` | Schema of `L1..L4_input.json` + Layer C directory paths |
| **0.5 Stage C: 4 Layer C Shards (`L1`–`L4`)** | 4× `phase0-mcp-analyst` (respecting 0.3 LSP cap) | `'pro'` | **Strictly per-shard:** `MCP_TOOLING_PLAYBOOK.md` + `LAYER_C_AUDIT_RUBRIC.md` + `L<n>_input.json` + shard-specific delta ONLY |
| **0.5 Stage D: 2 Independent Red-Team Audits** | 2× **Fresh** `phase0-redteam-auditor` (`audit_L1L2`, `audit_L3L4`) | `'inherit'` | `INDEPENDENT_AUDIT_PLAYBOOK.md` + `MCP_TOOLING_PLAYBOOK.md` + `LAYER_C_AUDIT_RUBRIC.md` + raw shard input → then Stage C output |
| **0.5 Stage E: Synthesis, Gate & User Stop** | Orchestrator Direct (+ clean-room `'inherit'` Arbiter only if needed) | Neon + optional `'inherit'` | Validated shard JSONs + Audit reports + `verify_phase0_gates.py` |

> [!IMPORTANT]
> **Measured tier mapping (R1–R4 verified, see [`DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md) §1):** `'pro'` = `gemini-4-hydrogen-tiered-xhigh`, `'flash'` = `gemini-4-hydrogen-tiered-high`, `'flash_lite'` = `gemini-3.5-flash-lite`, and `'inherit'` = **the exact concrete model the parent is running when it calls `invoke_subagent`**. Running Phase 0 on standalone **Gemini 4 Neon (High)** guarantees every Stage D auditor and clean-room Arbiter (`Model="inherit"`) runs on `gemini-4-neon-high` while offloading Stage B/C bulk work to Hydrogen (`'pro'`/`'flash'`). *(If run under `Orchestrator (Neon)` instead, you MUST call `enter_plan_mode` before launching any Stage D `'inherit'` auditor—launching `'inherit'` after `exit_plan_mode` silently spawns `gemini-4-hydrogen-xhigh`—and verify with `python tools/calibration/analyze_models.py --follow <parent-id>`.)*

---

## 3. End-to-End Phase 0 Execution DAG

```mermaid
flowchart TD
    S0["Stage 0 (Cold Start): Read Governance & Playbooks<br/>Register 3 custom subagents via define_subagent"]
    A1["Stage A1 (WS 0.1): Index esp-idf-v61, esp-idf-cpp,<br/>motivating-firmware-project in codebase-memory-mcp (persistence:false)"]
    A2["Stage A2 (WS 0.3): Spawn 2 concurrent flash analysts<br/>calling beruang-lsp-mcp + monitor clangd.exe count & RAM"]
    G1{"Orchestrator Gate:<br/>clangd.exe count == 1?"}

    S0 --> A1 --> A2 --> G1

    subgraph StageB["Stage B (Parallel Execution Wave)"]
        B1["WS 0.2 Manifest Engineer (pro):<br/>146 comps, 836 include hdrs, 2,157 TEST_CASEs -> JSON + .md"]
        B2["WS 0.2 C13 Registry Scout (flash):<br/>esp-component-registry -> 03_C13_REGISTRY_SEAM_ANNEX.md"]
        B3["WS 0.4 QEMU & S0/S1 GCC Engineer (pro):<br/>Verify xtensa-esp32/s2/s3 g++ gates & qemu esp32/esp32s3 boot"]
    end

    G1 -->|"Path A Unlocked OR<br/>Path A w/ LSP Semaphore=1"| StageB

    C0["Stage C Pre-Step: extract_layer_c_inventory.py<br/>Enumerate ~445 Layer C headers + inbound graph consumers -> L1..L4_input.json"]
    StageB --> C0

    subgraph StageC["Stage C (4 Domain-Isolated Shards — Model: pro)"]
        L1["Shard L1: NimBLE Host (27) + Port (26)"]
        L2["Shard L2: LwIP (164+7) + http_parser (1) + OpenThread Out-of-S1 (110)"]
        L3["Shard L3: MbedTLS (18) + TF-PSA-Crypto (32) + Port (20) + protobuf-c (1)"]
        L4["Shard L4: FatFS (10) + pthread (1) + esp_libc (28)"]
    end

    C0 --> StageC

    subgraph StageD["Stage D (2 Fresh Zero-Context Red-Team Auditors — Model: inherit)"]
        AD1["Auditor A (L1 + L2): Raw headers & MCP first -> diff L1/L2 JSONs"]
        AD2["Auditor B (L3 + L4): Raw headers & MCP first -> diff L3/L4 JSONs"]
    end

    L1 & L2 --> AD1
    L3 & L4 --> AD2

    E1["Stage E: Orchestrator Resolves Escalations & Audits<br/>Synthesizes 04_LAYER_C_PER_HEADER_AUDIT.md + layer_c_decisions.json"]
    E2["Run verify_phase0_gates.py + idf.py build (esp32)<br/>Update README.md Status"]
    STOP(["MANDATORY STOP: Present Audited Layer C Ledger for User Approval (ADR-010)"])

    AD1 & AD2 --> E1 --> E2 --> STOP
```

---

## 4. Detailed Workstream Specifications

### Stage A — Workstream 0.1 (`codebase-memory-mcp`) & Workstream 0.3 (`ADR-013` Spawn-Count Gate)

1. **WS 0.1 Indexing Steps (Orchestrator Direct via MCP):**
   - Call `list_projects` first to check current state.
   - Index all three repos using `index_repository` with **`persistence: false`** (mandatory so zero `.codebase-memory/` files are created in read-only dirs):
     - `{"repo_path": "${IDF_PATH}", "name": "esp-idf-v61", "mode": "full", "persistence": false}`
     - `{"repo_path": "${WORKSPACE_ROOT}", "name": "esp-idf-cpp", "mode": "full", "persistence": false}`
     - `{"repo_path": "${MOTIVATING_PROJECT_PATH}", "name": "motivating-firmware-project", "mode": "full", "persistence": false}`
   - Verify indexing health with `index_status(project=..., diagnostics="summary")` and sample `check_index_coverage(project="esp-idf-v61", scopes=["components/lwip/include", "components/mbedtls", "components/bt/porting/nimble/include"])`.
   - Sanity-check a 3-repo query (e.g., `trace_path` on `motivating-firmware-project` / `esp-idf-v61` for `protocomm_ble_start` or `mbedtls_platform_zeroize`).

2. **WS 0.3 Concurrent Subagent MCP Spawn & RAM Test (`ADR-013`):**
   - Record baseline Windows processes (`Get-Process clangd, node -ErrorAction SilentlyContinue` or `Get-CimInstance Win32_Process` filtering `clangd.exe` / `node.exe` command lines and WorkingSet/Private MB + free physical memory via `Win32_OperatingSystem`).
   - Invoke **2 `phase0-mcp-analyst` (`'flash'`) subagents simultaneously** in one turn; each calls `beruang-lsp-mcp` `lsp_health_check()` and `lsp_find_definition_by_name(symbolName="idf_cpp::core::Error", includeSnippet=false)` (and optionally holds 1 turn so both are checked concurrently), while Orchestrator samples `clangd.exe` / `node.exe` process count and RAM immediately upon launching and upon completion.
   - **Orchestrator Concurrency Decision Rule (Write Verdict into `docs/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`):**
     - **Case 1 (`clangd.exe` count == 1, RAM <= ~350 MB):** Antigravity shares the stdio MCP server across subagents! **Lock Path A unconditionally** — parallel Stage B/C/D workers may freely share `beruang-lsp-mcp`.
     - **Case 2 (`clangd.exe` count > 1, per-subagent spawn observed):** Check peak Private MB vs. the **7.7 GB RAM host ceiling**:
       - *If 2+ `clangd.exe` stays uncomfortable (>600 MB extra) or risks swapping during 4-shard waves:* **Restrict concurrent `beruang-lsp-mcp` subagents to max 1 active at a time** (pipeline/serialize only the subagents that invoke `beruang-lsp-mcp`, while all other parallel workers use `codebase-memory-mcp` CLI + stateless `xtensa-esp32*-elf-g++ -fsyntax-only`), AND flag to the user in Stage E whether to activate the ~45-line `lspmux` diagnostic-replay Path B patch before Phase 2.

---

### Stage B — Workstreams 0.2 & 0.4 (Parallel Execution)

#### 1. WS 0.2 — Deterministic ESP-IDF v6.1 Surface, Chunk & Test Manifest (`phase0-manifest-engineer`, `'pro'`)
Build reproducible Python 3.14 scripts under `tools/phase0/`:
- `tools/phase0/build_idf_manifest.py`:
  - Enumerate **every component** (`146` expected) under `${IDF_PATH}\components`.
  - Parse `docs/Doxyfile` + all 13 `docs/Doxyfile_esp32*` target files (matching `02_EMPIRICAL_IDF_V61_SURFACE_AND_EFFORT.md` expectations: ~447 entries, 436 concrete + 11 `$(IDF_TARGET)` patterns), resolving `$(IDF_TARGET)` for `esp32`, `esp32s2`, `esp32s3`.
  - Walk **all** `.h`/`.hpp` headers under `components/*/include/**` (~836 expected) plus any `bt/` / `lwip/` / `mbedtls/` / `openthread/` public include roots outside `components/<comp>/include/` referenced by `Doxyfile*` or component `CMakeLists.txt` `INCLUDE_DIRS`. Classify non-Doxyfile headers (`private`/`esp_private` vs. `HAL/SOC/ROM` vs. exposed public headers like the ~216 gap headers noted in `02_EMPIRICAL_IDF_V61_SURFACE_AND_EFFORT.md` §1).
  - Enumerate all `docs/en/api-reference/**/*.rst` files (~235 expected) and extract `SOC_*_SUPPORTED` flags from `soc/<target>/include/soc/soc_caps.h` across `S0` (`esp32`), `S1` (`esp32s2`, `esp32s3`), and `S2–S4`.
  - Map every component/public header to its bucket (`C01`–`C18` per `03` §2, `Deferred-S2-S4`, `LayerC-Pending-Gate`, or `Excluded-Internal-HAL-ROM-Private`), compute exact header LOC, and assert the **100% Header Accounting Invariant**:
    `Assigned_Active_S1 + Deferred_S2_S4 + LayerC_Pending_Gate + Excluded_Internal_HAL_ROM_Private == Total_Enumerated_Headers` (zero orphans, zero duplicates).
  - Cross-check enumerated paths against `codebase-memory-mcp` (`check_index_coverage` via CLI `--args-file`) and flag any `C01`–`C18` chunk exceeding **11K** warning / **12K** hard cap LOC.
- `tools/phase0/build_test_manifest.py`:
  - Walk all `components/*/test_apps/**` (`98` component suites expected), enumerate all `.c`/`.cpp` test files (`709` expected), parse every `TEST_CASE("name", "tags")` (`2,157` expected — parse multi-line/macro signatures accurately, not naive single-line split), and map `pytest_*.py` scripts (`161` expected).
  - Map suites to `C01`–`C18` and tag `S0-compatible` vs. `S1-only` (based on `CMakeLists.txt`/`idf_component.yml`/target skips/Kconfig/HW macros like `SOC_HMAC_SUPPORTED`, `SOC_DS_SUPPORTED`, `SOC_USB_SERIAL_JTAG_SUPPORTED`) vs. `S2-S4-deferred` vs. `non-S0-HW-crypto-excluded` (`ADR-010`, checking `mbedtls/test_apps/mbedtls_ut/main/` specifically!).
- Outputs: `docs/phase0/idf_v61_header_manifest.json`, `docs/phase0/idf_v61_test_manifest.json`, and `docs/phase0/02_SURFACE_AND_CHUNK_MANIFEST.md`.

#### 2. WS 0.2 (`C13` Annex) — ESP Component Registry Seam Recon (`phase0-mcp-analyst`, `'flash'`)
- Query `esp-component-registry` (`search_components` → `fetch_component_detailed_information`) for:
  1. `espressif/network_provisioning` *(confirm exact `network_prov_*` vs. `wifi_provisioning` / `protocomm_ble` boundary per `04` §4)*
  2. `espressif/mqtt`
  3. `espressif/mdns`
  4. `espressif/esp-modbus`
- Also verify `espressif/asio` (optional/legacy stub listed in `02` §1) if present in Registry.
- Deliver `docs/phase0/03_C13_REGISTRY_SEAM_ANNEX.md` summarizing latest v6.1-compatible versions, dependencies, key public headers/APIs, and planned C++26 facade seam notes for Chunk `C13`.

#### 3. WS 0.4 — QEMU (`esp32` / `esp32s3`) & S0/S1 Stateless Cross-Compiler Gate Verification (`phase0-manifest-engineer`, `'pro'`)
- **Compile-Gate Probe (`S0` + `S1`):** Verify standalone syntax-only compile gates using flags extracted cleanly from `build/compile_commands.json` (or clean temporary probe builds if checking `esp32s2`/`esp32s3` flags, making sure the workspace `sdkconfig` / `build/` ends restored on `esp32` cleanly!) across:
  - `xtensa-esp32-elf-g++` (`S0`: `esp32`)
  - `xtensa-esp32s2-elf-g++` (`S1`: `esp32s2`)
  - `xtensa-esp32s3-elf-g++` (`S1`: `esp32s3`)
  Confirm `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only` passes cleanly on the existing `idf_cpp_core` skeleton + target `<soc/soc_caps.h>` checks for all 3 chips.
- **QEMU Smoke Verification (`esp32` & `esp32s3` ONLY):**
  - Ground-truth constraint: `qemu-system-xtensa.exe -machine help` supports **`esp32`** and **`esp32s3`** ONLY (**`esp32s2` is NOT supported**).
  - Run a timer-guarded (`schedule` watchdog + Python `subprocess` hard timeout!) smoke boot test using `qemu-system-xtensa.exe` (`-nographic -M esp32 ...`, and verify if `-M esp32s3` boots cleanly with a built image / `esptool merge_bin` flash image) to document exact QEMU capabilities, flags, and unsupported peripheral boundaries (Wi-Fi/BT RF, RMT, hardware timers/GPIO caveats) so every future driver chunk knows precisely what earns `HIL-verified [S0]`, `QEMU-verified`, vs. `Compile-verified [S1]`.
- Output: Consolidate Workstreams 0.1, 0.3, and 0.4 into `docs/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md` (with Orchestrator filling the WS 0.3 verdict section).

---

### Stages C, D, E — Workstream 0.5 Exhaustive Per-Header Layer C (`ADR-010` Option 2) Audit & User Gate

1. **Stage C Pre-Step (`tools/phase0/extract_layer_c_inventory.py`):**
   - Extract 100% of public headers across all Layer C components directly from ESP-IDF v6.1 (plus `esp-idf-v61` `build`/component include dirs so internal vs. exposed headers are crystal clear):
     - **Shard `L1` (BLE NimBLE):** `components/bt/host/nimble/**` public `.h` + `components/bt/porting/nimble/include/**` (~53 headers).
     - **Shard `L2` (Networking & Out-of-S1 Thread):** `components/lwip/src/include/**` + `components/lwip/include/**` + `components/http_parser/**` + `components/openthread/**` public `.h` (~282 headers; `openthread` verified for `Out-of-S1` gating via CMake/`soc_caps.h`).
     - **Shard `L3` (Crypto & Serialization):** `components/mbedtls/mbedtls/include/**` + `components/mbedtls/mbedtls/tf-psa-crypto/include/**` + `components/mbedtls/port/include/**` + `components/protobuf-c/**` public `.h` (~71 headers). *(Confirm exact TF-PSA-Crypto directory path dynamically from `idf_v61_header_manifest.json` rather than assuming!)*
     - **Shard `L4` (Storage & POSIX/Libc):** `components/fatfs/**` public `.h` + `components/pthread/include/**` + `components/esp_libc/platform_include/**` (verify exact `components/fatfs` & `components/esp_libc` include tree cleanly; ~39 headers).
   - For every header, pre-populate LOC and query `codebase-memory-mcp` CLI (`--args-file`) for inbound `#include` / symbol references in **`esp-idf-v61`** and **`motivating-firmware-project`** to seed `docs/phase0/shards/L1..L4_input.json`.

2. **Stage C Execution (4 Isolated `'pro'` Shards):**
   - Spawn 4 `phase0-mcp-analyst` (`'pro'`) subagents (respecting WS 0.3 `beruang-lsp-mcp` concurrency cap: either all 4 concurrently if `clangd.exe == 1`, or serialize/gate `beruang-lsp-mcp` tool usage to 1 worker at a time while others run `codebase-memory-mcp`).
   - Each worker reads `MCP_TOOLING_PLAYBOOK.md`, `LAYER_C_AUDIT_RUBRIC.md`, and its own `L<n>_input.json`, uses `codebase-memory-mcp` + `beruang-lsp-mcp` on non-trivial headers (instead of guessing from filenames), emits every header matching the Section 4 JSON schema of `LAYER_C_AUDIT_RUBRIC.md`, and escalates genuinely ambiguous cases via `ESCALATION_REQUIRED`.
   - Orchestrator saves responses to `docs/phase0/shards/L1_classification.json`..`L4_classification.json` and verifies 100% shard input-to-output header parity by script BEFORE launching Stage D.

3. **Stage D Independent Red-Team Audit (2 Fresh `'inherit'` Auditors):**
   - Spawn **2 fresh zero-context `phase0-redteam-auditor` (`'inherit'`)** workers strictly via `invoke_subagent` (NEVER `swarm`):
     - **Auditor A:** Shards `L1` + `L2`
     - **Auditor B:** Shards `L3` + `L4`
   - Mandatory enforcement: Each auditor inspects raw ESP-IDF headers and runs independent `codebase-memory-mcp` / `beruang-lsp-mcp` queries (checking `motivating-firmware-project`, `protocomm_ble.h`, `esp_crt_bundle.h`, `sntp`, `mbedtls/test_apps`, and `openthread` `SOC_IEEE802154_SUPPORTED` gating) **before** reading `L1..L4_classification.json`.
   - Orchestrator persists outputs to `docs/phase0/shards/audit_L1L2.md` and `docs/phase0/shards/audit_L3L4.md`.

4. **Stage E Orchestrator Synthesis, Automated Verification & Mandatory Stop:**
   - Resolve all `ESCALATION_REQUIRED` entries and Red-Team `BLOCKER` / `MAJOR` findings (spawning a fresh clean-room `'inherit'` Arbiter if any dispute has legitimate architectural tension where Orchestrator framing could bias the call).
   - Generate final consolidated deliverables:
     - `docs/phase0/layer_c_decisions.json` (100% of Layer C headers)
     - `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md` (Executive summary grouped by classification bucket `Include-Opt1` / `Include-Micro` / `Include-Bounded-PSA` / `Defer-Opt3` / `Exclude-Forever` / `Out-of-S1` + Red-Team resolution notes + complete per-header appendix table)
   - Write and run `tools/phase0/verify_phase0_gates.py` verifying:
     1. 100% Header Accounting Invariant across all `146` components (`0` missing, `0` duplicated).
     2. 100% Test-Suite Mapping across all `98` `test_apps/` suites (`2,157` `TEST_CASE`s accounted for, `S0`/`S1`/non-S0 tags populated).
     3. 100% of Layer C headers classified in `layer_c_decisions.json` with valid enums, non-empty rationales, zero unresolved `escalation_flag` entries, and `0` open `BLOCKER`s from Stage D.
     4. Chunk LOC caps checked (`0` unresolved chunks > 12K LOC).
     5. Workspace root `esp-idf-cpp` still builds cleanly on `esp32` (`idf.py build` + S0/S1 GCC `-fsyntax-only` gate green).
   - Update [`README.md`](../../../README.md) status table (`Pre-Phase 0` → **Completed**, `Phase 0` → **Awaiting User Layer C Approval (`ADR-010`)**) and create a GPG-signed commit per [`AGENTS.md`](../../../AGENTS.md) §6 (keeping uncommitted scratch clean).
   - **HALT cleanly** and present the executive Layer C recommendation summary + clickable artifact links for user approval.

---

## 5. Concise 3-Layer Subagent Prompt Templates (Use Instead of Repeating Boilerplate)

Keep every `invoke_subagent` `Prompt` focused cleanly using the 3-Layer pattern from [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md) §6:

### Template 1 — Stage C Layer C Shard Analyst (`phase0-mcp-analyst`, `'pro'`)
```text
[LAYER 1 — PLAYBOOKS: read_file BEFORE STARTING]
1. ${WORKSPACE_ROOT}\docs\playbooks\MCP_TOOLING_PLAYBOOK.md
2. ${WORKSPACE_ROOT}\docs\playbooks\LAYER_C_AUDIT_RUBRIC.md

[LAYER 3 — TASK DELTA FOR SHARD <L1|L2|L3|L4>]
- Scope Input JSON: ${WORKSPACE_ROOT}\docs\phase0\shards\L<n>_input.json
- Shard-Specific Rules & Focus:
  <Insert ONLY shard delta, e.g. for L2: verify openthread S3+ gating in CMake/soc_caps before tagging Out-of-S1; check protocomm_ble.h + network_provisioning deps; note beruang-lsp-mcp concurrency rule from WS 0.3>
- Escalation Rule: Do NOT guess unsettled policy boundaries; complete unblocked rows and emit ESCALATION_REQUIRED items cleanly.
- Output: Return a valid JSON array matching LAYER_C_AUDIT_RUBRIC.md Section 4 with 100% of headers in L<n>_input.json (zero omissions, zero duplicates), plus any ESCALATION_REQUIRED block.
```

### Template 2 — Stage D Fresh Red-Team Auditor (`phase0-redteam-auditor`, `'inherit'`)
```text
[LAYER 1 — PLAYBOOKS: read_file BEFORE STARTING]
1. ${WORKSPACE_ROOT}\docs\playbooks\INDEPENDENT_AUDIT_PLAYBOOK.md
2. ${WORKSPACE_ROOT}\docs\playbooks\MCP_TOOLING_PLAYBOOK.md
3. ${WORKSPACE_ROOT}\docs\playbooks\LAYER_C_AUDIT_RUBRIC.md

[LAYER 3 — AUDIT SCOPE <L1+L2 | L3+L4>]
- Phase 1 (DO FIRST, BEFORE opening classification JSONs): Inspect raw ESP-IDF headers listed in docs/phase0/shards/L<a>_input.json and L<b>_input.json using codebase-memory-mcp (projects: esp-idf-v61, motivating-firmware-project) and beruang-lsp-mcp to form your independent baseline.
- Phase 2 (ONLY AFTER Phase 1): Read docs/phase0/shards/L<a>_classification.json and L<b>_classification.json and audit strictly per INDEPENDENT_AUDIT_PLAYBOOK.md.
- Output: Return the complete Markdown Audit Report matching INDEPENDENT_AUDIT_PLAYBOOK.md Section 3.
```
