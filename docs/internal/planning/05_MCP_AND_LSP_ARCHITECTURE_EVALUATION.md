# 05 — Code Intelligence (`codebase-memory-mcp`) & LSP MCP Architecture Evaluation

> **Part of the [`esp-idf-cpp` Planning & Research Archive](../../DECISIONS.md).**
> Captures the evaluation of `codebase-memory-mcp`, comparison of 6 LSP-to-MCP servers (`mpsm/mcp-cpp` included, `oraios/serena` dropped), coordinate-derivation rules, Go vs. Node performance analysis, host RAM constraints (7.7 GB), and the upfront `lspmux` multiplexing trial plan.

---

## 1. Dual-Layer Architecture: Macro Graph + Micro Compiler Oracle

Because ESP-IDF v6.1 spans 146 components, 13 SoC targets, and ~130K–165K LOC of headers plus 709 test files, code intelligence is split into two complementary layers:

1. **Macro-Level Repository Graph — `codebase-memory-mcp` (`v0.11.0`, Already Installed):**
   - Verified binary at `${USER_HOME}\AppData\Local\Programs\codebase-memory-mcp\codebase-memory-mcp.exe` (schemas in `${USER_HOME}\.gemini\antigravity\mcp\codebase-memory-mcp\`: `search_graph`, `trace_path`, `query_graph`, `get_file_outline`, `get_code_snippet`, `get_architecture`, `detect_changes`, etc.).
   - Supports both stdio MCP mode **and direct CLI mode** (`codebase-memory-mcp.exe cli --json <tool> ...`), meaning even sandboxed subagents can query the persistent graph.
   - Sees **all 13 SoCs and all 98 `test_apps/` simultaneously**, even files absent from a single target's `compile_commands.json`.
   - *Important operational finding:* Was not enabled in the initial `mcp_config.json` and must be wired via `.agents/mcp_config.json` / workspace settings before Phase 0.
2. **Micro-Level C++26 Compiler Oracle — `esp-clangd` `21.1.3` over LSP MCP:**
   - Binary at `${IDF_TOOLS_PATH}\esp-clangd\esp-21.1.3_20260408\esp-clangd\bin\clangd.exe`.
   - Configured against root `compile_commands.json` + `.clangd` + `--query-driver=${IDF_TOOLS_PATH}/xtensa-esp-elf/*/xtensa-esp-elf/bin/xtensa-esp32-elf-*`.
   - Supplies what Tree-Sitter cannot: **sub-second live C++26 `diagnostics`**, macro/Kconfig expansion & `auto`/`sizeof` **`hover`**, **`inlay_hints`** (designators/deduced types), and **`code_actions`** (strict IWYU include fixes).
   - **Authoritative Fallback:** LSP diagnostics are advisory; **`xtensa-esp32-elf-g++ -std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only`** (and `idf.py build`) remains the stateless, parallel-safe authoritative compiler gate.

---

## 2. Tool-by-Tool Comparison of 6 LSP MCP Candidates

*(Note: `oraios/serena` was explicitly dropped as overly heavy/redundant with `codebase-memory-mcp`; `mpsm/mcp-cpp` and generic multi-LSP wrappers were evaluated on actual useful tools rather than raw tool count.)*

| Useful Tool / Property | Value for `esp-idf-cpp` | `mpsm/mcp-cpp` *(Rust, clangd)* | `isaacphi/mcp-language-server` *(Go, generic)* | `ktnyt/cclsp` *(Node, generic)* | `felipeerias/clangd-mcp-server` *(Node, clangd)* | `axivo/mcp-lsp` *(Generic multi-LSP)* | `Tritlo/lsp-mcp` *(Node, generic)* |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`diagnostics`** | **Critical:** fast C++26 concept, designator & IWYU checks | ❌ *(not exposed)* | ✅ `diagnostics` | ✅ `get_diagnostics` | ✅ `get_diagnostics` | ✅ `get_diagnostics` | ✅ `get_diagnostics` |
| **`hover`** | **Critical:** expands `SOC_*`/`ESP_*` macros, deduced `auto`, `sizeof` | ❌ *(aggregated only)* | ✅ `hover` | ❌ *(missing)* | ✅ `get_hover` | ✅ `get_hover` | ✅ `get_info_on_location` |
| **`definition` & `references`** | Navigates `#ifdef`-active target headers & C++ overloads | ✅ *(via `search_symbols`)* | ✅ **`symbolName`-based** | ✅ **Fuzzy `(l,c)` + `symbolName`** | ✅ `(l,c)`-based | ✅ `(l,c)`-based | ⚠️ Limited |
| **Symbol Discovery** | Resolves exact coordinates in 1 call before hovering | ✅ `search_symbols` | ⚠️ Implicit | ❌ | ✅ Both workspace & doc | ✅ `document_symbols` | ❌ |
| **Call/Type Hierarchy** | Resolves C++26 template/CRTP dispatch beyond Tree-Sitter | ✅ `analyze_symbol_context` | ❌ | ❌ | ✅ Both exposed | ✅ Both (`incoming`/`outgoing`) | ❌ |
| **`inlay_hints`** | Audits deduced types, param names & designators in `.clangd` | ❌ | ❌ | ❌ | ❌ | ✅ `get_inlay_hints` | ❌ |
| **`code_actions` / `rename`** | Strict IWYU missing-include quick-fixes & safe renames | ❌ | ✅ `rename_symbol` | ✅ `rename_symbol` | ❌ | ✅ `get_code_actions` | ✅ `code_actions` |
| **Multi-Build Config** | `esp32` vs. `esp32s2` vs. `esp32s3` databases | ✅ `get_project_details` | ⚠️ 1/instance | ⚠️ `restart_server` | ⚠️ 1/instance | ✅ Multi-workspace `lsp.json` | ⚠️ 1/instance |
| **Native Windows** | Native `${LOCAL_PATH}` paths with `clangd.exe` | ⚠️ WSL2/Docker target | ✅ Native Go `.exe` | ✅ Native Node | ✅ Native Node | ✅ Native | ✅ Native Node |

*(All candidates omit clangd's non-standard `switchSourceHeader` and `textDocument/ast`, neither of which blocks this project since paths are deterministic and `esp-clang.exe -Xclang -ast-dump=json` is already local.)*

### Verdict & Combined Two-MCP Architecture (`ADR-011`)
- **`mpsm/mcp-cpp` rejected:** Omits both `diagnostics` and `hover` (the two highest-leverage tools for C++26 verification) and targets WSL2/Docker rather than native Windows `clangd.exe`.
- **Combined Dual-MCP Architecture Selected:**
  1. **Primary (`isaacphi/mcp-language-server`):** Used first for coordinate-free `diagnostics`, coordinate-free `symbolName` `definition`/`references`, `hover`, and `rename_symbol`.
  2. **Secondary (`axivo/mcp-lsp`):** Reached for specifically when `inlay_hints`, `code_actions`, `document_symbols`, or C++ template `call_hierarchy`/`type_hierarchy` are needed.

---

## 3. Exact vs. Fuzzy Coordinates & Go vs. Node Performance

### Coordinate Discipline (`ADR-012`)
- **Why not ban coordinate tools altogether?** Only `hover` and `rename_symbol` require `(line, column)` in `isaacphi`; banning coordinate tools would sacrifice `hover` (losing macro expansions and `sizeof`/type inspection).
- **Why fuzzy resolution (`cclsp`) is unnecessary (and risky in C headers):** `diagnostics` and `isaacphi`'s `definition`/`references` require **zero** coordinates; moreover, on dense C parameter lists, blind column fuzzing can silently snap onto an adjacent parameter type.
- **Approved Rule:** **`"Never guess coordinates, only derive them."`** Always obtain `line` from `get_file_outline` / `document_symbols` / `search_code` and exact 1-based `column` from regex match indices (`Select-String` `.Index` or `rg --column`).

### Theoretical Go vs. Node Overhead
Because the MCP server is a thin JSON-RPC stdio proxy in front of `clangd`:
- **Wrapper Startup:** Go ~10–30 ms vs. Node ~50–150 ms (global install avoids `npx` download delay) — dwarfed by `clangd` background indexing (minutes).
- **Per-Call Latency:** Go ~1–3 ms vs. Node ~2–8 ms — dwarfed by `clangd` query latency (tens to hundreds of ms, <1% difference).
- **Wrapper RAM:** Go ~10–20 MB vs. Node ~40–80 MB — tiny compared to `clangd`.
- **Decision:** **No performance benchmark experiment is needed**; only a correctness smoke test (`--query-driver`, `diagnostics`, `${LOCAL_PATH}` Windows path resolution) is required.

---

## 4. Host RAM Constraint (7.7 GB) & Upfront `lspmux` Trial Plan (`ADR-013`)

Inspection of the host machine revealed **7.7 GB total RAM (~0.8 GB free at inspection time)** with 12 logical CPUs. Duplicate `clangd` processes or per-subagent `clangd` spawning during parallel waves would force severe memory swapping.

Antigravity's MCP documentation (`https://antigravity.google/docs/mcp.md`) documents stdio (`command`) and remote (`serverUrl`) transports, but does **not** specify whether stdio MCP servers are shared across subagent invocations or spawned per subagent.

### Approved Two-Step Mitigation & Upfront Trial
1. **Trial Option B (`lspmux`) Upfront (Immediately Following Stage 0 Bootstrap):**
   - `lspmux` (formerly `ra-multiplex`, installable via local `cargo install lspmux`) runs a single `lspmux server` daemon managing **one shared `esp-clangd` process** per workspace while exposing stdio shims (`lspmux client --server-path ...`) to both `isaacphi` and `axivo` (and to any subagent-spawned wrapper processes, solving both duplicate-MCP RAM and per-agent spawning simultaneously).
   - **Trial Criteria:** Verify `lspmux` compiles/runs natively on Windows, launches `esp-clangd` with `--query-driver`, measure steady-state `clangd` working-set RAM on `esp-idf-cpp`, and test two concurrent clients reading/editing the same `.hpp`/`.cpp` file cleanly.
2. **Fallback Option A (If `lspmux` Fails on Windows / `esp-clangd`):**
   - Run `isaacphi` with `--background-index` and `axivo` with `--background-index=false`.
3. **Deferred Phase-0 Spawn-Count Check:**
   - Call a configured stdio MCP from parallel subagents and count OS child processes. If Option A fallback is active and subagents spawn new `clangd` instances, restrict LSP access to implementation/leg-3 agents while all other agents rely on stateless `xtensa-esp32-elf-g++ -fsyntax-only` + `codebase-memory-mcp`.
