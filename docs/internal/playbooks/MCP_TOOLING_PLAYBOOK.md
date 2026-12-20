# MCP Tooling & Code Intelligence Playbook (`esp-idf-cpp`)

> **Modular Playbook (Layer 1).** Referenced by path from [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md) and [`07_PHASE_0_EXECUTION_PLAN.md`](../planning/07_PHASE_0_EXECUTION_PLAN.md). Read before starting any code-intelligence, classification, build, or audit task.

---

## 1. Core Mandate: Why MCP + Deterministic Tooling Beats Naive File Sweeps

ESP-IDF v6.1 spans **146 components**, **836 `components/*/include` headers**, **447 Doxyfile entries**, **235 `.rst` API docs**, and **2,157 `TEST_CASE`s across 709 test files**, plus external reference code in `motivating-firmware-project`.
- **Naive approach failure:** Scanning dozens of headers with `read_file` or broad regex `Select-String` burns tens of thousands of context tokens, misses cross-file call edges (`#ifdef` branches, typedef chains), and still overlooks non-Doxyfile headers.
- **MCP-first approach:** Use **graph queries (`codebase-memory-mcp`)** to find *who references what* across all 3 repos in one bounded call, **compiler-accurate LSP (`beruang-lsp-mcp`)** to resolve C/C++ semantics and macros on exact targets without guessing coordinates, **Registry/IDF MCPs** for external component seams & builds, and **deterministic Python scripts** only where 100%-zero-gap filesystem accounting is mandatory.

> [!IMPORTANT]
> **Subagent Permission & Schema Rules (Verified Antigravity Behavior):**
> 1. **Built-in `research` subagent limitation:** The built-in `research` subagent runs in a read-only sandbox with **no MCP access and no shell execution**. Any subagent that needs MCP tools must be spawned from a role registered with `define_subagent(..., EnableMCPTools=True)`.
> 2. **Lazy MCP Schema Rule:** All MCP servers here are lazy-loaded. Before invoking any MCP tool for the first time in a conversation, `read_file` its 1-line JSON schema at `${USER_HOME}\.gemini\antigravity\mcp\<serverName>\<toolName>.json` to confirm exact parameter names and defaults.

---

## 2. Tool Selection Decision Matrix

| Task Need | Primary Tool (Use First) | Fallback / Cross-Check | Never Do This |
| :--- | :--- | :--- | :--- |
| Find every ESP-IDF component, test, or `motivating-firmware-project` consumer of a C header/symbol | `codebase-memory-mcp`: `trace_path`, `search_graph`, `search_code(mode="compact")` | Cypher `query_graph` | Reading whole component directories with `read_file` |
| Jump straight to a C/C++ symbol definition or workspace references by name (0 coordinates!) | `beruang-lsp-mcp`: `lsp_find_definition_by_name`, `lsp_find_references_by_name` | `search_graph` → `get_code_snippet` | Calling `lsp_hover` with guessed line/column |
| Resolve `#ifdef SOC_*`, macro expansions, `sizeof`, deduced `auto`, template types | `beruang-lsp-mcp`: `lsp_document_symbols` → derived-coord `lsp_hover`, `lsp_inlay_hints` | Read preprocessor branch directly | Guessing active `esp32`/`s2`/`s3` macro branch by eye |
| Live C++26 concept, designator & strict IWYU checks while editing headers | `beruang-lsp-mcp`: `lsp_wait_for_diagnostics` → `lsp_diagnostics` | Authoritative `xtensa-esp32*-elf-g++ -fsyntax-only` | Relying solely on LSP without compiler gate (`ADR-013`) |
| Discover external component versions & API seams (`network_provisioning`, `mqtt`, `mdns`, `esp-modbus`) | `esp-component-registry`: `search_components` → `fetch_component_detailed_information` | Web search only if registry MCP fails | Hardcoding assumptions from older ESP-IDF versions |
| Build or switch active target in workspace root harness | `esp-idf-tools`: `set_target(project_dir=null)`, `build_project(project_dir=null)` | Explicit IDF venv Python `idf.py` command | Editing `build/` manually |
| **100% Zero-Gap Header / Test Accounting (`ADR-010`)** | **Deterministic Python 3.14 script** scanning filesystem + `Doxyfile*` + `.rst` + cross-checking `codebase-memory-mcp` | `check_index_coverage` / `query_graph(graph="missed")` | Assuming `codebase-memory-mcp` alone proves zero unindexed files |

---

## 3. Server-by-Server Concrete Usage Recipes

### A. `codebase-memory-mcp` (`v0.11.0` — Macro Repo Graph & Reference Search)

#### Canonical Project Names (Indexed in Phase 0 Workstream 0.1)
- `esp-idf-v61` → `${IDF_PATH}` (**READ-ONLY; ALWAYS `persistence: false`**)
- `esp-idf-cpp` → `${WORKSPACE_ROOT}` (`persistence: false` unless explicitly changed)
- `motivating-firmware-project` → `${MOTIVATING_PROJECT_PATH}` (**READ-ONLY; ALWAYS `persistence: false`**)

*(Verify exact active project names via `list_projects` first; `persistence: false` stores graphs under AppData so zero `.codebase-memory/` files are ever written into read-only upstream directories.)*

#### High-ROI Query Patterns (Keep Outputs Compact!)
1. **Before reading a C header from scratch — check declarations compactly:**
   - `get_file_outline(project="esp-idf-v61", file_path="components/bt/porting/nimble/include/nimble/nimble_port.h", limit=100, format="tree")`
2. **Find symbol definitions + graph fan-in/fan-out (`in`/`out` degree) across 146 components:**
   - `search_graph(project="esp-idf-v61", name_pattern="protocomm_ble_.*", file_pattern="*protocomm*", limit=50, max_output_tokens=3200)`
   - Read exact definition source cleanly: `get_code_snippet(project="esp-idf-v61", qualified_name="<qn_from_search_graph>", source_mode="auto")`
3. **Trace who calls or depends on a Layer C function (replaces 10+ greps!):**
   - `trace_path(project="esp-idf-v61", function_name="nimble_port_init", direction="inbound", depth=3, include_tests=false, max_output_tokens=3200)`
   - Run the same check against `project="motivating-firmware-project"` to verify real-world usage in `WifiController`/`ProvisioningClient`/`ProvisioningSecurity`!
4. **Graph-ranked text/literal/macro search (including `.h` `#include` directives and `TEST_CASE(` macros):**
   - `search_code(project="esp-idf-v61", pattern="esp_crt_bundle.h", mode="compact", limit=20)`
   - Always pass `path_filter` or `file_pattern` when scoping to a single component (`path_filter="components/lwip"` or `"components/mbedtls"`) so output stays small and cheap.
5. **Multi-hop / aggregation queries with Cypher (`query_graph`):**
   - Check `get_graph_schema` once if writing custom Cypher; paginate large results via `cursor`, NEVER omit limits (`max_rows=200`, `max_output_tokens=3200`).
6. **Completeness honesty & coverage verification (`check_index_coverage`):**
   - Always verify indexed scope before trusting absence: `check_index_coverage(project="esp-idf-v61", scopes=["components/lwip/include"], diagnostics="summary")` and/or `query_graph(project="esp-idf-v61", graph="missed", query="...")`.
   - Remember tool docs explicitly state: *clean coverage is not proof of completeness* — use filesystem Python enumeration when 100% header accounting is mandatory.
7. **CLI Fallback (for Python scripts or shell subagents):**
   - `codebase-memory-mcp.exe cli --args-file <json_file> <tool_name>` (Note: passing raw positional JSON strings on the command line is deprecated in `v0.11.0`; use flags or `--args-file`).

---

### B. `beruang-lsp-mcp` (`esp-clangd` 21.1.3 — Micro Semantic Oracle, Strictly Read-Only)

Configured in [`.agents/mcp_config.json`](../../../.agents/mcp_config.json) with `LSP_ENABLED_LANGUAGES="cpp"` and `LSP_EXTRA_READONLY_ROOTS="${IDF_PATH}"`.

> [!CAUTION]
> **Hard Concurrency & Read-Only Rules (`ADR-011`, `ADR-013`):**
> - Host has **7.7 GB total RAM**. Obey the Phase 0 Workstream 0.3 concurrency rule (`docs/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`) before fanning out parallel `beruang-lsp-mcp` subagents.
> - **Read-only only:** Never invoke edit-applying LSP actions; workspace edits must use native Antigravity `write_file`/`edit_file`. External paths under `${IDF_PATH}` work transparently for all read-only inspection tools (`lsp_hover`, `lsp_document_symbols`, `lsp_diagnostics`, etc.) via `LSP_EXTRA_READONLY_ROOTS`.

#### 1. Zero-Coordinate 1-Step Lookups (Preferred First Step)
Avoid manual line/column math whenever looking up known symbol names:
- **`lsp_find_definition_by_name`:**
  - `symbolName`: e.g. `"idf_cpp::core::Error"`, `"protocomm_ble_start"`, `"psa_hash_operation_t"`
  - `fileHint`: optional path substring (e.g. `"mbedtls"` or `"idf_cpp/core"`)
  - `includeSnippet: true`, `maxMatches: 5`, `maxSnippetLines: 80`, `language: "cpp"`
- **`lsp_find_references_by_name`:**
  - `symbolName`: exact or C++ `::`-qualified name
  - `contextLines: 2`, `maxMatches: 5`, `maxReferencesPerMatch: 50`, `language: "cpp"`

#### 2. Derived-Coordinate Inspection (`ADR-012` + `0`-Based Indexing!)
> [!WARNING]
> **Critical Indexing Rule:** `beruang-lsp-mcp` (`lsp_hover`, `lsp_inlay_hints`, `lsp_prepare_call_hierarchy`) uses **0-based** `line` and `character` (`minimum: 0`), whereas PowerShell `Select-String` `.LineNumber` and `read_file` line numbers are **1-based**!
> Always convert:
> - `line_0based = line_1based - 1`
> - `character_0based = match.Index` (PowerShell `Select-String` `.Matches[0].Index` is already 0-based!) — or read the exact `selectionRange.start.{line, character}` directly from `lsp_document_symbols`.

Workflow when inspecting macros, types, or call hierarchies:
1. Call `lsp_document_symbols(filePath="...")` (or `Select-String` / `search_code`) to locate exact target symbol line & column.
2. Call `lsp_hover(filePath="...", position={"line": <0based>, "character": <0based>})` to expand `#define`/`SOC_*` macros, evaluate `typedef` aliases, or check `sizeof`/deduced types.
3. Call `lsp_inlay_hints(filePath="...", startLine=0, endLine=150, maxResults=100)` when reviewing C++26 headers for `auto` deduction clarity, parameter names, and implicit conversions.
4. For template/function call graphs beyond Tree-Sitter: `lsp_prepare_call_hierarchy(...)` → `lsp_incoming_calls` / `lsp_outgoing_calls`.
5. After any native `write_file`/`edit_file` in workspace C++ files: call `lsp_wait_for_diagnostics(filePath="...", settleMs=250, timeoutMs=5000)` before trusting `lsp_diagnostics(filePath="...")`.
6. **Authoritative Gate (`ADR-013`):** LSP green checks **never** replace `xtensa-esp32*-elf-g++ -std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only` or `idf.py build`.

---

### C. `esp-component-registry` (External Component Discovery)

Use ONLY for managed Registry components external to the v6.1 IDF tree (primarily Chunk `C13` Annex & future upgrades):
1. `search_components(query="network_provisioning")` (or `"mqtt"`, `"mdns"`, `"esp-modbus"`) to verify exact `namespace_name` (`"espressif"`) and `component_name`.
2. `fetch_component_detailed_information(namespace_name="espressif", component_name="...")` to inspect latest v6.1-compatible versions, dependencies, and Kconfig/README API surfaces without ungrounded web searches.

---

### D. `esp-idf-tools` (Workspace Build & Target Orchestration)

Configured against `${WORKSPACE_ROOT}`:
- Pass **`project_dir: null`** (never hardcode another directory unless explicitly instructed).
- `set_target(target="esp32", project_dir=null)` (note: changing target reconfigures `build/` and triggers `touch_sync` when built; remember `CONFIG_COMPILER_CXX_EXCEPTIONS=n` / `CONFIG_COMPILER_CXX_RTTI=n` checks).
- `build_project(project_dir=null)` runs full `idf.py build` and refreshes root `compile_commands.json` via `touch_sync`.
- Whenever running parallel syntax checks on independent `.hpp` files without mutating `build/`, prefer stateless `xtensa-esp32*-elf-g++ -fsyntax-only` (`ENVIRONMENT_AND_SHELL_PLAYBOOK.md`) instead of calling `set_target`/`build_project` concurrently.

---

## 4. Universal Anti-Patterns Checklist

- [ ] **Never** spawn `research` expecting it to run MCP calls (it has no MCP access).
- [ ] **Never** index `${IDF_PATH}` or `${MOTIVATING_PROJECT_PATH}` with `persistence: true`.
- [ ] **Never** read 5+ consecutive raw header files when 1 `search_graph` / `get_file_outline` / `lsp_find_definition_by_name` call answers the question in 200 tokens.
- [ ] **Never** guess `(line, character)` for `lsp_hover` or forget the `1-based → 0-based` line subtraction (`LineNumber - 1`).
- [ ] **Never** run raw `read_file` sweeps as a substitute for deterministic Python scripts on 100%-accounting tasks (`ADR-010`).
