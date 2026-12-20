# 06 — Upfront LSP MCP & `lspmux` Empirical Trial Report

> **Part of the [`esp-idf-cpp` Planning & Research Archive](../../DECISIONS.md).**
> Documents the empirical Windows trials that settled `ADR-011` and `ADR-013`: why `isaacphi/mcp-language-server` and `@axivo/mcp-lsp` failed, how `esp-clangd` `--resource-dir` was diagnosed, why stock `lspmux v0.3.0` was deferred under **Path A**, and how the locally extended `beruang/lsp-mcp` fork passed Gates 3–5.

---

## 1. Critical `esp-clangd` 21.1.3 Discovery (`--resource-dir`)

Espressif's ESP-IDF v6.1 toolchain splits Clang built-in headers (`float.h`, etc.) into `esp-clang` rather than `esp-clangd`:
- Passing `--resource-dir=${IDF_TOOLS_PATH}/esp-clang/esp-21.1.3_20260408/esp-clang/lib/clang/21` alongside `--compile-commands-dir=${WORKSPACE_ROOT}/build` and `--query-driver=${IDF_TOOLS_PATH}/xtensa-esp-elf/*/xtensa-esp-elf/bin/xtensa-esp32*-elf-*` reduced `clangd --check` on `core.cpp` and `main.cpp` from 5 false errors (`'float.h' file not found`, `no type named 'string_view'`) to **0 compile errors**.

---

## 2. Shortlisted Upstream Candidate Failures

Both originally shortlisted MCPs (`ADR-011` draft) failed both Option B (`lspmux`) and Option A (direct `esp-clangd`) on Windows:

| Candidate | Failure Mode (Option B & Option A) | Root Cause | Disposition |
| :--- | :--- | :--- | :--- |
| `isaacphi/mcp-language-server` (`v0.1.1`) | Option B: `lspmux` rejected `parse initParams.workspaceFolders[0].uri -> invalid port character`; Option A: `hover` failed with `-32602 unresolvable URI`, `definition`/`references` returned `"not found"`, `diagnostics` returned silent empty `"No diagnostics found"` | 19 call sites hardcode `"file://" + path` instead of calling its `internal/protocol/uri.go` `URIFromPath()` helper | **Abandoned & uninstalled** |
| `@axivo/mcp-lsp` (`v1.0.5`) | Crashed immediately on `start_server` (`TypeError: find.default is not a function` at `dist/server/client.js:975`) | Broken ESM default import on Node v26.12.1, aggressive process-wide `SIGTERM` loop, and raw `` `file://${path}` `` URI concatenation | **Abandoned & uninstalled** |

---

## 3. Stock `lspmux v0.3.0` Evaluation (Path B vs. Path A)

`lspmux v0.3.0` compiled and ran natively on Windows (`127.0.0.1:27631`) and passed Gate 2A with a single RFC-3986 raw LSP client (`clangd.exe` at `233.3 MB` WS / `290.1 MB` Private). However, multi-client Gate 3 testing + inspection of `lspmux-0.3.0/src/instance.rs` revealed:
1. **Duplicate `didOpen` dropped (`instance.rs:209–242`):** When Client B already holds a URI open, `lspmux` drops Client A's `textDocument/didOpen` without forwarding it to `clangd` (even if the file changed on disk).
2. **No `publishDiagnostics` cache/replay (`instance.rs:800–805`):** Broadcasts are live-only; if Client A calls `markPending` after Client B's broadcast or joins later, `lsp_wait_for_diagnostics` times out waiting for a re-publication that `clangd` never sends.
3. **`esp-clangd` 21.1.3 capabilities:** `diagnosticProvider` (`textDocument/diagnostic` pull diagnostics) is `None`, and `didChange` with identical text emits no `publishDiagnostics`.

**Decision (`ADR-013`):** Adopt **Path A** (direct `beruang-lsp-mcp → esp-clangd`) now, and defer a ~45-line diagnostic-replay patch to `lspmux` (Path B) unless Phase 0's MCP spawn-count test shows Antigravity spawning per-subagent MCP servers.

---

## 4. Adopted Solution: Locally Extended `beruang/lsp-mcp` (`beruang-lsp-mcp`)

Copied from the local clone (`2841f5b`, preserving Windows/diagnostics/Dart fixes) to `beruang-lsp-mcp` and globally linked via `npm link` (`D:\PACKAGES\node-global\beruang-lsp-mcp.cmd`):

1. **`cpp` Server & `LSP_ENABLED_LANGUAGES`:** Added `cpp` routing driven by `LSP_CPP_COMMAND` / `LSP_CPP_ARGS_JSON`, `getEnabledLanguages()`, `getDocumentLanguageId()` (`.c` → `"c"`), and generalized SHA-256 content-hash unified document sync (`dart` + `cpp`).
2. **`LSP_EXTRA_READONLY_ROOTS`:** Added `safeResolveReadOnly()` for read-only tools (`${IDF_PATH}`) while keeping `safeResolve()` strictly workspace-only for write-preview/validation tools, plus fixed an upstream silent-drop bug in `parseWorkspaceEdit.ts` / `validateWorkspaceEdit.ts` so external URIs emit `outside_workspace` violations instead of `safe: true`.
3. **`lsp_inlay_hints`:** Added `textDocument/inlayHint` support (`inlayHints.ts`, `capabilities.ts`).
4. **1-Step `symbolName` Lookup:** Added `lsp_find_definition_by_name` and `lsp_find_references_by_name` (`symbolLookup.ts`) with C++ `::` / `.` qualifier parsing, `fileHint` filtering, and `DocumentSymbol.selectionRange` identifier resolution.

---

## 5. Verification Summary

- **Fork Unit Tests & Lint (`beruang-lsp-mcp`):** `npm run typecheck`, `npm run build`, `npm test` (**202/202 passing across 27 suites**), and `npm run lint` (`--max-warnings 0`) all exited `0`.
- **Path A Live Trial (Gates 3–5 on `${WORKSPACE_ROOT}`):**
  - **Gate 3 (Process & RAM):** 1 `clangd.exe` (`109.9 MB` WS / `252.4 MB` Private) + 1 `node.exe` (`8.1 MB` WS / `80.5 MB` Private), `0` `lspmux`/`dart` processes, `0` compile errors on `core.cpp` and `main.cpp` (`main.cpp` showed 3 `.clangd` `include-cleaner` warning/info notices).
  - **Gate 4 (Tools & Security):** Verified `lsp_health_check` (`inlayHints: true`), `lsp_list_supported_languages`, `lsp_diagnostics`, `lsp_document_symbols`, external `lsp_hover` on `esp_err.h`, `lsp_workspace_symbols`, `lsp_inspect_symbol`, `lsp_prepare_call_hierarchy` + incoming/outgoing calls, `lsp_code_actions_preview`, `lsp_inlay_hints` (`5` hints), `lsp_find_definition_by_name`, `lsp_find_references_by_name` (`6` cross-file refs), and negative security rejection on `esp_err.h` (`path_outside_workspace` & `outside_workspace`).
  - **Gate 5 (Edit/Revert Sync):** Injected syntax error in `main/main.cpp` detected (`errors=1`, `fresh=True`) and cleared back to `errors=0` upon revert; `git status` clean and 0 leftover processes.
