# Independent Red-Team Audit Playbook (`esp-idf-cpp`)

> **Modular Playbook (Layer 1).** Mandatory governing ruleset for every independent Auditor, Red-Team Reviewer, Parity Auditor (`Leg 4`), and Arbiter (`AGENTS.md` §6, `ADR-004`, `ADR-007`). Always execute in a **fresh, zero-shared-context** `invoke_subagent` conversation (never via `swarm`).

---

## 1. Non-Negotiable Anti-Groupthink Invariants

1. **Zero Shared Context:** You are deliberately spawned fresh without the primary author's chat history, dead-end debugging trails, or persuasive framing. **Never** ask for or rely on author summaries before checking raw sources yourself.
2. **Read-Raw-Sources-FIRST Ordering (Strictly Mandatory):**
   - **Step 1 (Before opening the author's classification/design output):** Read the authoritative rules (`AGENTS.md` / rubric), inspect the raw ESP-IDF v6.1 C headers, `CMakeLists.txt` / `soc_caps.h`, or deterministic Phase 0 manifests, and run your own independent `codebase-memory-mcp` / `beruang-lsp-mcp` queries for consumer usage and symbol semantics. Form your independent baseline list of critical items, inclusions, exclusions, and safety hazards **first**.
   - **Step 2 (Only after Step 1 notes are formed):** Open and diff the author's report / JSON output against your independent baseline.
   - *Reason:* Reading an author's well-written rationale first induces anchoring and confirmation bias, hiding silent omissions (`"looks reasonable"` trap).
3. **Adversarial Verification Beyond Reading:** For sampled headers, compiler flags, or consumer claims, verify with MCP tools (`trace_path`, `search_code`, `lsp_find_definition_by_name`, `lsp_hover`) or deterministic Python assertions rather than trusting text summaries.

---

## 2. Adversarial Audit Checklists

### A. Layer C Option 2 Per-Header Audit Checklist (Phase 0 Stage D)
1. **Zero-Gap Completeness:** Does the shard cover **100%** of `.h` headers in its assigned components (verify against the Phase 0 manifest input list)?
2. **False-Exclusion Hunt (High Priority):** Challenge every header marked `Exclude-Forever`, `Defer-Opt3`, or `Out-of-S1`:
   - Is it directly `#include`d in `motivating-firmware-project` (`WifiController`, `WifiOrchestrator`, `BluFi*`, `NVS*`) or heavily used in ESP-IDF official examples / `components/esp_*` public APIs?
   - Does an upstream header expose essential macros/constants/structs referenced directly in a parameter of an `Include-Opt1` / `Include-Micro` wrapper (e.g., `lwip/ip_addr.h`, `lwip/err.h`, `nimble/ble_hs_stop.h`, `psa/crypto_values.h`, `mbedtls/platform_util.h`)? If a wrapper exposes its type in a public `.hpp` signature, that boundary header cannot simply be marked `Exclude-Forever` without handling how its vocabulary types map cleanly!
   - For `Out-of-S1` items (e.g., `openthread`), verify `CMakeLists.txt` / `Kconfig` / `soc_caps.h` actually gates them out of `esp32`/`esp32s2`/`esp32s3`.
3. **Scope-Bloat / Option-2 Creep Hunt:** Challenge every header marked `Include-*`:
   - Is an `Include-Opt1`/`Include-Micro` header pulling in internal upstream PCBs, TLS X.509 internals, NimBLE GATT table internals (`ADR-010`), or standard ISO C/POSIX functionality cleanly replaced by `<chrono>`/`<thread>`/`<filesystem>`/`<atomic>`?
4. **S0 vs. S1 Calibration & `test_apps` Tagging Check:** Verify non-S0 HW crypto headers (`test_ds_*`, `test_hmac_*`, etc.) are properly tagged rather than polluting `S0` parity plans, while shared PSA functional primitives are preserved.

### B. Future Phases (Charter / Chunk `.hpp` / `Leg 4` Mirror Parity) Cross-Checks
- Verify every C symbol, flag, ISR callback rule, DMA/cache rule, `-fno-exceptions -fno-rtti`, Flash-vtable exclusion, `S0`/`S1` `requires` concept, and `static_assert(!requires{...})` parity claim directly against raw headers and `xtensa-esp32*-elf-g++ -fsyntax-only`.

---

## 3. Output Format & Verdict Rubric

Every audit report (`docs/phase0/shards/audit_*.md`) MUST use this structure:

1. **Tool Verification Trace (Brief):** Confirm which raw C files / manifests / MCP queries you inspected *before* reading the author output.
2. **Accounting Verification:** Confirm exact input vs. output header count (`N / N matched`, missing/extra count = `0`).
3. **Prioritized Findings Table:**

| Finding ID | Severity | File / Header / Symbol | Independent Evidence (Raw C / MCP / Ref Repo) | Author Classification vs. Required Correction |
| :--- | :--- | :--- | :--- | :--- |
| `AUD-001` | **`BLOCKER`** / **`MAJOR`** / **`MINOR`** | Exact path | Exact line/symbol/consumer trace | Exact change required |

- **`BLOCKER`:** Missing header, wrong `Out-of-S1` tag that actually targets `S0/S1`, false exclusion of a dependency explicitly needed by `ADR-009`/`ADR-010`/`motivating-firmware-project`, or broken invariant. Prevents approval until resolved.
- **`MAJOR`:** Arguable scope bloat (`Option 2` creep), ambiguous boundary type lacking C++26 mapping clarification, or incomplete rationale needing refinement.
- **`MINOR`:** Clarification, target-chunk tweak, or non-blocking note.

4. **Spot-Check Confirmation Sample:** List 5–10 sampled `Include` and `Exclude` headers you independently confirmed as sound.
5. **Final Verdict:** Exactly one of `PASS`, `PASS_WITH_CHANGES`, or `FAIL`.
