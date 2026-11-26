# Multi-Agent Delegation Strategy & Guidelines (`idf-cpp`)

> [!IMPORTANT]
> **Governing Orchestration Standard (Phases 0–6).**
> This document establishes how any primary Coordinator (**Gemini 4 Neon (High)** for heavily delegated waves such as Phase 0, or **Orchestrator (Neon)** for direct implementation waves) decomposes work, selects Antigravity execution primitives and model tiers, isolates or preserves context, escalates unresolved decisions, and packages instructions across `${WORKSPACE_ROOT}`. It complements [`AGENTS.md`](../../AGENTS.md) and [`docs/DECISIONS.md`](../DECISIONS.md) (`ADR-004`–`ADR-007`, `ADR-011`–`ADR-013`).

---

## 1. Grounded Antigravity Execution Model & Tier Mapping

Official Antigravity documentation and workspace tool contracts separate **orchestration topology** (standalone coordinator vs. `Orchestrator` plan↔execute turns vs. `invoke_subagent` vs. `run_workflow` vs. `swarm`) from **model/effort granularity**. Effective delegation requires matching the right mechanism to the constraint that dominates the task:

| Mechanism | Official Model / Effort Control | Context & Visibility Behavior | Primary Fit in `idf-cpp` |
| :--- | :--- | :--- | :--- |
| **Standalone Coordinator (`Gemini 4 Neon (High)`)** *(Recommended for delegated waves)* | Fixed single model (`gemini-4-neon-high`, configurable thinking level). Zero automatic phase switches; every `Model="inherit"` subagent is **unconditionally `gemini-4-neon-high`**. | Holds unified session history with zero plan↔execute handoff friction. | **Phase 0** and heavily delegated coordination/audit waves where bulk scripting/sharding is offloaded to `'pro'`/`'flash'` subagents and `'inherit'` audits must never silently downgrade. |
| **Orchestrator Direct** (`Orchestrator (Neon)`) | **Fixed pairing:** **Gemini 4 Neon** (`gemini-4-neon-high`) plans/reviews; **Gemini 4 Hydrogen** (`gemini-4-hydrogen-xhigh`) executes after `exit_plan_mode`. Effort is **fixed** (`/effort` unsupported). | Holds full session history across plan↔execute handoffs. **Critical R4 rule:** `inherit` snapshots whichever half issues the call! | Single-conversation implementation waves where the main agent writes substantial `.cpp`/test code directly rather than delegating bulk edits. |
| **`invoke_subagent` / `define_subagent`** | Accepts 4 coarse platform-managed tiers only: `'inherit'`, `'pro'`, `'flash'`, `'flash_lite'`. **No independent effort parameter** is exposed on `invoke_subagent`. | **Strictly isolated** clean context (zero parent history). Reports privately to parent. Supports boolean least-privilege sandboxing (`EnableWriteTools`, `EnableMCPTools`, `EnableSubagentTools`). | Blind analysts (`Leg 1`/`Leg 2`), Independent Red-Team Audits, Arbiters, Blind Test Mirroring (`Leg 3`), Parity Audits (`Leg 4`), clean-room judgment delegation. |
| **`run_workflow`** | Same 4 coarse tiers (`'inherit'`, `'pro'`, `'flash'`, `'flash_lite'`), plus direct deterministic `call_tool()` orchestration in Python (`python3` on `PATH` verified as Python 3.14.4). | Isolated per-agent context with enforced JSON `finish` schema. One `parallel()` failure cancels sibling branches. | Deterministic multi-item sweeps with uniform JSON extraction schemas where retry isolation per item is unnecessary. *(Use `invoke_subagent` when independent checkpointed retry is preferred per `ADR-004`.)* |
| **`swarm`** | Exposes **exact model IDs + explicit effort variants** (`low`, `medium`, `high`, `xhigh`), e.g. `gemini-4-neon-{low,medium,high,xhigh}`, `gemini-4-hydrogen-{low,medium,high,xhigh}`, `gemini-4-carbon-{low,medium,high}`, `gemini-4-argon-{low,medium,high}`, `gemini-3.8-flash-{low,medium,high}`. | **Shared public message board** (`@mentions`) visible to all swarm members. Workers cannot be blind-isolated from one another. | Collaborative interface convergence where shared visibility is beneficial — specifically **Phase 4 Option 4A Seam-Only Council** (`ADR-005`). |

### Measured `invoke_subagent` Tier Mapping (Empirical R1–R4, 2026-11-24)

Measured with [`tools/calibration/SUBAGENT_MODEL_PROBE.md`](../../tools/calibration/SUBAGENT_MODEL_PROBE.md) via the per-step `model` field in `transcript_full.jsonl` across four runs (**R1** Orchestrator Plan Phase, **R2** Plain Neon High, **R3** Plain Hydrogen High, and **R4** Orchestrator Plan → `exit_plan_mode` Execution → `enter_plan_mode` Plan round-trip). Subagent self-reports were `unknown` in every case, so only the transcript `model` field is authoritative evidence.

| `Model` value | Parent = Neon (High) or Orchestrator Plan Phase | Parent = Orchestrator Execution Phase *(after `exit_plan_mode`)* | Parent = Hydrogen (High) | Conclusion |
| :--- | :--- | :--- | :--- | :--- |
| **`'inherit'`** | `gemini-4-neon-high` | `gemini-4-hydrogen-xhigh` *(non-tiered)* | `gemini-4-hydrogen-high` | Snapshots the **exact concrete model + effort the parent is running when it issues `invoke_subagent`**. Subagents **never** receive `exit_plan_mode` or `enter_plan_mode` and stay single-model for life. |
| **`'pro'`** | `gemini-4-hydrogen-tiered-xhigh` | same | same | Fixed regardless of parent: **Hydrogen "tiered" at xhigh effort**. *Not* Neon-class. |
| **`'flash'`** | `gemini-4-hydrogen-tiered-high` | same | same | Fixed regardless of parent: **Hydrogen "tiered" at high effort**. |
| **`'flash_lite'`** | `gemini-3.5-flash-lite` | same | same | Fixed: Gemini 3.5 Flash-Lite. Observed replies were tersest and generic, matching its profile. |

**Consequences for delegation:**

1. **To guarantee Neon-class reasoning in a subagent, use `'inherit'` from a parent running `gemini-4-neon-high`.** `'pro'` is **not** a Neon upgrade; it is Hydrogen at xhigh effort.
2. **Prefer standalone `Gemini 4 Neon (High)` for heavily delegated phases (e.g., Phase 0):** Because bulk scripting/sharding already runs on Hydrogen via `'pro'`/`'flash'`, running the coordinator itself on standalone **Gemini 4 Neon (High)** eliminates any risk of an execution-phase turn silently downgrading a Red-Team Auditor or Arbiter (`Model="inherit"`) to `gemini-4-hydrogen-xhigh`.
3. **Mandatory `Orchestrator (Neon)` safeguard (when used in later coding waves):** If an `Orchestrator (Neon)` parent has called `exit_plan_mode` (e.g., to write files or run builds), it **MUST** call `enter_plan_mode` to return to `gemini-4-neon-high` *before* launching any `'inherit'` Neon auditor or arbiter. Conversely, launching `'inherit'` during the execution phase intentionally yields non-tiered `gemini-4-hydrogen-xhigh`.
4. **`'pro'` vs. `'flash'` differ only by effort** (xhigh vs. high) on the Hydrogen "tiered" pool (`tiered` is an undocumented Antigravity backend routing label). Use `'pro'` for harder semantic/script work and `'flash'` for bounded mechanical sweeps.
5. **`'flash_lite'` stays strictly restricted** to trivial single-shot formatting/schema checks, consistent with official Flash-Lite warnings on premature tool termination.

**Task-class assignment (given measured R1–R4 behavior):**

| `Model` | Approved task classes | Prohibited |
| :--- | :--- | :--- |
| **`'inherit'`** *(from `Gemini 4 Neon (High)` or Orchestrator Plan Phase)* | Clean-room critical judgments: Red-Team Audits, Arbiters, cross-domain seam design, Phase 5 Global Audits, anything requiring Neon-class reasoning. | High-volume mechanical scans; launching during an Orchestrator execution phase without returning via `enter_plan_mode` first. |
| **`'pro'`** *(Hydrogen-tiered xhigh)* | Semantic engineering and classification of bounded scope: manifest scripts, GCC/QEMU probes, Layer C shard analysis *where an independent Neon audit follows*, Leg 1 extraction. | Final arbitration; sole judge of an unaudited high-stakes decision. |
| **`'flash'`** *(Hydrogen-tiered high)* | Bounded multi-step execution with strict schemas: registry lookups, MCP spawn tests, header/test tallying. | Subtle UB/ISR/DMA lifetime reasoning. |
| **`'flash_lite'`** *(Gemini 3.5 Flash-Lite)* | Single-shot trivial work only: schema/link/format checks. | Any multi-step tool loop, C/C++ semantics, code generation. |


> [!WARNING]
> **Custom Subagent Hang Bug (`tools:` frontmatter):** Antigravity documentation warns that misspelling or referencing an unmapped tool name in a static `.agents/agents/<name>.md` `tools:` list can cause the subagent process to hang. Always define task subagents dynamically via **`define_subagent`** using its coarse boolean capability flags (`EnableWriteTools`, `EnableMCPTools`, `EnableSubagentTools`) rather than authoring ad-hoc static `tools:` arrays.

---

## 2. Guideline 1 — Right-Sized Cognitive Allocation & The Asymmetric Error Rule

1. **Match tier to decision complexity, not raw token volume.** A 400-line file can be mechanically tallied by `'flash'`, whereas a 20-line ISR DMA ownership trait requires `'pro'` or `'inherit'`.
2. **Enforce the Asymmetric Fuzzy-Boundary Rule.** When uncertainty exists about whether a task needs `'flash'` vs. `'pro'` (or `'pro'` vs. `'inherit'`), **step up one tier**.
   - *Rationale:* Over-provisioning costs tokens *linearly* on one subagent turn; under-provisioning introduces silent omissions, weak error models, or wrong Layer C classifications that propagate downstream into hundreds of `.hpp` contracts and mirrored tests (*exponential* rework cost).
3. **Never substitute prompt length for capability.** If a `'flash'` task keeps needing complex multi-turn edge-case rules in its prompt, that is a signal to promote the task to `'pro'`, not write a fragile 400-line heuristic script inside the prompt.
4. **Hard Prohibition on Swarm for Blind Roles.** Because `swarm` shares one public board across members, **never** use `swarm` for Blind Analysts, Red-Team Auditors, Arbiters, Blind Test Mirror Authors (`Leg 3`), or Parity Auditors (`Leg 4`) — even to chase explicit `low`/`medium`/`xhigh` effort flags. Blindness is non-negotiable (`ADR-004`, `ADR-007`).

---

## 3. Guideline 2 — Decision Sovereignty & Upward Escalation Protocol

Unconstrained subagents either annoy the parent with trivial questions or hallucinate policy decisions when specs have gaps. Resolve this tension by distinguishing **factual uncertainty** from **normative ambiguity**:

### A. What Subagents MUST Resolve Locally (Zero Escalation)
Subagents must resolve all factual questions using `codebase-memory-mcp`, `beruang-lsp-mcp`, filesystem inspection, or compiler probes before reporting back:
- Exact C signatures, preprocessor `#ifdef` guards, `SOC_*_SUPPORTED` flags, or `typedef` definitions.
- Which ESP-IDF components or `motivating-firmware-project` files include/call a symbol.
- Exact command syntax, header paths, line counts, or syntax-check compiler errors.

### B. What Subagents MUST Escalate (Mandatory Stop & Ask Parent)
Lower-tier (`'flash'`, `'pro'`) subagents are **strictly forbidden** from silently guessing on **normative, architectural, or scope-boundary questions** not explicitly settled by [`AGENTS.md`](../../AGENTS.md), [`docs/DECISIONS.md`](../DECISIONS.md), their playbook rubric, or their task prompt—specifically:
- Contradictions between two authoritative docs or between a doc assumption and newly observed ESP-IDF v6.1 headers.
- Borderline classification cases (e.g., whether an unexpected header affects `network_provisioning`, breaches a chunk 12K LOC cap, or alters `ADR-009`/`ADR-010`).
- Repeated tool/environment failures (after 1 bounded retry) or unexpected host resource contention.

**Escalation Behavior:** Complete all remaining *unblocked* items in the assigned shard cleanly, record blockers in a structured `ESCALATION_REQUIRED` section (stating: exact item/path, conflicting rules/evidence observed, 2–3 concrete options with trade-offs, and recommendation), and let the Orchestrator decide (or delegate cleanly).

### C. Decisions Strictly Retained at Orchestrator Level
Never delegate the following to `'flash'` or unguarded `'pro'` workers:
1. Path A vs. Concurrency-Cap / Path B (`lspmux`) runtime concurrency policy (`ADR-013`).
2. Re-balancing or splitting any `C01`–`C18` chunk whose empirical LOC exceeds the 12K hard cap.
3. Amending or interpreting `ADR-001`–`ADR-014` boundaries and resolving `ESCALATION_REQUIRED` conflicts.
4. Resolving disagreements between Authors/Analysts and Red-Team Auditors (resolved directly by Orchestrator or via a clean-room `'inherit'` Arbiter).
5. Presenting final Milestone / Layer C User Approval Gates.

---

## 4. Guideline 3 — Context Sufficiency & Context-Pollution Isolation

Context quality has **two opposing failure modes**:

1. **Context Starvation (Missing Required Context):** A subagent lacking relevant ADRs, rubric criteria, reference-repo constraints, or chip-scope boundaries produces locally plausible but globally incompatible outputs.
   - *Rule:* Supply every agent with the exact governance rules, schema requirements, and upstream dependencies it needs to make sound judgments without guessing.
2. **Context Pollution (Extraneous or Biasing Context):** Including unrelated domain artifacts, verbose tool logs, prior failed attempts, or the author's persuasive rationale degrades attention and creates anchoring/confirmation bias.
   - *Rule:* Enforce **Minimum Sufficient Context** via targeted sharding and zero history leakage. Never load BLE NimBLE context into a FatFS worker or paste unrelated planning history into an extraction brief.

### The Clean-Room Decision Pattern ("Context Subtraction")
Parent agents accumulate sunk-cost framing, hypothesis attachment, and noisy trajectory tokens. Therefore:
> **Rule:** Even when the Orchestrator itself runs a frontier model, if a judgment or tie-break can be evaluated **more objectively with a clean, curated subset of context** than with the Orchestrator's noisy conversation history, **delegate that decision to a fresh clean-room `'inherit'` subagent** seeded *strictly* with the neutral problem statement, raw evidence, and governing ADRs.

---

## 5. Guideline 4 — Subagent Lifecycle: Stateful Reuse vs. Fresh Spawn

An idle `invoke_subagent` conversation consumes **zero active tokens** once its turn ends. Choose between `send_message` (reuse) and `invoke_subagent` (fresh spawn) using this matrix:

| Scenario | Action | Why |
| :--- | :--- | :--- |
| Follow-up questions or edge-case additions within the **same component shard** after an Orchestrator ruling | **Reuse (`send_message`)** | Worker already holds the domain's headers, symbols, and graph structure in warm context; avoids redundant tool sweeps. |
| Iterating on a script or artifact after a failed compiler/verification check where the same author made the bug | **Reuse (`send_message`)** (max 2 iterations) | Author sees exact failure delta immediately. *(If still stuck after 2 tries, spawn fresh or escalate.)* |
| Switching from one component domain / shard / workstream to another | **Spawn Fresh (`invoke_subagent`)** | Prevents prior domain macros, structs, or assumptions from polluting the new domain. |
| Context window bloated by noisy failed commands or unrelated explorations | **Spawn Fresh (`invoke_subagent`)** | Resets signal-to-noise ratio cleanly. |
| **Any Review, Red-Team Audit, Arbiter, Blind Test Extractor (`Leg 1`), Blind Test Mirror (`Leg 3`), or Parity Audit (`Leg 4`)** | **ALWAYS Spawn Fresh (`invoke_subagent`)** | **Non-negotiable invariant (`AGENTS.md` §6):** shared history destroys independence and invalidates audit/parity guarantees. |

*(RAM hygiene note: While idle subagents use zero tokens, never leave unneeded background OS processes running; kill subagents only if finished permanently and not needed for close follow-ups.)*

---

## 6. Guideline 5 — Modular 3-Layer Instruction Constellation (DRY Prompts)

Pasting long boilerplate MCP usage manuals, Windows shell quirks, or C++26 rules verbatim into every `invoke_subagent` prompt wastes parent output tokens, risks prompt drift across waves, and clutters task focus. Instead, assemble every delegation from **3 concise composable layers**:

1. **Layer 1 — Shared Playbooks (Referenced by File Path, Never Inlined):**
   - Point subagents to `read_file` **only** the modular playbooks in [`docs/playbooks/`](playbooks/MCP_TOOLING_PLAYBOOK.md) relevant to their role before starting work:
     - [`MCP_TOOLING_PLAYBOOK.md`](playbooks/MCP_TOOLING_PLAYBOOK.md) — MCP-first tool decision tree, query recipes, coordinate rules.
     - [`ENVIRONMENT_AND_SHELL_PLAYBOOK.md`](playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md) — Windows/PowerShell paths, watchdogs, RAM limits, read-only boundaries (only for agents running shell/compiler tools).
     - [`LAYER_C_AUDIT_RUBRIC.md`](playbooks/LAYER_C_AUDIT_RUBRIC.md) — Phase 0 `ADR-010` per-header classification rubric & schema (only for Layer C analysts/auditors).
     - [`INDEPENDENT_AUDIT_PLAYBOOK.md`](playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md) — Blind audit ordering (`raw headers before author draft`) & severity rubric (only for reviewers/auditors).
2. **Layer 2 — Reusable Role Contracts (`define_subagent` `SystemPrompt`):**
   - Encodes stable role identity, tool permissions (`EnableMCPTools`, `EnableWriteTools`), output schema expectations, and the mandatory `ESCALATION_REQUIRED` clause.
3. **Layer 3 — Task-Specific Delta (`invoke_subagent` `Prompt`):**
   - Supplies **only** what varies per invocation: exact input files/shard slice, any deliberate rule overrides or edge-case notes for that specific component, exact output file path(s), and completion criteria.

*Balance Rule:* Modularity exists to allow clean overrides. Whenever one shard has unique constraints (e.g., Shard L2 tagging `openthread` as `Out-of-S1`, or Classic BT in `C16` being S0-only), state that explicit **Shard Delta** prominently in Layer 3 rather than bloating shared Layer 1 playbooks with single-shard exceptions.

---

## 7. Guideline 6 — Host Resource & MCP Concurrency Discipline

Because this host runs **7.7 GB total RAM**:
- All parallel execution waves must obey the **empirical `clangd` concurrency cap** verified in Phase 0 Workstream 0.3 (`docs/phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md` once generated).
- Whenever parallel fan-out is needed without multiplying `clangd` instances, give parallel analysts `codebase-memory-mcp` (and stateless `xtensa-esp32*-elf-g++ -fsyntax-only` where shell execution is enabled) and reserve concurrent `beruang-lsp-mcp` access within the verified RAM ceiling.
- Every background shell command must pair with a `schedule` watchdog timer (`DurationSeconds` + `TimerCondition="<taskId>"`) so neither Orchestrator nor subagent stalls silently.
