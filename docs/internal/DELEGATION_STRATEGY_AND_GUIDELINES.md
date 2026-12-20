# Multi-Agent Delegation Strategy & Guidelines (`esp-idf-cpp`)

> [!IMPORTANT]
> **Governing Orchestration Standard (Phases 0–6 & Fast-Track Stage 1A/1B).**
> This document establishes how any primary Coordinator (**Option 1A: `Gemini 4 Neon (Medium)` default with targeted `Neon (High)` audit/arbiter selector flips**, standalone **`Gemini 4 Neon (High)`** when hands-off execution is preferred, or **`Orchestrator (Neon)`** for direct implementation waves) decomposes work, selects Antigravity execution primitives and model tiers, isolates or preserves context, escalates unresolved decisions, and packages instructions across `${WORKSPACE_ROOT}`. It complements [`AGENTS.md`](../../AGENTS.md) and [`docs/DECISIONS.md`](../DECISIONS.md) (`ADR-004`–`ADR-007`, `ADR-011`–`ADR-015`).

---

## 1. Grounded Antigravity Execution Model & Tier Mapping

Official Antigravity documentation and workspace tool contracts separate **orchestration topology** (standalone coordinator vs. `Orchestrator` plan↔execute turns vs. `invoke_subagent` vs. `run_workflow` vs. `swarm`) from **model/effort granularity**. Effective delegation requires matching the right mechanism to the constraint that dominates the task:

| Mechanism | Official Model / Effort Control | Context & Visibility Behavior | Primary Fit in `esp-idf-cpp` |
| :--- | :--- | :--- | :--- |
| **Option 1A Coordinator (`Gemini 4 Neon (Medium)` default + targeted `Neon (High)` flips)** *(Recommended default for quota-optimized `/goal` waves)* | `gemini-4-neon-medium` (`1.00×` per-token rate, ~`1.8×–2.6×` fewer thinking tokens/turn than `High`), with user-confirmed UI flips to `gemini-4-neon-high` strictly when spawning `Model="inherit"` Tier-1 Audits / Arbiters / Leg-4 Parity Audits. | Holds unified session history with zero plan↔execute handoff friction. Because `invoke_subagent(Model="inherit")` snapshots the active model+effort at launch time, toggling back to `Medium` immediately after spawning keeps running `'inherit'` auditors on `High` for life. | **Fast-Track Stage 1A/1B (`ADR-015`)** and multi-wave delegated goals where Coordinator turns are frequent and high-stakes Neon `High` audits can be cleanly batched at checkpoint boundaries. |
| **Standalone Coordinator (`Gemini 4 Neon (High)`)** *(Hands-off variant)* | Fixed single model (`gemini-4-neon-high`). Every `Model="inherit"` subagent is unconditionally `gemini-4-neon-high` with zero user selector toggles. | Holds unified session history with zero plan↔execute handoff friction. | Unattended overnight `/goal` runs where zero manual UI interaction is prioritized over Coordinator thinking-token savings. |
| **Orchestrator Direct** (`Orchestrator (Neon)`) | **Fixed pairing:** **Gemini 4 Neon** (`gemini-4-neon-high`) plans/reviews; **Gemini 4 Hydrogen** (`gemini-4-hydrogen-xhigh`) executes after `exit_plan_mode`. Effort is **fixed** (`/effort` unsupported). | Holds full session history across plan↔execute handoffs. **Critical R4 rule:** `inherit` snapshots whichever half issues the call! | Single-conversation implementation waves where the main agent writes substantial `.cpp`/test code directly rather than delegating bulk edits. |
| **`invoke_subagent` / `define_subagent`** | Accepts 4 coarse platform-managed tiers only: `'inherit'`, `'pro'`, `'flash'`, `'flash_lite'`. **No independent effort parameter** is exposed on `invoke_subagent`. | **Strictly isolated** clean context (zero parent history). Reports privately to parent. Supports boolean least-privilege sandboxing (`EnableWriteTools`, `EnableMCPTools`, `EnableSubagentTools`). | Blind analysts (`Leg 1`/`Leg 2`), Independent Red-Team Audits, Arbiters, Blind Test Mirroring (`Leg 3`), Parity Audits (`Leg 4`), clean-room judgment delegation. |
| **`run_workflow`** | Same 4 coarse tiers (`'inherit'`, `'pro'`, `'flash'`, `'flash_lite'`), plus direct deterministic `call_tool()` orchestration in Python (`python3` on `PATH` verified as Python 3.14.4). | Isolated per-agent context with enforced JSON `finish` schema. One `parallel()` failure cancels sibling branches. | Deterministic multi-item sweeps with uniform JSON extraction schemas where retry isolation per item is unnecessary. *(Use `invoke_subagent` when independent checkpointed retry is preferred per `ADR-004`.)* |
| **`swarm`** | Exposes **exact model IDs + explicit effort variants** (`low`, `medium`, `high`, `xhigh`), e.g. `gemini-4-neon-{low,medium,high,xhigh}`, `gemini-4-hydrogen-{low,medium,high,xhigh}`, `gemini-4-carbon-{low,medium,high}`, `gemini-4-argon-{low,medium,high}`, `gemini-3.8-flash-{low,medium,high}`. | **Shared public message board** (`@mentions`) visible to all swarm members (unless `fork`ed from an already-polluted history). Workers cannot be blind-isolated from one another and lack `EnableWriteTools=False` read-only sandboxing. | Collaborative interface convergence where shared visibility is beneficial — specifically **Phase 4 Option 4A Seam-Only Council** (`ADR-005`). |

### Measured `invoke_subagent` Tier Mapping & Quota Multipliers (Empirical R1–R4 + 2026-11-29 Billing Audit)

Measured with [`tools/calibration/SUBAGENT_MODEL_PROBE.md`](../../tools/calibration/SUBAGENT_MODEL_PROBE.md) (`transcript_full.jsonl` `model` field across **R1–R4**) and verified against live Antigravity Desktop `2.36.0` / `agy 1.5.19` quota telemetry (`GetUserStatus` + `GetConversation` protobuf token accounting):

| `Model` value | Parent = `Neon (High)` / Orchestrator Plan | Parent = `Neon (Medium)` *(Option 1A default)* | Parent = Orchestrator Exec *(after `exit_plan_mode`)* | Billing & Rate Findings (`2026-11-29`) |
| :--- | :--- | :--- | :--- | :--- |
| **`'inherit'`** | `gemini-4-neon-high` | `gemini-4-neon-medium` | `gemini-4-hydrogen-xhigh` *(non-tiered)* | Snapshots the **exact concrete model + effort active when `invoke_subagent` is called** and keeps it for life (`1.00×` standard multiplier; Neon rate). |
| **`'pro'`** | `gemini-4-hydrogen-tiered-xhigh` | same | same | Fixed **Hydrogen `xhigh` effort** (`1.00×` standard multiplier; **`0.50×` Neon per-token rate**, higher `xhigh` thinking volume). *Not* Neon-class. |
| **`'flash'`** | `gemini-4-hydrogen-tiered-high` | same | same | Fixed **Hydrogen `high` effort** (`1.00×` standard multiplier; **`0.50×` Neon per-token rate**, lean `high` thinking volume). **Default workhorse tier.** |
| **`'flash_lite'`** | `gemini-3.5-flash-lite` | same | same | Fixed Gemini 3.5 Flash-Lite. Tersest/generic replies; single-shot trivial checks only. |

**Consequences for delegation & quota preservation:**

1. **Option 1A (`Neon (Medium)` Coordinator + Targeted `Neon (High)` Audit Toggle):**
   - All `Neon` effort tiers (`Low`, `Medium`, `High`) bill at the exact same `1.00×` per-token rate, differing only in thinking token volume (`Medium` saves ~`40%–62%` thinking tokens per turn vs `High`). On controlled ESP-IDF C++26 ISR/IRAM defect benchmarks, `Medium` reliably handles orchestration, gating, and Tier-2 contract checks (`C02B`-style pre-arbitrated compliance), whereas `High` catches subtle multi-hop ESP32 hardware interactions (e.g., cache-disabled PSRAM heap placement alongside ISR trampolines).
   - Under **Option 1A**, run the Coordinator on **`Gemini 4 Neon (Medium)`** by default. Batch **Tier-1 Red-Team Audits / Arbiters** (`nimble`, `prov`, `sec`/`tls`, `ota`, `rtos`, `dma`, `pm`), **Phase 5 Global Audits**, and **Leg-4 Parity Audits** into clean launch checkpoints: **pause and ask the user to switch the UI model selector to `Gemini 4 Neon (High)` right before calling `invoke_subagent(Model="inherit")`**, then immediately notify the user once launched so they can switch back to `Neon (Medium)` while the spawned `gemini-4-neon-high` subagents execute in the background. *(Routine Tier-2 sanity reviews or pre-arbitrated compliance checks may run directly on `'inherit'` under `Neon (Medium)` without a toggle.)*
2. **Mandatory `Orchestrator (Neon)` safeguard (when used in direct coding waves):** If an `Orchestrator (Neon)` parent has called `exit_plan_mode`, it **MUST** call `enter_plan_mode` before launching any `'inherit'` Neon auditor or arbiter.
3. **`'flash'` (`hydrogen-tiered-high`) as Default Workhorse + Selective, ROI-Gated `'pro'` (`hydrogen-tiered-xhigh`):**
   - Empirically, `'pro'` and `'flash'` run the **exact same Hydrogen model** at `0.50×` Neon's token price, differing only in `xhigh` vs `high` thinking effort. In Phase 2 Wave 2A, indiscriminate `'pro'` usage across all workers accounted for `>90%` of subagent output/thinking spend.
   - Therefore, **`'flash'` is the mandatory default worker tier** for harness scripts, blind Leg-1 extraction, bottom-up completeness inventories, pre-arbitrated or Tier-2 Leg-2 implementations, and standard Leg-3 test mirroring (where deterministic GCC/`clang-tidy`/`gate2` gates + independent Neon audits verify correctness).
   - **`'pro'` is authorized selectively and judiciously** where upfront `xhigh` reasoning yields net long-term quota savings by preventing multi-turn rework cascades: (a) initial **Tier-1 `Leg-2` safety/typestate/concurrency/crypto architecture & tricky `.cpp` state machines** (`nimble`, `prov`, `sec`/`tls`, `ota`, `rtos`, `dma`, `pm`), (b) unusually dense multi-state/crypto `Leg-3` test suites where `'flash'` would churn, or (c) **1-step escalation** when a `'flash'` worker fails to resolve a subtle C++26/ISR/DMA/lifetime defect after 1 bounded retry.
4. **`define_subagent` Is Verified Free of the `4.00×` Custom-Agent CLI Penalty (`#1890` & `#1886`):**
   - Static `.agents/agents/*.md` custom agents invoked via `agy --agent` bill at **`4.00×`** standard quota (`#1890`), and role names/prompts containing quota-probing or security-trigger keywords can trigger background `severe_internal_risks_agy` (`#1886`) overhead.
   - Runtime **`define_subagent` + `invoke_subagent`** inside Antigravity Desktop bills at **`1.00×`** standard rate. Always use runtime `define_subagent` with clean functional role names (`ft-*`, `p2-*`) and never create `.agents/agents/*.md` files.
5. **`'flash_lite'` stays strictly restricted** to trivial single-shot formatting/schema checks, consistent with official Flash-Lite warnings on premature tool termination.

**Task-class assignment (calibrated 2026-11-30):**

| `Model` | Approved task classes | Prohibited |
| :--- | :--- | :--- |
| **`'inherit'` (`Neon High` via Option 1A toggle or standalone `High`)** | **Tier-1 critical judgments:** Tier-1 Red-Team Audits & Arbiters (`nimble`, `prov`, `sec`/`tls`, `ota`, `rtos`, `dma`, `pm`), cross-domain seam arbitration, Phase 5 Global Audits, and Leg-4 Parity Audits. | High-volume mechanical scans; launching during an Orchestrator execution phase without `enter_plan_mode`. |
| **`'inherit'` (`Neon Medium` direct under Option 1A)** | Pre-arbitrated contract-compliance checks (e.g., verifying Wave 1A.1 `event`/`timer` against already-locked `C02B_audit_or_arbiter.md`) and bounded Tier-2 Red-Team reviews (`ip`, `partition`, `http` server slice, `mdns`) — escalating to a `Neon (High)` toggle if any non-trivial lifetime/concurrency hazard surfaces. | Unaudited sole sign-off on Tier-1 ISR/DMA/crypto/BLE-lifecycle architecture. |
| **`'pro'` *(Hydrogen-tiered xhigh — Selective / High-ROI only)*** | **Judiciously reserved** for high-complexity synthesis where avoiding `$2–$8+` rework loops pays back `xhigh` thinking: Tier-1 `Leg-2` design & `.cpp` state machines (`nimble`, `prov`, `sec`/`tls`, `ota`, `rtos`, `dma`, `pm`), dense stateful/crypto `Leg-3` suites if needed, or 1-step escalation after a `'flash'` compiler/lifetime stall. | Routine scripts, mechanical Leg-1 JSON extraction, header/symbol tallying, straightforward Tier-2 wrappers, or final arbitration. |
| **`'flash'` *(Hydrogen-tiered high — Default Workhorse)*** | **Default worker tier:** Harness/gate Python scripts (`ft-systems-engineer`), blind `Leg-1` test ledger extraction, bottom-up header/Kconfig completeness inventories, pre-arbitrated (`event`, `timer`) & Tier-2 (`http`, `partition`, `ip`, `mdns`) `Leg-2` implementations, and standard `Leg-3` mirrored test suites. | Sole unreviewed judge of subtle UB/ISR/DMA/PSRAM lifetime invariants without downstream GCC + Neon audit gates. |
| **`'flash_lite'`** *(Gemini 3.5 Flash-Lite)* | Single-shot trivial work only: schema/link/format checks. | Any multi-step tool loop, C/C++ semantics, code generation. |


> [!WARNING]
> **Static `.agents/agents/*.md` Prohibition (`tools:` Hang Bug + `4.00×` Quota Multiplier):** Static `.agents/agents/<name>.md` files both risk process hangs on unmapped `tools:` frontmatter names and incur a verified `4.00×` quota multiplier under `agy --agent` (`#1890`). Always define task subagents dynamically at runtime via **`define_subagent`** using boolean capability flags (`EnableWriteTools`, `EnableMCPTools`, `EnableSubagentTools`) and neutral domain role names.

---

## 2. Guideline 1 — Right-Sized Cognitive Allocation & ROI-Gated Escalation

1. **Default to `'flash'` (`hydrogen-tiered-high`); earn `'pro'` (`hydrogen-tiered-xhigh`) via Rework-Avoidance ROI.** Whenever output correctness is already guarded by deterministic gates (`xtensa-esp32*-elf-g++ -Wall -Wextra -Werror`, `lint_charter.py`, `verify_*_gates.py`, `gate2` test-count parity) plus an independent `Neon` audit, `'flash'` delivers identical Hydrogen model capability without `xhigh` thinking-token inflation.
2. **Deploy `'pro'` Strategically Where First-Pass Architectural Precision Saves Multi-Turn Cascades.** Step up to `'pro'` deliberately when designing or implementing tightly coupled state machines, ISR/IRAM/PSRAM ownership invariants, multi-cycle BLE/protocomm teardown, or PSA/TLS/OTA lifecycles where a flawed first draft would waste far more quota across compiler retries, re-stripping headers, Leg-3 rewrites, and re-audits than a single `xhigh` pass costs.
3. **1-Step Upward Escalation on Genuine Reasoning Stalls.** If a `'flash'` worker fails to converge after **1 bounded retry** on a non-trivial C++26 constraint, lifetime proof, or subtle test mirror edge case (or if uncertainty exists at a Tier-1 safety boundary), promote that specific shard to `'pro'` (or escalate an ambiguous Tier-2 `Neon (Medium)` review to a `Neon (High)` toggle) rather than burning multiple `'flash'` retry turns or inflating prompts with brittle heuristics.
4. **Hard Prohibition on Swarm for Blind Roles.** Because `swarm` shares one public board across members and lacks `EnableWriteTools=False` read-only enforcement, **never** use `swarm` for Blind Analysts, Red-Team Auditors, Arbiters, Blind Test Mirror Authors (`Leg 3`), or Parity Auditors (`Leg 4`) — even to chase explicit `low`/`medium`/`high`/`xhigh` effort flags. Blindness and quarantine are non-negotiable (`ADR-004`, `ADR-007`).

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
