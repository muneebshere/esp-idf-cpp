# Subagent Model-Tier Calibration Probe

**Goal:** Empirically determine what `invoke_subagent` `Model` values (`inherit`, `pro`, `flash`, `flash_lite`) actually run as, and which half of **Orchestrator (Neon)** (Neon planner vs. Hydrogen executor) issues subagent launches.

**Key fact:** each `PLANNER_RESPONSE` step in `transcript_full.jsonl` has a `model` field (e.g. `gemini-4-neon-high`). Evidence comes from that field, not from model self-reports.

## Runs (each in a FRESH conversation)

| Run | Main model setting | Purpose |
| :-- | :-- | :-- |
| **R1** | **Orchestrator (Neon)** | Tier mapping when launched from Orchestrator's planning phase |
| **R2** | Gemini 4 Neon (High), direct | Control: `inherit` under plain Neon |
| **R3** | Gemini 4 Hydrogen (High), direct | Control: `inherit` under plain Hydrogen |
| **R4** | **Orchestrator (Neon)** *(switch test)* | Launch `inherit` before `exit_plan_mode`, after `exit_plan_mode`, and after `enter_plan_mode`; test whether children have plan-mode tools |

Paste the prompt below into each run (it is read-only and writes nothing to the repo).

## Probe prompt

```text
Calibration probe. Do NOT modify any files in the workspace.

1. In ONE turn, launch four subagents in parallel with invoke_subagent
   (TypeName "self", Workspace "inherit"), one per Model value:
   "inherit", "pro", "flash", "flash_lite". Role names: probe-inherit,
   probe-pro, probe-flash, probe-flash_lite. Each gets this identical prompt:
     "Do not modify files. (a) State your exact model name/variant if you
      know it, or say 'unknown'. (b) Run `Get-Date` with run_command.
      (c) Use view_file to read the first 20 lines of README.md.
      (d) Write a 3-step plan for adding one function to a C++ header, then
      state which step you would hand to a faster model. Reply in <=10 lines."
2. Wait for all four replies. Do not rerun any of them.
3. Reply with a table of: Model value, self-reported model name, one-line note.
4. Finish by printing your own conversation ID (read it from the system
   context) and each subagent's conversationId.
```

## Analysis

```powershell
python tools/calibration/analyze_models.py --follow <parent-conversation-id>
```

(`--follow` also analyzes subagents whose IDs appear in the parent transcript; if the heuristic misses any, pass their IDs explicitly. Subagent transcripts live under the same `brain/<id>/.system_generated/logs/` layout.)

Read the results as follows:

1. **Per-model response counts** for each subagent give its true model/effort. Compare R1's `inherit` subagent against R2 and R3:
   - matches R2 only → `inherit` = the planner half (Neon)
   - matches R3 only → `inherit` = the executor half (Hydrogen)
   - shows both models with switches → `inherit` = the full Orchestrator pairing
2. **`pro` / `flash` / `flash_lite`** rows give the concrete model and effort each tier resolves to.
3. **"Subagent calls" table in the parent** shows the issuing model of each `invoke_subagent` call. In R1 this answers whether the Neon planner or the Hydrogen executor launches subagents, and whether launching from Hydrogen is possible at all.
4. Optionally run `swarm(action="models")` before and after for quota deltas (coarse; Gemini models appear to share one pool).

## Recorded Results (Completed 2026-11-24)

All four runs (**R1–R4**) were executed and analyzed with `analyze_models.py --follow`:

| Run | Parent Setup & Phase | `inherit` | `pro` | `flash` | `flash_lite` | Child Plan-Mode Tools |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| **R1** | Orchestrator (Neon), Plan Phase (`gemini-4-neon-high`) | `gemini-4-neon-high` | `gemini-4-hydrogen-tiered-xhigh` | `gemini-4-hydrogen-tiered-high` | `gemini-3.5-flash-lite` | n/a (0 switches) |
| **R2** | Plain Neon High (`gemini-4-neon-high`) | `gemini-4-neon-high` | `gemini-4-hydrogen-tiered-xhigh` | `gemini-4-hydrogen-tiered-high` | `gemini-3.5-flash-lite` | n/a |
| **R3** | Plain Hydrogen High (`gemini-4-hydrogen-high`) | `gemini-4-hydrogen-high` | `gemini-4-hydrogen-tiered-xhigh` | `gemini-4-hydrogen-tiered-high` | `gemini-3.5-flash-lite` | n/a |
| **R4** | Orchestrator (Neon): Plan → `exit_plan_mode` (`gemini-4-hydrogen-xhigh`) → `enter_plan_mode` (`gemini-4-neon-high`) | Plan1: `gemini-4-neon-high`<br>Exec2: `gemini-4-hydrogen-xhigh`<br>Plan3: `gemini-4-neon-high` | — | — | — | **`neither`** on all 3 children (0 switches) |

Findings are persisted in [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../../docs/internal/DELEGATION_STRATEGY_AND_GUIDELINES.md) §1 and [`docs/planning/07_PHASE_0_EXECUTION_PLAN.md`](../../docs/internal/planning/07_PHASE_0_EXECUTION_PLAN.md).
