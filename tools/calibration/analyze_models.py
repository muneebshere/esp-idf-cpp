#!/usr/bin/env python
"""Report which model/effort produced each response in Antigravity conversations.

Every PLANNER_RESPONSE step in transcript_full.jsonl carries a `model` field
(e.g. 'gemini-4-neon-high', 'gemini-4-hydrogen-xhigh'). This script summarizes
that field per conversation, shows the planner/executor handoff sequence, and
lists which model issued each invoke_subagent call.

Usage:
    python analyze_models.py <conversation-id> [<conversation-id> ...]
    python analyze_models.py --follow <parent-id>     # also analyze subagents
                                                        # whose ids appear in the
                                                        # parent's transcript
"""
import collections
import json
import pathlib
import re
import sys

BRAIN = pathlib.Path.home() / ".gemini" / "antigravity" / "brain"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def load(conv_id):
    path = BRAIN / conv_id / ".system_generated" / "logs" / "transcript_full.jsonl"
    if not path.exists():
        return None
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def analyze(conv_id, steps):
    print(f"\n=== {conv_id} ({len(steps)} steps) ===")
    counts = collections.Counter(s.get("model") for s in steps if s.get("type") == "PLANNER_RESPONSE")
    print("Responses per model:")
    for model, n in counts.most_common():
        print(f"  {n:5d}  {model}")

    # Handoff sequence: collapse consecutive responses by the same model.
    seq = []
    for s in steps:
        if s.get("type") != "PLANNER_RESPONSE":
            continue
        m = s.get("model")
        if seq and seq[-1][0] == m:
            seq[-1][1] += 1
        else:
            seq.append([m, 1])
    print(f"Model switches: {max(len(seq) - 1, 0)}")
    print("Sequence (first 40 runs): " + " -> ".join(f"{m}x{n}" for m, n in seq[:40]))

    # Who launched subagents, and with which tier.
    launches = []
    for s in steps:
        for tc in s.get("tool_calls") or []:
            if tc.get("name") in ("invoke_subagent", "define_subagent"):
                a = tc.get("args", {})
                launches.append((s.get("step_index"), s.get("model"), tc["name"],
                                 a.get("Model"), a.get("Role") or a.get("Name")))
    if launches:
        print("Subagent calls (step, issuing model, tool, Model arg, role):")
        for row in launches:
            print("  ", row)
    return launches


def child_ids(steps):
    ids = []
    for s in steps:
        if s.get("type") == "GENERIC" and "invoke_subagent" in json.dumps(s.get("tool_calls") or []):
            ids += UUID_RE.findall(str(s.get("content") or ""))
    # invoke_subagent results usually arrive in the following tool-output step
    for s in steps:
        txt = str(s.get("content") or "")
        if "conversationId" in txt or "subagent" in txt.lower():
            ids += UUID_RE.findall(txt)
    return list(dict.fromkeys(ids))


def main(argv):
    if not argv:
        print(__doc__)
        return 1
    follow = argv[0] == "--follow"
    ids = argv[1:] if follow else argv
    for cid in ids:
        steps = load(cid)
        if steps is None:
            print(f"No transcript for {cid}")
            continue
        analyze(cid, steps)
        if follow:
            for child in child_ids(steps):
                if child != cid:
                    cs = load(child)
                    if cs:
                        analyze(child, cs)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
