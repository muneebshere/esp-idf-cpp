#!/usr/bin/env python3
"""
Phase 2 Workstream 2.0 — Automated 7-Gate Verification Runner (`09_PHASE_2_EXECUTION_PLAN.md` §4).

CLI:
  python tools/phase2/verify_phase2_gates.py --wave {2A,2B,2C,2D,all} [--skip-phase1-qemu] [--keep-temp] [--json PATH]

Enforces all 7 Phase 2 gates:
  Gate 1: 100% Header & Component Accounting (design reports, components, CMakeLists.txt, docs/api/<domain>.md, 0 orphans, 0 S2-S4 leakage)
  Gate 2: 100% Leg-1 Test Ledger Parity (`docs/phase2/ledgers/<Chunk>_test_ledger.json` vs `docs/phase2/inputs/<Chunk>_leg1_tests.json`)
  Gate 3: Isolated %TEMP% ESP-IDF S0+S1 Reconfigure + Strict GCC 15.2.0 Compile Gate (esp32, esp32s2, esp32s3)
  Gate 4: Two-Layer Charter Lint & clang-tidy 21.1.3 (`tools/lint_charter.py --profile repo` & `--profile consumer` with isolated cc json)
  Gate 5: `esp-clangd 21.1.3` Strict IWYU Check across synthetic wave umbrella TUs on all 3 targets
  Gate 6: `tools/phase1/strip_hpp_bodies.py` Round-Trip Proof on all wave headers across all 3 targets
  Gate 7: Workspace Link-Safety & Phase 1 Non-Regression (`idf.hpp`, `CMakeLists.txt`, `sdkconfig`, `main/`, `libidf_cpp_core.a`, plus `verify_phase1_gates.py` on `--wave all`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
IDF_ROOT = Path(r"${IDF_PATH}")
IDF_TOOLS_ROOT = Path(r"${IDF_TOOLS_PATH}")
IDF_VENV_PYTHON = IDF_TOOLS_ROOT / "python" / "v6.1" / "venv" / "Scripts" / "python.exe"
GEN_PYTHON = Path(r"${USER_HOME}\AppData\Local\Python\bin\python.exe")
IDF_PY = IDF_ROOT / "tools" / "idf.py"
XTENSA_BIN = IDF_TOOLS_ROOT / "xtensa-esp-elf" / "esp-15.2.0_20251204" / "xtensa-esp-elf" / "bin"
CLANGD_EXE = IDF_TOOLS_ROOT / "esp-clangd" / "esp-21.1.3_20260408" / "esp-clangd" / "bin" / "clangd.exe"
CLANG_RESOURCE_DIR = "${IDF_TOOLS_PATH}/esp-clang/esp-21.1.3_20260408/esp-clang/lib/clang/21"
QUERY_DRIVER_GLOB = "${IDF_TOOLS_PATH}/xtensa-esp-elf/*/xtensa-esp-elf/bin/xtensa-esp32*-elf-*"

TARGETS = ("esp32", "esp32s2", "esp32s3")

WAVE_ORDER = ("2A", "2B", "2C", "2D")
WAVE_CHUNKS: dict[str, tuple[str, ...]] = {
    "2A": ("C01_rem", "C02A", "C02B"),
    "2B": ("C03", "C04"),
    "2C": ("C05", "C06"),
    "2D": ("C07", "C08", "C18"),
}
CHUNK_DOMAINS: dict[str, tuple[str, ...]] = {
    "C01_rem": ("sys", "efuse", "console"),
    "C02A": ("rtos",),
    "C02B": ("rtos", "event", "timer"),
    "C03": ("mem", "dma"),
    "C04": ("pm", "ulp", "diag"),
    "C05": ("gpio", "analog", "sens"),
    "C06": ("uart", "i2c", "spi", "twai", "usb_serial"),
    "C07": ("gptimer", "pwm", "pcnt", "rmt", "parlio"),
    "C08": ("i2s", "lcd", "parlio"),
    "C18": ("test",),
}

STRICT_CXX_FLAGS = [
    "-std=gnu++26",
    "-fno-exceptions",
    "-fno-rtti",
    "-Os",
    "-Wall",
    "-Wextra",
    "-Wunused-parameter",
    "-Wsign-compare",
    "-Wenum-conversion",
    "-Werror",
    "-fsyntax-only",
]

GCC_ONLY_FLAGS = {
    "-fno-shrink-wrap",
    "-fstrict-volatile-bitfields",
    "-fno-tree-switch-conversion",
    "-fno-jump-tables",
    "-mlongcalls",
    "-fzero-init-padding-bits=all",
    "-fno-malloc-dce",
    "-fuse-cxa-atexit",
    "-Wno-frame-address",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def build_idf_env() -> dict[str, str]:
    env = os.environ.copy()
    env["IDF_PATH"] = str(IDF_ROOT)
    env["IDF_TOOLS_PATH"] = str(IDF_TOOLS_ROOT)
    env["IDF_PYTHON_ENV_PATH"] = str(IDF_TOOLS_ROOT / "python" / "v6.1" / "venv")
    env["ESP_IDF_VERSION"] = "6.1.0"
    env["IDF_VERSION"] = "6.1.0"
    env["PYTHONUTF8"] = "1"
    tool_dirs = [
        IDF_TOOLS_ROOT / "ccache" / "4.12.1" / "ccache-4.12.1-windows-x86_64",
        IDF_TOOLS_ROOT / "cmake" / "4.0.3" / "bin",
        IDF_TOOLS_ROOT / "esp-clang" / "esp-21.1.3_20260408" / "esp-clang" / "bin",
        IDF_TOOLS_ROOT / "esp-clangd" / "esp-21.1.3_20260408" / "esp-clangd" / "bin",
        IDF_TOOLS_ROOT / "esp-rom-elfs" / "20241011",
        IDF_TOOLS_ROOT / "esp32ulp-elf" / "2.38_20240113" / "esp32ulp-elf" / "bin",
        IDF_TOOLS_ROOT / "idf-exe" / "1.0.3",
        IDF_TOOLS_ROOT / "ninja" / "1.12.1",
        IDF_TOOLS_ROOT / "qemu-xtensa" / "esp_develop_9.2.2_20260417" / "qemu" / "bin",
        XTENSA_BIN,
        IDF_TOOLS_ROOT / "python" / "v6.1" / "venv" / "Scripts",
        Path(r"${USER_HOME}\AppData\Local\Python\bin"),
    ]
    env["PATH"] = os.pathsep.join(str(p) for p in tool_dirs) + os.pathsep + env.get("PATH", "")
    return env


def run_proc(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int = 90,
    stdin_text: str | None = None,
) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    p = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        input=stdin_text,
        stdin=None if stdin_text is not None else subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return p.returncode, p.stdout or "", p.stderr or "", dt_ms


def resolve_wave_scope(wave: str) -> tuple[list[str], list[str]]:
    waves = list(WAVE_ORDER) if wave == "all" else [wave]
    chunks: list[str] = []
    domains: list[str] = []
    seen_domains: set[str] = set()
    for w in waves:
        for ch in WAVE_CHUNKS[w]:
            chunks.append(ch)
            for d in CHUNK_DOMAINS[ch]:
                if d not in seen_domains:
                    seen_domains.add(d)
                    domains.append(d)
    return chunks, domains


def strip_and_rewrite_flags(command_str: str, src_file: str, build_dir: Path) -> tuple[str, list[str]]:
    toks = shlex.split(command_str, posix=False)
    compiler = toks[0]
    if len(compiler) >= 2 and compiler[0] == '"' and compiler[-1] == '"':
        compiler = compiler[1:-1]

    idf_root_norm = str(IDF_ROOT).replace("\\", "/").lower()
    src_norm = src_file.replace("\\", "/").lower()
    build_dir_norm = str(build_dir).replace("\\", "/").lower()

    cleaned: list[str] = []
    skip_next = False
    drop_exact = {
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wunused-parameter",
        "-Wsign-compare",
        "-Wenum-conversion",
        "-Wno-unused-parameter",
        "-Wno-sign-compare",
        "-Wno-enum-conversion",
        "-Wno-error",
        "-Og",
        "-O0",
        "-O1",
        "-O2",
        "-O3",
        "-gdwarf-4",
        "-ggdb",
        "-g",
        "-std=gnu++26",
        "-fno-exceptions",
        "-fno-rtti",
    }

    for i, t in enumerate(toks):
        if i == 0:
            continue
        if skip_next:
            skip_next = False
            continue
        if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
            t = t[1:-1]
        elif t.startswith('@"') and t.endswith('"'):
            t = "@" + t[2:-1]
        t = t.replace('\\"', '"')

        if t in ("-o", "-MT", "-MF"):
            skip_next = True
            continue
        if t in ("-c", "-MD"):
            continue
        if t.replace("\\", "/").lower() == src_norm:
            continue
        if t.startswith("-Wno-error=") or t.startswith("-fdiagnostics-color") or t in drop_exact:
            continue

        if t.startswith("-I") and len(t) > 2:
            inc = t[2:]
            inc_norm = inc.replace("\\", "/").lower()
            is_idf_or_cfg = (
                inc_norm.startswith(idf_root_norm)
                or inc_norm.startswith(f"{build_dir_norm}/config")
                or inc_norm.endswith("/build/config")
                or "/managed_components/" in inc_norm
            )
            if is_idf_or_cfg:
                cleaned.extend(["-isystem", inc])
            else:
                cleaned.append(t)
            continue

        cleaned.append(t)

    cleaned.extend(STRICT_CXX_FLAGS)
    return compiler, cleaned


def collect_wave_headers(domains: list[str]) -> list[tuple[str, Path, str]]:
    """Return list of (component_name, abs_hpp_path, include_rel_posix) for all headers in domains."""
    out: list[tuple[str, Path, str]] = []
    for dom in domains:
        comp_name = f"idf_cpp_{dom}"
        inc_root = WORKSPACE_ROOT / "components" / comp_name / "include"
        if not inc_root.is_dir():
            continue
        for hpp in sorted(inc_root.rglob("*.hpp")):
            out.append((comp_name, hpp, hpp.relative_to(inc_root).as_posix()))
    return out


# ==============================================================================
# GATE 1 — 100% Header & Component Accounting
# ==============================================================================

def _build_deferred_s2_s4_include_set() -> tuple[set[str], set[str]]:
    """
    Build exact include paths/filenames from Deferred_S2_S4 in idf_v61_header_manifest.json
    so S2-S4 headers cannot leak into Phase 2 .hpp #include directives.
    """
    hm_path = WORKSPACE_ROOT / "docs" / "phase0" / "idf_v61_header_manifest.json"
    if not hm_path.is_file():
        return set(), set()
    hm = json.loads(hm_path.read_text(encoding="utf-8"))
    deferred_inc_rels: set[str] = set()
    deferred_basenames: set[str] = set()

    # Basenames and /include/<rel> paths that also exist as valid S0/S1 target-specific headers
    active_basenames = {
        Path(h["path"]).name
        for h in hm["headers"]
        if h["bucket"] == "Assigned_Active_S1"
    }
    active_inc_rels = {
        h["path"].split("/include/", 1)[1]
        for h in hm["headers"]
        if h["bucket"] == "Assigned_Active_S1" and "/include/" in h["path"]
    }

    for h in hm["headers"]:
        if h["bucket"] != "Deferred_S2_S4":
            continue
        p = h["path"]
        if "/include/" in p:
            rel = p.split("/include/", 1)[1]
            if rel not in active_inc_rels:
                deferred_inc_rels.add(rel)
        bn = Path(p).name
        if bn not in active_basenames:
            deferred_basenames.add(bn)
    return deferred_inc_rels, deferred_basenames


def gate1_header_and_component_accounting(wave: str, chunks: list[str], domains: list[str]) -> dict[str, Any]:
    print("\n=== GATE 1: 100% Header & Component Accounting ===", flush=True)
    errors: list[str] = []
    inputs_dir = WORKSPACE_ROOT / "docs" / "phase2" / "inputs"

    summary_path = inputs_dir / "phase2_accounting_summary.json"
    if not summary_path.is_file():
        errors.append(f"Missing accounting summary: {summary_path}")
    else:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        if not summary.get("assertions_passed"):
            errors.append("phase2_accounting_summary.json does not have assertions_passed == true")
        if wave == "all":
            hdrs = summary.get("headers", {})
            if (
                hdrs.get("manifest_chunk_headers") != 309
                or hdrs.get("already_in_idf_cpp_core") != 26
                or hdrs.get("remaining_first_party_s1_headers") != 283
                or hdrs.get("layer_c_included_headers") != 1
            ):
                errors.append(f"Unexpected global header accounting in summary: {hdrs}")

    deferred_inc_rels, deferred_basenames = _build_deferred_s2_s4_include_set()
    inc_pat = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]', re.M)

    chunk_reports: dict[str, Any] = {}
    for ch in chunks:
        surf_path = inputs_dir / f"{ch}_leg2_surface.json"
        if not surf_path.is_file():
            errors.append(f"[{ch}] Missing Leg-2 input surface: {surf_path}")
            continue
        surf = json.loads(surf_path.read_text(encoding="utf-8"))
        if "test_apps" in surf_path.read_text(encoding="utf-8"):
            errors.append(f"[{ch}] Clean-room violation: 'test_apps' found in {surf_path.name}")

        report_path = WORKSPACE_ROOT / "docs" / "phase2" / f"{ch}_design_report.md"
        audit_path = WORKSPACE_ROOT / "docs" / "phase2" / "audits" / f"{ch}_audit_or_arbiter.md"
        orphans: list[str] = []
        if not report_path.is_file() or report_path.stat().st_size < 100:
            errors.append(f"[{ch}] Missing or empty design report: {report_path}")
        else:
            rep_txt = report_path.read_text(encoding="utf-8", errors="replace")
            expected_hdrs = [h["path"] for h in surf.get("active_headers", [])] + [
                h["path"] for h in surf.get("layer_c_headers", [])
            ]
            for hp in expected_hdrs:
                if hp not in rep_txt and Path(hp).name not in rep_txt:
                    orphans.append(hp)
            if orphans:
                errors.append(f"[{ch}] {len(orphans)} orphan header(s) missing from {report_path.name}: {orphans[:5]}")

        chunk_reports[ch] = {
            "design_report_present": report_path.is_file(),
            "audit_report_present": audit_path.is_file(),
            "orphan_count": len(orphans),
        }

    domain_reports: dict[str, Any] = {}
    s2_s4_leaks: list[str] = []
    for dom in domains:
        comp_name = f"idf_cpp_{dom}"
        comp_dir = WORKSPACE_ROOT / "components" / comp_name
        cmake_path = comp_dir / "CMakeLists.txt"
        inc_dir = comp_dir / "include"
        guide_path = WORKSPACE_ROOT / "docs" / "api" / f"{dom}.md"

        hpps = sorted(inc_dir.rglob("*.hpp")) if inc_dir.is_dir() else []
        if not comp_dir.is_dir():
            errors.append(f"[{comp_name}] Missing component directory: {comp_dir}")
        if not cmake_path.is_file():
            errors.append(f"[{comp_name}] Missing CMakeLists.txt: {cmake_path}")
        elif "idf_component_register" not in cmake_path.read_text(encoding="utf-8", errors="replace"):
            errors.append(f"[{comp_name}] CMakeLists.txt missing idf_component_register")
        if not hpps:
            errors.append(f"[{comp_name}] No .hpp headers found under {inc_dir}")
        if not guide_path.is_file() or guide_path.stat().st_size < 100:
            errors.append(f"[{comp_name}] Missing or <100B Tier-B guide: {guide_path}")

        for hpp in hpps:
            txt = hpp.read_text(encoding="utf-8", errors="replace")
            for inc in inc_pat.findall(txt):
                bn = Path(inc).name
                if inc in deferred_inc_rels or bn in deferred_basenames:
                    leak = f"{hpp.relative_to(WORKSPACE_ROOT).as_posix()} -> #include \"{inc}\""
                    s2_s4_leaks.append(leak)
                    errors.append(f"[{comp_name}] Deferred S2-S4 header leakage: {leak}")

        domain_reports[comp_name] = {
            "component_exists": comp_dir.is_dir(),
            "cmake_exists": cmake_path.is_file(),
            "hpp_count": len(hpps),
            "guide_exists": guide_path.is_file(),
        }

    if wave == "all" and len(domains) != 27:
        errors.append(f"Expected 27 domains in wave=all, got {len(domains)}")

    passed = len(errors) == 0
    print(
        f"  Chunks checked: {len(chunks)} | Domains checked: {len(domains)} | "
        f"S2-S4 leaks: {len(s2_s4_leaks)} | Errors: {len(errors)}",
        flush=True,
    )
    for e in errors[:20]:
        print(f"  [ERROR] {e}", flush=True)
    if len(errors) > 20:
        print(f"  ... ({len(errors) - 20} additional error(s) omitted)", flush=True)

    return {
        "passed": passed,
        "chunks": chunk_reports,
        "domains": domain_reports,
        "s2_s4_leaks": s2_s4_leaks,
        "errors": errors,
    }


# ==============================================================================
# GATE 2 — 100% Leg-1 Test Ledger Parity
# ==============================================================================

def _extract_ledger_counts(ledger: dict[str, Any]) -> tuple[int, int, int, int, int]:
    """Return (s0, s1, active_s0_s1, s2_s4_deferred, other_unity) from a Leg-1 ledger."""
    counts = ledger.get("test_case_counts", {})
    tcs = ledger.get("test_cases", [])
    deferred = ledger.get("deferred_test_cases", [])
    other_list = (
        ledger.get("other_unity_tests")
        or ledger.get("other_unity_macros")
        or ledger.get("multi_stage_or_fixture_tests")
        or []
    )

    if "s0_compatible" in counts:
        s0 = int(counts["s0_compatible"])
    else:
        s0 = sum(1 for t in tcs if t.get("compatibility") == "S0-compatible")

    if "s1_only" in counts:
        s1 = int(counts["s1_only"])
    else:
        s1 = sum(1 for t in tcs if t.get("compatibility") == "S1-only")

    if "active_s0_s1_test_cases" in counts:
        active = int(counts["active_s0_s1_test_cases"])
    else:
        active = s0 + s1

    if "s2_s4_deferred" in counts:
        s2_s4 = int(counts["s2_s4_deferred"])
    elif deferred:
        s2_s4 = len(deferred)
    else:
        s2_s4 = sum(1 for t in tcs if t.get("compatibility") == "S2-S4-deferred")

    if "other_unity_macros_in_scope" in counts:
        other = int(counts["other_unity_macros_in_scope"])
    elif "other_unity_macros" in counts:
        other = int(counts["other_unity_macros"])
    elif "other_unity_fixture_or_multi_macros" in counts:
        other = int(counts["other_unity_fixture_or_multi_macros"])
    else:
        other = len(other_list)

    return s0, s1, active, s2_s4, other


def gate2_leg1_ledger_parity(wave: str, chunks: list[str]) -> dict[str, Any]:
    print("\n=== GATE 2: 100% Leg-1 Test Ledger Parity ===", flush=True)
    errors: list[str] = []
    per_chunk: dict[str, Any] = {}

    sum_s0 = 0
    sum_s1 = 0
    sum_active = 0
    sum_s2_s4 = 0
    sum_other = 0

    for ch in chunks:
        in_path = WORKSPACE_ROOT / "docs" / "phase2" / "inputs" / f"{ch}_leg1_tests.json"
        ledger_path = WORKSPACE_ROOT / "docs" / "phase2" / "ledgers" / f"{ch}_test_ledger.json"

        if not in_path.is_file():
            errors.append(f"[{ch}] Missing Leg-1 input: {in_path}")
            continue
        in_data = json.loads(in_path.read_text(encoding="utf-8"))
        exp = in_data["expected_counts"]

        if not ledger_path.is_file():
            errors.append(f"[{ch}] Missing Leg-1 ledger: {ledger_path}")
            continue

        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        s0, s1, active, s2_s4, other = _extract_ledger_counts(ledger)

        if s0 != exp["s0_compatible"]:
            errors.append(f"[{ch}] S0-compatible count mismatch: ledger={s0} != expected={exp['s0_compatible']}")
        if s1 != exp["s1_only"]:
            errors.append(f"[{ch}] S1-only count mismatch: ledger={s1} != expected={exp['s1_only']}")
        if active != exp["active_s0_s1_test_cases"]:
            errors.append(f"[{ch}] Active S0+S1 count mismatch: ledger={active} != expected={exp['active_s0_s1_test_cases']}")
        if s2_s4 != exp["s2_s4_deferred"]:
            errors.append(f"[{ch}] S2-S4-deferred count mismatch: ledger={s2_s4} != expected={exp['s2_s4_deferred']}")

        # Accept exact remaining in-scope count, manifest total, or strictly more if manifest_discrepancy is documented
        exp_other_scope = exp["other_unity_macros_in_scope"]
        exp_other_manifest = exp["other_unity_macros_manifest_total"]
        has_discrepancy_note = bool(ledger.get("test_case_counts", {}).get("manifest_discrepancy"))
        if other not in (exp_other_scope, exp_other_manifest) and not (has_discrepancy_note and other > exp_other_scope):
            errors.append(
                f"[{ch}] Other Unity macro count mismatch: ledger={other} != expected {exp_other_scope} (in-scope) or {exp_other_manifest} (manifest)"
            )

        # Verify every expected TEST_CASE (file, name) appears in ledger test_cases + deferred_test_cases
        ledger_rows = ledger.get("test_cases", []) + ledger.get("deferred_test_cases", [])
        ledger_keys = {(r.get("source_file") or r.get("file"), r.get("name")) for r in ledger_rows}
        missing_rows = [
            f"{t['file']}:{t['line']} ({t['name']})"
            for t in in_data.get("test_cases", [])
            if (t["file"], t["name"]) not in ledger_keys
        ]
        if missing_rows:
            errors.append(f"[{ch}] Ledger missing {len(missing_rows)} TEST_CASE(s), e.g. {missing_rows[:3]}")

        sum_s0 += s0
        sum_s1 += s1
        sum_active += active
        sum_s2_s4 += s2_s4
        sum_other += other

        per_chunk[ch] = {
            "s0_compatible": s0,
            "s1_only": s1,
            "active_s0_s1": active,
            "s2_s4_deferred": s2_s4,
            "other_unity": other,
            "missing_rows": len(missing_rows),
        }

    if wave == "all" and not errors:
        if sum_s0 != 1109 or sum_s1 != 89 or sum_active != 1198 or sum_s2_s4 != 75:
            errors.append(
                f"Global wave=all ledger sum mismatch: S0={sum_s0} (exp 1109), S1={sum_s1} (exp 89), "
                f"Active={sum_active} (exp 1198), Deferred={sum_s2_s4} (exp 75)"
            )
        if sum_other < 161:
            errors.append(f"Global wave=all other_unity sum mismatch: {sum_other} (< 161 expected)")

    passed = len(errors) == 0
    print(
        f"  Ledgers checked: {len(chunks)} | Active S0+S1={sum_active} ({sum_s0} S0 + {sum_s1} S1), "
        f"Deferred={sum_s2_s4}, Multi/Fixture={sum_other} | Errors: {len(errors)}",
        flush=True,
    )
    for e in errors[:20]:
        print(f"  [ERROR] {e}", flush=True)
    return {
        "passed": passed,
        "totals": {
            "s0_compatible": sum_s0,
            "s1_only": sum_s1,
            "active_s0_s1": sum_active,
            "s2_s4_deferred": sum_s2_s4,
            "other_unity": sum_other,
        },
        "per_chunk": per_chunk,
        "errors": errors,
    }


# ==============================================================================
# GATE 3 — Isolated %TEMP% S0+S1 Reconfigure + Strict GCC 15.2.0 Compile Gate
# ==============================================================================

def create_isolated_verify_project(proj_dir: Path, domains: list[str]) -> tuple[list[str], list[str]]:
    """Create isolated ESP-IDF verification project in %TEMP% referencing workspace components."""
    proj_dir.mkdir(parents=True, exist_ok=True)
    main_dir = proj_dir / "main"
    main_dir.mkdir(parents=True, exist_ok=True)

    reqs = ["idf_cpp_core"]
    missing_comps: list[str] = []
    for dom in domains:
        cname = f"idf_cpp_{dom}"
        if cname in reqs:
            continue
        if (WORKSPACE_ROOT / "components" / cname / "CMakeLists.txt").is_file():
            reqs.append(cname)
        else:
            missing_comps.append(cname)

    comps_dir_posix = (WORKSPACE_ROOT / "components").resolve().as_posix()
    (proj_dir / "CMakeLists.txt").write_text(
        f"""cmake_minimum_required(VERSION 3.22.1)
set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(EXTRA_COMPONENT_DIRS "{comps_dir_posix}")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES ${{CMAKE_CXX_IMPLICIT_INCLUDE_DIRECTORIES}})
include($ENV{{IDF_PATH}}/tools/cmake/project.cmake)
idf_build_set_property(MINIMAL_BUILD ON)
project(idf26_p2_verify)
""",
        encoding="utf-8",
    )

    shutil.copy2(WORKSPACE_ROOT / "sdkconfig.defaults", proj_dir / "sdkconfig.defaults")

    req_str = " ".join(reqs)
    (main_dir / "CMakeLists.txt").write_text(
        f"""idf_component_register(
    SRCS "verify_main.cpp"
    INCLUDE_DIRS "."
    REQUIRES {req_str}
)
""",
        encoding="utf-8",
    )
    (main_dir / "verify_main.cpp").write_text(
        '#include "idf_cpp/core/core.hpp"\nextern "C" void app_main(void) {}\n',
        encoding="utf-8",
    )
    return reqs, missing_comps


def gate3_isolated_gcc_s0_s1(
    tmp_root: Path, domains: list[str], env: dict[str, str]
) -> tuple[dict[str, Any], dict[str, Path], dict[str, tuple[str, list[str]]]]:
    print("\n=== GATE 3: Isolated %TEMP% S0+S1 GCC 15.2.0 Compile Gate (esp32, esp32s2, esp32s3) ===", flush=True)
    errors: list[str] = []

    proj_dir = tmp_root / "proj"
    reqs, missing_comps = create_isolated_verify_project(proj_dir, domains)
    for mc in missing_comps:
        errors.append(f"Missing component directory/CMakeLists.txt for {mc}")

    wave_headers = collect_wave_headers(domains)
    if not wave_headers:
        errors.append(f"No .hpp headers found across wave domains: {domains}")

    target_build_dirs: dict[str, Path] = {}
    target_strict_flags: dict[str, tuple[str, list[str]]] = {}
    results: dict[str, Any] = {}

    for target in TARGETS:
        tier = "S0" if target == "esp32" else "S1"
        bdir = tmp_root / f"b_{target}"
        sc_tmp = tmp_root / f"sdk.{target}"

        rc_r, out_r, err_r, dt_r = run_proc(
            [
                str(IDF_VENV_PYTHON),
                str(IDF_PY),
                "-C",
                str(proj_dir),
                "-B",
                str(bdir),
                f"-DSDKCONFIG={sc_tmp}",
                f"-DIDF_TARGET={target}",
                "reconfigure",
            ],
            cwd=proj_dir,
            env=env,
            timeout=240,
        )
        if rc_r != 0:
            errors.append(f"[{target}] isolated reconfigure failed (rc={rc_r}):\n{out_r[-1000:]}\n{err_r[-1000:]}")
            continue
        print(f"  [reconfigure/{target:7s} ({tier})] OK in {dt_r / 1000.0:.2f}s (requires={len(reqs)} comps)", flush=True)

        target_build_dirs[target] = bdir
        cc_path = bdir / "compile_commands.json"
        if not cc_path.is_file():
            errors.append(f"[{target}] Missing {cc_path}")
            continue

        cc_data = json.loads(cc_path.read_text(encoding="utf-8"))
        vm_entry = next(
            (e for e in cc_data if e["file"].replace("\\", "/").lower().endswith("/main/verify_main.cpp")),
            None,
        )
        if vm_entry is None:
            errors.append(f"[{target}] Missing verify_main.cpp in {cc_path}")
            continue

        comp_exe, strict_flags = strip_and_rewrite_flags(vm_entry["command"], vm_entry["file"], bdir)
        expected_gxx = f"xtensa-{target}-elf-g++.exe"
        if Path(comp_exe).name.lower() != expected_gxx:
            errors.append(f"[{target}] Unexpected compiler {comp_exe} != {expected_gxx}")
        target_strict_flags[target] = (comp_exe, strict_flags)

        hdr_results: dict[str, Any] = {}
        for comp_name, hpp_path, inc_rel in wave_headers:
            rc, _, err, dt = run_proc(
                [comp_exe, *strict_flags, "-x", "c++", "-"],
                cwd=bdir,
                env=env,
                timeout=60,
                stdin_text=f'#include "{inc_rel}"\n',
            )
            ok = (rc == 0) and (err.strip() == "")
            hdr_results[f"{comp_name}:{inc_rel}"] = {"passed": ok, "rc": rc, "dt_ms": round(dt, 1), "stderr": err.strip()}
            if not ok:
                errors.append(f"[{target}] {comp_name} header {inc_rel} failed (rc={rc}):\n{err.strip()}")

        hdr_pass = sum(1 for v in hdr_results.values() if v["passed"])
        results[target] = {"tier": tier, "headers": hdr_results}
        print(
            f"  [GCC {target:7s} ({tier})] headers={hdr_pass}/{len(hdr_results)} (0 err / 0 warn required)",
            flush=True,
        )

    for e in errors[:20]:
        print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "targets": results, "errors": errors}, target_build_dirs, target_strict_flags


# ==============================================================================
# GATE 4 — Two-Layer Charter Lint & clang-tidy 21.1.3
# ==============================================================================

def gate4_lint_charter(
    wave: str, domains: list[str], esp32_build_dir: Path | None, env: dict[str, str]
) -> dict[str, Any]:
    print("\n=== GATE 4: Two-Layer Charter Lint & clang-tidy 21.1.3 ===", flush=True)
    errors: list[str] = []

    if esp32_build_dir is None or not (esp32_build_dir / "compile_commands.json").is_file():
        return {"passed": False, "errors": ["Missing isolated esp32 compile_commands.json from Gate 3"]}

    cc_json = esp32_build_dir / "compile_commands.json"
    lint_script = WORKSPACE_ROOT / "tools" / "lint_charter.py"

    scope_args: list[str] = []
    if wave != "all":
        existing_paths = ["components/idf_cpp_core"] + [
            f"components/idf_cpp_{d}"
            for d in domains
            if (WORKSPACE_ROOT / "components" / f"idf_cpp_{d}").is_dir()
        ]
        scope_args = ["--paths", *existing_paths]

    profiles_res: dict[str, Any] = {}
    for prof in ("repo", "consumer"):
        cmd = [
            str(GEN_PYTHON),
            str(lint_script),
            "--profile",
            prof,
            "--compile-commands",
            str(cc_json),
            *scope_args,
        ]
        rc, out, err, dt = run_proc(cmd, cwd=WORKSPACE_ROOT, env=env, timeout=240)
        ok = rc == 0
        profiles_res[prof] = {"passed": ok, "rc": rc, "dt_ms": round(dt, 1), "output": out.strip(), "stderr": err.strip()}
        print(f"  [lint_charter --profile {prof:8s}] {'PASS' if ok else 'FAIL'} ({dt / 1000.0:.2f}s)", flush=True)
        if not ok:
            errors.append(f"lint_charter.py --profile {prof} failed (rc={rc}):\n{out}\n{err}")

    for e in errors:
        print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "profiles": profiles_res, "errors": errors}


# ==============================================================================
# GATE 5 — esp-clangd 21.1.3 Strict IWYU Check
# ==============================================================================

def _rewrite_cc_entry_for_tu(entry: dict[str, Any], new_tu: Path) -> dict[str, Any]:
    old_file_fwd = entry["file"].replace("\\", "/")
    old_file_nat = str(Path(entry["file"]))
    new_tu_fwd = new_tu.resolve().as_posix()
    cmd_str = entry["command"].replace(old_file_fwd, new_tu_fwd).replace(old_file_nat, new_tu_fwd)
    return {"directory": entry["directory"], "command": cmd_str, "file": new_tu_fwd}


def run_single_clangd_check(cc_dir: Path, target_file: Path, env: dict[str, str]) -> dict[str, Any]:
    rc, _, err, dt = run_proc(
        [
            str(CLANGD_EXE),
            f"--compile-commands-dir={cc_dir}",
            f"--query-driver={QUERY_DRIVER_GLOB}",
            f"--resource-dir={CLANG_RESOURCE_DIR}",
            "--enable-config",
            f"--check={target_file}",
        ],
        cwd=cc_dir,
        env=env,
        timeout=120,
    )
    raw_lines = err.splitlines()
    compiler_errors = [
        ln for ln in raw_lines if ln.startswith("E[") and "tweak:" not in ln and "Failed to resolve URI" not in ln
    ]
    warnings = [ln for ln in raw_lines if ln.startswith("W[")]
    summary = next((ln for ln in reversed(raw_lines) if "All checks completed" in ln), "")
    return {
        "rc": rc,
        "passed": (len(compiler_errors) == 0 and len(warnings) == 0),
        "compiler_errors": compiler_errors,
        "warnings": warnings,
        "summary": summary,
        "dt_ms": round(dt, 1),
    }


def gate5_clangd_iwyu_check(
    tmp_root: Path,
    wave: str,
    domains: list[str],
    target_build_dirs: dict[str, Path],
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== GATE 5: esp-clangd 21.1.3 Strict IWYU Check (esp32, esp32s2, esp32s3) ===", flush=True)
    errors: list[str] = []
    wave_headers = collect_wave_headers(domains)
    if not wave_headers:
        return {"passed": False, "errors": ["No wave .hpp headers found for clangd check"]}

    target_reports: dict[str, Any] = {}
    for target in TARGETS:
        bdir = target_build_dirs.get(target)
        if bdir is None or not (bdir / "compile_commands.json").is_file():
            errors.append(f"[{target}] Missing isolated build dir from Gate 3")
            continue

        cc_data = json.loads((bdir / "compile_commands.json").read_text(encoding="utf-8"))
        vm_entry = next(
            (e for e in cc_data if e["file"].replace("\\", "/").lower().endswith("/main/verify_main.cpp")),
            None,
        )
        if vm_entry is None:
            errors.append(f"[{target}] Missing verify_main.cpp in compile_commands.json")
            continue

        hdr_dir = tmp_root / f"clangd_{target}"
        hdr_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(WORKSPACE_ROOT / ".clangd", hdr_dir / ".clangd")

        umbrella_cpp = hdr_dir / f"wave_{wave}_umbrella.cpp"
        inc_lines = ['#include "idf_cpp/core/core.hpp" // IWYU pragma: keep']
        for _, _, inc_rel in wave_headers:
            inc_lines.append(f'#include "{inc_rel}" // IWYU pragma: keep')
        umbrella_cpp.write_text("\n".join(inc_lines) + "\n", encoding="utf-8")

        cc_entry = _rewrite_cc_entry_for_tu(vm_entry, umbrella_cpp)
        (hdr_dir / "compile_commands.json").write_text(json.dumps([cc_entry], indent=2), encoding="utf-8")

        res = run_single_clangd_check(hdr_dir, umbrella_cpp, env)
        target_reports[target] = res
        if not res["passed"]:
            errors.append(
                f"[{target}] clangd --check failed on wave umbrella ({len(wave_headers)} hdrs): "
                f"errs={res['compiler_errors'][:5]} warns={res['warnings'][:5]}"
            )
        print(
            f"  [clangd {target:7s}] umbrella ({len(wave_headers)} hdrs): "
            f"errs={len(res['compiler_errors'])} warns={len(res['warnings'])} ({res['dt_ms']:.0f} ms)",
            flush=True,
        )

    for e in errors:
        print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "targets": target_reports, "errors": errors}


# ==============================================================================
# GATE 6 — strip_hpp_bodies.py Round-Trip Proof
# ==============================================================================

def gate6_stripped_roundtrip(
    tmp_root: Path,
    domains: list[str],
    target_build_dirs: dict[str, Path],
    target_strict_flags: dict[str, tuple[str, list[str]]],
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== GATE 6: strip_hpp_bodies.py Round-Trip Proof ===", flush=True)
    errors: list[str] = []

    tools_p1 = str(WORKSPACE_ROOT / "tools" / "phase1")
    if tools_p1 not in sys.path:
        sys.path.insert(0, tools_p1)
    import strip_hpp_bodies  # type: ignore

    stripped_root = tmp_root / "stripped"
    stripped_inc_dirs: list[Path] = []
    stripped_orig_norms: set[str] = set()
    stripped_headers: list[tuple[str, str]] = []

    strip_comps = [f"idf_cpp_{d}" for d in domains if d != "core"]
    for cname in strip_comps:
        in_inc = WORKSPACE_ROOT / "components" / cname / "include"
        if not in_inc.is_dir():
            errors.append(f"[{cname}] Missing include dir: {in_inc}")
            continue
        out_inc = stripped_root / cname / "include"
        try:
            processed = strip_hpp_bodies.strip_directory(in_inc, out_inc, include_banner=True)
        except Exception as exc:
            errors.append(f"[{cname}] strip_directory failed: {exc}")
            continue
        stripped_inc_dirs.append(out_inc)
        stripped_orig_norms.add(in_inc.resolve().as_posix().lower())
        for _, dst in processed:
            stripped_headers.append((cname, dst.relative_to(out_inc).as_posix()))

    if not stripped_headers:
        errors.append("No wave headers were stripped in Gate 6")

    target_results: dict[str, Any] = {}

    for target in TARGETS:
        bdir = target_build_dirs.get(target)
        comp_pair = target_strict_flags.get(target)
        if bdir is None or comp_pair is None:
            errors.append(f"[{target}] Missing Gate 3 compiler flags")
            continue
        comp_exe, base_flags = comp_pair

        # Drop unstripped wave component -I dirs and replace with stripped -I dirs
        # (keeping unstripped idf_cpp_core/include intact).
        rewritten: list[str] = []
        for f in base_flags:
            if f.startswith("-I") and Path(f[2:]).resolve().as_posix().lower() in stripped_orig_norms:
                continue
            rewritten.append(f)
        stripped_i_flags = [f"-I{d.resolve().as_posix()}" for d in stripped_inc_dirs]
        final_flags = [*stripped_i_flags, *rewritten]

        pass_cnt = 0
        for cname, inc_rel in stripped_headers:
            rc, _, err, _ = run_proc(
                [comp_exe, *final_flags, "-x", "c++", "-"],
                cwd=bdir,
                env=env,
                timeout=60,
                stdin_text=f'#include "{inc_rel}"\n',
            )
            if rc == 0 and err.strip() == "":
                pass_cnt += 1
            else:
                errors.append(f"[{target}] Stripped {cname}:{inc_rel} failed (rc={rc}):\n{err.strip()}")
        target_results[target] = {"passed": pass_cnt, "total": len(stripped_headers)}
        print(f"  [Stripped GCC {target:7s}] headers={pass_cnt}/{len(stripped_headers)} (0 err / 0 warn)", flush=True)

    for e in errors[:20]:
        print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "stripped_count": len(stripped_headers), "targets": target_results, "errors": errors}


# ==============================================================================
# GATE 7 — Workspace Link-Safety & Phase 1 Non-Regression
# ==============================================================================

def gate7_link_safety_and_phase1(
    wave: str, skip_phase1_qemu: bool, pre_sdk_sha: str, env: dict[str, str]
) -> dict[str, Any]:
    print("\n=== GATE 7: Workspace Link-Safety & Phase 1 Non-Regression ===", flush=True)
    errors: list[str] = []

    idf_hpp = WORKSPACE_ROOT / "components" / "idf_cpp" / "include" / "idf" / "idf.hpp"
    if not idf_hpp.is_file():
        errors.append(f"Missing umbrella header: {idf_hpp}")
    else:
        incs = re.findall(r'^\s*#\s*include\s*"([^"]+)"', idf_hpp.read_text(encoding="utf-8"), re.M)
        if incs != ["idf_cpp/core/core.hpp"]:
            errors.append(f"components/idf_cpp/include/idf_cpp/idf_cpp.hpp mutated (must stay core-only during Phase 2): {incs}")

    umb_cmake = WORKSPACE_ROOT / "components" / "idf_cpp" / "CMakeLists.txt"
    if not umb_cmake.is_file():
        errors.append(f"Missing umbrella CMakeLists.txt: {umb_cmake}")
    else:
        m_req = re.search(r"REQUIRES\s+([^\)\r\n]+)", umb_cmake.read_text(encoding="utf-8"))
        reqs = m_req.group(1).split() if m_req else []
        if reqs != ["idf_cpp_core"]:
            errors.append(f"components/idf_cpp/CMakeLists.txt REQUIRES must stay strictly `idf_cpp_core`, found {reqs}")

    main_cmake = WORKSPACE_ROOT / "main" / "CMakeLists.txt"
    if not main_cmake.is_file():
        errors.append(f"Missing main/CMakeLists.txt: {main_cmake}")
    else:
        m_req = re.search(r"REQUIRES\s+([^\)\r\n]+)", main_cmake.read_text(encoding="utf-8"))
        reqs = m_req.group(1).split() if m_req else []
        if reqs != ["idf_cpp", "unity", "esp_timer"]:
            errors.append(f"main/CMakeLists.txt REQUIRES mutated: {reqs}")

    sdkconfig_path = WORKSPACE_ROOT / "sdkconfig"
    if not sdkconfig_path.is_file():
        errors.append(f"Missing workspace sdkconfig: {sdkconfig_path}")
    else:
        post_sdk_sha = sha256_file(sdkconfig_path)
        if post_sdk_sha != pre_sdk_sha:
            errors.append(f"Workspace sdkconfig mutated during verification: {pre_sdk_sha} != {post_sdk_sha}")
        sdk_txt = sdkconfig_path.read_text(encoding="utf-8")
        if 'CONFIG_IDF_TARGET="esp32"' not in sdk_txt:
            errors.append('sdkconfig does not set CONFIG_IDF_TARGET="esp32"')
        if "CONFIG_COMPILER_CXX_EXCEPTIONS=y" in sdk_txt or "CONFIG_COMPILER_CXX_RTTI=y" in sdk_txt:
            errors.append("sdkconfig must keep exceptions & RTTI disabled")

    core_a = WORKSPACE_ROOT / "build" / "esp-idf" / "idf_cpp_core" / "libidf_cpp_core.a"
    if not core_a.is_file() or core_a.stat().st_size == 0:
        errors.append(f"Missing or empty Phase 1 core library archive: {core_a}")

    root_cc = WORKSPACE_ROOT / "compile_commands.json"
    build_cc = WORKSPACE_ROOT / "build" / "compile_commands.json"
    if not root_cc.is_file() or not build_cc.is_file():
        errors.append("Missing root or build/compile_commands.json")
    elif sha256_file(root_cc) != sha256_file(build_cc):
        errors.append("Root compile_commands.json out of sync with build/compile_commands.json")

    p1_ran = False
    p1_rc: int | None = None
    if wave == "all" and not skip_phase1_qemu:
        p1_script = WORKSPACE_ROOT / "tools" / "phase1" / "verify_phase1_gates.py"
        if not p1_script.is_file():
            errors.append(f"Missing Phase 1 gate script: {p1_script}")
        else:
            print("  Running Phase 1 regression suite (tools/phase1/verify_phase1_gates.py)...", flush=True)
            p1_ran = True
            p1_rc, out_p1, err_p1, dt_p1 = run_proc(
                [str(IDF_VENV_PYTHON), str(p1_script)],
                cwd=WORKSPACE_ROOT,
                env=env,
                timeout=600,
            )
            print(f"  [Phase 1 non-regression] rc={p1_rc} in {dt_p1 / 1000.0:.2f}s", flush=True)
            if p1_rc != 0:
                errors.append(f"verify_phase1_gates.py failed (rc={p1_rc}):\n{out_p1[-1500:]}\n{err_p1[-1000:]}")
    else:
        reason = "--skip-phase1-qemu set" if skip_phase1_qemu else f"partial wave '{wave}'"
        print(f"  [Phase 1 QEMU suite] Skipped ({reason}); link-safety checks enforced.", flush=True)

    for e in errors:
        print(f"  [ERROR] {e}", flush=True)

    return {
        "passed": len(errors) == 0,
        "phase1_qemu_ran": p1_ran,
        "phase1_qemu_rc": p1_rc,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Phase 2 Automated 7-Gate Verification Runner (09_PHASE_2_EXECUTION_PLAN.md §4)."
    )
    parser.add_argument(
        "--wave",
        choices=("2A", "2B", "2C", "2D", "all"),
        default="all",
        help="Wave scope to verify (default: all).",
    )
    parser.add_argument(
        "--skip-phase1-qemu",
        action="store_true",
        default=False,
        help="Skip running tools/phase1/verify_phase1_gates.py in Gate 7 (default: False when --wave all).",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        default=False,
        help="Preserve the isolated %%TEMP%% verification directory on exit.",
    )
    parser.add_argument(
        "--json",
        type=Path,
        default=None,
        help="Optional path to save structured JSON gate telemetry.",
    )
    args = parser.parse_args()

    chunks, domains = resolve_wave_scope(args.wave)
    sdkconfig_path = WORKSPACE_ROOT / "sdkconfig"
    pre_sdk_sha = sha256_file(sdkconfig_path) if sdkconfig_path.is_file() else ""
    env = build_idf_env()

    print(f"=== Phase 2 Automated Verification Gates (wave={args.wave}, chunks={chunks}, domains={len(domains)}) ===", flush=True)

    g1 = gate1_header_and_component_accounting(args.wave, chunks, domains)
    g2 = gate2_leg1_ledger_parity(args.wave, chunks)

    tmp_root = Path(tempfile.mkdtemp(prefix="idf26_p2_"))
    try:
        g3, target_build_dirs, target_strict_flags = gate3_isolated_gcc_s0_s1(tmp_root, domains, env)
        g4 = gate4_lint_charter(args.wave, domains, target_build_dirs.get("esp32"), env)
        g5 = gate5_clangd_iwyu_check(tmp_root, args.wave, domains, target_build_dirs, env)
        g6 = gate6_stripped_roundtrip(tmp_root, domains, target_build_dirs, target_strict_flags, env)
    finally:
        if args.keep_temp:
            print(f"\n[KEEP-TEMP] Preserved scratch dir: {tmp_root}", flush=True)
        else:
            shutil.rmtree(tmp_root, ignore_errors=True)

    g7 = gate7_link_safety_and_phase1(args.wave, args.skip_phase1_qemu, pre_sdk_sha, env)

    gates = [
        ("Gate 1", "100% Header & Component Accounting", g1["passed"]),
        ("Gate 2", "100% Leg-1 Test Ledger Parity", g2["passed"]),
        ("Gate 3", "Isolated %TEMP% Strict S0+S1 GCC 15.2.0", g3["passed"]),
        ("Gate 4", "Two-Layer Charter Lint & clang-tidy", g4["passed"]),
        ("Gate 5", "esp-clangd 21.1.3 Strict IWYU Check", g5["passed"]),
        ("Gate 6", "strip_hpp_bodies.py Round-Trip Proof", g6["passed"]),
        ("Gate 7", "Workspace Link-Safety & Phase 1 Non-Reg", g7["passed"]),
    ]

    print("\n=== PHASE 2 AUTOMATED GATE SUMMARY ===", flush=True)
    for gid, desc, ok in gates:
        print(f"  {gid:<6s} | {'PASS' if ok else 'FAIL':<4s} | {desc}", flush=True)

    all_passed = all(ok for _, _, ok in gates)

    if args.json:
        payload = {
            "wave": args.wave,
            "chunks": chunks,
            "domains": domains,
            "all_passed": all_passed,
            "gate1": g1,
            "gate2": g2,
            "gate3": g3,
            "gate4": g4,
            "gate5": g5,
            "gate6": g6,
            "gate7": g7,
        }
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\n[SAVED] Gate JSON report -> {args.json}", flush=True)

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
