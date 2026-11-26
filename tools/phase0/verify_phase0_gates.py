#!/usr/bin/env python3
"""
Phase 0 Stage E Authoritative Verification Gate Runner.

Exits 0 ONLY if all 5 Phase 0 gates pass:
  Gate 1: 100% Header Accounting Invariant across 146 components / 5,369 headers (Layer C = 518).
  Gate 2: 100% Test-Suite Mapping across 98 test_apps/ suites / 709 files / 161 pytests / 2,157 baseline (2,156 AST-clean) TEST_CASEs.
  Gate 3: Layer C Decisions & Audit Closure (518/518 path-set equality, 0 escalations, 0 blockers, all Phase 0 docs present).
  Gate 4: Chunk LOC Caps across all 20 active chunks (0 > 12,000 LOC hard cap; reports > 11,000 LOC warnings).
  Gate 5: Workspace esp32 sdkconfig check, `idf.py build` + root `compile_commands.json` sync, and stateless stripped-flag
          `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -fsyntax-only` gate across S0 (esp32) & S1 (esp32s2, esp32s3).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

WORKSPACE_ROOT = Path(r"${WORKSPACE_ROOT}")
IDF_ROOT = Path(r"${IDF_PATH}")
IDF_TOOLS_ROOT = Path(r"${IDF_TOOLS_PATH}")
IDF_VENV_PYTHON = IDF_TOOLS_ROOT / "python" / "v6.1" / "venv" / "Scripts" / "python.exe"
IDF_PY = IDF_ROOT / "tools" / "idf.py"
XTENSA_BIN = IDF_TOOLS_ROOT / "xtensa-esp-elf" / "esp-15.2.0_20251204" / "xtensa-esp-elf" / "bin"

DOCS_PHASE0 = WORKSPACE_ROOT / "docs" / "phase0"
SHARDS_DIR = DOCS_PHASE0 / "shards"
HEADER_MANIFEST_PATH = DOCS_PHASE0 / "idf_v61_header_manifest.json"
TEST_MANIFEST_PATH = DOCS_PHASE0 / "idf_v61_test_manifest.json"
LAYER_C_DECISIONS_PATH = DOCS_PHASE0 / "layer_c_decisions.json"

CHUNK_ORDER = [
    "C01", "C02A", "C02B", "C03", "C04", "C05", "C06", "C07", "C08", "C09",
    "C10", "C11", "C12", "C13", "C14", "C15", "C16", "C17A", "C17B", "C18",
]
VALID_CLASSIFICATIONS = {
    "Include-Opt1",
    "Include-Micro",
    "Include-Bounded-PSA",
    "Defer-Opt3",
    "Exclude-Forever",
    "Out-of-S1",
}
VALID_COMPAT_TAGS = {
    "S0-compatible",
    "S1-only",
    "S2-S4-deferred",
    "non-S0-HW-crypto-excluded",
}
REQUIRED_PHASE0_DOCS = [
    DOCS_PHASE0 / "01_MCP_CONCURRENCY_AND_QEMU_REPORT.md",
    DOCS_PHASE0 / "02_SURFACE_AND_CHUNK_MANIFEST.md",
    DOCS_PHASE0 / "03_C13_REGISTRY_SEAM_ANNEX.md",
    DOCS_PHASE0 / "04_LAYER_C_PER_HEADER_AUDIT.md",
    SHARDS_DIR / "audit_L1L2.md",
    SHARDS_DIR / "audit_L3L4.md",
]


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
        XTENSA_BIN,
        IDF_TOOLS_ROOT / "python" / "v6.1" / "venv" / "Scripts",
        Path(r"${USER_HOME}\AppData\Local\Python\bin"),
    ]
    env["PATH"] = os.pathsep.join(str(p) for p in tool_dirs) + os.pathsep + env.get("PATH", "")
    return env


def gate1_header_accounting() -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    if not HEADER_MANIFEST_PATH.is_file():
        return {}, [f"Missing {HEADER_MANIFEST_PATH}"]
    manifest = json.loads(HEADER_MANIFEST_PATH.read_text(encoding="utf-8"))
    summary = manifest.get("summary", {})
    inv = manifest.get("accounting_invariant", {})
    headers = manifest.get("headers", [])
    components = manifest.get("components", [])

    if summary.get("total_components") != 146 or len(components) != 146:
        errors.append(f"Expected 146 components, got summary={summary.get('total_components')} list={len(components)}")
    if summary.get("total_enumerated_headers") != 5369 or len(headers) != 5369:
        errors.append(f"Expected 5369 total headers, got summary={summary.get('total_enumerated_headers')} list={len(headers)}")

    expected_inv = {
        "assigned_active_s1": 526,
        "deferred_s2_s4": 307,
        "layer_c_pending_gate": 518,
        "excluded_internal_hal_rom_private": 4018,
        "sum_buckets": 5369,
        "total_enumerated_headers": 5369,
        "orphan_count": 0,
        "duplicate_count": 0,
        "invariant_passed": True,
    }
    for k, exp in expected_inv.items():
        if inv.get(k) != exp:
            errors.append(f"accounting_invariant[{k!r}] = {inv.get(k)!r}, expected {exp!r}")

    seen_paths: set[str] = set()
    recomputed_buckets: Counter[str] = Counter()
    for h in headers:
        hp = h["path"]
        if hp in seen_paths:
            errors.append(f"Duplicate header path in manifest: {hp}")
        seen_paths.add(hp)
        recomputed_buckets[h["bucket"]] += 1

    if recomputed_buckets != Counter({
        "Assigned_Active_S1": 526,
        "Deferred_S2_S4": 307,
        "LayerC_Pending_Gate": 518,
        "Excluded_Internal_HAL_ROM_Private": 4018,
    }):
        errors.append(f"Recomputed bucket counts mismatch: {dict(recomputed_buckets)}")

    if not errors:
        print(
            "[GATE 1 PASS] 146 components, 5,369 headers: "
            "526 Active_S1 + 307 Deferred_S2_S4 + 518 LayerC_Pending_Gate + 4,018 Excluded = 5,369 (0 orphans, 0 dups)"
        )
    return manifest, errors


def gate2_test_mapping() -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    if not TEST_MANIFEST_PATH.is_file():
        return {}, [f"Missing {TEST_MANIFEST_PATH}"]
    tm = json.loads(TEST_MANIFEST_PATH.read_text(encoding="utf-8"))
    summary = tm.get("summary", {})
    suites = tm.get("suites", [])
    test_cases = tm.get("test_cases", [])

    if summary.get("test_apps_components") != 98 or len(suites) != 98:
        errors.append(f"Expected 98 test_apps suites, got summary={summary.get('test_apps_components')} list={len(suites)}")
    if summary.get("test_source_files") != 709:
        errors.append(f"Expected 709 test source files, got {summary.get('test_source_files')}")
    if summary.get("pytest_files") != 161:
        errors.append(f"Expected 161 pytest files, got {summary.get('pytest_files')}")
    if summary.get("baseline_line_start_test_case_matches") != 2157:
        errors.append(f"Expected 2157 baseline TEST_CASEs, got {summary.get('baseline_line_start_test_case_matches')}")
    if summary.get("parsed_ast_clean_test_cases") != 2156 or len(test_cases) != 2156:
        errors.append(f"Expected 2156 AST-clean TEST_CASEs, got summary={summary.get('parsed_ast_clean_test_cases')} list={len(test_cases)}")

    for s in suites:
        sc = s.get("suite_compatibility")
        if not sc or sc not in VALID_COMPAT_TAGS:
            errors.append(f"Suite {s.get('component')} invalid suite_compatibility: {sc!r}")

    for idx, tc in enumerate(test_cases):
        comp = tc.get("compatibility")
        if not comp or comp not in VALID_COMPAT_TAGS:
            errors.append(f"TEST_CASE[{idx}] {tc.get('file')}:{tc.get('line')} invalid compatibility: {comp!r}")
        if not tc.get("compatibility_reason"):
            errors.append(f"TEST_CASE[{idx}] missing compatibility_reason")

    if not errors:
        print(
            "[GATE 2 PASS] 98 test_apps/ suites, 709 source files, 161 pytests, "
            "2,157 baseline / 2,156 AST-clean TEST_CASEs mapped with valid S0/S1/S2-S4/HW-crypto tags"
        )
    return tm, errors


def gate3_layer_c_closure(manifest: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    if not LAYER_C_DECISIONS_PATH.is_file():
        return {}, [f"Missing {LAYER_C_DECISIONS_PATH}"]

    for doc in REQUIRED_PHASE0_DOCS:
        if not doc.is_file() or doc.stat().st_size == 0:
            errors.append(f"Missing or empty Phase 0 deliverable: {doc}")

    decisions = json.loads(LAYER_C_DECISIONS_PATH.read_text(encoding="utf-8"))
    meta = decisions.get("metadata", {})
    rows = decisions.get("headers", [])

    if meta.get("total_headers") != 518 or len(rows) != 518:
        errors.append(f"Expected 518 headers in layer_c_decisions.json, got meta={meta.get('total_headers')} len={len(rows)}")

    audit_log = meta.get("audit_resolution_log", {})
    if audit_log.get("open_blockers") != 0:
        errors.append(f"Expected open_blockers == 0, got {audit_log.get('open_blockers')!r}")
    if audit_log.get("unresolved_escalations") != 0:
        errors.append(f"Expected unresolved_escalations == 0, got {audit_log.get('unresolved_escalations')!r}")

    manifest_lc_paths = {h["path"] for h in manifest.get("headers", []) if h.get("bucket") == "LayerC_Pending_Gate"}
    input_paths: set[str] = set()
    cls_by_path: dict[str, dict[str, Any]] = {}

    expected_shard_counts = {"L1": 104, "L2": 282, "L3": 94, "L4": 38}
    for sid, exp_cnt in expected_shard_counts.items():
        inp_p = SHARDS_DIR / f"{sid}_input.json"
        cls_p = SHARDS_DIR / f"{sid}_classification.json"
        if not inp_p.is_file() or not cls_p.is_file():
            errors.append(f"Missing shard files for {sid}")
            continue
        inp_headers = json.loads(inp_p.read_text(encoding="utf-8"))["headers"]
        cls_headers = json.loads(cls_p.read_text(encoding="utf-8"))
        if len(inp_headers) != exp_cnt:
            errors.append(f"{sid}_input.json count {len(inp_headers)} != {exp_cnt}")
        if len(cls_headers) != exp_cnt:
            errors.append(f"{sid}_classification.json count {len(cls_headers)} != {exp_cnt}")
        inp_set = {x["header_path"] for x in inp_headers}
        cls_set = {x["header_path"] for x in cls_headers}
        if inp_set != cls_set:
            errors.append(f"{sid} input vs classification path-set mismatch!")
        input_paths |= inp_set
        for x in cls_headers:
            cls_by_path[x["header_path"]] = x

    dec_paths: set[str] = set()
    cls_counts: Counter[str] = Counter()
    for r in rows:
        hp = r.get("header_path", "")
        if hp in dec_paths:
            errors.append(f"Duplicate header_path in layer_c_decisions.json: {hp}")
        dec_paths.add(hp)

        cls = r.get("classification")
        if cls not in VALID_CLASSIFICATIONS:
            errors.append(f"Invalid classification {cls!r} on {hp}")
        else:
            cls_counts[cls] += 1

        rat = r.get("rationale")
        if not isinstance(rat, str) or not rat.strip():
            errors.append(f"Empty rationale on {hp}")
        elif "metadata.openthread_s1_gating" in rat:
            errors.append(f"Dangling metadata.openthread_s1_gating string in {hp}")

        rel_s01 = r.get("s0_s1_relevance", "")
        if not rel_s01 or "S0+S3" in rel_s01 or (isinstance(rat, str) and "S0+S3" in rat):
            errors.append(f"Invalid or typo s0_s1_relevance/S0+S3 on {hp}")

        if r.get("escalation_flag") is not False:
            errors.append(f"Unresolved escalation_flag on {hp}")
        if r.get("escalation_note") is not None:
            errors.append(f"Non-null escalation_note on {hp}")

        tc = r.get("target_chunk")
        surf = r.get("proposed_cpp_surface")
        if isinstance(cls, str) and cls.startswith("Include-"):
            if not isinstance(surf, str) or not surf.strip():
                errors.append(f"Include-* missing proposed_cpp_surface on {hp}")
            if tc not in CHUNK_ORDER:
                errors.append(f"Include-* invalid active target_chunk {tc!r} on {hp}")
        else:
            if surf is not None:
                errors.append(f"Non-Include-* has non-null proposed_cpp_surface on {hp}")

        if hp in cls_by_path:
            sc = cls_by_path[hp]
            for fld in ("classification", "target_chunk", "proposed_cpp_surface", "s0_s1_relevance", "escalation_flag", "escalation_note"):
                if r.get(fld) != sc.get(fld):
                    errors.append(f"Mismatch between layer_c_decisions.json and {r.get('shard')}_classification.json for {hp} field {fld}")

    if dec_paths != manifest_lc_paths:
        errors.append(f"layer_c_decisions path set != manifest LayerC_Pending_Gate (diff={len(dec_paths ^ manifest_lc_paths)})")
    if dec_paths != input_paths:
        errors.append(f"layer_c_decisions path set != L1..L4_input union (diff={len(dec_paths ^ input_paths)})")
    if dec_paths != set(cls_by_path.keys()):
        errors.append(f"layer_c_decisions path set != L1..L4_classification union (diff={len(dec_paths ^ set(cls_by_path.keys()))})")

    if not errors:
        inc_total = cls_counts["Include-Opt1"] + cls_counts["Include-Micro"] + cls_counts["Include-Bounded-PSA"]
        print(
            f"[GATE 3 PASS] 518/518 Layer C path-set parity verified across manifest/inputs/shards/decisions; "
            f"Included={inc_total} (Opt1={cls_counts['Include-Opt1']}, Micro={cls_counts['Include-Micro']}, "
            f"Bounded-PSA={cls_counts['Include-Bounded-PSA']}), Defer={cls_counts['Defer-Opt3']}, "
            f"Exclude={cls_counts['Exclude-Forever']}, Out-of-S1={cls_counts['Out-of-S1']}; "
            "0 unresolved escalations, 0 open blockers, all 6 Phase 0 docs present"
        )
    return decisions, errors


def gate4_chunk_loc_caps(manifest: dict[str, Any], decisions: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    cs = manifest.get("chunk_summary", {})
    if set(cs.keys()) != set(CHUNK_ORDER):
        errors.append(f"Chunk set mismatch: {sorted(cs.keys())} != {sorted(CHUNK_ORDER)}")
        return errors

    if manifest.get("escalations"):
        errors.append(f"Manifest still has open chunk escalations: {manifest['escalations']}")

    warnings_11k: list[str] = []
    max_loc = 0
    max_chunk = ""
    for ch in CHUNK_ORDER:
        loc = cs[ch]["active_s1_loc"]
        if loc > max_loc:
            max_loc = loc
            max_chunk = ch
        if loc > 12000:
            errors.append(f"Chunk {ch} active S1 LOC {loc} exceeds 12,000 hard cap")
        elif loc > 11000:
            warnings_11k.append(f"{ch}={loc}")

    inc_loc_by_ch = decisions.get("metadata", {}).get("included_raw_loc_by_target_chunk", {})
    c10_combined = cs["C10"]["active_s1_loc"] + inc_loc_by_ch.get("C10", 0)
    if not errors:
        warn_str = ", ".join(warnings_11k) if warnings_11k else "none"
        print(
            f"[GATE 4 PASS] All 20 active chunks <= 12,000 LOC hard cap (max={max_chunk} at {max_loc:,} LOC; "
            f">11K warnings: {warn_str}; C10 combined raw w/ Bounded-PSA={c10_combined:,} LOC noted)"
        )
    return errors


def strip_and_rewrite_gcc_flags(
    command_str: str,
    src_file: str,
    build_dir_norm: str,
) -> tuple[str, list[str]]:
    toks = shlex.split(command_str, posix=False)
    compiler = toks[0]
    if len(compiler) >= 2 and compiler[0] == '"' and compiler[-1] == '"':
        compiler = compiler[1:-1]

    idf_root_norm = str(IDF_ROOT).replace("\\", "/").lower()
    src_norm = src_file.replace("\\", "/").lower()

    cleaned: list[str] = []
    skip_next = False
    drop_exact = {
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-parameter",
        "-Wno-sign-compare",
        "-Wno-enum-conversion",
        "-Wno-error",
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

        if t.startswith("-I"):
            inc = t[2:]
            inc_norm = inc.replace("\\", "/").lower()
            is_idf_or_build_cfg = (
                inc_norm.startswith(idf_root_norm)
                or inc_norm.startswith(f"{build_dir_norm.lower()}/config")
                or inc_norm.endswith("/build/config")
            )
            if is_idf_or_build_cfg:
                cleaned.extend(["-isystem", inc])
            else:
                cleaned.append(t)
            continue

        cleaned.append(t)

    cleaned.extend(["-std=gnu++26", "-fno-exceptions", "-fno-rtti", "-Wall", "-Wextra", "-Werror", "-fsyntax-only"])
    return compiler, cleaned


def run_strict_gcc_target_checks(
    target: str,
    cc_path: Path,
    build_dir: Path,
    env: dict[str, str],
) -> list[str]:
    errors: list[str] = []
    cc_data = json.loads(cc_path.read_text(encoding="utf-8"))
    build_dir_norm = str(build_dir).replace("\\", "/")

    core_entry = next(
        (e for e in cc_data if e["file"].replace("\\", "/").endswith("components/idf_cpp_core/src/core.cpp")),
        None,
    )
    main_entry = next(
        (e for e in cc_data if e["file"].replace("\\", "/").endswith("/main/main.cpp")),
        None,
    )
    if core_entry is None or main_entry is None:
        return [f"[{target}] Missing core.cpp or main.cpp in {cc_path}"]

    expected_compiler_name = f"xtensa-{target}-elf-g++.exe"

    # 1. core.cpp
    comp_core, flags_core = strip_and_rewrite_gcc_flags(core_entry["command"], core_entry["file"], build_dir_norm)
    if Path(comp_core).name.lower() != expected_compiler_name:
        errors.append(f"[{target}] Unexpected compiler {comp_core} != {expected_compiler_name}")
    t0 = time.perf_counter()
    p_core = subprocess.run(
        [comp_core, *flags_core, core_entry["file"]],
        cwd=str(build_dir),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    dt_core = (time.perf_counter() - t0) * 1000
    if p_core.returncode != 0 or (p_core.stderr or "").strip():
        errors.append(f"[{target}] core.cpp strict GCC failed (rc={p_core.returncode}): {p_core.stderr.strip()}")

    # 2. main.cpp
    comp_main, flags_main = strip_and_rewrite_gcc_flags(main_entry["command"], main_entry["file"], build_dir_norm)
    t0 = time.perf_counter()
    p_main = subprocess.run(
        [comp_main, *flags_main, main_entry["file"]],
        cwd=str(build_dir),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    dt_main = (time.perf_counter() - t0) * 1000
    if p_main.returncode != 0 or (p_main.stderr or "").strip():
        errors.append(f"[{target}] main.cpp strict GCC failed (rc={p_main.returncode}): {p_main.stderr.strip()}")

    # 3. idf_cpp/core/result.hpp (stdin #include under #pragma once)
    t0 = time.perf_counter()
    p_hdr = subprocess.run(
        [comp_core, *flags_core, "-x", "c++", "-"],
        cwd=str(build_dir),
        env=env,
        input='#include "idf_cpp/core/result.hpp"\n',
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    dt_hdr = (time.perf_counter() - t0) * 1000
    if p_hdr.returncode != 0 or (p_hdr.stderr or "").strip():
        errors.append(f"[{target}] idf_cpp/core/result.hpp strict GCC failed (rc={p_hdr.returncode}): {p_hdr.stderr.strip()}")

    if not errors:
        print(
            f"  [GCC {target}] PASS (0 err / 0 warn): core.cpp ({dt_core:.0f} ms), "
            f"main.cpp ({dt_main:.0f} ms), idf_cpp/core/result.hpp ({dt_hdr:.0f} ms)"
        )
    return errors


def gate5_build_and_stateless_gcc() -> list[str]:
    errors: list[str] = []
    sdkconfig_path = WORKSPACE_ROOT / "sdkconfig"
    if not sdkconfig_path.is_file():
        return [f"Missing workspace sdkconfig at {sdkconfig_path}"]

    sdk_text = sdkconfig_path.read_text(encoding="utf-8")
    if 'CONFIG_IDF_TARGET="esp32"' not in sdk_text:
        errors.append('sdkconfig does not set CONFIG_IDF_TARGET="esp32"')
    if "CONFIG_COMPILER_CXX_EXCEPTIONS=y" in sdk_text or (
        "# CONFIG_COMPILER_CXX_EXCEPTIONS is not set" not in sdk_text
        and "CONFIG_COMPILER_CXX_EXCEPTIONS=n" not in sdk_text
    ):
        errors.append("sdkconfig must keep CONFIG_COMPILER_CXX_EXCEPTIONS disabled (not =y)")
    if "CONFIG_COMPILER_CXX_RTTI=y" in sdk_text or (
        "# CONFIG_COMPILER_CXX_RTTI is not set" not in sdk_text
        and "CONFIG_COMPILER_CXX_RTTI=n" not in sdk_text
    ):
        errors.append("sdkconfig must keep CONFIG_COMPILER_CXX_RTTI disabled (not =y)")
    if "CONFIG_LOG_IN_IRAM=n" in sdk_text or "CONFIG_ESP_SYSTEM_IN_IRAM=n" in sdk_text or "CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM=n" in sdk_text:
        errors.append("Classic ESP32 IRAM safety violation in sdkconfig (AGENTS.md §3.7)")

    pre_sdk_sha = sha256_file(sdkconfig_path)
    env = build_idf_env()

    # Run workspace esp32 idf.py build
    t0 = time.perf_counter()
    p_build = subprocess.run(
        [str(IDF_VENV_PYTHON), str(IDF_PY), "-C", str(WORKSPACE_ROOT), "build"],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    dt_build = time.perf_counter() - t0
    if p_build.returncode != 0:
        errors.append(
            f"idf.py build failed (rc={p_build.returncode}):\n"
            f"{(p_build.stdout or '')[-1500:]}\n{(p_build.stderr or '')[-1500:]}"
        )
        return errors

    build_cc = WORKSPACE_ROOT / "build" / "compile_commands.json"
    root_cc = WORKSPACE_ROOT / "compile_commands.json"
    if not build_cc.is_file() or not root_cc.is_file():
        errors.append("Missing build/compile_commands.json or root compile_commands.json after build")
        return errors
    if sha256_file(build_cc) != sha256_file(root_cc):
        errors.append("Root compile_commands.json is not synced with build/compile_commands.json")

    print(f"[GATE 5a PASS] Workspace esp32 idf.py build succeeded in {dt_build:.1f}s & root compile_commands.json synced")

    # Stateless stripped-flag GCC gate: S0 (esp32)
    errors.extend(run_strict_gcc_target_checks("esp32", build_cc, WORKSPACE_ROOT / "build", env))

    # Stateless stripped-flag GCC gate: S1 (esp32s2, esp32s3) via isolated temp reconfigure
    with tempfile.TemporaryDirectory(prefix="cpp_s1_") as tmpd_str:
        tmpd = Path(tmpd_str)
        for target in ("esp32s2", "esp32s3"):
            bdir = tmpd / f"b_{target}"
            sc_tmp = tmpd / f"sdk.{target}"
            t0 = time.perf_counter()
            p_reconf = subprocess.run(
                [
                    str(IDF_VENV_PYTHON),
                    str(IDF_PY),
                    "-C", str(WORKSPACE_ROOT),
                    "-B", str(bdir),
                    f"-DSDKCONFIG={sc_tmp}",
                    f"-DIDF_TARGET={target}",
                    "reconfigure",
                ],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            dt_reconf = time.perf_counter() - t0
            if p_reconf.returncode != 0:
                errors.append(
                    f"[{target}] isolated reconfigure failed (rc={p_reconf.returncode}): "
                    f"{(p_reconf.stderr or '')[-1000:]}"
                )
                continue
            print(f"  [RECONFIG {target}] OK in {dt_reconf:.1f}s (isolated temp)")
            errors.extend(run_strict_gcc_target_checks(target, bdir / "compile_commands.json", bdir, env))

    post_sdk_sha = sha256_file(sdkconfig_path)
    if pre_sdk_sha != post_sdk_sha:
        errors.append(f"Workspace sdkconfig mutated during S1 check! {pre_sdk_sha} != {post_sdk_sha}")

    if not errors:
        print(f"[GATE 5 PASS] S0 (esp32) & S1 (esp32s2, esp32s3) strict C++26 GCC gate passed; sdkconfig SHA256 unchanged ({post_sdk_sha[:12]}...)")
    return errors


def main() -> int:
    all_errors: list[str] = []

    manifest, e1 = gate1_header_accounting()
    all_errors.extend(e1)

    _, e2 = gate2_test_mapping()
    all_errors.extend(e2)

    decisions, e3 = gate3_layer_c_closure(manifest)
    all_errors.extend(e3)

    if manifest and decisions:
        all_errors.extend(gate4_chunk_loc_caps(manifest, decisions))

    all_errors.extend(gate5_build_and_stateless_gcc())

    if all_errors:
        print("\n=== PHASE 0 GATE VERIFICATION FAILED ===")
        for err in all_errors:
            print("ERROR:", err)
        return 1

    print("\nALL 5 PHASE 0 GATES PASSED (exit 0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
