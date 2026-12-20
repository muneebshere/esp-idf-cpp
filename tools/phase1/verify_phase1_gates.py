#!/usr/bin/env python3
"""
Phase 1 Workstream 1.4 — Leg 4 Automated Verification Gate Script.

Enforces ALL 6 Phase 1 automated gates (08_PHASE_1_EXECUTION_PLAN.md §2 WS 1.4.4):
  Gate 1: 100% Leg-1 Test Parity Accounting (`C01_core_test_ledger.json` -> `main/test_core_mirrored.cpp` + `main/*.cpp`)
  Gate 5: Clean Workspace `idf.py build` (`esp32`), root `compile_commands.json` SHA256 sync, & Footprint Capture
  Gate 2: Binary Symbol (`nm`), IRAM & Vtable/Reloc (`objdump`), and `WHOLE_ARCHIVE` ELF Audit
  Gate 3: Stateless Strict S0 + S1 GCC 15.2.0 Compile Gate (`esp32`, `esp32s2`, `esp32s3`) across all 12 `.hpp` + 6 `.cpp`
  Gate 4: `esp-clangd 21.1.3` Diagnostics Check across workspace `.cpp` & `.hpp` files
  Gate 6: Headless Timer-Guarded QEMU Unity Execution (`-M esp32` AND `-M esp32s3`)

Workspace `sdkconfig` and root `compile_commands.json` (`esp32`) remain clean and verified via SHA256.
"""

from __future__ import annotations

import argparse
import binascii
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

WORKSPACE_ROOT = Path(r"${WORKSPACE_ROOT}")
IDF_ROOT = Path(r"${IDF_PATH}")
IDF_TOOLS_ROOT = Path(r"${IDF_TOOLS_PATH}")
IDF_VENV_PYTHON = IDF_TOOLS_ROOT / "python" / "v6.1" / "venv" / "Scripts" / "python.exe"
IDF_PY = IDF_ROOT / "tools" / "idf.py"
XTENSA_BIN = IDF_TOOLS_ROOT / "xtensa-esp-elf" / "esp-15.2.0_20251204" / "xtensa-esp-elf" / "bin"
CLANGD_EXE = IDF_TOOLS_ROOT / "esp-clangd" / "esp-21.1.3_20260408" / "esp-clangd" / "bin" / "clangd.exe"
CLANG_RESOURCE_DIR = "${IDF_TOOLS_PATH}/esp-clang/esp-21.1.3_20260408/esp-clang/lib/clang/21"
QUERY_DRIVER_GLOB = "${IDF_TOOLS_PATH}/xtensa-esp-elf/*/xtensa-esp-elf/bin/xtensa-esp32*-elf-*"
QEMU_XTENSA_EXE = (
    IDF_TOOLS_ROOT / "qemu-xtensa" / "esp_develop_9.2.2_20260417" / "qemu" / "bin" / "qemu-system-xtensa.exe"
)
NINJA_EXE = IDF_TOOLS_ROOT / "ninja" / "1.12.1" / "ninja.exe"

LEDGER_PATH = WORKSPACE_ROOT / "docs" / "phase1" / "C01_core_test_ledger.json"
CORE_INCLUDE_DIR = WORKSPACE_ROOT / "components" / "idf_cpp_core" / "include" / "idf" / "core"
UMBRELLA_INCLUDE_DIR = WORKSPACE_ROOT / "components" / "idf_cpp" / "include"
UMBRELLA_HEADER = UMBRELLA_INCLUDE_DIR / "idf" / "idf.hpp"

TARGETS = ("esp32", "esp32s2", "esp32s3")

WORKSPACE_CPP_RELS = (
    "components/idf_cpp_core/src/core.cpp",
    "components/idf_cpp_core/src/log.cpp",
    "main/main.cpp",
    "main/test_core_mirrored.cpp",
    "main/test_core_archetypes.cpp",
    "main/test_core_log_format_optin.cpp",
)

EXPECTED_ACTIVE_TEST_CASES = 18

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

# Default eFuse images matching ${IDF_PATH}\tools\idf_py_actions\qemu_ext.py
ESP32_DEFAULT_EFUSE = binascii.unhexlify(
    "00000000000000000000000000800000000000000000100000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000"
)
ESP32S3_DEFAULT_EFUSE = binascii.unhexlify(
    "00000000000000000000000000000000000000000000000000000000000000000000000000000c00"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000"
)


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
    timeout: int = 60,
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


def strip_and_rewrite_flags(command_str: str, src_file: str, build_dir: Path) -> tuple[str, list[str]]:
    """
    Reuses Phase 1 WS 1.1 calibrated flag rewriting:
    - Preserves `@.../toolchain/cxxflags` (containing `-specs=.../picolibc.specs`) and
      switch guards (`-fno-jump-tables`, `-fno-tree-switch-conversion`).
    - Strips ESP-IDF `-Wno-error=*`, `-Wno-unused-parameter`, `-Wno-sign-compare`,
      `-Wno-enum-conversion`, `-Wno-error`, optimization/debug flags.
    - Converts ESP-IDF and `<build_dir>/config` `-I` dirs into `-isystem`.
    - Appends strict C++26 `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror -fsyntax-only`.
    """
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

        if t.startswith("-I"):
            inc = t[2:]
            inc_norm = inc.replace("\\", "/").lower()
            is_idf_or_cfg = (
                inc_norm.startswith(idf_root_norm)
                or inc_norm.startswith(f"{build_dir_norm}/config")
                or inc_norm.endswith("/build/config")
            )
            if is_idf_or_cfg:
                cleaned.extend(["-isystem", inc])
            else:
                cleaned.append(t)
            continue

        cleaned.append(t)

    cleaned.extend(STRICT_CXX_FLAGS)
    return compiler, cleaned


# ==============================================================================
# GATE 1 — 100% Leg-1 Test Parity Accounting
# ==============================================================================

def gate1_leg1_parity() -> dict[str, Any]:
    print("\n=== GATE 1: 100% Leg-1 Test Parity Accounting ===", flush=True)
    errors: list[str] = []

    if not LEDGER_PATH.is_file():
        return {"passed": False, "errors": [f"Missing ledger: {LEDGER_PATH}"]}

    ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    tc_rows = ledger.get("test_cases", [])
    nu_rows = ledger.get("non_unity_tests", [])
    tc_ids = [r["id"] for r in tc_rows]
    expected_tc_ids = [f"TC-{i:02d}" for i in range(1, 11)]
    if tc_ids != expected_tc_ids:
        errors.append(f"Ledger test_cases IDs {tc_ids} != {expected_tc_ids}")
    nu_ids = [r["id"] for r in nu_rows]
    if "NU-01" not in nu_ids:
        errors.append(f"Ledger missing NU-01 in non_unity_tests: {nu_ids}")

    mirrored_path = WORKSPACE_ROOT / "main" / "test_core_mirrored.cpp"
    if not mirrored_path.is_file():
        errors.append(f"Missing {mirrored_path}")
        return {"passed": False, "errors": errors}

    mirrored_txt = mirrored_path.read_text(encoding="utf-8")
    macro_pat = re.compile(r'^\s*(TEST_CASE(?:_MULTIPLE_STAGES)?)\s*\(\s*"([^"]+)"\s*,\s*"([^"]+)"', re.M)
    mirrored_matches = macro_pat.findall(mirrored_txt)

    mapped_tc_tags: dict[str, list[str]] = {}
    for _macro, name, tags in mirrored_matches:
        for tid in re.findall(r"\[(TC-\d{2})\]", tags):
            mapped_tc_tags.setdefault(tid, []).append(f"{name} ({tags})")

    missing_tcs = [tid for tid in expected_tc_ids if tid not in mapped_tc_tags]
    if missing_tcs:
        errors.append(f"Missing mirrored TEST_CASE(s) in test_core_mirrored.cpp: {missing_tcs}")

    has_nu01 = (
        "NU-01" in mirrored_txt
        and "CHOOSE_MACRO_VA_ARG" in mirrored_txt
        and "static_assert(IDF_CPP_TEST_VA_DISPATCH() == 2" in mirrored_txt
    )
    if not has_nu01:
        errors.append("NU-01 compile-time CHOOSE_MACRO_VA_ARG static_assert parity missing in test_core_mirrored.cpp")

    per_file: dict[str, Any] = {}
    total_macro_decls = 0
    for cpp in sorted((WORKSPACE_ROOT / "main").glob("*.cpp")):
        txt = cpp.read_text(encoding="utf-8")
        ms = macro_pat.findall(txt)
        total_macro_decls += len(ms)
        per_file[cpp.name] = {
            "macro_declarations": len(ms),
            "cases": [{"macro": m[0], "name": m[1], "tags": m[2]} for m in ms],
        }

    # Account for mutually exclusive #if/#else branches (e.g., TC-02 & TC-03 PSRAM vs non-PSRAM fallback).
    dup_branches = sum(max(0, len(v) - 1) for v in mapped_tc_tags.values())
    active_mirrored = len(mapped_tc_tags)
    active_total = total_macro_decls - dup_branches
    if active_mirrored != 10:
        errors.append(f"Expected 10 active mirrored TC-01..TC-10 mappings, got {active_mirrored}")
    if active_total != EXPECTED_ACTIVE_TEST_CASES:
        errors.append(f"Expected {EXPECTED_ACTIVE_TEST_CASES} active Unity TEST_CASEs across main/*.cpp, got {active_total}")

    passed = len(errors) == 0
    print(
        f"  Ledger: {len(tc_rows)} Unity TCs (TC-01..TC-10) + NU-01 | "
        f"Mirrored mapped: {len(mapped_tc_tags)}/10 + NU-01={has_nu01} | "
        f"main/*.cpp: {total_macro_decls} macro decls ({active_total} active compiled, {dup_branches} mutually-exclusive #if/#else branch(es))",
        flush=True,
    )
    for fname, info in per_file.items():
        print(f"    - main/{fname}: {info['macro_declarations']} macro decl(s)", flush=True)
    if errors:
        for e in errors:
            print(f"  [ERROR] {e}", flush=True)
    return {
        "passed": passed,
        "ledger_tc_count": len(tc_rows),
        "mapped_tc_count": len(mapped_tc_tags),
        "nu01_verified": has_nu01,
        "total_macro_declarations": total_macro_decls,
        "active_compiled_test_cases": active_total,
        "per_file": per_file,
        "errors": errors,
    }


# ==============================================================================
# GATE 5 — Clean Workspace idf.py build (esp32) & Footprint Capture
# ==============================================================================

def parse_xtensa_size_totals(size_exe: Path, paths: list[Path], env: dict[str, str]) -> dict[str, Any]:
    rc, out, err, _ = run_proc([str(size_exe), "-B", *[str(p) for p in paths]], cwd=WORKSPACE_ROOT, env=env, timeout=30)
    rows: list[dict[str, Any]] = []
    if rc == 0:
        for ln in out.splitlines():
            m = re.match(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+[0-9a-fA-F]+\s+(.+)$", ln)
            if m:
                rows.append(
                    {
                        "text": int(m.group(1)),
                        "data": int(m.group(2)),
                        "bss": int(m.group(3)),
                        "dec": int(m.group(4)),
                        "item": m.group(5).strip(),
                    }
                )
    return {"rc": rc, "raw": out.strip(), "err": err.strip(), "rows": rows}


def gate5_workspace_build_and_size(env: dict[str, str]) -> dict[str, Any]:
    print("\n=== GATE 5: Clean Workspace idf.py build (esp32) & Footprint Capture ===", flush=True)
    errors: list[str] = []

    sdkconfig_path = WORKSPACE_ROOT / "sdkconfig"
    if not sdkconfig_path.is_file():
        return {"passed": False, "errors": [f"Missing workspace sdkconfig at {sdkconfig_path}"]}

    sdk_txt = sdkconfig_path.read_text(encoding="utf-8")
    if 'CONFIG_IDF_TARGET="esp32"' not in sdk_txt:
        errors.append('sdkconfig does not set CONFIG_IDF_TARGET="esp32"')
    if "CONFIG_COMPILER_CXX_EXCEPTIONS=y" in sdk_txt or (
        "# CONFIG_COMPILER_CXX_EXCEPTIONS is not set" not in sdk_txt
        and "CONFIG_COMPILER_CXX_EXCEPTIONS=n" not in sdk_txt
    ):
        errors.append("sdkconfig must keep CONFIG_COMPILER_CXX_EXCEPTIONS disabled")
    if "CONFIG_COMPILER_CXX_RTTI=y" in sdk_txt or (
        "# CONFIG_COMPILER_CXX_RTTI is not set" not in sdk_txt
        and "CONFIG_COMPILER_CXX_RTTI=n" not in sdk_txt
    ):
        errors.append("sdkconfig must keep CONFIG_COMPILER_CXX_RTTI disabled")
    if (
        "CONFIG_LOG_IN_IRAM=n" in sdk_txt
        or "CONFIG_ESP_SYSTEM_IN_IRAM=n" in sdk_txt
        or "CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM=n" in sdk_txt
    ):
        errors.append("Classic ESP32 IRAM safety violation in sdkconfig (AGENTS.md §3.7)")

    rc_b, out_b, err_b, dt_b = run_proc(
        [str(IDF_VENV_PYTHON), str(IDF_PY), "-C", str(WORKSPACE_ROOT), "build"],
        cwd=WORKSPACE_ROOT,
        env=env,
        timeout=420,
    )
    if rc_b != 0:
        errors.append(f"idf.py build failed (rc={rc_b}):\n{out_b[-1500:]}\n{err_b[-1500:]}")
        return {"passed": False, "errors": errors}

    build_dir = WORKSPACE_ROOT / "build"
    build_cc = build_dir / "compile_commands.json"
    root_cc = WORKSPACE_ROOT / "compile_commands.json"
    if not build_cc.is_file() or not root_cc.is_file():
        errors.append("Missing build/compile_commands.json or root compile_commands.json")
        return {"passed": False, "errors": errors}

    build_cc_sha = sha256_file(build_cc)
    root_cc_sha = sha256_file(root_cc)
    if build_cc_sha != root_cc_sha:
        errors.append(f"Root compile_commands.json SHA256 mismatch: {root_cc_sha} != {build_cc_sha}")

    rc_sz, out_sz, err_sz, _ = run_proc(
        [str(IDF_VENV_PYTHON), str(IDF_PY), "-C", str(WORKSPACE_ROOT), "size"],
        cwd=WORKSPACE_ROOT,
        env=env,
        timeout=60,
    )
    if rc_sz != 0:
        errors.append(f"idf.py size failed (rc={rc_sz}): {err_sz}")

    rc_sc, out_sc, err_sc, _ = run_proc(
        [str(IDF_VENV_PYTHON), str(IDF_PY), "-C", str(WORKSPACE_ROOT), "size-components"],
        cwd=WORKSPACE_ROOT,
        env=env,
        timeout=60,
    )
    if rc_sc != 0:
        errors.append(f"idf.py size-components failed (rc={rc_sc}): {err_sc}")

    size_exe = XTENSA_BIN / "xtensa-esp32-elf-size.exe"
    core_a = build_dir / "esp-idf" / "idf_cpp_core" / "libidf_cpp_core.a"
    main_obj_dir = build_dir / "esp-idf" / "main" / "CMakeFiles" / "__idf_main.dir"
    core_a_sz = parse_xtensa_size_totals(size_exe, [core_a], env)
    main_objs_sz = parse_xtensa_size_totals(
        size_exe,
        [
            main_obj_dir / "main.cpp.obj",
            main_obj_dir / "test_core_mirrored.cpp.obj",
            main_obj_dir / "test_core_archetypes.cpp.obj",
            main_obj_dir / "test_core_log_format_optin.cpp.obj",
        ],
        env,
    )

    core_a_text = sum(r["text"] for r in core_a_sz["rows"])
    core_a_data = sum(r["data"] for r in core_a_sz["rows"])
    core_a_bss = sum(r["bss"] for r in core_a_sz["rows"])
    fmt_optin_row = next(
        (r for r in main_objs_sz["rows"] if "test_core_log_format_optin" in r["item"]),
        None,
    )

    print(
        f"  idf.py build (esp32) OK in {dt_b / 1000.0:.2f}s | compile_commands.json SHA256={root_cc_sha[:12]}... (synced)",
        flush=True,
    )
    print("  --- idf.py size ---", flush=True)
    for ln in out_sz.strip().splitlines():
        print(f"    {ln}", flush=True)
    print("  --- idf.py size-components (relevant + summary) ---", flush=True)
    for ln in out_sc.strip().splitlines():
        if any(k in ln for k in ("Archive", "idf_cpp", "main", "unity", "log", "esp_common", "Total", "---")):
            print(f"    {ln}", flush=True)
    print(
        f"  --- Core .a vs Opt-In <format> .obj ---\n"
        f"    libidf_cpp_core.a (core.cpp.obj + log.cpp.obj): text={core_a_text} B, data={core_a_data} B, bss={core_a_bss} B\n"
        f"    test_core_log_format_optin.cpp.obj: {fmt_optin_row}",
        flush=True,
    )
    if errors:
        for e in errors:
            print(f"  [ERROR] {e}", flush=True)

    return {
        "passed": len(errors) == 0,
        "build_s": round(dt_b / 1000.0, 2),
        "compile_commands_sha256": root_cc_sha,
        "idf_size": out_sz.strip(),
        "idf_size_components": out_sc.strip(),
        "libidf_cpp_core_totals": {"text": core_a_text, "data": core_a_data, "bss": core_a_bss},
        "libidf_cpp_core_members": core_a_sz["rows"],
        "main_obj_sizes": main_objs_sz["rows"],
        "errors": errors,
    }


# ==============================================================================
# GATE 2 — Binary Symbol, IRAM & Whole-Archive Audit
# ==============================================================================

def gate2_binary_iram_audit(env: dict[str, str]) -> dict[str, Any]:
    print("\n=== GATE 2: Binary Symbol, IRAM & Whole-Archive Audit ===", flush=True)
    errors: list[str] = []

    build_dir = WORKSPACE_ROOT / "build"
    nm_exe = XTENSA_BIN / "xtensa-esp32-elf-nm.exe"
    objdump_exe = XTENSA_BIN / "xtensa-esp32-elf-objdump.exe"

    core_obj = build_dir / "esp-idf" / "idf_cpp_core" / "CMakeFiles" / "__idf_idf_cpp_core.dir" / "src" / "core.cpp.obj"
    log_obj = build_dir / "esp-idf" / "idf_cpp_core" / "CMakeFiles" / "__idf_idf_cpp_core.dir" / "src" / "log.cpp.obj"
    arch_obj = build_dir / "esp-idf" / "main" / "CMakeFiles" / "__idf_main.dir" / "test_core_archetypes.cpp.obj"
    elf_path = build_dir / "esp-idf-cpp.elf"

    for p in (core_obj, log_obj, arch_obj, elf_path):
        if not p.is_file():
            errors.append(f"Missing build artifact: {p}")
    if errors:
        return {"passed": False, "errors": errors}

    forbidden_substrings = ("__format", "format_to_n", "__cxa_", "_Unwind_", "bad_expected_access", "std::format", "basic_format")
    obj_symbol_reports: dict[str, Any] = {}
    for label, obj in (("core.cpp.obj", core_obj), ("log.cpp.obj", log_obj)):
        rc_raw, out_raw, err_raw, _ = run_proc([str(nm_exe), str(obj)], cwd=build_dir, env=env, timeout=30)
        rc_dem, out_dem, err_dem, _ = run_proc([str(nm_exe), "-C", str(obj)], cwd=build_dir, env=env, timeout=30)
        if rc_raw != 0 or rc_dem != 0:
            errors.append(f"nm failed on {label}: {err_raw} {err_dem}")
            continue
        hits: list[str] = []
        for ln in out_raw.splitlines() + out_dem.splitlines():
            for needle in forbidden_substrings:
                if needle in ln:
                    hits.append(f"{needle}: {ln.strip()}")
            sym_tok = ln.strip().split()[-1] if ln.strip() else ""
            if re.fullmatch(r"_*abort", sym_tok):
                hits.append(f"abort: {ln.strip()}")
        hits = sorted(set(hits))
        if hits:
            errors.append(f"{label} contains forbidden symbols: {hits}")
        obj_symbol_reports[label] = {
            "raw_symbol_count": len([x for x in out_raw.splitlines() if x.strip()]),
            "forbidden_hits": hits,
        }
        print(f"  [nm] {label}: {obj_symbol_reports[label]['raw_symbol_count']} symbols, forbidden_hits={len(hits)}", flush=True)

    # IRAM, vtable, and relocation audit on test_core_archetypes.cpp.obj
    _, hdr_out, _, _ = run_proc([str(objdump_exe), "-h", str(arch_obj)], cwd=build_dir, env=env, timeout=30)
    _, sym_out, _, _ = run_proc([str(objdump_exe), "-t", "-C", str(arch_obj)], cwd=build_dir, env=env, timeout=30)
    _, rel_out, _, _ = run_proc([str(objdump_exe), "-r", str(arch_obj)], cwd=build_dir, env=env, timeout=30)

    ztv_sections = [ln.strip() for ln in hdr_out.splitlines() if "_ZTV" in ln or "vtable" in ln.lower()]
    ztv_syms = [ln.strip() for ln in sym_out.splitlines() if "_ZTV" in ln or "vtable for" in ln]
    if ztv_sections or ztv_syms:
        errors.append(f"test_core_archetypes.cpp.obj emitted vtables: sec={ztv_sections} syms={ztv_syms}")

    iram_fn_lines = [ln.strip() for ln in sym_out.splitlines() if " F " in ln and ".iram1." in ln]
    required_trampolines = (
        "detail::isr_fn_trampoline",
        "detail::isr_obj_trampoline",
        "detail::isr_const_obj_trampoline",
    )
    found_trampolines: dict[str, list[str]] = {}
    for tramp in required_trampolines:
        matches = [ln for ln in iram_fn_lines if tramp in ln]
        found_trampolines[tramp] = matches
        if not matches:
            errors.append(f"Missing {tramp} in .iram1.* sections of test_core_archetypes.cpp.obj")

    iram_rodata_relocs: list[str] = []
    cur_sec = ""
    for ln in rel_out.splitlines():
        m = re.match(r"^RELOCATION RECORDS FOR \[([^\]]+)\]:", ln)
        if m:
            cur_sec = m.group(1)
        elif cur_sec.startswith(".iram1") and ln.strip() and not ln.startswith("OFFSET"):
            if ".rodata" in ln or "CSWTCH" in ln:
                iram_rodata_relocs.append(f"{cur_sec}: {ln.strip()}")
    if iram_rodata_relocs:
        errors.append(f"Forbidden .iram1.* -> .rodata relocations in test_core_archetypes.cpp.obj: {iram_rodata_relocs}")

    print(
        f"  [objdump] test_core_archetypes.cpp.obj: trampolines_in_iram={sum(1 for v in found_trampolines.values() if v)}/3, "
        f"_ZTV={len(ztv_sections) + len(ztv_syms)}, .iram1->.rodata relocs={len(iram_rodata_relocs)}",
        flush=True,
    )

    # Whole-archive audit on esp-idf-cpp.elf
    rc_elf, out_elf, err_elf, _ = run_proc([str(nm_exe), "-C", str(elf_path)], cwd=build_dir, env=env, timeout=45)
    if rc_elf != 0:
        errors.append(f"nm failed on esp-idf-cpp.elf: {err_elf}")
        linked_funcs: list[str] = []
        linked_descs: list[str] = []
    else:
        linked_funcs = sorted({ln.strip() for ln in out_elf.splitlines() if re.search(r"\btest_func_\d+\(\)$", ln.strip())})
        linked_descs = sorted({ln.strip() for ln in out_elf.splitlines() if re.search(r"::test_desc_\d+$", ln.strip())})
        if len(linked_funcs) != EXPECTED_ACTIVE_TEST_CASES:
            errors.append(
                f"WHOLE_ARCHIVE mismatch: expected {EXPECTED_ACTIVE_TEST_CASES} test_func_* symbols in ELF, found {len(linked_funcs)}: {linked_funcs}"
            )
        if len(linked_descs) != EXPECTED_ACTIVE_TEST_CASES:
            errors.append(
                f"WHOLE_ARCHIVE mismatch: expected {EXPECTED_ACTIVE_TEST_CASES} test_desc_* symbols in ELF, found {len(linked_descs)}: {linked_descs}"
            )

    print(
        f"  [WHOLE_ARCHIVE ELF] test_func_*={len(linked_funcs)}/{EXPECTED_ACTIVE_TEST_CASES}, "
        f"test_desc_*={len(linked_descs)}/{EXPECTED_ACTIVE_TEST_CASES}",
        flush=True,
    )
    if errors:
        for e in errors:
            print(f"  [ERROR] {e}", flush=True)

    return {
        "passed": len(errors) == 0,
        "obj_symbol_reports": obj_symbol_reports,
        "trampolines_in_iram": found_trampolines,
        "ztv_count": len(ztv_sections) + len(ztv_syms),
        "iram_rodata_relocs": iram_rodata_relocs,
        "elf_test_func_count": len(linked_funcs),
        "elf_test_desc_count": len(linked_descs),
        "errors": errors,
    }


# ==============================================================================
# GATE 3 — Stateless Strict S0 + S1 GCC 15.2.0 Compile Gate
# ==============================================================================

def gate3_strict_gcc_s0_s1(tmp_root: Path, env: dict[str, str]) -> tuple[dict[str, Any], dict[str, Path]]:
    print("\n=== GATE 3: Stateless Strict S0 + S1 GCC 15.2.0 Compile Gate (esp32, esp32s2, esp32s3) ===", flush=True)
    errors: list[str] = []

    core_headers = sorted(CORE_INCLUDE_DIR.glob("*.hpp"))
    if len(core_headers) != 11:
        errors.append(f"Expected 11 headers in {CORE_INCLUDE_DIR}, found {len(core_headers)}")
    if not UMBRELLA_HEADER.is_file():
        errors.append(f"Missing umbrella header {UMBRELLA_HEADER}")

    target_build_dirs: dict[str, Path] = {}
    results: dict[str, Any] = {}

    for target in TARGETS:
        tier = "S0" if target == "esp32" else "S1"
        if target == "esp32":
            bdir = WORKSPACE_ROOT / "build"
        else:
            bdir = tmp_root / f"b_{target}"
            sc_tmp = tmp_root / f"sdk.{target}"
            rc_r, out_r, err_r, dt_r = run_proc(
                [
                    str(IDF_VENV_PYTHON),
                    str(IDF_PY),
                    "-C",
                    str(WORKSPACE_ROOT),
                    "-B",
                    str(bdir),
                    f"-DSDKCONFIG={sc_tmp}",
                    f"-DIDF_TARGET={target}",
                    "reconfigure",
                ],
                cwd=WORKSPACE_ROOT,
                env=env,
                timeout=180,
            )
            if rc_r != 0:
                errors.append(f"[{target}] isolated reconfigure failed (rc={rc_r}):\n{out_r[-1000:]}\n{err_r[-1000:]}")
                continue
            print(f"  [reconfigure/{target} ({tier})] OK in {dt_r / 1000.0:.2f}s (isolated scratch)", flush=True)

        target_build_dirs[target] = bdir
        cc_path = bdir / "compile_commands.json"
        if not cc_path.is_file():
            errors.append(f"[{target}] Missing {cc_path}")
            continue

        cc_data = json.loads(cc_path.read_text(encoding="utf-8"))
        expected_gxx = f"xtensa-{target}-elf-g++.exe"

        def find_cc_entry(rel_path: str) -> dict[str, Any] | None:
            norm_rel = rel_path.replace("\\", "/").lower()
            return next(
                (e for e in cc_data if e["file"].replace("\\", "/").lower().endswith("/" + norm_rel)),
                None,
            )

        core_entry = find_cc_entry("components/idf_cpp_core/src/core.cpp")
        if core_entry is None:
            errors.append(f"[{target}] Missing core.cpp in {cc_path}")
            continue
        comp_core, flags_core = strip_and_rewrite_flags(core_entry["command"], core_entry["file"], bdir)
        if Path(comp_core).name.lower() != expected_gxx:
            errors.append(f"[{target}] Unexpected compiler {comp_core} != {expected_gxx}")

        # Verify picolibc specs and switch guards preserved
        cxxflags_file = bdir / "toolchain" / "cxxflags"
        cxxflags_txt = cxxflags_file.read_text(encoding="utf-8") if cxxflags_file.is_file() else ""
        if "picolibc.specs" not in cxxflags_txt and not any("picolibc.specs" in f for f in flags_core):
            errors.append(f"[{target}] Missing -specs=.../picolibc.specs in extracted flags")
        if "-fno-jump-tables" not in flags_core or "-fno-tree-switch-conversion" not in flags_core:
            errors.append(f"[{target}] Missing -fno-jump-tables or -fno-tree-switch-conversion in extracted flags")

        hdr_results: dict[str, Any] = {}
        for hdr in core_headers:
            inc_rel = f"idf_cpp/core/{hdr.name}"
            rc, out, err, dt = run_proc(
                [comp_core, *flags_core, "-x", "c++", "-"],
                cwd=bdir,
                env=env,
                timeout=60,
                stdin_text=f'#include "{inc_rel}"\n',
            )
            ok = (rc == 0) and (err.strip() == "")
            hdr_results[inc_rel] = {"passed": ok, "rc": rc, "dt_ms": round(dt, 1), "stderr": err.strip()}
            if not ok:
                errors.append(f"[{target}] header {inc_rel} failed (rc={rc}):\n{err.strip()}")

        # Check idf_cpp/idf_cpp.hpp with core flags + idf_cpp/include (strictest boundary)
        umbrella_flags = [*flags_core[:-len(STRICT_CXX_FLAGS)], f"-I{UMBRELLA_INCLUDE_DIR}", *STRICT_CXX_FLAGS]
        rc_u, _, err_u, dt_u = run_proc(
            [comp_core, *umbrella_flags, "-x", "c++", "-"],
            cwd=bdir,
            env=env,
            timeout=60,
            stdin_text='#include "idf_cpp/idf_cpp.hpp"\n',
        )
        ok_u = (rc_u == 0) and (err_u.strip() == "")
        hdr_results["idf_cpp/idf_cpp.hpp"] = {"passed": ok_u, "rc": rc_u, "dt_ms": round(dt_u, 1), "stderr": err_u.strip()}
        if not ok_u:
            errors.append(f"[{target}] header idf_cpp/idf_cpp.hpp failed (rc={rc_u}):\n{err_u.strip()}")

        cpp_results: dict[str, Any] = {}
        for rel in WORKSPACE_CPP_RELS:
            entry = find_cc_entry(rel)
            if entry is None:
                errors.append(f"[{target}] Missing {rel} in {cc_path}")
                continue
            comp_tu, flags_tu = strip_and_rewrite_flags(entry["command"], entry["file"], bdir)
            if Path(comp_tu).name.lower() != expected_gxx:
                errors.append(f"[{target}] Unexpected compiler for {rel}: {comp_tu}")
            rc_c, _, err_c, dt_c = run_proc(
                [comp_tu, *flags_tu, entry["file"]],
                cwd=bdir,
                env=env,
                timeout=60,
            )
            ok_c = (rc_c == 0) and (err_c.strip() == "")
            cpp_results[rel] = {"passed": ok_c, "rc": rc_c, "dt_ms": round(dt_c, 1), "stderr": err_c.strip()}
            if not ok_c:
                errors.append(f"[{target}] TU {rel} failed (rc={rc_c}):\n{err_c.strip()}")

        hdr_pass = sum(1 for v in hdr_results.values() if v["passed"])
        cpp_pass = sum(1 for v in cpp_results.values() if v["passed"])
        results[target] = {"tier": tier, "headers": hdr_results, "sources": cpp_results}
        print(
            f"  [GCC {target:7s} ({tier})] headers={hdr_pass}/{len(hdr_results)}, "
            f"sources={cpp_pass}/{len(cpp_results)} (0 err / 0 warn required)",
            flush=True,
        )

    if errors:
        for e in errors:
            print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "targets": results, "errors": errors}, target_build_dirs


# ==============================================================================
# GATE 4 — esp-clangd 21.1.3 Diagnostics Check
# ==============================================================================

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
        timeout=90,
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


def gate4_clangd_diagnostics(tmp_root: Path, env: dict[str, str]) -> dict[str, Any]:
    print("\n=== GATE 4: esp-clangd 21.1.3 Diagnostics Check ===", flush=True)
    errors: list[str] = []
    file_reports: dict[str, Any] = {}

    for rel in WORKSPACE_CPP_RELS:
        fpath = WORKSPACE_ROOT / rel
        res = run_single_clangd_check(WORKSPACE_ROOT, fpath, env)
        file_reports[rel] = res
        if not res["passed"]:
            errors.append(f"clangd --check failed on {rel}: errs={res['compiler_errors']} warns={res['warnings']}")
        print(
            f"  [clangd] {rel:40s} errs={len(res['compiler_errors'])} warns={len(res['warnings'])} "
            f"({res['dt_ms']:.0f} ms)",
            flush=True,
        )

    # Also parse all 12 public .hpp files together in a temporary TU against core.cpp's flags
    hdr_dir = tmp_root / "clangd_hdr_umbrella"
    hdr_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(WORKSPACE_ROOT / ".clangd", hdr_dir / ".clangd")
    cc_data = json.loads((WORKSPACE_ROOT / "compile_commands.json").read_text(encoding="utf-8"))
    core_entry = next(
        e for e in cc_data if e["file"].replace("\\", "/").lower().endswith("/components/idf_cpp_core/src/core.cpp")
    )
    umbrella_cpp = hdr_dir / "all_headers_check.cpp"
    hdr_includes = [f'#include "idf_cpp/core/{h.name}" // IWYU pragma: keep' for h in sorted(CORE_INCLUDE_DIR.glob("*.hpp"))]
    hdr_includes.append('#include "idf_cpp/idf_cpp.hpp" // IWYU pragma: keep')
    umbrella_cpp.write_text("\n".join(hdr_includes) + "\n", encoding="utf-8")

    hdr_cmd = core_entry["command"].replace(
        core_entry["file"].replace("\\", "/"),
        str(umbrella_cpp).replace("\\", "/"),
    )
    if str(core_entry["file"]) in hdr_cmd:
        hdr_cmd = hdr_cmd.replace(str(core_entry["file"]), str(umbrella_cpp))
    hdr_cmd += f' "-I{str(UMBRELLA_INCLUDE_DIR).replace(chr(92), "/")}"'
    (hdr_dir / "compile_commands.json").write_text(
        json.dumps([{"directory": core_entry["directory"], "command": hdr_cmd, "file": str(umbrella_cpp)}], indent=2),
        encoding="utf-8",
    )
    hdr_res = run_single_clangd_check(hdr_dir, umbrella_cpp, env)
    file_reports["<all_12_hpp_umbrella>"] = hdr_res
    if not hdr_res["passed"]:
        errors.append(
            f"clangd --check failed on 12 .hpp umbrella: errs={hdr_res['compiler_errors']} warns={hdr_res['warnings']}"
        )
    print(
        f"  [clangd] {'<all_12_hpp_umbrella>':40s} errs={len(hdr_res['compiler_errors'])} "
        f"warns={len(hdr_res['warnings'])} ({hdr_res['dt_ms']:.0f} ms)",
        flush=True,
    )
    if errors:
        for e in errors:
            print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "files": file_reports, "errors": errors}


# ==============================================================================
# GATE 6 — Headless Timer-Guarded QEMU Unity Execution (-M esp32 & -M esp32s3)
# ==============================================================================

def run_qemu_unity_for_target(
    target: str,
    build_dir: Path,
    scratch_dir: Path,
    env: dict[str, str],
    *,
    timeout_s: int = 60,
) -> dict[str, Any]:
    errors: list[str] = []
    flash_bin = scratch_dir / f"qemu_{target}_flash.bin"
    efuse_bin = scratch_dir / f"qemu_{target}_efuse.bin"
    uart_log = scratch_dir / f"qemu_{target}_uart.log"
    q_out = scratch_dir / f"qemu_{target}_stdout.log"
    q_err = scratch_dir / f"qemu_{target}_stderr.log"

    if target == "esp32":
        mem_arg = "4M"
        efuse_bytes = ESP32_DEFAULT_EFUSE
    elif target == "esp32s3":
        mem_arg = "32M"
        efuse_bytes = ESP32S3_DEFAULT_EFUSE
    else:
        return {"passed": False, "errors": [f"Unsupported QEMU target: {target}"]}

    rc_m, out_m, err_m, dt_m = run_proc(
        [
            str(IDF_VENV_PYTHON),
            "-m",
            "esptool",
            f"--chip={target}",
            "merge-bin",
            f"--output={flash_bin}",
            "--pad-to-size=4MB",
            "@flash_args",
        ],
        cwd=build_dir,
        env=env,
        timeout=60,
    )
    if rc_m != 0 or not flash_bin.is_file():
        return {
            "passed": False,
            "errors": [f"[{target}] esptool merge-bin failed (rc={rc_m}): {out_m} {err_m}"],
        }

    efuse_bin.write_bytes(efuse_bytes)
    uart_log.write_text("", encoding="utf-8")

    qemu_cmd = [
        str(QEMU_XTENSA_EXE),
        "-M",
        target,
        "-m",
        mem_arg,
        "-drive",
        f"file={flash_bin},if=mtd,format=raw",
        "-drive",
        f"file={efuse_bin},if=none,format=raw,id=efuse",
        "-global",
        f"driver=nvram.{target}.efuse,property=drive,value=efuse",
        "-global",
        f"driver=timer.{target}.timg,property=wdt_disable,value=true",
        "-nic",
        "user,model=open_eth",
        "-nographic",
        "-serial",
        f"file:{uart_log}",
        "-monitor",
        "none",
    ]

    t0 = time.perf_counter()
    timed_out = False
    early_exit_rc: int | None = None
    uart_text = ""

    with q_out.open("w", encoding="utf-8") as fout, q_err.open("w", encoding="utf-8") as ferr:
        proc = subprocess.Popen(
            qemu_cmd,
            cwd=str(scratch_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=fout,
            stderr=ferr,
        )
        try:
            deadline = time.monotonic() + timeout_s
            panic_seen_at: float | None = None
            while True:
                if uart_log.is_file():
                    uart_text = uart_log.read_text(encoding="utf-8", errors="replace")

                has_summary = bool(re.search(r"(\d+)\s+Tests\s+(\d+)\s+Failures\s+(\d+)\s+Ignored", uart_text))
                has_returned = "Returned from app_main()" in uart_text
                if has_summary and has_returned:
                    time.sleep(0.25)
                    uart_text = uart_log.read_text(encoding="utf-8", errors="replace")
                    break

                if any(tok in uart_text for tok in ("Guru Meditation Error", "abort() was called", "Backtrace:")):
                    if panic_seen_at is None:
                        panic_seen_at = time.monotonic()
                    elif time.monotonic() - panic_seen_at >= 1.5:
                        break

                rc_poll = proc.poll()
                if rc_poll is not None:
                    early_exit_rc = rc_poll
                    if uart_log.is_file():
                        uart_text = uart_log.read_text(encoding="utf-8", errors="replace")
                    break

                if time.monotonic() >= deadline:
                    timed_out = True
                    break

                time.sleep(0.15)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    dt_ms = (time.perf_counter() - t0) * 1000.0
    q_err_txt = q_err.read_text(encoding="utf-8", errors="replace").strip()

    if timed_out:
        errors.append(f"[{target}] QEMU timed out after {timeout_s}s waiting for Unity completion")
    if early_exit_rc is not None:
        errors.append(f"[{target}] QEMU exited unexpectedly with rc={early_exit_rc}: {q_err_txt}")

    summary_match = re.search(r"(\d+)\s+Tests\s+(\d+)\s+Failures\s+(\d+)\s+Ignored", uart_text)
    tests_run = int(summary_match.group(1)) if summary_match else -1
    failures = int(summary_match.group(2)) if summary_match else -1
    ignored = int(summary_match.group(3)) if summary_match else -1
    returned_app_main = "Returned from app_main()" in uart_text

    if not summary_match:
        errors.append(f"[{target}] Missing Unity summary line in UART output")
    else:
        if tests_run != EXPECTED_ACTIVE_TEST_CASES:
            errors.append(f"[{target}] Expected {EXPECTED_ACTIVE_TEST_CASES} Unity tests, ran {tests_run}")
        if failures != 0:
            errors.append(f"[{target}] Unity reported {failures} failure(s)")
        if target == "esp32":
            if ignored != 0:
                errors.append(f"[{target}] Unity reported {ignored} ignored test(s)")
        else:
            # QEMU 9.2.2 -M esp32s3 leaves EXTMEM_DCACHE_CTRL_REG == 0, forcing constrained_env=1
            # and bypassing esp_log_set_vprintf on up to 3 vprintf-capture tests.
            ignored_lines = [ln.strip() for ln in uart_text.splitlines() if ":IGNORE" in ln]
            unexplained = [ln for ln in ignored_lines if "EXTMEM_DCACHE_CTRL_REG" not in ln]
            if ignored > 3 or unexplained:
                errors.append(
                    f"[{target}] Unexpected ignored tests (ignored={ignored}, unexplained={unexplained})"
                )
    if not returned_app_main:
        errors.append(f"[{target}] Missing 'Returned from app_main()' in UART output")

    test_result_lines = [
        ln.strip()
        for ln in uart_text.splitlines()
        if ln.strip().endswith((":PASS", ":FAIL", ":IGNORE"))
        or re.search(r"\d+\s+Tests\s+\d+\s+Failures\s+\d+\s+Ignored", ln)
        or ln.strip() in ("OK", "FAIL")
        or "Returned from app_main()" in ln
    ]

    print(
        f"  [QEMU -M {target:7s}] merge={dt_m:.0f} ms, run={dt_ms:.0f} ms | "
        f"Tests={tests_run}, Failures={failures}, Ignored={ignored}, returned={returned_app_main}",
        flush=True,
    )
    for ln in test_result_lines:
        print(f"    {ln}", flush=True)
    if errors:
        print(f"  --- [{target}] FULL UART LOG ON ERROR ---", flush=True)
        print(uart_text, flush=True)
        for e in errors:
            print(f"  [ERROR] {e}", flush=True)

    return {
        "passed": len(errors) == 0,
        "merge_ms": round(dt_m, 1),
        "run_ms": round(dt_ms, 1),
        "tests": tests_run,
        "failures": failures,
        "ignored": ignored,
        "returned_from_app_main": returned_app_main,
        "summary_lines": test_result_lines,
        "uart_log": uart_text,
        "qemu_stderr": q_err_txt,
        "errors": errors,
    }


def gate6_qemu_unity_matrix(s3_build_dir: Path | None, tmp_root: Path, env: dict[str, str]) -> dict[str, Any]:
    print("\n=== GATE 6: Headless Timer-Guarded QEMU Unity Execution (-M esp32 & -M esp32s3) ===", flush=True)
    errors: list[str] = []

    q_dir = tmp_root / "qemu"
    q_dir.mkdir(parents=True, exist_ok=True)

    esp32_res = run_qemu_unity_for_target("esp32", WORKSPACE_ROOT / "build", q_dir, env, timeout_s=60)
    errors.extend(esp32_res["errors"])

    if s3_build_dir is None or not s3_build_dir.is_dir():
        err_msg = "Missing isolated esp32s3 build directory from Gate 3"
        errors.append(err_msg)
        s3_res: dict[str, Any] = {"passed": False, "errors": [err_msg]}
    else:
        # Build bootloader + partition_table + app ONLY (skipping `all`/`touch_sync` so workspace compile_commands.json stays esp32)
        rc_n, out_n, err_n, dt_n = run_proc(
            [str(NINJA_EXE), "-C", str(s3_build_dir), "bootloader", "partition_table", "app"],
            cwd=s3_build_dir,
            env=env,
            timeout=360,
        )
        if rc_n != 0:
            err_msg = f"[esp32s3] isolated ninja build failed (rc={rc_n}):\n{out_n[-1500:]}\n{err_n[-1500:]}"
            errors.append(err_msg)
            s3_res = {"passed": False, "ninja_s": round(dt_n / 1000.0, 2), "errors": [err_msg]}
        else:
            print(f"  [ninja/esp32s3] bootloader+partition_table+app OK in {dt_n / 1000.0:.2f}s (touch_sync skipped)", flush=True)
            s3_res = run_qemu_unity_for_target("esp32s3", s3_build_dir, q_dir, env, timeout_s=60)
            s3_res["ninja_s"] = round(dt_n / 1000.0, 2)
            errors.extend(s3_res["errors"])

    return {
        "passed": len(errors) == 0,
        "esp32": esp32_res,
        "esp32s3": s3_res,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 1 Leg-4 Automated Verification Gate Runner (Gates 1-6)")
    parser.add_argument("--json", type=Path, default=None, help="Optional path to save structured JSON telemetry")
    args = parser.parse_args()

    sdkconfig_path = WORKSPACE_ROOT / "sdkconfig"
    root_cc_path = WORKSPACE_ROOT / "compile_commands.json"
    pre_sdk_sha = sha256_file(sdkconfig_path)

    env = build_idf_env()

    g1 = gate1_leg1_parity()
    g5 = gate5_workspace_build_and_size(env)
    g2 = gate2_binary_iram_audit(env) if g5["passed"] else {"passed": False, "errors": ["Skipped because Gate 5 build failed"]}

    with tempfile.TemporaryDirectory(prefix="p1g_") as tmpd_str:
        tmp_root = Path(tmpd_str)
        g3, target_build_dirs = gate3_strict_gcc_s0_s1(tmp_root, env)
        g4 = gate4_clangd_diagnostics(tmp_root, env)
        g6 = gate6_qemu_unity_matrix(target_build_dirs.get("esp32s3"), tmp_root, env) if g5["passed"] else {
            "passed": False,
            "errors": ["Skipped because Gate 5 build failed"],
        }

    post_sdk_sha = sha256_file(sdkconfig_path)
    post_cc_sha = sha256_file(root_cc_path) if root_cc_path.is_file() else ""
    build_cc_sha = sha256_file(WORKSPACE_ROOT / "build" / "compile_commands.json") if (WORKSPACE_ROOT / "build" / "compile_commands.json").is_file() else ""

    clean_errs: list[str] = []
    if pre_sdk_sha != post_sdk_sha:
        clean_errs.append(f"Workspace sdkconfig mutated! {pre_sdk_sha} != {post_sdk_sha}")
    if post_cc_sha != build_cc_sha or not post_cc_sha:
        clean_errs.append(f"Root compile_commands.json out of sync with build/: {post_cc_sha} != {build_cc_sha}")

    gates = [
        ("Gate 1", "100% Leg-1 Test Parity Accounting", g1["passed"]),
        ("Gate 2", "Binary Symbol, IRAM & Whole-Archive Audit", g2["passed"]),
        ("Gate 3", "Stateless Strict S0+S1 GCC 15.2.0 Compile Gate", g3["passed"]),
        ("Gate 4", "esp-clangd 21.1.3 Diagnostics Check", g4["passed"]),
        ("Gate 5", "Clean Workspace esp32 Build & Footprint", g5["passed"]),
        ("Gate 6", "Headless QEMU Unity Execution (esp32 & esp32s3)", g6["passed"]),
    ]

    print("\n=== PHASE 1 AUTOMATED GATE SUMMARY ===", flush=True)
    for gid, desc, ok in gates:
        print(f"  {gid:<6s} | {'PASS' if ok else 'FAIL':<4s} | {desc}", flush=True)
    print(
        f"  Cleanliness: sdkconfig SHA256={'UNCHANGED' if not clean_errs else 'MUTATED'} ({post_sdk_sha[:12]}...), "
        f"compile_commands.json SHA256={post_cc_sha[:12]}...",
        flush=True,
    )

    all_passed = all(ok for _, _, ok in gates) and (len(clean_errs) == 0)

    if args.json:
        payload = {
            "all_passed": all_passed,
            "cleanliness": {
                "sdkconfig_sha256_pre": pre_sdk_sha,
                "sdkconfig_sha256_post": post_sdk_sha,
                "compile_commands_sha256": post_cc_sha,
                "errors": clean_errs,
            },
            "gate1": g1,
            "gate2": g2,
            "gate3": g3,
            "gate4": g4,
            "gate5": g5,
            "gate6": g6,
        }
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\n[SAVED] Gate JSON report -> {args.json}", flush=True)

    if clean_errs:
        for e in clean_errs:
            print(f"CLEANLINESS ERROR: {e}", file=sys.stderr)

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
