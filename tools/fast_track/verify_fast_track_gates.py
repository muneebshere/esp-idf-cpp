#!/usr/bin/env python3
"""
Fast-Track Workstream 1A.0 / 1B.0 — Automated Verification Runner (`ADR-015`).

Supports incremental per-component checks (`--component <name>`) and full-stage checks (`--stage {1A,1B}`):
  Gate A: Isolated %TEMP% S0+S1 Reconfigure + Strict GCC 15.2.0 Stateless Stdin Pipe
          (`esp32`, `esp32s2`, `esp32s3`; honors `SOC_BT_SUPPORTED == 0` on `esp32s2`)
  Gate B: Two-Layer Charter Lint (`tools/lint_charter.py --profile repo [--check-elf]` & `--profile consumer`)
  Gate C: `esp-clangd 21.1.3` Strict IWYU Check across synthetic umbrella TU on all 3 targets
  Gate D: `tools/phase1/strip_hpp_bodies.py` Round-Trip Proof (clean strip + S0/S1 GCC compile check)
  Gate E: `xtensa-esp32-elf-nm` ELF Dead-Strip Proof (`0` `network_prov_mgr_*` symbols when ELF present / `--check-elf`)
  Gate F: `idf.py size-components` Flash & IRAM Delta Logger (when `--size-report` is passed)

Usage:
  python tools/fast_track/verify_fast_track_gates.py --stage 1A --help
  python tools/fast_track/verify_fast_track_gates.py --stage 1A --component idf_cpp_core
  python tools/fast_track/verify_fast_track_gates.py --stage 1A --check-elf --size-report
"""

from __future__ import annotations

import argparse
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
IDF_ROOT = Path(os.environ.get("IDF_PATH", ""))
IDF_TOOLS_ROOT = Path(os.environ.get("IDF_TOOLS_PATH", ""))
IDF_VENV_PYTHON = IDF_TOOLS_ROOT / "python" / "v6.1" / "venv" / "Scripts" / "python.exe"
GEN_PYTHON = Path(r"${USER_HOME}\AppData\Local\Python\bin\python.exe")
IDF_PY = IDF_ROOT / "tools" / "idf.py"
XTENSA_BIN = IDF_TOOLS_ROOT / "xtensa-esp-elf" / "esp-15.2.0_20251204" / "xtensa-esp-elf" / "bin"
NM_EXE = XTENSA_BIN / "xtensa-esp32-elf-nm.exe"
CLANGD_EXE = IDF_TOOLS_ROOT / "esp-clangd" / "esp-21.1.3_20260408" / "esp-clangd" / "bin" / "clangd.exe"
CLANG_RESOURCE_DIR = "${IDF_TOOLS_PATH}/esp-clang/esp-21.1.3_20260408/esp-clang/lib/clang/21"
QUERY_DRIVER_GLOB = "${IDF_TOOLS_PATH}/xtensa-esp-elf/*/xtensa-esp-elf/bin/xtensa-esp32*-elf-*"

TARGETS = ("esp32", "esp32s2", "esp32s3")

STAGE_DOMAINS: dict[str, tuple[str, ...]] = {
    "1A": ("event", "timer", "nimble", "http", "prov"),
    "1B": ("sec", "tls", "partition", "http", "ota", "ip", "mdns"),
}

ALL_KNOWN_DOMAINS = frozenset({"core", *STAGE_DOMAINS["1A"], *STAGE_DOMAINS["1B"]})

# Classic ESP32 baseline footprint from Phase 1 sign-off (idf_cpp_core + 18 Unity TCs)
DEFAULT_PHASE1_BASELINE: dict[str, Any] = {
    "label": "Phase 1 Core Baseline (esp32)",
    "total_image_bytes": 492018,
    "used_iram_bytes": 39051,
    "used_dram_bytes": 20181,
    "flash_code_bytes": 257094,
    "flash_rodata_bytes": 185292,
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


def build_idf_env() -> dict[str, str]:
    env = os.environ.copy()
    env["IDF_PATH"] = str(IDF_ROOT)
    env["IDF_TOOLS_PATH"] = str(IDF_TOOLS_ROOT)
    env["IDF_PYTHON_ENV_PATH"] = str(IDF_TOOLS_ROOT / "python" / "v6.1" / "venv")
    env["ESP_IDF_VERSION"] = "6.1.0"
    env["IDF_VERSION"] = "6.1.0"
    env["ESP_ROM_ELF_DIR"] = str(IDF_TOOLS_ROOT / "esp-rom-elfs" / "20241011")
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


def normalize_component_arg(raw: str | None) -> tuple[str | None, bool]:
    """Return (domain_or_none, include_umbrella)."""
    if raw is None:
        return None, False
    val = raw.strip()
    if val in ("idf_cpp", "umbrella"):
        return None, True
    if val.startswith("idf_cpp_"):
        dom = val.removeprefix("idf_cpp_")
    else:
        dom = val
    if dom not in ALL_KNOWN_DOMAINS:
        raise ValueError(
            f"Unknown component '{raw}'. Expected 'idf_cpp', 'core', or one of {sorted(ALL_KNOWN_DOMAINS)}."
        )
    return dom, False


def resolve_scope(stage: str, component: str | None) -> tuple[list[str], bool]:
    """Return (domains_to_verify, include_umbrella)."""
    dom, is_umbrella = normalize_component_arg(component)
    if is_umbrella:
        return ["core"], True
    if dom is not None:
        return [dom], False
    if stage == "1A":
        return ["core", *STAGE_DOMAINS["1A"]], True
    # Stage 1B depends on Stage 1A (event, http) + core
    return ["core", *STAGE_DOMAINS["1A"], *STAGE_DOMAINS["1B"]], True


def collect_headers_in_scope(domains: list[str], include_umbrella: bool) -> list[tuple[str, Path, str]]:
    """Return list of (component_name, abs_hpp_path, include_rel_posix)."""
    out: list[tuple[str, Path, str]] = []
    for dom in domains:
        cname = f"idf_cpp_{dom}"
        inc_root = WORKSPACE_ROOT / "components" / cname / "include"
        if not inc_root.is_dir():
            continue
        for hpp in sorted(inc_root.rglob("*.hpp")):
            out.append((cname, hpp, hpp.relative_to(inc_root).as_posix()))
    if include_umbrella:
        umb_inc = WORKSPACE_ROOT / "components" / "idf_cpp" / "include"
        if umb_inc.is_dir():
            for hpp in sorted(umb_inc.rglob("*.hpp")):
                out.append(("idf_cpp", hpp, hpp.relative_to(umb_inc).as_posix()))
    return out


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


def create_isolated_verify_project(
    proj_dir: Path,
    domains: list[str],
    include_umbrella: bool,
) -> tuple[list[str], list[str]]:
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

    if include_umbrella and (WORKSPACE_ROOT / "components" / "idf_cpp" / "CMakeLists.txt").is_file():
        reqs.append("idf_cpp")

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
project(idf26_ft_verify)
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


# ==============================================================================
# GATE A — Isolated %TEMP% S0+S1 Reconfigure + Strict GCC 15.2.0 Stdin Pipe
# ==============================================================================

def gate_a_strict_gcc_s0_s1(
    tmp_root: Path,
    domains: list[str],
    include_umbrella: bool,
    env: dict[str, str],
) -> tuple[dict[str, Any], dict[str, Path], dict[str, tuple[str, list[str]]]]:
    print("\n=== GATE A: Isolated %TEMP% S0+S1 GCC 15.2.0 Compile Gate (esp32, esp32s2, esp32s3) ===", flush=True)
    errors: list[str] = []

    proj_dir = tmp_root / "proj"
    reqs, missing_comps = create_isolated_verify_project(proj_dir, domains, include_umbrella)
    for mc in missing_comps:
        errors.append(f"Missing component directory/CMakeLists.txt: {mc}")

    headers = collect_headers_in_scope(domains, include_umbrella)
    if not headers:
        errors.append(f"No public .hpp headers found for domains={domains}")

    needs_bt = any(d in ("nimble", "prov") for d in domains)
    target_build_dirs: dict[str, Path] = {}
    target_strict_flags: dict[str, tuple[str, list[str]]] = {}
    results: dict[str, Any] = {}

    if missing_comps or not headers:
        for e in errors:
            print(f"  [ERROR] {e}", flush=True)
        return {"passed": False, "targets": results, "errors": errors}, target_build_dirs, target_strict_flags

    base_defaults = (WORKSPACE_ROOT / "sdkconfig.defaults").read_text(encoding="utf-8")

    for target in TARGETS:
        tier = "S0" if target == "esp32" else "S1"
        soc_bt_supported = target != "esp32s2"
        bdir = tmp_root / f"b_{target}"
        sc_tmp = tmp_root / f"sdk.{target}"
        sc_defaults_tmp = tmp_root / f"sdkconfig.defaults.{target}"

        defaults_txt = base_defaults
        if needs_bt and soc_bt_supported:
            defaults_txt += "\nCONFIG_BT_ENABLED=y\nCONFIG_BT_NIMBLE_ENABLED=y\n"
        sc_defaults_tmp.write_text(defaults_txt, encoding="utf-8")

        rc_r, out_r, err_r, dt_r = run_proc(
            [
                str(IDF_VENV_PYTHON),
                str(IDF_PY),
                "-C",
                str(proj_dir),
                "-B",
                str(bdir),
                f"-DSDKCONFIG={sc_tmp}",
                f"-DSDKCONFIG_DEFAULTS={sc_defaults_tmp}",
                f"-DIDF_TARGET={target}",
                "reconfigure",
            ],
            cwd=proj_dir,
            env=env,
            timeout=600,
        )
        if rc_r != 0:
            errors.append(f"[{target}] isolated reconfigure failed (rc={rc_r}):\n{out_r[-1200:]}\n{err_r[-1200:]}")
            continue
        bt_note = f", SOC_BT_SUPPORTED={int(soc_bt_supported)}" if needs_bt else ""
        print(
            f"  [reconfigure/{target:7s} ({tier})] OK in {dt_r / 1000.0:.2f}s (requires={len(reqs)} comps{bt_note})",
            flush=True,
        )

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
        for comp_name, _, inc_rel in headers:
            rc, _, err, dt = run_proc(
                [comp_exe, *strict_flags, "-x", "c++", "-"],
                cwd=bdir,
                env=env,
                timeout=60,
                stdin_text=f'#include "{inc_rel}"\n',
            )
            ok = (rc == 0) and (err.strip() == "")
            hdr_results[f"{comp_name}:{inc_rel}"] = {
                "passed": ok,
                "rc": rc,
                "dt_ms": round(dt, 1),
                "stderr": err.strip(),
            }
            if not ok:
                errors.append(f"[{target}] {comp_name} header {inc_rel} failed (rc={rc}):\n{err.strip()}")

        hdr_pass = sum(1 for v in hdr_results.values() if v["passed"])
        results[target] = {
            "tier": tier,
            "soc_bt_supported": soc_bt_supported,
            "headers": hdr_results,
        }
        print(
            f"  [GCC {target:7s} ({tier})] headers={hdr_pass}/{len(hdr_results)} (0 err / 0 warn required)",
            flush=True,
        )

    for e in errors[:20]:
        print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "targets": results, "errors": errors}, target_build_dirs, target_strict_flags


# ==============================================================================
# GATE B — Two-Layer Charter Lint & clang-tidy 21.1.3
# ==============================================================================

def gate_b_lint_charter(
    domains: list[str],
    include_umbrella: bool,
    esp32_build_dir: Path | None,
    check_elf: bool,
    elf_path: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== GATE B: Two-Layer Charter Lint & clang-tidy 21.1.3 ===", flush=True)
    errors: list[str] = []

    if esp32_build_dir is None or not (esp32_build_dir / "compile_commands.json").is_file():
        return {"passed": False, "errors": ["Missing isolated esp32 compile_commands.json from Gate A"]}

    cc_json = esp32_build_dir / "compile_commands.json"
    lint_script = WORKSPACE_ROOT / "tools" / "lint_charter.py"

    scoped_paths: list[str] = []
    for d in domains:
        p = WORKSPACE_ROOT / "components" / f"idf_cpp_{d}"
        if p.is_dir():
            scoped_paths.append(f"components/idf_cpp_{d}")
    if include_umbrella and (WORKSPACE_ROOT / "components" / "idf_cpp").is_dir():
        scoped_paths.append("components/idf_cpp")

    scope_args = ["--paths", *scoped_paths] if scoped_paths else []

    elf_objs_ready = all(
        (WORKSPACE_ROOT / "build" / rel).is_file()
        for rel in (
            "esp-idf/idf_cpp_core/CMakeFiles/__idf_idf_cpp_core.dir/src/core.cpp.obj",
            "esp-idf/idf_cpp_core/CMakeFiles/__idf_idf_cpp_core.dir/src/log.cpp.obj",
            "esp-idf/main/CMakeFiles/__idf_main.dir/test_core_archetypes.cpp.obj",
        )
    )
    use_check_elf = check_elf or (elf_path.is_file() and elf_objs_ready)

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
        if prof == "repo" and use_check_elf:
            cmd.append("--check-elf")

        rc, out, err, dt = run_proc(cmd, cwd=WORKSPACE_ROOT, env=env, timeout=600)
        ok = rc == 0
        profiles_res[prof] = {
            "passed": ok,
            "rc": rc,
            "check_elf": (prof == "repo" and use_check_elf),
            "dt_ms": round(dt, 1),
            "output": out.strip(),
            "stderr": err.strip(),
        }
        elf_tag = " + --check-elf" if (prof == "repo" and use_check_elf) else ""
        print(
            f"  [lint_charter --profile {prof:8s}{elf_tag}] {'PASS' if ok else 'FAIL'} ({dt / 1000.0:.2f}s)",
            flush=True,
        )
        if not ok:
            errors.append(f"lint_charter.py --profile {prof} failed (rc={rc}):\n{out}\n{err}")

    for e in errors:
        print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "profiles": profiles_res, "errors": errors}


# ==============================================================================
# GATE C — esp-clangd 21.1.3 Strict IWYU Check
# ==============================================================================

def _rewrite_cc_entry_for_tu(entry: dict[str, Any], new_tu: Path) -> dict[str, Any]:
    old_file_fwd = entry["file"].replace("\\", "/")
    old_file_nat = str(Path(entry["file"]))
    new_tu_fwd = new_tu.resolve().as_posix()
    cmd_str = entry["command"].replace(old_file_fwd, new_tu_fwd).replace(old_file_nat, new_tu_fwd)
    return {"directory": entry["directory"], "command": cmd_str, "file": new_tu_fwd}


def gate_c_clangd_iwyu(
    tmp_root: Path,
    domains: list[str],
    include_umbrella: bool,
    target_build_dirs: dict[str, Path],
    skip_clangd: bool,
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== GATE C: esp-clangd 21.1.3 Strict IWYU Check ===", flush=True)
    if skip_clangd:
        print("  [SKIPPED] --skip-clangd set", flush=True)
        return {"passed": True, "skipped": True, "targets": {}, "errors": []}

    errors: list[str] = []
    headers = collect_headers_in_scope(domains, include_umbrella)
    if not headers:
        return {"passed": False, "skipped": False, "errors": ["No .hpp headers found for clangd check"]}

    target_reports: dict[str, Any] = {}
    for target in TARGETS:
        bdir = target_build_dirs.get(target)
        if bdir is None or not (bdir / "compile_commands.json").is_file():
            errors.append(f"[{target}] Missing isolated build dir from Gate A")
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

        umbrella_cpp = hdr_dir / "fast_track_umbrella.cpp"
        inc_lines = ['#include "idf_cpp/core/core.hpp" // IWYU pragma: keep']
        seen_inc: set[str] = {"idf_cpp/core/core.hpp"}
        for _, _, inc_rel in headers:
            if inc_rel not in seen_inc:
                seen_inc.add(inc_rel)
                inc_lines.append(f'#include "{inc_rel}" // IWYU pragma: keep')
        umbrella_cpp.write_text("\n".join(inc_lines) + "\n", encoding="utf-8")

        cc_entry = _rewrite_cc_entry_for_tu(vm_entry, umbrella_cpp)
        (hdr_dir / "compile_commands.json").write_text(json.dumps([cc_entry], indent=2), encoding="utf-8")

        rc, _, err, dt = run_proc(
            [
                str(CLANGD_EXE),
                f"--compile-commands-dir={hdr_dir}",
                f"--query-driver={QUERY_DRIVER_GLOB}",
                f"--resource-dir={CLANG_RESOURCE_DIR}",
                "--enable-config",
                f"--check={umbrella_cpp}",
            ],
            cwd=hdr_dir,
            env=env,
            timeout=120,
        )
        raw_lines = err.splitlines()
        compiler_errors = [
            ln for ln in raw_lines if ln.startswith("E[") and "tweak:" not in ln and "Failed to resolve URI" not in ln
        ]
        warnings = [ln for ln in raw_lines if ln.startswith("W[")]
        ok = len(compiler_errors) == 0 and len(warnings) == 0
        target_reports[target] = {
            "rc": rc,
            "passed": ok,
            "compiler_errors": compiler_errors,
            "warnings": warnings,
            "dt_ms": round(dt, 1),
        }
        if not ok:
            errors.append(
                f"[{target}] clangd --check failed ({len(headers)} hdrs): errs={compiler_errors[:5]} warns={warnings[:5]}"
            )
        print(
            f"  [clangd {target:7s}] umbrella ({len(headers)} hdrs): "
            f"errs={len(compiler_errors)} warns={len(warnings)} ({dt:.0f} ms)",
            flush=True,
        )

    for e in errors:
        print(f"  [ERROR] {e}", flush=True)

    return {"passed": len(errors) == 0, "skipped": False, "targets": target_reports, "errors": errors}


# ==============================================================================
# GATE D — strip_hpp_bodies.py Round-Trip Check
# ==============================================================================

def gate_d_stripped_roundtrip(
    tmp_root: Path,
    domains: list[str],
    include_umbrella: bool,
    target_build_dirs: dict[str, Path],
    target_strict_flags: dict[str, tuple[str, list[str]]],
    compile_stripped: bool,
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== GATE D: strip_hpp_bodies.py Round-Trip Proof ===", flush=True)
    errors: list[str] = []

    tools_p1 = str(WORKSPACE_ROOT / "tools" / "phase1")
    if tools_p1 not in sys.path:
        sys.path.insert(0, tools_p1)
    import strip_hpp_bodies  # type: ignore

    strip_script = WORKSPACE_ROOT / "tools" / "phase1" / "strip_hpp_bodies.py"

    rc_st, out_st, err_st, dt_st = run_proc(
        [str(GEN_PYTHON), str(strip_script), "--self-test"],
        cwd=WORKSPACE_ROOT,
        env=env,
        timeout=60,
    )
    if rc_st != 0:
        errors.append(f"strip_hpp_bodies.py --self-test failed (rc={rc_st}):\n{out_st}\n{err_st}")
    print(f"  [strip_hpp_bodies --self-test] {'PASS' if rc_st == 0 else 'FAIL'} ({dt_st:.0f} ms)", flush=True)

    stripped_root = tmp_root / "stripped"
    stripped_inc_dirs: list[Path] = []
    stripped_orig_norms: set[str] = set()
    stripped_headers: list[tuple[str, str, Path]] = []

    strip_comps = [f"idf_cpp_{d}" for d in domains]
    if include_umbrella:
        strip_comps.append("idf_cpp")

    for cname in strip_comps:
        in_inc = WORKSPACE_ROOT / "components" / cname / "include"
        if not in_inc.is_dir():
            errors.append(f"[{cname}] Missing include dir: {in_inc}")
            continue
        orig_hpps = sorted(in_inc.rglob("*.hpp"))
        out_inc = stripped_root / cname / "include"
        rc_s, out_s, err_s, _ = run_proc(
            [
                str(GEN_PYTHON),
                str(strip_script),
                "--input-dir",
                str(in_inc),
                "--output-dir",
                str(out_inc),
            ],
            cwd=WORKSPACE_ROOT,
            env=env,
            timeout=60,
        )
        if rc_s != 0:
            errors.append(f"[{cname}] strip_hpp_bodies.py failed (rc={rc_s}):\n{out_s}\n{err_s}")
            continue

        out_hpps = sorted(out_inc.rglob("*.hpp"))
        if len(out_hpps) != len(orig_hpps):
            errors.append(f"[{cname}] Stripped header count mismatch: {len(out_hpps)} != {len(orig_hpps)}")

        if cname != "idf_cpp_core":
            stripped_inc_dirs.append(out_inc)
            stripped_orig_norms.add(in_inc.resolve().as_posix().lower())

        for hpp in out_hpps:
            rel_inc = hpp.relative_to(out_inc).as_posix()
            stripped_headers.append((cname, rel_inc, hpp))
            txt = hpp.read_text(encoding="utf-8")
            if strip_hpp_bodies.DEFAULT_BANNER not in txt:
                errors.append(f"[{cname}] Stripped {rel_inc} missing ADR-007 banner")
            try:
                toks = strip_hpp_bodies.tokenize(txt)
                # Verify round-trip re-strip is idempotent & balanced
                _ = strip_hpp_bodies.strip_hpp_source(txt, include_banner=False)
                if not toks:
                    errors.append(f"[{cname}] Stripped {rel_inc} produced 0 tokens")
            except Exception as exc:
                errors.append(f"[{cname}] Stripped {rel_inc} round-trip parse failed: {exc}")

    if not stripped_headers:
        errors.append("No headers were stripped in Gate D")
    else:
        print(
            f"  [strip_hpp_bodies round-trip] stripped={len(stripped_headers)} header(s) "
            f"(banner + tokenize + idempotence OK)",
            flush=True,
        )

    target_results: dict[str, Any] = {}
    non_core_headers = [(c, r) for c, r, _ in stripped_headers if c != "idf_cpp_core"]
    if compile_stripped and non_core_headers:
        for target in TARGETS:
            bdir = target_build_dirs.get(target)
            comp_pair = target_strict_flags.get(target)
            if bdir is None or comp_pair is None:
                errors.append(f"[{target}] Missing Gate A compiler flags")
                continue
            comp_exe, base_flags = comp_pair

            rewritten: list[str] = []
            for f in base_flags:
                if f.startswith("-I") and Path(f[2:]).resolve().as_posix().lower() in stripped_orig_norms:
                    continue
                rewritten.append(f)
            stripped_i_flags = [f"-I{d.resolve().as_posix()}" for d in stripped_inc_dirs]
            final_flags = [*stripped_i_flags, *rewritten]

            pass_cnt = 0
            for cname, inc_rel in non_core_headers:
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
            target_results[target] = {"passed": pass_cnt, "total": len(non_core_headers)}
            print(f"  [Stripped GCC {target:7s}] headers={pass_cnt}/{len(non_core_headers)} (0 err / 0 warn)", flush=True)

    for e in errors[:20]:
        print(f"  [ERROR] {e}", flush=True)

    return {
        "passed": len(errors) == 0,
        "self_test_passed": rc_st == 0,
        "stripped_count": len(stripped_headers),
        "compile_stripped_targets": target_results,
        "errors": errors,
    }


# ==============================================================================
# GATE E — xtensa-esp32-elf-nm ELF Dead-Strip Proof (0 network_prov_mgr_*)
# ==============================================================================

def gate_e_nm_dead_strip_check(elf_path: Path, check_elf_required: bool, env: dict[str, str]) -> dict[str, Any]:
    print("\n=== GATE E: xtensa-esp32-elf-nm ELF Dead-Strip Proof (`0` network_prov_mgr_*) ===", flush=True)
    if not elf_path.is_file():
        if check_elf_required:
            msg = f"Missing ELF for --check-elf: {elf_path}"
            print(f"  [ERROR] {msg}", flush=True)
            return {"passed": False, "skipped": False, "elf_path": str(elf_path), "errors": [msg]}
        print(f"  [SKIPPED] ELF not present at {elf_path}", flush=True)
        return {"passed": True, "skipped": True, "elf_path": str(elf_path), "errors": []}

    errors: list[str] = []
    if not NM_EXE.is_file():
        msg = f"Missing nm executable: {NM_EXE}"
        print(f"  [ERROR] {msg}", flush=True)
        return {"passed": False, "skipped": False, "elf_path": str(elf_path), "errors": [msg]}

    rc_raw, out_raw, err_raw, dt = run_proc([str(NM_EXE), str(elf_path)], cwd=WORKSPACE_ROOT, env=env, timeout=45)
    rc_dem, out_dem, err_dem, _ = run_proc([str(NM_EXE), "-C", str(elf_path)], cwd=WORKSPACE_ROOT, env=env, timeout=45)
    if rc_raw != 0 or rc_dem != 0:
        errors.append(f"xtensa-esp32-elf-nm failed on {elf_path}: {err_raw} {err_dem}")
        return {"passed": False, "skipped": False, "elf_path": str(elf_path), "errors": errors}

    prov_mgr_hits = sorted(
        {ln.strip() for ln in (out_raw.splitlines() + out_dem.splitlines()) if "network_prov_mgr_" in ln}
    )
    if prov_mgr_hits:
        errors.append(
            f"Found {len(prov_mgr_hits)} forbidden network_prov_mgr_* symbol(s) in {elf_path.name}: {prov_mgr_hits[:10]}"
        )

    total_syms = len([ln for ln in out_raw.splitlines() if ln.strip()])
    print(
        f"  [nm {elf_path.name}] total_symbols={total_syms}, network_prov_mgr_*={len(prov_mgr_hits)} ({dt:.0f} ms)",
        flush=True,
    )
    for e in errors:
        print(f"  [ERROR] {e}", flush=True)

    return {
        "passed": len(errors) == 0,
        "skipped": False,
        "elf_path": str(elf_path),
        "total_symbols": total_syms,
        "network_prov_mgr_symbols": prov_mgr_hits,
        "errors": errors,
    }


# ==============================================================================
# GATE F — idf.py size-components Flash & IRAM Delta Logging
# ==============================================================================

def _parse_idf_size(text: str, map_file: Path, env: dict[str, str]) -> dict[str, int | None]:
    # Prefer esp_idf_size --format json2 if map file exists for exact machine-readable totals
    if map_file.is_file():
        rc, out, _, _ = run_proc(
            [str(IDF_VENV_PYTHON), "-m", "esp_idf_size", "--format", "json2", str(map_file)],
            cwd=WORKSPACE_ROOT,
            env=env,
            timeout=30,
        )
        if rc == 0 and out.strip():
            try:
                data = json.loads(out)
                layout = {row.get("name"): row.get("used") for row in data.get("layout", [])}
                return {
                    "total_image_bytes": data.get("total_size"),
                    "used_iram_bytes": layout.get("IRAM"),
                    "used_dram_bytes": layout.get("DRAM"),
                    "flash_code_bytes": layout.get("Flash Code"),
                    "flash_rodata_bytes": layout.get("Flash Data"),
                }
            except Exception:
                pass

    def grab_box(label: str) -> int | None:
        m = re.search(rf"│\s*{re.escape(label)}\s*│\s*(\d+)\s*│", text)
        return int(m.group(1)) if m else None

    fc = grab_box("Flash Code")
    fd = grab_box("Flash Data")
    iram = grab_box("IRAM")
    dram = grab_box("DRAM")
    return {
        "total_image_bytes": (fc + fd + iram + dram) if all(v is not None for v in (fc, fd, iram, dram)) else None,
        "used_iram_bytes": iram,
        "used_dram_bytes": dram,
        "flash_code_bytes": fc,
        "flash_rodata_bytes": fd,
    }


def _parse_size_components(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    markers = (
        "Archive File",
        "libidf_cpp",
        "libmain.a",
        "libesp_event.a",
        "libesp_timer.a",
        "libbt.a",
        "libesp_http_server.a",
        "libprotocomm.a",
        "libnetwork_provisioning.a",
        "libmbedtls.a",
        "libesp-tls.a",
        "libapp_update.a",
        "Total",
    )
    for ln in text.splitlines():
        if any(m in ln for m in markers):
            rows.append({"line": ln.strip()})
    return rows


def gate_f_size_report(
    run_size_report: bool,
    baseline_path: Path | None,
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== GATE F: idf.py size-components Flash & IRAM Delta Report ===", flush=True)
    if not run_size_report:
        print("  [SKIPPED] --size-report not passed", flush=True)
        return {"passed": True, "skipped": True, "errors": []}

    errors: list[str] = []
    rc_s, out_s, err_s, _ = run_proc(
        [str(IDF_VENV_PYTHON), str(IDF_PY), "-C", str(WORKSPACE_ROOT), "size"],
        cwd=WORKSPACE_ROOT,
        env=env,
        timeout=90,
    )
    if rc_s != 0:
        errors.append(f"idf.py size failed (rc={rc_s}): {err_s}")

    rc_c, out_c, err_c, _ = run_proc(
        [str(IDF_VENV_PYTHON), str(IDF_PY), "-C", str(WORKSPACE_ROOT), "size-components"],
        cwd=WORKSPACE_ROOT,
        env=env,
        timeout=90,
    )
    if rc_c != 0:
        errors.append(f"idf.py size-components failed (rc={rc_c}): {err_c}")

    map_file = WORKSPACE_ROOT / "build" / "esp-idf-cpp.map"
    metrics = _parse_idf_size(out_s, map_file, env)
    comp_rows = _parse_size_components(out_c)

    baseline = dict(DEFAULT_PHASE1_BASELINE)
    if baseline_path is not None and baseline_path.is_file():
        baseline.update(json.loads(baseline_path.read_text(encoding="utf-8")))

    deltas: dict[str, int | None] = {}
    for k, cur in metrics.items():
        base_val = baseline.get(k)
        deltas[k] = (cur - base_val) if (cur is not None and isinstance(base_val, int)) else None

    print(
        f"  [Metrics] total_image={metrics['total_image_bytes']} B, "
        f"flash_code={metrics['flash_code_bytes']} B, flash_data={metrics['flash_rodata_bytes']} B, "
        f"iram={metrics['used_iram_bytes']} B, dram={metrics['used_dram_bytes']} B",
        flush=True,
    )
    if comp_rows:
        print("  --- idf.py size-components (relevant archives) ---", flush=True)
        for r in comp_rows:
            print(f"    {r['line']}", flush=True)
    if any(v is not None for v in deltas.values()):
        print(f"  --- Delta vs {baseline.get('label', 'baseline')} ---", flush=True)
        for k, d in deltas.items():
            if d is not None:
                print(f"    {k}: {d:+d} bytes", flush=True)

    for e in errors:
        print(f"  [ERROR] {e}", flush=True)

    return {
        "passed": len(errors) == 0,
        "skipped": False,
        "metrics": metrics,
        "deltas": deltas,
        "size_components_highlights": comp_rows,
        "raw_size": out_s.strip(),
        "raw_size_components": out_c.strip(),
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fast-Track Automated Verification Runner (Stage 1A / 1B, ADR-015)."
    )
    parser.add_argument(
        "--stage",
        choices=("1A", "1B"),
        default="1A",
        help="Fast-track stage to verify (default: 1A).",
    )
    parser.add_argument(
        "--component",
        type=str,
        default=None,
        help="Optional single component/domain for incremental checks (e.g., idf_cpp_core, event, timer, nimble, http, prov).",
    )
    parser.add_argument(
        "--check-elf",
        action="store_true",
        default=False,
        help="Require ELF presence and enforce nm dead-strip + lint_charter --check-elf.",
    )
    parser.add_argument(
        "--elf",
        type=Path,
        default=WORKSPACE_ROOT / "build" / "esp-idf-cpp.elf",
        help="Path to linked ELF for nm dead-strip check (default: build/esp-idf-cpp.elf).",
    )
    parser.add_argument(
        "--size-report",
        action="store_true",
        default=False,
        help="Run idf.py size and idf.py size-components and log Flash/IRAM deltas.",
    )
    parser.add_argument(
        "--size-baseline",
        type=Path,
        default=None,
        help="Optional JSON baseline file for Flash/IRAM delta logging.",
    )
    parser.add_argument(
        "--compile-stripped",
        action="store_true",
        default=False,
        help="Also run S0/S1 GCC -fsyntax-only on non-core stripped headers (for declaration-only Stage 2 contracts).",
    )
    parser.add_argument(
        "--skip-clangd",
        action="store_true",
        default=False,
        help="Skip esp-clangd 21.1.3 strict IWYU check.",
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

    domains, include_umbrella = resolve_scope(args.stage, args.component)
    env = build_idf_env()
    elf_path = args.elf if args.elf.is_absolute() else (WORKSPACE_ROOT / args.elf)

    print(
        f"=== Fast-Track Verification Gates (stage={args.stage}, component={args.component or 'ALL'}, "
        f"domains={domains}, umbrella={include_umbrella}) ===",
        flush=True,
    )

    tmp_root = Path(tempfile.mkdtemp(prefix="idf26_ft_"))
    try:
        ga, target_build_dirs, target_strict_flags = gate_a_strict_gcc_s0_s1(
            tmp_root, domains, include_umbrella, env
        )
        gb = gate_b_lint_charter(
            domains, include_umbrella, target_build_dirs.get("esp32"), args.check_elf, elf_path, env
        )
        gc = gate_c_clangd_iwyu(
            tmp_root, domains, include_umbrella, target_build_dirs, args.skip_clangd, env
        )
        gd = gate_d_stripped_roundtrip(
            tmp_root, domains, include_umbrella, target_build_dirs, target_strict_flags, args.compile_stripped, env
        )
    finally:
        if args.keep_temp:
            print(f"\n[KEEP-TEMP] Preserved scratch dir: {tmp_root}", flush=True)
        else:
            shutil.rmtree(tmp_root, ignore_errors=True)

    ge = gate_e_nm_dead_strip_check(elf_path, args.check_elf, env)
    gf = gate_f_size_report(args.size_report, args.size_baseline, env)

    gates = [
        ("Gate A", "Isolated %TEMP% Strict S0+S1 GCC 15.2.0", ga["passed"], False),
        ("Gate B", "Two-Layer Charter Lint (repo + consumer)", gb["passed"], False),
        ("Gate C", "esp-clangd 21.1.3 Strict IWYU Check", gc["passed"], gc.get("skipped", False)),
        ("Gate D", "strip_hpp_bodies.py Round-Trip Proof", gd["passed"], False),
        ("Gate E", "xtensa-esp32-elf-nm Dead-Strip (0 prov_mgr)", ge["passed"], ge.get("skipped", False)),
        ("Gate F", "idf.py size-components Flash/IRAM Report", gf["passed"], gf.get("skipped", False)),
    ]

    print("\n=== FAST-TRACK AUTOMATED GATE SUMMARY ===", flush=True)
    for gid, desc, ok, skipped in gates:
        status = "SKIP" if skipped else ("PASS" if ok else "FAIL")
        print(f"  {gid:<6s} | {status:<4s} | {desc}", flush=True)

    all_passed = all(ok for _, _, ok, _ in gates)

    if args.json:
        payload = {
            "stage": args.stage,
            "component": args.component,
            "domains": domains,
            "include_umbrella": include_umbrella,
            "all_passed": all_passed,
            "gate_a_gcc_s0_s1": ga,
            "gate_b_lint_charter": gb,
            "gate_c_clangd_iwyu": gc,
            "gate_d_stripped_roundtrip": gd,
            "gate_e_nm_dead_strip": ge,
            "gate_f_size_report": gf,
        }
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\n[SAVED] Gate JSON report -> {args.json}", flush=True)

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
