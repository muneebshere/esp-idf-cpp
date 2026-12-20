#!/usr/bin/env python3
"""
Deterministic Core Charter Static Lint & Two-Layer clang-tidy Gate (`esp-idf-cpp`).

Profiles:
  --profile consumer  : Layer 1 safety/correctness rules applicable to any downstream
                        ESP-IDF v6.1+ C++26 project importing esp-idf-cpp.
  --profile repo      : Layer 2 full repo rules (Layer 1 + config-sync + Charter §1.2
                        naming/IDF_CPP_EXPORT/DAG/CMake/Two-Tier Doc checks).

Usage:
  python tools/lint_charter.py --profile consumer
  python tools/lint_charter.py --profile repo --check-elf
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
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
def _find_idf_tool(pattern: str, binary: str) -> Path:
    found = shutil.which(binary)
    if found:
        return Path(found)
    tools_env = os.environ.get("IDF_TOOLS_PATH")
    if tools_env:
        tools_root = Path(tools_env)
        matches = sorted(tools_root.glob(f"{pattern}/**/{binary}*"))
        for m in matches:
            if m.is_file() and m.suffix in ("", ".exe"):
                return m
    return Path(binary)


IDF_TOOLS_ROOT = Path(os.environ.get("IDF_TOOLS_PATH", ""))
DEFAULT_CLANG_TIDY = _find_idf_tool("esp-clang", "clang-tidy")
DEFAULT_GXX = _find_idf_tool("xtensa-esp-elf", "xtensa-esp32-elf-g++")
DEFAULT_NM = _find_idf_tool("xtensa-esp-elf", "xtensa-esp32-elf-nm")
DEFAULT_OBJDUMP = _find_idf_tool("xtensa-esp-elf", "xtensa-esp32-elf-objdump")
CLANG_RESOURCE_DIR = os.environ.get("IDF_CPP_CLANG_RESOURCE_DIR", "")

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

CORE_DAG_ORDER = {
    "export.hpp": 0,
    "soc_caps.hpp": 1,
    "result.hpp": 2,
    "traits_and_units.hpp": 3,
    "string_and_bytes.hpp": 4,
    "handle.hpp": 5,
    "callback_and_isr.hpp": 6,
    "dma_and_event_concepts.hpp": 7,
    "log.hpp": 8,
    "core.hpp": 9,
    "log_format.hpp": 10,
}

# Opt-in <format> allowlist (CHARTER-003)
FORMAT_ALLOWLIST_FILES = {
    "components/idf_cpp_core/include/idf_cpp/core/log_format.hpp",
    "main/test_core_log_format_optin.cpp",
}


@dataclass(frozen=True)
class Violation:
    rule: str
    path: str
    line: int
    message: str

    def format(self) -> str:
        loc = f"{self.path}:{self.line}" if self.line > 0 else self.path
        return f"  [{self.rule}] {loc}: {self.message}"


def rel_posix(path: Path, root: Path = WORKSPACE_ROOT) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def strip_cpp_preserving_lines(text: str) -> str:
    """Replace comments and string/char literal bodies with spaces while keeping newlines."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_line_comment = False
    in_block_comment = False
    in_string = False
    in_char = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append(" " if ch != "\n" else "\n")
                out.append(" " if nxt != "\n" else "\n")
                i += 2
                continue
            if ch == '"':
                in_string = False
                out.append('"')
            elif ch == "\n":
                in_string = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if in_char:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == "'":
                in_char = False
                out.append("'")
            elif ch == "\n":
                in_char = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            out.append("  ")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            out.append("  ")
            i += 2
            continue
        if ch == '"':
            in_string = True
            out.append('"')
            i += 1
            continue
        if ch == "'":
            in_char = True
            out.append("'")
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def parse_clang_tidy_checks(yaml_path: Path) -> list[str]:
    lines = yaml_path.read_text(encoding="utf-8").splitlines()
    collecting = False
    chunks: list[str] = []
    for ln in lines:
        s = ln.strip()
        if not collecting:
            if s.startswith("Checks:"):
                collecting = True
                after = s[len("Checks:") :].strip()
                if after and after not in (">", "|"):
                    chunks.append(after.strip("'\""))
                    if not after.endswith(","):
                        break
            continue
        if not s or s.startswith("#"):
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*:", s):
            break
        chunks.append(s)
    raw = " ".join(chunks)
    return [tok.strip().strip("'\"") for tok in raw.split(",") if tok.strip()]


def check_layer_sync() -> list[Violation]:
    layer1 = WORKSPACE_ROOT / "lint" / "consumer.clang-tidy"
    layer2 = WORKSPACE_ROOT / ".clang-tidy"
    violations: list[Violation] = []
    if not layer1.is_file():
        return [Violation("SYNC-001", rel_posix(layer1), 0, "Missing Layer 1 consumer.clang-tidy")]
    if not layer2.is_file():
        return [Violation("SYNC-001", rel_posix(layer2), 0, "Missing Layer 2 .clang-tidy")]

    c1 = parse_clang_tidy_checks(layer1)
    c2 = set(parse_clang_tidy_checks(layer2))
    missing = [tok for tok in c1 if tok not in c2]
    if missing:
        violations.append(
            Violation(
                "SYNC-001",
                rel_posix(layer2),
                0,
                f"Layer 2 .clang-tidy is missing Layer 1 checks: {missing}",
            )
        )
    return violations


def collect_cpp_files(paths_arg: list[str] | None, *, profile: str) -> list[Path]:
    if paths_arg:
        files: list[Path] = []
        for p in paths_arg:
            cand = Path(p) if Path(p).is_absolute() else (WORKSPACE_ROOT / p)
            if cand.is_dir():
                files.extend(sorted(cand.rglob("*.hpp")))
                files.extend(sorted(cand.rglob("*.cpp")))
            elif cand.is_file():
                files.append(cand)
        return sorted(set(files))

    roots = [WORKSPACE_ROOT / "components"]
    if profile == "repo":
        roots.append(WORKSPACE_ROOT / "main")
    files = []
    for r in roots:
        if r.is_dir():
            files.extend(r.rglob("*.hpp"))
            files.extend(r.rglob("*.cpp"))
    return sorted(set(files))


def scan_cpp_static_rules(files: Iterable[Path], *, profile: str) -> list[Violation]:
    violations: list[Violation] = []

    ban_except_pat = re.compile(
        r"\b(throw|try|catch|dynamic_cast|typeid)\b|(?:\bstd\s*::\s*(?:stoi|stol|stoul|stoll|stoull|stof|stod|stold)\b)"
    )
    bad_value_pat = re.compile(r"(?:\.|->)\s*value\s*\(")
    iostream_pat = re.compile(r"^\s*#\s*include\s*<(iostream|print|ostream|istream|sstream)>")
    format_inc_pat = re.compile(r"^\s*#\s*include\s*<format>")
    float_charconv_pat = re.compile(
        r"\bstd\s*::\s*(?:from_chars|to_chars)\s*\([^)]*(?:float|double|chars_format)"
    )
    setjmp_pat = re.compile(r"\b(setjmp|longjmp)\b")
    gnu_stmt_expr_pat = re.compile(r"\(\{[^}]*;")
    freertos_inc_pat = re.compile(r'^\s*#\s*include\s*"(freertos/[^"]+)"')
    tmpl_iram_pat = re.compile(r"\btemplate\s*<[^;{}]*>\s*(?:[^;{]*\b(?:IDF_)?IRAM_ATTR\b)")

    for path in files:
        rpath = rel_posix(path)
        raw = path.read_text(encoding="utf-8", errors="replace")
        raw_lines = raw.splitlines()
        stripped = strip_cpp_preserving_lines(raw)
        stripped_lines = stripped.splitlines()

        is_header = path.suffix == ".hpp"
        is_test_tu = rpath.startswith("main/")

        # Track brace depth / namespace detail for CHARTER-004 & CHARTER-101
        saw_freertos_root = False
        ns_stack: list[tuple[str, int]] = []
        brace_depth = 0
        pending_ns: str | None = None

        for idx, (rline, sline) in enumerate(zip(raw_lines, stripped_lines), start=1):
            allow = "CHARTER-ALLOW:" in rline

            # Track namespace nesting cleanly via stripped line tokens
            ns_m = re.search(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_:]*)", sline)
            if ns_m and "using namespace" not in sline and "namespace " in sline:
                pending_ns = ns_m.group(1)

            opens = sline.count("{")
            closes = sline.count("}")
            if pending_ns is not None and opens > 0:
                ns_stack.append((pending_ns, brace_depth))
                pending_ns = None
            brace_depth += opens - closes
            while ns_stack and brace_depth <= ns_stack[-1][1]:
                ns_stack.pop()

            in_detail_ns = any("detail" in name.split("::") for name, _ in ns_stack)

            if not allow:
                m_exc = ban_except_pat.search(sline)
                if m_exc:
                    violations.append(
                        Violation("CHARTER-001", rpath, idx, f"Forbidden exception/RTTI construct '{m_exc.group(0)}'")
                    )

                # Ignore calls like has_value() and static_assert concepts in test proofs where documented
                if bad_value_pat.search(sline) and "has_value" not in sline and not is_test_tu:
                    violations.append(
                        Violation(
                            "CHARTER-002",
                            rpath,
                            idx,
                            "Forbidden .value()/->value() call under -fno-exceptions (emits abort()); use has_value() + *res",
                        )
                    )

                if iostream_pat.match(rline):
                    violations.append(
                        Violation("CHARTER-003", rpath, idx, "Forbidden stream header (<iostream>/<print>/<*stream>)")
                    )

                if format_inc_pat.match(rline) and rpath not in FORMAT_ALLOWLIST_FILES:
                    violations.append(
                        Violation(
                            "CHARTER-003",
                            rpath,
                            idx,
                            "Forbidden <format> include outside opt-in log_format.hpp (~350 KB Flash bloat)",
                        )
                    )

                if is_header and rpath.startswith("components/idf_cpp_core/") and float_charconv_pat.search(sline):
                    violations.append(
                        Violation("CHARTER-003", rpath, idx, "Floating-point <charconv> forbidden in Layer-1 Core headers")
                    )

                if setjmp_pat.search(sline):
                    violations.append(
                        Violation("CHARTER-005", rpath, idx, "Forbidden setjmp/longjmp (bypasses C++ destructors)")
                    )

                if gnu_stmt_expr_pat.search(sline):
                    violations.append(
                        Violation("CHARTER-005", rpath, idx, "Forbidden GNU statement expression '({...})'")
                    )

            m_fr = freertos_inc_pat.match(rline)
            if m_fr:
                hdr = m_fr.group(1)
                if hdr == "freertos/FreeRTOS.h":
                    saw_freertos_root = True
                    if "IWYU pragma: keep" not in rline:
                        violations.append(
                            Violation(
                                "CHARTER-006",
                                rpath,
                                idx,
                                '"freertos/FreeRTOS.h" must carry `// IWYU pragma: keep`',
                            )
                        )
                elif not saw_freertos_root:
                    violations.append(
                        Violation(
                            "CHARTER-006",
                            rpath,
                            idx,
                            f'"{hdr}" included before "freertos/FreeRTOS.h" // IWYU pragma: keep',
                        )
                    )

            # Layer 2 Repo-Internal checks
            if profile == "repo" and not is_test_tu:
                if "IDF_CPP_EXPORT" in sline:
                    if re.search(r"\btemplate\s*<[^>]*>\s*IDF_CPP_EXPORT\b", sline):
                        violations.append(
                            Violation("CHARTER-101", rpath, idx, "IDF_CPP_EXPORT must precede `template <...>`")
                        )
                    if re.search(r"\bIDF_CPP_EXPORT\s+using\s+namespace\b", sline):
                        violations.append(
                            Violation("CHARTER-101", rpath, idx, "Forbidden `IDF_CPP_EXPORT using namespace`")
                        )
                    if re.search(r"\bIDF_CPP_EXPORT\s+static\b", sline):
                        violations.append(
                            Violation("CHARTER-101", rpath, idx, "Forbidden `IDF_CPP_EXPORT static` (internal linkage)")
                        )
                    if in_detail_ns:
                        violations.append(
                            Violation("CHARTER-101", rpath, idx, "Forbidden `IDF_CPP_EXPORT` inside `namespace detail`")
                        )

                if rpath in ("components/idf_cpp_core/include/idf_cpp/core/core.hpp", "components/idf_cpp/include/idf_cpp/idf_cpp.hpp"):
                    if "log_format.hpp" in rline and rline.lstrip().startswith("#"):
                        violations.append(
                            Violation("CHARTER-102", rpath, idx, "Umbrella header MUST NOT include opt-in log_format.hpp")
                        )

        # Multi-line checks on stripped text (external-linkage IRAM_ATTR template COMDAT guard)
        if "CHARTER-ALLOW: comdat-iram" not in raw:
            for m in tmpl_iram_pat.finditer(stripped):
                decl_txt = m.group(0)
                line_no = stripped[: m.start()].count("\n") + 1
                is_static_free = bool(re.search(r"\bstatic\b", decl_txt))
                # Determine enclosing namespace at m.start()
                prefix = stripped[: m.start()]
                in_detail = bool(re.search(r"namespace\s+detail\s*\{", prefix))
                in_class = bool(re.search(r"\b(?:class|struct)\s+[A-Za-z_][^{;]*\{[^}]*$", prefix))
                if not is_static_free or in_class or not in_detail:
                    violations.append(
                        Violation(
                            "CHARTER-004",
                            rpath,
                            line_no,
                            "IRAM_ATTR on C++ template MUST be an internal-linkage `static IDF_CPP_IRAM_ATTR` free function in `namespace detail` (GCC COMDAT eviction hazard)",
                        )
                    )

        # Layer 2 header DAG + Two-Tier Doc Header checks
        if profile == "repo" and is_header and rpath.startswith("components/idf_cpp_") and "/include/" in rpath:
            if "@file" not in raw[:1200]:
                violations.append(
                    Violation("CHARTER-105", rpath, 1, "Public header missing Tier-A `@file` doc header")
                )
            for idx, rline in enumerate(raw_lines, start=1):
                if re.match(r"^\s*\*\s*@(?:brief|param(?:\[[^\]]+\])?|return)\s*$", rline):
                    violations.append(
                        Violation("CHARTER-105", rpath, idx, "Empty Doxygen tag; omit redundant/empty tags")
                    )

            if rpath.startswith("components/idf_cpp_core/include/idf_cpp/core/") and path.name in CORE_DAG_ORDER:
                my_rank = CORE_DAG_ORDER[path.name]
                for idx, rline in enumerate(raw_lines, start=1):
                    m_dag = re.match(r'^\s*#\s*include\s+"idf_cpp/core/([^"]+)"', rline)
                    if m_dag:
                        dep = m_dag.group(1)
                        dep_rank = CORE_DAG_ORDER.get(dep)
                        if dep_rank is None or dep_rank >= my_rank:
                            violations.append(
                                Violation(
                                    "CHARTER-104",
                                    rpath,
                                    idx,
                                    f"Core DAG violation: {path.name} (rank {my_rank}) cannot include {dep} (rank {dep_rank})",
                                )
                            )

    return violations


def scan_sdkconfig_and_cmake(*, profile: str) -> list[Violation]:
    violations: list[Violation] = []

    for name in ("sdkconfig.defaults", "sdkconfig"):
        p = WORKSPACE_ROOT / name
        if not p.is_file():
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        if "CONFIG_COMPILER_CXX_EXCEPTIONS=y" in txt:
            violations.append(Violation("CHARTER-007", name, 0, "CONFIG_COMPILER_CXX_EXCEPTIONS must remain disabled"))
        if "CONFIG_COMPILER_CXX_RTTI=y" in txt:
            violations.append(Violation("CHARTER-007", name, 0, "CONFIG_COMPILER_CXX_RTTI must remain disabled"))
        for iram_key in ("CONFIG_LOG_IN_IRAM=n", "CONFIG_ESP_SYSTEM_IN_IRAM=n", "CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM=n"):
            if iram_key in txt:
                violations.append(Violation("CHARTER-007", name, 0, f"Classic ESP32 IRAM invariant violated: {iram_key}"))

    if profile == "repo":
        core_cmake = WORKSPACE_ROOT / "components" / "idf_cpp_core" / "CMakeLists.txt"
        if core_cmake.is_file():
            txt = core_cmake.read_text(encoding="utf-8")
            m_req = re.search(r"REQUIRES\s+([^\)\r\n]+)", txt)
            reqs = m_req.group(1).split() if m_req else []
            if sorted(reqs) != ["esp_common", "log", "soc"]:
                violations.append(
                    Violation(
                        "CHARTER-103",
                        rel_posix(core_cmake),
                        0,
                        f"idf_cpp_core REQUIRES must be strictly `esp_common log soc`, found {reqs}",
                    )
                )

        required_flags = ("-Wall", "-Wextra", "-Wunused-parameter", "-Wsign-compare", "-Wenum-conversion", "-Werror")
        cmake_targets = list((WORKSPACE_ROOT / "components").glob("idf_cpp*/CMakeLists.txt")) + [
            WORKSPACE_ROOT / "main" / "CMakeLists.txt"
        ]
        for cm in cmake_targets:
            if not cm.is_file():
                continue
            txt = cm.read_text(encoding="utf-8")
            if "SRCS" not in txt:
                continue
            missing = [f for f in required_flags if f not in txt]
            if missing:
                violations.append(
                    Violation("CHARTER-103", rel_posix(cm), 0, f"Missing anti-shadowing compile flags: {missing}")
                )

        # Tier-B documentation presence check for implemented domain libraries
        for comp_dir in sorted((WORKSPACE_ROOT / "components").glob("idf_cpp_*")):
            domain = comp_dir.name.removeprefix("idf_cpp_")
            guide = WORKSPACE_ROOT / "docs" / "api" / f"{domain}.md"
            if not guide.is_file() or guide.stat().st_size < 100:
                violations.append(
                    Violation(
                        "CHARTER-105",
                        rel_posix(guide),
                        0,
                        f"Implemented component `{comp_dir.name}` missing Tier-B self-contained guide `{rel_posix(guide)}`",
                    )
                )

    return violations


def discover_sys_includes(gxx_exe: Path, cc_path: Path | None = None) -> list[str]:
    specs_candidates: list[Path] = []
    if cc_path is not None:
        specs_candidates.append(cc_path.parent / "specs" / "picolibc.specs")
    specs_candidates.append(WORKSPACE_ROOT / "build" / "specs" / "picolibc.specs")
    specs_file = next((p for p in specs_candidates if p.is_file()), None)
    cmd = [str(gxx_exe)]
    if specs_file is not None:
        cmd.append(f"-specs={specs_file.as_posix()}")
    cmd.extend(["-E", "-x", "c++", "-std=gnu++26", "-v", "-"])
    res = subprocess.run(cmd, input="", capture_output=True, text=True, check=False)
    sys_incs: list[str] = []
    in_sec = False
    for ln in res.stderr.splitlines():
        if "#include <...> search starts here:" in ln:
            in_sec = True
            continue
        if in_sec:
            if ln.startswith("End of search list."):
                break
            sys_incs.append(ln.strip())
    return sys_incs


def _is_private_idf_inc_dir(inc_norm: str) -> bool:
    if "packages/esp-idf" not in inc_norm:
        return False
    priv_markers = (
        "/private_include",
        "/priv_include",
        "/esp_private",
        "/include/priv",
        "/freertos-kernel/include/freertos",
        "/tlsf/",
        "/tf-psa-crypto/drivers/",
        "/mbedtls/library",
        "/esp_security/src",
    )
    return any(m in inc_norm for m in priv_markers)


def _extract_inc_pairs(args: list[str]) -> list[tuple[str, str]]:
    """Return ordered list of ('-I'|'-isystem', path) from clang argument list."""
    pairs: list[tuple[str, str]] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-isystem" and i + 1 < len(args):
            pairs.append(("-isystem", args[i + 1]))
            i += 2
            continue
        if a.startswith("-I") and len(a) > 2:
            pairs.append(("-I", a[2:]))
        i += 1
    return pairs


def prepare_clang_compile_db(
    cc_path: Path,
    sys_incs: list[str],
    out_dir: Path,
    *,
    header_paths: list[Path] | None = None,
) -> tuple[Path, set[str]]:
    entries = json.loads(cc_path.read_text(encoding="utf-8"))
    cc_dir_norm = cc_path.parent.resolve().as_posix().lower()
    filtered: list[dict[str, Any]] = []
    known_files: set[str] = set()

    def normalize_tok(u: str, out_args: list[str]) -> None:
        if u in GCC_ONLY_FLAGS or u.startswith(("-specs=", "-mdynconfig=", "-mfix-esp32")):
            return
        if u.startswith("-D") and ('=\\"' in u or u.startswith("-DIDF_VER=")):
            name, raw_val = u.split("=", 1)
            val = raw_val.strip('\\"')
            out_args.append(f'{name}="{val}"')
            return
        if u.startswith("-I") and len(u) > 2:
            inc = u[2:]
            inc_norm = inc.replace("\\", "/").lower()
            is_idf_or_cfg = (
                "packages/esp-idf" in inc_norm
                or "/build/config" in inc_norm
                or inc_norm == f"{cc_dir_norm}/config"
                or inc_norm.startswith(f"{cc_dir_norm}/")
                or "/managed_components/" in inc_norm
            )
            if is_idf_or_cfg:
                out_args.extend(["-isystem", inc])
            else:
                out_args.append(u)
            return
        out_args.append(u)

    for e in entries:
        known_files.add(Path(e["file"]).resolve().as_posix().lower())
        toks = shlex.split(e["command"], posix=False)
        args = [
            "clang++",
            "--target=xtensa-esp32-elf",
            *( [f"-resource-dir={CLANG_RESOURCE_DIR}"] if CLANG_RESOURCE_DIR else [] ),
            "-D__XTENSA__",
            "-D__PICOLIBC__=1",
        ]
        for t in toks[1:]:
            u = t[1:-1] if len(t) >= 2 and t[0] == '"' and t[-1] == '"' else t
            if u.startswith("@"):
                rf_raw = u[1:].strip('"')
                rf = Path(rf_raw)
                if not rf.is_absolute():
                    rf = Path(e["directory"]) / rf
                if rf.is_file():
                    for rt in shlex.split(rf.read_text(encoding="utf-8"), posix=False):
                        normalize_tok(rt.strip('"'), args)
                continue
            normalize_tok(u, args)
        for inc in sys_incs:
            args.extend(["-isystem", inc])
        filtered.append({"directory": e["directory"], "arguments": args, "file": e["file"]})

    # Synthetic umbrella TU so header-only templates get checked under Layer 1 & Layer 2 clang-tidy
    def pick_base_entry() -> dict[str, Any] | None:
        for suffix in ("/verify_main.cpp", "/components/idf_cpp_core/src/core.cpp", "/main/main.cpp"):
            hit = next((x for x in filtered if x["file"].replace("\\", "/").lower().endswith(suffix)), None)
            if hit is not None:
                return hit
        cpp_entries = [x for x in filtered if x["file"].lower().endswith((".cpp", ".cc", ".cxx"))]
        pool = cpp_entries if cpp_entries else filtered
        return max(pool, key=lambda x: len(_extract_inc_pairs(x["arguments"])), default=None)

    base_entry = pick_base_entry()
    pub_hdrs = (
        sorted({p.resolve() for p in header_paths})
        if header_paths is not None
        else sorted(p.resolve() for p in (WORKSPACE_ROOT / "components").glob("idf_cpp*/include/idf_cpp/**/*.hpp"))
    )

    if base_entry is not None and pub_hdrs:
        hdr_tu = out_dir / "__all_repo_headers__.cpp"
        inc_lines: list[str] = []
        for h in pub_hdrs:
            h_posix = h.as_posix()
            h_low = h_posix.lower()
            if "/esp32/" in h_low:
                inc_lines.append("#if defined(CONFIG_IDF_TARGET_ESP32)")
                inc_lines.append(f'#include "{h_posix}" // IWYU pragma: keep')
                inc_lines.append("#endif")
            elif "/esp32s2/" in h_low:
                inc_lines.append("#if defined(CONFIG_IDF_TARGET_ESP32S2)")
                inc_lines.append(f'#include "{h_posix}" // IWYU pragma: keep')
                inc_lines.append("#endif")
            elif "/esp32s3/" in h_low:
                inc_lines.append("#if defined(CONFIG_IDF_TARGET_ESP32S3)")
                inc_lines.append(f'#include "{h_posix}" // IWYU pragma: keep')
                inc_lines.append("#endif")
            else:
                inc_lines.append(f'#include "{h_posix}" // IWYU pragma: keep')
        hdr_tu.write_text("\n".join(inc_lines) + "\n", encoding="utf-8")

        hdr_args: list[str] = []
        skip_o = False
        base_file_norm = base_entry["file"].replace("\\", "/").lower()
        for a in base_entry["arguments"]:
            if skip_o:
                skip_o = False
                continue
            if a == "-o":
                skip_o = True
                continue
            if a == "-c" or a.replace("\\", "/").lower() == base_file_norm:
                continue
            hdr_args.append(a)

        # Strip trailing sys_incs temporarily so extra public -I/-isystem precede toolchain sysroot
        if sys_incs and len(hdr_args) >= 2 * len(sys_incs):
            tail = hdr_args[-2 * len(sys_incs) :]
            expected_tail: list[str] = []
            for inc in sys_incs:
                expected_tail.extend(["-isystem", inc])
            if tail == expected_tail:
                hdr_args = hdr_args[: -2 * len(sys_incs)]

        seen_inc_norms = {p.replace("\\", "/").lower() for _, p in _extract_inc_pairs(hdr_args)}
        for e in filtered:
            for flag, inc_p in _extract_inc_pairs(e["arguments"]):
                inc_norm = inc_p.replace("\\", "/").lower()
                if inc_norm in seen_inc_norms or _is_private_idf_inc_dir(inc_norm):
                    continue
                if inc_norm.startswith(f"{cc_dir_norm}/") and not inc_norm.endswith("/config"):
                    continue
                if "/main" in inc_norm and "idf_cpp" not in inc_norm:
                    continue
                seen_inc_norms.add(inc_norm)
                if flag == "-isystem":
                    hdr_args.extend(["-isystem", inc_p])
                else:
                    hdr_args.append(f"-I{inc_p}")

        for inc_dir in sorted((WORKSPACE_ROOT / "components").glob("idf_cpp*/include")):
            inc_posix = inc_dir.resolve().as_posix()
            if inc_posix.lower() not in seen_inc_norms:
                seen_inc_norms.add(inc_posix.lower())
                hdr_args.append(f"-I{inc_posix}")

        for inc in sys_incs:
            hdr_args.extend(["-isystem", inc])
        hdr_args.extend(["-c", hdr_tu.resolve().as_posix()])
        filtered.append({"directory": base_entry["directory"], "arguments": hdr_args, "file": str(hdr_tu)})

    db_out = out_dir / "compile_commands.json"
    db_out.write_text(json.dumps(filtered, indent=2), encoding="utf-8")
    return db_out, known_files


def _detect_gxx_for_cc(cc_path: Path, default_gxx: Path) -> Path:
    try:
        entries = json.loads(cc_path.read_text(encoding="utf-8"))
        if entries:
            toks = shlex.split(entries[0]["command"], posix=False)
            cand = Path(toks[0].strip('"'))
            if cand.is_file() and "g++" in cand.name.lower():
                return cand
    except Exception:
        pass
    return default_gxx


def run_clang_tidy_gate(
    *,
    profile: str,
    cc_path: Path,
    target_sources: list[Path],
    scoped_headers: list[Path] | None,
    clang_tidy_exe: Path,
    gxx_exe: Path,
) -> tuple[bool, str]:
    if not cc_path.is_file():
        return False, f"Missing compile_commands.json at {cc_path}"

    effective_gxx = _detect_gxx_for_cc(cc_path, gxx_exe)
    sys_incs = discover_sys_includes(effective_gxx, cc_path=cc_path)
    if not sys_incs:
        return False, f"Failed to discover Xtensa/picolibc sysroot includes from {effective_gxx}"

    with tempfile.TemporaryDirectory() as td:
        tmp_dir = Path(td)
        _, known_files = prepare_clang_compile_db(
            cc_path, sys_incs, tmp_dir, header_paths=scoped_headers
        )
        hdr_tu = tmp_dir / "__all_repo_headers__.cpp"
        in_db_sources = [p for p in target_sources if p.resolve().as_posix().lower() in known_files]

        if not in_db_sources and not hdr_tu.is_file():
            return True, "No C++ translation units or headers in scope"

        base_cmd = [str(clang_tidy_exe), "-p", str(tmp_dir), "--warnings-as-errors=*"]
        outputs: list[str] = []
        all_ok = True

        if profile == "consumer":
            cfg_file = WORKSPACE_ROOT / "lint" / "consumer.clang-tidy"
            targets = [str(p) for p in in_db_sources]
            if hdr_tu.is_file():
                targets.append(str(hdr_tu))
            cmd = [
                *base_cmd,
                f"--config-file={cfg_file}",
                "--header-filter=.*",
                *targets,
            ]
            r = subprocess.run(cmd, cwd=str(WORKSPACE_ROOT), capture_output=True, text=True, check=False)
            if r.stdout.strip():
                outputs.append(r.stdout.strip())
            if r.returncode != 0:
                all_ok = False
                if r.stderr.strip():
                    outputs.append(r.stderr.strip())
        else:
            # Repo mode uses folder-scoped .clang-tidy inheritance (.clang-tidy vs main/.clang-tidy)
            lib_srcs = [p for p in in_db_sources if not rel_posix(p).startswith("main/")]
            main_srcs = [p for p in in_db_sources if rel_posix(p).startswith("main/")]

            lib_targets = [str(p) for p in lib_srcs]
            if hdr_tu.is_file():
                lib_targets.append(str(hdr_tu))

            if lib_targets:
                cmd = [
                    *base_cmd,
                    f"--config-file={WORKSPACE_ROOT / '.clang-tidy'}",
                    "--header-filter=.*components[/\\\\]idf_cpp.*",
                    *lib_targets,
                ]
                r = subprocess.run(cmd, cwd=str(WORKSPACE_ROOT), capture_output=True, text=True, check=False)
                if r.stdout.strip():
                    outputs.append(r.stdout.strip())
                if r.returncode != 0:
                    all_ok = False
                    if r.stderr.strip():
                        outputs.append(r.stderr.strip())

            if main_srcs:
                cmd = [*base_cmd, "--header-filter=.*main[/\\\\].*", *[str(p) for p in main_srcs]]
                r = subprocess.run(cmd, cwd=str(WORKSPACE_ROOT), capture_output=True, text=True, check=False)
                if r.stdout.strip():
                    outputs.append(r.stdout.strip())
                if r.returncode != 0:
                    all_ok = False
                    if r.stderr.strip():
                        outputs.append(r.stderr.strip())

        return all_ok, "\n".join(outputs)


def run_elf_check(nm_exe: Path, objdump_exe: Path) -> list[Violation]:
    violations: list[Violation] = []
    build_dir = WORKSPACE_ROOT / "build"
    core_obj = (
        build_dir / "esp-idf" / "idf_cpp_core" / "CMakeFiles" / "__idf_idf_cpp_core.dir" / "src" / "core.cpp.obj"
    )
    log_obj = (
        build_dir / "esp-idf" / "idf_cpp_core" / "CMakeFiles" / "__idf_idf_cpp_core.dir" / "src" / "log.cpp.obj"
    )
    arch_obj = build_dir / "esp-idf" / "main" / "CMakeFiles" / "__idf_main.dir" / "test_core_archetypes.cpp.obj"

    for obj in (core_obj, log_obj, arch_obj):
        if not obj.is_file():
            violations.append(Violation("ELF-001", rel_posix(obj), 0, "Missing object file (run `idf.py build`)"))
            return violations

    forbidden = ("__format", "format_to_n", "__cxa_", "_Unwind_", "bad_expected_access", "std::format", "basic_format")
    for obj in (core_obj, log_obj):
        r_raw = subprocess.run([str(nm_exe), str(obj)], capture_output=True, text=True, check=False)
        r_dem = subprocess.run([str(nm_exe), "-C", str(obj)], capture_output=True, text=True, check=False)
        for ln in r_raw.stdout.splitlines() + r_dem.stdout.splitlines():
            for needle in forbidden:
                if needle in ln:
                    violations.append(Violation("ELF-001", rel_posix(obj), 0, f"Forbidden symbol '{needle}': {ln.strip()}"))
            sym_tok = ln.strip().split()[-1] if ln.strip() else ""
            if re.fullmatch(r"_*abort", sym_tok):
                violations.append(Violation("ELF-001", rel_posix(obj), 0, f"Forbidden abort() call: {ln.strip()}"))

    r_sym = subprocess.run([str(objdump_exe), "-t", "-C", str(arch_obj)], capture_output=True, text=True, check=False)
    r_rel = subprocess.run([str(objdump_exe), "-r", str(arch_obj)], capture_output=True, text=True, check=False)
    for ln in r_sym.stdout.splitlines():
        if "_ZTV" in ln or "vtable for" in ln:
            violations.append(Violation("ELF-002", rel_posix(arch_obj), 0, f"Emitted Flash vtable: {ln.strip()}"))

    cur_sec = ""
    for ln in r_rel.stdout.splitlines():
        m = re.match(r"^RELOCATION RECORDS FOR \[([^\]]+)\]:", ln)
        if m:
            cur_sec = m.group(1)
        elif cur_sec.startswith(".iram1") and ln.strip() and not ln.startswith("OFFSET"):
            if ".rodata" in ln or "CSWTCH" in ln:
                violations.append(
                    Violation("ELF-002", rel_posix(arch_obj), 0, f"Forbidden IRAM->Flash reloc in {cur_sec}: {ln.strip()}")
                )
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Run esp-idf-cpp Charter static lint & clang-tidy gate.")
    parser.add_argument("--profile", choices=("repo", "consumer"), default="repo")
    parser.add_argument("--skip-clang-tidy", action="store_true")
    parser.add_argument("--check-elf", action="store_true")
    parser.add_argument(
        "--compile-commands",
        type=Path,
        default=WORKSPACE_ROOT / "compile_commands.json",
        help="Path to compile_commands.json (default: workspace root compile_commands.json).",
    )
    parser.add_argument("--paths", nargs="*", help="Optional subset of files/directories to scan.")
    args = parser.parse_args()

    all_violations: list[Violation] = []
    print(f"=== Charter Static Lint Gate (profile={args.profile}) ===", flush=True)

    if args.profile == "repo":
        sync_v = check_layer_sync()
        all_violations.extend(sync_v)
        print(f"  [Layer Sync]  {'PASS' if not sync_v else f'FAIL ({len(sync_v)})'}", flush=True)

    files = collect_cpp_files(args.paths, profile=args.profile)
    static_v = scan_cpp_static_rules(files, profile=args.profile)
    cfg_v = scan_sdkconfig_and_cmake(profile=args.profile)
    all_violations.extend(static_v)
    all_violations.extend(cfg_v)
    print(
        f"  [Static/Cfg]  {'PASS' if not (static_v or cfg_v) else f'FAIL ({len(static_v) + len(cfg_v)})'} "
        f"(scanned {len(files)} C++ files)",
        flush=True,
    )

    clang_ok = True
    clang_msg = ""
    if not args.skip_clang_tidy:
        ct_path = Path(shutil.which("clang-tidy") or DEFAULT_CLANG_TIDY)
        gxx_path = Path(shutil.which("xtensa-esp32-elf-g++") or DEFAULT_GXX)
        if not ct_path.is_file():
            clang_ok = False
            clang_msg = f"clang-tidy executable not found at {ct_path}"
        elif not gxx_path.is_file():
            clang_ok = False
            clang_msg = f"xtensa-esp32-elf-g++ executable not found at {gxx_path}"
        else:
            if args.paths:
                cpp_targets = [p for p in files if p.suffix == ".cpp"]
                scoped_hdrs = [p for p in files if p.suffix == ".hpp"]
            else:
                cpp_targets = [p for p in files if p.suffix == ".cpp" and rel_posix(p).startswith("components/idf_cpp_")]
                if args.profile == "repo":
                    cpp_targets.extend(p for p in files if p.suffix == ".cpp" and rel_posix(p).startswith("main/"))
                scoped_hdrs = None
            cc_path = args.compile_commands if args.compile_commands.is_absolute() else (WORKSPACE_ROOT / args.compile_commands)
            clang_ok, clang_msg = run_clang_tidy_gate(
                profile=args.profile,
                cc_path=cc_path,
                target_sources=cpp_targets,
                scoped_headers=scoped_hdrs,
                clang_tidy_exe=ct_path,
                gxx_exe=gxx_path,
            )
        print(f"  [clang-tidy]  {'PASS' if clang_ok else 'FAIL'}", flush=True)
        if clang_msg and not clang_ok:
            print(clang_msg, flush=True)

    elf_v: list[Violation] = []
    if args.check_elf:
        nm_path = Path(shutil.which("xtensa-esp32-elf-nm") or DEFAULT_NM)
        od_path = Path(shutil.which("xtensa-esp32-elf-objdump") or DEFAULT_OBJDUMP)
        elf_v = run_elf_check(nm_path, od_path)
        all_violations.extend(elf_v)
        print(f"  [ELF / IRAM]  {'PASS' if not elf_v else f'FAIL ({len(elf_v)})'}", flush=True)

    if all_violations:
        print("\nViolations:", flush=True)
        for v in all_violations:
            print(v.format(), flush=True)

    if all_violations or not clang_ok:
        print("\nRESULT: FAIL", flush=True)
        return 1

    print("\nRESULT: PASS", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
