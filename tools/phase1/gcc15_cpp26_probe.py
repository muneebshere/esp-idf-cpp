#!/usr/bin/env python3
"""
Phase 1 Workstream 1.1: Xtensa GCC 15.2.0 C++26 & IRAM Empirical Probe.

Executes all 3 empirical probe suites across:
  - S0: esp32   (xtensa-esp32-elf-g++.exe)
  - S1: esp32s2 (xtensa-esp32s2-elf-g++.exe)
  - S1: esp32s3 (xtensa-esp32s3-elf-g++.exe)
  - IDE: esp-clangd 21.1.3 (--check with .clangd + compile_commands.json)
  - Binutils: xtensa-esp32{,s2,s3}-elf-{nm,objdump,size}.exe

All temporary files live in tempfile.TemporaryDirectory(); workspace sdkconfig,
build/, and root compile_commands.json remain strictly untouched.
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
from dataclasses import dataclass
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

TARGETS = ("esp32", "esp32s2", "esp32s3")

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
        timeout=timeout,
        check=False,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return p.returncode, p.stdout or "", p.stderr or "", dt_ms


@dataclass
class TargetToolchain:
    target: str
    tier: str
    gxx: Path
    nm: Path
    objdump: Path
    size: Path
    build_dir: Path
    specs_file: Path
    base_flags: list[str]
    no_switch_guard_flags: list[str]
    clangd_flags: list[str]
    version_str: str


def strip_and_rewrite_flags(
    command_str: str,
    src_file: str,
    build_dir: Path,
    *,
    keep_switch_guards: bool = True,
) -> tuple[str, list[str]]:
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
    if not keep_switch_guards:
        drop_exact.update({"-fno-jump-tables", "-fno-tree-switch-conversion"})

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


def prepare_target_toolchains(tmp_root: Path, env: dict[str, str]) -> dict[str, TargetToolchain]:
    toolchains: dict[str, TargetToolchain] = {}

    for target in TARGETS:
        tier = "S0" if target == "esp32" else "S1"
        if target == "esp32":
            bdir = WORKSPACE_ROOT / "build"
            cc_path = bdir / "compile_commands.json"
            if not cc_path.is_file():
                raise RuntimeError(f"Missing workspace compile_commands.json at {cc_path}")
        else:
            bdir = tmp_root / f"reconf_{target}"
            sc_tmp = tmp_root / f"sdkconfig.{target}"
            rc, out, err, dt = run_proc(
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
            if rc != 0:
                raise RuntimeError(f"Isolated reconfigure failed for {target} (rc={rc}):\n{out}\n{err}")
            print(f"[SETUP] Isolated reconfigure {target} ({tier}) OK in {dt / 1000.0:.2f}s", flush=True)
            cc_path = bdir / "compile_commands.json"

        cc_data = json.loads(cc_path.read_text(encoding="utf-8"))
        core_entry = next(
            (e for e in cc_data if e["file"].replace("\\", "/").endswith("components/idf_cpp_core/src/core.cpp")),
            None,
        )
        if core_entry is None:
            raise RuntimeError(f"Missing core.cpp entry in {cc_path}")

        comp_str, base_flags = strip_and_rewrite_flags(
            core_entry["command"], core_entry["file"], bdir, keep_switch_guards=True
        )
        _, no_sg_flags = strip_and_rewrite_flags(
            core_entry["command"], core_entry["file"], bdir, keep_switch_guards=False
        )

        # Preserve @.../toolchain/cxxflags (including -specs=.../picolibc.specs) so clangd's
        # --query-driver runs xtensa-esp32-elf-g++ with picolibc sysroot/C++ headers!
        # Rely on tmp_root/.clangd to strip GCC-only backend flags identically to the workspace.
        clangd_flags = list(base_flags)

        prefix = f"xtensa-{target}-elf"
        gxx = XTENSA_BIN / f"{prefix}-g++.exe"
        nm = XTENSA_BIN / f"{prefix}-nm.exe"
        objdump = XTENSA_BIN / f"{prefix}-objdump.exe"
        size = XTENSA_BIN / f"{prefix}-size.exe"
        if Path(comp_str).name.lower() != gxx.name.lower():
            raise RuntimeError(f"Unexpected compiler {comp_str} for {target}")

        _, v_out, _, _ = run_proc([str(gxx), "--version"], cwd=tmp_root, env=env)
        ver_line = v_out.splitlines()[0].strip() if v_out else ""

        toolchains[target] = TargetToolchain(
            target=target,
            tier=tier,
            gxx=gxx,
            nm=nm,
            objdump=objdump,
            size=size,
            build_dir=bdir,
            specs_file=bdir / "specs" / "picolibc.specs",
            base_flags=base_flags,
            no_switch_guard_flags=no_sg_flags,
            clangd_flags=clangd_flags,
            version_str=ver_line,
        )

    return toolchains


def run_clangd_check(
    clangd_cc_dir: Path,
    file_path: Path,
    clangd_flags: list[str],
    env: dict[str, str],
) -> dict[str, Any]:
    quoted_flags: list[str] = []
    for f in clangd_flags:
        if f.startswith("@"):
            quoted_flags.append(f'@{shlex.quote(f[1:])}' if " " in f else f)
        else:
            quoted_flags.append(f)
    cmd_str = subprocess.list2cmdline(
        [str(XTENSA_BIN / "xtensa-esp32-elf-g++.exe"), *quoted_flags, "-c", str(file_path)]
    )
    cc_entry = [
        {
            "directory": str(clangd_cc_dir).replace("\\", "/"),
            "command": cmd_str,
            "file": str(file_path),
        }
    ]
    (clangd_cc_dir / "compile_commands.json").write_text(json.dumps(cc_entry, indent=2), encoding="utf-8")

    rc, _, err, dt_ms = run_proc(
        [
            str(CLANGD_EXE),
            f"--compile-commands-dir={clangd_cc_dir}",
            f"--query-driver={QUERY_DRIVER_GLOB}",
            f"--resource-dir={CLANG_RESOURCE_DIR}",
            "--enable-config",
            f"--check={file_path}",
        ],
        cwd=clangd_cc_dir,
        env=env,
        timeout=45,
    )

    raw_err_lines = [ln for ln in err.splitlines() if ln.startswith("E[")]
    compiler_errors = [ln for ln in raw_err_lines if "tweak:" not in ln]
    tweak_notes = [ln for ln in raw_err_lines if "tweak:" in ln]
    warn_lines = [ln for ln in err.splitlines() if ln.startswith("W[")]
    summary_line = next(
        (ln for ln in reversed(err.splitlines()) if "All checks completed" in ln),
        "",
    )
    return {
        "rc": rc,
        "passed": len(compiler_errors) == 0,
        "compiler_error_count": len(compiler_errors),
        "errors": compiler_errors,
        "tweak_notes": tweak_notes,
        "warnings": warn_lines,
        "summary_line": summary_line,
        "dt_ms": round(dt_ms, 1),
    }


def extract_gcc_macros(tc: TargetToolchain, tmp_dir: Path, env: dict[str, str]) -> dict[str, Any]:
    probe_cpp = tmp_dir / "macros_dump.cpp"
    probe_cpp.write_text(
        """
#if __has_include(<version>)
#include <version>
#endif
#if __has_include(<expected>)
#include <expected>
#endif
#if __has_include(<functional>)
#include <functional>
#endif
#if __has_include(<charconv>)
#include <charconv>
#endif
#if __has_include(<format>)
#include <format>
#endif
#if __has_include(<source_location>)
#include <source_location>
#endif
#if __has_include(<span>)
#include <span>
#endif
#if __has_include(<utility>)
#include <utility>
#endif
#if __has_include(<memory>)
#include <memory>
#endif
#if __has_include(<new>)
#include <new>
#endif
""",
        encoding="utf-8",
    )
    rc, out, err, _ = run_proc(
        [str(tc.gxx), *tc.base_flags, "-E", "-dM", str(probe_cpp)],
        cwd=tc.build_dir,
        env=env,
        timeout=30,
    )
    if rc != 0:
        raise RuntimeError(f"GCC macro dump failed on {tc.target}: {err}")

    macros: dict[str, str] = {}
    for line in out.splitlines():
        if line.startswith("#define "):
            parts = line[len("#define ") :].split(None, 1)
            name = parts[0]
            val = parts[1].strip() if len(parts) > 1 else ""
            if name.startswith("__cpp_") or name == "__cplusplus":
                macros[name] = val

    headers_to_check = [
        "version",
        "expected",
        "functional",
        "charconv",
        "format",
        "source_location",
        "span",
        "inplace_vector",
        "debugging",
        "scope",
        "print",
        "execution",
        "flat_map",
        "mdspan",
    ]
    has_inc_src = []
    for h in headers_to_check:
        has_inc_src.append(
            f"#if __has_include(<{h}>)\nconst int has_{h} = 1;\n#else\nconst int has_{h} = 0;\n#endif"
        )
    inc_cpp = tmp_dir / "has_inc.cpp"
    inc_cpp.write_text("\n".join(has_inc_src) + "\n", encoding="utf-8")
    rc2, out2, err2, _ = run_proc(
        [str(tc.gxx), *tc.base_flags, "-E", "-P", str(inc_cpp)],
        cwd=tc.build_dir,
        env=env,
        timeout=30,
    )
    if rc2 != 0:
        raise RuntimeError(f"GCC __has_include dump failed: {err2}")
    has_include: dict[str, bool] = {}
    for h in headers_to_check:
        m = re.search(rf"const int has_{h} = ([01]);", out2)
        has_include[h] = bool(m and m.group(1) == "1")

    return {"macros": macros, "has_include": has_include}


# ==============================================================================
# SUITE 1: C++26 Core Language Matrix & Stdlib Feature Probes
# ==============================================================================

SUITE1_PROBES: list[dict[str, Any]] = [
    {
        "id": "p2662_pack_indexing_pos",
        "title": "Pack indexing (`P2662`: `Ts...[0]`, `args...[1]`)",
        "expect_gcc_pass": True,
        "expect_clangd_pass": True,
        "code": """\
#include <type_traits>

template <typename... Ts>
using FirstType = Ts...[0];

template <typename... Ts>
using LastType = Ts...[sizeof...(Ts) - 1];

template <typename... Ts>
constexpr auto pick_second(Ts&&... args) noexcept {
    return args...[1];
}

static_assert(std::is_same_v<FirstType<int, double, char>, int>);
static_assert(std::is_same_v<LastType<int, double, char>, char>);
static_assert(pick_second(10, 42, 99) == 42);
static_assert(__cpp_pack_indexing >= 202311L);

int suite1_pack_indexing() noexcept {
    return pick_second(1, 2, 3);
}
""",
    },
    {
        "id": "p2573_delete_reason_pos",
        "title": "`= delete(\"reason\")` (`P2573`) positive declaration",
        "expect_gcc_pass": True,
        "expect_clangd_pass": True,
        "code": """\
struct SafeOnly {
    SafeOnly() = default;
    SafeOnly(const SafeOnly&) = delete("Copy prohibited; move SafeOnly handles instead");
};

void legacy_unsafe_api() = delete("Use SafeApi::create() instead");

static_assert(__cpp_deleted_function >= 202403L);

int suite1_delete_decl_ok() noexcept {
    SafeOnly obj;
    (void)obj;
    return 0;
}
""",
    },
    {
        "id": "p2573_delete_reason_neg",
        "title": "`= delete(\"reason\")` (`P2573`) negative call diagnostic",
        "expect_gcc_pass": False,
        "expect_clangd_pass": False,
        "must_contain": "Use SafeApi::create() instead",
        "code": """\
void legacy_unsafe_api() = delete("Use SafeApi::create() instead");

int suite1_delete_call_neg() noexcept {
    legacy_unsafe_api();
    return 0;
}
""",
    },
    {
        "id": "p0847_deducing_this_pos",
        "title": "Deducing `this` (`P0847`: forwarding + CRTP replacement + recursive lambda)",
        "expect_gcc_pass": True,
        "expect_clangd_pass": True,
        "code": """\
#include <type_traits>
#include <utility>

struct StrongBox {
    int value{0};

    template <typename Self>
    constexpr auto&& get(this Self&& self) noexcept {
        return std::forward_like<Self>(self.value);
    }
};

struct ChainBase {
    template <typename Self>
    constexpr Self&& set_x(this Self&& self, int v) noexcept {
        self.x = v;
        return std::forward<Self>(self);
    }
};

struct DerivedBox : ChainBase {
    int x{0};
};

consteval int test_deducing_this() noexcept {
    StrongBox box{7};
    const StrongBox& cref = box;
    static_assert(std::is_same_v<decltype(box.get()), int&>);
    static_assert(std::is_same_v<decltype(cref.get()), const int&>);
    static_assert(std::is_same_v<decltype(StrongBox{1}.get()), int&&>);

    const DerivedBox d = DerivedBox{}.set_x(21);
    auto fact = [](this auto&& self, int n) constexpr noexcept -> int {
        return n <= 1 ? 1 : n * self(n - 1);
    };
    return d.x + fact(4);
}

static_assert(__cpp_explicit_this_parameter >= 202110L);
static_assert(test_deducing_this() == 45);
""",
    },
    {
        "id": "p2169_placeholder_pos",
        "title": "Placeholder `_` (`P2169`: multiple `_` locals, structured bindings, init-captures)",
        "expect_gcc_pass": True,
        "expect_clangd_pass": True,
        "code": """\
struct Pair {
    int first;
    int second;
};

consteval int test_placeholders() noexcept {
    auto _ = 11;
    auto _ = 22;
    auto [x, _] = Pair{30, 99};
    auto [_, y] = Pair{88, 12};
    return x + y;
}

static_assert(__cpp_placeholder_variables >= 202306L);
static_assert(test_placeholders() == 42);

int suite1_placeholder_runtime() noexcept {
    int _ = 1;
    int _ = 2;
    auto fn = [_ = 3, _ = 4]() noexcept -> int { return 7; };
    return fn();
}
""",
    },
    {
        "id": "p2169_placeholder_ambig_neg",
        "title": "Placeholder `_` (`P2169`): capturing ambiguous outer `_` rejected",
        "expect_gcc_pass": False,
        "expect_clangd_pass": False,
        "code": """\
int suite1_placeholder_ambig() noexcept {
    int _ = 1;
    int _ = 2;
    auto fn = [_]() noexcept -> int { return 7; };
    return fn();
}
""",
    },
    {
        "id": "p2738_constexpr_void_ptr_pos",
        "title": "`constexpr` `void*` cast (`P2738`)",
        "expect_gcc_pass": True,
        "expect_clangd_pass": True,
        "code": """\
consteval int test_constexpr_void_ptr() noexcept {
    int value = 42;
    void* raw = &value;
    int* typed = static_cast<int*>(raw);
    *typed += 8;
    return value;
}

static_assert(test_constexpr_void_ptr() == 50);
""",
    },
    {
        "id": "p2747_constexpr_placement_new_pos",
        "title": "`constexpr` placement `new` (`P2747`: union/typed storage)",
        "expect_gcc_pass": True,
        "expect_clangd_pass": True,
        "code": """\
#include <new>

struct NonTrivial {
    int v;
    constexpr explicit NonTrivial(int x) noexcept : v(x + 1) {}
    constexpr ~NonTrivial() { v = 0; }
};

consteval int test_constexpr_placement_new() noexcept {
    union Storage {
        unsigned char dummy;
        NonTrivial obj;
        constexpr Storage() noexcept : dummy(0) {}
        constexpr ~Storage() {}
    } s;
    NonTrivial* ptr = ::new (static_cast<void*>(&s.obj)) NonTrivial(41);
    const int out = ptr->v;
    ptr->~NonTrivial();
    return out;
}

static_assert(test_constexpr_placement_new() == 42);
""",
    },
    {
        "id": "p2747_placement_new_bytebuf_probe",
        "title": "`constexpr` placement `new` into `unsigned char[]` buffer (negative boundary)",
        "expect_gcc_pass": False,
        "expect_clangd_pass": False,
        "code": """\
#include <new>

struct Item {
    int v;
    constexpr explicit Item(int x) noexcept : v(x) {}
};

consteval int test_raw_buf() noexcept {
    alignas(Item) unsigned char buf[sizeof(Item)]{};
    Item* ptr = ::new (static_cast<void*>(buf)) Item(7);
    return ptr->v;
}

static_assert(test_raw_buf() == 7);
""",
    },
    {
        "id": "p0963_structured_binding_condition_pos",
        "title": "Structured bindings in conditions (`P0963`: `if (auto [a, b] = ...)`)",
        "expect_gcc_pass": True,
        "expect_clangd_pass": True,
        "code": """\
struct CondResult {
    int a;
    int b;
    constexpr explicit operator bool() const noexcept { return a > 0; }
};

constexpr int test_cond_sb(bool ok) noexcept {
    CondResult src = ok ? CondResult{10, 32} : CondResult{0, 5};
    if (auto [x, y] = src) {
        return x + y;
    }
    return -1;
}

static_assert(test_cond_sb(true) == 42);
static_assert(test_cond_sb(false) == -1);
""",
    },
    {
        "id": "desig_out_of_order_neg",
        "title": "Designated initializer: out-of-declaration-order (negative probe, no `-Wpedantic`)",
        "expect_gcc_pass": False,
        "expect_clangd_pass": False,
        "code": """\
struct Cfg {
    int a = 1;
    int b = 2;
};

Cfg make_bad_order() noexcept {
    return Cfg{.b = 20, .a = 10};
}
""",
    },
    {
        "id": "desig_nested_neg",
        "title": "Designated initializer: nested designator `.in.x` (negative probe)",
        "expect_gcc_pass": False,
        "expect_clangd_pass": False,
        "code": """\
struct Inner {
    int x = 0;
};
struct Outer {
    Inner in{};
};

Outer make_nested() noexcept {
    return Outer{.in.x = 5};
}
""",
    },
    {
        "id": "desig_mixed_neg",
        "title": "Designated initializer: mixed positional & designated (negative probe)",
        "expect_gcc_pass": False,
        "expect_clangd_pass": False,
        "code": """\
struct Cfg {
    int a = 1;
    int b = 2;
};

Cfg make_mixed() noexcept {
    return Cfg{10, .b = 20};
}
""",
    },
    {
        "id": "desig_array_neg",
        "title": "Designated initializer: array index `[2] = 7` (negative probe)",
        "expect_gcc_pass": False,
        "expect_clangd_pass": False,
        "code": """\
int make_arr_desig() noexcept {
    int arr[4] = {[2] = 7};
    return arr[2];
}
""",
    },
    {
        "id": "stdlib_headers_and_symbols_pos",
        "title": "Stdlib available headers (`<expected>`, `move_only_function`, `<charconv>`, `<format>`, `<source_location>`, `<span>`)",
        "expect_gcc_pass": True,
        "expect_clangd_pass": True,
        "code": """\
#include <charconv>
#include <expected>
#include <format>
#include <functional>
#include <source_location>
#include <span>

#if __has_include(<inplace_vector>) || __has_include(<debugging>)
#error "Unexpected C++26 header present"
#endif

static_assert(__cpp_lib_expected >= 202211L);
static_assert(__cpp_lib_move_only_function >= 202110L);
static_assert(__cpp_lib_to_chars >= 201611L);
static_assert(__cpp_lib_format >= 202110L);
static_assert(__cpp_lib_source_location >= 201907L);
static_assert(__cpp_lib_span >= 202002L);
#ifdef __cpp_lib_function_ref
#error "Unexpected __cpp_lib_function_ref defined"
#endif

int exercise_available_stdlib(std::span<const char> buf) noexcept {
    std::expected<int, int> ok{42};
    auto doubled = ok.transform([](int v) noexcept { return v * 2; });
    std::move_only_function<int(int) noexcept> fn = [d = *doubled](int x) noexcept { return d + x; };
    int parsed = 0;
    (void)std::from_chars(buf.data(), buf.data() + buf.size(), parsed);
    char out[32]{};
    auto fr = std::format_to_n(out, sizeof(out), "{}", parsed);
    auto loc = std::source_location::current();
    return fn(static_cast<int>(fr.size) + static_cast<int>(loc.line()));
}
""",
    },
]


def run_suite1(
    toolchains: dict[str, TargetToolchain],
    clangd_cc_dir: Path,
    tmp_root: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== SUITE 1: C++26 Core Language Matrix & Stdlib Header Probe ===", flush=True)
    s1_dir = tmp_root / "suite1"
    s1_dir.mkdir(parents=True, exist_ok=True)

    macro_info_by_target: dict[str, Any] = {}
    for t in TARGETS:
        macro_info_by_target[t] = extract_gcc_macros(toolchains[t], s1_dir, env)

    gcc_macros = macro_info_by_target["esp32"]["macros"]
    gcc_has_inc = macro_info_by_target["esp32"]["has_include"]

    interesting_macros = [
        "__cplusplus",
        "__cpp_pack_indexing",
        "__cpp_deleted_function",
        "__cpp_explicit_this_parameter",
        "__cpp_placeholder_variables",
        "__cpp_constexpr",
        "__cpp_structured_bindings",
        "__cpp_concepts",
        "__cpp_lib_expected",
        "__cpp_lib_move_only_function",
        "__cpp_lib_function_ref",
        "__cpp_lib_to_chars",
        "__cpp_lib_constexpr_charconv",
        "__cpp_lib_format",
        "__cpp_lib_source_location",
        "__cpp_lib_span",
        "__cpp_lib_span_initializer_list",
        "__cpp_lib_forward_like",
        "__cpp_lib_unreachable",
        "__cpp_lib_inplace_vector",
        "__cpp_lib_debugging",
    ]

    # Check every macro individually against esp-clangd 21.1.3 (and check __has_include parity)
    clangd_macro_status: dict[str, Any] = {}
    headers_to_check = list(gcc_has_inc.keys())
    inc_cmp_lines: list[str] = []
    for h in headers_to_check:
        if gcc_has_inc[h]:
            inc_cmp_lines.append(f"#if !__has_include(<{h}>)\n#error CLANGD_MISSING_HDR_{h}\n#endif")
        else:
            inc_cmp_lines.append(f"#if __has_include(<{h}>)\n#error CLANGD_EXTRA_HDR_{h}\n#endif")
    inc_cmp_cpp = s1_dir / "clangd_hdr_sync.cpp"
    inc_cmp_cpp.write_text("\n".join(inc_cmp_lines) + "\nint ok_hdrs = 1;\n", encoding="utf-8")
    clangd_hdr_sync = run_clangd_check(clangd_cc_dir, inc_cmp_cpp, toolchains["esp32"].clangd_flags, env)

    for mname in interesting_macros:
        single_cpp = s1_dir / f"m_{mname}.cpp"
        if mname in gcc_macros:
            body = (
                "#include <version>\n#include <expected>\n#include <functional>\n"
                "#include <charconv>\n#include <format>\n#include <source_location>\n"
                "#include <span>\n#include <utility>\n"
                f"#ifndef {mname}\n#error CLANGD_MISSING_{mname}\n#else\n"
                f"static_assert({mname} == {gcc_macros[mname]});\n#endif\n"
            )
        else:
            body = (
                "#include <version>\n#include <functional>\n"
                f"#ifdef {mname}\nstatic_assert({mname} == -1);\n#endif\nint m_ok = 1;\n"
            )
        single_cpp.write_text(body, encoding="utf-8")
        r = run_clangd_check(clangd_cc_dir, single_cpp, toolchains["esp32"].clangd_flags, env)
        clangd_macro_status[mname] = {
            "gcc_val": gcc_macros.get(mname),
            "clangd_matches_gcc": r["passed"],
            "clangd_errors": r["errors"],
        }
        if not r["passed"]:
            print(f"  [MACRO DIFF] {mname}: GCC={gcc_macros.get(mname)} vs clangd={r['errors']}", flush=True)

    probe_results: list[dict[str, Any]] = []
    for pdef in SUITE1_PROBES:
        cpp_path = s1_dir / f"{pdef['id']}.cpp"
        cpp_path.write_text(pdef["code"], encoding="utf-8")

        per_target: dict[str, Any] = {}
        for t in TARGETS:
            tc = toolchains[t]
            rc, out, err, dt_ms = run_proc(
                [str(tc.gxx), *tc.base_flags, "-fsyntax-only", str(cpp_path)],
                cwd=tc.build_dir,
                env=env,
                timeout=30,
            )
            per_target[t] = {
                "passed": rc == 0,
                "rc": rc,
                "dt_ms": round(dt_ms, 1),
                "stderr_head": (err or out).strip().splitlines()[:6],
                "stderr_full": (err or out).strip(),
            }

        clangd_res = run_clangd_check(clangd_cc_dir, cpp_path, toolchains["esp32"].clangd_flags, env)

        extra: dict[str, Any] = {}
        if "must_contain" in pdef:
            needle = pdef["must_contain"]
            extra["reason_in_gcc"] = all(needle in per_target[t]["stderr_full"] for t in TARGETS)
            extra["reason_in_clangd"] = any(needle in e for e in clangd_res["errors"])

        if pdef["id"] == "desig_out_of_order_neg":
            tc0 = toolchains["esp32"]
            flags_no_werror = [f for f in tc0.base_flags if f != "-Werror"]
            rc_nw, _, err_nw, _ = run_proc(
                [str(tc0.gxx), *flags_no_werror, "-fsyntax-only", str(cpp_path)],
                cwd=tc0.build_dir,
                env=env,
                timeout=30,
            )
            extra["gcc_without_werror_rc"] = rc_nw
            extra["gcc_without_werror_diag"] = err_nw.strip().splitlines()[:4]

        gcc_all_pass = all(per_target[t]["passed"] for t in TARGETS)
        gcc_all_fail = all(not per_target[t]["passed"] for t in TARGETS)
        agree = (gcc_all_pass and clangd_res["passed"]) or (gcc_all_fail and not clangd_res["passed"])

        entry = {
            "id": pdef["id"],
            "title": pdef["title"],
            "expect_gcc_pass": pdef["expect_gcc_pass"],
            "expect_clangd_pass": pdef["expect_clangd_pass"],
            "gcc": per_target,
            "clangd": clangd_res,
            "gcc_clangd_agree": agree,
            "extra": extra,
        }
        probe_results.append(entry)
        g_tag = "PASS" if gcc_all_pass else ("FAIL" if gcc_all_fail else "MIXED")
        c_tag = "PASS" if clangd_res["passed"] else "FAIL"
        print(f"  [{pdef['id']}] GCC(S0/S1)={g_tag} | clangd={c_tag} | agree={agree}", flush=True)

    return {
        "gcc_macros": {k: gcc_macros.get(k) for k in interesting_macros},
        "gcc_has_include": gcc_has_inc,
        "clangd_has_include_matches_gcc": clangd_hdr_sync["passed"],
        "clangd_has_include_errors": clangd_hdr_sync["errors"],
        "clangd_macro_status": clangd_macro_status,
        "probes": probe_results,
    }


# ==============================================================================
# SUITE 2: Stdlib -fno-exceptions -fno-rtti & Binary Size Audit
# ==============================================================================

def parse_nm_symbols(nm_exe: Path, obj_or_elf: Path, env: dict[str, str], extra_args: list[str] | None = None) -> list[str]:
    cmd = [str(nm_exe), *(extra_args or []), str(obj_or_elf)]
    rc, out, err, _ = run_proc(cmd, cwd=obj_or_elf.parent, env=env, timeout=30)
    if rc != 0:
        return [f"<nm error: {err.strip()}>"]
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def parse_size_sections(size_exe: Path, obj_path: Path, env: dict[str, str]) -> dict[str, Any]:
    rc, out, _, _ = run_proc([str(size_exe), "-A", str(obj_path)], cwd=obj_path.parent, env=env, timeout=30)
    sections: dict[str, int] = {}
    text_sum = 0
    rodata_sum = 0
    literal_sum = 0
    data_sum = 0
    bss_sum = 0
    if rc == 0:
        for ln in out.splitlines():
            m = re.match(r"^\s*(\S+)\s+(\d+)\s+\d+", ln)
            if not m:
                continue
            sec, sz = m.group(1), int(m.group(2))
            sections[sec] = sz
            if sec.startswith((".text", ".iram")):
                text_sum += sz
            elif sec.startswith(".literal"):
                literal_sum += sz
            elif sec.startswith(".rodata"):
                rodata_sum += sz
            elif sec.startswith(".data"):
                data_sum += sz
            elif sec.startswith(".bss"):
                bss_sum += sz
    rc_b, out_b, _, _ = run_proc([str(size_exe), str(obj_path)], cwd=obj_path.parent, env=env, timeout=30)
    berkeley = {}
    if rc_b == 0:
        lines = out_b.strip().splitlines()
        if len(lines) >= 2:
            cols = lines[1].split()
            if len(cols) >= 4:
                berkeley = {"text": int(cols[0]), "data": int(cols[1]), "bss": int(cols[2]), "dec": int(cols[3])}
    return {
        "berkeley": berkeley,
        "text_sum": text_sum,
        "literal_sum": literal_sum,
        "rodata_sum": rodata_sum,
        "data_sum": data_sum,
        "bss_sum": bss_sum,
        "sections": sections,
    }


LINK_STUBS_CPP = """\
extern "C" {
void _exit(int) { while (true) {} }
void* _sbrk(int) { return nullptr; }
int _write(int, const void*, int) { return -1; }
int _read(int, void*, int) { return 0; }
int _close(int) { return -1; }
int _lseek(int, int, int) { return 0; }
int _fstat(int, void*) { return -1; }
int _isatty(int) { return 0; }
int _kill(int, int) { return -1; }
int _getpid() { return 1; }
void abort() { while (true) {} }
void* malloc(unsigned int) { return nullptr; }
void free(void*) {}
void* realloc(void*, unsigned int) { return nullptr; }
}
"""


def compile_and_link_probe(
    tc: TargetToolchain,
    cpp_path: Path,
    obj_path: Path,
    elf_path: Path | None,
    env: dict[str, str],
) -> dict[str, Any]:
    rc_c, out_c, err_c, dt_c = run_proc(
        [str(tc.gxx), *tc.base_flags, "-c", str(cpp_path), "-o", str(obj_path)],
        cwd=tc.build_dir,
        env=env,
        timeout=45,
    )
    res: dict[str, Any] = {
        "compile_rc": rc_c,
        "compile_dt_ms": round(dt_c, 1),
        "compile_err": (err_c or out_c).strip(),
    }
    if rc_c != 0:
        return res

    res["obj_size"] = parse_size_sections(tc.size, obj_path, env)
    res["obj_nm_undef"] = parse_nm_symbols(tc.nm, obj_path, env, ["-u", "-C"])
    res["obj_nm_all"] = parse_nm_symbols(tc.nm, obj_path, env, ["-C"])

    if elf_path is not None:
        link_cmd = [
            str(tc.gxx),
            "-std=gnu++26",
            "-fno-exceptions",
            "-fno-rtti",
            "-Os",
            "-ffunction-sections",
            "-fdata-sections",
            "-mlongcalls",
            f"-specs={tc.specs_file}",
            "-Wl,--gc-sections",
            "-Wl,--defsym=__flash_size=0x400000",
            "-Wl,--defsym=__ram_size=0x80000",
            str(obj_path),
            "-o",
            str(elf_path),
        ]
        rc_l, out_l, err_l, dt_l = run_proc(link_cmd, cwd=tc.build_dir, env=env, timeout=45)
        res["link_rc"] = rc_l
        res["link_dt_ms"] = round(dt_l, 1)
        if rc_l == 0:
            res["elf_size"] = parse_size_sections(tc.size, elf_path, env)["berkeley"]
            res["elf_nm_top"] = parse_nm_symbols(tc.nm, elf_path, env, ["--size-sort", "-C"])[-20:]
        else:
            res["link_err"] = (err_l or out_l).strip()[-800:]

    return res


def extract_fn_disasm(objdump_exe: Path, obj_path: Path, fn_substr: str, env: dict[str, str]) -> str:
    _, out, _, _ = run_proc([str(objdump_exe), "-d", "-C", str(obj_path)], cwd=obj_path.parent, env=env)
    lines = out.splitlines()
    captured: list[str] = []
    in_sec = False
    for ln in lines:
        if ln.startswith("Disassembly of section .text.") and fn_substr in ln:
            in_sec = True
        elif in_sec and ln.startswith("Disassembly of section "):
            break
        if in_sec:
            captured.append(ln)
    return "\n".join(captured)


def run_suite2(
    toolchains: dict[str, TargetToolchain],
    clangd_cc_dir: Path,
    tmp_root: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== SUITE 2: Stdlib -fno-exceptions -fno-rtti & Binary Size Audit ===", flush=True)
    s2_dir = tmp_root / "suite2"
    s2_dir.mkdir(parents=True, exist_ok=True)

    # 2.1 std::expected monadic vs .value()
    exp_monadic_cpp = s2_dir / "expected_monadic_no_value.cpp"
    exp_monadic_cpp.write_text(
        LINK_STUBS_CPP
        + """
#include <expected>
#include <cstdint>

struct Error {
    std::int32_t code{0};
    constexpr bool operator==(const Error&) const noexcept = default;
};

[[gnu::noinline]] std::expected<int, Error> parse_num(int v) noexcept {
    if (v < 0) return std::unexpected(Error{-1});
    return v;
}

[[gnu::noinline]] int run_monadic(int v) noexcept {
    auto res = parse_num(v)
        .and_then([](int x) noexcept -> std::expected<int, Error> {
            if (x == 0) return std::unexpected(Error{-2});
            return x * 3;
        })
        .transform([](int x) noexcept { return x + 1; })
        .or_else([](Error e) noexcept -> std::expected<int, Error> {
            return e.code == -1 ? std::expected<int, Error>{0} : std::unexpected(e);
        })
        .transform_error([](Error e) noexcept { return Error{e.code * 10}; });
    if (res.has_value()) {
        return *res;
    }
    return res.error().code;
}

int main() { return run_monadic(5) + run_monadic(-1) + run_monadic(0); }
""",
        encoding="utf-8",
    )

    exp_value_cpp = s2_dir / "expected_with_value.cpp"
    exp_value_cpp.write_text(
        LINK_STUBS_CPP
        + """
#include <expected>
#include <cstdint>

struct Error {
    std::int32_t code{0};
};

[[gnu::noinline]] int call_value_unchecked(std::expected<int, Error> e) noexcept {
    return e.value();
}

int main() {
    std::expected<int, Error> bad = std::unexpected(Error{-5});
    return call_value_unchecked(bad);
}
""",
        encoding="utf-8",
    )

    expected_results: dict[str, Any] = {}
    for label, cpp in [("monadic_no_value", exp_monadic_cpp), ("with_value", exp_value_cpp)]:
        expected_results[label] = {}
        for t in TARGETS:
            tc = toolchains[t]
            obj = s2_dir / f"{label}_{t}.o"
            r = compile_and_link_probe(tc, cpp, obj, s2_dir / f"{label}_{t}.elf", env)
            bad_syms = [
                s
                for s in (r.get("obj_nm_all", []) + r.get("obj_nm_undef", []))
                if any(k in s for k in ("__cxa_", "_Unwind", "bad_expected_access", "throw", "abort"))
            ]
            r["exception_or_abort_syms"] = bad_syms
            if label == "with_value" and r["compile_rc"] == 0 and t == "esp32":
                r["fn_disasm"] = extract_fn_disasm(tc.objdump, obj, "call_value_unchecked", env)
                _, rel_out, _, _ = run_proc([str(tc.objdump), "-r", str(obj)], cwd=s2_dir, env=env)
                r["fn_relocs"] = [
                    ln for ln in rel_out.splitlines() if "call_value_unchecked" in ln or "abort" in ln
                ]
            expected_results[label][t] = r
        print(
            f"  [expected/{label}] esp32 rc={expected_results[label]['esp32']['compile_rc']} "
            f"link_rc={expected_results[label]['esp32'].get('link_rc')} "
            f"syms={expected_results[label]['esp32']['exception_or_abort_syms']}",
            flush=True,
        )

    # 2.2 std::move_only_function exact capture SBO threshold (0, 4, 8, 12, 16, 20, 24 bytes)
    mof_sizes = [0, 4, 8, 12, 16, 20, 24]
    mof_results: dict[str, Any] = {}
    for cap_bytes in mof_sizes:
        cap_def = (
            "struct Cap {};"
            if cap_bytes == 0
            else f"struct Cap {{ std::uint8_t bytes[{cap_bytes}]; }};"
        )
        capture_expr = "[]" if cap_bytes == 0 else "[c]"
        body_expr = "g_sink = x;" if cap_bytes == 0 else "g_sink = x + static_cast<int>(c.bytes[0]);"
        mof_cpp = s2_dir / f"mof_cap_{cap_bytes}.cpp"
        mof_cpp.write_text(
            f"""\
#include <cstdint>
#include <functional>

extern volatile int g_sink;
{cap_def}

static_assert(sizeof(std::move_only_function<void(int) noexcept>) == 20);
static_assert(alignof(std::move_only_function<void(int) noexcept>) == 4);

[[gnu::noinline]] void make_and_call(Cap c) noexcept {{
    {( "(void)c;" if cap_bytes == 0 else "" )}
    std::move_only_function<void(int) noexcept> fn = {capture_expr}(int x) noexcept {{
        {body_expr}
    }};
    fn(42);
}}
""",
            encoding="utf-8",
        )
        mof_results[str(cap_bytes)] = {}
        for t in TARGETS:
            tc = toolchains[t]
            r = compile_and_link_probe(tc, mof_cpp, s2_dir / f"mof_{cap_bytes}_{t}.o", None, env)
            undefs = r.get("obj_nm_undef", [])
            alloc_syms = [
                s
                for s in undefs
                if any(k in s for k in ("_Znw", "_Zdl", "operator new", "operator delete", "malloc", "free"))
            ]
            r["alloc_undefs"] = alloc_syms
            mof_results[str(cap_bytes)][t] = r
        print(
            f"  [move_only_function cap={cap_bytes:2d}B] esp32 .text={mof_results[str(cap_bytes)]['esp32']['obj_size']['text_sum']:3d}B "
            f"heap_syms={mof_results[str(cap_bytes)]['esp32']['alloc_undefs']}",
            flush=True,
        )

    # Indirect call overhead & sizeof: std::move_only_function (20B) vs custom 2-pointer FunctionRef (8B)
    call_mof_cpp = s2_dir / "call_mof.cpp"
    call_mof_cpp.write_text(
        """\
#include <functional>

using Mof = std::move_only_function<int(int) noexcept>;
static_assert(sizeof(Mof) == 20);
static_assert(alignof(Mof) == 4);

[[gnu::noinline]] int invoke_mof(Mof& f, int x) noexcept {
    return f(x);
}
""",
        encoding="utf-8",
    )
    call_ref_cpp = s2_dir / "call_ref.cpp"
    call_ref_cpp.write_text(
        """\
#include <memory>
#include <type_traits>
#include <utility>

template <typename Sig>
class FunctionRef;

template <typename R, typename... Args>
class FunctionRef<R(Args...) noexcept> {
public:
    template <typename F>
        requires (!std::is_same_v<std::remove_cvref_t<F>, FunctionRef>)
    constexpr FunctionRef(F&& f) noexcept
        : obj_(const_cast<void*>(static_cast<const void*>(std::addressof(f))))
        , thunk_([](void* p, Args... args) noexcept -> R {
            return (*static_cast<std::remove_reference_t<F>*>(p))(std::forward<Args>(args)...);
        }) {}

    constexpr R operator()(Args... args) const noexcept {
        return thunk_(obj_, std::forward<Args>(args)...);
    }

private:
    void* obj_;
    R (*thunk_)(void*, Args...) noexcept;
};

static_assert(sizeof(FunctionRef<int(int) noexcept>) == 8);
static_assert(alignof(FunctionRef<int(int) noexcept>) == 4);

[[gnu::noinline]] int invoke_ref(FunctionRef<int(int) noexcept> f, int x) noexcept {
    return f(x);
}
""",
        encoding="utf-8",
    )

    clangd_mof_check = run_clangd_check(clangd_cc_dir, call_mof_cpp, toolchains["esp32"].clangd_flags, env)
    clangd_ref_check = run_clangd_check(clangd_cc_dir, call_ref_cpp, toolchains["esp32"].clangd_flags, env)

    call_cmp: dict[str, Any] = {
        "clangd_mof_sizeof_ok": clangd_mof_check["passed"],
        "clangd_ref_sizeof_ok": clangd_ref_check["passed"],
        "clangd_mof_errors": clangd_mof_check["errors"],
        "clangd_ref_errors": clangd_ref_check["errors"],
    }
    for name, cpp, fn_name in [
        ("move_only_function", call_mof_cpp, "invoke_mof"),
        ("function_ref_8B", call_ref_cpp, "invoke_ref"),
    ]:
        call_cmp[name] = {}
        for t in TARGETS:
            tc = toolchains[t]
            obj = s2_dir / f"call_{name}_{t}.o"
            r = compile_and_link_probe(tc, cpp, obj, None, env)
            if r["compile_rc"] == 0 and t == "esp32":
                r["fn_disasm"] = extract_fn_disasm(tc.objdump, obj, fn_name, env)
            call_cmp[name][t] = r

    # 2.3 <charconv> vs <format> Binary Size Audit (volatile runtime inputs so GCC cannot constant-fold!)
    size_probes = [
        ("baseline_empty", "int main() { volatile int x = 0; return x; }\n"),
        (
            "charconv_int_from",
            """\
#include <charconv>
#include <cstdint>
volatile const char* volatile s1 = "-12345";
volatile const char* volatile s2 = "18446744073709551615";
volatile int n1 = 6;
volatile int n2 = 20;
int main() {
    const char* p1 = const_cast<const char*>(s1);
    const char* p2 = const_cast<const char*>(s2);
    std::int32_t a = 0;
    std::uint64_t b = 0;
    (void)std::from_chars(p1, p1 + n1, a);
    (void)std::from_chars(p2, p2 + n2, b);
    return static_cast<int>(a) + static_cast<int>(b & 0xFF);
}
""",
        ),
        (
            "charconv_int_to",
            """\
#include <charconv>
#include <cstdint>
volatile std::int32_t va = -12345;
volatile std::uint64_t vb = 9876543210ULL;
int main() {
    char buf[32]{};
    auto r1 = std::to_chars(buf, buf + 16, static_cast<std::int32_t>(va));
    auto r2 = std::to_chars(buf + 16, buf + 32, static_cast<std::uint64_t>(vb));
    return static_cast<int>((r1.ptr - buf) + (r2.ptr - buf));
}
""",
        ),
        (
            "charconv_float_from",
            """\
#include <charconv>
volatile const char* volatile s1 = "3.14159";
volatile const char* volatile s2 = "2.718281828";
volatile int n1 = 7;
volatile int n2 = 11;
int main() {
    const char* p1 = const_cast<const char*>(s1);
    const char* p2 = const_cast<const char*>(s2);
    float f = 0.0f;
    double d = 0.0;
    (void)std::from_chars(p1, p1 + n1, f);
    (void)std::from_chars(p2, p2 + n2, d);
    return static_cast<int>(f + d);
}
""",
        ),
        (
            "charconv_float_to",
            """\
#include <charconv>
volatile float vf = 3.14159f;
volatile double vd = 2.718281828;
int main() {
    char buf[64]{};
    auto r1 = std::to_chars(buf, buf + 32, static_cast<float>(vf));
    auto r2 = std::to_chars(buf + 32, buf + 64, static_cast<double>(vd));
    return static_cast<int>((r1.ptr - buf) + (r2.ptr - buf));
}
""",
        ),
        (
            "format_to_n_int",
            """\
#include <format>
volatile int vv = 42;
int main() {
    char buf[64]{};
    auto r = std::format_to_n(buf, sizeof(buf), "val={}", static_cast<int>(vv));
    return static_cast<int>(r.size);
}
""",
        ),
        (
            "format_to_n_int_sv",
            """\
#include <format>
#include <string_view>
volatile int vv = 42;
volatile const char* volatile vtag = "wifi";
int main() {
    char buf[192]{};
    std::string_view tag{const_cast<const char*>(vtag)};
    auto r = std::format_to_n(buf, sizeof(buf), "[{}] val={}", tag, static_cast<int>(vv));
    return static_cast<int>(r.size);
}
""",
        ),
    ]

    size_audit: dict[str, Any] = {}
    for pname, body in size_probes:
        cpp = s2_dir / f"sz_{pname}.cpp"
        cpp.write_text(LINK_STUBS_CPP + body, encoding="utf-8")
        size_audit[pname] = {}
        for t in TARGETS:
            tc = toolchains[t]
            r = compile_and_link_probe(tc, cpp, s2_dir / f"sz_{pname}_{t}.o", s2_dir / f"sz_{pname}_{t}.elf", env)
            size_audit[pname][t] = r
        e32 = size_audit[pname]["esp32"]
        print(
            f"  [size/{pname:20s}] .o text={e32['obj_size']['text_sum']:6d}B "
            f"rodata={e32['obj_size']['rodata_sum']:5d}B | "
            f"linked text={e32.get('elf_size', {}).get('text', -1):6d}B",
            flush=True,
        )

    # 2.4 [[no_unique_address]] zero-overhead proof
    nua_cpp = s2_dir / "unique_handle_nua.cpp"
    nua_cpp.write_text(
        """\
#include <type_traits>

struct EmptyTraits {
    using pointer = void*;
    static constexpr pointer invalid() noexcept { return nullptr; }
    static void close(pointer) noexcept {}
};

struct StatefulTraits {
    using pointer = void*;
    int tag{0};
    static constexpr pointer invalid() noexcept { return nullptr; }
    void close(pointer) noexcept {}
};

template <typename Traits>
class UniqueHandle {
public:
    using pointer = typename Traits::pointer;
    constexpr UniqueHandle() noexcept = default;
    constexpr explicit UniqueHandle(pointer p, Traits t = {}) noexcept : handle_(p), traits_(t) {}
    ~UniqueHandle() {
        if (handle_ != Traits::invalid()) {
            traits_.close(handle_);
        }
    }
private:
    pointer handle_{Traits::invalid()};
    [[no_unique_address]] Traits traits_{};
};

template <typename Traits>
class UniqueHandleNoAttr {
    typename Traits::pointer handle_{Traits::invalid()};
    Traits traits_{};
};

static_assert(sizeof(void*) == 4);
static_assert(sizeof(UniqueHandle<EmptyTraits>) == sizeof(void*));
static_assert(alignof(UniqueHandle<EmptyTraits>) == alignof(void*));
static_assert(sizeof(UniqueHandleNoAttr<EmptyTraits>) == 8);
static_assert(sizeof(UniqueHandle<StatefulTraits>) == 8);
static_assert(std::is_standard_layout_v<UniqueHandle<EmptyTraits>>);

int check_nua() noexcept {
    UniqueHandle<EmptyTraits> h;
    return sizeof(h);
}
""",
        encoding="utf-8",
    )
    nua_res: dict[str, Any] = {
        "gcc": {},
        "clangd": run_clangd_check(clangd_cc_dir, nua_cpp, toolchains["esp32"].clangd_flags, env),
    }
    for t in TARGETS:
        tc = toolchains[t]
        rc, _, err, dt = run_proc(
            [str(tc.gxx), *tc.base_flags, "-fsyntax-only", str(nua_cpp)],
            cwd=tc.build_dir,
            env=env,
        )
        nua_res["gcc"][t] = {"passed": rc == 0, "dt_ms": round(dt, 1), "err": err.strip()}
    print(
        f"  [no_unique_address] gcc_all={all(v['passed'] for v in nua_res['gcc'].values())} "
        f"clangd={nua_res['clangd']['passed']}",
        flush=True,
    )

    return {
        "expected": expected_results,
        "move_only_function_sbo": mof_results,
        "call_overhead": call_cmp,
        "charconv_vs_format_size": size_audit,
        "no_unique_address": nua_res,
    }


# ==============================================================================
# SUITE 3: IRAM / Flash-Cache Safety Disassembly Check
# ==============================================================================

def inspect_elf_or_obj_iram(objdump_exe: Path, bin_path: Path, env: dict[str, str]) -> dict[str, Any]:
    _, hdr_out, _, _ = run_proc([str(objdump_exe), "-h", str(bin_path)], cwd=bin_path.parent, env=env)
    _, sym_out, _, _ = run_proc([str(objdump_exe), "-t", "-C", str(bin_path)], cwd=bin_path.parent, env=env)
    _, rel_out, _, _ = run_proc([str(objdump_exe), "-r", str(bin_path)], cwd=bin_path.parent, env=env)
    _, dis_out, _, _ = run_proc([str(objdump_exe), "-d", "-C", str(bin_path)], cwd=bin_path.parent, env=env)

    iram_sections = re.findall(r"\s(\.iram1[^\s]*)\s+([0-9a-fA-F]+)", hdr_out)
    ztv_sections = [ln.strip() for ln in hdr_out.splitlines() if "_ZTV" in ln or "vtable" in ln.lower()]
    rodata_sections = [ln.strip() for ln in hdr_out.splitlines() if ".rodata" in ln]

    relocs_by_sec: dict[str, list[str]] = {}
    cur_sec = ""
    for ln in rel_out.splitlines():
        m = re.match(r"^RELOCATION RECORDS FOR \[([^\]]+)\]:", ln)
        if m:
            cur_sec = m.group(1)
            relocs_by_sec[cur_sec] = []
        elif cur_sec and ln.strip() and not ln.startswith("OFFSET"):
            relocs_by_sec[cur_sec].append(ln.strip())

    iram_rodata_relocs: list[str] = []
    for sec, rels in relocs_by_sec.items():
        if sec.startswith(".iram1"):
            for r in rels:
                if ".rodata" in r or "CSWTCH" in r:
                    iram_rodata_relocs.append(f"{sec}: {r}")

    iram_symbols = [ln.strip() for ln in sym_out.splitlines() if ".iram1" in ln]

    return {
        "iram_sections": iram_sections,
        "iram_symbols": iram_symbols,
        "rodata_sections": rodata_sections,
        "ztv_sections": ztv_sections,
        "iram_rodata_relocs": iram_rodata_relocs,
        "relocs_by_sec": relocs_by_sec,
        "hdr_out": hdr_out,
        "dis_out": dis_out,
    }


def run_suite3(
    toolchains: dict[str, TargetToolchain],
    clangd_cc_dir: Path,
    tmp_root: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    print("\n=== SUITE 3: IRAM / Flash-Cache Safety Disassembly Check ===", flush=True)
    s3_dir = tmp_root / "suite3"
    s3_dir.mkdir(parents=True, exist_ok=True)

    isr_hdr = s3_dir / "isr_probe.hpp"
    isr_hdr.write_text(
        """\
#pragma once

#include <cstdint>
#include <type_traits>
#include "esp_attr.h"

struct IsrYieldToken {
    bool yielded{false};
    IRAM_ATTR void request_yield() noexcept { yielded = true; }
};

struct IsrContext {
    IsrYieldToken* yield_token{nullptr};
};

namespace detail {

// Internal-linkage (static) free template avoids GCC COMDAT group eviction when
// multiple TUs instantiate IRAM_ATTR templates sharing one __COUNTER__ section.
template <typename Callable>
    requires (std::is_trivially_copyable_v<Callable> && !std::is_polymorphic_v<Callable>)
static IRAM_ATTR void isr_trampoline(void* ctx, IsrContext isr) noexcept {
    auto* fn = static_cast<Callable*>(ctx);
    (*fn)(isr);
}

// Uninstantiated static IRAM_ATTR template: verify zero -Wunused-function warnings.
template <int K>
[[gnu::noinline]] static IRAM_ATTR int uninstantiated_iram_tmpl(int x) noexcept {
    return x + K;
}

template <int K>
[[gnu::noinline]] static IRAM_ATTR int iram_static_tmpl_fn(int x) noexcept {
    volatile int k = K;
    return (x * k) + 1;
}

} // namespace detail

class IsrCallback {
public:
    using TrampolineFn = void (*)(void* ctx, IsrContext isr) noexcept;

    template <typename Callable>
        requires (std::is_trivially_copyable_v<Callable> && !std::is_polymorphic_v<Callable>)
    constexpr void bind(Callable& fn) noexcept {
        ctx_ = &fn;
        fn_ = &detail::isr_trampoline<Callable>;
    }

    IRAM_ATTR void invoke_from_isr(IsrContext isr) const noexcept {
        if (fn_) {
            fn_(ctx_, isr);
        }
    }

private:
    void* ctx_{nullptr};
    TrampolineFn fn_{nullptr};
};

[[gnu::noinline]] inline IRAM_ATTR int iram_inline_helper(int x) noexcept {
    return x ^ 0x55;
}
""",
        encoding="utf-8",
    )

    tu1_cpp = s3_dir / "isr_tu1.cpp"
    tu1_cpp.write_text(
        """\
#include "isr_probe.hpp"

struct CallableA {
    volatile std::uint32_t* reg;
    std::uint32_t mask;
    IRAM_ATTR void operator()(IsrContext isr) const noexcept {
        *reg = mask;
        if (isr.yield_token) {
            isr.yield_token->request_yield();
        }
    }
};

struct CallableB {
    std::uint32_t* counter;
    IRAM_ATTR void operator()(IsrContext) const noexcept {
        ++(*counter);
    }
};

IRAM_ATTR int trigger_tu1(volatile std::uint32_t* reg, std::uint32_t* cnt) noexcept {
    CallableA a{reg, 0x01};
    CallableB b{cnt};
    IsrCallback cb1;
    IsrCallback cb2;
    cb1.bind(a);
    cb2.bind(b);
    IsrYieldToken yt{};
    IsrContext ctx{&yt};
    cb1.invoke_from_isr(ctx);
    cb2.invoke_from_isr(ctx);
    return detail::iram_static_tmpl_fn<3>(iram_inline_helper(yt.yielded ? 10 : 0));
}
""",
        encoding="utf-8",
    )

    tu2_cpp = s3_dir / "isr_tu2.cpp"
    tu2_cpp.write_text(
        """\
#include "isr_probe.hpp"

struct CallableA {
    volatile std::uint32_t* reg;
    std::uint32_t mask;
    IRAM_ATTR void operator()(IsrContext isr) const noexcept {
        *reg = mask;
        if (isr.yield_token) {
            isr.yield_token->request_yield();
        }
    }
};

struct CallableC {
    volatile std::uint32_t* reg;
    IRAM_ATTR void operator()(IsrContext) const noexcept {
        *reg ^= 0xFFu;
    }
};

extern IRAM_ATTR int trigger_tu1(volatile std::uint32_t* reg, std::uint32_t* cnt) noexcept;

IRAM_ATTR int trigger_tu2(volatile std::uint32_t* reg) noexcept {
    CallableA a{reg, 0x02};
    CallableC c{reg};
    IsrCallback cb1;
    IsrCallback cb2;
    cb1.bind(a);
    cb2.bind(c);
    IsrYieldToken yt{};
    cb1.invoke_from_isr(IsrContext{&yt});
    cb2.invoke_from_isr(IsrContext{&yt});
    return detail::iram_static_tmpl_fn<3>(iram_inline_helper(5))
         + detail::iram_static_tmpl_fn<7>(static_cast<int>(*reg));
}

int main() {
    volatile std::uint32_t r = 0;
    std::uint32_t c = 0;
    return trigger_tu1(&r, &c) + trigger_tu2(&r);
}
""",
        encoding="utf-8",
    )

    isr_template_results: dict[str, Any] = {}
    for t in TARGETS:
        tc = toolchains[t]
        o1 = s3_dir / f"isr_tu1_{t}.o"
        o2 = s3_dir / f"isr_tu2_{t}.o"
        elf = s3_dir / f"isr_multi_{t}.elf"
        flags = [*tc.base_flags, f"-I{s3_dir}"]
        rc1, _, err1, _ = run_proc([str(tc.gxx), *flags, "-c", str(tu1_cpp), "-o", str(o1)], cwd=tc.build_dir, env=env)
        rc2, _, err2, _ = run_proc([str(tc.gxx), *flags, "-c", str(tu2_cpp), "-o", str(o2)], cwd=tc.build_dir, env=env)

        rc_link = -1
        link_err = ""
        if rc1 == 0 and rc2 == 0:
            rc_link, _, link_err, _ = run_proc(
                [
                    str(tc.gxx),
                    "-std=gnu++26",
                    "-fno-exceptions",
                    "-fno-rtti",
                    "-Os",
                    "-mlongcalls",
                    f"-specs={tc.specs_file}",
                    "-Wl,--gc-sections",
                    "-Wl,--defsym=__flash_size=0x400000",
                    "-Wl,--defsym=__ram_size=0x80000",
                    str(o1),
                    str(o2),
                    "-o",
                    str(elf),
                ],
                cwd=tc.build_dir,
                env=env,
            )

        insp1 = inspect_elf_or_obj_iram(tc.objdump, o1, env) if rc1 == 0 else {}
        insp2 = inspect_elf_or_obj_iram(tc.objdump, o2, env) if rc2 == 0 else {}
        insp_elf = inspect_elf_or_obj_iram(tc.objdump, elf, env) if rc_link == 0 else {}

        # Verify ALL distinct instantiations survived link (CallableA, CallableB, CallableC, tmpl<3>, tmpl<7>)
        elf_sym_text = "\n".join(insp_elf.get("iram_symbols", []))
        all_survived = all(
            needle in elf_sym_text
            for needle in ("CallableA", "CallableB", "CallableC", "iram_static_tmpl_fn<3>", "iram_static_tmpl_fn<7>", "iram_inline_helper")
        )

        isr_template_results[t] = {
            "tu1_rc": rc1,
            "tu2_rc": rc2,
            "link_rc": rc_link,
            "all_instantiations_survived_link": all_survived,
            "tu1_err": err1.strip(),
            "tu2_err": err2.strip(),
            "link_err": link_err.strip(),
            "tu1_iram_sections": insp1.get("iram_sections", []),
            "tu1_iram_symbols": insp1.get("iram_symbols", []),
            "tu1_ztv_sections": insp1.get("ztv_sections", []),
            "tu1_iram_rodata_relocs": insp1.get("iram_rodata_relocs", []),
            "tu2_iram_sections": insp2.get("iram_sections", []),
            "tu2_iram_symbols": insp2.get("iram_symbols", []),
            "elf_iram_sections": insp_elf.get("iram_sections", []),
            "elf_iram_symbols": insp_elf.get("iram_symbols", []),
            "elf_ztv_sections": insp_elf.get("ztv_sections", []),
            "tu1_disasm": insp1.get("dis_out", "") if t == "esp32" else "",
        }
        print(
            f"  [iram_template/{t}] tu1={rc1} tu2={rc2} link={rc_link} all_survived={all_survived} "
            f"ztv={len(insp1.get('ztv_sections', []))} rodata_relocs={len(insp1.get('iram_rodata_relocs', []))}",
            flush=True,
        )

    # Probe 3a-hazard: Prove external-linkage IRAM_ATTR template COMDAT eviction bug across TUs
    comdat_hdr = s3_dir / "iram_comdat_hdr.hpp"
    comdat_hdr.write_text(
        """\
#pragma once
#include "esp_attr.h"
template <int K>
[[gnu::noinline]] IRAM_ATTR int ext_iram_tmpl(int x) noexcept {
    volatile int k = K;
    return (x * k) + 1;
}
""",
        encoding="utf-8",
    )
    comdat_a = s3_dir / "comdat_a.cpp"
    comdat_a.write_text(
        '#include "iram_comdat_hdr.hpp"\nIRAM_ATTR int ca(volatile int* p) noexcept { return ext_iram_tmpl<3>(*p); }\n',
        encoding="utf-8",
    )
    comdat_b = s3_dir / "comdat_b.cpp"
    comdat_b.write_text(
        '#include "iram_comdat_hdr.hpp"\n'
        "extern IRAM_ATTR int ca(volatile int* p) noexcept;\n"
        "IRAM_ATTR int cb(volatile int* p) noexcept { return ext_iram_tmpl<3>(*p) + ext_iram_tmpl<7>(*p); }\n"
        "int main() { volatile int v = 2; return ca(&v) + cb(&v); }\n",
        encoding="utf-8",
    )
    tc0 = toolchains["esp32"]
    ca_o = s3_dir / "comdat_a.o"
    cb_o = s3_dir / "comdat_b.o"
    cab_elf = s3_dir / "comdat_ab.elf"
    run_proc([str(tc0.gxx), *tc0.base_flags, f"-I{s3_dir}", "-c", str(comdat_a), "-o", str(ca_o)], cwd=tc0.build_dir, env=env)
    run_proc([str(tc0.gxx), *tc0.base_flags, f"-I{s3_dir}", "-c", str(comdat_b), "-o", str(cb_o)], cwd=tc0.build_dir, env=env)
    rc_cab, _, _, _ = run_proc(
        [
            str(tc0.gxx),
            "-std=gnu++26",
            "-fno-exceptions",
            "-fno-rtti",
            "-Os",
            "-mlongcalls",
            f"-specs={tc0.specs_file}",
            "-Wl,--gc-sections",
            "-Wl,--defsym=__flash_size=0x400000",
            "-Wl,--defsym=__ram_size=0x80000",
            str(ca_o),
            str(cb_o),
            "-o",
            str(cab_elf),
        ],
        cwd=tc0.build_dir,
        env=env,
    )
    insp_cab = inspect_elf_or_obj_iram(tc0.objdump, cab_elf, env) if rc_cab == 0 else {}
    cab_syms = "\n".join(insp_cab.get("iram_symbols", []))
    ext7_evicted = ("ext_iram_tmpl<3>" in cab_syms) and ("ext_iram_tmpl<7>" not in cab_syms)
    print(f"  [iram_comdat_hazard/esp32] link_rc={rc_cab} ext_iram_tmpl<7>_evicted={ext7_evicted}", flush=True)

    clangd_tu1 = run_clangd_check(clangd_cc_dir, tu1_cpp, [*toolchains["esp32"].clangd_flags, f"-I{s3_dir}"], env)

    sw_cpp = s3_dir / "iram_switch_probe.cpp"
    sw_cpp.write_text(
        """\
#include <cstdint>
#include "esp_attr.h"

[[gnu::noinline]] IRAM_ATTR std::uint32_t iram_dense_switch(std::uint32_t code) noexcept {
    switch (code) {
        case 0: return 0x101u;
        case 1: return 0x217u;
        case 2: return 0x349u;
        case 3: return 0x463u;
        case 4: return 0x587u;
        case 5: return 0x611u;
        case 6: return 0x733u;
        case 7: return 0x895u;
        case 8: return 0x919u;
        case 9: return 0xA21u;
        case 10: return 0xB45u;
        case 11: return 0xC67u;
        default: return 0xFFFFu;
    }
}

[[gnu::noinline]] IRAM_ATTR int iram_call_switch(int op, volatile int* p) noexcept {
    switch (op) {
        case 0: *p += 3; return 1;
        case 1: *p -= 5; return 2;
        case 2: *p *= 7; return 4;
        case 3: *p ^= 0xAA; return 8;
        case 4: *p |= 0x10; return 16;
        case 5: *p &= 0xFF; return 32;
        case 6: *p += 99; return 64;
        case 7: *p -= 42; return 128;
        default: *p = 0; return -1;
    }
}

[[gnu::noinline]] std::uint32_t flash_dense_switch(std::uint32_t code) noexcept {
    switch (code) {
        case 0: return 0x101u;
        case 1: return 0x217u;
        case 2: return 0x349u;
        case 3: return 0x463u;
        case 4: return 0x587u;
        case 5: return 0x611u;
        case 6: return 0x733u;
        case 7: return 0x895u;
        case 8: return 0x919u;
        case 9: return 0xA21u;
        case 10: return 0xB45u;
        case 11: return 0xC67u;
        default: return 0xFFFFu;
    }
}
""",
        encoding="utf-8",
    )

    switch_results: dict[str, Any] = {}
    for mode_name, use_guards in [("without_switch_guards", False), ("with_idf_switch_guards", True)]:
        switch_results[mode_name] = {}
        for t in TARGETS:
            tc = toolchains[t]
            obj = s3_dir / f"sw_{mode_name}_{t}.o"
            flags = tc.base_flags if use_guards else tc.no_switch_guard_flags
            rc, _, err, _ = run_proc([str(tc.gxx), *flags, "-c", str(sw_cpp), "-o", str(obj)], cwd=tc.build_dir, env=env)
            insp = inspect_elf_or_obj_iram(tc.objdump, obj, env) if rc == 0 else {}
            switch_results[mode_name][t] = {
                "rc": rc,
                "err": err.strip(),
                "iram_sections": insp.get("iram_sections", []),
                "rodata_sections": insp.get("rodata_sections", []),
                "iram_rodata_relocs": insp.get("iram_rodata_relocs", []),
                "relocs_by_sec": insp.get("relocs_by_sec", {}),
                "disasm": insp.get("dis_out", "") if t == "esp32" else "",
            }
        e32 = switch_results[mode_name]["esp32"]
        print(
            f"  [iram_switch/{mode_name}] esp32 rodata_secs={len(e32['rodata_sections'])} "
            f"iram_rodata_relocs={e32['iram_rodata_relocs']}",
            flush=True,
        )

    # Probe 3c: Section-type conflict check (data + code placed in same literal section name)
    conflict_cpp = s3_dir / "iram_section_conflict.cpp"
    conflict_cpp.write_text(
        """\
extern __attribute__((section(".iram1.same"))) const int kBadConst = 7;
__attribute__((section(".iram1.same"))) int bad_fn() noexcept { return kBadConst; }
""",
        encoding="utf-8",
    )
    tc0 = toolchains["esp32"]
    rc_conf, _, err_conf, _ = run_proc(
        [str(tc0.gxx), *tc0.base_flags, "-c", str(conflict_cpp), "-o", str(s3_dir / "conflict.o")],
        cwd=tc0.build_dir,
        env=env,
    )
    print(
        f"  [iram_section_conflict_neg] esp32 rc={rc_conf} msg={err_conf.strip().splitlines()[0] if err_conf else ''}",
        flush=True,
    )

    return {
        "isr_template": isr_template_results,
        "comdat_hazard": {
            "link_rc": rc_cab,
            "ext_iram_tmpl_7_evicted": ext7_evicted,
            "elf_iram_symbols": insp_cab.get("iram_symbols", []),
        },
        "clangd_isr_tu1": clangd_tu1,
        "switch_probe": switch_results,
        "section_conflict_neg": {"rc": rc_conf, "stderr": err_conf.strip()},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Xtensa GCC 15.2.0 C++26 & IRAM Empirical Probe")
    parser.add_argument("--json", type=Path, default=None, help="Optional path to write full JSON telemetry")
    args = parser.parse_args()

    sdkconfig_path = WORKSPACE_ROOT / "sdkconfig"
    root_cc_path = WORKSPACE_ROOT / "compile_commands.json"
    pre_sdk_sha = sha256_file(sdkconfig_path)
    pre_cc_sha = sha256_file(root_cc_path)

    env = build_idf_env()
    _, clangd_ver_out, _, _ = run_proc([str(CLANGD_EXE), "--version"], cwd=WORKSPACE_ROOT, env=env)
    clangd_ver = clangd_ver_out.strip()

    with tempfile.TemporaryDirectory(prefix="cpp_probe_") as tmpd_str:
        tmp_root = Path(tmpd_str)
        shutil.copy2(WORKSPACE_ROOT / ".clangd", tmp_root / ".clangd")
        clangd_cc_dir = tmp_root / "clangd_cc"
        clangd_cc_dir.mkdir(parents=True, exist_ok=True)

        toolchains = prepare_target_toolchains(tmp_root, env)
        suite1 = run_suite1(toolchains, clangd_cc_dir, tmp_root, env)
        suite2 = run_suite2(toolchains, clangd_cc_dir, tmp_root, env)
        suite3 = run_suite3(toolchains, clangd_cc_dir, tmp_root, env)

        payload = {
            "meta": {
                "clangd_version": clangd_ver,
                "targets": {t: {"tier": tc.tier, "version": tc.version_str} for t, tc in toolchains.items()},
                "strict_flags": STRICT_CXX_FLAGS,
            },
            "suite1": suite1,
            "suite2": suite2,
            "suite3": suite3,
        }

        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            print(f"\n[SAVED] JSON telemetry -> {args.json}", flush=True)

    post_sdk_sha = sha256_file(sdkconfig_path)
    post_cc_sha = sha256_file(root_cc_path)
    if pre_sdk_sha != post_sdk_sha or pre_cc_sha != post_cc_sha:
        print("ERROR: Workspace sdkconfig or compile_commands.json was mutated!", file=sys.stderr)
        return 1

    print(
        f"\n[CLEANLINESS PASS] sdkconfig SHA256={post_sdk_sha[:12]}... "
        f"compile_commands.json SHA256={post_cc_sha[:12]}... unchanged.",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
