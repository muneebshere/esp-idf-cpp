#!/usr/bin/env python3
"""
Phase 0 Stage C Pre-Step: Layer C Per-Header Inventory Extractor.

Reads docs/phase0/idf_v61_header_manifest.json, extracts 100% of LayerC_Pending_Gate
headers (518 expected) into 4 domain-isolated shard input JSONs under docs/phase0/shards/:
  - L1_input.json: NimBLE (bt/host/nimble + porting — 104 headers)
  - L2_input.json: LwIP (171) + http_parser (1) + openthread (110) — 282 headers
  - L3_input.json: mbedtls (93) + protobuf-c (1) — 94 headers
  - L4_input.json: fatfs (9) + pthread (1) + esp_libc (28) — 38 headers

Asserts: sum(len(L1..L4)) == len(LayerC_Pending_Gate) == 518 (0 missing, 0 duplicated).
Populates deterministic top declarations, ESP-IDF include consumers, motivating-firmware-project
consumers, and codebase-memory-mcp CLI cross-checks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

DEFAULT_IDF_PATH = Path(r"${IDF_PATH}")
DEFAULT_WIRELESS_REF_PATH = Path(r"${MOTIVATING_PROJECT_PATH}")
DEFAULT_HEADER_MANIFEST = Path(r"${WORKSPACE_ROOT}\docs\phase0\idf_v61_header_manifest.json")
DEFAULT_SHARDS_DIR = Path(r"${WORKSPACE_ROOT}\docs\phase0\shards")
CBM_EXE = Path(r"${USER_HOME}\AppData\Local\Programs\codebase-memory-mcp\codebase-memory-mcp.exe")

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]', re.M)


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


IGNORED_DECL_NAMES = {
    "void", "int", "char", "short", "long", "float", "double", "signed", "unsigned",
    "const", "volatile", "struct", "enum", "union", "typedef", "static", "inline", "extern",
    "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
    "intptr_t", "uintptr_t", "size_t", "ssize_t", "ptrdiff_t", "off_t", "bool",
    "esp_err_t", "BaseType_t", "UBaseType_t", "TickType_t",
    "MBEDTLS_PRIVATE", "MBEDTLS_DEPRECATED", "MBEDTLS_CHECK_RETURN",
    "MBEDTLS_DEPRECATED_STRING_CONSTANT", "MBEDTLS_DEPRECATED_NUMERIC_CONSTANT",
}


def extract_top_declarations(path: Path, limit: int = 8) -> list[str]:
    """Deterministically parse up to `limit` top-level C function/struct/typedef/enum names."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    clean = strip_c_comments(raw)
    # Remove preprocessor lines
    clean = re.sub(r"^[ \t]*#(?:[^\n\\]|\\(?:\r?\n|.))*", "", clean, flags=re.M)
    decls: list[str] = []
    seen: set[str] = set()

    def add(name: str) -> None:
        if not name or name in seen or name in IGNORED_DECL_NAMES:
            return
        seen.add(name)
        decls.append(name)

    # 1. Typedef struct/enum/union/scalar alias names and function-pointer typedefs
    for m in re.finditer(r"\btypedef\b(?:[^{};]|\{[^{}]*\})*?\(\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\([^;{}]*\)\s*;", clean):
        add(m.group(1))
        if len(decls) >= limit:
            return decls
    for m in re.finditer(r"\btypedef\b(?:[^{};]|\{[^{}]*\})*?\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*;", clean):
        add(m.group(1))
        if len(decls) >= limit:
            return decls

    # 2. Function prototypes (never match typedef lines or function-pointer '(*' forms, no newline in return type)
    for m in re.finditer(
        r"^[ \t]*(?!typedef\b|return\b|if\b|while\b|for\b|switch\b)(?:static[ \t]+inline[ \t]+|inline[ \t]+|extern[ \t]+)?[A-Za-z_][A-Za-z0-9_ \t\*]+?\b([A-Za-z_][A-Za-z0-9_]*)[ \t]*\([ \t]*(?!\*)[^;{}]*\)[ \t]*(?:;|__attribute__|\{)",
        clean,
        re.M,
    ):
        add(m.group(1))
        if len(decls) >= limit:
            return decls

    # 3. Named structs / enums without typedef
    for m in re.finditer(r"\b(?:struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", clean):
        add(m.group(1))
        if len(decls) >= limit:
            return decls

    # 4. Macro API names if header is macro-heavy
    if len(decls) < limit:
        for m in re.finditer(r"^\s*#\s*define\s+([A-Z][A-Z0-9_]{2,})\b", raw, re.M):
            nm = m.group(1)
            if not nm.endswith(("_H", "_H_", "_HPP", "_INCLUDED")):
                add(nm)
                if len(decls) >= limit:
                    return decls

    return decls[:limit]


def get_shard_and_subarea(header_path: str, component: str) -> tuple[str, str, bool]:
    """Return (shard_id, sub_area, is_internal_subdir)."""
    low = header_path.lower()

    if component == "bt":
        assert "nimble" in low, f"Unexpected non-nimble bt LayerC header: {header_path}"
        if "/nimble/host/services/" in low:
            return ("L1", "nimble_services", False)
        if "/nimble/host/include/" in low:
            return ("L1", "nimble_host", False)
        if "/nimble/host/mesh/" in low:
            return ("L1", "nimble_mesh", True)
        if "/nimble/host/store/" in low or "/nimble/host/util/" in low:
            return ("L1", "nimble_store_util", False)
        if "/porting/nimble/" in low or "/port/include/" in low or "/esp-hci/" in low or "/porting/npl/" in low:
            return ("L1", "nimble_port", "/priv" in low or "/sysinit/" in low)
        return ("L1", "nimble_core", False)

    if component == "lwip":
        if "/lwip/src/include/" in low:
            is_int = any(seg in low for seg in ("/priv/", "/arch/", "/prot/", "/posix/"))
            return ("L2", "lwip_upstream", is_int)
        return ("L2", "lwip_esp_apps", False)

    if component == "http_parser":
        return ("L2", "http_parser", False)

    if component == "openthread":
        if "/openthread/openthread/include/" in low:
            is_int = "/platform/" in low
            return ("L2", "openthread_upstream", is_int)
        return ("L2", "openthread_port", False)

    if component == "mbedtls":
        if "/mbedtls/mbedtls/include/" in low:
            return ("L3", "mbedtls_upstream", False)
        if "/tf-psa-crypto/include/" in low:
            return ("L3", "tf_psa_crypto", False)
        return ("L3", "mbedtls_port", "/psa_driver/" in low)

    if component == "protobuf-c":
        return ("L3", "protobuf_c", False)

    if component == "fatfs":
        return ("L4", "fatfs", "/diskio/" in low and not low.endswith("diskio_impl.h"))

    if component == "pthread":
        return ("L4", "pthread", False)

    if component == "esp_libc":
        return ("L4", "esp_libc", "/sys/" in low or "/machine/" in low)

    raise RuntimeError(f"Unexpected LayerC component: {component} ({header_path})")


def compute_include_keys(header_path: str) -> list[str]:
    """Compute realistic `#include "..."` suffix keys for exact consumer matching."""
    keys: set[str] = set()
    p = header_path
    prefixes = [
        "components/bt/host/nimble/nimble/nimble/host/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/ans/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/bas/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/cts/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/dis/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/gap/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/gatt/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/hid/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/hr/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/htp/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/ias/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/ipss/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/lls/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/prox/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/ras/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/sps/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/tps/include/",
        "components/bt/host/nimble/nimble/nimble/host/services/cte/include/",
        "components/bt/host/nimble/nimble/nimble/host/util/include/",
        "components/bt/host/nimble/nimble/nimble/host/store/ram/include/",
        "components/bt/host/nimble/nimble/nimble/host/store/config/include/",
        "components/bt/host/nimble/nimble/nimble/host/mesh/include/",
        "components/bt/host/nimble/nimble/nimble/include/",
        "components/bt/host/nimble/nimble/porting/nimble/include/",
        "components/bt/host/nimble/nimble/porting/npl/freertos/include/",
        "components/bt/host/nimble/nimble/porting/npl/esp-idf/include/",
        "components/bt/host/nimble/port/include/",
        "components/bt/host/nimble/esp-hci/include/",
        "components/lwip/lwip/src/include/",
        "components/lwip/include/apps/",
        "components/lwip/include/",
        "components/http_parser/",
        "components/openthread/openthread/include/",
        "components/openthread/include/",
        "components/mbedtls/mbedtls/include/",
        "components/mbedtls/mbedtls/tf-psa-crypto/include/",
        "components/mbedtls/port/include/",
        "components/mbedtls/esp_crt_bundle/include/",
        "components/mbedtls/port/psa_driver/include/",
        "components/mbedtls/port/psa_crypto_storage/include/",
        "components/protobuf-c/protobuf-c/",
        "components/fatfs/diskio/",
        "components/fatfs/src/",
        "components/fatfs/vfs/",
        "components/pthread/include/",
        "components/esp_libc/platform_include/",
    ]
    for pref in prefixes:
        if p.startswith(pref):
            keys.add(p[len(pref) :])
    # Also allow direct lwip/include/apps/... form if someone uses apps/esp_sntp.h
    if p.startswith("components/lwip/include/apps/"):
        keys.add("apps/" + p[len("components/lwip/include/apps/") :])
    if not keys:
        keys.add(Path(p).name)
    return sorted(keys, key=len, reverse=True)


def index_includes_in_tree(root: Path, subdirs: list[str], exclude_dirs: set[str]) -> dict[str, list[str]]:
    """Map include_key (e.g. 'psa/crypto.h') -> sorted list of relative file paths including it."""
    inc_map: dict[str, list[str]] = defaultdict(list)
    exts = {".c", ".cpp", ".h", ".hpp", ".cc"}
    for sd in subdirs:
        base = root / sd
        if not base.is_dir():
            continue
        for r, ds, fs in os.walk(base):
            ds[:] = [d for d in ds if d not in exclude_dirs]
            for f in fs:
                if Path(f).suffix.lower() in exts:
                    fp = Path(r, f)
                    rel = fp.relative_to(root).as_posix()
                    txt = fp.read_text(encoding="utf-8", errors="replace")
                    for m in INCLUDE_RE.finditer(txt):
                        inc_map[m.group(1)].append(rel)
    for k in inc_map:
        inc_map[k] = sorted(set(inc_map[k]))
    return inc_map


def scan_wireless_ref_symbols(wireless_root: Path) -> dict[str, str]:
    """Load source text of non-build C/C++ files in motivating-firmware-project."""
    texts: dict[str, str] = {}
    exts = {".c", ".cpp", ".h", ".hpp"}
    for sd in ("components", "main"):
        base = wireless_root / sd
        if not base.is_dir():
            continue
        for r, ds, fs in os.walk(base):
            ds[:] = [d for d in ds if d != "build"]
            for f in fs:
                if Path(f).suffix.lower() in exts:
                    fp = Path(r, f)
                    rel = fp.relative_to(wireless_root).as_posix()
                    texts[rel] = fp.read_text(encoding="utf-8", errors="replace")
    return texts


def run_cbm_search(project: str, pattern: str) -> dict[str, Any]:
    if not CBM_EXE.exists():
        return {"status": "unavailable"}
    req: dict[str, Any] = {
        "project": project,
        "pattern": pattern,
        "mode": "files",
        "limit": 20,
        "format": "json",
    }
    if project == "esp-idf-v61":
        req["path_filter"] = "components"
    with tempfile.TemporaryDirectory() as tmpd:
        af = Path(tmpd) / "args.json"
        af.write_text(json.dumps(req), encoding="utf-8")
        try:
            proc = subprocess.run(
                [str(CBM_EXE), "cli", "search_code", "--args-file", str(af)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "timeout_seconds": 90}
        out = proc.stdout or ""
        idx = out.find("{")
        if proc.returncode != 0 or idx == -1:
            return {"status": "error", "returncode": proc.returncode, "stderr": (proc.stderr or "")[:300]}
        return json.loads(out[idx:])


def build_openthread_s1_gating(idf_root: Path) -> dict[str, Any]:
    kconfig_ot = (idf_root / "components/openthread/Kconfig").read_text(encoding="utf-8", errors="replace").splitlines()
    kconfig_154 = (idf_root / "components/ieee802154/Kconfig").read_text(encoding="utf-8", errors="replace").splitlines()
    cm_ot = (idf_root / "components/openthread/CMakeLists.txt").read_text(encoding="utf-8", errors="replace").splitlines()

    soc_802154: dict[str, bool] = {}
    for t in ["esp32", "esp32s2", "esp32s3", "esp32c2", "esp32c3", "esp32c5", "esp32c6", "esp32c61", "esp32h2", "esp32h21", "esp32h4", "esp32p4", "esp32s31"]:
        txt = (idf_root / "components/soc" / t / "include/soc/soc_caps.h").read_text(encoding="utf-8", errors="replace")
        soc_802154[t] = bool(re.search(r"^\s*#define\s+SOC_IEEE802154_SUPPORTED\s+(?:1|\(1\))\b", txt, re.M))

    return {
        "verdict": "Out-of-S1 (ADR-010: native 802.15.4 Thread is S3+ only; S0/S1 lack SOC_IEEE802154_SUPPORTED)",
        "soc_ieee802154_supported_by_target": soc_802154,
        "s0_s1_native_802154_targets": [t for t in ("esp32", "esp32s2", "esp32s3") if soc_802154.get(t)],
        "s3_s4_native_802154_targets": [t for t, v in soc_802154.items() if v],
        "cmake_evidence": {
            "components/openthread/CMakeLists.txt:L7-11": "\n".join(cm_ot[6:11]),
            "components/openthread/CMakeLists.txt:L64-74": "\n".join(cm_ot[63:74]),
            "note": "Build only registers openthread sources when CONFIG_OPENTHREAD_ENABLED=y (default n) or CONFIG_OPENTHREAD_SPINEL_ONLY; FTD/MTD depend on PRIV_REQUIRES ieee802154. Prebuilt libopenthread_br.a exists for Border Router host over external Spinel UART RCP, but native Thread/802.15.4 is S3+.",
        },
        "kconfig_evidence": {
            "components/openthread/Kconfig:L3-5": "\n".join(kconfig_ot[2:5]),
            "components/openthread/Kconfig:L181-185": "\n".join(kconfig_ot[180:185]),
            "components/ieee802154/Kconfig:L1-6": "\n".join(kconfig_154[0:6]),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract 100% of Layer C headers into L1..L4 shard input JSONs.")
    parser.add_argument("--idf-path", type=Path, default=DEFAULT_IDF_PATH)
    parser.add_argument("--wireless-ref-path", type=Path, default=DEFAULT_WIRELESS_REF_PATH)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_HEADER_MANIFEST)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_SHARDS_DIR)
    parser.add_argument("--skip-cbm", action="store_true")
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    layer_c_headers = [h for h in manifest["headers"] if h["bucket"] == "LayerC_Pending_Gate"]
    assert len(layer_c_headers) == 518, f"Expected 518 LayerC headers, found {len(layer_c_headers)}"

    # Index #include consumers across ESP-IDF and motivating-firmware-project
    idf_inc_map = index_includes_in_tree(args.idf_path, ["components", "examples"], {"build", ".git", "managed_components"})
    wref_inc_map = index_includes_in_tree(args.wireless_ref_path, ["components", "main"], {"build", ".git", "managed_components"})
    wref_texts = scan_wireless_ref_symbols(args.wireless_ref_path)

    shards: dict[str, list[dict[str, Any]]] = {"L1": [], "L2": [], "L3": [], "L4": []}
    seen_paths: set[str] = set()

    for h in sorted(layer_c_headers, key=lambda x: x["path"]):
        hpath = h["path"]
        assert hpath not in seen_paths, f"Duplicate LayerC path: {hpath}"
        seen_paths.add(hpath)

        comp = h["component"]
        shard_id, sub_area, is_internal = get_shard_and_subarea(hpath, comp)
        include_keys = compute_include_keys(hpath)
        top_decls = extract_top_declarations(args.idf_path / hpath, limit=8)

        # Gather IDF #include consumers (excluding self-component unless test_apps)
        idf_files: set[str] = set()
        for k in include_keys:
            for f in idf_inc_map.get(k, ()):
                if f != hpath:
                    idf_files.add(f)

        # Group by top-level component or example dir for clean display
        idf_comp_counts: Counter[str] = Counter()
        for f in idf_files:
            parts = f.split("/")
            if parts[0] == "components" and len(parts) > 1:
                idf_comp_counts[f"comp:{parts[1]}"] += 1
            elif parts[0] == "examples":
                idf_comp_counts[f"ex:{'/'.join(parts[1:3])}"] += 1
            else:
                idf_comp_counts[parts[0]] += 1

        top_idf_consumers = [
            {"scope": sc, "file_count": cnt}
            for sc, cnt in sorted(idf_comp_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
        ]

        # Gather motivating-firmware-project consumers (both direct #include and symbol refs)
        wref_hits: set[str] = set()
        for k in include_keys:
            for f in wref_inc_map.get(k, ()):
                wref_hits.add(f)
        # Check symbol usage for non-generic declarations (>= 8 chars to avoid noise like `init`/`open`)
        sig_syms = [s for s in top_decls if len(s) >= 8 and ("_" in s or comp in s.lower() or s.startswith(("ble_", "os_", "psa_", "mbedtls_", "lwip_", "esp_", "pb_")))]
        if sig_syms:
            sym_pat = re.compile(r"\b(?:" + "|".join(re.escape(s) for s in sig_syms) + r")\b")
            for wfile, wtxt in wref_texts.items():
                if sym_pat.search(wtxt):
                    wref_hits.add(wfile)

        shards[shard_id].append({
            "header_path": hpath,
            "component": comp,
            "sub_area": sub_area,
            "loc": h["loc"],
            "in_doxyfile": h["in_doxyfile"],
            "is_internal_subdir": is_internal,
            "include_keys": include_keys,
            "top_declarations_sample": top_decls,
            "idf_include_consumers": top_idf_consumers,
            "idf_consumer_count": len(idf_files),
            "esp_wireless_ref_consumers": sorted(wref_hits),
        })

    # Assert exact parity invariant
    total_sharded = sum(len(v) for v in shards.values())
    assert total_sharded == len(layer_c_headers) == 518, f"Parity failed: {total_sharded} != {len(layer_c_headers)}"
    assert len(shards["L1"]) == 104, f"Expected L1=104, got {len(shards['L1'])}"
    assert len(shards["L2"]) == 282, f"Expected L2=282, got {len(shards['L2'])}"
    assert len(shards["L3"]) == 94, f"Expected L3=94, got {len(shards['L3'])}"
    assert len(shards["L4"]) == 38, f"Expected L4=38, got {len(shards['L4'])}"

    # Run targeted codebase-memory-mcp CLI cross-checks on sentinel Layer C headers
    cbm_probes = {}
    if not args.skip_cbm:
        for key, (proj, pat) in {
            "wref_psa_crypto": ("motivating-firmware-project", "psa/crypto.h"),
            "wref_mbedtls_zeroize": ("motivating-firmware-project", "mbedtls_platform_zeroize"),
            "wref_nimble_port": ("motivating-firmware-project", "nimble_port.h"),
            "wref_esp_pthread": ("motivating-firmware-project", "esp_pthread.h"),
            "wref_esp_vfs_fat": ("motivating-firmware-project", "esp_vfs_fat.h"),
            "idf_esp_crt_bundle": ("esp-idf-v61", "esp_crt_bundle.h"),
            "idf_esp_sntp": ("esp-idf-v61", "esp_sntp.h"),
            "idf_os_mbuf": ("esp-idf-v61", "os/os_mbuf.h"),
            "idf_protobuf_c": ("esp-idf-v61", "protobuf-c.h"),
        }.items():
            cbm_probes[key] = run_cbm_search(proj, pat)

    shard_descriptions = {
        "L1": "NimBLE Host, Services & ESP Porting (Target Chunk Hint: C17B)",
        "L2": "LwIP Upstream & ESP Apps + http_parser + OpenThread Out-of-S1 (Target Chunk Hint: C12 / C13)",
        "L3": "MbedTLS 4 + TF-PSA-Crypto + ESP Port / CRT Bundle / PSA Driver + protobuf-c (Target Chunk Hint: C10 / C13)",
        "L4": "FatFS + pthread + esp_libc (Target Chunk Hint: C09 / C02B / C18)",
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    for sid, items in shards.items():
        sub_counts = Counter(x["sub_area"] for x in items)
        wref_hit_hdrs = [x["header_path"] for x in items if x["esp_wireless_ref_consumers"]]
        meta: dict[str, Any] = {
            "shard_id": sid,
            "description": shard_descriptions[sid],
            "total_headers": len(items),
            "total_loc": sum(x["loc"] for x in items),
            "counts_by_sub_area": dict(sorted(sub_counts.items())),
            "headers_with_esp_wireless_ref_hits": len(wref_hit_hdrs),
            "esp_wireless_ref_hit_headers": wref_hit_hdrs,
            "codebase_memory_probes": {k: v for k, v in cbm_probes.items() if (
                (sid == "L1" and ("nimble" in k or "os_mbuf" in k))
                or (sid == "L2" and "esp_sntp" in k)
                or (sid == "L3" and any(x in k for x in ("psa", "mbedtls", "crt_bundle", "protobuf")))
                or (sid == "L4" and any(x in k for x in ("pthread", "vfs_fat")))
            )},
        }
        if sid == "L2":
            meta["openthread_s1_gating"] = build_openthread_s1_gating(args.idf_path)

        payload = {"metadata": meta, "headers": items}
        out_path = args.out_dir / f"{sid}_input.json"
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote {out_path}: {len(items)} headers, {meta['total_loc']} LOC, wref_hits={len(wref_hit_hdrs)}, sub_areas={dict(sorted(sub_counts.items()))}")

    print(f"Layer C Shard Extraction Invariant PASSED: L1({len(shards['L1'])}) + L2({len(shards['L2'])}) + L3({len(shards['L3'])}) + L4({len(shards['L4'])}) == {total_sharded} == 518")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
