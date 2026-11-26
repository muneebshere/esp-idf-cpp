#!/usr/bin/env python3
"""
Phase 0 Workstream 0.2: Deterministic ESP-IDF v6.1 Test Suite & TEST_CASE Manifest Builder.

Walks all components/*/test_apps/** (98 component suites expected), enumerates all
.c/.cpp test source files (709 expected) and pytest_*.py files (161 expected),
accurately parses Unity TEST_CASE(...) invocations (handling multi-line args,
concatenated string literals, whitespace, comments, and #define macro exclusions),
maps suites to C01-C18 / LayerC-Pending-Gate / Deferred-S2-S4 / Excluded-Internal-HAL-ROM,
and tags every suite and TEST_CASE with S0-compatible / S1-only / S2-S4-deferred /
non-S0-HW-crypto-excluded using pytest_*.py, .build-test-rules.yml, CMakeLists.txt,
idf_component.yml, SOC_*_SUPPORTED caps, and enclosing #if preprocessor guards.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

DEFAULT_IDF_PATH = Path(r"${IDF_PATH}")
DEFAULT_HEADER_MANIFEST = Path(r"${WORKSPACE_ROOT}\docs\phase0\idf_v61_header_manifest.json")
DEFAULT_OUT_PATH = Path(r"${WORKSPACE_ROOT}\docs\phase0\idf_v61_test_manifest.json")

ALL_TARGETS = [
    "esp32",
    "esp32s2",
    "esp32s3",
    "esp32c2",
    "esp32c3",
    "esp32c5",
    "esp32c6",
    "esp32c61",
    "esp32h2",
    "esp32h21",
    "esp32h4",
    "esp32p4",
    "esp32s31",
]
S0_TARGETS = {"esp32"}
S1_ONLY_TARGETS = {"esp32s2", "esp32s3"}
S1_TARGETS = S0_TARGETS | S1_ONLY_TARGETS
S2_S4_TARGETS = set(ALL_TARGETS) - S1_TARGETS

CHUNK_ORDER = [
    "C01", "C02A", "C02B", "C03", "C04", "C05", "C06", "C07", "C08", "C09",
    "C10", "C11", "C12", "C13", "C14", "C15", "C16", "C17A", "C17B", "C18",
]

COMP_TO_CHUNK_AND_BUCKET: dict[str, tuple[str, str | None]] = {
    # Active S1 chunks (C01-C18)
    "esp_common": ("Assigned_Active_S1", "C01"),
    "esp_system": ("Assigned_Active_S1", "C01"),
    "log": ("Assigned_Active_S1", "C01"),
    "efuse": ("Assigned_Active_S1", "C01"),
    "esp_app_format": ("Assigned_Active_S1", "C01"),
    "esp_bootloader_format": ("Assigned_Active_S1", "C01"),
    "esp_stdio": ("Assigned_Active_S1", "C01"),
    "console": ("Assigned_Active_S1", "C01"),
    "esp_usb_cdc_rom_console": ("Assigned_Active_S1", "C01"),
    "freertos": ("Assigned_Active_S1", "C02A"),
    "esp_event": ("Assigned_Active_S1", "C02B"),
    "esp_timer": ("Assigned_Active_S1", "C02B"),
    "esp_ringbuf": ("Assigned_Active_S1", "C02B"),
    "rt": ("Assigned_Active_S1", "C02B"),
    "heap": ("Assigned_Active_S1", "C03"),
    "esp_mm": ("Assigned_Active_S1", "C03"),
    "esp_psram": ("Assigned_Active_S1", "C03"),
    "esp_driver_dma": ("Assigned_Active_S1", "C03"),
    "esp_pm": ("Assigned_Active_S1", "C04"),
    "esp_hw_support": ("Assigned_Active_S1", "C04"),
    "ulp": ("Assigned_Active_S1", "C04"),
    "app_trace": ("Assigned_Active_S1", "C04"),
    "espcoredump": ("Assigned_Active_S1", "C04"),
    "perfmon": ("Assigned_Active_S1", "C04"),
    "esp_coex": ("Assigned_Active_S1", "C04"),
    "esp_driver_gpio": ("Assigned_Active_S1", "C05"),
    "esp_adc": ("Assigned_Active_S1", "C05"),
    "esp_driver_dac": ("Assigned_Active_S1", "C05"),
    "esp_driver_touch_sens": ("Assigned_Active_S1", "C05"),
    "esp_driver_tsens": ("Assigned_Active_S1", "C05"),
    "esp_driver_sdm": ("Assigned_Active_S1", "C05"),
    "esp_driver_uart": ("Assigned_Active_S1", "C06"),
    "esp_driver_i2c": ("Assigned_Active_S1", "C06"),
    "esp_driver_spi": ("Assigned_Active_S1", "C06"),
    "esp_driver_twai": ("Assigned_Active_S1", "C06"),
    "esp_driver_usb_serial_jtag": ("Assigned_Active_S1", "C06"),
    "esp_driver_gptimer": ("Assigned_Active_S1", "C07"),
    "esp_driver_ledc": ("Assigned_Active_S1", "C07"),
    "esp_driver_mcpwm": ("Assigned_Active_S1", "C07"),
    "esp_driver_pcnt": ("Assigned_Active_S1", "C07"),
    "esp_driver_rmt": ("Assigned_Active_S1", "C07"),
    "esp_driver_i2s": ("Assigned_Active_S1", "C08"),
    "esp_lcd": ("Assigned_Active_S1", "C08"),
    "spi_flash": ("Assigned_Active_S1", "C09"),
    "esp_partition": ("Assigned_Active_S1", "C09"),
    "esp_blockdev_util": ("Assigned_Active_S1", "C09"),
    "sdmmc": ("Assigned_Active_S1", "C09"),
    "esp_driver_sdmmc": ("Assigned_Active_S1", "C09"),
    "esp_driver_sdspi": ("Assigned_Active_S1", "C09"),
    "esp_driver_sdio": ("Assigned_Active_S1", "C09"),
    "nvs_flash": ("Assigned_Active_S1", "C09"),
    "wear_levelling": ("Assigned_Active_S1", "C09"),
    "vfs": ("Assigned_Active_S1", "C09"),
    "spiffs": ("Assigned_Active_S1", "C09"),
    "app_update": ("Assigned_Active_S1", "C09"),
    "esp_security": ("Assigned_Active_S1", "C10"),
    "esp-tls": ("Assigned_Active_S1", "C10"),
    "bootloader_support": ("Assigned_Active_S1", "C10"),
    "esp_wifi": ("Assigned_Active_S1", "C11"),
    "wpa_supplicant": ("Assigned_Active_S1", "C11"),
    "esp_phy": ("Assigned_Active_S1", "C11"),
    "esp_eth": ("Assigned_Active_S1", "C12"),
    "esp_netif": ("Assigned_Active_S1", "C12"),
    "esp_http_client": ("Assigned_Active_S1", "C13"),
    "esp_http_server": ("Assigned_Active_S1", "C13"),
    "esp_local_ctrl": ("Assigned_Active_S1", "C13"),
    "protocomm": ("Assigned_Active_S1", "C13"),
    "tcp_transport": ("Assigned_Active_S1", "C13"),
    "bt": ("Assigned_Active_S1", "C14"),
    "esp_hid": ("Assigned_Active_S1", "C16"),
    "cxx": ("Assigned_Active_S1", "C18"),
    "linux": ("Assigned_Active_S1", "C18"),
    "unity": ("Assigned_Active_S1", "C18"),
    "driver": ("Assigned_Active_S1", "C18"),
    # Layer C pending ADR-010 gate
    "mbedtls": ("LayerC_Pending_Gate", "C10"),
    "lwip": ("LayerC_Pending_Gate", "C12"),
    "fatfs": ("LayerC_Pending_Gate", "C09"),
    "pthread": ("LayerC_Pending_Gate", "C02B"),
    "esp_libc": ("LayerC_Pending_Gate", "C18"),
    # Deferred S2-S4
    "esp_driver_ana_cmpr": ("Deferred_S2_S4", None),
    "esp_driver_bitscrambler": ("Deferred_S2_S4", None),
    "esp_driver_cam": ("Deferred_S2_S4", None),
    "esp_driver_cordic": ("Deferred_S2_S4", None),
    "esp_driver_i3c": ("Deferred_S2_S4", None),
    "esp_driver_isp": ("Deferred_S2_S4", None),
    "esp_driver_jpeg": ("Deferred_S2_S4", None),
    "esp_driver_parlio": ("Deferred_S2_S4", None),
    "esp_driver_ppa": ("Deferred_S2_S4", None),
    "esp_tee": ("Deferred_S2_S4", None),
    # Excluded Internal HAL/ROM
    "hal": ("Excluded_Internal_HAL_ROM", None),
    "esp_rom": ("Excluded_Internal_HAL_ROM", None),
    "xtensa": ("Excluded_Internal_HAL_ROM", None),
    "esp_hal_i2c": ("Excluded_Internal_HAL_ROM", None),
    "esp_hal_regi2c": ("Excluded_Internal_HAL_ROM", None),
    "esp_hal_rtc_timer": ("Excluded_Internal_HAL_ROM", None),
    "esp_hal_security": ("Excluded_Internal_HAL_ROM", None),
    "esp_hal_systimer": ("Excluded_Internal_HAL_ROM", None),
    "esp_hal_wdt": ("Excluded_Internal_HAL_ROM", None),
}


def strip_c_comments_preserve_lines(text: str) -> str:
    """Strip // and /* */ comments while keeping string/char literals and newline count intact."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c2 = text[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c2 == '"':
                    i += 1
                    break
                i += 1
        elif ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                c2 = text[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                elif c2 == "'":
                    i += 1
                    break
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def remove_define_macros_preserve_lines(text: str) -> str:
    """Replace #define ... (including backslash-continued lines) with blank newlines."""
    return re.sub(
        r"^[ \t]*#[ \t]*define\b(?:[^\n\\]|\\(?:\r?\n|.))*",
        lambda m: "\n" * m.group(0).count("\n"),
        text,
        flags=re.M,
    )


def extract_balanced_args(text: str, open_paren_idx: int) -> tuple[str, int]:
    i = open_paren_idx + 1
    n = len(text)
    depth = 1
    while i < n and depth > 0:
        ch = text[i]
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
        elif ch == "'":
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == "'":
                    i += 1
                    break
                else:
                    i += 1
        elif ch == "(":
            depth += 1
            i += 1
        elif ch == ")":
            depth -= 1
            i += 1
        else:
            i += 1
    return text[open_paren_idx + 1 : i - 1], i


def split_top_level_args(arg_str: str) -> list[str]:
    args: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(arg_str)
    depth = 0
    while i < n:
        ch = arg_str[i]
        if ch == '"':
            cur.append(ch)
            i += 1
            while i < n:
                c2 = arg_str[i]
                cur.append(c2)
                if c2 == "\\" and i + 1 < n:
                    i += 1
                    cur.append(arg_str[i])
                elif c2 == '"':
                    i += 1
                    break
                i += 1
        elif ch == "'":
            cur.append(ch)
            i += 1
            while i < n:
                c2 = arg_str[i]
                cur.append(c2)
                if c2 == "\\" and i + 1 < n:
                    i += 1
                    cur.append(arg_str[i])
                elif c2 == "'":
                    i += 1
                    break
                i += 1
        elif ch in "([":
            depth += 1
            cur.append(ch)
            i += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
            cur.append(ch)
            i += 1
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
            i += 1
        else:
            cur.append(ch)
            i += 1
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def eval_c_string_expr(expr: str) -> str:
    """Concatenate adjacent C string literals inside an argument expression."""
    literals = re.findall(r'"((?:[^"\\]|\\.)*)"', expr, re.S)
    if not literals:
        return expr.strip()
    joined = "".join(literals)
    # Unescape common sequences cleanly without breaking raw text
    joined = joined.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
    return joined


def compute_line_if_stacks(stripped_text: str) -> dict[int, list[str]]:
    """Map 1-based line number -> active #if/#ifdef/#ifndef stack at that line."""
    lines = stripped_text.splitlines()
    # Join logical lines for preprocessor directive inspection while recording start line
    stack: list[str] = []
    per_line: dict[int, list[str]] = {}
    i = 0
    n = len(lines)
    while i < n:
        ln = i + 1
        per_line[ln] = list(stack)
        raw = lines[i].strip()
        # Handle line continuations on preprocessor lines
        full = raw
        j = i
        while full.endswith("\\") and j + 1 < n:
            j += 1
            per_line[j + 1] = list(stack)
            full = full[:-1] + " " + lines[j].strip()
        if re.match(r"^#\s*if(?:n?def)?\b", full):
            stack.append(re.sub(r"\s+", " ", full))
        elif re.match(r"^#\s*elif\b", full):
            if stack:
                stack[-1] = re.sub(r"\s+", " ", full)
        elif re.match(r"^#\s*else\b", full):
            if stack:
                stack[-1] = f"ELSE({stack[-1]})"
        elif re.match(r"^#\s*endif\b", full):
            if stack:
                stack.pop()
        i = j + 1
    return per_line


def load_soc_caps(idf_root: Path, header_manifest_path: Path) -> dict[str, set[str]]:
    if header_manifest_path.exists():
        data = json.loads(header_manifest_path.read_text(encoding="utf-8"))
        return {
            t: set(info["supported_flags"])
            for t, info in data["soc_capabilities"]["per_target"].items()
        }
    out: dict[str, set[str]] = {}
    for t in ALL_TARGETS:
        p = idf_root / "components" / "soc" / t / "include" / "soc" / "soc_caps.h"
        txt = p.read_text(encoding="utf-8", errors="replace")
        out[t] = {k for k, v in re.findall(r"^\s*#define\s+(SOC_[A-Z0-9_]+_SUPPORTED)\s+(\S+)", txt, re.M) if v in ("1", "(1)")}
    return out


def parse_pytest_targets(pytest_files: list[Path]) -> dict[str, Any]:
    explicit_targets: set[str] = set()
    soc_filters: list[str] = []
    uses_supported_targets = False
    for pf in pytest_files:
        txt = pf.read_text(encoding="utf-8", errors="replace")
        # Detect supported_targets or TEST_TARGETS anywhere in parametrize / decorators
        if re.search(r"['\"]supported_targets['\"]|TEST_TARGETS", txt):
            uses_supported_targets = True
        for sf in re.findall(r"soc_filtered_targets\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", txt):
            soc_filters.append(sf)
        for m in re.finditer(r"idf_parametrize\s*\(\s*['\"]target['\"]\s*,\s*([^)]+)\)", txt, re.S):
            expr = m.group(1)
            # Strip out "IDF_TARGET not in [...]" exclusion lists so excluded targets aren't treated as allowed
            expr_clean = re.sub(r"IDF_TARGET\s+not\s+in\s*\[[^\]]*\]", "", expr)
            if "soc_filtered_targets" in expr_clean:
                continue
            for t in ALL_TARGETS + ["linux"]:
                if re.search(rf"['\"]{t}['\"]", expr_clean):
                    explicit_targets.add(t)
    return {
        "uses_supported_targets": uses_supported_targets,
        "explicit_targets": sorted(explicit_targets),
        "soc_filters": sorted(set(soc_filters)),
    }


def evaluate_soc_expr_targets(expr: str, caps_by_target: dict[str, set[str]]) -> set[str] | None:
    """Evaluate simple SOC_*/IDF_TARGET expressions across all 13 targets when possible."""
    # Map common target macros
    if "CONFIG_IDF_TARGET_" in expr:
        matched = set()
        for t in ALL_TARGETS:
            if f"CONFIG_IDF_TARGET_{t.upper()}" in expr:
                matched.add(t)
        if matched and "!" not in expr:
            return matched
    socs = re.findall(r"\b(SOC_[A-Z0-9_]+_SUPPORTED)\b", expr)
    if socs and "||" not in expr and "!" not in expr:
        allowed = set(ALL_TARGETS)
        for s in socs:
            allowed &= {t for t in ALL_TARGETS if s in caps_by_target[t]}
        return allowed
    if len(socs) == 1 and "!" in expr and "&&" not in expr and "||" not in expr:
        s = socs[0]
        return {t for t in ALL_TARGETS if s not in caps_by_target[t]}
    return None


def classify_suite_and_testcase(
    comp: str,
    rel_file: str,
    subapp_rel: str,
    name: str,
    tags: str,
    if_stack: list[str],
    pytest_meta: dict[str, Any],
    build_rules_txt: str,
    caps_by_target: dict[str, set[str]],
) -> tuple[str, str]:
    """
    Returns (compatibility_tag, reason) where compatibility_tag is one of:
      - S0-compatible
      - S1-only
      - S2-S4-deferred
      - non-S0-HW-crypto-excluded
    """
    joined_if = " && ".join(if_stack)
    low_file = rel_file.lower()
    low_sub = subapp_rel.lower()

    # 1. Explicit #if 0 dead code
    if any(re.match(r"^#\s*if\s+0\b", x) for x in if_stack):
        if comp == "mbedtls":
            return ("non-S0-HW-crypto-excluded", "disabled_if0_in_mbedtls")
        return ("S2-S4-deferred", "disabled_if0")

    # 2. Specific mbedtls/test_apps inspection (ADR-010)
    if comp == "mbedtls":
        if "persistent_storage_format" in low_sub:
            return ("non-S0-HW-crypto-excluded", "mbedtls_persistent_storage_s2_s3_hw_crypto")
        if rel_file.endswith("test_ds_sign_and_decrypt.c"):
            return ("non-S0-HW-crypto-excluded", "mbedtls_ds_peripheral_s1_only")
        if rel_file.endswith("test_psa_ecdsa.c"):
            return ("non-S0-HW-crypto-excluded", "mbedtls_ecdsa_s2_s4_hw_crypto")
        if rel_file.endswith("test_ecp.c") and "CONFIG_MBEDTLS_HARDWARE_ECC" in joined_if:
            return ("non-S0-HW-crypto-excluded", "mbedtls_hw_ecc_s2_s4")
        if rel_file.endswith("test_psa_hmac.c") and "ESP_HMAC_OPAQUE_DRIVER_ENABLED" in joined_if:
            return ("non-S0-HW-crypto-excluded", "mbedtls_hmac_opaque_efuse_s1_only")
        if rel_file.endswith(("test_psa_cipher.c", "test_psa_gcm.c")) and "[aria]" in tags:
            return ("non-S0-HW-crypto-excluded", "mbedtls_aria_s1_esp32s3_only")
        if rel_file.endswith(("test_psa_aes_perf.c", "test_sha_perf.c")) or "performance" in name.lower():
            return ("non-S0-HW-crypto-excluded", "mbedtls_hw_crypto_perf_benchmark")
        if "SOC_SHA_SUPPORT_DMA" in joined_if:
            return ("non-S0-HW-crypto-excluded", "mbedtls_sha_dma_s1_only")
        if "[hw_crypto]" in tags and rel_file.endswith("test_md5.c"):
            return ("S0-compatible", "mbedtls_psa_md5_functional")
        return ("S0-compatible", "mbedtls_functional_s0_compatible")

    # 3. esp_hal_security / esp_security HW crypto classification
    if comp == "esp_hal_security":
        if any(k in low_file for k in ("/ecdsa/", "/ecc/", "/key_mgr/", "/huk/", "/xts_aes/", "key_mgr", "dpa", "ecdsa", "ecc", "huk")):
            return ("S2-S4-deferred", "hal_security_s2_s4_hw")
        if any(k in low_file for k in ("/ds/", "/hmac/", "test_ds", "test_hmac")):
            return ("non-S0-HW-crypto-excluded", "hal_security_s1_hw_crypto_excluded_for_s0")
        if any(k in joined_if for k in ("SOC_ECDSA_SUPPORTED", "SOC_ECC_SUPPORTED", "SOC_KEY_MANAGER_SUPPORTED", "SOC_HUK_SUPPORTED")):
            return ("S2-S4-deferred", "hal_security_s2_s4_soc_guard")
        if any(k in joined_if for k in ("SOC_HMAC_SUPPORTED", "SOC_DIG_SIGN_SUPPORTED")):
            return ("non-S0-HW-crypto-excluded", "hal_security_hmac_ds_excluded_for_s0")
        return ("non-S0-HW-crypto-excluded", "hal_security_hw_crypto")

    if comp == "esp_security":
        if any(k in low_file for k in ("/ecdsa/", "/ecc/", "/key_mgr/", "/huk/", "key_mgr", "dpa", "ecdsa", "ecc", "huk")):
            return ("S2-S4-deferred", "security_s2_s4_hw")
        if any(k in joined_if for k in ("SOC_ECDSA_SUPPORTED", "SOC_ECC_SUPPORTED", "SOC_KEY_MANAGER_SUPPORTED", "SOC_HUK_SUPPORTED")):
            return ("S2-S4-deferred", "security_s2_s4_soc_guard")
        if any(k in low_file for k in ("/ds/", "/hmac/", "test_ds", "test_hmac")) or any(k in joined_if for k in ("SOC_HMAC_SUPPORTED", "SOC_DIG_SIGN_SUPPORTED")):
            return ("S1-only", "esp_security_ds_or_hmac_s1_only")

    # 4. Wholly S2-S4 deferred components or sub-apps
    bucket, chunk_id = COMP_TO_CHUNK_AND_BUCKET.get(comp, ("Excluded_Internal_HAL_ROM", None))
    if bucket == "Deferred_S2_S4":
        return ("S2-S4-deferred", f"s2_s4_component_{comp}")

    if any(k in low_sub for k in ("lp_core", "etm", "parlio", "i3c", "ana_cmpr", "bitscrambler", "cordic", "isp", "cam", "jpeg", "ppa", "dsi")):
        return ("S2-S4-deferred", "s2_s4_subapp")
    if any(k in low_file for k in ("lp_core", "_etm", "xt_wdt", "dsi", "mipi", "esp_wifi_he", "itwt", "ble_audio", "ble_iso", "cte")):
        return ("S2-S4-deferred", "s2_s4_test_file")

    # 5. Evaluate explicit #if guards on SOC_*_SUPPORTED or IDF_TARGET
    for cond in if_stack:
        allowed = evaluate_soc_expr_targets(cond, caps_by_target)
        if allowed is not None:
            if not (allowed & S1_TARGETS):
                return ("S2-S4-deferred", f"if_guard_no_s0_s1:{cond[:60]}")
            if not (allowed & S0_TARGETS) and (allowed & S1_ONLY_TARGETS):
                return ("S1-only", f"if_guard_s1_only:{cond[:60]}")

    # 6. S1-only components / sub-apps
    if comp in ("esp_driver_usb_serial_jtag", "esp_driver_tsens", "esp_usb_cdc_rom_console"):
        return ("S1-only", f"s1_only_component_{comp}")
    if "ulp_riscv" in low_sub or "usb_serial_jtag" in low_sub or "dedic_gpio" in low_file or "rgb" in low_file or "uhci" in low_file or "async_memcpy" in low_file or "async_crc" in low_file or "memprot" in low_file or "himem" not in low_file and "touch_sens_v2" in low_file:
        return ("S1-only", "s1_only_subapp_or_file")

    # 7. Check pytest soc_filtered_targets ONLY when NO function in the subapp uses supported_targets
    #    and ALL soc_filters restrict away from S0/S1 (union across functions in the subapp).
    if not pytest_meta.get("uses_supported_targets", False) and pytest_meta.get("soc_filters"):
        union_allowed: set[str] = set(pytest_meta.get("explicit_targets", []))
        all_eval_ok = True
        for sf in pytest_meta["soc_filters"]:
            sf_core = re.sub(r"\band\s+IDF_TARGET\s+not\s+in\s*\[[^\]]*\]", "", sf)
            allowed = evaluate_soc_expr_targets(sf_core, caps_by_target)
            if allowed is None:
                all_eval_ok = False
                break
            union_allowed |= allowed
        if all_eval_ok and union_allowed:
            if not (union_allowed & S1_TARGETS):
                return ("S2-S4-deferred", f"pytest_soc_filter_s2_s4:{pytest_meta['soc_filters']}")
            if not (union_allowed & S0_TARGETS) and (union_allowed & S1_ONLY_TARGETS):
                return ("S1-only", f"pytest_soc_filter_s1_only:{pytest_meta['soc_filters']}")

    # 8. Check explicit target lists ONLY for genuine HW-gated subapps (not CI representative single-runner picks)
    exp_t = set(pytest_meta.get("explicit_targets", []))
    ci_single_runner_hint = (
        "Testing on one target is enough" in build_rules_txt
        or "lack of runners" in build_rules_txt
        or (len(exp_t) <= 2 and not any(k in low_sub for k in ("esp32s2", "esp32s3", "s2", "s3", "ds", "hmac", "psram", "flash_enc", "gdma", "usb", "tsens", "rgb", "touch", "ulp_riscv")))
    )
    if exp_t and not pytest_meta.get("uses_supported_targets", False) and not pytest_meta.get("soc_filters") and not ci_single_runner_hint:
        if "linux" in exp_t and len(exp_t) == 1:
            return ("S0-compatible", "linux_host_test")
        if not (exp_t & S1_TARGETS):
            return ("S2-S4-deferred", f"pytest_targets_s2_s4:{sorted(exp_t)}")
        if not (exp_t & S0_TARGETS) and (exp_t & S1_ONLY_TARGETS):
            return ("S1-only", f"pytest_targets_s1_only:{sorted(exp_t)}")

    # 9. Check .build-test-rules.yml disable rules for esp32
    if build_rules_txt:
        # e.g. IDF_TARGET not in ["esp32s2", "esp32s3"] or SOC_* != 1
        for m in re.finditer(r"if:\s*(.+)", build_rules_txt):
            cond = m.group(1).strip()
            if "IDF_TARGET == \"esp32\"" in cond and "disable:" in build_rules_txt:
                # only mark S1-only if unconditional disable for esp32 without CONFIG_NAME
                if "CONFIG_NAME" not in cond:
                    return ("S1-only", f"build_rules_esp32_disabled:{cond}")

    return ("S0-compatible", "default_s0_compatible")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build deterministic ESP-IDF v6.1 test_apps & TEST_CASE manifest.")
    parser.add_argument("--idf-path", type=Path, default=DEFAULT_IDF_PATH)
    parser.add_argument("--header-manifest", type=Path, default=DEFAULT_HEADER_MANIFEST)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_PATH)
    args = parser.parse_args()

    idf_root = args.idf_path.resolve()
    comps_dir = idf_root / "components"
    caps_by_target = load_soc_caps(idf_root, args.header_manifest)

    comps = sorted(p.name for p in comps_dir.iterdir() if p.is_dir())
    test_comps = [c for c in comps if (comps_dir / c / "test_apps").is_dir()]
    assert len(test_comps) == 98, f"Expected 98 test_apps components, found {len(test_comps)}"

    all_test_sources: list[str] = []
    all_pytest_files: list[str] = []
    suites: list[dict[str, Any]] = []
    test_cases: list[dict[str, Any]] = []
    other_unity_cases: list[dict[str, Any]] = []

    raw_tc_count = 0
    line_start_tc_count = 0
    other_macro_counts: Counter[str] = Counter()
    compat_counts: Counter[str] = Counter()
    chunk_tc_counts: Counter[str] = Counter()
    bucket_tc_counts: Counter[str] = Counter()

    for c in test_comps:
        ta_dir = comps_dir / c / "test_apps"
        bucket, chunk_id = COMP_TO_CHUNK_AND_BUCKET[c]

        comp_rules_path = ta_dir / ".build-test-rules.yml"
        comp_rules_txt = comp_rules_path.read_text(encoding="utf-8", errors="replace") if comp_rules_path.exists() else ""

        # Discover sub-apps inside test_apps
        subapp_dirs: list[Path] = []
        for r, ds, fs in os.walk(ta_dir):
            rp = Path(r)
            if "CMakeLists.txt" in fs and "main" in ds:
                subapp_dirs.append(rp)
        if not subapp_dirs:
            subapp_dirs = [ta_dir]
        subapp_dirs = sorted(set(subapp_dirs))

        comp_srcs = sorted(p for p in ta_dir.rglob("*") if p.is_file() and p.suffix in (".c", ".cpp"))
        comp_pys = sorted(p for p in ta_dir.rglob("pytest_*.py") if p.is_file())

        all_test_sources.extend(p.relative_to(idf_root).as_posix() for p in comp_srcs)
        all_pytest_files.extend(p.relative_to(idf_root).as_posix() for p in comp_pys)

        # Map each source file to its deepest matching subapp_dir
        def find_subapp(src_path: Path) -> Path:
            matches = [sd for sd in subapp_dirs if src_path.is_relative_to(sd)]
            return max(matches, key=lambda x: len(x.parts)) if matches else ta_dir

        subapp_pytest_meta: dict[Path, dict[str, Any]] = {ta_dir: parse_pytest_targets(comp_pys)}
        for sd in subapp_dirs:
            pys = sorted(sd.rglob("pytest_*.py"))
            if not pys and sd == ta_dir:
                pys = comp_pys
            subapp_pytest_meta[sd] = parse_pytest_targets(pys)

        comp_tcs: list[dict[str, Any]] = []
        comp_compat_counter: Counter[str] = Counter()

        for src_p in comp_srcs:
            rel_src = src_p.relative_to(idf_root).as_posix()
            sub_dir = find_subapp(src_p)
            sub_rel = sub_dir.relative_to(idf_root).as_posix()
            py_meta = subapp_pytest_meta[sub_dir]

            raw_txt = src_p.read_text(encoding="utf-8", errors="replace")
            raw_tc_count += len(re.findall(r"\bTEST_CASE\s*\(", raw_txt))
            line_start_tc_count += len(re.findall(r"^\s*TEST_CASE\(", raw_txt, re.M))

            stripped = strip_c_comments_preserve_lines(raw_txt)
            if_stacks = compute_line_if_stacks(stripped)
            no_macro = remove_define_macros_preserve_lines(stripped)

            # Parse exact TEST_CASE(...) invocations
            for m in re.finditer(r"(?<![A-Za-z0-9_])TEST_CASE\s*\(", no_macro):
                args_str, _ = extract_balanced_args(no_macro, m.end() - 1)
                args_list = split_top_level_args(args_str)
                line_no = no_macro[: m.start()].count("\n") + 1
                tc_name = eval_c_string_expr(args_list[0]) if len(args_list) >= 1 else ""
                tc_tags = eval_c_string_expr(args_list[1]) if len(args_list) >= 2 else ""
                stack = if_stacks.get(line_no, [])

                compat, reason = classify_suite_and_testcase(
                    comp=c,
                    rel_file=rel_src,
                    subapp_rel=sub_rel,
                    name=tc_name,
                    tags=tc_tags,
                    if_stack=stack,
                    pytest_meta=py_meta,
                    build_rules_txt=comp_rules_txt,
                    caps_by_target=caps_by_target,
                )

                tc_chunk_id = chunk_id
                if c == "freertos" and any(k in rel_src for k in ("/event_groups/", "/stream_buffer/", "/timers/", "test_tasks_snapshot.c")):
                    tc_chunk_id = "C02B"
                elif c == "esp_system" and "test_ipc" in rel_src:
                    tc_chunk_id = "C02A"

                rec = {
                    "component": c,
                    "subapp": sub_rel,
                    "file": rel_src,
                    "line": line_no,
                    "name": tc_name,
                    "tags": tc_tags,
                    "bucket": bucket,
                    "chunk_id": tc_chunk_id,
                    "compatibility": compat,
                    "compatibility_reason": reason,
                    "if_guards": stack,
                }
                test_cases.append(rec)
                comp_tcs.append(rec)
                compat_counts[compat] += 1
                comp_compat_counter[compat] += 1
                bucket_tc_counts[bucket] += 1
                if tc_chunk_id is not None:
                    chunk_tc_counts[tc_chunk_id] += 1

            # Also track TEST_CASE_MULTIPLE_*, TEST_CASE_FLASH*, and Unity fixture TEST(group, name)
            for m in re.finditer(r"(?<![A-Za-z0-9_])(TEST_CASE_[A-Z0-9_]+|TEST)\s*\(", no_macro):
                macro_name = m.group(1)
                args_str, _ = extract_balanced_args(no_macro, m.end() - 1)
                args_list = split_top_level_args(args_str)
                line_no = no_macro[: m.start()].count("\n") + 1
                if macro_name == "TEST" and len(args_list) != 2:
                    continue
                other_macro_counts[macro_name] += 1
                other_unity_cases.append({
                    "component": c,
                    "file": rel_src,
                    "line": line_no,
                    "macro": macro_name,
                    "arg0": eval_c_string_expr(args_list[0]) if len(args_list) >= 1 else "",
                    "arg1": eval_c_string_expr(args_list[1]) if len(args_list) >= 2 else "",
                    "bucket": bucket,
                    "chunk_id": chunk_id,
                })

            # Check stdatomic macro expansions
            if src_p.name == "test_stdatomic.c":
                for macro_name in ("TEST_EXCLUSION", "TEST_RACE_OPERATION", "TEST_RACE_OPERATION_LONG_DOUBLE"):
                    cnt = len(re.findall(rf"^\s*{macro_name}\s*\(", no_macro, re.M))
                    other_macro_counts[f"MACRO_EXP_{macro_name}"] += cnt

        # Compute suite-level compatibility tag
        if len(comp_tcs) == 0:
            # Inspect sub-apps / pytest for suites using TEST() fixtures or app_main()
            if bucket == "Deferred_S2_S4":
                suite_compat = "S2-S4-deferred"
            elif c in ("esp_usb_cdc_rom_console",):
                suite_compat = "S1-only"
            else:
                suite_compat = "S0-compatible"
        else:
            if comp_compat_counter.get("S0-compatible", 0) > 0:
                suite_compat = "S0-compatible"
            elif comp_compat_counter.get("S1-only", 0) > 0:
                suite_compat = "S1-only"
            elif comp_compat_counter.get("non-S0-HW-crypto-excluded", 0) > 0:
                suite_compat = "non-S0-HW-crypto-excluded"
            else:
                suite_compat = "S2-S4-deferred"

        suites.append({
            "component": c,
            "test_apps_root": f"components/{c}/test_apps",
            "subapps": [sd.relative_to(idf_root).as_posix() for sd in subapp_dirs],
            "bucket": bucket,
            "chunk_id": chunk_id,
            "suite_compatibility": suite_compat,
            "source_file_count": len(comp_srcs),
            "pytest_file_count": len(comp_pys),
            "test_case_count": len(comp_tcs),
            "test_case_line_start_count": sum(
                len(re.findall(r"^\s*TEST_CASE\(", p.read_text(encoding="utf-8", errors="replace"), re.M))
                for p in comp_srcs
            ),
            "compatibility_breakdown": dict(sorted(comp_compat_counter.items())),
            "pytest_files": [p.relative_to(idf_root).as_posix() for p in comp_pys],
        })

    assert len(all_test_sources) == 709, f"Expected 709 test source files, got {len(all_test_sources)}"
    assert len(all_pytest_files) == 161, f"Expected 161 pytest files, got {len(all_pytest_files)}"
    assert line_start_tc_count == 2157, f"Expected 2157 baseline line-start TEST_CASE, got {line_start_tc_count}"

    # mbedtls breakdown summary
    mbedtls_cases = [tc for tc in test_cases if tc["component"] == "mbedtls"]
    mbedtls_by_file: dict[str, Counter[str]] = defaultdict(Counter)
    for tc in mbedtls_cases:
        mbedtls_by_file[Path(tc["file"]).name][tc["compatibility"]] += 1

    # Chunk-level test summary
    chunk_test_summary = {}
    for ch in CHUNK_ORDER:
        ch_tcs = [tc for tc in test_cases if tc["chunk_id"] == ch]
        ch_other = [oc for oc in other_unity_cases if oc["chunk_id"] == ch]
        ch_comp_cnt = Counter(tc["compatibility"] for tc in ch_tcs)
        ch_bkt_cnt = Counter(tc["bucket"] for tc in ch_tcs)
        chunk_test_summary[ch] = {
            "total_test_cases": len(ch_tcs),
            "active_s1_test_cases": ch_bkt_cnt.get("Assigned_Active_S1", 0),
            "layer_c_test_cases": ch_bkt_cnt.get("LayerC_Pending_Gate", 0),
            "other_unity_fixture_or_multi_macros": len(ch_other),
            "compatibility_breakdown": dict(sorted(ch_comp_cnt.items())),
            "components": sorted({tc["component"] for tc in ch_tcs} | {s["component"] for s in suites if s["chunk_id"] == ch}),
        }

    manifest = {
        "schema_version": "1.0.0",
        "idf_path": str(idf_root),
        "summary": {
            "test_apps_components": len(test_comps),
            "test_source_files": len(all_test_sources),
            "pytest_files": len(all_pytest_files),
            "raw_regex_test_case_matches": raw_tc_count,
            "baseline_line_start_test_case_matches": line_start_tc_count,
            "parsed_ast_clean_test_cases": len(test_cases),
            "baseline_delta_explanation": {
                "raw_regex_2163_to_clean_2156": "-4 in C comments (test_tinycrypt_ecc.c L9, test_backtrace.c L163, test_lp_core_adc.c L142/L185) and -3 inside #define macro definitions (test_stdatomic.c L201/L259/L294)",
                "baseline_line_start_2157_to_clean_2156": "-2 inside #define TEST_RACE_OPERATION* macro definitions (test_stdatomic.c L259/L294) and +1 IRAM_ATTR TEST_CASE(...) not at line start (test_ets_timer.c L242) = net -1",
            },
            "other_unity_macros": dict(sorted(other_macro_counts.items())),
            "test_cases_by_bucket": dict(sorted(bucket_tc_counts.items())),
            "test_cases_by_compatibility": dict(sorted(compat_counts.items())),
        },
        "mbedtls_test_apps_breakdown": {
            "total_test_cases": len(mbedtls_cases),
            "by_compatibility": dict(sorted(Counter(tc["compatibility"] for tc in mbedtls_cases).items())),
            "by_file": {fn: dict(sorted(cnt.items())) for fn, cnt in sorted(mbedtls_by_file.items())},
        },
        "chunk_test_summary": chunk_test_summary,
        "suites": suites,
        "test_cases": test_cases,
        "other_unity_macros_list": other_unity_cases,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote {args.out} ({len(test_comps)} suites, {len(all_test_sources)} files, {len(all_pytest_files)} pytests, {len(test_cases)} clean TEST_CASEs / {line_start_tc_count} baseline)")
    print("  By bucket:", dict(sorted(bucket_tc_counts.items())))
    print("  By compat:", dict(sorted(compat_counts.items())))
    print("  mbedtls:", manifest["mbedtls_test_apps_breakdown"]["by_compatibility"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
