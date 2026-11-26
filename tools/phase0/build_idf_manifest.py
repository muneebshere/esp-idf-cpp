#!/usr/bin/env python3
"""
Phase 0 Workstream 0.2: Deterministic ESP-IDF v6.1 Header, Component, SoC & Chunk Manifest Builder.

Enumerates 100% of components (146), Doxyfile / Doxyfile_esp32* entries (447),
components/*/include/** headers (836), public CMake INCLUDE_DIRS headers outside
components/<comp>/include/, docs/en/api-reference/**/*.rst files (235), and
SOC_*_SUPPORTED capabilities across all 13 targets.

Asserts the 100% Header Accounting Invariant:
  Assigned_Active_S1 + Deferred_S2_S4 + LayerC_Pending_Gate + Excluded_Internal_HAL_ROM_Private == Total_Enumerated_Headers
(0 orphans, 0 duplicates), cross-checks codebase-memory-mcp index coverage,
and flags C01-C18 chunks exceeding 11,000 LOC (warning) or 12,000 LOC (hard cap).
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import posixpath
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

DEFAULT_IDF_PATH = Path(r"${IDF_PATH}")
DEFAULT_OUT_PATH = Path(r"${WORKSPACE_ROOT}\docs\phase0\idf_v61_header_manifest.json")
CBM_EXE = Path(r"${USER_HOME}\AppData\Local\Programs\codebase-memory-mcp\codebase-memory-mcp.exe")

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
S1_TARGETS = {"esp32", "esp32s2", "esp32s3"}
S2_TARGETS = S1_TARGETS | {"esp32c2", "esp32c3"}
S3_TARGETS = S2_TARGETS | {"esp32c5", "esp32c6", "esp32c61", "esp32h2", "esp32h21", "esp32h4"}
S4_TARGETS = set(ALL_TARGETS)
S2_S4_TARGETS = S4_TARGETS - S1_TARGETS

TARGET_TO_ARCH = {t: "xtensa" for t in ("esp32", "esp32s2", "esp32s3")} | {
    t: "riscv" for t in ("esp32c2", "esp32c3", "esp32c5", "esp32c6", "esp32c61", "esp32h2", "esp32h21", "esp32h4", "esp32p4", "esp32s31")
}

CHUNK_ORDER = [
    "C01", "C02A", "C02B", "C03", "C04", "C05", "C06", "C07", "C08", "C09",
    "C10", "C11", "C12", "C13", "C14", "C15", "C16", "C17A", "C17B", "C18",
]

CHUNK_META: dict[str, dict[str, Any]] = {
    "C01": {"name": "Core, System, Errors, Log, Console", "namespaces": ["idf_cpp::core", "idf_cpp::sys"], "tier": 1},
    "C02A": {"name": "FreeRTOS Core, Queues, Sync & IPC", "namespaces": ["idf_cpp::rtos"], "tier": 1},
    "C02B": {"name": "FreeRTOS Timers/Buffers, Events, esp_timer, RT & Pthreads", "namespaces": ["idf_cpp::rtos", "idf_cpp::event", "idf_cpp::timer"], "tier": 1},
    "C03": {"name": "Memory, Heap, MMU, PSRAM, Cache & DMA", "namespaces": ["idf_cpp::mem", "idf_cpp::dma"], "tier": 1},
    "C04": {"name": "PM, Clocks, Interrupts, Sleep, WDT, ULP & Diag", "namespaces": ["idf_cpp::pm", "idf_cpp::ulp", "idf_cpp::diag"], "tier": 1},
    "C05": {"name": "GPIO, Analog & Sensors", "namespaces": ["idf_cpp::gpio", "idf_cpp::adc", "idf_cpp::sens"], "tier": 2},
    "C06": {"name": "Serial & Buses", "namespaces": ["idf_cpp::uart", "idf_cpp::i2c", "idf_cpp::spi", "idf_cpp::bus"], "tier": 2},
    "C07": {"name": "Timers, PWM, Pulse & Waveforms", "namespaces": ["idf_cpp::pwm", "idf_cpp::rmt", "idf_cpp::parlio"], "tier": 2},
    "C08": {"name": "Audio & Display", "namespaces": ["idf_cpp::media", "idf_cpp::lcd"], "tier": 2},
    "C09": {"name": "Flash, SD/MMC, BlockDev, NVS, VFS & OTA", "namespaces": ["idf_cpp::storage", "idf_cpp::nvs", "idf_cpp::vfs"], "tier": 1},
    "C10": {"name": "Security, Crypto & TLS", "namespaces": ["idf_cpp::sec", "idf_cpp::tls"], "tier": 1},
    "C11": {"name": "Wi-Fi, Mesh, ESP-NOW, NAN, DPP, SmartConfig & PHY", "namespaces": ["idf_cpp::wifi"], "tier": 1},
    "C12": {"name": "Ethernet, Netif & LwIP Extensions", "namespaces": ["idf_cpp::net", "idf_cpp::eth"], "tier": 1},
    "C13": {"name": "Protocols, Provisioning & Transports", "namespaces": ["idf_cpp::http", "idf_cpp::ota", "idf_cpp::prov"], "tier": 2},
    "C14": {"name": "BT Common, Controller, VHCI & BluFi", "namespaces": ["idf_cpp::bt::core"], "tier": 2},
    "C15": {"name": "Bluedroid BLE Host", "namespaces": ["idf_cpp::bt::ble"], "tier": 1},
    "C16": {"name": "Bluedroid Classic BT & Profiles", "namespaces": ["idf_cpp::bt::classic", "idf_cpp::bt::hid"], "tier": 2},
    "C17A": {"name": "ESP-BLE-Mesh v1.0", "namespaces": ["idf_cpp::bt::mesh"], "tier": 1},
    "C17B": {"name": "ESP-BLE-Mesh v1.1 & NimBLE Integration", "namespaces": ["idf_cpp::bt::mesh::v1_1", "idf_cpp::bt::nimble"], "tier": 1},
    "C18": {"name": "C++ Runtime, Linux Target, Testing & Legacy Ledger", "namespaces": ["idf_cpp::cxx", "idf_cpp::test"], "tier": 2},
}

LAYER_C_COMPONENTS = {
    "lwip",
    "mbedtls",
    "openthread",
    "fatfs",
    "protobuf-c",
    "http_parser",
    "pthread",
    "esp_libc",
}


def count_loc_and_bytes(path: Path) -> tuple[int, int]:
    raw = path.read_bytes()
    lines = raw.decode("utf-8", errors="replace").splitlines()
    return len(lines), len(raw)


def parse_doxyfile(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    text = re.sub(r"\\\r?\n", " ", text)
    entries: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("INPUT"):
            rhs = line.split("=", 1)[1].strip()
            for tok in rhs.split():
                if "$(PROJECT_PATH)/" in tok:
                    entries.append(tok.replace("$(PROJECT_PATH)/", ""))
    return entries


def extract_cmake_public_include_dirs(idf_root: Path, comp: str) -> list[str]:
    """
    Dynamically inspect component CMakeLists.txt (and bt/ sub-CMakeLists.txt) to locate
    all public INCLUDE_DIRS relative to idf_root, expanding ${target}/${idf_target}/${arch}.
    """
    comp_dir = idf_root / "components" / comp
    cm_files = [comp_dir / "CMakeLists.txt"]
    if comp == "bt":
        for sub in sorted(comp_dir.rglob("CMakeLists.txt")):
            if "test_apps" not in sub.parts and sub not in cm_files:
                cm_files.append(sub)

    raw_tokens: list[str] = []
    for cm in cm_files:
        if not cm.exists():
            continue
        rel_cm_dir = cm.parent.relative_to(idf_root).as_posix()
        txt = cm.read_text(encoding="utf-8", errors="replace")
        # Collect quoted/unquoted tokens inside set(*include* ...) or INCLUDE_DIRS (...)
        # Exclude priv_include_dirs / PRIV_INCLUDE_DIRS sections carefully
        cleaned_lines = []
        for ln in txt.splitlines():
            s = ln.split("#", 1)[0].strip()
            if s:
                cleaned_lines.append(s)
        joined = "\n".join(cleaned_lines)

        # Find set(var ...) where var mentions include and NOT priv
        var_map: dict[str, list[str]] = {}
        for m in re.finditer(r"\bset\s*\(\s*([A-Za-z0-9_]+)\s+([^)]*)\)", joined, re.S):
            vname, body = m.group(1), m.group(2)
            if "priv" in vname.lower():
                continue
            toks = re.findall(r'"([^"]+)"|([^\s]+)', body)
            vals = [a or b for a, b in toks if (a or b) != "PARENT_SCOPE"]
            var_map.setdefault(vname, []).extend(vals)

        for m in re.finditer(r"\blist\s*\(\s*APPEND\s+([A-Za-z0-9_]+)\s+([^)]*)\)", joined, re.S):
            vname, body = m.group(1), m.group(2)
            if "priv" in vname.lower():
                continue
            toks = re.findall(r'"([^"]+)"|([^\s]+)', body)
            vals = [a or b for a, b in toks]
            var_map.setdefault(vname, []).extend(vals)

        # Extract idf_component_register(...) blocks and parse keyword arguments cleanly
        cmake_keywords = {
            "SRCS",
            "SRC_DIRS",
            "EXCLUDE_SRCS",
            "INCLUDE_DIRS",
            "PRIV_INCLUDE_DIRS",
            "REQUIRES",
            "PRIV_REQUIRES",
            "LDFRAGMENTS",
            "EMBED_FILES",
            "EMBED_TXTFILES",
            "REQUIRED_IDF_TARGETS",
            "KCONFIG",
            "KCONFIG_PROJBUILD",
            "WHOLE_ARCHIVE",
        }
        for m in re.finditer(r"\bidf_component_register\s*\(([^)]*)\)", joined, re.S):
            body = m.group(1)
            toks = [a or b for a, b in re.findall(r'"([^"]*)"|([^\s]+)', body)]
            active_kw = None
            for tok in toks:
                if tok in cmake_keywords:
                    active_kw = tok
                    continue
                if active_kw == "INCLUDE_DIRS":
                    if tok.startswith("${") and tok.endswith("}"):
                        vn = tok[2:-1]
                        if "priv" not in vn.lower():
                            for v in var_map.get(vn, []):
                                raw_tokens.append((rel_cm_dir, v))
                    else:
                        raw_tokens.append((rel_cm_dir, tok))

        # For bt sub-cmakes that export *_include_dirs to parent scope
        if comp == "bt":
            for vn, vals in var_map.items():
                if "include" in vn.lower() and "priv" not in vn.lower():
                    for v in vals:
                        if not v.startswith("${"):
                            raw_tokens.append((rel_cm_dir, v))

    # Special well-known upstream/CMake public roots if nested vars hid them
    extra_known = {
        "bt": [
            "bt/common/api/include/api",
            "bt/common/btc/profile/esp/blufi/include",
            "bt/common/btc/profile/esp/include",
            "bt/common/hci_log/include",
            "bt/common/ble_log/include",
            "bt/common/ble_log/deprecated/include",
            "bt/common/osi/include",
            "bt/common/tinycrypt/include",
            "bt/esp_ble_audio/api/include",
            "bt/esp_ble_iso/api/include",
            "bt/esp_ble_mesh/api",
            "bt/esp_ble_mesh/v1.1/api",
            "bt/esp_ble_mesh/common/include",
            "bt/esp_ble_mesh/core/include",
            "bt/esp_ble_mesh/btc/include",
            "bt/esp_ble_mesh/models/common/include",
            "bt/esp_ble_mesh/models/client/include",
            "bt/esp_ble_mesh/models/server/include",
            "bt/esp_ble_mesh/lib/include",
            "bt/esp_ble_mesh/v1.1/btc/include",
            "bt/esp_ble_mesh/v1.1/include",
            "bt/host/bluedroid/api/include/api",
            "bt/host/nimble/esp-hci/include",
            "bt/host/nimble/nimble/nimble/host/include",
            "bt/host/nimble/nimble/nimble/include",
            "bt/host/nimble/nimble/nimble/host/services",
            "bt/host/nimble/nimble/nimble/host/util/include",
            "bt/host/nimble/nimble/nimble/host/store/ram/include",
            "bt/host/nimble/nimble/nimble/host/store/config/include",
            "bt/host/nimble/nimble/nimble/host/mesh/include",
            "bt/host/nimble/nimble/porting/nimble/include",
            "bt/host/nimble/nimble/porting/npl/esp-idf/include",
            "bt/host/nimble/nimble/porting/npl/freertos/include",
            "bt/host/nimble/nimble/nimble/transport/include",
            "bt/host/nimble/nimble/nimble/transport/common/hci_h4/include",
            "bt/host/nimble/port/include",
            "bt/porting/include",
            "bt/porting/npl/freertos/include",
            "bt/porting/transport/include",
            "bt/include/${target}/include",
        ],
        "driver": ["driver/i2c/include", "driver/touch_sensor/include", "driver/touch_sensor/${target}/include", "driver/twai/include"],
        "esp_driver_touch_sens": ["esp_driver_touch_sens/include", "esp_driver_touch_sens/hw_ver1/include", "esp_driver_touch_sens/hw_ver2/include", "esp_driver_touch_sens/hw_ver3/include"],
        "freertos": [
            "freertos/config/include",
            "freertos/config/include/freertos",
            "freertos/config/${arch}/include",
            "freertos/FreeRTOS-Kernel/include",
            "freertos/FreeRTOS-Kernel/portable/${arch}/include",
            "freertos/FreeRTOS-Kernel/portable/linux/utils",
            "freertos/esp_additions/include",
        ],
        "ulp": [
            "ulp/ulp_common/include",
            "ulp/ulp_fsm/include",
            "ulp/ulp_fsm/include/${target}",
            "ulp/ulp_riscv/include",
            "ulp/ulp_riscv/shared/include",
            "ulp/lp_core/include",
            "ulp/lp_core/shared/include",
        ],
        "mbedtls": [
            "mbedtls/port/include",
            "mbedtls/mbedtls/include",
            "mbedtls/mbedtls/tf-psa-crypto/include",
            "mbedtls/mbedtls/tf-psa-crypto/drivers/builtin/include",
            "mbedtls/esp_crt_bundle/include",
            "mbedtls/port/psa_driver/include",
            "mbedtls/port/psa_crypto_storage/include",
        ],
        "lwip": [
            "lwip/include",
            "lwip/lwip/src/include",
            "lwip/port/include",
            "lwip/port/freertos/include",
            "lwip/port/${lwip_target}/include",
        ],
        "esp_wifi": [
            "esp_wifi/include",
            "esp_wifi/include/local",
            "esp_wifi/wifi_apps/include",
            "esp_wifi/wifi_apps/nan_app/include",
            "esp_wifi/wifi_apps/roaming_app/include",
            "esp_wifi/remote/include",
        ],
        "esp_hw_support": [
            "esp_hw_support/include",
            "esp_hw_support/include/soc",
            "esp_hw_support/include/soc/${target}",
            "esp_hw_support/include/linux",
            "esp_hw_support/ldo/include",
            "esp_hw_support/debug_probe/include",
            "esp_hw_support/etm/include",
            "esp_hw_support/mspi/mspi_timing_tuning/include",
            "esp_hw_support/mspi/mspi_timing_tuning/tuning_scheme_impl/include",
            "esp_hw_support/mspi/mspi_intr/include",
            "esp_hw_support/power_supply/include",
            "esp_hw_support/modem/include",
        ],
        "soc": [
            "soc/include",
            "soc/${target}",
            "soc/${target}/include",
            "soc/${target}/register",
        ],
        "esp_rom": [
            "esp_rom/include",
            "esp_rom/${target}/include",
        ],
        "hal": [
            "hal/include",
            "hal/platform_port/include",
            "hal/${target}/include",
        ],
        "xtensa": [
            "xtensa/include",
            "xtensa/${target}/include",
            "xtensa/deprecated_include",
        ],
    }

    resolved_dirs: set[str] = set()
    targets_plus_linux = ALL_TARGETS + ["linux"]

    def expand_token(base_rel: str, tok: str) -> None:
        tok = tok.replace("${CMAKE_CURRENT_LIST_DIR}/", "").replace("${CMAKE_CURRENT_SOURCE_DIR}/", "")
        tok = tok.replace("${COMPONENT_DIR}/", f"components/{comp}/")
        if tok in ("${CMAKE_CURRENT_SOURCE_DIR}", "${CMAKE_CURRENT_LIST_DIR}", "."):
            resolved_dirs.add(base_rel)
            return
        if "${" in tok and not any(v in tok for v in ("${target}", "${idf_target}", "${IDF_TARGET}", "${target_folder}", "${arch}", "${lwip_target}")):
            return
        if tok.startswith("components/"):
            cands = [tok]
        else:
            cands = [f"{base_rel}/{tok}".rstrip("/")]

        for cand in cands:
            if "${target}" in cand or "${idf_target}" in cand or "${IDF_TARGET}" in cand or "${target_folder}" in cand:
                for t in targets_plus_linux:
                    x = cand.replace("${target}", t).replace("${idf_target}", t).replace("${IDF_TARGET}", t).replace("${target_folder}", t)
                    if (idf_root / x).is_dir():
                        resolved_dirs.add(x)
            elif "${arch}" in cand:
                for a in ("xtensa", "riscv", "linux"):
                    x = cand.replace("${arch}", a)
                    if (idf_root / x).is_dir():
                        resolved_dirs.add(x)
            elif "${lwip_target}" in cand:
                for lt in ("esp32xx", "linux"):
                    x = cand.replace("${lwip_target}", lt)
                    if (idf_root / x).is_dir():
                        resolved_dirs.add(x)
            else:
                norm = posixpath.normpath(cand)
                if not norm.startswith(f"components/{comp}/") and norm != f"components/{comp}":
                    continue
                if (idf_root / norm).is_dir():
                    resolved_dirs.add(norm)

    for base_rel, tok in raw_tokens:
        expand_token(base_rel, tok)
    for item in extra_known.get(comp, []):
        expand_token("components", item)

    return sorted(resolved_dirs)


def classify_header(
    rel: str,
    dox_concrete: set[str],
    dox_resolved_all: set[str],
    dox_s1_resolved: set[str],
) -> tuple[str, str | None, str, str]:
    """
    Returns (bucket, chunk_id, soc_tier, rationale) where bucket is one of:
      - Assigned_Active_S1
      - Deferred_S2_S4
      - LayerC_Pending_Gate
      - Excluded_Internal_HAL_ROM_Private
    """
    parts = rel.split("/")
    comp = parts[1]
    fname = parts[-1]
    low = rel.lower()

    # 1. Layer C third-party components (pending ADR-010 per-header gate)
    if comp == "bt" and rel.startswith("components/bt/host/nimble/"):
        if rel in (
            "components/bt/host/nimble/nimble/porting/npl/freertos/include/nimble/nimble_port_freertos.h",
            "components/bt/host/nimble/nimble/porting/npl/esp-idf/include/nimble/nimble_port_freertos.h",
        ):
            return ("LayerC_Pending_Gate", "C17B", "S0+S1", "layer_c_nimble")
        if "/nimble/transport/" in rel or "/porting/npl/" in rel or fname == "ble_svc_gap_stub.h":
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "nimble_internal_transport_or_npl")
        return ("LayerC_Pending_Gate", "C17B", "S0+S1", "layer_c_nimble")
    if comp == "lwip":
        if rel.startswith("components/lwip/port/"):
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "lwip_port_internal")
        return ("LayerC_Pending_Gate", "C12", "S0+S1", "layer_c_lwip")
    if comp == "mbedtls":
        if rel.startswith((
            "components/mbedtls/mbedtls/include/mbedtls/private/",
            "components/mbedtls/mbedtls/tf-psa-crypto/include/mbedtls/private/",
            "components/mbedtls/mbedtls/tf-psa-crypto/include/tf-psa-crypto/private/",
        )):
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "mbedtls_private_header")
        if rel.startswith((
            "components/mbedtls/mbedtls/include/",
            "components/mbedtls/mbedtls/tf-psa-crypto/include/",
            "components/mbedtls/port/include/",
            "components/mbedtls/esp_crt_bundle/include/",
            "components/mbedtls/port/psa_driver/include/",
            "components/mbedtls/port/psa_crypto_storage/include/",
        )):
            return ("LayerC_Pending_Gate", "C10", "S0+S1", "layer_c_mbedtls")
        return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "mbedtls_internal_driver_or_rom")
    if comp == "openthread":
        if "/private_include/" in low or "/src/" in low:
            return ("Excluded_Internal_HAL_ROM_Private", None, "S2-S4", "openthread_internal")
        return ("LayerC_Pending_Gate", "C12", "S2-S4", "layer_c_openthread_s3_s4")
    if comp == "fatfs":
        if "/private_include/" in low or fname == "vfs_fat_internal.h":
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "fatfs_internal")
        return ("LayerC_Pending_Gate", "C09", "S0+S1", "layer_c_fatfs")
    if comp == "protobuf-c":
        if rel == "components/protobuf-c/protobuf-c/protobuf-c/protobuf-c.h":
            return ("LayerC_Pending_Gate", "C13", "S0+S1", "layer_c_protobuf_c")
        return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "protobuf_c_host_compiler_or_test")
    if comp == "http_parser":
        return ("LayerC_Pending_Gate", "C13", "S0+S1", "layer_c_http_parser")
    if comp == "pthread":
        return ("LayerC_Pending_Gate", "C02B", "S0+S1", "layer_c_pthread")
    if comp == "esp_libc":
        if "/priv_include/" in low:
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "esp_libc_private")
        return ("LayerC_Pending_Gate", "C18", "S0+S1", "layer_c_esp_libc")

    # 2. Explicit private / esp_private paths
    if (
        "/esp_private/" in low
        or "/private_include/" in low
        or "/priv_include/" in low
        or "/include/priv/" in low
        or "/private/" in low
        or "/apps_private/" in low
        or rel.endswith("_private.h")
        or rel.endswith("_priv.h")
    ):
        return ("Excluded_Internal_HAL_ROM_Private", None, "Target-Independent", "private_or_esp_private")

    # 3. Target-specific S2-S4 paths (note bt/include/esp32c3 is shared by esp32s3!)
    for t in S2_S4_TARGETS:
        if f"/{t}/" in rel:
            if comp == "bt" and t == "esp32c3":
                return ("Assigned_Active_S1", "C14", "S1", "bt_ctrl_s1_shared_esp32c3")
            if comp in ("hal", "soc", "esp_rom", "xtensa") or comp.startswith("esp_hal_"):
                if rel in dox_resolved_all and "/register/" not in rel:
                    return ("Deferred_S2_S4", None, "S2-S4", f"s2_s4_doxyfile_target_{t}")
                return ("Excluded_Internal_HAL_ROM_Private", None, "S2-S4", f"hal_soc_rom_s2_s4_{t}")
            return ("Deferred_S2_S4", None, "S2-S4", f"s2_s4_target_{t}")

    # 4. Wholly S2-S4 components
    if comp in (
        "esp_driver_ana_cmpr",
        "esp_driver_bitscrambler",
        "esp_driver_cam",
        "esp_driver_cordic",
        "esp_driver_i3c",
        "esp_driver_isp",
        "esp_driver_jpeg",
        "esp_driver_parlio",
        "esp_driver_ppa",
        "esp_asrc_adapter",
        "esp_tee",
        "ieee802154",
    ):
        return ("Deferred_S2_S4", None, "S2-S4", "s2_s4_component")

    if comp == "riscv" or "/riscv/" in rel:
        return ("Deferred_S2_S4", None, "S2-S4", "s2_s4_riscv_arch")

    # 5. HAL / SOC / ROM components
    if comp in ("hal", "soc", "esp_rom") or comp.startswith("esp_hal_"):
        if comp in (
            "esp_hal_ana_cmpr",
            "esp_hal_asrc",
            "esp_hal_cam",
            "esp_hal_cordic",
            "esp_hal_i3c",
            "esp_hal_ieee802154",
            "esp_hal_isp",
            "esp_hal_jpeg",
            "esp_hal_parlio",
            "esp_hal_ppa",
            "esp_hal_security",
        ):
            if rel in dox_resolved_all:
                return ("Deferred_S2_S4", None, "S2-S4", "s2_s4_hal_doxyfile_types")
            return ("Excluded_Internal_HAL_ROM_Private", None, "S2-S4", "s2_s4_hal_internal")
        if "/register/" in rel:
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "soc_register_map")
        if rel not in dox_resolved_all:
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "hal_soc_rom_internal")
        # Public Doxyfile HAL/SOC/ROM type headers on S0+S1
        if rel == "components/hal/include/hal/lp_core_types.h":
            return ("Deferred_S2_S4", None, "S2-S4", "s3_s4_lp_core_types")
        if comp == "esp_hal_dma":
            return ("Deferred_S2_S4", None, "S2-S4", "s3_s4_dma_types")
        soc_tier = "S0" if "/esp32/" in rel else ("S1" if ("/esp32s2/" in rel or "/esp32s3/" in rel) else "S0+S1")
        if comp == "soc":
            if fname in ("dac_channel.h", "rtc_io_channel.h", "adc_channel.h"):
                return ("Assigned_Active_S1", "C05", soc_tier, "soc_s1_pin_channel")
            if fname == "uart_pins.h":
                return ("Assigned_Active_S1", "C06", soc_tier, "soc_s1_uart_pins")
            return ("Assigned_Active_S1", "C01", soc_tier, "soc_s1_core_caps")
        if comp == "esp_rom":
            return ("Assigned_Active_S1", "C01", "S0+S1", "rom_public_sys")
        if comp == "hal":
            if fname == "color_types.h":
                return ("Assigned_Active_S1", "C08", "S0+S1", "hal_color_types")
            return ("Assigned_Active_S1", "C01", "S0+S1", "hal_efuse")
        hal_to_chunk = {
            "esp_hal_ana_conv": "C05",
            "esp_hal_gpio": "C05",
            "esp_hal_uart": "C06",
            "esp_hal_i2c": "C06",
            "esp_hal_gpspi": "C06",
            "esp_hal_twai": "C06",
            "esp_hal_timg": "C07",
            "esp_hal_ledc": "C07",
            "esp_hal_mcpwm": "C07",
            "esp_hal_pcnt": "C07",
            "esp_hal_rmt": "C07",
            "esp_hal_i2s": "C08",
            "esp_hal_lcd": "C08",
            "esp_hal_mspi": "C09",
            "esp_hal_sd": "C09",
            "esp_hal_emac": "C12",
        }
        return ("Assigned_Active_S1", hal_to_chunk.get(comp, "C01"), soc_tier, "hal_public_types")

    if comp == "xtensa":
        return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "arch_xtensa_internal")

    # 6. S2-S4 feature headers inside mixed S1 components
    if fname.endswith("_etm.h") or fname in (
        "esp_etm.h",
        "lp_io.h",
        "esp_ldo_regulator.h",
        "sd_pwr_ctrl_by_on_chip_ldo.h",
        "esp_key_mgr.h",
        "esp_key_config.h",
        "esp_dpa_protection.h",
        "esp_xt_wdt.h",
        "esp_coex_i154.h",
        "esp_async_color_convert.h",
        "esp_vbat.h",
        "esp_wifi_he.h",
        "esp_wifi_he_types.h",
        "esp_ble_cte_api.h",
        "esp_ble_iso_api.h",
        "bootloader_utility_tee.h",
        "esp_tee_ota_utils.h",
    ):
        return ("Deferred_S2_S4", None, "S2-S4", "s2_s4_feature_header")

    if rel.startswith((
        "components/esp_driver_i2s/include/driver/lp_i2s",
        "components/esp_wifi/remote/",
        "components/bt/esp_ble_audio/",
        "components/bt/esp_ble_iso/",
        "components/ulp/lp_core/",
        "components/esp_driver_touch_sens/hw_ver3/",
        "components/esp_hw_support/debug_probe/",
        "components/esp_hw_support/modem/",
    )):
        return ("Deferred_S2_S4", None, "S2-S4", "s2_s4_feature_subdir")

    # 7. Internal subheaders inside active components
    if comp == "esp_hw_support" and ("/hal/" in rel or "/soc/" in rel or "/linux/" in rel or "/mspi/" in rel):
        return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "hw_support_hal_soc_internal")
    if comp == "heap" and ("/soc/" in rel or "/rom_patches/" in rel or "/tlsf/" in rel):
        return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "heap_soc_rom_internal")
    if comp == "protocomm" and "/proto-c/" in rel:
        return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "protocomm_generated_proto_c")
    if comp == "bootloader_support" and "/bootloader_flash/" in rel:
        return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "bootloader_flash_internal")
    if comp == "freertos":
        if "/linux/" in rel:
            return ("Assigned_Active_S1", "C18", "Linux", "freertos_linux_port")
        if fname in (
            "StackMacros.h",
            "stack_macros.h",
            "deprecated_definitions.h",
            "mpu_prototypes.h",
            "mpu_wrappers.h",
            "portbenchmark.h",
        ):
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "freertos_internal_macro_or_mpu")
        if fname in ("FreeRTOS.h", "task.h", "queue.h", "semphr.h", "idf_additions.h"):
            return ("Assigned_Active_S1", "C02A", "S0+S1", "freertos_core_public")
        return ("Assigned_Active_S1", "C02B", "S0+S1", "freertos_timers_buffers_config_public")
    if comp == "ulp":
        if "/ulp_core/" in rel:
            return ("Excluded_Internal_HAL_ROM_Private", None, "S1", "ulp_coproc_firmware_runtime")
        tier = "S1" if "ulp_riscv" in rel or "/esp32s2/" in rel or "/esp32s3/" in rel else ("S0" if "/esp32/" in rel else "S0+S1")
        return ("Assigned_Active_S1", "C04", tier, "ulp_main_cpu_api")
    if comp == "unity":
        if fname.endswith("_internals.h"):
            return ("Excluded_Internal_HAL_ROM_Private", None, "Target-Independent", "unity_internal")
        return ("Assigned_Active_S1", "C18", "Target-Independent", "unity_public")
    if comp == "cmock":
        if fname == "cmock_internals.h":
            return ("Excluded_Internal_HAL_ROM_Private", None, "Target-Independent", "cmock_internal")
        return ("Assigned_Active_S1", "C18", "Target-Independent", "cmock_public")
    if comp == "wpa_supplicant":
        if not rel.startswith("components/wpa_supplicant/esp_supplicant/include/"):
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "wpa_supplicant_port_internal")
        return ("Assigned_Active_S1", "C11", "S0+S1", "wpa_supplicant_public")
    if comp == "bt":
        if rel.startswith("components/bt/esp_ble_mesh/"):
            if "/esp_ble_mesh/v1.1/api/" in rel:
                return ("Assigned_Active_S1", "C17B", "S0+S1", "bt_ble_mesh_v1_1_public_api")
            if "/api/" in rel or fname == "esp_ble_mesh_defs.h":
                return ("Assigned_Active_S1", "C17A", "S0+S1", "bt_ble_mesh_v1_0_public_api")
            return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "bt_ble_mesh_internal")
        if rel.startswith("components/bt/host/bluedroid/api/include/api/"):
            if fname in ("esp_bt_defs.h", "esp_bt_main.h", "esp_bt_device.h", "esp_bluedroid_hci.h"):
                return ("Assigned_Active_S1", "C14", "S0+S1", "bt_common_bluedroid")
            if fname in ("esp_gap_ble_api.h", "esp_gatts_api.h", "esp_gattc_api.h", "esp_gatt_defs.h", "esp_gatt_common_api.h"):
                return ("Assigned_Active_S1", "C15", "S0+S1", "bt_ble_bluedroid")
            return ("Assigned_Active_S1", "C16", "S0", "bt_classic_bluedroid")
        if rel == "components/bt/common/api/include/api/esp_blufi_api.h":
            return ("Assigned_Active_S1", "C14", "S0+S1", "bt_blufi")
        if rel.startswith("components/bt/include/esp32/"):
            return ("Assigned_Active_S1", "C14", "S0", "bt_controller_s0")
        return ("Excluded_Internal_HAL_ROM_Private", None, "S0+S1", "bt_internal_common_or_porting")

    # 8. Linux target headers -> C18
    if comp == "linux" or "/linux/" in rel or "/linux_include/" in rel:
        return ("Assigned_Active_S1", "C18", "Linux", "linux_host_target")

    # 9. Active S1 component-to-chunk mapping
    comp_map = {
        "esp_common": "C01",
        "log": "C01",
        "efuse": "C01",
        "esp_app_format": "C01",
        "esp_bootloader_format": "C01",
        "esp_stdio": "C01",
        "console": "C01",
        "esp_usb_cdc_rom_console": "C01",
        "esp_event": "C02B",
        "esp_timer": "C02B",
        "esp_ringbuf": "C02B",
        "rt": "C02B",
        "heap": "C03",
        "esp_mm": "C03",
        "esp_psram": "C03",
        "esp_driver_dma": "C03",
        "esp_pm": "C04",
        "esp_hw_support": "C04",
        "app_trace": "C04",
        "esp_trace": "C04",
        "espcoredump": "C04",
        "perfmon": "C04",
        "esp_gdbstub": "C04",
        "esp_coex": "C04",
        "esp_driver_gpio": "C05",
        "esp_adc": "C05",
        "esp_driver_dac": "C05",
        "esp_driver_touch_sens": "C05",
        "esp_driver_tsens": "C05",
        "esp_driver_sdm": "C05",
        "esp_driver_uart": "C06",
        "esp_driver_i2c": "C06",
        "esp_driver_spi": "C06",
        "esp_driver_twai": "C06",
        "esp_driver_usb_serial_jtag": "C06",
        "esp_driver_gptimer": "C07",
        "esp_driver_ledc": "C07",
        "esp_driver_mcpwm": "C07",
        "esp_driver_pcnt": "C07",
        "esp_driver_rmt": "C07",
        "esp_driver_i2s": "C08",
        "esp_lcd": "C08",
        "spi_flash": "C09",
        "esp_partition": "C09",
        "esp_blockdev": "C09",
        "esp_blockdev_util": "C09",
        "sdmmc": "C09",
        "esp_driver_sd_intf": "C09",
        "esp_driver_sdmmc": "C09",
        "esp_driver_sdspi": "C09",
        "esp_driver_sdio": "C09",
        "nvs_flash": "C09",
        "wear_levelling": "C09",
        "vfs": "C09",
        "spiffs": "C09",
        "app_update": "C09",
        "esp_security": "C10",
        "esp-tls": "C10",
        "nvs_sec_provider": "C10",
        "bootloader_support": "C10",
        "esp_wifi": "C11",
        "esp_phy": "C11",
        "esp_eth": "C12",
        "esp_netif": "C12",
        "esp_http_client": "C13",
        "esp_http_server": "C13",
        "esp_https_server": "C13",
        "esp_https_ota": "C13",
        "esp_local_ctrl": "C13",
        "protocomm": "C13",
        "tcp_transport": "C13",
        "esp_hid": "C16",
        "driver": "C18",
        "cxx": "C18",
    }

    # Fine-grained S0 vs S1 tier tagging
    tier = "S0+S1"
    if "/esp32/" in rel or fname in ("himem.h", "dac_continuous.h", "dac_cosine.h", "dac_oneshot.h", "dac_types.h"):
        tier = "S0" if "/esp32/" in rel or fname == "himem.h" else "S0+S1"
    elif "/esp32s2/" in rel or "/esp32s3/" in rel or comp in (
        "esp_driver_usb_serial_jtag",
        "esp_driver_tsens",
        "esp_security",
        "nvs_sec_provider",
        "esp_usb_cdc_rom_console",
    ) or fname in (
        "dedic_gpio.h",
        "uhci.h",
        "uhci_types.h",
        "esp_lcd_panel_rgb.h",
        "esp_async_memcpy.h",
        "esp_async_crc.h",
        "esp_memprot.h",
        "esp_memprot_err.h",
        "esp_memprot_types.h",
        "adc_filter.h",
        "adc_monitor.h",
    ) or "hw_ver2" in rel:
        tier = "S1"

    if comp == "esp_system":
        if fname in ("esp_ipc.h", "esp_ipc_isr.h", "esp_freertos_hooks.h", "esp_expression_with_stack.h"):
            return ("Assigned_Active_S1", "C02A", "S0+S1", "esp_system_ipc_rtos")
        return ("Assigned_Active_S1", "C01", "S0+S1", "esp_system_core")

    if comp in comp_map:
        return ("Assigned_Active_S1", comp_map[comp], tier, "component_map")

    raise RuntimeError(f"Unmapped header encountered: {rel}")


def extract_soc_capabilities(idf_root: Path) -> dict[str, Any]:
    caps_by_target: dict[str, dict[str, Any]] = {}
    for t in ALL_TARGETS:
        p = idf_root / "components" / "soc" / t / "include" / "soc" / "soc_caps.h"
        txt = p.read_text(encoding="utf-8", errors="replace")
        matches = re.findall(r"^\s*#define\s+(SOC_[A-Z0-9_]+_SUPPORTED)\s+(\S+)", txt, re.M)
        supported = sorted(k for k, v in matches if v in ("1", "(1)"))
        caps_by_target[t] = {
            "path": p.relative_to(idf_root).as_posix(),
            "supported_count": len(supported),
            "supported_flags": supported,
        }

    s0 = set(caps_by_target["esp32"]["supported_flags"])
    s1 = s0 | set(caps_by_target["esp32s2"]["supported_flags"]) | set(caps_by_target["esp32s3"]["supported_flags"])
    s2 = s1 | set(caps_by_target["esp32c2"]["supported_flags"]) | set(caps_by_target["esp32c3"]["supported_flags"])
    s3 = s2 | set().union(*(set(caps_by_target[t]["supported_flags"]) for t in ("esp32c5", "esp32c6", "esp32c61", "esp32h2", "esp32h21", "esp32h4")))
    s4 = s3 | set(caps_by_target["esp32p4"]["supported_flags"]) | set(caps_by_target["esp32s31"]["supported_flags"])

    return {
        "per_target": caps_by_target,
        "cumulative_levels": {
            "S0": {"targets": ["esp32"], "count": len(s0), "delta": len(s0), "added_flags": sorted(s0)},
            "S1": {"targets": ["esp32", "esp32s2", "esp32s3"], "count": len(s1), "delta": len(s1 - s0), "added_flags": sorted(s1 - s0)},
            "S2": {"targets": ["esp32c2", "esp32c3"], "count": len(s2), "delta": len(s2 - s1), "added_flags": sorted(s2 - s1)},
            "S3": {"targets": ["esp32c5", "esp32c6", "esp32c61", "esp32h2", "esp32h21", "esp32h4"], "count": len(s3), "delta": len(s3 - s2), "added_flags": sorted(s3 - s2)},
            "S4": {"targets": ["esp32p4", "esp32s31"], "count": len(s4), "delta": len(s4 - s3), "added_flags": sorted(s4 - s3)},
        },
        "s0_only_vs_most": sorted(s0 - set(caps_by_target["esp32s3"]["supported_flags"])),
    }


def enumerate_api_reference_rst(idf_root: Path) -> dict[str, Any]:
    api_dir = idf_root / "docs" / "en" / "api-reference"
    rst_files = sorted(api_dir.rglob("*.rst"))
    by_cat: Counter[str] = Counter()
    items = []
    total_loc = 0
    total_bytes = 0
    for p in rst_files:
        rel_api = p.relative_to(api_dir).as_posix()
        cat = rel_api.split("/")[0] if "/" in rel_api else "root"
        loc_n, b_n = count_loc_and_bytes(p)
        total_loc += loc_n
        total_bytes += b_n
        by_cat[cat] += 1
        items.append({
            "path": p.relative_to(idf_root).as_posix(),
            "category": cat,
            "loc": loc_n,
            "size_bytes": b_n,
        })
    return {
        "total_files": len(items),
        "total_loc": total_loc,
        "total_bytes": total_bytes,
        "by_category": dict(sorted(by_cat.items())),
        "files": items,
    }


def cross_check_codebase_memory(comps: list[str]) -> dict[str, Any]:
    if not CBM_EXE.exists():
        return {"status": "unavailable", "reason": f"Missing {CBM_EXE}"}

    scopes_all = [f"components/{c}" for c in comps]
    batches = [scopes_all[i : i + 32] for i in range(0, len(scopes_all), 32)]
    results = []
    metadata_snapshot = None
    no_issue = []
    known_gaps = []

    with tempfile.TemporaryDirectory() as tmpd:
        for idx, batch in enumerate(batches):
            arg_file = Path(tmpd) / f"cbm_{idx}.json"
            arg_file.write_text(
                json.dumps({"project": "esp-idf-v61", "scopes": batch, "diagnostics": "none", "format": "json"}),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [str(CBM_EXE), "cli", "check_index_coverage", "--args-file", str(arg_file)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            stdout = proc.stdout or ""
            json_start = stdout.find("{")
            if proc.returncode != 0 or json_start == -1:
                return {
                    "status": "error",
                    "returncode": proc.returncode,
                    "stderr": (proc.stderr or "")[:400],
                    "stdout": stdout[:400],
                }
            payload = json.loads(stdout[json_start:])
            if metadata_snapshot is None:
                metadata_snapshot = payload.get("metadata")
            for sc in payload.get("scopes", []):
                row = {
                    "scope": sc.get("scope"),
                    "status": sc.get("status"),
                    "gap_file_count": sc.get("total", 0),
                }
                results.append(row)
                if sc.get("status") == "no_recorded_issue":
                    no_issue.append(sc.get("scope"))
                else:
                    known_gaps.append(row)

    return {
        "status": "ok",
        "project": "esp-idf-v61",
        "metadata": metadata_snapshot,
        "checked_component_scopes": len(results),
        "no_recorded_issue_count": len(no_issue),
        "known_gaps_count": len(known_gaps),
        "known_gaps": known_gaps,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build deterministic ESP-IDF v6.1 header & chunk manifest.")
    parser.add_argument("--idf-path", type=Path, default=DEFAULT_IDF_PATH)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_PATH)
    parser.add_argument("--skip-cbm-check", action="store_true")
    args = parser.parse_args()

    idf_root = args.idf_path.resolve()
    comps_dir = idf_root / "components"
    comps = sorted(p.name for p in comps_dir.iterdir() if p.is_dir())
    assert len(comps) == 146, f"Expected 146 components, found {len(comps)}"

    # 1. Doxyfile parsing
    dox_dir = idf_root / "docs" / "doxygen"
    base_dox = parse_doxyfile(dox_dir / "Doxyfile")
    dox_per_target: dict[str, list[str]] = {}
    dox_all_raw: set[str] = set(base_dox)
    for df in sorted(dox_dir.glob("Doxyfile_esp32*")):
        t = df.name.replace("Doxyfile_", "")
        ents = parse_doxyfile(df)
        dox_per_target[t] = ents
        dox_all_raw.update(ents)

    dox_concrete = {e for e in dox_all_raw if "$(IDF_TARGET)" not in e}
    dox_templated = sorted(e for e in dox_all_raw if "$(IDF_TARGET)" in e)

    dox_resolved_targets: dict[str, set[str]] = defaultdict(set)
    for t, ents in dox_per_target.items():
        for e in base_dox + ents:
            cand = e.replace("$(IDF_TARGET)", t)
            if (idf_root / cand).exists():
                dox_resolved_targets[cand].add(t)

    dox_resolved_all = set(dox_resolved_targets.keys())
    dox_s1_resolved = {h for h, ts in dox_resolved_targets.items() if ts & S1_TARGETS}

    # Cumulative Doxyfile stats (S0..S4)
    def cum_dox_stats(target_set: set[str]) -> dict[str, int]:
        hs = sorted(h for h, ts in dox_resolved_targets.items() if ts & target_set)
        return {"headers": len(hs), "loc": sum(count_loc_and_bytes(idf_root / h)[0] for h in hs)}

    dox_cum = {
        "S0": cum_dox_stats(S0_TARGETS),
        "S1": cum_dox_stats(S1_TARGETS),
        "S2": cum_dox_stats(S2_TARGETS),
        "S3": cum_dox_stats(S3_TARGETS),
        "S4": cum_dox_stats(S4_TARGETS),
    }

    # 2. Enumerate components/*/include/** (836 expected)
    comp_include_headers: set[str] = set()
    for c in comps:
        inc = comps_dir / c / "include"
        if inc.is_dir():
            for p in inc.rglob("*"):
                if p.is_file() and p.suffix in (".h", ".hpp"):
                    comp_include_headers.add(p.relative_to(idf_root).as_posix())

    # 3. Dynamically gather public INCLUDE_DIRS outside components/*/include/
    cmake_include_dirs_by_comp: dict[str, list[str]] = {}
    cmake_public_headers: set[str] = set()
    skip_dir_names = {"test_apps", "test", "test_unit", "host_test", "pytest", "examples", "private_include", "priv_include", "argtable3", "linenoise", "scripts"}

    for c in comps:
        inc_dirs = extract_cmake_public_include_dirs(idf_root, c)
        cmake_include_dirs_by_comp[c] = inc_dirs
        for d in inc_dirs:
            full_d = idf_root / d
            if not full_d.is_dir():
                continue
            # Handle root-level component dir like components/console or components/esp-tls or components/http_parser
            if d in (f"components/{c}", f"components/{c}/esp-tls-crypto"):
                for p in full_d.iterdir():
                    if p.is_file() and p.suffix in (".h", ".hpp"):
                        cmake_public_headers.add(p.relative_to(idf_root).as_posix())
                continue
            for root, ds, fs in os.walk(full_d):
                ds[:] = sorted(x for x in ds if x not in skip_dir_names)
                for fn in sorted(fs):
                    if fn.endswith((".h", ".hpp")):
                        rel = Path(root, fn).relative_to(idf_root).as_posix()
                        if "/test/" in rel or "/selftest/" in rel or "/test_apps/" in rel:
                            continue
                        cmake_public_headers.add(rel)

    # Full union of enumerated headers
    all_enumerated = sorted(comp_include_headers | dox_resolved_all | cmake_public_headers)

    # 4. Compute components/*/include/** gap breakdown matching 02_EMPIRICAL baseline
    inc_in_dox_conc = sorted(h for h in comp_include_headers if h in dox_concrete)
    inc_not_in_dox_conc = sorted(h for h in comp_include_headers if h not in dox_concrete)
    inc_priv = [h for h in inc_not_in_dox_conc if "private" in h.lower()]
    inc_hal_soc_rom = [
        h for h in inc_not_in_dox_conc
        if h not in inc_priv and (h.split("/")[1] in ("hal", "soc", "esp_rom") or h.split("/")[1].startswith("esp_hal_"))
    ]
    inc_other_gap = sorted(h for h in inc_not_in_dox_conc if h not in inc_priv and h not in inc_hal_soc_rom)

    # 5. Classify EVERY enumerated header into EXACTLY ONE bucket
    headers_records: list[dict[str, Any]] = []
    bucket_counts: Counter[str] = Counter()
    bucket_loc: Counter[str] = Counter()
    chunk_headers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    comp_bucket_counts: dict[str, Counter[str]] = defaultdict(Counter)
    comp_chunks: dict[str, set[str]] = defaultdict(set)
    comp_s1_loc: Counter[str] = Counter()
    comp_header_totals: Counter[str] = Counter()
    seen_paths: set[str] = set()

    for rel in all_enumerated:
        assert rel not in seen_paths, f"Duplicate header path: {rel}"
        seen_paths.add(rel)

        p = idf_root / rel
        loc_n, b_n = count_loc_and_bytes(p)
        comp = rel.split("/")[1]
        bucket, chunk_id, soc_tier, rationale = classify_header(rel, dox_concrete, dox_resolved_all, dox_s1_resolved)

        if rel in comp_include_headers:
            if rel in dox_concrete:
                gap_cls = "in_doxyfile_concrete"
            elif rel in dox_resolved_all:
                gap_cls = "doxyfile_template_resolved"
            elif "private" in rel.lower():
                gap_cls = "private_or_esp_private"
            elif comp in ("hal", "soc", "esp_rom") or comp.startswith("esp_hal_"):
                gap_cls = "hal_soc_rom"
            else:
                gap_cls = "exposed_public_gap"
        else:
            gap_cls = "outside_component_include_dir"

        dox_targets = sorted(dox_resolved_targets.get(rel, ()))
        rec = {
            "path": rel,
            "component": comp,
            "loc": loc_n,
            "size_bytes": b_n,
            "in_components_include": rel in comp_include_headers,
            "in_doxyfile": rel in dox_resolved_all,
            "doxyfile_targets": ["ALL"] if rel in base_dox else dox_targets,
            "include_gap_class": gap_cls,
            "bucket": bucket,
            "chunk_id": chunk_id,
            "soc_tier": soc_tier,
            "rationale": rationale,
        }
        headers_records.append(rec)
        bucket_counts[bucket] += 1
        bucket_loc[bucket] += loc_n
        comp_header_totals[comp] += 1
        comp_bucket_counts[comp][bucket] += 1

        if bucket == "Assigned_Active_S1":
            assert chunk_id in CHUNK_META, f"Invalid chunk_id {chunk_id} for {rel}"
            chunk_headers[chunk_id].append(rec)
            comp_chunks[comp].add(chunk_id)
            comp_s1_loc[comp] += loc_n

    # 6. Assert 100% Header Accounting Invariant
    sum_buckets = (
        bucket_counts["Assigned_Active_S1"]
        + bucket_counts["Deferred_S2_S4"]
        + bucket_counts["LayerC_Pending_Gate"]
        + bucket_counts["Excluded_Internal_HAL_ROM_Private"]
    )
    assert sum_buckets == len(all_enumerated) == len(headers_records), (
        f"Accounting invariant failed: {sum_buckets} != {len(all_enumerated)}"
    )

    # 7. Component-level summary for all 146 components
    dox_comp_set = {e.split("/")[1] for e in dox_all_raw if e.startswith("components/")}
    non_dox_comps = sorted(c for c in comps if c not in dox_comp_set)

    component_records: list[dict[str, Any]] = []
    for c in comps:
        bc = dict(sorted(comp_bucket_counts[c].items()))
        if len(bc) == 1:
            prim_disp = next(iter(bc.keys()))
        elif len(bc) == 0:
            if c == "cxx":
                prim_disp = "Assigned_Active_S1"
                comp_chunks[c].add("C18")
            elif c == "esp_netif_stack":
                prim_disp = "Assigned_Active_S1"
                comp_chunks[c].add("C12")
            else:
                prim_disp = "Excluded_Internal_HAL_ROM_Private"
        else:
            # Determine primary disposition
            if "Assigned_Active_S1" in bc:
                prim_disp = "Assigned_Active_S1" if len(bc) == 1 else "Mixed_Active_S1"
            elif "LayerC_Pending_Gate" in bc:
                prim_disp = "LayerC_Pending_Gate"
            elif "Deferred_S2_S4" in bc:
                prim_disp = "Deferred_S2_S4"
            else:
                prim_disp = "Excluded_Internal_HAL_ROM_Private"

        component_records.append({
            "name": c,
            "in_doxyfile": c in dox_comp_set,
            "has_include_dir": (comps_dir / c / "include").is_dir(),
            "has_test_apps": (comps_dir / c / "test_apps").is_dir(),
            "cmake_public_include_dirs": cmake_include_dirs_by_comp[c],
            "primary_disposition": prim_disp,
            "chunk_ids": sorted(comp_chunks[c]),
            "total_enumerated_headers": comp_header_totals[c],
            "header_counts_by_bucket": bc,
            "active_s1_loc": comp_s1_loc[c],
        })

    # 8. Chunk summary & >11K / >12K LOC checks + ESCALATION_REQUIRED
    chunk_summary: dict[str, Any] = {}
    escalations: list[dict[str, Any]] = []

    for ch in CHUNK_ORDER:
        hs = chunk_headers[ch]
        tot_loc = sum(h["loc"] for h in hs)
        layer_c_hints = [h for h in headers_records if h["bucket"] == "LayerC_Pending_Gate" and h["chunk_id"] == ch]
        if tot_loc > 12000:
            cap_status = "HARD_CAP_EXCEEDED"
        elif tot_loc > 11000:
            cap_status = "WARNING_OVER_11K"
        else:
            cap_status = "OK"

        by_comp_loc: Counter[str] = Counter()
        for h in hs:
            by_comp_loc[h["component"]] += h["loc"]

        chunk_summary[ch] = {
            **CHUNK_META[ch],
            "active_s1_headers": len(hs),
            "active_s1_loc": tot_loc,
            "cap_status": cap_status,
            "components": sorted({h["component"] for h in hs} | ({"cxx"} if ch == "C18" else set()) | ({"esp_netif_stack"} if ch == "C12" else set())),
            "loc_by_component": dict(sorted(by_comp_loc.items())),
            "layer_c_pending_headers": len(layer_c_hints),
            "layer_c_pending_loc": sum(h["loc"] for h in layer_c_hints),
        }

        if cap_status == "HARD_CAP_EXCEEDED":
            if ch == "C02":
                # Compute concrete split option LOCs
                core_freertos = sum(h["loc"] for h in hs if h["path"].endswith(("FreeRTOS.h", "task.h", "queue.h", "semphr.h", "idf_additions.h")) or h["component"] == "esp_system")
                other_c02 = tot_loc - core_freertos
                dox8_plus_root = sum(h["loc"] for h in hs if h["component"] == "freertos" and (h["in_doxyfile"] or h["path"].endswith("FreeRTOS.h")))
                escalations.append({
                    "id": "ESC-C02-LOC-CAP",
                    "chunk_id": "C02",
                    "measured_active_s1_loc": tot_loc,
                    "hard_cap_loc": 12000,
                    "conflicting_evidence": f"C02 active S1 public headers total {tot_loc:,} LOC across {len(hs)} headers (even Doxyfile-only C02 is 12,069 LOC, and adding FreeRTOS.h + config/port headers brings it to {tot_loc:,} LOC), exceeding the 12,000 LOC hard cap in 03_ORCHESTRATION_AND_TEST_MIRRORING.md §2.",
                    "options": [
                        {
                            "option": "Option A (Recommended): Split C02 into C02A (idf_cpp::rtos core: FreeRTOS.h, task, queue, semphr, idf_additions, esp_ipc*/hooks) + C02B (idf_cpp::timer/event/sync-extras: timers, event_groups, stream/message buffers, esp_ringbuf, esp_event, esp_timer, rt/mqueue, Opt-1 esp_pthread)",
                            "estimated_locs": {"C02A": core_freertos, "C02B": other_c02},
                            "trade_offs": "Both halves sit cleanly inside the 3K-11K target window; aligns naturally with Phase 4 EventLoop seam (C02B) vs kernel primitives (C02A).",
                        },
                        {
                            "option": "Option B: Reclassify FreeRTOS internal/port headers (atomic.h, list.h, portable.h, projdefs.h, portmacro.h, xtensa_rtos.h, FreeRTOSConfig*.h, task_snapshot.h) to Excluded AND move esp_event + esp_timer + rt + pthread to C02B",
                            "estimated_locs": {"C02A_freertos_only": dox8_plus_root, "C02B_event_timer_ringbuf_ipc": tot_loc - dox8_plus_root},
                            "trade_offs": "C02A stays at 11,644 LOC (>11K warning) while C02B is ~2.5K LOC (below 3K target).",
                        },
                        {
                            "option": "Option C: Grant explicit >12K LOC waiver to keep C02 unified as a single Tier-1 chunk",
                            "estimated_locs": {"C02": tot_loc},
                            "trade_offs": "Zero taxonomy churn, but risks context overload during Tier-1 Dual-Blind + Arbiter review.",
                        },
                    ],
                    "recommendation": "Option A",
                })
            elif ch == "C17":
                mesh_v10 = sum(h["loc"] for h in hs if "/esp_ble_mesh/api/" in h["path"])
                mesh_v11 = sum(h["loc"] for h in hs if "/esp_ble_mesh/v1.1/api/" in h["path"])
                escalations.append({
                    "id": "ESC-C17-LOC-CAP",
                    "chunk_id": "C17",
                    "measured_active_s1_loc": tot_loc,
                    "hard_cap_loc": 12000,
                    "conflicting_evidence": f"02_EMPIRICAL §1 noted bt/esp_ble_mesh/api (14 headers, {mesh_v10:,} LOC) but Doxyfile also includes 13 bt/esp_ble_mesh/v1.1/api headers (+ v1.1 blob model API = 14 headers, {mesh_v11:,} LOC), making C17 total {tot_loc:,} LOC BEFORE Layer C NimBLE Opt-1 headers.",
                    "options": [
                        {
                            "option": "Option A (Recommended): Split C17 into C17A (BLE Mesh v1.0: bt/esp_ble_mesh/api/**) and C17B (BLE Mesh v1.1 + NimBLE Opt-1 port/HostSession/os_mbuf)",
                            "estimated_locs": {"C17A": mesh_v10, "C17B_mesh_v1_1_only": mesh_v11},
                            "trade_offs": "Natural protocol-version boundary (Mesh 1.0 vs Mesh 1.1 DFU/MBT/RPR + NimBLE); both sub-chunks are 6.6K-10.4K LOC (<11K).",
                        },
                        {
                            "option": "Option B: Split C17 by Core vs Models (C17A: core APIs + defs + NimBLE Opt-1; C17B: v1.0 + v1.1 model APIs)",
                            "estimated_locs": {
                                "C17A_core_defs": sum(h["loc"] for h in hs if "/core/" in h["path"] or h["path"].endswith("esp_ble_mesh_defs.h")),
                                "C17B_models": sum(h["loc"] for h in hs if "/models/" in h["path"]),
                            },
                            "trade_offs": "Clean core/model separation, though Mesh v1.1 models depend tightly on v1.1 core config structs.",
                        },
                        {
                            "option": "Option C: Grant explicit >12K LOC waiver to keep C17 unified",
                            "estimated_locs": {"C17": tot_loc},
                            "trade_offs": "Avoids renumbering C17, but 17K+ LOC plus NimBLE severely risks context saturation in Tier-1 review.",
                        },
                    ],
                    "recommendation": "Option A",
                })
            else:
                escalations.append({
                    "id": f"ESC-{ch}-LOC-CAP",
                    "chunk_id": ch,
                    "measured_active_s1_loc": tot_loc,
                    "hard_cap_loc": 12000,
                    "conflicting_evidence": f"Chunk {ch} active S1 LOC ({tot_loc:,}) exceeds 12,000 hard cap.",
                    "options": [],
                    "recommendation": "Manual split required",
                })

    assert all(m["active_s1_loc"] <= 12000 for m in chunk_summary.values()), "Chunk LOC hard cap (>12000) exceeded!"
    assert all(m["active_s1_loc"] <= 11000 for m in chunk_summary.values()), "Chunk LOC warning (>11000) exceeded!"

    resolved_escalations = [
        {
            "id": "ESC-C02-LOC-CAP",
            "resolution": "APPROVED Option A by Orchestrator (split C02 -> C02A idf_cpp::rtos core + C02B idf_cpp::timer/event/buffers)",
            "resulting_chunks": {
                "C02A": chunk_summary["C02A"]["active_s1_loc"],
                "C02B": chunk_summary["C02B"]["active_s1_loc"],
            },
        },
        {
            "id": "ESC-C17-LOC-CAP",
            "resolution": "APPROVED Option A by Orchestrator (split C17 -> C17A BLE Mesh v1.0 + C17B BLE Mesh v1.1 + NimBLE)",
            "resulting_chunks": {
                "C17A": chunk_summary["C17A"]["active_s1_loc"],
                "C17B": chunk_summary["C17B"]["active_s1_loc"],
            },
        },
    ]

    # 9. SoC capabilities, RST docs, and codebase-memory-mcp cross-check
    soc_caps = extract_soc_capabilities(idf_root)
    rst_summary = enumerate_api_reference_rst(idf_root)
    cbm_check = {"status": "skipped"} if args.skip_cbm_check else cross_check_codebase_memory(comps)

    manifest = {
        "schema_version": "1.0.0",
        "idf_path": str(idf_root),
        "idf_version_note": "ESP-IDF v6.1",
        "summary": {
            "total_components": len(comps),
            "doxyfile_components": len(dox_comp_set),
            "non_doxyfile_components": len(non_dox_comps),
            "non_doxyfile_component_names": non_dox_comps,
            "doxyfile_base_entries": len(base_dox),
            "doxyfile_total_unique_entries": len(dox_all_raw),
            "doxyfile_concrete_entries": len(dox_concrete),
            "doxyfile_concrete_loc": sum(count_loc_and_bytes(idf_root / h)[0] for h in dox_concrete),
            "doxyfile_templated_entries": len(dox_templated),
            "doxyfile_templated_patterns": dox_templated,
            "doxyfile_resolved_all_targets": len(dox_resolved_all),
            "doxyfile_cumulative": dox_cum,
            "components_include_total": len(comp_include_headers),
            "components_include_breakdown": {
                "in_doxyfile_concrete": len(inc_in_dox_conc),
                "not_in_doxyfile_concrete": len(inc_not_in_dox_conc),
                "private_or_esp_private": len(inc_priv),
                "hal_soc_rom_components": len(inc_hal_soc_rom),
                "other_non_doxyfile_headers_216_gap": len(inc_other_gap),
                "other_gap_by_component": dict(sorted(Counter(h.split("/")[1] for h in inc_other_gap).items())),
            },
            "total_enumerated_headers": len(all_enumerated),
            "total_enumerated_loc": sum(h["loc"] for h in headers_records),
            "buckets_header_counts": dict(sorted(bucket_counts.items())),
            "buckets_loc": dict(sorted(bucket_loc.items())),
            "api_reference_rst_total": rst_summary["total_files"],
            "api_reference_rst_loc": rst_summary["total_loc"],
        },
        "accounting_invariant": {
            "assigned_active_s1": bucket_counts["Assigned_Active_S1"],
            "deferred_s2_s4": bucket_counts["Deferred_S2_S4"],
            "layer_c_pending_gate": bucket_counts["LayerC_Pending_Gate"],
            "excluded_internal_hal_rom_private": bucket_counts["Excluded_Internal_HAL_ROM_Private"],
            "sum_buckets": sum_buckets,
            "total_enumerated_headers": len(all_enumerated),
            "orphan_count": len(all_enumerated) - sum_buckets,
            "duplicate_count": len(all_enumerated) - len(seen_paths),
            "invariant_passed": sum_buckets == len(all_enumerated) and len(all_enumerated) == len(seen_paths),
        },
        "chunk_summary": chunk_summary,
        "escalations": escalations,
        "resolved_escalations": resolved_escalations,
        "soc_capabilities": soc_caps,
        "api_reference_rst": rst_summary,
        "codebase_memory_cross_check": cbm_check,
        "components": component_records,
        "headers": headers_records,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote {args.out} ({len(all_enumerated)} headers, {len(comps)} components, invariant={manifest['accounting_invariant']['invariant_passed']})")
    for ch, meta in chunk_summary.items():
        print(f"  {ch}: {meta['active_s1_headers']:3d} hdrs | {meta['active_s1_loc']:6d} LOC | {meta['cap_status']}")
    print(f"Escalations: {len(escalations)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
