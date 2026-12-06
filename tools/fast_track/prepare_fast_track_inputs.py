#!/usr/bin/env python3
"""
Fast-Track Workstream 1A.0 / 1B.0: Clean-Room Input Packager (`ADR-015`).

Reads Phase 0 manifests, Layer C decisions, and Phase 2 C02B ledger:
  - docs/phase0/idf_v61_header_manifest.json
  - docs/phase0/idf_v61_test_manifest.json
  - docs/phase0/layer_c_decisions.json
  - docs/phase2/ledgers/C02B_test_ledger.json

Emits clean-room segregated JSON files under docs/fast_track/inputs/:
  - <key>_leg2_surface.json  (ZERO test_apps/ paths)
  - <key>_leg1_tests.json    (ZERO idf_cpp* paths)
  - fast_track_stage<stage>_summary.json

Usage:
  python tools/fast_track/prepare_fast_track_inputs.py --stage 1A
  python tools/fast_track/prepare_fast_track_inputs.py --stage 1B
  python tools/fast_track/prepare_fast_track_inputs.py --stage all
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_IDF_PATH = Path(r"${IDF_PATH}")
DEFAULT_OUT_DIR = WORKSPACE_ROOT / "docs" / "fast_track" / "inputs"


STAGE_1A_KEYS = ("event", "timer", "nimble", "http_s1a", "prov")
STAGE_1B_KEYS = ("sec", "tls", "partition", "http_s1b", "ota", "ip", "mdns")


FAST_TRACK_SPECS: dict[str, dict[str, Any]] = {
    # ==========================================================================
    # STAGE 1A — Milestone 1 Unblock (Middle Way 1 Provisioning)
    # ==========================================================================
    "event": {
        "stage": "1A",
        "wave": "1A.1",
        "tier": "Pre-Arbitrated (C02B)",
        "domain": "event",
        "component": "idf_cpp_event",
        "namespace": "idf_cpp::event",
        "chunk_origin": "C02B (Seam #2)",
        "idf_requires": ["idf_cpp_core", "esp_event"],
        "target_conditional_requires": [],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": "docs/phase2/audits/C02B_audit_or_arbiter.md",
        "pre_extracted_ledger": "docs/phase2/ledgers/C02B_test_ledger.json",
        "key_abstractions": (
            "EventLoop (Seam #2, ParentAnchor), DefaultEventLoop / ScopedDefaultEventLoop, "
            "EventLoopView (non-owning, default-invalid), self-unregister UAF-safe refcounted EventSubscription, "
            "aligned stack std::memcpy payload dispatch, post / post_from_isr"
        ),
        "header_rules": {
            "active_exact": [
                "components/esp_event/include/esp_event.h",
                "components/esp_event/include/esp_event_base.h",
            ],
            "deprecated_skipped": [
                {
                    "path": "components/esp_event/include/esp_event_loop.h",
                    "reason": "Deprecated-Skip per C02B_audit_or_arbiter.md §5.2/§6.1 (#warning breaks -Werror; subsumed by esp_event.h)",
                }
            ],
            "layer_c_components": [],
            "layer_c_exact": [],
        },
        "test_components": ["esp_event"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/system/esp_event.rst",
        ],
        "api_guide_rst": [],
    },
    "timer": {
        "stage": "1A",
        "wave": "1A.1",
        "tier": "Pre-Arbitrated (C02B)",
        "domain": "timer",
        "component": "idf_cpp_timer",
        "namespace": "idf_cpp::timer",
        "chunk_origin": "C02B",
        "idf_requires": ["idf_cpp_core", "esp_timer"],
        "target_conditional_requires": [],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": "docs/phase2/audits/C02B_audit_or_arbiter.md",
        "pre_extracted_ledger": "docs/phase2/ledgers/C02B_test_ledger.json",
        "key_abstractions": (
            "SteadyClock (std::chrono), HighResTimer (create() ESP_TIMER_TASK vs create_isr() ESP_TIMER_ISR), "
            "zero ISR heap free, zero COMDAT IRAM template hazard, 1 S2-S4-deferred ETM test excluded"
        ),
        "header_rules": {
            "active_exact": [
                "components/esp_timer/include/esp_timer.h",
            ],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [],
        },
        "test_components": ["esp_timer"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/system/esp_timer.rst",
            "docs/en/api-reference/system/system_time.rst",
        ],
        "api_guide_rst": [],
    },
    "nimble": {
        "stage": "1A",
        "wave": "1A.2",
        "tier": "Tier 1",
        "domain": "nimble",
        "component": "idf_cpp_nimble",
        "namespace": "idf_cpp::bt::nimble",
        "chunk_origin": "C17B (Lifecycle/Buffer) + esp_bt_controller_mem_release",
        "idf_requires": ["idf_cpp_core"],
        "target_conditional_requires": [
            "bt (S0 esp32 & S1 esp32s3 when SOC_BT_SUPPORTED == 1; gated off on S1 esp32s2 where SOC_BT_SUPPORTED == 0)",
            "nvs_flash (when NimBLE bonding store enabled)",
        ],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": (
            "HostSession (async ble_hs_stop/nimble_port_stop safe outside nimble_host, multi-cycle start/stop), "
            "release_classic_bt_memory() (esp_bt_controller_mem_release), UniqueMbuf, BleUuid, BleAddress, "
            "GapService, BondStore / NvsBondStore (raw GATT builder deferred to Stage 2; clean SOC_BT_SUPPORTED == 0 gate on esp32s2)"
        ),
        "header_rules": {
            "active_exact": [
                "components/bt/include/esp32/include/esp_bt.h",
                "components/bt/include/esp32c3/include/esp_bt.h",
            ],
            "active_scope_notes": {
                "components/bt/include/esp32/include/esp_bt.h": "Bounded to esp_bt_controller_mem_release / esp_bt_mem_release & esp_bt_mode_t on S0 (esp32); SOC_BT_SUPPORTED == 0 on esp32s2.",
                "components/bt/include/esp32c3/include/esp_bt.h": "Bounded to esp_bt_controller_mem_release / esp_bt_mem_release & esp_bt_mode_t on S1 (esp32s3 via bt/CMakeLists.txt TARGET_SRC_NAME=esp32c3).",
            },
            "deprecated_skipped": [],
            "layer_c_components": ["bt"],
            "layer_c_exact": [],
        },
        "test_components": ["bt"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/bluetooth/nimble/index.rst",
            "docs/en/api-reference/bluetooth/bt_common.rst",
            "docs/en/api-reference/bluetooth/bt_le.rst",
        ],
        "api_guide_rst": [],
    },
    "http_s1a": {
        "stage": "1A",
        "wave": "1A.2",
        "tier": "Tier 2",
        "domain": "http",
        "component": "idf_cpp_http",
        "namespace": "idf_cpp::http",
        "chunk_origin": "C13 (Partial Stage 1A Server Slice)",
        "idf_requires": ["idf_cpp_core", "esp_http_server"],
        "target_conditional_requires": [],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": (
            "HttpServer, HttpServerConfig (lru_purge_enable, Sec2 stack headroom), "
            "URI & WebSocket handlers, HttpServerView (non-owning external httpd_handle_t borrowing for protocomm_httpd)"
        ),
        "header_rules": {
            "active_exact": [
                "components/esp_http_server/include/esp_http_server.h",
            ],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [],
        },
        "test_components": ["esp_http_server"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/protocols/esp_http_server.rst",
        ],
        "api_guide_rst": [],
    },
    "prov": {
        "stage": "1A",
        "wave": "1A.3",
        "tier": "Tier 1 (Elevated)",
        "domain": "prov",
        "component": "idf_cpp_prov",
        "namespace": "idf_cpp::prov",
        "chunk_origin": "C13 + Registry (espressif/network_provisioning)",
        "idf_requires": [
            "idf_cpp_core",
            "idf_cpp_event",
            "idf_cpp_http",
            "protocomm",
            "protobuf-c",
            "espressif__network_provisioning",
        ],
        "target_conditional_requires": [
            "bt (S0 esp32 & S1 esp32s3 when SOC_BT_SUPPORTED == 1; BleTransport gated off on S1 esp32s2 where SOC_BT_SUPPORTED == 0)",
        ],
        "external_registry_dependencies": [
            {
                "slug": "espressif/network_provisioning",
                "version_constraint": "^1.4.0",
                "verified_latest": "1.4.0",
                "transitive_deps": ["espressif/json_generator ^2.0.0"],
                "seam_contract": (
                    "Middle Way 1: unmodified component-local idf_component.yml; imports public decoupled handlers "
                    "network_provisioning/network_config.h, network_provisioning/network_scan.h, and ctrl.pb-c.h; "
                    "implements self-contained 'prov-ctrl' (0xFF4F) with zero src/network_ctrl.h private symbol coupling; "
                    "ELF dead-strip gate requires 0 network_prov_mgr_* symbols linked."
                ),
                "reference_annex": "docs/phase0/03_C13_REGISTRY_SEAM_ANNEX.md",
            }
        ],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": (
            "UniqueProtobufMessage<T>, typestate ProtocommSession (transport-start-before-endpoint/sec/ver), "
            "Sec2/Sec1/Sec0, 'proto-ver' JSON builder, Middle Way 1 'prov-config' (0xFF52) / 'prov-scan' (0xFF50) / "
            "self-contained 'prov-ctrl' (0xFF4F) + custom 0xFF54+, BleTransport (nu_lookup, keep_ble_on=0, "
            "multi-cycle start/stop, clean disconnect reset), HttpdTransport (port 80 or HttpServerView)"
        ),
        "header_rules": {
            "active_exact": [
                "components/protocomm/include/common/protocomm.h",
                "components/protocomm/include/crypto/srp6a/esp_srp.h",
                "components/protocomm/include/security/protocomm_security.h",
                "components/protocomm/include/security/protocomm_security0.h",
                "components/protocomm/include/security/protocomm_security1.h",
                "components/protocomm/include/security/protocomm_security2.h",
                "components/protocomm/include/transports/protocomm_ble.h",
                "components/protocomm/include/transports/protocomm_console.h",
                "components/protocomm/include/transports/protocomm_httpd.h",
            ],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [
                "components/protobuf-c/protobuf-c/protobuf-c/protobuf-c.h",
            ],
        },
        "test_components": ["protocomm"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/provisioning/protocomm.rst",
            "docs/en/api-reference/provisioning/provisioning.rst",
        ],
        "api_guide_rst": [],
    },
    # ==========================================================================
    # STAGE 1B — Milestone 2 Unblock (Secure OTA & LAN Discovery)
    # ==========================================================================
    "sec": {
        "stage": "1B",
        "wave": "1B.1",
        "tier": "Tier 1",
        "domain": "sec",
        "component": "idf_cpp_sec",
        "namespace": "idf_cpp::sec",
        "chunk_origin": "C10A (Seam #5)",
        "idf_requires": ["idf_cpp_core", "mbedtls", "esp_security", "nvs_flash", "bootloader_support"],
        "target_conditional_requires": [
            "nvs_sec_provider / SOC_HMAC_SUPPORTED / SOC_DIG_SIGN_SUPPORTED (S1 esp32s2/esp32s3)",
        ],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": (
            "Idempotent ensure_psa_initialized() (0 mbedtls_psa_crypto_free per AUD-L3L4-002), PsaKeyHandle, "
            "KeyAttributes, multi-part Hash/MAC/Cipher/AEAD/KDF (abort on drop), sign/verify_hash, "
            "ZeroizedArray/ZeroizedVector, constant_time_equal, Polyfill #6 MacEngine/Signer"
        ),
        "header_rules": {
            "active_exact": [
                "components/esp_security/include/esp_crypto_lock.h",
                "components/esp_security/include/esp_crypto_periph_clk.h",
                "components/esp_security/include/esp_ds.h",
                "components/esp_security/include/esp_ds_err.h",
                "components/esp_security/include/esp_hmac.h",
                "components/nvs_sec_provider/include/nvs_sec_provider.h",
                "components/bootloader_support/include/bootloader_random.h",
            ],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [
                "components/mbedtls/mbedtls/tf-psa-crypto/include/mbedtls/constant_time.h",
                "components/mbedtls/mbedtls/tf-psa-crypto/include/mbedtls/platform_util.h",
                "components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto.h",
                "components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto_sizes.h",
                "components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto_struct.h",
                "components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto_types.h",
                "components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto_values.h",
                "components/mbedtls/port/psa_driver/include/psa_crypto_driver_esp_hmac_opaque.h",
                "components/mbedtls/port/psa_driver/include/psa_crypto_driver_esp_hmac_opaque_contexts.h",
                "components/mbedtls/port/psa_driver/include/psa_crypto_driver_esp_rsa_ds.h",
                "components/mbedtls/port/psa_driver/include/psa_crypto_driver_esp_rsa_ds_contexts.h",
            ],
        },
        "test_components": ["mbedtls", "esp_security"],
        "exclude_non_s0_hw_crypto": True,
        "api_reference_rst": [
            "docs/en/api-reference/protocols/mbedtls.rst",
            "docs/en/api-reference/peripherals/hmac.rst",
            "docs/en/api-reference/peripherals/ds.rst",
            "docs/en/api-reference/storage/nvs_encryption.rst",
        ],
        "api_guide_rst": [],
    },
    "tls": {
        "stage": "1B",
        "wave": "1B.1",
        "tier": "Tier 1",
        "domain": "tls",
        "component": "idf_cpp_tls",
        "namespace": "idf_cpp::tls",
        "chunk_origin": "C10B (Seam #5)",
        "idf_requires": ["idf_cpp_core", "idf_cpp_sec", "esp-tls", "mbedtls", "bootloader_support"],
        "target_conditional_requires": [],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": (
            "TlsSession, TlsConfig, CrtBundle (zero raw mbedtls_ssl_config* / mbedtls_x509_crt* in public .hpp per AUD-L3L4-003), "
            "app-runtime bootloader_support image/flash-encrypt/secure-boot metadata"
        ),
        "header_rules": {
            "active_exact": [
                "components/esp-tls/esp-tls-crypto/esp_tls_crypto.h",
                "components/esp-tls/esp_tls.h",
                "components/esp-tls/esp_tls_custom_stack.h",
                "components/esp-tls/esp_tls_errors.h",
                "components/bootloader_support/include/bootloader_clock.h",
                "components/bootloader_support/include/bootloader_common.h",
                "components/bootloader_support/include/bootloader_mem.h",
                "components/bootloader_support/include/bootloader_memory_utils.h",
                "components/bootloader_support/include/bootloader_util.h",
                "components/bootloader_support/include/esp_app_format.h",
                "components/bootloader_support/include/esp_flash_data_types.h",
                "components/bootloader_support/include/esp_flash_encrypt.h",
                "components/bootloader_support/include/esp_flash_partitions.h",
                "components/bootloader_support/include/esp_image_format.h",
                "components/bootloader_support/include/esp_secure_boot.h",
            ],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [
                "components/mbedtls/esp_crt_bundle/include/esp_crt_bundle.h",
            ],
        },
        "test_components": ["esp-tls", "bootloader_support"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/protocols/esp_tls.rst",
            "docs/en/api-reference/system/bootloader_image_format.rst",
        ],
        "api_guide_rst": [],
    },
    "partition": {
        "stage": "1B",
        "wave": "1B.2",
        "tier": "Tier 2",
        "domain": "partition",
        "component": "idf_cpp_partition",
        "namespace": "idf_cpp::storage",
        "chunk_origin": "C09 (Seam #4 Micro-Slice)",
        "idf_requires": ["idf_cpp_core", "esp_partition"],
        "target_conditional_requires": [],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": "Partition view, PartitionIterator, find_first/find, RAII PartitionMmapGuard",
        "header_rules": {
            "active_exact": [
                "components/esp_partition/include/esp_partition.h",
            ],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [],
        },
        "test_components": ["esp_partition"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/storage/partition.rst",
        ],
        "api_guide_rst": [
            "docs/en/api-guides/partition-tables.rst",
        ],
    },
    "http_s1b": {
        "stage": "1B",
        "wave": "1B.2",
        "tier": "Tier 2",
        "domain": "http",
        "component": "idf_cpp_http",
        "namespace": "idf_cpp::http",
        "chunk_origin": "C13 (Stage 1B Complete)",
        "idf_requires": [
            "idf_cpp_core",
            "idf_cpp_tls",
            "esp_http_server",
            "esp_https_server",
            "esp_http_client",
            "tcp_transport",
        ],
        "target_conditional_requires": [],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": "HttpsServer, HttpClient (std::chrono timeouts, streaming/events), TransportTcp/TransportSsl/TransportWs",
        "header_rules": {
            "active_exact": [
                "components/esp_https_server/include/esp_https_server.h",
                "components/esp_http_client/include/esp_http_client.h",
                "components/tcp_transport/include/esp_transport.h",
                "components/tcp_transport/include/esp_transport_socks_proxy.h",
                "components/tcp_transport/include/esp_transport_ssl.h",
                "components/tcp_transport/include/esp_transport_tcp.h",
                "components/tcp_transport/include/esp_transport_ws.h",
            ],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [],
        },
        "test_components": ["esp_http_client", "tcp_transport", "esp_https_server"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/protocols/esp_https_server.rst",
            "docs/en/api-reference/protocols/esp_http_client.rst",
        ],
        "api_guide_rst": [],
    },
    "ota": {
        "stage": "1B",
        "wave": "1B.2",
        "tier": "Tier 1",
        "domain": "ota",
        "component": "idf_cpp_ota",
        "namespace": "idf_cpp::ota",
        "chunk_origin": "C09 + C13",
        "idf_requires": [
            "idf_cpp_core",
            "idf_cpp_partition",
            "idf_cpp_http",
            "idf_cpp_tls",
            "app_update",
            "esp_https_ota",
        ],
        "target_conditional_requires": [],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": (
            "OtaUpdateSession (begin/write/end/abort/set_boot_partition), mark_app_valid_cancel_rollback(), "
            "BootPartitionInfo, HttpsOtaClient (pull OTA), push-OTA HttpsServer receiver helper"
        ),
        "header_rules": {
            "active_exact": [
                "components/app_update/include/esp_ota_ops.h",
                "components/esp_https_ota/include/esp_https_ota.h",
            ],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [],
        },
        "test_components": ["app_update", "esp_https_ota"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/system/ota.rst",
            "docs/en/api-reference/system/esp_https_ota.rst",
        ],
        "api_guide_rst": [],
    },
    "ip": {
        "stage": "1B",
        "wave": "1B.3",
        "tier": "Tier 2",
        "domain": "ip",
        "component": "idf_cpp_ip",
        "namespace": "idf_cpp::net",
        "chunk_origin": "C12 (Seam #3 Micro-Slice)",
        "idf_requires": ["idf_cpp_core", "lwip"],
        "target_conditional_requires": [],
        "external_registry_dependencies": [],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": "constexpr Ipv4Address, Ipv6Address, IpAddress (<charconv> parse/format, LwIP/esp_netif interop, zero <format>)",
        "header_rules": {
            "active_exact": [],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [
                "components/lwip/lwip/src/include/lwip/err.h",
                "components/lwip/lwip/src/include/lwip/inet.h",
                "components/lwip/lwip/src/include/lwip/ip4_addr.h",
                "components/lwip/lwip/src/include/lwip/ip6_addr.h",
                "components/lwip/lwip/src/include/lwip/ip_addr.h",
            ],
        },
        "test_components": ["lwip"],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [],
        "api_guide_rst": [
            "docs/en/api-guides/lwip.rst",
        ],
    },
    "mdns": {
        "stage": "1B",
        "wave": "1B.3",
        "tier": "Tier 2",
        "domain": "mdns",
        "component": "idf_cpp_mdns",
        "namespace": "idf_cpp::mdns",
        "chunk_origin": "C13 + Registry (espressif/mdns)",
        "idf_requires": ["idf_cpp_core", "idf_cpp_ip", "espressif__mdns"],
        "target_conditional_requires": [],
        "external_registry_dependencies": [
            {
                "slug": "espressif/mdns",
                "version_constraint": "^1.15.1",
                "verified_latest": "1.15.1",
                "transitive_deps": [],
                "seam_contract": "Component-local idf_component.yml wrapping mdns.h (ServiceDaemon, ScopedService, TxtItem span, QueryResults/BrowseHandle)",
                "reference_annex": "docs/phase0/03_C13_REGISTRY_SEAM_ANNEX.md",
            }
        ],
        "pre_arbitrated_doc": None,
        "pre_extracted_ledger": None,
        "key_abstractions": "RAII ServiceDaemon, ScopedService, TxtItem span (NULL vs empty), RAII QueryResults/BrowseHandle",
        "header_rules": {
            "active_exact": [],
            "deprecated_skipped": [],
            "layer_c_components": [],
            "layer_c_exact": [],
        },
        "test_components": [],
        "exclude_non_s0_hw_crypto": False,
        "api_reference_rst": [
            "docs/en/api-reference/protocols/mdns.rst",
        ],
        "api_guide_rst": [],
    },
}


def verify_rst_paths(idf_root: Path, paths: list[str]) -> list[str]:
    missing = [p for p in paths if not (idf_root / p).is_file()]
    if missing:
        raise FileNotFoundError(f"Missing ESP-IDF .rst path(s): {missing}")
    return paths


def collect_leg1_files_for_components(
    idf_root: Path,
    components: list[str],
    suites: list[dict[str, Any]],
) -> dict[str, Any]:
    test_apps_roots: set[str] = set()
    subapps: set[str] = set()
    source_files: set[str] = set()
    pytest_files: set[str] = set()
    build_rules_files: set[str] = set()

    for comp in components:
        ta_dir = idf_root / "components" / comp / "test_apps"
        if not ta_dir.is_dir():
            continue
        test_apps_roots.add(f"components/{comp}/test_apps")
        source_files.update(
            p.relative_to(idf_root).as_posix()
            for p in ta_dir.rglob("*")
            if p.is_file() and p.suffix in (".c", ".cpp")
        )
        pytest_files.update(
            p.relative_to(idf_root).as_posix()
            for p in ta_dir.rglob("pytest_*.py")
            if p.is_file()
        )
        build_rules_files.update(
            p.relative_to(idf_root).as_posix()
            for p in ta_dir.rglob(".build-test-rules.yml")
            if p.is_file()
        )
        for s in suites:
            if s["component"] == comp:
                subapps.update(s.get("subapps", []))

    return {
        "test_apps_roots": sorted(test_apps_roots),
        "subapps": sorted(subapps),
        "source_files": sorted(source_files),
        "pytest_files": sorted(pytest_files),
        "build_test_rules_files": sorted(build_rules_files),
    }


def build_stage_inputs(stage: str, idf_root: Path, out_dir: Path) -> dict[str, Any]:
    hm = json.loads((WORKSPACE_ROOT / "docs" / "phase0" / "idf_v61_header_manifest.json").read_text(encoding="utf-8"))
    tm = json.loads((WORKSPACE_ROOT / "docs" / "phase0" / "idf_v61_test_manifest.json").read_text(encoding="utf-8"))
    lc = json.loads((WORKSPACE_ROOT / "docs" / "phase0" / "layer_c_decisions.json").read_text(encoding="utf-8"))
    c02b_ledger = json.loads(
        (WORKSPACE_ROOT / "docs" / "phase2" / "ledgers" / "C02B_test_ledger.json").read_text(encoding="utf-8")
    )

    hm_by_path: dict[str, dict[str, Any]] = {h["path"]: h for h in hm["headers"]}
    lc_included_by_path: dict[str, dict[str, Any]] = {
        r["header_path"]: r for r in lc["headers"] if r["classification"].startswith("Include-")
    }
    lc_included_by_comp: dict[str, list[dict[str, Any]]] = {}
    for r in lc["headers"]:
        if r["classification"].startswith("Include-"):
            lc_included_by_comp.setdefault(r["component"], []).append(r)

    keys = STAGE_1A_KEYS if stage == "1A" else STAGE_1B_KEYS
    unit_summaries: dict[str, Any] = {}

    for key in keys:
        spec = FAST_TRACK_SPECS[key]
        rules = spec["header_rules"]
        scope_notes = rules.get("active_scope_notes", {})

        # ------------------------------------------------------------------
        # 1. Leg-2 Surface JSON (ZERO test_apps/ paths)
        # ------------------------------------------------------------------
        active_records: list[dict[str, Any]] = []
        for hp in sorted(rules["active_exact"]):
            h = hm_by_path.get(hp)
            if h is None:
                raise KeyError(f"[{key}] Active header not found in header manifest: {hp}")
            if not (idf_root / hp).is_file():
                raise FileNotFoundError(f"[{key}] Active header missing on disk: {idf_root / hp}")
            rec: dict[str, Any] = {
                "path": h["path"],
                "idf_component": h["component"],
                "loc": h["loc"],
                "size_bytes": h["size_bytes"],
                "soc_tier": h["soc_tier"],
                "in_doxyfile": h["in_doxyfile"],
                "doxyfile_targets": h["doxyfile_targets"],
                "target_domain": spec["domain"],
                "target_component": spec["component"],
                "rationale": h["rationale"],
            }
            if hp in scope_notes:
                rec["scope_note"] = scope_notes[hp]
            active_records.append(rec)

        deprecated_records: list[dict[str, Any]] = []
        for dep in rules.get("deprecated_skipped", []):
            hp = dep["path"]
            h = hm_by_path.get(hp)
            if h is None:
                raise KeyError(f"[{key}] Deprecated header not found in header manifest: {hp}")
            deprecated_records.append(
                {
                    "path": h["path"],
                    "idf_component": h["component"],
                    "loc": h["loc"],
                    "reason": dep["reason"],
                }
            )

        lc_rows: list[dict[str, Any]] = []
        seen_lc_paths: set[str] = set()
        for comp in rules.get("layer_c_components", []):
            for r in lc_included_by_comp.get(comp, []):
                if r["header_path"] not in seen_lc_paths:
                    seen_lc_paths.add(r["header_path"])
                    lc_rows.append(r)
        for hp in rules.get("layer_c_exact", []):
            r = lc_included_by_path.get(hp)
            if r is None:
                raise KeyError(f"[{key}] Layer C header not approved Include-* in layer_c_decisions.json: {hp}")
            if hp not in seen_lc_paths:
                seen_lc_paths.add(hp)
                lc_rows.append(r)

        lc_records: list[dict[str, Any]] = []
        for r in sorted(lc_rows, key=lambda x: x["header_path"]):
            hp = r["header_path"]
            if not (idf_root / hp).is_file():
                raise FileNotFoundError(f"[{key}] Layer C header missing on disk: {idf_root / hp}")
            lc_records.append(
                {
                    "path": hp,
                    "idf_component": r["component"],
                    "loc": r["loc"],
                    "classification": r["classification"],
                    "s0_s1_relevance": r["s0_s1_relevance"],
                    "target_domain": spec["domain"],
                    "target_component": spec["component"],
                    "proposed_cpp_surface": r["proposed_cpp_surface"],
                    "public_symbols_summary": r["public_symbols_summary"],
                    "rationale": r["rationale"],
                }
            )

        api_ref_rst = verify_rst_paths(idf_root, spec["api_reference_rst"])
        api_guide_rst = verify_rst_paths(idf_root, spec["api_guide_rst"])

        leg2_payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "fast_track_key": key,
            "stage": spec["stage"],
            "wave": spec["wave"],
            "tier": spec["tier"],
            "chunk_origin": spec["chunk_origin"],
            "esp_idf_root": str(idf_root),
            "clean_room_boundary": "Leg-2 architect/completeness surface ONLY; blind test extraction paths are strictly excluded.",
            "component_spec": {
                "domain": spec["domain"],
                "component": spec["component"],
                "namespace": spec["namespace"],
                "idf_requires": spec["idf_requires"],
                "target_conditional_requires": spec["target_conditional_requires"],
                "key_abstractions": spec["key_abstractions"],
                "pre_arbitrated_doc": spec["pre_arbitrated_doc"],
            },
            "header_accounting": {
                "active_headers_count": len(active_records),
                "active_headers_loc": sum(r["loc"] for r in active_records),
                "deprecated_skipped_count": len(deprecated_records),
                "deprecated_skipped_loc": sum(r["loc"] for r in deprecated_records),
                "layer_c_included_count": len(lc_records),
                "layer_c_included_loc": sum(r["loc"] for r in lc_records),
                "total_in_scope_headers": len(active_records) + len(lc_records),
                "total_in_scope_loc": sum(r["loc"] for r in active_records) + sum(r["loc"] for r in lc_records),
            },
            "external_registry_dependencies": spec["external_registry_dependencies"],
            "esp_idf_rst_docs": {
                "api_reference": api_ref_rst,
                "api_guides": api_guide_rst,
            },
            "active_headers": active_records,
            "deprecated_skipped_headers": deprecated_records,
            "layer_c_headers": lc_records,
        }

        leg2_path = out_dir / f"{key}_leg2_surface.json"
        leg2_text = json.dumps(leg2_payload, indent=2)
        if "test_apps" in leg2_text:
            raise AssertionError(f"Clean-room violation: 'test_apps' leaked into {leg2_path}")
        leg2_path.write_text(leg2_text + "\n", encoding="utf-8")

        # ------------------------------------------------------------------
        # 2. Leg-1 Tests JSON (ZERO idf_cpp* paths)
        # ------------------------------------------------------------------
        test_comps = list(spec["test_components"])
        raw_tcs = [t for t in tm["test_cases"] if t["component"] in test_comps]
        raw_other = [o for o in tm["other_unity_macros_list"] if o["component"] in test_comps]

        if spec["exclude_non_s0_hw_crypto"]:
            excluded_hw = [t for t in raw_tcs if t["compatibility"] == "non-S0-HW-crypto-excluded"]
            tcs_in_scope = [t for t in raw_tcs if t["compatibility"] != "non-S0-HW-crypto-excluded"]
        else:
            excluded_hw = []
            tcs_in_scope = raw_tcs

        compat_cnt = Counter(t["compatibility"] for t in tcs_in_scope)
        s0_cnt = compat_cnt.get("S0-compatible", 0)
        s1_cnt = compat_cnt.get("S1-only", 0)
        s2_s4_cnt = compat_cnt.get("S2-S4-deferred", 0)
        active_s0_s1_cnt = s0_cnt + s1_cnt
        other_by_macro = dict(sorted(Counter(o["macro"] for o in raw_other).items()))

        file_info = collect_leg1_files_for_components(idf_root, test_comps, tm["suites"])

        pre_ledger_info: dict[str, Any] | None = None
        if spec["pre_extracted_ledger"] is not None:
            pre_tcs = [
                t
                for t in (c02b_ledger.get("test_cases", []) + c02b_ledger.get("deferred_test_cases", []))
                if t.get("component") in test_comps
            ]
            pre_ledger_info = {
                "ledger_path": spec["pre_extracted_ledger"],
                "reusable_status": "Gate-2 verified C02B ledger covers all test specs for this component",
                "pre_extracted_total": len(pre_tcs),
                "pre_extracted_active_s0_s1": sum(
                    1 for t in pre_tcs if t.get("compatibility") in ("S0-compatible", "S1-only")
                ),
                "pre_extracted_s2_s4_deferred": sum(
                    1 for t in pre_tcs if t.get("compatibility") == "S2-S4-deferred"
                ),
            }

        leg1_payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "fast_track_key": key,
            "stage": spec["stage"],
            "wave": spec["wave"],
            "esp_idf_root": str(idf_root),
            "clean_room_boundary": "Leg-1 blind test extraction input ONLY; C++ library component paths are strictly excluded.",
            "idf_components_in_scope": test_comps,
            "pre_extracted_ledger": pre_ledger_info,
            "test_apps_roots": file_info["test_apps_roots"],
            "subapps": file_info["subapps"],
            "source_files": file_info["source_files"],
            "pytest_files": file_info["pytest_files"],
            "build_test_rules_files": file_info["build_test_rules_files"],
            "expected_counts": {
                "active_s0_s1_test_cases": active_s0_s1_cnt,
                "s0_compatible": s0_cnt,
                "s1_only": s1_cnt,
                "s2_s4_deferred": s2_s4_cnt,
                "total_test_cases_in_scope": len(tcs_in_scope),
                "excluded_non_s0_hw_crypto": len(excluded_hw),
                "other_unity_macros_in_scope": len(raw_other),
                "other_unity_macros_by_kind": other_by_macro,
            },
            "excluded_non_s0_hw_crypto_test_cases": sorted(excluded_hw, key=lambda x: (x["file"], x["line"])),
            "test_cases": sorted(tcs_in_scope, key=lambda x: (x["file"], x["line"])),
            "other_unity_macros": sorted(raw_other, key=lambda x: (x["file"], x["line"])),
        }

        leg1_path = out_dir / f"{key}_leg1_tests.json"
        leg1_text = json.dumps(leg1_payload, indent=2)
        if "idf_cpp" in leg1_text:
            raise AssertionError(f"Clean-room violation: 'idf_cpp' leaked into {leg1_path}")
        leg1_path.write_text(leg1_text + "\n", encoding="utf-8")

        unit_summaries[key] = {
            "stage": spec["stage"],
            "wave": spec["wave"],
            "component": spec["component"],
            "active_headers": len(active_records),
            "active_loc": sum(r["loc"] for r in active_records),
            "deprecated_skipped_headers": len(deprecated_records),
            "layer_c_headers": len(lc_records),
            "layer_c_loc": sum(r["loc"] for r in lc_records),
            "external_registry_deps": [d["slug"] for d in spec["external_registry_dependencies"]],
            "tests_active_s0_s1": active_s0_s1_cnt,
            "tests_s0_compatible": s0_cnt,
            "tests_s1_only": s1_cnt,
            "tests_s2_s4_deferred": s2_s4_cnt,
            "tests_other_unity": len(raw_other),
            "source_files_count": len(file_info["source_files"]),
            "pre_extracted_ledger": spec["pre_extracted_ledger"],
        }

    # Exact Stage 1A sanity assertions against 10_STAGE_1A_1B_FAST_TRACK_PLAN.md §4.1
    if stage == "1A":
        assert unit_summaries["event"]["active_headers"] == 2
        assert unit_summaries["event"]["deprecated_skipped_headers"] == 1
        assert unit_summaries["event"]["tests_s0_compatible"] == 59
        assert unit_summaries["timer"]["active_headers"] == 1
        assert unit_summaries["timer"]["tests_s0_compatible"] == 35
        assert unit_summaries["timer"]["tests_s2_s4_deferred"] == 1
        assert unit_summaries["nimble"]["layer_c_headers"] == 14
        assert unit_summaries["nimble"]["layer_c_loc"] == 3980
        assert unit_summaries["nimble"]["active_headers"] == 2  # esp32 + esp32c3(esp32s3) esp_bt.h
        assert unit_summaries["nimble"]["tests_s0_compatible"] == 7
        assert unit_summaries["http_s1a"]["active_headers"] == 1
        assert unit_summaries["http_s1a"]["tests_s0_compatible"] == 10
        assert unit_summaries["prov"]["active_headers"] == 9
        assert unit_summaries["prov"]["active_loc"] == 1112
        assert unit_summaries["prov"]["layer_c_headers"] == 1
        assert unit_summaries["prov"]["layer_c_loc"] == 1110
        assert unit_summaries["prov"]["tests_s0_compatible"] == 29

    summary_payload = {
        "schema_version": "1.0.0",
        "reference_plan": "docs/planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md",
        "stage": stage,
        "units_count": len(keys),
        "units": unit_summaries,
        "totals": {
            "active_headers": sum(u["active_headers"] for u in unit_summaries.values()),
            "active_loc": sum(u["active_loc"] for u in unit_summaries.values()),
            "deprecated_skipped_headers": sum(u["deprecated_skipped_headers"] for u in unit_summaries.values()),
            "layer_c_headers": sum(u["layer_c_headers"] for u in unit_summaries.values()),
            "layer_c_loc": sum(u["layer_c_loc"] for u in unit_summaries.values()),
            "tests_active_s0_s1": sum(u["tests_active_s0_s1"] for u in unit_summaries.values()),
            "tests_s0_compatible": sum(u["tests_s0_compatible"] for u in unit_summaries.values()),
            "tests_s1_only": sum(u["tests_s1_only"] for u in unit_summaries.values()),
            "tests_s2_s4_deferred": sum(u["tests_s2_s4_deferred"] for u in unit_summaries.values()),
            "tests_other_unity": sum(u["tests_other_unity"] for u in unit_summaries.values()),
        },
        "assertions_passed": True,
    }
    summary_path = out_dir / f"fast_track_stage{stage}_summary.json"
    summary_path.write_text(json.dumps(summary_payload, indent=2) + "\n", encoding="utf-8")
    return summary_payload


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Prepare clean-room Fast-Track Leg-1 and Leg-2 JSON inputs (ADR-015)."
    )
    parser.add_argument(
        "--stage",
        choices=("1A", "1B", "all"),
        default="1A",
        help="Fast-track stage to package (default: 1A).",
    )
    parser.add_argument("--idf-path", type=Path, default=DEFAULT_IDF_PATH)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    idf_root = args.idf_path.resolve()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    stages = ("1A", "1B") if args.stage == "all" else (args.stage,)
    for st in stages:
        summary = build_stage_inputs(st, idf_root, out_dir)
        t = summary["totals"]
        print(
            f"[OK] Stage {st}: generated {summary['units_count'] * 2} clean-room JSON files + "
            f"fast_track_stage{st}_summary.json in {out_dir}"
        )
        print(
            f"  Headers : {t['active_headers']} active ({t['active_loc']} LOC), "
            f"{t['deprecated_skipped_headers']} deprecated-skip, "
            f"{t['layer_c_headers']} Layer C ({t['layer_c_loc']} LOC)"
        )
        print(
            f"  Tests   : {t['tests_active_s0_s1']} active S0+S1 "
            f"({t['tests_s0_compatible']} S0 + {t['tests_s1_only']} S1), "
            f"{t['tests_s2_s4_deferred']} S2-S4-deferred, "
            f"{t['tests_other_unity']} other Unity macros"
        )
        for k, u in summary["units"].items():
            print(
                f"    - {k:9s} ({u['component']:20s}): "
                f"active={u['active_headers']} ({u['active_loc']} LOC), "
                f"layer_c={u['layer_c_headers']} ({u['layer_c_loc']} LOC), "
                f"tests={u['tests_active_s0_s1']} active ({u['tests_s0_compatible']} S0, "
                f"{u['tests_s1_only']} S1, {u['tests_s2_s4_deferred']} def, {u['tests_other_unity']} other), "
                f"src_files={u['source_files_count']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
