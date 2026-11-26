# Layer C Per-Header Option 2 Classification Rubric (`ADR-010`)

> **Modular Playbook (Layer 1).** Operationalizes [`ADR-010`](../../DECISIONS.md#adr-010-layer-c-scope-option-1--selected-micro-items--mandatory-phase-0-per-header-gate), [`01_ORIGIN_MOTIVATIONS_AND_GOALS.md`](../planning/01_ORIGIN_MOTIVATIONS_AND_GOALS.md), and [`04_CPP_MODULES_POLYFILLS_AND_LAYER_C.md`](../planning/04_CPP_MODULES_POLYFILLS_AND_LAYER_C.md) §4 for all Phase 0 Layer C analysts and independent Red-Team auditors.

---

## 1. Objective & Mandatory User-Approval Gate

Bundled third-party / external-ecosystem stacks in ESP-IDF v6.1 (`bt/host/nimble`, `bt/porting/nimble`, `lwip`, `mbedtls`, `tf-psa-crypto`, `fatfs`, `protobuf-c`, `http_parser`, `pthread`, `esp_libc`, `openthread`) add ~445+ headers if wrapped indiscriminately (**Option 2**: ~1.75×–1.83× effort), whereas selective **Option 1 + approved micro-items + Bounded PSA** keeps effort at ~1.20×–1.25× while unlocking real-world ergonomics.

Per **`ADR-010`**, before any chunk (`C01`–`C18`) is designed, **100% of public headers** across every Layer C component must receive an individual, reasoned per-header recommendation and pass independent audit for final user approval.

---

## 2. Exact 6-Category Classification Taxonomy

Every public header in a Layer C component MUST be assigned exactly **one** label below:

| Classification | Meaning | Criteria & Evidence Required | Target Chunk |
| :--- | :--- | :--- | :--- |
| **`Include-Opt1`** | Wrap/expose core first-class ESP-IDF integration & lifecycle seams (`Option 1` baseline) | Directly provides ESP-IDF port lifecycle, VFS/netif/pthread integration, CRT bundle, or hardware hooks used by first-party apps (e.g., `nimble_port.h`, `esp_sntp.h`, `esp_vfs_fat.h`, `esp_crt_bundle.h`, `esp_pthread.h`). | `C02` / `C09` / `C10` / `C12` / `C17` |
| **`Include-Micro`** | Approved high-ROI tiny RAII wrapper / guard over a selective upstream primitive (`ADR-010`) | Explicitly resolves a high-frequency resource leak, C++ struct safety gap, or thread-safety hazard without dragging in full Option 2 stack internals (e.g., `os_mbuf` RAII owner, LwIP `lwip/sockets.h` RAII socket + `netdb`/`inet` helpers + `tcpip.h` `TcpipCoreLock`, `protobuf-c.h` `UniqueProtobufMessage`). | `C12` / `C13` / `C17` |
| **`Include-Bounded-PSA`** | Bounded TF-PSA-Crypto / MbedTLS 4 API included strictly on-demand for `ProvisioningSecurity`, S0 crypto fallback (`ADR-009` `Signer`/`MacEngine`), and safe key/AEAD lifetimes | Part of MbedTLS 4 primary PSA Crypto surface (`psa/crypto*.h`, key attributes, hash/MAC/cipher/AEAD RAII, key agreement, RNG, `platform_util.h` `mbedtls_platform_zeroize`), **excluding** legacy X.509/TLS structs (`esp-tls` handles TLS) and S1+/S3+ HW-only engines. | `C10` |
| **`Defer-Opt3`** | Valid public upstream API intentionally deferred past v1.0 (`Option 2` territory) | Not needed for real-world ESP-IDF / `motivating-firmware-project` patterns today (e.g., raw NimBLE GATT/GAP/SM/L2CAP service tables superseded by `protocomm_ble_start` + `network_provisioning`), can be revisited in a future release without breaking v1.0 ABIs. | Recorded as `Deferred` |
| **`Exclude-Forever`** | Explicitly excluded from wrapping (`Exclude` baseline) | Superseded by standard ISO C++ (`<cstdio>`, `<atomic>`, `<chrono>`, `<filesystem>`, `<thread>`), wrapped cleanly at a higher first-party ESP-IDF layer (`esp-tls`, `esp_http_client`/`server`, `esp_netif`, `vfs`), or discouraged low-level upstream stack internals (`pbuf`, `tcp_pcb`, `netconn`, `http_parser`, raw `ff.h` `FIL`/`DIR`). | Excluded (`ADR-010`) |
| **`Out-of-S1`** | Gated to `S2`–`S4` targets (`esp32c5/c6/h2/p4/s31`) outside cumulative scope `S1` (`ADR-008`) | Component/header compiles or applies only when `!S0 && !S1` (e.g., `openthread` upstream & port headers, `SOC_IEEE802154_SUPPORTED`-only modules). Verify `soc_caps.h`/CMake gating before tagging! | `Deferred (S3+)` |

---

## 3. Concrete Inclusion & Exclusion Decision Tests

Apply all four tests to every header **after** inspecting both its actual C declarations (via `get_file_outline` / `beruang-lsp-mcp`) and its inbound consumers in `esp-idf-v61` and `motivating-firmware-project` (via `codebase-memory-mcp`):

1. **The ISO C++26 / POSIX Overlap Test:** Does `<cstdint>`, `<cstring>`, `<chrono>`, `<thread>`, `<filesystem>`, or `<charconv>` already provide standard-conforming ergonomics in ESP-IDF GCC `15.2.0`? If YES and the header adds no ESP-specific hardware/core-pinning/stack extension → **`Exclude-Forever`** (defer to STL). Note exceptions like `esp_pthread.h` (adds FreeRTOS stack size & core pinning) or `esp_newlib.h`/heap extensions where ESP-specific hooks matter.
2. **The First-Party IDF Facade Test:** Do `esp_netif`, `esp-tls`, `esp_http_client`, `esp_http_server`, `vfs`, or `protocomm` already act as ESP-IDF's documented public boundary?
   - Example: `http_parser.h` is purely internal plumbing for `esp_http_*` → **`Exclude-Forever`**.
   - Example: `protocomm_ble.h` builds GATT tables internally from `protocomm_ble_name_uuid_t` → raw NimBLE `ble_gatts.h` table builders stay **`Defer-Opt3`**, whereas `nimble_port.h` / `ble_hs.h` host-lifecycle & `os_mbuf` stay **`Include-Opt1`** / **`Include-Micro`**.
3. **The Reference-Repo (`motivating-firmware-project`) Utility Test:** Check `codebase-memory-mcp` on `motivating-firmware-project` (`WifiController`, `WifiOrchestrator`, `NvsWifiStore`, `NvsStore`, `ProvisioningClient`, `ProvisioningSecurity`, etc.). If a primitive solves repeated manual RAII boilerplate, zeroization bugs, or shutdown deadlocks seen in production firmware → favor **`Include-Micro`** or **`Include-Bounded-PSA`** (never blindly exclude without checking `motivating-firmware-project`!).
4. **The Boundary-Only Discipline:** When a 100-header upstream library (`lwip`, `mbedtls`/`tf-psa-crypto`, `nimble`) contains internal config, arch-port macros (`lwip/priv/*`, `arch/*`, `mbedtls/private/*`), or transitive type-definition helpers needed only by compiler builds rather than direct user calls:
   - Do **not** silently drop them out of the count! Every single `.h` file gets a row. Pure internal plumbing headers receive **`Exclude-Forever`** (reason: internal/transitive sub-header) with zero missed files.
   - If classification hinges on an unstated policy preference (e.g., whether an unexpected `tf-psa-crypto` or `esp_libc` extension crosses a user-facing boundary), flag **`escalation_flag: true`** and raise an `ESCALATION_REQUIRED` block for the Orchestrator.

---

## 4. Required Per-Header Record Schema (JSON & Markdown)

Every Layer C shard output JSON (`docs/phase0/shards/L<n>_classification.json`) must emit one object per header matching:

```json
{
  "header_path": "components/lwip/include/apps/sntp/sntp.h",
  "component": "lwip",
  "loc": 142,
  "classification": "Include-Opt1",
  "public_symbols_summary": ["esp_sntp_setoperatingmode", "esp_sntp_init", "esp_sntp_stop"],
  "idf_and_ref_consumers": ["components/esp_netif", "motivating-firmware-project/WifiOrchestrator"],
  "proposed_cpp_surface": "idf_cpp::net::SntpClient (RAII start/stop + std::chrono sync callback)",
  "target_chunk": "C12",
  "s0_s1_relevance": "S0+S1",
  "rationale": "First-party documented ESP-IDF SNTP time sync API; active across S0/S1 with no direct STL replacement.",
  "escalation_flag": false,
  "escalation_note": null
}
```

Mandatory invariants checked deterministically by Python before Stage D/E:
1. Count of rows in `L1..L4` == exact count of public `.h` files enumerated in `tools/phase0/extract_layer_c_inventory.py` (**zero skipped, zero duplicated**).
2. `classification` is strictly one of the 6 enum strings above.
3. Every `Include-*` row specifies a concrete non-empty `proposed_cpp_surface` and valid `target_chunk`.
4. Every `Defer-Opt3` / `Exclude-Forever` / `Out-of-S1` row cites concrete evidence (symbols inspected + IDF/reference-repo consumer check).
