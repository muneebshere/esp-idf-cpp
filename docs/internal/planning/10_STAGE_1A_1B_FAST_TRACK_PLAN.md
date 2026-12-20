# 10 — Consumer Vertical Fast-Track Execution Plan (Stage 1A → Stage 1B, `ADR-015`)

> [!IMPORTANT]
> **Cold-Start & Goal-Pivot Execution Contract.**
> This document is the authoritative, self-contained execution specification for delivering link-complete, hardware-usable C++26 components to [`motivating-firmware-project`](../../../motivating-firmware-project) in strict sequence **Stage 1A (`v0.2.0-stage1a`) → Stage 1B (`v0.3.0-stage1b`)**, per **`ADR-015`**, before resuming the remaining Cumulative S1 + Option 1 Mode B+ scope (`Stage 2`).
>
> **Coordinator & Delegation Model Policy (`DELEGATION_STRATEGY_AND_GUIDELINES.md` §1–§2, Option 1A):**
> - Run the primary Coordinator on **`Gemini 4 Neon (Medium)`** by default to cut Coordinator thinking-token burn ~`1.8×–2.6×` per turn.
> - Because `invoke_subagent(Model="inherit")` snapshots the active model + effort at launch time and locks it for the subagent's lifetime, **batch Tier-1 Red-Team Audits / Arbiters (`nimble`, `prov`, `sec`/`tls`, `ota`) and Leg-4 Parity Audits into clean checkpoints: pause and ask the user to switch the UI model selector to `Gemini 4 Neon (High)` right before spawning those `'inherit'` subagents**, then immediately notify the user once launched so the selector can return to `Neon (Medium)`. *(Pre-arbitrated Wave 1A.1 `event`/`timer` compliance checks and bounded Tier-2 reviews [`http` server slice, `partition`, `ip`, `mdns`] may run directly on `'inherit'` under `Neon (Medium)`, escalating to `Neon (High)` only if a subtle lifetime/concurrency hazard arises.)*
> - Default worker subagents to **`Model="flash"`** (`gemini-4-hydrogen-tiered-high`), reserving **`Model="pro"`** (`gemini-4-hydrogen-tiered-xhigh`) **selectively and judiciously** where upfront `xhigh` reasoning yields net long-term quota savings by preventing multi-turn rework cascades (specifically Tier-1 `ft-leg2-implementer` architecture/state-machine work on `nimble`, `prov`, `sec`/`tls`, `ota`, dense stateful/crypto `Leg-3` suites if needed, or 1-step escalation if `'flash'` stalls after 1 retry).

---

## 0. Mission Statement, Consumer Target Profile & Non-Goals

### Mission
Deliver two prioritized, vertically complete (`CMakeLists.txt` + `.hpp` + `.cpp` + Tier-B `docs/api/<domain>.md` + Contract-Anchored 3-Leg mirrored Unity tests + S0/S1 compiler/lint/IWYU + QEMU/HIL + ELF/size gates) slices on `main`, keeping `main` **100% link-complete** at every tag:
1. **Stage 1A (`v0.2.0-stage1a`) — Unblocks Consumer Milestone 1 (Middle Way 1 Provisioning):** `idf_cpp_event`, `idf_cpp_timer`, `idf_cpp_nimble` (lifecycle/buffers), `idf_cpp_http` (Stage 1A server slice), and `idf_cpp_prov` (`protocomm` + `protobuf-c` + unmodified `espressif/network_provisioning` `^1.4.0` BLE + SoftAP HTTP transports).
2. **Stage 1B (`v0.3.0-stage1b`) — Unblocks Consumer Milestone 2 (Secure OTA & LAN Discovery):** `idf_cpp_sec` (Bounded PSA + Polyfill #6), `idf_cpp_tls` (`esp-tls` + `CrtBundle`), `idf_cpp_partition` (minimal `esp_partition.h`), `idf_cpp_http` (Stage 1B HTTPS server/client + `tcp_transport`), `idf_cpp_ota` (dual-partition streaming/rollback + pull/push HTTPS OTA), `idf_cpp_ip` (`IpAddress` vocabulary), and `idf_cpp_mdns` (`espressif/mdns` `^1.15.1`).
3. **Stage 2 (Resume S1 / Option 1 Remainder):** Unpark `wip/phase2-wave2a-contracts`, finish remaining Mode B+ contracts & Leg-1 ledgers (`09_PHASE_2_EXECUTION_PLAN.md` + Phase 3), lock remaining seams via Phase 4 `/swarm`, complete Phase 5 Dual Global Audit, and execute Phase 6 implementation waves.

### Primary Consumer Profile & Resource Constraints (`motivating-firmware-project`)
- **Primary Hardware (`S0`):** Classic `esp32` (`ESP32-D0WD-V3`), 4 MB Flash, dual `1700K` OTA partitions, baseline consumer headroom `~122 KB` free Flash *(before reclaiming `<format>`)* and `~17 KB` free IRAM.
- **Secondary Compile Targets (`S1`):** `esp32s2` (note `SOC_BT_SUPPORTED == 0`, no BLE), `esp32s3` (`SOC_BT_SUPPORTED == 1`, HW crypto).
- **Mandatory Binary Hygiene Gates:**
  - `0` `<iostream>`, `0` default `<format>`, `0` float `<charconv>`, `0` exceptions/RTTI/`__cxa_*` (`-std=gnu++26 -fno-exceptions -fno-rtti`).
  - `0` `.value()`, `0` GNU `({...})` in `.hpp`, `0` Flash vtable dispatch in ISR/IRAM, `0` external-linkage `IRAM_ATTR` templates (`CHARTER-004`).
  - `CONFIG_HEAP_PLACE_FUNCTION_INTO_FLASH=y` compatible; never disable `CONFIG_LOG_IN_IRAM`, `CONFIG_ESP_SYSTEM_IN_IRAM`, or `CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM` on `esp32` (`AGENTS.md` §3.7).
  - Track `idf.py size-components` Flash and IRAM deltas explicitly at both `v0.2.0-stage1a` and `v0.3.0-stage1b`.

### Explicit Non-Goals
- **Do NOT** leave header-only unlinked driver stubs or incomplete components on `main` (unparked Phase 2 contracts remain on `wip/phase2-wave2a-contracts` until Stage 2).
- **Do NOT** implement raw custom NimBLE GATT service-table builders (`ble_gatt_svc_def`), full `esp_netif`/`esp_eth`/LwIP sockets, full NVS/VFS/FatFS/SDMMC wrappers, `espressif/mqtt`, `espressif/esp-modbus`, or `esp_local_ctrl` during Stage 1A/1B.
- **Do NOT** start Stage 1B until Stage 1A passes all sign-off gates (`v0.2.0-stage1a`), and **do NOT** start Stage 2 until Stage 1B passes all sign-off gates (`v0.3.0-stage1b`).
- **Do NOT** modify read-only external repos (`${IDF_PATH}`, `${MOTIVATING_PROJECT_PATH}`, `beruang-lsp-mcp`).

---

## 1. Cold-Start Orientation & Asset Reuse Inventory

### Essential Reading Checklist (Turn 1)
1. [`AGENTS.md`](../../../AGENTS.md)
2. [`docs/DECISIONS.md`](../../DECISIONS.md) (`ADR-001`–`ADR-015`)
3. [`docs/DELEGATION_STRATEGY_AND_GUIDELINES.md`](../DELEGATION_STRATEGY_AND_GUIDELINES.md)
4. [`docs/phase1/01_CPP_CORE_CHARTER.md`](../phase1/01_CPP_CORE_CHARTER.md) (§1.2–§1.5, §4 Archetypes 1–12)
5. [`docs/playbooks/MCP_TOOLING_PLAYBOOK.md`](../playbooks/MCP_TOOLING_PLAYBOOK.md), [`ENVIRONMENT_AND_SHELL_PLAYBOOK.md`](../playbooks/ENVIRONMENT_AND_SHELL_PLAYBOOK.md), [`INDEPENDENT_AUDIT_PLAYBOOK.md`](../playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md)
6. [`docs/phase0/03_C13_REGISTRY_SEAM_ANNEX.md`](../phase0/03_C13_REGISTRY_SEAM_ANNEX.md) & [`docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md`](../phase0/04_LAYER_C_PER_HEADER_AUDIT.md)
7. [`docs/phase2/audits/C02B_audit_or_arbiter.md`](../phase2/audits/C02B_audit_or_arbiter.md) *(Section §5.2–§5.3 locks `idf_cpp_event` and `idf_cpp_timer` immediately)*
8. [`docs/api/core.md`](../../api/core.md), [`tools/lint_charter.py`](../../../tools/lint_charter.py), [`tools/phase1/strip_hpp_bodies.py`](../../../tools/phase1/strip_hpp_bodies.py)

### Pre-Existing Assets Already Completed & Preserved on `main`
- **WS 2.0 Tooling:** `tools/phase2/prepare_phase2_inputs.py`, `tools/phase2/verify_phase2_gates.py`, `tools/lint_charter.py --compile-commands`.
- **Gate-2 Verified Leg-1 Ledgers:** `docs/phase2/ledgers/{C01_rem,C02A,C02B,C03}_test_ledger.json` (`C04_test_ledger.json` also on disk). Notably `C02B_test_ledger.json` already contains all `59` `esp_event` and `35` `esp_timer` (+ `1` `S2-S4-deferred`) S0 test specs for Stage 1A Wave 1A.1.
- **Wave 2A Neon Arbitrations:** `docs/phase2/audits/{C01_rem,C02A,C02B}_audit_or_arbiter.md`. `C02B_audit_or_arbiter.md` already reconciled all completeness/safety invariants for `idf_cpp_event` and `idf_cpp_timer`.
- **Parked Branch (`wip/phase2-wave2a-contracts`):** Holds `idf_cpp_{sys,efuse,console}`, partial `idf_cpp_rtos`, and `C01_rem_design_report.md` untouched until Stage 2.

---

## 2. Four Upfront Cross-Domain Seam Locks (Zero Stage 2 Rework)

To maintain `ADR-006` rework immunity while shipping Stage 1A → 1B vertically, all 4 touched cross-domain seams are locked up front with zero temporary shim types:

1. **Seam #2 (`idf_cpp::event` — `components/idf_cpp_event/`):**
   - Locked verbatim by [`docs/phase2/audits/C02B_audit_or_arbiter.md`](../phase2/audits/C02B_audit_or_arbiter.md) §5.2: `REQUIRES idf_cpp_core esp_event` *(strictly acyclic, zero `idf_cpp_rtos` dependency)*.
   - `EventLoop` (`unique_ptr<ParentAnchor<EventLoopTag>>` via `new (std::nothrow)` in `src/event.cpp`), `DefaultEventLoop` / `ScopedDefaultEventLoop`, copyable `EventLoopView` (invalid when default-constructed; `DefaultEventLoop::view()` binds immortal default `ParentAnchor`), self-unregister UAF-safe refcounted `EventSubscription` (`ChildHandle`), and aligned stack `std::memcpy` payload trampoline.
2. **Seam #3 Micro-Slice (`idf_cpp::net::IpAddress` — `components/idf_cpp_ip/`):**
   - Minimal foundational component (`include/idf_cpp/net/ip_address.hpp`, namespace `idf_cpp::net`, later re-exported via `// IWYU pragma: export` by `idf_cpp_net` in Stage 2).
   - Provides `constexpr` value types `Ipv4Address`, `Ipv6Address`, `IpAddress` with `<charconv>` parsing/formatting (zero `<format>` bloat) and clean boundary interop with `esp_ip4_addr_t` / `esp_ip6_addr_t` / `ip_addr_t` / `in_addr` / `in6_addr`.
   - `idf_cpp_mdns` depends on `idf_cpp_ip` instead of full `esp_netif` / `esp_eth` / LwIP sockets.
3. **Seam #4 Micro-Slice (`idf_cpp::storage::Partition` — `components/idf_cpp_partition/`):**
   - Standalone featherweight component wrapping `components/esp_partition/include/esp_partition.h` (`682` LOC; `REQUIRES idf_cpp_core esp_partition`; header `include/idf_cpp/storage/partition.hpp`, later re-exported by `idf_cpp_storage` in Stage 2).
   - Provides non-owning `Partition` metadata/I/O/digest handle, `PartitionIterator`, `find_first`/`find`, and RAII `PartitionMmapGuard`. Zero dependency on NVS, SPI flash raw, VFS, FatFS, or SD/MMC.
4. **Seam #5 (`idf_cpp::sec` & `idf_cpp::tls` — `components/idf_cpp_sec/`, `components/idf_cpp_tls/`):**
   - Locked at the start of Stage 1B (Chunk `C10`, split cleanly into `C10A` `idf_cpp::sec` + `C10B` `idf_cpp::tls` per [`04_LAYER_C_PER_HEADER_AUDIT.md`](../phase0/04_LAYER_C_PER_HEADER_AUDIT.md) §1.3).
   - Guarantees non-destructive `ensure_psa_initialized()` (zero `mbedtls_psa_crypto_free()` global keystore wipe per `AUD-L3L4-002`) and hides raw `mbedtls_ssl_config*` / `mbedtls_x509_crt*` behind `CrtBundle` & `TlsConfig` (`AUD-L3L4-003`), allowing `idf_cpp_http` (`esp_https_server` / `esp_http_client`) and `idf_cpp_ota` (`esp_https_ota`) to bind directly to the final Seam #5 types.

---

## 3. Clean-Room 3-Leg Workflow & Custom Subagent Roles

Verify `codebase-memory-mcp` (`list_projects` confirms `esp-idf-v61`, `esp-idf-cpp`, `motivating-firmware-project`), then register 6 runtime roles via `define_subagent` *(never create `.agents/agents/*.md` files, and keep neutral `ft-*` names per `DELEGATION_STRATEGY_AND_GUIDELINES.md` §1)*:

| Role `Name` | Default `Model` *(Selective Step-Up)* | Permissions | Clean-Room Boundary & Deliverable |
| :--- | :---: | :--- | :--- |
| **`ft-systems-engineer`** | **`'flash'`** | `Write=True`, `MCP=True` | `tools/fast_track/{prepare_fast_track_inputs.py,verify_fast_track_gates.py}`, `CMakeLists`/QEMU/S0 HIL scripts, ELF `nm` dead-strip & `size-components` budget checks |
| **`ft-leg1-extractor`** | **`'flash'`** | `Write=False`, `MCP=True` | Blind Leg-1 `test_apps/` extractor (strictly **forbidden** from reading `components/idf_cpp*`) → Gate-2 verified test ledger JSON |
| **`ft-blind-completeness`** | **`'flash'`** | `Write=False`, `MCP=True` | Tier-1 Analyst 1: bottom-up symbol/error/Kconfig/`S0`/`S1` inventory from raw `.h`/`.rst`/`soc_caps.h` (**forbidden** from `test_apps/`) |
| **`ft-leg2-implementer`** | **`'flash'`** *(Tier-2 / pre-arbitrated)*; **`'pro'`** *(selective Tier-1: `nimble`, `prov`, `sec`/`tls`, `ota`)* | `Write=True`, `MCP=True` | Leg-2 Author/Implementer: emits `CMakeLists.txt`, `idf_component.yml` (where applicable), `.hpp` contracts, `src/*.cpp`, `docs/api/<domain>.md`, and design reports (**forbidden** from `test_apps/`) |
| **`ft-leg3-mirror-author`** | **`'flash'`** *(`'pro'` only on dense crypto/state escalation)* | `Write=True`, `MCP=True` | Independent Mirror Test Author: reads Leg-1 ledger JSON + raw C `test_apps/` + **stripped `.hpp` declarations only** (`tools/phase1/strip_hpp_bodies.py`) → emits `test_*.cpp` + `static_assert(!requires{...})` compile-time proofs (**forbidden** from reading `src/*.cpp` or unstripped `.hpp`) |
| **`ft-neon-auditor-arbiter`** | **`'inherit'`** *(`Neon High` toggle for Tier-1 Arbiters & Leg-4 Parity; `Neon Medium` direct for pre-arbitrated/Tier-2)* | `Write=False`, `MCP=True` | Fresh zero-context Neon Red-Team Auditor / Arbiter / Leg-4 Parity Auditor: strictly reads raw ESP-IDF `.h`/`.rst` **before** opening author drafts or mirrored tests (`INDEPENDENT_AUDIT_PLAYBOOK.md`) |

- **7.7 GB Host RAM & 5h Burst Smoothing (`ADR-013`):** Path A shares `1` `clangd.exe`. Cap active concurrent subagents at **max `2`–`3` per wave turn** to protect host RAM and avoid 5-hour quota `429` spikes.
- **Selective `'pro'` Escalation Rule:** Use `Model="pro"` proactively on Tier-1 `ft-leg2-implementer` components (`idf_cpp_nimble`, `idf_cpp_prov`, `idf_cpp_sec`/`tls`, `idf_cpp_ota`) where typestate, multi-cycle BLE/protocomm teardown, or PSA/TLS/OTA invariants make first-pass precision cheaper than multi-turn rework; keep all other worker invocations on `Model="flash"` unless a `'flash'` worker fails to resolve a subtle C++26/ISR/lifetime bug after 1 bounded retry.
- **Mandatory `strip_hpp_bodies.py` Quarantine (`ADR-007`):** Before launching `ft-leg3-mirror-author` for any wave, run `tools/phase1/strip_hpp_bodies.py` to stage declaration-only stripped headers in a temporary build/audit directory so Leg 3 has zero visibility into implementation bodies.

---

## 4. Stage 1A Execution Plan (`v0.2.0-stage1a` — Milestone 1 Unblock)

### 4.1 Stage 1A Component & Quantitative Surface Matrix

| Component (`idf_cpp_*`) | Namespace | Chunk Origin | Review Tier | IDF / Registry `REQUIRES` (`*` = target-cond.) | Raw C Headers (LOC) | Active S0+S1 C Tests | Target Tag / Key Deliverables |
| :--- | :--- | :--- | :-: | :--- | :--- | :---: | :--- |
| **`idf_cpp_event`** | `idf_cpp::event` | `C02B` *(Seam #2)* | Pre-Arbitrated (`C02B`) | `idf_cpp_core esp_event` | `3` (`553`) | `59` S0 *(ledgered)* | `EventLoop`, `DefaultEventLoop`, `EventLoopView`, `EventSubscription`, aligned `std::memcpy` payload dispatch |
| **`idf_cpp_timer`** | `idf_cpp::timer` | `C02B` | Pre-Arbitrated (`C02B`) | `idf_cpp_core esp_timer` | `1` (`463`) | `35` S0 + `1` def *(ledgered)* | `SteadyClock`, `HighResTimer`, `create()` (`ESP_TIMER_TASK`) vs `create_isr()` (`ESP_TIMER_ISR`, zero ISR heap free) |
| **`idf_cpp_nimble`** | `idf_cpp::bt::nimble` | `C17B` *(Lifecycle/Buffer)* | Tier 1 | `idf_cpp_core bt`\* + `nvs_flash` | `14` `L1` (`3,980`) + BT mem release | `7` `bt` (`test_apps`) | `HostSession`, async `ble_hs_stop` safe outside `nimble_host`, `release_classic_bt_memory()`, `UniqueMbuf`, `BleUuid`, `BleAddress`, `GapService`, `BondStore`/`NvsBondStore` *(raw GATT builder deferred)* |
| **`idf_cpp_http`** *(Stage 1A server)* | `idf_cpp::http` | `C13` *(Partial)* | Tier 2 | `idf_cpp_core esp_http_server` | `1` (`1,929`) | `10` S0 | `HttpServer`, `HttpServerConfig` (`lru_purge_enable`, Sec2 stack headroom), URI/WS handlers, `HttpServerView` (external `httpd_handle_t` borrowing) |
| **`idf_cpp_prov`** | `idf_cpp::prov` | `C13` + Reg | Tier 1 *(Elevated)* | `idf_cpp_core idf_cpp_event idf_cpp_http protocomm protobuf-c espressif__network_provisioning bt`\* | `9` (`1,112`) + `protobuf-c.h` (`1,110`) + `network_provisioning ^1.4.0` | `29` S0 | `UniqueProtobufMessage<T>`, typestate `ProtocommSession`, Sec2/Sec1/Sec0, `"proto-ver"` JSON builder, Middle Way 1 `"prov-config"` / `"prov-scan"` / self-contained `"prov-ctrl"` (`0xFF4F` over public `ctrl.pb-c.h`) + custom `0xFF54+`, `BleTransport` (`nu_lookup`, `keep_ble_on=0`, multi-cycle start/stop, clean disconnect reset), `HttpdTransport` |

### 4.2 Stage 1A Wave Sequence

1. **WS 1A.0 — Fast-Track Harness & Gate Tooling (`ft-systems-engineer`):**
   - Author `tools/fast_track/prepare_fast_track_inputs.py` (clean-room Leg-1/Leg-2 JSON splits under `docs/fast_track/inputs/`).
   - Author `tools/fast_track/verify_fast_track_gates.py --stage {1A,1B}` verifying: strict S0/S1 GCC (`esp32`, `esp32s2`, `esp32s3`), `lint_charter.py --profile repo --check-elf` & `--profile consumer`, `esp-clangd` IWYU, `strip_hpp_bodies.py` round-trip, `xtensa-esp32-elf-nm` symbol exclusion (`0` `network_prov_mgr_*` symbols), and `idf.py size-components` Flash/IRAM delta logging.
2. **Wave 1A.1 — `idf_cpp_event` + `idf_cpp_timer` (Parallel):**
   - `ft-leg2-implementer` writes `CMakeLists.txt`, `.hpp` contracts, `src/*.cpp`, and `docs/api/{event,timer}.md` strictly per [`C02B_audit_or_arbiter.md`](../phase2/audits/C02B_audit_or_arbiter.md) §5.2–§5.3 (with `test_apps/` quarantined).
   - Fresh `ft-neon-auditor-arbiter` verifies implementation compliance against `C02B_audit_or_arbiter.md` + raw `.h`.
   - `strip_hpp_bodies.py` strips `event.hpp` and `timer.hpp` → `ft-leg3-mirror-author` authors mirrored tests from `docs/phase2/ledgers/C02B_test_ledger.json` + stripped `.hpp`s → fresh `ft-neon-auditor-arbiter` conducts Leg-4 parity audit → QEMU `esp32` & `esp32s3` pass.
3. **Wave 1A.2 — `idf_cpp_nimble` (Tier 1) + `idf_cpp_http` Server Slice (Tier 2):**
   - Extract Leg-1 ledgers for `bt` & `esp_http_server` (`ft-leg1-extractor`).
   - Run Tier-1 Dual-Blind + Neon Arbiter for `idf_cpp_nimble` (`14` approved `L1` headers + `release_classic_bt_memory()`), ensuring clean compile-time gating when `SOC_BT_SUPPORTED == 0` (`esp32s2`). Verify async `ble_hs_stop()` / `nimble_port_stop()` is safe from outside the `nimble_host` task and supports repeated start/stop cycles.
   - Run Tier-2 Author + Fresh Neon Red-Team Auditor for `idf_cpp_http` (`esp_http_server.h`, `HttpServerView` external handle borrowing).
   - Implement `.cpp`, Tier-B guides (`docs/api/{nimble,http}.md`), stripped-header Leg-3 mirrored tests, and Leg-4 parity audits.
4. **Wave 1A.3 — `idf_cpp_prov` (Tier 1 Elevated):**
   - Extract Leg-1 ledger for `protocomm` (`29` S0 tests).
   - Place `idf_component.yml` inside `components/idf_cpp_prov/` (`espressif/network_provisioning: "^1.4.0"`). Verify public header exports (`ctrl.pb-c.h` / `network_config.h` / `network_scan.h`) after component manager fetch; confirm `"prov-ctrl"` (`0xFF4F`) implements `CmdCtrlWifiReset` + `CmdCtrlWifiReprov` directly over `ctrl.pb-c.h` + `UniqueProtobufMessage` with zero private `src/network_ctrl.h` coupling (`03_C13_REGISTRY_SEAM_ANNEX.md` §4).
   - Dual-Blind + Neon Arbiter designs & locks:
     - **Typestate Call-Order Enforcement:** Transport-start-before-endpoint/security/version registration matching `protocomm_ble.c` vs. `protocomm_httpd.c` vtable/GATT initialization rules.
     - **Middle Way 1 Contracts:** `"prov-config"` runtime & compile-time guards for non-NULL callbacks and NUL-terminated `ssid`; `"prov-scan"` `blocking == true` and `CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES` clamping; `"proto-ver"` JSON builder (`ver`, `sec_ver`, `sec_patch_ver`, `cap`); custom endpoint registration (`0xFF54+`).
     - **`BleTransport` Multi-Cycle & Attachment Safety:** `nu_lookup` (`"prov-ctrl"` `0xFF4F` .. `"proto-ver"` `0xFF53`), `keep_ble_on = 0`, deterministic client-attachment reset on `stop()` even if `PROTOCOMM_TRANSPORT_BLE_DISCONNECTED` was missed, clean multi-cycle heap reclamation.
     - **`HttpdTransport`:** Standalone port 80 (`lru_purge_enable`, Sec2 stack headroom) or `HttpServerView` reuse.
   - Implement `.cpp`, `docs/api/prov.md`, stripped-header Leg-3 mirrored tests, and Leg-4 parity audit.
5. **WS 1A.4 — Stage 1A Sign-Off Gate & Annotated Tag `v0.2.0-stage1a`:**
   - Update `components/idf_cpp/` umbrella (`idf_cpp/idf_cpp.hpp` with `// IWYU pragma: export`, cleanly guarding optional BT/NimBLE on `CONFIG_BT_NIMBLE_ENABLED` / `__has_include`).
   - Run `verify_fast_track_gates.py --stage 1A`:
     - All S0/S1 GCC syntax & build checks (`esp32`, `esp32s2`, `esp32s3`).
     - `lint_charter.py --profile repo --check-elf` & `--profile consumer` + `esp-clangd` IWYU + `strip_hpp_bodies.py`.
     - **ELF Dead-Strip Proof:** `xtensa-esp32-elf-nm` on the Stage 1A Middle Way 1 harness ELF confirms **`0` `network_prov_mgr_*` symbols linked**.
     - **Footprint Report:** Record `idf.py size-components` Flash & IRAM deltas for classic `esp32` against Phase 1 baseline (`~122 KB` Flash / `~17 KB` IRAM consumer constraint).
     - **QEMU + S0 HIL (`<serial-port>`):** Run `event`, `timer`, `http`, and `prov` HTTP/Sec2 suites in QEMU (`esp32` & `esp32s3`), then check `<serial-port>` exclusivity (`AGENTS.md` §6) and execute S0 HIL tests on classic `esp32` including **multi-cycle NimBLE + `protocomm_ble` start/stop heap reclamation** and SoftAP endpoint smoke tests.
   - Check GPG keygrip cache (`<GPG_KEYGRIP>`), pause if uncached, and create GPG-signed commit + GPG-signed tag **`v0.2.0-stage1a`**.

---

## 5. Stage 1B Execution Plan (`v0.3.0-stage1b` — Milestone 2 Unblock)

### 5.1 Stage 1B Component & Quantitative Surface Matrix

| Component (`idf_cpp_*`) | Namespace | Chunk Origin | Review Tier | IDF / Registry `REQUIRES` (`*` = target-cond.) | Raw C Headers (LOC) | Active S0+S1 C Tests | Key Deliverables |
| :--- | :--- | :--- | :-: | :--- | :--- | :---: | :--- |
| **`idf_cpp_sec`** | `idf_cpp::sec` | `C10A` *(Seam #5)* | Tier 1 | `idf_cpp_core mbedtls esp_security nvs_flash bootloader_support`\* | `5` `esp_security` (`607`) + `nvs_sec_provider.h` (`118`) + `11` `L3` PSA/util/opaque + `bootloader_random.h` | `83` S0 (`mbedtls`) + `30` S1 (`esp_security`) | Idempotent `ensure_psa_initialized()` *(0 `mbedtls_psa_crypto_free`)*, `PsaKeyHandle`, `KeyAttributes`, multi-part Hash/MAC/Cipher/AEAD/KDF (`abort()` on drop), `sign/verify_hash`, `ZeroizedArray`/`ZeroizedVector`, `constant_time_equal`, Polyfill #6 `MacEngine`/`Signer` |
| **`idf_cpp_tls`** | `idf_cpp::tls` | `C10B` *(Seam #5)* | Tier 1 | `idf_cpp_core idf_cpp_sec esp-tls mbedtls bootloader_support` | `4` `esp-tls` (`1,736`) + `esp_crt_bundle.h` (`76`) + app-runtime `bootloader_support` | `8` S0 (`esp-tls`) + `5` S0 (`bootloader_support`) | `TlsSession`, `TlsConfig`, `CrtBundle` *(zero raw `mbedtls_ssl_config*` / `mbedtls_x509_crt*` in public `.hpp`)* |
| **`idf_cpp_partition`** | `idf_cpp::storage` | `C09` *(Seam #4 slice)* | Tier 2 | `idf_cpp_core esp_partition` | `1` (`682`) | Partition lookups via `app_update`/`spi_flash` subset | Read/write/verify `Partition` view, `PartitionIterator`, `find_first`/`find`, RAII `PartitionMmapGuard` |
| **`idf_cpp_http`** *(Stage 1B complete)* | `idf_cpp::http` | `C13` *(Remaining)* | Tier 2 | Adds `idf_cpp_tls esp_https_server esp_http_client tcp_transport` | `esp_https_server.h` (`271`), `esp_http_client.h` (`1,019`), `5` `tcp_transport` (`1,051`) | `13` S0 (`esp_http_client`) | `HttpsServer`, `HttpClient` (`std::chrono` timeouts, streaming/event callbacks), `TransportTcp`/`TransportSsl`/`TransportWs` |
| **`idf_cpp_ota`** | `idf_cpp::ota` | `C09` + `C13` | Tier 1 | `idf_cpp_core idf_cpp_partition idf_cpp_http idf_cpp_tls app_update esp_https_ota` | `esp_ota_ops.h` (`482`) + `esp_https_ota.h` (`303`) | `7` S0 (`app_update`) | `OtaUpdateSession` (`begin`/`write`/`end`/`abort`/`set_boot_partition`), `mark_app_valid_cancel_rollback()`, `BootPartitionInfo`, `HttpsOtaClient` (pull OTA), push-OTA `HttpsServer` receiver helper |
| **`idf_cpp_ip`** | `idf_cpp::net` | `C12` *(Seam #3 slice)* | Tier 2 | `idf_cpp_core lwip` | LwIP address interop subset (`ip_addr.h`, `ip4_addr.h`, `ip6_addr.h`, `inet.h`) | Unit address/parse proofs | `constexpr` `Ipv4Address`, `Ipv6Address`, `IpAddress` (`<charconv>` parse/format, LwIP/`esp_netif` IP interop, zero `<format>`) |
| **`idf_cpp_mdns`** | `idf_cpp::mdns` | `C13` + Reg | Tier 2 | `idf_cpp_core idf_cpp_ip espressif__mdns` | `espressif/mdns ^1.15.1` (`mdns.h`) | Loopback/`open_eth` discovery suite | Component-local `idf_component.yml`, RAII `ServiceDaemon`, `ScopedService`, `TxtItem` span (`NULL` vs empty semantics), RAII `QueryResults`/`BrowseHandle` (`mdns_query_results_free`/`mdns_browse_free`) |

### 5.2 Stage 1B Wave Sequence

1. **Wave 1B.1 — `idf_cpp_sec` + `idf_cpp_tls` (`C10A`/`C10B`, Tier 1):**
   - Extract Leg-1 ledgers for `esp-tls`, `esp_security`, `bootloader_support`, and S0-filtered `mbedtls` (`83` `S0-compatible` tests, excluding the `45` non-S0 hardware crypto tests).
   - Dual-Blind + Fresh Neon Arbiter locks Seam #5 (`idf_cpp_sec`, `idf_cpp_tls`), verifying strict `mbedtls_psa_crypto_free()` exclusion (`AUD-L3L4-002`) and `CrtBundle` type isolation (`AUD-L3L4-003`).
   - Implement `.cpp`, `docs/api/{sec,tls}.md`, stripped-header Leg-3 tests, and Leg-4 parity audit.
2. **Wave 1B.2 — `idf_cpp_partition` + `idf_cpp_http` Completion + `idf_cpp_ota`:**
   - Extract Leg-1 ledgers for `app_update` (`7` S0) and `esp_http_client` (`13` S0).
   - Implement `idf_cpp_partition` (Seam #4 micro-slice), expand `idf_cpp_http` (`esp_https_server` + `esp_http_client` + `tcp_transport`), and Tier-1 audit + implement `idf_cpp_ota` (dual-partition OTA streaming + anti-rollback + pull `esp_https_ota` + push `esp_https_server` helper).
   - Author `docs/api/{partition,http,ota}.md`, stripped-header Leg-3 mirrored tests, and Leg-4 parity audits.
3. **Wave 1B.3 — `idf_cpp_ip` + `idf_cpp_mdns`:**
   - Place `idf_component.yml` inside `components/idf_cpp_mdns/` (`espressif/mdns: "^1.15.1"`).
   - Design, audit, implement, and test `idf_cpp_ip` (`Ipv4Address`/`Ipv6Address`/`IpAddress`) + `idf_cpp_mdns` (`ServiceDaemon`, `ScopedService`, `TxtItem`, `QueryResults`/`BrowseHandle`), plus `docs/api/{ip,mdns}.md`.
4. **WS 1B.4 — Stage 1B Sign-Off Gate & Annotated Tag `v0.3.0-stage1b`:**
   - Update `components/idf_cpp/` umbrella (`idf_cpp/idf_cpp.hpp`), run `verify_fast_track_gates.py --stage 1B`, verify S0/S1 GCC + `lint_charter.py --profile repo --check-elf` & `--profile consumer` + `esp-clangd` IWYU + `strip_hpp_bodies.py`.
   - Run QEMU (`esp32` & `esp32s3` via `open_eth` for HTTPS/OTA/mDNS + PSA tests) and **S0 HIL (`<serial-port>`)** validation (dual-OTA partition state/rollback validation + PSA HW check).
   - Record Stage 1B `idf.py size-components` Flash/IRAM delta report, update `README.md`, check GPG cache, and create GPG-signed commit + annotated tag **`v0.3.0-stage1b`**.

---

## 6. Stage 2 Continuation Protocol (Resuming Remaining S1 / Option 1 Scope)

Once `v0.3.0-stage1b` is tagged and handed off to `motivating-firmware-project`, resume the full Cumulative S1 + Option 1 roadmap cleanly:
1. Merge/cherry-pick `wip/phase2-wave2a-contracts` onto a working Phase 2 continuation branch *(or keep `idf_cpp/idf_cpp.hpp` strictly restricted to link-complete components until Phase 6 completes each domain)*.
2. Complete remaining Mode B+ contracts & Leg-1 ledgers from [`09_PHASE_2_EXECUTION_PLAN.md`](09_PHASE_2_EXECUTION_PLAN.md) (`C01_rem`–`C08`, `C18`, `C02B` RTOS/mqueue/ringbuf/software_timer/pthread/debug) and Phase 3 (`C09` SPI flash/SDMMC/NVS/VFS/FatFS/SPIFFS/WL, `C11` Wi-Fi, `C12` netif/eth/LwIP sockets, `C13` `local_ctrl`/`mqtt`/`modbus`, `C14`–`C17B` BT/BLE/Mesh/deferred NimBLE GATT builders).
3. Run Phase 4 Option 4A Bounded `/swarm` on the **remaining open seams** (Seam #1 `DMA/Cache`, Seam #3 `Netif/Sockets` consuming `idf_cpp_ip`, Seam #4 `Storage/VFS/BlockDev` consuming `idf_cpp_partition`, Seam #6 `PM/Sleep/Interrupts`) while auditing consistency against already-shipped Seams #2 (`idf_cpp_event`) and #5 (`idf_cpp_sec`/`idf_cpp_tls`).
4. Execute Phase 5 strictly out-of-swarm Dual Global Audit, followed by Phase 6 implementation & 3-Leg mirrored test waves for the remaining components.
