# Leg-4 Independent Parity Audit — Stage 1B Wave 1B.2 OTA (`idf_cpp_ota`)

- **Audit Date:** 2026-12-14
- **Auditor Role:** `ft-neon-auditor-arbiter` (Fresh Zero-Context Independent Leg-4 Parity Auditor, `ADR-004`, `ADR-007`, `ADR-015`)
- **Scope:** `components/idf_cpp_ota/` (`.hpp` contracts, `.cpp` implementation, `CMakeLists.txt`), `docs/fast_track/ledgers/ota_test_ledger.json`, `main/test_ota_mirrored.cpp`, `docs/api/ota.md`
- **Active Test Partition Table & Config:** `partitions_stage1b.csv` (`nvs`, `otadata`, `phy_init`, `ota_0`, `ota_1`, 4 MB flash, no `factory`), `sdkconfig.defaults` (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`, `-fno-exceptions -fno-rtti`)
- **Final Verdict:** **`CHANGES_REQUESTED`** *(1 `P0/BLOCKER`, 4 `P1/MAJOR`, 3 `P2/MINOR` — maps to `FAIL` under `INDEPENDENT_AUDIT_PLAYBOOK.md` §3 until P0/P1 findings are resolved and re-verified)*

---

## 1. Tool Verification Trace (Anti-Groupthink Step-1 Ordering Confirmed)

**Step 1 — Authoritative Rules & Raw ESP-IDF v6.1 Sources Inspected BEFORE Opening Author Artifacts:**
1. Governance rules read: `AGENTS.md`, `docs/playbooks/INDEPENDENT_AUDIT_PLAYBOOK.md`, `docs/playbooks/MCP_TOOLING_PLAYBOOK.md`, `docs/DECISIONS.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`.
2. `codebase-memory-mcp` queries against `esp-idf-v61` (`${IDF_PATH}`):
   - `list_projects` confirmed `esp-idf-v61`, `esp-idf-cpp`, `motivating-firmware-project`.
   - `search_code(project="esp-idf-v61", path_filter="components/app_update/test_apps", pattern="TEST_CASE")` → exactly **25 matches across 4 files** (`test_ota_ops.c`: 4, `test_ota_partitions.c`: 8, `test_switch_ota.c`: 12, `test_bootloader_update.c`: 1).
   - `search_code(project="esp-idf-v61", path_filter="components/esp_https_ota/test_apps", pattern="TEST_CASE")` → **0 matches** (`esp_https_ota` has no `test_apps/` in v6.1).
   - `search_code(project="esp-idf-v61", path_filter="components/esp_partition", pattern="esp_partition_check_identity")` → located definition in `components/esp_partition/partition_target.c:195-208`.
   - `search_code(project="esp-idf-v61", path_filter="components/esp_partition", pattern="esp_partition_unload_all")` → located in `components/esp_partition/partition.c:253-266`.
3. Raw ESP-IDF v6.1 C files read directly prior to author outputs:
   - `${IDF_PATH}\components\app_update\include\esp_ota_ops.h` (lines 1–482)
   - `${IDF_PATH}\components\app_update\esp_ota_ops.c` (lines 1–1464)
   - `${IDF_PATH}\components\esp_https_ota\include\esp_https_ota.h` (lines 1–303)
   - `${IDF_PATH}\components\esp_partition\include\esp_partition.h` (lines 535–575)
   - `${IDF_PATH}\components\esp_partition\partition_target.c` (lines 160–240)
   - `${IDF_PATH}\components\app_update\test_apps\test_app_update\main\{test_ota_ops.c, test_ota_partitions.c, test_bootloader_update.c, test_switch_ota.c, utils_update.c}`
   - `${IDF_PATH}\components\app_update\test_apps\test_app_update\pytest_app_update_ut.py`

**Step 2 — Author Artifacts Inspected & LSP Cross-Checks Executed AFTER Step 1 Baseline:**
- Read `docs/fast_track/ledgers/ota_test_ledger.json`, `components/idf_cpp_ota/CMakeLists.txt`, all 9 headers under `components/idf_cpp_ota/include/idf_cpp/ota/*.hpp`, all 6 source files under `components/idf_cpp_ota/src/`, `components/idf_cpp_partition/{include/idf_cpp/storage/partition.hpp, src/partition.cpp}`, `main/test_ota_mirrored.cpp`, `docs/api/ota.md`, `sdkconfig.defaults`, `partitions_stage1b.csv`.
- `beruang-lsp-mcp` (`lsp_wait_for_diagnostics` / `lsp_diagnostics`):
  - `components/idf_cpp_ota/src/session.cpp`: `0` errors, `0` warnings, `info` (`missing-includes` for transitive `idf_cpp/core/result.hpp` and `idf_cpp/storage/partition.hpp`).
  - `main/test_ota_mirrored.cpp`: `0` errors, `5` `clang-tidy` `bugprone-unused-return-value` warnings (lines 520, 526, 531, 550, 557).

---

## 2. Accounting Verification (`25 / 25` ESP-IDF v6.1 Tests Accounted; `0` Missing, `0` Extra)

### 2.1 Active Single-Stage S0 Tests (`7 / 7` Ledger Match)

| Ledger ID | ESP-IDF v6.1 Source | Mirrored Test (`main/test_ota_mirrored.cpp`) | Parity Status |
| :--- | :--- | :--- | :--- |
| `TC-001` | `test_ota_ops.c:22` (`esp_ota_begin() verifies arguments`) | `TC-001` (L608–640) | **PARTIAL (`P0` in `session.cpp` + `P1` missing `Error::not_found()` check)** |
| `TC-002` | `test_ota_ops.c:48` (`esp_ota_get_next_update_partition logic`) | `TC-002` (L645–708) | **PARTIAL (`P1`: skips default `next_update_partition()` on `partitions_stage1b.csv`)** |
| `TC-003` | `test_ota_ops.c:92` (`esp_ota_get_partition_description`) | `TC-003` (L713–795) | **SOUND** (field parity vs `running_app_description()`, `DataOta -> not_supported()`, `BootloaderDescription::primary()`, `from_bytes` zeros) |
| `TC-004` | `test_ota_ops.c:118` (`esp_ota_get_running_partition points to correct address`) | `TC-004` (L800–821) | **SOUND** (generalized cleanly for dual-OTA + `factory`) |
| `TC-005` | `test_ota_partitions.c:137` (`OTA update of NVS partition`) | `TC-005` (L826–895) | **SOUND** (heap-allocated 4352 B multi-sector pattern + sequential write + readback + abort on non-destructive tail `ExternalPartition`; minor `DataUndefined` Kconfig note) |
| `TC-006` | `test_ota_partitions.c:218` (`OTA update of NVS partition via a free ota partition`) | `TC-006` (L900–963) | **SOUND** (staged `next_ota -> ExternalPartition` copy-back via `set_final_partition(..., true)` + `end()` + readback; minor note on post-write `set_final_partition()`) |
| `TC-007` | `test_switch_ota.c:519` (`bootloader_common_get_sha256_of_partition ... ESP_ERR_IMAGE_INVALID`) | `TC-007` (L968–1029) | **SOUND** (`running->sha256()`, `check_image_validity()`, full `copy_from` + `+0x50` corruption -> `kImageInvalid` on dual-OTA) |

### 2.2 Multi-Stage Reboot Tests (`18 / 18` Ledger Match)

| Ledger IDs | ESP-IDF v6.1 Source | Scope / Honest Disposition | Parity Status |
| :--- | :--- | :--- | :--- |
| `UM-001` | `test_bootloader_update.c:85` (`Recovery bootloader feature`) | `S2-S4-deferred` (`SOC_RECOVERY_BOOTLOADER_SUPPORTED`: `esp32c5/c61/p4/s31` only per `pytest_app_update_ut.py:74`) | **SOUND** |
| `UM-002..UM-007` | `test_ota_partitions.c:81,97,119,135,198,216` (6 `[reset=SW_CPU_RESET]` bootloader/partition-table OTA tests) | Requires multi-stage `SW_CPU_RESET` orchestration (`pytest-embedded`). Single-boot staging/copy-back covered in `TC-005`/`TC-006`. | **MISLABELED (`P1`: header claims `"validated on physical S0 HIL"`)** |
| `UM-008..UM-018` | `test_switch_ota.c:75,114,160,206,248,331,432,486,517,620,668` (11 `[reset=DEEPSLEEP_RESET/SW_CPU_RESET]` slot switching, otadata CRC, GPIO factory-reset/test, rollback, `write_with_offset` tests) | Requires multi-boot `DEEPSLEEP_RESET`/`SW_CPU_RESET` orchestration. Single-boot `write_with_offset` happy path (`UM-016`) not yet exercised (`P2`). | **MISLABELED (`P1`: header claims `"HIL-validated"`)** |

### 2.3 C++26 Contract & Runtime Supplementals (`C++-01..03`, `CPP-01..06`)

- `C++-01..03`: Move-only traits, `ErasePolicy` `constexpr` checks, 10 `EventDescriptor` proofs, S0/S1 `revoke_secure_boot_public_key` gating, 15 paired exact-signature proofs, and negative pointer/span/enum proofs. Missing `ErasePolicy` raw-integer proof + positive concept counterparts (`P2`).
- `CPP-01..04`: Solid single-boot coverage of `BootPartitionInfo`, `OtaUpdateSession` error guards, `HttpsOtaClient::begin()` config validation, and `receive_push_ota()` pre-flight guards.
- `CPP-05`: High-fidelity loopback Push-OTA test over `127.0.0.1` `HttpServer` + `HttpClient` in an 8 KB worker task verifying `0x00` header rejection (`errc::validate_failed` + HTTP `400`) and byte-identical pre/post 256 B flash snapshot (zero flash erase).
- `CPP-06`: **Broken/vacuous on `partitions_stage1b.csv` (`P1`: `running` is `AppOta0`, not `AppFactory`)**.

---

## 3. Prioritized Findings Table

| Finding ID | Severity | File / Header / Symbol | Independent Evidence (Raw C / MCP / Workspace) | Author Implementation vs. Required Correction |
| :--- | :--- | :--- | :--- | :--- |
| **`OTA-AUD-001`** | **`P0` / `BLOCKER`** | `components/idf_cpp_ota/src/session.cpp:36-41` (`validate_staging`) | Raw ESP-IDF v6.1 `components/esp_partition/partition_target.c:195-208` and `esp_partition.h:542-551`: `esp_partition_check_identity(p1, p2)` calls `esp_partition_get_sha256()` on both partitions and compares **32-byte SHA-256 firmware content digests**, NOT physical partition slot identity. | Author wrote `if ((running != nullptr) && ((verified_raw == running) \|\| esp_partition_check_identity(verified_raw, running)))` returning `errc::partition_conflict`. **Defects:** (1) **False-positive `partition_conflict`** rejecting legitimate passive OTA slots (`ota_1`) whenever they contain a copy of the same firmware binary as `running` (`ota_0`), breaking valid dual-slot OTA & `receive_push_ota()`; (2) reads & hashes up to 2× 1.7 MB of flash on every `begin()`/`resume()`. **Fix:** Replace `esp_partition_check_identity()` with O(1) physical slot/range overlap comparison on `(flash_chip, address, size)` (`verified_raw == running \|\| (verified_raw->flash_chip == running->flash_chip && verified_raw->address < running->address + running->size && running->address < verified_raw->address + verified_raw->size)`). Add regression test in `TC-007` verifying `OtaUpdateSession::begin(*next_ota)` succeeds + cleanly aborts when `next_ota` holds an identical SHA-256 copy of `*running`. |
| **`OTA-AUD-002`** | **`P1` / `MAJOR`** | `main/test_ota_mirrored.cpp:1307-1330` (`CPP-06`) | `sdkconfig.defaults:18` + `partitions_stage1b.csv:4-8` define `ota_0` + `ota_1` with **no `factory` partition**. On both QEMU `esp32` and physical S0 `esp32`, `running->subtype()` is `PartitionSubtype::AppOta0`, so `if (running->subtype() == PartitionSubtype::AppFactory)` is always `false`. | `CPP-06` executes zero rollback assertions on the active dual-OTA layout and silently passes via `else` log. Raw `esp_ota_ops.c:1187-1215` proves that on blank `otadata` (`partition_state(*running) == Error::not_found()`), `mark_app_valid_cancel_rollback()`, `mark_app_invalid_rollback()`, `erase_last_boot_app_partition()`, and `mark_app_invalid_rollback_and_reboot()` return `ESP_FAIL` without mutating flash; and when `!is_rollback_possible()` (`esp_ota_ops.c:1200-1203`), `mark_app_invalid_rollback*()` returns `errc::rollback_failed` without mutating `otadata` or rebooting. **Fix:** Run those non-mutating assertions on `ota_0` when `partition_state(*running) == Error::not_found()` or `!is_rollback_possible()`. |
| **`OTA-AUD-003`** | **`P1` / `MAJOR`** | `main/test_ota_mirrored.cpp:674-702` (`TC-002`) | Raw C `test_ota_ops.c:73-75` asserts `esp_ota_get_next_update_partition(NULL)` returns the next update slot from `running`. On `partitions_stage1b.csv` (no `factory`), `factory.has_value()` is `false`. | `TC-002` puts `BootPartitionInfo::next_update_partition()` (default `std::nullopt`) solely inside `if (factory.has_value() && *running == *factory)` (L676–688), so default-arg selection is never asserted on the active dual-OTA partition table. **Fix:** Always assert `BootPartitionInfo::next_update_partition()` in the dual-OTA branch (`*ota_1` when `*running == *ota_0`, `*ota_0` when `*running == *ota_1` or `*factory`). |
| **`OTA-AUD-004`** | **`P1` / `MAJOR`** | `main/test_ota_mirrored.cpp:608-640` (`TC-001`) | Raw C `test_ota_ops.c:40-45` copies `running`, decrements `partition.address--`, and asserts `esp_ota_begin(&partition, OTA_SIZE_UNKNOWN, &handle) == ESP_ERR_NOT_FOUND`. | `TC-001` only tests `Partition{}` (`nullptr` → `Error::invalid_arg()`), silently omitting `Error::not_found()` verification and leaving `validate_staging()`'s `verify() -> not_found()` path (`session.cpp:32-35`) untested. **Fix:** Wrap a modified-address copy of `running` via `Partition::from_native_handle(&fake)` (read-only RAM lookup in `esp_partition_verify`) and assert `OtaUpdateSession::begin()` and `resume()` return `idf_cpp::Error::not_found()`. |
| **`OTA-AUD-005`** | **`P1` / `MAJOR`** | `main/test_ota_mirrored.cpp:15-20` (Coverage Matrix Header) | `AGENTS.md` §4 & `ADR-008` mandate honest 3-tier verification labels; `ota_test_ledger.json:44` notes all 18 `TEST_CASE_MULTIPLE_STAGES` require `pytest_embedded` multi-boot reset orchestration. | Header table claims `UM-002..UM-007` are `"validated on physical S0 HIL"` and `UM-008..UM-018` are `"HIL-validated"`. Zero multi-stage reboot tests were actually executed across resets in the single-boot harness. **Fix:** Label `UM-002..UM-018` accurately as `Deferred (multi-stage reboot; requires pytest-embedded reset harness)` while referencing single-boot primitive coverage cleanly. |
| **`OTA-AUD-006`** | **`P2` / `MINOR`** | `main/test_ota_mirrored.cpp` (`TC-005`/`TC-006`/`CPP-02`) | Raw C `UM-016` (`test_switch_ota.c:517`), `esp_ota_ops.h:112,133,179`, `session.cpp:142-265`. | `OtaUpdateSession::write_with_offset()`, `OtaUpdateSession::resume()`, valid `ErasePolicy::exact()`, and post-write `set_final_partition() -> Error::invalid_state()` are only tested on error paths (or untested), even though their single-boot happy/state paths are cleanly testable on a tail `ExternalPartition`. **Fix:** Add single-boot scratch-partition tests for `ErasePolicy::exact()` + `write_with_offset()` + readback, `resume()` + readback, and post-write `set_final_partition() -> invalid_state()`. |
| **`OTA-AUD-007`** | **`P2` / `MINOR`** | `main/test_ota_mirrored.cpp:280-308` (`C++-03` Negative Proofs) | `ADR-007` compile-time parity for eliminated C invalid-arg footguns (`esp_ota_begin(part, 0, &h)` bulk-erase footgun eliminated by `ErasePolicy`). | Missing `static_assert(!std::is_convertible_v<std::size_t, ErasePolicy>)` and `static_assert(!requires(Partition p) { OtaUpdateSession::begin(p, 0U); })`; negative helper concepts (`CanBeginOtaWith`, `CanWriteSpan`, `CanSetBootWith`, `CanReadDescFrom`) lack paired direct positive `static_assert(Concept<ValidArg>)` assertions. **Fix:** Add the `ErasePolicy` raw-integer negative proofs and positive concept pairs. |
| **`OTA-AUD-008`** | **`P2` / `MINOR`** | `main/test_ota_mirrored.cpp:341,520..557`, `src/session.cpp`, `src/push_ota.cpp:174-185`, `include/idf_cpp/ota/description.hpp:203`, `docs/api/ota.md:6,168` | `beruang-lsp-mcp` diagnostics + static inspection against Charter §1.2/§1.5 & `ADR-008`. | (1) 5 `clang-tidy` `bugprone-unused-return-value` warnings in `test_ota_mirrored.cpp` lines 520, 526, 531, 550, 557 (`(void)` cast on `[[nodiscard]]`); (2) `session.cpp` `missing-includes` infos (`idf_cpp/core/result.hpp`, `idf_cpp/storage/partition.hpp`); (3) `description.hpp:203` `running_app_elf_sha256()` missing `[[nodiscard]]` (returns `0` without writing NUL if `dst.size() < 2`); (4) `push_ota.cpp:174-185` attempts `AppDescription::from_bytes()` even when `target.type() == Bootloader` (making L181 dead code); (5) `test_ota_mirrored.cpp:341` uses `DataUndefined` for tail scratch (would trigger SBv2 check if `CONFIG_SECURE_SIGNED_DATA_PARTITION=y`); (6) `docs/api/ota.md:6,168` still carry stale pre-HIL `"Compile-verified [S0]"` wording (refresh after re-running QEMU + S0 HIL post-fix). |

---

## 4. Spot-Check Confirmation Sample (Verified Sound)

1. **Charter §1.2 / §2.2 Embedded Hygiene (ALL headers & sources):** Zero `throw`/`try`/`catch`/`dynamic_cast`/`typeid`/`.value()`, zero `<iostream>`/`<print>`/`<format>`, zero `virtual` dispatch, `IDF_CPP_EXPORT` placed strictly before `template<...>` (`boot.hpp:109`, `events.hpp:49`, `config.hpp:105`), strict `"freertos/FreeRTOS.h" // IWYU pragma: keep` ordering (`src/boot.cpp:11`, `main/test_ota_mirrored.cpp:34`), anti-shadowing `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror` in `components/idf_cpp_ota/CMakeLists.txt:33-40`.
2. **`OtaUpdateSession` Partial-Begin Leak & Single-Consumption `end()` (`src/session.cpp:120-126, 272-281`):** Correctly aborts `raw_handle` and restores bootloader offset if `esp_ota_begin()` fails during erase (mitigating upstream `esp_ota_ops.c:195-221` handle leak), and unconditionally consumes `handle_` before calling `esp_ota_end()` (preventing double-abort on error).
3. **16-Slot + `AppTest` Count Fix (`src/boot.cpp:196-207`):** Explicitly scans `AppOta0..AppOta15`, eliminating upstream `esp_ota_ops.c:748` assert abort when 16 OTA slots + `test` partition exist.
4. **Loopback Push-OTA Pre-Erase Rejection (`CPP-05`, `main/test_ota_mirrored.cpp:446-601` & `src/push_ota.cpp:149-199`):** Buffers first 288 B in internal RAM (`MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT`), rejects `0x00` magic byte with `errc::validate_failed` + HTTP `400` before `OtaUpdateSession::begin()`, and proves byte-identical 256 B pre/post flash snapshots inside an 8 KB worker task.
5. **Multi-Sector Non-App Sequential Write (`TC-005`, `main/test_ota_mirrored.cpp:845-894`):** Heap-allocates 4352 B (> 4096 B sector boundary) via `new (std::nothrow)` without blowing the 8 KB main stack, exercises empty-span no-op, split writes across sector boundary, full byte-for-byte readback, and `abort()`.
6. **Staged Copy-Back (`TC-006`, `main/test_ota_mirrored.cpp:900-963`):** Exercises `OtaUpdateSession::set_final_partition(final_dst, true)` + `end()` copy-back from passive OTA slot to pre-erased tail `ExternalPartition` with byte-exact 512 B verification.
7. **S0 vs. S1 Compile-Time Gating & ABI Parity (`src/boot.cpp:32-70`, `src/description.cpp:25-78`, `src/https_ota.cpp:48-67`, `main/test_ota_mirrored.cpp:209-238`):** Comprehensive `static_assert` layout/offset/enum parity against raw ESP-IDF C structs and exact S0 rejection / S1 enablement of `revoke_secure_boot_public_key()`.

---

## 5. Final Verdict

**`CHANGES_REQUESTED`** *(maps to `FAIL` under `INDEPENDENT_AUDIT_PLAYBOOK.md` §3 due to `P0/BLOCKER` `OTA-AUD-001`)*.

Resolve **`OTA-AUD-001`** (`P0`) and **`OTA-AUD-002`..`OTA-AUD-005`** (`P1`) — and optionally **`OTA-AUD-006`..`OTA-AUD-008`** (`P2`) — then re-run `xtensa-esp32*-elf-g++` S0/S1 compile gates, `tools/lint_charter.py --profile repo --check-elf`, QEMU `esp32`, and physical S0 `esp32` HIL (`<serial-port>`) before Wave 1B.2 sign-off.
