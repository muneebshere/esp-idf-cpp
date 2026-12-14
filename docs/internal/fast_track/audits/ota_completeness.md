# Tier-1 Blind Completeness Inventory — `idf_cpp_ota` (`namespace idf_cpp::ota`, Wave 1B.2)

- **Scope & Governance:** `ADR-004`, `ADR-008`, `ADR-009`, `ADR-010`, `ADR-015`, `docs/fast_track/inputs/ota_leg2_surface.json`, `docs/phase1/01_CPP_CORE_CHARTER.md` (§1.2–§1.5, §4 Archetypes 1–12).
- **Clean-Room Compliance:** Zero `test_apps/` files, zero `motivating-firmware-project` files, and zero existing `ota` design drafts read. Grounded strictly in raw ESP-IDF `v6.1` headers/sources/Kconfig/`CMakeLists.txt`/`.rst`/`soc_caps.h`.
- **In-Scope Active Headers:** `2` headers (`785` LOC): `components/app_update/include/esp_ota_ops.h` (`482` LOC) and `components/esp_https_ota/include/esp_https_ota.h` (`303` LOC).

---

## 1. Exact C Symbol Inventory

### 1.1 `components/app_update/include/esp_ota_ops.h` (`482` LOC)
- **Constants:** `OTA_SIZE_UNKNOWN` (`0xffffffff`), `OTA_WITH_SEQUENTIAL_WRITES` (`0xfffffffe`).
- **Error Codes (`ESP_ERR_OTA_BASE = 0x1500`):** `PARTITION_CONFLICT` (`0x1501`), `SELECT_INFO_INVALID` (`0x1502`), `VALIDATE_FAILED` (`0x1503`), `SMALL_SEC_VER` (`0x1504`), `ROLLBACK_FAILED` (`0x1505`), `ROLLBACK_INVALID_STATE` (`0x1506`), `ALREADY_IN_PROGRESS` (`0x1507`), `SPI_MODE_MISMATCH` (`0x1508`).
- **Typedefs & Enums:** `esp_ota_handle_t` (`uint32_t`); conditional `esp_ota_secure_boot_public_key_index_t` (`INDEX_0..2` when `SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS > 1 && CONFIG_SECURE_BOOT_V2_ENABLED`).
- **Functions (`25` total):** `esp_ota_begin`, `esp_ota_resume` (replaces removed `esp_ota_begin_with_offset`), `esp_ota_set_final_partition`, `esp_ota_write`, `esp_ota_write_with_offset`, `esp_ota_end`, `esp_ota_abort`, `esp_ota_set_boot_partition`, `esp_ota_set_boot_partition_skip_validate`, `esp_ota_get_boot_partition`, `esp_ota_get_running_partition`, `esp_ota_get_next_update_partition`, `esp_ota_get_partition_description`, `esp_ota_get_bootloader_description`, `esp_ota_invalidate_inactive_ota_data_slot`, `esp_ota_get_app_partition_count`, `esp_ota_mark_app_valid_cancel_rollback`, `esp_ota_mark_app_invalid_rollback`, `esp_ota_mark_app_invalid_rollback_and_reboot`, `esp_ota_get_last_invalid_partition`, `esp_ota_get_state_partition`, `esp_ota_erase_last_boot_app_partition`, `esp_ota_check_rollback_is_possible`, `esp_ota_check_image_validity`, and S1-gated `esp_ota_revoke_secure_boot_public_key` (`SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY && CONFIG_SECURE_BOOT_V2_ENABLED`).
- **v6.1 Relocated Symbols (`esp_app_desc.h`):** `esp_app_get_description()`, `esp_app_get_elf_sha256()`, `esp_app_get_elf_sha256_str()`.

### 1.2 `components/esp_https_ota/include/esp_https_ota.h` (`303` LOC)
- **Event Base:** `ESP_HTTPS_OTA_EVENT` with 10 IDs (`START`, `CONNECTED`, `GET_IMG_DESC`, `VERIFY_CHIP_ID`, `VERIFY_CHIP_REVISION`, `DECRYPT_CB`, `WRITE_FLASH`, `UPDATE_BOOT_PARTITION`, `FINISH`, `ABORT`).
- **Error:** `ESP_ERR_HTTPS_OTA_IN_PROGRESS` (`0x9001`).
- **Config:** `esp_https_ota_config_t` (with conditional `CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD` and `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB` fields, plus nested anonymous `partition { staging, final, finalize_with_copy }`).
- **Functions (`11` total):** `esp_https_ota`, `esp_https_ota_begin`, `esp_https_ota_perform`, `esp_https_ota_is_complete_data_received`, `esp_https_ota_finish`, `esp_https_ota_abort`, `esp_https_ota_get_img_desc`, `esp_https_ota_get_bootloader_img_desc`, `esp_https_ota_get_image_len_read`, `esp_https_ota_get_status_code`, `esp_https_ota_get_image_size`.

---

## 2. Critical Hazards & S0/S1 Matrix
1. **Task-Context Only / Flash-Cache Disabled:** All mutating `esp_ota_*` APIs disable Flash cache (never ISR-safe). Default to `OTA_WITH_SEQUENTIAL_WRITES` to avoid 1.7 MB bulk-erase TWDT starvation.
2. **`esp_ota_begin()` Partial-Failure Leak (`esp_ota_ops.c:195-221`):** Registers handle before erase; if erase fails, caller must `esp_ota_abort(out_handle)` to avoid permanent `ESP_ERR_OTA_ALREADY_IN_PROGRESS`. `esp_ota_end()` always frees handle even on failure (never double-abort).
3. **No Internal Mutex (`esp_ota_ops.c:57-60`):** `s_ota_ops_entries_head` is unlocked -> serialize session-table operations inside `idf_cpp_ota`.
4. **`esp_ota_write_with_offset()` Assert:** Asserts `need_erase == 0` (`abort()` if started with `OTA_WITH_SEQUENTIAL_WRITES`); requires 16-byte size alignment under Flash Encryption.
5. **Rollback / Anti-Rollback Side Effects:** `set_boot_partition*` erases candidate partition on `ESP_ERR_OTA_SMALL_SEC_VER`; `mark_app_valid_cancel_rollback()` burns eFuse `SECURE_VERSION` under `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK`.
6. **`esp_https_ota` Bugs:** `partition.staging == partition.final` causes NULL deref (`esp_https_ota.c:556` -> normalize `final = nullptr`); `is_complete_data_received` has no NULL check; `decrypt_cb` `args->data_out` is `free()`d by IDF.
7. **S0 vs S1:** `esp_ota_revoke_secure_boot_public_key` is S1-only (`SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY && CONFIG_SECURE_BOOT_V2_ENABLED`). Anti-rollback on S0 requires `EFUSE_CODING_SCHEME_NONE`.
8. **Push-OTA over `HttpsServer` (Milestone 2):** Pre-flight check `PENDING_VERIFY` & `content_len`, inspect first 288 B header (`0xE9` + `esp_ota_check_image_validity` + user callback) BEFORE erasing flash, stream with `OTA_WITH_SEQUENTIAL_WRITES` into bounded 1–4 KB internal-RAM scratch buffer, commit `end()` + `set_boot_partition()`, and reply HTTP `200 OK` before deferred reboot.

---

## 3. Escalations for Neon Arbiter (`ESCALATION_REQUIRED`)
1. Confirm wrapping `esp_app_get_description()` / `esp_app_get_elf_sha256*()` and `OtaUpdateSession::resume()`.
2. Confirm internal FreeRTOS mutex serializing `OtaUpdateSession` lifecycle operations.
3. Confirm typed `EventTag` descriptors for all 10 `ESP_HTTPS_OTA_EVENT` IDs.
4. Confirm Push-OTA receiver helper seam with `idf_cpp::http::HttpRequest` (`idf_cpp_http`).
5. Confirm gating `revoke_secure_boot_public_key()` on `SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY && CONFIG_SECURE_BOOT_V2_ENABLED`.
