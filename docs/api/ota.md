# `idf_cpp_ota` — Dual-Partition OTA, Rollback, HTTPS Pull & Push Updates (`namespace idf_cpp::ota`)

`idf_cpp_ota` provides zero-exception, zero-RTTI, thread-safe C++26 wrappers over ESP-IDF `v6.1`'s `app_update`, `esp_https_ota`, `esp_app_format`, and `esp_bootloader_format` subsystems, plus a zero-pre-erase HTTP push-OTA receiver over [`idf_cpp::http::HttpRequest`](../../components/idf_cpp_http/include/idf_cpp/http/server.hpp). Public headers contain **zero** direct ESP-IDF C header includes (except `sdkconfig.h` and `soc/soc_caps.h` inside [`idf_cpp/ota/config.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/config.hpp)), isolating all raw OTA, HTTP client, eFuse, and partition C APIs inside `src/*.cpp`.

> **Verification Scope (ADR-008 / ADR-009 3-Tier Discipline):**
> - **S0 (`esp32`):** `HIL-verified [S0]` (physical `ESP32-D0WD-V3` over `<serial-port>` with `partitions_stage1b.csv` dual-OTA layout & `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`) + `QEMU-verified` (`qemu-xtensa esp32`). Multi-stage reboot tests (`UM-002..UM-018`) are deferred to a `pytest-embedded` reset harness; single-boot OTA, staged copy-back, corruption detection, rollback state checks, and loopback Push-OTA pre-erase rejection are verified on hardware.
> - **S1 (`esp32s2`, `esp32s3`):** `Compile-verified [S1]` via `xtensa-esp32s2-elf-g++` and `xtensa-esp32s3-elf-g++` (`-std=gnu++26`); physical S1 hardware execution (`revoke_secure_boot_public_key()`, `RsaDsCredential` pull OTA) is not claimed without `HIL-verified [S1]`.

---

## 1. Header & Namespace Map

Include the umbrella header `#include "idf_cpp/ota/ota.hpp"` or import individual contracts as needed:

| Public Header | Primary Namespace | Responsibility |
| --- | --- | --- |
| [`idf_cpp/ota/ota.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/ota.hpp) | `idf_cpp::ota` | Umbrella export header (`// IWYU pragma: export`). |
| [`idf_cpp/ota/config.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/config.hpp) | `idf_cpp::ota::caps` | Normalized S0/S1 silicon (`SOC_*`) & build (`CONFIG_*`) traits and `HasSecureBootRevokeKey` concept. |
| [`idf_cpp/ota/error.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/error.hpp) | `idf_cpp::ota`, `idf_cpp::ota::errc` | `OtaErrc` enum and typed `core::Error` constants (`partition_conflict` .. `https_ota_in_progress`). |
| [`idf_cpp/ota/description.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/description.hpp) | `idf_cpp::ota` | `AppSpiFlashMode`, `AppDescription`, `BootloaderDescription`, `running_app_description()`, `running_app_elf_sha256*()`. |
| [`idf_cpp/ota/boot.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/boot.hpp) | `idf_cpp::ota` | `OtaImageState`, `BootPartitionInfo`, boot switching, rollback confirmation/abort, pre-flash `check_image_validity()`, S1 `revoke_secure_boot_public_key()`. |
| [`idf_cpp/ota/session.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/session.hpp) | `idf_cpp::ota` | `EraseMode`, `ErasePolicy`, move-only RAII `OtaUpdateSession` (`begin`, `resume`, `set_final_partition`, `write`, `write_with_offset`, `end`, `abort`). |
| [`idf_cpp/ota/events.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/events.hpp) | `idf_cpp::ota` | `HttpsOtaEventBase`, `HttpsOtaEventId`, `HttpsOtaBootPartitionEventData`, `HttpsOtaEventTag`, and 10 `HttpsOta*Event` descriptors. |
| [`idf_cpp/ota/https_ota.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/https_ota.hpp) | `idf_cpp::ota` | `HttpsOtaConfig` (composing `http::HttpClientConfig`), `HttpHeader`, `HttpClientInitCallback`, `DecryptCallback`, move-only RAII `HttpsOtaClient`. |
| [`idf_cpp/ota/push_ota.hpp`](../../components/idf_cpp_ota/include/idf_cpp/ota/push_ota.hpp) | `idf_cpp::ota` | `PushOtaConfig`, `OtaPushResult`, `receive_push_ota(http::HttpRequest, ...)` synchronous HTTP/HTTPS push-OTA receiver. |

---

## 2. Dual-Partition Architecture, Safe vs. Unsafe Modes & `otadata` FSM

### 2.1 Partition Table Layout & Update Resilience Modes

ESP-IDF divides OTA updates into two resilience modes depending on the target partition type:

- **Safe Update Mode (`PartitionType::App` with `AppOta0..AppOta15` + `DataOta`):**
  - Requires at least two OTA app slots (e.g., `ota_0`, `ota_1`, up to `ota_15`) and a two-sector **`otadata`** partition (`type = data`, `subtype = ota`, size = `0x2000` / 8 KB).
  - Updates always write to a **passive** OTA slot—never the active `running_partition()` (`errc::partition_conflict`).
  - `otadata` stores two redundant 32-byte `esp_ota_select_entry_t` records across two independently erased 4 KB flash sectors (`otadata[0]` and `otadata[1]`), each holding a monotonic `ota_seq` counter, CRC32 checksum, and `OtaImageState`. If power fails mid-update of one sector, the bootloader falls back to the surviving sector.
  - **16-Slot + `test` Arithmetic Fix:** Raw ESP-IDF `esp_ota_get_app_partition_count()` hits an `assert(ota_app_count < 16)` abort when all 16 OTA slots (`0x10..0x1F`) plus an `AppTest` (`0x20`) partition exist. `BootPartitionInfo::app_partition_count()` scans `AppOta0..AppOta15` explicitly and is immune to this collision.

- **Unsafe Update Mode (`Bootloader`, `PartitionTable`, `Data`):**
  - Updating the bootloader (`CONFIG_BOOTLOADER_OFFSET_IN_FLASH`), primary partition table, or non-OTA data partitions (`NVS`, `FAT`, `SPIFFS`, `DataUndefined`) is vulnerable to power loss during final write/copy.
  - Download into a separate staging partition first, verify the image, and either set `finalize_with_copy = true` or copy manually via `final.copy_from(staging)` after `OtaUpdateSession::end()` succeeds.
  - On SoCs supporting Recovery Bootloader (`SOC_RECOVERY_BOOTLOADER_SUPPORTED`, deferred beyond S0/S1), ROM failover can mitigate bootloader updates; on **S0 (`esp32`) and S1 (`esp32s2`, `esp32s3`)**, primary bootloader updates carry single-copy bricking risk if power is lost during `esp_partition_copy()`.

### 2.2 Boot Selection Formula & Factory Fallback

During startup, the 2nd-stage bootloader reads both `otadata` sectors:

1. **Erased / Unformatted `otadata` (`ota_seq == 0xFFFFFFFF` in both sectors, or zero OTA slots):**
   - Boots the **`AppFactory`** partition if present; otherwise falls back to **`AppOta0`**, or **`AppTest`** if no OTA slots exist.
   - Calling `set_boot_partition(factory_partition)` **erases the entire `otadata` partition** to restore factory boot behavior.
2. **Valid `otadata` Entries:**
   - Selects the highest `ota_seq` whose CRC32 matches and whose state is neither `Invalid` nor `Aborted`.
   - Computes target slot: `slot_index = (ota_seq - 1) % app_partition_count`.
   - `BootPartitionInfo::boot_partition()` returns the configured boot target; `BootPartitionInfo::running_partition()` returns the partition currently executing in flash cache (which differs from `boot_partition()` if the bootloader rolled back or fell back to an older slot).

### 2.3 `OtaImageState` Rollback State Machine

```mermaid
stateDiagram-v2
    [*] --> Undefined : "set_boot_partition() with ROLLBACK_ENABLE=n"
    [*] --> New : "set_boot_partition() with ROLLBACK_ENABLE=y"
    New --> PendingVerify : "Bootloader selects slot on first boot"
    PendingVerify --> Valid : "App calls mark_app_valid_cancel_rollback()"
    PendingVerify --> Invalid : "App calls mark_app_invalid_rollback*()"
    PendingVerify --> Aborted : "Unexpected reset / WDT / power loss before confirm"
    Valid --> Invalid : "App calls mark_app_invalid_rollback*()"
    Invalid --> New : "Re-selected via last_invalid_partition() + set_boot_partition()"
    Aborted --> New : "Re-selected via last_invalid_partition() + set_boot_partition()"
```

| `OtaImageState` | Raw Value | Bootloader Selection Behavior |
| --- | --- | --- |
| `OtaImageState::New` | `0x0` | Selected once when `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`; bootloader immediately rewrites state to `PendingVerify` before jumping to app. |
| `OtaImageState::PendingVerify` | `0x1` | **Unconfirmed first boot.** Bootloader will **not** boot this slot again—if reset/WDT/power loss occurs before confirmation, bootloader marks it `Aborted` and rolls back. |
| `OtaImageState::Valid` | `0x2` | Confirmed healthy; boots without restriction and permits new OTA updates. |
| `OtaImageState::Invalid` | `0x3` | Explicitly rejected by app; skipped by bootloader. |
| `OtaImageState::Aborted` | `0x4` | Failed to confirm on first boot before reset; skipped by bootloader. |
| `OtaImageState::Undefined` | `0xFFFFFFFF` | Default state when `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=n`; boots without restriction. |

---

## 3. Rollback, Anti-Rollback eFuses & Signed Partitions

### 3.1 App Rollback Contract (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`)

- **One-Boot Confirmation Rule:** On first boot after an OTA switch, `BootPartitionInfo::partition_state(running)` returns `OtaImageState::PendingVerify`. Complete self-diagnostics quickly and call **`mark_app_valid_cancel_rollback()`** to commit `OtaImageState::Valid`, or **`mark_app_invalid_rollback_and_reboot()`** to mark `Invalid` and reboot into the previous slot.
- **OTA Lockout While Unconfirmed:** Starting (`OtaUpdateSession::begin()`, `resume()`, or `receive_push_ota()`) while the running slot is `PendingVerify` fails immediately with **`errc::rollback_invalid_state`** (`ESP_ERR_OTA_ROLLBACK_INVALID_STATE`), preventing you from overwriting the fallback slot before the current app is proven stable.
- **Factory Slot Exception:** Factory partitions have no `otadata` entry (`BootPartitionInfo::partition_state(factory)` returns `Error::not_supported()`). Rollback only operates between OTA slots (`ota_0..ota_15`) and (when anti-rollback is disabled) fallback to `factory`.
- **Re-Testing Invalid/Aborted Images:** Query `BootPartitionInfo::last_invalid_partition()` (returns `std::optional<storage::Partition>`), pass it to `set_boot_partition()`, and reboot to force another boot attempt of an invalidated/aborted slot.

### 3.2 Hardware Anti-Rollback eFuse Rules (`CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y`)

Anti-rollback prevents downgrading to an older firmware whose `AppDescription::secure_version()` is lower than the monotonic unary bit-counter programmed into chip eFuses:

- **Maximum Increments (Unary Bit Count):**
  - **S0 (`esp32`):** Up to **32** bits (`EFUSE_BLK3_RDATA4_REG`, `CONFIG_BOOTLOADER_APP_SEC_VER_SIZE_EFUSE_FIELD`, default `32`). Requires eFuse coding scheme **`NONE`** (3/4 coding is incompatible with ESP32 anti-rollback).
  - **S1 (`esp32s2`, `esp32s3`):** Up to **16** bits (`CONFIG_BOOTLOADER_APP_SEC_VER_SIZE_EFUSE_FIELD`, default `16`).
- **Partition Table Restriction:** Partition tables with `factory` or `test` app partitions are **unsupported** under anti-rollback (`ota_0` + `ota_1` ... only).
- **When eFuse `secure_version` Advances:**
  - `mark_app_valid_cancel_rollback()` updates the eFuse `secure_version` **only after** the new app proves healthy (on initial serial flash with blank `otadata`, the bootloader updates eFuse immediately).
  - If rollback is triggered while `PendingVerify`, eFuse has not been bumped yet—unless no valid equal-or-higher passive slot exists (`BootPartitionInfo::is_rollback_possible() == false`), in which case `mark_app_invalid_rollback*()` returns `errc::rollback_failed`.
- **Destructive Downgrade Erase Mitigation:** Raw `esp_ota_set_boot_partition()` **erases the entire target partition** before returning `errc::small_sec_ver`. Both `receive_push_ota()` and `HttpsOtaClient` (via `get_img_desc()` pre-check or `esp_https_ota`) let you reject downgraded `secure_version` payloads **before** committing or erasing flash.
- **Host Testing:** Set `CONFIG_BOOTLOADER_EFUSE_SECURE_VERSION_EMULATE=y` with an `emul_efuse` partition (`type = data, subtype = efuse, size = 0x2000`) to test anti-rollback without permanently burning hardware eFuses.

### 3.3 Signed OTA & Signed Data Partitions

- **Signed Updates Without Hardware Secure Boot:** Enable `CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT=y` and `CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT=y` so `OtaUpdateSession::end()` and `set_boot_partition()` verify RSA/ECDSA app signatures against the embedded public key even when hardware eFuse Secure Boot is disabled.
- **Signed Data Partitions (`CONFIG_SECURE_SIGNED_DATA_PARTITION=y`):** `OtaUpdateSession::end()` verifies Secure Boot v2 signatures appended to **`PartitionSubtype::DataUndefined`** partitions (4 KB-padded data followed by a 4 KB `ets_secure_boot_signature_t` block, signed via `idf.py secure-sign-data`).

---

## 4. `OtaUpdateSession` Safety, Erase Policies & Flash-Cache Rules

`OtaUpdateSession` is a move-only RAII owner of `esp_ota_handle_t` fixing multiple upstream `esp_ota_ops.c` hazards:

1. **TWDT-Safe Erase Defaults (`ErasePolicy`):**
   - `ErasePolicy::sequential()` (default): Passes `OTA_WITH_SEQUENTIAL_WRITES` (`0xFFFFFFFE`), erasing 4 KB sectors incrementally inside `write()` to avoid starving tasks or tripping the Task Watchdog (`TWDT`) on classic ESP32 (`S0`).
   - `ErasePolicy::exact(image_size_bytes)`: Pre-erases exact aligned bytes upfront; rejects `0`, sentinels `>= 0xFFFFFFFE` (`Error::invalid_arg()`), and sizes `> staging.size()` (`Error::invalid_size()`—preventing `ALIGN_UP` `uint32_t` wrap-to-0).
   - `ErasePolicy::full_partition()`: Explicit opt-in to `OTA_SIZE_UNKNOWN` (`0xFFFFFFFF`). Erasing ~1.7+ MB synchronously can trip S0 `TWDT` unless watchdog timeout is raised.
2. **Write-Mode Exclusivity (`Sequential` vs. `Offset`):**
   - `write_with_offset()` requires `EraseMode::ExactSize` or `EraseMode::FullPartition` (rejecting `ErasePolicy::sequential()` with `Error::invalid_state()` instead of crashing on `assert(it->need_erase == 0)`).
   - Mixing `write()` and `write_with_offset()` on the same session returns `Error::invalid_state()`.
   - When Flash Encryption is enabled (`caps::kFlashEncryptionEnabled` or eFuse active), `write_with_offset()` enforces 16-byte alignment on **both** `offset` and `data.size()` (`Error::invalid_arg()`), checked even for empty spans before returning as a no-op.
3. **Partial-Begin Cleanup & Bootloader Offset Restoration:**
   - If `esp_ota_begin()` or `esp_ota_resume()` fails during bulk erase, `OtaUpdateSession` automatically aborts any internally allocated handle (`esp_ota_abort`) and restores `esp_image_bootloader_offset_set()` so the partition never stays locked out with `errc::already_in_progress`.
   - `abort()` and `~OtaUpdateSession()` always restore the prior bootloader offset if `staging` or `final` targeted `PartitionType::Bootloader`.
4. **Single-Consumption `end()`:**
   - `esp_ota_end()` always frees the underlying C handle even on validation errors. `OtaUpdateSession::end()` consumes `handle_` unconditionally so subsequent `abort()` or destruction never double-aborts a recycled handle ID.
5. **Thread Safety & Flash-Cache Invariants:**
   - An internal `StaticSemaphore_t` mutex serializes all `OtaUpdateSession` mutations and `otadata` / boot-switch calls (`set_boot_partition*`, `mark_app_*`, `invalidate_inactive_ota_data_slot()`, `erase_last_boot_app_partition()`, `revoke_secure_boot_public_key()`), and is **never** held across blocking HTTP/TLS socket I/O.
   - **Classic ESP32 (`S0`) Flash-Cache Rule:** Because `esp32` lacks `SOC_SPI_MEM_SUPPORT_AUTO_SUSPEND`, every SPI flash erase/write disables Flash cache on both cores. Never disable `CONFIG_LOG_IN_IRAM`, `CONFIG_ESP_SYSTEM_IN_IRAM`, or `CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM`. For panic/cache-disabled logging of the running firmware digest, use `running_app_elf_sha256_str()` (DRAM-resident, lazy-initialized safely).

---

## 5. `HttpsOtaClient` Pull OTA & Typed Events

`HttpsOtaClient` composes `idf_cpp::http::HttpClientConfig` directly inside `HttpsOtaConfig::http`:

- **Blocking HTTP Client Requirement:** `config.http.is_async` must be `false` (`Error::invalid_arg()` otherwise).
- **TLS & Credential Marshaling Parity:** Maps `PemView` (`cert_len = 0` per `esp_http_client` NUL-terminated convention), `DerView` (`cert_len = size`), `PemOrDerPrivateKey` (with optional password zeroized in `idf_cpp::sec::ZeroizedVector`), `idf_cpp::sec::PsaKeyView`, `EcdsaEfuseKeyRef`, `tls::RsaDsCredential` (S1 RSA DS peripheral), `CrtBundle`, `GlobalCaStore`, ALPN, and `if_name` cleanly inside `src/https_ota.cpp`.
- **Headers & Post-Init Hook:** Supply static request headers via `HttpsOtaConfig::headers` and/or dynamic `http::HttpClientView` customization via `HttpsOtaConfig::http_client_init_cb` (e.g., setting request method/body or inspecting headers before connection open).
- **Descriptor Type Safety & Caching:** Call `get_img_desc()` (for `PartitionType::App`) or `get_bootloader_img_desc()` (for `PartitionType::Bootloader`) **after `begin()` and before the first `perform()`**. Mismatched partition types are rejected with `Error::not_supported()`, preventing upstream's 176-byte stack overflow when reading `BootloaderDescription` on an App slot; repeated pre-`perform()` calls return the cached descriptor without triggering unwritten flash reads. Both APIs return `Error::not_supported()` when `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB=y`.
- **Staging vs. Final Partition Normalization:** Passing `staging_partition == final_partition` normalizes cleanly (avoiding upstream's `NULL`-dereference crash). Rejects `final.type() == App` with non-`App` `staging` (`Error::not_supported()`). When `staging != final` and `finalize_with_copy == true` for an OTA app `final` slot, `finish()` switches `otadata` to **`final`** (fixing upstream's `esp_ota_set_boot_partition(staging)` bug).
- **Partial Downloads & Resumption:** Set `partial_http_download = true` (`CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD=y`) and `max_http_request_size` to download over HTTP `Range` requests with small `CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN` buffers (incompatible with chunked transfer encoding). Set `ota_resumption = true` and `ota_image_bytes_written` (aligned down to 16 bytes automatically under Flash Encryption) to resume interrupted downloads using `HttpsOtaClient::begin()` -> `perform()` -> `finish()`. (`upgrade()` rejects `ota_resumption == true` with `Error::not_supported()`.)
- **Pre-Encrypted OTA (`DecryptCallback`):** When `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB=y`, `begin()` and `upgrade()` require a non-empty `DecryptCallback` (`Error::invalid_arg()` otherwise). The adapter allocates `malloc()` output buffers expected by ESP-IDF and frees them automatically if `0` decrypted bytes or an error are returned.
- **Typed `ESP_HTTPS_OTA_EVENT` Events:** Subscribe via `idf_cpp::event::EventLoop::subscribe<E>()` (from `idf_cpp_event`) using any of the 10 descriptors in `idf_cpp/ota/events.hpp` (`HttpsOtaStartEvent` through `HttpsOtaAbortEvent`). `HttpsOtaEventBase::base()` preserves C's canonical `ESP_HTTPS_OTA_EVENT` pointer identity; `HttpsOtaVerifyChipIdEvent` carries 2-byte `tls::boot::ChipId`, `HttpsOtaVerifyChipRevisionEvent` carries `std::uint16_t`, `HttpsOtaWriteFlashEvent` carries `int`, and `HttpsOtaUpdateBootPartitionEvent` carries 4-byte `HttpsOtaBootPartitionEventData` (`subtype()`).

---

## 6. `receive_push_ota()` Push OTA over `HttpServer` / `HttpsServer`

`receive_push_ota(http::HttpRequest req, const PushOtaConfig &cfg)` streams firmware uploaded directly to an HTTP/HTTPS server handler:

1. **Zero-Flash-Write Pre-Flight:** Rejects invalid requests, `chunk_buffer_size` outside `[1024, 4096]`, invalid/non-OTA targets, `target == running` (`errc::partition_conflict`), `PendingVerify` running state (`errc::rollback_invalid_state`, checked only when `partition_state(running)` returns `Ok(PendingVerify)` so `Factory` boot works), and `content_len` `< 288` or exceeding `target.size()` / `max_image_size` (`Error::invalid_size()`).
2. **Pre-Erase Header Validation (288 B in Internal RAM):** Allocates a single scratch buffer in `MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT` (`[1024, 4096]` B), reads the first `>= 288` bytes across fragmented TCP receives (retrying `Error::timeout()` up to `max_recv_timeouts` per read), and when `validate_image_header == true` verifies `0xE9`, chip ID/revision + SPI flash mode (`check_image_validity()`), eFuse `secure_version` (`errc::small_sec_ver` when `caps::kAntiRollbackEnabled`), and optional `app_desc_validator` **before erasing a single flash sector**.
3. **Incremental Flash Streaming & EOF Safety:** Opens `OtaUpdateSession::begin(target, ErasePolicy::sequential())`, streams remaining chunks with optional `progress_callback`, and aborts cleanly returning `Error::invalid_size()` on premature EOF (truncated body).
4. **Deferred Reboot Contract:** `receive_push_ota()` **never** calls `esp_restart()` and **never** sends an HTTP response. The handler must send HTTP `200 OK` (and optionally flush/delay or queue deferred restart) after `receive_push_ota()` returns `OtaPushResult`.
5. **Server Stack Sizing:** Configure `HttpServerConfig::stack_size` to `6144–8192 B` (or `HttpsServerConfig` default `10240 B`) when hosting `receive_push_ota()` inside a URI handler.

---

## 7. Target SoC Capability Matrix (S0 / S1)

| Capability / Feature | C++26 Trait / Guard (`idf_cpp::ota`) | `esp32` (`S0`) | `esp32s2` / `esp32s3` (`S1`) | Notes & Verification Tier |
| --- | --- | :-: | :-: | --- |
| Dual-partition OTA, Rollback, Pull & Push OTA | `OtaUpdateSession`, `BootPartitionInfo`, `HttpsOtaClient`, `receive_push_ota` | Supported | Supported | `HIL-verified [S0]` + `QEMU-verified` / `Compile-verified [S1]` |
| Secure Boot v2 eFuse Key Digest Count | `caps::kSecureBootKeyDigests` | `1U` | `3U` | Single digest on S0; 3 revocable key digests on S1. |
| Secure Boot v2 Public Key Revocation | `caps::kHasSecureBootRevokeKey` / `HasSecureBootRevokeKey` | **`false`** (compile-gated) | **`true`** (`revoke_secure_boot_public_key()`) | Runtime returns `Error::not_supported()` if `CONFIG_SECURE_BOOT_V2_ENABLED=n`. `Compile-verified [S1]` |
| Anti-Rollback eFuse `secure_version` Width | `caps::kAntiRollbackEnabled` | 32 bits (coding `NONE` only) | 16 bits | Enforced by `esp_efuse_check_secure_version()`. |
| Hardware RSA DS Client TLS for Pull OTA | `HttpsOtaConfig::http.ds_data` (`tls::RsaDsCredential`) | `false` (`kHasDigSign`) | `true` (`RsaDsCredential::from()`) | `Compile-verified [S1]` |
| Classic Flash-Cache Auto-Suspend | `idf_cpp::caps::kHasSpiMemAutoSuspend` | `false` (keep IRAM flags!) | `false` | Never disable `CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM` on S0. |

---

## 8. Configuration (`Kconfig`) Reference

### 8.1 Bootloader, Rollback & App Format Options

| `sdkconfig` Symbol | C++26 Trait (`idf_cpp::ota::caps`) | Default | Effect / Behavior |
| --- | --- | :-: | --- |
| `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` | `kAppRollbackEnabled` | `n` | Enables `New -> PendingVerify -> Valid/Aborted` one-attempt boot verification and automatic rollback on failure. |
| `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` | `kAntiRollbackEnabled` | `n` | Requires `BOOTLOADER_APP_ROLLBACK_ENABLE=y`. Blocks booting apps with `secure_version < eFuse`. Disallows `factory`/`test` partitions. |
| `CONFIG_BOOTLOADER_APP_SECURE_VERSION` | *(stored in `AppDescription::secure_version()`)* | `0` | Application security version embedded in `esp_app_desc_t`. |
| `CONFIG_BOOTLOADER_APP_SEC_VER_SIZE_EFUSE_FIELD` | — | `32` (`esp32`) / `16` (`s2`/`s3`) | Bit width of the monotonic eFuse `secure_version` counter. |
| `CONFIG_BOOTLOADER_EFUSE_SECURE_VERSION_EMULATE` | — | `n` | Emulates eFuse `secure_version` in `emul_efuse` flash partition for testing without burning eFuses. |
| `CONFIG_SECURE_BOOT_V2_ENABLED` | `kSecureBootV2Enabled` | `n` | Enables hardware Secure Boot v2; required at runtime for `revoke_secure_boot_public_key()`. |
| `CONFIG_SECURE_FLASH_ENC_ENABLED` | `kFlashEncryptionEnabled` | `n` | Enables Flash Encryption; triggers 16 B alignment enforcement in `OtaUpdateSession::write_with_offset()`. |
| `CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT` / `CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT` | *(via `idf_cpp::tls::caps`)* | `n` | Verifies RSA/ECDSA app signatures during OTA update without locking bootloader via hardware Secure Boot. |
| `CONFIG_SECURE_SIGNED_DATA_PARTITION` | `kSignedDataPartitionEnabled` | `n` | Verifies SBv2 signatures on `DataUndefined` partitions during `OtaUpdateSession::end()`. |
| `CONFIG_APP_RETRIEVE_LEN_ELF_SHA` | `kElfShaStrBufBytes` (`N + 1`) | `9` (`10 B`) | Character count (`8..64`) + NUL stored in DRAM `app_elf_sha256_str` by `running_app_elf_sha256_str()`. |

### 8.2 `esp_https_ota` Options

| `sdkconfig` Symbol | C++26 Trait (`idf_cpp::ota::caps`) | Default | Effect / Behavior |
| --- | --- | :-: | --- |
| `CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP` | `kOtaAllowHttp` | `n` | Permits plain HTTP OTA without TLS server verification (development/testing only). |
| `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB` | `kHttpsOtaDecryptCbEnabled` | `n` | Enables `DecryptCallback` for pre-encrypted images; disables `get_img_desc()`, `get_bootloader_img_desc()`, and `ota_resumption`. |
| `CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD` | `kHttpsOtaPartialDownloadEnabled` | `n` | Enables multi-request HTTP `Range` downloads (`partial_http_download` + `max_http_request_size`). |
| `CONFIG_ESP_HTTPS_OTA_VERIFY_SPI_MODE` | `kVerifySpiModeEnabled` | `y` | Enforces `AppSpiFlashMode` compatibility against running app during `HttpsOtaClient::perform()`. |
| `CONFIG_ESP_HTTPS_OTA_EVENT_POST_TIMEOUT` | `kEventPostTimeoutMs` | `2000` | Timeout in ms when posting `ESP_HTTPS_OTA_EVENT` to the default event loop (`-1` = `portMAX_DELAY`). |

---

## 9. Idiomatic C++26 Recipes

### Recipe 1: Startup Rollback Self-Test & Confirmation

```cpp
#include "esp_log.h"
#include "idf_cpp/ota/ota.hpp"

void confirm_ota_boot_if_pending(bool self_test_passed) noexcept {
    const auto running = idf_cpp::ota::BootPartitionInfo::running_partition();
    if (!running) {
        return;
    }
    const auto state = idf_cpp::ota::BootPartitionInfo::partition_state(*running);
    if (!state || (*state != idf_cpp::ota::OtaImageState::PendingVerify)) {
        return; // Factory slot or already confirmed
    }
    if (self_test_passed) {
        if (const auto st = idf_cpp::ota::mark_app_valid_cancel_rollback(); !st) {
            ESP_LOGE("ota_boot", "Confirm failed: %s", st.error().name().data());
        }
    } else {
        ESP_LOGE("ota_boot", "Self-test failed; rolling back...");
        (void)idf_cpp::ota::mark_app_invalid_rollback_and_reboot();
    }
}
```

### Recipe 2: One-Shot Pull OTA with `CrtBundle`, Headers & Event Subscription

```cpp
#include <array>
#include "esp_log.h"
#include "esp_system.h"
#include "idf_cpp/event/event.hpp"
#include "idf_cpp/ota/ota.hpp"
#include "idf_cpp/tls/credentials.hpp"

idf_cpp::core::Status run_https_pull_ota(idf_cpp::event::EventLoopView default_loop,
                                     idf_cpp::core::zstring_view url) noexcept {
    auto sub = default_loop.subscribe<idf_cpp::ota::HttpsOtaWriteFlashEvent>(
        [](int bytes_written) noexcept {
            ESP_LOGD("ota_pull", "Written %d bytes", bytes_written);
        });

    static constexpr std::array<idf_cpp::ota::HttpHeader, 1> kHeaders{{
        {.key = "X-Device-Env", .value = "prod"},
    }};

    idf_cpp::ota::HttpsOtaConfig cfg{
        .http = {
            .url = url,
            .use_crt_bundle = idf_cpp::tls::CrtBundle::is_enabled(),
        },
        .headers = kHeaders,
    };

    IDF_CPP_RETURN_IF_ERROR(idf_cpp::ota::HttpsOtaClient::upgrade(std::move(cfg)));
    esp_restart();
}
```

### Recipe 3: Incremental Pull OTA with Pre-Erase Version & Anti-Rollback Inspection

```cpp
#include "esp_log.h"
#include "idf_cpp/ota/ota.hpp"

idf_cpp::core::Status incremental_pull_ota(idf_cpp::tls::PemView root_ca,
                                       idf_cpp::core::zstring_view url) noexcept {
    const auto running_desc = idf_cpp::ota::running_app_description();

    idf_cpp::ota::HttpsOtaConfig cfg{
        .http = {
            .url = url,
            .ca_cert = root_ca,
        },
    };

    auto client = idf_cpp::ota::HttpsOtaClient::begin(std::move(cfg));
    if (!client) {
        return std::unexpected(client.error());
    }

    if (const auto incoming = client->get_img_desc(); incoming) {
        ESP_LOGI("ota_pull", "Incoming version=%.*s (running=%.*s)",
                 static_cast<int>(incoming->version().size()), incoming->version().data(),
                 static_cast<int>(running_desc.version().size()), running_desc.version().data());
        if (incoming->version() == running_desc.version()) {
            (void)client->abort();
            return std::unexpected(idf_cpp::core::Error::invalid_version());
        }
    }

    while (true) {
        const auto step = client->perform();
        if (!step) {
            (void)client->abort();
            return std::unexpected(step.error());
        }
        if (*step == idf_cpp::ota::OtaPerformStatus::Complete) {
            break;
        }
    }
    return client->finish();
}
```

### Recipe 4: HTTPS Push OTA Endpoint (`receive_push_ota()`) with Deferred Reboot

```cpp
#include "esp_system.h"
#include "idf_cpp/http/http.hpp"
#include "idf_cpp/ota/ota.hpp"

idf_cpp::core::Status register_push_ota_route(idf_cpp::http::HttpServerView server,
                                          idf_cpp::ota::AppDescription running_desc) noexcept {
    return server.register_uri(
        {.uri = "/ota", .method = idf_cpp::http::HttpMethod::Post},
        [running_desc](idf_cpp::http::HttpRequest req) noexcept -> idf_cpp::core::Status {
            auto validate_version = [&](const idf_cpp::ota::AppDescription &incoming) noexcept -> idf_cpp::core::Status {
                if (incoming.version() == running_desc.version()) {
                    return std::unexpected(idf_cpp::core::Error::invalid_version());
                }
                return {};
            };

            const idf_cpp::ota::PushOtaConfig push_cfg{
                .app_desc_validator = idf_cpp::core::FunctionRef<
                    idf_cpp::core::Status(const idf_cpp::ota::AppDescription &) const>{validate_version},
            };

            const auto res = idf_cpp::ota::receive_push_ota(req, push_cfg);
            if (!res) {
                (void)req.send_err(idf_cpp::http::HttpErrorCode::BadRequest, res.error().name().data());
                return std::unexpected(res.error());
            }

            IDF_CPP_RETURN_IF_ERROR(req.set_status(idf_cpp::http::status::kOk));
            IDF_CPP_RETURN_IF_ERROR(req.send("OTA complete; rebooting\n"));
            // Schedule esp_restart() asynchronously after HTTP response flushes to peer.
            return {};
        });
}
```

### Recipe 5: S1 Secure Boot v2 Key Revocation (`if constexpr` Template Pattern)

```cpp
#include "idf_cpp/ota/ota.hpp"

// Keep S1-only calls inside a dependent template so GCC 15 discards the branch cleanly on S0 (esp32).
template <bool CanRevoke = idf_cpp::ota::caps::kHasSecureBootRevokeKey>
idf_cpp::core::Status revoke_old_signing_key(idf_cpp::ota::SecureBootPublicKeyIndex idx) noexcept {
    if constexpr (CanRevoke) {
        return idf_cpp::ota::revoke_secure_boot_public_key<CanRevoke>(idx);
    } else {
        (void)idx;
        return std::unexpected(idf_cpp::core::Error::not_supported());
    }
}
```
