# Tier-1 Blind C++26 Safety & Architecture Design Draft — `idf_cpp_ota` (`namespace idf_cpp::ota`)

**Component:** `components/idf_cpp_ota/` (Chunk `C09` `app_update` + Chunk `C13` `esp_https_ota`, Wave 1B.2)  
**Target Scope & Verification Status (`ADR-008` / `ADR-009`):** **S0 (`esp32`) + S1 (`esp32s2`, `esp32s3`)**  
- **Current Verification Tier:** Design Draft ONLY (**`HIL-verified [S0]`** & full build awaiting Arbiter Lock + Wave 1B.1 `idf_cpp_tls` implementation; core C++26 S0/S1 type/concept/ABI constructs verified **`Compile-verified [S0 / S1]`** via standalone Xtensa GCC `15.2.0 -std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror -fsyntax-only` `stdin` probes).
- **Clean-Room Quarantine Confirmation:** Authored strictly from `docs/fast_track/inputs/ota_leg2_surface.json`, `AGENTS.md`, `docs/DECISIONS.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`, `docs/planning/10_STAGE_1A_1B_FAST_TRACK_PLAN.md`, shipped upstream Seam contracts (`idf_cpp_core`, `idf_cpp_partition`, `idf_cpp_http`, `idf_cpp_event`, `idf_cpp_sec`), locked `docs/fast_track/audits/tls_arbiter.md` / `tls_safety_draft.md`, and raw ESP-IDF `v6.1` public `.h`/`.c`/`.rst`/`Kconfig` files. Zero `test_apps/` files, zero `docs/fast_track/ledgers/*`, and zero `docs/fast_track/audits/ota_completeness.md` were read.

---

## 1. Manifest Header Accounting & Raw ESP-IDF v6.1 Hazard Audit

### 1.1 Manifest & Descriptor Header Accounting

| Header | Lines | Scope Origin | Disposition | C++26 Target Contract |
| :--- | :-: | :--- | :--- | :--- |
| `components/app_update/include/esp_ota_ops.h` | 482 | `ota_leg2_surface.json` | Wrap (`100%` isolated in `src/*.cpp`) | `error.hpp`, `boot.hpp`, `session.hpp`, `description.hpp` |
| `components/esp_https_ota/include/esp_https_ota.h` | 303 | `ota_leg2_surface.json` | Wrap (`100%` isolated in `src/*.cpp`) | `error.hpp`, `events.hpp`, `https_ota.hpp` |
| `components/esp_app_format/include/esp_app_desc.h` | 84 | Transitive public dep of both above | Wrap (`100%` isolated in `src/*.cpp`) | `description.hpp` (`AppDescription`, `running_app_*`) |
| `components/esp_bootloader_format/include/esp_bootloader_desc.h` | 49 | Transitive public dep of both above | Wrap (`100%` isolated in `src/*.cpp`) | `description.hpp` (`BootloaderDescription`) |

- **Manifest Coverage:** `2 / 2` active headers (`785` LOC) + `2 / 2` transitive public image-description headers (`133` LOC) accounted for; `0` public C OTA/HTTP/bootloader headers leaked in `include/idf_cpp/ota/*.hpp`.

---

### 1.2 Raw ESP-IDF v6.1 Hazards & C Bugs Eliminated (`esp_ota_ops.*`, `esp_https_ota.*`, `esp_app_desc.*`, `esp_bootloader_desc.*`, `esp_http_client.c`, `esp_event.c`)

| Hazard ID | Raw ESP-IDF Evidence | Defect / Footgun | Mandatory `idf_cpp::ota` Safety Fix |
| :--- | :--- | :--- | :--- |
| **`H-01`** | `esp_ota_ops.c:195-221` | **Partial-failure handle leak & permanent lock-out in `esp_ota_begin()`:** `ota_ops_entry_t` is linked into `s_ota_ops_entries_head`, `*out_handle` is populated, `esp_image_bootloader_offset_set(partition->address)` is called, and dangerous-write protection is disabled **before** `esp_partition_erase_range()`. If erase fails, `esp_ota_begin()` returns an error without freeing the entry, leaving the partition permanently stuck with `ESP_ERR_OTA_ALREADY_IN_PROGRESS` and corrupting the global bootloader offset. | `OtaUpdateSession::begin()` captures raw `out_handle`, saves previous bootloader offset beforehand, and on non-`ESP_OK` return unconditionally aborts any allocated handle + restores the bootloader offset under the OTA mutex. |
| **`H-02`** | `esp_ota_ops.c:482-492` vs `656-659` | **`esp_ota_abort()` leaks global bootloader offset & staging/final asymmetry:** Only `esp_ota_end()` resets `esp_image_bootloader_offset_set(ESP_PRIMARY_BOOTLOADER_OFFSET)` when `final->type == BOOTLOADER`. `esp_ota_abort()` forgets to reset it, and `esp_ota_begin()` adjusts offset for `staging->type == BOOTLOADER` while `esp_ota_end()` checks `final->type == BOOTLOADER`. | `OtaUpdateSession` tracks whether the bootloader offset was modified and restores `ESP_PRIMARY_BOOTLOADER_OFFSET` in `abort()`, `~OtaUpdateSession()`, `end()`, and failed `begin()`/`resume()`/`set_final_partition()`. |
| **`H-03`** | `esp_ota_ops.c:57-60` | **Zero thread safety on `s_ota_ops_entries_head` and `otadata` RMW:** The global singly-linked active-session list (`s_ota_ops_entries_head`), `s_ota_ops_last_handle`, and 2-sector `otadata` read-modify-write sequences are unlocked. Concurrent tasks starting, writing, aborting, or switching boot partitions risk linked-list UAF or `otadata` corruption. | Internal static FreeRTOS mutex (`StaticSemaphore_t` + `xSemaphoreCreateMutexStatic` via function-local singleton in `src/ota_mutex.hpp`) serializes `OtaUpdateSession` lifecycle/writes and `otadata`/boot-switch mutations (never held across `HttpsOtaClient` blocking HTTP/TLS I/O). |
| **`H-04`** | `esp_ota_ops.c:449-457` | **`esp_ota_write_with_offset()` `assert(it->need_erase == 0)` crash & FE offset alignment gap:** Calling `esp_ota_write_with_offset()` after `OTA_WITH_SEQUENTIAL_WRITES` triggers an immediate `abort()` assert; under Flash Encryption, C validates `size % 16 == 0` but omits `offset % 16 == 0`. | `OtaUpdateSession` records `sequential_erase_`; `write_with_offset()` rejects sequential sessions with `Error::invalid_state()` (zero `assert()`) and checks `(offset % 16U == 0U && data.size() % 16U == 0U)` when `caps::kFlashEncryptionEnabled` (`Error::invalid_arg()`). |
| **`H-05`** | `esp_ota_ops.c:209-221` | **Silent bulk erase (`0` / `OTA_SIZE_UNKNOWN`) & S0 TWDT trip:** Passing `image_size == 0` or `OTA_SIZE_UNKNOWN` (`0xffffffff`) synchronously erases the entire ~1.7 MB partition, starving tasks and tripping Task Watchdog (`TWDT`) on S0. | `ErasePolicy` defaults to `ErasePolicy::sequential()` (`OTA_WITH_SEQUENTIAL_WRITES`). `ErasePolicy::exact(0)` or passing sentinel values `>= 0xFFFFFFFEUL` is rejected with `Error::invalid_arg()`; `ErasePolicy::full_partition()` requires explicit opt-in. |
| **`H-06`** | `esp_ota_ops.c:629-662` | **Unconditional free on `esp_ota_end()` error & FE partial-byte flush order:** `esp_ota_end()` frees `it` even when returning an error (such as `ESP_ERR_OTA_VALIDATE_FAILED` or `ESP_ERR_INVALID_ARG`), and checks `wrote_size == 0` before flushing `< 16 B` `partial_bytes`. Calling `esp_ota_abort()` afterwards returns `ESP_ERR_NOT_FOUND` (or hits a recycled handle if another task reused `s_ota_ops_last_handle`!). | `OtaUpdateSession::end()` unconditionally consumes `handle_` via `std::exchange(handle_, 0U)` before returning any error so neither `abort()` nor `~OtaUpdateSession()` ever double-aborts. |
| **`H-07`** | `esp_ota_ops.c:975` | **`assert(start_from != NULL)` panic in `esp_ota_get_next_update_partition()`:** Passing a stale/unregistered partition causes `esp_partition_verify()` to return `NULL`, hitting an `assert` abort. | `BootPartitionInfo::next_update_partition()` pre-validates `start_from` via `partition.verify()` (`Error::not_found()` instead of `assert` crash). |
| **`H-08`** | `esp_ota_ops.c:744-752` | **16-OTA-slot + `test` partition arithmetic bug in `esp_ota_get_app_partition_count()`:** `ESP_PARTITION_SUBTYPE_APP_OTA_MIN + 16 == 0x20 == ESP_PARTITION_SUBTYPE_APP_TEST`, tripping `assert(ota_app_count < 16 && ...)` whenever all 16 OTA slots plus a `test` partition exist. | `BootPartitionInfo::app_partition_count()` scans explicit `PartitionSubtype::AppOta0` through `AppOta15` (`0..15`), never colliding with `AppTest` (`0x20`). |
| **`H-09`** | `esp_ota_ops.c:818-840` | **Destructive erase on `ESP_ERR_OTA_SMALL_SEC_VER` & Factory `otadata` wipe:** `esp_ota_set_boot_partition*()` erases the entire target partition when `secure_version` fails anti-rollback before returning `ESP_ERR_OTA_SMALL_SEC_VER`, and erases `otadata` when given the Factory partition. | Push-OTA pre-checks `esp_efuse_check_secure_version` on the first 288 B header **before** erasing flash (`Error{errc::small_sec_ver()}`); `set_boot_partition*` documents both invariants clearly. |
| **`H-10`** | `esp_ota_ops.h:450`, `esp_ota_ops.c:1374` | **S0 macro break & S1 default-config link failure on `esp_ota_revoke_secure_boot_public_key()`:** `SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY` is **undefined** on `esp32` (S0), breaking `.hpp` `requires(...)` expressions if written raw; `esp_ota_ops.h` gates on `SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS > 1 && CONFIG_SECURE_BOOT_V2_ENABLED`, and `esp_ota_ops.c` skips defining the function whenever `CONFIG_SECURE_BOOT_V2_ENABLED=n` (default S1 builds!). | `config.hpp` normalizes `caps::kHasSecureBootRevokeKey` (`false` on S0, `true` on S1) per Archetype 10; `boot.hpp` gates `revoke_secure_boot_public_key()` on `requires(Enabled && caps::kHasSecureBootRevokeKey)` and unconditionally links `detail::revoke_secure_boot_public_key_impl()` in `src/boot.cpp` returning `Error::not_supported()` when `!CONFIG_SECURE_BOOT_V2_ENABLED` (`ARB-TLS-007` pattern). |
| **`H-11`** | `esp_https_ota.c:553-566`, `947` | **`staging == final` `NULL`-dereference crash & staging/final boot switch mismatch:** Passing `partition.final == partition.staging` leaves `handle->partition.final = NULL`, causing immediate `LoadProhibited` crash in `get_img_desc()`, `perform()`, and `finish()`. In addition, line 947 passes `partition.staging` to `esp_ota_set_boot_partition()` when `finalize_with_copy == false`. | `HttpsOtaClient::begin()` compares `staging` and `final` partitions; when equal, passes `c_cfg.partition.final = nullptr` and `finalize_with_copy = false` to C, preventing the `NULL` deref. Tracks `final_partition_` separately to handle `finalize_with_copy == false` safely. |
| **`H-12`** | `esp_https_ota.c:653-703` | **176-byte stack buffer overflow in `esp_https_ota_get_bootloader_img_desc()` & double-call unwritten-flash read:** `get_description_from_image()` uses `final->type` to copy `256 B` (`APP`) vs `80 B` (`BOOTLOADER`) into caller's pointer—calling `get_bootloader_img_desc` on an App OTA overflows an `80 B` struct by `176 B`! Calling `get_img_desc()` twice before `perform()` reads unwritten flash from `staging` because `binary_file_len == 1024 >= 288`. | `HttpsOtaClient` caches the first descriptor read, rejects mismatched `get_img_desc()` / `get_bootloader_img_desc()` calls against `resolved_final_type_` with `Error::not_supported()`, and rejects calls after `perform()` with `Error::invalid_state()`. |
| **`H-13`** | `esp_https_ota.c:265-295, 329-337, 898-911, 955, 994` | **Handle initialization/free/callback bugs in `esp_https_ota.c`:** `begin()` fails to set `*handle = NULL` on `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB` early errors; `is_complete_data_received(NULL)` crashes; `finish()`/`abort()` unconditionally `free(handle)` on error; `decrypt_cb` requires `malloc()`ed `data_out` and leaks if `data_out_len == 0`. | `HttpsOtaClient` pre-zeros `raw_handle = nullptr`, guards `is_complete_data_received()` on `is_valid()`, consumes `raw_handle_` unconditionally on `finish()`/`abort()`, pins Pimpl `Impl` on heap so `decrypt_user_ctx` survives moves, and `free()`s temporary decrypt buffers cleanly if `out_len == 0` or error. |
| **`H-14`** | `esp_http_client.c:931-1000`, `esp_http_client.h:192-201` | **PEM `cert_len == 0` semantic inversion vs `esp-tls`:** `esp_tls` expects `wire_bytes_with_nul` (`strlen + 1`) for PEM, whereas `esp_http_client` branches on `if (!cert_len)` as PEM and treats **any non-zero `cert_len` as DER**! Passing `NativeBufferView::size` (`strlen + 1`) for PEM breaks TLS server verification. | `src/https_ota.cpp` bridges `idf_cpp::tls::CertificateData` via `idf_cpp::tls::to_native_buffer()` and sets `cert_len = buf.is_pem ? 0U : buf.size` and `client_cert_len = buf.is_pem ? 0U : buf.size`, plus `esp_key_config_t` / PEM `client_key_len = 0U`. |
| **`H-15`** | `esp_event.c:277, 482`, `esp_app_format.h:34-37`, `esp_https_ota.c:716, 952` | **`ESP_HTTPS_OTA_EVENT` pointer-identity trap & 2 B / 4 B C enum ABI trap:** `esp_event.c` matches `event_base` strictly by pointer `==` (never `strcmp`), so `core::EventTag<"ESP_HTTPS_OTA_EVENT", ...>` silently receives **zero** events. Furthermore, `esp_chip_id_t` is `__attribute__((packed))` (**2 bytes**), whereas `esp_partition_subtype_t` in `ESP_HTTPS_OTA_UPDATE_BOOT_PARTITION` is **4 bytes** (wider than `storage::PartitionSubtype` `uint8_t`). | `HttpsOtaEventBase::base()` returns C's `ESP_HTTPS_OTA_EVENT` pointer out-of-line in `src/https_ota.cpp` (without including `esp_event*.h` in `.hpp`), `HttpsOtaVerifyChipIdEvent` uses 2-byte `tls::boot::ChipId`, and `HttpsOtaUpdateBootPartitionEvent` uses 4-byte `HttpsOtaBootPartitionEventData` (both `static_assert`-checked against C `sizeof` in `src/https_ota.cpp`). |
| **`H-16`** | `esp_app_desc.c`, `esp_bootloader_desc.c` | **Unterminated strings, uninitialized `app_elf_sha256_str`, and dummy app bootloader descriptor:** Malformed flash/network `esp_app_desc_t`/`esp_bootloader_desc_t` fixed char arrays may lack NUL terminators; `esp_app_get_elf_sha256_str()` does not populate `app_elf_sha256_str` if `esp_app_get_elf_sha256()` hasn't run; `esp_bootloader_get_description()` in app builds returns a weak dummy struct instead of the flashed bootloader. | `AppDescription`/`BootloaderDescription` accessors use bounded `strnlen`-equivalent scans; `running_app_elf_sha256_str()` ensures lazy initialization before returning `core::zstring_view`; `BootloaderDescription::primary()` calls `esp_ota_get_bootloader_description(nullptr, ...)` instead of `esp_bootloader_get_description()`. |

---

## 2. `CMakeLists.txt` Boundary, Zero C Header Leakage & SoC/Kconfig Matrix

### 2.1 `components/idf_cpp_ota/CMakeLists.txt` (Isolated Private C Deps)

```cmake
idf_component_register(
    SRCS
        "src/error.cpp"
        "src/description.cpp"
        "src/boot.cpp"
        "src/session.cpp"
        "src/https_ota.cpp"
        "src/push_ota.cpp"
    INCLUDE_DIRS "include"
    REQUIRES
        idf_cpp_core
        idf_cpp_partition
        idf_cpp_http
        idf_cpp_tls
        idf_cpp_event
    PRIV_REQUIRES
        app_update
        esp_https_ota
        esp_app_format
        esp_bootloader_format
        bootloader_support
        esp_http_client
        esp_https_server
        esp_partition
        esp_event
        efuse
        freertos
        heap
        log
)

# Re-assert strict anti-shadowing & charter warnings after ESP-IDF's global relaxations (ADR-013).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
```

### 2.2 Zero C Header Leakage Invariant (`include/idf_cpp/ota/*.hpp`)

- **Public `.hpp` files are strictly forbidden from including:** `esp_ota_ops.h`, `esp_https_ota.h`, `esp_app_desc.h`, `esp_app_format.h`, `esp_bootloader_desc.h`, `esp_flash_partitions.h`, `esp_image_format.h`, `bootloader_common.h`, `esp_secure_boot.h`, `esp_flash_encrypt.h`, `esp_http_client.h`, `esp_https_server.h`, `esp_event.h`, `esp_event_base.h`, `esp_partition.h`, `esp_efuse.h`, `esp_heap_caps.h`, or `freertos/*.h`.
- **Allowed C includes inside `config.hpp` ONLY (Archetype 10):** `sdkconfig.h // IWYU pragma: keep` and `soc/soc_caps.h // IWYU pragma: keep` (matching `idf_cpp/core/soc_caps.hpp` and `idf_cpp/tls/config.hpp`).
- All ESP-IDF C headers (`esp_ota_ops.h`, `esp_https_ota.h`, etc.) are compiled **exclusively** inside `src/*.cpp`, with compile-time `static_assert` checks locking enum values, struct sizes, and member offsets against C headers.

### 2.3 S0 vs S1 Silicon & Kconfig Capability Matrix

| Capability Trait (`idf_cpp::ota::caps`) | ESP-IDF Macro | `esp32` (S0) | `esp32s2` / `esp32s3` (S1) | Notes / Behavior |
| :--- | :--- | :-: | :-: | :--- |
| `kHasSecureBootRevokeKey` | `SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY` | `false` *(macro undefined!)* | `true` (`1`) | Gates `revoke_secure_boot_public_key()` at compile time via `requires(Enabled && caps::kHasSecureBootRevokeKey)`. |
| `kSecureBootKeyDigests` | `SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS` | `1U` | `3U` | Single digest on S0 (`V2` / `ABS_DONE_0`); 3 revocable key digests on S1. |
| `kAppRollbackEnabled` | `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` | Kconfig `bool` | Kconfig `bool` | Enables `ESP_OTA_IMG_NEW` -> `PENDING_VERIFY` -> rollback workflow. |
| `kAntiRollbackEnabled` | `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` | Kconfig `bool` | Kconfig `bool` | Enables eFuse `secure_version` downgrade protection. |
| `kSecureBootV2Enabled` | `CONFIG_SECURE_BOOT_V2_ENABLED` | Kconfig `bool` | Kconfig `bool` | Required at runtime for `revoke_secure_boot_public_key()` (returns `Error::not_supported()` if `false` on S1). |
| `kFlashEncryptionEnabled` | `CONFIG_SECURE_FLASH_ENC_ENABLED` | Kconfig `bool` | Kconfig `bool` | Enforces 16 B alignment on `write_with_offset()`. |
| `kOtaAllowHttp` | `CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP` | Kconfig `bool` | Kconfig `bool` | Permits plain `http://` URLs (rejected by default). |
| `kHttpsOtaDecryptCbEnabled` | `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB` | Kconfig `bool` | Kconfig `bool` | Enables pre-encrypted OTA decrypt trampoline (disables `get_img_desc()` and resumption in ESP-IDF). |
| `kHttpsOtaPartialDownloadEnabled` | `CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD` | Kconfig `bool` | Kconfig `bool` | Enables HTTP `Range` chunked downloads in `HttpsOtaClient`. |
| `kElfShaStrBufBytes` | `CONFIG_APP_RETRIEVE_LEN_ELF_SHA` | `>= 2U` (`17U` def.) | `>= 2U` (`17U` def.) | Length of `app_elf_sha256_str` buffer including NUL. |

---

## 3. Component Layout, Acyclic Include DAG & GCC 15.2 Verification

### 3.1 File Structure & Acyclic Header DAG

```
components/idf_cpp_ota/
├── CMakeLists.txt
├── include/idf_cpp/ota/
│   ├── config.hpp       -> core/export.hpp, sdkconfig.h, soc/soc_caps.h
│   ├── error.hpp        -> core/{export,result}.hpp
│   ├── description.hpp  -> core/{export,result,string_and_bytes}.hpp, storage/partition.hpp, tls/image_verify.hpp
│   ├── boot.hpp         -> config.hpp, description.hpp, core/{export,result}.hpp, storage/partition.hpp, tls/image_verify.hpp
│   ├── session.hpp      -> core/{export,result}.hpp, storage/partition.hpp
│   ├── events.hpp       -> core/{dma_and_event_concepts,export}.hpp, storage/partition.hpp, tls/image_verify.hpp
│   ├── https_ota.hpp    -> config.hpp, description.hpp, core/{callback_and_isr,export,result,string_and_bytes}.hpp, storage/partition.hpp, tls/session.hpp
│   ├── push_ota.hpp     -> description.hpp, core/{callback_and_isr,export,result}.hpp, http/server.hpp, storage/partition.hpp
│   └── ota.hpp          -> umbrella (re-exports all 8 headers via // IWYU pragma: export)
└── src/
    ├── ota_mutex.hpp    (internal TU-private StaticSemaphore_t mutex helper)
    ├── error.cpp
    ├── description.cpp
    ├── boot.cpp
    ├── session.cpp
    ├── https_ota.cpp
    └── push_ota.cpp
docs/api/ota.md          (Tier-B self-contained domain reference doc)
```

### 3.2 Stateless GCC `15.2.0` (`-std=gnu++26`) Syntax Probe Results

- **`Compile-verified [S0]` (`xtensa-esp32-elf-g++.exe` with `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror -fsyntax-only`):** Exit `0` (`S0_PROBE_EXIT=0`). Verified `caps::kHasSecureBootRevokeKey == false`, concept gating of `revoke_secure_boot_public_key`, `OtaError` satisfying `core::DomainErrorConvertible`, `!std::is_convertible_v<OtaError, bool>`, P2573 `= delete("...")`, `HttpsOtaEventBase`/`HttpsOtaEventTag` satisfying `idf_cpp::event::EventBaseDescriptor`/`idf_cpp::core::EventDescriptor`, `PushOtaConfig` with `std::optional<core::FunctionRef<...>>` designated init, AND exact C ABI `static_assert`s (`sizeof(esp_chip_id_t) == 2U`, `sizeof(esp_partition_subtype_t) == 4U`, `sizeof(esp_app_desc_t) == 256U`, `sizeof(esp_bootloader_desc_t) == 80U`, `sizeof(esp_image_header_t) == 24U`, `sizeof(esp_image_segment_header_t) == 8U`).
- **`Compile-verified [S1]` (`xtensa-esp32s3-elf-g++.exe` with same strict flags):** Exit `0` (`S1_S3_PROBE_EXIT=0`). Verified `caps::kHasSecureBootRevokeKey == true`, `caps::kSecureBootKeyDigests == 3U`, and `CanRevokeWithTag<SecureBootPublicKeyIndex> == true`.

---

## 4. C++26 Public Header Contracts (`include/idf_cpp/ota/*.hpp`)

### 4.1 `include/idf_cpp/ota/config.hpp`

```cpp
#pragma once

/**
 * @file config.hpp
 * @brief Normalized S0/S1 silicon and Kconfig capability traits for idf_cpp::ota (Archetype 10).
 */

#include <cstddef>
#include <cstdint>

#include "sdkconfig.h"    // IWYU pragma: keep
#include "soc/soc_caps.h" // IWYU pragma: keep

#include "idf_cpp/core/export.hpp"

namespace idf_cpp::ota::caps {

#if defined(SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY) && (SOC_SUPPORT_SECURE_BOOT_REVOKE_KEY)
IDF_CPP_EXPORT inline constexpr bool kHasSecureBootRevokeKey = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasSecureBootRevokeKey = false;
#endif

#if defined(SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS)
IDF_CPP_EXPORT inline constexpr std::size_t kSecureBootKeyDigests =
    static_cast<std::size_t>(SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kSecureBootKeyDigests = 0U;
#endif

static_assert(!kHasSecureBootRevokeKey || (kSecureBootKeyDigests > 1U),
              "ESP-IDF requires SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS > 1 whenever key revocation is supported");

#if defined(CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE) && (CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE)
IDF_CPP_EXPORT inline constexpr bool kAppRollbackEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAppRollbackEnabled = false;
#endif

#if defined(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK) && (CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK)
IDF_CPP_EXPORT inline constexpr bool kAntiRollbackEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kAntiRollbackEnabled = false;
#endif

#if defined(CONFIG_SECURE_BOOT_V2_ENABLED) && (CONFIG_SECURE_BOOT_V2_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kSecureBootV2Enabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kSecureBootV2Enabled = false;
#endif

#if defined(CONFIG_SECURE_FLASH_ENC_ENABLED) && (CONFIG_SECURE_FLASH_ENC_ENABLED)
IDF_CPP_EXPORT inline constexpr bool kFlashEncryptionEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kFlashEncryptionEnabled = false;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP) && (CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP)
IDF_CPP_EXPORT inline constexpr bool kOtaAllowHttp = true;
#else
IDF_CPP_EXPORT inline constexpr bool kOtaAllowHttp = false;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_DECRYPT_CB) && (CONFIG_ESP_HTTPS_OTA_DECRYPT_CB)
IDF_CPP_EXPORT inline constexpr bool kHttpsOtaDecryptCbEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHttpsOtaDecryptCbEnabled = false;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD) && (CONFIG_ESP_HTTPS_OTA_ENABLE_PARTIAL_DOWNLOAD)
IDF_CPP_EXPORT inline constexpr bool kHttpsOtaPartialDownloadEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHttpsOtaPartialDownloadEnabled = false;
#endif

#if defined(CONFIG_APP_RETRIEVE_LEN_ELF_SHA)
IDF_CPP_EXPORT inline constexpr std::size_t kElfShaStrBufBytes =
    static_cast<std::size_t>(CONFIG_APP_RETRIEVE_LEN_ELF_SHA);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kElfShaStrBufBytes = 17U;
#endif

#if defined(CONFIG_ESP_HTTPS_OTA_RECV_TIMEOUT)
IDF_CPP_EXPORT inline constexpr std::uint32_t kDefaultHttpsRecvTimeoutMs =
    static_cast<std::uint32_t>(CONFIG_ESP_HTTPS_OTA_RECV_TIMEOUT);
#else
IDF_CPP_EXPORT inline constexpr std::uint32_t kDefaultHttpsRecvTimeoutMs = 5000U;
#endif

/// Satisfied only on SoCs with revocable Secure Boot v2 public key digests (e.g. S1, not S0).
IDF_CPP_EXPORT template <typename Tag = void>
concept HasSecureBootRevokeKey = kHasSecureBootRevokeKey;

} // namespace idf_cpp::ota::caps
```

---

### 4.2 `include/idf_cpp/ota/error.hpp`

```cpp
#pragma once

/**
 * @file error.hpp
 * @brief Strongly-typed OTA error codes (`ESP_ERR_OTA_*`, `ESP_ERR_HTTPS_OTA_IN_PROGRESS`) and domain wrapper.
 */

#include <cstdint>
#include <string_view>
#include <type_traits>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::ota {

/// Domain error codes matching `esp_ota_ops.h` and `esp_https_ota.h` verbatim.
IDF_CPP_EXPORT enum class OtaErrc : std::int32_t {
    PartitionConflict = 0x1501,
    SelectInfoInvalid = 0x1502,
    ValidateFailed = 0x1503,
    SmallSecVer = 0x1504,
    RollbackFailed = 0x1505,
    RollbackInvalidState = 0x1506,
    AlreadyInProgress = 0x1507,
    SpiModeMismatch = 0x1508,
    HttpsOtaInProgress = 0x9001,
};

/// Trivially copyable `idf_cpp::ota` error wrapper; intentionally non-convertible to `bool`.
IDF_CPP_EXPORT class [[nodiscard]] OtaError final {
public:
    constexpr OtaError() noexcept = default;
    constexpr explicit OtaError(std::int32_t raw_err) noexcept : code_(raw_err) {}
    constexpr OtaError(OtaErrc code) noexcept : code_(static_cast<std::int32_t>(code)) {}
    constexpr explicit OtaError(core::Error err) noexcept : code_(err.code()) {}

    [[nodiscard]] static constexpr OtaError ok() noexcept { return OtaError{0}; }
    [[nodiscard]] static constexpr OtaError from_raw(std::int32_t raw_err) noexcept {
        return OtaError{raw_err};
    }

    [[nodiscard]] constexpr std::int32_t raw() const noexcept { return code_; }
    [[nodiscard]] constexpr bool is_ok() const noexcept { return code_ == 0; }
    [[nodiscard]] constexpr bool is_error() const noexcept { return code_ != 0; }
    [[nodiscard]] constexpr core::Error to_error() const noexcept { return core::Error{code_}; }
    [[nodiscard]] std::string_view name() const noexcept;

    [[nodiscard]] constexpr bool operator==(const OtaError &) const noexcept = default;
    [[nodiscard]] friend constexpr bool operator==(OtaError lhs, core::Error rhs) noexcept {
        return lhs.code_ == rhs.code();
    }

private:
    std::int32_t code_{0};
};

static_assert(std::is_trivially_copyable_v<OtaError>);
static_assert(!std::is_convertible_v<OtaError, bool>);
static_assert(core::DomainErrorConvertible<OtaError>);

/// Typed `core::Error` constants for OTA domain errors matching `idf_cpp::core::errc`.
// NOLINTBEGIN(readability-identifier-naming)
namespace errc {

IDF_CPP_EXPORT inline constexpr core::Error partition_conflict{
    static_cast<std::int32_t>(OtaErrc::PartitionConflict)};
IDF_CPP_EXPORT inline constexpr core::Error select_info_invalid{
    static_cast<std::int32_t>(OtaErrc::SelectInfoInvalid)};
IDF_CPP_EXPORT inline constexpr core::Error validate_failed{
    static_cast<std::int32_t>(OtaErrc::ValidateFailed)};
IDF_CPP_EXPORT inline constexpr core::Error small_sec_ver{
    static_cast<std::int32_t>(OtaErrc::SmallSecVer)};
IDF_CPP_EXPORT inline constexpr core::Error rollback_failed{
    static_cast<std::int32_t>(OtaErrc::RollbackFailed)};
IDF_CPP_EXPORT inline constexpr core::Error rollback_invalid_state{
    static_cast<std::int32_t>(OtaErrc::RollbackInvalidState)};
IDF_CPP_EXPORT inline constexpr core::Error already_in_progress{
    static_cast<std::int32_t>(OtaErrc::AlreadyInProgress)};
IDF_CPP_EXPORT inline constexpr core::Error spi_mode_mismatch{
    static_cast<std::int32_t>(OtaErrc::SpiModeMismatch)};
IDF_CPP_EXPORT inline constexpr core::Error https_ota_in_progress{
    static_cast<std::int32_t>(OtaErrc::HttpsOtaInProgress)};

} // namespace errc
// NOLINTEND(readability-identifier-naming)

} // namespace idf_cpp::ota
```

---

### 4.3 `include/idf_cpp/ota/description.hpp`

```cpp
#pragma once

/**
 * @file description.hpp
 * @brief Application and bootloader image descriptors (`esp_app_desc_t`, `esp_bootloader_desc_t`).
 *
 * All string accessors perform bounded NUL scanning within fixed-size arrays so corrupted
 * image headers never overread. `BootloaderDescription::primary()` reads flashed bootloader
 * metadata via `esp_ota_get_bootloader_description(nullptr, ...)` rather than the weak app dummy.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "idf_cpp/tls/image_verify.hpp"

namespace idf_cpp::ota {

namespace detail {

[[nodiscard]] constexpr std::string_view bounded_cstr(const char *ptr,
                                                      std::size_t capacity) noexcept {
    for (std::size_t i = 0U; i < capacity; ++i) {
        if (ptr[i] == '\0') {
            return std::string_view{ptr, i};
        }
    }
    return std::string_view{ptr, capacity};
}

} // namespace detail

/// Value wrapper over 256-byte `esp_app_desc_t` with bounded string accessors.
IDF_CPP_EXPORT class AppDescription final {
public:
    static constexpr std::uint32_t kMagicWord = 0xABCD'5432U;
    static constexpr std::size_t kBinarySizeBytes = 256U;
    static constexpr std::size_t kSha256Bytes = 32U;

    constexpr AppDescription() noexcept = default;

    /// Parses and validates `magic_word` from the first `>= 256` bytes of `esp_app_desc_t`.
    [[nodiscard]] static core::Result<AppDescription>
    from_bytes(std::span<const std::byte> bytes) noexcept;

    /// Reads `AppDescription` from an `App` partition in flash (`Error::not_supported()` if non-app).
    [[nodiscard]] static core::Result<AppDescription>
    from_partition(const storage::Partition &partition) noexcept;

    [[nodiscard]] constexpr bool has_valid_magic() const noexcept {
        return storage_.magic_word == kMagicWord;
    }
    [[nodiscard]] constexpr std::uint32_t magic_word() const noexcept {
        return storage_.magic_word;
    }
    [[nodiscard]] constexpr std::uint32_t secure_version() const noexcept {
        return storage_.secure_version;
    }
    [[nodiscard]] constexpr std::string_view version() const noexcept {
        return detail::bounded_cstr(storage_.version.data(), storage_.version.size());
    }
    [[nodiscard]] constexpr std::string_view project_name() const noexcept {
        return detail::bounded_cstr(storage_.project_name.data(), storage_.project_name.size());
    }
    [[nodiscard]] constexpr std::string_view time() const noexcept {
        return detail::bounded_cstr(storage_.time.data(), storage_.time.size());
    }
    [[nodiscard]] constexpr std::string_view date() const noexcept {
        return detail::bounded_cstr(storage_.date.data(), storage_.date.size());
    }
    [[nodiscard]] constexpr std::string_view idf_version() const noexcept {
        return detail::bounded_cstr(storage_.idf_ver.data(), storage_.idf_ver.size());
    }
    [[nodiscard]] constexpr std::span<const std::byte, kSha256Bytes>
    app_elf_sha256() const noexcept {
        return std::span<const std::byte, kSha256Bytes>{storage_.app_elf_sha256};
    }
    [[nodiscard]] constexpr std::uint16_t min_efuse_blk_rev_full() const noexcept {
        return storage_.min_efuse_blk_rev_full;
    }
    [[nodiscard]] constexpr std::uint16_t max_efuse_blk_rev_full() const noexcept {
        return storage_.max_efuse_blk_rev_full;
    }
    [[nodiscard]] constexpr std::uint8_t mmu_page_size_log2() const noexcept {
        return storage_.mmu_page_size;
    }
    [[nodiscard]] constexpr std::size_t mmu_page_size_bytes() const noexcept {
        return (storage_.mmu_page_size < 31U) ? (std::size_t{1U} << storage_.mmu_page_size) : 0U;
    }
    [[nodiscard]] constexpr std::uint8_t spi_flash_mode_raw() const noexcept {
        return storage_.spi_flash_mode;
    }
    [[nodiscard]] constexpr tls::boot::SpiFlashMode spi_flash_mode() const noexcept {
        return static_cast<tls::boot::SpiFlashMode>(storage_.spi_flash_mode);
    }

    /// Formats `app_elf_sha256()` into `dst` as lowercase NUL-terminated hex (empty view if `dst.empty()`).
    [[nodiscard]] std::string_view format_elf_sha256(std::span<char> dst) const noexcept;

private:
    struct Storage {
        std::uint32_t magic_word{0U};
        std::uint32_t secure_version{0U};
        std::array<std::uint32_t, 2> reserv1{};
        std::array<char, 32> version{};
        std::array<char, 32> project_name{};
        std::array<char, 16> time{};
        std::array<char, 16> date{};
        std::array<char, 32> idf_ver{};
        std::array<std::byte, kSha256Bytes> app_elf_sha256{};
        std::uint16_t min_efuse_blk_rev_full{0U};
        std::uint16_t max_efuse_blk_rev_full{0U};
        std::uint8_t mmu_page_size{0U};
        std::uint8_t spi_flash_mode{0U};
        std::array<std::uint8_t, 2> reserv3{};
        std::array<std::uint32_t, 18> reserv2{};
    };

    Storage storage_{};
};

static_assert(sizeof(AppDescription) == AppDescription::kBinarySizeBytes);

/// Value wrapper over 80-byte `esp_bootloader_desc_t` with bounded string accessors.
IDF_CPP_EXPORT class BootloaderDescription final {
public:
    static constexpr std::uint8_t kMagicByte = 80U;
    static constexpr std::size_t kBinarySizeBytes = 80U;

    constexpr BootloaderDescription() noexcept = default;

    /// Parses and validates `magic_byte` from the first `>= 80` bytes of `esp_bootloader_desc_t`.
    [[nodiscard]] static core::Result<BootloaderDescription>
    from_bytes(std::span<const std::byte> bytes) noexcept;

    /// Reads the flashed primary bootloader descriptor (passing `std::nullopt` reads default flash offset).
    [[nodiscard]] static core::Result<BootloaderDescription>
    from_partition(const std::optional<storage::Partition> &bootloader_partition = std::nullopt) noexcept;

    /// Alias for `from_partition(std::nullopt)`.
    [[nodiscard]] static core::Result<BootloaderDescription> primary() noexcept {
        return from_partition(std::nullopt);
    }

    [[nodiscard]] constexpr bool has_valid_magic() const noexcept {
        return storage_.magic_byte == kMagicByte;
    }
    [[nodiscard]] constexpr std::uint8_t magic_byte() const noexcept { return storage_.magic_byte; }
    [[nodiscard]] constexpr std::uint8_t secure_version() const noexcept {
        return storage_.secure_version;
    }
    [[nodiscard]] constexpr std::uint32_t version() const noexcept { return storage_.version; }
    [[nodiscard]] constexpr std::string_view idf_version() const noexcept {
        return detail::bounded_cstr(storage_.idf_ver.data(), storage_.idf_ver.size());
    }
    [[nodiscard]] constexpr std::string_view date_time() const noexcept {
        return detail::bounded_cstr(storage_.date_time.data(), storage_.date_time.size());
    }

private:
    struct Storage {
        std::uint8_t magic_byte{0U};
        std::array<std::uint8_t, 2> reserved{};
        std::uint8_t secure_version{0U};
        std::uint32_t version{0U};
        std::array<char, 32> idf_ver{};
        std::array<char, 24> date_time{};
        std::array<std::uint8_t, 16> reserved2{};
    };

    Storage storage_{};
};

static_assert(sizeof(BootloaderDescription) == BootloaderDescription::kBinarySizeBytes);

/// Returns the running application's `esp_app_desc_t` snapshot from DROM.
IDF_CPP_EXPORT [[nodiscard]] AppDescription running_app_description() noexcept;

/// Formats running app ELF SHA-256 into `dst`; returns byte count written including trailing NUL.
IDF_CPP_EXPORT std::size_t running_app_elf_sha256(std::span<char> dst) noexcept;

/// Returns panic/cache-safe hex SHA-256 string (`CONFIG_APP_RETRIEVE_LEN_ELF_SHA`), ensuring initialization first.
IDF_CPP_EXPORT [[nodiscard]] core::zstring_view running_app_elf_sha256_str() noexcept;

} // namespace idf_cpp::ota
```

---

### 4.4 `include/idf_cpp/ota/boot.hpp`

```cpp
#pragma once

/**
 * @file boot.hpp
 * @brief Boot/OTA partition introspection, rollback control, image verification, and S1 key revocation.
 */

#include <cstdint>
#include <optional>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/ota/config.hpp"
#include "idf_cpp/ota/description.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "idf_cpp/tls/image_verify.hpp"

namespace idf_cpp::ota {

/// `otadata` state values matching `esp_ota_img_states_t` in `esp_flash_partitions.h`.
IDF_CPP_EXPORT enum class OtaImageState : std::uint32_t {
    New = 0x0U,
    PendingVerify = 0x1U,
    Valid = 0x2U,
    Invalid = 0x3U,
    Aborted = 0x4U,
    Undefined = 0xFFFF'FFFFU,
};

/// S1 Secure Boot v2 eFuse public key digest slot index (`esp_ota_secure_boot_public_key_index_t`).
IDF_CPP_EXPORT enum class SecureBootPublicKeyIndex : std::uint8_t {
    Index0 = 0U,
    Index1 = 1U,
    Index2 = 2U,
};

/// Partition table, active boot slot, and `otadata` state queries.
IDF_CPP_EXPORT struct BootPartitionInfo final {
    /// Returns the currently executing application partition.
    [[nodiscard]] static core::Result<storage::Partition> running_partition() noexcept;

    /// Returns the configured boot partition (`otadata` or fallback primary app partition).
    [[nodiscard]] static core::Result<storage::Partition> boot_partition() noexcept;

    /// Finds the next round-robin passive OTA app slot (`Error::not_found()` on invalid `start_from` instead of C assert).
    [[nodiscard]] static core::Result<storage::Partition>
    next_update_partition(std::optional<storage::Partition> start_from = std::nullopt) noexcept;

    /// Returns the most recently invalidated/aborted OTA partition, or `std::nullopt` if none recorded.
    [[nodiscard]] static std::optional<storage::Partition> last_invalid_partition() noexcept;

    /// Counts configured OTA app slots (`AppOta0..AppOta15`) safely without hitting the C `AppTest` collision assert.
    [[nodiscard]] static std::uint8_t app_partition_count() noexcept;

    /// Queries the `otadata` state for `partition` (`Error::not_supported()` if non-OTA, `Error::not_found()` if absent).
    [[nodiscard]] static core::Result<OtaImageState>
    partition_state(const storage::Partition &partition) noexcept;

    /// Returns `true` iff at least one passive valid OTA slot satisfies anti-rollback requirements.
    [[nodiscard]] static bool is_rollback_possible() noexcept;
};

/**
 * @brief Validates the app image in `partition` and updates `otadata` to boot it on next restart.
 *
 * Note: Per ESP-IDF `esp_ota_set_boot_partition()`, passing the `AppFactory` partition erases
 * `otadata`; anti-rollback downgrade failure (`errc::small_sec_ver`) erases `partition`.
 */
IDF_CPP_EXPORT [[nodiscard]] core::Status
set_boot_partition(const storage::Partition &partition) noexcept;

/// Updates `otadata` to boot `partition` without validating image signatures/checksums.
IDF_CPP_EXPORT [[nodiscard]] core::Status
set_boot_partition_skip_validate(const storage::Partition &partition) noexcept;

/// Confirms the currently running app as `OtaImageState::Valid`, cancelling bootloader rollback.
IDF_CPP_EXPORT [[nodiscard]] core::Status mark_app_valid_cancel_rollback() noexcept;

/// Marks running app invalid and switches `otadata` back to a valid previous partition without rebooting.
IDF_CPP_EXPORT [[nodiscard]] core::Status mark_app_invalid_rollback() noexcept;

/// Marks running app invalid and immediately reboots (`esp_restart()`) if rollback succeeds; returns error otherwise.
IDF_CPP_EXPORT [[nodiscard]] core::Status mark_app_invalid_rollback_and_reboot() noexcept;

/// Erases the inactive `otadata` slot for the previous boot partition without erasing the app partition itself.
IDF_CPP_EXPORT [[nodiscard]] core::Status invalidate_inactive_ota_data_slot() noexcept;

/// Erases both the previously booted app partition and its corresponding `otadata` entry.
IDF_CPP_EXPORT [[nodiscard]] core::Status erase_last_boot_app_partition() noexcept;

/**
 * @brief Verifies chip ID, chip revision range, and optional SPI flash mode before flashing.
 *
 * Accepts `PartitionType::App` or `PartitionType::Bootloader` (other types return `Error::invalid_arg()`).
 * Pass non-null `app_desc` for `App` images to enforce SPI flash mode compatibility (`errc::spi_mode_mismatch`).
 */
IDF_CPP_EXPORT [[nodiscard]] core::Status
check_image_validity(storage::PartitionType part_type,
                     const tls::boot::ImageHeader &img_hdr,
                     const AppDescription *app_desc = nullptr) noexcept;

namespace detail {

[[nodiscard]] core::Status
revoke_secure_boot_public_key_impl(SecureBootPublicKeyIndex index) noexcept;

} // namespace detail

/**
 * @brief Permanently revokes Secure Boot v2 eFuse key digest `index` (S1 only).
 *
 * Must only be called **after** `mark_app_valid_cancel_rollback()` confirms the current firmware,
 * and after verifying both running app and bootloader verify under another non-revoked key.
 * Returns `Error::not_supported()` on S1 targets built with `CONFIG_SECURE_BOOT_V2_ENABLED=n`.
 */
IDF_CPP_EXPORT template <bool Enabled = caps::kHasSecureBootRevokeKey>
[[nodiscard]] inline core::Status
revoke_secure_boot_public_key(SecureBootPublicKeyIndex index) noexcept
    requires(Enabled && caps::kHasSecureBootRevokeKey) {
    return detail::revoke_secure_boot_public_key_impl(index);
}

} // namespace idf_cpp::ota
```

---

### 4.5 `include/idf_cpp/ota/session.hpp`

```cpp
#pragma once

/**
 * @file session.hpp
 * @brief Move-only RAII OTA partition write/resume session with TWDT-safe incremental erase default.
 */

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/storage/partition.hpp"

namespace idf_cpp::ota {

/// Flash erase strategy for `OtaUpdateSession::begin()` / `resume()`.
IDF_CPP_EXPORT enum class EraseMode : std::uint8_t {
    Sequential = 0,    ///< Erase 4 KB sectors incrementally during `write()` (TWDT-safe default).
    ExactSize = 1,     ///< Synchronously pre-erase exact `size_bytes()` upfront.
    FullPartition = 2, ///< Synchronously pre-erase whole partition upfront (TWDT risk on S0!).
};

/// Validated erase policy avoiding C sentinel `0` / `0xFFFFFFFF` bulk-erase footguns.
IDF_CPP_EXPORT class ErasePolicy final {
public:
    static constexpr std::size_t kSequentialSentinel = 0xFFFF'FFFEUL;
    static constexpr std::size_t kFullPartitionSentinel = 0xFFFF'FFFFUL;

    [[nodiscard]] static constexpr ErasePolicy sequential() noexcept {
        return ErasePolicy{EraseMode::Sequential, kSequentialSentinel};
    }

    /// Rejects `0` and sentinel values `>= 0xFFFFFFFE` with `Error::invalid_arg()`.
    [[nodiscard]] static constexpr core::Result<ErasePolicy>
    exact(std::size_t image_size_bytes) noexcept {
        if ((image_size_bytes == 0U) || (image_size_bytes >= kSequentialSentinel)) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return ErasePolicy{EraseMode::ExactSize, image_size_bytes};
    }

    /// Explicit opt-in for full-partition synchronous erase (`OTA_SIZE_UNKNOWN`).
    [[nodiscard]] static constexpr ErasePolicy full_partition() noexcept {
        return ErasePolicy{EraseMode::FullPartition, kFullPartitionSentinel};
    }

    [[nodiscard]] constexpr EraseMode mode() const noexcept { return mode_; }
    [[nodiscard]] constexpr std::size_t size_bytes() const noexcept { return size_bytes_; }

private:
    constexpr ErasePolicy(EraseMode mode, std::size_t size_bytes) noexcept
        : mode_(mode), size_bytes_(size_bytes) {}

    EraseMode mode_{EraseMode::Sequential};
    std::size_t size_bytes_{kSequentialSentinel};
};

/**
 * @brief Move-only RAII owner of an `esp_ota_handle_t` update session.
 *
 * Guarantees serialized access across tasks, cleanup of partial-begin failures, bootloader offset
 * restoration across `abort()`/`end()`/destruction, non-sequential guard on `write_with_offset()`,
 * and single-consumption semantics on `end()` (no double-abort after `end()` fails).
 */
IDF_CPP_EXPORT class [[nodiscard]] OtaUpdateSession final {
public:
    constexpr OtaUpdateSession() noexcept = default;

    OtaUpdateSession(const OtaUpdateSession &) = delete("OtaUpdateSession is move-only");
    OtaUpdateSession &operator=(const OtaUpdateSession &) = delete("OtaUpdateSession is move-only");

    OtaUpdateSession(OtaUpdateSession &&other) noexcept;
    OtaUpdateSession &operator=(OtaUpdateSession &&other) noexcept;
    ~OtaUpdateSession() noexcept;

    /// Begins an OTA write/erase session on `staging`, defaulting to TWDT-safe incremental erase.
    [[nodiscard]] static core::Result<OtaUpdateSession>
    begin(const storage::Partition &staging,
          ErasePolicy erase_policy = ErasePolicy::sequential()) noexcept;

    /// Resumes an interrupted OTA session on `staging` at byte offset `image_offset`.
    [[nodiscard]] static core::Result<OtaUpdateSession>
    resume(const storage::Partition &staging,
           std::size_t image_offset,
           ErasePolicy erase_policy = ErasePolicy::sequential()) noexcept;

    /// Sets a separate final destination partition before any `write()` call occurs.
    [[nodiscard]] core::Status
    set_final_partition(const storage::Partition &final_partition,
                        bool finalize_with_copy) noexcept;

    /// Sequentially writes `data` to the staging partition; empty spans are a valid no-op.
    [[nodiscard]] core::Status write(std::span<const std::byte> data) noexcept;

    /**
     * @brief Writes non-contiguous `data` at partition byte `offset`.
     *
     * Requires session to have been opened with `EraseMode::ExactSize` or `EraseMode::FullPartition`
     * (returns `Error::invalid_state()` if opened with `ErasePolicy::sequential()`, avoiding the C
     * `assert()` crash). When `caps::kFlashEncryptionEnabled`, both `offset` and `data.size()`
     * must be 16-byte aligned (`Error::invalid_arg()` otherwise).
     */
    [[nodiscard]] core::Status
    write_with_offset(std::span<const std::byte> data, std::uint32_t offset) noexcept;

    /// Finalizes, validates, optionally copies staging->final, and unconditionally consumes handle.
    [[nodiscard]] core::Status end() noexcept;

    /// Aborts active session, frees internal C entry, and restores bootloader offset if altered.
    [[nodiscard]] core::Status abort() noexcept;

    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != 0U; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] constexpr bool is_sequential_erase() const noexcept { return sequential_erase_; }
    [[nodiscard]] constexpr std::size_t bytes_written() const noexcept { return bytes_written_; }
    [[nodiscard]] constexpr storage::Partition staging_partition() const noexcept {
        return staging_partition_;
    }
    [[nodiscard]] constexpr storage::Partition final_partition() const noexcept {
        return final_partition_;
    }

private:
    void abort_quietly() noexcept;

    std::uint32_t handle_{0U};
    bool sequential_erase_{true};
    bool bootloader_offset_modified_{false};
    std::uint32_t prev_bootloader_offset_{0U};
    std::size_t bytes_written_{0U};
    storage::Partition staging_partition_{};
    storage::Partition final_partition_{};
};

} // namespace idf_cpp::ota
```

---

### 4.6 `include/idf_cpp/ota/events.hpp`

```cpp
#pragma once

/**
 * @file events.hpp
 * @brief Seam #2 (`idf_cpp::event`) typed descriptors for `ESP_HTTPS_OTA_EVENT`.
 *
 * Uses C's `ESP_HTTPS_OTA_EVENT` pointer identity out-of-line so pointer-comparison dispatch in
 * `esp_event` matches `EventLoop::subscribe<E>()` without leaking `esp_event*.h` in `.hpp`.
 */

#include <cstdint>

#include "idf_cpp/core/dma_and_event_concepts.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "idf_cpp/tls/image_verify.hpp"

namespace idf_cpp::ota {

/// Event base adapter returning `ESP_HTTPS_OTA_EVENT` pointer identity (`esp_https_ota.c:20`).
IDF_CPP_EXPORT struct HttpsOtaEventBase final {
    [[nodiscard]] static const char *base() noexcept;
};

/// Event IDs matching `esp_https_ota_event_t` in `esp_https_ota.h:27-38`.
IDF_CPP_EXPORT enum class HttpsOtaEventId : std::int32_t {
    Start = 0,
    Connected = 1,
    GetImgDesc = 2,
    VerifyChipId = 3,
    VerifyChipRevision = 4,
    DecryptCb = 5,
    WriteFlash = 6,
    UpdateBootPartition = 7,
    Finish = 8,
    Abort = 9,
};

/// 4-byte ABI-exact wrapper matching C `sizeof(esp_partition_subtype_t)` dispatched at `esp_https_ota.c:952`.
IDF_CPP_EXPORT struct HttpsOtaBootPartitionEventData {
    std::uint32_t raw_subtype{0U};

    [[nodiscard]] constexpr storage::PartitionSubtype subtype() const noexcept {
        return static_cast<storage::PartitionSubtype>(raw_subtype & 0xFFU);
    }
};

/// Typed event descriptor template sharing `ESP_HTTPS_OTA_EVENT` base pointer identity.
IDF_CPP_EXPORT template <HttpsOtaEventId Id, core::EventPayload PayloadT = void>
struct HttpsOtaEventTag {
    using Payload = PayloadT;
    static constexpr std::int32_t kId = static_cast<std::int32_t>(Id);

    [[nodiscard]] static const char *base() noexcept { return HttpsOtaEventBase::base(); }
};

IDF_CPP_EXPORT using HttpsOtaStartEvent = HttpsOtaEventTag<HttpsOtaEventId::Start>;
IDF_CPP_EXPORT using HttpsOtaConnectedEvent = HttpsOtaEventTag<HttpsOtaEventId::Connected>;
IDF_CPP_EXPORT using HttpsOtaGetImgDescEvent = HttpsOtaEventTag<HttpsOtaEventId::GetImgDesc>;
IDF_CPP_EXPORT using HttpsOtaVerifyChipIdEvent =
    HttpsOtaEventTag<HttpsOtaEventId::VerifyChipId, tls::boot::ChipId>;
IDF_CPP_EXPORT using HttpsOtaVerifyChipRevisionEvent =
    HttpsOtaEventTag<HttpsOtaEventId::VerifyChipRevision, std::uint16_t>;
IDF_CPP_EXPORT using HttpsOtaDecryptCbEvent = HttpsOtaEventTag<HttpsOtaEventId::DecryptCb>;
IDF_CPP_EXPORT using HttpsOtaWriteFlashEvent =
    HttpsOtaEventTag<HttpsOtaEventId::WriteFlash, int>;
IDF_CPP_EXPORT using HttpsOtaUpdateBootPartitionEvent =
    HttpsOtaEventTag<HttpsOtaEventId::UpdateBootPartition, HttpsOtaBootPartitionEventData>;
IDF_CPP_EXPORT using HttpsOtaFinishEvent = HttpsOtaEventTag<HttpsOtaEventId::Finish>;
IDF_CPP_EXPORT using HttpsOtaAbortEvent = HttpsOtaEventTag<HttpsOtaEventId::Abort>;

static_assert(core::EventDescriptor<HttpsOtaStartEvent>);
static_assert(core::EventDescriptor<HttpsOtaConnectedEvent>);
static_assert(core::EventDescriptor<HttpsOtaGetImgDescEvent>);
static_assert(core::EventDescriptor<HttpsOtaVerifyChipIdEvent>);
static_assert(core::EventDescriptor<HttpsOtaVerifyChipRevisionEvent>);
static_assert(core::EventDescriptor<HttpsOtaDecryptCbEvent>);
static_assert(core::EventDescriptor<HttpsOtaWriteFlashEvent>);
static_assert(core::EventDescriptor<HttpsOtaUpdateBootPartitionEvent>);
static_assert(core::EventDescriptor<HttpsOtaFinishEvent>);
static_assert(core::EventDescriptor<HttpsOtaAbortEvent>);

} // namespace idf_cpp::ota
```

---

### 4.7 `include/idf_cpp/ota/https_ota.hpp`

```cpp
#pragma once

/**
 * @file https_ota.hpp
 * @brief Flat C++26 pull-OTA configuration and move-only RAII `HttpsOtaClient`.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <utility>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/ota/config.hpp"
#include "idf_cpp/ota/description.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "idf_cpp/tls/session.hpp"

namespace idf_cpp::ota {

/// HTTP authentication method matching `esp_http_client_auth_type_t`.
IDF_CPP_EXPORT enum class OtaHttpAuthType : std::uint8_t {
    None = 0,
    Basic = 1,
    Digest = 2,
};

/// Memory allocation preference for HTTPS OTA scratch buffer (avoiding `esp_heap_caps.h` leakage).
IDF_CPP_EXPORT enum class OtaBufferCap : std::uint8_t {
    Default = 0,
    InternalRam = 1,
    Spiram = 2,
};

/// Key/value HTTP request header applied prior to starting the OTA HTTP transaction.
IDF_CPP_EXPORT struct HttpHeader {
    core::zstring_view key{};
    core::zstring_view value{};
};

/// Step status returned by `HttpsOtaClient::perform()` avoiding boolean polarity traps.
IDF_CPP_EXPORT enum class OtaPerformStatus : std::uint8_t {
    InProgress = 0,
    Complete = 1,
};

/**
 * @brief Move-only external decryption callback for `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB`.
 *
 * Receives encrypted chunk `ciphertext` and pre-allocated `plaintext_out` buffer of at least
 * `ciphertext.size()` bytes; returns number of decrypted bytes written (`0..plaintext_out.size()`).
 * The adapter handles heap `malloc`/`free` ownership cleanly without leaking on `0`-byte output.
 */
IDF_CPP_EXPORT using DecryptCallback = core::TaskCallback<
    core::Result<std::size_t>(std::span<const std::byte> ciphertext,
                              std::span<std::byte> plaintext_out)>;

/**
 * @brief Flat C++26 declaration-order pull-OTA configuration (no nested anonymous struct).
 *
 * Note: `tls->non_block` must remain `false` (`esp_https_ota_begin` rejects async HTTP clients).
 */
IDF_CPP_EXPORT struct HttpsOtaConfig {
    core::zstring_view url{};
    core::zstring_view host{};
    std::uint16_t port{0U};
    core::zstring_view path{};
    core::zstring_view query{};
    OtaHttpAuthType auth_type{OtaHttpAuthType::None};
    core::zstring_view username{};
    core::zstring_view password{};
    core::zstring_view user_agent{};
    std::span<const HttpHeader> headers{};
    std::chrono::milliseconds timeout{
        std::chrono::milliseconds{caps::kDefaultHttpsRecvTimeoutMs}};
    int buffer_size_rx{0};
    int buffer_size_tx{0};
    bool disable_auto_redirect{false};
    int max_redirection_count{0};
    int max_authorization_retries{0};
    std::optional<tls::TlsConfig> tls{};
    bool bulk_flash_erase{false};
    bool partial_http_download{false};
    int max_http_request_size{0};
    OtaBufferCap buffer_caps{OtaBufferCap::Default};
    bool ota_resumption{false};
    std::size_t ota_image_bytes_written{0U};
    std::uint16_t enc_img_header_size{0U};
    std::optional<storage::Partition> staging_partition{};
    std::optional<storage::Partition> final_partition{};
    bool finalize_with_copy{false};
};

/**
 * @brief Move-only RAII pull-OTA client wrapping `esp_https_ota_handle_t`.
 *
 * Uses heap-pinned Pimpl `Impl` so move operations never relocate active `user_data` /
 * `decrypt_cb` context pointers. Mitigates `staging == final` NULL dereference, `get_bootloader_img_desc`
 * 176 B stack overflow, double header-read flash read, and `is_complete_data_received(NULL)`.
 */
IDF_CPP_EXPORT class [[nodiscard]] HttpsOtaClient final {
public:
    constexpr HttpsOtaClient() noexcept = default;

    HttpsOtaClient(const HttpsOtaClient &) = delete("HttpsOtaClient is move-only");
    HttpsOtaClient &operator=(const HttpsOtaClient &) = delete("HttpsOtaClient is move-only");

    HttpsOtaClient(HttpsOtaClient &&) noexcept = default;
    HttpsOtaClient &operator=(HttpsOtaClient &&) noexcept = default;
    ~HttpsOtaClient() noexcept = default;

    /// One-shot pull OTA using `begin()` -> `perform()` loop -> `finish()`. Caller must reboot separately.
    [[nodiscard]] static core::Status
    upgrade(const HttpsOtaConfig &config, DecryptCallback decrypt_cb = {}) noexcept;

    /// Connects to HTTP(S) server and prepares staging/final OTA state without bulk-erasing unless requested.
    [[nodiscard]] static core::Result<HttpsOtaClient>
    begin(const HttpsOtaConfig &config, DecryptCallback decrypt_cb = {}) noexcept;

    /// Fetches app descriptor prior to `perform()`; cached safely across calls (`Error::not_supported()` on Bootloader/Decrypt).
    [[nodiscard]] core::Result<AppDescription> get_img_desc() noexcept;

    /// Fetches bootloader descriptor prior to `perform()` only when target partition is `Bootloader` (prevents 176 B stack overflow).
    [[nodiscard]] core::Result<BootloaderDescription> get_bootloader_img_desc() noexcept;

    /// Executes one HTTP read + flash write chunk; returns `InProgress` until `Complete`.
    [[nodiscard]] core::Result<OtaPerformStatus> perform() noexcept;

    /// Returns `true` iff full payload expected by HTTP response has been downloaded (safe false when invalid).
    [[nodiscard]] bool is_complete_data_received() const noexcept;

    /// Returns total image payload bytes read so far (`Error::invalid_state()` before `perform()`/`get_img_desc()`).
    [[nodiscard]] core::Result<std::size_t> image_len_read() const noexcept;

    /// Returns total image size if server supplied `Content-Length`, or `std::nullopt` for chunked encoding.
    [[nodiscard]] core::Result<std::optional<std::size_t>> image_size() const noexcept;

    /// Returns last HTTP response status code after `begin()`.
    [[nodiscard]] core::Result<int> status_code() const noexcept;

    /// Validates written image, closes connection, updates boot partition, and unconditionally consumes session.
    [[nodiscard]] core::Status finish() noexcept;

    /// Aborts active HTTPS OTA session, closes HTTP client, frees resources, and leaves boot slot untouched.
    [[nodiscard]] core::Status abort() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return impl_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

private:
    struct Impl;
    struct ImplDeleter {
        void operator()(Impl *ptr) const noexcept;
    };

    explicit HttpsOtaClient(std::unique_ptr<Impl, ImplDeleter> impl) noexcept
        : impl_(std::move(impl)) {}

    std::unique_ptr<Impl, ImplDeleter> impl_{nullptr};
};

} // namespace idf_cpp::ota
```

---

### 4.8 `include/idf_cpp/ota/push_ota.hpp`

```cpp
#pragma once

/**
 * @file push_ota.hpp
 * @brief Synchronous HTTP push-OTA receiver over `idf_cpp::http::HttpRequest`.
 *
 * Pre-flights `PENDING_VERIFY` & `content_len`, buffers the first 288-byte image header in bounded
 * internal RAM to validate `0xE9`, chip ID/revision, SPI flash mode, eFuse `secure_version`, and
 * optional `app_desc_validator` **before erasing a single flash sector**, then streams chunks via
 * incremental `OTA_WITH_SEQUENTIAL_WRITES` and returns `OtaPushResult` so caller responds `200 OK`
 * before triggering a deferred reboot.
 */

#include <cstddef>
#include <optional>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/http/server.hpp"
#include "idf_cpp/ota/description.hpp"
#include "idf_cpp/storage/partition.hpp"

namespace idf_cpp::ota {

IDF_CPP_EXPORT inline constexpr std::size_t kMinAppImageHeaderBytes = 288U;
IDF_CPP_EXPORT inline constexpr std::size_t kMinPushOtaChunkBufferBytes = 1024U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxPushOtaChunkBufferBytes = 4096U;

/// Declaration-order designated-initializer configuration for `receive_push_ota()`.
IDF_CPP_EXPORT struct PushOtaConfig {
    /// Target passive OTA partition; `std::nullopt` selects `BootPartitionInfo::next_update_partition()`.
    std::optional<storage::Partition> target_partition{};
    /// Upper size guard in bytes (`0` disables extra limit beyond target partition size).
    std::size_t max_image_size{0U};
    /// Internal-RAM (`MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT`) scratch size; must lie in `[1024, 4096]`.
    std::size_t chunk_buffer_size{kMaxPushOtaChunkBufferBytes};
    /// Transient `Error::timeout()` retries per `req.recv()` call before aborting.
    std::size_t max_recv_timeouts{3U};
    /// Validates first 288 B (`0xE9` + `check_image_validity` + anti-rollback `secure_version`) before flash erase.
    bool validate_image_header{true};
    /// Calls `set_boot_partition(target)` after `OtaUpdateSession::end()` succeeds.
    bool set_boot_partition{true};
    /// Non-owning pre-erase app descriptor validator (must outlive `receive_push_ota()`).
    std::optional<core::FunctionRef<core::Status(const AppDescription &) const>>
        app_desc_validator{};
    /// Non-owning progress observer invoked after each flushed chunk (must outlive `receive_push_ota()`).
    std::optional<core::FunctionRef<void(std::size_t bytes_written, std::size_t total_bytes) const>>
        progress_callback{};
};

/// Result returned on push-OTA commit so caller sends HTTP `200 OK` prior to deferred `esp_restart()`.
IDF_CPP_EXPORT struct OtaPushResult {
    storage::Partition target_partition{};
    std::size_t bytes_written{0U};
    AppDescription app_description{};
    bool boot_partition_updated{false};
};

/**
 * @brief Streams an HTTP push-OTA payload from `req` into flash using incremental erase.
 *
 * Pre-flight checks:
 * 1. Validates `req.is_valid()`, `chunk_buffer_size` in `[1024, 4096]`, and resolves `target_partition`.
 * 2. Checks `BootPartitionInfo::partition_state(running) != OtaImageState::PendingVerify` early (`errc::rollback_invalid_state`).
 * 3. Rejects `req.content_len() < 288` (`Error::invalid_size()`), or exceeding partition/`max_image_size`.
 * 4. Reads >= 288 B into heap-allocated internal RAM (`MALLOC_CAP_INTERNAL`) and runs pre-erase validation
 *    prior to `OtaUpdateSession::begin(..., ErasePolicy::sequential())`.
 *
 * Never calls `esp_restart()` and never sends an HTTP response body/status itself.
 */
IDF_CPP_EXPORT [[nodiscard]] core::Result<OtaPushResult>
receive_push_ota(http::HttpRequest req, const PushOtaConfig &cfg = {}) noexcept;

} // namespace idf_cpp::ota
```

---

### 4.9 `include/idf_cpp/ota/ota.hpp` (Umbrella Export Header)

```cpp
#pragma once

/**
 * @file ota.hpp
 * @brief Umbrella header exporting all idf_cpp::ota public contracts.
 */

#include "idf_cpp/ota/boot.hpp"        // IWYU pragma: export
#include "idf_cpp/ota/config.hpp"      // IWYU pragma: export
#include "idf_cpp/ota/description.hpp" // IWYU pragma: export
#include "idf_cpp/ota/error.hpp"       // IWYU pragma: export
#include "idf_cpp/ota/events.hpp"      // IWYU pragma: export
#include "idf_cpp/ota/https_ota.hpp"   // IWYU pragma: export
#include "idf_cpp/ota/push_ota.hpp"    // IWYU pragma: export
#include "idf_cpp/ota/session.hpp"     // IWYU pragma: export
```

---

## 5. Key Implementation Invariants (`src/*.cpp`)

1. **Internal OTA Mutex (`src/ota_mutex.hpp`):**
   - Uses `StaticSemaphore_t` + `xSemaphoreCreateMutexStatic` via function-local static Meyers singleton (`OtaMutexLockGuard`), zero dynamic allocation and safe at boot.
   - Serializes `OtaUpdateSession` lifecycle/writes (`begin`, `resume`, `set_final_partition`, `write`, `write_with_offset`, `end`, `abort`, `~OtaUpdateSession`) and `otadata`/boot-switch functions (`set_boot_partition*`, `mark_app_*`, `invalidate_inactive_ota_data_slot`, `erase_last_boot_app_partition`, `revoke_secure_boot_public_key`).
   - **Never** held across `HttpsOtaClient::begin()`, `perform()`, or `receive_push_ota()` socket `recv()` calls (only `OtaUpdateSession` inside `receive_push_ota` locks around flash operations).
2. **`OtaUpdateSession` (`src/session.cpp`):**
   - Before `esp_ota_begin` / `esp_ota_resume`, locks OTA mutex, validates `staging.verify()`, checks `running` state (`PendingVerify`), saves `prev_bootloader_offset_ = esp_image_bootloader_offset_get()`.
   - If `esp_ota_begin()` returns non-`ESP_OK` and still wrote a non-zero `out_handle` (`esp_ota_ops.c:195-221` bug), calls `esp_ota_abort(out_handle)` and restores `esp_image_bootloader_offset_set(prev_bootloader_offset_)`.
   - `abort()` / `~OtaUpdateSession()` / failed `end()` always consume `handle_` (`std::exchange(handle_, 0U)`) and restore `prev_bootloader_offset_` if `bootloader_offset_modified_`.
   - `write_with_offset()` explicitly enforces `!sequential_erase_` (`Error::invalid_state()`) and 16-byte `(offset | data.size())` alignment under `caps::kFlashEncryptionEnabled`.
3. **Pull OTA (`src/https_ota.cpp`):**
   - Pimpl `Impl` pins `esp_https_ota_handle_t`, copied `std::vector`-free header arrays (or bounded fixed/heap `HttpHeader` strings + `std::vector`? Note `-fno-exceptions` `std::vector` with custom or `std::nothrow` buffer allocation returning `Error::no_mem()` instead of `std::bad_alloc` abort!), pinned `TlsConfig` backing views, `esp_key_config_t`, `DecryptCallback`, `cached_app_desc_`, `cached_bootloader_desc_`, `resolved_final_type_`, `performed_` flag, and `http_client_init_cb` `user_data` bridge.
   - Zeroes `raw_handle = nullptr` before `esp_https_ota_begin()` (`H-13`).
   - Detects `staging == final` (comparing address/size/type/subtype) and normalizes `c_cfg.partition.final = nullptr; finalize_with_copy = false;` (`H-11`).
   - Maps `idf_cpp::tls::TlsConfig` into `esp_http_client_config_t`, explicitly setting `cert_len = buf.is_pem ? 0U : buf.size` and `client_cert_len = buf.is_pem ? 0U : buf.size` (`H-14`), converting `use_crt_bundle` via `idf_cpp::tls::CrtBundle::native_attach_fn()`, and rejecting `tls->non_block == true` with `Error::invalid_arg()`.
   - Rejects `get_img_desc()` when `resolved_final_type_ != PartitionType::App` and `get_bootloader_img_desc()` when `resolved_final_type_ != PartitionType::Bootloader` (`H-12`), caches first descriptor result, and rejects post-`perform()` queries with `Error::invalid_state()`.
   - Uses `malloc()` + `free()` cleanly in decrypt trampoline so `0`-byte decrypted chunks or errors never leak (`H-13`).
   - Enforces ABI parity in `src/*.cpp` via compile-time `static_assert`:
     - `static_assert(sizeof(AppDescription) == sizeof(esp_app_desc_t));` + every `offsetof` check.
     - `static_assert(sizeof(BootloaderDescription) == sizeof(esp_bootloader_desc_t));` + every `offsetof` check.
     - `static_assert(sizeof(tls::boot::ChipId) == sizeof(esp_chip_id_t));` (`2U`).
     - `static_assert(sizeof(HttpsOtaBootPartitionEventData) == sizeof(esp_partition_subtype_t));` (`4U`).
     - `static_assert(static_cast<std::uint32_t>(OtaImageState::New) == ESP_OTA_IMG_NEW);` (and all 6 states).
     - `static_assert(static_cast<std::int32_t>(HttpsOtaEventId::Start) == ESP_HTTPS_OTA_START);` (and all 10 IDs).
     - `static_assert(static_cast<std::int32_t>(OtaErrc::PartitionConflict) == ESP_ERR_OTA_PARTITION_CONFLICT);` (and all 9 error codes).
4. **Push OTA (`src/push_ota.cpp`):**
   - Allocates one `chunk_buffer_size` (`[1024, 4096]`) buffer via `heap_caps_malloc(size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)` managed by RAII `unique_ptr` (`heap_caps_free`).
   - Checks `BootPartitionInfo::partition_state(running) != PendingVerify` and `content_len` bounds **before** reading socket payload.
   - Reads at least `288` bytes into the internal-RAM buffer across fragmented TCP `recv()` reads, verifies `0xE9`, parses `esp_image_header_t` + `esp_image_segment_header_t` + `AppDescription` (`kMagicWord`), runs `check_image_validity()`, checks `esp_efuse_check_secure_version` when `caps::kAntiRollbackEnabled`, and invokes `cfg.app_desc_validator` **all before `OtaUpdateSession::begin()` erases a single flash sector**.
   - Commits `session.end()`, updates boot partition if `cfg.set_boot_partition`, and returns `OtaPushResult` without rebooting.

---

## 6. Open Design Questions for Independent Neon Arbiter

1. **`Q1` (`HttpsOtaConfig` HTTP Request Customization Without C `esp_http_client_handle_t` Leakage):** Stage 1A `idf_cpp_http` currently exports only HTTP Server (`idf_cpp/http/server.hpp`); HTTP Client (`idf_cpp::http::Client`) arrives in a later Wave 1B.2 slice. This draft exposes declarative `std::span<const HttpHeader> headers`, `auth_type`, `username`, `password`, `user_agent`, `disable_auto_redirect`, `max_redirection_count`, and `max_authorization_retries` on flat `HttpsOtaConfig` (bridged internally via `esp_http_client_config_t::user_data` + `http_client_init_cb`). **Confirm:** Is declarative `headers` + auth fields sufficient for Wave 1B.2, or should a minimal non-leaking dynamic request-hook type be introduced before `idf_cpp::http::Client` locks?
2. **`Q2` (Typed Event Payload ABI for `VerifyChipId`, `WriteFlash`, and `UpdateBootPartition`):** Raw ESP-IDF `esp_app_format.h:34-37` packs `esp_chip_id_t` to 2 bytes (matching `tls::boot::ChipId`), whereas `esp_https_ota.c:952` dispatches `sizeof(esp_partition_subtype_t) == 4U`. **Confirm:** Use `tls::boot::ChipId` (`2 B`) for `HttpsOtaVerifyChipIdEvent`, `int` (`4 B`) for `HttpsOtaWriteFlashEvent`, and 4-byte `HttpsOtaBootPartitionEventData` for `HttpsOtaUpdateBootPartitionEvent` (vs wrapping `WriteFlash` or widening `PartitionSubtype`).
3. **`Q3` (`idf_cpp::tls::RsaDsCredential` Bridge in Pending Wave 1B.1 `idf_cpp_tls`):** `tls_arbiter.md` (`ARB-TLS-001`) replaced `RsaDsContextRef` with `RsaDsCredential` wrapping `idf_cpp::sec::RsaDsDataContext`, marshaled inside `tls/src/session.cpp`. To bridge `TlsConfig::ds_data` into `esp_http_client_config_t::ds_data` without duplicating marshaling or leaking `esp_ds.h`, `idf_cpp_tls` should expose an internal-safe `RsaDsCredential` accessor (or `idf_cpp::sec::RsaDsAccess` helper returning pinned `const void *` + owning handle). **Lock:** Exact non-leaking Seam #5 bridge accessor between `idf_cpp_tls` and `idf_cpp_ota/src/https_ota.cpp`.
4. **`Q4` (`BootPartitionInfo::last_invalid_partition()` Return Type & `OtaImageState` Ownership):**
   - **(a)** When no invalid partition is recorded (`esp_ota_get_last_invalid_partition() == NULL`), should `BootPartitionInfo::last_invalid_partition()` return `std::optional<storage::Partition>` (proposed, matching healthy-system absence) or `core::Result<storage::Partition>` (`Error::not_found()`)?
   - **(b)** Should `idf_cpp::ota::OtaImageState` remain defined in `idf_cpp/ota/boot.hpp` (with ABI parity asserted against `esp_ota_img_states_t`) or alias `idf_cpp::tls::boot::OtaImageState` once `ARB-TLS-013` lands in `idf_cpp_tls`?
5. **`Q5` (`PushOtaConfig` Non-Owning `FunctionRef` Lifetimes & Scratch Buffer Bounds):** `PushOtaConfig` uses `std::optional<core::FunctionRef<...>>` for `app_desc_validator` and `progress_callback` (zero heap allocation, supports non-`noexcept` lambdas) and validates `chunk_buffer_size` strictly in `[1024U, 4096U]` internal RAM (`Error::invalid_arg()` outside range). **Confirm:** Strict range rejection vs clamping, and `FunctionRef` lifetime contract for synchronous `receive_push_ota()`.
6. **`Q6` (`CMakeLists.txt` Direct `.cpp` Dependencies & `OtaUpdateSession::end()` Signature):**
   - **(a)** Confirm adding `esp_bootloader_format`, `esp_partition`, `esp_event`, and `log` explicitly alongside the base `PRIV_REQUIRES` list for strict IWYU build hygiene.
   - **(b)** Confirm `OtaUpdateSession::end()` returning `core::Status` (with `final_partition()` / `staging_partition()` observers already on `OtaUpdateSession`) vs `core::Result<storage::Partition>`.
7. **`Q7` (`CONFIG_ESP_HTTPS_OTA_DECRYPT_CB=y` Without `DecryptCallback`):** `esp_https_ota_begin()` (`esp_https_ota.c:330-332`) returns `ESP_ERR_INVALID_ARG` whenever `CONFIG_ESP_HTTPS_OTA_DECRYPT_CB=y` and `decrypt_cb == NULL`, rejecting unencrypted OTAs in projects enabling decrypt support globally. **Confirm:** Reject empty `DecryptCallback` with `Error::invalid_arg()` matching ESP-IDF Kconfig semantics (recommended, since `get_img_desc()` and `ota_resumption` remain disabled by Kconfig anyway).
