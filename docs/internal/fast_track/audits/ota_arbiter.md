# Independent Tier-1 Arbitration & Contract Lock — `idf_cpp_ota` (`namespace idf_cpp::ota`, Chunk `C09` + `C13`, Wave 1B.2)

- **Role:** Independent Red-Team Auditor & Tier-1 Arbiter (`ADR-004`, `ADR-008`, `ADR-015`).
- **Clean-Room & Anti-Groupthink Compliance:** Zero ESP-IDF `test_apps/` files and zero `docs/fast_track/ledgers/*` files were read. Raw ESP-IDF `v6.1` sources and shipped upstream Seams (`idf_cpp_partition`, `idf_cpp_tls`, `idf_cpp_http`, `idf_cpp_event`) were inspected BEFORE reading `ota_completeness.md` or `ota_safety_draft.md`.
- **Final Verdict:** **`PASS_WITH_CHANGES`** — Contract LOCKED subject to `6 BLOCKER` (`AUD-OTA-001`..`006`), `3 MAJOR` (`AUD-OTA-007`..`009`), and `1 MINOR` (`AUD-OTA-010`) rulings below.

---

## 1. Accounting Verification
- Active manifest headers: `2 / 2` (`esp_ota_ops.h` 482 LOC, `esp_https_ota.h` 303 LOC); Transitive descriptors: `2 / 2` (`esp_app_desc.h`, `esp_bootloader_desc.h`).
- `esp_ota_ops.h` functions: `25 / 25`; `esp_https_ota.h` functions: `11 / 11`; `esp_app_desc.h` helpers: `3 / 3`; `ESP_HTTPS_OTA_EVENT` IDs: `10 / 10`; OTA error codes: `9 / 9`.

---

## 2. Prioritized Findings Table

| Finding ID | Severity | File / Symbol | Independent Evidence | Required Correction |
| :--- | :-: | :--- | :--- | :--- |
| **`AUD-OTA-001`** | **`BLOCKER`** | `description.hpp` (`AppDescription::spi_flash_mode`) | `CONFIG_ESPTOOLPY_FLASHMODE_VAL` is 1-based (`0`=Unknown, `1`=QIO, `2`=QOUT, `3`=DIO, `4`=DOUT, `5`=OPI), whereas `tls::boot::SpiFlashMode` is 0-based. | Introduce `enum class AppSpiFlashMode : uint8_t { Unknown=0, Qio=1, Qout=2, Dio=3, Dout=4, Opi=5 }`, clamp `> 5` to `Unknown`, drop `tls/image_verify.hpp` include from `description.hpp`. |
| **`AUD-OTA-002`** | **`BLOCKER`** | `boot.hpp` (`OtaImageState`) | Shipped `idf_cpp/tls/image_verify.hpp` already defines `OtaImageState`. | Replace duplicate enum with `IDF_CPP_EXPORT using OtaImageState = tls::boot::OtaImageState;`. |
| **`AUD-OTA-003`** | **`BLOCKER`** | `https_ota.hpp` (`HttpsOtaConfig`, `http_client_init_cb`) | Shipped `idf_cpp/http/client.hpp` already provides `HttpClientConfig`, `HttpAuthType`, `HttpClientView`; `esp_https_ota.c` fails to reject `is_async == true`. | Delete `OtaHttpAuthType`; compose `http::HttpClientConfig http{};` as member 1 of `HttpsOtaConfig`; expose BOTH `std::span<const HttpHeader> headers{}` and `HttpClientInitCallback` (`TaskCallback<Status(http::HttpClientView)>`); take `HttpsOtaConfig` by value in `begin()`/`upgrade()`; reject `config.http.is_async == true` with `Error::invalid_arg()`. |
| **`AUD-OTA-004`** | **`BLOCKER`** | `CMakeLists.txt` | `events.hpp` uses structural `core::EventDescriptor` (no `idf_cpp_event` needed); `src/https_ota.cpp` needs `esp-tls`, `lwip`; `src/boot.cpp` needs `esp_system`; `esp_https_server` unused. | Lock `REQUIRES idf_cpp_core idf_cpp_partition idf_cpp_tls idf_cpp_http` and `PRIV_REQUIRES app_update esp_https_ota esp_app_format esp_bootloader_format bootloader_support esp_http_client esp-tls esp_partition esp_event efuse esp_system freertos heap lwip log`. |
| **`AUD-OTA-005`** | **`BLOCKER`** | `src/https_ota.cpp` (`H-11` staging vs final) | `esp_https_ota.c:553-566` NULL-derefs when `staging == final`; `esp_https_ota.c:943-948` sets boot partition to `staging` even when `finalize_with_copy == true`. | Normalize `staging == final` -> `final = nullptr, finalize_with_copy = false`; reject `staging != final && final.type() == App && staging.type() != App` (`Error::not_supported()`); after `esp_https_ota_finish()` succeeds with `staging != final && finalize_with_copy` and OTA app `final`, call `set_boot_partition(final)`. |
| **`AUD-OTA-006`** | **`BLOCKER`** | `src/session.cpp` (`ErasePolicy::exact`, write-mode mixing) | `ALIGN_UP(image_size, erase_size)` wraps to `0` near `UINT32_MAX`; `esp_ota_write_with_offset` rejects `data==nullptr` when `size==0`; mixing `write` & `write_with_offset` is unsafe. | Reject `EraseMode::ExactSize` when `size_bytes() > staging.size()` (`Error::invalid_size()`); empty `write_with_offset` is no-op after state/FE alignment checks; track `WriteMode { None, Sequential, Offset }` and return `Error::invalid_state()` if mixed. |
| **`AUD-OTA-007`** | **`MAJOR`** | `config.hpp` | Phantom `CONFIG_ESP_HTTPS_OTA_RECV_TIMEOUT`; missing `VERIFY_SPI_MODE` & `EVENT_POST_TIMEOUT`; `kElfShaStrBufBytes = CONFIG_APP_RETRIEVE_LEN_ELF_SHA + 1U`. | Remove phantom flag; add `kVerifySpiModeEnabled`, `kEventPostTimeoutMs`, and `kElfShaStrBufBytes = CONFIG_APP_RETRIEVE_LEN_ELF_SHA + 1U`. |
| **`AUD-OTA-008`** | **`MAJOR`** | `push_ota.hpp` (`receive_push_ota`, `OtaPushResult`) | Factory boot returns `not_supported` from `partition_state`; `validate_image_header == false` parses no `AppDescription`; premature EOF is truncated image. | Make `OtaPushResult::app_description` `std::optional<AppDescription>`; reject `PendingVerify` ONLY when `partition_state(running)` returns `Ok(PendingVerify)`; pre-flight reject `target == running` (`errc::partition_conflict`); abort & return `Error::invalid_size()` on premature EOF. |
| **`AUD-OTA-009`** | **`MAJOR`** | `error.hpp` | Unused `OtaError` class + `src/error.cpp`. | Keep `enum class OtaErrc : std::int32_t` + `namespace idf_cpp::ota::errc` (`inline constexpr core::Error`); remove dead `OtaError` and `src/error.cpp` (put parity `static_assert`s in `src/boot.cpp` & `src/https_ota.cpp`). |
| **`AUD-OTA-010`** | **`MINOR`** | `https_ota.hpp` & `src/description.cpp` | `image_len_read` returns `-1` before first `perform()`; LTO may elide zero-init `app_elf_sha256` copy. | Fix `image_len_read()` docstring; copy `app_elf_sha256` via `const volatile uint8_t*` in `src/description.cpp`. |

---

## 3. Binding Locked Contract Spec (`components/idf_cpp_ota/`)

- **`CMakeLists.txt`:** `SRCS`: `src/description.cpp`, `src/boot.cpp`, `src/session.cpp`, `src/https_ota.cpp`, `src/push_ota.cpp`; `REQUIRES idf_cpp_core idf_cpp_partition idf_cpp_tls idf_cpp_http`; `PRIV_REQUIRES app_update esp_https_ota esp_app_format esp_bootloader_format bootloader_support esp_http_client esp-tls esp_partition esp_event efuse esp_system freertos heap lwip log`; strict `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`.
- **Public Headers (`9`):** `idf_cpp/ota/{config,error,description,boot,session,events,https_ota,push_ota,ota}.hpp` (`ota.hpp` `// IWYU pragma: export`). Zero direct ESP-IDF C header includes outside `config.hpp` (`sdkconfig.h`, `soc/soc_caps.h`).
- **All `H-01`..`H-19` Mitigations Locked:** `StaticSemaphore_t` OTA mutex in `src/ota_mutex.hpp` (never held across network I/O), `esp_ota_begin()` erase-failure cleanup + bootloader-offset restore, `OtaUpdateSession::end()` unconditional handle consume, `BootPartitionInfo::app_partition_count()` scanning `AppOta0..15`, S1 `revoke_secure_boot_public_key<Enabled = caps::kHasSecureBootRevokeKey>()` with runtime `Error::not_supported()` when `!CONFIG_SECURE_BOOT_V2_ENABLED`, `HttpsOtaClient` Pimpl fixing 176 B `get_bootloader_img_desc()` overflow + `staging==final` + `finalize_with_copy` boot switch + `is_async` rejection + `decrypt_cb` validation, and `receive_push_ota(http::HttpRequest, const PushOtaConfig &)` with pre-erase 288 B validation and `[1024U, 4096U]` internal-RAM scratch buffer.
- **Tier-B Doc:** `docs/api/ota.md`.
