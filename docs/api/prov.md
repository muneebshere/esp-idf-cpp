# `idf_cpp::prov` — Provisioning, Protocomm & SRP6a (`idf_cpp_prov`)

> **Verification Tiers (ADR-008):**
> - **S0 (`esp32`):** `Compile-verified [S0]` (`xtensa-esp32-elf-g++ 15.2.0 -std=gnu++26` & `esp-clangd 21.1.3` with BLE + Sec0/1/2 and Sec0-only configurations). Physical `esp32` HIL execution is scheduled with downstream integration.
> - **S1 (`esp32s2`, `esp32s3`):** `Compile-verified [S1]` (`esp32s2` verified with `SOC_BT_SUPPORTED == 0` / zero BT header leakage; `esp32s3` verified with BLE + Sec0/1/2).

`idf_cpp_prov` provides a non-throwing (`-fno-exceptions -fno-rtti`), type-safe C++26 layer over ESP-IDF `protocomm`, `protobuf-c`, `esp_srp`, and the **Middle Way 1** endpoints of `espressif/network_provisioning` (`^1.4.0`).

---

## 1. Mental Model & "Middle Way 1" Architecture

ESP-IDF provisioning spans two distinct layers:

1. **Transport & Session Layer (`protocomm`):** Owns the security handshake (`Sec0`, `Sec1`, `Sec2`), endpoint dispatch table, and underlying carrier (`BLE` via NimBLE/Bluedroid, `HTTPD` standalone or borrowed, `Console` UART/REPL, or transport-free `Direct` loopback).
2. **Application Endpoint Layer (`network_provisioning`):** Implements protobuf request/response handlers (`"proto-ver"`, `"prov-config"`, `"prov-scan"`, `"prov-ctrl"`, `"prov-session"`).

**Why Middle Way 1?** Instead of wrapping `network_prov_mgr_*` (which hardcodes a global singleton manager, owns Wi-Fi/netif state transitions globally, and hides transport handles), `idf_cpp::prov` follows **Middle Way 1**:

- `ProtocommSession` directly owns the `protocomm_t *` lifecycle, transport, security configuration, and endpoint registrations.
- `"prov-config"` (`0xFF52`) and `"prov-scan"` (`0xFF50`) delegate wire protobuf codec work directly to ESP-IDF's `network_prov_config_data_handler` and `network_prov_scan_handler`.
- `"proto-ver"` (`0xFF53`) emits compact RFC 8259 JSON without `<format>` or `<iostream>`, honoring `security_version()` auto-detection.
- `"prov-ctrl"` (`0xFF4F`) uses a self-contained protobuf codec over `constants.pb-c.h` (`status__descriptor`), pulling **zero** `network_prov_mgr_*` symbols into the linked firmware binary.
- Downstream managers (such as a `WifiOrchestrator` or provisioning orchestrator) compose Wi-Fi, NVS, and event policy freely on top of `ProtocommSession`.

---

## 2. Public Header Inventory

Umbrella header: `#include "idf_cpp/prov/prov.hpp"`

| Header | Responsibility |
| :--- | :--- |
| `idf_cpp/prov/config.hpp` | Compile-time SoC & Kconfig probes (`kBleSupported`, `kBleUsesNimble`, `kSupportsSec0..2`, `kSupportsSecPatchVersion`, `kSecurityEventsSupported`, `kBleDisconnectAfterStop`, `kWifiProvSupported`, `kThreadProvSupported`, `kScanMaxEntries`). |
| `idf_cpp/prov/buffer.hpp` | Move-only `ProtocommBuffer` owning `std::malloc`/`std::free` memory with non-throwing OOM (`Error::no_mem()`) and zero-copy `release()`. |
| `idf_cpp/prov/protobuf.hpp` | `ProtobufMessage` concept, `UniqueProtobufMessage<MsgT>` RAII owner (`offsetof(MsgT, base) == 0` enforced), and span-based `protobuf_pack` / `protobuf_check` without leaking `<protobuf-c/protobuf-c.h>`. |
| `idf_cpp/prov/srp.hpp` | `SrpSaltVerifier` and single-use monotonic `Srp6aContext` preventing `esp_srp.c` double-call leaks. |
| `idf_cpp/prov/ble_transport.hpp` | `BleNameUuidTable`, `kDefaultProvServiceUuid`, `BleTransportConfig`, and `BleConnectedEvent` / `BleDisconnectedEvent`. |
| `idf_cpp/prov/httpd_transport.hpp` | `HttpdStandaloneConfig` and `HttpdBorrowedConfig` (wrapping `idf_cpp::http::HttpServerView`). |
| `idf_cpp/prov/console_transport.hpp` | `ConsoleTransportConfig` for UART/REPL provisioning. |
| `idf_cpp/prov/protocomm.hpp` | Typestate `ProtocommSession<StateTag>` (`ProtocommIdle`, `ProtocommStarted`, `ProtocommDirect`), `Security0/1/2Config`, and `SecuritySession*Event` descriptors. |
| `idf_cpp/prov/middle_way.hpp` | `ProvBoundedString<MaxLen>`, `ProtoVerSpec`, `register_proto_ver_endpoint`, `register_wifi_config_endpoint`, `register_wifi_scan_endpoint`, `register_wifi_ctrl_endpoint`, and `register_custom_endpoint`. |

---

## 3. Typestate Lifecycle & Teardown Rules

ESP-IDF's `protocomm` rejects endpoint or security registration when no transport is started, yet requires BLE GATT characteristic UUIDs to be passed **before** `protocomm_ble_start()`. `ProtocommSession<StateTag>` encodes this ordering in the type system:

```text
  ProtocommIdle::create()
      │
      ├── std::move(idle).start_ble(ble_cfg)      ──▶ ProtocommStarted (TransportKind::Ble)
      ├── std::move(idle).start_httpd(httpd_cfg)  ──▶ ProtocommStarted (HttpdStandalone / HttpdBorrowed)
      ├── std::move(idle).start_console(con_cfg)  ──▶ ProtocommStarted (TransportKind::Console)
      └── std::move(idle).into_direct()           ──▶ ProtocommDirect  (TransportKind::Direct)

  Direct factories (skipping IdleState):
      ProtocommStarted::start_ble(cfg)
      ProtocommStarted::start_httpd(cfg)
      ProtocommStarted::start_console(cfg)
      ProtocommDirect::create_direct()
```

### Compile-Time & Runtime Contracts

1. **Rvalue Consumption (`&&`):** `start_ble()`, `start_httpd()`, `start_console()`, and `into_direct()` on `ProtocommIdle` require `std::move(idle)` (lvalue `&` overloads are `= delete` with C++26 diagnostic messages). If a `start_*` call fails, `*this` remains valid in `IdleState` so the caller can inspect the error or retry.
2. **State-Gated Operations:** `set_security()`, `set_version()`, `security_version()`, `add_endpoint()`, `remove_endpoint()`, `open_session()`, `close_session()`, and `handle_request()` require `EndpointCapableState<StateTag>` (`StartedState` or `DirectState`) and fail to compile on `ProtocommIdle`.
3. **Heap-Pinned Context Storage:** `ProtocommImpl` pins endpoint callback nodes, Middle Way context blocks, and the borrowed `httpd_handle_t` slot in stable heap memory for the lifetime of `ProtocommSession` so raw C `void *priv_data` pointers never dangle across C++ move operations.
4. **Transport-Aware Teardown Order (`stop()` and `~ProtocommSession()`):**
   - **HTTPD & Console:** `remove_endpoint()` (all registered endpoints) -> `unset_security()` -> `unset_version()` -> `protocomm_*_stop()` -> `protocomm_delete()`. Removing endpoints *before* `protocomm_httpd_stop()` ensures `HttpdBorrowed` unregisters all `/prov-*` URI handlers from the borrowed `HttpServer` before `pc_httpd` is cleared to `NULL`.
   - **BLE (NimBLE / Bluedroid):** Unsubscribe BLE connect/disconnect tracking (`ble_has_attached_client()` cleared to `false`) -> **`protocomm_ble_stop()` BEFORE** `remove_endpoint()` -> `unset_security()` -> `unset_version()` -> `protocomm_delete()`. Stopping the BLE transport first prevents concurrent `nimble_host_task` / GATT callbacks from racing against `protocomm_remove_endpoint()` or freeing `pc->sec_inst`.
   - **BLE Stop Failure Safety:** If `protocomm_ble_stop()` fails (for example, `nimble_port_stop()` failing if invoked from inside the NimBLE host task itself), ESP-IDF restores `pc_ble` internally; `ProtocommStarted::stop()` leaves the remaining endpoints/session intact, preserves valid ownership in `*this`, and returns the error instead of calling `protocomm_delete()` on live NimBLE pointers.

---

## 4. Security Modes & SRP6a (`Sec0`, `Sec1`, `Sec2`)

| Mode | Cryptographic Primitive | Key Configuration | Known C Protocomm Hazards Mitigated |
| :--- | :--- | :--- | :--- |
| `Security0Config` | Unencrypted passthrough | `{}` (none) | `protocomm_security0.cleanup` is `NULL`, so C `protocomm_unset_security()` removes `"prov-session"` while leaving `pc->sec` non-NULL (`ESP_ERR_INVALID_STATE` if re-set later). `idf_cpp::prov` tracks whether security is logically bound so `security_version()` cleanly returns `Error::invalid_state()` after `unset_security()`. |
| `Security1Config` | Curve25519 + AES-CTR + SHA-256 optional PoP | `pop` (`<= 65535 B`, copied on bind) | Copies PoP into `ProtocommImpl`-owned heap storage so caller's `std::span` / `std::string_view` need not outlive `set_security()`. |
| `Security2Config` / `SrpSaltVerifier` | SRP6a (`Ng3072`) + AES-256-GCM | Non-empty `salt` & `verifier` (`<= 65535 B` each) | `security2.c` computes `*outlen = inlen - 16` on established sessions without an underflow check. `ProtocommSession::handle_request()` rejects `< 16 B` requests to non-security/non-version endpoints with `Error::invalid_size()` once a Sec2 session is established (leaving `SEC_EP`, `VER_EP`, and unestablished `Error::invalid_state()` behavior untouched). |

### SRP6a Direct API (`srp.hpp`)

- **`SrpSaltVerifier::generate(username, password, salt_len, group)`**: Allocates C-`malloc` salt and verifier buffers (`Ng3072`) freed via `CFreeDeleter`. Both `username` and `password` must be non-empty and `salt_len > 0`.
- **`Srp6aContext`**: Enforces monotonic stage progression:
  `Uninitialized` -> `Initialized` (`create`) -> `CredentialsLoaded` (`set_salt_verifier`) -> `ServerPubkeyReady` (`compute_server_pubkey` or shortcut `compute_server_pubkey_from_credentials`) -> `SessionKeyReady` (`compute_session_key`) -> `Verified` (`exchange_proofs`).
  Any out-of-order or repeated call is rejected with `Error::invalid_state()` before calling `esp_srp_*`, eliminating the C heap leaks when `bytes_s`, `bytes_B`, `bytes_A`, or `session_key` are regenerated in place.
- Move constructors/assignment operators zero moved-from `stage_`, `pubkey_view_`, and `key_view_` (and salt/verifier lengths in `SrpSaltVerifier`).
- Returns `Error::not_supported()` cleanly when `kSupportsSec2 == false` (`Sec0`-only builds).

---

## 5. Transports & Constraints

### 5.1 BLE (`ble_transport.hpp`)

- **Up-Front GATT Table:** All characteristic endpoints registered during the BLE session must exist in `BleTransportConfig::endpoints` (`BleNameUuidTable`) before `start_ble()`. `BleNameUuidTable::wifi_standard()` registers `prov-scan` (`0xFF50`), `prov-session` (`0xFF51`), `prov-config` (`0xFF52`), and `proto-ver` (`0xFF53`); `BleNameUuidTable::wifi_full()` adds `prov-ctrl` (`0xFF4F`). Custom user endpoints use `add_custom(name, uuid)` requiring `uuid >= 0xFF54` (`kUuidCustomMin`).
- **Advertising & GATT Bounds:**
  - `device_name`: `1..29` bytes (`kMaxBleDeviceNameLen`).
  - `manufacturer_data`: `0..29` bytes (`kMaxBleMfgDataLen`), copied synchronously by `protocomm_ble_start()`.
  - Combined advertising scan response size `(device_name.size() + 2) + (mfg.empty() ? 0 : mfg.size() + 2)` must be `<= 31` bytes (`kMaxBleScanRspLen`).
  - Single GATT characteristic payloads are bounded by `BLE_ATT_ATTR_MAX_LEN` (`512` bytes).
- **Default Service UUID:** `kDefaultProvServiceUuid` matches `scheme_ble.c` (`{0x07, 0xed, ..., 0x17}`).
- **Heap Reclamation (`keep_ble_on`):** Defaults to `false` so `stop()` releases the BLE host stack (~110 KB RAM) between provisioning cycles. Setting `keep_ble_on = true` leaves BLE initialized and honors `CONFIG_ESP_PROTOCOMM_DISCONNECT_AFTER_BLE_STOP`.
- **Optional Fields:** `link_encryption`, `notify`, and `ble_addr` (`std::optional<core::MacAddress>`, copied to static storage for Bluedroid/NimBLE address setup) mirror all `protocomm_ble_config_t` / `network_prov_scheme_ble` knobs.
- **No-BT SoCs (`esp32s2`):** `ble_transport.hpp` includes zero NimBLE/Bluedroid headers; `start_ble()` returns `Error::not_supported()` and `BleTransportEventBase::base()` returns `nullptr`.

### 5.2 HTTPD (`httpd_transport.hpp`)

- **`HttpdStandaloneConfig`**: Starts an internal `httpd_handle_t` (`port = 80`, `stack_size = 8192`, `task_priority = 5`). The `8192` B stack default provides safe headroom for Sec2 SRP6a/MPI arithmetic. Note that ESP-IDF's `protocomm_httpd_start()` hardcodes `lru_purge_enable = true`, `max_open_sockets = 1`, and rejects HTTP request bodies larger than `4096` bytes (`MAX_REQ_BODY_LEN`).
- **`HttpdBorrowedConfig`**: Attaches to an existing `idf_cpp::http::HttpServerView` (`ext_handle_provided = true`).
  - **Lifetime & Capacity Contract:** The owning `idf_cpp::http::HttpServer` **must** outlive `ProtocommStarted` (or call `stop()` before destroying the `HttpServer`), allocate at least `5` spare URI handler slots in `max_uri_handlers` for provisioning endpoints, and use a server task stack `>= 6144..8192` B when Sec2 is enabled.
  - Internally, `ProtocommImpl` pins `httpd_handle_t ext_httpd_storage` on the heap so `&impl->ext_httpd_storage` passed to `protocomm_httpd_config_t::ext_handle_config.data` stays valid across C++ moves.

### 5.3 Console (`console_transport.hpp`)

- `ConsoleTransportConfig` (`stack_size = 4096`, `task_priority = 3`) drives hexadecimal request/response frames over UART0/REPL.
- Note that `protocomm_console_stop()` uses an internal `xTaskNotifyGive()` check on a ~10 ms polling loop and leaves the UART0 driver installed after `stop()`.

---

## 6. Event Integration (`idf_cpp::event`)

All event types expose `using Payload`, `static constexpr int32_t kId`, and `static esp_event_base_t base() noexcept`, plugging directly into `idf_cpp::event::EventLoop`:

| Event Struct | Base | `kId` | Payload | Availability |
| :--- | :--- | :--- | :--- | :--- |
| `BleConnectedEvent` | `BleTransportEventBase::base()` | `0` | `BleEventData` | `kBleSupported == true` (`nullptr` base otherwise) |
| `BleDisconnectedEvent` | `BleTransportEventBase::base()` | `1` | `BleEventData` | `kBleSupported == true` (`nullptr` base otherwise) |
| `SecuritySessionSetupOkEvent` | `ProtocommSecurityEventBase::base()` | `0` | `void` | `kSecurityEventsSupported == true` (`nullptr` on Sec0-only) |
| `SecuritySessionInvalidParamsEvent` | `ProtocommSecurityEventBase::base()` | `1` | `void` | `kSecurityEventsSupported == true` |
| `SecuritySessionCredentialsMismatchEvent` | `ProtocommSecurityEventBase::base()` | `2` | `void` | `kSecurityEventsSupported == true` |

`ProtocommSession::ble_has_attached_client()` tracks active `BleConnectedEvent` / `BleDisconnectedEvent` state and deterministically clears the flag inside `stop()` even if no disconnect event fires during forced shutdown.

---

## 7. Middle Way 1 Endpoints & Upstream v1.4.0 Quirks

### 7.1 Endpoint Summary

| Function | Default Name | BLE UUID | Requirements & Behavior |
| :--- | :--- | :--- | :--- |
| `register_proto_ver_endpoint()` | `"proto-ver"` | `0xFF53` | Emits zero-`<format>` JSON (`prov.ver`, `prov.sec_ver`, `prov.sec_patch_ver`, `prov.cap`, optional `<app_name>` object omitted when `app_name.empty()`). Auto-reads `security_version()` when `sec_version`/`sec_patch_version` are `std::nullopt`. Default `prov_version` is `"netprov-v1.2"`. |
| `register_wifi_config_endpoint()` | `"prov-config"` | `0xFF52` | Requires all 3 callbacks (`get_status`, `set_config`, `apply_config`). Validates `ssid <= 32` B, `password <= 63` B. Requires `kWifiProvSupported`. |
| `register_wifi_scan_endpoint()` | `"prov-scan"` | `0xFF50` | Requires all 3 callbacks (`scan_start`, `scan_status`, `scan_result`). Synchronous `scan_start` must complete before returning when `req.blocking == true`. `result_count` clamped to `kScanMaxEntries`. Requires `kWifiProvSupported`. |
| `register_wifi_ctrl_endpoint()` | `"prov-ctrl"` | `0xFF4F` | Self-contained protobuf codec (`constants.pb-c.h` `status__descriptor`). Requires at least one of `on_wifi_reset` / `on_wifi_reprov`; unset commands return `Status::InternalError`. Zero `network_prov_mgr_*` linkage. |
| `register_custom_endpoint()` | user-chosen | `>= 0xFF54` | Rejects reserved standard names (`"prov-ctrl"`, `"prov-scan"`, `"prov-session"`, `"prov-config"`, `"proto-ver"`). On BLE, checks that `BleNameUuidTable` contains `ep_name` with UUID `>= 0xFF54`. |

### 7.2 Upstream `espressif/network_provisioning v1.4.0` Behavioral Quirks

Downstream callers integrating `register_wifi_config_endpoint()` should account for two upstream quirks present in ESP-IDF Component Registry `espressif/network_provisioning v1.4.0` (`src/network_config.c`):

1. **BSSID `0x00`-Octet Truncation (`network_config.c:106`):** When translating `WifiProvStatus::bssid` into the outgoing protobuf response, `network_config.c` calls `strndup((const char *)resp_arg.conn_info.bssid, sizeof(resp_arg.conn_info.bssid))` while keeping `bssid.len = 6`. Any BSSID containing a `0x00` byte stops the `strndup` copy early, leaving fewer valid bytes than `bssid.len` reports. (Incoming client BSSID values via `WifiProvCredentials::bssid` are received as raw protobuf bytes and are unaffected.)
2. **`ConnAttemptFailed` Cleanup Leak (`network_config.c:137-148, 406-407`):** `network_config.c` maps `WIFI_STATION_STATE_CONN_ATTEMPT_FAILED` onto protobuf enum `WIFI_STATION_STATE__Connecting`, whereas `network_prov_config_command_cleanup()` leaves `case WIFI_STATION_STATE__Connecting: break;`, leaking the dynamically allocated `WiFiConnectedState` / `WifiAttemptFailed` sub-message whenever `get_status` returns `WifiProvStationState::ConnAttemptFailed`.

---

## 8. `ProtocommBuffer` & `UniqueProtobufMessage<MsgT>`

- **`ProtocommBuffer`** (`buffer.hpp`): Wraps `std::malloc` / `std::free` for seamless zero-copy interop with C `protocomm` (`*outbuf` / `*outlen`).
  - `ProtocommBuffer::allocate(0)` returns an empty valid `Result` (`is_valid() == false`, `empty() == true`) without calling `malloc`.
  - Allocation failures return `Error::no_mem()` instead of calling `std::vector::__throw_bad_alloc` -> `abort()`.
  - `adopt_malloc(ptr, size)` adopts `malloc`-family pointers; `release(&len)` transfers raw ownership to C.
- **`UniqueProtobufMessage<MsgT>`** (`protobuf.hpp`): Wraps unpacked `protoc-c` structs satisfying `ProtobufMessage` (`std::is_standard_layout_v<MsgT>`, `offsetof(MsgT, base) == 0`, valid `ProtobufMessageTraits<MsgT>::descriptor()`), freeing via `protobuf_c_message_free_unpacked(msg, nullptr)` with a self-reset guard.

---

## 9. Kconfig Option Reference

| Option | Default | Effect in `idf_cpp::prov` |
| :--- | :--- | :--- |
| `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0` | `n` | Enables `kSupportsSec0` and `Security0Config`. |
| `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1` | `n` | Enables `kSupportsSec1`, `Security1Config`, and `PROTOCOMM_SECURITY_SESSION_EVENT`. |
| `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2` | `y` | Enables `kSupportsSec2`, `Security2Config`, `SrpSaltVerifier`, `Srp6aContext`, and `PROTOCOMM_SECURITY_SESSION_EVENT`. |
| `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_PATCH_VERSION` | `y` | Enables `kSupportsSecPatchVersion` and `sec_patch_ver` emission in `"proto-ver"` JSON. |
| `CONFIG_ESP_PROTOCOMM_KEEP_BLE_ON_AFTER_BLE_STOP` | `n` | Keeps NimBLE/Bluedroid initialized across `stop()` when `BleTransportConfig::keep_ble_on == true`. |
| `CONFIG_ESP_PROTOCOMM_DISCONNECT_AFTER_BLE_STOP` | `n` | Exposes `kBleDisconnectAfterStop`; terminates active GATT links when `keep_ble_on == true`. |
| `CONFIG_BT_ENABLED` / `CONFIG_BT_NIMBLE_ENABLED` / `CONFIG_BT_BLUEDROID_ENABLED` | `n` / `n` / `n` | Enables `kBleSupported` and `kBleUsesNimble` on BT-capable SoCs (`esp32`, `esp32s3`). |
| `CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI` | `y` | Enables `kWifiProvSupported`, `"prov-config"`, and `"prov-scan"`. |
| `CONFIG_NETWORK_PROV_NETWORK_TYPE_THREAD` | `n` | Exposes `kThreadProvSupported`. |
| `CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES` | `16` | Sets `kScanMaxEntries` (`1..255`), clamping `WifiScanStatus::result_count`. |

---

## 10. S0 / S1 Target Compatibility Matrix

| Target | Tier | BLE Provisioning | HTTPD (Standalone & Borrowed) | Console | Sec0 / Sec1 / Sec2 (SRP6a) | Middle Way 1 Wi-Fi |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`esp32` (S0)** | `Compile-verified [S0]` | Supported (NimBLE & Bluedroid) | Supported | Supported | Supported | Supported |
| **`esp32s2` (S1)** | `Compile-verified [S1]` | Unsupported (`kBleSupported == false`, returns `Error::not_supported()`) | Supported | Supported | Supported | Supported |
| **`esp32s3` (S1)** | `Compile-verified [S1]` | Supported (NimBLE & Bluedroid) | Supported | Supported | Supported | Supported |

---

## 11. Recipes

### Recipe 1: BLE Provisioning + Sec2 (SRP6a) + Middle Way 1

```cpp
#include "esp_log.h"
#include "idf_cpp/event/event.hpp"
#include "idf_cpp/prov/prov.hpp"

void start_ble_provisioning(idf_cpp::event::EventLoop &loop) {
    auto srp_res = idf_cpp::prov::SrpSaltVerifier::generate("wifiprov", "abcd1234");
    if (!srp_res.has_value()) {
        return;
    }

    const idf_cpp::prov::BleTransportConfig ble_cfg{
        .device_name = "PROV_123456",
        .endpoints = idf_cpp::prov::BleNameUuidTable::wifi_full(),
        .keep_ble_on = false,
        .link_encryption = true,
    };

    auto session_res = idf_cpp::prov::ProtocommStarted::start_ble(ble_cfg);
    if (!session_res.has_value()) {
        return;
    }
    auto session = std::move(*session_res);

    if (!session.set_version("proto-ver", "v1.2").has_value()) {
        return;
    }
    if (!session.set_security("prov-session", *srp_res).has_value()) {
        return;
    }

    const idf_cpp::prov::ProtoVerSpec ver_spec{
        .app_name = "my-app",
        .app_version = "2.1.0",
    };
    if (!idf_cpp::prov::register_proto_ver_endpoint(session, ver_spec).has_value()) {
        return;
    }

    idf_cpp::prov::WifiConfigHandlers wifi_handlers{
        .get_status = []() -> idf_cpp::core::Result<idf_cpp::prov::WifiProvStatus> {
            return idf_cpp::prov::WifiProvStatus{
                .state = idf_cpp::prov::WifiProvStationState::Disconnected,
            };
        },
        .set_config = [](const idf_cpp::prov::WifiProvCredentials &creds) -> idf_cpp::core::Status {
            ESP_LOGI("prov", "Received SSID length=%zu", creds.ssid.size());
            return {};
        },
        .apply_config = []() -> idf_cpp::core::Status { return {}; },
    };
    (void)idf_cpp::prov::register_wifi_config_endpoint(session, std::move(wifi_handlers));

    (void)loop.subscribe<idf_cpp::prov::BleConnectedEvent>(
        [](const idf_cpp::prov::BleEventData &evt) {
            ESP_LOGI("prov", "BLE peer connected handle=%u", evt.conn_handle);
        });

    // Deterministic teardown (unsubscribes BLE tracking, stops BLE stack before removing endpoints)
    (void)session.stop();
}
```

### Recipe 2: Borrowed `HttpServer` SoftAP Provisioning (`HttpdBorrowedConfig`)

```cpp
#include "idf_cpp/http/server.hpp"
#include "idf_cpp/prov/prov.hpp"

void start_softap_borrowed_provisioning() {
    // Configure server with >= 5 spare max_uri_handlers slots and >= 8192 B stack for Sec2
    auto server_res = idf_cpp::http::HttpServer::create();
    if (!server_res.has_value()) {
        return;
    }
    auto server = std::move(*server_res);

    auto idle_res = idf_cpp::prov::ProtocommIdle::create();
    if (!idle_res.has_value()) {
        return;
    }

    const auto httpd_cfg = idf_cpp::prov::HttpdTransportConfig::borrowed(server.view());
    auto started_res = std::move(*idle_res).start_httpd(httpd_cfg);
    if (!started_res.has_value()) {
        return;
    }
    auto started = std::move(*started_res);

    (void)started.set_security("prov-session", idf_cpp::prov::Security1Config::from_string("pop123"));
    (void)idf_cpp::prov::register_proto_ver_endpoint(started, {});

    // Stop provisioning BEFORE destroying `server` so URIs unregister cleanly
    (void)started.stop();
}
```

### Recipe 3: Transport-Free Loopback & Custom `ProtocommDirect` Testing

```cpp
#include <array>
#include <cstddef>
#include "idf_cpp/prov/prov.hpp"

void loopback_custom_endpoint() {
    auto direct_res = idf_cpp::prov::ProtocommDirect::create_direct();
    if (!direct_res.has_value()) {
        return;
    }
    auto direct = std::move(*direct_res);

    (void)direct.set_security("prov-session", idf_cpp::prov::Security0Config{});
    (void)idf_cpp::prov::register_custom_endpoint(
        direct, "custom-echo",
        [](uint32_t, std::span<const std::byte> req) -> idf_cpp::core::Result<idf_cpp::prov::ProtocommBuffer> {
            return idf_cpp::prov::ProtocommBuffer::copy_from(req);
        });

    (void)direct.open_session(1U);
    const std::array<std::byte, 3> payload{std::byte{'o'}, std::byte{'k'}, std::byte{'!'}};
    auto resp = direct.handle_request("custom-echo", 1U, payload);
    if (resp.has_value()) {
        // resp->as_text() == "ok!"
    }
    (void)direct.close_session(1U);
}
```
