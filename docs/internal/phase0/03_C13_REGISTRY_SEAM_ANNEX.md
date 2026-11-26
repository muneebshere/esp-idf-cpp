# 03 — Chunk C13 ESP Component Registry Seam Annex

> **Phase 0 Deliverable (WS 0.2 — `C13` Annex).**
> Grounded against `esp-component-registry`, `${IDF_PATH}` (`esp-idf-v61`), and `${MOTIVATING_PROJECT_PATH}` (`motivating-firmware-project`).
> Covers external managed components moved out of the core ESP-IDF v6.1 tree and defines the C++26 facade boundaries for Chunk `C13` (`idf_cpp::prov`, `idf_cpp::mqtt`, `idf_cpp::mdns`, `idf_cpp::modbus`, plus disposition for `espressif/asio`).

---

## 1. Executive Summary & Compatibility Matrix (ESP-IDF v6.1 / Scope S1)

In ESP-IDF v6.1 (`146` in-tree components), `mqtt`, `mdns`, `esp-modbus`, `asio`, and `network_provisioning` (replacement for legacy `wifi_provisioning`) are distributed exclusively via the **ESP Component Registry** (`idf_component.yml`). None of their headers reside in `${IDF_PATH}\components/`.

| Registry Slug | Latest Version | IDF Constraint | Transitive Registry Deps | v6.1 / S1 Status | `C13` C++26 Disposition |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `espressif/network_provisioning` | `1.4.0` | `ESP-IDF >=5.1` | `espressif/json_generator ^2.0.0` (`2.1.0`, no deps) | **Compatible** (All targets) | **Include (`idf_cpp::prov`)** — Middle Way 1 direct handler import over `protocomm` |
| `espressif/mqtt` | `1.1.0` | `ESP-IDF >=5.3` | None | **Compatible** (All targets; PSA/MbedTLS v4 ready) | **Include (`idf_cpp::mqtt`)** — Direct RAII wrapper over C API *(do NOT use `espressif/esp_mqtt_cxx`)* |
| `espressif/mdns` | `1.15.1` | `ESP-IDF >=5.0` | None *(optional `console`, `esp_wifi`, `esp_eth`)* | **Compatible** (All targets; optional dep in `esp_local_ctrl`) | **Include (`idf_cpp::mdns`)** — RAII lifecycle, service registration, browse/query views |
| `espressif/esp-modbus` | `2.1.4` | `ESP-IDF >=5.0` | None *(excludes legacy `freemodbus` on IDF <5)* | **Compatible** (All targets; v2.x multi-instance API) | **Include (`idf_cpp::modbus`)** — `UniqueHandle` over v2.x opaque master/slave contexts |
| `espressif/asio` | `1.32.0~2` | `ESP-IDF >=5.0` | `espressif/sock_utils ^0.1` (`0.3.0`, `IDF >=5.0`) | **Maintained** (MbedTLS v4 / PSA updated in `1.32.0~1`) | **Exclude / Out-of-Core** — Exception/`shared_ptr`/`sock_utils` model conflicts with `ADR-003` |

> [!IMPORTANT]
> **Negative Finding (`espressif/esp_mqtt_cxx`):** The existing official C++ MQTT wrapper `espressif/esp_mqtt_cxx` (`v0.5.0`) declares **`ESP-IDF >=5.0,<6.0`** and depends on `espressif/esp-idf-cxx ^1.0.0-beta` (exception-based). It is **incompatible with ESP-IDF v6.1** and violates `ADR-003` (`-fno-exceptions -fno-rtti`). `idf_cpp::mqtt` in `C13` must wrap `espressif/mqtt` (`v1.1.0`) directly.

---

## 2. Component-by-Component Registry Seam Analysis

### 2.1 `espressif/network_provisioning` (`idf_cpp::prov`)

- **Registry Slug & Version:** `espressif/network_provisioning` — latest **`v1.4.0`** (released 2026-10-14; replaces legacy in-tree `wifi_provisioning`, which is absent in `esp-idf-v61`).
- **Compatibility & Constraints:** `ESP-IDF >=5.1`; supports all targets (`esp32`, `esp32s2` via SoftAP, `esp32s3` via BLE/SoftAP).
- **Transitive Dependencies:**
  - `espressif/json_generator ^2.0.0` (latest **`v2.1.0`**, zero external dependencies; replaced `cJSON` in `network_provisioning` `v1.3.0`, removing `cJSON` from the dependency graph).
  - In-tree IDF dependencies: `protocomm`, `protobuf-c`, `bt` (when BLE scheme enabled), `esp_wifi` / `esp_wifi_remote` (or OpenThread on S3+).
- **Key Public Headers & C API Entry Points:**
  - `<network_provisioning/manager.h>`: `network_prov_mgr_init()`, `network_prov_mgr_deinit()`, `network_prov_mgr_start_provisioning()`, `network_prov_mgr_enable_provisioning()` *(added v1.4.0)*, `network_prov_mgr_get_mode()` *(added v1.4.0)*, `network_prov_mgr_set_app_info()`, `network_prov_mgr_endpoint_create()`, `network_prov_mgr_endpoint_register()`, `network_prov_mgr_reset_wifi_sm_state_on_failure()`, `network_prov_mgr_configure_wifi_sta()`, `network_prov_mgr_config_t`, `NETWORK_PROV_MODE_FULL`, `NETWORK_PROV_MODE_SESSION_ONLY`, `NETWORK_PROV_START`, `NETWORK_PROV_WIFI_CRED_FAIL`.
  - `<network_provisioning/scheme_ble.h>`: `network_prov_scheme_ble` (wraps `protocomm_ble`).
  - `<network_provisioning/scheme_softap.h>`: `network_prov_scheme_softap` (wraps `protocomm_httpd`).
  - `<network_provisioning/network_config.h>` & `<network_provisioning/network_scan.h>`: Decoupled protobuf endpoint handlers **`network_prov_config_data_handler`**, **`network_prov_scan_handler`**, and `network_prov_config_handlers_t` (replaces `wifi_provisioning/wifi_config.h` and `wifi_scan.h`).
  - **Private Symbol Caveat:** `network_ctrl_handler` is defined in private `src/network_ctrl.h` (external linkage in `libnetwork_provisioning.a`, not exposed in `include/`).
- **Notable v1.3.x–v1.4.0 Behavioral Updates:**
  - `v1.3.2` fixes teardown ordering to stop the transport before tearing down `protocomm` state.
  - `v1.4.0` adds `NETWORK_PROV_MODE_SESSION_ONLY` for keeping BLE + `protocomm` session + custom endpoints alive after provisioning completes (and across already-provisioned boots).
  - `v1.2.5` fixes buffer overreads on non-NUL-terminated Wi-Fi SSIDs/passwords; `v1.2.1` makes `prov-ctrl` reset idempotent when already in provisioning mode.
- **Planned C++26 Facade Seam (`C13` — `idf_cpp::prov`):**
  - Expose two cleanly layered primitives in `idf_cpp::prov`:
    1. **First-party `protocomm` RAII layer** (`ProtocommSession`, `BleTransport`, `HttpdTransport`, `ConsoleTransport`, `constexpr` `BleNameUuidTable` / `protocomm_ble_name_uuid_t` builder, `Security1Params` / `Security2Params`).
    2. **Middle Way 1 Provisioning Adapter** (`ProvisioningEndpoints`, `ConfigHandlers`, `ScanHandlers`, `ProtoVerDocument`) plus optional RAII guard for `network_prov_mgr` when consumers do not manage their own Wi-Fi FSM.
  - Design against `motivating-firmware-project`'s `IProvisioningTransport` seam (`ProvisioningContention::{None, BleTdm, SoftApChannelLock}`) so `WifiController` / `ConnectionPlanner` can swap BluFi for `protocomm_ble` or `protocomm_httpd` with zero FSM changes.

---

### 2.2 `espressif/mqtt` (`idf_cpp::mqtt`)

- **Registry Slug & Version:** `espressif/mqtt` — latest **`v1.1.0`** (released 2026-07-30).
- **Compatibility & Constraints:** `ESP-IDF >=5.3`; supports all targets (`esp32`, `esp32s2`, `esp32s3` verified in component examples).
- **Transitive Dependencies:** None in Registry (uses in-tree `tcp_transport`, `esp-tls`, `lwip`, `esp_event`, `mbedtls`).
- **Key Public Headers & C API Entry Points:**
  - `"mqtt_client.h"` (pulls `"mqtt_common.h"` and conditionally `"mqtt5_client.h"` when `CONFIG_MQTT_PROTOCOL_5=y`).
  - Handle & lifecycle: `esp_mqtt_client_handle_t`, `esp_mqtt_client_config_t`, `esp_mqtt_client_init()`, `esp_mqtt_client_destroy()`, `esp_mqtt_client_start()`, `esp_mqtt_client_stop()`, `esp_mqtt_client_reconnect()`, `esp_mqtt_client_disconnect()`.
  - Pub/Sub & Status: `esp_mqtt_client_publish()`, `esp_mqtt_client_enqueue()`, `esp_mqtt_client_subscribe()`, `esp_mqtt_client_unsubscribe()`, client status query API added in `v1.1.0`.
  - Events: `esp_mqtt_event_id_t` (`MQTT_EVENT_CONNECTED`, `MQTT_EVENT_DISCONNECTED`, `MQTT_EVENT_SUBSCRIBED`, `MQTT_EVENT_UNSUBSCRIBED`, `MQTT_EVENT_PUBLISHED`, `MQTT_EVENT_DATA`, `MQTT_EVENT_ERROR`, with reason codes and MQTT 5 server properties in `v1.1.0`).
  - MQTT 5.0 (`"mqtt5_client.h"`): `esp_mqtt5_user_property_item_t`, `esp_mqtt5_publish_property_config_t`, `esp_mqtt5_subscribe_property_config_t`, `esp_mqtt5_client_set_publish_property()`.
  - **v1.1.0 Crypto & Memory Features:** Supports PSA opaque Digital Signature (DS) driver (`S1+`: `esp32s2`, `esp32s3`) and PSRAM/external-memory allocation for task/work buffers (`b21e6bb`).
- **Planned C++26 Facade Seam (`C13` — `idf_cpp::mqtt`):**
  - Move-only `idf_cpp::mqtt::Client` wrapping `esp_mqtt_client_handle_t` via `UniqueHandle<MqttClientTag>` + `static Result<Client> create(const ClientConfig&)`.
  - C++26 aggregate `ClientConfig` with default member initializers, `std::chrono::milliseconds` timeouts/keepalive, `zstring_view` broker URIs/client IDs, and `CrtBundle` / `PsaKeyHandle` (`C10` seam) for TLS/mTLS/WSS.
  - Typed `idf_cpp::event` integration (`MQTT_EVENT_*` mapped to strong payload views; `std::span<const std::byte>` for publish/receive payloads, `std::string_view` topics).
  - Compile-time `if constexpr` / `requires` gating for MQTT 5.0 properties (`#ifdef CONFIG_MQTT_PROTOCOL_5`) and DS-peripheral auth (`SOC_DIG_SIGN_SUPPORTED` on `S1`).

---

### 2.3 `espressif/mdns` (`idf_cpp::mdns`)

- **Registry Slug & Version:** `espressif/mdns` — latest **`v1.15.1`**.
- **Compatibility & Constraints:** `ESP-IDF >=5.0`; supports all targets. Referenced directly by in-tree `components/esp_local_ctrl/CMakeLists.txt` via `idf_component_optional_requires(PRIVATE espressif__mdns mdns)`.
- **Transitive Dependencies:** None mandatory in Registry. Conditionally requires `console` (when CLI is enabled), `esp_wifi` (when `CONFIG_ESP_WIFI_ENABLED`), and `esp_eth` (when `CONFIG_ETH_ENABLED`).
- **Key Public Headers & C API Entry Points:**
  - `"mdns.h"` (defines `MDNS_NAME_BUF_LEN`, TXT item structs, query/browse result structs).
  - Lifecycle: `mdns_init()`, `mdns_free()`, `mdns_hostname_set()`, `mdns_hostname_get()`, `mdns_instance_name_set()`, hostname-change callback (`v1.12.0`).
  - Service advertisement & delegation: `mdns_service_add()`, `mdns_service_remove()`, `mdns_service_remove_all()`, `mdns_service_txt_set()`, `mdns_service_txt_item_set()`, `mdns_service_subtype_add_for_host()`, `mdns_delegate_hostname_add()`, `mdns_delegate_hostname_remove()`, `mdns_lookup_service()` (subtype-aware as of `v1.14.0`).
  - Query & continuous browsing: `mdns_query_a()`, `mdns_query_aaaa()`, `mdns_query_ptr()`, `mdns_query_srv()`, `mdns_query_txt()`, `mdns_query_results_free()`, `mdns_query_async_new()`, `mdns_browse_new()` (subtype browsing RFC 6763 §7.1 added in `v1.15.0`), custom allocator / SPIRAM task hooks (`v1.6.0`–`v1.7.0`).
- **Planned C++26 Facade Seam (`C13` — `idf_cpp::mdns`):**
  - RAII `idf_cpp::mdns::ServiceDaemon` (`mdns_init()` / `mdns_free()`), `ScopedService` (auto-removes service on drop), and `ScopedDelegatedHost`.
  - Move-only `QueryResults` / `BrowseHandle` wrapping linked-list `mdns_result_t*` and freeing via `mdns_query_results_free()` / `mdns_browse_free()` (preventing classic `free()` vs `mdns_mem_free()` allocator mismatch noted in `v1.9.0` changelog).
  - `std::span<const TxtItem>` with explicit length support (preserving `NULL` vs empty TXT value semantics added in `v1.10.0`/`v1.14.0`).
  - Seam into `C12` (`idf_cpp::net::IpAddress`) and `C13` (`idf_cpp::local_ctrl` optional mDNS advertisement).

---

### 2.4 `espressif/esp-modbus` (`idf_cpp::modbus`)

- **Registry Slug & Version:** `espressif/esp-modbus` — latest **`v2.1.4`**.
- **Compatibility & Constraints:** `ESP-IDF >=5.0`; supports all targets (`esp32`, `esp32s2`, `esp32s3` verified in component examples). Note: ESP-IDF v5+ removed legacy `freemodbus`, so `EXCLUDE_COMPONENTS` is not needed on v6.1.
- **Transitive Dependencies:** None in Registry (uses in-tree `esp_driver_uart` for Serial RTU/ASCII and `lwip` / `esp_netif` for Modbus TCP, plus optional `espressif/mdns` when `CONFIG_MB_MDNS_IP_RESOLVER=y`).
- **Key Public Headers & C API Entry Points (v2.x Multi-Instance API):**
  - `"mbcontroller.h"`, `"esp_modbus_common.h"`, `"esp_modbus_master.h"`, `"esp_modbus_slave.h"`.
  - Master lifecycle & I/O: `mbc_master_create_serial()`, `mbc_master_create_tcp()`, `mbc_master_init()`, `mbc_master_start()`, `mbc_master_delete()`, `mbc_master_set_descriptor()`, `mbc_master_get_cid_info()`, `mbc_master_get_parameter()`, `mbc_master_set_parameter()`, `mbc_master_send_request()`.
  - Slave lifecycle & I/O: `mbc_slave_create_serial()`, `mbc_slave_create_tcp()`, `mbc_slave_start()`, `mbc_slave_delete()`, `mbc_slave_set_descriptor()`, `mbc_slave_check_event()`, `mbc_slave_get_param_info()`, `mbc_set_handler()`, `mbc_slave_get_request_uid()` (for TCP-to-Serial gateway forwarding).
  - Core structs: `mb_communication_info_t` (nested `.ser_opts` / `.tcp_opts` union), `mb_parameter_descriptor_t`, `mb_register_area_descriptor_t`, `mb_param_info_t`.
- **Planned C++26 Facade Seam (`C13` — `idf_cpp::modbus`):**
  - `esp-modbus` v2.x eliminated global singletons in favor of opaque instance handles (`void *ctx`), which maps cleanly to move-only RAII `idf_cpp::modbus::Master` and `idf_cpp::modbus::Slave` (`UniqueHandle` with `mbc_master_delete` / `mbc_slave_delete`).
  - Wrap `mb_communication_info_t` in non-nested C++26 structs (`SerialMasterConfig`, `TcpMasterConfig`, `SerialSlaveConfig`, `TcpSlaveConfig`) to avoid C++26 nested-designated-initializer errors on `.ser_opts.*` / `.tcp_opts.*`.
  - Lifetime-pin `std::span<const mb_parameter_descriptor_t>` / register area backing storage so Modbus slave register areas cannot dangle while the controller task is active, and bridge `C06` (`idf_cpp::uart` RS485 pins) + `C12` (`idf_cpp::net`).

---

### 2.5 `espressif/asio` (Disposition: Out-of-Core / Excluded)

- **Registry Slug & Version:** `espressif/asio` — latest **`v1.32.0~2`** (upstream Asio 1.32).
- **Compatibility & Maintenance Status:** **Actively maintained** (`ESP-IDF >=5.0`; supports all targets). Changelog `1.32.0~1` updated TLS support for **MbedTLS v4 / PSA-crypto** (`a465ad41`) and picolib (`25d54efd`). It is **not** abandoned or broken on v6.1.
- **Transitive Dependencies:** `espressif/sock_utils ^0.1` (latest `v0.3.0`, `ESP-IDF >=5.0`), which injects Linux/POSIX compatibility shims (`ifaddrs.h`, `socketpair.h` over LwIP loopback TCP sockets, `pipe()`, `getnameinfo.h`, `gai_strerror.h`, `gethostname.h`, `poll.h`).
- **Why Excluded from `idf_cpp` (`ADR-003` Alignment):**
  1. **Exception & RTTI Model Mismatch:** `espressif/asio` enables exceptions whenever menuconfig enables them and its idioms/examples rely on throwing overloads, `std::shared_ptr` / `std::enable_shared_from_this` per-connection heap allocations, and `ASIO_DISABLE_CONCEPTS` workarounds.
  2. **Heavy Shim Overhead:** Pulls `sock_utils` TCP-loopback `socketpair()`/`pipe()` emulations and `pthread` (`pthread_condattr_setclock` runtime warnings observed in component examples), duplicating `C12` (`idf_cpp::net` RAII sockets) and `C02` (`idf_cpp::rtos` / `idf_cpp::event`).
  3. **Already C++:** Upstream Asio already exposes a C++ API (`asio.hpp`); wrapping it in another C++26 layer adds zero value under `-fno-exceptions -fno-rtti`.
- **Disposition:** **Exclude from `C13` (`Out-of-Core`).** Document `espressif/asio` as an optional user-managed escape hatch (with `-DASIO_NO_EXCEPTIONS` if used in `-fno-exceptions` builds) with no `idf_cpp::asio` wrapper.

---

## 3. Verified `network_provisioning` ↔ `protocomm_ble` Middle Way 1 Boundary (`ADR-010`)

Cross-checking `components/protocomm/include/transports/protocomm_ble.h`, `components/protocomm/src/transports/protocomm_nimble.c`, `components/protocomm/include/transports/protocomm_httpd.h`, `components/protocomm/include/common/protocomm.h`, and `motivating-firmware-project` (`docs/architecture-notes.md`, `IProvisioningTransport.hpp`, `provisioning-client.cpp`) confirms the exact `C13` seam:

```text
┌───────────────────────────────────────────────────────────────────────────┐
│ Application / WifiController (motivating-firmware-project)                           │
│   IProvisioningTransport (BleTdm / SoftApChannelLock) + NvsWifiStore      │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │ C++26 Delegation (idf_cpp::prov)
┌───────────────────────────────▼───────────────────────────────────────────┐
│ Middle Way 1 Seam (espressif/network_provisioning v1.4.0, unmodified)     │
│   • Bypasses manager.c & handlers.c (dead-stripped by --gc-sections)      │
│   • Uses decoupled handlers:                                              │
│       network_prov_config_data_handler  ("prov-config",  0xFF52)          │
│       network_prov_scan_handler         ("prov-scan",    0xFF50)          │
│       "prov-ctrl" handler               ("prov-ctrl",    0xFF4F)          │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │ protocomm_add_endpoint / set_security / set_version
┌───────────────────────────────▼───────────────────────────────────────────┐
│ In-Tree ESP-IDF v6.1 protocomm (components/protocomm)                     │
│   • protocomm_t (protocomm_new / protocomm_delete)                        │
│   • Security: protocomm_security2 (SRP6a + AES-GCM) / security1 (PoP)     │
│   • Version:  protocomm_set_version("proto-ver", JSON capabilities)       │
│   • BLE Transport:    protocomm_ble_start(pc, &cfg)   [NimBLE/Bluedroid]  │
│   • SoftAP Transport: protocomm_httpd_start(pc, &cfg) [esp_http_server]   │
└───────────────────────────────────────────────────────────────────────────┘
```

### Key Technical Facts Verified in `esp-idf-v61` (`protocomm_ble.h` & `protocomm_nimble.c`)

1. **No Raw NimBLE GATT Builder Required (`ADR-010` Confirmed):**
   - `protocomm_ble_start(protocomm_t *pc, const protocomm_ble_config_t *config)` takes a flat `protocomm_ble_name_uuid_t *nu_lookup` array (`{ const char *name; uint16_t uuid; }`) of length `nu_lookup_count`.
   - Internally, `populate_gatt_db()` allocates the primary 128-bit GATT service (`config->service_uuid`), generates each characteristic's 128-bit UUID by patching bytes `[12..13]` with `nu_lookup[i].uuid`, attaches `READ | WRITE` (plus optional `READ_ENC | WRITE_ENC` when `ble_link_encryption=1` and `NOTIFY` when `ble_notify=1`), and registers a `0x2901` (`BLE_GATT_UUID_CHAR_DSC`) Characteristic User Description descriptor containing `nu_lookup[i].name`.
   - `protocomm_ble_add_endpoint()` and `protocomm_ble_remove_endpoint()` are no-ops for GATT structure because all characteristic UUIDs must be declared up front in `nu_lookup` before `protocomm_ble_start()`.
   - Payload size is capped at `BLE_ATT_ATTR_MAX_LEN` (`512` bytes); `MAX_BLE_DEVNAME_LEN = 29`; `MAX_BLE_MANUFACTURER_DATA_LEN = 29`.
2. **Stock Provisioning App Wire Contract (`esp-idf-provisioning-android` / iOS):**
   - `idf_cpp::prov` will provide a `constexpr` `BleNameUuidTable` builder generating the canonical `nu_lookup` entries:
     - `"prov-ctrl"` → `0xFF4F`
     - `"prov-scan"` → `0xFF50`
     - `"prov-session"` → `0xFF51`
     - `"prov-config"` → `0xFF52`
     - `"proto-ver"` → `0xFF53`
     - Leaving `0xFF54+` open for application-specific endpoints (e.g., `"custom-data"`).
   - **C++26 Trap in `protocomm_ble_config_t`:** `protocomm_ble_config_t` has non-const pointers (`uint8_t *manufacturer_data`, `protocomm_ble_name_uuid_t *nu_lookup`, `uint8_t *ble_addr`) and `unsigned` bitfields (`ble_bonding:1`, `ble_sm_sc:1`, `ble_link_encryption:1`, `keep_ble_on:1`, `ble_notify:1`). `idf_cpp::prov::BleTransportConfig` must use clean C++26 default member initializers and adapt safely inside `.cpp` (remembering `protocomm_ble_start()` `strdup`s/`memcpy`s all input strings/tables internally).
3. **Teardown & `idf_cpp::bt::nimble::HostSession` Boundary (`C13` ↔ `C17`):**
   - `protocomm_nimble.c` owns `ble_hs_cfg` / `simple_ble_start` internally when used standalone; however, applications integrating `idf_cpp::prov` with NimBLE (`C17`) must coordinate BT controller/NimBLE host lifecycle (`protocomm_ble_stop()` before `nimble_port_stop()` / `esp_bt_controller_disable()`), eliminating `ProvisioningClient`'s manual dual-semaphore teardown race.
4. **Dual-Transport Equivalence (`protocomm_httpd.h`):**
   - On `esp32s2` (`SOC_BT_SUPPORTED == 0`, no BLE) or when SoftAP provisioning is selected on `esp32`/`esp32s3`, `protocomm_httpd_start()` exposes the exact same `protocomm_t` endpoints (`proto-ver`, `prov-session`, `prov-scan`, `prov-config`, `prov-ctrl`) over HTTP (optionally reusing an existing `httpd_handle_t` via `ext_handle_provided = true`).

---

## 4. Escalation Resolutions (Orchestrator Decisions)

No external package is blocked on ESP-IDF v6.1 compatibility (`network_provisioning`, `mqtt`, `mdns`, and `esp-modbus` are all v6.1-ready). The two scoped policy escalations raised during registry recon are resolved as follows:

1. **`espressif/network_provisioning` `"prov-ctrl"` (`0xFF4F`) handler integration:**
   - **Decision: Option A (Approved).** Implement a self-contained (~60 LOC) protobuf handler for `CmdCtrlWifiReset` / `CmdCtrlWifiReprov` inside `idf_cpp_prov` (`C13`) using our `UniqueProtobufMessage` micro-wrapper (`ADR-010`) and public proto definitions, with **zero** reliance on `espressif/network_provisioning`'s private `src/network_ctrl.h` symbol ABI. Keeps `espressif/network_provisioning` 100% unmodified and upgrade-safe.
2. **`espressif/asio` (`v1.32.0~2`) disposition:**
   - **Decision: Option A (Approved).** Exclude `espressif/asio` from `C13` (`Out-of-Core`). Document it only as an unsupported user-managed escape hatch (`-DASIO_NO_EXCEPTIONS -DASIO_DISABLE_CONCEPTS=1`), preserving `ADR-003` (`-fno-exceptions -fno-rtti`, zero `sock_utils` POSIX shims).
