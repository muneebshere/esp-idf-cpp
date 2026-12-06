# Tier-1 Elevated Blind Completeness Inventory — `idf_cpp_prov` (`namespace idf_cpp::prov`, Wave 1A.3)

**Status:** `COMPLETENESS_INVENTORY_COMPLETE_WITH_ESCALATION`
**Clean-Room Compliance:** Verified. Zero `test_apps/` files and zero `docs/fast_track/ledgers/prov_test_ledger.json` files were read.

---

## 1. Accounting & Sources Directly Inspected

- **In-Tree `protocomm` Public Headers (`9` / `9`, `1,112` LOC):**
  1. `components/protocomm/include/common/protocomm.h` (`280` LOC)
  2. `components/protocomm/include/security/protocomm_security.h` (`146` LOC)
  3. `components/protocomm/include/security/protocomm_security0.h` (`27` LOC)
  4. `components/protocomm/include/security/protocomm_security1.h` (`27` LOC)
  5. `components/protocomm/include/security/protocomm_security2.h` (`28` LOC)
  6. `components/protocomm/include/transports/protocomm_ble.h` (`194` LOC)
  7. `components/protocomm/include/transports/protocomm_console.h` (`67` LOC)
  8. `components/protocomm/include/transports/protocomm_httpd.h` (`107` LOC)
  9. `components/protocomm/include/crypto/srp6a/esp_srp.h` (`236` LOC)
- **Layer C Micro-Header (`1` / `1`, `1,110` LOC):**
  - `components/protobuf-c/protobuf-c/protobuf-c/protobuf-c.h` (`1,110` LOC)
- **In-Tree `protocomm` Proto-C & Implementation Files Inspected:**
  - `protocomm/Kconfig`, `protocomm/CMakeLists.txt`
  - `protocomm/src/common/{protocomm.c, protocomm_priv.h}`
  - `protocomm/src/transports/{protocomm_nimble.c, protocomm_ble.c, protocomm_httpd.c, protocomm_console.c}`
  - `protocomm/src/simple_ble/{simple_ble.h, simple_ble.c}`
  - `protocomm/src/security/{security0.c, security1.c, security2.c}`
  - `protocomm/src/crypto/srp6a/{esp_srp.c, esp_srp_mpi.h}`
  - `protocomm/proto-c/{constants.pb-c.h, session.pb-c.h, sec0.pb-c.h, sec1.pb-c.h, sec2.pb-c.h}`
  - `docs/en/api-reference/provisioning/{protocomm.rst, provisioning.rst}`
- **Cross-Component & Consumer Seams Inspected:**
  - `components/esp_http_server/include/esp_http_server.h`, `components/bt/host/nimble/nimble/porting/nimble/src/nimble_port.c`, `components/esp_local_ctrl/src/esp_local_ctrl*.c`
  - `components/soc/{esp32,esp32s2,esp32s3}/include/soc/soc_caps.h`
  - `components/idf_cpp_core/include/idf_cpp/core/soc_caps.hpp`, `components/idf_cpp_http/include/idf_cpp/http/server.hpp`, `components/idf_cpp_event/include/idf_cpp/event/event.hpp`
  - `motivating-firmware-project`: `IProvisioningTransport.hpp`, `provisioning-client.cpp`, `docs/architecture-notes.md`
  - `esp-component-registry` (`espressif/network_provisioning` v1.4.0 metadata/README/changelog) and `context7` (`/espressif/idf-extra-components` `network_provisioning/CMakeLists.txt`)

---

## 2. ESCALATION_REQUIRED — Unfetched `espressif/network_provisioning` v1.4.0 Header & Private `proto-c` Ambiguity

> **ESCALATION_REQUIRED (Normative Ambiguity + Unfetched Managed Component):**
> `managed_components/espressif__network_provisioning` is not yet fetched in the workspace, and `espressif/idf-extra-components` `network_provisioning/CMakeLists.txt` (observed via Context7) contradicts the assumed public header path for `"prov-ctrl"`:
>
> 1. **`ctrl.pb-c.h` vs `PRIV_INCLUDE_DIRS proto-c` (`network_ctrl.pb-c.h`):**
>    `network_provisioning/CMakeLists.txt` compiles `"proto-c/network_ctrl.pb-c.c"` (alongside `network_config.pb-c.c`, `network_scan.pb-c.c`, `network_constants.pb-c.c`) and registers:
>    `INCLUDE_DIRS include`
>    `PRIV_INCLUDE_DIRS src proto-c`
>    Therefore, **`ctrl.pb-c.h` / `network_ctrl.pb-c.h` appears to be in `PRIV_INCLUDE_DIRS proto-c` (not exported in `INCLUDE_DIRS include`)**, and the filename in upstream `CMakeLists.txt` is `network_ctrl.pb-c.c` rather than `ctrl.pb-c.c`.
> 2. **Unverified Exact Signatures in `network_config.h`, `network_scan.h`, `network_ctrl.pb-c.h`, and `network_provisioning/Kconfig`:**
>    Because the managed component is not on disk yet, raw headers `network_provisioning/network_config.h`, `network_provisioning/network_scan.h`, and `Kconfig` could not be directly read (and `search_web` / `context7` did not return their verbatim C declarations).
>
> **Required Resolution Before Leg-2 Implementation:**
> Run IDF Component Manager fetch (creating `components/idf_cpp_prov/idf_component.yml` with `espressif/network_provisioning: "^1.4.0"` and running `idf.py reconfigure`) so `managed_components/espressif__network_provisioning/` can be directly inspected to:
> - Confirm exact declarations in `include/network_provisioning/network_config.h`, `include/network_provisioning/network_scan.h`, and `Kconfig`.
> - Decide Option A vs Option B if `proto-c/network_ctrl.pb-c.h` is indeed private (`PRIV_INCLUDE_DIRS`):
>   - **Option A:** Generate/vendor a minimal public `network_ctrl.pb-c.{h,c}` (using `esp-idf-v61` / `network_provisioning/proto/network_ctrl.proto`) inside `idf_cpp_prov` (`UniqueProtobufMessage`) — zero coupling to `espressif/network_provisioning` internals, zero `src/network_ctrl.h` symbols, 100% unmodified managed component. *(Note: beware duplicate `network_ctrl__*` symbol collision at link time with `libespressif__network_provisioning.a`'s `proto-c/network_ctrl.pb-c.c` unless namespaced/prefixed in C or `--gc-sections` avoids pulling `network_ctrl.pb-c.o`!)*
>   - **Option B:** Check if `include/network_provisioning/` exports `network_ctrl` / `ctrl.pb-c.h` in v1.4.0, or if `network_ctrl.pb-c.c` symbols from `libespressif__network_provisioning.a` are externally linked with an `idf_cpp_prov`-private header matching the exact wire `.proto`.

---

## 3. Complete Bottom-Up C Symbol, Struct, Enum, Macro & Error Inventory

### 3.1 `protocomm.h` (`components/protocomm/include/common/protocomm.h`)
- **Types:**
  - `typedef struct protocomm protocomm_t;` *(opaque; `priv.h` has `add_endpoint`, `remove_endpoint`, `sec`, `sec_inst`, `sec_params`, `SLIST_HEAD endpoints`, `priv`, `ver`)*
  - `typedef esp_err_t (*protocomm_req_handler_t)(uint32_t session_id, const uint8_t *inbuf, ssize_t inlen, uint8_t **outbuf, ssize_t *outlen, void *priv_data);`
- **Functions & Exact Error Returns (verified in `protocomm.c`):**
  - `protocomm_t *protocomm_new(void)` -> `NULL` on OOM (`calloc`).
  - `void protocomm_delete(protocomm_t *pc)` -> NULL-safe; frees endpoint list nodes, `pc->ver`, calls `pc->sec->cleanup(pc->sec_inst)`, frees `pc->sec_params`, frees `pc`. **Does NOT call `pc->remove_endpoint` and does NOT stop transport.**
  - `esp_err_t protocomm_add_endpoint(protocomm_t *pc, const char *ep_name, protocomm_req_handler_t h, void *priv_data)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG` (any NULL), `ESP_FAIL` (duplicate `ep_name`), `ESP_ERR_NO_MEM`, or transport `add_endpoint` error.
  - `esp_err_t protocomm_remove_endpoint(protocomm_t *pc, const char *ep_name)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG`, `ESP_ERR_NOT_FOUND` *(note: calls `pc->remove_endpoint(ep_name)` ignoring its return value before searching list!)*.
  - `esp_err_t protocomm_open_session(protocomm_t *pc, uint32_t session_id)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG`, or `sec->new_transport_session` error.
  - `esp_err_t protocomm_close_session(protocomm_t *pc, uint32_t session_id)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG`, or `sec->close_transport_session` error.
  - `esp_err_t protocomm_req_handle(protocomm_t *pc, const char *ep_name, uint32_t session_id, const uint8_t *inbuf, ssize_t inlen, uint8_t **outbuf, ssize_t *outlen)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG` (NULL `pc`/`ep_name`/`outbuf`/`outlen`; `inbuf` may be NULL if handler allows), `ESP_ERR_NOT_FOUND`, `ESP_FAIL`, `ESP_ERR_NO_MEM`, or `sec->decrypt`/`encrypt`/handler error. Sets `*outbuf = NULL; *outlen = 0;` on entry; **caller owns `*outbuf` (`free()`) on `ESP_OK`**.
  - `esp_err_t protocomm_set_security(protocomm_t *pc, const char *ep_name, const protocomm_security_t *sec, const void *sec_params)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG` (NULL `pc`/`ep_name`/`sec`, or `sec->ver == 2 && sec_params == NULL`), `ESP_ERR_INVALID_STATE` (`pc->sec != NULL`), `ESP_FAIL` (duplicate `ep_name`), `ESP_ERR_NO_MEM`.
  - `esp_err_t protocomm_unset_security(protocomm_t *pc, const char *ep_name)` -> `ESP_OK`, `ESP_FAIL` (NULL `pc`/`ep_name` — note inconsistency vs `ESP_ERR_INVALID_ARG`), `ESP_ERR_NOT_FOUND`.
  - `esp_err_t protocomm_set_version(protocomm_t *pc, const char *ep_name, const char *version)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG`, `ESP_ERR_INVALID_STATE` (`pc->ver != NULL`), `ESP_ERR_NO_MEM`, `ESP_FAIL`.
  - `esp_err_t protocomm_unset_version(protocomm_t *pc, const char *ep_name)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG`, `ESP_ERR_NOT_FOUND`.
  - `esp_err_t protocomm_get_sec_version(protocomm_t *pc, int *sec_ver, uint8_t *sec_patch_ver)` -> `ESP_OK`, `ESP_ERR_INVALID_ARG`. **UB/NULL-DEREF HAZARD:** `protocomm.c:436` dereferences `pc->sec->ver` without checking `pc->sec != NULL`!

### 3.2 `protocomm_security.h` & `protocomm_security{0,1,2}.h`
- **Event Base & Enum:**
  - `ESP_EVENT_DECLARE_BASE(PROTOCOMM_SECURITY_SESSION_EVENT)` *(defined in `security2.c`, or `security1.c` if `Sec2` disabled; NEVER defined if only `Sec0` enabled!)*
  - `protocomm_security_session_event_t`:
    - `PROTOCOMM_SECURITY_SESSION_SETUP_OK` (`0`)
    - `PROTOCOMM_SECURITY_SESSION_INVALID_SECURITY_PARAMS` (`1`)
    - `PROTOCOMM_SECURITY_SESSION_CREDENTIALS_MISMATCH` (`2`)
- **Structs & Handles:**
  - `protocomm_security1_params_t`: `{ const uint8_t *data; uint16_t len; }` *(PoP optional; NULL/`len == 0` = No-Auth Curve25519)*
  - `protocomm_security2_params_t`: `{ const char *salt; uint16_t salt_len; const char *verifier; uint16_t verifier_len; }` *(both non-NULL and non-zero required)*
  - `typedef void * protocomm_security_handle_t;`
  - `protocomm_security_t`: `{ int ver; uint8_t patch_ver; init; cleanup; new_transport_session; close_transport_session; security_req_handler; encrypt; decrypt; }`
- **Security Implementations:**
  - `protocomm_security0` (`#if CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0`): `.ver = 0`, `.patch_ver = 0`, only `security_req_handler` non-NULL.
  - `protocomm_security1` (`#if CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1`): `.ver = 1`, `.patch_ver = 0`, Curve25519 (`PSA_ECC_FAMILY_MONTGOMERY`, 255-bit) + SHA-256(PoP) XOR + AES-256-CTR (`PSA_ALG_CTR`). Single active session (`cur_session->id` initialized to `(uint32_t)-1 = UINT32_MAX`; opening a new session closes old).
  - `protocomm_security2` (`#if CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2`): `.ver = 2`, `.patch_ver = 1`, SRP-6a (`ESP_NG_3072`, 384-byte keys, 64-byte SHA-512 proofs) + AES-256-GCM (`PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 16)`, 12-byte IV = 8-byte random `session_id` || 4-byte BE counter starting at `1`). Single active session (`id == UINT32_MAX` sentinel). **Note `security2.c:552`:** `*outlen = inlen - 16;` lacks `inlen < 16` guard (negative `ssize_t` -> `malloc` fails with `ESP_ERR_NO_MEM`).

### 3.3 `protocomm_ble.h` (`components/protocomm/include/transports/protocomm_ble.h`)
- **Event Base & Enum:**
  - `ESP_EVENT_DECLARE_BASE(PROTOCOMM_TRANSPORT_BLE_EVENT)`
  - `protocomm_transport_ble_event_t`: `PROTOCOMM_TRANSPORT_BLE_CONNECTED`, `PROTOCOMM_TRANSPORT_BLE_DISCONNECTED`
- **Macros:** `MAX_BLE_DEVNAME_LEN` (`29`), `BLE_UUID128_VAL_LENGTH` (`16`), `MAX_BLE_MANUFACTURER_DATA_LEN` (`29`), `BLE_ADDR_LEN` (`6`)
- **Structs:**
  - `protocomm_ble_name_uuid_t`: `{ const char *name; uint16_t uuid; }`
  - `protocomm_ble_event_t`: `{ uint16_t evt_type; uint16_t conn_handle; union { uint16_t conn_status; uint16_t disconnect_reason; }; }`
  - `protocomm_ble_config_t`: `char device_name[30]`, `uint8_t service_uuid[16]`, `uint8_t *manufacturer_data`, `ssize_t manufacturer_data_len`, `ssize_t nu_lookup_count`, `protocomm_ble_name_uuid_t *nu_lookup`, bitfields `ble_bonding:1`, `ble_sm_sc:1`, `ble_link_encryption:1`, `uint8_t *ble_addr`, `keep_ble_on:1`, `ble_notify:1`. *(Non-const pointers & bitfields require C++26 internal adaptation inside `.cpp`.)*
- **Functions:** `protocomm_ble_start(protocomm_t *, const protocomm_ble_config_t *)`, `protocomm_ble_stop(protocomm_t *)`
- **Compile Availability:** Compiled ONLY when `CONFIG_BT_ENABLED && (CONFIG_BT_NIMBLE_ENABLED || CONFIG_BT_BLUEDROID_ENABLED)`. On `esp32s2` (`SOC_BT_SUPPORTED` undefined), `BleTransport` MUST be cleanly gated off at compile time.

### 3.4 `protocomm_httpd.h` (`components/protocomm/include/transports/protocomm_httpd.h`)
- **Macro:** `PROTOCOMM_HTTPD_DEFAULT_CONFIG()` (`port=80`, `stack_size=4096`, `task_priority=tskIDLE_PRIORITY+5`)
- **Structs/Union:**
  - `protocomm_http_server_config_t`: `{ uint16_t port; size_t stack_size; unsigned task_priority; }`
  - `protocomm_httpd_config_data_t`: `union { void *handle; protocomm_http_server_config_t config; }`
  - `protocomm_httpd_config_t`: `{ bool ext_handle_provided; protocomm_httpd_config_data_t data; }`
- **Functions:** `protocomm_httpd_start(protocomm_t *, const protocomm_httpd_config_t *)`, `protocomm_httpd_stop(protocomm_t *)`
- **Hardcoded Standalone Server Params (`protocomm_httpd.c:276-281`):** `lru_purge_enable = true`, `max_open_sockets = 1`, `MAX_REQ_BODY_LEN = 4096` bytes.

### 3.5 `protocomm_console.h` (`components/protocomm/include/transports/protocomm_console.h`)
- **Macro:** `PROTOCOMM_CONSOLE_DEFAULT_CONFIG()` (`stack_size=4096`, `task_priority=tskIDLE_PRIORITY+3`)
- **Struct:** `protocomm_console_config_t` (`size_t stack_size; unsigned task_priority;`)
- **Functions:** `protocomm_console_start(protocomm_t *, const protocomm_console_config_t *)`, `protocomm_console_stop(protocomm_t *)`
- **Hazards:** Singleton (`pc_console`); `protocomm_console_start` does NOT check `config == NULL`; `protocomm_console_stop` signals `console_task` asynchronously via `xTaskNotifyGive` and returns `ESP_OK` before `console_task` calls `esp_console_deinit()` and clears `pc_console = NULL` (up to ~10–20 ms race if immediately restarted); `protocomm_console_task` installs UART driver unconditionally (`uart_driver_install`) and calls `esp_console_init` / `esp_console_deinit` (clashes with app `esp_console`!).

### 3.6 `esp_srp.h` (`components/protocomm/include/crypto/srp6a/esp_srp.h`)
- **Enum:** `esp_ng_type_t` (`ESP_NG_3072 = 0`)
- **Handle:** `typedef struct esp_srp_handle esp_srp_handle_t;`
- **Functions & Ownership Rules:**
  - `esp_srp_init(esp_ng_type_t)` / `esp_srp_free(esp_srp_handle_t *)` (compiled ONLY when `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2`)
  - `esp_srp_gen_salt_verifier(...)` -> allocates `*bytes_salt` and `*verifier` (`malloc`); **caller MUST `free()` both** (RAII wrapper should own them via `unique_ptr<..., FreeDeleter>` or copy into `std::vector`/`std::array` and `free()`).
  - `esp_srp_set_salt_verifier(hd, salt, salt_len, verifier, verifier_len)` -> copies `salt` into `hd->bytes_s` and parses MPI `s`, `v`. **Leak hazard if called >1x on same `hd`.**
  - `esp_srp_srv_pubkey(...)` / `esp_srp_srv_pubkey_from_salt_verifier(...)` -> returns `*bytes_B` (`*bytes_salt`) borrowed from `hd`; **DO NOT free**.
  - `esp_srp_get_session_key(hd, char *bytes_A, int len_A, char **bytes_key, uint16_t *len_key)` -> note non-const `bytes_A` in C signature; `*bytes_key` borrowed from `hd` (**DO NOT free**). **Leak hazard if called >1x on same `hd`.**
  - `esp_srp_exchange_proofs(hd, char *username, uint16_t username_len, char *bytes_user_proof, char *bytes_host_proof)` -> note non-const `username` and `bytes_user_proof`; `bytes_host_proof` must be `>= 64` bytes (`SHA512_HASH_SZ`).

### 3.7 `protobuf-c.h` (`components/protobuf-c/protobuf-c/protobuf-c/protobuf-c.h`)
- **Version Macros:** `PROTOBUF_C_VERSION` (`"1.4.1"`), `PROTOBUF_C_VERSION_NUMBER` (`1004001`), `PROTOBUF_C_MIN_COMPILER_VERSION` (`1000000`), magic constants (`0x14159bc3`, `0x28aaeef9`, `0x114315af`), `PROTOBUF_C_MESSAGE_INIT`, `PROTOBUF_C_BUFFER_SIMPLE_INIT`, `PROTOBUF_C_BUFFER_SIMPLE_CLEAR`.
- **Enums:** `ProtobufCFieldFlag`, `ProtobufCLabel`, `ProtobufCType`, `ProtobufCWireType`.
- **Types:** `protobuf_c_boolean`, `ProtobufCAllocator`, `ProtobufCBinaryData` (`size_t len; uint8_t *data;`), `ProtobufCBuffer`, `ProtobufCBufferSimple`, `ProtobufCEnumDescriptor`, `ProtobufCFieldDescriptor`, `ProtobufCMessage`, `ProtobufCMessageDescriptor`, `ProtobufCMessageUnknownField`, `ProtobufCService*`.
- **Functions:** `protobuf_c_message_unpack`, `protobuf_c_message_free_unpacked`, `protobuf_c_message_get_packed_size`, `protobuf_c_message_pack`, `protobuf_c_message_pack_to_buffer`, `protobuf_c_message_check`, `protobuf_c_message_init`, `protobuf_c_enum_descriptor_get_value[_by_name]`, `protobuf_c_message_descriptor_get_field[_by_name]`, `protobuf_c_buffer_simple_append`, `protobuf_c_version`, `protobuf_c_version_number`.
- **`UniqueProtobufMessage<MsgT>` Design Requirements:**
  - Enforce `ProtobufCMessage` base-member layout (`std::is_standard_layout_v<MsgT>`, `offsetof(MsgT, base) == 0`) or descriptor trait `ProtobufMessageTraits<MsgT>` mapping `MsgT` -> `const ProtobufCMessageDescriptor& descriptor()`.
  - Move-only RAII calling `protobuf_c_message_free_unpacked(reinterpret_cast<ProtobufCMessage*>(ptr), allocator_)` in `reset()` / destructor (`free_unpacked(NULL, ...)` is a safe no-op).
  - `unpack(std::span<const std::byte> wire)` returns `Result<UniqueProtobufMessage<MsgT>>` (`Error::invalid_arg()` / `Error::fail()` if `unpack` returns `nullptr`). Note `len == 0` with valid empty message IS valid in protobuf-c (`data` may be non-null/null); guard `data == nullptr && len > 0`.
  - `pack` helpers: `packed_size(const MsgT&)` -> `protobuf_c_message_get_packed_size(&msg.base)` and `pack_into(const MsgT&, std::span<std::byte> out)` returning `Result<std::span<std::byte>>` (`Error::invalid_size()` if `out.size() < needed`).

### 3.8 Kconfig Matrix (`protocomm` + `bt` + `network_provisioning`)
| Kconfig Flag | Default (v6.1) | Scope | Effect |
| :--- | :---: | :--- | :--- |
| `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0` | `n` | `protocomm` | Compiles `security0.c`, exposes `protocomm_security0` |
| `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1` | `n` | `protocomm` | Compiles `security1.c`, exposes `protocomm_security1` |
| `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2` | `y` | `protocomm` | Compiles `security2.c`, `esp_srp.c`, `esp_srp_mpi.c` |
| `CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_PATCH_VERSION` | `y` *(hidden)* | `protocomm` | Enables `protocomm_get_sec_version()` & `patch_ver` |
| `CONFIG_ESP_PROTOCOMM_KEEP_BLE_ON_AFTER_BLE_STOP` | `n` *(hidden)* | `protocomm` | Requires `BT_ENABLED`; keeps BT stack alive on stop |
| `CONFIG_ESP_PROTOCOMM_DISCONNECT_AFTER_BLE_STOP` | `n` *(hidden)* | `protocomm` | Terminates BLE conn when `keep_ble_on == 1` |
| `CONFIG_BT_ENABLED` | `n` *(min build)* | `bt` | Required for `protocomm_ble_*` linkage |
| `CONFIG_BT_NIMBLE_ENABLED` / `CONFIG_BT_BLUEDROID_ENABLED` | NimBLE / Bluedroid | `bt` | Selects `protocomm_nimble.c` vs `protocomm_ble.c` |
| `CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES` | `16` *(registry)* | `network_provisioning` | Caps scan AP entries *(exact Kconfig file pending fetch)* |

---

## 4. Critical Architectural Findings & Hazards

### 4.1 Transport-Before-Endpoint Call-Order Rules (Uniform Typestate Invariant)
1. **`protocomm_httpd_start()` (`protocomm_httpd.c:290-292`) & `protocomm_console_start()` (`protocomm_console.c:220-221`):**
   - Both set `pc->add_endpoint` / `pc->remove_endpoint` **without** iterating `pc->endpoints` to retroactively register handlers that were added earlier!
   - Any endpoint, security endpoint, or version endpoint registered **before** `protocomm_httpd_start()` will silently 404 on HTTP!
2. **`protocomm_ble_start()` (`protocomm_nimble.c` / `protocomm_ble.c`):**
   - `protocomm_ble_add_endpoint()` / `remove_endpoint()` are no-ops; GATT characteristics are built statically at `protocomm_ble_start()` from `config->nu_lookup`.
   - Calling `protocomm_*_start()` **BEFORE** `protocomm_set_security()`, `protocomm_set_version()`, and `protocomm_add_endpoint()` is valid on BLE (matching `protocomm.rst` and `esp_local_ctrl.c`) and **mandatory** on HTTPD and Console.
   - **Typestate Requirement (`ProtocommSession`):** Enforce `Created -> TransportStarted -> Configured/Serving` (or bind `Transport` at `start()` before allowing `set_security()` / `set_version()` / `add_endpoint()`), and enforce `set_security()` BEFORE `get_sec_version()` (avoiding `pc->sec->ver` NULL deref!).
3. **Teardown Order Hazard (`protocomm_httpd` External Handle UAF/Crash):**
   - `protocomm_delete(pc)` frees `pc->endpoints` **without** calling `pc->remove_endpoint`.
   - `protocomm_httpd_stop(pc)` sets `pc_httpd = NULL` **without** unregistering URI handlers when `ext_handle_provided == true`.
   - If endpoints are not removed **before** `protocomm_httpd_stop(pc)`, any subsequent HTTP POST to `/prov-*` invokes `common_post_handler()` -> dereferences `pc_httpd` (`NULL`!) -> **instant crash (`LoadProhibited`)**!
   - **Mandatory Teardown Order:** `remove_endpoint` (all endpoints) -> `unset_security` -> `unset_version` -> `transport_stop` -> `protocomm_delete`.
4. **Dangling `ep_name` Pointer Hazard (`protocomm.c:106`):**
   - `protocomm_add_endpoint()`, `protocomm_set_security()`, and `protocomm_set_version()` store the raw `ep_name` pointer without `strdup`. C++ wrapper MUST own stable NUL-terminated copies of all endpoint names for the lifetime of `ProtocommSession`.

### 4.2 Multi-Cycle `protocomm_ble` Teardown & Attachment Hazards
1. **Missed `PROTOCOMM_TRANSPORT_BLE_DISCONNECTED` on `protocomm_ble_stop()` (`protocomm_nimble.c:701, 1249, 1266`):**
   - `protocomm_ble_stop()` sets `protoble_internal->pc_ble = NULL` **before** calling `nimble_port_stop()`.
   - When `nimble_port_stop()` -> `ble_hs_stop()` terminates the active BLE connection, `transport_simple_ble_disconnect()` checks `if (!protocomm_ble_transport_active()) return;` (`pc_ble == NULL`), exits early, and **suppresses `PROTOCOMM_TRANSPORT_BLE_DISCONNECTED`**!
   - `s_cached_conn_handle` also may not clear cleanly across stop.
   - **Requirement:** `BleTransport::stop()` MUST deterministically reset `has_attached_client_` to `false` without waiting for `PROTOCOMM_TRANSPORT_BLE_DISCONNECTED`.
2. **`keep_ble_on = 0` Mandatory for Multi-Cycle & Heap Reclamation (`protocomm_nimble.c:1251-1279`):**
   - When `keep_ble_on = 1` (and `CONFIG_ESP_PROTOCOMM_DISCONNECT_AFTER_BLE_STOP` is off), `protocomm_ble_stop()` leaks `protoble_internal` and `ble_cfg_p`, preventing any future `protocomm_ble_start()` (`ESP_FAIL`). Even with `DISCONNECT_AFTER_BLE_STOP`, `nimble_port` / `esp_bt_controller` remain initialized, causing `nimble_port_init()` to fail on cycle 2.
   - `keep_ble_on = 0` runs `nimble_port_stop()` + `nimble_port_deinit()` + `free_gatt_ble_misc_memory()` + `protocomm_ble_cleanup()`, reclaiming BT heap cleanly for multi-cycle `start()`/`stop()`.
3. **`nimble_port_stop()` Same-Task Deadlock Hazard (`nimble_port.c:400, 407`):**
   - `nimble_port_stop()` blocks forever on `ble_hs_stop_sem` waiting for `nimble_host_task`. Calling `BleTransport::stop()` synchronously from inside a BLE GATT write handler (which runs on `nimble_host_task`) **deadlocks forever**. `BleTransport::stop()` must document this task-context constraint (or guard/reject self-task stop).
4. **S0/S1 + Kconfig Compile Gating (`esp32s2` `SOC_BT_SUPPORTED == 0`):**
   - Gate `BleTransport` on `#if defined(SOC_BT_SUPPORTED) && (SOC_BT_SUPPORTED) && defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && ((defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)) || (defined(CONFIG_BT_BLUEDROID_ENABLED) && (CONFIG_BT_BLUEDROID_ENABLED)))`.
   - Expose `inline constexpr bool kBleTransportSupported` so `esp32s2` (and BT-disabled `esp32`/`esp32s3` builds) compile cleanly with zero unresolved `protocomm_ble_*` symbols.

### 4.3 `HttpdTransport` External Handle & Standalone Hazards
1. **CRITICAL `data.handle` Double-Pointer Indirection (`protocomm_httpd.c:205, 234, 262` & `esp_local_ctrl_transport_httpd.c:96`):**
   - When `ext_handle_provided = true`, `protocomm_httpd_config_t::data.handle` expects **`httpd_handle_t *`** (address of a persistent `httpd_handle_t` variable), **NOT** `httpd_handle_t` by value! Passing `view.native_handle()` directly causes `*server` dereference corruption/crash.
   - `HttpdTransport` MUST store `httpd_handle_t ext_handle_storage_{}` in pinned/stable storage (e.g. non-movable state or heap-allocated handle context) and pass `&ext_handle_storage_` to `protocomm_httpd_start()`, keeping it valid until `protocomm_httpd_stop()`.
2. **Standalone Mode (`ext_handle_provided = false`):**
   - `protocomm_httpd.c` hardcodes `lru_purge_enable = true`, `max_open_sockets = 1`, `MAX_REQ_BODY_LEN = 4096`.
   - Default `stack_size = 4096` in `PROTOCOMM_HTTPD_DEFAULT_CONFIG()` is tight for Sec2 SRP6a 3072-bit MPI (`esp_srp.c`); `HttpdTransportConfig` should default `stack_size` with Sec2 headroom (e.g., `6144`–`8192` B, matching `idf_cpp::http::HttpServerConfig` documentation) while staying `<= 65535` B.

### 4.4 Middle Way 1 & Consumer (`motivating-firmware-project`) Requirements
- **Canonical Endpoint / UUID Map (`BleNameUuidTable`):**
  - `"prov-ctrl"` -> `0xFF4F`
  - `"prov-scan"` -> `0xFF50`
  - `"prov-session"` -> `0xFF51`
  - `"prov-config"` -> `0xFF52`
  - `"proto-ver"` -> `0xFF53`
  - Custom endpoints -> `0xFF54+`
- **`"proto-ver"` JSON Contract:** Must emit compact JSON `{"prov":{"ver":"<ver>","sec_ver":<int>,"sec_patch_ver":<uint8>,"cap":[...]}}` (e.g. `"wifi_prov"`, `"wifi_scan"`, `"no_pop"`/`"no_sec"` as applicable). Note `"proto-ver"` is registered as `VER_EP` (unencrypted), and `protocomm_version_handler` returns non-NUL-terminated bytes of length `strlen(pc->ver)`.
- **`"prov-config"` & `"prov-scan"` Guardrails (from `architecture-notes.md` & `03_C13_REGISTRY_SEAM_ANNEX.md`, pending raw header verification in §2):**
  - All 3 callbacks in `network_prov_config_handlers_t` (`get_status_handler`, `set_config_handler`, `apply_config_handler`) must be non-NULL (`set_config_handler` is invoked unchecked); C++ wrapper must enforce non-empty `TaskCallback`s at `create()`/`register()`.
  - `ssid` in `wifi_config` must be NUL-terminated cleanly.
  - `"prov-scan"` `scan_start` must respect `blocking == true` contract so immediate `CmdScanWifiStatus` observes `scan_finished = true`, and scan results are clamped to `CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES`.
- **Dead-Strip Gate:** Zero `network_prov_mgr_*` symbols in linked ELF (`nm`), zero `src/network_ctrl.h` coupling.
- **Consumer Integration (`motivating-firmware-project`):** `BleTransport` / `HttpdTransport` cleanly expose `is_active()`, `has_attached_client()` (reset deterministically on `stop()`), and `ProvisioningContention` mapping (`BleTdm` vs `SoftApChannelLock`).

