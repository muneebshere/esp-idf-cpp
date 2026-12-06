# Tier-1 Blind Completeness Inventory — `idf_cpp_nimble` (`namespace idf_cpp::bt::nimble`, Wave 1A.2)

- **Scope & Governance:** `ADR-004`, `ADR-008`, `ADR-010`, `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md` (§2 rows 28–41, `AUD-L1L2-001..004`), `docs/fast_track/inputs/nimble_leg2_surface.json`, `docs/phase1/01_CPP_CORE_CHARTER.md` (§1.2–§1.5, §4 Archetypes 1–12).
- **Clean-Room Compliance:** Zero `test_apps/` files or sibling analyst drafts read.
- **Explicit Stage-2 Deferral Boundary (`ADR-010`):** Raw GATT service-table builders (`host/ble_gatt.h`, `ble_gatt_svc_def`, `services/gatt/ble_svc_gatt.h`), raw ATT (`ble_att.h`), raw GAP advertising/scanning/connection/event-loop (`host/ble_gap.h`, `ble_esp_gap.h`, `ble_hs_adv.h`), L2CAP CoC (`ble_l2cap.h`), raw SM pairing IO (`ble_sm.h`), and internal VHCI/teardown (`esp_nimble_hci.h`, `ble_esp_hs.h`, `ble_esp_gatt.h`) remain **deferred/excluded** and **must not** leak into `idf_cpp_nimble` public `.hpp` headers.

---

## 1. Exact C Symbol Inventory (`14` NimBLE Headers + Bounded `esp_bt.h`)

### 1.1 `components/bt/host/nimble/nimble/nimble/host/include/host/ble_hs.h` (532 LOC)
- **Constants/Macros:**
  - `BLE_HS_FOREVER` (`INT32_MAX`), `BLE_HS_CONN_HANDLE_NONE` (`0xffff`), `BLE_HS_CTRL_DATA_HDR_SZ` (`0x4`).
  - **31 Host Error Codes (`BLE_HS_E*`):** `BLE_HS_EAGAIN` (`1`), `BLE_HS_EALREADY` (`2`), `BLE_HS_EINVAL` (`3`), `BLE_HS_EMSGSIZE` (`4`), `BLE_HS_ENOENT` (`5`), `BLE_HS_ENOMEM` (`6`), `BLE_HS_ENOTCONN` (`7`), `BLE_HS_ENOTSUP` (`8`), `BLE_HS_EAPP` (`9`), `BLE_HS_EBADDATA` (`10`), `BLE_HS_EOS` (`11`), `BLE_HS_ECONTROLLER` (`12`), `BLE_HS_ETIMEOUT` (`13`), `BLE_HS_EDONE` (`14`), `BLE_HS_EBUSY` (`15`), `BLE_HS_EREJECT` (`16`), `BLE_HS_EUNKNOWN` (`17`), `BLE_HS_EROLE` (`18`), `BLE_HS_ETIMEOUT_HCI` (`19`), `BLE_HS_ENOMEM_EVT` (`20`), `BLE_HS_ENOADDR` (`21`), `BLE_HS_ENOTSYNCED` (`22`), `BLE_HS_EAUTHEN` (`23`), `BLE_HS_EAUTHOR` (`24`), `BLE_HS_EENCRYPT` (`25`), `BLE_HS_EENCRYPT_KEY_SZ` (`26`), `BLE_HS_ESTORE_CAP` (`27`), `BLE_HS_ESTORE_FAIL` (`28`), `BLE_HS_EPREEMPTED` (`29`), `BLE_HS_EDISABLED` (`30`), `BLE_HS_ESTALLED` (`31`).
  - **Shifted Error Bases & Macros:** `BLE_HS_ERR_ATT_BASE` (`0x100`) / `BLE_HS_ATT_ERR(x)`, `BLE_HS_ERR_HCI_BASE` (`0x200`) / `BLE_HS_HCI_ERR(x)`, `BLE_HS_ERR_L2C_BASE` (`0x300`) / `BLE_HS_L2C_ERR(x)`, `BLE_HS_ERR_SM_US_BASE` (`0x400`) / `BLE_HS_SM_US_ERR(x)`, `BLE_HS_ERR_SM_PEER_BASE` (`0x500`) / `BLE_HS_SM_PEER_ERR(x)`, `BLE_HS_ERR_HW_BASE` (`0x600`) / `BLE_HS_HW_ERR(x)`.
  - **SM Local IO Capabilities:** `BLE_HS_IO_DISPLAY_ONLY` (`0x00`), `BLE_HS_IO_DISPLAY_YESNO` (`0x01`), `BLE_HS_IO_KEYBOARD_ONLY` (`0x02`), `BLE_HS_IO_NO_INPUT_OUTPUT` (`0x03`), `BLE_HS_IO_KEYBOARD_DISPLAY` (`0x04`).
  - **SM Key Distribution Masks:** `BLE_HS_KEY_DIST_ENC_KEY` (`0x01`), `BLE_HS_KEY_DIST_ID_KEY` (`0x02`).
- **Typedefs & Structs:**
  - `typedef void ble_hs_reset_fn(int reason);`, `typedef void ble_hs_sync_fn(void);`
  - `struct ble_hs_cfg` (`extern struct ble_hs_cfg ble_hs_cfg;`, defined in `ble_hs_cfg.c` with Kconfig defaults):
    `gatts_register_cb`, `gatts_register_arg`, `sm_io_cap`, `sm_oob_data_flag:1`, `sm_bonding:1`, `sm_mitm:1`, `sm_sc:1`, `sm_sc_only:1`, `sm_sec_lvl`, `sm_keypress:1`, `eatt`, `sm_our_key_dist`, `sm_their_key_dist`, `gatt_use_cache`, `#if MYNEWT_VAL(STATIC_PASSKEY)` `{ sm_static_passkey:1, sm_static_passkey_val }`, `reset_cb`, `sync_cb`, `store_gen_key_cb`, `store_read_cb`, `store_write_cb`, `store_delete_cb`, `store_status_cb`, `store_status_arg`.
- **Functions:**
  - `int ble_hs_is_enabled(void);`
  - `int ble_hs_synced(void);`
  - `int ble_hs_start(void);` *(host parent task only; retries every 100 ms on controller sync failure)*
  - `void ble_hs_sched_start(void);` *(any task; two-stage eventq start)*
  - `void ble_hs_sched_reset(int reason);`
  - `void ble_hs_evq_set(struct ble_npl_eventq *evq);`
  - `void ble_hs_init(void);`
  - `int ble_hs_shutdown(int reason);` *(**DEAD IN IDF**: `ble_hs_shutdown.c` is wrapped in `#ifdef MYNEWT` — undefined if called)*
  - `#if MYNEWT_VAL(BLE_STATIC_TO_DYNAMIC)`: `uint8_t ble_hs_get_enabled_state(void);`

### 1.2 `components/bt/host/nimble/nimble/nimble/host/include/host/ble_hs_stop.h` (86 LOC)
- **Symbols:** `typedef void ble_hs_stop_fn(int status, void *arg);`, `struct ble_hs_stop_listener` (`fn`, `arg`, `SLIST_ENTRY(ble_hs_stop_listener) link`), `int ble_hs_stop(struct ble_hs_stop_listener *listener, ble_hs_stop_fn *fn, void *arg);`.
- **Header Bugs / Encapsulation Hazards:**
  1. Missing `#ifdef __cplusplus extern "C"` guard and missing `<sys/queue.h>` include — must be included inside `.cpp` after `ble_hs.h` / `nimble/nimble_port.h`, **never** in public `.hpp`.
  2. Docstring vs. implementation mismatch (`ble_hs_stop.h:73` vs `ble_hs_stop.c:271-272`): when already stopping (`BLE_HS_ENABLED_STATE_STOPPING`), `ble_hs_stop()` registers the listener and **returns `0`**, NOT `BLE_HS_EBUSY`. Returns `BLE_HS_EALREADY` when already `OFF` (callback **not** called).

### 1.3 `components/bt/host/nimble/nimble/nimble/host/include/host/ble_hs_id.h` (132 LOC)
- **Functions:**
  - `int ble_hs_id_gen_rnd(int nrpa, ble_addr_t *out_addr);` (`0`=static random `0xC0` MSBs, `1`=NRPA `0x00` MSBs)
  - `int ble_hs_id_set_rnd(const uint8_t *rnd_addr);` (little-endian 6 bytes; rejects RPA `0x40`, all-0s, all-1s with `BLE_HS_EINVAL`)
  - `int ble_hs_id_copy_addr(uint8_t id_addr_type, uint8_t *out_id_addr, int *out_is_nrpa);` (`BLE_ADDR_PUBLIC` / `BLE_ADDR_RANDOM`; returns `BLE_HS_ENOADDR` if unset)
  - `int ble_hs_id_infer_auto(int privacy, uint8_t *out_addr_type);`

### 1.4 `components/bt/host/nimble/nimble/nimble/host/util/include/host/util/util.h` (46 LOC)
- **Function:** `int ble_hs_util_ensure_addr(int prefer_random);` (returns `0`, `BLE_HS_ENOADDR`, or HCI/host error).

### 1.5 `components/bt/host/nimble/nimble/nimble/include/nimble/ble.h` (318 LOC)
- **Constants/Macros:** `BLE_ADV_INSTANCES`, `BLE_ENC_BLOCK_SIZE` (`16`), `BLE_ACL_MAX_PKT_SIZE` (`255`), `BLE_MBUF_HDR_F_*`, `BLE_MBUF_HDR_*`, `BLE_MBUF_PKTHDR_OVERHEAD`, `BLE_MBUF_MEMBLOCK_OVERHEAD`, `BLE_MBUF_HS_HDR_LEN` (`2`), `BLE_DEV_ADDR_LEN` (`6`), `BLE_HW_ERR_DO_NOT_USE` (`0`), `BLE_HW_ERR_HCI_SYNC_LOSS` (`1`).
- **Address Types:**
  - `BLE_OWN_ADDR_PUBLIC` (`0x00`), `BLE_OWN_ADDR_RANDOM` (`0x01`), `BLE_OWN_ADDR_RPA_PUBLIC_DEFAULT` (`0x02`), `BLE_OWN_ADDR_RPA_RANDOM_DEFAULT` (`0x03`).
  - `BLE_ADDR_PUBLIC` (`0x00`), `BLE_ADDR_RANDOM` (`0x01`), `BLE_ADDR_PUBLIC_ID` (`0x02`), `BLE_ADDR_RANDOM_ID` (`0x03`), `BLE_ADDR_ANONYMOUS` (`0xFF`).
  - `BLE_ADDR_ANY` (**C99 compound-literal UB in C++!**), `BLE_ADDR_IS_RPA`, `BLE_ADDR_IS_NRPA`, `BLE_ADDR_IS_STATIC`.
- **Globals & Structs:** `extern uint8_t g_dev_addr[6];`, `extern uint8_t g_random_addr[6];`, `struct ble_encryption_block`, `struct ble_mbuf_hdr_rxinfo` (fields depend on `MYNEWT_VAL(BLE_LL_CFG_FEAT_LL_PRIVACY)` and `MYNEWT_VAL(BLE_LL_CFG_FEAT_LL_EXT_ADV)`), `struct ble_mbuf_hdr_txinfo`, `struct ble_mbuf_hdr_txiso`, `struct ble_mbuf_hdr`, `typedef struct { uint8_t type; uint8_t val[6]; } ble_addr_t;`, `static inline int ble_addr_cmp(const ble_addr_t *a, const ble_addr_t *b)`.
- **Enum `ble_error_codes` (`BLE_ERR_*`):** `BLE_ERR_SUCCESS` (`0x00`) through `BLE_ERR_PACKET_TOO_LONG` (`0x45`) and `BLE_ERR_MAX` (`0xff`) (HCI Core v4.2 Vol 2 Part D codes; `0x2b`, `0x31`, `0x33` reserved/commented).

### 1.6 `components/bt/host/nimble/nimble/nimble/host/include/host/ble_uuid.h` (283 LOC)
- **Enum:** `BLE_UUID_TYPE_16 = 16`, `BLE_UUID_TYPE_32 = 32`, `BLE_UUID_TYPE_128 = 128`.
- **Types:** `ble_uuid_t`, `ble_uuid16_t`, `ble_uuid32_t`, `ble_uuid128_t`, `ble_uuid_any_t`.
- **Macros:** `BLE_UUID16_INIT`, `BLE_UUID32_INIT`, `BLE_UUID128_INIT`, `BLE_UUID16_DECLARE`/`32`/`128` (**C99 compound-literal UB in C++!**), `BLE_UUID16`/`32`/`128`, `BLE_UUID_STR_LEN` (`37`).
- **Functions:** `ble_uuid_init_from_buf`, `ble_uuid_cmp`, `ble_uuid_copy`, `ble_uuid_to_str` (dst >= 37 bytes; `""` on invalid type), `ble_uuid_from_str`, `ble_uuid_u16` (returns `0` if not 16-bit, despite docstring saying `NULL`).

### 1.7 `components/bt/host/nimble/nimble/nimble/host/include/host/ble_hs_mbuf.h` (82 LOC)
- **Functions:**
  - `struct os_mbuf *ble_hs_mbuf_att_pkt(void);`
  - `struct os_mbuf *ble_hs_mbuf_from_flat(const void *buf, uint16_t len);` (`buf == NULL && len == 0` succeeds; returns `NULL` on pool exhaustion or `buf == NULL && len > 0`)
  - `int ble_hs_mbuf_to_flat(const struct os_mbuf *om, void *flat, uint16_t max_len, uint16_t *out_copy_len);` (`BLE_HS_EINVAL` if `om == NULL`; `BLE_HS_EMSGSIZE` if truncated, still copies `max_len` bytes)

### 1.8 `components/bt/host/nimble/nimble/porting/nimble/include/os/os_mbuf.h` (1,750 LOC — Micro-Item Scope)
- **Structs:** `struct os_mbuf_pool`, `struct os_mbuf_pkthdr`, `struct os_mbuf` (contains `SLIST_ENTRY(os_mbuf)` and flexible array `uint8_t om_databuf[0]`), `struct os_mqueue`.
- **Macros:** `OS_MBUF_F_MASK`, `OS_MBUF_IS_PKTHDR`, `OS_MBUF_PKTHDR`, `OS_MBUF_PKTHDR_TO_MBUF`, `OS_MBUF_PKTLEN`, `OS_MBUF_DATA`, `OS_MBUF_USRHDR`, `OS_MBUF_USRHDR_LEN`, `OS_MBUF_LEADINGSPACE`, `OS_MBUF_TRAILINGSPACE`.
- **Functions (encapsulated behind `UniqueMbuf` / `MbufPoolView`):** `os_msys_register`, `os_msys_get`, `os_msys_reset`, `os_msys_get_pkthdr`, `os_msys_count`, `os_msys_num_free`, `os_mbuf_pool_init`, `os_mbuf_get`, `os_mbuf_get_pkthdr`, `os_mbuf_dup`, `os_mbuf_off`, `os_mbuf_copydata`, `os_mbuf_len`, `os_mbuf_append`, `os_mbuf_appendfrom`, `os_mbuf_free`, `os_mbuf_free_chain`, `os_mbuf_adj`, `os_mbuf_cmpf`, `os_mbuf_cmpm`, `os_mbuf_prepend`, `os_mbuf_prepend_pullup`, `os_mbuf_copyinto`, `os_mbuf_concat`, `os_mbuf_extend`, `os_mbuf_pullup`, `os_mbuf_trim_front`, `os_mbuf_widen`, `os_mbuf_pack_chains`, `os_mqueue_{init,get,put}`.
- **Note:** On S0/S1 (`!SOC_ESP_NIMBLE_CONTROLLER`), standard `os_mbuf_*` declarations are active (`#else` branch lines 1249–1739), while dual-mode chips remap `os_mbuf_*` to `r_os_mbuf_*` or `ble_mbuf_*`. Encapsulating `os_mbuf.h` in `src/*.cpp` avoids leaking `SLIST_ENTRY`/`STAILQ_ENTRY`/zero-length array `om_databuf[0]` warnings under `-Wall -Wextra -Werror`!

### 1.9 `components/bt/host/nimble/nimble/nimble/host/include/host/ble_store.h` (460 LOC)
- **Object & Event Constants:** `BLE_STORE_OBJ_TYPE_OUR_SEC` (`1`), `PEER_SEC` (`2`), `CCCD` (`3`), `PEER_DEV_REC` (`4`), `ENC_ADV_DATA` (`5`, `#if MYNEWT_VAL(ENC_ADV_DATA)`), `PEER_ADDR` (`6`), `LOCAL_IRK` (`7`), `CSFC` (`8`); `BLE_STORE_EVENT_OVERFLOW` (`1`), `BLE_STORE_EVENT_FULL` (`2`); `BLE_STORE_GEN_KEY_LTK` (`0x01`), `IRK` (`0x02`), `CSRK` (`0x03`).
- **Structs/Unions:** `ble_store_key_sec`, `ble_store_value_sec` (`bond_count` gated by `MYNEWT_VAL(BLE_STORE_MAX_BONDS)`), `ble_store_key_cccd`, `ble_store_value_cccd`, `ble_store_key_csfc`, `ble_store_value_csfc`, `[ble_store_{key,value}_ead]`, `ble_store_{key,value}_local_irk`, `ble_store_{key,value}_rpa_rec`, `union ble_store_key`, `union ble_store_value`, `struct ble_store_status_event`, `struct ble_store_gen_key`.
- **Callbacks:** `ble_store_gen_key_fn`, `ble_store_read_fn`, `ble_store_write_fn`, `ble_store_delete_fn`, `ble_store_status_fn`, `ble_store_iterator_fn`.
- **Functions:** `ble_store_{read,write,delete}`, `ble_store_{overflow,full}_event`, typed `{our_sec,peer_sec,cccd,csfc,ead,local_irk,rpa_rec}` CRUD, `ble_store_key_from_value*`, `ble_store_iterate`, `ble_store_clear`, `ble_store_util_bonded_peers`, `ble_store_util_delete_{all,peer,oldest_peer}`, `ble_store_util_count`, `ble_store_util_status_rr`.

### 1.10 `components/bt/host/nimble/nimble/nimble/host/store/config/include/store/config/ble_store_config.h` (39 LOC)
- **Declared:** `ble_store_config_read`, `ble_store_config_write`, `ble_store_config_delete`.
- **Undocumented/Omitted Symbol (`ble_store_config.c:1220`):** `void ble_store_config_init(void);` is **NOT declared** in `ble_store_config.h` (nor is `void ble_store_config_deinit(void);` which `ble_hs_deinit()` calls internally when `BLE_STATIC_TO_DYNAMIC=1`). `idf_cpp_nimble`'s `.cpp` must provide the `extern "C" void ble_store_config_init(void);` linkage cleanly inside `.cpp` so consumers like `ProvisioningClient` never write `extern "C"` boilerplate.

### 1.11 `components/bt/host/nimble/nimble/nimble/host/services/gap/include/services/gap/ble_svc_gap.h` (71 LOC)
- **Constants:** `BLE_SVC_GAP_UUID16` (`0x1800`), `BLE_SVC_GAP_CHR_UUID16_{DEVICE_NAME,APPEARANCE,PERIPH_PREF_CONN_PARAMS,CENTRAL_ADDRESS_RESOLUTION,RPA_ONLY,LE_GATT_SECURITY_LEVELS[,KEY_MATERIAL]}`, `BLE_SVC_GAP_APPEARANCE_{GEN_UNKNOWN,GEN_COMPUTER,GEN_HID,CYC_SPEED_AND_CADENCE_SENSOR}`.
- **Typedef & Functions:** `ble_svc_gap_chr_changed_fn`, `ble_svc_gap_set_chr_changed_cb`, `ble_svc_gap_device_appearance`, `ble_svc_gap_init`, `ble_svc_gap_device_name_set`, `ble_svc_gap_device_name`, `ble_svc_gap_device_appearance_set`, `[ble_svc_gap_device_key_material_set]`, `ble_svc_gap_deinit`.

### 1.12 `components/bt/host/nimble/nimble/porting/nimble/include/nimble/nimble_port.h` (83 LOC)
- **Macros:** `NIMBLE_CORE`, `NIMBLE_HS_STACK_SIZE`, `[NIMBLE_LL_STACK_SIZE]`.
- **Functions:** `esp_err_t nimble_port_init(void);`, `esp_err_t nimble_port_deinit(void);`, `void nimble_port_run(void);`, `int nimble_port_stop(void);`, `esp_err_t esp_nimble_init(void);`, `esp_err_t esp_nimble_deinit(void);`, `struct ble_npl_eventq *nimble_port_get_dflt_eventq(void);`, `[nimble_port_ll_task_func]`.

### 1.13–1.14 `nimble_port_freertos.h` (`porting/npl/{esp-idf,freertos}/include/nimble/`, 41 & 57 LOC)
- **Shared Core APIs:** `void nimble_port_freertos_init(TaskFunction_t host_task_fn);`, `void nimble_port_freertos_deinit(void);`, `esp_err_t esp_nimble_enable(void *host_task);`, `esp_err_t esp_nimble_disable(void);`.
- **FreeRTOS-variant extras (not needed in public C++):** `npl_freertos_funcs_init`, `npl_freertos_funcs_deinit`, `npl_freertos_mempool_init`, `npl_freertos_mempool_deinit`, `npl_freertos_funcs_get`.
- **CMake Variant Selection (`components/bt/host/nimble/CMakeLists.txt:130-141`):** `porting/npl/esp-idf/include` is selected iff `CONFIG_BT_DUAL_MODE_ARCH`; on S0 (`esp32`) and S1 (`esp32s3`) with NimBLE, `porting/npl/freertos/include` is exported (`line 224`).

### 1.15 Bounded `esp_bt.h` (`components/bt/include/{esp32,esp32c3}/include/esp_bt.h`)
- **Bounded Symbols:**
  - `esp_bt_mode_t`: `ESP_BT_MODE_IDLE` (`0x00`), `ESP_BT_MODE_BLE` (`0x01`), `ESP_BT_MODE_CLASSIC_BT` (`0x02`, unsupported on S3), `ESP_BT_MODE_BTDM` (`0x03`, unsupported on S3).
  - `esp_bt_controller_status_t`: `IDLE`, `INITED`, `ENABLED`, `NUM`.
  - `esp_bt_controller_status_t esp_bt_controller_get_status(void);`
  - `esp_err_t esp_bt_controller_mem_release(esp_bt_mode_t mode);` (`ESP_OK`, `ESP_ERR_INVALID_STATE`, `ESP_ERR_NOT_FOUND` [per header])
  - `esp_err_t esp_bt_mem_release(esp_bt_mode_t mode);` (`ESP_OK`, `ESP_ERR_INVALID_STATE`, `ESP_ERR_NOT_FOUND` [per header])

---

## 2. Kconfig Flags & Build/Linkage Matrix

| Kconfig Flag | Mapping / Default (`Kconfig.in`, `esp_nimble_cfg.h`) | Impact on `idf_cpp_nimble` |
| :--- | :--- | :--- |
| `CONFIG_BT_ENABLED` | Master BT gate (`!SOC_BT_SUPPORTED` on `esp32s2` -> disabled) | `bt/CMakeLists.txt` registers 0 srcs/includes when `n` |
| `CONFIG_BT_NIMBLE_ENABLED` | Choice under `BT_ENABLED` | Compiles NimBLE host srcs & exports headers |
| `CONFIG_BT_CONTROLLER_ENABLED` / `DISABLED` | Depends on `SOC_BT_SUPPORTED` | `nimble_port_init` skips `esp_bt_controller_*` if disabled |
| `CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC` | Default `y` (`MYNEWT_VAL_BLE_STATIC_TO_DYNAMIC=1`) | Enables dynamic alloc & cleanup (`ble_hs_deinit`, `os_msys_buf_free`, `ble_store_config_deinit`, `ble_svc_gap_deinit`); **required** for multi-cycle heap reclamation |
| `CONFIG_BT_NIMBLE_MEMPOOL_RUNTIME_ALLOC` | Default `n` (`BLE_STATIC_TO_DYNAMIC && !BT_DUAL_MODE_ARCH`) | When `y`, `ble_buf_free()` returns early (`transport.c:449`) and `os_mempool_deinit(0)` frees blocks |
| `CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE` / `PINNED_TO_CORE` | Default `4096` (`5120` w/ Mesh) / `0` | Used by `esp_nimble_enable` (`nimble_port_freertos.c`) |
| `CONFIG_BT_NIMBLE_SECURITY_ENABLE` | Default `y` | Controls `BT_NIMBLE_SM_*`, `BT_NIMBLE_MAX_BONDS` (`3`), `BT_NIMBLE_NVS_PERSIST` |
| `CONFIG_BT_NIMBLE_SM_SC` | Default `y` (under `SECURITY_ENABLE`) | **CRITICAL:** `ble_store_{read,write,delete,iterate}` in `ble_store.c` are `#if MYNEWT_VAL(BLE_SM_SC)` — return `BLE_HS_ENOTSUP` if `n`! |
| `CONFIG_BT_NIMBLE_NVS_PERSIST` | Default `n` (`MYNEWT_VAL_BLE_STORE_CONFIG_PERSIST`) | When `y`, `ble_store_config_init()` calls `ble_nvs_restore_sec_keys()`, requiring `nvs_flash_init()` beforehand |
| `CONFIG_BT_NIMBLE_STATIC_PASSKEY` | Default `n` (`MYNEWT_VAL_STATIC_PASSKEY`) | Conditionally adds `sm_static_passkey` / `sm_static_passkey_val` fields to `struct ble_hs_cfg`! |
| `CONFIG_BT_NIMBLE_GAP_SERVICE` + `GATT_SERVER` | Default `y` | **CRITICAL:** All `ble_svc_gap_*` symbols in `ble_svc_gap.c` are compiled out (`#if MYNEWT_VAL(BLE_GATTS) && CONFIG_BT_NIMBLE_GAP_SERVICE`) when either is `n`! |
| `CONFIG_BT_NIMBLE_ENC_ADV_DATA` | Default `n` | Conditionally adds `BLE_STORE_OBJ_TYPE_ENC_ADV_DATA`, `ead` union members, and `ble_svc_gap_device_key_material_set` |
| `CONFIG_BT_NIMBLE_HS_STOP_TIMEOUT_MS` | Default `2000` | Timeout before `ble_hs_stop` forces `ble_hs_stop_done(0)` |
| `CONFIG_BT_NIMBLE_LOW_SPEED_MODE` | Default `n` | When `n`, `nimble_port_run` / `nimble_port_get_dflt_eventq` / `nimble_mem_*` are `IRAM_ATTR` |
| `CONFIG_BT_NIMBLE_LEGACY_VHCI_ENABLE` | Default `y` on `esp32`, `esp32c3`, `esp32s3` | Selects `esp_nimble_hci_init/deinit` inside `esp_nimble_init/deinit` |
| `CONFIG_BT_NIMBLE_GAP_DEVICE_NAME_MAX_LEN` | Default `31` | Max device name length for `ble_svc_gap_device_name_set` |

---

## 3. S0 vs. S1 (`esp32`, `esp32s2`, `esp32s3`) Capability & Memory Release Matrix

| Target | `SOC_BT_SUPPORTED` / `SOC_BLE_SUPPORTED` / `SOC_BT_CLASSIC_SUPPORTED` | Controller Header & Arch | `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` Behavior | Compile/CMake Requirement |
| :--- | :---: | :--- | :--- | :--- |
| **`esp32` (S0)** | `1` / `1` / `1` (`SOC_BLE_50_SUPPORTED` absent; `SOC_BLE_DEVICE_PRIVACY_SUPPORTED=0`) | `esp32/include/esp_bt.h` (BTDM ROM+DRAM controller) | **Releases Classic BT ROM DRAM (~30+ KB)** when controller is `IDLE`; irreversible for current boot. Subsequent calls log `ESP_LOGW` ("already released") and return `ESP_OK`. `nimble_port_init()` also calls it under `#if CONFIG_IDF_TARGET_ESP32 && CONFIG_BT_CONTROLLER_ENABLED` (`nimble_port.c:298`) and **ignores return value**. | Link `bt` (`PRIV_REQUIRES bt` or `REQUIRES bt` per `idf_cpp_nimble` CMake) when `CONFIG_BT_NIMBLE_ENABLED`. |
| **`esp32s2` (S1)** | `0` / `0` / `0` | None (`bt` component empty) | **Not available.** `esp_bt.h` and all NimBLE headers do **not** exist on include path! | **ZERO BT headers/types may leak.** `idf_cpp_nimble` `CMakeLists.txt` MUST conditionally gate `bt` dependency (`CONFIG_IDF_TARGET_ESP32S2` / `!SOC_BT_SUPPORTED`) and public `.hpp` MUST gate `#include`s behind `#if IDF_TARGET_HAS_BT` / `idf_cpp::caps::kHasBle` + `CONFIG_BT_NIMBLE_ENABLED` so S2 compiles cleanly as stub/concept-gated (`requires idf_cpp::caps::HasBle<>` or compile-time unavailable). |
| **`esp32s3` (S1)** | `1` / `1` / `0` (`SOC_BLE_50_SUPPORTED=1`, `SOC_BLE_DEVICE_PRIVACY_SUPPORTED=1`) | `esp32c3/include/esp_bt.h` via `TARGET_SRC_NAME=esp32c3` (`bt/CMakeLists.txt:7-8`) | **SILENT NO-OP on S3!** `esp32c3/bt.c:1572` only checks `if (mode & ESP_BT_MODE_BLE)`. Passing `ESP_BT_MODE_CLASSIC_BT` (`0x02`) only checks `btdm_controller_status != IDLE` (returning `ESP_ERR_INVALID_STATE` if active) and returns `ESP_OK` without freeing any RAM. Releasing BLE (`ESP_BT_MODE_BLE`) frees ~70 KB permanently until reboot. | Guard Classic BT release behind `if constexpr (idf_cpp::caps::kHasBtClassic)` (or `release_classic_bt_memory()` returning `Status` / no-op `ok()` on BLE-only S3 while calling `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` on S0 `kHasBtClassic`). |

---

## 4. Critical Lifecycle, Teardown, Memory & Consumer Hazards

1. **DEADLOCK HAZARD — Calling `nimble_port_stop()` from INSIDE `nimble_host` task:**
   - `nimble_port_stop()` (`nimble_port.c:379-412`) creates `ble_hs_stop_sem`, calls `ble_hs_stop()`, pends on `ble_hs_stop_sem` (`BLE_NPL_TIME_FOREVER`), posts `ble_hs_ev_stop` to `g_eventq_dflt`, and pends a **second time** (`BLE_NPL_TIME_FOREVER`) until `nimble_port_run()` services `ble_hs_ev_stop`.
   - If called from inside the `nimble_host` task (e.g., from a sync/GAP/GATT callback), `nimble_port_run()` is blocked on the caller's stack and can **never** process `ble_hs_ev_stop` or GAP disconnect events -> **permanent deadlock**.
   - **Required Guard:** `HostSession::stop()` must verify `xTaskGetCurrentTaskHandle() != host_task_handle` (return `Error::invalid_state()` or `Error::not_allowed()` if called from inside `nimble_host`).

2. **TEARDOWN RACE HAZARD — `nimble_port_stop()` vs. `nimble_port_freertos_deinit()` / `nimble_port_deinit()`:**
   - In `nimble_port_run()` (`nimble_port.c:427`), `ble_npl_sem_release(&ble_hs_stop_sem)` fires **before** the host task exits `nimble_port_run()` and executes `nimble_port_freertos_deinit()` (`vTaskDelete(host_task_h)`).
   - Calling `nimble_port_deinit()` immediately upon `nimble_port_stop()` returning (as `protocomm_nimble.c:615,1266-1268` does without an exit semaphore) races with the host task still running `nimble_port_freertos_deinit()` while `g_eventq_dflt` / `ble_npl_ctx` is being torn down!
   - Conversely, `provisioning-client.cpp:86,244,299-303` explicitly uses a dedicated `s_host_exit_sem` signaled after `nimble_port_run()` returns (right before `nimble_port_freertos_deinit()`) with a bounded timeout, **AND** note that `esp_nimble_enable()` (`nimble_port_freertos.c:36-47`) **never checks** the return value of `xTaskCreatePinnedToCore()` and unconditionally returns `ESP_OK`!
   - **Recommended C++26 Design:** `HostSession` should own its own host-task trampoline + dedicated exit semaphore (or FreeRTOS task lifecycle) rather than relying on `nimble_port_freertos_init()`/`deinit()`'s unchecked static `TaskHandle_t host_task_h` (or wrap `nimble_port_freertos_init` with proper exit-sync + non-null task check if using `esp_nimble_enable`, noting `esp_nimble_disable()` deletes `host_task_h` unconditionally if non-null, which would double-delete if called from outside after self-deletion!).

3. **ASYNC `ble_hs_stop()` LIFETIME & CONCURRENCY:**
   - `ble_hs_stop(&listener, fn, arg)` links `listener` into `ble_hs_stop_listeners` (`SLIST_ENTRY`) until `ble_hs_stop_done()` fires. Listener storage **must** outlive the async stop (if `HostSession` stops synchronously via `nimble_port_stop()` or owns an internal listener pinned in `.cpp` / non-movable object, stack-dangling UB is eliminated).
   - `ble_hs_stop()` preempts active GAP procedures and sends HCI disconnect to all connections (`BLE_HOST_STOP_TIMEOUT_MS` = `CONFIG_BT_NIMBLE_HS_STOP_TIMEOUT_MS`, default 2000 ms). Calling `esp_blufi_adv_stop()` concurrently with `nimble_port_stop()` races two GAP stop procedures (`provisioning-client.cpp:240-241`).

4. **MULTI-CYCLE START/STOP HEAP RECLAMATION & GLOBAL STATE HAZARDS:**
   - **Heap Reclamation:** Full multi-cycle heap reclamation requires `CONFIG_BT_NIMBLE_STATIC_TO_DYNAMIC=y` (default `y`). Under it, `esp_nimble_deinit()` -> `ble_hs_deinit()` frees `ble_hs_ctx`, `ble_hs_state_ctx`, `ble_hs_stop_ctx`, `ble_store_config_vars`, `ble_hs_gap_svc_ctx`, `ble_uuid_base`, `ble_hs_id_ctx`, and `ble_buf_free()` -> `os_msys_buf_free()` frees MSYS & transport pools.
   - **Partial-Init Leak Trap in IDF:** If `esp_nimble_init()` fails midway (e.g., `esp_nimble_hci_init()` fails at `nimble_port.c:173`), `npl_freertos_funcs_init()` (`npl_funcs`) and `npl_freertos_mempool_init()` are **not** cleaned up. Also `ble_hs_init()` returns `void` on `ble_hs_ctx` OOM.
   - **`ble_hs_cfg` Dirty-Global Hazard:** `ble_hs_deinit()` does **NOT** reset `ble_hs_cfg`! Callbacks (`sync_cb`, `reset_cb`, `store_*_cb`, `gatts_register_cb`) and `sm_*` flags from Cycle 1 persist into Cycle 2 unless `HostSession` snapshots/resets `ble_hs_cfg` cleanly on every start/stop cycle.
   - **`ble_svc_gap` Multi-Cycle Hazard:** `ble_svc_gap_deinit()` is called inside `ble_hs_deinit()` (`ble_hs.c:1183`), which frees `ble_hs_gap_svc_ctx` (`ble_svc_gap.c:621-625`), wiping any device name/appearance set before teardown. Also `ble_svc_gap_chr_changed_cb_fn` is a static global NOT cleared by `ble_svc_gap_deinit()`!
   - **Classic BT Mem Release on Cycle 2:** Calling `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)` on Cycle 2 on ESP32 returns `ESP_OK` with an `ESP_LOGW` (no-op); calling `esp_bt_mem_release(ESP_BT_MODE_BLE)` or `ESP_BT_MODE_BTDM` makes re-init impossible for the rest of the boot cycle!

5. **`os_mbuf` / `ble_hs_mbuf` OWNERSHIP & LIFETIME HAZARDS:**
   - `os_msys_get*` / `ble_hs_mbuf_from_flat` / `ble_hs_mbuf_att_pkt` return a **raw chained `os_mbuf*`** from the global MSYS pool (`nullptr` on pool exhaustion — **no error code**).
   - **Chain vs. Single Free:** Always free via `os_mbuf_free_chain()` (never `os_mbuf_free()`, which leaks tail mbufs in multi-segment chains!).
   - **Ownership Transfer:** Functions like `ble_hs_tx_data()` and `os_mbuf_concat(first, second)` consume ownership (`second` is linked into `first` and must have its `UniqueMbuf` `.release()`d; `os_mbuf_prepend` / `os_mbuf_pullup` / `os_mbuf_trim_front` may **reallocate or free the entire chain and return a new head pointer or `NULL`** — `UniqueMbuf` must update its owned pointer via `reset(new_ptr)` or `release()`/`adopt()`!).
   - **`OS_MBUF_PKTLEN` Precondition:** `OS_MBUF_PKTLEN(om)` / `ble_hs_mbuf_to_flat(om, ...)` assumes `OS_MBUF_IS_PKTHDR(om)`! Calling `OS_MBUF_PKTLEN` or `ble_hs_mbuf_to_flat` on a non-pkthdr `os_mbuf` reads garbage out of `om_databuf`!

6. **IRAM / ISR / EXECUTION-CONTEXT HAZARDS:**
   - All `HostConfig` callbacks (`sync_cb`, `reset_cb`, `store_status_cb`, `chr_changed_cb`) execute in **task context** (typically `nimble_host` task under `ble_hs_lock()` or unlocked — use `TaskCallback`, **not** `IsrCallback`; note `ble_store_status_fn` asserts `!ble_hs_locked_by_cur_task()`, whereas `ble_store_{read,write,delete}_fn` are called **holding `ble_hs_lock()`**!).
   - `nimble_port_run()` and `nimble_mem_*` are `IRAM_ATTR` when `!CONFIG_BT_NIMBLE_LOW_SPEED_MODE`, but application callbacks invoked by the host are normal Flash task-context functions.
   - `ble_hs_cfg` must have **no virtual dispatch** or exceptions in C trampolines (`ADR-003`).

7. **CONSUMER (`motivating-firmware-project/provisioning-client.cpp`) EXACT REQUIREMENTS:**
   - `ProvisioningClient` requires:
     1. **One-shot Classic BT memory release** on S0 (`esp32`) before controller init/enable (`release_classic_bt_memory()` -> `esp_bt_controller_mem_release(ESP_BT_MODE_CLASSIC_BT)`), clean no-op/gated on S3/S2.
     2. **Controller init/enable & disable/deinit** integrated cleanly in `HostSession` (and/or separable `ControllerSession` if BluFi needs `esp_blufi_gatt_svr_init()` / `esp_blufi_register_callbacks()` **between** `esp_nimble_init()` and `esp_nimble_enable()` — **CRITICAL SEAM**: look at `provisioning-client.cpp:185-226` and `protocomm_nimble.c:624-677`! Both configure `ble_hs_cfg`, register GATT services (`esp_blufi_gatt_svr_init()` / `gatt_svr_init()`), call `ble_svc_gap_device_name_set()`, and call `ble_store_config_init()` **AFTER** `nimble_port_init()`/`esp_nimble_init()` and **BEFORE** starting the host task `esp_nimble_enable()`/`nimble_port_freertos_init()`!).
     3. **`HostSession` two-step or pre-task setup hook:** Because `ble_gatts_start()` runs inside `ble_hs_start()` when the host task starts (`nimble_port_run()` -> `ble_hs_ev_start_stage1` -> `stage2` -> `ble_hs_start()`), GATT services (BluFi `esp_blufi_gatt_svr_init()`, Protocomm) and `ble_svc_gap_device_name_set()` **MUST** execute after `nimble_port_init()` and before starting the host task (or via a `before_start` hook / two-state `TypestateHandle`: `InitializedState` -> `RunningState`!).
     4. **`ble_hs_cfg` wiring:** `reset_cb`, `sync_cb`, `store_status_cb` (`ble_store_util_status_rr`), `sm_io_cap`, `sm_sc`, `sm_bonding`, `sm_mitm`, key distribution (`gatts_register_cb` raw C hook needed by `esp_blufi_gatt_svr_register_cb` — keep optional raw hook or internal seam for Stage 1B BluFi!).
     5. **`ble_store_config_init()`** wired cleanly without manual `extern "C"` declaration, plus `NvsBondStore` / `BondStore` (`ble_store_util_bonded_peers`, `delete_peer`, `clear`, `count`).
     6. **`GapService`:** `ble_svc_gap_device_name_set(zstring_view)` / `device_name()`, `appearance`.
     7. **Multi-cycle `gear_up()` -> `gear_down()` -> `gear_up()`** safe teardown from outside `nimble_host` with deterministic host-task exit synchronization (`s_host_exit_sem` equivalent).

---

## 5. Escalation Check (`ESCALATION_REQUIRED` Items)

1. **`HostSession` Pre-Task Configuration Seam (BluFi / Stage 1B):** `provisioning-client.cpp` and `protocomm_nimble.c` both require registering GATT services (`esp_blufi_gatt_svr_init()`), setting `ble_hs_cfg.gatts_register_cb`, calling `ble_svc_gap_device_name_set()`, and calling `ble_store_config_init()` **between** `nimble_port_init()` and spawning the host task (`nimble_port_freertos_init` / `esp_nimble_enable`). Recommend `HostSession` expose a `TypestateHandle` (`InitializedState` -> `RunningState`) or `create_initialized()` + `start()` so Stage 1B BluFi and user apps can register services/GAP name before `ble_hs_start()` locks the GATT table.
2. **`CONFIG_BT_NIMBLE_GAP_SERVICE` / `CONFIG_BT_NIMBLE_SM_SC` Compile-Time Gating:** `ble_svc_gap_*` symbols are omitted at link time if `CONFIG_BT_NIMBLE_GAP_SERVICE=n` or `CONFIG_BT_NIMBLE_GATT_SERVER=n`, and `ble_store_*` returns `BLE_HS_ENOTSUP` if `CONFIG_BT_NIMBLE_SM_SC=n`. Confirm `GapService` / `NvsBondStore` should gate on `defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && CONFIG_BT_NIMBLE_GAP_SERVICE && defined(CONFIG_BT_NIMBLE_GATT_SERVER) && CONFIG_BT_NIMBLE_GATT_SERVER` (or `requires` concepts).
