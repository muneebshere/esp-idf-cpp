# 01 — Origin, Motivations & Core Goals

> **Part of the [`esp-idf-cpp` Planning & Research Archive](../../DECISIONS.md).**
> Captures the problem statement, practical origins in `motivating-firmware-project`, gaps in existing C++ support, and core engineering philosophy.

---

## 1. Problem Statement & Core Question

ESP-IDF v6.1 ships with C++26 enabled by default (`-std=gnu++26` under GCC 15.2.0), yet its programming surface remains a massive C99 API built around:
- raw `esp_err_t` return codes that callers can silently ignore,
- opaque `*_handle_t` pointers requiring matched manual `create`/`delete` or `new`/`del` teardown,
- complex multi-step FSM lifecycles (`new → enable → start → stop → disable → del`) enforced only at runtime,
- `void*` event payloads (`esp_event_base_t` + `int32_t`), `void*` user-data callbacks, and manual `BaseType_t* high_task_woken` ISR parameters,
- C99 designated initializer macros (`*_DEFAULT_CONFIG()`) that fail or silently misorder in strict C++26,
- unguarded DMA buffer lifetimes, cache alignment hazards, and Flash-vtable crashes during Flash-cache-disabled ISRs.

The foundational question driving `esp-idf-cpp` is:

> **What C++26 abstractions can wrap the entire exposed ESP-IDF v6.1 API surface and its primitives in paradigmatically sound, zero-overhead, memory-safe ways—making modern C++ a true first-class language for ESP-IDF?**

---

## 2. Origin in `motivating-firmware-project`

This project spun directly out of hands-on firmware engineering in `${MOTIVATING_PROJECT_PATH}`, where production C++26 components repeatedly encountered the friction of building safe modern C++ over raw ESP-IDF C APIs:

| Origin Component / File | Real-World Pain Point Encountered | How It Informed `esp-idf-cpp` |
| :--- | :--- | :--- |
| **`NvsStore`** (`components/nvs-cplusplus`) | Manually wrapped `nvs_handle_t` RAII, `nvs_get_*`/`nvs_set_*`, blob handling, and namespace iteration from scratch. | Showed the exact ergonomics win of strongly typed C++26 storage wrappers (`std::expected`, span blobs, zero-allocation keys). |
| **`ProvisioningSecurity`** (`components/wifi-connection-manager`) | Had to hand-write a 35-line move constructor/assignment operator and `destroy_key_and_zeroize()` to destroy `psa_key_id_t` (`PSA_KEY_ID_NULL`) and zeroize 5 secret buffers (`self_public_key_`, `share_key_`, `psk_`, `iv_`, `dh_param_`) via `mbedtls_platform_zeroize()`. | Directly motivated Option 1 Layer C boundary primitives (`idf_cpp::sec::PsaKeyHandle`, `ZeroizedArray<T,N>`, `ZeroizedVector<T>`) reducing classes like `ProvisioningSecurity` to **Rule-of-Zero**. |
| **`ProvisioningClient`** (`components/wifi-connection-manager`) | Dynamic BLE gear-up/gear-down required wiring `esp_bt_controller_*`, `nimble_port_init()`, `ble_hs_cfg`, `nimble_port_freertos_init()`, and two dedicated static binary semaphores (`s_disconnect_sem`, `s_host_exit_sem`) to prevent NimBLE teardown from racing `WifiController` task notifications. | Proved why wrapping only `esp_*` first-party APIs (Option 3) leaves real applications exposed; ESP-IDF's third-party porting boundaries (NimBLE `HostSession`) must be first-class RAII abstractions. |
| **`WifiOrchestrator` & `WifiController`** | Manual `esp_event_handler_instance_t` callback trampolines, `esp_netif_t*` lifecycle, `wifi_ap_record_t` scans, WPA3 SAE toggling, and static/DHCP `apply_ip_config()`. | Motivated typed `EventTag<Base, Id, Payload>` subscriptions, `IpAddress` types, and RAII Netif/Wi-Fi state abstractions. |
| **Confirmed Middle Way 1 Migration** (`docs/architecture-notes.md`, 2026-11-20) | Retiring BluFi in favor of unmodified `espressif/network_provisioning` (v1.4.0+) decoupled protobuf endpoint handlers (`network_prov_config_data_handler`, `network_prov_scan_handler`, `"prov-ctrl"`) registered directly on `protocomm` (`protocomm_ble` + `protocomm_httpd` SoftAP). | Guided the decision to include an ESP Component Registry seam annex and `constexpr protocomm_ble` `nu_lookup` builder while keeping raw NimBLE GATT table DSL deferred (`protocomm_ble.h` builds the GATT table internally). |
| **`esp32-menu` & `ansi-terminal`** | Zero-RAM flash-resident `constexpr` strings and `-fno-exceptions -fno-rtti` `<charconv>` numeric parsing on classic ESP32 (`ESP32-D0WD-V3`, 4 MB flash). | Established the hard binary/IRAM/RAM discipline and classic-ESP32 (`CONFIG_HEAP_PLACE_FUNCTION_INTO_FLASH=y`) baseline carried into `AGENTS.md`. |

---

## 3. Why Not Just `espressif/esp-idf-cxx` or Handwritten Ad-Hoc Wrappers?

1. **Narrow Coverage of `espressif/esp-idf-cxx`:** While referenced in `docs/en/api-guides/cplusplus.rst`, Espressif's optional `esp-idf-cxx` component covers only a small subset of legacy ESP-IDF APIs, predates C++26 (`std::expected`), and does not span the full v6.1 driver, storage, networking, security, or cross-chip capability surface.
2. **Risk of Blind Spots in Documentation-Only Reviews:** Early inspection revealed that ESP-IDF's own Doxygen configuration omits **216 non-HAL, non-private public headers** under `components/*/include`—proving that an ad-hoc or doc-only review inevitably misses substantial API surface.
3. **Standalone Multi-Component Architecture (ADR-001):** Spinning this work out into its own standalone repository at `${WORKSPACE_ROOT}\` structured as modular `components/idf_cpp_<domain>/` packages + an umbrella `components/idf_cpp/` keeps `motivating-firmware-project` clean while producing a reusable, MIT-licensed library that `motivating-firmware-project` (and any other ESP-IDF v6.1 project) can consume selectively.

---

## 4. Non-Negotiable Quality & Audit Principles

From inception, three strict quality invariants govern the project:
1. **100% Deterministic Accounting:** Every public header and component in ESP-IDF v6.1 must be explicitly accounted for—either assigned to a chunk or explicitly excluded with documented rationale (`Assigned + Excluded == Total_Public_Headers`).
2. **Independent Context Audit at Every Stage:** Every charter, chunk design, seam contract, and mirrored test suite must be audited by independent agents running in fresh, uncontaminated contexts that read raw ESP-IDF headers/tests before inspecting draft artifacts.
3. **Truthful Verification Labels:** Hardware-in-the-loop (HIL) testing is currently available only on classic `esp32` (`S0`). The library covers `S1` (`esp32`, `esp32s2`, `esp32s3`) cleanly at compile time, while strictly distinguishing `HIL-verified [S0]`, `Compile-verified [S1]`, and `QEMU-verified` evidence.
