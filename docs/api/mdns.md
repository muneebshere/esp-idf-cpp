# `idf_cpp::mdns` — Multicast DNS & DNS-SD (`idf_cpp_mdns`)

> **Status & Verification Tiers (`ADR-008`, `ADR-015` Wave 1B.3):**
> - **Classic `esp32` (`S0`):** `Compile-verified [S1]` via strict `xtensa-esp32-elf-g++ 15.2.0 -std=gnu++26` & `esp-clangd 21.1.3` *(pending Wave 1B.3 Unity mirror & QEMU/HIL execution)*.
> - **`esp32s2` / `esp32s3` (`S1`):** `Compile-verified [S1]` via strict `xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3`.
> - **Registry Dependency:** Component-local `components/idf_cpp_mdns/idf_component.yml` pins `espressif/mdns: "^1.15.1"` (no global manifest pollution in `main/idf_component.yml`).

This guide is **100% self-contained**: it covers the mDNS/DNS-SD mental model, single-daemon ownership and epoch safety, RFC 6763 `NULL` vs. empty `""` TXT record semantics, `ScopedService` lifecycle, continuous `BrowseHandle` vs. one-shot `query_*` and `AsyncQuery`, custom network interfaces, `CONFIG_MDNS_*` Kconfig tuning, S0/S1 target behavior, and idiomatic C++26 recipes without requiring Espressif's C documentation. Individual symbol contracts live in [`mdns.hpp`](../../components/idf_cpp_mdns/include/idf_cpp/mdns/mdns.hpp) and are linked rather than duplicated here.

---

## 1. Component Integration & Header Topology

Require `idf_cpp_mdns` in your component or application `CMakeLists.txt` and include [`idf_cpp/mdns/mdns.hpp`](../../components/idf_cpp_mdns/include/idf_cpp/mdns/mdns.hpp):

```cmake
idf_component_register(
    SRCS "app_main.cpp"
    REQUIRES idf_cpp_mdns
)
```

| Header | Primary Abstractions | Isolation Guarantee |
| :--- | :--- | :--- |
| [`mdns.hpp`](../../components/idf_cpp_mdns/include/idf_cpp/mdns/mdns.hpp) | `ServiceDaemon`, `ScopedService`, `ScopedDelegatedHost`, `TxtItem`, `QueryResult`, `QueryResults`, `BrowseHandle`, `AsyncQuery`, `RecordType`, `QueryTransmission`, `NetifEventAction`, `IpProtocol`, `k*` Kconfig traits | Isolates `mdns.h`, `esp_netif.h`, FreeRTOS, and LwIP headers strictly inside [`mdns.cpp`](../../components/idf_cpp_mdns/src/mdns.cpp); zero C macro leakage into consumer TUs. |

> [!NOTE]
> **`MINIMAL_BUILD` & Console CLI:** `espressif/mdns` enables `CONFIG_MDNS_ENABLE_CONSOLE_CLI=y` by default and fails CMake `reconfigure` under IDF build system v1 (`MINIMAL_BUILD ON`) if `console` is absent from `BUILD_COMPONENTS`. `idf_cpp_mdns` lists `console` in `PRIV_REQUIRES` so `MINIMAL_BUILD ON` consumers build cleanly out of the box, while `--gc-sections` dead-strips `console` whenever `mdns_console_register()` is unused (or set `CONFIG_MDNS_ENABLE_CONSOLE_CLI=n` in `sdkconfig.defaults` to omit `mdns_console.c` entirely).

---

## 2. mDNS / DNS-SD Mental Model

Multicast DNS (RFC 6762) and DNS-Based Service Discovery (RFC 6763) operate on link-local multicast (`224.0.0.251:5353` IPv4, `ff02::fb:5353` IPv6) under the `.local` domain:

1. **Hostnames (`A` / `AAAA`):** `ServiceDaemon::set_hostname("my-device")` advertises `my-device.local` across active interfaces (`STA`, `AP`, `ETH`, or custom `register_netif()`). Hostnames passed to `set_hostname()`, `query_a()`, `query_aaaa()`, and `delegate_hostname_add()` **must NOT include the `.local` suffix**.
2. **Service Discovery (`PTR` -> `SRV` + `TXT` -> `A`/`AAAA`):**
   - `service_type`: underscored service label such as `"_http"`, `"_hap"`, or `"_ota"`.
   - `proto`: underscored transport label (`"_tcp"` or `"_udp"`).
   - `instance_name`: human-readable instance label (optional; defaults to `set_instance_name()`, or falls back to hostname).
   - **Subtypes (RFC 6763 §7.1):** Optional selective enumeration labels advertised via `service_subtype_add()` (`_subtype._sub._service._proto.local`).
3. **Self-Hosted vs. Delegated Hosts:**
   - **Self-hosted services** (`add_service()`, `add_service_scoped()`) resolve to the ESP32's own hostname and interface IPs. Setting `set_hostname()` is mandatory before adding any service.
   - **Delegated hostnames** (`delegate_hostname_add()`, `delegate_hostname_scoped()`) let the ESP32 proxy mDNS answers for another host/IP list (such as a bridged sleepy node) and attach services via `add_service_for_host()` / `add_service_scoped_for_host()`.

---

## 3. Single-Daemon Ownership & Epoch-Guarded RAII Lifetimes

### `ServiceDaemon` & Monotonic Epoch Guard
`espressif/mdns` manages a single global background FreeRTOS task (`"mdns"`), an `esp_timer` periodic transmit timer, a global service semaphore, and a global `s_server` singleton:

- `ServiceDaemon::create()` serializes initialization/teardown via an atomic `s_daemon_busy` guard to enforce at most **one active daemon** (a second concurrent `create()` returns `Error::invalid_state()`), and publishes a non-zero monotonic `uint64_t` `s_active_epoch` only after `mdns_init()` succeeds.
- Moving `ServiceDaemon` transfers ownership without calling `mdns_free()` and keeps the daemon epoch active, so existing `ScopedService`, `ScopedDelegatedHost`, `BrowseHandle`, `AsyncQuery`, and `QueryResults` handles remain valid across `ServiceDaemon` moves.
- `ServiceDaemon::stop()` (and `~ServiceDaemon()`) clears `s_active_epoch` to `0` before calling `mdns_free()`, cleans up internal browse/async/hostname-changed callback slots for that epoch, and then releases `s_daemon_busy`. **Do not call `ServiceDaemon::stop()` or destroy `ServiceDaemon` concurrently while another task is blocked inside `query_*()` or `AsyncQuery::wait_results()`** (`mdns_free()` deletes the internal semaphores that blocking queries await).

### Destruction-Order Safety (Daemon Stopped First)
In raw C `espressif/mdns`:
- `mdns_free()` deletes `s_service_semaphore` (`NULL`).
- Calling `mdns_query_results_free()`, `mdns_service_remove()`, `mdns_browse_delete()`, or `mdns_query_async_delete()` after `mdns_free()` either takes a `NULL` semaphore (`xSemaphoreTake(NULL)` FreeRTOS `configASSERT` panic) or operates on a newly started daemon's state.

`idf_cpp::mdns` eliminates this class of UAF/assert bugs via epoch validation:

| RAII Type | Normal Drop (Daemon Active, Matching Epoch) | Drop After `ServiceDaemon::stop()` / Restart |
| :--- | :--- | :--- |
| **`ScopedService`** | Calls `mdns_service_remove_for_host()` (unless `.release()` was called). | Safe no-op; never touches deleted semaphore or a newer daemon epoch. |
| **`ScopedDelegatedHost`** | Calls `mdns_delegate_hostname_remove()` (unless `.release()` was called). | Safe no-op. |
| **`BrowseHandle`** | Calls `mdns_browse_delete_with_subtype()` and frees its callback slot. | Safe no-op; callback slot was already cleaned up by `ServiceDaemon::stop()`. |
| **`AsyncQuery`** | Awaits completion if still in flight, frees unclaimed results, calls `mdns_query_async_delete()`. | Safe no-op. |
| **`QueryResults`** | Calls `mdns_query_results_free()` if non-empty. | Safe no-op (`mdns_free()` already stopped task; skips `NULL` semaphore take). |

> [!TIP]
> Still destroy child handles (`ScopedService`, `BrowseHandle`, `QueryResults`) before `ServiceDaemon` in normal code so services emit mDNS goodbye packets (`TTL = 0`) cleanly on removal and query memory is reclaimed immediately.

---

## 4. TXT Record Semantics (`NULL` vs. Empty `""` in RFC 6763)

RFC 6763 §6 distinguishes three TXT attribute forms:

| Wire Format | Semantic Meaning | `TxtItem` Representation | C (`mdns.h`) Mapping |
| :--- | :--- | :--- | :--- |
| `key` (no `=`) | Boolean presence flag | `TxtItem{.key = "flag", .value = std::nullopt}` | `value = nullptr`, `value_len = 0` |
| `key=` (with `=`, 0-byte value) | Key present with empty string value | `TxtItem{.key = "path", .value = core::zstring_view{""}}` | `value = ""` (non-null), `value_len = 0` |
| `key=val` | Key with `1..255` byte value | `TxtItem{.key = "ver", .value = "1.2"}` | `value = "1.2"`, `value_len = 3` |

### Upstream `strlen(NULL)` Hazard Mitigated
In `espressif/mdns v1.15.1` (`mdns_responder.c`), `mdns_service_txt_item_set()` and `mdns_service_txt_item_set_for_host()` unconditionally call `strlen(value)` before checking `value == NULL`. Passing `nullptr` directly to those C functions causes a NULL-pointer dereference crash.

`idf_cpp::mdns` routes **all** `add_service*`, `service_txt_set*`, and `service_txt_item_set*` calls through the explicit-length C entry points (`*_with_explicit_txt_item_value_len` / `*_with_explicit_value_len`), guaranteeing:
1. `std::nullopt` passes `(nullptr, 0)` safely without `strlen(NULL)` crashes.
2. `core::zstring_view{""}` passes `("", 0)` to preserve `key=`.
3. Values longer than `kMaxTxtValueLen` (`255` B) or arrays exceeding `kMaxTxtItemCount` (`255`) are rejected cleanly with `Error::invalid_size()` instead of silently truncating `uint8_t`.

On received `QueryResult` entries:
- `find_txt(key)` returns `std::nullopt` if `key` is **absent**, `TxtItem{key, std::nullopt}` if `key` is a **boolean flag**, and `TxtItem{key, zstring_view}` if `key` has a value (including `""`).
- `txt_raw_value_at(index)` returns `std::span<const std::byte>` using `txt_value_len[index]` so binary TXT payloads with embedded `0x00` bytes are read without NUL truncation.

---

## 5. Discovery Modes: One-Shot `query_*`, `AsyncQuery`, and Continuous `BrowseHandle`

| Mode | Blocking Behavior | Return / Delivery | Best For |
| :--- | :--- | :--- | :--- |
| **`query_a()` / `query_aaaa()`** | Blocks up to `timeout` (unicast query, stops on 1st match). | `Result<Ipv4Address>` / `Result<Ipv6Address>`; returns `Error::not_found()` if no host answered. | Resolving a known `<host>.local` IP. |
| **`query_ptr()` / `query_srv()` / `query_txt()` / `query()` / `query_generic()`** | Blocks up to `timeout` (or until `max_results` reached; `0` = unlimited, max `255`). | `Result<QueryResults>`; returns **empty** `QueryResults` (`empty() == true`, `ESP_OK`) if no peers answered. | Periodic/on-demand discovery snapshots. |
| **`query_async_new()` -> `AsyncQuery`** | Returns immediately; optional `NotifyCallback` fires on completion. | Poll or wait via `AsyncQuery::wait_results(timeout)` (`std::nullopt` while pending). | Overlapping discovery with other app startup tasks. |
| **`browse_new()` / `browse_new_with_subtype()` -> `BrowseHandle`** | Non-blocking continuous daemon subscription (`CONFIG_MDNS_ENABLE_BROWSE=y`). | Invokes `BrowseHandle::Callback` for cached matches immediately, then on every LAN add/update/TTL-expiry/goodbye (`ttl() == 0`). | Live UI/peer tables, controller-to-node discovery. |

### Critical `BrowseHandle` & `QueryResult` Rules
1. **Temporary Callback View:** The `const QueryResult &` passed to `BrowseHandle::Callback` projects a temporary cache record freed immediately after the callback returns. Copy any needed strings (`hostname()`, `instance_name()`, `txt_at()`) or `IpAddress` values before returning.
2. **No Re-Entrant mDNS Calls in Callbacks:** `BrowseHandle::Callback` and `HostnameChangedCallback` execute on the internal `"mdns"` FreeRTOS task while holding `MDNS_SERVICE_LOCK()`. **Never** call `ServiceDaemon`, `ScopedService`, or `BrowseHandle::stop()`/`reset()` from inside these callbacks (deadlock). Defer follow-up actions to your application task via a queue or `idf_cpp::event`.
3. **Unique `(service_type, proto, subtype)` per Active Browse:** `espressif/mdns` allows at most one active browse per `(service_type, proto, subtype)` tuple (case-insensitive). Duplicate registrations fail with `Error::invalid_state()` / `Error::fail()`.
4. **`"_sub"` Subtype Caveat (v1.15.1):** Per upstream `mdns.h`, passing `"_sub"` literally as the `subtype` argument is not supported by the upstream name parser. Pass only the subtype label itself (e.g., `"_printer"`, not `"_printer._sub"`).
5. **Upstream `max_results` Cap:** C `search_init()` stores `max_results` as `uint8_t`, where `0` means unlimited. `idf_cpp::mdns` rejects `max_results > 255` with `Error::invalid_arg()` rather than silently wrapping `256` to `0`.

---

## 6. Custom Network Interfaces (`register_netif`, `netif_action`)

By default, `espressif/mdns` automatically manages predefined Wi-Fi STA (`CONFIG_MDNS_PREDEF_NETIF_STA`), Wi-Fi AP (`CONFIG_MDNS_PREDEF_NETIF_AP`), and Ethernet (`CONFIG_MDNS_PREDEF_NETIF_ETH`) interfaces via `esp_event` handlers. For custom `esp_netif_t*` instances (e.g., PPP, USB-NCM, or QEMU `open_eth` created manually):

1. Call `daemon.register_netif(netif_ptr)` (requires `CONFIG_MDNS_MAX_INTERFACES` headroom).
2. Enable IPv4/IPv6 when IP is acquired via `daemon.netif_action(netif_ptr, NetifEventAction::EnableIp4 | NetifEventAction::AnnounceIp4)`.
3. Disable on disconnect via `daemon.netif_action(netif_ptr, NetifEventAction::DisableIp4)` and `daemon.unregister_netif(netif_ptr)` before destroying the `esp_netif_t`.

---

## 7. Complete `sdkconfig` (`CONFIG_MDNS_*`) Reference

| Option | Default | Effect on `idf_cpp::mdns` & Resource Budget |
| :--- | :---: | :--- |
| `CONFIG_MDNS_MAX_INTERFACES` | `3` | `kMaxInterfaces` (`1..9`); static slots for predefined + custom `esp_netif` interfaces. |
| `CONFIG_MDNS_MAX_SERVICES` | `10` | `kMaxServices`; max concurrent registered services (`Error::no_mem()` when exceeded). |
| `CONFIG_MDNS_TASK_PRIORITY` | `1` | Priority (`1..255`) of the `"mdns"` FreeRTOS task (must stay `<= ESP_TASKD_EVENT_PRIO`). |
| `CONFIG_MDNS_ACTION_QUEUE_LEN` | `16` | Pending action queue depth (`8..64`). |
| `CONFIG_MDNS_TASK_STACK_SIZE` | `4096` | Stack bytes for `"mdns"` task (increase if heavy `BrowseHandle::Callback` logic runs inline). |
| `CONFIG_MDNS_TASK_AFFINITY` | `CPU0` | Core pinning (`No affinity`, `CPU0`, `CPU1` on dual-core). |
| `CONFIG_MDNS_TASK_CREATE_FROM_SPIRAM` | `n` | Places `"mdns"` task stack in SPIRAM (`SPIRAM_USE_CAPS_ALLOC \|\| SPIRAM_USE_MALLOC`). |
| `CONFIG_MDNS_MEMORY_ALLOC_SPIRAM` | `n` | Allocates internal mDNS buffers/cache from SPIRAM instead of internal DRAM. |
| `CONFIG_MDNS_MEMORY_CUSTOM_IMPL` | `n` | Enables custom `mdns_mem_*` allocator hooks. |
| `CONFIG_MDNS_SERVICE_ADD_TIMEOUT_MS` | `2000` | `kServiceAddTimeout` (`10..30000` ms). |
| `CONFIG_MDNS_TIMER_PERIOD_MS` | `100` | `esp_timer` polling/TX interval (`10..10000` ms). |
| `CONFIG_MDNS_NETWORKING_SOCKET` | `n` | Uses BSD multicast UDP sockets instead of LwIP raw PCB networking (`+N` sockets). |
| `CONFIG_MDNS_SKIP_SUPPRESSING_OWN_QUERIES` | `n` | Disables self-packet suppression (useful when responder & querier share an IP in local loopback tests). |
| `CONFIG_MDNS_ENABLE_DEBUG_PRINTS` | `n` | Dumps TX/RX mDNS packets (optionally via `ESP_LOG` with `CONFIG_MDNS_DEBUG_BUFFER_SIZE`). |
| `CONFIG_MDNS_ENABLE_CONSOLE_CLI` | `y` | `kConsoleCliEnabled`; builds `mdns_console.c`. Set `n` in minimal builds if CLI commands are unwanted. |
| `CONFIG_MDNS_ENABLE_BROWSE` | `y` | `kBrowseEnabled`; enables `browse_new*` + cache (`n` saves ~3–4 KB Flash, `browse_new*` returns `Error::not_supported()`). |
| `CONFIG_MDNS_RESPOND_REVERSE_QUERIES` | `n` | `kReverseQueriesEnabled`; responds to `.in-addr.arpa` / `.ip6.arpa` PTR queries (`kNameMaxLen` becomes `68` when IPv6 + reverse queries are both enabled). |
| `CONFIG_MDNS_MULTIPLE_INSTANCE` | `y` | `kMultipleInstanceEnabled`; permits multiple instances under the same `_service._proto`. |
| `CONFIG_MDNS_PREDEF_NETIF_STA` / `AP` / `ETH` | `y` / `y` / `y` | Auto-attaches mDNS to default Wi-Fi STA, Wi-Fi AP, and Ethernet interfaces (`ETH` gated on `CONFIG_ETH_ENABLED`). |

---

## 8. Multi-SoC Matrix (`esp32` / `esp32s2` / `esp32s3`)

| Feature / Property | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Verification Status (`ADR-008`)** | `Compile-verified [S1]` | `Compile-verified [S1]` | `Compile-verified [S1]` | Pending Wave 1B.3 Unity mirror & QEMU/HIL |
| **`ServiceDaemon` & `ScopedService`** | Full | Full | Full | Identical `espressif/mdns ^1.15.1` implementation |
| **`query_a` / `query_aaaa`** | Full | Full | Full | `query_a` gated on `CONFIG_LWIP_IPV4`; `query_aaaa` gated on `CONFIG_LWIP_IPV6` (`Error::not_supported()` when disabled) |
| **`BrowseHandle` (incl. Subtypes)** | Full | Full | Full | Gated on `CONFIG_MDNS_ENABLE_BROWSE` (`Error::not_supported()` when disabled) |
| **Predefined Netifs (`STA`/`AP`/`ETH`)** | Full | Full | Full | Works over Wi-Fi, Ethernet, or QEMU `open_eth` |

---

## 9. Idiomatic C++26 Recipes

### Advertising a Service with `ScopedService` & `NULL` vs. Empty TXT Flags
```cpp
#include <array>
#include "idf_cpp/mdns/mdns.hpp"

idf_cpp::Status start_mdns_advertiser(idf_cpp::mdns::ServiceDaemon &daemon) noexcept {
    IDF_CPP_RETURN_IF_ERROR(daemon.set_hostname("esp-node-01"));
    IDF_CPP_RETURN_IF_ERROR(daemon.set_instance_name("Living Room Sensor"));

    const std::array<idf_cpp::mdns::TxtItem, 3> txt{{
        {.key = "board", .value = "esp32"},
        {.key = "path", .value = idf_cpp::core::zstring_view{""}}, // "path=" (empty string)
        {.key = "tls", .value = std::nullopt},                 // "tls"   (NULL boolean flag)
    }};

    auto svc = daemon.add_service_scoped(std::nullopt, "_http", "_tcp", 80U, txt);
    if (!svc) {
        return std::unexpected(svc.error());
    }

    IDF_CPP_RETURN_IF_ERROR(svc->add_subtype("_sensor"));
    // Keep `svc` alive in application state; destructor calls mdns_service_remove_for_host().
    svc->release();
    return {};
}
```

### One-Shot PTR Discovery & `IpAddress` Inspection
```cpp
#include <chrono>
#include "idf_cpp/core/log.hpp"
#include "idf_cpp/mdns/mdns.hpp"

idf_cpp::Status discover_ota_servers(const idf_cpp::mdns::ServiceDaemon &daemon) noexcept {
    using namespace std::chrono_literals;
    auto res = daemon.query_ptr("_http", "_tcp", 1500ms, 8U);
    if (!res) {
        return std::unexpected(res.error());
    }

    for (const idf_cpp::mdns::QueryResult entry : *res) {
        const auto host = entry.hostname();
        const auto v4 = entry.first_ipv4();
        const auto tls_flag = entry.find_txt("tls");
        const bool has_tls = tls_flag.has_value(); // true even when tls_flag->value == std::nullopt

        if (host.has_value() && v4.has_value()) {
            const auto ip_str = v4->to_fixed_string();
            idf_cpp::log::info("MDNS", "Found %s (%s:%u, tls=%d)",
                           host->c_str(), ip_str.c_str(), entry.port(), static_cast<int>(has_tls));
        }
    }
    return {};
}
```

### Continuous Browsing (`BrowseHandle`) with Safe Deferred Handling
```cpp
#include "idf_cpp/core/log.hpp"
#include "idf_cpp/mdns/mdns.hpp"

idf_cpp::Result<idf_cpp::mdns::BrowseHandle> watch_nodes(idf_cpp::mdns::ServiceDaemon &daemon) noexcept {
    return daemon.browse_new("_http", "_tcp", [](const idf_cpp::mdns::QueryResult &r) {
        // Temporary view: extract needed values immediately; never call ServiceDaemon here.
        const auto inst = r.instance_name();
        const auto ip = r.first_ipv4();
        if (r.ttl() == 0U) {
            idf_cpp::log::info("MDNS", "Peer goodbye: %s", inst.has_value() ? inst->c_str() : "<unknown>");
        } else if (inst.has_value() && ip.has_value()) {
            idf_cpp::log::info("MDNS", "Peer %s at %s:%u",
                           inst->c_str(), ip->to_fixed_string().c_str(), r.port());
        }
    });
}
```
