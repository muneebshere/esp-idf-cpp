# `idf_cpp_prov` (`namespace idf_cpp::prov`) — Tier-1 Blind C++26 Safety & Architecture Design (Analyst 2)

- **Role:** Leg-2 Architect & Implementer (`ADR-004`, `ADR-007`, `ADR-008`, `ADR-010`, `ADR-015`)
- **Target Component:** `components/idf_cpp_prov/` (`idf_cpp_prov`)
- **Primary Reference Inputs:** `docs/fast_track/inputs/prov_leg2_surface.json`, `docs/phase0/03_C13_REGISTRY_SEAM_ANNEX.md`, `docs/phase0/04_LAYER_C_PER_HEADER_AUDIT.md`, `docs/phase1/01_CPP_CORE_CHARTER.md`, `components/idf_cpp_http/include/idf_cpp/http/server.hpp`, `components/idf_cpp_event/include/idf_cpp/event/event.hpp`, ESP-IDF v6.1 `protocomm` & `protobuf-c` headers/sources, `managed_components/espressif__network_provisioning` (`v1.4.0`)
- **Clean-Room Attestation:** Authored strictly without reading `docs/fast_track/audits/prov_completeness.md`, any ESP-IDF `test_apps/`, or any Leg-1 test ledger JSON files.
- **Verification Scope (`ADR-008`):** Designed for cumulative Level S1 (`esp32` [HIL-verified target], `esp32s2` [Compile-verified target, `SOC_BT_SUPPORTED == 0`], `esp32s3` [Compile-verified target]); `QEMU-verified` for pure `ProtocommDirect` / `Srp6aContext` / `UniqueProtobufMessage` / `prov-ctrl` codec logic where hardware peripherals are not required.

---

## 1. Executive Architecture & Safety Rationale

`idf_cpp_prov` replaces ESP-IDF's raw C `protocomm` pointer/lifetime/state-machine footguns and `network_provisioning` manager coupling with a zero-exception, zero-RTTI, coroutine-free Layer-1 C++26 wrapper library centered on **five structural invariants**:

1. **Zero `network_prov_mgr_*` Coupling ("Middle Way 1"):** Uses only `espressif/network_provisioning`'s decoupled endpoint handlers (`network_prov_config_data_handler`, `network_prov_scan_handler`), custom JSON generation for `"proto-ver"`, and a **self-contained protobuf-c wire codec** (`idf_prov_ctrl__*` internal symbols) matching `proto/network_ctrl.proto` for `"prov-ctrl"` (`0xFF4F`). `espressif/network_provisioning` remains 100% unmodified and `PRIV_INCLUDE_DIRS` (`src/`, `proto-c/`) is never exposed or included; `0` `network_prov_mgr_*` symbols enter the linked ELF.
2. **Heap-Pinned Typestate Session (`ProtocommSession<State>`):** Distinguishes `ProtocommIdle` (raw handle owned, transport unstarted), `ProtocommStarted` (transport active; `add_endpoint`/`set_security`/`set_version` allowed), and `ProtocommDirect` (transport-free loopback testing mode). Makes pre-transport HTTPD/Console registration unrepresentable at compile time and enforces safe teardown order (`remove_endpoint` all -> `unset_security` -> `unset_version` -> `transport_stop` -> `protocomm_delete`) so borrowed `idf_cpp::http::HttpServerView` instances never retain stale `/prov-*` URI handlers.
3. **Move-Safe Pinned Ownership of All Borrowed C Pointers:** `protocomm.c` stores raw `ep_name` pointers without `strdup`, shallow-copies `protocomm_security{1,2}_params_t`, and `protocomm_httpd.c` casts `pc->priv` as `httpd_handle_t*`. Moving all endpoint name strings, security buffers (PoP / SRP salt & verifier), version strings, callback control blocks, and `ext_httpd_storage_` inside a heap-pinned `ProtocommImpl` makes `ProtocommStarted` / `ProtocommDirect` 100% move-safe across function returns without dangling C pointers.
4. **Finite-State Guarding Against `esp_srp.c` Leaks & `protocomm` UB:** `Srp6aContext` enforces single-call transitions (`Initialized` -> `CredentialsLoaded` -> `ServerPubkeyReady` -> `SessionKeyReady` -> `Verified`) preventing `esp_srp.c` double-call heap leaks on `bytes_s`, `bytes_B`, `bytes_A`, and `session_key`. `ProtocommSession` guards `protocomm_get_sec_version()` against `pc->sec == NULL` dereference and owns `protobuf-c` unpacked trees via `UniqueProtobufMessage<MsgT>`.
5. **Clean Target & Kconfig Gating (Including BT-less `esp32s2`):** No raw `protocomm*.h`, `esp_srp.h`, `protobuf-c.h`, `network_provisioning/*.h`, or NimBLE/Bluedroid headers leak into public `.hpp` files (except explicit user opt-in to `UniqueProtobufMessage<CustomMsg>` where the caller includes their own `.pb-c.h`). `BleTransport` compiles cleanly on `esp32s2` (`SOC_BT_SUPPORTED == 0`) and disabled-BT configs via `kBleSupported` constraints and runtime `Error::not_supported()`.

---

## 2. Manifest, CMake Build, Anti-Shadowing & Target/Kconfig Gating

### 2.1 `components/idf_cpp_prov/idf_component.yml`

```yaml
dependencies:
  espressif/network_provisioning: "^1.4.0"
```

### 2.2 `components/idf_cpp_prov/CMakeLists.txt`

```cmake
set(PROV_SRCS
    "src/prov_protobuf.cpp"
    "src/prov_srp.cpp"
    "src/prov_protocomm.cpp"
    "src/prov_ble.cpp"
    "src/prov_httpd.cpp"
    "src/prov_console.cpp"
    "src/prov_middle_way.cpp"
    "src/prov_ctrl_codec.cpp"
)

idf_component_register(
    SRCS ${PROV_SRCS}
    INCLUDE_DIRS "include"
    REQUIRES
        idf_cpp_core
        idf_cpp_event
        idf_cpp_http
        esp_event
    PRIV_REQUIRES
        protocomm
        protobuf-c
        espressif__network_provisioning
        esp_http_server
        soc
)

# Re-assert strict warnings after ESP-IDF's global -Wno-* relaxations (Charter §1.3 / ADR-013).
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wall
    -Wextra
    -Wunused-parameter
    -Wsign-compare
    -Wenum-conversion
    -Werror
)
```

#### Build & Header Isolation Rationale
- **Target Gating (`esp32s2` / `SOC_BT_SUPPORTED == 0`):** `src/prov_ble.cpp` does **not** `#include "protocomm_ble.h"` unless `#if IDF_CPP_PROV_BLE_NATIVE_ENABLED` (`SOC_BT_SUPPORTED && CONFIG_BT_ENABLED && (CONFIG_BT_NIMBLE_ENABLED || CONFIG_BT_BLUEDROID_ENABLED)`). On `esp32s2`, or when BT is disabled in `sdkconfig`, zero BT/NimBLE/Bluedroid headers are touched and BLE entry points return `Error::not_supported()`. No CMake `if(NOT IDF_TARGET STREQUAL "esp32s2")` hack is required for `PRIV_REQUIRES` because `bt` is managed internally by `protocomm` and `idf_cpp_prov` never directly includes BT stack headers.
- **Umbrella Component Registration:** `components/idf_cpp/CMakeLists.txt` adds `idf_cpp_prov` to `REQUIRES`, and `components/idf_cpp/include/idf_cpp/idf_cpp.hpp` adds `#include "idf_cpp/prov/prov.hpp" // IWYU pragma: export`.
- **Zero Consumer Header Pollution:** `protocomm`, `protobuf-c`, `espressif__network_provisioning`, and `esp_http_server` remain strictly in `PRIV_REQUIRES`. Downstream consumers only pull `idf_cpp/core/*`, `idf_cpp/event/*`, `idf_cpp/http/*`, and `"sdkconfig.h"`.
- **ELF Dead-Strip Boundary:** Because `src/prov_middle_way.cpp` only references `network_prov_config_data_handler` (`network_config.o`) and `network_prov_scan_handler` (`network_scan.o`), and `src/prov_ctrl_codec.cpp` uses `idf_prov_ctrl__*` symbols instead of `espressif__network_provisioning`'s private `network_ctrl.pb-c.c` / `manager.c`, the linker dead-strips `manager.c` completely (`0` `network_prov_mgr_*` symbols).

### 2.3 Public Header: `include/idf_cpp/prov/config.hpp`

```cpp
#pragma once

/**
 * @file config.hpp
 * @brief Compile-time Kconfig and SoC capability gates for idf_cpp::prov (ADR-008).
 *
 * Exposes uniform S0/S1 (esp32, esp32s2, esp32s3) feature probes without leaking
 * protocomm, BT stack, protobuf-c, or network_provisioning C headers.
 */

#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::prov {

/// True when the active SoC supports BLE and NimBLE or Bluedroid is enabled.
IDF_CPP_EXPORT inline constexpr bool kBleSupported =
#if defined(CONFIG_SOC_BT_SUPPORTED) && (CONFIG_SOC_BT_SUPPORTED) && \
    defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    ((defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)) || \
     (defined(CONFIG_BT_BLUEDROID_ENABLED) && (CONFIG_BT_BLUEDROID_ENABLED)))
    idf_cpp::soc::caps::kHasBle;
#else
    false;
#endif

/// True when NimBLE is the active BLE host under protocomm_ble.
IDF_CPP_EXPORT inline constexpr bool kBleUsesNimble =
#if defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
    kBleSupported;
#else
    false;
#endif

/// Security version 0 (unencrypted) compiled into protocomm.
IDF_CPP_EXPORT inline constexpr bool kSupportsSec0 =
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0)
    true;
#else
    false;
#endif

/// Security version 1 (Curve25519 + AES-CTR + optional PoP) compiled into protocomm.
IDF_CPP_EXPORT inline constexpr bool kSupportsSec1 =
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    true;
#else
    false;
#endif

/// Security version 2 (SRP6a + AES-GCM) compiled into protocomm.
IDF_CPP_EXPORT inline constexpr bool kSupportsSec2 =
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    true;
#else
    false;
#endif

/// Security patch version reported in protocomm_get_sec_version / proto-ver.
IDF_CPP_EXPORT inline constexpr uint8_t kSecPatchVersion =
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_PATCH_VERSION)
    static_cast<uint8_t>(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_PATCH_VERSION);
#else
    0U;
#endif

/// True when protocomm BLE clears disconnect state even on keep_ble_on stop.
IDF_CPP_EXPORT inline constexpr bool kBleDisconnectAfterStop =
#if defined(CONFIG_ESP_PROTOCOMM_DISCONNECT_AFTER_BLE_STOP) && \
    (CONFIG_ESP_PROTOCOMM_DISCONNECT_AFTER_BLE_STOP)
    true;
#else
    false;
#endif

/// True when Wi-Fi provisioning handlers in network_provisioning are enabled.
IDF_CPP_EXPORT inline constexpr bool kWifiProvSupported =
#if defined(CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI) && (CONFIG_NETWORK_PROV_NETWORK_TYPE_WIFI)
    idf_cpp::soc::caps::kHasWifi;
#else
    false;
#endif

/// True when Thread provisioning handlers in network_provisioning are enabled.
IDF_CPP_EXPORT inline constexpr bool kThreadProvSupported =
#if defined(CONFIG_NETWORK_PROV_NETWORK_TYPE_THREAD) && (CONFIG_NETWORK_PROV_NETWORK_TYPE_THREAD)
    true;
#else
    false;
#endif

/// Maximum scan results permitted per prov-scan query by network_provisioning.
IDF_CPP_EXPORT inline constexpr uint16_t kScanMaxEntries =
#if defined(CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES)
    static_cast<uint16_t>(CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES);
#else
    16U;
#endif

} // namespace idf_cpp::prov
```

---

## 3. RAII Protobuf-C Wrapper (`include/idf_cpp/prov/protobuf.hpp`)

### 3.1 Design & Safety Invariants
- **Header Isolation:** `protobuf.hpp` avoids `#include <protobuf-c/protobuf-c.h>` completely by passing an opaque `ProtobufDescriptorRef { const void *raw{nullptr}; }` and type-erased `void *` base pointers into out-of-line C++ helpers (`detail::pb_unpack`, `detail::pb_packed_size`, `detail::pb_pack`, `detail::pb_free_unpacked`) compiled inside `src/prov_protobuf.cpp`. Consumers who include `<foo.pb-c.h>` can specialize `ProtobufMessageTraits<Foo>` cleanly while consumers who do not include protobuf headers incur zero macro/symbol pollution.
- **Standard-Layout Pointer Interconvertibility:** `ProtobufMessage<MsgT>` enforces `std::is_standard_layout_v<MsgT>` plus `offsetof(MsgT, base) == 0` (checked in concept/static_assert) and `ProtobufMessageTraits<MsgT>::descriptor()` returning a non-null `ProtobufDescriptorRef`. In C++, a standard-layout struct pointer is pointer-interconvertible with its first non-static data member (`ProtobufCMessage base`), making `pb_free_unpacked` and `pb_pack` strictly UB-free under `-std=gnu++26`.
- **RAII Ownership (`UniqueProtobufMessage<MsgT>`):** Move-only (`= delete` copy), destructor unconditionally invokes `protobuf_c_message_free_unpacked(&ptr_->base, nullptr)` when non-null, forbids unsafe `.value()` / exceptions, and exposes span-safe `unpack(std::span<const std::byte>)`, `packed_size(const MsgT &)`, `pack_into(const MsgT &, std::span<std::byte>)`, and `pack(const MsgT &)` (returning `malloc`-backed `ProtocommBuffer` with `Error::no_mem()` on OOM).

### 3.2 `.hpp` Contract Specification (`include/idf_cpp/prov/protobuf.hpp`)

```cpp
#pragma once

/**
 * @file protobuf.hpp
 * @brief Move-only RAII ownership, malloc-backed response buffer, and span-safe protobuf-c helpers.
 *
 * Guarantees deterministic protobuf_c_message_free_unpacked() cleanup on all
 * exit paths without pulling <protobuf-c/protobuf-c.h> into non-protobuf consumers.
 */

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov {

/**
 * @brief Move-only RAII buffer owning a `malloc`-allocated payload (zero OOM `abort()`).
 *
 * Compatible with `protocomm` transports (which `free(*outbuf)`), `handle_request()` callers,
 * and `protobuf_pack()` outputs without pulling std::vector bad-alloc abort paths.
 */
IDF_CPP_EXPORT class [[nodiscard]] ProtocommBuffer {
public:
    ProtocommBuffer() noexcept = default;
    ProtocommBuffer(std::byte *ptr, std::size_t size) noexcept : ptr_{ptr}, size_{size} {}

    ProtocommBuffer(const ProtocommBuffer &) = delete;
    ProtocommBuffer &operator=(const ProtocommBuffer &) = delete;
    ProtocommBuffer(ProtocommBuffer &&other) noexcept
        : ptr_{std::exchange(other.ptr_, nullptr)}, size_{std::exchange(other.size_, 0U)} {}
    ProtocommBuffer &operator=(ProtocommBuffer &&other) noexcept;
    ~ProtocommBuffer() noexcept;

    [[nodiscard]] static core::Result<ProtocommBuffer> allocate(std::size_t size) noexcept;

    [[nodiscard]] static core::Result<ProtocommBuffer>
    copy_from(std::span<const std::byte> bytes) noexcept;

    [[nodiscard]] static core::Result<ProtocommBuffer>
    copy_text(std::string_view text) noexcept;

    [[nodiscard]] std::span<const std::byte> bytes() const noexcept {
        return {ptr_, size_};
    }

    [[nodiscard]] std::span<std::byte> mutable_bytes() noexcept {
        return {ptr_, size_};
    }

    [[nodiscard]] std::string_view as_text() const noexcept {
        return {reinterpret_cast<const char *>(ptr_), size_};
    }

    [[nodiscard]] bool empty() const noexcept { return size_ == 0U; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }

    /// Releases raw `malloc` ownership to C `*outbuf` / `*outlen` (`ptrdiff_t`/`ssize_t` in `.cpp`).
    [[nodiscard]] std::byte *release(std::size_t *out_size = nullptr) noexcept;

private:
    std::byte *ptr_{nullptr};
    std::size_t size_{0U};
};

/// Opaque handle to a `const ProtobufCMessageDescriptor *` without exposing protobuf-c.h.
IDF_CPP_EXPORT struct ProtobufDescriptorRef {
    const void *raw{nullptr};

    [[nodiscard]] constexpr bool is_valid() const noexcept { return raw != nullptr; }
};

/// Customization point binding a generated `protoc-c` struct `MsgT` to its descriptor.
IDF_CPP_EXPORT template <typename MsgT>
struct ProtobufMessageTraits;

/**
 * @brief Concept satisfied by standard-layout `protoc-c` structs with a valid descriptor trait.
 *
 * `MsgT::base` must be the initial `ProtobufCMessage` member (offset 0) so base-pointer
 * conversions remain strictly pointer-interconvertible in C++26.
 */
IDF_CPP_EXPORT template <typename MsgT>
concept ProtobufMessage =
    std::is_standard_layout_v<MsgT> &&
    requires(MsgT *m, const MsgT *cm) {
        { ProtobufMessageTraits<MsgT>::descriptor() } noexcept -> std::same_as<ProtobufDescriptorRef>;
        { &m->base };
        { ProtobufMessageTraits<MsgT>::descriptor().is_valid() };
        requires sizeof(m->base) > 0;
        requires sizeof(*cm) >= sizeof(cm->base);
    };

namespace pb_detail {

[[nodiscard]] void *unpack_raw(ProtobufDescriptorRef desc,
                               std::span<const std::byte> wire) noexcept;
[[nodiscard]] std::size_t packed_size_raw(const void *base_msg) noexcept;
[[nodiscard]] std::size_t pack_raw(const void *base_msg, std::byte *out) noexcept;
void free_unpacked_raw(void *base_msg) noexcept;

} // namespace pb_detail

/**
 * @brief Move-only RAII owner for heap-allocated `protobuf-c` unpacked message trees.
 *
 * Destruction is a safe no-op when moved-from or null. Never throws or aborts.
 */
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
class [[nodiscard]] UniqueProtobufMessage {
public:
    UniqueProtobufMessage() noexcept = default;
    explicit UniqueProtobufMessage(MsgT *raw) noexcept : ptr_{raw} {}

    UniqueProtobufMessage(const UniqueProtobufMessage &) = delete;
    UniqueProtobufMessage &operator=(const UniqueProtobufMessage &) = delete;

    UniqueProtobufMessage(UniqueProtobufMessage &&other) noexcept
        : ptr_{std::exchange(other.ptr_, nullptr)} {}

    UniqueProtobufMessage &operator=(UniqueProtobufMessage &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~UniqueProtobufMessage() noexcept { reset(); }

    /// Unpacks wire bytes using `ProtobufMessageTraits<MsgT>::descriptor()`.
    [[nodiscard]] static core::Result<UniqueProtobufMessage<MsgT>>
    unpack(std::span<const std::byte> wire) noexcept {
        static_assert(offsetof(MsgT, base) == 0,
                      "ProtobufCMessage base must be the first member of MsgT");
        const ProtobufDescriptorRef desc = ProtobufMessageTraits<MsgT>::descriptor();
        if (!desc.is_valid()) {
            return std::unexpected(core::Error::invalid_state());
        }
        if (wire.size() > 0U && wire.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        void *raw = pb_detail::unpack_raw(desc, wire);
        if (raw == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return UniqueProtobufMessage<MsgT>{static_cast<MsgT *>(raw)};
    }

    [[nodiscard]] bool is_valid() const noexcept { return ptr_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] MsgT *get() noexcept { return ptr_; }
    [[nodiscard]] const MsgT *get() const noexcept { return ptr_; }

    [[nodiscard]] MsgT *operator->() noexcept { return ptr_; }
    [[nodiscard]] const MsgT *operator->() const noexcept { return ptr_; }
    [[nodiscard]] MsgT &operator*() noexcept { return *ptr_; }
    [[nodiscard]] const MsgT &operator*() const noexcept { return *ptr_; }

    void reset(MsgT *replacement = nullptr) noexcept {
        if (ptr_ != nullptr) {
            pb_detail::free_unpacked_raw(&ptr_->base);
        }
        ptr_ = replacement;
    }

    [[nodiscard]] MsgT *release() noexcept { return std::exchange(ptr_, nullptr); }

private:
    MsgT *ptr_{nullptr};
};

/// Returns exact wire byte length required to serialize `msg`.
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
[[nodiscard]] inline std::size_t protobuf_packed_size(const MsgT &msg) noexcept {
    static_assert(offsetof(MsgT, base) == 0,
                  "ProtobufCMessage base must be the first member of MsgT");
    return pb_detail::packed_size_raw(&msg.base);
}

/// Serializes `msg` into caller-supplied `out`, failing with `Error::invalid_size()` if too small.
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
[[nodiscard]] inline core::Result<std::span<const std::byte>>
protobuf_pack_into(const MsgT &msg, std::span<std::byte> out) noexcept {
    static_assert(offsetof(MsgT, base) == 0,
                  "ProtobufCMessage base must be the first member of MsgT");
    const std::size_t needed = pb_detail::packed_size_raw(&msg.base);
    if (out.size() < needed) {
        return std::unexpected(core::Error::invalid_size());
    }
    if (needed > 0U && out.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const std::size_t written = pb_detail::pack_raw(&msg.base, out.data());
    return out.first(written);
}

/// Serializes `msg` into a `malloc`-backed `ProtocommBuffer` (returns `Error::no_mem()` on OOM, never aborts).
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
[[nodiscard]] inline core::Result<ProtocommBuffer>
protobuf_pack(const MsgT &msg) noexcept {
    const std::size_t needed = protobuf_packed_size(msg);
    auto buf_res = ProtocommBuffer::allocate(needed);
    if (!buf_res.has_value()) {
        return std::unexpected(buf_res.error());
    }
    auto packed = protobuf_pack_into(msg, buf_res->mutable_bytes());
    if (!packed.has_value()) {
        return std::unexpected(packed.error());
    }
    return buf_res;
}

} // namespace idf_cpp::prov
```

*(Design check: replacing `std::vector<std::byte>` with `ProtocommBuffer` eliminates `<vector>` `__throw_bad_alloc` / `abort()` under `-fno-exceptions`, keeping `protobuf.hpp` ELF-001 compliant.)*

---

## 4. RAII SRP6a Wrapper (`include/idf_cpp/prov/srp.hpp`)

### 4.1 Raw `esp_srp.c` Ownership & Leak Analysis
From direct inspection of `esp_srp.h` and `esp_srp.c`:
1. `esp_srp_init(esp_ng_type_t)` allocates `esp_srp_handle_t` (freed by `esp_srp_free(esp_srp_handle_t*)`).
2. `esp_srp_gen_salt_verifier(...)` allocates `*bytes_salt` and `*verifier` via `malloc()` — caller **must** `free()` them! Rejects empty `username`, empty `password`, or `salt_len <= 0`.
3. **Single-Call Double-Leak Trap in `esp_srp.c`:** `esp_srp_set_salt_verifier()`, `esp_srp_srv_pubkey()`, `esp_srp_srv_pubkey_from_salt_verifier()`, and `esp_srp_get_session_key()` overwrite internal `bytes_s`, `bytes_B`, `bytes_A`, and `session_key` pointers (`calloc`) **without freeing previous buffers**. Calling any of them twice on the same `esp_srp_handle_t` leaks memory.
4. **Borrowed Return Buffers:** `esp_srp_srv_pubkey()` / `esp_srp_srv_pubkey_from_salt_verifier()` and `esp_srp_get_session_key()` return non-owning pointers into the `esp_srp_handle_t` (valid until `esp_srp_free()`).
5. **Fixed Proof Size:** `esp_srp_exchange_proofs()` reads a 64-byte (`SHA512_HASH_SZ == 64`) client proof (`M1`) and writes a 64-byte host proof (`M2`).

### 4.2 Design Solution
- **`SrpSaltVerifier`:** Move-only RAII value owning `malloc`/`free` salt and verifier allocations via `CFreeDeleter` (`std::unique_ptr<std::byte[], CFreeDeleter>`) — OR `std::span<const std::byte>` accessors `salt()` and `verifier()`, matching `esp_srp_gen_salt_verifier`'s allocator 1:1. Always available (`CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2` returns `Error::not_supported()` when `kSupportsSec2 == false`, or conditionally compiles cleanly).
- **`Srp6aContext`:** Tracks explicit monotonic `Stage`:
  - `Uninitialized` (moved-from)
  - `Initialized` (fresh handle; allows `set_salt_verifier` OR `compute_server_pubkey_from_salt_verifier` **once**)
  - `CredentialsLoaded` (after `set_salt_verifier`; allows `compute_server_pubkey` **once**)
  - `ServerPubkeyReady` (after `srv_pubkey*`; allows `compute_session_key` **once**; `server_pubkey()` view valid!)
  - `SessionKeyReady` (after `get_session_key`; allows `exchange_proofs` **once**; `session_key()` view valid!)
  - `Verified` (proofs verified)
  Any out-of-order or duplicate stage call returns `Error::invalid_state()` before calling into `esp_srp.c`.

### 4.3 `.hpp` Contract Specification (`include/idf_cpp/prov/srp.hpp`)

```cpp
#pragma once

/**
 * @file srp.hpp
 * @brief RAII SRP6a verifier generator and single-use handshake context (Sec2).
 *
 * Guards against esp_srp.c double-call heap leaks via an explicit monotonic stage
 * state machine and wraps malloc-allocated salt/verifier outputs in RAII storage.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov {

/// SRP prime/generator group parameter matching `esp_ng_type_t`.
IDF_CPP_EXPORT enum class SrpGroup : uint8_t {
    Ng3072 = 0,
};

/// SHA-512 proof byte size enforced by `esp_srp_exchange_proofs`.
IDF_CPP_EXPORT inline constexpr std::size_t kSrpProofSize = 64U;

namespace srp_detail {

struct CFreeDeleter {
    void operator()(std::byte *p) const noexcept;
};

struct SrpHandleTraits {
    using Pointer = void *; // Opaque `esp_srp_handle_t *` to avoid leaking esp_srp.h.
    static constexpr Pointer invalid() noexcept { return nullptr; }
    static void destroy(Pointer handle) noexcept;
};

} // namespace srp_detail

/**
 * @brief Move-only RAII container for salt and verifier buffers generated by SRP6a.
 *
 * Frees internal buffers via C `free()` matching `esp_srp_gen_salt_verifier()`.
 */
IDF_CPP_EXPORT class [[nodiscard]] SrpSaltVerifier {
public:
    SrpSaltVerifier() noexcept = default;
    SrpSaltVerifier(std::unique_ptr<std::byte[], srp_detail::CFreeDeleter> salt,
                    std::size_t salt_len,
                    std::unique_ptr<std::byte[], srp_detail::CFreeDeleter> verifier,
                    std::size_t verifier_len) noexcept
        : salt_{std::move(salt)},
          salt_len_{salt_len},
          verifier_{std::move(verifier)},
          verifier_len_{verifier_len} {}

    SrpSaltVerifier(const SrpSaltVerifier &) = delete;
    SrpSaltVerifier &operator=(const SrpSaltVerifier &) = delete;
    SrpSaltVerifier(SrpSaltVerifier &&) noexcept = default;
    SrpSaltVerifier &operator=(SrpSaltVerifier &&) noexcept = default;
    ~SrpSaltVerifier() noexcept = default;

    /// Generates random salt + verifier for non-empty `username`, `password`, and `salt_len > 0`.
    [[nodiscard]] static core::Result<SrpSaltVerifier>
    generate(std::string_view username,
             std::string_view password,
             std::size_t salt_len = 16U,
             SrpGroup group = SrpGroup::Ng3072) noexcept;

    [[nodiscard]] bool is_valid() const noexcept {
        return salt_ != nullptr && verifier_ != nullptr && salt_len_ > 0U && verifier_len_ > 0U;
    }

    [[nodiscard]] std::span<const std::byte> salt() const noexcept {
        return {salt_.get(), salt_len_};
    }

    [[nodiscard]] std::span<const std::byte> verifier() const noexcept {
        return {verifier_.get(), verifier_len_};
    }

private:
    std::unique_ptr<std::byte[], srp_detail::CFreeDeleter> salt_{};
    std::size_t salt_len_{0U};
    std::unique_ptr<std::byte[], srp_detail::CFreeDeleter> verifier_{};
    std::size_t verifier_len_{0U};
};

/**
 * @brief Move-only RAII SRP6a server-side handshake state machine.
 *
 * Returned byte spans (`server_pubkey`, `session_key`) borrow internal context
 * memory and remain valid until `Srp6aContext` is destroyed or reset.
 */
IDF_CPP_EXPORT class [[nodiscard]] Srp6aContext {
public:
    enum class Stage : uint8_t {
        Uninitialized = 0,
        Initialized = 1,
        CredentialsLoaded = 2,
        ServerPubkeyReady = 3,
        SessionKeyReady = 4,
        Verified = 5,
    };

    Srp6aContext(Srp6aContext &&) noexcept = default;
    Srp6aContext &operator=(Srp6aContext &&) noexcept = default;
    Srp6aContext(const Srp6aContext &) = delete;
    Srp6aContext &operator=(const Srp6aContext &) = delete;
    ~Srp6aContext() noexcept = default;

    /// Allocates a new SRP6a context (requires `kSupportsSec2`).
    [[nodiscard]] static core::Result<Srp6aContext>
    create(SrpGroup group = SrpGroup::Ng3072) noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] Stage stage() const noexcept { return stage_; }

    /// Loads existing salt/verifier into context (valid only in `Stage::Initialized`).
    [[nodiscard]] core::Status set_salt_verifier(std::span<const std::byte> salt,
                                                 std::span<const std::byte> verifier) noexcept;

    /// Computes server public key `B` after `set_salt_verifier()` (`CredentialsLoaded -> ServerPubkeyReady`).
    [[nodiscard]] core::Result<std::span<const std::byte>>
    compute_server_pubkey(std::string_view username) noexcept;

    /// Generates ephemeral salt+verifier from credentials and returns `B` + borrowed salt (`Initialized -> ServerPubkeyReady`).
    struct EphemeralPubkey {
        std::span<const std::byte> salt;
        std::span<const std::byte> server_pubkey;
    };
    [[nodiscard]] core::Result<EphemeralPubkey>
    compute_server_pubkey_from_credentials(std::string_view username,
                                           std::string_view password,
                                           std::size_t salt_len = 16U) noexcept;

    /// Computes shared session key from client public key `A` (`ServerPubkeyReady -> SessionKeyReady`).
    [[nodiscard]] core::Result<std::span<const std::byte>>
    compute_session_key(std::span<const std::byte> client_pubkey) noexcept;

    /// Verifies 64-byte client proof `M1` and emits 64-byte server proof `M2` (`SessionKeyReady -> Verified`).
    [[nodiscard]] core::Result<std::array<std::byte, kSrpProofSize>>
    exchange_proofs(std::string_view username,
                    std::span<const std::byte, kSrpProofSize> client_proof) noexcept;

    /// Borrowed server public key `B` (non-empty from `ServerPubkeyReady` onward).
    [[nodiscard]] std::span<const std::byte> server_pubkey() const noexcept { return pubkey_view_; }

    /// Borrowed negotiated session key (non-empty from `SessionKeyReady` onward).
    [[nodiscard]] std::span<const std::byte> session_key() const noexcept { return key_view_; }

private:
    explicit Srp6aContext(core::UniqueHandle<srp_detail::SrpHandleTraits> handle) noexcept
        : handle_{std::move(handle)}, stage_{Stage::Initialized} {}

    core::UniqueHandle<srp_detail::SrpHandleTraits> handle_{};
    Stage stage_{Stage::Uninitialized};
    std::span<const std::byte> pubkey_view_{};
    std::span<const std::byte> key_view_{};
};

} // namespace idf_cpp::prov
```

---

## 5. Typestate `ProtocommSession` (`include/idf_cpp/prov/protocomm.hpp`)

### 5.1 Root-Cause C Hazards Mitigated
| C Bug / Footgun Verified in `protocomm` | Compile-Time / Runtime Defense in `idf_cpp::prov` |
|---|---|
| `protocomm_new()` leaves `pc->add_endpoint = NULL`, `pc->remove_endpoint = NULL`. Registering endpoints/security/version before `protocomm_httpd_start` / `protocomm_console_start` silently omits URI/CLI handlers. | Typestate `ProtocommIdle` **forbids** `add_endpoint`, `set_security`, `set_version`, `handle_request`, `open_session`, `close_session` via `requires` concepts (`static_assert(!requires{...})`). Only `ProtocommStarted` (returned by `start_*`) or `ProtocommDirect` (explicit transport-free loopback mode) exposes them. |
| `protocomm_delete()` frees endpoint list nodes **without** calling `pc->remove_endpoint()`, and `protocomm_httpd_remove_endpoint()` fails once `protocomm_httpd_stop()` nulls `pc_httpd` — leaving dangling `/prov-*` URI handlers on borrowed external `HttpServerView`. | `ProtocommStarted::stop()` / destructor unconditionally executes: `remove_endpoint` (all request endpoints) -> `unset_security` -> `unset_version` -> `transport_stop` -> `protocomm_delete`. |
| `protocomm_add_endpoint_internal()` stores raw `ep_name` pointer without `strdup`. Temporary `std::string` / stack buffers cause UAF in `strcmp()`. | `ProtocommImpl` heap-allocates and retains stable NUL-terminated `std::string` storage for **every** request endpoint name, security endpoint name, and version endpoint name + payload until removal/destruction. |
| `protocomm_set_security()` shallow-copies `protocomm_security{1,2}_params_t` pointers (`data`, `salt`, `verifier`). | `Security1` PoP and `Security2` salt+verifier bytes are copied into owned `ProtocommImpl` buffers pinning `protocomm_security{1,2}_params_t` for the security binding's entire lifetime. |
| `protocomm_get_sec_version()` checks `pc`, `sec_ver`, `sec_patch_ver`, **not** `pc->sec == NULL`, causing NULL deref before `set_security()`. | `ProtocommImpl` tracks `security_set_` and returns `Error::invalid_state()` if security is unset. |
| `protocomm_set_version()` leaks/retains `pc->ver` if endpoint insertion fails (`protocomm.c:400-412`), poisoning retry. | Wrapper pre-checks endpoint name uniqueness + BLE `nu_lookup` membership + non-empty state before calling C `protocomm_set_version()`. |
| `security2.c:552` computes `*outlen = inlen - 16` without guarding `inlen < 16` (`AES_GCM_TAG_LEN`). | `ProtocommBuffer` / `handle_request()` verifies `outlen >= 0` on return; `handle_request()` documents & guards `< 16` byte ciphertext payloads once a Sec2 session is active on non-handshake/non-version endpoints (see Open Design Question Q2). |
| Moving `ProtocommStarted` would shift `&ext_httpd_storage` passed to `protocomm_httpd_start()`. | All C backing state lives inside `std::unique_ptr<ProtocommImpl>`, making `ProtocommStarted` and `ProtocommDirect` trivially move-safe. |

### 5.2 Typed `idf_cpp::event` Integration (`Seam #2`)
Matches `idf_cpp::event::EventBaseDescriptor` and `idf_cpp::event::EventDescriptor` from `components/idf_cpp_event/include/idf_cpp/event/event.hpp`:
- `ProtocommSecurityEventBase::base()` returns `PROTOCOMM_SECURITY_SESSION_EVENT` (implemented out-of-line in `src/prov_protocomm.cpp` so `protocomm_security.h` stays private!).
- Events (`Payload = void`, since `protocomm` posts `NULL, 0` for security events):
  - `SecuritySessionSetupOkEvent` (`PROTOCOMM_SECURITY_SESSION_SETUP_OK`)
  - `SecuritySessionInvalidParamsEvent` (`PROTOCOMM_SECURITY_SESSION_INVALID_SECURITY_PARAMS`)
  - `SecuritySessionCredentialsMismatchEvent` (`PROTOCOMM_SECURITY_SESSION_CREDENTIALS_MISMATCH`)

### 5.3 `.hpp` Contract Specification (`include/idf_cpp/prov/protocomm.hpp`)

```cpp
#pragma once

/**
 * @file protocomm.hpp
 * @brief Typestate ProtocommSession engine, security configs, and event descriptors.
 *
 * Enforces transport-start-before-registration, safe endpoint-before-transport
 * teardown, and heap-pinned lifetime for endpoint names and security buffers.
 */

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string_view>
#include <variant>

#include "esp_event_base.h"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/prov/config.hpp"
#include "idf_cpp/prov/protobuf.hpp"

namespace idf_cpp::prov {

struct BleTransportConfig;
struct HttpdTransportConfig;
struct ConsoleTransportConfig;
class SrpSaltVerifier;

/// Typestate tag: handle allocated via `protocomm_new()`, no transport or loopback active.
IDF_CPP_EXPORT struct IdleState {};

/// Typestate tag: transport (`BLE`, `HTTPD`, or `Console`) started and active.
IDF_CPP_EXPORT struct StartedState {};

/// Typestate tag: transport-free direct loopback mode for in-process `handle_request()`.
IDF_CPP_EXPORT struct DirectState {};

IDF_CPP_EXPORT template <typename StateTag>
concept EndpointCapableState =
    std::same_as<StateTag, StartedState> || std::same_as<StateTag, DirectState>;

IDF_CPP_EXPORT enum class TransportKind : uint8_t {
    None = 0,
    Direct = 1,
    Ble = 2,
    HttpdStandalone = 3,
    HttpdBorrowed = 4,
    Console = 5,
};

IDF_CPP_EXPORT enum class SecurityVersion : uint8_t {
    Sec0 = 0,
    Sec1 = 1,
    Sec2 = 2,
};

IDF_CPP_EXPORT struct SecurityVersionInfo {
    SecurityVersion version{SecurityVersion::Sec0};
    uint8_t patch_version{0U};
};

/// Security configuration: unencrypted Sec0.
IDF_CPP_EXPORT struct Security0Config {};

/// Security configuration: Curve25519 + AES-CTR with optional Proof-of-Possession (copied on bind).
IDF_CPP_EXPORT struct Security1Config {
    std::span<const std::byte> pop{};

    [[nodiscard]] static Security1Config from_string(std::string_view pop_text) noexcept {
        return Security1Config{.pop = std::as_bytes(std::span{pop_text.data(), pop_text.size()})};
    }
};

/// Security configuration: SRP6a + AES-GCM (salt and verifier bytes are copied on bind).
IDF_CPP_EXPORT struct Security2Config {
    std::span<const std::byte> salt{};
    std::span<const std::byte> verifier{};
};

IDF_CPP_EXPORT using SecurityConfig =
    std::variant<Security0Config, Security1Config, Security2Config>;

// ---------------------------------------------------------------------------
// Seam #2: Typed Event Descriptors for `PROTOCOMM_SECURITY_SESSION_EVENT`
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT struct ProtocommSecurityEventBase {
    [[nodiscard]] static esp_event_base_t base() noexcept;
};

IDF_CPP_EXPORT struct SecuritySessionSetupOkEvent {
    using Payload = void;
    static constexpr int32_t kId = 0; // PROTOCOMM_SECURITY_SESSION_SETUP_OK
    [[nodiscard]] static esp_event_base_t base() noexcept {
        return ProtocommSecurityEventBase::base();
    }
};

IDF_CPP_EXPORT struct SecuritySessionInvalidParamsEvent {
    using Payload = void;
    static constexpr int32_t kId = 1; // PROTOCOMM_SECURITY_SESSION_INVALID_SECURITY_PARAMS
    [[nodiscard]] static esp_event_base_t base() noexcept {
        return ProtocommSecurityEventBase::base();
    }
};

IDF_CPP_EXPORT struct SecuritySessionCredentialsMismatchEvent {
    using Payload = void;
    static constexpr int32_t kId = 2; // PROTOCOMM_SECURITY_SESSION_CREDENTIALS_MISMATCH
    [[nodiscard]] static esp_event_base_t base() noexcept {
        return ProtocommSecurityEventBase::base();
    }
};

// ---------------------------------------------------------------------------
// Task-Context Request Handler Signature (`ProtocommBuffer` defined in protobuf.hpp)
// ---------------------------------------------------------------------------

/// Task-context callback signature for custom C++ `protocomm` endpoints.
IDF_CPP_EXPORT using ProtocommRequestHandler =
    core::TaskCallback<core::Result<ProtocommBuffer>(uint32_t session_id,
                                                     std::span<const std::byte> request)>;

namespace detail {

struct ProtocommImpl;
struct ProtocommImplDeleter {
    void operator()(ProtocommImpl *ptr) const noexcept;
};
using ProtocommImplPtr = std::unique_ptr<ProtocommImpl, ProtocommImplDeleter>;

} // namespace detail

/**
 * @brief Typestate RAII owner for an ESP-IDF `protocomm_t` instance.
 *
 * State transitions:
 * - `ProtocommIdle::create()` -> `start_ble/httpd/console()` -> `ProtocommStarted`
 * - `ProtocommIdle::create()` -> `into_direct()` -> `ProtocommDirect`
 * `ProtocommStarted` destruction unregisters all endpoints/security/version before stopping transport.
 */
IDF_CPP_EXPORT template <typename StateTag>
class [[nodiscard]] ProtocommSession {
public:
    ProtocommSession(const ProtocommSession &) = delete;
    ProtocommSession &operator=(const ProtocommSession &) = delete;
    ProtocommSession(ProtocommSession &&) noexcept = default;
    ProtocommSession &operator=(ProtocommSession &&) noexcept = default;
    ~ProtocommSession() noexcept = default;

    // --- Factories & Transitions ---

    [[nodiscard]] static core::Result<ProtocommSession<IdleState>> create() noexcept
        requires std::same_as<StateTag, IdleState>;

    [[nodiscard]] static core::Result<ProtocommSession<DirectState>> create_direct() noexcept
        requires std::same_as<StateTag, DirectState>;

    [[nodiscard]] static core::Result<ProtocommSession<StartedState>>
    start_ble(const BleTransportConfig &config) noexcept
        requires std::same_as<StateTag, StartedState>;

    [[nodiscard]] static core::Result<ProtocommSession<StartedState>>
    start_httpd(const HttpdTransportConfig &config) noexcept
        requires std::same_as<StateTag, StartedState>;

    [[nodiscard]] static core::Result<ProtocommSession<StartedState>>
    start_console(const ConsoleTransportConfig &config) noexcept
        requires std::same_as<StateTag, StartedState>;

    [[nodiscard]] core::Result<ProtocommSession<StartedState>>
    start_ble(const BleTransportConfig &config) && noexcept
        requires std::same_as<StateTag, IdleState>;

    [[nodiscard]] core::Result<ProtocommSession<StartedState>>
    start_httpd(const HttpdTransportConfig &config) && noexcept
        requires std::same_as<StateTag, IdleState>;

    [[nodiscard]] core::Result<ProtocommSession<StartedState>>
    start_console(const ConsoleTransportConfig &config) && noexcept
        requires std::same_as<StateTag, IdleState>;

    [[nodiscard]] ProtocommSession<DirectState> into_direct() && noexcept
        requires std::same_as<StateTag, IdleState>;

    /// Deterministically unregisters endpoints -> security -> version -> transport stop -> delete.
    [[nodiscard]] core::Status stop() && noexcept
        requires std::same_as<StateTag, StartedState>;

    // --- Queries ---

    [[nodiscard]] bool is_valid() const noexcept;
    [[nodiscard]] TransportKind transport_kind() const noexcept;

    /// True while a BLE provisioning peer is attached; deterministically cleared on `stop()`.
    [[nodiscard]] bool ble_has_attached_client() const noexcept
        requires std::same_as<StateTag, StartedState>;

    // --- Registration (Forbidden on IdleState) ---

    [[nodiscard]] core::Status set_security(core::zstring_view ep_name,
                                            const SecurityConfig &security) noexcept
        requires EndpointCapableState<StateTag>;

    [[nodiscard]] core::Status set_security(core::zstring_view ep_name,
                                            const SrpSaltVerifier &credentials) noexcept
        requires EndpointCapableState<StateTag>;

    [[nodiscard]] core::Status unset_security() noexcept
        requires EndpointCapableState<StateTag>;

    [[nodiscard]] core::Status set_version(core::zstring_view ep_name,
                                           core::zstring_view version) noexcept
        requires EndpointCapableState<StateTag>;

    [[nodiscard]] core::Status unset_version() noexcept
        requires EndpointCapableState<StateTag>;

    /// Guarded against `pc->sec == NULL` dereference (`Error::invalid_state()` if unset).
    [[nodiscard]] core::Result<SecurityVersionInfo> security_version() const noexcept
        requires EndpointCapableState<StateTag>;

    [[nodiscard]] core::Status add_endpoint(core::zstring_view ep_name,
                                            ProtocommRequestHandler handler) noexcept
        requires EndpointCapableState<StateTag>;

    [[nodiscard]] core::Status remove_endpoint(core::zstring_view ep_name) noexcept
        requires EndpointCapableState<StateTag>;

    // --- Session & In-Process Dispatch ---

    [[nodiscard]] core::Status open_session(uint32_t session_id) noexcept
        requires EndpointCapableState<StateTag>;

    [[nodiscard]] core::Status close_session(uint32_t session_id) noexcept
        requires EndpointCapableState<StateTag>;

    [[nodiscard]] core::Result<ProtocommBuffer>
    handle_request(core::zstring_view ep_name,
                   uint32_t session_id,
                   std::span<const std::byte> request) noexcept
        requires EndpointCapableState<StateTag>;

private:
    template <typename OtherTag>
    friend class ProtocommSession;

    explicit ProtocommSession(detail::ProtocommImplPtr impl) noexcept : impl_{std::move(impl)} {}

    detail::ProtocommImplPtr impl_{};
};

IDF_CPP_EXPORT using ProtocommIdle = ProtocommSession<IdleState>;
IDF_CPP_EXPORT using ProtocommStarted = ProtocommSession<StartedState>;
IDF_CPP_EXPORT using ProtocommDirect = ProtocommSession<DirectState>;

} // namespace idf_cpp::prov
```

*(Implementation Note: All template methods on `ProtocommSession<StateTag>` are thin one-line forwarders into non-template `detail::protocomm_*_impl` functions in `src/prov_protocomm.cpp`, `src/prov_ble.cpp`, `src/prov_httpd.cpp`, and `src/prov_console.cpp`—keeping header instantiation footprint near zero and strictly respecting `strip_hpp_bodies.py`.)*

---

## 6. Transports (`ble_transport.hpp`, `httpd_transport.hpp`, `console_transport.hpp`)

### 6.1 `include/idf_cpp/prov/ble_transport.hpp`

#### Safety Invariants
1. **Standard & Custom UUID Table (`BleNameUuidTable`):**
   - Bounded fixed-capacity (`kMaxBleEndpoints = 16`, zero heap allocation, `constexpr`-friendly).
   - Standard provisioning UUIDs defined as constants:
     - `kUuidProvCtrl = 0xFF4F` (`"prov-ctrl"`)
     - `kUuidProvScan = 0xFF50` (`"prov-scan"`)
     - `kUuidProvSession = 0xFF51` (`"prov-session"`)
     - `kUuidProvConfig = 0xFF52` (`"prov-config"`)
     - `kUuidProtoVer = 0xFF53` (`"proto-ver"`)
     - `kUuidCustomMin = 0xFF54` (custom endpoint range `0xFF54..0xFFFF`)
   - Validates `count > 0`, non-empty unique endpoint names, and non-zero unique 16-bit UUIDs. Presets `wifi_standard()` (`0xFF50..0xFF53`) and `wifi_full()` (`0xFF4F..0xFF53`).
2. **BLE Scan-Response & Device Name Bounds:**
   - `kMaxBleDeviceNameLen = 29U`, `kMaxBleMfgDataLen = 29U`, `kMaxBleScanRspLen = 31U`.
   - Validation rejects empty `device_name`, names `> 29` bytes, mfg data `> 29` bytes, and combined `(name_len ? name_len + 2U : 0U) + (mfg_len ? mfg_len + 2U : 0U) > 31U` with `Error::invalid_arg()`.
3. **Multi-Cycle Reclamation & Disconnect Tracking:**
   - `keep_ble_on` defaults to `false` (`0`) so `protocomm_ble_stop()` invokes full NimBLE/Bluedroid teardown (`nimble_port_stop` + `nimble_port_deinit` + GATT cleanup) enabling multi-cycle start/stop without permanent heap drain.
   - Because `protocomm_ble_stop()` nulls `protoble_internal->pc_ble` *before* disconnecting NimBLE (`protocomm_nimble.c:1249,701`), `PROTOCOMM_TRANSPORT_BLE_DISCONNECTED` is suppressed during stop. `ProtocommStarted::stop()` **deterministically resets `has_attached_client_ = false`** (and unsubscribes from `PROTOCOMM_TRANSPORT_BLE_EVENT`).
   - Also exposes `BleTransportEventBase`, `BleConnectedEvent`, `BleDisconnectedEvent` (Seam #2, `Payload = BleEventData` matching `protocomm_ble_event_t`: `evt_type`, `conn_handle`, and `conn_status` / `disconnect_reason`).
4. **`esp32s2` (`SOC_BT_SUPPORTED == 0`) Clean Gating:**
   - Public `.hpp` types (`BleNameUuidTable`, `BleTransportConfig`, events) compile everywhere with zero BT headers; `start_ble()` returns `Error::not_supported()` immediately when `!kBleSupported`.

```cpp
#pragma once

/**
 * @file ble_transport.hpp
 * @brief Bounded BLE GATT name/UUID table, validated BleTransportConfig, and BLE events.
 *
 * Compiles cleanly on BT-less targets (esp32s2) with zero NimBLE/Bluedroid header leakage.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "esp_event_base.h"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::prov {

IDF_CPP_EXPORT inline constexpr uint16_t kUuidProvCtrl = 0xFF4FU;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidProvScan = 0xFF50U;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidProvSession = 0xFF51U;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidProvConfig = 0xFF52U;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidProtoVer = 0xFF53U;
IDF_CPP_EXPORT inline constexpr uint16_t kUuidCustomMin = 0xFF54U;

IDF_CPP_EXPORT inline constexpr std::size_t kMaxBleEndpoints = 16U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBleDeviceNameLen = 29U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBleMfgDataLen = 29U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxBleScanRspLen = 31U;

IDF_CPP_EXPORT struct BleNameUuidEntry {
    core::zstring_view name{};
    uint16_t uuid{0U};
};

/**
 * @brief Fixed-capacity constexpr-capable endpoint-to-16-bit-UUID lookup table.
 *
 * Guarantees `count > 0`, non-empty unique names, and non-zero unique UUIDs.
 */
IDF_CPP_EXPORT class BleNameUuidTable {
public:
    constexpr BleNameUuidTable() noexcept = default;

    [[nodiscard]] static constexpr BleNameUuidTable wifi_standard() noexcept {
        BleNameUuidTable t{};
        (void)t.add("prov-scan", kUuidProvScan);
        (void)t.add("prov-session", kUuidProvSession);
        (void)t.add("prov-config", kUuidProvConfig);
        (void)t.add("proto-ver", kUuidProtoVer);
        return t;
    }

    [[nodiscard]] static constexpr BleNameUuidTable wifi_full() noexcept {
        BleNameUuidTable t = wifi_standard();
        (void)t.add("prov-ctrl", kUuidProvCtrl);
        return t;
    }

    [[nodiscard]] constexpr core::Status add(core::zstring_view name, uint16_t uuid) noexcept {
        if (name.empty() || uuid == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (count_ >= kMaxBleEndpoints) {
            return std::unexpected(core::Error::no_mem());
        }
        for (std::size_t i = 0U; i < count_; ++i) {
            if (entries_[i].uuid == uuid || entries_[i].name.view() == name.view()) {
                return std::unexpected(core::Error::invalid_arg());
            }
        }
        entries_[count_] = BleNameUuidEntry{.name = name, .uuid = uuid};
        ++count_;
        return {};
    }

    [[nodiscard]] constexpr core::Status add_custom(core::zstring_view name,
                                                    uint16_t uuid) noexcept {
        if (uuid < kUuidCustomMin) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return add(name, uuid);
    }

    [[nodiscard]] constexpr std::span<const BleNameUuidEntry> entries() const noexcept {
        return {entries_.data(), count_};
    }

    [[nodiscard]] constexpr std::size_t size() const noexcept { return count_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return count_ == 0U; }

    [[nodiscard]] constexpr core::Status validate() const noexcept {
        if (count_ == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        for (std::size_t i = 0U; i < count_; ++i) {
            if (entries_[i].name.empty() || entries_[i].uuid == 0U) {
                return std::unexpected(core::Error::invalid_arg());
            }
            for (std::size_t j = i + 1U; j < count_; ++j) {
                if (entries_[i].uuid == entries_[j].uuid ||
                    entries_[i].name.view() == entries_[j].name.view()) {
                    return std::unexpected(core::Error::invalid_arg());
                }
            }
        }
        return {};
    }

private:
    std::array<BleNameUuidEntry, kMaxBleEndpoints> entries_{};
    std::size_t count_{0U};
};

/// Declaration-order designated-initializer friendly BLE provisioning transport configuration.
IDF_CPP_EXPORT struct BleTransportConfig {
    core::zstring_view device_name{};
    std::array<uint8_t, 16> service_uuid{
        0xb4U, 0xdfU, 0x5aU, 0x1cU, 0x3fU, 0x6bU, 0xf4U, 0xbfU,
        0xeaU, 0x4aU, 0x82U, 0x03U, 0x04U, 0x90U, 0x1aU, 0x02U,
    };
    std::span<const uint8_t> manufacturer_data{};
    BleNameUuidTable endpoints{BleNameUuidTable::wifi_full()};
    bool keep_ble_on{false};      ///< Default `false` for full NimBLE/Bluedroid heap reclamation on stop().
    bool bonding{false};
    bool secure_connections{false};

    [[nodiscard]] constexpr core::Status validate() const noexcept {
        if (device_name.empty() || device_name.size() > kMaxBleDeviceNameLen) {
            return std::unexpected(core::Error::invalid_arg());
        }
        if (manufacturer_data.size() > kMaxBleMfgDataLen) {
            return std::unexpected(core::Error::invalid_arg());
        }
        const std::size_t adv_len =
            (device_name.size() + 2U) +
            (manufacturer_data.empty() ? 0U : (manufacturer_data.size() + 2U));
        if (adv_len > kMaxBleScanRspLen) {
            return std::unexpected(core::Error::invalid_size());
        }
        return endpoints.validate();
    }
};

// ---------------------------------------------------------------------------
// Seam #2: Typed Event Descriptors for `PROTOCOMM_TRANSPORT_BLE_EVENT`
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT struct BleTransportEventBase {
    [[nodiscard]] static esp_event_base_t base() noexcept;
};

IDF_CPP_EXPORT struct BleEventData {
    uint16_t evt_type{0U};
    uint16_t conn_handle{0U};
    uint16_t status_or_reason{0U}; ///< `conn_status` on Connected, `disconnect_reason` on Disconnected.
};

IDF_CPP_EXPORT struct BleConnectedEvent {
    using Payload = BleEventData;
    static constexpr int32_t kId = 0; // PROTOCOMM_TRANSPORT_BLE_CONNECTED
    [[nodiscard]] static esp_event_base_t base() noexcept {
        return BleTransportEventBase::base();
    }
};

IDF_CPP_EXPORT struct BleDisconnectedEvent {
    using Payload = BleEventData;
    static constexpr int32_t kId = 1; // PROTOCOMM_TRANSPORT_BLE_DISCONNECTED
    [[nodiscard]] static esp_event_base_t base() noexcept {
        return BleTransportEventBase::base();
    }
};

} // namespace idf_cpp::prov
```

---

### 6.2 `include/idf_cpp/prov/httpd_transport.hpp`

#### Safety Invariants
1. **Standalone vs Borrowed Modes (Explicit Variant):**
   - **`HttpdStandaloneConfig`:** Owns internal `httpd_handle_t`; defaults `port = 80`, `stack_size = 8192` (giving Sec2 SRP6a/MPI headroom over `4096`; validates `1 <= stack_size <= 65535` matching `idf_cpp::http::HttpServerConfig`), `task_priority = 5`. Documents that `protocomm_httpd_start` enables `lru_purge_enable = true`, `max_open_sockets = 1`, and rejects payloads `> 4096 B`.
   - **`HttpdBorrowedConfig`:** Takes `idf_cpp::http::HttpServerView server` (`ext_handle_provided = true`). Validates `server.is_valid()`. Stores `server.native_handle()` inside `impl_->ext_httpd_storage` and passes `&impl_->ext_httpd_storage` as `protocomm_httpd_config_t::data.handle` (double-pointer invariant in `protocomm_httpd.c:205,234,261-262`). Documented requirement: `HttpServer` owner must outlive `ProtocommStarted` and reserve extra `max_uri_handlers` slots (+5 for standard provisioning + custom endpoints).

```cpp
#pragma once

/**
 * @file httpd_transport.hpp
 * @brief Standalone and borrowed-server HTTP transport configs for protocomm.
 */

#include <cstdint>
#include <variant>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/http/server.hpp"

namespace idf_cpp::prov {

/// Standalone port-80 HTTP server configuration (`protocomm` owns server lifetime).
IDF_CPP_EXPORT struct HttpdStandaloneConfig {
    uint16_t port{80U};
    uint16_t stack_size{8192U}; ///< Recommend >= 6144 for Sec2 SRP6a; bounds: 1..65535 B.
    uint8_t task_priority{5U};

    [[nodiscard]] constexpr core::Status validate() const noexcept {
        if (port == 0U || stack_size == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
};

/**
 * @brief Configuration borrowing an existing `idf_cpp::http::HttpServer` (`ext_handle_provided = true`).
 *
 * The borrowed `HttpServer` MUST outlive the `ProtocommStarted` session and reserve
 * `max_uri_handlers` capacity for registered provisioning endpoints.
 */
IDF_CPP_EXPORT struct HttpdBorrowedConfig {
    http::HttpServerView server{};

    [[nodiscard]] core::Status validate() const noexcept {
        if (!server.is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
};

IDF_CPP_EXPORT struct HttpdTransportConfig {
    std::variant<HttpdStandaloneConfig, HttpdBorrowedConfig> mode{HttpdStandaloneConfig{}};

    [[nodiscard]] static HttpdTransportConfig standalone(HttpdStandaloneConfig cfg = {}) noexcept {
        return HttpdTransportConfig{.mode = cfg};
    }

    [[nodiscard]] static HttpdTransportConfig borrowed(http::HttpServerView server) noexcept {
        return HttpdTransportConfig{.mode = HttpdBorrowedConfig{.server = server}};
    }

    [[nodiscard]] core::Status validate() const noexcept {
        return std::visit([](const auto &m) noexcept { return m.validate(); }, mode);
    }
};

} // namespace idf_cpp::prov
```

---

### 6.3 `include/idf_cpp/prov/console_transport.hpp`

```cpp
#pragma once

/**
 * @file console_transport.hpp
 * @brief UART/REPL console transport config for protocomm.
 *
 * Note: `protocomm_console_stop()` uses asynchronous `xTaskNotifyGive` (task exits on
 * its ~10 ms polling cycle) and leaves UART0 driver installed (`uart_driver_install`).
 */

#include <cstdint>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov {

IDF_CPP_EXPORT struct ConsoleTransportConfig {
    uint32_t stack_size{4096U};
    uint8_t task_priority{3U}; ///< Matches PROTOCOMM_CONSOLE_DEFAULT_CONFIG() (tskIDLE_PRIORITY + 3).

    [[nodiscard]] constexpr core::Status validate() const noexcept {
        if (stack_size == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
};

} // namespace idf_cpp::prov
```

---

## 7. Middle Way 1 Provisioning Endpoints (`include/idf_cpp/prov/middle_way.hpp`)

### 7.1 Endpoint Safety & Boundary Architecture
- **`"proto-ver"` (`0xFF53`) — Zero-`<format>` JSON Builder:**
  - `format_proto_ver_json(...)` formats:
    `{"<app>":{"ver":"...","cap":[...]},"prov":{"ver":"...","sec_ver":N[,"sec_patch_ver":P],"cap":[...]}}`
  - Escapes RFC 8259 control/quote/backslash characters safely and uses `<charconv>` (`std::to_chars`) for integer `sec_ver` / `sec_patch_ver` — zero `<format>` or `<iostream>` binary bloat.
  - `register_proto_ver_endpoint(session, spec)` attaches the endpoint and auto-queries `session.security_version()` when `sec_ver` is `std::nullopt` (or uses explicit overrides when testing unencrypted/custom capabilities).

- **`"prov-config"` (`0xFF52`) — `network_prov_config_data_handler` Adapter:**
  - **Enforces all 3 callbacks non-empty** (`get_status`, `set_config`, `apply_config`) before registration (prevents `network_config.c:284` unchecked null function pointer dereference on `wifi_set_config_handler`).
  - Zero-initializes `network_prov_config_get_wifi_data_t`, validates/bounds `ssid.size() <= 32` (`kMaxWifiSsidLen`) and `password.size() <= 63` (`kMaxWifiPassphraseLen`, enforced by `network_config.c:271` leaving NUL room in `char password[64]`), and unconditionally writes trailing `'\0'` for `conn_info.ssid[33]` and `conn_info.ip_addr[16]` (protecting `strlen`/`strdup` in `network_config.c:115`).
  - Maps `WifiProvStationState` via an explicit `switch` statement (never `static_cast`), because `network_config.h:21-26` defines `NETWORK_PROV_WIFI_STA_CONNECTING = 0, CONNECTED = 1` whereas `network_constants.pb-c.h` defines `Connected = 0, Connecting = 1`.
  - Returns `Error::not_supported()` when `!kWifiProvSupported`.

- **`"prov-scan"` (`0xFF50`) — `network_prov_scan_handler` Adapter:**
  - Enforces all 3 callbacks non-empty (`scan_start`, `scan_status`, `scan_result`).
  - **Enforces Blocking Scan Contract:** Passes `WifiScanStartRequest{.blocking, .passive, .group_channels, .period_ms}` cleanly; when `blocking == true`, `scan_start` must complete the scan before returning `Status::ok()` so an immediate `CmdScanWifiStatus` query sees `scan_finished == true`.
  - **Clamps `result_count <= kScanMaxEntries`** (`CONFIG_NETWORK_PROV_SCAN_MAX_ENTRIES`, matching `network_scan.c:212-214`) and enforces `index < clamped_count`, zero-initializing `network_prov_scan_wifi_result_t` with NUL-terminated `ssid` (`<= 32` chars).

- **`"prov-ctrl"` (`0xFF4F`) — Self-Contained Codec (`0` `network_prov_mgr_*` Coupling):**
  - Compiled in `src/prov_ctrl_codec.cpp` using `idf_prov_ctrl__*` internal protobuf-c descriptors matching `proto/network_ctrl.proto` wire schema (`NetworkCtrlMsgType` enum IDs `1..8`: `TypeCmdCtrlWifiReset = 1`, `TypeRespCtrlWifiReset = 2`, `TypeCmdCtrlWifiReprov = 3`, `TypeRespCtrlWifiReprov = 4`, Thread `5..8`; `msg` field 1, `status` field 2, `oneof payload` field tags `11..18`) and `idf_prov_ctrl__status__descriptor` (`0..6`).
  - Unpacks requests via `UniqueProtobufMessage<IdfProvCtrlPayload>`, guarantees deterministic `protobuf_c_message_free_unpacked()`, dispatches `TypeCmdCtrlWifiReset` (`1` / field `11`) -> `TypeRespCtrlWifiReset` (`2` / field `12`) and `TypeCmdCtrlWifiReprov` (`3` / field `13`) -> `TypeRespCtrlWifiReprov` (`4` / field `14`), returns `Status::InvalidArgument` for disabled Thread cmds / unknown / mismatched payloads, and `Status::InternalError` if the handler returns an error.
  - Zero `#include "network_ctrl.h"` / `network_ctrl.pb-c.h` / `manager.h` and zero `network_prov_mgr_*` linkage.

- **Custom Endpoints (`0xFF54+`):** `register_custom_endpoint(session, ep_name, handler)` enforces `ep_name` is non-reserved (and when BLE transport is active, checks the name was declared in `BleNameUuidTable` with UUID `>= kUuidCustomMin`).

### 7.2 `.hpp` Contract Specification (`include/idf_cpp/prov/middle_way.hpp`)

```cpp
#pragma once

/**
 * @file middle_way.hpp
 * @brief Middle Way 1 provisioning endpoints without network_prov_mgr_* coupling.
 *
 * Exposes decoupled `"proto-ver"`, `"prov-config"`, `"prov-scan"`, self-contained
 * `"prov-ctrl"`, and custom endpoint registration over `ProtocommStarted`/`ProtocommDirect`.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/prov/config.hpp"
#include "idf_cpp/prov/protocomm.hpp"

namespace idf_cpp::prov {

IDF_CPP_EXPORT inline constexpr std::size_t kMaxWifiSsidLen = 32U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxWifiPassphraseLen = 63U; ///< Max C-handler passphrase len (`sizeof(password) - 1`).
IDF_CPP_EXPORT inline constexpr std::size_t kMaxIpv4TextLen = 15U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxProtoVerCaps = 8U;

// ---------------------------------------------------------------------------
// `"proto-ver"` (`0xFF53`) Zero-`<format>` JSON Builder
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT struct ProtoVerSpec {
    core::zstring_view app_name{"app"};
    core::zstring_view app_version{"v1.0"};
    std::array<core::zstring_view, kMaxProtoVerCaps> app_caps{};
    std::size_t app_cap_count{0U};

    core::zstring_view prov_version{"v1.1"};
    std::optional<SecurityVersion> sec_version{};
    std::optional<uint8_t> sec_patch_version{};
    std::array<core::zstring_view, kMaxProtoVerCaps> prov_caps{};
    std::size_t prov_cap_count{0U};
};

/// Formats `"proto-ver"` JSON payload into `out` (zero heap allocation, zero `<format>`).
IDF_CPP_EXPORT [[nodiscard]] core::Result<std::string_view>
format_proto_ver_json(const ProtoVerSpec &spec, std::span<char> out) noexcept;

/// Formats `"proto-ver"` JSON directly into a `ProtocommBuffer` (returns `std::string_view`-compatible response).
IDF_CPP_EXPORT [[nodiscard]] core::Result<ProtocommBuffer>
build_proto_ver_response(const ProtoVerSpec &spec) noexcept;

IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] core::Status
register_proto_ver_endpoint(ProtocommSession<StateTag> &session,
                            const ProtoVerSpec &spec,
                            core::zstring_view ep_name = "proto-ver") noexcept;

// ---------------------------------------------------------------------------
// `"prov-config"` (`0xFF52`) Wi-Fi Configuration Adapter
// ---------------------------------------------------------------------------

/// Translated via explicit `switch` to `network_prov_wifi_sta_state_t` in `src/`.
IDF_CPP_EXPORT enum class WifiProvStationState : uint8_t {
    Connected = 0,
    Connecting = 1,
    Disconnected = 2,
    ConnectionFailed = 3,
};

IDF_CPP_EXPORT enum class WifiProvFailReason : uint8_t {
    AuthError = 0,
    NetworkNotFound = 1,
};

IDF_CPP_EXPORT enum class WifiProvAuthMode : uint8_t {
    Open = 0,
    Wep = 1,
    WpaPsk = 2,
    Wpa2Psk = 3,
    WpaWpa2Psk = 4,
    Wpa2Enterprise = 5,
    Wpa3Psk = 6,
    Wpa2Wpa3Psk = 7,
};

IDF_CPP_EXPORT struct WifiProvStatus {
    WifiProvStationState state{WifiProvStationState::Disconnected};
    WifiProvFailReason fail_reason{WifiProvFailReason::AuthError};
    core::FixedString<kMaxIpv4TextLen + 1U> ip4_addr{};
    WifiProvAuthMode auth_mode{WifiProvAuthMode::Open};
    core::FixedString<kMaxWifiSsidLen + 1U> ssid{};
    std::array<uint8_t, 6> bssid{};
    int32_t channel{0};
    uint32_t attempts_remaining{0U};
};

IDF_CPP_EXPORT struct WifiProvCredentials {
    std::string_view ssid{};
    std::string_view password{};
    std::array<uint8_t, 6> bssid{};
    bool has_bssid{false};
    int32_t channel{0};
};

IDF_CPP_EXPORT struct WifiConfigHandlers {
    core::TaskCallback<core::Result<WifiProvStatus>()> get_status{};
    core::TaskCallback<core::Status(const WifiProvCredentials &)> set_config{};
    core::TaskCallback<core::Status()> apply_config{};
};

/// Registers `"prov-config"` over `network_prov_config_data_handler`; all 3 callbacks must be non-empty.
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] core::Status
register_wifi_config_endpoint(ProtocommSession<StateTag> &session,
                              WifiConfigHandlers handlers,
                              core::zstring_view ep_name = "prov-config") noexcept;

// ---------------------------------------------------------------------------
// `"prov-scan"` (`0xFF50`) Wi-Fi Scan Adapter
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT struct WifiScanStartRequest {
    bool blocking{true};
    bool passive{false};
    uint8_t group_channels{0U};
    uint32_t period_ms{120U};
};

IDF_CPP_EXPORT struct WifiScanStatus {
    bool scan_finished{false};
    uint16_t result_count{0U}; ///< Clamped to `kScanMaxEntries` by the adapter.
};

IDF_CPP_EXPORT struct WifiScanEntry {
    core::FixedString<kMaxWifiSsidLen + 1U> ssid{};
    std::array<uint8_t, 6> bssid{};
    uint8_t channel{0U};
    int8_t rssi{-127};
    WifiProvAuthMode auth{WifiProvAuthMode::Open};
};

IDF_CPP_EXPORT struct WifiScanHandlers {
    /// Must finish scan synchronously before returning when `req.blocking == true`.
    core::TaskCallback<core::Status(const WifiScanStartRequest &req)> scan_start{};
    core::TaskCallback<core::Result<WifiScanStatus>()> scan_status{};
    core::TaskCallback<core::Result<WifiScanEntry>(uint16_t index)> scan_result{};
};

/// Registers `"prov-scan"` over `network_prov_scan_handler`; enforces `kScanMaxEntries` clamping.
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] core::Status
register_wifi_scan_endpoint(ProtocommSession<StateTag> &session,
                            WifiScanHandlers handlers,
                            core::zstring_view ep_name = "prov-scan") noexcept;

// ---------------------------------------------------------------------------
// `"prov-ctrl"` (`0xFF4F`) Self-Contained Control Endpoint
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT struct WifiCtrlHandlers {
    core::TaskCallback<core::Status()> on_wifi_reset{};
    core::TaskCallback<core::Status()> on_wifi_reprov{};
};

/// Registers self-contained `"prov-ctrl"` (`0` `network_prov_mgr_*` symbols linked).
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] core::Status
register_wifi_ctrl_endpoint(ProtocommSession<StateTag> &session,
                            WifiCtrlHandlers handlers,
                            core::zstring_view ep_name = "prov-ctrl") noexcept;

// ---------------------------------------------------------------------------
// Custom Endpoints (`0xFF54+`)
// ---------------------------------------------------------------------------

/// Registers a user-defined endpoint (`0xFF54+` on BLE; rejects standard reserved names).
IDF_CPP_EXPORT template <EndpointCapableState StateTag>
[[nodiscard]] core::Status
register_custom_endpoint(ProtocommSession<StateTag> &session,
                         core::zstring_view ep_name,
                         ProtocommRequestHandler handler) noexcept;

} // namespace idf_cpp::prov
```

### 7.3 Consumer Seam Readiness (`motivating-firmware-project` Stage 2)
- `ProtocommStarted` (move-only, pinned `ProtocommImpl`) wraps naturally inside a thin consumer adapter (`ProtocommTransportAdapter` implementing `IProvisioningTransport` in Stage 2) with zero virtual overhead imposed inside Layer 1 `idf_cpp_prov`.
- `"prov-ctrl"` (`on_wifi_reset`, `on_wifi_reprov`) and `"prov-config"` (`get_status`, `set_config`, `apply_config`) deliver synchronous `core::TaskCallback` events directly to consumer Wi-Fi state machines (`WifiController` / `WifiOrchestrator` / `ProvisioningContention` arbitration) without running a shadow FreeRTOS manager task (`manager.c`).

---

## 8. Umbrella Header (`include/idf_cpp/prov/prov.hpp`)

```cpp
#pragma once

/**
 * @file prov.hpp
 * @brief Umbrella public header for idf_cpp_prov (`namespace idf_cpp::prov`).
 */

#include "idf_cpp/prov/ble_transport.hpp"     // IWYU pragma: export
#include "idf_cpp/prov/config.hpp"            // IWYU pragma: export
#include "idf_cpp/prov/console_transport.hpp" // IWYU pragma: export
#include "idf_cpp/prov/httpd_transport.hpp"   // IWYU pragma: export
#include "idf_cpp/prov/middle_way.hpp"        // IWYU pragma: export
#include "idf_cpp/prov/protobuf.hpp"          // IWYU pragma: export
#include "idf_cpp/prov/protocomm.hpp"         // IWYU pragma: export
#include "idf_cpp/prov/srp.hpp"               // IWYU pragma: export
```

---

## 9. Charter Compliance Audit Checklist

| Charter Invariant | Compliance Verification |
|---|---|
| `-std=gnu++26 -fno-exceptions -fno-rtti` | All APIs return `core::Result<T>` / `core::Status`; zero `throw`/`try`/`catch`/`dynamic_cast`/`typeid`; zero virtual classes. |
| Anti-shadowing CMake flags | `-Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror` explicit in `CMakeLists.txt`. |
| Banned `.value()` & heavy stdlib | Zero `.value()` calls (checked via `.has_value()` / `*` / `.error()`); zero `<iostream>`, `<format>`, `<print>`, float `from_chars`/`to_chars`. |
| `IDF_CPP_EXPORT` grammar & placement | Placed before `template <...>` on all exported templates; zero `IDF_CPP_EXPORT` inside `namespace detail`, on `static`, or on `using namespace`. |
| Naming (`.clang-tidy` Layer 2) | `CamelCase` types/concepts/enum constants; `lower_case` functions/public fields; `lower_case_` private members; `kCamelCase` constants. |
| C++26 designated initializers | All config structs are flat or 1-level aggregates with declaration-order fields and member defaults; zero C99 `*_DEFAULT_CONFIG()` macros leaked. |
| FreeRTOS / IWYU hygiene | Public `.hpp` headers never include FreeRTOS directly; `src/*.cpp` includes `freertos/FreeRTOS.h // IWYU pragma: keep` first whenever FreeRTOS headers are needed; umbrella uses `// IWYU pragma: export`. |
| `strip_hpp_bodies.py` compatibility | All non-trivial template mechanics delegate to out-of-line `detail::` / `pb_detail::` functions in `src/*.cpp`; `.hpp` bodies are simple trivial inline forwarders/accessors. |

---

## 10. Open Design Questions for the Neon Arbiter

1. **Q1 (`BleTransportConfig` Parity Fields vs Simplicity):** `protocomm_ble_config_t` also exposes `ble_link_encryption`, `ble_notify`, and `uint8_t *ble_addr` in ESP-IDF v6.1 `protocomm_ble.h` alongside `ble_bonding` and `ble_sm_sc`. Should `BleTransportConfig` surface `ble_link_encryption`, `ble_notify`, and `std::optional<core::MacAddress> ble_addr` explicitly with safe defaults (`false`/`std::nullopt`), or keep them deferred until consumer demand requires them?
2. **Q2 (`security2.c:552` Short Ciphertext `< 16 B` Guard Scope):** Since `security2.c:552` computes `*outlen = inlen - 16` without guarding `inlen < 16` (causing negative/wraparound `malloc` on short ciphertexts), should `ProtocommSession::handle_request()` (a) conservatively enforce `request.size() >= 16` whenever `Security2` is active on a data endpoint, OR (b) note that handshake frames on `sec_ep_name` (`"prov-session"`) and plaintext requests on `ver_ep_name` (`"proto-ver"`) may legally be `< 16` bytes and therefore only guard non-`sec_ep` / non-`ver_ep` endpoints once an active encrypted session is tracked (or document as an upstream `security2.c` caveat)?
3. **Q3 (`protocomm` Pre-Registered BLE Metadata vs `ProtocommStarted` Registration):** Since `protocomm_httpd` and `protocomm_console` **require** transport start *before* `add_endpoint`/`set_security`/`set_version`, while `protocomm_ble_start` starts BLE advertising immediately with `nu_lookup` already built, is there a tiny window between `start_ble()` and `register_wifi_config_endpoint()` where a fast peer could read GATT before endpoints attach? Should `ProtocommStarted::start_ble(...)` remain identical to `protocomm` two-step (`start` -> `register`) OR also provide an optional batch `start_ble(config, security, ver_spec, endpoints...)` convenience factory?
4. **Q4 (`ProtocommBuffer` Placement: Combined in `protobuf.hpp` vs Dedicated `buffer.hpp`):** To avoid `<vector>` OOM `abort()` under `-fno-exceptions`, `protobuf_pack()` now returns `core::Result<ProtocommBuffer>` using `malloc` + `Error::no_mem()`. Should `ProtocommBuffer` remain declared in `idf_cpp/prov/protobuf.hpp` (included by `protocomm.hpp`) or split into a tiny standalone `idf_cpp/prov/buffer.hpp` so callers who only handle byte endpoints don't pull `UniqueProtobufMessage<T>` declarations? *(Analyst 2 recommends splitting `idf_cpp/prov/buffer.hpp` if minimal header granularity is preferred, or keeping it in `protobuf.hpp` to match the 8-header plan.)*
5. **Q5 (`"prov-config"` `bssid` `strndup` Upstream Quirk in `espressif/network_provisioning v1.4.0`):** Because `network_config.c:106` uses `strndup((const char*)bssid, sizeof(bssid))` (truncating binary MAC addresses at any `0x00` byte while setting `.len = 6`), `espressif/network_provisioning` remains unmodified per Middle Way 1. Should our Tier B documentation explicitly warn callers about `0x00`-byte BSSID truncation in `"prov-config"` status responses, or should we consider replacing `network_prov_config_data_handler` too if parity demands it (trade-off: losing upstream decoupled `network_config.c` reuse)?
6. **Q6 (`ProtoVerSpec` App Name & Version Storage):** Should `register_proto_ver_endpoint` store a deep copy of `ProtoVerSpec` (including strings inside `app_caps` / `prov_caps`) inside `ProtocommImpl` so callers can build `ProtoVerSpec` from transient stack buffers? *(Analyst 2 recommends pre-formatting or deep-copying into owned `std::string` storage inside `ProtocommImpl` so `ProtoVerSpec` lifetimes cannot dangle!)*
