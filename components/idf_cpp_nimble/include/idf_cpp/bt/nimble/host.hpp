#pragma once

/**
 * @file host.hpp
 * @brief Controller memory release, HostConfig, two-phase typestate HostSession, and HostIdentity.
 *
 * Enforces NimBLE's single-instance, non-ISR teardown invariant via move-only typestates
 * (`HostSessionInitialized` -> `HostSessionRunning`) and encapsulates `esp_bt.h`,
 * `nimble/nimble_port.h`, `host/ble_hs*.h`, and FreeRTOS task handles strictly inside `src/host.cpp`.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>

#include "idf_cpp/bt/nimble/bond_store.hpp"
#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/bt/nimble/types.hpp"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/core/traits_and_units.hpp"

namespace idf_cpp::bt::nimble {

/// Out-of-line controller memory release facade isolating `esp_bt.h` inside `src/host.cpp`.
IDF_CPP_EXPORT class ControllerMemory {
public:
    template <bool Enabled = idf_cpp::soc::caps::kHasBt>
        requires(Enabled && idf_cpp::soc::caps::kHasBt)
    [[nodiscard]] static core::Status release_classic_bt() noexcept {
        return release_classic_bt_impl();
    }

    template <bool Enabled = idf_cpp::soc::caps::kHasBt>
        requires(Enabled && idf_cpp::soc::caps::kHasBt)
    [[nodiscard]] static core::Status release_all_bt() noexcept {
        return release_all_bt_impl();
    }

private:
    [[nodiscard]] static core::Status release_classic_bt_impl() noexcept;
    [[nodiscard]] static core::Status release_all_bt_impl() noexcept;
};

/// Releases Classic BT controller memory on S0 (`esp32`); acts as an IDLE-checked `Ok` no-op on S3;
/// disabled at compile time on BT-less targets such as S2 (`SOC_BT_SUPPORTED == 0`).
IDF_CPP_EXPORT template <bool Enabled = idf_cpp::soc::caps::kHasBt>
    requires(Enabled && idf_cpp::soc::caps::kHasBt)
[[nodiscard]] core::Status release_classic_bt_memory() noexcept {
    return ControllerMemory::release_classic_bt<Enabled>();
}

/// Permanently releases all BT controller and host memory (`BTDM` on S0, `BLE` on S3) while IDLE.
IDF_CPP_EXPORT template <bool Enabled = idf_cpp::soc::caps::kHasBt>
    requires(Enabled && idf_cpp::soc::caps::kHasBt)
[[nodiscard]] core::Status release_all_bt_memory() noexcept {
    return ControllerMemory::release_all_bt<Enabled>();
}

/// Local Security Manager IO capability matching `BLE_HS_IO_*` in `host/ble_hs.h`.
IDF_CPP_EXPORT enum class SmIoCap : uint8_t {
    DisplayOnly = 0x00,
    DisplayYesNo = 0x01,
    KeyboardOnly = 0x02,
    NoInputOutput = 0x03,
    KeyboardDisplay = 0x04,
};

/// LE key distribution flags matching `BLE_HS_KEY_DIST_*` in `host/ble_hs.h`.
IDF_CPP_EXPORT enum class KeyDistFlag : uint8_t {
    None = 0x00,
    EncKey = 0x01,
    IdKey = 0x02,
};

} // namespace idf_cpp::bt::nimble

namespace idf_cpp::core {
template <>
// NOLINTNEXTLINE(readability-identifier-naming)
inline constexpr bool enable_bitmask_operators<idf_cpp::bt::nimble::KeyDistFlag> = true;
} // namespace idf_cpp::core

namespace idf_cpp::bt::nimble {

IDF_CPP_EXPORT using KeyDistFlags = core::Flags<KeyDistFlag>;
static_assert(core::BitmaskEnum<KeyDistFlag>);

/// Selects whether `HostSessionInitialized::create()` owns full controller+port init or host-only init.
/// Note: on classic `esp32`, `FullPort` (`nimble_port_init`) unconditionally releases Classic BT memory.
IDF_CPP_EXPORT enum class HostInitMode : uint8_t {
    FullPort = 0, ///< Uses `nimble_port_init()` / `nimble_port_deinit()`.
    HostOnly = 1, ///< Uses `esp_nimble_init()` / `esp_nimble_deinit()` (caller manages controller).
};

/**
 * @brief Flat declaration-order C++26 configuration for NimBLE host startup.
 *
 * `std::optional` security settings leave sdkconfig defaults in `ble_hs_cfg` intact when unset.
 */
IDF_CPP_EXPORT struct HostConfig {
    static constexpr std::size_t kMinStackSize = 2048U;
    static constexpr std::size_t kDefaultStackSize = kDefaultHostTaskStackSize;
    static constexpr uint32_t kUseIdfDefaultPriority = 0U;

    // Lifecycle & storage callbacks (invoked in task context on `nimble_host`).
    core::TaskCallback<void()> on_sync{};
    core::TaskCallback<void(HostError reason)> on_reset{};
    StoreStatusPolicy store_status_policy{StoreStatusPolicy::RoundRobinEvictOldest};
    core::TaskCallback<HostError(const StoreStatusEvent &)> on_store_status{};

    // Security Manager & GATT cache overrides (`std::nullopt` preserves sdkconfig defaults).
    std::optional<SmIoCap> sm_io_cap{std::nullopt};
    std::optional<bool> sm_oob_data{std::nullopt};
    std::optional<bool> sm_bonding{std::nullopt};
    std::optional<bool> sm_mitm{std::nullopt};
    std::optional<bool> sm_sc{std::nullopt};
    std::optional<bool> sm_sc_only{std::nullopt};
    std::optional<uint8_t> sm_sec_lvl{std::nullopt};
    std::optional<bool> sm_keypress{std::nullopt};
    std::optional<uint8_t> eatt_channels{std::nullopt};
    std::optional<KeyDistFlags> sm_our_key_dist{std::nullopt};
    std::optional<KeyDistFlags> sm_their_key_dist{std::nullopt};
    std::optional<bool> gatt_use_cache{std::nullopt};
    std::optional<uint32_t> sm_static_passkey{std::nullopt};

    // FreeRTOS host task and initialization options.
    std::size_t host_task_stack_size{kDefaultStackSize};
    uint32_t host_task_priority{kUseIdfDefaultPriority};
    std::optional<uint32_t> host_task_core_id{kDefaultHostTaskCore};
    HostInitMode init_mode{HostInitMode::FullPort};
    bool init_bond_store_on_create{true};
};

IDF_CPP_EXPORT struct HostInitializedState {};
IDF_CPP_EXPORT struct HostRunningState {};

IDF_CPP_EXPORT struct HostSessionTraits {
    using Pointer = uint32_t; ///< Non-zero singleton session generation token.

    [[nodiscard]] static constexpr Pointer invalid() noexcept { return 0U; }

    void destroy(Pointer token) noexcept;
    void destroy(HostInitializedState state, Pointer token) noexcept;
    void destroy(HostRunningState state, Pointer token) noexcept;
};

static_assert(core::HandleTraits<HostSessionTraits>);

IDF_CPP_EXPORT class HostSessionRunning;

/**
 * @brief Phase-1 NimBLE host handle: initialized, host eventq task not yet spawned.
 */
IDF_CPP_EXPORT class [[nodiscard]] HostSessionInitialized {
public:
    static constexpr std::chrono::milliseconds kDefaultStopTimeout{5000};

    HostSessionInitialized() noexcept = default;
    HostSessionInitialized(const HostSessionInitialized &) =
        delete("HostSessionInitialized owns the singleton NimBLE host; move-only");
    HostSessionInitialized &operator=(const HostSessionInitialized &) =
        delete("HostSessionInitialized owns the singleton NimBLE host; move-only");
    HostSessionInitialized(HostSessionInitialized &&) noexcept = default;
    HostSessionInitialized &operator=(HostSessionInitialized &&) noexcept = default;
    ~HostSessionInitialized() noexcept = default;

    /// Initializes the NimBLE stack in `config.init_mode`, applies overrides, and prevents double-init.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<HostSessionInitialized>
    create(HostConfig config = {}) noexcept {
        return create_impl(std::move(config));
    }

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    /// Registers the built-in GAP GATT service (`ble_svc_gap_init`) during the pre-start phase.
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] HostStatus init_gap_service() noexcept {
        return init_gap_service_impl();
    }

    /// Sets the GAP Device Name during the pre-start phase.
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] HostStatus set_gap_device_name(core::zstring_view name) noexcept {
        return set_gap_name_impl(name);
    }

    /// Attaches the default RAM/NVS bond store (`ble_store_config_init`) during the pre-start phase.
    [[nodiscard]] HostStatus init_bond_store() noexcept;

    /// Executes custom pre-start GATT/service registration strictly while `*this` is valid in Phase 1.
    [[nodiscard]] HostStatus
    run_pre_start(core::FunctionRef<HostStatus() noexcept> hook) noexcept;

    /// Spawns `nimble_host` FreeRTOS task and transitions to `HostSessionRunning`.
    /// On OOM (`NoMem`), `*this` stays valid in `Initialized` so destructor still deinitializes cleanly.
    [[nodiscard]] HostResult<HostSessionRunning> start() && noexcept;
    auto start() & = delete(
        "HostSessionInitialized::start requires std::move(session) to transition to Running");

    void reset() noexcept { handle_.reset(); }

private:
    [[nodiscard]] static HostResult<HostSessionInitialized> create_impl(HostConfig config) noexcept;
    [[nodiscard]] HostStatus init_gap_service_impl() noexcept;
    [[nodiscard]] HostStatus set_gap_name_impl(core::zstring_view name) noexcept;

    core::TypestateHandle<HostSessionTraits, HostInitializedState> handle_{};
};

/**
 * @brief Phase-2 NimBLE host handle: `nimble_host` task actively servicing the event queue.
 *
 * `stop()`, `request_stop_async()`, and `~HostSessionRunning()` MUST execute OUTSIDE
 * `nimble_host` and NOT in ISR context.
 */
IDF_CPP_EXPORT class [[nodiscard]] HostSessionRunning {
public:
    static constexpr std::chrono::milliseconds kDefaultStopTimeout{5000};

    HostSessionRunning() noexcept = default;
    HostSessionRunning(const HostSessionRunning &) =
        delete("HostSessionRunning owns the live NimBLE host task; move-only");
    HostSessionRunning &operator=(const HostSessionRunning &) =
        delete("HostSessionRunning owns the live NimBLE host task; move-only");
    HostSessionRunning(HostSessionRunning &&) noexcept = default;
    HostSessionRunning &operator=(HostSessionRunning &&) noexcept = default;
    ~HostSessionRunning() noexcept = default;

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] bool is_current_task_host_task() const noexcept;
    [[nodiscard]] bool is_enabled() const noexcept;
    [[nodiscard]] bool is_synced() const noexcept;

    /// Schedules NimBLE host reset (`ble_hs_sched_reset`) with `reason`.
    [[nodiscard]] HostStatus schedule_reset(
        HostError reason = HostError::from_code(HostError::Code::Unknown)) noexcept;

    /// Starts non-blocking `ble_hs_stop()`; invoke `stop()` later outside `nimble_host` to reclaim task/heap.
    [[nodiscard]] HostStatus
    request_stop_async(core::TaskCallback<void(HostStatus)> on_stopped) noexcept;

    /// Synchronously stops NimBLE, suspends and synchronously deletes `nimble_host`, deinitializes
    /// the host stack, restores `ble_hs_cfg`, and clears GAP/host callbacks.
    /// On `Timeout`, preserves `*this` without freeing host structures under a live task.
    [[nodiscard]] HostStatus
    stop(std::chrono::milliseconds timeout = kDefaultStopTimeout) && noexcept;
    auto stop(std::chrono::milliseconds = kDefaultStopTimeout) & = delete(
        "HostSessionRunning::stop requires std::move(session) to consume Running ownership");

private:
    friend class HostSessionInitialized;

    explicit HostSessionRunning(
        core::TypestateHandle<HostSessionTraits, HostRunningState> handle) noexcept
        : handle_(std::move(handle)) {}

    core::TypestateHandle<HostSessionTraits, HostRunningState> handle_{};
};

/// Result of `HostIdentity::copy_address()`.
IDF_CPP_EXPORT struct IdentityAddressInfo {
    BleAddress address{};
    bool is_nrpa{false};
};

/**
 * @brief Static facade over `host/ble_hs_id.h` and `host/util/util.h` identity address utilities.
 */
IDF_CPP_EXPORT class HostIdentity {
public:
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus ensure_address(bool prefer_random = false) noexcept {
        return ensure_address_impl(prefer_random);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<BleAddress>
    generate_random(bool non_resolvable = false) noexcept {
        return generate_random_impl(non_resolvable);
    }

    /// Configures host random address; requires `addr.type() == AddressType::Random`.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus set_random(const BleAddress &addr) noexcept {
        return set_random_impl(addr);
    }

    /// Reads public or random identity address (`id_addr_type` must be `Public` or `Random`).
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<IdentityAddressInfo>
    copy_address(AddressType id_addr_type) noexcept {
        return copy_address_impl(id_addr_type);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<OwnAddressType>
    infer_own_address_type(bool use_privacy = false) noexcept {
        return infer_own_addr_impl(use_privacy);
    }

private:
    [[nodiscard]] static HostStatus ensure_address_impl(bool prefer_random) noexcept;
    [[nodiscard]] static HostResult<BleAddress>
    generate_random_impl(bool non_resolvable) noexcept;
    [[nodiscard]] static HostStatus set_random_impl(const BleAddress &addr) noexcept;
    [[nodiscard]] static HostResult<IdentityAddressInfo>
    copy_address_impl(AddressType type) noexcept;
    [[nodiscard]] static HostResult<OwnAddressType>
    infer_own_addr_impl(bool use_privacy) noexcept;
};

} // namespace idf_cpp::bt::nimble
