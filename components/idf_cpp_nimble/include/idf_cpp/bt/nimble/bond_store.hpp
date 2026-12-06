#pragma once

/**
 * @file bond_store.hpp
 * @brief Typed BLE Security/CCCD BondStore and NVS-persistent store initializer.
 *
 * Hides NimBLE `union ble_store_key` / `union ble_store_value` and `ble_store_config_init()`
 * inside `src/bond_store.cpp`, enforces `HostSession` lifecycle preconditions, and
 * converts raw callback/query errors into `HostError` / `HostResult`.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/bt/nimble/types.hpp"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"

namespace idf_cpp::bt::nimble {

/// Store object discriminator matching `BLE_STORE_OBJ_TYPE_*` in `host/ble_store.h`.
IDF_CPP_EXPORT enum class StoreObjectType : int {
    OurSec = 1,
    PeerSec = 2,
    Cccd = 3,
    PeerDevRec = 4,
    EncAdvData = 5,
    PeerAddr = 6,
    LocalIrk = 7,
    Csfc = 8,
};

/// Store pressure notification reason matching `BLE_STORE_EVENT_*` in `host/ble_store.h`.
IDF_CPP_EXPORT enum class StoreStatusEventKind : uint8_t {
    Overflow = 1,
    Full = 2,
};

/// Typed payload forwarded to custom `store_status_cb` hooks or `BondStore::round_robin_status_policy`.
IDF_CPP_EXPORT struct StoreStatusEvent {
    StoreStatusEventKind kind{StoreStatusEventKind::Overflow};
    StoreObjectType obj_type{StoreObjectType::PeerSec};
    uint16_t conn_handle{0U}; ///< Populated when `kind == StoreStatusEventKind::Full`.
    std::optional<BleAddress> peer_addr{
        std::nullopt}; ///< Populated on `Overflow` for `Cccd` and `Csfc` records.
};

/// Strategy bound to `ble_hs_cfg.store_status_cb` during `HostSessionInitialized::create()`.
IDF_CPP_EXPORT enum class StoreStatusPolicy : uint8_t {
    RejectOnOverflow = 0,
    RoundRobinEvictOldest = 1,
    CustomCallback = 2,
};

/// Lookup key for `OurSec` and `PeerSec` bond records.
IDF_CPP_EXPORT struct BondSecKey {
    BleAddress peer_addr{BleAddress::any()};
    uint8_t index{0U};
};

/// Typed security record mirroring `struct ble_store_value_sec`.
IDF_CPP_EXPORT struct BondSecRecord {
    BleAddress peer_addr{BleAddress::any()};
    uint8_t key_size{0U};
    uint16_t ediv{0U};
    uint64_t rand_num{0U};
    std::array<uint8_t, 16> ltk{};
    std::array<uint8_t, 16> irk{};
    std::array<uint8_t, 16> csrk{};
    uint32_t sign_counter{0U};
    bool ltk_present{false};
    bool irk_present{false};
    bool csrk_present{false};
    bool authenticated{false};
    bool secure_connections{false};
};

/// Lookup key for stored CCCD subscription records.
IDF_CPP_EXPORT struct BondCccdKey {
    BleAddress peer_addr{BleAddress::any()};
    uint16_t chr_val_handle{0U};
    uint8_t index{0U};
};

/// Typed CCCD subscription record mirroring `struct ble_store_value_cccd`.
IDF_CPP_EXPORT struct BondCccdRecord {
    BleAddress peer_addr{BleAddress::any()};
    uint16_t chr_val_handle{0U};
    uint16_t flags{0U};
    bool value_changed{false};
};

/**
 * @brief Static facade over NimBLE bond and CCCD storage (`host/ble_store.h`).
 *
 * Operations fail cleanly with `HostError::Code::Disabled` while `HostSession` is `Idle`,
 * and report `HostError::Code::NotSupported` when `kSmScSupported == false`.
 */
IDF_CPP_EXPORT class BondStore {
public:
    static constexpr bool kPersistsInNvs = kNvsPersistEnabled;
    static constexpr bool kSmScSupported = kSmScEnabled;
    static constexpr std::size_t kMaxBonds = idf_cpp::bt::nimble::kMaxBonds;

    /// Attaches NimBLE's default RAM/NVS store callbacks (`ble_store_config_init`).
    /// Must execute in `HostSessionInitialized` (pre-start); returns `Disabled` if `Idle` or
    /// `Invalid` if `Running`. When `kPersistsInNvs == true`, `nvs_flash_init()` must have succeeded.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus init_default_store() noexcept {
        return init_default_store_impl();
    }

    /// Invokes `ble_store_util_status_rr`; requires `event.peer_addr` on `Overflow` for `Cccd`/`Csfc`.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostError round_robin_status_policy(const StoreStatusEvent &event) noexcept {
        return rr_status_impl(event);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<std::size_t> count(StoreObjectType type) noexcept {
        return count_impl(type);
    }

    /// Fills `out_addrs` with bonded peer identity addresses; returns 0 cleanly if `out_addrs.empty()`.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<std::size_t>
    bonded_peers(std::span<BleAddress> out_addrs) noexcept {
        return bonded_peers_impl(out_addrs);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_peer(const BleAddress &peer_id_addr) noexcept {
        return delete_peer_impl(peer_id_addr);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_oldest_peer() noexcept {
        return delete_oldest_peer_impl();
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus clear() noexcept {
        return clear_impl();
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<BondSecRecord> read_our_sec(const BondSecKey &key) noexcept {
        return read_sec_impl(StoreObjectType::OurSec, key);
    }

    /// Writes `OurSec`; requires `val.peer_addr.type()` in `{Public, Random}` and at least one key present.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus write_our_sec(const BondSecRecord &val) noexcept {
        return write_sec_impl(StoreObjectType::OurSec, val);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_our_sec(const BondSecKey &key) noexcept {
        return delete_sec_impl(StoreObjectType::OurSec, key);
    }

    /// Reads `PeerSec`; requires `key.peer_addr.type()` in `{Public, Random}`.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<BondSecRecord> read_peer_sec(const BondSecKey &key) noexcept {
        return read_sec_impl(StoreObjectType::PeerSec, key);
    }

    /// Writes `PeerSec`; requires `val.peer_addr.type()` in `{Public, Random}` and at least one key present.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus write_peer_sec(const BondSecRecord &val) noexcept {
        return write_sec_impl(StoreObjectType::PeerSec, val);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_peer_sec(const BondSecKey &key) noexcept {
        return delete_sec_impl(StoreObjectType::PeerSec, key);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<BondCccdRecord> read_cccd(const BondCccdKey &key) noexcept {
        return read_cccd_impl(key);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus write_cccd(const BondCccdRecord &val) noexcept {
        return write_cccd_impl(val);
    }

    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus delete_cccd(const BondCccdKey &key) noexcept {
        return delete_cccd_impl(key);
    }

    /// Iterates `OurSec` or `PeerSec` records; visitor returns `true` to continue or `false` to stop early.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostStatus
    for_each_sec(StoreObjectType type,
                 core::FunctionRef<bool(const BondSecRecord &) noexcept> visitor) noexcept {
        return for_each_sec_impl(type, visitor);
    }

private:
    [[nodiscard]] static HostStatus init_default_store_impl() noexcept;
    [[nodiscard]] static HostError rr_status_impl(const StoreStatusEvent &event) noexcept;
    [[nodiscard]] static HostResult<std::size_t> count_impl(StoreObjectType type) noexcept;
    [[nodiscard]] static HostResult<std::size_t>
    bonded_peers_impl(std::span<BleAddress> out) noexcept;
    [[nodiscard]] static HostStatus delete_peer_impl(const BleAddress &peer_id_addr) noexcept;
    [[nodiscard]] static HostStatus delete_oldest_peer_impl() noexcept;
    [[nodiscard]] static HostStatus clear_impl() noexcept;
    [[nodiscard]] static HostResult<BondSecRecord>
    read_sec_impl(StoreObjectType type, const BondSecKey &key) noexcept;
    [[nodiscard]] static HostStatus write_sec_impl(StoreObjectType type,
                                                   const BondSecRecord &val) noexcept;
    [[nodiscard]] static HostStatus delete_sec_impl(StoreObjectType type,
                                                    const BondSecKey &key) noexcept;
    [[nodiscard]] static HostResult<BondCccdRecord> read_cccd_impl(const BondCccdKey &key) noexcept;
    [[nodiscard]] static HostStatus write_cccd_impl(const BondCccdRecord &val) noexcept;
    [[nodiscard]] static HostStatus delete_cccd_impl(const BondCccdKey &key) noexcept;
    [[nodiscard]] static HostStatus
    for_each_sec_impl(StoreObjectType type,
                      core::FunctionRef<bool(const BondSecRecord &) noexcept> visitor) noexcept;
};

/**
 * @brief NVS-backed bond store initializer strictly requiring `CONFIG_BT_NIMBLE_NVS_PERSIST=y`.
 */
IDF_CPP_EXPORT class NvsBondStore {
public:
    template <bool Enabled = kNvsPersistEnabled>
        requires(Enabled && kNvsPersistEnabled)
    [[nodiscard]] static HostStatus init() noexcept {
        return BondStore::init_default_store<Enabled>();
    }
};

} // namespace idf_cpp::bt::nimble
