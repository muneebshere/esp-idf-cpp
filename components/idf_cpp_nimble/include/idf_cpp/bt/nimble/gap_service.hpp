#pragma once

/**
 * @file gap_service.hpp
 * @brief Typed wrapper over NimBLE GAP Service device name, appearance, and change notifications.
 *
 * Compile-time gated on `kGapServiceEnabled` (requires both `CONFIG_BT_NIMBLE_GAP_SERVICE`
 * and `CONFIG_BT_NIMBLE_GATT_SERVER`). Encapsulates `services/gap/ble_svc_gap.h` inside
 * `src/gap_service.cpp`.
 */

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::bt::nimble {

/// Standard Bluetooth SIG GAP Appearance codes (`services/gap/ble_svc_gap.h`).
IDF_CPP_EXPORT enum class GapAppearance : uint16_t {
    Unknown = 0x0000U,
    GenericComputer = 0x0080U,
    GenericHid = 0x03C0U,
    CyclingSpeedAndCadenceSensor = 0x0485U,
};

/**
 * @brief Static facade over the built-in NimBLE GAP GATT service (`0x1800`).
 */
IDF_CPP_EXPORT class GapService {
public:
    static constexpr uint16_t kServiceUuid16 = 0x1800U;
    static constexpr std::size_t kMaxDeviceNameLen = kMaxGapDeviceNameLen;

    /// Registers the built-in GAP GATT service (`ble_svc_gap_init`) once per host cycle.
    /// Must run while `HostSession` is in `Initialized` phase (before GATT table freeze on start);
    /// repeated calls in the same cycle succeed idempotently without re-invoking `ble_svc_gap_init`.
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostStatus init() noexcept {
        return init_impl();
    }

    /// Sets the GAP Device Name (`<= kMaxDeviceNameLen` bytes, guaranteed NUL-terminated).
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostStatus set_device_name(core::zstring_view name) noexcept {
        return set_device_name_impl(name);
    }

    /// Non-owning view valid only until the next `set_device_name()` or host teardown; prefer `copy_device_name()`.
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static core::zstring_view device_name() noexcept {
        return device_name_impl();
    }

    /// Race-safe bounded copy of the GAP device name into `out` (NUL-terminated when `!out.empty()`).
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostResult<std::size_t> copy_device_name(std::span<char> out) noexcept {
        return copy_device_name_impl(out);
    }

    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostStatus set_appearance(uint16_t appearance) noexcept {
        return set_appearance_impl(appearance);
    }

    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static HostStatus set_appearance(GapAppearance appearance) noexcept {
        return set_appearance_impl(static_cast<uint16_t>(appearance));
    }

    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    [[nodiscard]] static uint16_t appearance() noexcept {
        return appearance_impl();
    }

    /// Sets or clears (empty callback) notification when a remote client updates a GAP characteristic.
    /// Automatically cleared during `HostSession` teardown to prevent multi-cycle dangling callbacks.
    template <bool Enabled = kGapServiceEnabled>
        requires(Enabled && kGapServiceEnabled)
    static void set_characteristic_changed_callback(
        core::TaskCallback<void(uint16_t chr_uuid)> callback) noexcept {
        set_chr_changed_impl(std::move(callback));
    }

private:
    [[nodiscard]] static HostStatus init_impl() noexcept;
    [[nodiscard]] static HostStatus set_device_name_impl(core::zstring_view name) noexcept;
    [[nodiscard]] static core::zstring_view device_name_impl() noexcept;
    [[nodiscard]] static HostResult<std::size_t>
    copy_device_name_impl(std::span<char> out) noexcept;
    [[nodiscard]] static HostStatus set_appearance_impl(uint16_t appearance) noexcept;
    [[nodiscard]] static uint16_t appearance_impl() noexcept;
    static void set_chr_changed_impl(core::TaskCallback<void(uint16_t chr_uuid)> callback) noexcept;
};

} // namespace idf_cpp::bt::nimble
