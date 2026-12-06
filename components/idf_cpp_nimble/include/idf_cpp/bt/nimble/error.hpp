#pragma once

/**
 * @file error.hpp
 * @brief Non-colliding NimBLE HostError and BleHciError domain error wrappers (ADR-003).
 *
 * Raw NimBLE error integers (1..31, 0x100..0x6ff) collide numerically with
 * ESP-IDF esp_err_t values (e.g., BLE_HS_ERR_ATT_BASE + 1 == 0x101 == ESP_ERR_NO_MEM).
 * Both error types preserve full NimBLE fidelity, forbid implicit bool polarity bugs,
 * and satisfy core::DomainErrorConvertible.
 */

#include <cstdint>
#include <expected>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::bt::nimble {

/// Bluetooth Core / NimBLE HCI error codes matching `enum ble_error_codes` in `nimble/ble.h`.
IDF_CPP_EXPORT enum class BleHciError : uint8_t {
    Success = 0x00,
    UnknownHciCmd = 0x01,
    UnknownConnId = 0x02,
    HwFail = 0x03,
    PageTimeout = 0x04,
    AuthFail = 0x05,
    PinKeyMissing = 0x06,
    MemCapacity = 0x07,
    ConnSupervisionTimeout = 0x08,
    ConnLimit = 0x09,
    SynchConnLimit = 0x0a,
    AclConnExists = 0x0b,
    CmdDisallowed = 0x0c,
    ConnRejResources = 0x0d,
    ConnRejSecurity = 0x0e,
    ConnRejBdAddr = 0x0f,
    ConnAcceptTimeout = 0x10,
    Unsupported = 0x11,
    InvalidHciCmdParms = 0x12,
    RemoteUserConnTerm = 0x13,
    RemoteDevConnTermResources = 0x14,
    RemoteDevConnTermPowerOff = 0x15,
    ConnTermLocal = 0x16,
    RepeatedAttempts = 0x17,
    NoPairing = 0x18,
    UnknownLmp = 0x19,
    UnsupportedRemoteFeature = 0x1a,
    ScoOffset = 0x1b,
    ScoInterval = 0x1c,
    ScoAirMode = 0x1d,
    InvalidLmpLlParm = 0x1e,
    Unspecified = 0x1f,
    UnsupportedLmpLlParm = 0x20,
    NoRoleChange = 0x21,
    LmpLlRspTimeout = 0x22,
    LmpCollision = 0x23,
    LmpPdu = 0x24,
    EncryptionMode = 0x25,
    LinkKeyChange = 0x26,
    UnsupportedQos = 0x27,
    InstantPassed = 0x28,
    UnitKeyPairing = 0x29,
    DiffTransCollision = 0x2a,
    QosParm = 0x2c,
    QosRejected = 0x2d,
    ChanClass = 0x2e,
    InsufficientSecurity = 0x2f,
    ParmOutOfRange = 0x30,
    PendingRoleSwitch = 0x32,
    ReservedSlot = 0x34,
    RoleSwitchFail = 0x35,
    InqRspTooBig = 0x36,
    SecSimplePair = 0x37,
    HostBusyPair = 0x38,
    ConnRejChannel = 0x39,
    ControllerBusy = 0x3a,
    ConnParms = 0x3b,
    DirAdvTimeout = 0x3c,
    ConnTermMic = 0x3d,
    ConnEstablishment = 0x3e,
    MacConnFail = 0x3f,
    CoarseClkAdj = 0x40,
    Type0SubmapNdef = 0x41,
    UnknownAdvIdent = 0x42,
    LimitReached = 0x43,
    OperationCancelled = 0x44,
    PacketTooLong = 0x45,
    Max = 0xff,
};

/// Maps BleHciError into canonical idf_cpp::core::Error via ADL for core::DomainErrorConvertible.
IDF_CPP_EXPORT [[nodiscard]] constexpr core::Error to_idf_error(BleHciError err) noexcept {
    switch (err) {
    case BleHciError::Success:
        return core::Error::ok();
    case BleHciError::MemCapacity:
    case BleHciError::ConnLimit:
    case BleHciError::SynchConnLimit:
    case BleHciError::ConnRejResources:
    case BleHciError::RemoteDevConnTermResources:
    case BleHciError::LimitReached:
        return core::Error::no_mem();
    case BleHciError::Unsupported:
    case BleHciError::UnsupportedRemoteFeature:
    case BleHciError::UnsupportedLmpLlParm:
    case BleHciError::UnsupportedQos:
        return core::Error::not_supported();
    case BleHciError::InvalidHciCmdParms:
    case BleHciError::InvalidLmpLlParm:
    case BleHciError::ParmOutOfRange:
    case BleHciError::ConnParms:
        return core::Error::invalid_arg();
    case BleHciError::InqRspTooBig:
    case BleHciError::PacketTooLong:
        return core::Error::invalid_size();
    case BleHciError::PageTimeout:
    case BleHciError::ConnSupervisionTimeout:
    case BleHciError::ConnAcceptTimeout:
    case BleHciError::LmpLlRspTimeout:
    case BleHciError::DirAdvTimeout:
        return core::Error::timeout();
    case BleHciError::UnknownConnId:
    case BleHciError::AclConnExists:
    case BleHciError::CmdDisallowed:
    case BleHciError::PendingRoleSwitch:
    case BleHciError::HostBusyPair:
    case BleHciError::ControllerBusy:
        return core::Error::invalid_state();
    case BleHciError::AuthFail:
    case BleHciError::PinKeyMissing:
    case BleHciError::ConnRejSecurity:
    case BleHciError::NoPairing:
    case BleHciError::EncryptionMode:
    case BleHciError::InsufficientSecurity:
    case BleHciError::SecSimplePair:
    case BleHciError::ConnTermMic:
        return core::Error::not_allowed();
    default:
        return core::Error::fail();
    }
}

/// Diagnostic name literal for BleHciError ("Success", "AuthFail", ...).
IDF_CPP_EXPORT [[nodiscard]] std::string_view error_name(BleHciError err) noexcept;

/**
 * @brief Non-colliding wrapper around NimBLE `BLE_HS_*` host and sub-protocol status codes.
 *
 * Intentionally omits `operator bool()` to prevent polarity bugs; inspect via
 * `is_ok()` / `is_error()`. Preserves core errors (1..31) and shifted bases
 * (ATT 0x100, HCI 0x200, L2CAP 0x300, local SM 0x400, peer SM 0x500, HW 0x600).
 */
IDF_CPP_EXPORT class [[nodiscard]] HostError {
public:
    enum class Category : uint8_t {
        Ok = 0,
        HostCore,
        Att,
        Hci,
        L2cap,
        SmLocal,
        SmPeer,
        Hardware,
        Unknown,
    };

    /// Core `BLE_HS_E*` codes (ble_hs.h 1..31).
    enum class Code : int {
        Ok = 0,
        Again = 1,
        Already = 2,
        Invalid = 3,
        MsgSize = 4,
        NoEnt = 5,
        NoMem = 6,
        NotConn = 7,
        NotSupported = 8,
        App = 9,
        BadData = 10,
        Os = 11,
        Controller = 12,
        Timeout = 13,
        Done = 14,
        Busy = 15,
        Reject = 16,
        Unknown = 17,
        Role = 18,
        TimeoutHci = 19,
        NoMemEvt = 20,
        NoAddr = 21,
        NotSynced = 22,
        Authen = 23,
        Author = 24,
        Encrypt = 25,
        EncryptKeySize = 26,
        StoreCap = 27,
        StoreFail = 28,
        Preempted = 29,
        Disabled = 30,
        Stalled = 31,
    };

    static constexpr int kAttBase = 0x100;
    static constexpr int kHciBase = 0x200;
    static constexpr int kL2cBase = 0x300;
    static constexpr int kSmLocalBase = 0x400;
    static constexpr int kSmPeerBase = 0x500;
    static constexpr int kHwBase = 0x600;

    constexpr HostError() noexcept = default;
    constexpr explicit HostError(Code code) noexcept : raw_(static_cast<int>(code)) {}

    [[nodiscard]] static constexpr HostError ok() noexcept { return HostError{}; }
    [[nodiscard]] static constexpr HostError from_raw(int raw_rc) noexcept {
        HostError err;
        err.raw_ = raw_rc;
        return err;
    }
    [[nodiscard]] static constexpr HostError from_code(Code code) noexcept {
        return HostError{code};
    }
    [[nodiscard]] static constexpr HostError from_hci(BleHciError hci) noexcept {
        return hci == BleHciError::Success ? ok() : from_raw(kHciBase + static_cast<int>(hci));
    }
    [[nodiscard]] static constexpr HostError att(uint8_t att_code) noexcept {
        return att_code == 0U ? ok() : from_raw(kAttBase + static_cast<int>(att_code));
    }
    [[nodiscard]] static constexpr HostError l2cap(uint8_t l2c_code) noexcept {
        return l2c_code == 0U ? ok() : from_raw(kL2cBase + static_cast<int>(l2c_code));
    }
    [[nodiscard]] static constexpr HostError sm_local(uint8_t sm_code) noexcept {
        return sm_code == 0U ? ok() : from_raw(kSmLocalBase + static_cast<int>(sm_code));
    }
    [[nodiscard]] static constexpr HostError sm_peer(uint8_t sm_code) noexcept {
        return sm_code == 0U ? ok() : from_raw(kSmPeerBase + static_cast<int>(sm_code));
    }
    [[nodiscard]] static constexpr HostError hw(uint8_t hw_code) noexcept {
        return from_raw(kHwBase + static_cast<int>(hw_code));
    }

    [[nodiscard]] constexpr int raw() const noexcept { return raw_; }
    [[nodiscard]] constexpr bool is_ok() const noexcept { return raw_ == 0; }
    [[nodiscard]] constexpr bool is_error() const noexcept { return raw_ != 0; }

    [[nodiscard]] constexpr Category category() const noexcept {
        if (raw_ == 0) {
            return Category::Ok;
        }
        if (raw_ >= 1 && raw_ <= static_cast<int>(Code::Stalled)) {
            return Category::HostCore;
        }
        if (raw_ >= kAttBase && raw_ < kHciBase) {
            return Category::Att;
        }
        if (raw_ >= kHciBase && raw_ < kL2cBase) {
            return Category::Hci;
        }
        if (raw_ >= kL2cBase && raw_ < kSmLocalBase) {
            return Category::L2cap;
        }
        if (raw_ >= kSmLocalBase && raw_ < kSmPeerBase) {
            return Category::SmLocal;
        }
        if (raw_ >= kSmPeerBase && raw_ < kHwBase) {
            return Category::SmPeer;
        }
        if (raw_ >= kHwBase && raw_ < kHwBase + 0x100) {
            return Category::Hardware;
        }
        return Category::Unknown;
    }

    [[nodiscard]] constexpr std::optional<Code> core_code() const noexcept {
        if (raw_ == 0 || (raw_ >= 1 && raw_ <= static_cast<int>(Code::Stalled))) {
            return static_cast<Code>(raw_);
        }
        return std::nullopt;
    }

    [[nodiscard]] constexpr uint8_t sub_code() const noexcept {
        return static_cast<uint8_t>(static_cast<unsigned int>(raw_) & 0xFFU);
    }

    [[nodiscard]] constexpr std::optional<BleHciError> hci_error() const noexcept {
        if (category() != Category::Hci) {
            return std::nullopt;
        }
        return static_cast<BleHciError>(sub_code());
    }

    /// Maps HostError cleanly to canonical idf_cpp::core::Error without numeric ESP_ERR collision.
    [[nodiscard]] constexpr core::Error to_error() const noexcept {
        if (raw_ == 0) {
            return core::Error::ok();
        }
        if (const auto hci = hci_error(); hci.has_value()) {
            return to_idf_error(*hci);
        }
        const auto c = core_code();
        if (!c.has_value()) {
            return core::Error::fail();
        }
        switch (*c) {
        case Code::Ok:
            return core::Error::ok();
        case Code::NoMem:
        case Code::NoMemEvt:
        case Code::StoreCap:
            return core::Error::no_mem();
        case Code::Invalid:
        case Code::BadData:
            return core::Error::invalid_arg();
        case Code::MsgSize:
            return core::Error::invalid_size();
        case Code::NoEnt:
            return core::Error::not_found();
        case Code::NotSupported:
            return core::Error::not_supported();
        case Code::Timeout:
        case Code::TimeoutHci:
            return core::Error::timeout();
        case Code::NoAddr:
            return core::Error::invalid_mac();
        case Code::Again:
        case Code::Preempted:
        case Code::Stalled:
            return core::Error::not_finished();
        case Code::Already:
        case Code::NotConn:
        case Code::Done:
        case Code::Busy:
        case Code::Role:
        case Code::NotSynced:
        case Code::Disabled:
            return core::Error::invalid_state();
        case Code::Reject:
        case Code::Authen:
        case Code::Author:
        case Code::Encrypt:
        case Code::EncryptKeySize:
            return core::Error::not_allowed();
        default:
            return core::Error::fail();
        }
    }

    [[nodiscard]] std::string_view name() const noexcept;

    [[nodiscard]] friend constexpr bool operator==(HostError, HostError) noexcept = default;
    [[nodiscard]] friend constexpr bool operator==(HostError lhs, Code rhs) noexcept {
        return lhs.raw_ == static_cast<int>(rhs);
    }

private:
    int raw_{0};
};

static_assert(std::is_trivially_copyable_v<HostError>);
static_assert(sizeof(HostError) == sizeof(int));
static_assert(!std::is_convertible_v<HostError, bool>);
static_assert(core::DomainErrorConvertible<HostError>);
static_assert(core::DomainErrorConvertible<BleHciError>);

IDF_CPP_EXPORT template <typename T>
using HostResult = std::expected<T, HostError>;

IDF_CPP_EXPORT using HostStatus = std::expected<void, HostError>;

/// Converts HostResult<T> into idf_cpp::Result<T> via DomainErrorConvertible::to_error().
IDF_CPP_EXPORT template <typename T>
[[nodiscard]] constexpr core::Result<T> to_idf_result(HostResult<T> res) noexcept(
    std::is_nothrow_move_constructible_v<T>) {
    if (res.has_value()) {
        return core::Result<T>{std::in_place, std::move(*res)};
    }
    return std::unexpected(core::to_error(res.error()));
}

IDF_CPP_EXPORT [[nodiscard]] constexpr core::Status to_idf_status(HostStatus st) noexcept {
    if (st.has_value()) {
        return {};
    }
    return std::unexpected(core::to_error(st.error()));
}

} // namespace idf_cpp::bt::nimble
