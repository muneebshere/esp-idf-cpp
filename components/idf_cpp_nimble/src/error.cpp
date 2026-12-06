#include "idf_cpp/bt/nimble/error.hpp"

#include <optional>
#include <string_view>

#include "sdkconfig.h" // IWYU pragma: keep

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
#include "host/ble_hs.h"
#include "nimble/ble.h"

namespace {

static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Again) == BLE_HS_EAGAIN);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Already) == BLE_HS_EALREADY);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Invalid) == BLE_HS_EINVAL);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::MsgSize) == BLE_HS_EMSGSIZE);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::NoEnt) == BLE_HS_ENOENT);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::NoMem) == BLE_HS_ENOMEM);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::NotConn) == BLE_HS_ENOTCONN);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::NotSupported) == BLE_HS_ENOTSUP);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::App) == BLE_HS_EAPP);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::BadData) == BLE_HS_EBADDATA);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Os) == BLE_HS_EOS);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Controller) == BLE_HS_ECONTROLLER);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Timeout) == BLE_HS_ETIMEOUT);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Done) == BLE_HS_EDONE);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Busy) == BLE_HS_EBUSY);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Reject) == BLE_HS_EREJECT);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Unknown) == BLE_HS_EUNKNOWN);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Role) == BLE_HS_EROLE);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::TimeoutHci) == BLE_HS_ETIMEOUT_HCI);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::NoMemEvt) == BLE_HS_ENOMEM_EVT);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::NoAddr) == BLE_HS_ENOADDR);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::NotSynced) == BLE_HS_ENOTSYNCED);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Authen) == BLE_HS_EAUTHEN);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Author) == BLE_HS_EAUTHOR);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Encrypt) == BLE_HS_EENCRYPT);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::EncryptKeySize) ==
              BLE_HS_EENCRYPT_KEY_SZ);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::StoreCap) == BLE_HS_ESTORE_CAP);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::StoreFail) == BLE_HS_ESTORE_FAIL);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Preempted) == BLE_HS_EPREEMPTED);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Disabled) == BLE_HS_EDISABLED);
static_assert(static_cast<int>(idf_cpp::bt::nimble::HostError::Code::Stalled) == BLE_HS_ESTALLED);

static_assert(idf_cpp::bt::nimble::HostError::kAttBase == BLE_HS_ERR_ATT_BASE);
static_assert(idf_cpp::bt::nimble::HostError::kHciBase == BLE_HS_ERR_HCI_BASE);
static_assert(idf_cpp::bt::nimble::HostError::kL2cBase == BLE_HS_ERR_L2C_BASE);
static_assert(idf_cpp::bt::nimble::HostError::kSmLocalBase == BLE_HS_ERR_SM_US_BASE);
static_assert(idf_cpp::bt::nimble::HostError::kSmPeerBase == BLE_HS_ERR_SM_PEER_BASE);
static_assert(idf_cpp::bt::nimble::HostError::kHwBase == BLE_HS_ERR_HW_BASE);

static_assert(static_cast<int>(idf_cpp::bt::nimble::BleHciError::Success) == BLE_ERR_SUCCESS);
static_assert(static_cast<int>(idf_cpp::bt::nimble::BleHciError::AuthFail) == BLE_ERR_AUTH_FAIL);
static_assert(static_cast<int>(idf_cpp::bt::nimble::BleHciError::Unsupported) == BLE_ERR_UNSUPPORTED);
static_assert(static_cast<int>(idf_cpp::bt::nimble::BleHciError::PacketTooLong) ==
              BLE_ERR_PACKET_TOO_LONG);
static_assert(static_cast<int>(idf_cpp::bt::nimble::BleHciError::Max) == BLE_ERR_MAX);

} // namespace
#endif

namespace idf_cpp::bt::nimble {

std::string_view error_name(BleHciError err) noexcept {
    switch (err) {
    case BleHciError::Success:
        return "Success";
    case BleHciError::UnknownHciCmd:
        return "UnknownHciCmd";
    case BleHciError::UnknownConnId:
        return "UnknownConnId";
    case BleHciError::HwFail:
        return "HwFail";
    case BleHciError::PageTimeout:
        return "PageTimeout";
    case BleHciError::AuthFail:
        return "AuthFail";
    case BleHciError::PinKeyMissing:
        return "PinKeyMissing";
    case BleHciError::MemCapacity:
        return "MemCapacity";
    case BleHciError::ConnSupervisionTimeout:
        return "ConnSupervisionTimeout";
    case BleHciError::ConnLimit:
        return "ConnLimit";
    case BleHciError::SynchConnLimit:
        return "SynchConnLimit";
    case BleHciError::AclConnExists:
        return "AclConnExists";
    case BleHciError::CmdDisallowed:
        return "CmdDisallowed";
    case BleHciError::ConnRejResources:
        return "ConnRejResources";
    case BleHciError::ConnRejSecurity:
        return "ConnRejSecurity";
    case BleHciError::ConnRejBdAddr:
        return "ConnRejBdAddr";
    case BleHciError::ConnAcceptTimeout:
        return "ConnAcceptTimeout";
    case BleHciError::Unsupported:
        return "Unsupported";
    case BleHciError::InvalidHciCmdParms:
        return "InvalidHciCmdParms";
    case BleHciError::RemoteUserConnTerm:
        return "RemoteUserConnTerm";
    case BleHciError::RemoteDevConnTermResources:
        return "RemoteDevConnTermResources";
    case BleHciError::RemoteDevConnTermPowerOff:
        return "RemoteDevConnTermPowerOff";
    case BleHciError::ConnTermLocal:
        return "ConnTermLocal";
    case BleHciError::RepeatedAttempts:
        return "RepeatedAttempts";
    case BleHciError::NoPairing:
        return "NoPairing";
    case BleHciError::UnknownLmp:
        return "UnknownLmp";
    case BleHciError::UnsupportedRemoteFeature:
        return "UnsupportedRemoteFeature";
    case BleHciError::ScoOffset:
        return "ScoOffset";
    case BleHciError::ScoInterval:
        return "ScoInterval";
    case BleHciError::ScoAirMode:
        return "ScoAirMode";
    case BleHciError::InvalidLmpLlParm:
        return "InvalidLmpLlParm";
    case BleHciError::Unspecified:
        return "Unspecified";
    case BleHciError::UnsupportedLmpLlParm:
        return "UnsupportedLmpLlParm";
    case BleHciError::NoRoleChange:
        return "NoRoleChange";
    case BleHciError::LmpLlRspTimeout:
        return "LmpLlRspTimeout";
    case BleHciError::LmpCollision:
        return "LmpCollision";
    case BleHciError::LmpPdu:
        return "LmpPdu";
    case BleHciError::EncryptionMode:
        return "EncryptionMode";
    case BleHciError::LinkKeyChange:
        return "LinkKeyChange";
    case BleHciError::UnsupportedQos:
        return "UnsupportedQos";
    case BleHciError::InstantPassed:
        return "InstantPassed";
    case BleHciError::UnitKeyPairing:
        return "UnitKeyPairing";
    case BleHciError::DiffTransCollision:
        return "DiffTransCollision";
    case BleHciError::QosParm:
        return "QosParm";
    case BleHciError::QosRejected:
        return "QosRejected";
    case BleHciError::ChanClass:
        return "ChanClass";
    case BleHciError::InsufficientSecurity:
        return "InsufficientSecurity";
    case BleHciError::ParmOutOfRange:
        return "ParmOutOfRange";
    case BleHciError::PendingRoleSwitch:
        return "PendingRoleSwitch";
    case BleHciError::ReservedSlot:
        return "ReservedSlot";
    case BleHciError::RoleSwitchFail:
        return "RoleSwitchFail";
    case BleHciError::InqRspTooBig:
        return "InqRspTooBig";
    case BleHciError::SecSimplePair:
        return "SecSimplePair";
    case BleHciError::HostBusyPair:
        return "HostBusyPair";
    case BleHciError::ConnRejChannel:
        return "ConnRejChannel";
    case BleHciError::ControllerBusy:
        return "ControllerBusy";
    case BleHciError::ConnParms:
        return "ConnParms";
    case BleHciError::DirAdvTimeout:
        return "DirAdvTimeout";
    case BleHciError::ConnTermMic:
        return "ConnTermMic";
    case BleHciError::ConnEstablishment:
        return "ConnEstablishment";
    case BleHciError::MacConnFail:
        return "MacConnFail";
    case BleHciError::CoarseClkAdj:
        return "CoarseClkAdj";
    case BleHciError::Type0SubmapNdef:
        return "Type0SubmapNdef";
    case BleHciError::UnknownAdvIdent:
        return "UnknownAdvIdent";
    case BleHciError::LimitReached:
        return "LimitReached";
    case BleHciError::OperationCancelled:
        return "OperationCancelled";
    case BleHciError::PacketTooLong:
        return "PacketTooLong";
    case BleHciError::Max:
        return "Max";
    default:
        return "Unknown";
    }
}

std::string_view HostError::name() const noexcept {
    if (const auto c = core_code(); c.has_value()) {
        switch (*c) {
        case Code::Ok:
            return "Ok";
        case Code::Again:
            return "Again";
        case Code::Already:
            return "Already";
        case Code::Invalid:
            return "Invalid";
        case Code::MsgSize:
            return "MsgSize";
        case Code::NoEnt:
            return "NoEnt";
        case Code::NoMem:
            return "NoMem";
        case Code::NotConn:
            return "NotConn";
        case Code::NotSupported:
            return "NotSupported";
        case Code::App:
            return "App";
        case Code::BadData:
            return "BadData";
        case Code::Os:
            return "Os";
        case Code::Controller:
            return "Controller";
        case Code::Timeout:
            return "Timeout";
        case Code::Done:
            return "Done";
        case Code::Busy:
            return "Busy";
        case Code::Reject:
            return "Reject";
        case Code::Unknown:
            return "Unknown";
        case Code::Role:
            return "Role";
        case Code::TimeoutHci:
            return "TimeoutHci";
        case Code::NoMemEvt:
            return "NoMemEvt";
        case Code::NoAddr:
            return "NoAddr";
        case Code::NotSynced:
            return "NotSynced";
        case Code::Authen:
            return "Authen";
        case Code::Author:
            return "Author";
        case Code::Encrypt:
            return "Encrypt";
        case Code::EncryptKeySize:
            return "EncryptKeySize";
        case Code::StoreCap:
            return "StoreCap";
        case Code::StoreFail:
            return "StoreFail";
        case Code::Preempted:
            return "Preempted";
        case Code::Disabled:
            return "Disabled";
        case Code::Stalled:
            return "Stalled";
        }
    }

    if (const auto hci = hci_error(); hci.has_value()) {
        return error_name(*hci);
    }

    switch (category()) {
    case Category::Att:
        return "AttError";
    case Category::L2cap:
        return "L2capError";
    case Category::SmLocal:
        return "SmLocalError";
    case Category::SmPeer:
        return "SmPeerError";
    case Category::Hardware:
        return "HardwareError";
    default:
        return "UnknownError";
    }
}

} // namespace idf_cpp::bt::nimble
