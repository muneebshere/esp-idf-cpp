#include "idf_cpp/prov/middle_way.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <utility>

#include <protobuf-c/protobuf-c.h>

#include "constants.pb-c.h"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/prov/buffer.hpp"
#include "idf_cpp/prov/config.hpp"
#include "idf_cpp/prov/protobuf.hpp"
#include "idf_cpp/prov/protocomm.hpp"

namespace idf_cpp::prov {

namespace {

enum class IdfProvCtrlMsgType : int32_t {
    TypeCtrlReserved = 0,
    TypeCmdCtrlWifiReset = 1,
    TypeRespCtrlWifiReset = 2,
    TypeCmdCtrlWifiReprov = 3,
    TypeRespCtrlWifiReprov = 4,
    TypeCmdCtrlThreadReset = 5,
    TypeRespCtrlThreadReset = 6,
    TypeCmdCtrlThreadReprov = 7,
    TypeRespCtrlThreadReprov = 8,
};

enum class IdfProvCtrlCase : uint32_t {
    NotSet = 0U,
    CmdCtrlWifiReset = 11U,
    RespCtrlWifiReset = 12U,
    CmdCtrlWifiReprov = 13U,
    RespCtrlWifiReprov = 14U,
    CmdCtrlThreadReset = 15U,
    RespCtrlThreadReset = 16U,
    CmdCtrlThreadReprov = 17U,
    RespCtrlThreadReprov = 18U,
};

struct IdfProvCtrlEmptyMsg {
    ProtobufCMessage base;
};

struct IdfProvCtrlPayload {
    ProtobufCMessage base;
    int32_t msg;
    int32_t status;
    uint32_t payload_case;
    union {
        IdfProvCtrlEmptyMsg *cmd_ctrl_wifi_reset;
        IdfProvCtrlEmptyMsg *resp_ctrl_wifi_reset;
        IdfProvCtrlEmptyMsg *cmd_ctrl_wifi_reprov;
        IdfProvCtrlEmptyMsg *resp_ctrl_wifi_reprov;
        IdfProvCtrlEmptyMsg *cmd_ctrl_thread_reset;
        IdfProvCtrlEmptyMsg *resp_ctrl_thread_reset;
        IdfProvCtrlEmptyMsg *cmd_ctrl_thread_reprov;
        IdfProvCtrlEmptyMsg *resp_ctrl_thread_reprov;
    };
};

static_assert(sizeof(::Status) == sizeof(int32_t), "Status enum must match int32_t ABI");
static_assert(offsetof(IdfProvCtrlEmptyMsg, base) == 0U);
static_assert(offsetof(IdfProvCtrlPayload, base) == 0U);

void init_empty_msg(ProtobufCMessage *base_msg, const ProtobufCMessageDescriptor *desc) noexcept {
    base_msg->descriptor = desc;
    base_msg->n_unknown_fields = 0U;
    base_msg->unknown_fields = nullptr;
}

extern const ProtobufCMessageDescriptor kCmdCtrlWifiResetDesc;
extern const ProtobufCMessageDescriptor kRespCtrlWifiResetDesc;
extern const ProtobufCMessageDescriptor kCmdCtrlWifiReprovDesc;
extern const ProtobufCMessageDescriptor kRespCtrlWifiReprovDesc;
extern const ProtobufCMessageDescriptor kCmdCtrlThreadResetDesc;
extern const ProtobufCMessageDescriptor kRespCtrlThreadResetDesc;
extern const ProtobufCMessageDescriptor kCmdCtrlThreadReprovDesc;
extern const ProtobufCMessageDescriptor kRespCtrlThreadReprovDesc;
extern const ProtobufCMessageDescriptor kNetworkCtrlPayloadDesc;

void init_cmd_wifi_reset(ProtobufCMessage *msg) noexcept {
    init_empty_msg(msg, &kCmdCtrlWifiResetDesc);
}
void init_resp_wifi_reset(ProtobufCMessage *msg) noexcept {
    init_empty_msg(msg, &kRespCtrlWifiResetDesc);
}
void init_cmd_wifi_reprov(ProtobufCMessage *msg) noexcept {
    init_empty_msg(msg, &kCmdCtrlWifiReprovDesc);
}
void init_resp_wifi_reprov(ProtobufCMessage *msg) noexcept {
    init_empty_msg(msg, &kRespCtrlWifiReprovDesc);
}
void init_cmd_thread_reset(ProtobufCMessage *msg) noexcept {
    init_empty_msg(msg, &kCmdCtrlThreadResetDesc);
}
void init_resp_thread_reset(ProtobufCMessage *msg) noexcept {
    init_empty_msg(msg, &kRespCtrlThreadResetDesc);
}
void init_cmd_thread_reprov(ProtobufCMessage *msg) noexcept {
    init_empty_msg(msg, &kCmdCtrlThreadReprovDesc);
}
void init_resp_thread_reprov(ProtobufCMessage *msg) noexcept {
    init_empty_msg(msg, &kRespCtrlThreadReprovDesc);
}

void init_network_ctrl_payload(ProtobufCMessage *raw_msg) noexcept {
    auto *msg = reinterpret_cast<IdfProvCtrlPayload *>(raw_msg);
    msg->base.descriptor = &kNetworkCtrlPayloadDesc;
    msg->base.n_unknown_fields = 0U;
    msg->base.unknown_fields = nullptr;
    msg->msg = static_cast<int32_t>(IdfProvCtrlMsgType::TypeCtrlReserved);
    msg->status = STATUS__Success;
    msg->payload_case = static_cast<uint32_t>(IdfProvCtrlCase::NotSet);
    msg->cmd_ctrl_wifi_reset = nullptr;
}

const ProtobufCMessageDescriptor kCmdCtrlWifiResetDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "CmdCtrlWifiReset",
    "CmdCtrlWifiReset",
    "CmdCtrlWifiReset",
    "",
    sizeof(IdfProvCtrlEmptyMsg),
    0U,
    nullptr,
    nullptr,
    0U,
    nullptr,
    &init_cmd_wifi_reset,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCMessageDescriptor kRespCtrlWifiResetDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "RespCtrlWifiReset",
    "RespCtrlWifiReset",
    "RespCtrlWifiReset",
    "",
    sizeof(IdfProvCtrlEmptyMsg),
    0U,
    nullptr,
    nullptr,
    0U,
    nullptr,
    &init_resp_wifi_reset,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCMessageDescriptor kCmdCtrlWifiReprovDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "CmdCtrlWifiReprov",
    "CmdCtrlWifiReprov",
    "CmdCtrlWifiReprov",
    "",
    sizeof(IdfProvCtrlEmptyMsg),
    0U,
    nullptr,
    nullptr,
    0U,
    nullptr,
    &init_cmd_wifi_reprov,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCMessageDescriptor kRespCtrlWifiReprovDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "RespCtrlWifiReprov",
    "RespCtrlWifiReprov",
    "RespCtrlWifiReprov",
    "",
    sizeof(IdfProvCtrlEmptyMsg),
    0U,
    nullptr,
    nullptr,
    0U,
    nullptr,
    &init_resp_wifi_reprov,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCMessageDescriptor kCmdCtrlThreadResetDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "CmdCtrlThreadReset",
    "CmdCtrlThreadReset",
    "CmdCtrlThreadReset",
    "",
    sizeof(IdfProvCtrlEmptyMsg),
    0U,
    nullptr,
    nullptr,
    0U,
    nullptr,
    &init_cmd_thread_reset,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCMessageDescriptor kRespCtrlThreadResetDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "RespCtrlThreadReset",
    "RespCtrlThreadReset",
    "RespCtrlThreadReset",
    "",
    sizeof(IdfProvCtrlEmptyMsg),
    0U,
    nullptr,
    nullptr,
    0U,
    nullptr,
    &init_resp_thread_reset,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCMessageDescriptor kCmdCtrlThreadReprovDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "CmdCtrlThreadReprov",
    "CmdCtrlThreadReprov",
    "CmdCtrlThreadReprov",
    "",
    sizeof(IdfProvCtrlEmptyMsg),
    0U,
    nullptr,
    nullptr,
    0U,
    nullptr,
    &init_cmd_thread_reprov,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCMessageDescriptor kRespCtrlThreadReprovDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "RespCtrlThreadReprov",
    "RespCtrlThreadReprov",
    "RespCtrlThreadReprov",
    "",
    sizeof(IdfProvCtrlEmptyMsg),
    0U,
    nullptr,
    nullptr,
    0U,
    nullptr,
    &init_resp_thread_reprov,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCEnumValue kCtrlMsgTypeByNumber[9] = {
    {"TypeCtrlReserved", "NETWORK_CTRL_MSG_TYPE__TypeCtrlReserved", 0},
    {"TypeCmdCtrlWifiReset", "NETWORK_CTRL_MSG_TYPE__TypeCmdCtrlWifiReset", 1},
    {"TypeRespCtrlWifiReset", "NETWORK_CTRL_MSG_TYPE__TypeRespCtrlWifiReset", 2},
    {"TypeCmdCtrlWifiReprov", "NETWORK_CTRL_MSG_TYPE__TypeCmdCtrlWifiReprov", 3},
    {"TypeRespCtrlWifiReprov", "NETWORK_CTRL_MSG_TYPE__TypeRespCtrlWifiReprov", 4},
    {"TypeCmdCtrlThreadReset", "NETWORK_CTRL_MSG_TYPE__TypeCmdCtrlThreadReset", 5},
    {"TypeRespCtrlThreadReset", "NETWORK_CTRL_MSG_TYPE__TypeRespCtrlThreadReset", 6},
    {"TypeCmdCtrlThreadReprov", "NETWORK_CTRL_MSG_TYPE__TypeCmdCtrlThreadReprov", 7},
    {"TypeRespCtrlThreadReprov", "NETWORK_CTRL_MSG_TYPE__TypeRespCtrlThreadReprov", 8},
};

const ProtobufCIntRange kCtrlMsgTypeValueRanges[2] = {
    {0, 0U},
    {0, 9U},
};

const ProtobufCEnumValueIndex kCtrlMsgTypeByName[9] = {
    {"TypeCmdCtrlThreadReprov", 7U},
    {"TypeCmdCtrlThreadReset", 5U},
    {"TypeCmdCtrlWifiReprov", 3U},
    {"TypeCmdCtrlWifiReset", 1U},
    {"TypeCtrlReserved", 0U},
    {"TypeRespCtrlThreadReprov", 8U},
    {"TypeRespCtrlThreadReset", 6U},
    {"TypeRespCtrlWifiReprov", 4U},
    {"TypeRespCtrlWifiReset", 2U},
};

const ProtobufCEnumDescriptor kNetworkCtrlMsgTypeDesc = {
    PROTOBUF_C__ENUM_DESCRIPTOR_MAGIC,
    "NetworkCtrlMsgType",
    "NetworkCtrlMsgType",
    "NetworkCtrlMsgType",
    "",
    9U,
    kCtrlMsgTypeByNumber,
    9U,
    kCtrlMsgTypeByName,
    1U,
    kCtrlMsgTypeValueRanges,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
};

const ProtobufCFieldDescriptor kNetworkCtrlPayloadFields[10] = {
    {
        "msg",
        1U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_ENUM,
        0U,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, msg)),
        &kNetworkCtrlMsgTypeDesc,
        nullptr,
        0U,
        0U,
        nullptr,
        nullptr,
    },
    {
        "status",
        2U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_ENUM,
        0U,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, status)),
        &status__descriptor,
        nullptr,
        0U,
        0U,
        nullptr,
        nullptr,
    },
    {
        "cmd_ctrl_wifi_reset",
        11U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_MESSAGE,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, payload_case)),
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, cmd_ctrl_wifi_reset)),
        &kCmdCtrlWifiResetDesc,
        nullptr,
        PROTOBUF_C_FIELD_FLAG_ONEOF,
        0U,
        nullptr,
        nullptr,
    },
    {
        "resp_ctrl_wifi_reset",
        12U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_MESSAGE,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, payload_case)),
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, resp_ctrl_wifi_reset)),
        &kRespCtrlWifiResetDesc,
        nullptr,
        PROTOBUF_C_FIELD_FLAG_ONEOF,
        0U,
        nullptr,
        nullptr,
    },
    {
        "cmd_ctrl_wifi_reprov",
        13U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_MESSAGE,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, payload_case)),
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, cmd_ctrl_wifi_reprov)),
        &kCmdCtrlWifiReprovDesc,
        nullptr,
        PROTOBUF_C_FIELD_FLAG_ONEOF,
        0U,
        nullptr,
        nullptr,
    },
    {
        "resp_ctrl_wifi_reprov",
        14U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_MESSAGE,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, payload_case)),
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, resp_ctrl_wifi_reprov)),
        &kRespCtrlWifiReprovDesc,
        nullptr,
        PROTOBUF_C_FIELD_FLAG_ONEOF,
        0U,
        nullptr,
        nullptr,
    },
    {
        "cmd_ctrl_thread_reset",
        15U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_MESSAGE,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, payload_case)),
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, cmd_ctrl_thread_reset)),
        &kCmdCtrlThreadResetDesc,
        nullptr,
        PROTOBUF_C_FIELD_FLAG_ONEOF,
        0U,
        nullptr,
        nullptr,
    },
    {
        "resp_ctrl_thread_reset",
        16U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_MESSAGE,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, payload_case)),
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, resp_ctrl_thread_reset)),
        &kRespCtrlThreadResetDesc,
        nullptr,
        PROTOBUF_C_FIELD_FLAG_ONEOF,
        0U,
        nullptr,
        nullptr,
    },
    {
        "cmd_ctrl_thread_reprov",
        17U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_MESSAGE,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, payload_case)),
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, cmd_ctrl_thread_reprov)),
        &kCmdCtrlThreadReprovDesc,
        nullptr,
        PROTOBUF_C_FIELD_FLAG_ONEOF,
        0U,
        nullptr,
        nullptr,
    },
    {
        "resp_ctrl_thread_reprov",
        18U,
        PROTOBUF_C_LABEL_NONE,
        PROTOBUF_C_TYPE_MESSAGE,
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, payload_case)),
        static_cast<unsigned>(offsetof(IdfProvCtrlPayload, resp_ctrl_thread_reprov)),
        &kRespCtrlThreadReprovDesc,
        nullptr,
        PROTOBUF_C_FIELD_FLAG_ONEOF,
        0U,
        nullptr,
        nullptr,
    },
};

const unsigned kNetworkCtrlPayloadFieldsByName[10] = {
    8U, 6U, 4U, 2U, 0U, 9U, 7U, 5U, 3U, 1U,
};

const ProtobufCIntRange kNetworkCtrlPayloadNumberRanges[3] = {
    {1, 0U},
    {11, 2U},
    {0, 10U},
};

const ProtobufCMessageDescriptor kNetworkCtrlPayloadDesc = {
    PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC,
    "NetworkCtrlPayload",
    "NetworkCtrlPayload",
    "NetworkCtrlPayload",
    "",
    sizeof(IdfProvCtrlPayload),
    10U,
    kNetworkCtrlPayloadFields,
    kNetworkCtrlPayloadFieldsByName,
    2U,
    kNetworkCtrlPayloadNumberRanges,
    &init_network_ctrl_payload,
    nullptr,
    nullptr,
    nullptr,
};

} // namespace

template <>
struct ProtobufMessageTraits<IdfProvCtrlPayload> {
    static ProtobufDescriptorRef descriptor() noexcept {
        return ProtobufDescriptorRef{&kNetworkCtrlPayloadDesc};
    }
};

namespace {

[[nodiscard]] bool is_matching_or_unset_case(uint32_t payload_case,
                                             IdfProvCtrlCase expected) noexcept {
    return payload_case == static_cast<uint32_t>(IdfProvCtrlCase::NotSet) ||
           payload_case == static_cast<uint32_t>(expected);
}

[[nodiscard]] core::Result<ProtocommBuffer>
handle_ctrl_wire(WifiCtrlHandlers &handlers, std::span<const std::byte> request) noexcept {
    auto unpacked = UniqueProtobufMessage<IdfProvCtrlPayload>::unpack(request);
    if (!unpacked.has_value()) {
        return std::unexpected(unpacked.error());
    }

    const IdfProvCtrlPayload &req = *(*unpacked);
    IdfProvCtrlEmptyMsg resp_sub{};
    IdfProvCtrlPayload resp{};
    resp.base.descriptor = &kNetworkCtrlPayloadDesc;

    switch (static_cast<IdfProvCtrlMsgType>(req.msg)) {
        case IdfProvCtrlMsgType::TypeCmdCtrlWifiReset: {
            if (!is_matching_or_unset_case(req.payload_case, IdfProvCtrlCase::CmdCtrlWifiReset)) {
                return std::unexpected(core::Error::invalid_arg());
            }
            resp_sub.base.descriptor = &kRespCtrlWifiResetDesc;
            resp.msg = static_cast<int32_t>(IdfProvCtrlMsgType::TypeRespCtrlWifiReset);
            resp.payload_case = static_cast<uint32_t>(IdfProvCtrlCase::RespCtrlWifiReset);
            resp.resp_ctrl_wifi_reset = &resp_sub;
            if constexpr (kWifiProvSupported) {
                if (handlers.on_wifi_reset) {
                    const core::Status st = handlers.on_wifi_reset();
                    resp.status = st.has_value() ? STATUS__Success : STATUS__InternalError;
                } else {
                    resp.status = STATUS__InternalError;
                }
            } else {
                resp.status = STATUS__InvalidArgument;
            }
            break;
        }
        case IdfProvCtrlMsgType::TypeCmdCtrlWifiReprov: {
            if (!is_matching_or_unset_case(req.payload_case, IdfProvCtrlCase::CmdCtrlWifiReprov)) {
                return std::unexpected(core::Error::invalid_arg());
            }
            resp_sub.base.descriptor = &kRespCtrlWifiReprovDesc;
            resp.msg = static_cast<int32_t>(IdfProvCtrlMsgType::TypeRespCtrlWifiReprov);
            resp.payload_case = static_cast<uint32_t>(IdfProvCtrlCase::RespCtrlWifiReprov);
            resp.resp_ctrl_wifi_reprov = &resp_sub;
            if constexpr (kWifiProvSupported) {
                if (handlers.on_wifi_reprov) {
                    const core::Status st = handlers.on_wifi_reprov();
                    resp.status = st.has_value() ? STATUS__Success : STATUS__InternalError;
                } else {
                    resp.status = STATUS__InternalError;
                }
            } else {
                resp.status = STATUS__InvalidArgument;
            }
            break;
        }
        case IdfProvCtrlMsgType::TypeCmdCtrlThreadReset: {
            if (!is_matching_or_unset_case(req.payload_case,
                                           IdfProvCtrlCase::CmdCtrlThreadReset)) {
                return std::unexpected(core::Error::invalid_arg());
            }
            resp_sub.base.descriptor = &kRespCtrlThreadResetDesc;
            resp.msg = static_cast<int32_t>(IdfProvCtrlMsgType::TypeRespCtrlThreadReset);
            resp.payload_case = static_cast<uint32_t>(IdfProvCtrlCase::RespCtrlThreadReset);
            resp.resp_ctrl_thread_reset = &resp_sub;
            resp.status = STATUS__InvalidArgument;
            break;
        }
        case IdfProvCtrlMsgType::TypeCmdCtrlThreadReprov: {
            if (!is_matching_or_unset_case(req.payload_case,
                                           IdfProvCtrlCase::CmdCtrlThreadReprov)) {
                return std::unexpected(core::Error::invalid_arg());
            }
            resp_sub.base.descriptor = &kRespCtrlThreadReprovDesc;
            resp.msg = static_cast<int32_t>(IdfProvCtrlMsgType::TypeRespCtrlThreadReprov);
            resp.payload_case = static_cast<uint32_t>(IdfProvCtrlCase::RespCtrlThreadReprov);
            resp.resp_ctrl_thread_reprov = &resp_sub;
            resp.status = STATUS__InvalidArgument;
            break;
        }
        default:
            return std::unexpected(core::Error::fail());
    }

    return protobuf_pack(resp);
}

} // namespace

namespace detail {

core::Status register_wifi_ctrl_impl(ProtocommImpl *impl, WifiCtrlHandlers handlers,
                                     core::zstring_view ep_name) noexcept {
    if (impl == nullptr || !protocomm_is_valid_impl(impl)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (ep_name.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (!handlers.on_wifi_reset && !handlers.on_wifi_reprov) {
        return std::unexpected(core::Error::invalid_arg());
    }

    std::unique_ptr<WifiCtrlHandlers> owned{
        new (std::nothrow) WifiCtrlHandlers{std::move(handlers)}};
    if (owned == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }

    return protocomm_add_endpoint_impl(
        impl, ep_name,
        [cb = std::move(owned)](uint32_t, std::span<const std::byte> request) noexcept
            -> core::Result<ProtocommBuffer> { return handle_ctrl_wire(*cb, request); });
}

} // namespace detail

} // namespace idf_cpp::prov
