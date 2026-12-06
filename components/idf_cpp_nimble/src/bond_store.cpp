#include "idf_cpp/bt/nimble/bond_store.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <optional>
#include <span>

#include "host_internal.h"
#include "sdkconfig.h" // IWYU pragma: keep

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)

#include "esp_nimble_cfg.h"
#include "host/ble_hs.h"
#include "host/ble_store.h"
#include "nimble/ble.h"
#include "store/config/ble_store_config.h" // IWYU pragma: keep

extern "C" void ble_store_config_init(void);

namespace idf_cpp::bt::nimble {

namespace {

[[nodiscard]] ble_addr_t to_c_addr(const BleAddress &addr) noexcept {
    ble_addr_t out{};
    out.type = static_cast<uint8_t>(addr.type());
    std::memcpy(out.val, addr.le_bytes().data(), BleAddress::kAddressBytes);
    return out;
}

[[nodiscard]] BleAddress from_c_addr(const ble_addr_t &addr) noexcept {
    std::array<uint8_t, BleAddress::kAddressBytes> octets{};
    std::memcpy(octets.data(), addr.val, BleAddress::kAddressBytes);
    return BleAddress{static_cast<AddressType>(addr.type), octets};
}

[[nodiscard]] bool is_public_or_random(AddressType type) noexcept {
    return type == AddressType::Public || type == AddressType::Random;
}

[[nodiscard]] bool is_any_addr(const BleAddress &addr) noexcept {
    return addr.type() == AddressType::Public && addr.is_zero_address();
}

[[nodiscard]] bool to_c_obj_type(StoreObjectType type, int &out_obj_type, bool &supported) noexcept {
    supported = true;
    switch (type) {
    case StoreObjectType::OurSec:
        out_obj_type = BLE_STORE_OBJ_TYPE_OUR_SEC;
        return true;
    case StoreObjectType::PeerSec:
        out_obj_type = BLE_STORE_OBJ_TYPE_PEER_SEC;
        return true;
    case StoreObjectType::Cccd:
        out_obj_type = BLE_STORE_OBJ_TYPE_CCCD;
        return true;
    case StoreObjectType::PeerAddr:
        out_obj_type = BLE_STORE_OBJ_TYPE_PEER_ADDR;
        return true;
    case StoreObjectType::LocalIrk:
        out_obj_type = BLE_STORE_OBJ_TYPE_LOCAL_IRK;
        return true;
    case StoreObjectType::Csfc:
        out_obj_type = BLE_STORE_OBJ_TYPE_CSFC;
        return true;
    case StoreObjectType::EncAdvData:
#if MYNEWT_VAL(ENC_ADV_DATA)
        out_obj_type = BLE_STORE_OBJ_TYPE_ENC_ADV_DATA;
        return true;
#else
        supported = false;
        return false;
#endif
    case StoreObjectType::PeerDevRec:
    default:
        return false;
    }
}

[[nodiscard]] struct ble_store_value_sec to_c_sec_val(const BondSecRecord &rec) noexcept {
    struct ble_store_value_sec out{};
    out.peer_addr = to_c_addr(rec.peer_addr);
    out.key_size = rec.key_size;
    out.ediv = rec.ediv;
    out.rand_num = rec.rand_num;
    std::memcpy(out.ltk, rec.ltk.data(), rec.ltk.size());
    out.ltk_present = rec.ltk_present ? 1U : 0U;
    std::memcpy(out.irk, rec.irk.data(), rec.irk.size());
    out.irk_present = rec.irk_present ? 1U : 0U;
    std::memcpy(out.csrk, rec.csrk.data(), rec.csrk.size());
    out.csrk_present = rec.csrk_present ? 1U : 0U;
    out.sign_counter = rec.sign_counter;
    out.authenticated = rec.authenticated ? 1U : 0U;
    out.sc = rec.secure_connections ? 1U : 0U;
    return out;
}

[[nodiscard]] BondSecRecord from_c_sec_val(const struct ble_store_value_sec &val) noexcept {
    BondSecRecord rec{};
    rec.peer_addr = from_c_addr(val.peer_addr);
    rec.key_size = val.key_size;
    rec.ediv = val.ediv;
    rec.rand_num = val.rand_num;
    std::memcpy(rec.ltk.data(), val.ltk, rec.ltk.size());
    rec.ltk_present = (val.ltk_present != 0U);
    std::memcpy(rec.irk.data(), val.irk, rec.irk.size());
    rec.irk_present = (val.irk_present != 0U);
    std::memcpy(rec.csrk.data(), val.csrk, rec.csrk.size());
    rec.csrk_present = (val.csrk_present != 0U);
    rec.sign_counter = val.sign_counter;
    rec.authenticated = (val.authenticated != 0U);
    rec.secure_connections = (val.sc != 0U);
    return rec;
}

struct PeerCollectContext {
    std::span<BleAddress> out;
    std::size_t count{0U};
    int status{0};
};

int c_collect_unique_peer(int obj_type, union ble_store_value *val, void *cookie) noexcept {
    if (val == nullptr || cookie == nullptr || obj_type != BLE_STORE_OBJ_TYPE_OUR_SEC) {
        return BLE_HS_EINVAL;
    }
    auto *ctx = static_cast<PeerCollectContext *>(cookie);
    const BleAddress peer = from_c_addr(val->sec.peer_addr);
    for (std::size_t i = 0U; i < ctx->count; ++i) {
        if (ctx->out[i] == peer) {
            return 0;
        }
    }
    if (ctx->count >= ctx->out.size()) {
        ctx->status = BLE_HS_ENOMEM;
        return 1;
    }
    ctx->out[ctx->count] = peer;
    ++ctx->count;
    return 0;
}

struct SecIterateContext {
    core::FunctionRef<bool(const BondSecRecord &) noexcept> visitor;
    int expected_obj_type{BLE_STORE_OBJ_TYPE_OUR_SEC};
};

int c_sec_iterator(int obj_type, union ble_store_value *val, void *cookie) noexcept {
    if (val == nullptr || cookie == nullptr || obj_type != static_cast<SecIterateContext *>(cookie)->expected_obj_type) {
        return 0;
    }
    auto *ctx = static_cast<SecIterateContext *>(cookie);
    const BondSecRecord rec = from_c_sec_val(val->sec);
    return ctx->visitor(rec) ? 0 : 1;
}

} // namespace

namespace detail {

HostStatus init_default_bond_store_impl() noexcept {
    const SingletonPhase phase = singleton_phase();
    if (phase == SingletonPhase::Idle) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (phase != SingletonPhase::Initialized) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    ble_store_config_init();
    return {};
}

} // namespace detail

HostStatus BondStore::init_default_store_impl() noexcept {
    return detail::init_default_bond_store_impl();
}

HostError BondStore::rr_status_impl(const StoreStatusEvent &event) noexcept {
    if (!detail::is_host_initialized()) {
        return HostError::from_code(HostError::Code::Disabled);
    }

    int c_obj_type = 0;
    bool supported = true;
    if (!to_c_obj_type(event.obj_type, c_obj_type, supported)) {
        return HostError::from_code(supported ? HostError::Code::Invalid
                                              : HostError::Code::NotSupported);
    }

    struct ble_store_status_event c_ev{};
    union ble_store_value c_val{};

    if (event.kind == StoreStatusEventKind::Overflow) {
        c_ev.event_code = BLE_STORE_EVENT_OVERFLOW;
        c_ev.overflow.obj_type = c_obj_type;
        if (c_obj_type == BLE_STORE_OBJ_TYPE_CCCD) {
            if (!event.peer_addr.has_value()) {
                return HostError::from_code(HostError::Code::Invalid);
            }
            c_val.cccd.peer_addr = to_c_addr(*event.peer_addr);
        } else if (c_obj_type == BLE_STORE_OBJ_TYPE_CSFC) {
            if (!event.peer_addr.has_value()) {
                return HostError::from_code(HostError::Code::Invalid);
            }
            c_val.csfc.peer_addr = to_c_addr(*event.peer_addr);
        } else if (event.peer_addr.has_value() &&
                   (c_obj_type == BLE_STORE_OBJ_TYPE_OUR_SEC ||
                    c_obj_type == BLE_STORE_OBJ_TYPE_PEER_SEC)) {
            c_val.sec.peer_addr = to_c_addr(*event.peer_addr);
        }
        c_ev.overflow.value = &c_val;
    } else if (event.kind == StoreStatusEventKind::Full) {
        c_ev.event_code = BLE_STORE_EVENT_FULL;
        c_ev.full.obj_type = c_obj_type;
        c_ev.full.conn_handle = event.conn_handle;
    } else {
        return HostError::from_code(HostError::Code::Invalid);
    }

    const int rc = ble_store_util_status_rr(&c_ev, nullptr);
    return HostError::from_raw(rc);
}

HostResult<std::size_t> BondStore::count_impl(StoreObjectType type) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }

    int c_obj_type = 0;
    bool supported = true;
    if (!to_c_obj_type(type, c_obj_type, supported)) {
        return std::unexpected(HostError::from_code(
            supported ? HostError::Code::Invalid : HostError::Code::NotSupported));
    }

    int raw_count = 0;
    const int rc = ble_store_util_count(c_obj_type, &raw_count);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return raw_count > 0 ? static_cast<std::size_t>(raw_count) : 0U;
}

HostResult<std::size_t> BondStore::bonded_peers_impl(std::span<BleAddress> out) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (out.empty()) {
        return std::size_t{0U};
    }

    PeerCollectContext ctx{out, 0U, 0};
    const int rc = ble_store_iterate(BLE_STORE_OBJ_TYPE_OUR_SEC, c_collect_unique_peer, &ctx);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    if (ctx.status != 0) {
        return std::unexpected(HostError::from_raw(ctx.status));
    }
    return ctx.count;
}

HostStatus BondStore::delete_peer_impl(const BleAddress &peer_id_addr) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    const ble_addr_t addr = to_c_addr(peer_id_addr);
    const int rc = ble_store_util_delete_peer(&addr);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostStatus BondStore::delete_oldest_peer_impl() noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    const int rc = ble_store_util_delete_oldest_peer();
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostStatus BondStore::clear_impl() noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    const int rc = ble_store_clear();
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostResult<BondSecRecord> BondStore::read_sec_impl(StoreObjectType type,
                                                   const BondSecKey &key) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (type != StoreObjectType::OurSec && type != StoreObjectType::PeerSec) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    if (type == StoreObjectType::OurSec) {
        if (!is_public_or_random(key.peer_addr.type()) && !is_any_addr(key.peer_addr)) {
            return std::unexpected(HostError::from_code(HostError::Code::Invalid));
        }
    } else {
        if (!is_public_or_random(key.peer_addr.type())) {
            return std::unexpected(HostError::from_code(HostError::Code::Invalid));
        }
    }

    struct ble_store_key_sec c_key{};
    c_key.peer_addr = to_c_addr(key.peer_addr);
    c_key.idx = key.index;

    struct ble_store_value_sec c_val{};
    const int rc = (type == StoreObjectType::OurSec) ? ble_store_read_our_sec(&c_key, &c_val)
                                                     : ble_store_read_peer_sec(&c_key, &c_val);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return from_c_sec_val(c_val);
}

HostStatus BondStore::write_sec_impl(StoreObjectType type, const BondSecRecord &val) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (type != StoreObjectType::OurSec && type != StoreObjectType::PeerSec) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    if (!is_public_or_random(val.peer_addr.type()) ||
        (!val.ltk_present && !val.irk_present && !val.csrk_present)) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    const struct ble_store_value_sec c_val = to_c_sec_val(val);
    const int rc = (type == StoreObjectType::OurSec) ? ble_store_write_our_sec(&c_val)
                                                     : ble_store_write_peer_sec(&c_val);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostStatus BondStore::delete_sec_impl(StoreObjectType type, const BondSecKey &key) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (type != StoreObjectType::OurSec && type != StoreObjectType::PeerSec) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    struct ble_store_key_sec c_key{};
    c_key.peer_addr = to_c_addr(key.peer_addr);
    c_key.idx = key.index;

    const int rc = (type == StoreObjectType::OurSec) ? ble_store_delete_our_sec(&c_key)
                                                     : ble_store_delete_peer_sec(&c_key);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostResult<BondCccdRecord> BondStore::read_cccd_impl(const BondCccdKey &key) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }

    struct ble_store_key_cccd c_key{};
    c_key.peer_addr = to_c_addr(key.peer_addr);
    c_key.chr_val_handle = key.chr_val_handle;
    c_key.idx = key.index;

    struct ble_store_value_cccd c_val{};
    const int rc = ble_store_read_cccd(&c_key, &c_val);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return BondCccdRecord{
        .peer_addr = from_c_addr(c_val.peer_addr),
        .chr_val_handle = c_val.chr_val_handle,
        .flags = c_val.flags,
        .value_changed = (c_val.value_changed != 0U),
    };
}

HostStatus BondStore::write_cccd_impl(const BondCccdRecord &val) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }

    struct ble_store_value_cccd c_val{};
    c_val.peer_addr = to_c_addr(val.peer_addr);
    c_val.chr_val_handle = val.chr_val_handle;
    c_val.flags = val.flags;
    c_val.value_changed = val.value_changed ? 1U : 0U;

    const int rc = ble_store_write_cccd(&c_val);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostStatus BondStore::delete_cccd_impl(const BondCccdKey &key) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }

    struct ble_store_key_cccd c_key{};
    c_key.peer_addr = to_c_addr(key.peer_addr);
    c_key.chr_val_handle = key.chr_val_handle;
    c_key.idx = key.index;

    const int rc = ble_store_delete_cccd(&c_key);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

HostStatus BondStore::for_each_sec_impl(
    StoreObjectType type,
    core::FunctionRef<bool(const BondSecRecord &) noexcept> visitor) noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (type != StoreObjectType::OurSec && type != StoreObjectType::PeerSec) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }

    const int c_obj_type =
        (type == StoreObjectType::OurSec) ? BLE_STORE_OBJ_TYPE_OUR_SEC : BLE_STORE_OBJ_TYPE_PEER_SEC;
    SecIterateContext ctx{visitor, c_obj_type};
    const int rc = ble_store_iterate(c_obj_type, c_sec_iterator, &ctx);
    if (rc != 0) {
        return std::unexpected(HostError::from_raw(rc));
    }
    return {};
}

} // namespace idf_cpp::bt::nimble

#else

namespace idf_cpp::bt::nimble {

namespace detail {

HostStatus init_default_bond_store_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

} // namespace detail

HostStatus BondStore::init_default_store_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostError BondStore::rr_status_impl(const StoreStatusEvent & /*event*/) noexcept {
    return HostError::from_code(HostError::Code::NotSupported);
}

HostResult<std::size_t> BondStore::count_impl(StoreObjectType /*type*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<std::size_t> BondStore::bonded_peers_impl(std::span<BleAddress> /*out*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus BondStore::delete_peer_impl(const BleAddress & /*peer_id_addr*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus BondStore::delete_oldest_peer_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus BondStore::clear_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<BondSecRecord> BondStore::read_sec_impl(StoreObjectType /*type*/,
                                                   const BondSecKey & /*key*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus BondStore::write_sec_impl(StoreObjectType /*type*/,
                                     const BondSecRecord & /*val*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus BondStore::delete_sec_impl(StoreObjectType /*type*/,
                                      const BondSecKey & /*key*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<BondCccdRecord> BondStore::read_cccd_impl(const BondCccdKey & /*key*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus BondStore::write_cccd_impl(const BondCccdRecord & /*val*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus BondStore::delete_cccd_impl(const BondCccdKey & /*key*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus BondStore::for_each_sec_impl(
    StoreObjectType /*type*/,
    core::FunctionRef<bool(const BondSecRecord &) noexcept> /*visitor*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

} // namespace idf_cpp::bt::nimble

#endif
