#include "idf_cpp/mdns/mdns.hpp"

#include <array>
#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"

#include "esp_err.h"
#include "esp_netif.h"
#include "esp_netif_ip_addr.h"
#include "mdns.h"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::mdns {

// ---------------------------------------------------------------------------
// Compile-Time C / C++ ABI Parity Assertions
// ---------------------------------------------------------------------------

static_assert(kMaxInterfaces == static_cast<std::size_t>(CONFIG_MDNS_MAX_INTERFACES));
static_assert(kMaxServices == static_cast<std::size_t>(CONFIG_MDNS_MAX_SERVICES));
static_assert(kNameMaxLen == static_cast<std::size_t>(MDNS_NAME_MAX_LEN));
static_assert(kNameBufLen == static_cast<std::size_t>(MDNS_NAME_BUF_LEN));

static_assert(static_cast<uint8_t>(IpProtocol::V4) == static_cast<uint8_t>(MDNS_IP_PROTOCOL_V4));
static_assert(static_cast<uint8_t>(IpProtocol::V6) == static_cast<uint8_t>(MDNS_IP_PROTOCOL_V6));
static_assert(static_cast<uint8_t>(IpProtocol::Unknown) ==
              static_cast<uint8_t>(MDNS_IP_PROTOCOL_MAX));

static_assert(static_cast<uint16_t>(RecordType::A) == MDNS_TYPE_A);
static_assert(static_cast<uint16_t>(RecordType::Ptr) == MDNS_TYPE_PTR);
static_assert(static_cast<uint16_t>(RecordType::Txt) == MDNS_TYPE_TXT);
static_assert(static_cast<uint16_t>(RecordType::Aaaa) == MDNS_TYPE_AAAA);
static_assert(static_cast<uint16_t>(RecordType::Srv) == MDNS_TYPE_SRV);
static_assert(static_cast<uint16_t>(RecordType::Opt) == MDNS_TYPE_OPT);
static_assert(static_cast<uint16_t>(RecordType::Nsec) == MDNS_TYPE_NSEC);
static_assert(static_cast<uint16_t>(RecordType::Any) == MDNS_TYPE_ANY);

static_assert(static_cast<uint8_t>(QueryTransmission::Unicast) ==
              static_cast<uint8_t>(MDNS_QUERY_UNICAST));
static_assert(static_cast<uint8_t>(QueryTransmission::Multicast) ==
              static_cast<uint8_t>(MDNS_QUERY_MULTICAST));

static_assert(static_cast<uint32_t>(NetifEventAction::EnableIp4) ==
              static_cast<uint32_t>(MDNS_EVENT_ENABLE_IP4));
static_assert(static_cast<uint32_t>(NetifEventAction::EnableIp6) ==
              static_cast<uint32_t>(MDNS_EVENT_ENABLE_IP6));
static_assert(static_cast<uint32_t>(NetifEventAction::AnnounceIp4) ==
              static_cast<uint32_t>(MDNS_EVENT_ANNOUNCE_IP4));
static_assert(static_cast<uint32_t>(NetifEventAction::AnnounceIp6) ==
              static_cast<uint32_t>(MDNS_EVENT_ANNOUNCE_IP6));
static_assert(static_cast<uint32_t>(NetifEventAction::DisableIp4) ==
              static_cast<uint32_t>(MDNS_EVENT_DISABLE_IP4));
static_assert(static_cast<uint32_t>(NetifEventAction::DisableIp6) ==
              static_cast<uint32_t>(MDNS_EVENT_DISABLE_IP6));
static_assert(static_cast<uint32_t>(NetifEventAction::Ip4ReverseLookup) ==
              static_cast<uint32_t>(MDNS_EVENT_IP4_REVERSE_LOOKUP));
static_assert(static_cast<uint32_t>(NetifEventAction::Ip6ReverseLookup) ==
              static_cast<uint32_t>(MDNS_EVENT_IP6_REVERSE_LOOKUP));

// ---------------------------------------------------------------------------
// Internal State, Epoch Guard & Callback Registries
// ---------------------------------------------------------------------------

namespace detail {

struct DetailAccess {
    static QueryResult make_result(const mdns_result_t *r) noexcept { return QueryResult{r}; }
    static QueryResults make_results(mdns_result_t *head, uint64_t epoch) noexcept {
        return QueryResults{head, epoch};
    }
    static ScopedService make_scoped_service(core::FixedString<kNameBufLen> instance,
                                             bool has_instance,
                                             core::FixedString<kNameBufLen> service_type,
                                             core::FixedString<kNameBufLen> proto,
                                             core::FixedString<kNameBufLen> hostname,
                                             bool has_hostname,
                                             uint64_t epoch) noexcept {
        ScopedService out{};
        out.instance_ = instance;
        out.service_type_ = service_type;
        out.proto_ = proto;
        out.hostname_ = hostname;
        out.has_instance_ = has_instance;
        out.has_hostname_ = has_hostname;
        out.daemon_epoch_ = epoch;
        out.active_ = true;
        return out;
    }
    static ScopedDelegatedHost make_scoped_delegated_host(core::FixedString<kNameBufLen> hostname,
                                                          uint64_t epoch) noexcept {
        ScopedDelegatedHost out{};
        out.hostname_ = hostname;
        out.daemon_epoch_ = epoch;
        out.active_ = true;
        return out;
    }
    static BrowseHandle make_browse_handle(mdns_browse_t *handle,
                                           core::FixedString<kNameBufLen> service_type,
                                           core::FixedString<kNameBufLen> proto,
                                           core::FixedString<kNameBufLen> subtype,
                                           bool has_subtype,
                                           uint64_t epoch) noexcept {
        BrowseHandle out{};
        out.handle_ = handle;
        out.service_type_ = service_type;
        out.proto_ = proto;
        out.subtype_ = subtype;
        out.has_subtype_ = has_subtype;
        out.daemon_epoch_ = epoch;
        return out;
    }
    static AsyncQuery make_async_query(mdns_search_once_t *handle, uint64_t epoch) noexcept {
        AsyncQuery out{};
        out.handle_ = handle;
        out.daemon_epoch_ = epoch;
        out.finished_ = false;
        return out;
    }
    static ServiceDaemon make_daemon(uint64_t epoch) noexcept {
        ServiceDaemon out{};
        out.epoch_ = epoch;
        out.active_ = true;
        return out;
    }
};

} // namespace detail

namespace {

std::atomic<bool> s_daemon_busy{false};
std::atomic<uint64_t> s_active_epoch{0U};
std::atomic<uint64_t> s_next_epoch{1U};

portMUX_TYPE s_registry_init_mux = portMUX_INITIALIZER_UNLOCKED;
StaticSemaphore_t s_registry_mutex_storage{};
SemaphoreHandle_t s_registry_mutex{nullptr};
std::atomic<bool> s_registry_mutex_ready{false};

void ensure_registry_mutex() noexcept {
    if (!s_registry_mutex_ready.load(std::memory_order_acquire)) {
        portENTER_CRITICAL(&s_registry_init_mux);
        if (!s_registry_mutex_ready.load(std::memory_order_relaxed)) {
            s_registry_mutex = xSemaphoreCreateMutexStatic(&s_registry_mutex_storage);
            s_registry_mutex_ready.store(true, std::memory_order_release);
        }
        portEXIT_CRITICAL(&s_registry_init_mux);
    }
}

class RegistryLock {
public:
    RegistryLock() noexcept {
        ensure_registry_mutex();
        if (s_registry_mutex != nullptr) {
            xSemaphoreTake(s_registry_mutex, portMAX_DELAY);
        }
    }
    ~RegistryLock() noexcept {
        if (s_registry_mutex != nullptr) {
            xSemaphoreGive(s_registry_mutex);
        }
    }

    RegistryLock(const RegistryLock &) = delete;
    RegistryLock &operator=(const RegistryLock &) = delete;
};

[[nodiscard]] bool is_daemon_epoch_active(uint64_t epoch) noexcept {
    return epoch != 0U && s_active_epoch.load(std::memory_order_acquire) == epoch;
}

[[nodiscard]] char to_ascii_lower(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch - 'A' + 'a');
    }
    return ch;
}

[[nodiscard]] bool ascii_iequals(const char *lhs, const char *rhs) noexcept {
    if (lhs == nullptr || rhs == nullptr) {
        return false;
    }
    std::size_t idx = 0U;
    while (lhs[idx] != '\0' && rhs[idx] != '\0') {
        if (to_ascii_lower(lhs[idx]) != to_ascii_lower(rhs[idx])) {
            return false;
        }
        ++idx;
    }
    return lhs[idx] == rhs[idx];
}

[[nodiscard]] bool ascii_iequals_nullable(const char *lhs, const char *rhs) noexcept {
    const bool lhs_empty = (lhs == nullptr || lhs[0] == '\0');
    const bool rhs_empty = (rhs == nullptr || rhs[0] == '\0');
    if (lhs_empty && rhs_empty) {
        return true;
    }
    if (lhs_empty || rhs_empty) {
        return false;
    }
    return ascii_iequals(lhs, rhs);
}

[[nodiscard]] core::Result<core::FixedString<kNameBufLen>>
copy_name_checked(core::zstring_view name, bool allow_empty = false) noexcept {
    if (name.empty()) {
        if (!allow_empty) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return core::FixedString<kNameBufLen>{};
    }
    if (name.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    core::FixedString<kNameBufLen> out{};
    std::memcpy(out.data, name.c_str(), name.size());
    out.data[name.size()] = '\0';
    return out;
}

[[nodiscard]] core::Result<core::FixedString<kNameBufLen>>
copy_optional_name_checked(std::optional<core::zstring_view> opt_name,
                           bool &has_value_out) noexcept {
    if (!opt_name.has_value()) {
        has_value_out = false;
        return core::FixedString<kNameBufLen>{};
    }
    if (opt_name->empty() || opt_name->size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    auto copied = copy_name_checked(*opt_name);
    if (!copied.has_value()) {
        return std::unexpected(copied.error());
    }
    has_value_out = true;
    return *copied;
}

[[nodiscard]] std::optional<net::IpAddress>
esp_ip_to_cpp(const esp_ip_addr_t &addr) noexcept {
    if (addr.type == ESP_IPADDR_TYPE_V4) {
        return net::IpAddress{net::Ipv4Address::from_network_u32(addr.u_addr.ip4.addr)};
    }
    if (addr.type == ESP_IPADDR_TYPE_V6) {
        const std::array<uint32_t, 4U> words{
            addr.u_addr.ip6.addr[0],
            addr.u_addr.ip6.addr[1],
            addr.u_addr.ip6.addr[2],
            addr.u_addr.ip6.addr[3],
        };
        return net::IpAddress{net::Ipv6Address::from_network_u32_words(words, addr.u_addr.ip6.zone)};
    }
    return std::nullopt;
}

[[nodiscard]] esp_ip_addr_t cpp_ip_to_esp(const net::IpAddress &addr) noexcept {
    esp_ip_addr_t out{};
    if (const auto v4 = addr.as_v4(); v4.has_value()) {
        out.type = ESP_IPADDR_TYPE_V4;
        out.u_addr.ip4.addr = v4->to_network_u32();
    } else if (const auto v6 = addr.as_v6(); v6.has_value()) {
        out.type = ESP_IPADDR_TYPE_V6;
        const auto words = v6->to_network_u32_words();
        for (std::size_t i = 0U; i < 4U; ++i) {
            out.u_addr.ip6.addr[i] = words[i];
        }
        out.u_addr.ip6.zone = v6->zone();
    }
    return out;
}

struct TxtMarshalResult {
    static constexpr std::size_t kInlineCap = 16U;

    std::array<mdns_txt_item_with_value_len_t, kInlineCap> inline_buf{};
    std::unique_ptr<mdns_txt_item_with_value_len_t[]> heap_buf{};
    mdns_txt_item_with_value_len_t *data{nullptr};
    std::size_t count{0U};

    [[nodiscard]] core::Status populate(std::span<const TxtItem> items) noexcept {
        if (items.size() > kMaxTxtItemCount) {
            return std::unexpected(core::Error::invalid_size());
        }
        count = items.size();
        if (count == 0U) {
            data = nullptr;
            return {};
        }
        if (items.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }

        if (count <= kInlineCap) {
            data = inline_buf.data();
        } else {
            heap_buf.reset(new (std::nothrow) mdns_txt_item_with_value_len_t[count]);
            if (!heap_buf) {
                return std::unexpected(core::Error::no_mem());
            }
            data = heap_buf.get();
        }

        for (std::size_t i = 0U; i < count; ++i) {
            const TxtItem &item = items[i];
            if (item.key.empty()) {
                return std::unexpected(core::Error::invalid_arg());
            }
            data[i].key = item.key.c_str();
            if (!item.value.has_value()) {
                data[i].value = nullptr;
                data[i].value_len = 0U;
            } else {
                const std::size_t vlen = item.value->size();
                if (vlen > kMaxTxtValueLen) {
                    return std::unexpected(core::Error::invalid_size());
                }
                data[i].value = reinterpret_cast<const uint8_t *>(item.value->c_str());
                data[i].value_len = static_cast<uint8_t>(vlen);
            }
        }
        return {};
    }
};

struct AddrListMarshalResult {
    static constexpr std::size_t kInlineCap = 8U;

    std::array<mdns_ip_addr_t, kInlineCap> inline_buf{};
    std::unique_ptr<mdns_ip_addr_t[]> heap_buf{};
    mdns_ip_addr_t *head{nullptr};

    [[nodiscard]] core::Status populate(std::span<const net::IpAddress> addrs) noexcept {
        if (addrs.empty()) {
            head = nullptr;
            return {};
        }
        if (addrs.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }

        mdns_ip_addr_t *arr = nullptr;
        if (addrs.size() <= kInlineCap) {
            arr = inline_buf.data();
        } else {
            heap_buf.reset(new (std::nothrow) mdns_ip_addr_t[addrs.size()]);
            if (!heap_buf) {
                return std::unexpected(core::Error::no_mem());
            }
            arr = heap_buf.get();
        }

        for (std::size_t i = 0U; i < addrs.size(); ++i) {
            arr[i].addr = cpp_ip_to_esp(addrs[i]);
            arr[i].next = (i + 1U < addrs.size()) ? &arr[i + 1U] : nullptr;
        }
        head = &arr[0];
        return {};
    }
};

// -- Hostname Changed Callback Nodes ----------------------------------------

struct HostnameChangedSlot {
    uint64_t epoch{0U};
    ServiceDaemon::HostnameChangedCallback callback{};
    HostnameChangedSlot *next{nullptr};
};

HostnameChangedSlot *s_hostname_cb_head{nullptr};

void hostname_changed_trampoline(const char *hostname, void *arg) {
    auto *slot = static_cast<HostnameChangedSlot *>(arg);
    if (slot == nullptr || !is_daemon_epoch_active(slot->epoch)) {
        return;
    }
    if (slot->callback) {
        slot->callback(std::string_view{hostname != nullptr ? hostname : ""});
    }
}

// -- Continuous Browse Callback Nodes ---------------------------------------

#if defined(CONFIG_MDNS_ENABLE_BROWSE) && (CONFIG_MDNS_ENABLE_BROWSE)
struct BrowseSlot {
    uint64_t epoch{0U};
    core::FixedString<kNameBufLen> service_type{};
    core::FixedString<kNameBufLen> proto{};
    core::FixedString<kNameBufLen> subtype{};
    bool has_subtype{false};
    BrowseHandle::Callback callback{};
    BrowseSlot *next{nullptr};
};

BrowseSlot *s_browse_head{nullptr};

[[nodiscard]] BrowseSlot *find_browse_slot_locked(uint64_t epoch,
                                                  const char *service,
                                                  const char *proto,
                                                  const char *subtype) noexcept {
    for (BrowseSlot *cur = s_browse_head; cur != nullptr; cur = cur->next) {
        if (cur->epoch != epoch) {
            continue;
        }
        const char *slot_sub = cur->has_subtype ? cur->subtype.c_str() : nullptr;
        if (ascii_iequals(cur->service_type.c_str(), service) &&
            ascii_iequals(cur->proto.c_str(), proto) &&
            ascii_iequals_nullable(slot_sub, subtype)) {
            return cur;
        }
    }
    return nullptr;
}

void remove_browse_slot_locked(const BrowseSlot *target) noexcept {
    BrowseSlot *prev = nullptr;
    BrowseSlot *cur = s_browse_head;
    while (cur != nullptr) {
        if (cur == target) {
            if (prev != nullptr) {
                prev->next = cur->next;
            } else {
                s_browse_head = cur->next;
            }
            delete cur;
            return;
        }
        prev = cur;
        cur = cur->next;
    }
}

void browse_notify_trampoline(mdns_result_t *result) {
    if (result == nullptr) {
        return;
    }
    const uint64_t epoch = s_active_epoch.load(std::memory_order_acquire);
    if (!is_daemon_epoch_active(epoch)) {
        return;
    }

    RegistryLock lock{};
    BrowseSlot *slot =
        find_browse_slot_locked(epoch, result->service_type, result->proto, result->subtype);
    if (slot != nullptr && slot->callback) {
        const QueryResult view = detail::DetailAccess::make_result(result);
        slot->callback(view);
    }
}
#endif // CONFIG_MDNS_ENABLE_BROWSE

// -- Async Query Callback Nodes ---------------------------------------------

struct AsyncQuerySlot {
    uint64_t epoch{0U};
    mdns_search_once_t *search{nullptr};
    AsyncQuery::NotifyCallback callback{};
    AsyncQuerySlot *next{nullptr};
};

struct EarlyAsyncEntry {
    uint64_t epoch{0U};
    mdns_search_once_t *search{nullptr};
};

AsyncQuerySlot *s_async_head{nullptr};
std::array<EarlyAsyncEntry, 16U> s_early_async{};

void record_early_async_locked(uint64_t epoch, mdns_search_once_t *search) noexcept {
    for (EarlyAsyncEntry &entry : s_early_async) {
        if (entry.epoch == 0U || entry.search == nullptr) {
            entry.epoch = epoch;
            entry.search = search;
            return;
        }
    }
}

[[nodiscard]] bool consume_early_async_locked(uint64_t epoch,
                                              const mdns_search_once_t *search) noexcept {
    for (EarlyAsyncEntry &entry : s_early_async) {
        if (entry.epoch == epoch && entry.search == search) {
            entry.epoch = 0U;
            entry.search = nullptr;
            return true;
        }
    }
    return false;
}

void remove_async_slot_locked(uint64_t epoch, const mdns_search_once_t *search) noexcept {
    (void)consume_early_async_locked(epoch, search);
    AsyncQuerySlot *prev = nullptr;
    AsyncQuerySlot *cur = s_async_head;
    while (cur != nullptr) {
        if (cur->epoch == epoch && cur->search == search) {
            if (prev != nullptr) {
                prev->next = cur->next;
            } else {
                s_async_head = cur->next;
            }
            delete cur;
            return;
        }
        prev = cur;
        cur = cur->next;
    }
}

void async_query_notify_trampoline(mdns_search_once_t *search) {
    if (search == nullptr) {
        return;
    }
    const uint64_t epoch = s_active_epoch.load(std::memory_order_acquire);
    if (!is_daemon_epoch_active(epoch)) {
        return;
    }

    AsyncQuery::NotifyCallback cb{};
    {
        RegistryLock lock{};
        bool found = false;
        for (AsyncQuerySlot *cur = s_async_head; cur != nullptr; cur = cur->next) {
            if (cur->epoch == epoch && cur->search == search) {
                cb = std::move(cur->callback);
                remove_async_slot_locked(epoch, search);
                found = true;
                break;
            }
        }
        if (!found) {
            record_early_async_locked(epoch, search);
        }
    }
    if (cb) {
        cb();
    }
}

void cleanup_epoch_registries(uint64_t epoch) noexcept {
    RegistryLock lock{};

    HostnameChangedSlot *h_prev = nullptr;
    HostnameChangedSlot *h_cur = s_hostname_cb_head;
    while (h_cur != nullptr) {
        HostnameChangedSlot *next = h_cur->next;
        if (h_cur->epoch == epoch) {
            if (h_prev != nullptr) {
                h_prev->next = next;
            } else {
                s_hostname_cb_head = next;
            }
            delete h_cur;
        } else {
            h_prev = h_cur;
        }
        h_cur = next;
    }

#if defined(CONFIG_MDNS_ENABLE_BROWSE) && (CONFIG_MDNS_ENABLE_BROWSE)
    BrowseSlot *b_prev = nullptr;
    BrowseSlot *b_cur = s_browse_head;
    while (b_cur != nullptr) {
        BrowseSlot *next = b_cur->next;
        if (b_cur->epoch == epoch) {
            if (b_prev != nullptr) {
                b_prev->next = next;
            } else {
                s_browse_head = next;
            }
            delete b_cur;
        } else {
            b_prev = b_cur;
        }
        b_cur = next;
    }
#endif

    AsyncQuerySlot *a_prev = nullptr;
    AsyncQuerySlot *a_cur = s_async_head;
    while (a_cur != nullptr) {
        AsyncQuerySlot *next = a_cur->next;
        if (a_cur->epoch == epoch) {
            if (a_prev != nullptr) {
                a_prev->next = next;
            } else {
                s_async_head = next;
            }
            delete a_cur;
        } else {
            a_prev = a_cur;
        }
        a_cur = next;
    }

    for (EarlyAsyncEntry &entry : s_early_async) {
        if (entry.epoch == epoch) {
            entry.epoch = 0U;
            entry.search = nullptr;
        }
    }
}

[[nodiscard]] const mdns_result_t *as_c_result(const void *raw) noexcept {
    return static_cast<const mdns_result_t *>(raw);
}

[[nodiscard]] mdns_result_t *as_mut_c_result(void *raw) noexcept {
    return static_cast<mdns_result_t *>(raw);
}

[[nodiscard]] core::Status
add_service_impl(std::optional<core::zstring_view> instance_name,
                 core::zstring_view service_type,
                 core::zstring_view proto,
                 std::optional<core::zstring_view> hostname,
                 uint16_t port,
                 std::span<const TxtItem> txt) noexcept {
    if (port == 0U || service_type.empty() || service_type.size() > kNameMaxLen ||
        proto.empty() || proto.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    TxtMarshalResult marshaled{};
    IDF_CPP_RETURN_IF_ERROR(marshaled.populate(txt));

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;

    const esp_err_t err = mdns_service_add_for_host_with_explicit_txt_item_value_len(
        inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, port, marshaled.data,
        marshaled.count);
    return core::make_status(err);
}

[[nodiscard]] core::Status
set_service_txt_impl(std::optional<core::zstring_view> instance_name,
                     core::zstring_view service_type,
                     core::zstring_view proto,
                     std::optional<core::zstring_view> hostname,
                     std::span<const TxtItem> txt) noexcept {
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    TxtMarshalResult marshaled{};
    IDF_CPP_RETURN_IF_ERROR(marshaled.populate(txt));

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;

    const esp_err_t err = mdns_service_txt_set_for_host_with_explicit_txt_item_value_len(
        inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, marshaled.data,
        static_cast<uint8_t>(marshaled.count));
    return core::make_status(err);
}

[[nodiscard]] core::Status
set_service_txt_item_impl(std::optional<core::zstring_view> instance_name,
                          core::zstring_view service_type,
                          core::zstring_view proto,
                          std::optional<core::zstring_view> hostname,
                          core::zstring_view key,
                          std::optional<core::zstring_view> value) noexcept {
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || key.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (value.has_value() && value->size() > kMaxTxtValueLen) {
        return std::unexpected(core::Error::invalid_size());
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;
    const char *val_ptr = value.has_value() ? value->c_str() : nullptr;
    const uint8_t val_len = value.has_value() ? static_cast<uint8_t>(value->size()) : 0U;

    const esp_err_t err = mdns_service_txt_item_set_for_host_with_explicit_value_len(
        inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, key.c_str(), val_ptr, val_len);
    return core::make_status(err);
}

[[nodiscard]] core::Status
remove_service_txt_item_impl(std::optional<core::zstring_view> instance_name,
                             core::zstring_view service_type,
                             core::zstring_view proto,
                             std::optional<core::zstring_view> hostname,
                             core::zstring_view key) noexcept {
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || key.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;

    return core::make_status(mdns_service_txt_item_remove_for_host(
        inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, key.c_str()));
}

[[nodiscard]] core::Status
set_service_port_impl(std::optional<core::zstring_view> instance_name,
                      core::zstring_view service_type,
                      core::zstring_view proto,
                      std::optional<core::zstring_view> hostname,
                      uint16_t port) noexcept {
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || port == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;

    return core::make_status(mdns_service_port_set_for_host(
        inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, port));
}

[[nodiscard]] core::Status
set_service_instance_name_impl(std::optional<core::zstring_view> old_instance_name,
                               core::zstring_view service_type,
                               core::zstring_view proto,
                               std::optional<core::zstring_view> hostname,
                               core::zstring_view new_instance_name) noexcept {
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || new_instance_name.empty() ||
        new_instance_name.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (old_instance_name.has_value() &&
        (old_instance_name->empty() || old_instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const char *old_inst_ptr = old_instance_name.has_value() ? old_instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;

    return core::make_status(mdns_service_instance_name_set_for_host(
        old_inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, new_instance_name.c_str()));
}

[[nodiscard]] core::Status
add_subtype_impl(std::optional<core::zstring_view> instance_name,
                 core::zstring_view service_type,
                 core::zstring_view proto,
                 std::optional<core::zstring_view> hostname,
                 core::zstring_view subtype) noexcept {
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || subtype.empty() || subtype.size() > kMaxSubtypeLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;

    return core::make_status(mdns_service_subtype_add_for_host(
        inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, subtype.c_str()));
}

[[nodiscard]] core::Status
remove_subtype_impl(std::optional<core::zstring_view> instance_name,
                    core::zstring_view service_type,
                    core::zstring_view proto,
                    std::optional<core::zstring_view> hostname,
                    core::zstring_view subtype) noexcept {
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || subtype.empty() || subtype.size() > kMaxSubtypeLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;

    return core::make_status(mdns_service_subtype_remove_for_host(
        inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, subtype.c_str()));
}

[[nodiscard]] core::Status
marshal_subtypes_and_apply(bool is_update,
                           std::optional<core::zstring_view> instance_name,
                           core::zstring_view service_type,
                           core::zstring_view proto,
                           std::optional<core::zstring_view> hostname,
                           std::span<const core::zstring_view> subtypes) noexcept {
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (!is_update && subtypes.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (subtypes.size() > 255U) {
        return std::unexpected(core::Error::invalid_size());
    }
    if (!subtypes.empty() && subtypes.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }

    static constexpr std::size_t kInlineSubtypes = 8U;
    std::array<mdns_subtype_item_t, kInlineSubtypes> inline_buf{};
    std::unique_ptr<mdns_subtype_item_t[]> heap_buf{};
    mdns_subtype_item_t *arr = nullptr;

    if (!subtypes.empty()) {
        if (subtypes.size() <= kInlineSubtypes) {
            arr = inline_buf.data();
        } else {
            heap_buf.reset(new (std::nothrow) mdns_subtype_item_t[subtypes.size()]);
            if (!heap_buf) {
                return std::unexpected(core::Error::no_mem());
            }
            arr = heap_buf.get();
        }
        for (std::size_t i = 0U; i < subtypes.size(); ++i) {
            if (subtypes[i].empty() || subtypes[i].size() > kMaxSubtypeLen) {
                return std::unexpected(core::Error::invalid_arg());
            }
            arr[i].subtype = subtypes[i].c_str();
        }
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;
    const auto count = static_cast<uint8_t>(subtypes.size());

    const esp_err_t err =
        is_update
            ? mdns_service_subtype_update_multiple_items_for_host(
                  inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, arr, count)
            : mdns_service_subtype_add_multiple_items_for_host(
                  inst_ptr, service_type.c_str(), proto.c_str(), host_ptr, arr, count);
    return core::make_status(err);
}

[[nodiscard]] core::Result<uint32_t>
validate_timeout_ms(std::chrono::milliseconds timeout) noexcept {
    const auto ms = timeout.count();
    if (ms <= 0 || ms > static_cast<std::chrono::milliseconds::rep>(UINT32_MAX)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return static_cast<uint32_t>(ms);
}

[[nodiscard]] bool validate_query_tuple(std::optional<core::zstring_view> name,
                                        std::optional<core::zstring_view> service_type,
                                        std::optional<core::zstring_view> proto) noexcept {
    if (name.has_value() && name->size() > kNameMaxLen) {
        return false;
    }
    if (service_type.has_value() != proto.has_value()) {
        return false;
    }
    if (service_type.has_value()) {
        if (service_type->empty() || service_type->size() > kNameMaxLen || proto->empty() ||
            proto->size() > kNameMaxLen) {
            return false;
        }
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// QueryResult
// ---------------------------------------------------------------------------

const void *QueryResult::netif_handle() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? r->esp_netif : nullptr;
}

uint32_t QueryResult::ttl() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? r->ttl : 0U;
}

IpProtocol QueryResult::ip_protocol() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr) {
        return IpProtocol::Unknown;
    }
    switch (r->ip_protocol) {
    case MDNS_IP_PROTOCOL_V4:
        return IpProtocol::V4;
    case MDNS_IP_PROTOCOL_V6:
        return IpProtocol::V6;
    case MDNS_IP_PROTOCOL_MAX:
    default:
        return IpProtocol::Unknown;
    }
}

std::optional<core::zstring_view> QueryResult::instance_name() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? core::zstring_view::try_from_c_str(r->instance_name) : std::nullopt;
}

std::optional<core::zstring_view> QueryResult::service_type() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? core::zstring_view::try_from_c_str(r->service_type) : std::nullopt;
}

std::optional<core::zstring_view> QueryResult::proto() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? core::zstring_view::try_from_c_str(r->proto) : std::nullopt;
}

std::optional<core::zstring_view> QueryResult::hostname() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? core::zstring_view::try_from_c_str(r->hostname) : std::nullopt;
}

std::optional<core::zstring_view> QueryResult::subtype() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? core::zstring_view::try_from_c_str(r->subtype) : std::nullopt;
}

uint16_t QueryResult::port() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? r->port : 0U;
}

std::size_t QueryResult::txt_count() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    return r != nullptr ? r->txt_count : 0U;
}

std::optional<TxtItem> QueryResult::txt_at(std::size_t index) const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr || r->txt == nullptr || index >= r->txt_count) {
        return std::nullopt;
    }
    const mdns_txt_item_t &entry = r->txt[index];
    if (entry.key == nullptr) {
        return std::nullopt;
    }
    TxtItem item{};
    item.key = core::zstring_view::from_c_str(entry.key);
    if (entry.value != nullptr) {
        item.value = core::zstring_view::from_c_str(entry.value);
    }
    return item;
}

std::optional<std::span<const std::byte>>
QueryResult::txt_raw_value_at(std::size_t index) const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr || r->txt == nullptr || index >= r->txt_count) {
        return std::nullopt;
    }
    const char *val = r->txt[index].value;
    if (val == nullptr) {
        return std::nullopt;
    }
    const std::size_t len = (r->txt_value_len != nullptr)
                                ? static_cast<std::size_t>(r->txt_value_len[index])
                                : std::strlen(val);
    return std::span<const std::byte>{reinterpret_cast<const std::byte *>(val), len};
}

std::optional<TxtItem> QueryResult::find_txt(std::string_view key) const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr || r->txt == nullptr) {
        return std::nullopt;
    }
    for (std::size_t i = 0U; i < r->txt_count; ++i) {
        if (r->txt[i].key != nullptr && std::string_view{r->txt[i].key} == key) {
            return txt_at(i);
        }
    }
    return std::nullopt;
}

void QueryResult::for_each_txt(core::FunctionRef<void(const TxtItem &)> cb) const {
    const std::size_t count = txt_count();
    for (std::size_t i = 0U; i < count; ++i) {
        if (const auto item = txt_at(i); item.has_value()) {
            cb(*item);
        }
    }
}

std::size_t QueryResult::addr_count() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr) {
        return 0U;
    }
    std::size_t count = 0U;
    for (const mdns_ip_addr_t *a = r->addr; a != nullptr; a = a->next) {
        ++count;
    }
    return count;
}

std::optional<net::IpAddress> QueryResult::addr_at(std::size_t index) const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr) {
        return std::nullopt;
    }
    std::size_t idx = 0U;
    for (const mdns_ip_addr_t *a = r->addr; a != nullptr; a = a->next) {
        if (idx == index) {
            return esp_ip_to_cpp(a->addr);
        }
        ++idx;
    }
    return std::nullopt;
}

std::optional<net::Ipv4Address> QueryResult::first_ipv4() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr) {
        return std::nullopt;
    }
    for (const mdns_ip_addr_t *a = r->addr; a != nullptr; a = a->next) {
        if (a->addr.type == ESP_IPADDR_TYPE_V4) {
            return net::Ipv4Address::from_network_u32(a->addr.u_addr.ip4.addr);
        }
    }
    return std::nullopt;
}

std::optional<net::Ipv6Address> QueryResult::first_ipv6() const noexcept {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr) {
        return std::nullopt;
    }
    for (const mdns_ip_addr_t *a = r->addr; a != nullptr; a = a->next) {
        if (a->addr.type == ESP_IPADDR_TYPE_V6) {
            const std::array<uint32_t, 4U> words{
                a->addr.u_addr.ip6.addr[0],
                a->addr.u_addr.ip6.addr[1],
                a->addr.u_addr.ip6.addr[2],
                a->addr.u_addr.ip6.addr[3],
            };
            return net::Ipv6Address::from_network_u32_words(words, a->addr.u_addr.ip6.zone);
        }
    }
    return std::nullopt;
}

void QueryResult::for_each_addr(core::FunctionRef<void(const net::IpAddress &)> cb) const {
    const mdns_result_t *r = as_c_result(raw_);
    if (r == nullptr) {
        return;
    }
    for (const mdns_ip_addr_t *a = r->addr; a != nullptr; a = a->next) {
        if (const auto ip = esp_ip_to_cpp(a->addr); ip.has_value()) {
            cb(*ip);
        }
    }
}

// ---------------------------------------------------------------------------
// QueryResults::Iterator & QueryResults
// ---------------------------------------------------------------------------

QueryResult QueryResults::Iterator::operator*() const noexcept {
    return detail::DetailAccess::make_result(as_c_result(node_));
}

QueryResults::Iterator &QueryResults::Iterator::operator++() noexcept {
    const mdns_result_t *cur = as_c_result(node_);
    node_ = cur != nullptr ? cur->next : nullptr;
    return *this;
}

QueryResults::Iterator QueryResults::Iterator::operator++(int) noexcept {
    Iterator copy{*this};
    ++(*this);
    return copy;
}

QueryResults::QueryResults(QueryResults &&other) noexcept
    : head_(std::exchange(other.head_, nullptr)),
      daemon_epoch_(std::exchange(other.daemon_epoch_, 0U)) {}

QueryResults &QueryResults::operator=(QueryResults &&other) noexcept {
    if (this != &other) {
        reset();
        head_ = std::exchange(other.head_, nullptr);
        daemon_epoch_ = std::exchange(other.daemon_epoch_, 0U);
    }
    return *this;
}

QueryResults::~QueryResults() noexcept {
    reset();
}

void QueryResults::reset() noexcept {
    void *old = std::exchange(head_, nullptr);
    const uint64_t epoch = std::exchange(daemon_epoch_, 0U);
    if (old != nullptr && is_daemon_epoch_active(epoch)) {
        mdns_query_results_free(as_mut_c_result(old));
    }
}

std::size_t QueryResults::size() const noexcept {
    std::size_t count = 0U;
    for (const mdns_result_t *cur = as_c_result(head_); cur != nullptr; cur = cur->next) {
        ++count;
    }
    return count;
}

QueryResult QueryResults::front() const noexcept {
    return detail::DetailAccess::make_result(as_c_result(head_));
}

std::optional<QueryResult> QueryResults::at(std::size_t index) const noexcept {
    std::size_t idx = 0U;
    for (const mdns_result_t *cur = as_c_result(head_); cur != nullptr; cur = cur->next) {
        if (idx == index) {
            return detail::DetailAccess::make_result(cur);
        }
        ++idx;
    }
    return std::nullopt;
}

QueryResults::Iterator QueryResults::begin() const noexcept {
    return Iterator{head_};
}

QueryResults::Iterator QueryResults::end() const noexcept {
    return Iterator{nullptr};
}

// ---------------------------------------------------------------------------
// ScopedService
// ---------------------------------------------------------------------------

ScopedService::ScopedService(ScopedService &&other) noexcept
    : instance_(other.instance_),
      service_type_(other.service_type_),
      proto_(other.proto_),
      hostname_(other.hostname_),
      has_instance_(std::exchange(other.has_instance_, false)),
      has_hostname_(std::exchange(other.has_hostname_, false)),
      daemon_epoch_(std::exchange(other.daemon_epoch_, 0U)),
      active_(std::exchange(other.active_, false)) {}

ScopedService &ScopedService::operator=(ScopedService &&other) noexcept {
    if (this != &other) {
        reset();
        instance_ = other.instance_;
        service_type_ = other.service_type_;
        proto_ = other.proto_;
        hostname_ = other.hostname_;
        has_instance_ = std::exchange(other.has_instance_, false);
        has_hostname_ = std::exchange(other.has_hostname_, false);
        daemon_epoch_ = std::exchange(other.daemon_epoch_, 0U);
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

ScopedService::~ScopedService() noexcept {
    reset();
}

std::optional<core::zstring_view> ScopedService::instance_name() const noexcept {
    if (!active_ || !has_instance_) {
        return std::nullopt;
    }
    return core::zstring_view{instance_};
}

core::zstring_view ScopedService::service_type() const noexcept {
    return active_ ? core::zstring_view{service_type_} : core::zstring_view{};
}

core::zstring_view ScopedService::proto() const noexcept {
    return active_ ? core::zstring_view{proto_} : core::zstring_view{};
}

std::optional<core::zstring_view> ScopedService::hostname() const noexcept {
    if (!active_ || !has_hostname_) {
        return std::nullopt;
    }
    return core::zstring_view{hostname_};
}

core::Status ScopedService::set_txt(std::span<const TxtItem> txt) noexcept {
    if (!active_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return set_service_txt_impl(instance_name(), service_type(), proto(), hostname(), txt);
}

core::Status ScopedService::set_txt_item(core::zstring_view key,
                                         std::optional<core::zstring_view> value) noexcept {
    if (!active_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return set_service_txt_item_impl(instance_name(), service_type(), proto(), hostname(), key,
                                     value);
}

core::Status ScopedService::remove_txt_item(core::zstring_view key) noexcept {
    if (!active_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return remove_service_txt_item_impl(instance_name(), service_type(), proto(), hostname(), key);
}

core::Status ScopedService::set_port(uint16_t port) noexcept {
    if (!active_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return set_service_port_impl(instance_name(), service_type(), proto(), hostname(), port);
}

core::Status ScopedService::set_instance_name(core::zstring_view new_instance_name) noexcept {
    if (!active_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    auto copied = copy_name_checked(new_instance_name);
    if (!copied.has_value()) {
        return std::unexpected(copied.error());
    }
    IDF_CPP_RETURN_IF_ERROR(set_service_instance_name_impl(
        instance_name(), service_type(), proto(), hostname(), new_instance_name));
    instance_ = *copied;
    has_instance_ = true;
    return {};
}

core::Status ScopedService::add_subtype(core::zstring_view subtype) noexcept {
    if (!active_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return add_subtype_impl(instance_name(), service_type(), proto(), hostname(), subtype);
}

core::Status ScopedService::remove_subtype(core::zstring_view subtype) noexcept {
    if (!active_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return remove_subtype_impl(instance_name(), service_type(), proto(), hostname(), subtype);
}

core::Status ScopedService::remove() noexcept {
    if (!active_) {
        return std::unexpected(core::Error::invalid_state());
    }
    const bool daemon_alive = is_daemon_epoch_active(daemon_epoch_);
    if (!daemon_alive) {
        release();
        return {};
    }
    const char *inst_ptr = has_instance_ ? instance_.c_str() : nullptr;
    const char *host_ptr = has_hostname_ ? hostname_.c_str() : nullptr;
    const esp_err_t err =
        mdns_service_remove_for_host(inst_ptr, service_type_.c_str(), proto_.c_str(), host_ptr);
    if (err == ESP_OK || err == ESP_ERR_NOT_FOUND) {
        release();
    }
    return core::make_status(err);
}

void ScopedService::release() noexcept {
    active_ = false;
    has_instance_ = false;
    has_hostname_ = false;
    daemon_epoch_ = 0U;
}

void ScopedService::reset() noexcept {
    if (active_) {
        (void)remove();
    }
}

// ---------------------------------------------------------------------------
// ScopedDelegatedHost
// ---------------------------------------------------------------------------

ScopedDelegatedHost::ScopedDelegatedHost(ScopedDelegatedHost &&other) noexcept
    : hostname_(other.hostname_),
      daemon_epoch_(std::exchange(other.daemon_epoch_, 0U)),
      active_(std::exchange(other.active_, false)) {}

ScopedDelegatedHost &ScopedDelegatedHost::operator=(ScopedDelegatedHost &&other) noexcept {
    if (this != &other) {
        reset();
        hostname_ = other.hostname_;
        daemon_epoch_ = std::exchange(other.daemon_epoch_, 0U);
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

ScopedDelegatedHost::~ScopedDelegatedHost() noexcept {
    reset();
}

core::zstring_view ScopedDelegatedHost::hostname() const noexcept {
    return active_ ? core::zstring_view{hostname_} : core::zstring_view{};
}

core::Status ScopedDelegatedHost::set_addresses(std::span<const net::IpAddress> addresses) noexcept {
    if (!active_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    AddrListMarshalResult marshaled{};
    IDF_CPP_RETURN_IF_ERROR(marshaled.populate(addresses));
    return core::make_status(mdns_delegate_hostname_set_address(hostname_.c_str(), marshaled.head));
}

core::Status ScopedDelegatedHost::remove() noexcept {
    if (!active_) {
        return std::unexpected(core::Error::invalid_state());
    }
    const bool daemon_alive = is_daemon_epoch_active(daemon_epoch_);
    if (!daemon_alive) {
        release();
        return {};
    }
    const esp_err_t err = mdns_delegate_hostname_remove(hostname_.c_str());
    if (err == ESP_OK || err == ESP_ERR_NOT_FOUND) {
        release();
    }
    return core::make_status(err);
}

void ScopedDelegatedHost::release() noexcept {
    active_ = false;
    daemon_epoch_ = 0U;
}

void ScopedDelegatedHost::reset() noexcept {
    if (active_) {
        (void)remove();
    }
}

// ---------------------------------------------------------------------------
// BrowseHandle
// ---------------------------------------------------------------------------

BrowseHandle::BrowseHandle(BrowseHandle &&other) noexcept
    : handle_(std::exchange(other.handle_, nullptr)),
      service_type_(other.service_type_),
      proto_(other.proto_),
      subtype_(other.subtype_),
      has_subtype_(std::exchange(other.has_subtype_, false)),
      daemon_epoch_(std::exchange(other.daemon_epoch_, 0U)) {}

BrowseHandle &BrowseHandle::operator=(BrowseHandle &&other) noexcept {
    if (this != &other) {
        reset();
        handle_ = std::exchange(other.handle_, nullptr);
        service_type_ = other.service_type_;
        proto_ = other.proto_;
        subtype_ = other.subtype_;
        has_subtype_ = std::exchange(other.has_subtype_, false);
        daemon_epoch_ = std::exchange(other.daemon_epoch_, 0U);
    }
    return *this;
}

BrowseHandle::~BrowseHandle() noexcept {
    reset();
}

core::zstring_view BrowseHandle::service_type() const noexcept {
    return handle_ != nullptr ? core::zstring_view{service_type_} : core::zstring_view{};
}

core::zstring_view BrowseHandle::proto() const noexcept {
    return handle_ != nullptr ? core::zstring_view{proto_} : core::zstring_view{};
}

std::optional<core::zstring_view> BrowseHandle::subtype() const noexcept {
    if (handle_ == nullptr || !has_subtype_) {
        return std::nullopt;
    }
    return core::zstring_view{subtype_};
}

core::Status BrowseHandle::stop() noexcept {
    if (handle_ == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    const uint64_t epoch = daemon_epoch_;
    if (!is_daemon_epoch_active(epoch)) {
        handle_ = nullptr;
        has_subtype_ = false;
        daemon_epoch_ = 0U;
        return {};
    }

#if defined(CONFIG_MDNS_ENABLE_BROWSE) && (CONFIG_MDNS_ENABLE_BROWSE)
    const char *sub_ptr = has_subtype_ ? subtype_.c_str() : nullptr;
    const esp_err_t err =
        mdns_browse_delete_with_subtype(service_type_.c_str(), proto_.c_str(), sub_ptr);
    if (err == ESP_OK || err == ESP_ERR_NOT_FOUND || !is_daemon_epoch_active(epoch)) {
        {
            RegistryLock lock{};
            if (BrowseSlot *slot =
                    find_browse_slot_locked(epoch, service_type_.c_str(), proto_.c_str(), sub_ptr);
                slot != nullptr) {
                remove_browse_slot_locked(slot);
            }
        }
        handle_ = nullptr;
        has_subtype_ = false;
        daemon_epoch_ = 0U;
    }
    return core::make_status(err);
#else
    handle_ = nullptr;
    has_subtype_ = false;
    daemon_epoch_ = 0U;
    return std::unexpected(core::Error::not_supported());
#endif
}

void BrowseHandle::reset() noexcept {
    if (handle_ != nullptr) {
        (void)stop();
    }
}

// ---------------------------------------------------------------------------
// AsyncQuery
// ---------------------------------------------------------------------------

AsyncQuery::AsyncQuery(AsyncQuery &&other) noexcept
    : handle_(std::exchange(other.handle_, nullptr)),
      daemon_epoch_(std::exchange(other.daemon_epoch_, 0U)),
      finished_(std::exchange(other.finished_, false)) {}

AsyncQuery &AsyncQuery::operator=(AsyncQuery &&other) noexcept {
    if (this != &other) {
        reset();
        handle_ = std::exchange(other.handle_, nullptr);
        daemon_epoch_ = std::exchange(other.daemon_epoch_, 0U);
        finished_ = std::exchange(other.finished_, false);
    }
    return *this;
}

AsyncQuery::~AsyncQuery() noexcept {
    reset();
}

core::Result<std::optional<QueryResults>>
AsyncQuery::wait_results(std::chrono::milliseconds timeout) noexcept {
    if (handle_ == nullptr || finished_ || !is_daemon_epoch_active(daemon_epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    const auto ms = timeout.count();
    if (ms < 0 || ms > static_cast<std::chrono::milliseconds::rep>(UINT32_MAX)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    auto *search = static_cast<mdns_search_once_t *>(handle_);
    mdns_result_t *raw_results = nullptr;
    if (!mdns_query_async_get_results(search, static_cast<uint32_t>(ms), &raw_results, nullptr)) {
        return std::optional<QueryResults>{std::nullopt};
    }

    const uint64_t epoch = daemon_epoch_;
    finished_ = true;
    handle_ = nullptr;
    daemon_epoch_ = 0U;
    {
        RegistryLock lock{};
        remove_async_slot_locked(epoch, search);
    }
    if (is_daemon_epoch_active(epoch)) {
        (void)mdns_query_async_delete(search);
    }
    return std::optional<QueryResults>{detail::DetailAccess::make_results(raw_results, epoch)};
}

void AsyncQuery::reset() noexcept {
    void *old = std::exchange(handle_, nullptr);
    const uint64_t epoch = std::exchange(daemon_epoch_, 0U);
    const bool was_finished = std::exchange(finished_, false);
    if (old == nullptr) {
        return;
    }

    auto *search = static_cast<mdns_search_once_t *>(old);
    {
        RegistryLock lock{};
        remove_async_slot_locked(epoch, search);
    }
    if (!is_daemon_epoch_active(epoch)) {
        return;
    }

    if (!was_finished) {
        mdns_result_t *discarded = nullptr;
        while (is_daemon_epoch_active(epoch) &&
               !mdns_query_async_get_results(search, 100U, &discarded, nullptr)) {
        }
        if (discarded != nullptr && is_daemon_epoch_active(epoch)) {
            mdns_query_results_free(discarded);
        }
    }
    if (is_daemon_epoch_active(epoch)) {
        (void)mdns_query_async_delete(search);
    }
}

// ---------------------------------------------------------------------------
// ServiceDaemon
// ---------------------------------------------------------------------------

core::Result<ServiceDaemon> ServiceDaemon::create() noexcept {
    bool expected = false;
    if (!s_daemon_busy.compare_exchange_strong(expected, true, std::memory_order_acq_rel,
                                              std::memory_order_acquire)) {
        return std::unexpected(core::Error::invalid_state());
    }

    ensure_registry_mutex();

    const esp_err_t err = mdns_init();
    if (err != ESP_OK) {
        s_daemon_busy.store(false, std::memory_order_release);
        return std::unexpected(core::Error{err});
    }

    const uint64_t epoch = s_next_epoch.fetch_add(1U, std::memory_order_relaxed);
    s_active_epoch.store(epoch, std::memory_order_release);
    return detail::DetailAccess::make_daemon(epoch);
}

bool ServiceDaemon::is_running() noexcept {
    return s_active_epoch.load(std::memory_order_acquire) != 0U;
}

ServiceDaemon::ServiceDaemon(ServiceDaemon &&other) noexcept
    : epoch_(std::exchange(other.epoch_, 0U)), active_(std::exchange(other.active_, false)) {}

ServiceDaemon &ServiceDaemon::operator=(ServiceDaemon &&other) noexcept {
    if (this != &other) {
        stop();
        epoch_ = std::exchange(other.epoch_, 0U);
        active_ = std::exchange(other.active_, false);
    }
    return *this;
}

ServiceDaemon::~ServiceDaemon() noexcept {
    stop();
}

void ServiceDaemon::stop() noexcept {
    if (!std::exchange(active_, false)) {
        return;
    }
    const uint64_t epoch = std::exchange(epoch_, 0U);
    s_active_epoch.store(0U, std::memory_order_release);
    mdns_free();
    cleanup_epoch_registries(epoch);
    s_daemon_busy.store(false, std::memory_order_release);
}

core::Status ServiceDaemon::set_hostname(core::zstring_view hostname) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (hostname.empty() || hostname.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(mdns_hostname_set(hostname.c_str()));
}

core::Result<core::FixedString<kNameBufLen>> ServiceDaemon::hostname() const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    core::FixedString<kNameBufLen> out{};
    const esp_err_t err = mdns_hostname_get(out.data);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    out.data[kNameMaxLen] = '\0';
    return out;
}

bool ServiceDaemon::hostname_exists(core::zstring_view hostname) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_) || hostname.empty()) {
        return false;
    }
    return mdns_hostname_exists(hostname.c_str());
}

core::Status ServiceDaemon::set_instance_name(core::zstring_view instance_name) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (instance_name.empty() || instance_name.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(mdns_instance_name_set(instance_name.c_str()));
}

core::Status
ServiceDaemon::register_hostname_changed_callback(HostnameChangedCallback cb) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!cb) {
        return std::unexpected(core::Error::invalid_arg());
    }

    auto *slot = new (std::nothrow) HostnameChangedSlot{};
    if (slot == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    slot->epoch = epoch_;
    slot->callback = std::move(cb);

    {
        RegistryLock lock{};
        slot->next = s_hostname_cb_head;
        s_hostname_cb_head = slot;
    }

    const esp_err_t err =
        mdns_register_hostname_changed_callback(&hostname_changed_trampoline, slot);
    if (err != ESP_OK) {
        RegistryLock lock{};
        HostnameChangedSlot *prev = nullptr;
        for (HostnameChangedSlot *cur = s_hostname_cb_head; cur != nullptr; cur = cur->next) {
            if (cur == slot) {
                if (prev != nullptr) {
                    prev->next = cur->next;
                } else {
                    s_hostname_cb_head = cur->next;
                }
                delete cur;
                break;
            }
            prev = cur;
        }
        return std::unexpected(core::Error{err});
    }
    return {};
}

core::Status ServiceDaemon::add_service(std::optional<core::zstring_view> instance_name,
                                        core::zstring_view service_type,
                                        core::zstring_view proto,
                                        uint16_t port,
                                        std::span<const TxtItem> txt) noexcept {
    return add_service_for_host(instance_name, service_type, proto, std::nullopt, port, txt);
}

core::Status ServiceDaemon::add_service_for_host(std::optional<core::zstring_view> instance_name,
                                                 core::zstring_view service_type,
                                                 core::zstring_view proto,
                                                 std::optional<core::zstring_view> hostname,
                                                 uint16_t port,
                                                 std::span<const TxtItem> txt) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return add_service_impl(instance_name, service_type, proto, hostname, port, txt);
}

core::Result<ScopedService>
ServiceDaemon::add_service_scoped(std::optional<core::zstring_view> instance_name,
                                  core::zstring_view service_type,
                                  core::zstring_view proto,
                                  uint16_t port,
                                  std::span<const TxtItem> txt) noexcept {
    return add_service_scoped_for_host(instance_name, service_type, proto, std::nullopt, port, txt);
}

core::Result<ScopedService>
ServiceDaemon::add_service_scoped_for_host(std::optional<core::zstring_view> instance_name,
                                           core::zstring_view service_type,
                                           core::zstring_view proto,
                                           std::optional<core::zstring_view> hostname,
                                           uint16_t port,
                                           std::span<const TxtItem> txt) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }

    auto svc_copy = copy_name_checked(service_type);
    if (!svc_copy.has_value()) {
        return std::unexpected(svc_copy.error());
    }
    auto proto_copy = copy_name_checked(proto);
    if (!proto_copy.has_value()) {
        return std::unexpected(proto_copy.error());
    }
    bool has_inst = false;
    auto inst_copy = copy_optional_name_checked(instance_name, has_inst);
    if (!inst_copy.has_value()) {
        return std::unexpected(inst_copy.error());
    }
    bool has_host = false;
    auto host_copy = copy_optional_name_checked(hostname, has_host);
    if (!host_copy.has_value()) {
        return std::unexpected(host_copy.error());
    }

    IDF_CPP_RETURN_IF_ERROR(add_service_impl(instance_name, service_type, proto, hostname, port, txt));

    return detail::DetailAccess::make_scoped_service(
        *inst_copy, has_inst, *svc_copy, *proto_copy, *host_copy, has_host, epoch_);
}

core::Status ServiceDaemon::remove_service(core::zstring_view service_type,
                                           core::zstring_view proto) noexcept {
    return remove_service_for_host(std::nullopt, service_type, proto, std::nullopt);
}

core::Status
ServiceDaemon::remove_service_for_host(std::optional<core::zstring_view> instance_name,
                                       core::zstring_view service_type,
                                       core::zstring_view proto,
                                       std::optional<core::zstring_view> hostname) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (hostname.has_value() && (hostname->empty() || hostname->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;

    return core::make_status(
        mdns_service_remove_for_host(inst_ptr, service_type.c_str(), proto.c_str(), host_ptr));
}

core::Status ServiceDaemon::remove_all_services() noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return core::make_status(mdns_service_remove_all());
}

bool ServiceDaemon::service_exists(core::zstring_view service_type,
                                   core::zstring_view proto,
                                   std::optional<core::zstring_view> hostname) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_) || service_type.empty() || proto.empty()) {
        return false;
    }
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;
    return mdns_service_exists(service_type.c_str(), proto.c_str(), host_ptr);
}

bool ServiceDaemon::service_exists(core::zstring_view instance_name,
                                   core::zstring_view service_type,
                                   core::zstring_view proto,
                                   std::optional<core::zstring_view> hostname) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_) || instance_name.empty() ||
        service_type.empty() || proto.empty()) {
        return false;
    }
    const char *host_ptr = hostname.has_value() ? hostname->c_str() : nullptr;
    return mdns_service_exists_with_instance(
        instance_name.c_str(), service_type.c_str(), proto.c_str(), host_ptr);
}

core::Status ServiceDaemon::service_txt_set(core::zstring_view service_type,
                                            core::zstring_view proto,
                                            std::span<const TxtItem> txt) noexcept {
    return service_txt_set_for_host(std::nullopt, service_type, proto, std::nullopt, txt);
}

core::Status ServiceDaemon::service_txt_set_for_host(std::optional<core::zstring_view> instance_name,
                                                     core::zstring_view service_type,
                                                     core::zstring_view proto,
                                                     std::optional<core::zstring_view> hostname,
                                                     std::span<const TxtItem> txt) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return set_service_txt_impl(instance_name, service_type, proto, hostname, txt);
}

core::Status ServiceDaemon::service_txt_item_set(core::zstring_view service_type,
                                                 core::zstring_view proto,
                                                 core::zstring_view key,
                                                 std::optional<core::zstring_view> value) noexcept {
    return service_txt_item_set_for_host(
        std::nullopt, service_type, proto, std::nullopt, key, value);
}

core::Status
ServiceDaemon::service_txt_item_set_for_host(std::optional<core::zstring_view> instance_name,
                                             core::zstring_view service_type,
                                             core::zstring_view proto,
                                             std::optional<core::zstring_view> hostname,
                                             core::zstring_view key,
                                             std::optional<core::zstring_view> value) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return set_service_txt_item_impl(instance_name, service_type, proto, hostname, key, value);
}

core::Status ServiceDaemon::service_txt_item_remove(core::zstring_view service_type,
                                                    core::zstring_view proto,
                                                    core::zstring_view key) noexcept {
    return service_txt_item_remove_for_host(std::nullopt, service_type, proto, std::nullopt, key);
}

core::Status
ServiceDaemon::service_txt_item_remove_for_host(std::optional<core::zstring_view> instance_name,
                                                core::zstring_view service_type,
                                                core::zstring_view proto,
                                                std::optional<core::zstring_view> hostname,
                                                core::zstring_view key) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return remove_service_txt_item_impl(instance_name, service_type, proto, hostname, key);
}

core::Status ServiceDaemon::service_port_set(core::zstring_view service_type,
                                             core::zstring_view proto,
                                             uint16_t port) noexcept {
    return service_port_set_for_host(std::nullopt, service_type, proto, std::nullopt, port);
}

core::Status
ServiceDaemon::service_port_set_for_host(std::optional<core::zstring_view> instance_name,
                                         core::zstring_view service_type,
                                         core::zstring_view proto,
                                         std::optional<core::zstring_view> hostname,
                                         uint16_t port) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return set_service_port_impl(instance_name, service_type, proto, hostname, port);
}

core::Status ServiceDaemon::service_instance_name_set(core::zstring_view service_type,
                                                      core::zstring_view proto,
                                                      core::zstring_view instance_name) noexcept {
    return service_instance_name_set_for_host(
        std::nullopt, service_type, proto, std::nullopt, instance_name);
}

core::Status ServiceDaemon::service_instance_name_set_for_host(
    std::optional<core::zstring_view> old_instance_name,
    core::zstring_view service_type,
    core::zstring_view proto,
    std::optional<core::zstring_view> hostname,
    core::zstring_view new_instance_name) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return set_service_instance_name_impl(
        old_instance_name, service_type, proto, hostname, new_instance_name);
}

core::Status ServiceDaemon::service_subtype_add(core::zstring_view service_type,
                                                core::zstring_view proto,
                                                core::zstring_view subtype,
                                                std::optional<core::zstring_view> instance_name,
                                                std::optional<core::zstring_view> hostname) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return add_subtype_impl(instance_name, service_type, proto, hostname, subtype);
}

core::Status
ServiceDaemon::service_subtype_remove(core::zstring_view service_type,
                                      core::zstring_view proto,
                                      core::zstring_view subtype,
                                      std::optional<core::zstring_view> instance_name,
                                      std::optional<core::zstring_view> hostname) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return remove_subtype_impl(instance_name, service_type, proto, hostname, subtype);
}

core::Status ServiceDaemon::service_subtype_add_multiple(
    core::zstring_view service_type,
    core::zstring_view proto,
    std::span<const core::zstring_view> subtypes,
    std::optional<core::zstring_view> instance_name,
    std::optional<core::zstring_view> hostname) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return marshal_subtypes_and_apply(
        false, instance_name, service_type, proto, hostname, subtypes);
}

core::Status ServiceDaemon::service_subtype_update_multiple(
    core::zstring_view service_type,
    core::zstring_view proto,
    std::span<const core::zstring_view> subtypes,
    std::optional<core::zstring_view> instance_name,
    std::optional<core::zstring_view> hostname) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    return marshal_subtypes_and_apply(
        true, instance_name, service_type, proto, hostname, subtypes);
}

core::Result<QueryResults> ServiceDaemon::lookup_selfhosted_service(
    std::optional<core::zstring_view> instance_name,
    core::zstring_view service_type,
    core::zstring_view proto,
    std::size_t max_results,
    std::optional<core::zstring_view> subtype) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || max_results == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (subtype.has_value() && (subtype->empty() || subtype->size() > kMaxSubtypeLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    mdns_result_t *res = nullptr;
    const esp_err_t err =
        subtype.has_value()
            ? mdns_lookup_selfhosted_service_with_subtype(
                  inst_ptr, service_type.c_str(), proto.c_str(), subtype->c_str(), max_results,
                  &res)
            : mdns_lookup_selfhosted_service(
                  inst_ptr, service_type.c_str(), proto.c_str(), max_results, &res);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return detail::DetailAccess::make_results(res, epoch_);
}

core::Result<QueryResults> ServiceDaemon::lookup_delegated_service(
    std::optional<core::zstring_view> instance_name,
    core::zstring_view service_type,
    core::zstring_view proto,
    std::size_t max_results,
    std::optional<core::zstring_view> subtype) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || max_results == 0U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (instance_name.has_value() &&
        (instance_name->empty() || instance_name->size() > kNameMaxLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }
    if (subtype.has_value() && (subtype->empty() || subtype->size() > kMaxSubtypeLen)) {
        return std::unexpected(core::Error::invalid_arg());
    }

    const char *inst_ptr = instance_name.has_value() ? instance_name->c_str() : nullptr;
    mdns_result_t *res = nullptr;
    const esp_err_t err =
        subtype.has_value()
            ? mdns_lookup_delegated_service_with_subtype(
                  inst_ptr, service_type.c_str(), proto.c_str(), subtype->c_str(), max_results,
                  &res)
            : mdns_lookup_delegated_service(
                  inst_ptr, service_type.c_str(), proto.c_str(), max_results, &res);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return detail::DetailAccess::make_results(res, epoch_);
}

core::Status
ServiceDaemon::delegate_hostname_add(core::zstring_view hostname,
                                     std::span<const net::IpAddress> addresses) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (hostname.empty() || hostname.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    AddrListMarshalResult marshaled{};
    IDF_CPP_RETURN_IF_ERROR(marshaled.populate(addresses));
    return core::make_status(mdns_delegate_hostname_add(hostname.c_str(), marshaled.head));
}

core::Result<ScopedDelegatedHost>
ServiceDaemon::delegate_hostname_scoped(core::zstring_view hostname,
                                        std::span<const net::IpAddress> addresses) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    auto host_copy = copy_name_checked(hostname);
    if (!host_copy.has_value()) {
        return std::unexpected(host_copy.error());
    }
    IDF_CPP_RETURN_IF_ERROR(delegate_hostname_add(hostname, addresses));
    return detail::DetailAccess::make_scoped_delegated_host(*host_copy, epoch_);
}

core::Status
ServiceDaemon::delegate_hostname_set_address(core::zstring_view hostname,
                                             std::span<const net::IpAddress> addresses) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (hostname.empty() || hostname.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    AddrListMarshalResult marshaled{};
    IDF_CPP_RETURN_IF_ERROR(marshaled.populate(addresses));
    return core::make_status(mdns_delegate_hostname_set_address(hostname.c_str(), marshaled.head));
}

core::Status ServiceDaemon::delegate_hostname_remove(core::zstring_view hostname) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (hostname.empty() || hostname.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(mdns_delegate_hostname_remove(hostname.c_str()));
}

core::Result<net::Ipv4Address>
ServiceDaemon::query_a(core::zstring_view hostname,
                       std::chrono::milliseconds timeout) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (hostname.empty() || hostname.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto timeout_ms = validate_timeout_ms(timeout);
    if (!timeout_ms.has_value()) {
        return std::unexpected(timeout_ms.error());
    }

#if defined(CONFIG_LWIP_IPV4) && (CONFIG_LWIP_IPV4)
    esp_ip4_addr_t addr4{};
    const esp_err_t err = mdns_query_a(hostname.c_str(), *timeout_ms, &addr4);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return net::Ipv4Address::from_network_u32(addr4.addr);
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<net::Ipv6Address>
ServiceDaemon::query_aaaa(core::zstring_view hostname,
                          std::chrono::milliseconds timeout) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (hostname.empty() || hostname.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto timeout_ms = validate_timeout_ms(timeout);
    if (!timeout_ms.has_value()) {
        return std::unexpected(timeout_ms.error());
    }

#if defined(CONFIG_LWIP_IPV6) && (CONFIG_LWIP_IPV6)
    esp_ip6_addr_t addr6{};
    const esp_err_t err = mdns_query_aaaa(hostname.c_str(), *timeout_ms, &addr6);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    const std::array<uint32_t, 4U> words{
        addr6.addr[0],
        addr6.addr[1],
        addr6.addr[2],
        addr6.addr[3],
    };
    return net::Ipv6Address::from_network_u32_words(words, addr6.zone);
#else
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Result<QueryResults> ServiceDaemon::query_ptr(core::zstring_view service_type,
                                                    core::zstring_view proto,
                                                    std::chrono::milliseconds timeout,
                                                    std::size_t max_results) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (service_type.empty() || service_type.size() > kNameMaxLen || proto.empty() ||
        proto.size() > kNameMaxLen || max_results > 255U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto timeout_ms = validate_timeout_ms(timeout);
    if (!timeout_ms.has_value()) {
        return std::unexpected(timeout_ms.error());
    }

    mdns_result_t *res = nullptr;
    const esp_err_t err =
        mdns_query_ptr(service_type.c_str(), proto.c_str(), *timeout_ms, max_results, &res);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return detail::DetailAccess::make_results(res, epoch_);
}

core::Result<QueryResults> ServiceDaemon::query_srv(core::zstring_view instance_name,
                                                    core::zstring_view service_type,
                                                    core::zstring_view proto,
                                                    std::chrono::milliseconds timeout) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (instance_name.empty() || instance_name.size() > kNameMaxLen || service_type.empty() ||
        service_type.size() > kNameMaxLen || proto.empty() || proto.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto timeout_ms = validate_timeout_ms(timeout);
    if (!timeout_ms.has_value()) {
        return std::unexpected(timeout_ms.error());
    }

    mdns_result_t *res = nullptr;
    const esp_err_t err = mdns_query_srv(
        instance_name.c_str(), service_type.c_str(), proto.c_str(), *timeout_ms, &res);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return detail::DetailAccess::make_results(res, epoch_);
}

core::Result<QueryResults> ServiceDaemon::query_txt(core::zstring_view instance_name,
                                                    core::zstring_view service_type,
                                                    core::zstring_view proto,
                                                    std::chrono::milliseconds timeout) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (instance_name.empty() || instance_name.size() > kNameMaxLen || service_type.empty() ||
        service_type.size() > kNameMaxLen || proto.empty() || proto.size() > kNameMaxLen) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto timeout_ms = validate_timeout_ms(timeout);
    if (!timeout_ms.has_value()) {
        return std::unexpected(timeout_ms.error());
    }

    mdns_result_t *res = nullptr;
    const esp_err_t err = mdns_query_txt(
        instance_name.c_str(), service_type.c_str(), proto.c_str(), *timeout_ms, &res);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return detail::DetailAccess::make_results(res, epoch_);
}

core::Result<QueryResults> ServiceDaemon::query(std::optional<core::zstring_view> name,
                                                std::optional<core::zstring_view> service_type,
                                                std::optional<core::zstring_view> proto,
                                                RecordType type,
                                                std::chrono::milliseconds timeout,
                                                std::size_t max_results) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!validate_query_tuple(name, service_type, proto) || max_results > 255U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto timeout_ms = validate_timeout_ms(timeout);
    if (!timeout_ms.has_value()) {
        return std::unexpected(timeout_ms.error());
    }

    const char *name_ptr = name.has_value() ? name->c_str() : nullptr;
    const char *svc_ptr = service_type.has_value() ? service_type->c_str() : nullptr;
    const char *proto_ptr = proto.has_value() ? proto->c_str() : nullptr;

    mdns_result_t *res = nullptr;
    const esp_err_t err = mdns_query(name_ptr, svc_ptr, proto_ptr, static_cast<uint16_t>(type),
                                     *timeout_ms, max_results, &res);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return detail::DetailAccess::make_results(res, epoch_);
}

core::Result<QueryResults> ServiceDaemon::query_generic(std::optional<core::zstring_view> name,
                                                        std::optional<core::zstring_view> service_type,
                                                        std::optional<core::zstring_view> proto,
                                                        RecordType type,
                                                        QueryTransmission transmission,
                                                        std::chrono::milliseconds timeout,
                                                        std::size_t max_results) const noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!validate_query_tuple(name, service_type, proto) || max_results > 255U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto timeout_ms = validate_timeout_ms(timeout);
    if (!timeout_ms.has_value()) {
        return std::unexpected(timeout_ms.error());
    }

    const char *name_ptr = name.has_value() ? name->c_str() : nullptr;
    const char *svc_ptr = service_type.has_value() ? service_type->c_str() : nullptr;
    const char *proto_ptr = proto.has_value() ? proto->c_str() : nullptr;

    mdns_result_t *res = nullptr;
    const esp_err_t err = mdns_query_generic(
        name_ptr, svc_ptr, proto_ptr, static_cast<uint16_t>(type),
        static_cast<mdns_query_transmission_type_t>(transmission), *timeout_ms, max_results, &res);
    if (err != ESP_OK) {
        return std::unexpected(core::Error{err});
    }
    return detail::DetailAccess::make_results(res, epoch_);
}

core::Result<AsyncQuery>
ServiceDaemon::query_async_new(std::optional<core::zstring_view> name,
                               std::optional<core::zstring_view> service_type,
                               std::optional<core::zstring_view> proto,
                               RecordType type,
                               std::chrono::milliseconds timeout,
                               std::size_t max_results,
                               AsyncQuery::NotifyCallback notifier) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (!validate_query_tuple(name, service_type, proto) || max_results > 255U) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const auto timeout_ms = validate_timeout_ms(timeout);
    if (!timeout_ms.has_value()) {
        return std::unexpected(timeout_ms.error());
    }

    const char *name_ptr = name.has_value() ? name->c_str() : nullptr;
    const char *svc_ptr = service_type.has_value() ? service_type->c_str() : nullptr;
    const char *proto_ptr = proto.has_value() ? proto->c_str() : nullptr;

    if (!notifier) {
        mdns_search_once_t *search = mdns_query_async_new(
            name_ptr, svc_ptr, proto_ptr, static_cast<uint16_t>(type), *timeout_ms, max_results,
            nullptr);
        if (search == nullptr) {
            return std::unexpected(core::Error::no_mem());
        }
        return detail::DetailAccess::make_async_query(search, epoch_);
    }

    auto *slot = new (std::nothrow) AsyncQuerySlot{};
    if (slot == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    slot->epoch = epoch_;
    slot->callback = std::move(notifier);

    // Call C mdns_query_async_new() WITHOUT holding RegistryLock to preserve strict
    // MDNS_SERVICE_LOCK -> s_registry_mutex lock ordering (prevents AB-BA deadlock).
    mdns_search_once_t *search = mdns_query_async_new(
        name_ptr, svc_ptr, proto_ptr, static_cast<uint16_t>(type), *timeout_ms, max_results,
        &async_query_notify_trampoline);
    if (search == nullptr) {
        delete slot;
        return std::unexpected(core::Error::no_mem());
    }

    AsyncQuery::NotifyCallback early_cb{};
    {
        RegistryLock lock{};
        if (consume_early_async_locked(epoch_, search)) {
            early_cb = std::move(slot->callback);
            delete slot;
        } else {
            slot->search = search;
            slot->next = s_async_head;
            s_async_head = slot;
        }
    }
    if (early_cb) {
        early_cb();
    }

    return detail::DetailAccess::make_async_query(search, epoch_);
}

core::Result<BrowseHandle> ServiceDaemon::browse_new(core::zstring_view service_type,
                                                     core::zstring_view proto,
                                                     BrowseHandle::Callback notifier) noexcept {
    return browse_new_with_subtype(service_type, proto, std::nullopt, std::move(notifier));
}

core::Result<BrowseHandle>
ServiceDaemon::browse_new_with_subtype(core::zstring_view service_type,
                                       core::zstring_view proto,
                                       std::optional<core::zstring_view> subtype,
                                       BrowseHandle::Callback notifier) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
#if defined(CONFIG_MDNS_ENABLE_BROWSE) && (CONFIG_MDNS_ENABLE_BROWSE)
    if (!notifier) {
        return std::unexpected(core::Error::invalid_arg());
    }
    auto svc_copy = copy_name_checked(service_type);
    if (!svc_copy.has_value()) {
        return std::unexpected(svc_copy.error());
    }
    auto proto_copy = copy_name_checked(proto);
    if (!proto_copy.has_value()) {
        return std::unexpected(proto_copy.error());
    }

    core::FixedString<kNameBufLen> sub_copy{};
    bool has_sub = false;
    if (subtype.has_value() && !subtype->empty()) {
        if (subtype->size() > kMaxSubtypeLen) {
            return std::unexpected(core::Error::invalid_arg());
        }
        std::memcpy(sub_copy.data, subtype->c_str(), subtype->size());
        sub_copy.data[subtype->size()] = '\0';
        has_sub = true;
    }

    const char *sub_ptr = has_sub ? sub_copy.c_str() : nullptr;

    auto *slot = new (std::nothrow) BrowseSlot{};
    if (slot == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    slot->epoch = epoch_;
    slot->service_type = *svc_copy;
    slot->proto = *proto_copy;
    slot->subtype = sub_copy;
    slot->has_subtype = has_sub;
    slot->callback = std::move(notifier);

    {
        RegistryLock lock{};
        if (find_browse_slot_locked(epoch_, svc_copy->c_str(), proto_copy->c_str(), sub_ptr) !=
            nullptr) {
            delete slot;
            return std::unexpected(core::Error::invalid_state());
        }
        slot->next = s_browse_head;
        s_browse_head = slot;
    }

    mdns_browse_t *handle = mdns_browse_new_with_subtype(
        svc_copy->c_str(), proto_copy->c_str(), sub_ptr, &browse_notify_trampoline);
    if (handle == nullptr) {
        RegistryLock lock{};
        remove_browse_slot_locked(slot);
        return std::unexpected(core::Error::fail());
    }

    return detail::DetailAccess::make_browse_handle(
        handle, *svc_copy, *proto_copy, sub_copy, has_sub, epoch_);
#else
    (void)service_type;
    (void)proto;
    (void)subtype;
    (void)notifier;
    return std::unexpected(core::Error::not_supported());
#endif
}

core::Status ServiceDaemon::register_netif(void *esp_netif_handle) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (esp_netif_handle == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(mdns_register_netif(static_cast<esp_netif_t *>(esp_netif_handle)));
}

core::Status ServiceDaemon::unregister_netif(void *esp_netif_handle) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (esp_netif_handle == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(mdns_unregister_netif(static_cast<esp_netif_t *>(esp_netif_handle)));
}

core::Status ServiceDaemon::netif_action(void *esp_netif_handle,
                                         core::Flags<NetifEventAction> actions) noexcept {
    if (!active_ || !is_daemon_epoch_active(epoch_)) {
        return std::unexpected(core::Error::invalid_state());
    }
    if (esp_netif_handle == nullptr || actions.empty()) {
        return std::unexpected(core::Error::invalid_arg());
    }
    return core::make_status(mdns_netif_action(static_cast<esp_netif_t *>(esp_netif_handle),
                                               static_cast<mdns_event_actions_t>(actions.bits())));
}

} // namespace idf_cpp::mdns
