#pragma once

/**
 * @file mdns.hpp
 * @brief Non-throwing RAII C++26 facade over espressif/mdns (^1.15.1).
 *
 * Isolates `mdns.h`, `esp_netif.h`, and LwIP macros strictly inside `src/mdns.cpp`.
 * Enforces single-daemon ownership (`ServiceDaemon`), epoch-guarded service/browse
 * lifetimes (`ScopedService`, `ScopedDelegatedHost`, `BrowseHandle`, `AsyncQuery`),
 * RFC 6763 NULL-vs-empty TXT value preservation (`TxtItem`), and `idf_cpp::net::IpAddress`
 * conversion on query and browse results.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "idf_cpp/core/callback_and_isr.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "idf_cpp/core/traits_and_units.hpp"
#include "idf_cpp/net/ip_address.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

namespace idf_cpp::mdns {

namespace detail {
struct DetailAccess;
} // namespace detail

// ---------------------------------------------------------------------------
// Build-Time Kconfig Capabilities & Bounds
// ---------------------------------------------------------------------------

#if defined(CONFIG_MDNS_MAX_INTERFACES)
IDF_CPP_EXPORT inline constexpr std::size_t kMaxInterfaces =
    static_cast<std::size_t>(CONFIG_MDNS_MAX_INTERFACES);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kMaxInterfaces = 3U;
#endif

#if defined(CONFIG_MDNS_MAX_SERVICES)
IDF_CPP_EXPORT inline constexpr std::size_t kMaxServices =
    static_cast<std::size_t>(CONFIG_MDNS_MAX_SERVICES);
#else
IDF_CPP_EXPORT inline constexpr std::size_t kMaxServices = 10U;
#endif

#if defined(CONFIG_MDNS_ENABLE_BROWSE) && (CONFIG_MDNS_ENABLE_BROWSE)
IDF_CPP_EXPORT inline constexpr bool kBrowseEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kBrowseEnabled = false;
#endif

#if defined(CONFIG_MDNS_MULTIPLE_INSTANCE) && (CONFIG_MDNS_MULTIPLE_INSTANCE)
IDF_CPP_EXPORT inline constexpr bool kMultipleInstanceEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kMultipleInstanceEnabled = false;
#endif

#if defined(CONFIG_MDNS_RESPOND_REVERSE_QUERIES) && (CONFIG_MDNS_RESPOND_REVERSE_QUERIES)
IDF_CPP_EXPORT inline constexpr bool kReverseQueriesEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kReverseQueriesEnabled = false;
#endif

#if defined(CONFIG_MDNS_ENABLE_CONSOLE_CLI) && (CONFIG_MDNS_ENABLE_CONSOLE_CLI)
IDF_CPP_EXPORT inline constexpr bool kConsoleCliEnabled = true;
#else
IDF_CPP_EXPORT inline constexpr bool kConsoleCliEnabled = false;
#endif

#if defined(CONFIG_MDNS_SERVICE_ADD_TIMEOUT_MS)
IDF_CPP_EXPORT inline constexpr std::chrono::milliseconds kServiceAddTimeout{
    CONFIG_MDNS_SERVICE_ADD_TIMEOUT_MS};
#else
IDF_CPP_EXPORT inline constexpr std::chrono::milliseconds kServiceAddTimeout{2000};
#endif

#if defined(CONFIG_LWIP_IPV6) && (CONFIG_LWIP_IPV6) && \
    defined(CONFIG_MDNS_RESPOND_REVERSE_QUERIES) && (CONFIG_MDNS_RESPOND_REVERSE_QUERIES)
IDF_CPP_EXPORT inline constexpr std::size_t kNameMaxLen = 68U;
#else
IDF_CPP_EXPORT inline constexpr std::size_t kNameMaxLen = 64U;
#endif

IDF_CPP_EXPORT inline constexpr std::size_t kNameBufLen = kNameMaxLen + 1U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxTxtValueLen = 255U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxTxtItemCount = 255U;
IDF_CPP_EXPORT inline constexpr std::size_t kMaxSubtypeLen = 63U;

// ---------------------------------------------------------------------------
// Protocol & Record Enumerations
// ---------------------------------------------------------------------------

/// Matches `mdns_ip_protocol_t` (`Unknown` corresponds to `MDNS_IP_PROTOCOL_MAX`).
IDF_CPP_EXPORT enum class IpProtocol : uint8_t {
    V4 = 0U,
    V6 = 1U,
    Unknown = 2U,
};

/// DNS resource record types matching `MDNS_TYPE_*`.
IDF_CPP_EXPORT enum class RecordType : uint16_t {
    A = 0x0001U,
    Ptr = 0x000CU,
    Txt = 0x0010U,
    Aaaa = 0x001CU,
    Srv = 0x0021U,
    Opt = 0x0029U,
    Nsec = 0x002FU,
    Any = 0x00FFU,
};

/// Matches `mdns_query_transmission_type_t`.
IDF_CPP_EXPORT enum class QueryTransmission : uint8_t {
    Unicast = 0U,
    Multicast = 1U,
};

/// Bitmask actions matching `mdns_event_actions_t` for custom `esp_netif` control.
IDF_CPP_EXPORT enum class NetifEventAction : uint32_t {
    EnableIp4 = 1U << 1U,
    EnableIp6 = 1U << 2U,
    AnnounceIp4 = 1U << 3U,
    AnnounceIp6 = 1U << 4U,
    DisableIp4 = 1U << 5U,
    DisableIp6 = 1U << 6U,
    Ip4ReverseLookup = 1U << 7U,
    Ip6ReverseLookup = 1U << 8U,
};

} // namespace idf_cpp::mdns

namespace idf_cpp::core {

template <>
inline constexpr bool enable_bitmask_operators<::idf_cpp::mdns::NetifEventAction> = true;

} // namespace idf_cpp::core

namespace idf_cpp::mdns {

// ---------------------------------------------------------------------------
// TXT Record Item (RFC 6763 NULL vs Empty `""` Semantics)
// ---------------------------------------------------------------------------

/**
 * @brief Key/value TXT entry preserving RFC 6763 NULL-vs-empty semantics.
 *
 * - `value == std::nullopt` -> C `nullptr` (boolean presence flag `key`, no `=`).
 * - `value == core::zstring_view{""}` -> C `""` (`key=`).
 * - `value` length is capped at `kMaxTxtValueLen` (255 bytes).
 */
IDF_CPP_EXPORT struct TxtItem {
    core::zstring_view key{};
    std::optional<core::zstring_view> value{};
};

// ---------------------------------------------------------------------------
// QueryResult & QueryResults (Non-Owning View + RAII Result List)
// ---------------------------------------------------------------------------

/**
 * @brief Non-owning view of a single `mdns_result_t` entry.
 *
 * Valid only while the parent `QueryResults` remains alive (or during a
 * `BrowseHandle` notification callback before `espressif/mdns` frees the
 * temporary cache projection). Copy strings/addresses if needed beyond that scope.
 */
IDF_CPP_EXPORT class QueryResult {
public:
    constexpr QueryResult() noexcept = default;

    [[nodiscard]] constexpr bool is_valid() const noexcept { return raw_ != nullptr; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    /// Opaque `esp_netif_t*` pointer identifying the receiving interface (`nullptr` on selfhost/delegated lookups).
    [[nodiscard]] const void *netif_handle() const noexcept;
    [[nodiscard]] uint32_t ttl() const noexcept;
    [[nodiscard]] IpProtocol ip_protocol() const noexcept;

    [[nodiscard]] std::optional<core::zstring_view> instance_name() const noexcept;
    [[nodiscard]] std::optional<core::zstring_view> service_type() const noexcept;
    [[nodiscard]] std::optional<core::zstring_view> proto() const noexcept;
    [[nodiscard]] std::optional<core::zstring_view> hostname() const noexcept;
    [[nodiscard]] std::optional<core::zstring_view> subtype() const noexcept;
    [[nodiscard]] uint16_t port() const noexcept;

    [[nodiscard]] std::size_t txt_count() const noexcept;
    /// Returns `std::nullopt` if `index >= txt_count()`. Preserves `TxtItem::value == std::nullopt` vs `""`.
    [[nodiscard]] std::optional<TxtItem> txt_at(std::size_t index) const noexcept;
    /// Returns raw TXT value bytes (`std::nullopt` when absent or boolean flag `NULL`; empty span when `key=`).
    [[nodiscard]] std::optional<std::span<const std::byte>>
    txt_raw_value_at(std::size_t index) const noexcept;
    /// Returns `std::nullopt` if `key` is absent; returns `TxtItem{key, std::nullopt}` for boolean flags.
    [[nodiscard]] std::optional<TxtItem> find_txt(std::string_view key) const noexcept;
    void for_each_txt(core::FunctionRef<void(const TxtItem &)> cb) const;

    [[nodiscard]] std::size_t addr_count() const noexcept;
    [[nodiscard]] std::optional<net::IpAddress> addr_at(std::size_t index) const noexcept;
    [[nodiscard]] std::optional<net::Ipv4Address> first_ipv4() const noexcept;
    [[nodiscard]] std::optional<net::Ipv6Address> first_ipv6() const noexcept;
    void for_each_addr(core::FunctionRef<void(const net::IpAddress &)> cb) const;

private:
    friend class QueryResults;
    friend struct detail::DetailAccess;

    explicit constexpr QueryResult(const void *raw) noexcept : raw_(raw) {}

    const void *raw_{nullptr};
};

/**
 * @brief Move-only RAII owner of an `mdns_result_t*` linked list freed via `mdns_query_results_free()`.
 *
 * Safe to drop after `ServiceDaemon` is stopped/destroyed: skips C unlock/free when
 * the daemon semaphore has already been deleted by `mdns_free()`.
 */
IDF_CPP_EXPORT class [[nodiscard]] QueryResults {
public:
    class Iterator {
    public:
        using iterator_category = std::forward_iterator_tag; // NOLINT(readability-identifier-naming)
        using value_type = QueryResult;                      // NOLINT(readability-identifier-naming)
        using difference_type = std::ptrdiff_t;              // NOLINT(readability-identifier-naming)

        constexpr Iterator() noexcept = default;

        [[nodiscard]] QueryResult operator*() const noexcept;
        Iterator &operator++() noexcept;
        Iterator operator++(int) noexcept;
        [[nodiscard]] friend bool operator==(const Iterator &, const Iterator &) noexcept = default;

    private:
        friend class QueryResults;
        explicit constexpr Iterator(const void *node) noexcept : node_(node) {}

        const void *node_{nullptr};
    };

    constexpr QueryResults() noexcept = default;

    QueryResults(const QueryResults &) = delete("QueryResults owns C result memory and is move-only");
    QueryResults &operator=(const QueryResults &) =
        delete("QueryResults owns C result memory and is move-only");

    QueryResults(QueryResults &&other) noexcept;
    QueryResults &operator=(QueryResults &&other) noexcept;
    ~QueryResults() noexcept;

    void reset() noexcept;

    [[nodiscard]] bool empty() const noexcept { return head_ == nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return !empty(); }
    [[nodiscard]] std::size_t size() const noexcept;

    [[nodiscard]] QueryResult front() const noexcept;
    [[nodiscard]] std::optional<QueryResult> at(std::size_t index) const noexcept;

    [[nodiscard]] Iterator begin() const noexcept;
    [[nodiscard]] Iterator end() const noexcept;

private:
    friend class ServiceDaemon;
    friend class AsyncQuery;
    friend struct detail::DetailAccess;

    QueryResults(void *head, uint64_t daemon_epoch) noexcept
        : head_(head), daemon_epoch_(daemon_epoch) {}

    void *head_{nullptr};
    uint64_t daemon_epoch_{0U};
};

static_assert(std::forward_iterator<QueryResults::Iterator>,
              "QueryResults::Iterator must model std::forward_iterator");

// ---------------------------------------------------------------------------
// ScopedService & ScopedDelegatedHost (Epoch-Guarded RAII Advertisements)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII guard removing a registered mDNS service on drop.
 *
 * Stores fixed-size copies of the service identity (`instance`, `service_type`, `proto`,
 * `hostname`) so caller strings need not outlive registration. Dropping after `ServiceDaemon`
 * has been stopped/freed is a safe no-op (`daemon_epoch_` prevents cross-cycle removal).
 */
IDF_CPP_EXPORT class [[nodiscard]] ScopedService {
public:
    constexpr ScopedService() noexcept = default;

    ScopedService(const ScopedService &) =
        delete("ScopedService owns a registered mDNS service and is move-only");
    ScopedService &operator=(const ScopedService &) =
        delete("ScopedService owns a registered mDNS service and is move-only");

    ScopedService(ScopedService &&other) noexcept;
    ScopedService &operator=(ScopedService &&other) noexcept;
    ~ScopedService() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return active_; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] std::optional<core::zstring_view> instance_name() const noexcept;
    [[nodiscard]] core::zstring_view service_type() const noexcept;
    [[nodiscard]] core::zstring_view proto() const noexcept;
    [[nodiscard]] std::optional<core::zstring_view> hostname() const noexcept;

    [[nodiscard]] core::Status set_txt(std::span<const TxtItem> txt) noexcept;
    [[nodiscard]] core::Status set_txt_item(core::zstring_view key,
                                            std::optional<core::zstring_view> value) noexcept;
    [[nodiscard]] core::Status remove_txt_item(core::zstring_view key) noexcept;
    [[nodiscard]] core::Status set_port(uint16_t port) noexcept;
    /// Updates stored instance name only on C API success (`port != 0` not required here, non-empty `<= kNameMaxLen`).
    [[nodiscard]] core::Status set_instance_name(core::zstring_view new_instance_name) noexcept;
    [[nodiscard]] core::Status add_subtype(core::zstring_view subtype) noexcept;
    [[nodiscard]] core::Status remove_subtype(core::zstring_view subtype) noexcept;

    /// Explicitly removes the service; marks guard inactive on `ESP_OK`, `ESP_ERR_NOT_FOUND`, or stopped daemon.
    [[nodiscard]] core::Status remove() noexcept;
    /// Disarms automatic `mdns_service_remove_for_host()` on drop without removing the service.
    void release() noexcept;
    void reset() noexcept;

private:
    friend class ServiceDaemon;
    friend struct detail::DetailAccess;

    core::FixedString<kNameBufLen> instance_{};
    core::FixedString<kNameBufLen> service_type_{};
    core::FixedString<kNameBufLen> proto_{};
    core::FixedString<kNameBufLen> hostname_{};
    bool has_instance_{false};
    bool has_hostname_{false};
    uint64_t daemon_epoch_{0U};
    bool active_{false};
};

/**
 * @brief Move-only RAII guard removing a delegated hostname (and its services) on drop.
 *
 * Safe if `ServiceDaemon` is stopped/destroyed first.
 */
IDF_CPP_EXPORT class [[nodiscard]] ScopedDelegatedHost {
public:
    constexpr ScopedDelegatedHost() noexcept = default;

    ScopedDelegatedHost(const ScopedDelegatedHost &) =
        delete("ScopedDelegatedHost owns a delegated mDNS hostname and is move-only");
    ScopedDelegatedHost &operator=(const ScopedDelegatedHost &) =
        delete("ScopedDelegatedHost owns a delegated mDNS hostname and is move-only");

    ScopedDelegatedHost(ScopedDelegatedHost &&other) noexcept;
    ScopedDelegatedHost &operator=(ScopedDelegatedHost &&other) noexcept;
    ~ScopedDelegatedHost() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return active_; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] core::zstring_view hostname() const noexcept;

    [[nodiscard]] core::Status set_addresses(std::span<const net::IpAddress> addresses) noexcept;
    [[nodiscard]] core::Status remove() noexcept;
    void release() noexcept;
    void reset() noexcept;

private:
    friend class ServiceDaemon;
    friend struct detail::DetailAccess;

    core::FixedString<kNameBufLen> hostname_{};
    uint64_t daemon_epoch_{0U};
    bool active_{false};
};

// ---------------------------------------------------------------------------
// BrowseHandle & AsyncQuery (Epoch-Guarded Discovery)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII handle owning an active continuous mDNS browse (`mdns_browse_t*`).
 *
 * Invokes `mdns_browse_delete_with_subtype()` on `stop()` or destruction when the owning
 * `ServiceDaemon` epoch is still active; safely becomes a no-op if `ServiceDaemon` stopped first.
 *
 * @warning Do not call `ServiceDaemon` or `BrowseHandle::stop()`/`reset()` from inside
 *          the browse callback itself (`espressif/mdns` holds the internal service lock).
 */
IDF_CPP_EXPORT class [[nodiscard]] BrowseHandle {
public:
    using Callback = core::TaskCallback<void(const QueryResult &)>;

    constexpr BrowseHandle() noexcept = default;

    BrowseHandle(const BrowseHandle &) =
        delete("BrowseHandle owns an active mDNS browse subscription and is move-only");
    BrowseHandle &operator=(const BrowseHandle &) =
        delete("BrowseHandle owns an active mDNS browse subscription and is move-only");

    BrowseHandle(BrowseHandle &&other) noexcept;
    BrowseHandle &operator=(BrowseHandle &&other) noexcept;
    ~BrowseHandle() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] core::zstring_view service_type() const noexcept;
    [[nodiscard]] core::zstring_view proto() const noexcept;
    [[nodiscard]] std::optional<core::zstring_view> subtype() const noexcept;

    [[nodiscard]] core::Status stop() noexcept;
    void reset() noexcept;

private:
    friend class ServiceDaemon;
    friend struct detail::DetailAccess;

    void *handle_{nullptr};
    core::FixedString<kNameBufLen> service_type_{};
    core::FixedString<kNameBufLen> proto_{};
    core::FixedString<kNameBufLen> subtype_{};
    bool has_subtype_{false};
    uint64_t daemon_epoch_{0U};
};

/**
 * @brief Move-only RAII handle owning an asynchronous one-shot mDNS query (`mdns_search_once_t*`).
 *
 * If dropped while the query is still active and `ServiceDaemon` is still running,
 * waits for query completion before calling `mdns_query_async_delete()` because C
 * `mdns_query_async_delete()` rejects in-flight searches with `ESP_ERR_INVALID_STATE`.
 */
IDF_CPP_EXPORT class [[nodiscard]] AsyncQuery {
public:
    using NotifyCallback = core::TaskCallback<void()>;

    constexpr AsyncQuery() noexcept = default;

    AsyncQuery(const AsyncQuery &) =
        delete("AsyncQuery owns an mDNS async search handle and is move-only");
    AsyncQuery &operator=(const AsyncQuery &) =
        delete("AsyncQuery owns an mDNS async search handle and is move-only");

    AsyncQuery(AsyncQuery &&other) noexcept;
    AsyncQuery &operator=(AsyncQuery &&other) noexcept;
    ~AsyncQuery() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] bool is_finished() const noexcept { return finished_; }

    /// Returns `std::nullopt` if `timeout` expired before completion; returns `QueryResults` once finished.
    [[nodiscard]] core::Result<std::optional<QueryResults>>
    wait_results(std::chrono::milliseconds timeout) noexcept;

    void reset() noexcept;

private:
    friend class ServiceDaemon;
    friend struct detail::DetailAccess;

    void *handle_{nullptr};
    uint64_t daemon_epoch_{0U};
    bool finished_{false};
};

// ---------------------------------------------------------------------------
// ServiceDaemon (Single-Instance RAII mDNS Responder / Querier)
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII owner of the ESP-IDF mDNS service (`mdns_init()` / `mdns_free()`).
 *
 * Enforces single active daemon ownership across the firmware via an atomic state guard
 * (`create()` returns `Error::invalid_state()` if a daemon is already running). Moving
 * `ServiceDaemon` preserves the active daemon epoch so existing `ScopedService`,
 * `BrowseHandle`, `AsyncQuery`, and `QueryResults` objects remain valid.
 */
IDF_CPP_EXPORT class [[nodiscard]] ServiceDaemon {
public:
    using HostnameChangedCallback = core::TaskCallback<void(std::string_view)>;

    /// Initializes the mDNS daemon task & sockets; fails with `Error::invalid_state()` if already active.
    [[nodiscard]] static core::Result<ServiceDaemon> create() noexcept;
    [[nodiscard]] static bool is_running() noexcept;

    constexpr ServiceDaemon() noexcept = default;

    ServiceDaemon(const ServiceDaemon &) =
        delete("ServiceDaemon owns the global mDNS task and is move-only");
    ServiceDaemon &operator=(const ServiceDaemon &) =
        delete("ServiceDaemon owns the global mDNS task and is move-only");

    ServiceDaemon(ServiceDaemon &&other) noexcept;
    ServiceDaemon &operator=(ServiceDaemon &&other) noexcept;
    ~ServiceDaemon() noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return active_; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    void stop() noexcept;

    // -- Hostname & Instance Management --------------------------------------

    /// Sets responder hostname (`1..kNameMaxLen` bytes, without `.local`). Required before adding services.
    [[nodiscard]] core::Status set_hostname(core::zstring_view hostname) noexcept;
    [[nodiscard]] core::Result<core::FixedString<kNameBufLen>> hostname() const noexcept;
    [[nodiscard]] bool hostname_exists(core::zstring_view hostname) const noexcept;
    /// Sets default service instance name (requires `set_hostname()` first).
    [[nodiscard]] core::Status set_instance_name(core::zstring_view instance_name) noexcept;
    /// Registers a callback invoked on the mDNS task when hostname changes (lives until `stop()`).
    [[nodiscard]] core::Status
    register_hostname_changed_callback(HostnameChangedCallback cb) noexcept;

    // -- Service Advertisement -----------------------------------------------

    [[nodiscard]] core::Status add_service(std::optional<core::zstring_view> instance_name,
                                           core::zstring_view service_type,
                                           core::zstring_view proto,
                                           uint16_t port,
                                           std::span<const TxtItem> txt = {}) noexcept;

    [[nodiscard]] core::Status add_service_for_host(std::optional<core::zstring_view> instance_name,
                                                    core::zstring_view service_type,
                                                    core::zstring_view proto,
                                                    std::optional<core::zstring_view> hostname,
                                                    uint16_t port,
                                                    std::span<const TxtItem> txt = {}) noexcept;

    [[nodiscard]] core::Result<ScopedService>
    add_service_scoped(std::optional<core::zstring_view> instance_name,
                       core::zstring_view service_type,
                       core::zstring_view proto,
                       uint16_t port,
                       std::span<const TxtItem> txt = {}) noexcept;

    [[nodiscard]] core::Result<ScopedService>
    add_service_scoped_for_host(std::optional<core::zstring_view> instance_name,
                                core::zstring_view service_type,
                                core::zstring_view proto,
                                std::optional<core::zstring_view> hostname,
                                uint16_t port,
                                std::span<const TxtItem> txt = {}) noexcept;

    [[nodiscard]] core::Status remove_service(core::zstring_view service_type,
                                              core::zstring_view proto) noexcept;

    [[nodiscard]] core::Status
    remove_service_for_host(std::optional<core::zstring_view> instance_name,
                            core::zstring_view service_type,
                            core::zstring_view proto,
                            std::optional<core::zstring_view> hostname = std::nullopt) noexcept;

    [[nodiscard]] core::Status remove_all_services() noexcept;

    [[nodiscard]] bool
    service_exists(core::zstring_view service_type,
                   core::zstring_view proto,
                   std::optional<core::zstring_view> hostname = std::nullopt) const noexcept;

    [[nodiscard]] bool
    service_exists(core::zstring_view instance_name,
                   core::zstring_view service_type,
                   core::zstring_view proto,
                   std::optional<core::zstring_view> hostname = std::nullopt) const noexcept;

    [[nodiscard]] core::Status service_txt_set(core::zstring_view service_type,
                                               core::zstring_view proto,
                                               std::span<const TxtItem> txt) noexcept;

    [[nodiscard]] core::Status
    service_txt_set_for_host(std::optional<core::zstring_view> instance_name,
                             core::zstring_view service_type,
                             core::zstring_view proto,
                             std::optional<core::zstring_view> hostname,
                             std::span<const TxtItem> txt) noexcept;

    /// Sets or updates one TXT item; `value == std::nullopt` sets a boolean flag (no `=`).
    [[nodiscard]] core::Status
    service_txt_item_set(core::zstring_view service_type,
                         core::zstring_view proto,
                         core::zstring_view key,
                         std::optional<core::zstring_view> value) noexcept;

    [[nodiscard]] core::Status
    service_txt_item_set_for_host(std::optional<core::zstring_view> instance_name,
                                  core::zstring_view service_type,
                                  core::zstring_view proto,
                                  std::optional<core::zstring_view> hostname,
                                  core::zstring_view key,
                                  std::optional<core::zstring_view> value) noexcept;

    [[nodiscard]] core::Status service_txt_item_remove(core::zstring_view service_type,
                                                       core::zstring_view proto,
                                                       core::zstring_view key) noexcept;

    [[nodiscard]] core::Status
    service_txt_item_remove_for_host(std::optional<core::zstring_view> instance_name,
                                     core::zstring_view service_type,
                                     core::zstring_view proto,
                                     std::optional<core::zstring_view> hostname,
                                     core::zstring_view key) noexcept;

    /// Updates advertised port (`port` must be non-zero).
    [[nodiscard]] core::Status service_port_set(core::zstring_view service_type,
                                                core::zstring_view proto,
                                                uint16_t port) noexcept;

    [[nodiscard]] core::Status
    service_port_set_for_host(std::optional<core::zstring_view> instance_name,
                              core::zstring_view service_type,
                              core::zstring_view proto,
                              std::optional<core::zstring_view> hostname,
                              uint16_t port) noexcept;

    [[nodiscard]] core::Status
    service_instance_name_set(core::zstring_view service_type,
                              core::zstring_view proto,
                              core::zstring_view instance_name) noexcept;

    [[nodiscard]] core::Status
    service_instance_name_set_for_host(std::optional<core::zstring_view> old_instance_name,
                                       core::zstring_view service_type,
                                       core::zstring_view proto,
                                       std::optional<core::zstring_view> hostname,
                                       core::zstring_view new_instance_name) noexcept;

    [[nodiscard]] core::Status
    service_subtype_add(core::zstring_view service_type,
                        core::zstring_view proto,
                        core::zstring_view subtype,
                        std::optional<core::zstring_view> instance_name = std::nullopt,
                        std::optional<core::zstring_view> hostname = std::nullopt) noexcept;

    [[nodiscard]] core::Status
    service_subtype_remove(core::zstring_view service_type,
                           core::zstring_view proto,
                           core::zstring_view subtype,
                           std::optional<core::zstring_view> instance_name = std::nullopt,
                           std::optional<core::zstring_view> hostname = std::nullopt) noexcept;

    [[nodiscard]] core::Status
    service_subtype_add_multiple(core::zstring_view service_type,
                                 core::zstring_view proto,
                                 std::span<const core::zstring_view> subtypes,
                                 std::optional<core::zstring_view> instance_name = std::nullopt,
                                 std::optional<core::zstring_view> hostname = std::nullopt) noexcept;

    [[nodiscard]] core::Status
    service_subtype_update_multiple(
        core::zstring_view service_type,
        core::zstring_view proto,
        std::span<const core::zstring_view> subtypes,
        std::optional<core::zstring_view> instance_name = std::nullopt,
        std::optional<core::zstring_view> hostname = std::nullopt) noexcept;

    // -- Local & Delegated Service Lookup ------------------------------------

    [[nodiscard]] core::Result<QueryResults>
    lookup_selfhosted_service(std::optional<core::zstring_view> instance_name,
                              core::zstring_view service_type,
                              core::zstring_view proto,
                              std::size_t max_results = 20U,
                              std::optional<core::zstring_view> subtype = std::nullopt) const noexcept;

    [[nodiscard]] core::Result<QueryResults>
    lookup_delegated_service(std::optional<core::zstring_view> instance_name,
                             core::zstring_view service_type,
                             core::zstring_view proto,
                             std::size_t max_results = 20U,
                             std::optional<core::zstring_view> subtype = std::nullopt) const noexcept;

    // -- Delegated Hostnames -------------------------------------------------

    [[nodiscard]] core::Status
    delegate_hostname_add(core::zstring_view hostname,
                          std::span<const net::IpAddress> addresses = {}) noexcept;

    [[nodiscard]] core::Result<ScopedDelegatedHost>
    delegate_hostname_scoped(core::zstring_view hostname,
                             std::span<const net::IpAddress> addresses = {}) noexcept;

    [[nodiscard]] core::Status
    delegate_hostname_set_address(core::zstring_view hostname,
                                  std::span<const net::IpAddress> addresses) noexcept;

    [[nodiscard]] core::Status delegate_hostname_remove(core::zstring_view hostname) noexcept;

    // -- One-Shot & Asynchronous Queries -------------------------------------

    /// Queries an IPv4 A record (`hostname` without `.local`); returns `Error::not_found()` if absent or `Error::not_supported()` if IPv4 is disabled.
    [[nodiscard]] core::Result<net::Ipv4Address>
    query_a(core::zstring_view hostname, std::chrono::milliseconds timeout) const noexcept;

    /// Queries an IPv6 AAAA record (`hostname` without `.local`); returns `Error::not_found()` if absent or `Error::not_supported()` if IPv6 is disabled.
    [[nodiscard]] core::Result<net::Ipv6Address>
    query_aaaa(core::zstring_view hostname, std::chrono::milliseconds timeout) const noexcept;

    /// Multicast PTR query; returns empty `QueryResults` (not an error) if no matching peers reply.
    [[nodiscard]] core::Result<QueryResults>
    query_ptr(core::zstring_view service_type,
              core::zstring_view proto,
              std::chrono::milliseconds timeout,
              std::size_t max_results = 20U) const noexcept;

    [[nodiscard]] core::Result<QueryResults>
    query_srv(core::zstring_view instance_name,
              core::zstring_view service_type,
              core::zstring_view proto,
              std::chrono::milliseconds timeout) const noexcept;

    [[nodiscard]] core::Result<QueryResults>
    query_txt(core::zstring_view instance_name,
              core::zstring_view service_type,
              core::zstring_view proto,
              std::chrono::milliseconds timeout) const noexcept;

    [[nodiscard]] core::Result<QueryResults>
    query(std::optional<core::zstring_view> name,
          std::optional<core::zstring_view> service_type,
          std::optional<core::zstring_view> proto,
          RecordType type,
          std::chrono::milliseconds timeout,
          std::size_t max_results = 20U) const noexcept;

    [[nodiscard]] core::Result<QueryResults>
    query_generic(std::optional<core::zstring_view> name,
                  std::optional<core::zstring_view> service_type,
                  std::optional<core::zstring_view> proto,
                  RecordType type,
                  QueryTransmission transmission,
                  std::chrono::milliseconds timeout,
                  std::size_t max_results = 20U) const noexcept;

    [[nodiscard]] core::Result<AsyncQuery>
    query_async_new(std::optional<core::zstring_view> name,
                    std::optional<core::zstring_view> service_type,
                    std::optional<core::zstring_view> proto,
                    RecordType type,
                    std::chrono::milliseconds timeout,
                    std::size_t max_results = 20U,
                    AsyncQuery::NotifyCallback notifier = {}) noexcept;

    // -- Continuous LAN Service Browsing -------------------------------------

    /// Starts continuous discovery for `_service_type._proto`; returns `Error::not_supported()` when `!kBrowseEnabled`.
    [[nodiscard]] core::Result<BrowseHandle>
    browse_new(core::zstring_view service_type,
               core::zstring_view proto,
               BrowseHandle::Callback notifier) noexcept;

    /// Starts subtype discovery (`_subtype._sub._service_type._proto`, RFC 6763 §7.1); empty/nullopt subtype falls back to standard browse.
    [[nodiscard]] core::Result<BrowseHandle>
    browse_new_with_subtype(core::zstring_view service_type,
                            core::zstring_view proto,
                            std::optional<core::zstring_view> subtype,
                            BrowseHandle::Callback notifier) noexcept;

    // -- Custom Network Interface Control ------------------------------------

    /// Registers a custom `esp_netif_t*` handle beyond predefined STA/AP/ETH interfaces.
    [[nodiscard]] core::Status register_netif(void *esp_netif_handle) noexcept;
    [[nodiscard]] core::Status unregister_netif(void *esp_netif_handle) noexcept;
    [[nodiscard]] core::Status
    netif_action(void *esp_netif_handle, core::Flags<NetifEventAction> actions) noexcept;

private:
    friend struct detail::DetailAccess;

    uint64_t epoch_{0U};
    bool active_{false};
};

} // namespace idf_cpp::mdns
