// Leg 3 Independent Blind Test Mirror (ADR-007) — Stage 1B mDNS (`idf_cpp_mdns`)
//
// Mirrored Coverage & C++26 Contract Matrix:
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | ID     | ESP-IDF / espressif/mdns Contract        | Mirrored C++26 TEST_CASE / Static Proof                             | Tags                                          |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | C++-01 | ADR-003 / mdns.hpp move-only & bitmask   | Move-only proofs (6 types), forward_iterator, BitmaskEnum, TxtItem  | compile-time static_assert                    |
// | C++-02 | ADR-003 / mdns.hpp compile-time safety   | static_assert(!requires{...}) zstring_view, IpAddress span, copies  | compile-time static_assert                    |
// | M-01   | mdns_init / mdns_free singleton guard    | ServiceDaemon::create(), duplicate invalid_state, move, stop()      | [mdns][S0][QEMU][M-01]                        |
// | M-02   | Hostname, instance & invalid-arg guards  | set_hostname(), hostname(), set_instance_name(), invalid args       | [mdns][S0][QEMU][M-02]                        |
// | M-03   | Self-hosted service & TXT NULL-vs-empty  | add_service_scoped, TXT/port/subtype CRUD, lookup_selfhosted_service| [mdns][S0][QEMU][M-03]                        |
// | M-04   | Delegated hostnames & dual-stack addrs   | delegate_hostname_scoped(Ipv4+Ipv6), lookup_delegated_service       | [mdns][S0][QEMU][M-04]                        |
// | M-05   | Epoch-safe out-of-order drop & multi-run | ServiceDaemon drops BEFORE children; cycle-2 epoch isolation        | [mdns][S0][QEMU][M-05]                        |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "esp_err.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/mdns/mdns.hpp"
#include "idf_cpp/net/ip_address.hpp"
#include "unity.h"

namespace {

using idf_cpp::mdns::AsyncQuery;
using idf_cpp::mdns::BrowseHandle;
using idf_cpp::mdns::NetifEventAction;
using idf_cpp::mdns::QueryResult;
using idf_cpp::mdns::QueryResults;
using idf_cpp::mdns::ScopedDelegatedHost;
using idf_cpp::mdns::ScopedService;
using idf_cpp::mdns::ServiceDaemon;
using idf_cpp::mdns::TxtItem;

// ---------------------------------------------------------------------------
// C++-01: Move-Only, Iterator, BitmaskEnum & TxtItem Proofs
// ---------------------------------------------------------------------------

static_assert(!std::is_copy_constructible_v<ServiceDaemon>);
static_assert(!std::is_copy_assignable_v<ServiceDaemon>);
static_assert(std::is_move_constructible_v<ServiceDaemon>);
static_assert(std::is_move_assignable_v<ServiceDaemon>);

static_assert(!std::is_copy_constructible_v<ScopedService>);
static_assert(!std::is_copy_assignable_v<ScopedService>);
static_assert(std::is_move_constructible_v<ScopedService>);
static_assert(std::is_move_assignable_v<ScopedService>);

static_assert(!std::is_copy_constructible_v<ScopedDelegatedHost>);
static_assert(!std::is_copy_assignable_v<ScopedDelegatedHost>);
static_assert(std::is_move_constructible_v<ScopedDelegatedHost>);
static_assert(std::is_move_assignable_v<ScopedDelegatedHost>);

static_assert(!std::is_copy_constructible_v<QueryResults>);
static_assert(!std::is_copy_assignable_v<QueryResults>);
static_assert(std::is_move_constructible_v<QueryResults>);
static_assert(std::is_move_assignable_v<QueryResults>);

static_assert(!std::is_copy_constructible_v<BrowseHandle>);
static_assert(!std::is_copy_assignable_v<BrowseHandle>);
static_assert(std::is_move_constructible_v<BrowseHandle>);
static_assert(std::is_move_assignable_v<BrowseHandle>);

static_assert(!std::is_copy_constructible_v<AsyncQuery>);
static_assert(!std::is_copy_assignable_v<AsyncQuery>);
static_assert(std::is_move_constructible_v<AsyncQuery>);
static_assert(std::is_move_assignable_v<AsyncQuery>);

static_assert(std::forward_iterator<QueryResults::Iterator>);

using idf_cpp::operator|;

// NetifEventAction satisfies BitmaskEnum
static_assert(idf_cpp::core::BitmaskEnum<NetifEventAction>);
static_assert(
    std::same_as<decltype(NetifEventAction::EnableIp4 | NetifEventAction::AnnounceIp4),
                 idf_cpp::core::Flags<NetifEventAction>>);
static_assert((NetifEventAction::EnableIp4 | NetifEventAction::AnnounceIp4)
                  .test(NetifEventAction::AnnounceIp4));

// TxtItem distinguishes std::nullopt (NULL boolean flag) vs zstring_view{""} (empty string)
constexpr TxtItem kTxtFlagItem{.key = idf_cpp::zstring_view{"flag"}, .value = std::nullopt};
constexpr TxtItem kTxtEmptyItem{.key = idf_cpp::zstring_view{"empty"}, .value = idf_cpp::zstring_view{""}};
constexpr TxtItem kTxtValueItem{.key = idf_cpp::zstring_view{"path"},
                                .value = idf_cpp::zstring_view{"/api"}};

static_assert(!kTxtFlagItem.value.has_value());
static_assert(kTxtEmptyItem.value.has_value() && kTxtEmptyItem.value->empty());
static_assert(kTxtValueItem.value.has_value() && kTxtValueItem.value->view() == "/api");

// ---------------------------------------------------------------------------
// C++-02: Negative Compile-Time Safety Proofs (static_assert(!requires{...}))
// ---------------------------------------------------------------------------

template <typename D, typename Arg>
concept CanSetHostname = requires(D &d, Arg arg) { d.set_hostname(arg); };
template <typename D, typename Arg>
concept CanSetInstanceName = requires(D &d, Arg arg) { d.set_instance_name(arg); };
template <typename D, typename Arg>
concept CanAddServiceScoped =
    requires(D &d, Arg arg) { d.add_service_scoped(std::nullopt, arg, idf_cpp::zstring_view{"_tcp"}, 80U); };
template <typename D, typename Span>
concept CanDelegateHostname =
    requires(D &d, Span ips) { d.delegate_hostname_scoped(idf_cpp::zstring_view{"host"}, ips); };
template <typename T>
concept CanCopyConstruct = requires(const T &x) { T{x}; };
template <typename T>
concept CanCopyAssign = requires(T &a, const T &b) { a = b; };

static_assert(!CanSetHostname<ServiceDaemon, std::string_view>,
              "set_hostname must reject non-null-terminated std::string_view");
static_assert(!CanSetInstanceName<ServiceDaemon, char (&)[32]>,
              "set_instance_name must reject mutable char[N] buffer");
static_assert(!CanAddServiceScoped<ServiceDaemon, std::string_view>,
              "add_service_scoped must reject non-null-terminated service_type");
static_assert(!CanDelegateHostname<ServiceDaemon, std::span<const uint32_t>>,
              "delegate_hostname_scoped must require span<const idf_cpp::net::IpAddress>");

static_assert(!CanCopyConstruct<ServiceDaemon>);
static_assert(!CanCopyAssign<ServiceDaemon>);
static_assert(!CanCopyConstruct<ScopedService>);
static_assert(!CanCopyAssign<ScopedService>);
static_assert(!CanCopyConstruct<ScopedDelegatedHost>);
static_assert(!CanCopyAssign<ScopedDelegatedHost>);
static_assert(!CanCopyConstruct<QueryResults>);
static_assert(!CanCopyAssign<QueryResults>);
static_assert(!CanCopyConstruct<BrowseHandle>);
static_assert(!CanCopyAssign<BrowseHandle>);
static_assert(!CanCopyConstruct<AsyncQuery>);
static_assert(!CanCopyAssign<AsyncQuery>);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

void ensure_mdns_prerequisites() noexcept {
    static bool s_netif_ready = false;
    if (!s_netif_ready) {
        const esp_err_t netif_err = esp_netif_init();
        TEST_ASSERT_EQUAL_HEX32(ESP_OK, netif_err);
        s_netif_ready = true;
    }
    const esp_err_t loop_err = esp_event_loop_create_default();
    TEST_ASSERT_TRUE(loop_err == ESP_OK || loop_err == ESP_ERR_INVALID_STATE);
}

} // namespace

// ===========================================================================
// M-01: ServiceDaemon::create(), singleton rejection, move, stop()
// ===========================================================================
TEST_CASE("mdns ServiceDaemon lifecycle and duplicate create rejection [M-01]",
          "[mdns][S0][QEMU][M-01]") {
    ensure_mdns_prerequisites();
    TEST_ASSERT_FALSE(ServiceDaemon::is_running());

    auto d1_res = ServiceDaemon::create();
    TEST_ASSERT_TRUE(d1_res.has_value());
    TEST_ASSERT_TRUE(d1_res->is_valid());
    TEST_ASSERT_TRUE(static_cast<bool>(*d1_res));
    TEST_ASSERT_TRUE(ServiceDaemon::is_running());

    // Duplicate create() while active -> Error::invalid_state()
    const auto dup_res = ServiceDaemon::create();
    TEST_ASSERT_FALSE(dup_res.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), dup_res.error().code());

    // Move preserves active daemon & singleton guard
    ServiceDaemon d2 = std::move(*d1_res);
    TEST_ASSERT_FALSE(d1_res->is_valid());
    TEST_ASSERT_TRUE(d2.is_valid());
    TEST_ASSERT_TRUE(ServiceDaemon::is_running());

    const auto moved_dup = ServiceDaemon::create();
    TEST_ASSERT_FALSE(moved_dup.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), moved_dup.error().code());

    // Stopped/moved-from daemon rejects calls cleanly
    const idf_cpp::Status moved_from_set = d1_res->set_hostname(idf_cpp::zstring_view{"stale"});
    TEST_ASSERT_FALSE(moved_from_set.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), moved_from_set.error().code());

    // Explicit stop() & idempotent second stop()
    d2.stop();
    TEST_ASSERT_FALSE(d2.is_valid());
    TEST_ASSERT_FALSE(ServiceDaemon::is_running());
    d2.stop();
}

// ===========================================================================
// M-02: Hostname, instance name, callback, and invalid-arg guards
// ===========================================================================
TEST_CASE("mdns hostname, instance name, and invalid-arg guards [M-02]",
          "[mdns][S0][QEMU][M-02]") {
    ensure_mdns_prerequisites();

    auto daemon_res = ServiceDaemon::create();
    TEST_ASSERT_TRUE(daemon_res.has_value());
    ServiceDaemon daemon = std::move(*daemon_res);

    // Invalid empty hostname & overly long hostname
    const idf_cpp::Status empty_host = daemon.set_hostname(idf_cpp::zstring_view{""});
    TEST_ASSERT_FALSE(empty_host.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), empty_host.error().code());

    std::array<char, idf_cpp::mdns::kNameMaxLen + 2U> long_buf{};
    long_buf.fill('a');
    long_buf.back() = '\0';
    const idf_cpp::Status long_host =
        daemon.set_hostname(idf_cpp::zstring_view::from_c_str(long_buf.data()));
    TEST_ASSERT_FALSE(long_host.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), long_host.error().code());

    // Valid hostname & query
    TEST_ASSERT_TRUE(daemon.set_hostname(idf_cpp::zstring_view{"esp-cpp"}).has_value());
    const auto host_res = daemon.hostname();
    TEST_ASSERT_TRUE(host_res.has_value());
    TEST_ASSERT_TRUE(host_res->view() == "esp-cpp");
    TEST_ASSERT_TRUE(daemon.hostname_exists(idf_cpp::zstring_view{"esp-cpp"}));
    TEST_ASSERT_FALSE(daemon.hostname_exists(idf_cpp::zstring_view{"unknown-host"}));

    // Instance name valid & invalid
    TEST_ASSERT_FALSE(daemon.set_instance_name(idf_cpp::zstring_view{""}).has_value());
    TEST_ASSERT_TRUE(daemon.set_instance_name(idf_cpp::zstring_view{"ESP C++26 Node"}).has_value());

    // Hostname changed callback registration
    TEST_ASSERT_TRUE(
        daemon.register_hostname_changed_callback([](std::string_view) {}).has_value());
    TEST_ASSERT_TRUE(daemon.set_hostname(idf_cpp::zstring_view{"esp-cpp-v2"}).has_value());
    const auto host_v2 = daemon.hostname();
    TEST_ASSERT_TRUE(host_v2.has_value());
    TEST_ASSERT_TRUE(host_v2->view() == "esp-cpp-v2");
}

// ===========================================================================
// M-03: Self-hosted service CRUD, TXT NULL-vs-empty round-trip, invalid args
// ===========================================================================
TEST_CASE("mdns self-hosted service CRUD and TXT NULL-vs-empty round-trip [M-03]",
          "[mdns][S0][QEMU][M-03]") {
    ensure_mdns_prerequisites();

    auto daemon_res = ServiceDaemon::create();
    TEST_ASSERT_TRUE(daemon_res.has_value());
    ServiceDaemon daemon = std::move(*daemon_res);
    TEST_ASSERT_TRUE(daemon.set_hostname(idf_cpp::zstring_view{"svc-host"}).has_value());

    // Invalid service arguments (port == 0, empty service_type, empty proto)
    TEST_ASSERT_EQUAL_INT32(
        idf_cpp::Error::invalid_arg().code(),
        daemon.add_service_scoped(std::nullopt, idf_cpp::zstring_view{"_http"},
                                  idf_cpp::zstring_view{"_tcp"}, 0U)
            .error()
            .code());
    TEST_ASSERT_EQUAL_INT32(
        idf_cpp::Error::invalid_arg().code(),
        daemon.add_service_scoped(std::nullopt, idf_cpp::zstring_view{""},
                                  idf_cpp::zstring_view{"_tcp"}, 80U)
            .error()
            .code());
    TEST_ASSERT_EQUAL_INT32(
        idf_cpp::Error::invalid_arg().code(),
        daemon.add_service_scoped(std::nullopt, idf_cpp::zstring_view{"_http"},
                                  idf_cpp::zstring_view{""}, 80U)
            .error()
            .code());

    // Add scoped service with mixed TXT items: std::nullopt vs "" vs "val"
    const std::array<TxtItem, 3> initial_txt{{
        TxtItem{.key = idf_cpp::zstring_view{"flag"}, .value = std::nullopt},
        TxtItem{.key = idf_cpp::zstring_view{"empty"}, .value = idf_cpp::zstring_view{""}},
        TxtItem{.key = idf_cpp::zstring_view{"path"}, .value = idf_cpp::zstring_view{"/api"}},
    }};

    auto svc_res = daemon.add_service_scoped(idf_cpp::zstring_view{"my-web"},
                                             idf_cpp::zstring_view{"_http"},
                                             idf_cpp::zstring_view{"_tcp"}, 8080U, initial_txt);
    TEST_ASSERT_TRUE(svc_res.has_value());
    ScopedService svc = std::move(*svc_res);
    TEST_ASSERT_TRUE(svc.is_valid());
    TEST_ASSERT_TRUE(svc.service_type().view() == "_http");
    TEST_ASSERT_TRUE(svc.proto().view() == "_tcp");
    TEST_ASSERT_TRUE(svc.instance_name().has_value() && svc.instance_name()->view() == "my-web");
    TEST_ASSERT_TRUE(daemon.service_exists(idf_cpp::zstring_view{"_http"}, idf_cpp::zstring_view{"_tcp"}));

    // Mutate TXT items, port, and subtypes via ServiceDaemon and ScopedService
    TEST_ASSERT_TRUE(daemon
                         .service_txt_item_set(idf_cpp::zstring_view{"_http"},
                                               idf_cpp::zstring_view{"_tcp"},
                                               idf_cpp::zstring_view{"ver"},
                                               idf_cpp::zstring_view{"1"})
                         .has_value());
    TEST_ASSERT_TRUE(daemon
                         .service_txt_item_set(idf_cpp::zstring_view{"_http"},
                                               idf_cpp::zstring_view{"_tcp"},
                                               idf_cpp::zstring_view{"temp"}, std::nullopt)
                         .has_value());
    TEST_ASSERT_TRUE(daemon
                         .service_txt_item_remove(idf_cpp::zstring_view{"_http"},
                                                  idf_cpp::zstring_view{"_tcp"},
                                                  idf_cpp::zstring_view{"temp"})
                         .has_value());

    TEST_ASSERT_EQUAL_INT32(
        idf_cpp::Error::invalid_arg().code(),
        daemon.service_port_set(idf_cpp::zstring_view{"_http"}, idf_cpp::zstring_view{"_tcp"}, 0U)
            .error()
            .code());
    TEST_ASSERT_TRUE(
        daemon.service_port_set(idf_cpp::zstring_view{"_http"}, idf_cpp::zstring_view{"_tcp"}, 8443U)
            .has_value());
    TEST_ASSERT_TRUE(svc.set_port(9443U).has_value());

    TEST_ASSERT_TRUE(daemon
                         .service_subtype_add(idf_cpp::zstring_view{"_http"},
                                              idf_cpp::zstring_view{"_tcp"},
                                              idf_cpp::zstring_view{"_sub1"})
                         .has_value());
    TEST_ASSERT_TRUE(daemon
                         .service_subtype_remove(idf_cpp::zstring_view{"_http"},
                                                 idf_cpp::zstring_view{"_tcp"},
                                                 idf_cpp::zstring_view{"_sub1"})
                         .has_value());

    TEST_ASSERT_TRUE(svc.add_subtype(idf_cpp::zstring_view{"_sub2"}).has_value());

    // Lookup self-hosted service & verify QueryResults + NULL-vs-empty TXT round-trip
    auto qr_res = daemon.lookup_selfhosted_service(std::nullopt, idf_cpp::zstring_view{"_http"},
                                                   idf_cpp::zstring_view{"_tcp"});
    TEST_ASSERT_TRUE(qr_res.has_value());
    QueryResults qr = std::move(*qr_res);
    TEST_ASSERT_FALSE(qr.empty());
    TEST_ASSERT_TRUE(static_cast<bool>(qr));
    TEST_ASSERT_EQUAL_UINT32(1U, static_cast<uint32_t>(qr.size()));
    TEST_ASSERT_FALSE(qr.at(1U).has_value());

    const QueryResult entry = qr.front();
    TEST_ASSERT_TRUE(entry.is_valid());
    TEST_ASSERT_EQUAL_UINT16(9443U, entry.port());
    TEST_ASSERT_EQUAL_UINT32(4U, static_cast<uint32_t>(entry.txt_count()));

    // Verify NULL boolean flag ("flag") vs empty string ("empty") vs valued ("path", "ver")
    const auto flag_txt = entry.find_txt("flag");
    TEST_ASSERT_TRUE(flag_txt.has_value());
    TEST_ASSERT_TRUE(flag_txt->key.view() == "flag");
    TEST_ASSERT_FALSE(flag_txt->value.has_value());

    const auto empty_txt = entry.find_txt("empty");
    TEST_ASSERT_TRUE(empty_txt.has_value());
    TEST_ASSERT_TRUE(empty_txt->key.view() == "empty");
    TEST_ASSERT_TRUE(empty_txt->value.has_value());
    TEST_ASSERT_TRUE(empty_txt->value->empty());

    const auto path_txt = entry.find_txt("path");
    TEST_ASSERT_TRUE(path_txt.has_value());
    TEST_ASSERT_TRUE(path_txt->value.has_value() && path_txt->value->view() == "/api");

    const auto ver_txt = entry.find_txt("ver");
    TEST_ASSERT_TRUE(ver_txt.has_value());
    TEST_ASSERT_TRUE(ver_txt->value.has_value() && ver_txt->value->view() == "1");

    TEST_ASSERT_FALSE(entry.find_txt("absent").has_value());

    // Verify raw TXT values preserve nullopt vs empty span
    bool saw_flag_raw = false;
    bool saw_empty_raw = false;
    bool saw_path_raw = false;
    for (std::size_t i = 0U; i < entry.txt_count(); ++i) {
        const auto item = entry.txt_at(i);
        const auto raw = entry.txt_raw_value_at(i);
        TEST_ASSERT_TRUE(item.has_value());
        if (item->key.view() == "flag") {
            TEST_ASSERT_FALSE(raw.has_value());
            saw_flag_raw = true;
        } else if (item->key.view() == "empty") {
            TEST_ASSERT_TRUE(raw.has_value());
            TEST_ASSERT_TRUE(raw->empty());
            saw_empty_raw = true;
        } else if (item->key.view() == "path") {
            TEST_ASSERT_TRUE(raw.has_value());
            TEST_ASSERT_EQUAL_UINT32(4U, static_cast<uint32_t>(raw->size()));
            saw_path_raw = true;
        }
    }
    TEST_ASSERT_TRUE(saw_flag_raw);
    TEST_ASSERT_TRUE(saw_empty_raw);
    TEST_ASSERT_TRUE(saw_path_raw);

    // Range-for iteration & reset
    std::size_t iter_count = 0U;
    for (const QueryResult r : qr) {
        TEST_ASSERT_TRUE(r.is_valid());
        ++iter_count;
    }
    TEST_ASSERT_EQUAL_UINT32(1U, static_cast<uint32_t>(iter_count));

    qr.reset();
    TEST_ASSERT_TRUE(qr.empty());
    TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(qr.size()));

    // Explicit ScopedService::remove()
    TEST_ASSERT_TRUE(svc.remove().has_value());
    TEST_ASSERT_FALSE(svc.is_valid());
    TEST_ASSERT_FALSE(daemon.service_exists(idf_cpp::zstring_view{"_http"}, idf_cpp::zstring_view{"_tcp"}));
}

// ===========================================================================
// M-04: Delegated hostnames with dual-stack Ipv4Address + Ipv6Address
// ===========================================================================
TEST_CASE("mdns delegate_hostname_scoped with Ipv4Address and Ipv6Address [M-04]",
          "[mdns][S0][QEMU][M-04]") {
    ensure_mdns_prerequisites();

    auto daemon_res = ServiceDaemon::create();
    TEST_ASSERT_TRUE(daemon_res.has_value());
    ServiceDaemon daemon = std::move(*daemon_res);
    TEST_ASSERT_TRUE(daemon.set_hostname(idf_cpp::zstring_view{"primary-host"}).has_value());

    const idf_cpp::net::Ipv4Address v4{192U, 168U, 1U, 50U};
    const idf_cpp::net::Ipv6Address v6 =
        idf_cpp::net::Ipv6Address::from_hextets({0xFD00U, 0U, 0U, 0U, 0U, 0U, 0U, 0x0050U});
    const std::array<idf_cpp::net::IpAddress, 2> addrs{{v4, v6}};

    auto del_res = daemon.delegate_hostname_scoped(idf_cpp::zstring_view{"delegated-node"}, addrs);
    TEST_ASSERT_TRUE(del_res.has_value());
    ScopedDelegatedHost del = std::move(*del_res);
    TEST_ASSERT_TRUE(del.is_valid());
    TEST_ASSERT_TRUE(del.hostname().view() == "delegated-node");
    TEST_ASSERT_TRUE(daemon.hostname_exists(idf_cpp::zstring_view{"delegated-node"}));

    const std::array<TxtItem, 2> txt{{
        TxtItem{.key = idf_cpp::zstring_view{"ro"}, .value = std::nullopt},
        TxtItem{.key = idf_cpp::zstring_view{"note"}, .value = idf_cpp::zstring_view{""}},
    }};
    auto del_svc = daemon.add_service_scoped_for_host(
        idf_cpp::zstring_view{"del-printer"}, idf_cpp::zstring_view{"_ipp"}, idf_cpp::zstring_view{"_tcp"},
        idf_cpp::zstring_view{"delegated-node"}, 631U, txt);
    TEST_ASSERT_TRUE(del_svc.has_value());

    auto lookup_res = daemon.lookup_delegated_service(std::nullopt, idf_cpp::zstring_view{"_ipp"},
                                                      idf_cpp::zstring_view{"_tcp"});
    TEST_ASSERT_TRUE(lookup_res.has_value());
    TEST_ASSERT_FALSE(lookup_res->empty());

    const QueryResult r = lookup_res->front();
    TEST_ASSERT_EQUAL_UINT16(631U, r.port());
    TEST_ASSERT_TRUE(r.addr_count() >= 1U);
    if constexpr (idf_cpp::net::kLwipIpv4Enabled) {
        const auto got_v4 = r.first_ipv4();
        TEST_ASSERT_TRUE(got_v4.has_value());
        TEST_ASSERT_TRUE(*got_v4 == v4);
    }
    if constexpr (idf_cpp::net::kLwipIpv6Enabled) {
        const auto got_v6 = r.first_ipv6();
        TEST_ASSERT_TRUE(got_v6.has_value());
        TEST_ASSERT_TRUE(got_v6->equals_zoneless(v6));
    }

    std::size_t addr_seen = 0U;
    r.for_each_addr([&addr_seen](const idf_cpp::net::IpAddress &) { ++addr_seen; });
    TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(r.addr_count()),
                             static_cast<uint32_t>(addr_seen));

    TEST_ASSERT_TRUE(del.remove().has_value());
    TEST_ASSERT_FALSE(del.is_valid());
    // espressif/mdns processes ACTION_DELEGATE_HOSTNAME_REMOVE asynchronously on its task.
    for (int attempt = 0; attempt < 25 && daemon.hostname_exists(idf_cpp::zstring_view{"delegated-node"});
         ++attempt) {
        vTaskDelay(1);
    }
    TEST_ASSERT_FALSE(daemon.hostname_exists(idf_cpp::zstring_view{"delegated-node"}));
}

// ===========================================================================
// M-05: Epoch-safe drop ordering (ServiceDaemon drops BEFORE children) & cycle-2
// ===========================================================================
TEST_CASE("mdns epoch-safe drop ordering and multi-cycle ServiceDaemon [M-05]",
          "[mdns][S0][QEMU][M-05]") {
    ensure_mdns_prerequisites();

    // Part A: Declare child RAII guards in outer scope so ServiceDaemon destroys FIRST
    {
        ScopedService stale_svc{};
        ScopedDelegatedHost stale_host{};
        QueryResults stale_results{};
        BrowseHandle stale_browse{};

        {
            auto daemon_res = ServiceDaemon::create();
            TEST_ASSERT_TRUE(daemon_res.has_value());
            ServiceDaemon daemon = std::move(*daemon_res);
            TEST_ASSERT_TRUE(daemon.set_hostname(idf_cpp::zstring_view{"epoch-host"}).has_value());

            auto svc_res = daemon.add_service_scoped(idf_cpp::zstring_view{"ep-inst"},
                                                     idf_cpp::zstring_view{"_http"},
                                                     idf_cpp::zstring_view{"_tcp"}, 8080U);
            TEST_ASSERT_TRUE(svc_res.has_value());
            stale_svc = std::move(*svc_res);

            const std::array<idf_cpp::net::IpAddress, 1> ips{{idf_cpp::net::Ipv4Address{10U, 0U, 0U, 2U}}};
            auto host_res = daemon.delegate_hostname_scoped(idf_cpp::zstring_view{"ep-del"}, ips);
            TEST_ASSERT_TRUE(host_res.has_value());
            stale_host = std::move(*host_res);

            auto qr_res = daemon.lookup_selfhosted_service(std::nullopt, idf_cpp::zstring_view{"_http"},
                                                           idf_cpp::zstring_view{"_tcp"});
            TEST_ASSERT_TRUE(qr_res.has_value());
            stale_results = std::move(*qr_res);

            if constexpr (idf_cpp::mdns::kBrowseEnabled) {
                auto br_res = daemon.browse_new(idf_cpp::zstring_view{"_http"},
                                                idf_cpp::zstring_view{"_tcp"},
                                                [](const QueryResult &) {});
                TEST_ASSERT_TRUE(br_res.has_value());
                stale_browse = std::move(*br_res);
            } else {
                const auto br_res = daemon.browse_new(idf_cpp::zstring_view{"_http"},
                                                      idf_cpp::zstring_view{"_tcp"},
                                                      [](const QueryResult &) {});
                TEST_ASSERT_FALSE(br_res.has_value());
                TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_supported().code(),
                                        br_res.error().code());
            }
            // Inner scope exits here: ServiceDaemon::~ServiceDaemon() runs BEFORE all 4 children!
        }

        TEST_ASSERT_FALSE(ServiceDaemon::is_running());

        // Dropping/resetting children after daemon stop must be a safe no-op
        stale_browse.reset();
        stale_results.reset();
        (void)stale_host.remove();
        (void)stale_svc.remove();
    }

    // Part B: Clean second ServiceDaemon::create() cycle + cross-cycle epoch isolation
    {
        ScopedService cycle1_svc{};
        {
            auto d1 = ServiceDaemon::create();
            TEST_ASSERT_TRUE(d1.has_value());
            TEST_ASSERT_TRUE(d1->set_hostname(idf_cpp::zstring_view{"cycle1-host"}).has_value());
            auto s1 = d1->add_service_scoped(idf_cpp::zstring_view{"shared-inst"},
                                             idf_cpp::zstring_view{"_http"},
                                             idf_cpp::zstring_view{"_tcp"}, 80U);
            TEST_ASSERT_TRUE(s1.has_value());
            cycle1_svc = std::move(*s1);
            d1->stop();
        }

        auto d2 = ServiceDaemon::create();
        TEST_ASSERT_TRUE(d2.has_value());
        TEST_ASSERT_TRUE(d2->is_valid());
        TEST_ASSERT_TRUE(ServiceDaemon::is_running());
        TEST_ASSERT_TRUE(d2->set_hostname(idf_cpp::zstring_view{"cycle2-host"}).has_value());

        auto s2 = d2->add_service_scoped(idf_cpp::zstring_view{"shared-inst"},
                                         idf_cpp::zstring_view{"_http"},
                                         idf_cpp::zstring_view{"_tcp"}, 8081U);
        TEST_ASSERT_TRUE(s2.has_value());

        // Dropping cycle1_svc while cycle 2 is active must NOT remove cycle 2's service
        cycle1_svc.reset();
        TEST_ASSERT_TRUE(d2->service_exists(idf_cpp::zstring_view{"_http"}, idf_cpp::zstring_view{"_tcp"}));

        auto qr2 = d2->lookup_selfhosted_service(std::nullopt, idf_cpp::zstring_view{"_http"},
                                                 idf_cpp::zstring_view{"_tcp"});
        TEST_ASSERT_TRUE(qr2.has_value());
        TEST_ASSERT_FALSE(qr2->empty());
        TEST_ASSERT_EQUAL_UINT16(8081U, qr2->front().port());
    }

    TEST_ASSERT_FALSE(ServiceDaemon::is_running());
}
