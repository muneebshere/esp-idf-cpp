// Leg 3 Independent Blind Test Mirror (ADR-007) — Stage 1A HTTP Server (`idf_cpp_http`)
//
// Mirrored Coverage Mapping (10 / 10 active S0-compatible esp_http_server TEST_CASEs + C++26 contracts):
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | ID     | Original ESP-IDF v6.1 Source             | Mirrored C++26 TEST_CASE / Static Proof                             | Tags                                          |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | TC-001 | test_http_server.c:183                   | Leak test: 2 concurrent HttpServer instances & task count baseline  | [http][S0][QEMU][TC-001]                      |
// | TC-002 | test_http_server.c:226                   | URI handler limit (8 max, overflow, unregister, dup, WS leak)       | [http][S0][QEMU][TC-002]                      |
// | TC-003 | test_http_server.c:238                   | All 37 URI wildcard matcher vectors via uri_match_wildcard()        | [http][S0][QEMU][TC-003]                      |
// | TC-004 | test_http_server.c:303                   | Max allowed sockets (default ok, +1 fail) & stack_size bounds       | [http][S0][QEMU][TC-004]                      |
// | TC-005 | test_http_server.c:322                   | Interface binding (nullopt, lo0, "", nonex, 2 concurrent servers)   | [http][S0][QEMU][TC-005]                      |
// | TC-006 | test_http_server.c:395                   | HttpRequest::set_hdr rejects CRLF/LF in field and value             | [http][S0][QEMU][security][TC-006]            |
// | TC-007 | test_http_server.c:410                   | HttpRequest::set_status & send_custom_err reject CRLF/LF            | [http][S0][QEMU][security][TC-007]            |
// | TC-008 | test_http_server.c:420                   | HttpRequest::set_type rejects CRLF/LF in content type               | [http][S0][QEMU][security][TC-008]            |
// | TC-009 | test_http_server.c:449                   | HttpServer::queue_work fast-fail saturation (zero leaked callbacks) | [http][S0][QEMU][TC-009]                      |
// | TC-010 | test_http_server.c:493                   | WS recv failure / WsFrameInfo 2-arg recv_ws_frame & priv boundary   | [http][S0][QEMU][websocket][TC-010]           |
// | C++-01 | ADR-003 / server.hpp external borrowing  | HttpServerView borrowing & UriRegistration RAII guard (zero leaks)  | [http][S0][QEMU][view][raii]                  |
// | C++-02 | ADR-003 / server.hpp type safety         | Move-only, zstring_view, strong enum & config static_assert proofs  | compile-time static_assert                    |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>

#include "esp_err.h"
#include "esp_http_server.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/http/http.hpp"
#include "sdkconfig.h"
#include "unity.h"

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
#include <span>

#include "esp_heap_caps.h"
#endif

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT) && \
    __has_include("esp_httpd_priv.h")
#include <cstdlib>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wshadow"
#include "esp_httpd_priv.h"
#pragma GCC diagnostic pop
#endif

namespace {

constexpr idf_cpp::core::zstring_view kTag{"test_http_mirrored"};

// ---------------------------------------------------------------------------
// C++-02: Compile-Time Safety & Move-Only Proofs (static_assert(!requires{...}))
// ---------------------------------------------------------------------------

// Move-only ownership invariants
static_assert(!std::is_copy_constructible_v<idf_cpp::http::HttpServer>,
              "HttpServer must be move-only");
static_assert(!std::is_copy_assignable_v<idf_cpp::http::HttpServer>,
              "HttpServer must not be copy-assignable");
static_assert(std::is_move_constructible_v<idf_cpp::http::HttpServer>,
              "HttpServer must be move-constructible");
static_assert(std::is_move_assignable_v<idf_cpp::http::HttpServer>,
              "HttpServer must be move-assignable");

static_assert(!std::is_copy_constructible_v<idf_cpp::http::UriRegistration>,
              "UriRegistration must be move-only");
static_assert(!std::is_copy_assignable_v<idf_cpp::http::UriRegistration>,
              "UriRegistration must not be copy-assignable");
static_assert(std::is_move_constructible_v<idf_cpp::http::UriRegistration>,
              "UriRegistration must be move-constructible");
static_assert(std::is_move_assignable_v<idf_cpp::http::UriRegistration>,
              "UriRegistration must be move-assignable");

static_assert(!std::is_copy_constructible_v<idf_cpp::http::AsyncHttpRequest>,
              "AsyncHttpRequest must be move-only");
static_assert(!std::is_copy_assignable_v<idf_cpp::http::AsyncHttpRequest>,
              "AsyncHttpRequest must not be copy-assignable");
static_assert(std::is_move_constructible_v<idf_cpp::http::AsyncHttpRequest>,
              "AsyncHttpRequest must be move-constructible");
static_assert(std::is_move_assignable_v<idf_cpp::http::AsyncHttpRequest>,
              "AsyncHttpRequest must be move-assignable");

// Copyable non-owning view / request types
static_assert(std::is_copy_constructible_v<idf_cpp::http::HttpServerView>,
              "HttpServerView must be copy-constructible for handle borrowing");
static_assert(std::is_copy_assignable_v<idf_cpp::http::HttpServerView>,
              "HttpServerView must be copy-assignable");
static_assert(std::is_copy_constructible_v<idf_cpp::http::HttpRequest>,
              "HttpRequest view must be copy-constructible");

// Null-termination safety: zstring_view & HTTP APIs reject non-NUL std::string_view, nullptr, char[N]
static_assert(!std::is_constructible_v<idf_cpp::core::zstring_view, std::string_view>,
              "zstring_view must reject arbitrary std::string_view");
static_assert(!std::is_constructible_v<idf_cpp::core::zstring_view, std::nullptr_t>,
              "zstring_view must reject nullptr");
static_assert(!std::is_constructible_v<idf_cpp::core::zstring_view, char (&)[16]>,
              "zstring_view must reject mutable char[N] arrays");

static_assert(!std::is_invocable_v<decltype(&idf_cpp::http::HttpRequest::set_hdr),
                                   idf_cpp::http::HttpRequest &, std::string_view,
                                   idf_cpp::core::zstring_view>,
              "HttpRequest::set_hdr must reject non-null-terminated std::string_view field");
static_assert(!std::is_invocable_v<decltype(&idf_cpp::http::HttpRequest::set_hdr),
                                   idf_cpp::http::HttpRequest &, idf_cpp::core::zstring_view,
                                   std::string_view>,
              "HttpRequest::set_hdr must reject non-null-terminated std::string_view value");
static_assert(!std::is_invocable_v<decltype(&idf_cpp::http::HttpRequest::set_status),
                                   idf_cpp::http::HttpRequest &, std::string_view>,
              "HttpRequest::set_status must reject non-null-terminated std::string_view");
static_assert(!std::is_invocable_v<decltype(&idf_cpp::http::HttpRequest::set_type),
                                   idf_cpp::http::HttpRequest &, std::string_view>,
              "HttpRequest::set_type must reject non-null-terminated std::string_view");
static_assert(!std::is_invocable_v<decltype(&idf_cpp::http::HttpRequest::send_custom_err),
                                   idf_cpp::http::HttpRequest &, std::string_view,
                                   idf_cpp::core::zstring_view>,
              "HttpRequest::send_custom_err must reject std::string_view status");
static_assert(!std::is_invocable_v<decltype(&idf_cpp::http::HttpRequest::send_custom_err),
                                   idf_cpp::http::HttpRequest &, idf_cpp::core::zstring_view,
                                   std::string_view>,
              "HttpRequest::send_custom_err must reject std::string_view message");
static_assert(!std::is_invocable_v<
                  idf_cpp::Status (idf_cpp::http::HttpServer::*)(idf_cpp::core::zstring_view) noexcept,
                  idf_cpp::http::HttpServer &, std::string_view>,
              "HttpServer::unregister_uri(uri) must reject std::string_view");
static_assert(!std::is_invocable_v<
                  idf_cpp::Status (idf_cpp::http::HttpServer::*)(idf_cpp::core::zstring_view,
                                                         idf_cpp::http::HttpMethod) noexcept,
                  idf_cpp::http::HttpServer &, std::string_view, idf_cpp::http::HttpMethod>,
              "HttpServer::unregister_uri(uri, method) must reject std::string_view");

// Strong enum conversions: no implicit integer conversions into HttpMethod or HttpErrorCode
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpMethod>,
              "HttpMethod must not implicitly convert from int");
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpErrorCode>,
              "HttpErrorCode must not implicitly convert from int");
static_assert(idf_cpp::http::from_httpd_method(-1) == idf_cpp::http::HttpMethod::Unknown,
              "from_httpd_method(-1) must clamp to HttpMethod::Unknown");
static_assert(idf_cpp::http::from_httpd_method(99999) == idf_cpp::http::HttpMethod::Unknown,
              "from_httpd_method(out-of-range) must clamp to HttpMethod::Unknown");

// Kconfig-gated WS capability trait & member availability
template <typename Req>
consteval bool has_peek_ws_frame() noexcept {
    return requires(Req &req) { req.peek_ws_frame(); };
}

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
static_assert(idf_cpp::http::kWsSupported, "kWsSupported must match CONFIG_HTTPD_WS_SUPPORT");
static_assert(has_peek_ws_frame<idf_cpp::http::HttpRequest>(),
              "WS APIs must exist when CONFIG_HTTPD_WS_SUPPORT is enabled");
static_assert(requires(idf_cpp::http::HttpRequest &req, idf_cpp::http::WsFrameInfo info,
                       std::span<std::byte> buf) {
    req.peek_ws_frame();
    req.recv_ws_frame(buf);
    req.recv_ws_frame(info, buf);
    req.recv_ws_frame_part(info, buf);
});
#else
static_assert(!idf_cpp::http::kWsSupported, "kWsSupported must be false when WS support is disabled");
static_assert(!has_peek_ws_frame<idf_cpp::http::HttpRequest>(),
              "WS APIs must not exist when CONFIG_HTTPD_WS_SUPPORT is disabled");
#endif

// ---------------------------------------------------------------------------
// Shared Helpers
// ---------------------------------------------------------------------------

void ensure_tcpip_initialized() noexcept {
    static bool s_netif_initialized = false;
    if (!s_netif_initialized) {
        const esp_err_t err = esp_netif_init();
        TEST_ASSERT_EQUAL_HEX32(ESP_OK, err);
        s_netif_initialized = true;
    }
}

idf_cpp::http::UriHandler make_noop_handler() noexcept {
    return [](idf_cpp::http::HttpRequest) noexcept -> idf_cpp::Status { return {}; };
}

struct CallbackTracker {
    std::atomic<int> *live_count{nullptr};
    std::atomic<int> *call_count{nullptr};
    bool active{false};

    CallbackTracker(std::atomic<int> &live, std::atomic<int> &calls) noexcept
        : live_count(&live), call_count(&calls), active(true) {
        live_count->fetch_add(1, std::memory_order_relaxed);
    }

    CallbackTracker(CallbackTracker &&other) noexcept
        : live_count(other.live_count),
          call_count(other.call_count),
          active(std::exchange(other.active, false)) {}

    CallbackTracker(const CallbackTracker &) = delete;
    CallbackTracker &operator=(const CallbackTracker &) = delete;
    CallbackTracker &operator=(CallbackTracker &&) = delete;

    ~CallbackTracker() noexcept {
        if (active && live_count != nullptr) {
            live_count->fetch_sub(1, std::memory_order_relaxed);
        }
    }

    void operator()() const noexcept {
        if (call_count != nullptr) {
            call_count->fetch_add(1, std::memory_order_relaxed);
        }
    }

    idf_cpp::Status operator()(idf_cpp::http::HttpRequest) const noexcept {
        if (call_count != nullptr) {
            call_count->fetch_add(1, std::memory_order_relaxed);
        }
        return {};
    }

    idf_cpp::Status operator()(idf_cpp::http::HttpRequest, idf_cpp::http::HttpErrorCode) const noexcept {
        if (call_count != nullptr) {
            call_count->fetch_add(1, std::memory_order_relaxed);
        }
        return {};
    }
};

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT) && \
    __has_include("esp_httpd_priv.h")
int g_ws_recv_fail_handler_calls = 0;

int ws_recv_fail_override(httpd_handle_t, int, char *, size_t, int) {
    return HTTPD_SOCK_ERR_FAIL;
}

esp_err_t ws_counting_handler(httpd_req_t *) {
    ++g_ws_recv_fail_handler_calls;
    return ESP_OK;
}
#endif

} // namespace

// ===========================================================================
// TC-001: Leak Test (2 concurrent HttpServer instances)
// ===========================================================================
TEST_CASE("HttpServer leak test across two concurrent instances", "[http][S0][QEMU][TC-001]") {
    constexpr std::size_t kServerInstances = 2U;
    constexpr uint16_t kMaxUriHandlers = 8U;

    ensure_tcpip_initialized();

    UBaseType_t task_count = uxTaskGetNumberOfTasks();
    idf_cpp::log::info(kTag, "Initial task count: %u", static_cast<unsigned>(task_count));

    const uint32_t pre_start_mem = esp_get_free_heap_size();
    std::array<idf_cpp::http::HttpServer, kServerInstances> servers{};
    bool res = true;

    for (std::size_t i = 0; i < kServerInstances; ++i) {
        idf_cpp::http::HttpServerConfig cfg{};
        cfg.max_uri_handlers = kMaxUriHandlers;
        cfg.server_port = static_cast<uint16_t>(cfg.server_port + i);
        cfg.ctrl_port = static_cast<uint16_t>(cfg.ctrl_port + i);

        auto srv_res = idf_cpp::http::HttpServer::create(cfg);
        if (!srv_res.has_value()) {
            idf_cpp::log::error(kTag, "Failed to start httpd instance %u: %d",
                            static_cast<unsigned>(i), static_cast<int>(srv_res.error().code()));
            res = false;
            break;
        }
        servers[i] = std::move(*srv_res);
        vTaskDelay(10);

        const UBaseType_t num_tasks = uxTaskGetNumberOfTasks();
        ++task_count;
        if (num_tasks != task_count) {
            idf_cpp::log::error(kTag, "Incorrect task count (starting): %u expected %u",
                            static_cast<unsigned>(num_tasks), static_cast<unsigned>(task_count));
            res = false;
        }
    }

    for (std::size_t i = 0; i < kServerInstances; ++i) {
        if (!servers[i].is_valid()) {
            continue;
        }
        if (!servers[i].stop().has_value()) {
            idf_cpp::log::error(kTag, "Failed to stop httpd task %u", static_cast<unsigned>(i));
            res = false;
        }
        vTaskDelay(10);

        const UBaseType_t num_tasks = uxTaskGetNumberOfTasks();
        --task_count;
        if (num_tasks != task_count) {
            idf_cpp::log::error(kTag, "Incorrect task count (stopping): %u expected %u",
                            static_cast<unsigned>(num_tasks), static_cast<unsigned>(task_count));
            res = false;
        }
    }

    const uint32_t post_stop_mem = esp_get_free_heap_size();
    (void)pre_start_mem;
    (void)post_stop_mem;

    TEST_ASSERT_TRUE(res);
}

// ===========================================================================
// TC-002: Basic Functionality Tests (URI Handler Limit + WS Subprotocol Leak)
// ===========================================================================
TEST_CASE("HttpServer basic URI handler limit and WS subprotocol leak check",
          "[http][S0][QEMU][TC-002]") {
    constexpr std::size_t kMaxHandlers = 8U;
    constexpr std::array<idf_cpp::core::zstring_view, kMaxHandlers + 1U> kPaths = {
        "0", "1", "2", "3", "4", "5", "6", "7", "8",
    };

    ensure_tcpip_initialized();

    auto srv_res = idf_cpp::http::HttpServer::create();
    TEST_ASSERT_TRUE(srv_res.has_value());
    idf_cpp::http::HttpServer server = std::move(*srv_res);

    // 1. Register up to max_uri_handlers (8)
    bool all_initial_ok = true;
    for (std::size_t i = 0; i < kMaxHandlers; ++i) {
        idf_cpp::http::UriConfig uri_cfg{};
        uri_cfg.uri = kPaths[i];
        uri_cfg.method = idf_cpp::http::HttpMethod::Get;
        if (!server.register_uri(uri_cfg, make_noop_handler()).has_value()) {
            all_initial_ok = false;
            break;
        }
    }

    // 2. 9th registration must fail
    idf_cpp::http::UriConfig overflow_cfg{};
    overflow_cfg.uri = kPaths[kMaxHandlers];
    overflow_cfg.method = idf_cpp::http::HttpMethod::Get;
    const idf_cpp::Status overflow_1 = server.register_uri(overflow_cfg, make_noop_handler());

    // 3. Unregister 0 succeeds; double-unregister fails
    const idf_cpp::Status unreg_0 = server.unregister_uri(kPaths[0], idf_cpp::http::HttpMethod::Get);
    const idf_cpp::Status unreg_0_dup = server.unregister_uri(kPaths[0], idf_cpp::http::HttpMethod::Get);

    // 4. Re-register 0 succeeds; duplicate register 0 fails; 9th still fails
    idf_cpp::http::UriConfig first_cfg{};
    first_cfg.uri = kPaths[0];
    first_cfg.method = idf_cpp::http::HttpMethod::Get;
    const idf_cpp::Status rereg_0 = server.register_uri(first_cfg, make_noop_handler());
    const idf_cpp::Status dup_0 = server.register_uri(first_cfg, make_noop_handler());
    const idf_cpp::Status overflow_2 = server.register_uri(overflow_cfg, make_noop_handler());

    // 5. Unregister all 8 handlers
    bool all_unreg_ok = true;
    for (std::size_t i = 0; i < kMaxHandlers; ++i) {
        if (!server.unregister_uri(kPaths[i], idf_cpp::http::HttpMethod::Get).has_value()) {
            all_unreg_ok = false;
        }
    }

#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    constexpr std::array<idf_cpp::core::zstring_view, kMaxHandlers> kWsPaths = {
        "/ws0", "/ws1", "/ws2", "/ws3", "/ws4", "/ws5", "/ws6", "/ws7",
    };

    const std::size_t heap_before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    bool ws_reg_ok = true;
    bool ws_unreg_ok = true;
    for (std::size_t i = 0; i < kMaxHandlers; ++i) {
        idf_cpp::http::UriConfig ws_cfg{};
        ws_cfg.uri = kWsPaths[i];
        ws_cfg.method = idf_cpp::http::HttpMethod::Get;
        ws_cfg.is_websocket = true;
        ws_cfg.supported_subprotocol = idf_cpp::core::zstring_view{"chat"};
        if (!server.register_ws_uri(ws_cfg, make_noop_handler()).has_value()) {
            ws_reg_ok = false;
        }
    }
    for (std::size_t i = 0; i < kMaxHandlers; ++i) {
        if (!server.unregister_uri(kWsPaths[i], idf_cpp::http::HttpMethod::Get).has_value()) {
            ws_unreg_ok = false;
        }
    }
    const std::size_t heap_after = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    const int ws_leaked = static_cast<int>(heap_before) - static_cast<int>(heap_after);
#endif

    // Stop server BEFORE Unity assertions so failure never leaks the server task.
    const idf_cpp::Status stop_res = server.stop();

    TEST_ASSERT_TRUE(all_initial_ok);
    TEST_ASSERT_FALSE(overflow_1.has_value());
    TEST_ASSERT_TRUE(unreg_0.has_value());
    TEST_ASSERT_FALSE(unreg_0_dup.has_value());
    TEST_ASSERT_TRUE(rereg_0.has_value());
    TEST_ASSERT_FALSE(dup_0.has_value());
    TEST_ASSERT_FALSE(overflow_2.has_value());
    TEST_ASSERT_TRUE(all_unreg_ok);
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    TEST_ASSERT_TRUE(ws_reg_ok);
    TEST_ASSERT_TRUE(ws_unreg_ok);
    TEST_ASSERT_MESSAGE(ws_leaked <= 0, "Heap leaked after WS handler unregister");
#endif
    TEST_ASSERT_TRUE(stop_res.has_value());
}

// ===========================================================================
// TC-003: URI Wildcard Matcher Tests (37 vectors)
// ===========================================================================
TEST_CASE("URI wildcard matcher handles all 37 ESP-IDF vectors", "[http][S0][QEMU][TC-003]") {
    struct UriMatchVector {
        std::string_view tmpl;
        std::string_view uri;
        bool matches;
    };

    constexpr std::array<UriMatchVector, 37U> kVectors = {{
        {"/", "/", true},
        {"", "", true},
        {"/", "", false},
        {"/wrong", "/", false},
        {"/", "/wrong", false},
        {"/asdfghjkl/qwertrtyyuiuioo", "/asdfghjkl/qwertrtyyuiuioo", true},
        {"/path", "/path", true},
        {"/path", "/path/", false},
        {"/path/", "/path", false},

        {"?", "", false},
        {"?", "sfsdf", false},

        {"/path/?", "/pa", false},
        {"/path/?", "/path", true},
        {"/path/?", "/path/", true},
        {"/path/?", "/path/alalal", false},

        {"/path/*", "/path", false},
        {"/path/*", "/", false},
        {"/path/*", "/path/", true},
        {"/path/*", "/path/blabla", true},

        {"*", "", true},
        {"*", "/", true},
        {"*", "/aaa", true},

        {"/path/?*", "/pat", false},
        {"/path/?*", "/pathb", false},
        {"/path/?*", "/pathxx", false},
        {"/path/?*", "/pathblabla", false},
        {"/path/?*", "/path", true},
        {"/path/?*", "/path/", true},
        {"/path/?*", "/path/blabla", true},

        {"/path/*?", "/pat", false},
        {"/path/*?", "/pathb", false},
        {"/path/*?", "/pathxx", false},
        {"/path/*?", "/path", true},
        {"/path/*?", "/path/", true},
        {"/path/*?", "/path/blabla", true},

        {"/path/*/xxx", "/path/", false},
        {"/path/*/xxx", "/path/*/xxx", true},
    }};
    static_assert(kVectors.size() == 37U, "Must match all 37 ESP-IDF wildcard test vectors");

    for (const auto &vec : kVectors) {
        const bool matched = idf_cpp::http::uri_match_wildcard(vec.tmpl, vec.uri);
        TEST_ASSERT_EQUAL(vec.matches, matched);
    }

    // Verify non-NUL-terminated std::string_view slice safety for template & URI
    constexpr std::string_view kSlicedTemplate = std::string_view{"/path/*_TAIL"}.substr(0U, 7U);
    constexpr std::string_view kSlicedUri = std::string_view{"/path/item_IGNORED"}.substr(0U, 10U);
    TEST_ASSERT_TRUE(idf_cpp::http::uri_match_wildcard(kSlicedTemplate, kSlicedUri));
}

// ===========================================================================
// TC-004: Max Allowed Sockets Test + stack_size Bounds
// ===========================================================================
TEST_CASE("HttpServer max allowed sockets and stack_size bounds validation",
          "[http][S0][QEMU][TC-004]") {
    ensure_tcpip_initialized();

    // 1. Default max_open_sockets succeeds and stops cleanly
    idf_cpp::http::HttpServerConfig cfg{};
    auto ok_res = idf_cpp::http::HttpServer::create(cfg);
    TEST_ASSERT_TRUE(ok_res.has_value());
    TEST_ASSERT_TRUE(ok_res->stop().has_value());

    // 2. Exceeding LWIP socket budget (CONFIG_LWIP_MAX_SOCKETS - 3) must fail
    cfg.max_open_sockets = static_cast<uint16_t>(CONFIG_LWIP_MAX_SOCKETS - 2);
    auto over_sockets_res = idf_cpp::http::HttpServer::create(cfg);
    if (over_sockets_res.has_value()) {
        const idf_cpp::Status cleanup_stop = over_sockets_res->stop();
        (void)cleanup_stop;
    }
    TEST_ASSERT_FALSE(over_sockets_res.has_value());

    // 3. stack_size == 0 must fail with Error::invalid_arg()
    idf_cpp::http::HttpServerConfig zero_stack_cfg{};
    zero_stack_cfg.stack_size = 0U;
    auto zero_stack_res = idf_cpp::http::HttpServer::create(zero_stack_cfg);
    if (zero_stack_res.has_value()) {
        const idf_cpp::Status cleanup_stop = zero_stack_res->stop();
        (void)cleanup_stop;
    }
    TEST_ASSERT_FALSE(zero_stack_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, zero_stack_res.error().code());

    // 4. stack_size > 65535 must fail with Error::invalid_arg()
    idf_cpp::http::HttpServerConfig oversized_stack_cfg{};
    oversized_stack_cfg.stack_size = 65536U;
    auto oversized_stack_res = idf_cpp::http::HttpServer::create(oversized_stack_cfg);
    if (oversized_stack_res.has_value()) {
        const idf_cpp::Status cleanup_stop = oversized_stack_res->stop();
        (void)cleanup_stop;
    }
    TEST_ASSERT_FALSE(oversized_stack_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, oversized_stack_res.error().code());
}

// ===========================================================================
// TC-005: Interface Binding Test
// ===========================================================================
TEST_CASE("HttpServer interface binding scenarios and concurrent instances",
          "[http][S0][QEMU][TC-005]") {
    ensure_tcpip_initialized();

    // 1. Default std::nullopt if_name (INADDR_ANY)
    idf_cpp::http::HttpServerConfig cfg{};
    cfg.server_port = 8080U;
    TEST_ASSERT_FALSE(cfg.if_name.has_value());
    auto r1 = idf_cpp::http::HttpServer::create(cfg);
    TEST_ASSERT_TRUE(r1.has_value());
    TEST_ASSERT_TRUE(r1->stop().has_value());

    // 2. Loopback interface "lo0" (graceful pass if present or graceful fail on embedded targets)
    cfg.server_port = 8081U;
    cfg.if_name = idf_cpp::core::zstring_view{"lo0"};
    auto r2 = idf_cpp::http::HttpServer::create(cfg);
    if (r2.has_value()) {
        TEST_ASSERT_TRUE(r2->stop().has_value());
    } else {
        idf_cpp::log::info(kTag, "Loopback binding failed as expected on this platform");
    }

    // 3. Engaged empty string "": HttpServerConfig requires std::nullopt for INADDR_ANY and
    //    enforces 1..IFNAMSIZ-1 chars when if_name is engaged (Error::invalid_arg()).
    cfg.server_port = 8082U;
    cfg.if_name = idf_cpp::core::zstring_view{""};
    auto r3 = idf_cpp::http::HttpServer::create(cfg);
    if (r3.has_value()) {
        const idf_cpp::Status cleanup_stop = r3->stop();
        (void)cleanup_stop;
    }
    TEST_ASSERT_FALSE(r3.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, r3.error().code());

    // 4. Nonexistent interface "nonex" fails gracefully
    cfg.server_port = 8083U;
    cfg.if_name = idf_cpp::core::zstring_view{"nonex"};
    auto r4 = idf_cpp::http::HttpServer::create(cfg);
    if (r4.has_value()) {
        const idf_cpp::Status cleanup_stop = r4->stop();
        (void)cleanup_stop;
    }
    TEST_ASSERT_FALSE(r4.has_value());

    // 5. Two concurrent instances without interface binding
    idf_cpp::http::HttpServerConfig cfg1{};
    cfg1.server_port = 8084U;
    cfg1.ctrl_port = static_cast<uint16_t>(idf_cpp::http::kDefaultCtrlPort + 1U);

    idf_cpp::http::HttpServerConfig cfg2{};
    cfg2.server_port = 8085U;
    cfg2.ctrl_port = static_cast<uint16_t>(idf_cpp::http::kDefaultCtrlPort + 2U);

    auto s1 = idf_cpp::http::HttpServer::create(cfg1);
    auto s2 = idf_cpp::http::HttpServer::create(cfg2);
    const bool both_started = s1.has_value() && s2.has_value();
    const bool s1_stopped = !s1.has_value() || s1->stop().has_value();
    const bool s2_stopped = !s2.has_value() || s2->stop().has_value();

    TEST_ASSERT_TRUE(both_started);
    TEST_ASSERT_TRUE(s1_stopped);
    TEST_ASSERT_TRUE(s2_stopped);
}

// ===========================================================================
// TC-006: HttpRequest::set_hdr rejects CRLF in header field and value
// ===========================================================================
TEST_CASE("HttpRequest set_hdr rejects CRLF in header field and value",
          "[http][S0][QEMU][security][TC-006]") {
    httpd_req_t fake_req{};
    idf_cpp::http::HttpRequest req{fake_req};

    const idf_cpp::Status crlf_val = req.set_hdr("X-Field", "val\r\nX-Injected: pwned");
    TEST_ASSERT_FALSE(crlf_val.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, crlf_val.error().code());

    const idf_cpp::Status lf_val = req.set_hdr("X-Field", "val\nX-Injected: pwned");
    TEST_ASSERT_FALSE(lf_val.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, lf_val.error().code());

    const idf_cpp::Status crlf_field = req.set_hdr("X-Field\r\nX-Injected: pwned", "val");
    TEST_ASSERT_FALSE(crlf_field.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, crlf_field.error().code());
}

// ===========================================================================
// TC-007: HttpRequest::set_status & send_custom_err reject CRLF in status string
// ===========================================================================
TEST_CASE("HttpRequest set_status and send_custom_err reject CRLF in status string",
          "[http][S0][QEMU][security][TC-007]") {
    httpd_req_t fake_req{};
    idf_cpp::http::HttpRequest req{fake_req};

    const idf_cpp::Status crlf_status = req.set_status("200 OK\r\nX-Injected: pwned");
    TEST_ASSERT_FALSE(crlf_status.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, crlf_status.error().code());

    const idf_cpp::Status lf_status = req.set_status("200 OK\nX-Injected: pwned");
    TEST_ASSERT_FALSE(lf_status.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, lf_status.error().code());

    const idf_cpp::Status crlf_custom_err =
        req.send_custom_err("200 OK\r\nX-Injected: pwned", "Rejected");
    TEST_ASSERT_FALSE(crlf_custom_err.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, crlf_custom_err.error().code());

    const idf_cpp::Status lf_custom_err = req.send_custom_err("200 OK\nX-Injected: pwned", "Rejected");
    TEST_ASSERT_FALSE(lf_custom_err.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, lf_custom_err.error().code());
}

// ===========================================================================
// TC-008: HttpRequest::set_type rejects CRLF in content type
// ===========================================================================
TEST_CASE("HttpRequest set_type rejects CRLF in content type",
          "[http][S0][QEMU][security][TC-008]") {
    httpd_req_t fake_req{};
    idf_cpp::http::HttpRequest req{fake_req};

    const idf_cpp::Status crlf_type = req.set_type("text/html\r\nX-Injected: pwned");
    TEST_ASSERT_FALSE(crlf_type.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, crlf_type.error().code());

    const idf_cpp::Status lf_type = req.set_type("text/html\nX-Injected: pwned");
    TEST_ASSERT_FALSE(lf_type.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, lf_type.error().code());
}

// ===========================================================================
// TC-009: HttpServer::queue_work fast-fails on ctrl mbox saturation
// ===========================================================================
TEST_CASE("HttpServer queue_work fast-fails on ctrl mbox saturation with zero leaked callbacks",
          "[http][S0][QEMU][TC-009]") {
#if defined(CONFIG_HTTPD_QUEUE_WORK_BLOCKING) && (CONFIG_HTTPD_QUEUE_WORK_BLOCKING)
    static_assert(idf_cpp::http::kQueueWorkBlocking);
    TEST_IGNORE_MESSAGE(
        "CONFIG_HTTPD_QUEUE_WORK_BLOCKING=y; fast-fail non-blocking saturation test skipped");
#else
    static_assert(!idf_cpp::http::kQueueWorkBlocking);

    ensure_tcpip_initialized();

    auto srv_res = idf_cpp::http::HttpServer::create();
    TEST_ASSERT_TRUE(srv_res.has_value());
    idf_cpp::http::HttpServer server = std::move(*srv_res);

    SemaphoreHandle_t gate = xSemaphoreCreateBinary();
    if (gate == nullptr) {
        const idf_cpp::Status cleanup_stop = server.stop();
        (void)cleanup_stop;
        TEST_FAIL_MESSAGE("Failed to allocate binary semaphore");
    }

    std::atomic<int> live_callbacks{0};
    std::atomic<int> work_runs{0};

    // Park the httpd thread in a blocked work item so the ctrl mbox saturates.
    const idf_cpp::Status block_res = server.queue_work([gate]() noexcept {
        (void)xSemaphoreTake(gate, pdMS_TO_TICKS(2000));
    });
    vTaskDelay(pdMS_TO_TICKS(100));

    int ok_count = 0;
    int fail_count = 0;
    bool unexpected_err = false;
    esp_err_t bad_err = ESP_OK;

    if (block_res.has_value()) {
        constexpr int kFloodCount = (CONFIG_LWIP_UDP_RECVMBOX_SIZE * 2) + 4;
        for (int i = 0; i < kFloodCount; ++i) {
            const idf_cpp::Status err = server.queue_work(CallbackTracker{live_callbacks, work_runs});
            if (err.has_value()) {
                ++ok_count;
            } else {
                if (err.error().code() != ESP_FAIL) {
                    unexpected_err = true;
                    bad_err = err.error().code();
                }
                ++fail_count;
            }
        }
    }

    // Always unblock, drain, delete semaphore, and stop server BEFORE Unity assertions.
    (void)xSemaphoreGive(gate);
    vTaskDelay(pdMS_TO_TICKS(300));
    vSemaphoreDelete(gate);
    gate = nullptr;

    const idf_cpp::Status stop_res = server.stop();

    TEST_ASSERT_TRUE(block_res.has_value());
    TEST_ASSERT_FALSE_MESSAGE(unexpected_err,
                              bad_err != ESP_OK ? "Non-ESP_FAIL error during mbox saturation" : "");
    TEST_ASSERT_GREATER_THAN(0, ok_count);
    TEST_ASSERT_LESS_OR_EQUAL(CONFIG_LWIP_UDP_RECVMBOX_SIZE, ok_count);
    TEST_ASSERT_GREATER_THAN(0, fail_count);
    TEST_ASSERT_EQUAL_INT(ok_count, work_runs.load(std::memory_order_relaxed));
    TEST_ASSERT_EQUAL_INT(0, live_callbacks.load(std::memory_order_relaxed));
    TEST_ASSERT_TRUE(stop_res.has_value());
#endif
}

// ===========================================================================
// TC-010: WS recv failure marks close without dispatching handler + C++26 WS parity
// ===========================================================================
TEST_CASE("WebSocket recv failure boundary and WsFrameInfo 2-arg recv_ws_frame parity",
          "[http][S0][QEMU][websocket][TC-010]") {
#if defined(CONFIG_HTTPD_WS_SUPPORT) && (CONFIG_HTTPD_WS_SUPPORT)
    // 1. Public C++26 WebSocket contract checks (WsFrameInfo, 2-arg recv_ws_frame, WS server APIs)
    constexpr idf_cpp::http::WsFrameInfo kDefaultFrame{};
    static_assert(kDefaultFrame.type == idf_cpp::http::WsFrameType::Text);
    static_assert(kDefaultFrame.final);
    static_assert(kDefaultFrame.len == 0U);
    static_assert(kDefaultFrame.left_len == 0U);

    idf_cpp::http::HttpRequest invalid_req{};
    std::array<std::byte, 16U> ws_buf{};
    const auto peek_res = invalid_req.peek_ws_frame();
    TEST_ASSERT_FALSE(peek_res.has_value());

    const auto recv1_res = invalid_req.recv_ws_frame(ws_buf);
    TEST_ASSERT_FALSE(recv1_res.has_value());

    const idf_cpp::http::WsFrameInfo oversized_info{
        .type = idf_cpp::http::WsFrameType::Binary,
        .final = true,
        .len = 64U,
        .left_len = 0U,
    };
    const auto recv2_res = invalid_req.recv_ws_frame(oversized_info, ws_buf);
    TEST_ASSERT_FALSE(recv2_res.has_value());

    const auto send_res = invalid_req.send_ws_frame(idf_cpp::http::WsFrameType::Close, {});
    TEST_ASSERT_FALSE(send_res.has_value());

    ensure_tcpip_initialized();
    auto srv_res = idf_cpp::http::HttpServer::create();
    TEST_ASSERT_TRUE(srv_res.has_value());
    idf_cpp::http::HttpServer server = std::move(*srv_res);

    const idf_cpp::http::WsClientInfo missing_client = server.ws_client_info(-1);
    const idf_cpp::Status async_send_err =
        server.ws_send_frame_async(-1, idf_cpp::http::WsFrameType::Close, {});
    const idf_cpp::Status stop_res = server.stop();

    TEST_ASSERT_EQUAL_INT(static_cast<int>(idf_cpp::http::WsClientInfo::Invalid),
                          static_cast<int>(missing_client));
    TEST_ASSERT_FALSE(async_send_err.has_value());
    TEST_ASSERT_TRUE(stop_res.has_value());

    // 2. White-box internal esp_httpd_priv.h check (only compiled when private header is exposed)
#if __has_include("esp_httpd_priv.h")
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    struct httpd_data hd {};
    struct sock_db session {};

    hd.config = config;
    hd.hd_req_aux.resp_hdrs = static_cast<struct httpd_req_aux::resp_hdr *>(
        std::calloc(config.max_resp_headers, sizeof(*hd.hd_req_aux.resp_hdrs)));
    TEST_ASSERT_NOT_NULL(hd.hd_req_aux.resp_hdrs);

    session.fd = 123;
    session.handle = static_cast<httpd_handle_t>(&hd);
    session.recv_fn = ws_recv_fail_override;
    session.ws_handshake_done = true;
    session.ws_handler = ws_counting_handler;
    session.ws_control_frames = false;
    session.ws_close = false;

    g_ws_recv_fail_handler_calls = 0;

    const esp_err_t ret = httpd_req_new(&hd, &session);
    std::free(hd.hd_req_aux.resp_hdrs);
    hd.hd_req_aux.resp_hdrs = nullptr;

    TEST_ASSERT_EQUAL_HEX32(ESP_OK, ret);
    TEST_ASSERT_EQUAL_INT(0, g_ws_recv_fail_handler_calls);
    TEST_ASSERT_TRUE(session.ws_close);
    TEST_ASSERT_EQUAL_INT(HTTPD_WS_TYPE_CLOSE, static_cast<int>(hd.hd_req_aux.ws_type));
#else
    idf_cpp::log::info(kTag,
                   "White-box esp_httpd_priv.h check omitted (private ESP-IDF header boundary)");
#endif
#else
    TEST_IGNORE_MESSAGE(
        "CONFIG_HTTPD_WS_SUPPORT=n (default sdkconfig); WebSocket runtime test skipped");
#endif
}

// ===========================================================================
// C++-01: HttpServerView External-Handle Borrowing & UriRegistration RAII Smoke Test
// ===========================================================================
TEST_CASE("HttpServerView external handle borrowing and UriRegistration RAII guard",
          "[http][S0][QEMU][view][raii]") {
    ensure_tcpip_initialized();

    std::atomic<int> live_handlers{0};
    std::atomic<int> handler_calls{0};

    // Part A: Borrowing an active HttpServer via server.view() + scoped & released UriRegistration
    {
        auto srv_res = idf_cpp::http::HttpServer::create();
        TEST_ASSERT_TRUE(srv_res.has_value());
        idf_cpp::http::HttpServer server = std::move(*srv_res);

        const idf_cpp::http::HttpServerView view = server.view();
        const idf_cpp::http::HttpServerView view_copy = view;
        TEST_ASSERT_TRUE(view.is_valid());
        TEST_ASSERT_TRUE(static_cast<bool>(view));
        TEST_ASSERT_TRUE(view == view_copy);
        TEST_ASSERT_EQUAL_PTR(server.native_handle(), view.native_handle());

        idf_cpp::http::UriConfig scoped_cfg{};
        scoped_cfg.uri = "/borrowed_scoped";
        scoped_cfg.method = idf_cpp::http::HttpMethod::Get;

        {
            auto reg_res = view.register_uri_scoped(
                scoped_cfg, CallbackTracker{live_handlers, handler_calls});
            TEST_ASSERT_TRUE(reg_res.has_value());
            TEST_ASSERT_TRUE(reg_res->is_valid());
            TEST_ASSERT_EQUAL_INT(1, live_handlers.load(std::memory_order_relaxed));
        }
        // UriRegistration destructor must unregister & destroy the tracked UriHandler
        TEST_ASSERT_EQUAL_INT(0, live_handlers.load(std::memory_order_relaxed));

        // Re-registering the same URI proves clean unregistration by ~UriRegistration()
        auto reg_release_res =
            view.register_uri_scoped(scoped_cfg, CallbackTracker{live_handlers, handler_calls});
        TEST_ASSERT_TRUE(reg_release_res.has_value());
        TEST_ASSERT_EQUAL_INT(1, live_handlers.load(std::memory_order_relaxed));
        reg_release_res->release();
        TEST_ASSERT_FALSE(reg_release_res->is_valid());
        TEST_ASSERT_EQUAL_INT(1, live_handlers.load(std::memory_order_relaxed));

        // Register error handler through borrowed view as well
        const idf_cpp::Status err_reg = view.register_err_handler(
            idf_cpp::http::HttpErrorCode::NotFound, CallbackTracker{live_handlers, handler_calls});
        TEST_ASSERT_TRUE(err_reg.has_value());
        TEST_ASSERT_EQUAL_INT(2, live_handlers.load(std::memory_order_relaxed));

        // HttpServer::stop() must clean up released URI & error handler contexts
        TEST_ASSERT_TRUE(server.stop().has_value());
        TEST_ASSERT_EQUAL_INT(0, live_handlers.load(std::memory_order_relaxed));
    }

    // Part B: Borrowing an externally C-owned httpd_handle_t via HttpServer::release()
    {
        idf_cpp::http::HttpServerConfig cfg{};
        cfg.server_port = 8086U;
        cfg.ctrl_port = static_cast<uint16_t>(idf_cpp::http::kDefaultCtrlPort + 3U);

        auto srv_res = idf_cpp::http::HttpServer::create(cfg);
        TEST_ASSERT_TRUE(srv_res.has_value());
        const httpd_handle_t raw_handle = srv_res->release();
        TEST_ASSERT_NOT_NULL(raw_handle);
        TEST_ASSERT_FALSE(srv_res->is_valid());

        const idf_cpp::http::HttpServerView ext_view{raw_handle};
        TEST_ASSERT_TRUE(ext_view.is_valid());

        idf_cpp::http::UriConfig ext_cfg{};
        ext_cfg.uri = "/ext_c_owned";
        ext_cfg.method = idf_cpp::http::HttpMethod::Post;

        {
            auto ext_reg = ext_view.register_uri_scoped(
                ext_cfg, CallbackTracker{live_handlers, handler_calls});
            TEST_ASSERT_TRUE(ext_reg.has_value());
            TEST_ASSERT_EQUAL_INT(1, live_handlers.load(std::memory_order_relaxed));
            TEST_ASSERT_TRUE(ext_reg->unregister().has_value());
            TEST_ASSERT_FALSE(ext_reg->is_valid());
            TEST_ASSERT_EQUAL_INT(0, live_handlers.load(std::memory_order_relaxed));
        }

        TEST_ASSERT_EQUAL_HEX32(ESP_OK, httpd_stop(raw_handle));
    }

    TEST_ASSERT_EQUAL_INT(0, live_handlers.load(std::memory_order_relaxed));
    TEST_ASSERT_EQUAL_INT(0, handler_calls.load(std::memory_order_relaxed));
}
