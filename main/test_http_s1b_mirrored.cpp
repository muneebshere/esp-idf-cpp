// Leg 3 Independent Blind Test Mirror (ADR-007) — Stage 1B HTTP Client, TCP Transport & HTTPS Server (`idf_cpp_http`)
//
// Mirrored Coverage Mapping (13 / 13 active S0 `esp_http_client` TC-001..TC-013 +
// 10 / 10 `tcp_transport` Unity Fixture UT-001..UT-010 + `HttpsServer` & C++26 CPP-01..CPP-06):
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | ID     | Original ESP-IDF v6.1 Source             | Mirrored C++26 TEST_CASE / Static Proof                             | Tags                                          |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | TC-001 | test_http_client.c:21                    | HttpClient::create rejects empty config, accepts URL & host+path    | [http_s1b][S0][QEMU][TC-001]                  |
// | TC-002 | test_http_client.c:47                    | HttpClient get_username() / get_password() after create()           | [http_s1b][S0][QEMU][TC-002]                  |
// | TC-003 | test_http_client.c:76                    | Relative set_url("/something-else/") preserves username             | [http_s1b][S0][QEMU][TC-003]                  |
// | TC-004 | test_http_client.c:104                   | Absolute set_url() + explicit set_username()/set_password()         | [http_s1b][S0][QEMU][TC-004]                  |
// | TC-005 | test_http_client.c:141                   | Malformed URL "//httpbin.org/post" rejected by HttpClient::create() | [http_s1b][S0][QEMU][TC-005]                  |
// | TC-006 | test_http_client.c:154                   | get_url() roundtrips explicit :8080 port URL                        | [http_s1b][S0][QEMU][TC-006]                  |
// | TC-007 | test_http_client.c:171                   | set_header(..., std::nullopt) and delete_header() succeed           | [http_s1b][S0][QEMU][TC-007]                  |
// | TC-008 | test_http_client.c:201                   | close() + RAII cleanup dispatches <= 1 Disconnected event           | [http_s1b][S0][QEMU][TC-008]                  |
// | TC-009 | test_http_client.c:244                   | request_send(0) returns errc::http_header_too_long (1st huge hdr)   | [http_s1b][S0][QEMU][TC-009]                  |
// | TC-010 | test_http_client.c:279                   | request_send(0) returns errc::http_header_too_long (mid-list stub)  | [http_s1b][S0][QEMU][TC-010]                  |
// | TC-011 | test_http_header.c:17                    | Private http_header.h accounting + empty/missing header behavior    | [http_s1b][S0][QEMU][TC-011]                  |
// | TC-012 | test_http_header.c:33                    | Private http_header.h accounting + multi-header set/get/delete      | [http_s1b][S0][QEMU][TC-012]                  |
// | TC-013 | test_http_header.c:52                    | Private http_header.h accounting + delete_all_headers/re-add        | [http_s1b][S0][QEMU][TC-013]                  |
// | UT-001 | test_transport_basic.c:30                | TransportList + TransportTcp::create() RAII destroy (zero leaks)    | [http_s1b][S0][QEMU][UT-001]                  |
// | UT-002 | test_transport_basic.c:38                | Standalone TransportSsl::create() RAII destroy (zero leaks)         | [http_s1b][S0][QEMU][UT-002]                  |
// | UT-003 | test_transport_basic.c:44                | Standalone TransportWs(parent) + TransportTcp destroy order         | [http_s1b][S0][QEMU][UT-003]                  |
// | UT-004 | test_transport_basic.c:52                | Multi-scheme TransportList (tcp, ssl, ws, wss) RAII destroy         | [http_s1b][S0][QEMU][UT-004]                  |
// | UT-005 | test_transport_connect.c:59              | TransportTcp loopback connect timeout on full backlog (~200 ms)     | [http_s1b][S0][QEMU][UT-005]                  |
// | UT-006 | test_transport_connect.c:71              | TransportSsl loopback connect timeout on full backlog (~200 ms)     | [http_s1b][S0][QEMU][UT-006]                  |
// | UT-007 | test_transport_connect.c:86              | TransportTcp keep-alive + "lo0" sockopts (sync & async connect)     | [http_s1b][S0][QEMU][UT-007]                  |
// | UT-008 | test_transport_connect.c:115             | TransportSsl keep-alive + "lo0" sockopts (async connect)            | [http_s1b][S0][QEMU][UT-008]                  |
// | UT-009 | test_transport_connect.c:146             | TransportWs keep-alive + "lo0" sockopts (sync connect)              | [http_s1b][S0][QEMU][UT-009]                  |
// | UT-010 | test_transport_connect.c:178             | Standalone TransportSsl keep-alive + "lo0" sockopts (no list)       | [http_s1b][S0][QEMU][UT-010]                  |
// | CPP-01 | ADR-003 / Stage 1B RAII & type safety    | Move-only, zstring_view, exact-signature & enum static_asserts      | [http_s1b][S0][QEMU][raii][CPP-01]            |
// | CPP-02 | https_server.hpp + client.hpp            | HttpsServer(Insecure) + HttpClient 127.0.0.1 GET roundtrip          | [http_s1b][S0][QEMU][https_server][CPP-02]    |
// | CPP-03 | https_server.hpp + client.hpp (TLS)      | HttpsServer(Ssl) + HttpClient 127.0.0.1 HTTPS GET + cfg validation  | [http_s1b][S0][QEMU][https_server][CPP-03]    |
// | CPP-04 | transport.hpp AUD-HTTP1B-001             | TransportWs::create() default config + set_path("") invalid_arg     | [http_s1b][S0][QEMU][ws][CPP-04]              |
// | CPP-05 | client.hpp HttpClientView                | HttpClientView::last_tls_error() pre-connect invalid_state + view   | [http_s1b][S0][QEMU][view][CPP-05]            |
// | CPP-06 | transport.hpp into_handle & error map    | into_handle() moves, TransportList::clean/get, SocksProxy, err map  | [http_s1b][S0][QEMU][transport][CPP-06]       |
// | CPP-07 | https_server.hpp HttpsSessionView & pool | Invalid view, Insecure fail-closed, >8 slot pool reclamation        | [http_s1b][S0][QEMU][https_server][CPP-07]    |
// | CPP-08 | https_server.hpp user_cb mTLS lifecycle  | mTLS Create/Close/Error, DER & SHA-256 match, stop() active Close   | [http_s1b][S0][QEMU][https_server][CPP-08]    |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
#include <ctime>
#include <sys/time.h>
#endif

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_netif.h"
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/http/http.hpp"
#include "idf_cpp/sec/crypto_ops.hpp"
#include "idf_cpp/tls/tls.hpp"
#include "lwip/sockets.h"
#include "sdkconfig.h"
#include "unity.h"

// Prevent lwIP compatibility macros from colliding with C++ member names (.connect, .read, .write, .close).
#ifdef accept
#undef accept
#endif
#ifdef bind
#undef bind
#endif
#ifdef shutdown
#undef shutdown
#endif
#ifdef getpeername
#undef getpeername
#endif
#ifdef getsockname
#undef getsockname
#endif
#ifdef setsockopt
#undef setsockopt
#endif
#ifdef getsockopt
#undef getsockopt
#endif
#ifdef closesocket
#undef closesocket
#endif
#ifdef connect
#undef connect
#endif
#ifdef listen
#undef listen
#endif
#ifdef recv
#undef recv
#endif
#ifdef recvmsg
#undef recvmsg
#endif
#ifdef recvfrom
#undef recvfrom
#endif
#ifdef send
#undef send
#endif
#ifdef sendmsg
#undef sendmsg
#endif
#ifdef sendto
#undef sendto
#endif
#ifdef socket
#undef socket
#endif
#ifdef select
#undef select
#endif
#ifdef poll
#undef poll
#endif
#ifdef ioctlsocket
#undef ioctlsocket
#endif
#ifdef inet_ntop
#undef inet_ntop
#endif
#ifdef inet_pton
#undef inet_pton
#endif
#ifdef read
#undef read
#endif
#ifdef readv
#undef readv
#endif
#ifdef write
#undef write
#endif
#ifdef writev
#undef writev
#endif
#ifdef close
#undef close
#endif
#ifdef fcntl
#undef fcntl
#endif
#ifdef ioctl
#undef ioctl
#endif

#if defined(CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER) && \
    (CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER) && \
    defined(CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT) && \
    (CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT) && __has_include("esp_transport.h")
#include "esp_transport.h"
#define IDF_CPP_TEST_HAS_CUSTOM_TRANSPORT_STUB 1
#else
#define IDF_CPP_TEST_HAS_CUSTOM_TRANSPORT_STUB 0
#endif

struct esp_http_client;
struct esp_transport_item_t;
struct esp_transport_list_t;

namespace {

constexpr idf_cpp::core::zstring_view kTag{"test_http_s1b"};
constexpr std::uint32_t kWorkerStackBytes = 8192U;

// ---------------------------------------------------------------------------
// CPP-01: Compile-Time Move-Only, Positive Signature & Negative Proofs
// ---------------------------------------------------------------------------

template <typename T>
consteval bool is_move_only_raii_handle() noexcept {
    return !std::is_copy_constructible_v<T> && !std::is_copy_assignable_v<T> &&
           std::is_move_constructible_v<T> && std::is_move_assignable_v<T> &&
           std::is_nothrow_destructible_v<T> && !std::is_constructible_v<T, std::nullptr_t>;
}

static_assert(is_move_only_raii_handle<idf_cpp::http::HttpClient>(),
              "HttpClient must be move-only and reject nullptr construction");
static_assert(is_move_only_raii_handle<idf_cpp::http::HttpsServer>(),
              "HttpsServer must be move-only and reject nullptr construction");
static_assert(is_move_only_raii_handle<idf_cpp::http::TransportList>(),
              "TransportList must be move-only and reject nullptr construction");
static_assert(is_move_only_raii_handle<idf_cpp::http::TransportHandle>(),
              "TransportHandle must be move-only and reject nullptr construction");
static_assert(is_move_only_raii_handle<idf_cpp::http::TransportTcp>(),
              "TransportTcp must be move-only and reject nullptr construction");
static_assert(is_move_only_raii_handle<idf_cpp::http::TransportSsl>(),
              "TransportSsl must be move-only and reject nullptr construction");
static_assert(is_move_only_raii_handle<idf_cpp::http::TransportWs>(),
              "TransportWs must be move-only and reject nullptr construction");
static_assert(is_move_only_raii_handle<idf_cpp::http::TransportSocksProxy>(),
              "TransportSocksProxy must be move-only and reject nullptr construction");

// Non-owning views remain copyable
static_assert(std::is_copy_constructible_v<idf_cpp::http::HttpClientView> &&
                  std::is_copy_assignable_v<idf_cpp::http::HttpClientView>,
              "HttpClientView must be copyable");
static_assert(std::is_copy_constructible_v<idf_cpp::http::TransportView> &&
                  std::is_copy_assignable_v<idf_cpp::http::TransportView>,
              "TransportView must be copyable");

// Paired positive exact-signature static_asserts for factories & core APIs
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpClient::create),
                             idf_cpp::Result<idf_cpp::http::HttpClient> (*)(idf_cpp::http::HttpClientConfig) noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpClient::perform),
                             idf_cpp::Status (idf_cpp::http::HttpClient::*)() noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpClient::request_send),
                             idf_cpp::Status (idf_cpp::http::HttpClient::*)(int) noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpClient::view),
                             idf_cpp::http::HttpClientView (idf_cpp::http::HttpClient::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpClientView::last_tls_error),
                             idf_cpp::Result<idf_cpp::tls::TlsLastError> (
                                 idf_cpp::http::HttpClientView::*)() const noexcept>);

static_assert(std::is_same_v<
              decltype(static_cast<idf_cpp::Result<idf_cpp::http::HttpsServer> (*)(
                           const idf_cpp::http::HttpsServerConfig &) noexcept>(
                  &idf_cpp::http::HttpsServer::create)),
              idf_cpp::Result<idf_cpp::http::HttpsServer> (*)(
                  const idf_cpp::http::HttpsServerConfig &) noexcept>);
static_assert(std::is_same_v<
              decltype(static_cast<idf_cpp::Result<idf_cpp::http::HttpsServer> (*)(
                           const idf_cpp::http::HttpsServerConfig &,
                           idf_cpp::http::HttpsSessionCallback) noexcept>(
                  &idf_cpp::http::HttpsServer::create)),
              idf_cpp::Result<idf_cpp::http::HttpsServer> (*)(
                  const idf_cpp::http::HttpsServerConfig &,
                  idf_cpp::http::HttpsSessionCallback) noexcept>);
static_assert(std::is_copy_constructible_v<idf_cpp::http::HttpsServerConfig>,
              "HttpsServerConfig must remain copyable for v0.3.2 backwards compatibility");
static_assert(std::is_copy_constructible_v<idf_cpp::http::HttpsSessionView> &&
                  std::is_copy_assignable_v<idf_cpp::http::HttpsSessionView>,
              "HttpsSessionView must be copyable");
static_assert(!std::is_constructible_v<idf_cpp::http::HttpsSessionView, void *>,
              "HttpsSessionView must not be forgeable from raw void*");
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsSessionView::event),
                             idf_cpp::http::HttpsSessionEvent (
                                 idf_cpp::http::HttpsSessionView::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsSessionView::sock_fd),
                             idf_cpp::Result<int> (
                                 idf_cpp::http::HttpsSessionView::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsSessionView::peer_cert_der),
                             std::optional<std::span<const std::byte>> (
                                 idf_cpp::http::HttpsSessionView::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsSessionView::peer_cert_sha256),
                             idf_cpp::Result<std::array<std::byte, 32U>> (
                                 idf_cpp::http::HttpsSessionView::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsSessionView::ciphersuite),
                             std::optional<idf_cpp::core::zstring_view> (
                                 idf_cpp::http::HttpsSessionView::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsSessionView::native_tls_handle),
                             void *(idf_cpp::http::HttpsSessionView::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsSessionView::ssl_userdata),
                             void *(idf_cpp::http::HttpsSessionView::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsServer::view),
                             idf_cpp::http::HttpServerView (idf_cpp::http::HttpsServer::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::HttpsServer::stop),
                             idf_cpp::Status (idf_cpp::http::HttpsServer::*)() noexcept>);

static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportList::create),
                             idf_cpp::Result<idf_cpp::http::TransportList> (*)() noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportList::get),
                             idf_cpp::http::TransportView (idf_cpp::http::TransportList::*)(
                                 idf_cpp::core::zstring_view) const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportList::clean),
                             idf_cpp::Status (idf_cpp::http::TransportList::*)() noexcept>);

static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportHandle::view),
                             idf_cpp::http::TransportView (idf_cpp::http::TransportHandle::*)() const noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportTcp::create),
                             idf_cpp::Result<idf_cpp::http::TransportTcp> (*)() noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportTcp::into_handle),
                             idf_cpp::http::TransportHandle (idf_cpp::http::TransportTcp::*)() && noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportTcp::set_keep_alive),
                             idf_cpp::Status (idf_cpp::http::TransportTcp::*)(
                                 const idf_cpp::http::TransportKeepAliveConfig &) noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportTcp::set_interface_name),
                             idf_cpp::Status (idf_cpp::http::TransportTcp::*)(
                                 idf_cpp::core::zstring_view) noexcept>);

static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportSsl::create),
                             idf_cpp::Result<idf_cpp::http::TransportSsl> (*)() noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportSsl::into_handle),
                             idf_cpp::http::TransportHandle (idf_cpp::http::TransportSsl::*)() && noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportSsl::set_keep_alive),
                             idf_cpp::Status (idf_cpp::http::TransportSsl::*)(
                                 const idf_cpp::http::TransportKeepAliveConfig &) noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportSsl::set_interface_name),
                             idf_cpp::Status (idf_cpp::http::TransportSsl::*)(
                                 idf_cpp::core::zstring_view) noexcept>);

static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportWs::create),
                             idf_cpp::Result<idf_cpp::http::TransportWs> (*)(
                                 idf_cpp::http::TransportView, idf_cpp::http::TransportWsConfig) noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportWs::into_handle),
                             idf_cpp::http::TransportHandle (idf_cpp::http::TransportWs::*)() && noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportWs::set_path),
                             idf_cpp::Status (idf_cpp::http::TransportWs::*)(
                                 idf_cpp::core::zstring_view) noexcept>);

static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportSocksProxy::create),
                             idf_cpp::Result<idf_cpp::http::TransportSocksProxy> (*)(
                                 idf_cpp::http::TransportView,
                                 const idf_cpp::http::SocksProxyConfig &) noexcept>);
static_assert(std::is_same_v<decltype(&idf_cpp::http::TransportSocksProxy::into_handle),
                             idf_cpp::http::TransportHandle (
                                 idf_cpp::http::TransportSocksProxy::*)() && noexcept>);

static_assert(std::is_same_v<decltype(&idf_cpp::http::translate_transport_error),
                             idf_cpp::Error (*)(idf_cpp::http::TcpTransportError) noexcept>);

// Negative compile-time proofs paired with positive accepts
static_assert(!std::is_constructible_v<idf_cpp::http::HttpClient, ::esp_http_client *>,
              "HttpClient must not wrap raw C esp_http_client* without create()");
static_assert(!std::is_constructible_v<idf_cpp::http::TransportHandle, ::esp_transport_item_t *>,
              "TransportHandle must not wrap raw C transport handle publicly");

template <typename ClientT, typename StrT>
concept CanHttpSetUrl = requires(ClientT &c, StrT s) { c.set_url(s); };
template <typename ClientT, typename StrT>
concept CanHttpSetHeaderKey =
    requires(ClientT &c, StrT k, idf_cpp::core::zstring_view v) { c.set_header(k, v); };
template <typename ClientT, typename StrT>
concept CanHttpSetHeaderVal =
    requires(ClientT &c, idf_cpp::core::zstring_view k, StrT v) { c.set_header(k, v); };
template <typename ClientT, typename StrT>
concept CanHttpDeleteHeader = requires(ClientT &c, StrT k) { c.delete_header(k); };
template <typename ClientT, typename StrT>
concept CanHttpGetHeader = requires(const ClientT &c, StrT k) { c.get_header(k); };
template <typename ClientT>
concept CanHttpWriteNullLen = requires(ClientT &c) { c.write(nullptr, std::size_t{16U}); };
template <typename ClientT>
concept CanHttpReadNullLen = requires(ClientT &c) { c.read(nullptr, std::size_t{16U}); };
template <typename ClientT>
concept CanHttpSpanIo =
    requires(ClientT &c, std::span<std::byte> rw, std::span<const std::byte> ro) {
        c.write(ro);
        c.read(rw);
    };

static_assert(!CanHttpSetUrl<idf_cpp::http::HttpClient, std::string_view>);
static_assert(CanHttpSetUrl<idf_cpp::http::HttpClient, idf_cpp::core::zstring_view>);
static_assert(!CanHttpSetHeaderKey<idf_cpp::http::HttpClient, std::string_view>);
static_assert(!CanHttpSetHeaderVal<idf_cpp::http::HttpClient, std::string_view>);
static_assert(CanHttpSetHeaderVal<idf_cpp::http::HttpClient, idf_cpp::core::zstring_view>);
static_assert(CanHttpSetHeaderVal<idf_cpp::http::HttpClient, std::optional<idf_cpp::core::zstring_view>>);
static_assert(!CanHttpDeleteHeader<idf_cpp::http::HttpClient, std::string_view>);
static_assert(!CanHttpGetHeader<idf_cpp::http::HttpClient, std::string_view>);
static_assert(!CanHttpWriteNullLen<idf_cpp::http::HttpClient>);
static_assert(!CanHttpReadNullLen<idf_cpp::http::HttpClient>);
static_assert(CanHttpSpanIo<idf_cpp::http::HttpClient>);

template <typename TransportT, typename StrT>
concept CanSetIfName = requires(TransportT &t, StrT s) { t.set_interface_name(s); };
template <typename WsT, typename StrT>
concept CanWsSetPath = requires(WsT &ws, StrT s) { ws.set_path(s); };
template <typename ListT, typename StrT>
concept CanListAdd = requires(ListT &l, StrT s, idf_cpp::http::TransportTcp tcp) {
    l.add(s, std::move(tcp));
};
template <typename ListT, typename StrT>
concept CanListGet = requires(const ListT &l, StrT s) { l.get(s); };
template <typename ViewT, typename StrT>
concept CanViewConnect = requires(ViewT tv, StrT s) { tv.connect(s, uint16_t{80U}); };
template <typename ViewT>
concept CanViewReadNullLen = requires(ViewT tv) { tv.read(nullptr, std::size_t{16U}); };
template <typename ViewT>
concept CanViewWriteNullLen = requires(ViewT tv) { tv.write(nullptr, std::size_t{16U}); };
template <typename ViewT>
concept CanViewSpanIo =
    requires(ViewT tv, idf_cpp::core::zstring_view zv, std::span<std::byte> rw,
             std::span<const std::byte> ro) {
        tv.connect(zv, uint16_t{80U});
        tv.read(rw);
        tv.write(ro);
    };

static_assert(!CanSetIfName<idf_cpp::http::TransportTcp, std::string_view>);
static_assert(CanSetIfName<idf_cpp::http::TransportTcp, idf_cpp::core::zstring_view>);
static_assert(!CanSetIfName<idf_cpp::http::TransportSsl, std::string_view>);
static_assert(CanSetIfName<idf_cpp::http::TransportSsl, idf_cpp::core::zstring_view>);
static_assert(!CanWsSetPath<idf_cpp::http::TransportWs, std::string_view>);
static_assert(CanWsSetPath<idf_cpp::http::TransportWs, idf_cpp::core::zstring_view>);
static_assert(!CanListAdd<idf_cpp::http::TransportList, std::string_view>);
static_assert(CanListAdd<idf_cpp::http::TransportList, idf_cpp::core::zstring_view>);
static_assert(!CanListGet<idf_cpp::http::TransportList, std::string_view>);
static_assert(CanListGet<idf_cpp::http::TransportList, idf_cpp::core::zstring_view>);
static_assert(!CanViewConnect<idf_cpp::http::TransportView, std::string_view>);
static_assert(!CanViewReadNullLen<idf_cpp::http::TransportView>);
static_assert(!CanViewWriteNullLen<idf_cpp::http::TransportView>);
static_assert(CanViewSpanIo<idf_cpp::http::TransportView>);

// Strong enum isolation: no implicit int conversions
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpAuthType>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpTransportType>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpClientEventId>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpClientState>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpsTransportMode>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpsSessionEvent>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::HttpsServerEventId>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::TcpTransportError>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::TransportAsyncConnectStatus>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::WsTransportOpcode>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::SocksVersion>);
static_assert(!std::is_convertible_v<int, idf_cpp::http::SocksProxyError>);

// Opcode bitwise OR returns typed WsTransportOpcode
static_assert(
    std::is_same_v<decltype(idf_cpp::http::WsTransportOpcode::Fin | idf_cpp::http::WsTransportOpcode::Text),
                   idf_cpp::http::WsTransportOpcode>);

// ---------------------------------------------------------------------------
// Test Certificates (Self-Signed RSA-2048, Valid 2021-2031)
// ---------------------------------------------------------------------------

constexpr char kTestCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICrDCCAZQCCQD88gCs5AFs/jANBgkqhkiG9w0BAQsFADAYMRYwFAYDVQQDDA1F\n"
    "U1AtVExTIFRlc3RzMB4XDTIxMDEwNzAxMTc1OVoXDTMxMDEwNTAxMTc1OVowGDEW\n"
    "MBQGA1UEAwwNRVNQLVRMUyBUZXN0czCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC\n"
    "AQoCggEBAMn4KrV9M40PcxDNdmwfFMXI5cydrV3nm1o1QzcDDuYn1YfxoCCcaIc0\n"
    "JgHox948u94z32vnJU5qXVgEvwkD3nWGzWqjkwB1NlnIuF10XQFLa8cIas7Db/hd\n"
    "KygbIbYwhtwQAQFEt0/MiUbA+m+rjzvffV9pDcPRlCOE6pC+X3iC7Ft3aevkEBtR\n"
    "EPPN0sxGx0iFRIsglpDcEKUONYjF46q90LDmjA4EbqvK7XBuXjZ1QRGcQ871/8Ht\n"
    "LzHjZKc5IcIxBVoVNJo0sgHHBOaG7J8x2eAJX8DfK6GseGZDbuptiJyZoj4nmOXx\n"
    "iToEPG08DPlMHy90TDHXZbVeXNHzFV8CAwEAATANBgkqhkiG9w0BAQsFAAOCAQEA\n"
    "n3oD/VONY9WIf0jvlAn62+VheABHFQqMrH02ucDxj0lRlgS4Z6+gRN2ITkzs8eNN\n"
    "UglqVZCjU1mstL10tD8mwH8ShelxTWzHavc+GmAiEQx9C9zpMa7Oa+t6xFZCF6mi\n"
    "c9h+3oNeql7zugcHjFXnlPd+oFhDTzH8R4Y+drZyR5LZsT5SNeEvLs7DEBMHNdKC\n"
    "GOuWb7JNNhZKvNTymfCtM98s+7cbukwPogfWbaI+CjT49v4NOQlHNSN2Ldxpg9eh\n"
    "fDgV8LqpUghnYjpe5lHgEqSZxV57z+amv5DRJNsH5+hB4k6HnRjfjQZqHUPlQ7Bk\n"
    "pC4dhDzYsU8L1MN9e2i5Ig==\n"
    "-----END CERTIFICATE-----\n";

constexpr char kTestKeyPem[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDJ+Cq1fTOND3MQ\n"
    "zXZsHxTFyOXMna1d55taNUM3Aw7mJ9WH8aAgnGiHNCYB6MfePLveM99r5yVOal1Y\n"
    "BL8JA951hs1qo5MAdTZZyLhddF0BS2vHCGrOw2/4XSsoGyG2MIbcEAEBRLdPzIlG\n"
    "wPpvq487331faQ3D0ZQjhOqQvl94guxbd2nr5BAbURDzzdLMRsdIhUSLIJaQ3BCl\n"
    "DjWIxeOqvdCw5owOBG6ryu1wbl42dUERnEPO9f/B7S8x42SnOSHCMQVaFTSaNLIB\n"
    "xwTmhuyfMdngCV/A3yuhrHhmQ27qbYicmaI+J5jl8Yk6BDxtPAz5TB8vdEwx12W1\n"
    "XlzR8xVfAgMBAAECggEAMPHNF9JRjduynN3N1wHpPM0ks2N6wgkAounJcilxkOES\n"
    "ZDFwBrcgtbMzir7owLijJoQXnsSTS9+G42+zA/JGFOEoIrGlTDUbiMKVu0AZ0dh/\n"
    "M+qcR6MhHWUmsj9w+f/kjqvqMm5+pf4BPn5BspI20eGlNlv1FAFUDw+E8LLR3Bgf\n"
    "6Wl1BfuKHvdIRUd8nnJlDd0eeFap7yI/b2RDdvkOl4ounlKQhwpyJue2fbYJ2Z2v\n"
    "pCIc1Nt3lZv4KE14nBRNH95nfakA+BmIos/pN78QRtSkSQN/9drDik46+t5Bz1Lm\n"
    "kjFaujF73szV9mOx2O1JekziyfSJkVOJGqFSrzeIUQKBgQDvNpade0PlV+4Mh+Ra\n"
    "p66OhsZGisl92GZZztK660pixzXoC6cAllxutBHSmu6GM9ISa5GoXMIgmD8d16p0\n"
    "eXtBHuKysi/0iLkbfl1EtztB8vcChdzT0JCWD2vSqGq3772GT3TV1+2OZFsnpiON\n"
    "3Jy0UbHAclMHZrBknYHEOkpTpQKBgQDYJIBeUya5y0MtvcR+hu+Hku8eJq9Tr8jx\n"
    "Yuw5ihlg9rtsEhiWf8O0gnG9e5RrJiOAHcbDcAFx3AbB8ks8CpZ+7Cu9+Wq0VQND\n"
    "ySJwuWXHZfgPEIvj5MlSuaaYP52k7tAF1HJhP5H8DyHMEkmUaPvk9cYRIQNsnADD\n"
    "a3KDPgjlswKBgQCMTALYCCSRDRojpUvL046wLuF5HAsC0PlucLvtPvRYrKe0Galv\n"
    "0cASeW/+ijmc4iWyAf7itMxyW3ihIwzo1Rrx3ZBt583yaIHQWzOOirypeDtg8mvK\n"
    "mwdBy3ecjIRSrrwEWvOWO9cq7Tb9MRanLB2IMGXFDggeTh7kU/B4ywsutQKBgEpJ\n"
    "uWkyESRYjV1iVO/b9uXVBaSKTUZpK5pzkpdwNKrUArTxP0wy25PmJaunluqA8ECv\n"
    "e0pe69AzfIsaeOtJBFLZX2trF1alxXp93f16a1XuYSTkXgBU+TEap/y6GLfAcPUg\n"
    "ALQWAlns5YPbYTjGIJWgN5RZkXC56bVA79nV737rAoGBAM9swaysVULI6A9lofIH\n"
    "w/AgsIH0SotZt+1d7PJBww4ztrcqt66z56p13mUw0/zsIDxvPrhOS20hv3tymJyM\n"
    "v3bwMnszsoZ1Kkj881GmnFtpMb6cwPfkbRJuY5DHfTdRhq+Tik5uYdRthlWM92Sf\n"
    "Aogx44Fozd1t2hYcozPuZD4s\n"
    "-----END PRIVATE KEY-----\n";

// Self-signed ECDSA P-256 client certificates for mTLS user_cb tests (valid 2021-2036).
constexpr char kTrustedClientCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBXjCCAQWgAwIBAgIUZDnEvqIs1JGJ0rWs7NQ75RQAY7MwCgYIKoZIzj0EAwIw\n"
    "JTEjMCEGA1UEAwwaRVNQLUlERi1DUFAgVHJ1c3RlZCBDbGllbnQwHhcNMjEwMTAx\n"
    "MDAwMDAwWhcNMzYwMTAxMDAwMDAwWjAlMSMwIQYDVQQDDBpFU1AtSURGLUNQUCBU\n"
    "cnVzdGVkIENsaWVudDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJxP1y2p4TZ9\n"
    "h+j7x2acP0OjdzObIIa3v2Vqgx+5DWr1lBZ3g9sqtJSoF4Uq4kkiDj1eaHGjUxK/\n"
    "OScpfc1UQQSjEzARMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIg\n"
    "YmW55Pi68qJN6+bqYnMGSWjmom+UVkaOx1iBJqo1A4wCIDBYsdaliOjB9YGu5rx1\n"
    "LW2QXoyR7nj7G1mhwPcEP4D1\n"
    "-----END CERTIFICATE-----\n";

constexpr char kTrustedClientKeyPem[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgA1AIKmgKAudMzqUI\n"
    "sJizFgQC8EUoXFCJwzDT2YJw726hRANCAAScT9ctqeE2fYfo+8dmnD9Do3czmyCG\n"
    "t79laoMfuQ1q9ZQWd4PbKrSUqBeFKuJJIg49Xmhxo1MSvzknKX3NVEEE\n"
    "-----END PRIVATE KEY-----\n";

constexpr std::array<std::byte, 354U> kTrustedClientCertDer{
    std::byte{0x30}, std::byte{0x82}, std::byte{0x01}, std::byte{0x5e}, std::byte{0x30}, std::byte{0x82}, std::byte{0x01}, std::byte{0x05}, std::byte{0xa0}, std::byte{0x03}, std::byte{0x02}, std::byte{0x01},
    std::byte{0x02}, std::byte{0x02}, std::byte{0x14}, std::byte{0x64}, std::byte{0x39}, std::byte{0xc4}, std::byte{0xbe}, std::byte{0xa2}, std::byte{0x2c}, std::byte{0xd4}, std::byte{0x91}, std::byte{0x89},
    std::byte{0xd2}, std::byte{0xb5}, std::byte{0xac}, std::byte{0xec}, std::byte{0xd4}, std::byte{0x3b}, std::byte{0xe5}, std::byte{0x14}, std::byte{0x00}, std::byte{0x63}, std::byte{0xb3}, std::byte{0x30},
    std::byte{0x0a}, std::byte{0x06}, std::byte{0x08}, std::byte{0x2a}, std::byte{0x86}, std::byte{0x48}, std::byte{0xce}, std::byte{0x3d}, std::byte{0x04}, std::byte{0x03}, std::byte{0x02}, std::byte{0x30},
    std::byte{0x25}, std::byte{0x31}, std::byte{0x23}, std::byte{0x30}, std::byte{0x21}, std::byte{0x06}, std::byte{0x03}, std::byte{0x55}, std::byte{0x04}, std::byte{0x03}, std::byte{0x0c}, std::byte{0x1a},
    std::byte{0x45}, std::byte{0x53}, std::byte{0x50}, std::byte{0x2d}, std::byte{0x49}, std::byte{0x44}, std::byte{0x46}, std::byte{0x2d}, std::byte{0x43}, std::byte{0x50}, std::byte{0x50}, std::byte{0x20},
    std::byte{0x54}, std::byte{0x72}, std::byte{0x75}, std::byte{0x73}, std::byte{0x74}, std::byte{0x65}, std::byte{0x64}, std::byte{0x20}, std::byte{0x43}, std::byte{0x6c}, std::byte{0x69}, std::byte{0x65},
    std::byte{0x6e}, std::byte{0x74}, std::byte{0x30}, std::byte{0x1e}, std::byte{0x17}, std::byte{0x0d}, std::byte{0x32}, std::byte{0x31}, std::byte{0x30}, std::byte{0x31}, std::byte{0x30}, std::byte{0x31},
    std::byte{0x30}, std::byte{0x30}, std::byte{0x30}, std::byte{0x30}, std::byte{0x30}, std::byte{0x30}, std::byte{0x5a}, std::byte{0x17}, std::byte{0x0d}, std::byte{0x33}, std::byte{0x36}, std::byte{0x30},
    std::byte{0x31}, std::byte{0x30}, std::byte{0x31}, std::byte{0x30}, std::byte{0x30}, std::byte{0x30}, std::byte{0x30}, std::byte{0x30}, std::byte{0x30}, std::byte{0x5a}, std::byte{0x30}, std::byte{0x25},
    std::byte{0x31}, std::byte{0x23}, std::byte{0x30}, std::byte{0x21}, std::byte{0x06}, std::byte{0x03}, std::byte{0x55}, std::byte{0x04}, std::byte{0x03}, std::byte{0x0c}, std::byte{0x1a}, std::byte{0x45},
    std::byte{0x53}, std::byte{0x50}, std::byte{0x2d}, std::byte{0x49}, std::byte{0x44}, std::byte{0x46}, std::byte{0x2d}, std::byte{0x43}, std::byte{0x50}, std::byte{0x50}, std::byte{0x20}, std::byte{0x54},
    std::byte{0x72}, std::byte{0x75}, std::byte{0x73}, std::byte{0x74}, std::byte{0x65}, std::byte{0x64}, std::byte{0x20}, std::byte{0x43}, std::byte{0x6c}, std::byte{0x69}, std::byte{0x65}, std::byte{0x6e},
    std::byte{0x74}, std::byte{0x30}, std::byte{0x59}, std::byte{0x30}, std::byte{0x13}, std::byte{0x06}, std::byte{0x07}, std::byte{0x2a}, std::byte{0x86}, std::byte{0x48}, std::byte{0xce}, std::byte{0x3d},
    std::byte{0x02}, std::byte{0x01}, std::byte{0x06}, std::byte{0x08}, std::byte{0x2a}, std::byte{0x86}, std::byte{0x48}, std::byte{0xce}, std::byte{0x3d}, std::byte{0x03}, std::byte{0x01}, std::byte{0x07},
    std::byte{0x03}, std::byte{0x42}, std::byte{0x00}, std::byte{0x04}, std::byte{0x9c}, std::byte{0x4f}, std::byte{0xd7}, std::byte{0x2d}, std::byte{0xa9}, std::byte{0xe1}, std::byte{0x36}, std::byte{0x7d},
    std::byte{0x87}, std::byte{0xe8}, std::byte{0xfb}, std::byte{0xc7}, std::byte{0x66}, std::byte{0x9c}, std::byte{0x3f}, std::byte{0x43}, std::byte{0xa3}, std::byte{0x77}, std::byte{0x33}, std::byte{0x9b},
    std::byte{0x20}, std::byte{0x86}, std::byte{0xb7}, std::byte{0xbf}, std::byte{0x65}, std::byte{0x6a}, std::byte{0x83}, std::byte{0x1f}, std::byte{0xb9}, std::byte{0x0d}, std::byte{0x6a}, std::byte{0xf5},
    std::byte{0x94}, std::byte{0x16}, std::byte{0x77}, std::byte{0x83}, std::byte{0xdb}, std::byte{0x2a}, std::byte{0xb4}, std::byte{0x94}, std::byte{0xa8}, std::byte{0x17}, std::byte{0x85}, std::byte{0x2a},
    std::byte{0xe2}, std::byte{0x49}, std::byte{0x22}, std::byte{0x0e}, std::byte{0x3d}, std::byte{0x5e}, std::byte{0x68}, std::byte{0x71}, std::byte{0xa3}, std::byte{0x53}, std::byte{0x12}, std::byte{0xbf},
    std::byte{0x39}, std::byte{0x27}, std::byte{0x29}, std::byte{0x7d}, std::byte{0xcd}, std::byte{0x54}, std::byte{0x41}, std::byte{0x04}, std::byte{0xa3}, std::byte{0x13}, std::byte{0x30}, std::byte{0x11},
    std::byte{0x30}, std::byte{0x0f}, std::byte{0x06}, std::byte{0x03}, std::byte{0x55}, std::byte{0x1d}, std::byte{0x13}, std::byte{0x01}, std::byte{0x01}, std::byte{0xff}, std::byte{0x04}, std::byte{0x05},
    std::byte{0x30}, std::byte{0x03}, std::byte{0x01}, std::byte{0x01}, std::byte{0xff}, std::byte{0x30}, std::byte{0x0a}, std::byte{0x06}, std::byte{0x08}, std::byte{0x2a}, std::byte{0x86}, std::byte{0x48},
    std::byte{0xce}, std::byte{0x3d}, std::byte{0x04}, std::byte{0x03}, std::byte{0x02}, std::byte{0x03}, std::byte{0x47}, std::byte{0x00}, std::byte{0x30}, std::byte{0x44}, std::byte{0x02}, std::byte{0x20},
    std::byte{0x62}, std::byte{0x65}, std::byte{0xb9}, std::byte{0xe4}, std::byte{0xf8}, std::byte{0xba}, std::byte{0xf2}, std::byte{0xa2}, std::byte{0x4d}, std::byte{0xeb}, std::byte{0xe6}, std::byte{0xea},
    std::byte{0x62}, std::byte{0x73}, std::byte{0x06}, std::byte{0x49}, std::byte{0x68}, std::byte{0xe6}, std::byte{0xa2}, std::byte{0x6f}, std::byte{0x94}, std::byte{0x56}, std::byte{0x46}, std::byte{0x8e},
    std::byte{0xc7}, std::byte{0x58}, std::byte{0x81}, std::byte{0x26}, std::byte{0xaa}, std::byte{0x35}, std::byte{0x03}, std::byte{0x8c}, std::byte{0x02}, std::byte{0x20}, std::byte{0x30}, std::byte{0x58},
    std::byte{0xb1}, std::byte{0xd6}, std::byte{0xa5}, std::byte{0x88}, std::byte{0xe8}, std::byte{0xc1}, std::byte{0xf5}, std::byte{0x81}, std::byte{0xae}, std::byte{0xe6}, std::byte{0xbc}, std::byte{0x75},
    std::byte{0x2d}, std::byte{0x6d}, std::byte{0x90}, std::byte{0x5e}, std::byte{0x8c}, std::byte{0x91}, std::byte{0xee}, std::byte{0x78}, std::byte{0xfb}, std::byte{0x1b}, std::byte{0x59}, std::byte{0xa1},
    std::byte{0xc0}, std::byte{0xf7}, std::byte{0x04}, std::byte{0x3f}, std::byte{0x80}, std::byte{0xf5},
};

constexpr std::array<std::byte, 32U> kTrustedClientCertSha256{
    std::byte{0xf0}, std::byte{0xc7}, std::byte{0x47}, std::byte{0x42}, std::byte{0xc8}, std::byte{0xb7}, std::byte{0xbf}, std::byte{0xd8}, std::byte{0xbf}, std::byte{0x5e}, std::byte{0x35}, std::byte{0x7d},
    std::byte{0xc8}, std::byte{0xb8}, std::byte{0x04}, std::byte{0x59}, std::byte{0xa8}, std::byte{0x38}, std::byte{0x94}, std::byte{0x19}, std::byte{0xda}, std::byte{0x9f}, std::byte{0x9b}, std::byte{0x40},
    std::byte{0x5f}, std::byte{0x16}, std::byte{0x5a}, std::byte{0x8b}, std::byte{0xe4}, std::byte{0x2f}, std::byte{0x5e}, std::byte{0x23},
};

constexpr char kUntrustedClientCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBYzCCAQmgAwIBAgIUcc8j+50l9WnUDksyaW4hXWzn6fgwCgYIKoZIzj0EAwIw\n"
    "JzElMCMGA1UEAwwcRVNQLUlERi1DUFAgVW50cnVzdGVkIENsaWVudDAeFw0yMTAx\n"
    "MDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMCcxJTAjBgNVBAMMHEVTUC1JREYtQ1BQ\n"
    "IFVudHJ1c3RlZCBDbGllbnQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARypEpu\n"
    "+L6NBEjstvNSsQYKgMUpNnvKE7TkX3W3ENu3TfSgkln2PJEkoocbAikmNBTygi5W\n"
    "vJtQSVb2YWcaUV+9oxMwETAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gA\n"
    "MEUCIEb29I+6IZNSGlowT9Z0W3DWPFVtCu+Lermx1sG1P52xAiEAqREP2zJCfTTu\n"
    "Ok+puEOBgpeU/+RH5R0i+lK33iijqmw=\n"
    "-----END CERTIFICATE-----\n";

constexpr char kUntrustedClientKeyPem[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQrSPsjHOKELOu2bl\n"
    "hbIpDptBn5JTPKspB6fUCZOVb6WhRANCAARypEpu+L6NBEjstvNSsQYKgMUpNnvK\n"
    "E7TkX3W3ENu3TfSgkln2PJEkoocbAikmNBTygi5WvJtQSVb2YWcaUV+9\n"
    "-----END PRIVATE KEY-----\n";

// ---------------------------------------------------------------------------
// Shared Helpers (Stack-Safe 8192 B Worker Tasks & Loopback Fixtures)
// ---------------------------------------------------------------------------

void ensure_tcpip_initialized() noexcept {
    static bool s_netif_initialized = false;
    if (!s_netif_initialized) {
        const esp_err_t err = esp_netif_init();
        TEST_ASSERT_EQUAL_HEX32(ESP_OK, err);
        s_netif_initialized = true;
    }
}

#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
void set_system_time_valid_for_test_cert() noexcept {
    struct tm t {};
    t.tm_year = 2026 - 1900;
    t.tm_mon = 0;
    t.tm_mday = 15;
    t.tm_hour = 12;
    const timeval tv{.tv_sec = std::mktime(&t), .tv_usec = 0};
    (void)settimeofday(&tv, nullptr);
}
#endif

struct WorkerOutcome {
    bool ok{true};
    const char *fail_msg{"ok"};
    esp_err_t detail_err{ESP_OK};

    void fail(const char *msg, esp_err_t err = ESP_FAIL) noexcept {
        if (ok) {
            ok = false;
            fail_msg = msg;
            detail_err = err;
        }
    }
};

struct WorkerDispatch {
    void (*fn)(void *) noexcept {nullptr};
    void *arg{nullptr};
    SemaphoreHandle_t done_sem{nullptr};
};

void worker_trampoline(void *param) noexcept {
    auto *dispatch = static_cast<WorkerDispatch *>(param);
    dispatch->fn(dispatch->arg);
    if (dispatch->done_sem != nullptr) {
        (void)xSemaphoreGive(dispatch->done_sem);
    }
    vTaskDelete(nullptr);
}

template <typename Ctx>
void run_in_worker(const char *task_name, void (*fn)(Ctx &) noexcept, Ctx &ctx) noexcept {
    SemaphoreHandle_t sem = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(sem);

    struct Adapter {
        void (*typed_fn)(Ctx &) noexcept;
        Ctx *typed_ctx;
    } adapter{.typed_fn = fn, .typed_ctx = &ctx};

    WorkerDispatch dispatch{
        .fn =
            [](void *raw) noexcept {
                auto *ad = static_cast<Adapter *>(raw);
                ad->typed_fn(*ad->typed_ctx);
            },
        .arg = &adapter,
        .done_sem = sem,
    };

    const BaseType_t created =
        xTaskCreate(worker_trampoline, task_name, kWorkerStackBytes, &dispatch, 5, nullptr);
    if (created != pdPASS) {
        vSemaphoreDelete(sem);
        TEST_FAIL_MESSAGE("Failed to create 8192 B worker task");
    }

    const BaseType_t taken = xSemaphoreTake(sem, pdMS_TO_TICKS(30000));
    vSemaphoreDelete(sem);
    vTaskDelay(pdMS_TO_TICKS(20));

    TEST_ASSERT_EQUAL_MESSAGE(pdTRUE, taken, "Worker task timed out");
    if (!ctx.outcome.ok) {
        idf_cpp::log::error(kTag, "Worker %s failed: %s (err=0x%x)", task_name, ctx.outcome.fail_msg,
                        static_cast<unsigned>(ctx.outcome.detail_err));
    }
    TEST_ASSERT_TRUE_MESSAGE(ctx.outcome.ok, ctx.outcome.fail_msg);
}

[[nodiscard]] bool create_loopback_listener(idf_cpp::tls::OwnedSocketFd &out_fd,
                                            std::uint16_t &out_port,
                                            int backlog = 2) noexcept {
    const int raw_fd = lwip_socket(AF_INET, SOCK_STREAM, 0);
    if (raw_fd < 0) {
        return false;
    }
    idf_cpp::tls::OwnedSocketFd sock{raw_fd};

    const int opt = 1;
    (void)lwip_setsockopt(sock.get(), SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(0);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (lwip_bind(sock.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
        return false;
    }
    if (lwip_listen(sock.get(), backlog) != 0) {
        return false;
    }

    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    if (lwip_getsockname(sock.get(), reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
        return false;
    }
    out_port = ntohs(bound.sin_port);
    out_fd = std::move(sock);
    return out_port != 0U;
}

[[nodiscard]] std::optional<std::uint16_t> allocate_ephemeral_loopback_port() noexcept {
    idf_cpp::tls::OwnedSocketFd probe_fd{};
    std::uint16_t port = 0U;
    if (!create_loopback_listener(probe_fd, port, 1)) {
        return std::nullopt;
    }
    probe_fd.reset();
    return port;
}

[[nodiscard]] int accept_with_cancel(int listen_fd, const std::atomic<bool> &stop_flag,
                                     std::uint32_t timeout_ms = 5000U) noexcept {
    const std::uint32_t max_iters = timeout_ms / 50U;
    for (std::uint32_t i = 0U; i < max_iters; ++i) {
        if (stop_flag.load(std::memory_order_acquire)) {
            return -1;
        }
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen_fd, &rfds);
        timeval tv{.tv_sec = 0, .tv_usec = 50000};
        const int ready = lwip_select(listen_fd + 1, &rfds, nullptr, nullptr, &tv);
        if (ready > 0 && FD_ISSET(listen_fd, &rfds)) {
            return lwip_accept(listen_fd, nullptr, nullptr);
        }
        if (ready < 0) {
            return -1;
        }
    }
    return -1;
}

[[nodiscard]] bool fill_loopback_backlog(std::uint16_t port,
                                         std::array<idf_cpp::tls::OwnedSocketFd, 2U> &fillers) noexcept {
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(port);
    dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    for (auto &fd : fillers) {
        const int raw = lwip_socket(AF_INET, SOCK_STREAM, 0);
        if (raw < 0) {
            return false;
        }
        fd = idf_cpp::tls::OwnedSocketFd{raw};
        const int flags = lwip_fcntl(fd.get(), F_GETFL, 0);
        if (flags < 0 || lwip_fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) != 0) {
            return false;
        }
        (void)lwip_connect(fd.get(), reinterpret_cast<const sockaddr *>(&dest), sizeof(dest));
        vTaskDelay(pdMS_TO_TICKS(25));
    }
    return true;
}

void verify_keepalive_sockopts(int sock, int expected_idle, int expected_interval,
                               int expected_count, WorkerOutcome &outcome) noexcept {
    if (sock < 0) {
        outcome.fail("Transport socket FD is invalid (< 0)");
        return;
    }

    int val = -1;
    socklen_t len = sizeof(val);
    if (lwip_getsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &val, &len) != 0 || val == 0) {
        outcome.fail("SO_KEEPALIVE not enabled on socket");
        return;
    }

    val = -1;
    len = sizeof(val);
    if (lwip_getsockopt(sock, IPPROTO_TCP, TCP_KEEPIDLE, &val, &len) != 0 ||
        val != expected_idle) {
        outcome.fail("TCP_KEEPIDLE mismatch on socket", val);
        return;
    }

    val = -1;
    len = sizeof(val);
    if (lwip_getsockopt(sock, IPPROTO_TCP, TCP_KEEPINTVL, &val, &len) != 0 ||
        val != expected_interval) {
        outcome.fail("TCP_KEEPINTVL mismatch on socket", val);
        return;
    }

    val = -1;
    len = sizeof(val);
    if (lwip_getsockopt(sock, IPPROTO_TCP, TCP_KEEPCNT, &val, &len) != 0 ||
        val != expected_count) {
        outcome.fail("TCP_KEEPCNT mismatch on socket", val);
        return;
    }
}

struct KeepAliveAcceptCtx {
    WorkerOutcome outcome{};
    idf_cpp::tls::OwnedSocketFd listen_fd{};
    std::uint16_t port{0U};
    idf_cpp::http::TransportView transport{};
    bool async{false};
    int expected_idle{0};
    int expected_interval{0};
    int expected_count{0};
    SemaphoreHandle_t accepted_sem{nullptr};
    SemaphoreHandle_t checked_sem{nullptr};
    SemaphoreHandle_t connect_done_sem{nullptr};
    std::atomic<bool> stop_listener{false};
    bool connect_ok{false};
};

void run_keepalive_loopback_probe(const char *tag_name, idf_cpp::http::TransportView tv, bool async,
                                  int expected_idle, int expected_interval, int expected_count,
                                  bool allow_connect_error_after_close) noexcept {
    KeepAliveAcceptCtx ctx{};
    ctx.transport = tv;
    ctx.async = async;
    ctx.expected_idle = expected_idle;
    ctx.expected_interval = expected_interval;
    ctx.expected_count = expected_count;
    TEST_ASSERT_TRUE(create_loopback_listener(ctx.listen_fd, ctx.port, 2));

    ctx.accepted_sem = xSemaphoreCreateBinary();
    ctx.checked_sem = xSemaphoreCreateCounting(2, 0);
    ctx.connect_done_sem = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(ctx.accepted_sem);
    TEST_ASSERT_NOT_NULL(ctx.checked_sem);
    TEST_ASSERT_NOT_NULL(ctx.connect_done_sem);

    WorkerDispatch srv_dispatch{
        .fn =
            [](void *raw) noexcept {
                auto *c = static_cast<KeepAliveAcceptCtx *>(raw);
                const int cli_fd = accept_with_cancel(c->listen_fd.get(), c->stop_listener, 5000U);
                if (cli_fd < 0) {
                    c->outcome.fail("Loopback listener accept() failed or timed out");
                    (void)xSemaphoreGive(c->accepted_sem);
                    return;
                }
                idf_cpp::tls::OwnedSocketFd accepted{cli_fd};
                (void)xSemaphoreGive(c->accepted_sem);
                (void)xSemaphoreTake(c->checked_sem, pdMS_TO_TICKS(5000));
            },
        .arg = &ctx,
        .done_sem = nullptr,
    };

    SemaphoreHandle_t srv_done = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(srv_done);
    srv_dispatch.done_sem = srv_done;

    const BaseType_t srv_ok =
        xTaskCreate(worker_trampoline, "ka_srv", kWorkerStackBytes, &srv_dispatch, 5, nullptr);
    if (srv_ok != pdPASS) {
        vSemaphoreDelete(srv_done);
        vSemaphoreDelete(ctx.accepted_sem);
        vSemaphoreDelete(ctx.checked_sem);
        vSemaphoreDelete(ctx.connect_done_sem);
        TEST_FAIL_MESSAGE("Failed to create keepalive listener task");
    }

    WorkerDispatch cli_dispatch{
        .fn =
            [](void *raw) noexcept {
                auto *c = static_cast<KeepAliveAcceptCtx *>(raw);
                if (c->async) {
                    const auto res = c->transport.connect_async("127.0.0.1", c->port,
                                                                std::chrono::milliseconds{500});
                    c->connect_ok = res.has_value();
                } else {
                    const idf_cpp::Status res =
                        c->transport.connect("127.0.0.1", c->port, std::chrono::milliseconds{1000});
                    c->connect_ok = res.has_value();
                }
                (void)xSemaphoreTake(c->checked_sem, pdMS_TO_TICKS(5000));
            },
        .arg = &ctx,
        .done_sem = ctx.connect_done_sem,
    };

    const BaseType_t cli_ok =
        xTaskCreate(worker_trampoline, tag_name, kWorkerStackBytes, &cli_dispatch, 5, nullptr);
    if (cli_ok != pdPASS) {
        ctx.stop_listener.store(true, std::memory_order_release);
        (void)xSemaphoreGive(ctx.checked_sem);
        (void)xSemaphoreTake(srv_done, pdMS_TO_TICKS(5000));
        vSemaphoreDelete(srv_done);
        vSemaphoreDelete(ctx.accepted_sem);
        vSemaphoreDelete(ctx.checked_sem);
        vSemaphoreDelete(ctx.connect_done_sem);
        TEST_FAIL_MESSAGE("Failed to create keepalive connect task");
    }

    const BaseType_t accepted_taken = xSemaphoreTake(ctx.accepted_sem, pdMS_TO_TICKS(5000));
    if (accepted_taken == pdTRUE && ctx.outcome.ok) {
        int sock = tv.get_socket();
        for (int attempt = 0; attempt < 50 && sock < 0; ++attempt) {
            vTaskDelay(1);
            sock = tv.get_socket();
        }
        verify_keepalive_sockopts(sock, ctx.expected_idle, ctx.expected_interval,
                                  ctx.expected_count, ctx.outcome);
    } else if (accepted_taken != pdTRUE) {
        ctx.outcome.fail("Timed out waiting for listener accept");
    }

    // Release both server and client tasks cleanly via counting semaphore (no lost wakeup).
    (void)xSemaphoreGive(ctx.checked_sem);
    (void)xSemaphoreGive(ctx.checked_sem);

    const BaseType_t srv_finished = xSemaphoreTake(srv_done, pdMS_TO_TICKS(5000));
    const BaseType_t cli_finished = xSemaphoreTake(ctx.connect_done_sem, pdMS_TO_TICKS(5000));

    vSemaphoreDelete(srv_done);
    vSemaphoreDelete(ctx.accepted_sem);
    vSemaphoreDelete(ctx.checked_sem);
    vSemaphoreDelete(ctx.connect_done_sem);
    vTaskDelay(pdMS_TO_TICKS(20));

    (void)tv.close();

    TEST_ASSERT_EQUAL_MESSAGE(pdTRUE, srv_finished, "Listener worker timed out");
    TEST_ASSERT_EQUAL_MESSAGE(pdTRUE, cli_finished, "Connect worker timed out");
    if (!allow_connect_error_after_close) {
        TEST_ASSERT_TRUE_MESSAGE(ctx.connect_ok, "Transport connect failed");
    }
    TEST_ASSERT_TRUE_MESSAGE(ctx.outcome.ok, ctx.outcome.fail_msg);
}

#if IDF_CPP_TEST_HAS_CUSTOM_TRANSPORT_STUB
int stub_transport_connect(esp_transport_handle_t, const char *, int, int) { return 0; }
int stub_transport_write(esp_transport_handle_t, const char *, int len, int) { return len; }
int stub_transport_read(esp_transport_handle_t, char *, int, int) { return 0; }
int stub_transport_close(esp_transport_handle_t) { return 0; }
int stub_transport_destroy(esp_transport_handle_t) { return 0; }
int stub_transport_poll(esp_transport_handle_t, int) { return 1; }
#endif

struct HttpGetRoundtripCtx {
    WorkerOutcome outcome{};
    std::uint16_t port{0U};
    bool use_tls{false};
    std::optional<idf_cpp::tls::PemView> ca_cert{};
    std::array<char, 64U> body_buf{};
    std::size_t body_len{0U};
    int status_code{0};
    bool complete{false};
};

void run_http_get_roundtrip_worker(HttpGetRoundtripCtx &ctx) noexcept {
#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
    if (ctx.use_tls) {
        set_system_time_valid_for_test_cert();
    }
#endif

    std::array<char, 64U> url_buf{};
    const int n = std::snprintf(url_buf.data(), url_buf.size(), "%s://127.0.0.1:%u%s",
                                ctx.use_tls ? "https" : "http", static_cast<unsigned>(ctx.port),
                                ctx.use_tls ? "/tls" : "/hello");
    if (n <= 0 || static_cast<std::size_t>(n) >= url_buf.size()) {
        ctx.outcome.fail("Failed to format loopback URL");
        return;
    }

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = idf_cpp::core::zstring_view::from_c_str(url_buf.data());
    cfg.timeout = std::chrono::milliseconds{15000};
    if (ctx.use_tls) {
        if (ctx.ca_cert.has_value()) {
            cfg.ca_cert = *ctx.ca_cert;
        }
        cfg.skip_cert_common_name_check = true;
    }
    cfg.event_handler = [&ctx](const idf_cpp::http::HttpClientEvent &evt) noexcept -> idf_cpp::Status {
        if (evt.id == idf_cpp::http::HttpClientEventId::OnData && !evt.data.empty()) {
            const std::size_t avail = ctx.body_buf.size() - ctx.body_len;
            const std::size_t to_copy = evt.data.size() < avail ? evt.data.size() : avail;
            if (to_copy > 0U) {
                std::memcpy(ctx.body_buf.data() + ctx.body_len, evt.data.data(), to_copy);
                ctx.body_len += to_copy;
            }
        }
        return {};
    };

    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    if (!client_res.has_value()) {
        ctx.outcome.fail("HttpClient::create failed", client_res.error().code());
        return;
    }

    const idf_cpp::Status perf_res = client_res->perform();
    if (!perf_res.has_value()) {
        ctx.outcome.fail("HttpClient::perform failed", perf_res.error().code());
        return;
    }

    ctx.status_code = client_res->status_code();
    ctx.complete = client_res->is_complete_data_received();
}

} // namespace

// ===========================================================================
// TC-001: HttpClient::create rejects empty config, accepts URL-only & host+path
// ===========================================================================
TEST_CASE("HttpClient create rejects empty config and accepts URL-only or host+path [TC-001]",
          "[http_s1b][S0][QEMU][TC-001]") {
    ensure_tcpip_initialized();

    const auto invalid_res = idf_cpp::http::HttpClient::create(idf_cpp::http::HttpClientConfig{});
    TEST_ASSERT_FALSE(invalid_res.has_value());

    idf_cpp::http::HttpClientConfig url_cfg{};
    url_cfg.url = idf_cpp::core::zstring_view{"http://httpbin.org/get"};
    auto url_client = idf_cpp::http::HttpClient::create(std::move(url_cfg));
    TEST_ASSERT_TRUE(url_client.has_value());
    TEST_ASSERT_TRUE(url_client->is_valid());
    url_client->reset();
    TEST_ASSERT_FALSE(url_client->is_valid());

    idf_cpp::http::HttpClientConfig host_path_cfg{};
    host_path_cfg.host = idf_cpp::core::zstring_view{"httpbin.org"};
    host_path_cfg.path = idf_cpp::core::zstring_view{"/get"};
    auto host_client = idf_cpp::http::HttpClient::create(std::move(host_path_cfg));
    TEST_ASSERT_TRUE(host_client.has_value());
    TEST_ASSERT_TRUE(host_client->is_valid());
}

// ===========================================================================
// TC-002: Get username and password after initialization
// ===========================================================================
TEST_CASE("HttpClient get_username and get_password after create [TC-002]",
          "[http_s1b][S0][QEMU][TC-002]") {
    ensure_tcpip_initialized();

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.host = idf_cpp::core::zstring_view{"httpbin.org"};
    cfg.path = idf_cpp::core::zstring_view{"/"};
    cfg.username = idf_cpp::core::zstring_view{"user"};
    cfg.password = idf_cpp::core::zstring_view{"challenge"};

    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    const auto user_res = client_res->get_username();
    TEST_ASSERT_TRUE(user_res.has_value());
    TEST_ASSERT_TRUE(user_res->has_value());
    TEST_ASSERT_EQUAL_UINT32(4U, static_cast<std::uint32_t>((*user_res)->size()));
    TEST_ASSERT_TRUE(**user_res == "user");

    const auto pass_res = client_res->get_password();
    TEST_ASSERT_TRUE(pass_res.has_value());
    TEST_ASSERT_TRUE(pass_res->has_value());
    TEST_ASSERT_EQUAL_UINT32(9U, static_cast<std::uint32_t>((*pass_res)->size()));
    TEST_ASSERT_TRUE(**pass_res == "challenge");
}

// ===========================================================================
// TC-003: Username is unmodified when changing to relative path
// ===========================================================================
TEST_CASE("HttpClient set_url relative path preserves username [TC-003]",
          "[http_s1b][S0][QEMU][TC-003]") {
    ensure_tcpip_initialized();

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.host = idf_cpp::core::zstring_view{"httpbin.org"};
    cfg.path = idf_cpp::core::zstring_view{"/"};
    cfg.username = idf_cpp::core::zstring_view{"user"};
    cfg.password = idf_cpp::core::zstring_view{"challenge"};

    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    const auto before_user = client_res->get_username();
    TEST_ASSERT_TRUE(before_user.has_value());
    TEST_ASSERT_TRUE(before_user->has_value());
    TEST_ASSERT_TRUE(**before_user == "user");

    TEST_ASSERT_TRUE(client_res->set_url("/something-else/").has_value());

    const auto after_user = client_res->get_username();
    TEST_ASSERT_TRUE(after_user.has_value());
    TEST_ASSERT_TRUE(after_user->has_value());
    TEST_ASSERT_TRUE(**after_user == "user");
}

// ===========================================================================
// TC-004: Absolute set_url without auth preserves credentials & explicit update
// ===========================================================================
TEST_CASE("HttpClient set_url absolute URL and explicit credential updates [TC-004]",
          "[http_s1b][S0][QEMU][TC-004]") {
    ensure_tcpip_initialized();

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.host = idf_cpp::core::zstring_view{"httpbin.org"};
    cfg.path = idf_cpp::core::zstring_view{"/"};
    cfg.username = idf_cpp::core::zstring_view{"user"};
    cfg.password = idf_cpp::core::zstring_view{"challenge"};

    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    const auto initial_user = client_res->get_username();
    TEST_ASSERT_TRUE(initial_user.has_value());
    TEST_ASSERT_TRUE(initial_user->has_value());
    TEST_ASSERT_TRUE(**initial_user == "user");

    TEST_ASSERT_TRUE(client_res->set_url("http://httpbin.org/get").has_value());
    // Verify credentials are preserved across absolute set_url() without embedded auth
    const auto preserved_user = client_res->get_username();
    TEST_ASSERT_TRUE(preserved_user.has_value());
    TEST_ASSERT_TRUE(preserved_user->has_value());
    TEST_ASSERT_TRUE(**preserved_user == "user");
    const auto preserved_pass = client_res->get_password();
    TEST_ASSERT_TRUE(preserved_pass.has_value());
    TEST_ASSERT_TRUE(preserved_pass->has_value());
    TEST_ASSERT_TRUE(**preserved_pass == "challenge");
    // C test notes set_username reallocates the old buffer; C++26 zstring_view prevents accidental dangling slice reuse.
    TEST_ASSERT_TRUE(client_res->set_username(idf_cpp::core::zstring_view{"user"}).has_value());
    TEST_ASSERT_TRUE(client_res->set_password(idf_cpp::core::zstring_view{"user"}).has_value());

    const auto updated_user = client_res->get_username();
    TEST_ASSERT_TRUE(updated_user.has_value());
    TEST_ASSERT_TRUE(updated_user->has_value());
    TEST_ASSERT_TRUE(**updated_user == "user");

    const auto updated_pass = client_res->get_password();
    TEST_ASSERT_TRUE(updated_pass.has_value());
    TEST_ASSERT_TRUE(updated_pass->has_value());
    TEST_ASSERT_TRUE(**updated_pass == "user");
}

// ===========================================================================
// TC-005: HttpClient::create rejects malformed URL lacking scheme/host
// ===========================================================================
TEST_CASE("HttpClient create rejects malformed URL without scheme/host [TC-005]",
          "[http_s1b][S0][QEMU][TC-005]") {
    ensure_tcpip_initialized();

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = idf_cpp::core::zstring_view{"//httpbin.org/post"};

    const auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_FALSE(client_res.has_value());
}

// ===========================================================================
// TC-006: get_url() returns URL in correct format with explicit port
// ===========================================================================
TEST_CASE("HttpClient get_url formats URL with explicit non-default port [TC-006]",
          "[http_s1b][S0][QEMU][TC-006]") {
    ensure_tcpip_initialized();

    constexpr idf_cpp::core::zstring_view kExpectedUrl{"http://httpbin.org:8080/post"};
    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = kExpectedUrl;

    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    std::array<char, 32U> url_buf{};
    const auto url_res = client_res->get_url(url_buf);
    TEST_ASSERT_TRUE(url_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(static_cast<std::uint32_t>(kExpectedUrl.size()),
                             static_cast<std::uint32_t>(url_res->size()));
    TEST_ASSERT_TRUE(*url_res == kExpectedUrl.view());
}

// ===========================================================================
// TC-007: set_header(..., std::nullopt) and delete_header() succeed (ESP_OK)
// ===========================================================================
TEST_CASE("HttpClient set_header with std::nullopt and delete_header succeed [TC-007]",
          "[http_s1b][S0][QEMU][TC-007]") {
    ensure_tcpip_initialized();

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = idf_cpp::core::zstring_view{"http://httpbin.org:8080/post"};

    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    TEST_ASSERT_TRUE(
        client_res->set_header("Test-Header", idf_cpp::core::zstring_view{"dummy_value"}).has_value());
    TEST_ASSERT_TRUE(client_res->set_header("Test-Header", std::nullopt).has_value());

    TEST_ASSERT_TRUE(
        client_res->set_header("Test-Header2", idf_cpp::core::zstring_view{"dummy_value2"})
            .has_value());
    TEST_ASSERT_TRUE(client_res->delete_header("Test-Header2").has_value());
}

// ===========================================================================
// TC-008: close() + RAII cleanup dispatches at most 1 Disconnected event
// ===========================================================================
TEST_CASE("HttpClient close and RAII cleanup dispatch at most one Disconnected event [TC-008]",
          "[http_s1b][S0][QEMU][TC-008]") {
    ensure_tcpip_initialized();

    std::atomic<int> disconnect_events{0};
    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = idf_cpp::core::zstring_view{"http://httpbin.org/get"};
    cfg.event_handler = [&disconnect_events](const idf_cpp::http::HttpClientEvent &evt) noexcept
        -> idf_cpp::Status {
        if (evt.id == idf_cpp::http::HttpClientEventId::Disconnected) {
            disconnect_events.fetch_add(1, std::memory_order_relaxed);
        }
        return {};
    };

    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    TEST_ASSERT_TRUE(client_res->close().has_value());
    client_res->reset();

    TEST_ASSERT_LESS_OR_EQUAL(1, disconnect_events.load(std::memory_order_relaxed));
}

// ===========================================================================
// TC-009: request_send fails with errc::http_header_too_long (1st huge header)
// ===========================================================================
TEST_CASE(
    "HttpClient request_send fails with http_header_too_long when first header exceeds buffer_size_tx [TC-009]",
    "[http_s1b][S0][QEMU][TC-009]") {
    if constexpr (!idf_cpp::http::kClientStrictHeaderBuffer) {
        TEST_IGNORE_MESSAGE("CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER=n; TC-009 skipped");
    } else {
        ensure_tcpip_initialized();

        struct Tc009Ctx {
            WorkerOutcome outcome{};
        } ctx{};

        run_in_worker(
            "http_tc009",
            +[](Tc009Ctx &c) noexcept {
                idf_cpp::http::HttpClientConfig cfg{};
                cfg.url = idf_cpp::core::zstring_view{"http://example.com/"};
                cfg.buffer_size_tx = 128;

                auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
                if (!client_res.has_value()) {
                    c.outcome.fail("HttpClient::create failed", client_res.error().code());
                    return;
                }

                (void)client_res->set_header("User-Agent", std::nullopt);
                (void)client_res->set_header("Host", std::nullopt);

                std::array<char, 200U> huge_value{};
                huge_value.fill('A');
                huge_value.back() = '\0';

                const idf_cpp::Status hdr_res = client_res->set_header(
                    "X-Huge", idf_cpp::core::zstring_view::from_c_str(huge_value.data()));
                if (!hdr_res.has_value()) {
                    c.outcome.fail("set_header(X-Huge) failed", hdr_res.error().code());
                    return;
                }

                const idf_cpp::Status send_res = client_res->request_send(0);
                if (send_res.has_value()) {
                    c.outcome.fail("Expected request_send(0) to fail with http_header_too_long");
                    return;
                }
                if (send_res.error() != idf_cpp::http::errc::http_header_too_long) {
                    c.outcome.fail("Unexpected error code from request_send(0)",
                                   send_res.error().code());
                    return;
                }
            },
            ctx);
    }
}

// ===========================================================================
// TC-010: request_send fails with errc::http_header_too_long (mid-list stub)
// ===========================================================================
TEST_CASE(
    "HttpClient request_send fails with http_header_too_long when mid-list header exceeds buffer_size_tx [TC-010]",
    "[http_s1b][S0][QEMU][TC-010]") {
    if constexpr (!idf_cpp::http::kClientStrictHeaderBuffer ||
                  !idf_cpp::http::kClientCustomTransportSupported ||
                  (IDF_CPP_TEST_HAS_CUSTOM_TRANSPORT_STUB == 0)) {
        TEST_IGNORE_MESSAGE(
            "CONFIG_ESP_HTTP_CLIENT_STRICT_HEADER_BUFFER or CUSTOM_TRANSPORT disabled; TC-010 skipped");
    } else {
#if IDF_CPP_TEST_HAS_CUSTOM_TRANSPORT_STUB
        ensure_tcpip_initialized();

        struct Tc010Ctx {
            WorkerOutcome outcome{};
        } ctx{};

        run_in_worker(
            "http_tc010",
            +[](Tc010Ctx &c) noexcept {
                esp_transport_handle_t stub = esp_transport_init();
                if (stub == nullptr) {
                    c.outcome.fail("esp_transport_init() returned nullptr");
                    return;
                }
                const esp_err_t fn_err = esp_transport_set_func(
                    stub, stub_transport_connect, stub_transport_read, stub_transport_write,
                    stub_transport_close, stub_transport_poll, stub_transport_poll,
                    stub_transport_destroy);
                if (fn_err != ESP_OK) {
                    (void)esp_transport_destroy(stub);
                    c.outcome.fail("esp_transport_set_func failed", fn_err);
                    return;
                }

                idf_cpp::http::HttpClientConfig cfg{};
                cfg.url = idf_cpp::core::zstring_view{"http://example.com/"};
                cfg.buffer_size_tx = 128;
                cfg.custom_transport = idf_cpp::http::TransportView{stub};

                auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
                if (!client_res.has_value()) {
                    (void)esp_transport_destroy(stub);
                    c.outcome.fail("HttpClient::create with custom_transport failed",
                                   client_res.error().code());
                    return;
                }

                (void)client_res->set_header("User-Agent", std::nullopt);
                (void)client_res->set_header("Host", std::nullopt);

                const idf_cpp::Status k1_res =
                    client_res->set_header("K1", idf_cpp::core::zstring_view{"V1"});
                if (!k1_res.has_value()) {
                    client_res->reset();
                    (void)esp_transport_destroy(stub);
                    c.outcome.fail("set_header(K1) failed", k1_res.error().code());
                    return;
                }

                std::array<char, 200U> huge_value{};
                huge_value.fill('A');
                huge_value.back() = '\0';
                const idf_cpp::Status huge_res = client_res->set_header(
                    "X-Huge", idf_cpp::core::zstring_view::from_c_str(huge_value.data()));
                if (!huge_res.has_value()) {
                    client_res->reset();
                    (void)esp_transport_destroy(stub);
                    c.outcome.fail("set_header(X-Huge) failed", huge_res.error().code());
                    return;
                }

                const idf_cpp::Status send_res = client_res->request_send(0);
                client_res->reset();
                (void)esp_transport_destroy(stub);

                if (send_res.has_value()) {
                    c.outcome.fail("Expected request_send(0) to fail with http_header_too_long");
                    return;
                }
                if (send_res.error() != idf_cpp::http::errc::http_header_too_long) {
                    c.outcome.fail("Unexpected error code from request_send(0)",
                                   send_res.error().code());
                    return;
                }
            },
            ctx);
#endif
    }
}

// ===========================================================================
// TC-011..TC-013: Private internal http_header.h scope accounting & HttpClient header roundtrip
// Note: ESP-IDF v6.1 test_http_header.c tests internal private `http_header.h`
// (`http_header_init`, `http_header_generate_string`, `http_header_destroy`),
// which is intentionally unexposed by public `esp_http_client.h` and `idf_cpp::http`.
// These three tests document that scope boundary and exercise public `HttpClient`
// multi-header storage/lookup/deletion/clearing invariants.
// ===========================================================================
TEST_CASE(
    "HttpClient header absence semantics and private http_header.h empty-list scope accounting [TC-011]",
    "[http_s1b][S0][QEMU][TC-011]") {
    ensure_tcpip_initialized();

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = idf_cpp::core::zstring_view{"http://httpbin.org/get"};
    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    const auto missing = client_res->get_header("X-Missing-Header");
    TEST_ASSERT_FALSE(missing.has_value());

    TEST_ASSERT_TRUE(client_res->delete_all_headers().has_value());
    TEST_ASSERT_FALSE(client_res->get_header("User-Agent").has_value());
    TEST_ASSERT_FALSE(client_res->get_header("Host").has_value());
}

TEST_CASE(
    "HttpClient multi-header set/get/overwrite/delete roundtrip and private http_header.h scope accounting [TC-012]",
    "[http_s1b][S0][QEMU][TC-012]") {
    ensure_tcpip_initialized();

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = idf_cpp::core::zstring_view{"http://httpbin.org/get"};
    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    TEST_ASSERT_TRUE(client_res->set_header("K1", idf_cpp::core::zstring_view{"V1"}).has_value());
    TEST_ASSERT_TRUE(client_res->set_header("K2", idf_cpp::core::zstring_view{"V2"}).has_value());

    const auto g1 = client_res->get_header("K1");
    TEST_ASSERT_TRUE(g1.has_value());
    TEST_ASSERT_TRUE(*g1 == "V1");

    const auto g2 = client_res->get_header("K2");
    TEST_ASSERT_TRUE(g2.has_value());
    TEST_ASSERT_TRUE(*g2 == "V2");

    TEST_ASSERT_TRUE(
        client_res->set_header("K1", idf_cpp::core::zstring_view{"V1-Updated"}).has_value());
    const auto g1_upd = client_res->get_header("K1");
    TEST_ASSERT_TRUE(g1_upd.has_value());
    TEST_ASSERT_TRUE(*g1_upd == "V1-Updated");

    TEST_ASSERT_TRUE(client_res->delete_header("K1").has_value());
    TEST_ASSERT_FALSE(client_res->get_header("K1").has_value());
    const auto g2_still = client_res->get_header("K2");
    TEST_ASSERT_TRUE(g2_still.has_value());
    TEST_ASSERT_TRUE(*g2_still == "V2");
}

TEST_CASE(
    "HttpClient multi-header delete_all_headers and re-add roundtrip and private http_header.h scope accounting [TC-013]",
    "[http_s1b][S0][QEMU][TC-013]") {
    ensure_tcpip_initialized();

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = idf_cpp::core::zstring_view{"http://httpbin.org/get"};
    cfg.buffer_size_tx = 32;
    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    TEST_ASSERT_TRUE(client_res->set_header("K1", idf_cpp::core::zstring_view{"V1"}).has_value());
    TEST_ASSERT_TRUE(client_res->set_header("K2", idf_cpp::core::zstring_view{"V2"}).has_value());
    TEST_ASSERT_TRUE(client_res->set_header("K3", idf_cpp::core::zstring_view{"V3"}).has_value());
    TEST_ASSERT_TRUE(client_res->delete_all_headers().has_value());

    TEST_ASSERT_FALSE(client_res->get_header("K1").has_value());
    TEST_ASSERT_FALSE(client_res->get_header("K2").has_value());
    TEST_ASSERT_FALSE(client_res->get_header("K3").has_value());

    TEST_ASSERT_TRUE(client_res->set_header("K1", idf_cpp::core::zstring_view{"V1"}).has_value());
    const auto readded = client_res->get_header("K1");
    TEST_ASSERT_TRUE(readded.has_value());
    TEST_ASSERT_TRUE(*readded == "V1");
}

// ===========================================================================
// UT-001..UT-004: tcp_transport Basic RAII Lifecycle & Zero Heap Leaks
// ===========================================================================
TEST_CASE("TransportList with TransportTcp create and RAII destroy without heap leaks [UT-001]",
          "[http_s1b][S0][QEMU][UT-001]") {
    ensure_tcpip_initialized();

    // Warm up once before measuring steady-state heap delta.
    {
        auto list = idf_cpp::http::TransportList::create();
        TEST_ASSERT_TRUE(list.has_value());
        auto tcp = idf_cpp::http::TransportTcp::create();
        TEST_ASSERT_TRUE(tcp.has_value());
        TEST_ASSERT_TRUE(list->add("tcp", std::move(*tcp)).has_value());
    }

    const std::size_t heap_before = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
    {
        auto list = idf_cpp::http::TransportList::create();
        TEST_ASSERT_TRUE(list.has_value());
        auto tcp = idf_cpp::http::TransportTcp::create();
        TEST_ASSERT_TRUE(tcp.has_value());
        const auto added = list->add("tcp", std::move(*tcp));
        TEST_ASSERT_TRUE(added.has_value());
        TEST_ASSERT_TRUE(added->is_valid());
        TEST_ASSERT_FALSE(tcp->is_valid());
        TEST_ASSERT_TRUE(list->get("tcp").is_valid());
    }
    const std::size_t heap_after = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);

    TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(static_cast<std::uint32_t>(heap_before),
                                        static_cast<std::uint32_t>(heap_after));
}

TEST_CASE("TransportSsl standalone create and RAII destroy without heap leaks [UT-002]",
          "[http_s1b][S0][QEMU][UT-002]") {
    ensure_tcpip_initialized();

    {
        auto ssl = idf_cpp::http::TransportSsl::create();
        TEST_ASSERT_TRUE(ssl.has_value());
    }

    const std::size_t heap_before = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
    {
        auto ssl = idf_cpp::http::TransportSsl::create();
        TEST_ASSERT_TRUE(ssl.has_value());
        TEST_ASSERT_TRUE(ssl->is_valid());
    }
    const std::size_t heap_after = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);

    TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(static_cast<std::uint32_t>(heap_before),
                                        static_cast<std::uint32_t>(heap_after));
}

TEST_CASE(
    "TransportWs over TransportTcp standalone RAII destroy order without heap leaks [UT-003]",
    "[http_s1b][S0][QEMU][UT-003]") {
    if constexpr (!idf_cpp::http::kWsTransportSupported) {
        TEST_IGNORE_MESSAGE("CONFIG_WS_TRANSPORT=n; UT-003 skipped");
    } else {
        ensure_tcpip_initialized();

        {
            auto tcp = idf_cpp::http::TransportTcp::create();
            TEST_ASSERT_TRUE(tcp.has_value());
            auto ws = idf_cpp::http::TransportWs::create(tcp->view());
            TEST_ASSERT_TRUE(ws.has_value());
            ws->reset();
            tcp->reset();
        }

        const std::size_t heap_before = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
        {
            auto tcp = idf_cpp::http::TransportTcp::create();
            TEST_ASSERT_TRUE(tcp.has_value());
            auto ws = idf_cpp::http::TransportWs::create(tcp->view());
            TEST_ASSERT_TRUE(ws.has_value());
            // Destroy child WS transport before parent TCP transport (LIFO declaration order).
            ws->reset();
            TEST_ASSERT_FALSE(ws->is_valid());
            tcp->reset();
            TEST_ASSERT_FALSE(tcp->is_valid());
        }
        const std::size_t heap_after = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);

        TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
        TEST_ASSERT_GREATER_OR_EQUAL_UINT32(static_cast<std::uint32_t>(heap_before),
                                            static_cast<std::uint32_t>(heap_after));
    }
}

TEST_CASE(
    "TransportList multi-scheme tcp/ssl/ws/wss ownership and RAII destroy without heap leaks [UT-004]",
    "[http_s1b][S0][QEMU][UT-004]") {
    if constexpr (!idf_cpp::http::kWsTransportSupported) {
        TEST_IGNORE_MESSAGE("CONFIG_WS_TRANSPORT=n; UT-004 skipped");
    } else {
        ensure_tcpip_initialized();

        {
            auto list = idf_cpp::http::TransportList::create();
            TEST_ASSERT_TRUE(list.has_value());
            auto tcp = idf_cpp::http::TransportTcp::create();
            TEST_ASSERT_TRUE(tcp.has_value());
            auto tcp_v = list->add("tcp", std::move(*tcp));
            TEST_ASSERT_TRUE(tcp_v.has_value());
            auto ssl = idf_cpp::http::TransportSsl::create();
            TEST_ASSERT_TRUE(ssl.has_value());
            auto ssl_v = list->add("ssl", std::move(*ssl));
            TEST_ASSERT_TRUE(ssl_v.has_value());
            auto ws = idf_cpp::http::TransportWs::create(*tcp_v);
            TEST_ASSERT_TRUE(ws.has_value());
            TEST_ASSERT_TRUE(list->add("ws", std::move(*ws)).has_value());
            auto wss = idf_cpp::http::TransportWs::create(*ssl_v);
            TEST_ASSERT_TRUE(wss.has_value());
            TEST_ASSERT_TRUE(list->add("wss", std::move(*wss)).has_value());
        }

        const std::size_t heap_before = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
        {
            auto list = idf_cpp::http::TransportList::create();
            TEST_ASSERT_TRUE(list.has_value());

            auto tcp = idf_cpp::http::TransportTcp::create();
            TEST_ASSERT_TRUE(tcp.has_value());
            auto tcp_v = list->add("tcp", std::move(*tcp));
            TEST_ASSERT_TRUE(tcp_v.has_value());

            auto ssl = idf_cpp::http::TransportSsl::create();
            TEST_ASSERT_TRUE(ssl.has_value());
            auto ssl_v = list->add("ssl", std::move(*ssl));
            TEST_ASSERT_TRUE(ssl_v.has_value());

            auto ws = idf_cpp::http::TransportWs::create(*tcp_v);
            TEST_ASSERT_TRUE(ws.has_value());
            TEST_ASSERT_TRUE(list->add("ws", std::move(*ws)).has_value());

            auto wss = idf_cpp::http::TransportWs::create(*ssl_v);
            TEST_ASSERT_TRUE(wss.has_value());
            TEST_ASSERT_TRUE(list->add("wss", std::move(*wss)).has_value());

            TEST_ASSERT_TRUE(list->get("tcp").is_valid());
            TEST_ASSERT_TRUE(list->get("ssl").is_valid());
            TEST_ASSERT_TRUE(list->get("ws").is_valid());
            TEST_ASSERT_TRUE(list->get("wss").is_valid());
        }
        const std::size_t heap_after = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);

        TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
        TEST_ASSERT_GREATER_OR_EQUAL_UINT32(static_cast<std::uint32_t>(heap_before),
                                            static_cast<std::uint32_t>(heap_after));
    }
}

// ===========================================================================
// UT-005..UT-010: tcp_transport Loopback Connect, Timeout & Keep-Alive Sockopts
// ===========================================================================
TEST_CASE("TransportTcp loopback connect timeout on full backlog [UT-005]",
          "[http_s1b][S0][QEMU][UT-005]") {
    ensure_tcpip_initialized();

    struct Ut005Ctx {
        WorkerOutcome outcome{};
    } ctx{};

    run_in_worker(
        "ut005_tcp_to",
        +[](Ut005Ctx &c) noexcept {
            idf_cpp::tls::OwnedSocketFd listen_fd{};
            std::uint16_t port = 0U;
            if (!create_loopback_listener(listen_fd, port, 1)) {
                c.outcome.fail("create_loopback_listener failed");
                return;
            }

            std::array<idf_cpp::tls::OwnedSocketFd, 2U> fillers{};
            if (!fill_loopback_backlog(port, fillers)) {
                c.outcome.fail("fill_loopback_backlog failed");
                return;
            }

            auto list = idf_cpp::http::TransportList::create();
            auto tcp = idf_cpp::http::TransportTcp::create();
            if (!list.has_value() || !tcp.has_value()) {
                c.outcome.fail("Failed to create TransportList or TransportTcp");
                return;
            }
            auto tv = list->add("tcp", std::move(*tcp));
            if (!tv.has_value()) {
                c.outcome.fail("TransportList::add(tcp) failed", tv.error().code());
                return;
            }

#if !CONFIG_FREERTOS_SMP
            const TickType_t start = xTaskGetTickCount();
#endif
            const idf_cpp::Status conn_res =
                tv->connect("127.0.0.1", port, std::chrono::milliseconds{200});
#if !CONFIG_FREERTOS_SMP
            const TickType_t elapsed = xTaskGetTickCount() - start;
#endif
            (void)tv->close();

            if (conn_res.has_value()) {
                c.outcome.fail("Expected TransportTcp::connect to time out on full backlog");
                return;
            }
#if !CONFIG_FREERTOS_SMP
            if (elapsed < pdMS_TO_TICKS(150) || elapsed > pdMS_TO_TICKS(600)) {
                c.outcome.fail("TransportTcp timeout duration outside expected [150, 600] ms",
                               static_cast<esp_err_t>(elapsed));
                return;
            }
#endif
        },
        ctx);
}

TEST_CASE("TransportSsl loopback connect timeout on full backlog [UT-006]",
          "[http_s1b][S0][QEMU][UT-006]") {
    ensure_tcpip_initialized();

    struct Ut006Ctx {
        WorkerOutcome outcome{};
    } ctx{};

    run_in_worker(
        "ut006_ssl_to",
        +[](Ut006Ctx &c) noexcept {
            idf_cpp::tls::OwnedSocketFd listen_fd{};
            std::uint16_t port = 0U;
            if (!create_loopback_listener(listen_fd, port, 1)) {
                c.outcome.fail("create_loopback_listener failed");
                return;
            }

            std::array<idf_cpp::tls::OwnedSocketFd, 2U> fillers{};
            if (!fill_loopback_backlog(port, fillers)) {
                c.outcome.fail("fill_loopback_backlog failed");
                return;
            }

            auto list = idf_cpp::http::TransportList::create();
            auto tcp = idf_cpp::http::TransportTcp::create();
            auto ssl = idf_cpp::http::TransportSsl::create();
            if (!list.has_value() || !tcp.has_value() || !ssl.has_value()) {
                c.outcome.fail("Failed to create TransportList / Tcp / Ssl");
                return;
            }
            if (!list->add("tcp", std::move(*tcp)).has_value()) {
                c.outcome.fail("TransportList::add(tcp) failed");
                return;
            }
            auto ssl_v = list->add("ssl", std::move(*ssl));
            if (!ssl_v.has_value()) {
                c.outcome.fail("TransportList::add(ssl) failed", ssl_v.error().code());
                return;
            }

#if !CONFIG_FREERTOS_SMP
            const TickType_t start = xTaskGetTickCount();
#endif
            const idf_cpp::Status conn_res =
                ssl_v->connect("127.0.0.1", port, std::chrono::milliseconds{200});
#if !CONFIG_FREERTOS_SMP
            const TickType_t elapsed = xTaskGetTickCount() - start;
#endif
            (void)ssl_v->close();

            if (conn_res.has_value()) {
                c.outcome.fail("Expected TransportSsl::connect to time out on full backlog");
                return;
            }
#if !CONFIG_FREERTOS_SMP
            if (elapsed < pdMS_TO_TICKS(150) || elapsed > pdMS_TO_TICKS(600)) {
                c.outcome.fail("TransportSsl timeout duration outside expected [150, 600] ms",
                               static_cast<esp_err_t>(elapsed));
                return;
            }
#endif
        },
        ctx);
}

TEST_CASE(
    "TransportTcp keep-alive and lo0 interface socket options on sync and async loopback connect [UT-007]",
    "[http_s1b][S0][QEMU][UT-007]") {
    ensure_tcpip_initialized();

    auto list = idf_cpp::http::TransportList::create();
    TEST_ASSERT_TRUE(list.has_value());
    auto tcp = idf_cpp::http::TransportTcp::create();
    TEST_ASSERT_TRUE(tcp.has_value());

    constexpr idf_cpp::http::TransportKeepAliveConfig kKeepAlive{
        .enabled = true,
        .idle = std::chrono::seconds{4},
        .interval = std::chrono::seconds{5},
        .retry_count = 3,
    };
    TEST_ASSERT_TRUE(tcp->set_keep_alive(kKeepAlive).has_value());
    TEST_ASSERT_TRUE(tcp->set_interface_name("lo0").has_value());

    auto tv = list->add("tcp", std::move(*tcp));
    TEST_ASSERT_TRUE(tv.has_value());

    run_keepalive_loopback_probe("ut007_async", *tv, true, 4, 5, 3, false);
    run_keepalive_loopback_probe("ut007_sync", *tv, false, 4, 5, 3, false);
}

TEST_CASE(
    "TransportSsl keep-alive and lo0 interface socket options on async loopback connect [UT-008]",
    "[http_s1b][S0][QEMU][UT-008]") {
    ensure_tcpip_initialized();

    TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::init().has_value());

    {
        auto list = idf_cpp::http::TransportList::create();
        TEST_ASSERT_TRUE(list.has_value());
        auto ssl = idf_cpp::http::TransportSsl::create();
        TEST_ASSERT_TRUE(ssl.has_value());
        TEST_ASSERT_TRUE(ssl->enable_global_ca_store().has_value());

        constexpr idf_cpp::http::TransportKeepAliveConfig kKeepAlive{
            .enabled = true,
            .idle = std::chrono::seconds{3},
            .interval = std::chrono::seconds{2},
            .retry_count = 4,
        };
        TEST_ASSERT_TRUE(ssl->set_keep_alive(kKeepAlive).has_value());
        TEST_ASSERT_TRUE(ssl->set_interface_name("lo0").has_value());

        auto ssl_v = list->add("ssl", std::move(*ssl));
        TEST_ASSERT_TRUE(ssl_v.has_value());

        // GlobalCaStore::free() must fail with invalid_state while TransportList holds SSL ref
        const auto busy_free = idf_cpp::tls::GlobalCaStore::free();
        TEST_ASSERT_FALSE(busy_free.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_STATE, busy_free.error().code());

        run_keepalive_loopback_probe("ut008_ssl_async", *ssl_v, true, 3, 2, 4, true);
    }

    TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::free().has_value());
}

TEST_CASE(
    "TransportWs keep-alive and lo0 interface socket options on sync loopback connect [UT-009]",
    "[http_s1b][S0][QEMU][UT-009]") {
    if constexpr (!idf_cpp::http::kWsTransportSupported) {
        TEST_IGNORE_MESSAGE("CONFIG_WS_TRANSPORT=n; UT-009 skipped");
    } else {
        ensure_tcpip_initialized();

        auto list = idf_cpp::http::TransportList::create();
        TEST_ASSERT_TRUE(list.has_value());
        auto tcp = idf_cpp::http::TransportTcp::create();
        TEST_ASSERT_TRUE(tcp.has_value());

        constexpr idf_cpp::http::TransportKeepAliveConfig kKeepAlive{
            .enabled = true,
            .idle = std::chrono::seconds{22},
            .interval = std::chrono::seconds{11},
            .retry_count = 33,
        };
        TEST_ASSERT_TRUE(tcp->set_keep_alive(kKeepAlive).has_value());
        TEST_ASSERT_TRUE(tcp->set_interface_name("lo0").has_value());

        auto tcp_v = list->add("tcp", std::move(*tcp));
        TEST_ASSERT_TRUE(tcp_v.has_value());

        auto ws = idf_cpp::http::TransportWs::create(*tcp_v);
        TEST_ASSERT_TRUE(ws.has_value());
        auto ws_v = list->add("ws", std::move(*ws));
        TEST_ASSERT_TRUE(ws_v.has_value());

        // Plain TCP accept closes after sockopt verification without sending HTTP 101 Upgrade.
        run_keepalive_loopback_probe("ut009_ws_sync", *ws_v, false, 22, 11, 33, true);
        (void)tcp_v->close();
    }
}

TEST_CASE(
    "TransportSsl standalone keep-alive and lo0 interface socket options without TransportList [UT-010]",
    "[http_s1b][S0][QEMU][UT-010]") {
    ensure_tcpip_initialized();

    TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::init().has_value());

    {
        auto ssl = idf_cpp::http::TransportSsl::create();
        TEST_ASSERT_TRUE(ssl.has_value());
        TEST_ASSERT_TRUE(ssl->enable_global_ca_store().has_value());

        constexpr idf_cpp::http::TransportKeepAliveConfig kKeepAlive{
            .enabled = true,
            .idle = std::chrono::seconds{4},
            .interval = std::chrono::seconds{2},
            .retry_count = 3,
        };
        TEST_ASSERT_TRUE(ssl->set_keep_alive(kKeepAlive).has_value());
        TEST_ASSERT_TRUE(ssl->set_interface_name("lo0").has_value());

        // GlobalCaStore::free() must fail with invalid_state while standalone TransportSsl holds ref
        const auto busy_free = idf_cpp::tls::GlobalCaStore::free();
        TEST_ASSERT_FALSE(busy_free.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_STATE, busy_free.error().code());

        run_keepalive_loopback_probe("ut010_ssl_ind", ssl->view(), true, 4, 2, 3, true);
    }

    TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::free().has_value());
}

// ===========================================================================
// CPP-01..CPP-06: HttpsServer + HttpClient Roundtrips & C++26 RAII Contracts
// ===========================================================================
TEST_CASE("Stage 1B HTTP RAII default-invalid invariants and static_assert type proofs [CPP-01]",
          "[http_s1b][S0][QEMU][raii][CPP-01]") {
    idf_cpp::http::HttpClient empty_client{};
    TEST_ASSERT_FALSE(empty_client.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_client));
    TEST_ASSERT_NULL(empty_client.native_handle());
    TEST_ASSERT_FALSE(empty_client.view().is_valid());

    idf_cpp::http::HttpsServer empty_server{};
    TEST_ASSERT_FALSE(empty_server.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_server));
    TEST_ASSERT_NULL(empty_server.native_handle());
    TEST_ASSERT_FALSE(empty_server.view().is_valid());

    idf_cpp::http::TransportList empty_list{};
    TEST_ASSERT_FALSE(empty_list.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_list));
    TEST_ASSERT_NULL(empty_list.native_handle());

    idf_cpp::http::TransportHandle empty_handle{};
    TEST_ASSERT_FALSE(empty_handle.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_handle));

    idf_cpp::http::TransportTcp empty_tcp{};
    TEST_ASSERT_FALSE(empty_tcp.is_valid());

    idf_cpp::http::TransportSsl empty_ssl{};
    TEST_ASSERT_FALSE(empty_ssl.is_valid());

    idf_cpp::http::TransportWs empty_ws{};
    TEST_ASSERT_FALSE(empty_ws.is_valid());

    idf_cpp::http::TransportSocksProxy empty_socks{};
    TEST_ASSERT_FALSE(empty_socks.is_valid());
}

TEST_CASE("HttpsServer Insecure mode loopback GET roundtrip via HttpClient [CPP-02]",
          "[http_s1b][S0][QEMU][https_server][CPP-02]") {
    if constexpr (!idf_cpp::http::kHttpsServerEnabled) {
        TEST_IGNORE_MESSAGE("CONFIG_ESP_HTTPS_SERVER_ENABLE=n; CPP-02 skipped");
    } else {
        ensure_tcpip_initialized();

        const auto port_opt = allocate_ephemeral_loopback_port();
        TEST_ASSERT_TRUE(port_opt.has_value());

        idf_cpp::http::HttpsServerConfig srv_cfg{};
        srv_cfg.httpd.ctrl_port = static_cast<std::uint16_t>(idf_cpp::http::kDefaultCtrlPort + 10U);
        srv_cfg.httpd.stack_size = 6144U;
        srv_cfg.transport_mode = idf_cpp::http::HttpsTransportMode::Insecure;
        srv_cfg.port_insecure = *port_opt;

        auto srv_res = idf_cpp::http::HttpsServer::create(srv_cfg);
        TEST_ASSERT_TRUE(srv_res.has_value());
        TEST_ASSERT_TRUE(srv_res->is_valid());

        auto uri_reg = srv_res->view().register_uri_scoped(
            idf_cpp::http::UriConfig{
                .uri = "/hello",
                .method = idf_cpp::http::HttpMethod::Get,
            },
            [](idf_cpp::http::HttpRequest req) noexcept -> idf_cpp::Status {
                return req.send("hello-insecure");
            });
        TEST_ASSERT_TRUE(uri_reg.has_value());

        HttpGetRoundtripCtx cli_ctx{};
        cli_ctx.port = *port_opt;
        cli_ctx.use_tls = false;
        run_in_worker("cpp02_http_get", run_http_get_roundtrip_worker, cli_ctx);

        const std::string_view received{cli_ctx.body_buf.data(), cli_ctx.body_len};
        const bool ok_status = (cli_ctx.status_code == 200);
        const bool ok_body = (received == "hello-insecure");

        uri_reg->reset();
        TEST_ASSERT_TRUE(srv_res->stop().has_value());
        TEST_ASSERT_TRUE(ok_status);
        TEST_ASSERT_TRUE(cli_ctx.complete);
        TEST_ASSERT_TRUE(ok_body);
    }
}

TEST_CASE(
    "HttpsServer Ssl mode loopback HTTPS GET roundtrip via HttpClient and config validation [CPP-03]",
    "[http_s1b][S0][QEMU][https_server][tls][CPP-03]") {
    if constexpr (!idf_cpp::http::kHttpsServerEnabled || !idf_cpp::http::kClientHttpsSupported ||
                  !idf_cpp::tls::caps::kUsingMbedtls) {
        TEST_IGNORE_MESSAGE(
            "CONFIG_ESP_HTTPS_SERVER_ENABLE, HTTPS client, or MbedTLS disabled; CPP-03 skipped");
    } else {
        ensure_tcpip_initialized();
        TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
        set_system_time_valid_for_test_cert();
#endif

        const auto cert_res = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
        const auto key_res = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
        TEST_ASSERT_TRUE(cert_res.has_value());
        TEST_ASSERT_TRUE(key_res.has_value());

        // 1. Validate Ssl mode rejects missing cert/key and password-protected keys cleanly.
        {
            idf_cpp::http::HttpsServerConfig missing_cert_cfg{};
            missing_cert_cfg.transport_mode = idf_cpp::http::HttpsTransportMode::Ssl;
            const auto missing_res = idf_cpp::http::HttpsServer::create(missing_cert_cfg);
            TEST_ASSERT_FALSE(missing_res.has_value());
            TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, missing_res.error().code());

            idf_cpp::http::HttpsServerConfig pw_key_cfg{};
            pw_key_cfg.transport_mode = idf_cpp::http::HttpsTransportMode::Ssl;
            pw_key_cfg.server_cert = *cert_res;
            pw_key_cfg.server_key = idf_cpp::tls::PemOrDerPrivateKey{
                .key = *key_res,
                .password = idf_cpp::core::zstring_view{"secret"},
            };
            const auto pw_res = idf_cpp::http::HttpsServer::create(pw_key_cfg);
            TEST_ASSERT_FALSE(pw_res.has_value());
            TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NOT_SUPPORTED, pw_res.error().code());
        }

        // 2. Full HTTPS 127.0.0.1 roundtrip (8192 B worker task for client TLS stack).
        const auto port_opt = allocate_ephemeral_loopback_port();
        TEST_ASSERT_TRUE(port_opt.has_value());

        idf_cpp::http::HttpsServerConfig srv_cfg{};
        srv_cfg.httpd.ctrl_port = static_cast<std::uint16_t>(idf_cpp::http::kDefaultCtrlPort + 11U);
        srv_cfg.httpd.stack_size = 10240U;
        srv_cfg.transport_mode = idf_cpp::http::HttpsTransportMode::Ssl;
        srv_cfg.server_cert = *cert_res;
        srv_cfg.server_key = idf_cpp::tls::PemOrDerPrivateKey{
            .key = *key_res,
            .password = std::nullopt,
        };
        srv_cfg.port_secure = *port_opt;

        auto srv_res = idf_cpp::http::HttpsServer::create(srv_cfg);
        TEST_ASSERT_TRUE(srv_res.has_value());
        TEST_ASSERT_TRUE(srv_res->is_valid());

        auto uri_reg = srv_res->view().register_uri_scoped(
            idf_cpp::http::UriConfig{
                .uri = "/tls",
                .method = idf_cpp::http::HttpMethod::Get,
            },
            [](idf_cpp::http::HttpRequest req) noexcept -> idf_cpp::Status {
                return req.send("hello-tls");
            });
        TEST_ASSERT_TRUE(uri_reg.has_value());

        HttpGetRoundtripCtx cli_ctx{};
        cli_ctx.port = *port_opt;
        cli_ctx.use_tls = true;
        cli_ctx.ca_cert = *cert_res;
        run_in_worker("cpp03_https_get", run_http_get_roundtrip_worker, cli_ctx);

        const std::string_view received{cli_ctx.body_buf.data(), cli_ctx.body_len};
        const bool ok_status = (cli_ctx.status_code == 200);
        const bool ok_body = (received == "hello-tls");

        uri_reg->reset();
        TEST_ASSERT_TRUE(srv_res->stop().has_value());
        TEST_ASSERT_TRUE(ok_status);
        TEST_ASSERT_TRUE(cli_ctx.complete);
        TEST_ASSERT_TRUE(ok_body);
    }
}

TEST_CASE("TransportWs default config regression (AUD-HTTP1B-001) and empty set_path rejection [CPP-04]",
          "[http_s1b][S0][QEMU][ws][CPP-04]") {
    if constexpr (!idf_cpp::http::kWsTransportSupported) {
        TEST_IGNORE_MESSAGE("CONFIG_WS_TRANSPORT=n; CPP-04 skipped");
    } else {
        ensure_tcpip_initialized();

        auto tcp = idf_cpp::http::TransportTcp::create();
        TEST_ASSERT_TRUE(tcp.has_value());

        // Regression check for AUD-HTTP1B-001: default TransportWsConfig{} must succeed.
        auto ws = idf_cpp::http::TransportWs::create(tcp->view());
        TEST_ASSERT_TRUE(ws.has_value());
        TEST_ASSERT_TRUE(ws->is_valid());

        const idf_cpp::Status empty_path = ws->set_path("");
        TEST_ASSERT_FALSE(empty_path.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, empty_path.error().code());

        TEST_ASSERT_TRUE(ws->set_path("/ws-endpoint").has_value());
        TEST_ASSERT_TRUE(ws->set_subprotocol(idf_cpp::core::zstring_view{"chat"}).has_value());
        TEST_ASSERT_TRUE(ws->set_subprotocol(std::nullopt).has_value());
        TEST_ASSERT_TRUE(ws->set_user_agent(idf_cpp::core::zstring_view{"esp-idf-cpp/1.0"}).has_value());
        TEST_ASSERT_TRUE(ws->set_headers(idf_cpp::core::zstring_view{"X-WS-Test: 1\r\n"}).has_value());
        TEST_ASSERT_TRUE(ws->set_auth(idf_cpp::core::zstring_view{"dXNlcjpwYXNz"}).has_value());

        ws->reset();
        tcp->reset();
    }
}

TEST_CASE("HttpClientView last_tls_error pre-connect invalid_state and view operations [CPP-05]",
          "[http_s1b][S0][QEMU][view][CPP-05]") {
    ensure_tcpip_initialized();

    // Invalid view returns error cleanly.
    idf_cpp::http::HttpClientView invalid_view{};
    const auto invalid_tls_err = invalid_view.last_tls_error();
    TEST_ASSERT_FALSE(invalid_tls_err.has_value());

    idf_cpp::http::HttpClientConfig cfg{};
    cfg.url = idf_cpp::core::zstring_view{"https://127.0.0.1/status"};
    auto client_res = idf_cpp::http::HttpClient::create(std::move(cfg));
    TEST_ASSERT_TRUE(client_res.has_value());

    const idf_cpp::http::HttpClientView view = client_res->view();
    TEST_ASSERT_TRUE(view.is_valid());
    TEST_ASSERT_EQUAL_PTR(client_res->native_handle(), view.native_handle());

    // Before connect, last_tls_error() must return Error::invalid_state().
    const auto view_tls_err = view.last_tls_error();
    TEST_ASSERT_FALSE(view_tls_err.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_STATE, view_tls_err.error().code());

    const auto client_tls_err = client_res->last_tls_error();
    TEST_ASSERT_FALSE(client_tls_err.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_STATE, client_tls_err.error().code());

    // View post-field & state roundtrip (including AUD-HTTP1B-L4-001 idempotent clear & Content-Type)
    constexpr std::string_view kPayload{"payload=123"};
    TEST_ASSERT_TRUE(view.set_method(idf_cpp::http::HttpMethod::Post).has_value());
    // Fresh-client clear_post_field() & empty set_post_field() must be idempotent even with no Content-Type
    TEST_ASSERT_TRUE(view.clear_post_field().has_value());
    TEST_ASSERT_TRUE(view.set_post_field(std::string_view{}).has_value());

    TEST_ASSERT_TRUE(view.set_post_field(kPayload).has_value());
    const auto default_ct = view.get_header("Content-Type");
    TEST_ASSERT_TRUE(default_ct.has_value());
    TEST_ASSERT_TRUE(*default_ct == "application/x-www-form-urlencoded");

    const auto pf = view.get_post_field();
    TEST_ASSERT_TRUE(pf.has_value());
    TEST_ASSERT_EQUAL_UINT32(static_cast<std::uint32_t>(kPayload.size()),
                             static_cast<std::uint32_t>(pf->size()));
    TEST_ASSERT_EQUAL_MEMORY(kPayload.data(), pf->data(), kPayload.size());

    // Custom Content-Type must be preserved when setting a new post field
    TEST_ASSERT_TRUE(view.set_header(idf_cpp::core::zstring_view{"Content-Type"},
                                     idf_cpp::core::zstring_view{"application/json"})
                         .has_value());
    TEST_ASSERT_TRUE(view.set_post_field(std::string_view{"{\"ok\":true}"}).has_value());
    const auto custom_ct = view.get_header("Content-Type");
    TEST_ASSERT_TRUE(custom_ct.has_value());
    TEST_ASSERT_TRUE(*custom_ct == "application/json");

    // Double clear_post_field() must remain idempotent
    TEST_ASSERT_TRUE(view.clear_post_field().has_value());
    TEST_ASSERT_TRUE(view.clear_post_field().has_value());

    // HttpClient with use_global_ca_store=true must lock GlobalCaStore::free() until destroyed
    TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::init().has_value());
    {
        idf_cpp::http::HttpClientConfig gca_cfg{};
        gca_cfg.url = idf_cpp::core::zstring_view{"https://127.0.0.1/status"};
        gca_cfg.use_global_ca_store = true;
        auto gca_cli = idf_cpp::http::HttpClient::create(std::move(gca_cfg));
        TEST_ASSERT_TRUE(gca_cli.has_value());
        const auto busy_st = idf_cpp::tls::GlobalCaStore::free();
        TEST_ASSERT_FALSE(busy_st.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_STATE, busy_st.error().code());
    }
    TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::free().has_value());
    TEST_ASSERT_TRUE(view.set_timeout(std::chrono::milliseconds{1500}).has_value());
    TEST_ASSERT_EQUAL_INT(-1, view.get_socket());
    TEST_ASSERT_EQUAL_INT(static_cast<int>(idf_cpp::http::HttpClientState::Init),
                          static_cast<int>(view.state()));
}

TEST_CASE(
    "Transport into_handle type-erasure, TransportList clean/get, SocksProxy, and error mapping [CPP-06]",
    "[http_s1b][S0][QEMU][transport][CPP-06]") {
    ensure_tcpip_initialized();

    // Error code mapping fidelity
    TEST_ASSERT_TRUE(
        idf_cpp::http::translate_transport_error(idf_cpp::http::TcpTransportError::ConnectionTimeout) ==
        idf_cpp::http::errc::tcp_transport_connection_timeout);
    TEST_ASSERT_TRUE(idf_cpp::http::translate_transport_error(
                         idf_cpp::http::TcpTransportError::ConnectionClosedByFin) ==
                     idf_cpp::http::errc::tcp_transport_connection_closed_by_fin);
    TEST_ASSERT_TRUE(
        idf_cpp::http::translate_transport_error(idf_cpp::http::TcpTransportError::ConnectionFailed) ==
        idf_cpp::http::errc::tcp_transport_connection_failed);
    TEST_ASSERT_TRUE(idf_cpp::http::translate_transport_error(idf_cpp::http::TcpTransportError::NoMem) ==
                     idf_cpp::http::errc::tcp_transport_no_mem);
    TEST_ASSERT_TRUE((idf_cpp::http::WsTransportOpcode::Fin | idf_cpp::http::WsTransportOpcode::Text) !=
                     idf_cpp::http::WsTransportOpcode::None);

    auto list = idf_cpp::http::TransportList::create();
    TEST_ASSERT_TRUE(list.has_value());

    auto tcp = idf_cpp::http::TransportTcp::create();
    TEST_ASSERT_TRUE(tcp.has_value());
    idf_cpp::http::TransportHandle erased_tcp = std::move(*tcp).into_handle();
    TEST_ASSERT_FALSE(tcp->is_valid());
    TEST_ASSERT_TRUE(erased_tcp.is_valid());

    auto added_tcp = list->add("tcp", std::move(erased_tcp));
    TEST_ASSERT_TRUE(added_tcp.has_value());
    TEST_ASSERT_FALSE(erased_tcp.is_valid());
    TEST_ASSERT_TRUE(list->get("tcp").is_valid());
    TEST_ASSERT_FALSE(list->get("missing").is_valid());

    if constexpr (idf_cpp::http::kSocksProxySupported) {
        // Invalid parent must fail cleanly
        const auto bad_socks = idf_cpp::http::TransportSocksProxy::create(
            idf_cpp::http::TransportView{},
            idf_cpp::http::SocksProxyConfig{.address = "127.0.0.1", .port = 1080});
        TEST_ASSERT_FALSE(bad_socks.has_value());

        auto socks = idf_cpp::http::TransportSocksProxy::create(
            *added_tcp,
            idf_cpp::http::SocksProxyConfig{.address = "127.0.0.1", .port = 1080});
        TEST_ASSERT_TRUE(socks.has_value());
        TEST_ASSERT_TRUE(list->add("socks", std::move(*socks)).has_value());
        TEST_ASSERT_TRUE(list->get("socks").is_valid());
    }

    TEST_ASSERT_TRUE(list->clean().has_value());
    TEST_ASSERT_FALSE(list->get("tcp").is_valid());
}

// ===========================================================================
// CPP-07: HttpsSessionView invalid invariants, Insecure fail-closed & slot pool
// ===========================================================================
TEST_CASE(
    "HttpsServer session callback rejects Insecure mode, invalid view, and reclaims slots [CPP-07]",
    "[http_s1b][S0][QEMU][https_server][CPP-07]") {
    idf_cpp::http::HttpsSessionView empty_view{};
    TEST_ASSERT_FALSE(empty_view.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_view));
    TEST_ASSERT_EQUAL_INT(static_cast<int>(idf_cpp::http::HttpsSessionEvent::Error),
                          static_cast<int>(empty_view.event()));
    TEST_ASSERT_NULL(empty_view.native_tls_handle());
    TEST_ASSERT_NULL(empty_view.ssl_userdata());

    const auto fd_res = empty_view.sock_fd();
    TEST_ASSERT_FALSE(fd_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_STATE, fd_res.error().code());

    TEST_ASSERT_FALSE(empty_view.peer_cert_der().has_value());
    const auto sha_res = empty_view.peer_cert_sha256();
    TEST_ASSERT_FALSE(sha_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NOT_FOUND, sha_res.error().code());
    TEST_ASSERT_FALSE(empty_view.ciphersuite().has_value());

    if constexpr (!idf_cpp::http::kHttpsServerEnabled) {
        TEST_IGNORE_MESSAGE("CONFIG_ESP_HTTPS_SERVER_ENABLE=n; CPP-07 runtime checks skipped");
    } else {
        ensure_tcpip_initialized();

        // Fail-closed: non-empty callback must be rejected in Insecure transport mode.
        {
            const auto port_opt = allocate_ephemeral_loopback_port();
            TEST_ASSERT_TRUE(port_opt.has_value());

            idf_cpp::http::HttpsServerConfig insecure_cfg{};
            insecure_cfg.httpd.ctrl_port =
                static_cast<std::uint16_t>(idf_cpp::http::kDefaultCtrlPort + 12U);
            insecure_cfg.httpd.stack_size = 6144U;
            insecure_cfg.transport_mode = idf_cpp::http::HttpsTransportMode::Insecure;
            insecure_cfg.port_insecure = *port_opt;

            const auto rejected = idf_cpp::http::HttpsServer::create(
                insecure_cfg, [](const idf_cpp::http::HttpsSessionView &) noexcept {});
            TEST_ASSERT_FALSE(rejected.has_value());
            TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, rejected.error().code());

            // Empty callback in Insecure mode remains permitted.
            auto accepted = idf_cpp::http::HttpsServer::create(
                insecure_cfg, idf_cpp::http::HttpsSessionCallback{});
            TEST_ASSERT_TRUE(accepted.has_value());
            TEST_ASSERT_TRUE(accepted->stop().has_value());
        }

        // Sequential create/stop and destructor teardown past kMaxHttpsSessionCallbackSlots (8).
        const auto cert_res =
            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
        const auto key_res =
            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
        TEST_ASSERT_TRUE(cert_res.has_value());
        TEST_ASSERT_TRUE(key_res.has_value());

        constexpr std::size_t kIterations = idf_cpp::http::kMaxHttpsSessionCallbackSlots + 2U;
        for (std::size_t i = 0U; i < kIterations; ++i) {
            const auto port_opt = allocate_ephemeral_loopback_port();
            TEST_ASSERT_TRUE(port_opt.has_value());

            idf_cpp::http::HttpsServerConfig cfg{};
            cfg.httpd.ctrl_port =
                static_cast<std::uint16_t>(idf_cpp::http::kDefaultCtrlPort + 13U);
            cfg.httpd.stack_size = 6144U;
            cfg.transport_mode = idf_cpp::http::HttpsTransportMode::Ssl;
            cfg.server_cert = *cert_res;
            cfg.server_key = idf_cpp::tls::PemOrDerPrivateKey{
                .key = *key_res,
                .password = std::nullopt,
            };
            cfg.port_secure = *port_opt;

            auto srv_res = idf_cpp::http::HttpsServer::create(
                cfg, [](const idf_cpp::http::HttpsSessionView &) noexcept {});
            TEST_ASSERT_TRUE(srv_res.has_value());
            TEST_ASSERT_TRUE(srv_res->is_valid());
            if ((i % 2U) == 0U) {
                TEST_ASSERT_TRUE(srv_res->stop().has_value());
            }
            // Odd iterations exercise ~HttpsServer() destructor teardown.
        }
    }
}

// ===========================================================================
// CPP-08: Loopback mTLS user_cb (Create / Close / Error) + DER & SHA-256
// ===========================================================================
TEST_CASE(
    "HttpsServer mTLS user_cb delivers Create/Close/Error with peer cert DER and SHA-256 [CPP-08]",
    "[http_s1b][S0][QEMU][https_server][tls][CPP-08]") {
    if constexpr (!idf_cpp::http::kHttpsServerEnabled || !idf_cpp::http::kClientHttpsSupported ||
                  !idf_cpp::tls::caps::kUsingMbedtls) {
        TEST_IGNORE_MESSAGE(
            "CONFIG_ESP_HTTPS_SERVER_ENABLE, HTTPS client, or MbedTLS disabled; CPP-08 skipped");
    } else {
        ensure_tcpip_initialized();
        TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
        set_system_time_valid_for_test_cert();
#endif

        const auto srv_cert =
            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
        const auto srv_key =
            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
        const auto trusted_cert =
            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTrustedClientCertPem});
        const auto trusted_key =
            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTrustedClientKeyPem});
        const auto untrusted_cert =
            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kUntrustedClientCertPem});
        const auto untrusted_key =
            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kUntrustedClientKeyPem});
        TEST_ASSERT_TRUE(srv_cert.has_value());
        TEST_ASSERT_TRUE(srv_key.has_value());
        TEST_ASSERT_TRUE(trusted_cert.has_value());
        TEST_ASSERT_TRUE(trusted_key.has_value());
        TEST_ASSERT_TRUE(untrusted_cert.has_value());
        TEST_ASSERT_TRUE(untrusted_key.has_value());

        struct SessionAudit {
            int sentinel_userdata{0x5A3C};
            std::atomic<int> create_count{0};
            std::atomic<int> close_count{0};
            std::atomic<int> error_count{0};
            std::atomic<int> last_create_fd{-1};
            std::atomic<int> handler_req_fd{-1};
            std::atomic<bool> userdata_ok{true};
            std::atomic<bool> create_tls_ok{false};
            std::atomic<bool> create_cipher_ok{false};
            std::atomic<bool> create_der_matched{false};
            std::atomic<bool> create_sha_matched{false};
            std::atomic<bool> create_cert_absent_when_disabled{false};
            std::atomic<bool> error_fd_ok{false};
            std::atomic<bool> error_tls_ok{false};
            std::atomic<bool> error_no_cert{false};
            std::atomic<bool> error_no_cipher{false};
            SemaphoreHandle_t close_sem{nullptr};
        };

        SessionAudit audit{};
        audit.close_sem = xSemaphoreCreateCounting(8, 0);
        TEST_ASSERT_NOT_NULL(audit.close_sem);

        const auto port_opt = allocate_ephemeral_loopback_port();
        TEST_ASSERT_TRUE(port_opt.has_value());

        idf_cpp::http::HttpsServerConfig srv_cfg{};
        srv_cfg.httpd.ctrl_port = static_cast<std::uint16_t>(idf_cpp::http::kDefaultCtrlPort + 14U);
        srv_cfg.httpd.stack_size = 10240U;
        srv_cfg.transport_mode = idf_cpp::http::HttpsTransportMode::Ssl;
        srv_cfg.server_cert = *srv_cert;
        srv_cfg.server_key = idf_cpp::tls::PemOrDerPrivateKey{
            .key = *srv_key,
            .password = std::nullopt,
        };
        srv_cfg.client_ca_cert = *trusted_cert;
        srv_cfg.client_cert_authmode_optional = false; // Mandatory mTLS
        srv_cfg.port_secure = *port_opt;
        srv_cfg.ssl_userdata = &audit.sentinel_userdata;

        auto created_srv = idf_cpp::http::HttpsServer::create(
            srv_cfg, [&audit](const idf_cpp::http::HttpsSessionView &sess) noexcept {
                if (sess.ssl_userdata() != &audit.sentinel_userdata) {
                    audit.userdata_ok.store(false, std::memory_order_release);
                }
                switch (sess.event()) {
                case idf_cpp::http::HttpsSessionEvent::Create: {
                    const auto fd = sess.sock_fd();
                    if (fd.has_value() && *fd >= 0) {
                        audit.last_create_fd.store(*fd, std::memory_order_release);
                    }
                    audit.create_tls_ok.store(sess.is_valid() && sess.native_tls_handle() != nullptr,
                                              std::memory_order_release);
                    const auto cs = sess.ciphersuite();
                    audit.create_cipher_ok.store(cs.has_value() && !cs->empty(),
                                                 std::memory_order_release);

                    const auto der = sess.peer_cert_der();
                    const auto sha = sess.peer_cert_sha256();
                    if constexpr (idf_cpp::http::kHttpsKeepPeerCertificateEnabled) {
                        const bool der_ok =
                            der.has_value() && der->size() == kTrustedClientCertDer.size() &&
                            std::memcmp(der->data(), kTrustedClientCertDer.data(),
                                        kTrustedClientCertDer.size()) == 0;
                        const bool sha_ok =
                            sha.has_value() &&
                            std::memcmp(sha->data(), kTrustedClientCertSha256.data(),
                                        kTrustedClientCertSha256.size()) == 0;
                        audit.create_der_matched.store(der_ok, std::memory_order_release);
                        audit.create_sha_matched.store(sha_ok, std::memory_order_release);
                    } else {
                        audit.create_cert_absent_when_disabled.store(
                            !der.has_value() && !sha.has_value() &&
                                sha.error().code() == ESP_ERR_NOT_FOUND,
                            std::memory_order_release);
                    }
                    audit.create_count.fetch_add(1, std::memory_order_acq_rel);
                    break;
                }
                case idf_cpp::http::HttpsSessionEvent::Close:
                    audit.close_count.fetch_add(1, std::memory_order_acq_rel);
                    (void)xSemaphoreGive(audit.close_sem);
                    break;
                case idf_cpp::http::HttpsSessionEvent::Error: {
                    const auto fd = sess.sock_fd();
                    audit.error_fd_ok.store(fd.has_value() && *fd >= 0, std::memory_order_release);
                    audit.error_tls_ok.store(sess.is_valid() && sess.native_tls_handle() != nullptr,
                                             std::memory_order_release);
                    const auto der = sess.peer_cert_der();
                    const auto sha = sess.peer_cert_sha256();
                    audit.error_no_cert.store(!der.has_value() && !sha.has_value() &&
                                                  sha.error().code() == ESP_ERR_NOT_FOUND,
                                              std::memory_order_release);
                    audit.error_no_cipher.store(!sess.ciphersuite().has_value(),
                                                std::memory_order_release);
                    audit.error_count.fetch_add(1, std::memory_order_acq_rel);
                    break;
                }
                }
            });
        TEST_ASSERT_TRUE(created_srv.has_value());

        // Move server immediately to confirm heap-pinned callback storage survives moves.
        idf_cpp::http::HttpsServer server = std::move(*created_srv);
        TEST_ASSERT_TRUE(server.is_valid());

        auto uri_reg = server.view().register_uri_scoped(
            idf_cpp::http::UriConfig{
                .uri = "/mtls",
                .method = idf_cpp::http::HttpMethod::Get,
            },
            [&audit](idf_cpp::http::HttpRequest req) noexcept -> idf_cpp::Status {
                audit.handler_req_fd.store(req.sock_fd(), std::memory_order_release);
                return req.send("mtls-ok");
            });
        TEST_ASSERT_TRUE(uri_reg.has_value());

        // Subcase A: Trusted mTLS client GET -> Create + Close with exact DER & SHA-256.
        struct MtlsClientCtx {
            WorkerOutcome outcome{};
            std::uint16_t port{0U};
            std::optional<idf_cpp::tls::PemView> ca_cert{};
            std::optional<idf_cpp::tls::PemView> client_cert{};
            std::optional<idf_cpp::tls::PemView> client_key{};
            int status_code{0};
            std::array<char, 32U> body_buf{};
            std::size_t body_len{0U};
            bool expect_success{true};
        };

        void (*mtls_worker)(MtlsClientCtx &) noexcept = [](MtlsClientCtx &ctx) noexcept {
#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
            set_system_time_valid_for_test_cert();
#endif
            std::array<char, 64U> url_buf{};
            const int n = std::snprintf(url_buf.data(), url_buf.size(),
                                        "https://127.0.0.1:%u/mtls",
                                        static_cast<unsigned>(ctx.port));
            if (n <= 0 || static_cast<std::size_t>(n) >= url_buf.size()) {
                ctx.outcome.fail("Failed to format mTLS URL");
                return;
            }
            idf_cpp::http::HttpClientConfig cfg{};
            cfg.url = idf_cpp::core::zstring_view::from_c_str(url_buf.data());
            cfg.timeout = std::chrono::milliseconds{15000};
            cfg.ca_cert = *ctx.ca_cert;
            cfg.client_cert = *ctx.client_cert;
            cfg.client_key = idf_cpp::tls::PemOrDerPrivateKey{
                .key = *ctx.client_key,
                .password = std::nullopt,
            };
            cfg.skip_cert_common_name_check = true;
            cfg.event_handler =
                [&ctx](const idf_cpp::http::HttpClientEvent &evt) noexcept -> idf_cpp::Status {
                if (evt.id == idf_cpp::http::HttpClientEventId::OnData && !evt.data.empty()) {
                    const std::size_t avail = ctx.body_buf.size() - ctx.body_len;
                    const std::size_t to_copy = evt.data.size() < avail ? evt.data.size() : avail;
                    if (to_copy > 0U) {
                        std::memcpy(ctx.body_buf.data() + ctx.body_len, evt.data.data(), to_copy);
                        ctx.body_len += to_copy;
                    }
                }
                return {};
            };

            auto cli = idf_cpp::http::HttpClient::create(std::move(cfg));
            if (!cli.has_value()) {
                ctx.outcome.fail("HttpClient::create failed", cli.error().code());
                return;
            }
            const idf_cpp::Status st = cli->perform();
            if (ctx.expect_success) {
                if (!st.has_value()) {
                    ctx.outcome.fail("Expected mTLS GET to succeed", st.error().code());
                    return;
                }
                ctx.status_code = cli->status_code();
            } else if (st.has_value()) {
                ctx.outcome.fail("Expected untrusted mTLS GET to fail");
                return;
            }
        };

        {
            MtlsClientCtx good_ctx{};
            good_ctx.port = *port_opt;
            good_ctx.ca_cert = *srv_cert;
            good_ctx.client_cert = *trusted_cert;
            good_ctx.client_key = *trusted_key;
            good_ctx.expect_success = true;
            run_in_worker("cpp08_mtls_ok", mtls_worker, good_ctx);

            const bool close_seen =
                (xSemaphoreTake(audit.close_sem, pdMS_TO_TICKS(5000)) == pdTRUE);
            const std::string_view body{good_ctx.body_buf.data(), good_ctx.body_len};

            TEST_ASSERT_EQUAL_INT(200, good_ctx.status_code);
            TEST_ASSERT_TRUE(body == "mtls-ok");
            TEST_ASSERT_TRUE(audit.userdata_ok.load(std::memory_order_acquire));
            TEST_ASSERT_EQUAL_INT(1, audit.create_count.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(close_seen);
            TEST_ASSERT_EQUAL_INT(1, audit.close_count.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(audit.create_tls_ok.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(audit.create_cipher_ok.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(audit.last_create_fd.load(std::memory_order_acquire) >= 0);
            TEST_ASSERT_EQUAL_INT(audit.last_create_fd.load(std::memory_order_acquire),
                                  audit.handler_req_fd.load(std::memory_order_acquire));

            if constexpr (idf_cpp::http::kHttpsKeepPeerCertificateEnabled) {
                TEST_ASSERT_TRUE(audit.create_der_matched.load(std::memory_order_acquire));
                TEST_ASSERT_TRUE(audit.create_sha_matched.load(std::memory_order_acquire));
            } else {
                TEST_ASSERT_TRUE(
                    audit.create_cert_absent_when_disabled.load(std::memory_order_acquire));
            }
        }

        // Subcase B: Untrusted client cert -> Error callback with nullopt peer cert & ciphersuite.
        {
            MtlsClientCtx bad_ctx{};
            bad_ctx.port = *port_opt;
            bad_ctx.ca_cert = *srv_cert;
            bad_ctx.client_cert = *untrusted_cert;
            bad_ctx.client_key = *untrusted_key;
            bad_ctx.expect_success = false;
            run_in_worker("cpp08_mtls_bad", mtls_worker, bad_ctx);

            // Brief yield so httpd finishes fail: path before assertions.
            for (int wait = 0;
                 wait < 50 && audit.error_count.load(std::memory_order_acquire) == 0; ++wait) {
                vTaskDelay(pdMS_TO_TICKS(20));
            }

            TEST_ASSERT_EQUAL_INT(1, audit.error_count.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(audit.error_fd_ok.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(audit.error_tls_ok.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(audit.error_no_cert.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(audit.error_no_cipher.load(std::memory_order_acquire));
            TEST_ASSERT_TRUE(audit.userdata_ok.load(std::memory_order_acquire));
        }

        // Subcase C: Active session stays open across server.stop() -> Close fires safely.
        {
            struct HoldConnCtx {
                WorkerOutcome outcome{};
                std::uint16_t port{0U};
                std::optional<idf_cpp::tls::PemView> ca_cert{};
                std::optional<idf_cpp::tls::PemView> client_cert{};
                std::optional<idf_cpp::tls::PemView> client_key{};
                SemaphoreHandle_t connected_sem{nullptr};
                SemaphoreHandle_t release_sem{nullptr};
                SemaphoreHandle_t done_sem{nullptr};
            } hold_ctx{};

            hold_ctx.port = *port_opt;
            hold_ctx.ca_cert = *srv_cert;
            hold_ctx.client_cert = *trusted_cert;
            hold_ctx.client_key = *trusted_key;
            hold_ctx.connected_sem = xSemaphoreCreateBinary();
            hold_ctx.release_sem = xSemaphoreCreateBinary();
            hold_ctx.done_sem = xSemaphoreCreateBinary();
            TEST_ASSERT_NOT_NULL(hold_ctx.connected_sem);
            TEST_ASSERT_NOT_NULL(hold_ctx.release_sem);
            TEST_ASSERT_NOT_NULL(hold_ctx.done_sem);

            WorkerDispatch hold_dispatch{
                .fn =
                    [](void *raw) noexcept {
                        auto *c = static_cast<HoldConnCtx *>(raw);
#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
                        set_system_time_valid_for_test_cert();
#endif
                        idf_cpp::tls::TlsConfig tls_cfg{};
                        tls_cfg.ca_cert = *c->ca_cert;
                        tls_cfg.client_cert = *c->client_cert;
                        tls_cfg.client_key = idf_cpp::tls::PemOrDerPrivateKey{
                            .key = *c->client_key,
                            .password = std::nullopt,
                        };
                        tls_cfg.skip_common_name = true;
                        tls_cfg.timeout = std::chrono::milliseconds{15000};

                        auto sess =
                            idf_cpp::tls::TlsClientSession::connect_sync("127.0.0.1", c->port,
                                                                         tls_cfg);
                        if (!sess.has_value()) {
                            c->outcome.fail("Hold TLS client connect_sync failed",
                                            sess.error().esp_err);
                            (void)xSemaphoreGive(c->connected_sem);
                            return;
                        }
                        (void)xSemaphoreGive(c->connected_sem);
                        (void)xSemaphoreTake(c->release_sem, pdMS_TO_TICKS(10000));
                        sess->close();
                    },
                .arg = &hold_ctx,
                .done_sem = hold_ctx.done_sem,
            };

            const BaseType_t ok_task =
                xTaskCreate(worker_trampoline, "cpp08_hold", kWorkerStackBytes, &hold_dispatch, 5,
                            nullptr);
            TEST_ASSERT_EQUAL(pdPASS, ok_task);

            const bool connected =
                (xSemaphoreTake(hold_ctx.connected_sem, pdMS_TO_TICKS(15000)) == pdTRUE) &&
                hold_ctx.outcome.ok;
            // Wait briefly for httpd_ssl_open() to complete Create callback on server task.
            for (int wait = 0;
                 connected && wait < 50 &&
                 audit.create_count.load(std::memory_order_acquire) < 2;
                 ++wait) {
                vTaskDelay(pdMS_TO_TICKS(20));
            }

            // Stop server while client TLS connection is actively open -> Close must fire inside stop().
            uri_reg->reset();
            const idf_cpp::Status stop_st = server.stop();
            const int closes_after_stop = audit.close_count.load(std::memory_order_acquire);

            (void)xSemaphoreGive(hold_ctx.release_sem);
            const BaseType_t done_ok = xSemaphoreTake(hold_ctx.done_sem, pdMS_TO_TICKS(10000));
            vSemaphoreDelete(hold_ctx.connected_sem);
            vSemaphoreDelete(hold_ctx.release_sem);
            vSemaphoreDelete(hold_ctx.done_sem);
            vSemaphoreDelete(audit.close_sem);

            TEST_ASSERT_TRUE(connected);
            TEST_ASSERT_EQUAL(pdTRUE, done_ok);
            TEST_ASSERT_TRUE(stop_st.has_value());
            TEST_ASSERT_EQUAL_INT(2, audit.create_count.load(std::memory_order_acquire));
            TEST_ASSERT_EQUAL_INT(2, closes_after_stop);
            TEST_ASSERT_TRUE(audit.userdata_ok.load(std::memory_order_acquire));
        }
    }
}
