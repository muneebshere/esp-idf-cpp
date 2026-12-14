// Leg 3 Independent Blind Test Mirror (ADR-007) — Stage 1A.3 Provisioning (`idf_cpp_prov`)
//
// Mirrored Coverage Mapping (29 / 29 active S0-compatible `protocomm` TEST_CASEs + C++26 Middle Way 1 & Transports):
// +--------+----------------------------------------+-----------------------------------------------------------------------------+-----------------------------------------------+
// | ID     | Original ESP-IDF v6.1 Source           | Mirrored C++26 TEST_CASE / Static Proof                                     | Tags                                          |
// +--------+----------------------------------------+-----------------------------------------------------------------------------+-----------------------------------------------+
// | TC-001 | test_protocomm.c:1124                  | Protocomm leak test across Sec0 & Sec1 scenarios (heap delta == 0)          | [prov][S0][QEMU][TC-001]                      |
// | TC-002 | test_protocomm.c:1164                  | Security 0 basic test (test-ver + 512B plaintext echo via ProtocommDirect)  | [prov][S0][QEMU][TC-002]                      |
// | TC-003 | test_protocomm.c:1169                  | Security 1 basic test (Curve25519 + PoP + AES-256-CTR 512B encrypted echo)  | [prov][S0][QEMU][TC-003]                      |
// | TC-004 | test_protocomm.c:1174                  | Security 1 no encryption test (plaintext rejected/mismatched post-handshake)| [prov][S0][QEMU][TC-004]                      |
// | TC-005 | test_protocomm.c:1179                  | Security 1 session overflow test (unopened session2 rejected)               | [prov][S0][QEMU][TC-005]                      |
// | TC-006 | test_protocomm.c:1184                  | Security 1 wrong PoP test ('wrong pop' vs 'test pop' rejected)              | [prov][S0][QEMU][TC-006]                      |
// | TC-007 | test_protocomm.c:1189                  | Security 1 insecure client test (unopened session sec & ep rejected)        | [prov][S0][QEMU][TC-007]                      |
// | TC-008 | test_protocomm.c:1194                  | Security 1 weak session test (all-zero 32B client_pubkey rejected)          | [prov][S0][QEMU][TC-008]                      |
// | TC-009 | test_security1.c:88                    | Sec1 cmd0 missing sc0 payload NULL dereference rejection                    | [prov][S0][QEMU][sec1][TC-009]                |
// | TC-010 | test_security1.c:159                   | Sec1 cmd0 msg with sc1 payload oneof type confusion rejection               | [prov][S0][QEMU][sec1][TC-010]                |
// | TC-011 | test_security1.c:223                   | Sec1 cmd1 missing sc1 payload NULL dereference rejection                    | [prov][S0][QEMU][sec1][TC-011]                |
// | TC-012 | test_security1.c:294                   | Sec1 cmd1 msg with sc0 payload oneof type confusion rejection               | [prov][S0][QEMU][sec1][TC-012]                |
// | TC-013 | test_security1.c:371                   | Sec1 sec2 payload with sec_ver=1 cross-scheme type confusion rejection      | [prov][S0][QEMU][sec1][TC-013]                |
// | TC-014 | test_security2.c:151                   | Sec2 cmd0 oversized 65537B username uint16 truncation rejection             | [prov][S0][QEMU][sec2][TC-014]                |
// | TC-015 | test_security2.c:224                   | Sec2 cmd0 missing sc0 payload NULL dereference rejection                    | [prov][S0][QEMU][sec2][TC-015]                |
// | TC-016 | test_security2.c:302                   | Sec2 cmd0 msg with sc1 payload oneof type confusion rejection               | [prov][S0][QEMU][sec2][TC-016]                |
// | TC-017 | test_security2.c:383                   | Sec2 cmd1 msg with sc0 payload oneof type confusion rejection               | [prov][S0][QEMU][sec2][TC-017]                |
// | TC-018 | test_security2.c:460                   | Sec2 sec1 payload with sec_ver=2 cross-scheme type confusion rejection      | [prov][S0][QEMU][sec2][TC-018]                |
// | TC-019 | test_srp.c:282                         | SRP init and free test via Srp6aContext::create()                           | [prov][S0][QEMU][srp][TC-019]                 |
// | TC-020 | test_srp.c:287                         | SRP generate salt and verifier test via SrpSaltVerifier::generate()         | [prov][S0][QEMU][srp][TC-020]                 |
// | TC-021 | test_srp.c:292                         | SRP set salt and verifier test + 384B server pubkey B                       | [prov][S0][QEMU][srp][TC-021]                 |
// | TC-022 | test_srp.c:297                         | SRP server public key from credentials test (16B salt, 384B B)              | [prov][S0][QEMU][srp][TC-022]                 |
// | TC-023 | test_srp.c:302                         | SRP get session key test (64B SHA-512 session key)                          | [prov][S0][QEMU][srp][TC-023]                 |
// | TC-024 | test_srp.c:307                         | SRP exchange proofs rejection (zero M1) + full SRP6a client/server flow     | [prov][S0][QEMU][srp][TC-024]                 |
// | TC-025 | test_srp.c:312                         | SRP null/empty error handling (hybrid static_assert + runtime) & stages     | [prov][S0][QEMU][srp][TC-025]                 |
// | TC-026 | test_srp.c:317                         | SRP verifier consistency test (distinct random salts & verifiers)           | [prov][S0][QEMU][srp][TC-026]                 |
// | TC-027 | test_srp.c:322                         | SRP public key randomness test + single-use stage anti-leak guard           | [prov][S0][QEMU][srp][TC-027]                 |
// | TC-028 | test_srp.c:404                         | SRP reject A=0 (RFC 5054 Section 2.5.4)                                     | [prov][S0][QEMU][srp][TC-028]                 |
// | TC-029 | test_srp.c:409                         | SRP reject A=N (RFC 5054 Section 2.5.4)                                     | [prov][S0][QEMU][srp][TC-029]                 |
// | CPP-01 | ADR-003 / typestate & move-only proofs | ProtocommIdle constraints, rvalue-only start_*, move-only, zstring_view     | compile-time static_assert                    |
// | CPP-02 | buffer.hpp & protobuf.hpp              | ProtocommBuffer allocate(0)/copy/release & UniqueProtobufMessage pack/check | [prov][S0][QEMU][buffer][protobuf]            |
// | CPP-03 | middle_way.hpp (`proto-ver` 0xFF53)    | format_proto_ver_json escaping/omit empty app_name & endpoint auto-sec_ver  | [prov][S0][QEMU][middle_way][proto_ver]       |
// | CPP-04 | middle_way.hpp (`prov-config` 0xFF52)  | Empty callback rejection, ProvBoundedString, WifiProvStationState mapping   | [prov][S0][QEMU][middle_way][prov_config]     |
// | CPP-05 | middle_way.hpp (`prov-scan` 0xFF50)    | Empty callback rejection & kScanMaxEntries clamping                         | [prov][S0][QEMU][middle_way][prov_scan]       |
// | CPP-06 | middle_way.hpp (`prov-ctrl` 0xFF4F)    | Wire CmdCtrlWifiReset/Reprov dispatch, STATUS__Success & InternalError      | [prov][S0][QEMU][middle_way][prov_ctrl]       |
// | CPP-07 | middle_way.hpp (custom 0xFF54+)        | Reserved endpoint name rejection & custom payload echo                      | [prov][S0][QEMU][middle_way][custom_ep]       |
// | CPP-08 | httpd_transport.hpp                    | Standalone & borrowed HttpServerView lifecycle with zero URI leaks          | [prov][S0][QEMU][httpd]                       |
// | CPP-09 | ble_transport.hpp & console_transport  | BleNameUuidTable, BleTransportConfig, ConsoleTransportConfig & events       | [prov][S0][QEMU][ble_config]                  |
// | CPP-10 | ble_transport.hpp (runtime)            | Multi-cycle start_ble(keep_ble_on=false) -> endpoints -> stop() heap check  | [prov][S0][HIL][ble]                          |
// +--------+----------------------------------------+-----------------------------------------------------------------------------+-----------------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/task.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "constants.pb-c.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/http/http.hpp"
#include "idf_cpp/prov/prov.hpp"
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include "mbedtls/private/bignum.h"
#endif
#include "psa/crypto.h"
#include "sdkconfig.h"
#include "sec1.pb-c.h"
#include "sec2.pb-c.h"
#include "session.pb-c.h"
#include "unity.h"

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED) && \
    __has_include("nvs_flash.h")
#include "nvs_flash.h"
#endif

// ---------------------------------------------------------------------------
// ProtobufMessageTraits Specializations for `protocomm` Wire Frames
// ---------------------------------------------------------------------------

namespace idf_cpp::prov {

template <>
struct ProtobufMessageTraits<SessionData> {
    [[nodiscard]] static ProtobufDescriptorRef descriptor() noexcept {
        return ProtobufDescriptorRef{&session_data__descriptor};
    }
};

template <>
struct ProtobufMessageTraits<Sec1Payload> {
    [[nodiscard]] static ProtobufDescriptorRef descriptor() noexcept {
        return ProtobufDescriptorRef{&sec1_payload__descriptor};
    }
};

template <>
struct ProtobufMessageTraits<Sec2Payload> {
    [[nodiscard]] static ProtobufDescriptorRef descriptor() noexcept {
        return ProtobufDescriptorRef{&sec2_payload__descriptor};
    }
};

} // namespace idf_cpp::prov

namespace {

// ---------------------------------------------------------------------------
// CPP-01: Compile-Time Typestate, Move-Only, and Null-Safety Proofs
// ---------------------------------------------------------------------------

static_assert(idf_cpp::prov::ProtobufMessage<SessionData>);
static_assert(idf_cpp::prov::ProtobufMessage<Sec1Payload>);
static_assert(idf_cpp::prov::ProtobufMessage<Sec2Payload>);

// Move-only invariants
static_assert(!std::is_copy_constructible_v<idf_cpp::prov::ProtocommIdle>);
static_assert(!std::is_copy_assignable_v<idf_cpp::prov::ProtocommIdle>);
static_assert(std::is_move_constructible_v<idf_cpp::prov::ProtocommIdle>);
static_assert(std::is_move_assignable_v<idf_cpp::prov::ProtocommIdle>);

static_assert(!std::is_copy_constructible_v<idf_cpp::prov::ProtocommStarted>);
static_assert(!std::is_copy_assignable_v<idf_cpp::prov::ProtocommStarted>);
static_assert(std::is_move_constructible_v<idf_cpp::prov::ProtocommStarted>);
static_assert(std::is_move_assignable_v<idf_cpp::prov::ProtocommStarted>);

static_assert(!std::is_copy_constructible_v<idf_cpp::prov::ProtocommDirect>);
static_assert(!std::is_copy_assignable_v<idf_cpp::prov::ProtocommDirect>);
static_assert(std::is_move_constructible_v<idf_cpp::prov::ProtocommDirect>);
static_assert(std::is_move_assignable_v<idf_cpp::prov::ProtocommDirect>);

static_assert(!std::is_copy_constructible_v<idf_cpp::prov::ProtocommBuffer>);
static_assert(!std::is_copy_assignable_v<idf_cpp::prov::ProtocommBuffer>);
static_assert(std::is_move_constructible_v<idf_cpp::prov::ProtocommBuffer>);
static_assert(std::is_move_assignable_v<idf_cpp::prov::ProtocommBuffer>);

static_assert(!std::is_copy_constructible_v<idf_cpp::prov::UniqueProtobufMessage<SessionData>>);
static_assert(!std::is_copy_assignable_v<idf_cpp::prov::UniqueProtobufMessage<SessionData>>);
static_assert(std::is_move_constructible_v<idf_cpp::prov::UniqueProtobufMessage<SessionData>>);
static_assert(std::is_move_assignable_v<idf_cpp::prov::UniqueProtobufMessage<SessionData>>);

static_assert(!std::is_copy_constructible_v<idf_cpp::prov::SrpSaltVerifier>);
static_assert(!std::is_copy_assignable_v<idf_cpp::prov::SrpSaltVerifier>);
static_assert(std::is_move_constructible_v<idf_cpp::prov::SrpSaltVerifier>);
static_assert(std::is_move_assignable_v<idf_cpp::prov::SrpSaltVerifier>);

static_assert(!std::is_copy_constructible_v<idf_cpp::prov::Srp6aContext>);
static_assert(!std::is_copy_assignable_v<idf_cpp::prov::Srp6aContext>);
static_assert(std::is_move_constructible_v<idf_cpp::prov::Srp6aContext>);
static_assert(std::is_move_assignable_v<idf_cpp::prov::Srp6aContext>);

// Dependent concepts for GCC 15.2.0 typestate negative proofs
template <typename S>
concept CanAddEndpoint = requires(S &s, idf_cpp::core::zstring_view ep,
                                  idf_cpp::prov::ProtocommRequestHandler h) {
    s.add_endpoint(ep, std::move(h));
};

template <typename S>
concept CanSetSecurity = requires(S &s, idf_cpp::core::zstring_view ep,
                                  const idf_cpp::prov::SecurityConfig &cfg) {
    s.set_security(ep, cfg);
};

template <typename S>
concept CanSetVersion = requires(S &s, idf_cpp::core::zstring_view ep, idf_cpp::core::zstring_view ver) {
    s.set_version(ep, ver);
};

template <typename S>
concept CanOpenSession = requires(S &s, uint32_t id) { s.open_session(id); };

template <typename S>
concept CanCloseSession = requires(S &s, uint32_t id) { s.close_session(id); };

template <typename S>
concept CanHandleRequest = requires(S &s, idf_cpp::core::zstring_view ep, uint32_t id,
                                    std::span<const std::byte> req) {
    s.handle_request(ep, id, req);
};

template <typename S>
concept CanQuerySecurityVersion = requires(const S &s) { s.security_version(); };

template <typename S>
concept CanUnsetSecurity = requires(S &s) { s.unset_security(); };

template <typename S>
concept CanUnsetVersion = requires(S &s) { s.unset_version(); };

template <typename S>
concept CanRemoveEndpoint = requires(S &s, idf_cpp::core::zstring_view ep) { s.remove_endpoint(ep); };

template <typename S>
concept CanStopSession = requires(S &s) { s.stop(); };

template <typename S>
concept CanQueryBleAttachedClient = requires(const S &s) { s.ble_has_attached_client(); };

// ProtocommIdle must forbid endpoint, security, version, session, and dispatch operations
static_assert(!CanAddEndpoint<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanSetSecurity<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanSetVersion<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanOpenSession<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanCloseSession<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanHandleRequest<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanQuerySecurityVersion<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanUnsetSecurity<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanUnsetVersion<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanRemoveEndpoint<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanStopSession<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanQueryBleAttachedClient<idf_cpp::prov::ProtocommIdle>);

// ProtocommStarted allows all endpoint, session, stop, and BLE queries
static_assert(CanAddEndpoint<idf_cpp::prov::ProtocommStarted>);
static_assert(CanSetSecurity<idf_cpp::prov::ProtocommStarted>);
static_assert(CanSetVersion<idf_cpp::prov::ProtocommStarted>);
static_assert(CanOpenSession<idf_cpp::prov::ProtocommStarted>);
static_assert(CanCloseSession<idf_cpp::prov::ProtocommStarted>);
static_assert(CanHandleRequest<idf_cpp::prov::ProtocommStarted>);
static_assert(CanQuerySecurityVersion<idf_cpp::prov::ProtocommStarted>);
static_assert(CanUnsetSecurity<idf_cpp::prov::ProtocommStarted>);
static_assert(CanUnsetVersion<idf_cpp::prov::ProtocommStarted>);
static_assert(CanRemoveEndpoint<idf_cpp::prov::ProtocommStarted>);
static_assert(CanStopSession<idf_cpp::prov::ProtocommStarted>);
static_assert(CanQueryBleAttachedClient<idf_cpp::prov::ProtocommStarted>);

// ProtocommDirect allows endpoint/session/dispatch but forbids stop & BLE transport query
static_assert(CanAddEndpoint<idf_cpp::prov::ProtocommDirect>);
static_assert(CanSetSecurity<idf_cpp::prov::ProtocommDirect>);
static_assert(CanSetVersion<idf_cpp::prov::ProtocommDirect>);
static_assert(CanOpenSession<idf_cpp::prov::ProtocommDirect>);
static_assert(CanCloseSession<idf_cpp::prov::ProtocommDirect>);
static_assert(CanHandleRequest<idf_cpp::prov::ProtocommDirect>);
static_assert(CanQuerySecurityVersion<idf_cpp::prov::ProtocommDirect>);
static_assert(!CanStopSession<idf_cpp::prov::ProtocommDirect>);
static_assert(!CanQueryBleAttachedClient<idf_cpp::prov::ProtocommDirect>);

// Lvalue transitions from ProtocommIdle must be deleted (`requires std::move(session)`)
template <typename S>
concept CanLvalueStartBle = requires(S &s, const idf_cpp::prov::BleTransportConfig &cfg) {
    s.start_ble(cfg);
};

template <typename S>
concept CanRvalueStartBle = requires(S &&s, const idf_cpp::prov::BleTransportConfig &cfg) {
    std::move(s).start_ble(cfg);
};

template <typename S>
concept CanLvalueStartHttpd = requires(S &s, const idf_cpp::prov::HttpdTransportConfig &cfg) {
    s.start_httpd(cfg);
};

template <typename S>
concept CanRvalueStartHttpd = requires(S &&s, const idf_cpp::prov::HttpdTransportConfig &cfg) {
    std::move(s).start_httpd(cfg);
};

template <typename S>
concept CanLvalueStartConsole = requires(S &s, const idf_cpp::prov::ConsoleTransportConfig &cfg) {
    s.start_console(cfg);
};

template <typename S>
concept CanRvalueStartConsole = requires(S &&s, const idf_cpp::prov::ConsoleTransportConfig &cfg) {
    std::move(s).start_console(cfg);
};

template <typename S>
concept CanLvalueIntoDirect = requires(S &s) { s.into_direct(); };

template <typename S>
concept CanRvalueIntoDirect = requires(S &&s) { std::move(s).into_direct(); };

static_assert(!CanLvalueStartBle<idf_cpp::prov::ProtocommIdle>);
static_assert(CanRvalueStartBle<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanLvalueStartHttpd<idf_cpp::prov::ProtocommIdle>);
static_assert(CanRvalueStartHttpd<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanLvalueStartConsole<idf_cpp::prov::ProtocommIdle>);
static_assert(CanRvalueStartConsole<idf_cpp::prov::ProtocommIdle>);
static_assert(!CanLvalueIntoDirect<idf_cpp::prov::ProtocommIdle>);
static_assert(CanRvalueIntoDirect<idf_cpp::prov::ProtocommIdle>);

// zstring_view enforcement on protocomm & Middle Way 1 names
template <typename S>
concept CanPassRawStringViewToAddEndpoint =
    requires(S &s, std::string_view sv, idf_cpp::prov::ProtocommRequestHandler h) {
        s.add_endpoint(sv, std::move(h));
    };

template <typename S>
concept CanPassRawStringViewToSetVersion =
    requires(S &s, std::string_view sv, idf_cpp::core::zstring_view zv) {
        s.set_version(sv, zv);
    };

template <typename S>
concept CanPassRawStringViewToRegisterCustom =
    requires(S &s, std::string_view sv, idf_cpp::prov::ProtocommRequestHandler h) {
        idf_cpp::prov::register_custom_endpoint(s, sv, std::move(h));
    };

static_assert(!CanPassRawStringViewToAddEndpoint<idf_cpp::prov::ProtocommDirect>);
static_assert(!CanPassRawStringViewToSetVersion<idf_cpp::prov::ProtocommDirect>);
static_assert(!CanPassRawStringViewToRegisterCustom<idf_cpp::prov::ProtocommDirect>);

// TC-025 compile-time portion: Srp6aContext::set_salt_verifier rejects nullptr at compile time
template <typename Ctx>
concept CanPassNullSaltToSrp =
    requires(Ctx &c, std::span<const std::byte> verifier) { c.set_salt_verifier(nullptr, verifier); };

template <typename Ctx>
concept CanPassNullVerifierToSrp =
    requires(Ctx &c, std::span<const std::byte> salt) { c.set_salt_verifier(salt, nullptr); };

static_assert(!CanPassNullSaltToSrp<idf_cpp::prov::Srp6aContext>);
static_assert(!CanPassNullVerifierToSrp<idf_cpp::prov::Srp6aContext>);

// ProvBoundedString rejects oversized string literals at compile time
static_assert(std::is_constructible_v<idf_cpp::prov::ProvBoundedString<32U>, const char (&)[33U]>);
static_assert(!std::is_constructible_v<idf_cpp::prov::ProvBoundedString<32U>, const char (&)[34U]>);

// ---------------------------------------------------------------------------
// Shared Constants & Test Vectors
// ---------------------------------------------------------------------------

[[maybe_unused]] constexpr std::array<std::byte, 16> kSec2Salt{
    std::byte{0x03}, std::byte{0x6e}, std::byte{0xe0}, std::byte{0xc7},
    std::byte{0xbc}, std::byte{0xb9}, std::byte{0xed}, std::byte{0xa8},
    std::byte{0x4c}, std::byte{0x9e}, std::byte{0xac}, std::byte{0x97},
    std::byte{0xd9}, std::byte{0x3d}, std::byte{0xec}, std::byte{0xf4},
};

[[maybe_unused]] constexpr std::array<std::byte, 384> kSec2Verifier{
    std::byte{0x7c}, std::byte{0x7c}, std::byte{0x85}, std::byte{0x47}, std::byte{0x65}, std::byte{0x08},
    std::byte{0x94}, std::byte{0x6d}, std::byte{0xd6}, std::byte{0x36}, std::byte{0xaf}, std::byte{0x37},
    std::byte{0xd7}, std::byte{0xe8}, std::byte{0x91}, std::byte{0x43}, std::byte{0x78}, std::byte{0xcf},
    std::byte{0xfd}, std::byte{0x61}, std::byte{0x6c}, std::byte{0x59}, std::byte{0xd2}, std::byte{0xf8},
    std::byte{0x39}, std::byte{0x08}, std::byte{0x12}, std::byte{0x72}, std::byte{0x38}, std::byte{0xde},
    std::byte{0x9e}, std::byte{0x24}, std::byte{0xa4}, std::byte{0x70}, std::byte{0x26}, std::byte{0x1c},
    std::byte{0xdf}, std::byte{0xa9}, std::byte{0x03}, std::byte{0xc2}, std::byte{0xb2}, std::byte{0x70},
    std::byte{0xe7}, std::byte{0xb1}, std::byte{0x32}, std::byte{0x24}, std::byte{0xda}, std::byte{0x11},
    std::byte{0x1d}, std::byte{0x97}, std::byte{0x18}, std::byte{0xdc}, std::byte{0x60}, std::byte{0x72},
    std::byte{0x08}, std::byte{0xcc}, std::byte{0x9a}, std::byte{0xc9}, std::byte{0x0c}, std::byte{0x48},
    std::byte{0x27}, std::byte{0xe2}, std::byte{0xae}, std::byte{0x89}, std::byte{0xaa}, std::byte{0x16},
    std::byte{0x25}, std::byte{0xb8}, std::byte{0x04}, std::byte{0xd2}, std::byte{0x1a}, std::byte{0x9b},
    std::byte{0x3a}, std::byte{0x8f}, std::byte{0x37}, std::byte{0xf6}, std::byte{0xe4}, std::byte{0x3a},
    std::byte{0x71}, std::byte{0x2e}, std::byte{0xe1}, std::byte{0x27}, std::byte{0x86}, std::byte{0x6e},
    std::byte{0xad}, std::byte{0xce}, std::byte{0x28}, std::byte{0xff}, std::byte{0x54}, std::byte{0x46},
    std::byte{0x60}, std::byte{0x1f}, std::byte{0xb9}, std::byte{0x96}, std::byte{0x87}, std::byte{0xdc},
    std::byte{0x57}, std::byte{0x40}, std::byte{0xa7}, std::byte{0xd4}, std::byte{0x6c}, std::byte{0xc9},
    std::byte{0x77}, std::byte{0x54}, std::byte{0xdc}, std::byte{0x16}, std::byte{0x82}, std::byte{0xf0},
    std::byte{0xed}, std::byte{0x35}, std::byte{0x6a}, std::byte{0xc4}, std::byte{0x70}, std::byte{0xad},
    std::byte{0x3d}, std::byte{0x90}, std::byte{0xb5}, std::byte{0x81}, std::byte{0x94}, std::byte{0x70},
    std::byte{0xd7}, std::byte{0xbc}, std::byte{0x65}, std::byte{0xb2}, std::byte{0xd5}, std::byte{0x18},
    std::byte{0xe0}, std::byte{0x2e}, std::byte{0xc3}, std::byte{0xa5}, std::byte{0xf9}, std::byte{0x68},
    std::byte{0xdd}, std::byte{0x64}, std::byte{0x7b}, std::byte{0xb8}, std::byte{0xb7}, std::byte{0x3c},
    std::byte{0x9c}, std::byte{0xfc}, std::byte{0x00}, std::byte{0xd8}, std::byte{0x71}, std::byte{0x7e},
    std::byte{0xb7}, std::byte{0x9a}, std::byte{0x7c}, std::byte{0xb1}, std::byte{0xb7}, std::byte{0xc2},
    std::byte{0xc3}, std::byte{0x18}, std::byte{0x34}, std::byte{0x29}, std::byte{0x32}, std::byte{0x43},
    std::byte{0x3e}, std::byte{0x00}, std::byte{0x99}, std::byte{0xe9}, std::byte{0x82}, std::byte{0x94},
    std::byte{0xe3}, std::byte{0xd8}, std::byte{0x2a}, std::byte{0xb0}, std::byte{0x96}, std::byte{0x29},
    std::byte{0xb7}, std::byte{0xdf}, std::byte{0x0e}, std::byte{0x5f}, std::byte{0x08}, std::byte{0x33},
    std::byte{0x40}, std::byte{0x76}, std::byte{0x52}, std::byte{0x91}, std::byte{0x32}, std::byte{0x00},
    std::byte{0x9f}, std::byte{0x97}, std::byte{0x2c}, std::byte{0x89}, std::byte{0x6c}, std::byte{0x39},
    std::byte{0x1e}, std::byte{0xc8}, std::byte{0x28}, std::byte{0x05}, std::byte{0x44}, std::byte{0x17},
    std::byte{0x3f}, std::byte{0x68}, std::byte{0x02}, std::byte{0x8a}, std::byte{0x9f}, std::byte{0x44},
    std::byte{0x61}, std::byte{0xd1}, std::byte{0xf5}, std::byte{0xa1}, std::byte{0x7e}, std::byte{0x5a},
    std::byte{0x70}, std::byte{0xd2}, std::byte{0xc7}, std::byte{0x23}, std::byte{0x81}, std::byte{0xcb},
    std::byte{0x38}, std::byte{0x68}, std::byte{0xe4}, std::byte{0x2c}, std::byte{0x20}, std::byte{0xbc},
    std::byte{0x40}, std::byte{0x57}, std::byte{0x76}, std::byte{0x17}, std::byte{0xbd}, std::byte{0x08},
    std::byte{0xb8}, std::byte{0x96}, std::byte{0xbc}, std::byte{0x26}, std::byte{0xeb}, std::byte{0x32},
    std::byte{0x46}, std::byte{0x69}, std::byte{0x35}, std::byte{0x05}, std::byte{0x8c}, std::byte{0x15},
    std::byte{0x70}, std::byte{0xd9}, std::byte{0x1b}, std::byte{0xe9}, std::byte{0xbe}, std::byte{0xcc},
    std::byte{0xa9}, std::byte{0x38}, std::byte{0xa6}, std::byte{0x67}, std::byte{0xf0}, std::byte{0xad},
    std::byte{0x50}, std::byte{0x13}, std::byte{0x19}, std::byte{0x72}, std::byte{0x64}, std::byte{0xbf},
    std::byte{0x52}, std::byte{0xc2}, std::byte{0x34}, std::byte{0xe2}, std::byte{0x1b}, std::byte{0x11},
    std::byte{0x79}, std::byte{0x74}, std::byte{0x72}, std::byte{0xbd}, std::byte{0x34}, std::byte{0x5b},
    std::byte{0xb1}, std::byte{0xe2}, std::byte{0xfd}, std::byte{0x66}, std::byte{0x73}, std::byte{0xfe},
    std::byte{0x71}, std::byte{0x64}, std::byte{0x74}, std::byte{0xd0}, std::byte{0x4e}, std::byte{0xbc},
    std::byte{0x51}, std::byte{0x24}, std::byte{0x19}, std::byte{0x40}, std::byte{0x87}, std::byte{0x0e},
    std::byte{0x92}, std::byte{0x40}, std::byte{0xe6}, std::byte{0x21}, std::byte{0xe7}, std::byte{0x2d},
    std::byte{0x4e}, std::byte{0x37}, std::byte{0x76}, std::byte{0x2f}, std::byte{0x2e}, std::byte{0xe2},
    std::byte{0x68}, std::byte{0xc7}, std::byte{0x89}, std::byte{0xe8}, std::byte{0x32}, std::byte{0x13},
    std::byte{0x42}, std::byte{0x06}, std::byte{0x84}, std::byte{0x84}, std::byte{0x53}, std::byte{0x4a},
    std::byte{0xb3}, std::byte{0x0c}, std::byte{0x1b}, std::byte{0x4c}, std::byte{0x8d}, std::byte{0x1c},
    std::byte{0x51}, std::byte{0x97}, std::byte{0x19}, std::byte{0xab}, std::byte{0xae}, std::byte{0x77},
    std::byte{0xff}, std::byte{0xdb}, std::byte{0xec}, std::byte{0xf0}, std::byte{0x10}, std::byte{0x95},
    std::byte{0x34}, std::byte{0x33}, std::byte{0x6b}, std::byte{0xcb}, std::byte{0x3e}, std::byte{0x84},
    std::byte{0x0f}, std::byte{0xb9}, std::byte{0xd8}, std::byte{0x5f}, std::byte{0xb8}, std::byte{0xa0},
    std::byte{0xb8}, std::byte{0x55}, std::byte{0x53}, std::byte{0x3e}, std::byte{0x70}, std::byte{0xf7},
    std::byte{0x18}, std::byte{0xf5}, std::byte{0xce}, std::byte{0x7b}, std::byte{0x4e}, std::byte{0xbf},
    std::byte{0x27}, std::byte{0xce}, std::byte{0xce}, std::byte{0xa8}, std::byte{0xb3}, std::byte{0xbe},
    std::byte{0x40}, std::byte{0xc5}, std::byte{0xc5}, std::byte{0x32}, std::byte{0x29}, std::byte{0x3e},
    std::byte{0x71}, std::byte{0x64}, std::byte{0x9e}, std::byte{0xde}, std::byte{0x8c}, std::byte{0xf6},
    std::byte{0x75}, std::byte{0xa1}, std::byte{0xe6}, std::byte{0xf6}, std::byte{0x53}, std::byte{0xc8},
    std::byte{0x31}, std::byte{0xa8}, std::byte{0x78}, std::byte{0xde}, std::byte{0x50}, std::byte{0x40},
    std::byte{0xf7}, std::byte{0x62}, std::byte{0xde}, std::byte{0x36}, std::byte{0xb2}, std::byte{0xba},
};

[[maybe_unused]] constexpr std::array<std::byte, 384> kSrpPrimeN3072{
    std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF},
    std::byte{0xFF}, std::byte{0xFF}, std::byte{0xC9}, std::byte{0x0F}, std::byte{0xDA}, std::byte{0xA2},
    std::byte{0x21}, std::byte{0x68}, std::byte{0xC2}, std::byte{0x34}, std::byte{0xC4}, std::byte{0xC6},
    std::byte{0x62}, std::byte{0x8B}, std::byte{0x80}, std::byte{0xDC}, std::byte{0x1C}, std::byte{0xD1},
    std::byte{0x29}, std::byte{0x02}, std::byte{0x4E}, std::byte{0x08}, std::byte{0x8A}, std::byte{0x67},
    std::byte{0xCC}, std::byte{0x74}, std::byte{0x02}, std::byte{0x0B}, std::byte{0xBE}, std::byte{0xA6},
    std::byte{0x3B}, std::byte{0x13}, std::byte{0x9B}, std::byte{0x22}, std::byte{0x51}, std::byte{0x4A},
    std::byte{0x08}, std::byte{0x79}, std::byte{0x8E}, std::byte{0x34}, std::byte{0x04}, std::byte{0xDD},
    std::byte{0xEF}, std::byte{0x95}, std::byte{0x19}, std::byte{0xB3}, std::byte{0xCD}, std::byte{0x3A},
    std::byte{0x43}, std::byte{0x1B}, std::byte{0x30}, std::byte{0x2B}, std::byte{0x0A}, std::byte{0x6D},
    std::byte{0xF2}, std::byte{0x5F}, std::byte{0x14}, std::byte{0x37}, std::byte{0x4F}, std::byte{0xE1},
    std::byte{0x35}, std::byte{0x6D}, std::byte{0x6D}, std::byte{0x51}, std::byte{0xC2}, std::byte{0x45},
    std::byte{0xE4}, std::byte{0x85}, std::byte{0xB5}, std::byte{0x76}, std::byte{0x62}, std::byte{0x5E},
    std::byte{0x7E}, std::byte{0xC6}, std::byte{0xF4}, std::byte{0x4C}, std::byte{0x42}, std::byte{0xE9},
    std::byte{0xA6}, std::byte{0x37}, std::byte{0xED}, std::byte{0x6B}, std::byte{0x0B}, std::byte{0xFF},
    std::byte{0x5C}, std::byte{0xB6}, std::byte{0xF4}, std::byte{0x06}, std::byte{0xB7}, std::byte{0xED},
    std::byte{0xEE}, std::byte{0x38}, std::byte{0x6B}, std::byte{0xFB}, std::byte{0x5A}, std::byte{0x89},
    std::byte{0x9F}, std::byte{0xA5}, std::byte{0xAE}, std::byte{0x9F}, std::byte{0x24}, std::byte{0x11},
    std::byte{0x7C}, std::byte{0x4B}, std::byte{0x1F}, std::byte{0xE6}, std::byte{0x49}, std::byte{0x28},
    std::byte{0x66}, std::byte{0x51}, std::byte{0xEC}, std::byte{0xE4}, std::byte{0x5B}, std::byte{0x3D},
    std::byte{0xC2}, std::byte{0x00}, std::byte{0x7C}, std::byte{0xB8}, std::byte{0xA1}, std::byte{0x63},
    std::byte{0xBF}, std::byte{0x05}, std::byte{0x98}, std::byte{0xDA}, std::byte{0x48}, std::byte{0x36},
    std::byte{0x1C}, std::byte{0x55}, std::byte{0xD3}, std::byte{0x9A}, std::byte{0x69}, std::byte{0x16},
    std::byte{0x3F}, std::byte{0xA8}, std::byte{0xFD}, std::byte{0x24}, std::byte{0xCF}, std::byte{0x5F},
    std::byte{0x83}, std::byte{0x65}, std::byte{0x5D}, std::byte{0x23}, std::byte{0xDC}, std::byte{0xA3},
    std::byte{0xAD}, std::byte{0x96}, std::byte{0x1C}, std::byte{0x62}, std::byte{0xF3}, std::byte{0x56},
    std::byte{0x20}, std::byte{0x85}, std::byte{0x52}, std::byte{0xBB}, std::byte{0x9E}, std::byte{0xD5},
    std::byte{0x29}, std::byte{0x07}, std::byte{0x70}, std::byte{0x96}, std::byte{0x96}, std::byte{0x6D},
    std::byte{0x67}, std::byte{0x0C}, std::byte{0x35}, std::byte{0x4E}, std::byte{0x4A}, std::byte{0xBC},
    std::byte{0x98}, std::byte{0x04}, std::byte{0xF1}, std::byte{0x74}, std::byte{0x6C}, std::byte{0x08},
    std::byte{0xCA}, std::byte{0x18}, std::byte{0x21}, std::byte{0x7C}, std::byte{0x32}, std::byte{0x90},
    std::byte{0x5E}, std::byte{0x46}, std::byte{0x2E}, std::byte{0x36}, std::byte{0xCE}, std::byte{0x3B},
    std::byte{0xE3}, std::byte{0x9E}, std::byte{0x77}, std::byte{0x2C}, std::byte{0x18}, std::byte{0x0E},
    std::byte{0x86}, std::byte{0x03}, std::byte{0x9B}, std::byte{0x27}, std::byte{0x83}, std::byte{0xA2},
    std::byte{0xEC}, std::byte{0x07}, std::byte{0xA2}, std::byte{0x8F}, std::byte{0xB5}, std::byte{0xC5},
    std::byte{0x5D}, std::byte{0xF0}, std::byte{0x6F}, std::byte{0x4C}, std::byte{0x52}, std::byte{0xC9},
    std::byte{0xDE}, std::byte{0x2B}, std::byte{0xCB}, std::byte{0xF6}, std::byte{0x95}, std::byte{0x58},
    std::byte{0x17}, std::byte{0x18}, std::byte{0x39}, std::byte{0x95}, std::byte{0x49}, std::byte{0x7C},
    std::byte{0xEA}, std::byte{0x95}, std::byte{0x6A}, std::byte{0xE5}, std::byte{0x15}, std::byte{0xD2},
    std::byte{0x26}, std::byte{0x18}, std::byte{0x98}, std::byte{0xFA}, std::byte{0x05}, std::byte{0x10},
    std::byte{0x15}, std::byte{0x72}, std::byte{0x8E}, std::byte{0x5A}, std::byte{0x8A}, std::byte{0xAA},
    std::byte{0xC4}, std::byte{0x2D}, std::byte{0xAD}, std::byte{0x33}, std::byte{0x17}, std::byte{0x0D},
    std::byte{0x04}, std::byte{0x50}, std::byte{0x7A}, std::byte{0x33}, std::byte{0xA8}, std::byte{0x55},
    std::byte{0x21}, std::byte{0xAB}, std::byte{0xDF}, std::byte{0x1C}, std::byte{0xBA}, std::byte{0x64},
    std::byte{0xEC}, std::byte{0xFB}, std::byte{0x85}, std::byte{0x04}, std::byte{0x58}, std::byte{0xDB},
    std::byte{0xEF}, std::byte{0x0A}, std::byte{0x8A}, std::byte{0xEA}, std::byte{0x71}, std::byte{0x57},
    std::byte{0x5D}, std::byte{0x06}, std::byte{0x0C}, std::byte{0x7D}, std::byte{0xB3}, std::byte{0x97},
    std::byte{0x0F}, std::byte{0x85}, std::byte{0xA6}, std::byte{0xE1}, std::byte{0xE4}, std::byte{0xC7},
    std::byte{0xAB}, std::byte{0xF5}, std::byte{0xAE}, std::byte{0x8C}, std::byte{0xDB}, std::byte{0x09},
    std::byte{0x33}, std::byte{0xD7}, std::byte{0x1E}, std::byte{0x8C}, std::byte{0x94}, std::byte{0xE0},
    std::byte{0x4A}, std::byte{0x25}, std::byte{0x61}, std::byte{0x9D}, std::byte{0xCE}, std::byte{0xE3},
    std::byte{0xD2}, std::byte{0x26}, std::byte{0x1A}, std::byte{0xD2}, std::byte{0xEE}, std::byte{0x6B},
    std::byte{0xF1}, std::byte{0x2F}, std::byte{0xFA}, std::byte{0x06}, std::byte{0xD9}, std::byte{0x8A},
    std::byte{0x08}, std::byte{0x64}, std::byte{0xD8}, std::byte{0x76}, std::byte{0x02}, std::byte{0x73},
    std::byte{0x3E}, std::byte{0xC8}, std::byte{0x6A}, std::byte{0x64}, std::byte{0x52}, std::byte{0x1F},
    std::byte{0x2B}, std::byte{0x18}, std::byte{0x17}, std::byte{0x7B}, std::byte{0x20}, std::byte{0x0C},
    std::byte{0xBB}, std::byte{0xE1}, std::byte{0x17}, std::byte{0x57}, std::byte{0x7A}, std::byte{0x61},
    std::byte{0x5D}, std::byte{0x6C}, std::byte{0x77}, std::byte{0x09}, std::byte{0x88}, std::byte{0xC0},
    std::byte{0xBA}, std::byte{0xD9}, std::byte{0x46}, std::byte{0xE2}, std::byte{0x08}, std::byte{0xE2},
    std::byte{0x4F}, std::byte{0xA0}, std::byte{0x74}, std::byte{0xE5}, std::byte{0xAB}, std::byte{0x31},
    std::byte{0x43}, std::byte{0xDB}, std::byte{0x5B}, std::byte{0xFC}, std::byte{0xE0}, std::byte{0xFD},
    std::byte{0x10}, std::byte{0x8E}, std::byte{0x4B}, std::byte{0x82}, std::byte{0xD1}, std::byte{0x20},
    std::byte{0xA9}, std::byte{0x3A}, std::byte{0xD2}, std::byte{0xCA}, std::byte{0xFF}, std::byte{0xFF},
    std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF},
};

[[maybe_unused]] void ensure_tcpip_initialized() noexcept {
    static bool s_netif_initialized = false;
    if (!s_netif_initialized) {
        const esp_err_t err = esp_netif_init();
        TEST_ASSERT_EQUAL_HEX32(ESP_OK, err);
        s_netif_initialized = true;
    }
}

[[maybe_unused]] [[nodiscard]] bool has_hw_efuse_mac() noexcept {
    uint8_t base_mac[6]{};
    if (esp_efuse_mac_get_default(base_mac) != ESP_OK) {
        return false;
    }
    for (const uint8_t octet : base_mac) {
        if (octet != 0U) {
            return true;
        }
    }
    return false;
}

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
void ensure_nvs_ready() noexcept {
#if __has_include("nvs_flash.h")
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        TEST_ASSERT_EQUAL_HEX32(ESP_OK, nvs_flash_erase());
        ret = nvs_flash_init();
    }
    TEST_ASSERT_EQUAL_HEX32(ESP_OK, ret);
#endif
}
#endif

// ---------------------------------------------------------------------------
// Minimal Protobuf Wire Encoder/Decoder for Network Provisioning Endpoints
// ---------------------------------------------------------------------------

template <std::size_t Cap>
struct WireWriter {
    std::array<std::byte, Cap> data{};
    std::size_t len{0U};
    bool overflow{false};

    void push_byte(uint8_t b) noexcept {
        if (len >= Cap) {
            overflow = true;
            return;
        }
        data[len++] = static_cast<std::byte>(b);
    }

    void push_varint(uint64_t val) noexcept {
        do {
            uint8_t byte = static_cast<uint8_t>(val & 0x7FU);
            val >>= 7U;
            if (val != 0U) {
                byte = static_cast<uint8_t>(byte | 0x80U);
            }
            push_byte(byte);
        } while (val != 0U);
    }

    void push_tag(uint32_t field_num, uint8_t wire_type) noexcept {
        push_varint((static_cast<uint64_t>(field_num) << 3U) | static_cast<uint64_t>(wire_type));
    }

    void push_uint32(uint32_t field_num, uint32_t val) noexcept {
        push_tag(field_num, 0U);
        push_varint(val);
    }

    void push_bytes(uint32_t field_num, std::span<const std::byte> payload) noexcept {
        push_tag(field_num, 2U);
        push_varint(payload.size());
        if (len + payload.size() > Cap) {
            overflow = true;
            return;
        }
        if (!payload.empty()) {
            std::memcpy(data.data() + len, payload.data(), payload.size());
            len += payload.size();
        }
    }

    void push_text(uint32_t field_num, std::string_view text) noexcept {
        push_bytes(field_num, std::as_bytes(std::span<const char>{text.data(), text.size()}));
    }

    [[nodiscard]] std::span<const std::byte> view() const noexcept {
        return std::span<const std::byte>{data.data(), len};
    }
};

[[nodiscard]] bool read_varint(std::span<const std::byte> &in, uint64_t &out) noexcept {
    out = 0U;
    unsigned shift = 0U;
    while (!in.empty()) {
        const uint8_t b = static_cast<uint8_t>(in.front());
        in = in.subspan(1U);
        out |= static_cast<uint64_t>(b & 0x7FU) << shift;
        if ((b & 0x80U) == 0U) {
            return true;
        }
        shift += 7U;
        if (shift >= 64U) {
            return false;
        }
    }
    return false;
}

[[nodiscard]] bool read_len_delimited(std::span<const std::byte> &in,
                                      std::span<const std::byte> &out) noexcept {
    uint64_t sz = 0U;
    if (!read_varint(in, sz) || sz > in.size()) {
        return false;
    }
    out = in.subspan(0U, static_cast<std::size_t>(sz));
    in = in.subspan(static_cast<std::size_t>(sz));
    return true;
}

[[nodiscard]] bool skip_wire_field(std::span<const std::byte> &in, uint8_t wire_type) noexcept {
    uint64_t dummy = 0U;
    std::span<const std::byte> slice{};
    switch (wire_type) {
    case 0U:
        return read_varint(in, dummy);
    case 1U:
        if (in.size() < 8U) {
            return false;
        }
        in = in.subspan(8U);
        return true;
    case 2U:
        return read_len_delimited(in, slice);
    case 5U:
        if (in.size() < 4U) {
            return false;
        }
        in = in.subspan(4U);
        return true;
    default:
        return false;
    }
}

struct ParsedCtrlResp {
    uint32_t msg{0U};
    uint32_t status{0U};
    bool has_resp_wifi_reset{false};
    bool has_resp_wifi_reprov{false};
};

[[nodiscard]] bool parse_ctrl_response(std::span<const std::byte> wire,
                                       ParsedCtrlResp &out) noexcept {
    out = ParsedCtrlResp{};
    while (!wire.empty()) {
        uint64_t tag = 0U;
        if (!read_varint(wire, tag)) {
            return false;
        }
        const auto field = static_cast<uint32_t>(tag >> 3U);
        const auto wire_type = static_cast<uint8_t>(tag & 0x07U);
        if (field == 1U && wire_type == 0U) {
            uint64_t v = 0U;
            if (!read_varint(wire, v)) {
                return false;
            }
            out.msg = static_cast<uint32_t>(v);
        } else if (field == 2U && wire_type == 0U) {
            uint64_t v = 0U;
            if (!read_varint(wire, v)) {
                return false;
            }
            out.status = static_cast<uint32_t>(v);
        } else if (field == 12U && wire_type == 2U) {
            std::span<const std::byte> sub{};
            if (!read_len_delimited(wire, sub)) {
                return false;
            }
            out.has_resp_wifi_reset = true;
        } else if (field == 14U && wire_type == 2U) {
            std::span<const std::byte> sub{};
            if (!read_len_delimited(wire, sub)) {
                return false;
            }
            out.has_resp_wifi_reprov = true;
        } else if (!skip_wire_field(wire, wire_type)) {
            return false;
        }
    }
    return true;
}

struct ParsedWifiStatusResp {
    uint32_t msg{0U};
    uint32_t status{0U};
    uint32_t wifi_sta_state{0U};
    bool has_resp{false};
};

[[maybe_unused]] [[nodiscard]] bool parse_wifi_status_response(std::span<const std::byte> wire,
                                                               ParsedWifiStatusResp &out) noexcept {
    out = ParsedWifiStatusResp{};
    while (!wire.empty()) {
        uint64_t tag = 0U;
        if (!read_varint(wire, tag)) {
            return false;
        }
        const auto field = static_cast<uint32_t>(tag >> 3U);
        const auto wire_type = static_cast<uint8_t>(tag & 0x07U);
        if (field == 1U && wire_type == 0U) {
            uint64_t v = 0U;
            if (!read_varint(wire, v)) {
                return false;
            }
            out.msg = static_cast<uint32_t>(v);
        } else if (field == 11U && wire_type == 2U) {
            std::span<const std::byte> sub{};
            if (!read_len_delimited(wire, sub)) {
                return false;
            }
            out.has_resp = true;
            while (!sub.empty()) {
                uint64_t stag = 0U;
                if (!read_varint(sub, stag)) {
                    return false;
                }
                const auto sfield = static_cast<uint32_t>(stag >> 3U);
                const auto swtype = static_cast<uint8_t>(stag & 0x07U);
                if (sfield == 1U && swtype == 0U) {
                    uint64_t v = 0U;
                    if (!read_varint(sub, v)) {
                        return false;
                    }
                    out.status = static_cast<uint32_t>(v);
                } else if (sfield == 2U && swtype == 0U) {
                    uint64_t v = 0U;
                    if (!read_varint(sub, v)) {
                        return false;
                    }
                    out.wifi_sta_state = static_cast<uint32_t>(v);
                } else if (!skip_wire_field(sub, swtype)) {
                    return false;
                }
            }
        } else if (!skip_wire_field(wire, wire_type)) {
            return false;
        }
    }
    return true;
}

[[maybe_unused]] [[nodiscard]] bool count_scan_result_entries(std::span<const std::byte> wire,
                                                              uint32_t &out_msg,
                                                              std::size_t &out_entries) noexcept {
    out_msg = 0U;
    out_entries = 0U;
    while (!wire.empty()) {
        uint64_t tag = 0U;
        if (!read_varint(wire, tag)) {
            return false;
        }
        const auto field = static_cast<uint32_t>(tag >> 3U);
        const auto wire_type = static_cast<uint8_t>(tag & 0x07U);
        if (field == 1U && wire_type == 0U) {
            uint64_t v = 0U;
            if (!read_varint(wire, v)) {
                return false;
            }
            out_msg = static_cast<uint32_t>(v);
        } else if (field == 15U && wire_type == 2U) {
            std::span<const std::byte> sub{};
            if (!read_len_delimited(wire, sub)) {
                return false;
            }
            while (!sub.empty()) {
                uint64_t stag = 0U;
                if (!read_varint(sub, stag)) {
                    return false;
                }
                const auto sfield = static_cast<uint32_t>(stag >> 3U);
                const auto swtype = static_cast<uint8_t>(stag & 0x07U);
                if (sfield == 1U && swtype == 2U) {
                    std::span<const std::byte> entry{};
                    if (!read_len_delimited(sub, entry)) {
                        return false;
                    }
                    ++out_entries;
                } else if (!skip_wire_field(sub, swtype)) {
                    return false;
                }
            }
        } else if (!skip_wire_field(wire, wire_type)) {
            return false;
        }
    }
    return true;
}

struct ParsedScanStatusResp {
    uint32_t msg{0U};
    uint32_t status{0U};
    bool scan_finished{false};
    uint32_t result_count{0U};
    bool has_resp{false};
};

[[maybe_unused]] [[nodiscard]] bool parse_scan_status_response(std::span<const std::byte> wire,
                                                               ParsedScanStatusResp &out) noexcept {
    out = ParsedScanStatusResp{};
    while (!wire.empty()) {
        uint64_t tag = 0U;
        if (!read_varint(wire, tag)) {
            return false;
        }
        const auto field = static_cast<uint32_t>(tag >> 3U);
        const auto wire_type = static_cast<uint8_t>(tag & 0x07U);
        if (field == 1U && wire_type == 0U) {
            uint64_t v = 0U;
            if (!read_varint(wire, v)) {
                return false;
            }
            out.msg = static_cast<uint32_t>(v);
        } else if (field == 2U && wire_type == 0U) {
            uint64_t v = 0U;
            if (!read_varint(wire, v)) {
                return false;
            }
            out.status = static_cast<uint32_t>(v);
        } else if (field == 13U && wire_type == 2U) {
            std::span<const std::byte> sub{};
            if (!read_len_delimited(wire, sub)) {
                return false;
            }
            out.has_resp = true;
            while (!sub.empty()) {
                uint64_t stag = 0U;
                if (!read_varint(sub, stag)) {
                    return false;
                }
                const auto sfield = static_cast<uint32_t>(stag >> 3U);
                const auto swtype = static_cast<uint8_t>(stag & 0x07U);
                if (sfield == 1U && swtype == 0U) {
                    uint64_t v = 0U;
                    if (!read_varint(sub, v)) {
                        return false;
                    }
                    out.scan_finished = (v != 0U);
                } else if (sfield == 2U && swtype == 0U) {
                    uint64_t v = 0U;
                    if (!read_varint(sub, v)) {
                        return false;
                    }
                    out.result_count = static_cast<uint32_t>(v);
                } else if (!skip_wire_field(sub, swtype)) {
                    return false;
                }
            }
        } else if (!skip_wire_field(wire, wire_type)) {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Sec0 / Sec1 Direct-Mode Client Helpers (TC-001..TC-008)
// ---------------------------------------------------------------------------

#if (defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) && \
     (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0)) ||        \
    (defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
     (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1))

constexpr std::string_view kTestVerString{"<some version string>"};
constexpr uint32_t kTestPrivMagic{1234U};

[[nodiscard]] bool verify_test_ver_endpoint(idf_cpp::prov::ProtocommDirect &pc,
                                            uint32_t session_id) noexcept {
    auto resp = pc.handle_request("test-ver", session_id, {});
    if (!resp.has_value()) {
        return false;
    }
    return resp->as_text() == kTestVerString;
}

[[nodiscard]] idf_cpp::Result<idf_cpp::prov::ProtocommDirect>
make_direct_test_service(uint8_t sec_ver, std::string_view pop_text,
                         uint32_t &priv_ref) noexcept {
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    if (!pc_res.has_value()) {
        return std::unexpected(pc_res.error());
    }
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    if (sec_ver == 0U) {
        const idf_cpp::Status st = pc.set_security("test-sec", idf_cpp::prov::Security0Config{});
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
    } else {
        const idf_cpp::Status st =
            pc.set_security("test-sec", idf_cpp::prov::Security1Config::from_string(pop_text));
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
    }

    const idf_cpp::Status ver_st = pc.set_version("test-ver", "<some version string>");
    if (!ver_st.has_value()) {
        return std::unexpected(ver_st.error());
    }

    const idf_cpp::Status ep_st = pc.add_endpoint(
        "test-ep", [&priv_ref](uint32_t, std::span<const std::byte> req) noexcept
        -> idf_cpp::Result<idf_cpp::prov::ProtocommBuffer> {
            if (priv_ref != kTestPrivMagic) {
                return std::unexpected(idf_cpp::Error::fail());
            }
            return idf_cpp::prov::ProtocommBuffer::copy_from(req);
        });
    if (!ep_st.has_value()) {
        return std::unexpected(ep_st.error());
    }

    return pc;
}

#endif // SEC0 || SEC1

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0)

[[nodiscard]] bool run_security0_flow() noexcept {
    uint32_t priv_val = kTestPrivMagic;
    auto pc_res = make_direct_test_service(0U, "", priv_val);
    if (!pc_res.has_value()) {
        return false;
    }
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);
    constexpr uint32_t kSessionId = 8U;

    if (!verify_test_ver_endpoint(pc, kSessionId)) {
        return false;
    }

    std::array<std::byte, 512> plain{};
    esp_fill_random(plain.data(), plain.size());
    auto echo_res = pc.handle_request("test-ep", kSessionId, plain);
    if (!echo_res.has_value()) {
        return false;
    }
    return echo_res->size() == plain.size() &&
           std::memcmp(echo_res->bytes().data(), plain.data(), plain.size()) == 0;
}

#endif // SEC0

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)

struct Sec1ClientSession {
    uint32_t id{0U};
    uint8_t sec_ver{1U};
    bool weak{false};
    bool cipher_ready{false};
    std::string_view pop{};
    std::array<uint8_t, 32> device_pubkey{};
    std::array<uint8_t, 32> client_pubkey{};
    std::array<uint8_t, 32> sym_key{};
    std::array<uint8_t, 16> rand_iv{};
    psa_cipher_operation_t ctx_aes = PSA_CIPHER_OPERATION_INIT;
    psa_key_id_t client_key_id{0};
    psa_key_id_t sym_key_id{0};

    Sec1ClientSession() noexcept = default;
    Sec1ClientSession(const Sec1ClientSession &) = delete;
    Sec1ClientSession &operator=(const Sec1ClientSession &) = delete;

    ~Sec1ClientSession() noexcept {
        if (client_key_id != 0) {
            (void)psa_destroy_key(client_key_id);
            client_key_id = 0;
        }
        if (sym_key_id != 0) {
            (void)psa_destroy_key(sym_key_id);
            sym_key_id = 0;
        }
        (void)psa_cipher_abort(&ctx_aes);
        cipher_ready = false;
    }
};

[[nodiscard]] bool run_sec1_handshake(idf_cpp::prov::ProtocommDirect &pc,
                                      Sec1ClientSession &sess) noexcept {
    sess.cipher_ready = false;
    if (psa_crypto_init() != PSA_SUCCESS) {
        return false;
    }
    if (sess.client_key_id != 0) {
        (void)psa_destroy_key(sess.client_key_id);
        sess.client_key_id = 0;
    }

    psa_key_attributes_t key_attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&key_attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&key_attrs, 255);
    psa_set_key_lifetime(&key_attrs, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_usage_flags(&key_attrs, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&key_attrs, PSA_ALG_ECDH);

    if (psa_generate_key(&key_attrs, &sess.client_key_id) != PSA_SUCCESS) {
        psa_reset_key_attributes(&key_attrs);
        return false;
    }
    psa_reset_key_attributes(&key_attrs);

    size_t olen = 0U;
    if (sess.weak) {
        sess.client_pubkey.fill(0U);
    } else if (psa_export_public_key(sess.client_key_id, sess.client_pubkey.data(),
                                     sess.client_pubkey.size(), &olen) != PSA_SUCCESS ||
               olen != sess.client_pubkey.size()) {
        return false;
    }

    // Transaction 0: SessionCmd0 -> SessionResp0
    SessionCmd0 cmd0 = SESSION_CMD0__INIT;
    cmd0.client_pubkey.data = sess.client_pubkey.data();
    cmd0.client_pubkey.len = sess.client_pubkey.size();

    Sec1Payload sec1_cmd0 = SEC1_PAYLOAD__INIT;
    sec1_cmd0.msg = SEC1_MSG_TYPE__Session_Command0;
    sec1_cmd0.payload_case = SEC1_PAYLOAD__PAYLOAD_SC0;
    sec1_cmd0.sc0 = &cmd0;

    SessionData req0 = SESSION_DATA__INIT;
    req0.sec_ver = SEC_SCHEME_VERSION__SecScheme1;
    req0.proto_case = SESSION_DATA__PROTO_SEC1;
    req0.sec1 = &sec1_cmd0;

    auto packed0 = idf_cpp::prov::protobuf_pack(req0);
    if (!packed0.has_value()) {
        return false;
    }

    auto raw_resp0 = pc.handle_request("test-sec", sess.id, packed0->bytes());
    if (!raw_resp0.has_value()) {
        return false;
    }

    auto resp0 = idf_cpp::prov::UniqueProtobufMessage<SessionData>::unpack(raw_resp0->bytes());
    if (!resp0.has_value() || resp0->get()->proto_case != SESSION_DATA__PROTO_SEC1 ||
        resp0->get()->sec1 == nullptr ||
        resp0->get()->sec1->msg != SEC1_MSG_TYPE__Session_Response0 ||
        resp0->get()->sec1->payload_case != SEC1_PAYLOAD__PAYLOAD_SR0 ||
        resp0->get()->sec1->sr0 == nullptr ||
        resp0->get()->sec1->sr0->device_pubkey.len != sess.device_pubkey.size() ||
        resp0->get()->sec1->sr0->device_random.len != sess.rand_iv.size()) {
        return false;
    }

    std::memcpy(sess.device_pubkey.data(), resp0->get()->sec1->sr0->device_pubkey.data,
                sess.device_pubkey.size());
    std::memcpy(sess.rand_iv.data(), resp0->get()->sec1->sr0->device_random.data,
                sess.rand_iv.size());

    if (psa_raw_key_agreement(PSA_ALG_ECDH, sess.client_key_id, sess.device_pubkey.data(),
                              sess.device_pubkey.size(), sess.sym_key.data(),
                              sess.sym_key.size(), &olen) != PSA_SUCCESS ||
        olen != sess.sym_key.size()) {
        return false;
    }

    if (!sess.pop.empty()) {
        std::array<uint8_t, 32> sha_out{};
        size_t hash_len = 0U;
        if (psa_hash_compute(PSA_ALG_SHA_256,
                             reinterpret_cast<const uint8_t *>(sess.pop.data()),
                             sess.pop.size(), sha_out.data(), sha_out.size(),
                             &hash_len) != PSA_SUCCESS ||
            hash_len != sha_out.size()) {
            return false;
        }
        for (std::size_t i = 0U; i < sess.sym_key.size(); ++i) {
            sess.sym_key[i] = static_cast<uint8_t>(sess.sym_key[i] ^ sha_out[i]);
        }
    }

    // Transaction 1: SessionCmd1 -> SessionResp1
    if (sess.sym_key_id != 0) {
        (void)psa_destroy_key(sess.sym_key_id);
        sess.sym_key_id = 0;
    }
    (void)psa_cipher_abort(&sess.ctx_aes);
    sess.ctx_aes = PSA_CIPHER_OPERATION_INIT;
    sess.cipher_ready = false;

    psa_key_attributes_t aes_attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&aes_attrs, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&aes_attrs, 256);
    psa_set_key_usage_flags(&aes_attrs, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_lifetime(&aes_attrs, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_algorithm(&aes_attrs, PSA_ALG_CTR);

    if (psa_import_key(&aes_attrs, sess.sym_key.data(), sess.sym_key.size(), &sess.sym_key_id) !=
        PSA_SUCCESS) {
        psa_reset_key_attributes(&aes_attrs);
        return false;
    }
    psa_reset_key_attributes(&aes_attrs);

    if (psa_cipher_encrypt_setup(&sess.ctx_aes, sess.sym_key_id, PSA_ALG_CTR) != PSA_SUCCESS ||
        psa_cipher_set_iv(&sess.ctx_aes, sess.rand_iv.data(), sess.rand_iv.size()) != PSA_SUCCESS) {
        (void)psa_cipher_abort(&sess.ctx_aes);
        sess.ctx_aes = PSA_CIPHER_OPERATION_INIT;
        sess.cipher_ready = false;
        return false;
    }
    sess.cipher_ready = true;

    std::array<uint8_t, 32> client_verify{};
    size_t outlen = 0U;
    if (psa_cipher_update(&sess.ctx_aes, sess.device_pubkey.data(), sess.device_pubkey.size(),
                          client_verify.data(), client_verify.size(), &outlen) != PSA_SUCCESS ||
        outlen != client_verify.size()) {
        return false;
    }

    SessionCmd1 cmd1 = SESSION_CMD1__INIT;
    cmd1.client_verify_data.data = client_verify.data();
    cmd1.client_verify_data.len = client_verify.size();

    Sec1Payload sec1_cmd1 = SEC1_PAYLOAD__INIT;
    sec1_cmd1.msg = SEC1_MSG_TYPE__Session_Command1;
    sec1_cmd1.payload_case = SEC1_PAYLOAD__PAYLOAD_SC1;
    sec1_cmd1.sc1 = &cmd1;

    SessionData req1 = SESSION_DATA__INIT;
    req1.sec_ver = SEC_SCHEME_VERSION__SecScheme1;
    req1.proto_case = SESSION_DATA__PROTO_SEC1;
    req1.sec1 = &sec1_cmd1;

    auto packed1 = idf_cpp::prov::protobuf_pack(req1);
    if (!packed1.has_value()) {
        return false;
    }

    auto raw_resp1 = pc.handle_request("test-sec", sess.id, packed1->bytes());
    if (!raw_resp1.has_value()) {
        return false;
    }

    auto resp1 = idf_cpp::prov::UniqueProtobufMessage<SessionData>::unpack(raw_resp1->bytes());
    if (!resp1.has_value() || resp1->get()->proto_case != SESSION_DATA__PROTO_SEC1 ||
        resp1->get()->sec1 == nullptr ||
        resp1->get()->sec1->msg != SEC1_MSG_TYPE__Session_Response1 ||
        resp1->get()->sec1->payload_case != SEC1_PAYLOAD__PAYLOAD_SR1 ||
        resp1->get()->sec1->sr1 == nullptr ||
        resp1->get()->sec1->sr1->device_verify_data.len != 32U) {
        return false;
    }

    std::array<uint8_t, 32> check_buf{};
    if (psa_cipher_update(&sess.ctx_aes, resp1->get()->sec1->sr1->device_verify_data.data,
                          resp1->get()->sec1->sr1->device_verify_data.len, check_buf.data(),
                          check_buf.size(), &outlen) != PSA_SUCCESS ||
        outlen != check_buf.size()) {
        return false;
    }

    if (std::memcmp(check_buf.data(), sess.client_pubkey.data(), sess.client_pubkey.size()) != 0) {
        return false;
    }

    (void)psa_destroy_key(sess.client_key_id);
    sess.client_key_id = 0;
    return true;
}

[[nodiscard]] bool run_sec1_req_endpoint(idf_cpp::prov::ProtocommDirect &pc,
                                         Sec1ClientSession &sess) noexcept {
    std::array<uint8_t, 512> plain{};
    std::array<uint8_t, 512> wire_req{};
    esp_fill_random(plain.data(), plain.size());

    if (sess.sec_ver != 0U && sess.cipher_ready) {
        size_t outlen = 0U;
        if (psa_cipher_update(&sess.ctx_aes, plain.data(), plain.size(), wire_req.data(),
                              wire_req.size(), &outlen) != PSA_SUCCESS ||
            outlen != wire_req.size()) {
            return false;
        }
    } else {
        wire_req = plain;
    }

    const auto req_span = std::as_bytes(std::span<const uint8_t>{wire_req});
    auto resp = pc.handle_request("test-ep", sess.id, req_span);
    if (!resp.has_value() || resp->size() != plain.size()) {
        return false;
    }

    std::array<uint8_t, 512> decrypted{};
    if (sess.sec_ver != 0U && sess.cipher_ready) {
        size_t outlen = 0U;
        if (psa_cipher_update(&sess.ctx_aes,
                              reinterpret_cast<const uint8_t *>(resp->bytes().data()),
                              resp->size(), decrypted.data(), decrypted.size(),
                              &outlen) != PSA_SUCCESS ||
            outlen != decrypted.size()) {
            return false;
        }
    } else {
        std::memcpy(decrypted.data(), resp->bytes().data(), decrypted.size());
    }

    return std::memcmp(plain.data(), decrypted.data(), plain.size()) == 0;
}

[[nodiscard]] bool run_security1_flow() noexcept {
    uint32_t priv_val = kTestPrivMagic;
    auto pc_res = make_direct_test_service(1U, "test pop", priv_val);
    if (!pc_res.has_value()) {
        return false;
    }
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    Sec1ClientSession sess{};
    sess.id = 7U;
    sess.sec_ver = 1U;
    sess.pop = "test pop";

    if (!verify_test_ver_endpoint(pc, sess.id)) {
        return false;
    }
    if (!pc.open_session(sess.id).has_value()) {
        return false;
    }
    if (!run_sec1_handshake(pc, sess)) {
        return false;
    }
    if (!run_sec1_req_endpoint(pc, sess)) {
        return false;
    }
    return pc.close_session(sess.id).has_value();
}

[[nodiscard]] bool run_security1_no_encryption_flow() noexcept {
    uint32_t priv_val = kTestPrivMagic;
    auto pc_res = make_direct_test_service(1U, "test pop", priv_val);
    if (!pc_res.has_value()) {
        return false;
    }
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    Sec1ClientSession sess{};
    sess.id = 1U;
    sess.sec_ver = 1U;
    sess.pop = "test pop";

    if (!pc.open_session(sess.id).has_value()) {
        return false;
    }
    if (!run_sec1_handshake(pc, sess)) {
        return false;
    }
    sess.sec_ver = 0U;
    return !run_sec1_req_endpoint(pc, sess);
}

[[nodiscard]] bool run_security1_session_overflow_flow() noexcept {
    uint32_t priv_val = kTestPrivMagic;
    auto pc_res = make_direct_test_service(1U, "test pop", priv_val);
    if (!pc_res.has_value()) {
        return false;
    }
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    Sec1ClientSession s1{};
    s1.id = 2U;
    s1.sec_ver = 1U;
    s1.pop = "test pop";

    Sec1ClientSession s2{};
    s2.id = 3U;
    s2.sec_ver = 1U;

    if (!pc.open_session(s1.id).has_value()) {
        return false;
    }
    if (!run_sec1_handshake(pc, s1)) {
        return false;
    }
    return !run_sec1_handshake(pc, s2);
}

[[nodiscard]] bool run_security1_wrong_pop_flow() noexcept {
    uint32_t priv_val = kTestPrivMagic;
    auto pc_res = make_direct_test_service(1U, "test pop", priv_val);
    if (!pc_res.has_value()) {
        return false;
    }
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    Sec1ClientSession sess{};
    sess.id = 4U;
    sess.sec_ver = 1U;
    sess.pop = "wrong pop";

    if (!pc.open_session(sess.id).has_value()) {
        return false;
    }
    return !run_sec1_handshake(pc, sess);
}

[[nodiscard]] bool run_security1_insecure_client_flow() noexcept {
    uint32_t priv_val = kTestPrivMagic;
    auto pc_res = make_direct_test_service(1U, "test pop", priv_val);
    if (!pc_res.has_value()) {
        return false;
    }
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    Sec1ClientSession sess{};
    sess.id = 5U;
    sess.sec_ver = 1U;
    sess.pop = "test pop";

    return !run_sec1_handshake(pc, sess) && !run_sec1_req_endpoint(pc, sess);
}

[[nodiscard]] bool run_security1_weak_session_flow() noexcept {
    uint32_t priv_val = kTestPrivMagic;
    auto pc_res = make_direct_test_service(1U, "test pop", priv_val);
    if (!pc_res.has_value()) {
        return false;
    }
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    Sec1ClientSession sess{};
    sess.id = 6U;
    sess.sec_ver = 1U;
    sess.weak = true;
    sess.pop = "test pop";

    if (!pc.open_session(sess.id).has_value()) {
        return false;
    }
    return !run_sec1_handshake(pc, sess) && !run_sec1_req_endpoint(pc, sess);
}

#endif // SEC1

// ---------------------------------------------------------------------------
// SRP6a Client Math Helper for TC-024 Full Handshake Verification
// ---------------------------------------------------------------------------

#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)

struct MpiGuard {
    mbedtls_mpi v{};

    MpiGuard() noexcept { mbedtls_mpi_init(&v); }
    MpiGuard(const MpiGuard &) = delete;
    MpiGuard &operator=(const MpiGuard &) = delete;
    ~MpiGuard() noexcept { mbedtls_mpi_free(&v); }
};

[[nodiscard]] int srp_client_rng(void *, unsigned char *data, size_t len) noexcept {
    esp_fill_random(data, len);
    return 0;
}

[[nodiscard]] bool compute_sha512_padded_pair(std::span<const uint8_t> a,
                                              std::span<const uint8_t> b,
                                              std::array<uint8_t, 64> &digest_out) noexcept {
    constexpr std::size_t kPadSize = 384U;
    std::array<uint8_t, kPadSize> zeros{};
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    if (psa_hash_setup(&op, PSA_ALG_SHA_512) != PSA_SUCCESS) {
        return false;
    }
    bool ok = true;
    if (a.size() < kPadSize) {
        ok = ok && (psa_hash_update(&op, zeros.data(), kPadSize - a.size()) == PSA_SUCCESS);
    }
    ok = ok && (psa_hash_update(&op, a.data(), a.size()) == PSA_SUCCESS);
    if (b.size() < kPadSize) {
        ok = ok && (psa_hash_update(&op, zeros.data(), kPadSize - b.size()) == PSA_SUCCESS);
    }
    ok = ok && (psa_hash_update(&op, b.data(), b.size()) == PSA_SUCCESS);
    size_t outlen = 0U;
    ok = ok && (psa_hash_finish(&op, digest_out.data(), digest_out.size(), &outlen) == PSA_SUCCESS) &&
         (outlen == digest_out.size());
    if (!ok) {
        (void)psa_hash_abort(&op);
    }
    return ok;
}

struct SrpClientHandshakeResult {
    std::array<std::byte, 384> client_pubkey_A{};
    std::array<std::byte, 64> session_key{};
    std::array<std::byte, 64> client_proof_M1{};
    std::array<std::byte, 64> expected_server_proof_M2{};
};

[[nodiscard]] bool run_srp6a_client_side(std::string_view username, std::string_view password,
                                         std::span<const std::byte> salt,
                                         std::span<const std::byte> server_pubkey_B,
                                         SrpClientHandshakeResult &out) noexcept {
    if (psa_crypto_init() != PSA_SUCCESS) {
        return false;
    }

    const uint8_t g_byte = 5U;
    const auto *n_bytes = reinterpret_cast<const uint8_t *>(kSrpPrimeN3072.data());
    const auto *salt_bytes = reinterpret_cast<const uint8_t *>(salt.data());
    const auto *b_bytes = reinterpret_cast<const uint8_t *>(server_pubkey_B.data());

    MpiGuard n_mpi;
    MpiGuard g_mpi;
    MpiGuard s_mpi;
    MpiGuard x_mpi;
    MpiGuard v_mpi;
    MpiGuard k_mpi;
    MpiGuard a_mpi;
    MpiGuard big_a_mpi;
    MpiGuard big_b_mpi;
    MpiGuard u_mpi;
    MpiGuard kv_mpi;
    MpiGuard base_mpi;
    MpiGuard ux_mpi;
    MpiGuard exp_mpi;
    MpiGuard secret_mpi;

    if (mbedtls_mpi_read_binary(&n_mpi.v, n_bytes, kSrpPrimeN3072.size()) != 0 ||
        mbedtls_mpi_read_binary(&g_mpi.v, &g_byte, 1U) != 0 ||
        mbedtls_mpi_read_binary(&s_mpi.v, salt_bytes, salt.size()) != 0 ||
        mbedtls_mpi_read_binary(&big_b_mpi.v, b_bytes, server_pubkey_B.size()) != 0) {
        return false;
    }

    // x = SHA512(s | SHA512(I | ":" | P))
    std::array<uint8_t, 64> inner_hash{};
    {
        psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
        if (psa_hash_setup(&op, PSA_ALG_SHA_512) != PSA_SUCCESS) {
            return false;
        }
        const uint8_t colon = ':';
        size_t hlen = 0U;
        const bool ok =
            (psa_hash_update(&op, reinterpret_cast<const uint8_t *>(username.data()),
                             username.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, &colon, 1U) == PSA_SUCCESS) &&
            (psa_hash_update(&op, reinterpret_cast<const uint8_t *>(password.data()),
                             password.size()) == PSA_SUCCESS) &&
            (psa_hash_finish(&op, inner_hash.data(), inner_hash.size(), &hlen) == PSA_SUCCESS) &&
            (hlen == 64U);
        if (!ok) {
            (void)psa_hash_abort(&op);
            return false;
        }
    }

    // esp_srp.c strips leading zeros on salt via esp_mpi_to_bin(s) before hashing x,
    // while using raw bytes_s for M1. Match mbedtls_mpi_size(s) here.
    const std::size_t s_bin_len = mbedtls_mpi_size(&s_mpi.v);
    std::array<uint8_t, 64> s_bin{};
    if (s_bin_len > s_bin.size() ||
        mbedtls_mpi_write_binary(&s_mpi.v, s_bin.data(), s_bin_len) != 0) {
        return false;
    }

    std::array<uint8_t, 64> x_hash{};
    {
        psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
        if (psa_hash_setup(&op, PSA_ALG_SHA_512) != PSA_SUCCESS) {
            return false;
        }
        size_t hlen = 0U;
        const bool ok =
            (psa_hash_update(&op, s_bin.data(), s_bin_len) == PSA_SUCCESS) &&
            (psa_hash_update(&op, inner_hash.data(), inner_hash.size()) == PSA_SUCCESS) &&
            (psa_hash_finish(&op, x_hash.data(), x_hash.size(), &hlen) == PSA_SUCCESS) &&
            (hlen == 64U);
        if (!ok) {
            (void)psa_hash_abort(&op);
            return false;
        }
    }

    if (mbedtls_mpi_read_binary(&x_mpi.v, x_hash.data(), x_hash.size()) != 0 ||
        mbedtls_mpi_exp_mod(&v_mpi.v, &g_mpi.v, &x_mpi.v, &n_mpi.v, nullptr) != 0) {
        return false;
    }

    // k = SHA512(N | PAD(g))
    std::array<uint8_t, 64> k_hash{};
    if (!compute_sha512_padded_pair(std::span<const uint8_t>{n_bytes, kSrpPrimeN3072.size()},
                                    std::span<const uint8_t>{&g_byte, 1U}, k_hash) ||
        mbedtls_mpi_read_binary(&k_mpi.v, k_hash.data(), k_hash.size()) != 0) {
        return false;
    }

    // Generate 256-bit client private key a, compute A = g^a mod N
    if (mbedtls_mpi_fill_random(&a_mpi.v, 32U, srp_client_rng, nullptr) != 0 ||
        mbedtls_mpi_exp_mod(&big_a_mpi.v, &g_mpi.v, &a_mpi.v, &n_mpi.v, nullptr) != 0) {
        return false;
    }

    const std::size_t a_bin_len = mbedtls_mpi_size(&big_a_mpi.v);
    if (a_bin_len == 0U || a_bin_len > out.client_pubkey_A.size() ||
        mbedtls_mpi_write_binary(&big_a_mpi.v,
                                 reinterpret_cast<uint8_t *>(out.client_pubkey_A.data()),
                                 out.client_pubkey_A.size()) != 0) {
        return false;
    }
    const std::span<const uint8_t> a_span{
        reinterpret_cast<const uint8_t *>(out.client_pubkey_A.data()),
        out.client_pubkey_A.size()};

    // u = SHA512(PAD(A) | PAD(B))
    std::array<uint8_t, 64> u_hash{};
    if (!compute_sha512_padded_pair(a_span, std::span<const uint8_t>{b_bytes, server_pubkey_B.size()},
                                    u_hash) ||
        mbedtls_mpi_read_binary(&u_mpi.v, u_hash.data(), u_hash.size()) != 0) {
        return false;
    }

    // S = (B - k*v)^(a + u*x) mod N
    if (mbedtls_mpi_mul_mpi(&kv_mpi.v, &k_mpi.v, &v_mpi.v) != 0 ||
        mbedtls_mpi_mod_mpi(&kv_mpi.v, &kv_mpi.v, &n_mpi.v) != 0 ||
        mbedtls_mpi_sub_mpi(&base_mpi.v, &big_b_mpi.v, &kv_mpi.v) != 0 ||
        mbedtls_mpi_mod_mpi(&base_mpi.v, &base_mpi.v, &n_mpi.v) != 0 ||
        mbedtls_mpi_mul_mpi(&ux_mpi.v, &u_mpi.v, &x_mpi.v) != 0 ||
        mbedtls_mpi_add_mpi(&exp_mpi.v, &a_mpi.v, &ux_mpi.v) != 0 ||
        mbedtls_mpi_exp_mod(&secret_mpi.v, &base_mpi.v, &exp_mpi.v, &n_mpi.v, nullptr) != 0) {
        return false;
    }

    const std::size_t secret_len = mbedtls_mpi_size(&secret_mpi.v);
    std::array<uint8_t, 384> secret_buf{};
    if (secret_len == 0U || secret_len > secret_buf.size() ||
        mbedtls_mpi_write_binary(&secret_mpi.v, secret_buf.data(), secret_len) != 0) {
        return false;
    }

    // K = SHA512(S)
    size_t klen = 0U;
    if (psa_hash_compute(PSA_ALG_SHA_512, secret_buf.data(), secret_len,
                         reinterpret_cast<uint8_t *>(out.session_key.data()),
                         out.session_key.size(), &klen) != PSA_SUCCESS ||
        klen != 64U) {
        return false;
    }

    // H(N) ^ H(PAD(g))
    std::array<uint8_t, 64> hash_n{};
    std::array<uint8_t, 64> hash_g{};
    std::array<uint8_t, 64> hash_i{};
    size_t hlen = 0U;
    if (psa_hash_compute(PSA_ALG_SHA_512, n_bytes, kSrpPrimeN3072.size(), hash_n.data(),
                         hash_n.size(), &hlen) != PSA_SUCCESS ||
        hlen != 64U) {
        return false;
    }
    {
        std::array<uint8_t, 383> g_pad{};
        psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
        if (psa_hash_setup(&op, PSA_ALG_SHA_512) != PSA_SUCCESS) {
            return false;
        }
        const bool ok =
            (psa_hash_update(&op, g_pad.data(), g_pad.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, &g_byte, 1U) == PSA_SUCCESS) &&
            (psa_hash_finish(&op, hash_g.data(), hash_g.size(), &hlen) == PSA_SUCCESS) &&
            (hlen == 64U);
        if (!ok) {
            (void)psa_hash_abort(&op);
            return false;
        }
    }
    if (psa_hash_compute(PSA_ALG_SHA_512, reinterpret_cast<const uint8_t *>(username.data()),
                         username.size(), hash_i.data(), hash_i.size(), &hlen) != PSA_SUCCESS ||
        hlen != 64U) {
        return false;
    }

    std::array<uint8_t, 64> hash_n_xor_g{};
    for (std::size_t i = 0U; i < 64U; ++i) {
        hash_n_xor_g[i] = static_cast<uint8_t>(hash_n[i] ^ hash_g[i]);
    }

    // M1 = SHA512(H(N)^H(g) | H(I) | salt | A | B | K)
    {
        psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
        if (psa_hash_setup(&op, PSA_ALG_SHA_512) != PSA_SUCCESS) {
            return false;
        }
        const bool ok =
            (psa_hash_update(&op, hash_n_xor_g.data(), hash_n_xor_g.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, hash_i.data(), hash_i.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, salt_bytes, salt.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, a_span.data(), a_span.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, b_bytes, server_pubkey_B.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, reinterpret_cast<const uint8_t *>(out.session_key.data()),
                             out.session_key.size()) == PSA_SUCCESS) &&
            (psa_hash_finish(&op, reinterpret_cast<uint8_t *>(out.client_proof_M1.data()),
                             out.client_proof_M1.size(), &hlen) == PSA_SUCCESS) &&
            (hlen == 64U);
        if (!ok) {
            (void)psa_hash_abort(&op);
            return false;
        }
    }

    // M2 = SHA512(A | M1 | K)
    {
        psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
        if (psa_hash_setup(&op, PSA_ALG_SHA_512) != PSA_SUCCESS) {
            return false;
        }
        const bool ok =
            (psa_hash_update(&op, a_span.data(), a_span.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, reinterpret_cast<const uint8_t *>(out.client_proof_M1.data()),
                             out.client_proof_M1.size()) == PSA_SUCCESS) &&
            (psa_hash_update(&op, reinterpret_cast<const uint8_t *>(out.session_key.data()),
                             out.session_key.size()) == PSA_SUCCESS) &&
            (psa_hash_finish(&op, reinterpret_cast<uint8_t *>(out.expected_server_proof_M2.data()),
                             out.expected_server_proof_M2.size(), &hlen) == PSA_SUCCESS) &&
            (hlen == 64U);
        if (!ok) {
            (void)psa_hash_abort(&op);
            return false;
        }
    }

    return true;
}

#endif // SEC2

} // namespace

// ===========================================================================
// TC-001: Leak test across Sec0 & Sec1 flows
// ===========================================================================
TEST_CASE("protocomm leak test [TC-001]", "[prov][S0][QEMU][TC-001]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) &&        \
    defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    TEST_ASSERT_TRUE(run_security0_flow());
    TEST_ASSERT_TRUE(run_security1_flow());
    vTaskDelay(pdMS_TO_TICKS(10));

    const uint32_t pre_start_mem =
        static_cast<uint32_t>(heap_caps_get_free_size(MALLOC_CAP_DEFAULT));
    const bool r0 = run_security0_flow();
    const bool r1 = run_security1_flow();
    const bool r2 = run_security1_no_encryption_flow();
    const bool r3 = run_security1_session_overflow_flow();
    const bool r4 = run_security1_wrong_pop_flow();
    const bool r5 = run_security1_insecure_client_flow();
    const bool r6 = run_security1_weak_session_flow();
    vTaskDelay(pdMS_TO_TICKS(10));
    const uint32_t post_stop_mem =
        static_cast<uint32_t>(heap_caps_get_free_size(MALLOC_CAP_DEFAULT));

    TEST_ASSERT_TRUE(r0 && r1 && r2 && r3 && r4 && r5 && r6);
    TEST_ASSERT_EQUAL_UINT32(pre_start_mem, post_stop_mem);
#else
    TEST_IGNORE_MESSAGE(
        "Requires CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0=y and "
        "CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=y; skipped in default sdkconfig");
#endif
}

// ===========================================================================
// TC-002: Security 0 basic test
// ===========================================================================
TEST_CASE("protocomm security 0 basic test [TC-002]", "[prov][S0][QEMU][TC-002]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0)
    static_assert(idf_cpp::prov::kSupportsSec0);
    TEST_ASSERT_TRUE(run_security0_flow());
#else
    static_assert(!idf_cpp::prov::kSupportsSec0);
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_0=n; Sec0 test skipped");
#endif
}

// ===========================================================================
// TC-003..TC-008: Security 1 direct-mode tests
// ===========================================================================
TEST_CASE("protocomm security 1 basic test [TC-003]", "[prov][S0][QEMU][TC-003]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    static_assert(idf_cpp::prov::kSupportsSec1);
    TEST_ASSERT_TRUE(run_security1_flow());
#else
    static_assert(!idf_cpp::prov::kSupportsSec1);
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("protocomm security 1 no encryption test [TC-004]", "[prov][S0][QEMU][TC-004]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    TEST_ASSERT_TRUE(run_security1_no_encryption_flow());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("protocomm security 1 session overflow test [TC-005]", "[prov][S0][QEMU][TC-005]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    TEST_ASSERT_TRUE(run_security1_session_overflow_flow());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("protocomm security 1 wrong pop test [TC-006]", "[prov][S0][QEMU][TC-006]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    TEST_ASSERT_TRUE(run_security1_wrong_pop_flow());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("protocomm security 1 insecure client test [TC-007]", "[prov][S0][QEMU][TC-007]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    TEST_ASSERT_TRUE(run_security1_insecure_client_flow());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("protocomm security 1 weak session test [TC-008]", "[prov][S0][QEMU][TC-008]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    TEST_ASSERT_TRUE(run_security1_weak_session_flow());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

// ===========================================================================
// TC-009..TC-013: Sec1 malformed protobuf-c wire frames
// ===========================================================================
TEST_CASE("security1 cmd0 missing sc0 payload NULL dereference [TC-009]",
          "[prov][S0][QEMU][sec1][TC-009]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    TEST_ASSERT_TRUE(pc.set_security("test-sec", idf_cpp::prov::Security1Config{}).has_value());
    constexpr uint32_t kSessionId = 200U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    Sec1Payload payload = SEC1_PAYLOAD__INIT;
    payload.msg = SEC1_MSG_TYPE__Session_Command0;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme1;
    req.proto_case = SESSION_DATA__PROTO_SEC1;
    req.sec1 = &payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("security1 cmd0 msg with sc1 payload oneof type confusion [TC-010]",
          "[prov][S0][QEMU][sec1][TC-010]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    TEST_ASSERT_TRUE(pc.set_security("test-sec", idf_cpp::prov::Security1Config{}).has_value());
    constexpr uint32_t kSessionId = 201U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    std::array<uint8_t, 32> verify_data{};
    verify_data.fill(0x55U);

    SessionCmd1 cmd1 = SESSION_CMD1__INIT;
    cmd1.client_verify_data.data = verify_data.data();
    cmd1.client_verify_data.len = verify_data.size();

    Sec1Payload payload = SEC1_PAYLOAD__INIT;
    payload.msg = SEC1_MSG_TYPE__Session_Command0;
    payload.payload_case = SEC1_PAYLOAD__PAYLOAD_SC1;
    payload.sc1 = &cmd1;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme1;
    req.proto_case = SESSION_DATA__PROTO_SEC1;
    req.sec1 = &payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("security1 cmd1 missing sc1 payload NULL dereference [TC-011]",
          "[prov][S0][QEMU][sec1][TC-011]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    TEST_ASSERT_TRUE(pc.set_security("test-sec", idf_cpp::prov::Security1Config{}).has_value());
    constexpr uint32_t kSessionId = 202U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    Sec1Payload payload = SEC1_PAYLOAD__INIT;
    payload.msg = SEC1_MSG_TYPE__Session_Command1;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme1;
    req.proto_case = SESSION_DATA__PROTO_SEC1;
    req.sec1 = &payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("security1 cmd1 msg with sc0 payload oneof type confusion [TC-012]",
          "[prov][S0][QEMU][sec1][TC-012]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    TEST_ASSERT_TRUE(pc.set_security("test-sec", idf_cpp::prov::Security1Config{}).has_value());
    constexpr uint32_t kSessionId = 203U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    std::array<uint8_t, 32> pubkey{};
    pubkey.fill(0xABU);

    SessionCmd0 cmd0 = SESSION_CMD0__INIT;
    cmd0.client_pubkey.data = pubkey.data();
    cmd0.client_pubkey.len = pubkey.size();

    Sec1Payload payload = SEC1_PAYLOAD__INIT;
    payload.msg = SEC1_MSG_TYPE__Session_Command1;
    payload.payload_case = SEC1_PAYLOAD__PAYLOAD_SC0;
    payload.sc0 = &cmd0;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme1;
    req.proto_case = SESSION_DATA__PROTO_SEC1;
    req.sec1 = &payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

TEST_CASE("security1 sec2 payload with sec_ver=1 cross-scheme type confusion [TC-013]",
          "[prov][S0][QEMU][sec1][TC-013]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    TEST_ASSERT_TRUE(pc.set_security("test-sec", idf_cpp::prov::Security1Config{}).has_value());
    constexpr uint32_t kSessionId = 204U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    std::array<uint8_t, 384> pubkey{};
    pubkey.fill(0xABU);
    uint8_t uname[] = "wifiprov";

    S2SessionCmd0 s2cmd0 = S2_SESSION_CMD0__INIT;
    s2cmd0.client_pubkey.data = pubkey.data();
    s2cmd0.client_pubkey.len = pubkey.size();
    s2cmd0.client_username.data = uname;
    s2cmd0.client_username.len = sizeof(uname) - 1U;

    Sec2Payload sec2_payload = SEC2_PAYLOAD__INIT;
    sec2_payload.msg = SEC2_MSG_TYPE__S2Session_Command0;
    sec2_payload.payload_case = SEC2_PAYLOAD__PAYLOAD_SC0;
    sec2_payload.sc0 = &s2cmd0;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme1;
    req.proto_case = SESSION_DATA__PROTO_SEC2;
    req.sec2 = &sec2_payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_1=n; Sec1 test skipped");
#endif
}

// ===========================================================================
// TC-014..TC-018: Sec2 malformed protobuf-c wire frames (runs in QEMU!)
// ===========================================================================
TEST_CASE("security2 cmd0 oversized username uint16_t truncation heap overflow [TC-014]",
          "[prov][S0][QEMU][sec2][TC-014]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    static_assert(idf_cpp::prov::kSupportsSec2);

    bool created = false;
    bool sec_ok = false;
    bool open_ok = false;
    bool alloc_ok = false;
    bool packed_ok = false;
    bool resp_ok = true;
    {
        auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
        created = pc_res.has_value();
        if (created) {
            idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

            const idf_cpp::prov::Security2Config sec2_cfg{
                .salt = kSec2Salt, .verifier = kSec2Verifier};
            sec_ok = pc.set_security("test-sec", sec2_cfg).has_value();
            constexpr uint32_t kSessionId = 100U;
            open_ok = pc.open_session(kSessionId).has_value();

            constexpr std::size_t kOversizedUsernameLen =
                static_cast<std::size_t>(std::numeric_limits<uint16_t>::max()) + 2U;
            // Use a compact Flash-resident chunk? No: protobuf_pack only reads client_username.
            // Keep a single 65537B DRAM allocation (packed) by pointing client_username at a
            // static const Flash .rodata buffer so Stage 1B's larger BSS/socket tables never
            // hit contiguous-DRAM fragmentation from two simultaneous 65 KiB allocations.
            static constexpr auto kOversizedUsername = []() constexpr {
                std::array<uint8_t, kOversizedUsernameLen> arr{};
                for (auto &b : arr) {
                    b = static_cast<uint8_t>('A');
                }
                return arr;
            }();
            alloc_ok = true;
            if (sec_ok && open_ok && alloc_ok) {
                std::array<uint8_t, 384> client_pubkey{};
                client_pubkey.fill(0xABU);

                S2SessionCmd0 cmd0 = S2_SESSION_CMD0__INIT;
                cmd0.client_username.data = const_cast<uint8_t *>(kOversizedUsername.data());
                cmd0.client_username.len = kOversizedUsernameLen;
                cmd0.client_pubkey.data = client_pubkey.data();
                cmd0.client_pubkey.len = client_pubkey.size();

                Sec2Payload payload = SEC2_PAYLOAD__INIT;
                payload.msg = SEC2_MSG_TYPE__S2Session_Command0;
                payload.payload_case = SEC2_PAYLOAD__PAYLOAD_SC0;
                payload.sc0 = &cmd0;

                SessionData req = SESSION_DATA__INIT;
                req.sec_ver = SEC_SCHEME_VERSION__SecScheme2;
                req.proto_case = SESSION_DATA__PROTO_SEC2;
                req.sec2 = &payload;

                auto packed = idf_cpp::prov::protobuf_pack(req);
                packed_ok = packed.has_value();
                if (packed_ok) {
                    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
                    resp_ok = resp.has_value();
                }
            }
        }
    }

    TEST_ASSERT_TRUE(created);
    TEST_ASSERT_TRUE(sec_ok);
    TEST_ASSERT_TRUE(open_ok);
    TEST_ASSERT_TRUE(alloc_ok);
    TEST_ASSERT_TRUE(packed_ok);
    TEST_ASSERT_FALSE(resp_ok);
    TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
#else
    static_assert(!idf_cpp::prov::kSupportsSec2);
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; Sec2 test skipped");
#endif
}

TEST_CASE("security2 cmd0 missing sc0 payload NULL dereference [TC-015]",
          "[prov][S0][QEMU][sec2][TC-015]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    const idf_cpp::prov::Security2Config sec2_cfg{.salt = kSec2Salt, .verifier = kSec2Verifier};
    TEST_ASSERT_TRUE(pc.set_security("test-sec", sec2_cfg).has_value());
    constexpr uint32_t kSessionId = 101U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    Sec2Payload payload = SEC2_PAYLOAD__INIT;
    payload.msg = SEC2_MSG_TYPE__S2Session_Command0;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme2;
    req.proto_case = SESSION_DATA__PROTO_SEC2;
    req.sec2 = &payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; Sec2 test skipped");
#endif
}

TEST_CASE("security2 cmd0 msg with sc1 payload oneof type confusion heap overflow [TC-016]",
          "[prov][S0][QEMU][sec2][TC-016]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    const idf_cpp::prov::Security2Config sec2_cfg{.salt = kSec2Salt, .verifier = kSec2Verifier};
    TEST_ASSERT_TRUE(pc.set_security("test-sec", sec2_cfg).has_value());
    constexpr uint32_t kSessionId = 102U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    std::array<uint8_t, 64> proof{};
    proof.fill(0x33U);

    S2SessionCmd1 cmd1 = S2_SESSION_CMD1__INIT;
    cmd1.client_proof.data = proof.data();
    cmd1.client_proof.len = proof.size();

    Sec2Payload payload = SEC2_PAYLOAD__INIT;
    payload.msg = SEC2_MSG_TYPE__S2Session_Command0;
    payload.payload_case = SEC2_PAYLOAD__PAYLOAD_SC1;
    payload.sc1 = &cmd1;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme2;
    req.proto_case = SESSION_DATA__PROTO_SEC2;
    req.sec2 = &payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; Sec2 test skipped");
#endif
}

TEST_CASE("security2 cmd1 msg with sc0 payload oneof type confusion [TC-017]",
          "[prov][S0][QEMU][sec2][TC-017]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    const idf_cpp::prov::Security2Config sec2_cfg{.salt = kSec2Salt, .verifier = kSec2Verifier};
    TEST_ASSERT_TRUE(pc.set_security("test-sec", sec2_cfg).has_value());
    constexpr uint32_t kSessionId = 103U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    std::array<uint8_t, 384> pubkey{};
    pubkey.fill(0xABU);
    uint8_t uname[] = "alice";

    S2SessionCmd0 cmd0 = S2_SESSION_CMD0__INIT;
    cmd0.client_username.data = uname;
    cmd0.client_username.len = sizeof(uname) - 1U;
    cmd0.client_pubkey.data = pubkey.data();
    cmd0.client_pubkey.len = pubkey.size();

    Sec2Payload payload = SEC2_PAYLOAD__INIT;
    payload.msg = SEC2_MSG_TYPE__S2Session_Command1;
    payload.payload_case = SEC2_PAYLOAD__PAYLOAD_SC0;
    payload.sc0 = &cmd0;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme2;
    req.proto_case = SESSION_DATA__PROTO_SEC2;
    req.sec2 = &payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; Sec2 test skipped");
#endif
}

TEST_CASE("security2 sec1 payload with sec_ver=2 cross-scheme type confusion heap overflow [TC-018]",
          "[prov][S0][QEMU][sec2][TC-018]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    const idf_cpp::prov::Security2Config sec2_cfg{.salt = kSec2Salt, .verifier = kSec2Verifier};
    TEST_ASSERT_TRUE(pc.set_security("test-sec", sec2_cfg).has_value());
    constexpr uint32_t kSessionId = 104U;
    TEST_ASSERT_TRUE(pc.open_session(kSessionId).has_value());

    std::array<uint8_t, 32> pubkey{};
    pubkey.fill(0xABU);

    SessionCmd0 sec1_cmd0 = SESSION_CMD0__INIT;
    sec1_cmd0.client_pubkey.data = pubkey.data();
    sec1_cmd0.client_pubkey.len = pubkey.size();

    Sec1Payload sec1_payload = SEC1_PAYLOAD__INIT;
    sec1_payload.msg = SEC1_MSG_TYPE__Session_Command0;
    sec1_payload.payload_case = SEC1_PAYLOAD__PAYLOAD_SC0;
    sec1_payload.sc0 = &sec1_cmd0;

    SessionData req = SESSION_DATA__INIT;
    req.sec_ver = SEC_SCHEME_VERSION__SecScheme2;
    req.proto_case = SESSION_DATA__PROTO_SEC1;
    req.sec1 = &sec1_payload;

    auto packed = idf_cpp::prov::protobuf_pack(req);
    TEST_ASSERT_TRUE(packed.has_value());
    const auto resp = pc.handle_request("test-sec", kSessionId, packed->bytes());
    TEST_ASSERT_FALSE(resp.has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; Sec2 test skipped");
#endif
}

// ===========================================================================
// TC-019..TC-029: SRP6a tests (runs directly in QEMU!)
// ===========================================================================
TEST_CASE("SRP init and free test [TC-019]", "[prov][S0][QEMU][srp][TC-019]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto ctx_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    TEST_ASSERT_TRUE(ctx_res.has_value());
    idf_cpp::prov::Srp6aContext ctx = std::move(*ctx_res);
    TEST_ASSERT_TRUE(ctx.is_valid());
    TEST_ASSERT_TRUE(static_cast<bool>(ctx));
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(idf_cpp::prov::Srp6aContext::Stage::Initialized),
                            static_cast<uint8_t>(ctx.stage()));

    idf_cpp::prov::Srp6aContext moved = std::move(ctx);
    TEST_ASSERT_TRUE(moved.is_valid());
    TEST_ASSERT_FALSE(ctx.is_valid());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(idf_cpp::prov::Srp6aContext::Stage::Uninitialized),
                            static_cast<uint8_t>(ctx.stage()));
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP generate salt and verifier test [TC-020]", "[prov][S0][QEMU][srp][TC-020]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto sv_res = idf_cpp::prov::SrpSaltVerifier::generate("wifiprov", "abcd1234", 16U);
    TEST_ASSERT_TRUE(sv_res.has_value());
    TEST_ASSERT_TRUE(sv_res->is_valid());
    TEST_ASSERT_TRUE(static_cast<bool>(*sv_res));
    TEST_ASSERT_EQUAL_UINT32(16U, static_cast<uint32_t>(sv_res->salt().size()));
    TEST_ASSERT_GREATER_THAN_UINT32(0U, static_cast<uint32_t>(sv_res->verifier().size()));

    TEST_ASSERT_FALSE(idf_cpp::prov::SrpSaltVerifier::generate("", "abcd1234", 16U).has_value());
    TEST_ASSERT_FALSE(idf_cpp::prov::SrpSaltVerifier::generate("wifiprov", "", 16U).has_value());
    TEST_ASSERT_FALSE(idf_cpp::prov::SrpSaltVerifier::generate("wifiprov", "abcd1234", 0U).has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP set salt and verifier test [TC-021]", "[prov][S0][QEMU][srp][TC-021]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto ctx_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    TEST_ASSERT_TRUE(ctx_res.has_value());
    idf_cpp::prov::Srp6aContext ctx = std::move(*ctx_res);

    const idf_cpp::Status set_st = ctx.set_salt_verifier(kSec2Salt, kSec2Verifier);
    TEST_ASSERT_TRUE(set_st.has_value());
    TEST_ASSERT_EQUAL_UINT8(
        static_cast<uint8_t>(idf_cpp::prov::Srp6aContext::Stage::CredentialsLoaded),
        static_cast<uint8_t>(ctx.stage()));

    const auto pub_res = ctx.compute_server_pubkey();
    TEST_ASSERT_TRUE(pub_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(384U, static_cast<uint32_t>(pub_res->size()));
    TEST_ASSERT_EQUAL_UINT32(384U, static_cast<uint32_t>(ctx.server_pubkey().size()));
    TEST_ASSERT_EQUAL_UINT8(
        static_cast<uint8_t>(idf_cpp::prov::Srp6aContext::Stage::ServerPubkeyReady),
        static_cast<uint8_t>(ctx.stage()));
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP server public key test [TC-022]", "[prov][S0][QEMU][srp][TC-022]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto ctx_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    TEST_ASSERT_TRUE(ctx_res.has_value());
    idf_cpp::prov::Srp6aContext ctx = std::move(*ctx_res);

    const auto eph_res = ctx.compute_server_pubkey_from_credentials("wifiprov", "abcd1234", 16U);
    TEST_ASSERT_TRUE(eph_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(16U, static_cast<uint32_t>(eph_res->salt.size()));
    TEST_ASSERT_EQUAL_UINT32(384U, static_cast<uint32_t>(eph_res->server_pubkey.size()));
    TEST_ASSERT_EQUAL_UINT8(
        static_cast<uint8_t>(idf_cpp::prov::Srp6aContext::Stage::ServerPubkeyReady),
        static_cast<uint8_t>(ctx.stage()));
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP get session key test [TC-023]", "[prov][S0][QEMU][srp][TC-023]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto ctx_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    TEST_ASSERT_TRUE(ctx_res.has_value());
    idf_cpp::prov::Srp6aContext ctx = std::move(*ctx_res);

    const auto eph_res = ctx.compute_server_pubkey_from_credentials("wifiprov", "abcd1234", 16U);
    TEST_ASSERT_TRUE(eph_res.has_value());

    const auto key_res = ctx.compute_session_key(eph_res->server_pubkey);
    TEST_ASSERT_TRUE(key_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(64U, static_cast<uint32_t>(key_res->size()));
    TEST_ASSERT_EQUAL_UINT32(64U, static_cast<uint32_t>(ctx.session_key().size()));
    TEST_ASSERT_EQUAL_UINT8(
        static_cast<uint8_t>(idf_cpp::prov::Srp6aContext::Stage::SessionKeyReady),
        static_cast<uint8_t>(ctx.stage()));
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP exchange proofs test and full SRP6a client server handshake [TC-024]",
          "[prov][S0][QEMU][srp][TC-024]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    // 1. Mirrored C test: reject all-zero client proof M1
    {
        auto ctx_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
        TEST_ASSERT_TRUE(ctx_res.has_value());
        idf_cpp::prov::Srp6aContext ctx = std::move(*ctx_res);

        const auto eph_res =
            ctx.compute_server_pubkey_from_credentials("wifiprov", "abcd1234", 16U);
        TEST_ASSERT_TRUE(eph_res.has_value());
        TEST_ASSERT_TRUE(ctx.compute_session_key(eph_res->server_pubkey).has_value());

        const std::array<std::byte, idf_cpp::prov::kSrpProofSize> zero_proof{};
        const auto m2_res = ctx.exchange_proofs("wifiprov", zero_proof);
        TEST_ASSERT_FALSE(m2_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_FAIL, m2_res.error().code());
    }

    // 2. Full end-to-end SRP6a client/server flow with SrpSaltVerifier + M1/M2 verification
    {
        auto sv_res = idf_cpp::prov::SrpSaltVerifier::generate("wifiprov", "abcd1234", 16U);
        TEST_ASSERT_TRUE(sv_res.has_value());

        auto srv_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
        TEST_ASSERT_TRUE(srv_res.has_value());
        idf_cpp::prov::Srp6aContext srv = std::move(*srv_res);

        TEST_ASSERT_TRUE(srv.set_salt_verifier(sv_res->salt(), sv_res->verifier()).has_value());
        const auto pub_res = srv.compute_server_pubkey();
        TEST_ASSERT_TRUE(pub_res.has_value());

        SrpClientHandshakeResult cli{};
        TEST_ASSERT_TRUE(
            run_srp6a_client_side("wifiprov", "abcd1234", sv_res->salt(), *pub_res, cli));

        const auto srv_key_res = srv.compute_session_key(cli.client_pubkey_A);
        TEST_ASSERT_TRUE(srv_key_res.has_value());
        TEST_ASSERT_EQUAL_UINT32(64U, static_cast<uint32_t>(srv_key_res->size()));
        TEST_ASSERT_EQUAL_MEMORY(cli.session_key.data(), srv_key_res->data(),
                                 cli.session_key.size());

        const auto m2_res = srv.exchange_proofs("wifiprov", cli.client_proof_M1);
        TEST_ASSERT_TRUE(m2_res.has_value());
        TEST_ASSERT_EQUAL_MEMORY(cli.expected_server_proof_M2.data(), m2_res->data(),
                                 m2_res->size());
        TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(idf_cpp::prov::Srp6aContext::Stage::Verified),
                                static_cast<uint8_t>(srv.stage()));
    }
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP error handling and stage order rejection test [TC-025]",
          "[prov][S0][QEMU][srp][TC-025]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto ctx_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    TEST_ASSERT_TRUE(ctx_res.has_value());
    idf_cpp::prov::Srp6aContext ctx = std::move(*ctx_res);

    // Empty salt / empty verifier spans rejected at runtime (nullptr rejected at compile time above)
    const std::span<const std::byte> empty_span{};
    TEST_ASSERT_FALSE(ctx.set_salt_verifier(empty_span, kSec2Verifier).has_value());
    TEST_ASSERT_FALSE(ctx.set_salt_verifier(kSec2Salt, empty_span).has_value());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(idf_cpp::prov::Srp6aContext::Stage::Initialized),
                            static_cast<uint8_t>(ctx.stage()));

    // Stage-order violations before CredentialsLoaded / ServerPubkeyReady / SessionKeyReady
    TEST_ASSERT_FALSE(ctx.compute_server_pubkey().has_value());
    TEST_ASSERT_FALSE(ctx.compute_session_key(kSec2Verifier).has_value());
    const std::array<std::byte, idf_cpp::prov::kSrpProofSize> dummy_proof{};
    TEST_ASSERT_FALSE(ctx.exchange_proofs("wifiprov", dummy_proof).has_value());

    // Advance to CredentialsLoaded; double set_salt_verifier & from_credentials rejected
    TEST_ASSERT_TRUE(ctx.set_salt_verifier(kSec2Salt, kSec2Verifier).has_value());
    TEST_ASSERT_FALSE(ctx.set_salt_verifier(kSec2Salt, kSec2Verifier).has_value());
    TEST_ASSERT_FALSE(
        ctx.compute_server_pubkey_from_credentials("wifiprov", "abcd1234", 16U).has_value());
    TEST_ASSERT_FALSE(ctx.compute_session_key(kSec2Verifier).has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP verifier consistency test [TC-026]", "[prov][S0][QEMU][srp][TC-026]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto sv1 = idf_cpp::prov::SrpSaltVerifier::generate("wifiprov", "abcd1234", 16U);
    auto sv2 = idf_cpp::prov::SrpSaltVerifier::generate("wifiprov", "abcd1234", 16U);
    TEST_ASSERT_TRUE(sv1.has_value());
    TEST_ASSERT_TRUE(sv2.has_value());
    TEST_ASSERT_EQUAL_UINT32(16U, static_cast<uint32_t>(sv1->salt().size()));
    TEST_ASSERT_EQUAL_UINT32(16U, static_cast<uint32_t>(sv2->salt().size()));
    TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(sv1->verifier().size()),
                             static_cast<uint32_t>(sv2->verifier().size()));

    TEST_ASSERT_NOT_EQUAL(0, std::memcmp(sv1->salt().data(), sv2->salt().data(), 16U));
    TEST_ASSERT_NOT_EQUAL(
        0, std::memcmp(sv1->verifier().data(), sv2->verifier().data(), sv1->verifier().size()));
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP public key randomness test [TC-027]", "[prov][S0][QEMU][srp][TC-027]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto ctx1_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    auto ctx2_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    TEST_ASSERT_TRUE(ctx1_res.has_value());
    TEST_ASSERT_TRUE(ctx2_res.has_value());

    idf_cpp::prov::Srp6aContext ctx1 = std::move(*ctx1_res);
    idf_cpp::prov::Srp6aContext ctx2 = std::move(*ctx2_res);

    TEST_ASSERT_TRUE(ctx1.set_salt_verifier(kSec2Salt, kSec2Verifier).has_value());
    TEST_ASSERT_TRUE(ctx2.set_salt_verifier(kSec2Salt, kSec2Verifier).has_value());

    const auto b1_res = ctx1.compute_server_pubkey();
    const auto b2_res = ctx2.compute_server_pubkey();
    TEST_ASSERT_TRUE(b1_res.has_value());
    TEST_ASSERT_TRUE(b2_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(384U, static_cast<uint32_t>(b1_res->size()));
    TEST_ASSERT_EQUAL_UINT32(384U, static_cast<uint32_t>(b2_res->size()));
    TEST_ASSERT_NOT_EQUAL(0, std::memcmp(b1_res->data(), b2_res->data(), 384U));

    // Anti-leak stage guard: second compute_server_pubkey() on same Srp6aContext must fail
    TEST_ASSERT_FALSE(ctx1.compute_server_pubkey().has_value());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP reject A=0 (RFC 5054 2.5.4) [TC-028]", "[prov][S0][QEMU][srp][TC-028]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto ctx_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    TEST_ASSERT_TRUE(ctx_res.has_value());
    idf_cpp::prov::Srp6aContext ctx = std::move(*ctx_res);

    TEST_ASSERT_TRUE(
        ctx.compute_server_pubkey_from_credentials("wifiprov", "abcd1234", 16U).has_value());

    const std::array<std::byte, 384> zero_A{};
    const auto key_res = ctx.compute_session_key(zero_A);
    TEST_ASSERT_FALSE(key_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, key_res.error().code());
    TEST_ASSERT_TRUE(ctx.session_key().empty());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

TEST_CASE("SRP reject A=N (RFC 5054 2.5.4) [TC-029]", "[prov][S0][QEMU][srp][TC-029]") {
#if defined(CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2) && \
    (CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2)
    auto ctx_res = idf_cpp::prov::Srp6aContext::create(idf_cpp::prov::SrpGroup::Ng3072);
    TEST_ASSERT_TRUE(ctx_res.has_value());
    idf_cpp::prov::Srp6aContext ctx = std::move(*ctx_res);

    TEST_ASSERT_TRUE(
        ctx.compute_server_pubkey_from_credentials("wifiprov", "abcd1234", 16U).has_value());

    const auto key_res = ctx.compute_session_key(kSrpPrimeN3072);
    TEST_ASSERT_FALSE(key_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, key_res.error().code());
    TEST_ASSERT_TRUE(ctx.session_key().empty());
#else
    TEST_IGNORE_MESSAGE("CONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=n; SRP test skipped");
#endif
}

// ===========================================================================
// CPP-02: ProtocommBuffer & UniqueProtobufMessage RAII Contracts
// ===========================================================================
TEST_CASE("idf_cpp::prov ProtocommBuffer and UniqueProtobufMessage RAII contracts [CPP-02]",
          "[prov][S0][QEMU][buffer][protobuf]") {
    // 1. allocate(0) yields a valid-result empty buffer with is_valid() == false
    auto empty_res = idf_cpp::prov::ProtocommBuffer::allocate(0U);
    TEST_ASSERT_TRUE(empty_res.has_value());
    TEST_ASSERT_FALSE(empty_res->is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(*empty_res));
    TEST_ASSERT_TRUE(empty_res->empty());
    TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(empty_res->size()));

    // 2. adopt_malloc(nullptr, 0) yields empty buffer
    auto null_adopted = idf_cpp::prov::ProtocommBuffer::adopt_malloc(nullptr, 0U);
    TEST_ASSERT_FALSE(null_adopted.is_valid());
    TEST_ASSERT_TRUE(null_adopted.empty());

    // 3. copy_text / copy_from / mutable_bytes / release / re-adopt
    auto text_res = idf_cpp::prov::ProtocommBuffer::copy_text("hello-prov");
    TEST_ASSERT_TRUE(text_res.has_value());
    TEST_ASSERT_TRUE(text_res->is_valid());
    TEST_ASSERT_EQUAL_UINT32(10U, static_cast<uint32_t>(text_res->size()));
    TEST_ASSERT_TRUE(text_res->as_text() == std::string_view{"hello-prov"});

    std::size_t released_sz = 0U;
    std::byte *raw_ptr = text_res->release(&released_sz);
    const bool text_valid_after_release = text_res->is_valid();
    auto readopted = idf_cpp::prov::ProtocommBuffer::adopt_malloc(raw_ptr, released_sz);
    TEST_ASSERT_NOT_NULL(raw_ptr);
    TEST_ASSERT_EQUAL_UINT32(10U, static_cast<uint32_t>(released_sz));
    TEST_ASSERT_FALSE(text_valid_after_release);
    TEST_ASSERT_TRUE(readopted.is_valid());
    TEST_ASSERT_TRUE(readopted.as_text() == std::string_view{"hello-prov"});

    // 4. UniqueProtobufMessage pack / pack_into / check / unpack / self-reset / version
    TEST_ASSERT_FALSE(idf_cpp::prov::protobuf_c_version().empty());

    std::array<uint8_t, 8> dummy_pub{1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    SessionCmd0 cmd0 = SESSION_CMD0__INIT;
    cmd0.client_pubkey.data = dummy_pub.data();
    cmd0.client_pubkey.len = dummy_pub.size();

    Sec1Payload sec1 = SEC1_PAYLOAD__INIT;
    sec1.msg = SEC1_MSG_TYPE__Session_Command0;
    sec1.payload_case = SEC1_PAYLOAD__PAYLOAD_SC0;
    sec1.sc0 = &cmd0;

    SessionData msg = SESSION_DATA__INIT;
    msg.sec_ver = SEC_SCHEME_VERSION__SecScheme1;
    msg.proto_case = SESSION_DATA__PROTO_SEC1;
    msg.sec1 = &sec1;

    TEST_ASSERT_TRUE(idf_cpp::prov::protobuf_check(msg));
    const std::size_t packed_sz = idf_cpp::prov::protobuf_packed_size(msg);
    TEST_ASSERT_GREATER_THAN_UINT32(0U, static_cast<uint32_t>(packed_sz));

    std::array<std::byte, 2> too_small{};
    const auto small_res = idf_cpp::prov::protobuf_pack_into(msg, too_small);
    TEST_ASSERT_FALSE(small_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_SIZE, small_res.error().code());

    std::array<std::byte, 64> exact_buf{};
    const auto into_res = idf_cpp::prov::protobuf_pack_into(msg, exact_buf);
    TEST_ASSERT_TRUE(into_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(packed_sz),
                             static_cast<uint32_t>(into_res->size()));

    auto unpacked_res = idf_cpp::prov::UniqueProtobufMessage<SessionData>::unpack(*into_res);
    TEST_ASSERT_TRUE(unpacked_res.has_value());
    TEST_ASSERT_TRUE(unpacked_res->is_valid());
    TEST_ASSERT_EQUAL_INT(SEC_SCHEME_VERSION__SecScheme1, (*unpacked_res)->sec_ver);

    // Self-reset must be a safe no-op
    SessionData *unpacked_ptr = unpacked_res->get();
    unpacked_res->reset(unpacked_ptr);
    TEST_ASSERT_TRUE(unpacked_res->is_valid());
    TEST_ASSERT_EQUAL_PTR(unpacked_ptr, unpacked_res->get());

    // release() + re-wrap + reset()
    SessionData *detached = unpacked_res->release();
    const bool unpacked_valid_after_release = unpacked_res->is_valid();
    idf_cpp::prov::UniqueProtobufMessage<SessionData> rewrapped{detached};
    TEST_ASSERT_FALSE(unpacked_valid_after_release);
    TEST_ASSERT_TRUE(rewrapped.is_valid());
    rewrapped.reset();
    TEST_ASSERT_FALSE(rewrapped.is_valid());
}

// ===========================================================================
// CPP-03: Middle Way 1 `"proto-ver"` (`0xFF53`) JSON Builder & Endpoint
// ===========================================================================
TEST_CASE("idf_cpp::prov Middle Way 1 proto-ver JSON builder and endpoint [CPP-03]",
          "[prov][S0][QEMU][middle_way][proto_ver]") {
    std::array<char, 512> json_buf{};

    // 1. Omitted empty app_name omits app object and encodes prov fields cleanly
    idf_cpp::prov::ProtoVerSpec prov_only{};
    prov_only.prov_version = "netprov-v1.2";
    prov_only.sec_version = idf_cpp::prov::SecurityVersion::Sec2;
    prov_only.sec_patch_version = 1U;
    prov_only.prov_caps[0] = "wifi_scan";
    prov_only.prov_caps[1] = "no_pop";
    prov_only.prov_cap_count = 2U;

    const auto sv1 = idf_cpp::prov::format_proto_ver_json(prov_only, json_buf);
    TEST_ASSERT_TRUE(sv1.has_value());
    TEST_ASSERT_EQUAL_PTR(nullptr, std::strstr(json_buf.data(), "\"app\""));
    TEST_ASSERT_NOT_NULL(std::strstr(json_buf.data(), "\"prov\""));
    TEST_ASSERT_NOT_NULL(std::strstr(json_buf.data(), "\"ver\":\"netprov-v1.2\""));
    TEST_ASSERT_NOT_NULL(std::strstr(json_buf.data(), "\"sec_ver\":2"));
    TEST_ASSERT_NOT_NULL(std::strstr(json_buf.data(), "\"sec_patch_ver\":1"));
    TEST_ASSERT_NOT_NULL(std::strstr(json_buf.data(), "\"cap\":[\"wifi_scan\",\"no_pop\"]"));

    // 2. Non-empty app_name + RFC 8259 JSON escaping (quotes, backslash, newline)
    idf_cpp::prov::ProtoVerSpec with_app{};
    with_app.app_name = "my\"app\\1\n";
    with_app.app_version = "v2.0";
    with_app.app_caps[0] = "ota\"1";
    with_app.app_cap_count = 1U;
    with_app.prov_version = "netprov-v1.2";
    with_app.sec_version = idf_cpp::prov::SecurityVersion::Sec0;
    with_app.sec_patch_version = 0U;

    const auto sv2 = idf_cpp::prov::format_proto_ver_json(with_app, json_buf);
    TEST_ASSERT_TRUE(sv2.has_value());
    TEST_ASSERT_NOT_NULL(std::strstr(json_buf.data(), "\"my\\\"app\\\\1\\n\""));
    TEST_ASSERT_NOT_NULL(std::strstr(json_buf.data(), "\"ver\":\"v2.0\""));
    TEST_ASSERT_NOT_NULL(std::strstr(json_buf.data(), "\"cap\":[\"ota\\\"1\"]"));

    const auto built = idf_cpp::prov::build_proto_ver_response(with_app);
    TEST_ASSERT_TRUE(built.has_value());
    TEST_ASSERT_TRUE(built->as_text() == *sv2);

    // 3. Too-small buffer and cap_count > kMaxProtoVerCaps rejected cleanly
    std::array<char, 8> tiny_buf{};
    TEST_ASSERT_FALSE(idf_cpp::prov::format_proto_ver_json(with_app, tiny_buf).has_value());

    idf_cpp::prov::ProtoVerSpec bad_app_caps = prov_only;
    bad_app_caps.app_cap_count = idf_cpp::prov::kMaxProtoVerCaps + 1U;
    TEST_ASSERT_FALSE(idf_cpp::prov::format_proto_ver_json(bad_app_caps, json_buf).has_value());
    TEST_ASSERT_FALSE(idf_cpp::prov::build_proto_ver_response(bad_app_caps).has_value());

    idf_cpp::prov::ProtoVerSpec bad_prov_caps = prov_only;
    bad_prov_caps.prov_cap_count = idf_cpp::prov::kMaxProtoVerCaps + 1U;
    TEST_ASSERT_FALSE(idf_cpp::prov::format_proto_ver_json(bad_prov_caps, json_buf).has_value());
    TEST_ASSERT_FALSE(idf_cpp::prov::build_proto_ver_response(bad_prov_caps).has_value());

    // 4. Endpoint registration auto-querying session.security_version()
    if constexpr (!idf_cpp::prov::kSupportsSec2 && !idf_cpp::prov::kSupportsSec1 &&
                  !idf_cpp::prov::kSupportsSec0) {
        TEST_IGNORE_MESSAGE(
            "No protocomm security scheme compiled; CPP-03 endpoint subtest skipped");
    } else {
        auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
        TEST_ASSERT_TRUE(pc_res.has_value());
        idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

        std::string_view expected_sec_ver{};
        if constexpr (idf_cpp::prov::kSupportsSec2) {
            const idf_cpp::prov::Security2Config sec2_cfg{
                .salt = kSec2Salt, .verifier = kSec2Verifier};
            TEST_ASSERT_TRUE(pc.set_security("prov-session", sec2_cfg).has_value());
            expected_sec_ver = "\"sec_ver\":2";
        } else if constexpr (idf_cpp::prov::kSupportsSec1) {
            TEST_ASSERT_TRUE(
                pc.set_security("prov-session", idf_cpp::prov::Security1Config{}).has_value());
            expected_sec_ver = "\"sec_ver\":1";
        } else {
            TEST_ASSERT_TRUE(
                pc.set_security("prov-session", idf_cpp::prov::Security0Config{}).has_value());
            expected_sec_ver = "\"sec_ver\":0";
        }

        TEST_ASSERT_TRUE(pc.open_session(1U).has_value());
        TEST_ASSERT_TRUE(pc.close_session(1U).has_value());

        idf_cpp::prov::ProtoVerSpec auto_spec{};
        auto_spec.app_name = "sensor-node";
        auto_spec.app_version = "1.0.0";
        auto_spec.prov_caps[0] = "wifi_scan";
        auto_spec.prov_cap_count = 1U;

        TEST_ASSERT_TRUE(idf_cpp::prov::register_proto_ver_endpoint(pc, auto_spec).has_value());
        const auto ep_resp = pc.handle_request("proto-ver", 0U, {});
        TEST_ASSERT_TRUE(ep_resp.has_value());

        const std::string_view resp_sv = ep_resp->as_text();
        TEST_ASSERT_TRUE(resp_sv.find("\"sensor-node\"") != std::string_view::npos);
        TEST_ASSERT_TRUE(resp_sv.find(expected_sec_ver) != std::string_view::npos);
        TEST_ASSERT_TRUE(resp_sv.find("\"sec_patch_ver\":") != std::string_view::npos);
        TEST_ASSERT_TRUE(resp_sv.find("\"wifi_scan\"") != std::string_view::npos);
    }
}

// ===========================================================================
// CPP-04: Middle Way 1 `"prov-config"` (`0xFF52`) Wi-Fi Config & Bounded Strings
// ===========================================================================
TEST_CASE("idf_cpp::prov Middle Way 1 prov-config Wi-Fi adapter and ProvBoundedString [CPP-04]",
          "[prov][S0][QEMU][middle_way][prov_config]") {
    // 1. ProvBoundedString NUL-safe construction & length bounds
    constexpr std::string_view kExact32Ssid{"12345678901234567890123456789012"};
    constexpr std::string_view kTooLong33Ssid{"123456789012345678901234567890123"};
    constexpr std::string_view kExact63Pass{
        "123456789012345678901234567890123456789012345678901234567890123"};
    constexpr std::string_view kTooLong64Pass{
        "1234567890123456789012345678901234567890123456789012345678901234"};

    const auto ssid_ok =
        idf_cpp::prov::ProvBoundedString<idf_cpp::prov::kMaxWifiSsidLen>::from_view(kExact32Ssid);
    TEST_ASSERT_TRUE(ssid_ok.has_value());
    TEST_ASSERT_EQUAL_UINT32(32U, static_cast<uint32_t>(ssid_ok->size()));
    TEST_ASSERT_EQUAL_UINT32(32U, static_cast<uint32_t>(std::strlen(ssid_ok->c_str())));
    TEST_ASSERT_TRUE(*ssid_ok == kExact32Ssid);

    TEST_ASSERT_FALSE(
        idf_cpp::prov::ProvBoundedString<idf_cpp::prov::kMaxWifiSsidLen>::from_view(kTooLong33Ssid)
            .has_value());

    const auto pass_ok =
        idf_cpp::prov::ProvBoundedString<idf_cpp::prov::kMaxWifiPassphraseLen>::from_view(kExact63Pass);
    TEST_ASSERT_TRUE(pass_ok.has_value());
    TEST_ASSERT_EQUAL_UINT32(63U, static_cast<uint32_t>(pass_ok->size()));
    TEST_ASSERT_EQUAL_UINT32(63U, static_cast<uint32_t>(std::strlen(pass_ok->c_str())));
    TEST_ASSERT_FALSE(
        idf_cpp::prov::ProvBoundedString<idf_cpp::prov::kMaxWifiPassphraseLen>::from_view(kTooLong64Pass)
            .has_value());

    if constexpr (!idf_cpp::prov::kWifiProvSupported) {
        TEST_IGNORE_MESSAGE("kWifiProvSupported=false; prov-config runtime test skipped");
    } else {
        auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
        TEST_ASSERT_TRUE(pc_res.has_value());
        idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

        // 2. Reject empty callbacks
        {
            idf_cpp::prov::WifiConfigHandlers missing_get{};
            missing_get.set_config = [](const idf_cpp::prov::WifiProvCredentials &) noexcept
                -> idf_cpp::Status { return {}; };
            missing_get.apply_config = []() noexcept -> idf_cpp::Status { return {}; };
            TEST_ASSERT_FALSE(
                idf_cpp::prov::register_wifi_config_endpoint(pc, std::move(missing_get)).has_value());

            idf_cpp::prov::WifiConfigHandlers missing_set{};
            missing_set.get_status = []() noexcept -> idf_cpp::Result<idf_cpp::prov::WifiProvStatus> {
                return idf_cpp::prov::WifiProvStatus{};
            };
            missing_set.apply_config = []() noexcept -> idf_cpp::Status { return {}; };
            TEST_ASSERT_FALSE(
                idf_cpp::prov::register_wifi_config_endpoint(pc, std::move(missing_set)).has_value());

            idf_cpp::prov::WifiConfigHandlers missing_apply{};
            missing_apply.get_status = []() noexcept -> idf_cpp::Result<idf_cpp::prov::WifiProvStatus> {
                return idf_cpp::prov::WifiProvStatus{};
            };
            missing_apply.set_config = [](const idf_cpp::prov::WifiProvCredentials &) noexcept
                -> idf_cpp::Status { return {}; };
            TEST_ASSERT_FALSE(
                idf_cpp::prov::register_wifi_config_endpoint(pc, std::move(missing_apply)).has_value());
        }

        // 3. Register all 3 callbacks and exercise CmdGetWifiStatus/CmdSetWifiConfig/CmdApplyWifiConfig
        idf_cpp::prov::WifiProvStationState next_state{idf_cpp::prov::WifiProvStationState::Connected};
        bool got_creds = false;
        bool applied = false;
        std::array<char, 33> rx_ssid{};
        std::size_t rx_ssid_len{0U};
        std::array<char, 64> rx_pass{};
        std::size_t rx_pass_len{0U};
        uint8_t rx_channel{0U};

        idf_cpp::prov::WifiConfigHandlers handlers{};
        handlers.get_status = [&next_state]() noexcept -> idf_cpp::Result<idf_cpp::prov::WifiProvStatus> {
            idf_cpp::prov::WifiProvStatus st{};
            st.state = next_state;
            st.fail_reason = idf_cpp::prov::WifiProvFailReason::NetworkNotFound;
            st.ip4_addr = "192.168.4.1";
            st.auth_mode = idf_cpp::prov::WifiProvAuthMode::Wpa2Psk;
            st.ssid = "TestAP";
            st.bssid = {0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
            st.channel = 6U;
            st.attempts_remaining = 3U;
            return st;
        };
        handlers.set_config = [&got_creds, &rx_ssid, &rx_ssid_len, &rx_pass, &rx_pass_len,
                               &rx_channel](const idf_cpp::prov::WifiProvCredentials &creds) noexcept
            -> idf_cpp::Status {
            if (creds.ssid.size() <= rx_ssid.size()) {
                std::memcpy(rx_ssid.data(), creds.ssid.data(), creds.ssid.size());
                rx_ssid_len = creds.ssid.size();
            }
            if (creds.password.size() <= rx_pass.size()) {
                std::memcpy(rx_pass.data(), creds.password.data(), creds.password.size());
                rx_pass_len = creds.password.size();
            }
            rx_channel = creds.channel;
            got_creds = true;
            return {};
        };
        handlers.apply_config = [&applied]() noexcept -> idf_cpp::Status {
            applied = true;
            return {};
        };

        TEST_ASSERT_TRUE(
            idf_cpp::prov::register_wifi_config_endpoint(pc, std::move(handlers)).has_value());

        // Verify WifiProvStationState -> protobuf WifiStationState mapping across all 4 states
        // Upstream network_config.c maps:
        //   Connected -> WIFI_STATION_STATE__Connected (0)
        //   Connecting -> WIFI_STATION_STATE__Connecting (1)
        //   Disconnected -> WIFI_STATION_STATE__ConnectionFailed (3)
        //   ConnAttemptFailed -> WIFI_STATION_STATE__Connecting (1) with attempt_failed
        constexpr std::array<std::pair<idf_cpp::prov::WifiProvStationState, uint32_t>, 4> kStateMap{{
            {idf_cpp::prov::WifiProvStationState::Connected, 0U},
            {idf_cpp::prov::WifiProvStationState::Connecting, 1U},
            {idf_cpp::prov::WifiProvStationState::Disconnected, 3U},
            {idf_cpp::prov::WifiProvStationState::ConnAttemptFailed, 1U},
        }};

        WireWriter<16> get_req{};
        get_req.push_uint32(1U, 0U);
        get_req.push_bytes(10U, {});
        TEST_ASSERT_FALSE(get_req.overflow);

        for (const auto &[cpp_state, expected_wire_state] : kStateMap) {
            next_state = cpp_state;
            const auto resp = pc.handle_request("prov-config", 1U, get_req.view());
            TEST_ASSERT_TRUE(resp.has_value());
            ParsedWifiStatusResp parsed{};
            TEST_ASSERT_TRUE(parse_wifi_status_response(resp->bytes(), parsed));
            TEST_ASSERT_TRUE(parsed.has_resp);
            TEST_ASSERT_EQUAL_UINT32(1U, parsed.msg);
            TEST_ASSERT_EQUAL_UINT32(0U, parsed.status);
            TEST_ASSERT_EQUAL_UINT32(expected_wire_state, parsed.wifi_sta_state);
        }

        // Dispatch CmdSetWifiConfig with 32B SSID + 63B passphrase + channel=6
        WireWriter<128> sub_set{};
        sub_set.push_text(1U, kExact32Ssid);
        sub_set.push_text(2U, kExact63Pass);
        sub_set.push_uint32(4U, 6U);
        TEST_ASSERT_FALSE(sub_set.overflow);

        WireWriter<160> set_req{};
        set_req.push_uint32(1U, 2U);
        set_req.push_bytes(12U, sub_set.view());
        TEST_ASSERT_FALSE(set_req.overflow);

        TEST_ASSERT_TRUE(pc.handle_request("prov-config", 1U, set_req.view()).has_value());
        TEST_ASSERT_TRUE(got_creds);
        TEST_ASSERT_EQUAL_UINT32(32U, static_cast<uint32_t>(rx_ssid_len));
        TEST_ASSERT_EQUAL_MEMORY(kExact32Ssid.data(), rx_ssid.data(), 32U);
        TEST_ASSERT_EQUAL_UINT32(63U, static_cast<uint32_t>(rx_pass_len));
        TEST_ASSERT_EQUAL_MEMORY(kExact63Pass.data(), rx_pass.data(), 63U);
        TEST_ASSERT_EQUAL_UINT8(6U, rx_channel);

        // Dispatch CmdApplyWifiConfig
        WireWriter<16> apply_req{};
        apply_req.push_uint32(1U, 4U);
        apply_req.push_bytes(14U, {});
        TEST_ASSERT_TRUE(pc.handle_request("prov-config", 1U, apply_req.view()).has_value());
        TEST_ASSERT_TRUE(applied);
    }
}

// ===========================================================================
// CPP-05: Middle Way 1 `"prov-scan"` (`0xFF50`) Wi-Fi Scan & Clamping
// ===========================================================================
TEST_CASE("idf_cpp::prov Middle Way 1 prov-scan Wi-Fi adapter and kScanMaxEntries clamping [CPP-05]",
          "[prov][S0][QEMU][middle_way][prov_scan]") {
    if constexpr (!idf_cpp::prov::kWifiProvSupported) {
        TEST_IGNORE_MESSAGE("kWifiProvSupported=false; prov-scan runtime test skipped");
    } else {
        auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
        TEST_ASSERT_TRUE(pc_res.has_value());
        idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

        // 1. Reject empty callbacks
        {
            idf_cpp::prov::WifiScanHandlers missing_start{};
            missing_start.scan_status = []() noexcept -> idf_cpp::Result<idf_cpp::prov::WifiScanStatus> {
                return idf_cpp::prov::WifiScanStatus{};
            };
            missing_start.scan_result = [](uint16_t) noexcept
                -> idf_cpp::Result<idf_cpp::prov::WifiScanEntry> { return idf_cpp::prov::WifiScanEntry{}; };
            TEST_ASSERT_FALSE(
                idf_cpp::prov::register_wifi_scan_endpoint(pc, std::move(missing_start)).has_value());

            idf_cpp::prov::WifiScanHandlers missing_status{};
            missing_status.scan_start = [](const idf_cpp::prov::WifiScanStartRequest &) noexcept
                -> idf_cpp::Status { return {}; };
            missing_status.scan_result = [](uint16_t) noexcept
                -> idf_cpp::Result<idf_cpp::prov::WifiScanEntry> { return idf_cpp::prov::WifiScanEntry{}; };
            TEST_ASSERT_FALSE(
                idf_cpp::prov::register_wifi_scan_endpoint(pc, std::move(missing_status)).has_value());

            idf_cpp::prov::WifiScanHandlers missing_result{};
            missing_result.scan_start = [](const idf_cpp::prov::WifiScanStartRequest &) noexcept
                -> idf_cpp::Status { return {}; };
            missing_result.scan_status = []() noexcept -> idf_cpp::Result<idf_cpp::prov::WifiScanStatus> {
                return idf_cpp::prov::WifiScanStatus{};
            };
            TEST_ASSERT_FALSE(
                idf_cpp::prov::register_wifi_scan_endpoint(pc, std::move(missing_result)).has_value());
        }

        // 2. Register all 3 callbacks and verify kScanMaxEntries clamping
        bool start_called = false;
        std::size_t result_calls = 0U;
        const uint16_t total_available =
            static_cast<uint16_t>(idf_cpp::prov::kScanMaxEntries + 8U);

        idf_cpp::prov::WifiScanHandlers handlers{};
        handlers.scan_start =
            [&start_called](const idf_cpp::prov::WifiScanStartRequest &req) noexcept -> idf_cpp::Status {
            start_called = req.blocking;
            return {};
        };
        handlers.scan_status =
            []() noexcept -> idf_cpp::Result<idf_cpp::prov::WifiScanStatus> {
            return idf_cpp::prov::WifiScanStatus{.scan_finished = true, .result_count = total_available};
        };
        handlers.scan_result =
            [&result_calls](uint16_t index) noexcept -> idf_cpp::Result<idf_cpp::prov::WifiScanEntry> {
            ++result_calls;
            idf_cpp::prov::WifiScanEntry entry{};
            entry.ssid = "ScanNet";
            entry.bssid = {0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, static_cast<uint8_t>(index)};
            entry.channel = 1U;
            entry.rssi = -55;
            entry.auth = idf_cpp::prov::WifiProvAuthMode::Wpa2Psk;
            return entry;
        };

        TEST_ASSERT_TRUE(
            idf_cpp::prov::register_wifi_scan_endpoint(pc, std::move(handlers)).has_value());

        // Start scan
        WireWriter<32> sub_start{};
        sub_start.push_uint32(1U, 1U); // blocking=true
        sub_start.push_uint32(4U, 120U);
        WireWriter<48> start_req{};
        start_req.push_uint32(1U, 0U);
        start_req.push_bytes(10U, sub_start.view());
        TEST_ASSERT_TRUE(pc.handle_request("prov-scan", 1U, start_req.view()).has_value());
        TEST_ASSERT_TRUE(start_called);

        // Query status (must clamp result_count to kScanMaxEntries)
        WireWriter<16> status_req{};
        status_req.push_uint32(1U, 2U);
        status_req.push_bytes(12U, {});
        const auto status_resp = pc.handle_request("prov-scan", 1U, status_req.view());
        TEST_ASSERT_TRUE(status_resp.has_value());
        ParsedScanStatusResp parsed_status{};
        TEST_ASSERT_TRUE(parse_scan_status_response(status_resp->bytes(), parsed_status));
        TEST_ASSERT_TRUE(parsed_status.has_resp);
        TEST_ASSERT_EQUAL_UINT32(3U, parsed_status.msg);
        TEST_ASSERT_EQUAL_UINT32(0U, parsed_status.status);
        TEST_ASSERT_TRUE(parsed_status.scan_finished);
        TEST_ASSERT_EQUAL_UINT32(idf_cpp::prov::kScanMaxEntries, parsed_status.result_count);

        // Requesting more than kScanMaxEntries is rejected by network_scan bounds check
        {
            WireWriter<16> bad_sub_res{};
            bad_sub_res.push_uint32(1U, 0U);
            bad_sub_res.push_uint32(2U, total_available);
            WireWriter<32> bad_res_req{};
            bad_res_req.push_uint32(1U, 4U);
            bad_res_req.push_bytes(14U, bad_sub_res.view());
            TEST_ASSERT_FALSE(pc.handle_request("prov-scan", 1U, bad_res_req.view()).has_value());
        }

        // Requesting up to kScanMaxEntries succeeds and invokes callback at most kScanMaxEntries times
        WireWriter<16> sub_res{};
        sub_res.push_uint32(1U, 0U);
        sub_res.push_uint32(2U, idf_cpp::prov::kScanMaxEntries);
        WireWriter<32> res_req{};
        res_req.push_uint32(1U, 4U);
        res_req.push_bytes(14U, sub_res.view());

        const auto res_resp = pc.handle_request("prov-scan", 1U, res_req.view());
        TEST_ASSERT_TRUE(res_resp.has_value());
        uint32_t resp_msg = 0U;
        std::size_t entry_count = 0U;
        TEST_ASSERT_TRUE(count_scan_result_entries(res_resp->bytes(), resp_msg, entry_count));
        TEST_ASSERT_EQUAL_UINT32(5U, resp_msg);
        TEST_ASSERT_EQUAL_UINT32(idf_cpp::prov::kScanMaxEntries, static_cast<uint32_t>(result_calls));
        TEST_ASSERT_EQUAL_UINT32(idf_cpp::prov::kScanMaxEntries, static_cast<uint32_t>(entry_count));
    }
}

// ===========================================================================
// CPP-06: Middle Way 1 `"prov-ctrl"` (`0xFF4F`) Wire Dispatch
// ===========================================================================
TEST_CASE("idf_cpp::prov Middle Way 1 prov-ctrl wire dispatch and unset callback status [CPP-06]",
          "[prov][S0][QEMU][middle_way][prov_ctrl]") {
    constexpr std::array<std::byte, 4> kCmdWifiResetWire{
        std::byte{0x08}, std::byte{0x01}, std::byte{0x5A}, std::byte{0x00}};
    constexpr std::array<std::byte, 4> kCmdWifiReprovWire{
        std::byte{0x08}, std::byte{0x03}, std::byte{0x6A}, std::byte{0x00}};

    // 1. Reject both-empty callbacks; single callback succeeds and returns InternalError for unset
    {
        auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
        TEST_ASSERT_TRUE(pc_res.has_value());
        idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

        TEST_ASSERT_FALSE(
            idf_cpp::prov::register_wifi_ctrl_endpoint(pc, idf_cpp::prov::WifiCtrlHandlers{}).has_value());

        int reset_calls = 0;
        idf_cpp::prov::WifiCtrlHandlers partial{};
        partial.on_wifi_reset = [&reset_calls]() noexcept -> idf_cpp::Status {
            ++reset_calls;
            return {};
        };
        TEST_ASSERT_TRUE(
            idf_cpp::prov::register_wifi_ctrl_endpoint(pc, std::move(partial)).has_value());

        const auto reset_resp = pc.handle_request("prov-ctrl", 1U, kCmdWifiResetWire);
        TEST_ASSERT_TRUE(reset_resp.has_value());
        ParsedCtrlResp parsed_reset{};
        TEST_ASSERT_TRUE(parse_ctrl_response(reset_resp->bytes(), parsed_reset));
        TEST_ASSERT_EQUAL_UINT32(2U, parsed_reset.msg);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(STATUS__Success), parsed_reset.status);
        TEST_ASSERT_TRUE(parsed_reset.has_resp_wifi_reset);
        TEST_ASSERT_EQUAL_INT(1, reset_calls);

        const auto reprov_resp = pc.handle_request("prov-ctrl", 1U, kCmdWifiReprovWire);
        TEST_ASSERT_TRUE(reprov_resp.has_value());
        ParsedCtrlResp parsed_reprov{};
        TEST_ASSERT_TRUE(parse_ctrl_response(reprov_resp->bytes(), parsed_reprov));
        TEST_ASSERT_EQUAL_UINT32(4U, parsed_reprov.msg);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(STATUS__InternalError),
                                 parsed_reprov.status);
        TEST_ASSERT_TRUE(parsed_reprov.has_resp_wifi_reprov);
    }

    // 2. Both callbacks registered -> both dispatch cleanly with STATUS__Success
    {
        auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
        TEST_ASSERT_TRUE(pc_res.has_value());
        idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

        int reset_calls = 0;
        int reprov_calls = 0;
        idf_cpp::prov::WifiCtrlHandlers full{};
        full.on_wifi_reset = [&reset_calls]() noexcept -> idf_cpp::Status {
            ++reset_calls;
            return {};
        };
        full.on_wifi_reprov = [&reprov_calls]() noexcept -> idf_cpp::Status {
            ++reprov_calls;
            return {};
        };
        TEST_ASSERT_TRUE(idf_cpp::prov::register_wifi_ctrl_endpoint(pc, std::move(full)).has_value());

        const auto r1 = pc.handle_request("prov-ctrl", 2U, kCmdWifiResetWire);
        TEST_ASSERT_TRUE(r1.has_value());
        ParsedCtrlResp p1{};
        TEST_ASSERT_TRUE(parse_ctrl_response(r1->bytes(), p1));
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(STATUS__Success), p1.status);

        const auto r2 = pc.handle_request("prov-ctrl", 2U, kCmdWifiReprovWire);
        TEST_ASSERT_TRUE(r2.has_value());
        ParsedCtrlResp p2{};
        TEST_ASSERT_TRUE(parse_ctrl_response(r2->bytes(), p2));
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(STATUS__Success), p2.status);
        TEST_ASSERT_EQUAL_INT(1, reset_calls);
        TEST_ASSERT_EQUAL_INT(1, reprov_calls);

        // Omitted oneof ({0x08, 0x01}) is tolerated; mismatched oneof ({0x08, 0x01, 0x6A, 0x00}) is rejected
        constexpr std::array<std::byte, 2> kOmittedOneofWire{std::byte{0x08}, std::byte{0x01}};
        const auto r3 = pc.handle_request("prov-ctrl", 2U, kOmittedOneofWire);
        TEST_ASSERT_TRUE(r3.has_value());
        ParsedCtrlResp p3{};
        TEST_ASSERT_TRUE(parse_ctrl_response(r3->bytes(), p3));
        TEST_ASSERT_EQUAL_UINT32(2U, p3.msg);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(STATUS__Success), p3.status);
        TEST_ASSERT_TRUE(p3.has_resp_wifi_reset);
        TEST_ASSERT_EQUAL_INT(2, reset_calls);
        TEST_ASSERT_EQUAL_INT(1, reprov_calls);

        constexpr std::array<std::byte, 4> kMismatchedOneofWire{
            std::byte{0x08}, std::byte{0x01}, std::byte{0x6A}, std::byte{0x00}};
        const auto r4 = pc.handle_request("prov-ctrl", 2U, kMismatchedOneofWire);
        TEST_ASSERT_FALSE(r4.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, r4.error().code());
        TEST_ASSERT_EQUAL_INT(2, reset_calls);
        TEST_ASSERT_EQUAL_INT(1, reprov_calls);
    }
}

// ===========================================================================
// CPP-07: Middle Way 1 Custom Endpoint (`0xFF54+`)
// ===========================================================================
TEST_CASE("idf_cpp::prov Middle Way 1 custom endpoint reserved name rejection and echo [CPP-07]",
          "[prov][S0][QEMU][middle_way][custom_ep]") {
    auto pc_res = idf_cpp::prov::ProtocommDirect::create_direct();
    TEST_ASSERT_TRUE(pc_res.has_value());
    idf_cpp::prov::ProtocommDirect pc = std::move(*pc_res);

    auto make_echo = []() noexcept -> idf_cpp::prov::ProtocommRequestHandler {
        return [](uint32_t, std::span<const std::byte> req) noexcept
            -> idf_cpp::Result<idf_cpp::prov::ProtocommBuffer> {
            return idf_cpp::prov::ProtocommBuffer::copy_from(req);
        };
    };

    // Reserved names and invalid inputs rejected
    TEST_ASSERT_FALSE(idf_cpp::prov::register_custom_endpoint(pc, "", make_echo()).has_value());
    TEST_ASSERT_FALSE(
        idf_cpp::prov::register_custom_endpoint(pc, "custom-empty", idf_cpp::prov::ProtocommRequestHandler{})
            .has_value());
    TEST_ASSERT_FALSE(
        idf_cpp::prov::register_custom_endpoint(pc, "prov-ctrl", make_echo()).has_value());
    TEST_ASSERT_FALSE(
        idf_cpp::prov::register_custom_endpoint(pc, "prov-scan", make_echo()).has_value());
    TEST_ASSERT_FALSE(
        idf_cpp::prov::register_custom_endpoint(pc, "prov-session", make_echo()).has_value());
    TEST_ASSERT_FALSE(
        idf_cpp::prov::register_custom_endpoint(pc, "prov-config", make_echo()).has_value());
    TEST_ASSERT_FALSE(
        idf_cpp::prov::register_custom_endpoint(pc, "proto-ver", make_echo()).has_value());

    // Valid custom endpoint echoes payload
    TEST_ASSERT_TRUE(
        idf_cpp::prov::register_custom_endpoint(pc, "custom-echo", make_echo()).has_value());
    constexpr std::array<std::byte, 4> kPayload{
        std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE}, std::byte{0xEF}};
    const auto resp = pc.handle_request("custom-echo", 1U, kPayload);
    TEST_ASSERT_TRUE(resp.has_value());
    TEST_ASSERT_EQUAL_UINT32(4U, static_cast<uint32_t>(resp->size()));
    TEST_ASSERT_EQUAL_MEMORY(kPayload.data(), resp->bytes().data(), kPayload.size());
}

// ===========================================================================
// CPP-08: HttpdTransport Standalone & Borrowed HttpServerView
// ===========================================================================
TEST_CASE("idf_cpp::prov HttpdTransport standalone and borrowed HttpServerView lifecycle [CPP-08]",
          "[prov][S0][QEMU][httpd]") {
    ensure_tcpip_initialized();

    // 1. Invalid config leaves ProtocommIdle intact and allows transition to DirectState
    {
        bool created = false;
        bool bad_cfg_valid = true;
        bool fail_start_has_val = true;
        bool idle_still_valid = false;
        bool direct_valid = false;
        idf_cpp::prov::TransportKind direct_kind{idf_cpp::prov::TransportKind::None};
        {
            auto idle_res = idf_cpp::prov::ProtocommIdle::create();
            created = idle_res.has_value();
            if (created) {
                idf_cpp::prov::ProtocommIdle idle = std::move(*idle_res);

                const auto bad_cfg = idf_cpp::prov::HttpdTransportConfig::standalone(
                    {.port = 8090U, .stack_size = 0U, .task_priority = 5U});
                bad_cfg_valid = bad_cfg.validate().has_value();

                auto fail_start = std::move(idle).start_httpd(bad_cfg);
                fail_start_has_val = fail_start.has_value();
                idle_still_valid = idle.is_valid();

                idf_cpp::prov::ProtocommDirect direct = std::move(idle).into_direct();
                direct_valid = direct.is_valid();
                direct_kind = direct.transport_kind();
            }
        }
        TEST_ASSERT_TRUE(created);
        TEST_ASSERT_FALSE(bad_cfg_valid);
        TEST_ASSERT_FALSE(fail_start_has_val);
        TEST_ASSERT_TRUE(idle_still_valid);
        TEST_ASSERT_TRUE(direct_valid);
        TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(idf_cpp::prov::TransportKind::Direct),
                                static_cast<uint8_t>(direct_kind));
    }

    // 2. Standalone start_httpd -> proto-ver -> stop
    {
        const auto cfg = idf_cpp::prov::HttpdTransportConfig::standalone(
            {.port = 8090U, .stack_size = 8192U, .task_priority = 5U});
        TEST_ASSERT_TRUE(cfg.validate().has_value());

        auto prov_res = idf_cpp::prov::ProtocommStarted::start_httpd(cfg);
        TEST_ASSERT_TRUE(prov_res.has_value());
        idf_cpp::prov::ProtocommStarted prov = std::move(*prov_res);

        const auto kind = prov.transport_kind();
        const idf_cpp::prov::ProtoVerSpec spec{.app_name = "httpd-standalone",
                                           .sec_version = idf_cpp::prov::SecurityVersion::Sec2,
                                           .sec_patch_version = 1U};
        const idf_cpp::Status ver_st = idf_cpp::prov::register_proto_ver_endpoint(prov, spec);
        const idf_cpp::Status stop_st = prov.stop();

        TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(idf_cpp::prov::TransportKind::HttpdStandalone),
                                static_cast<uint8_t>(kind));
        TEST_ASSERT_TRUE(ver_st.has_value());
        TEST_ASSERT_TRUE(stop_st.has_value());
        TEST_ASSERT_FALSE(prov.is_valid());
    }

    // 3. Borrowed HttpServerView -> proto-ver & custom endpoint -> stop -> HttpServer still alive & zero URI leaks
    {
        idf_cpp::http::HttpServerConfig srv_cfg{};
        srv_cfg.server_port = 8091U;
        srv_cfg.ctrl_port = static_cast<uint16_t>(idf_cpp::http::kDefaultCtrlPort + 1U);
        srv_cfg.max_uri_handlers = 8U;
        srv_cfg.stack_size = 8192U;

        auto srv_res = idf_cpp::http::HttpServer::create(srv_cfg);
        TEST_ASSERT_TRUE(srv_res.has_value());
        idf_cpp::http::HttpServer server = std::move(*srv_res);

        idf_cpp::http::UriConfig app_uri{};
        app_uri.uri = "/app_health";
        app_uri.method = idf_cpp::http::HttpMethod::Get;
        const idf_cpp::Status app_reg = server.register_uri(
            app_uri, [](idf_cpp::http::HttpRequest) noexcept -> idf_cpp::Status { return {}; });

        const auto borrow_cfg = idf_cpp::prov::HttpdTransportConfig::borrowed(server.view());
        const idf_cpp::Status borrow_valid = borrow_cfg.validate();

        idf_cpp::prov::TransportKind prov_kind{idf_cpp::prov::TransportKind::None};
        idf_cpp::Status ver_st{};
        idf_cpp::Status custom_st{};
        idf_cpp::Status prov_stop_st{};

        auto prov_res = idf_cpp::prov::ProtocommStarted::start_httpd(borrow_cfg);
        if (prov_res.has_value()) {
            idf_cpp::prov::ProtocommStarted prov = std::move(*prov_res);
            prov_kind = prov.transport_kind();
            const idf_cpp::prov::ProtoVerSpec spec{.app_name = "httpd-borrowed",
                                               .sec_version = idf_cpp::prov::SecurityVersion::Sec2,
                                               .sec_patch_version = 1U};
            ver_st = idf_cpp::prov::register_proto_ver_endpoint(prov, spec);
            custom_st = idf_cpp::prov::register_custom_endpoint(
                prov, "custom-ep",
                [](uint32_t, std::span<const std::byte> req) noexcept
                    -> idf_cpp::Result<idf_cpp::prov::ProtocommBuffer> {
                    return idf_cpp::prov::ProtocommBuffer::copy_from(req);
                });
            prov_stop_st = prov.stop();
        }

        // Verify HttpServer remains alive and all prov URIs were cleanly unregistered
        const bool server_still_valid = server.is_valid();
        const idf_cpp::Status app_unreg = server.unregister_uri("/app_health");

        idf_cpp::http::UriConfig rereg_ver{};
        rereg_ver.uri = "/proto-ver";
        rereg_ver.method = idf_cpp::http::HttpMethod::Post;
        const idf_cpp::Status rereg_ver_st = server.register_uri(
            rereg_ver, [](idf_cpp::http::HttpRequest) noexcept -> idf_cpp::Status { return {}; });

        idf_cpp::http::UriConfig rereg_custom{};
        rereg_custom.uri = "/custom-ep";
        rereg_custom.method = idf_cpp::http::HttpMethod::Post;
        const idf_cpp::Status rereg_custom_st = server.register_uri(
            rereg_custom, [](idf_cpp::http::HttpRequest) noexcept -> idf_cpp::Status { return {}; });

        const idf_cpp::Status srv_stop_st = server.stop();

        TEST_ASSERT_TRUE(app_reg.has_value());
        TEST_ASSERT_TRUE(borrow_valid.has_value());
        TEST_ASSERT_TRUE(prov_res.has_value());
        TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(idf_cpp::prov::TransportKind::HttpdBorrowed),
                                static_cast<uint8_t>(prov_kind));
        TEST_ASSERT_TRUE(ver_st.has_value());
        TEST_ASSERT_TRUE(custom_st.has_value());
        TEST_ASSERT_TRUE(prov_stop_st.has_value());
        TEST_ASSERT_TRUE(server_still_valid);
        TEST_ASSERT_TRUE(app_unreg.has_value());
        TEST_ASSERT_TRUE(rereg_ver_st.has_value());
        TEST_ASSERT_TRUE(rereg_custom_st.has_value());
        TEST_ASSERT_TRUE(srv_stop_st.has_value());
    }
}

// ===========================================================================
// CPP-09: BleNameUuidTable, BleTransportConfig, ConsoleTransportConfig & Events
// ===========================================================================
TEST_CASE("idf_cpp::prov BleNameUuidTable BleTransportConfig ConsoleTransportConfig and events [CPP-09]",
          "[prov][S0][QEMU][ble_config]") {
    const auto std_tbl = idf_cpp::prov::BleNameUuidTable::wifi_standard();
    TEST_ASSERT_TRUE(std_tbl.validate().has_value());
    TEST_ASSERT_EQUAL_UINT16(idf_cpp::prov::kUuidProtoVer, std_tbl.find_uuid("proto-ver").value_or(0U));
    TEST_ASSERT_EQUAL_UINT16(idf_cpp::prov::kUuidProvSession,
                             std_tbl.find_uuid("prov-session").value_or(0U));
    TEST_ASSERT_EQUAL_UINT16(idf_cpp::prov::kUuidProvConfig,
                             std_tbl.find_uuid("prov-config").value_or(0U));

    auto full_tbl = idf_cpp::prov::BleNameUuidTable::wifi_full();
    TEST_ASSERT_TRUE(full_tbl.validate().has_value());
    TEST_ASSERT_EQUAL_UINT16(idf_cpp::prov::kUuidProvScan,
                             full_tbl.find_uuid("prov-scan").value_or(0U));
    TEST_ASSERT_EQUAL_UINT16(idf_cpp::prov::kUuidProvCtrl,
                             full_tbl.find_uuid("prov-ctrl").value_or(0U));

    // Custom UUID bounds & duplicate/reserved checks
    TEST_ASSERT_FALSE(full_tbl.add_custom("bad-reserved", idf_cpp::prov::kUuidProtoVer).has_value());
    TEST_ASSERT_FALSE(full_tbl.add("", 0xFF60U).has_value());
    TEST_ASSERT_FALSE(full_tbl.add("zero-uuid", 0U).has_value());
    TEST_ASSERT_TRUE(full_tbl.add_custom("custom-1", idf_cpp::prov::kUuidCustomMin).has_value());
    TEST_ASSERT_FALSE(full_tbl.add_custom("custom-1", 0xFF55U).has_value());
    TEST_ASSERT_FALSE(full_tbl.add_custom("custom-dup-uuid", idf_cpp::prov::kUuidCustomMin).has_value());

    // BleTransportConfig validation
    idf_cpp::prov::BleTransportConfig ble_cfg{};
    ble_cfg.device_name = "PROV_CPP";
    TEST_ASSERT_TRUE(ble_cfg.validate().has_value());

    idf_cpp::prov::BleTransportConfig empty_name_cfg = ble_cfg;
    empty_name_cfg.device_name = "";
    TEST_ASSERT_FALSE(empty_name_cfg.validate().has_value());

    idf_cpp::prov::BleTransportConfig long_name_cfg = ble_cfg;
    long_name_cfg.device_name = "123456789012345678901234567890"; // 30 bytes > 29
    TEST_ASSERT_FALSE(long_name_cfg.validate().has_value());

    std::array<uint8_t, 30> long_mfg{};
    idf_cpp::prov::BleTransportConfig long_mfg_cfg = ble_cfg;
    long_mfg_cfg.manufacturer_data = long_mfg;
    TEST_ASSERT_FALSE(long_mfg_cfg.validate().has_value());

    // Combined 31-byte scan-response limit: (2 + name_len) + (2 + mfg_len) <= kMaxBleScanRspLen
    std::array<uint8_t, 12> ok_combined_mfg{};
    idf_cpp::prov::BleTransportConfig ok_combined_cfg = ble_cfg;
    ok_combined_cfg.device_name = "PROV_CPP_1234"; // 2 + 15 = 17 B
    ok_combined_cfg.manufacturer_data = ok_combined_mfg; // 2 + 12 = 14 B (total 31 B)
    TEST_ASSERT_TRUE(ok_combined_cfg.validate().has_value());

    std::array<uint8_t, 13> over_combined_mfg{};
    idf_cpp::prov::BleTransportConfig over_combined_cfg = ok_combined_cfg;
    over_combined_cfg.manufacturer_data = over_combined_mfg; // 17 + 15 = 32 B > 31 B
    TEST_ASSERT_FALSE(over_combined_cfg.validate().has_value());

    // ConsoleTransportConfig validation
    constexpr idf_cpp::prov::ConsoleTransportConfig kGoodConsole{};
    TEST_ASSERT_TRUE(kGoodConsole.validate().has_value());
    constexpr idf_cpp::prov::ConsoleTransportConfig kBadConsole{.stack_size = 0U, .task_priority = 3U};
    TEST_ASSERT_FALSE(kBadConsole.validate().has_value());

    // Typed Event Descriptors
    TEST_ASSERT_EQUAL(idf_cpp::prov::kSecurityEventsSupported,
                      idf_cpp::prov::ProtocommSecurityEventBase::is_supported());
    if constexpr (idf_cpp::prov::kSecurityEventsSupported) {
        TEST_ASSERT_NOT_NULL(idf_cpp::prov::ProtocommSecurityEventBase::base());
    } else {
        TEST_ASSERT_NULL(idf_cpp::prov::ProtocommSecurityEventBase::base());
    }
    TEST_ASSERT_EQUAL_INT32(0, idf_cpp::prov::SecuritySessionSetupOkEvent::kId);
    TEST_ASSERT_EQUAL_INT32(1, idf_cpp::prov::SecuritySessionInvalidParamsEvent::kId);
    TEST_ASSERT_EQUAL_INT32(2, idf_cpp::prov::SecuritySessionCredentialsMismatchEvent::kId);

    if constexpr (idf_cpp::prov::kBleSupported) {
        TEST_ASSERT_NOT_NULL(idf_cpp::prov::BleTransportEventBase::base());
    } else {
        TEST_ASSERT_NULL(idf_cpp::prov::BleTransportEventBase::base());
    }
    TEST_ASSERT_EQUAL_INT32(0, idf_cpp::prov::BleConnectedEvent::kId);
    TEST_ASSERT_EQUAL_INT32(1, idf_cpp::prov::BleDisconnectedEvent::kId);
}

// ===========================================================================
// CPP-10: BleTransport Multi-Cycle Lifecycle (HIL Only)
// ===========================================================================
TEST_CASE("idf_cpp::prov BleTransport multi-cycle start_ble and stop lifecycle [CPP-10]",
          "[prov][S0][HIL][ble]") {
#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
    if (!has_hw_efuse_mac()) {
        TEST_IGNORE_MESSAGE("QEMU omits BT controller/PHY hardware; requires physical S0/S3 HIL");
    }
    if constexpr (!idf_cpp::prov::kSupportsSec2 && !idf_cpp::prov::kSupportsSec1 &&
                  !idf_cpp::prov::kSupportsSec0) {
        TEST_IGNORE_MESSAGE(
            "No protocomm security scheme compiled; BleTransport HIL test skipped");
    } else {
        ensure_nvs_ready();

        std::size_t heap_after_cycle0 = 0U;
        std::size_t heap_after_cycle1 = 0U;

        for (int cycle = 0; cycle < 2; ++cycle) {
            auto endpoints = idf_cpp::prov::BleNameUuidTable::wifi_full();
            const idf_cpp::Status ep_add =
                endpoints.add_custom("custom-ep", idf_cpp::prov::kUuidCustomMin);
            TEST_ASSERT_TRUE(ep_add.has_value());

            idf_cpp::prov::BleTransportConfig cfg{};
            cfg.device_name = "PROV_CPP_HIL";
            cfg.endpoints = endpoints;
            cfg.keep_ble_on = false;

            auto prov_res = idf_cpp::prov::ProtocommStarted::start_ble(cfg);
            TEST_ASSERT_TRUE(prov_res.has_value());
            idf_cpp::prov::ProtocommStarted prov = std::move(*prov_res);

            idf_cpp::Status sec_st{};
            idf_cpp::prov::ProtoVerSpec ver_spec{};
            ver_spec.app_name = "ble-hil";
            ver_spec.sec_patch_version = 1U;
            if constexpr (idf_cpp::prov::kSupportsSec2) {
                const idf_cpp::prov::Security2Config sec2_cfg{
                    .salt = kSec2Salt, .verifier = kSec2Verifier};
                sec_st = prov.set_security("prov-session", sec2_cfg);
                ver_spec.sec_version = idf_cpp::prov::SecurityVersion::Sec2;
            } else if constexpr (idf_cpp::prov::kSupportsSec1) {
                sec_st = prov.set_security("prov-session", idf_cpp::prov::Security1Config{});
                ver_spec.sec_version = idf_cpp::prov::SecurityVersion::Sec1;
            } else {
                sec_st = prov.set_security("prov-session", idf_cpp::prov::Security0Config{});
                ver_spec.sec_version = idf_cpp::prov::SecurityVersion::Sec0;
            }
            const idf_cpp::Status ver_st = idf_cpp::prov::register_proto_ver_endpoint(prov, ver_spec);

            idf_cpp::prov::WifiCtrlHandlers ctrl_handlers{};
            ctrl_handlers.on_wifi_reset = []() noexcept -> idf_cpp::Status { return {}; };
            const idf_cpp::Status ctrl_st =
                idf_cpp::prov::register_wifi_ctrl_endpoint(prov, std::move(ctrl_handlers));

            const idf_cpp::Status custom_st = idf_cpp::prov::register_custom_endpoint(
                prov, "custom-ep",
                [](uint32_t, std::span<const std::byte> req) noexcept
                    -> idf_cpp::Result<idf_cpp::prov::ProtocommBuffer> {
                    return idf_cpp::prov::ProtocommBuffer::copy_from(req);
                });

            // Allow NimBLE host task to complete controller sync and start advertising
            // before stopping, matching ESP-IDF protocomm_nimble lifecycle requirements.
            vTaskDelay(pdMS_TO_TICKS(500));

            const bool client_before_stop = prov.ble_has_attached_client();
            const idf_cpp::Status stop_st = prov.stop();
            // Allow IDLE task to reclaim NimBLE host task stack before heap measurement.
            vTaskDelay(pdMS_TO_TICKS(200));
            const bool client_after_stop = prov.ble_has_attached_client();
            const bool heap_ok = heap_caps_check_integrity_all(true);

            // Stop session BEFORE Unity assertions so assertion failure never leaks NimBLE host state.
            TEST_ASSERT_TRUE(sec_st.has_value());
            TEST_ASSERT_TRUE(ver_st.has_value());
            TEST_ASSERT_TRUE(ctrl_st.has_value());
            TEST_ASSERT_TRUE(custom_st.has_value());
            TEST_ASSERT_FALSE(client_before_stop);
            TEST_ASSERT_TRUE(stop_st.has_value());
            TEST_ASSERT_FALSE(client_after_stop);
            TEST_ASSERT_TRUE(heap_ok);

            if (cycle == 0) {
                heap_after_cycle0 = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
            } else {
                heap_after_cycle1 = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
            }
        }

        const std::size_t delta = heap_after_cycle0 >= heap_after_cycle1
                                      ? (heap_after_cycle0 - heap_after_cycle1)
                                      : (heap_after_cycle1 - heap_after_cycle0);
        TEST_ASSERT_LESS_OR_EQUAL(1024U, static_cast<uint32_t>(delta));
    }
#else
    TEST_IGNORE_MESSAGE("BT/NimBLE disabled in sdkconfig; BleTransport HIL test skipped");
#endif
}
