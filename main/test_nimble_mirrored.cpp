// Leg 3 Independent Blind Test Mirror (ADR-007) — Stage 1A NimBLE Host (`idf_cpp_nimble`)
//
// Mirrored Coverage Mapping (7 / 7 active S0-compatible `bt` TEST_CASEs + memory_release + C++26 contracts):
// +--------+--------------------------------------------------------+--------------------------------------------------------------------+----------------------------------------------------+
// | ID     | Original ESP-IDF v6.1 Source                           | Mirrored C++26 TEST_CASE / Static Proof                            | Tags                                               |
// +--------+--------------------------------------------------------+--------------------------------------------------------------------+----------------------------------------------------+
// | TC-001 | bt/test_apps/basic_unit_test/test_bt_common.c:20       | BTDM controller compile version check (esp32 && BT && controller)  | [nimble][S0][QEMU][bt_common][TC-001]              |
// | TC-002 | bt/test_apps/basic_unit_test/test_smp.c:55             | Legacy CONFIG_BT_SMP_CRYPTO_STACK_NATIVE P-256 ECC (inactive v6.1) | [nimble][S0][ble_smp][native_crypto][TC-002]       |
// | TC-003 | bt/test_apps/basic_unit_test/test_smp.c:89             | Bluedroid static passkey + C++26 HostConfig SmIoCap/KeyDist parity | [nimble][S0][QEMU][ble_smp][TC-003]                |
// | TC-004 | bt/test_apps/basic_unit_test/test_tinycrypt_ecc.c:65   | TinyCrypt ECC P-256 public key check                               | [nimble][S0][QEMU][ble_smp][tinycrypt_ecc][TC-004] |
// | TC-005 | bt/test_apps/basic_unit_test/test_tinycrypt_ecc.c:96   | TinyCrypt ECC P-256 vli_mmod_fast                                  | [nimble][S0][QEMU][ble_smp][tinycrypt_ecc][TC-005] |
// | TC-006 | bt/test_apps/basic_unit_test/test_tinycrypt_ecc.c:114  | TinyCrypt ECC P-192 public key check (uECC_SUPPORTS_secp192r1)     | [nimble][S0][QEMU][ble_smp][tinycrypt_ecc][TC-006] |
// | TC-007 | bt/test_apps/basic_unit_test/test_tinycrypt_ecc.c:146  | TinyCrypt ECC P-192 vli_mmod_fast (uECC_SUPPORTS_secp192r1)        | [nimble][S0][QEMU][ble_smp][tinycrypt_ecc][TC-007] |
// | MEM-01 | bt/test_apps/memory_release/main/test_app_main.c:84    | Multi-cycle NimBLE start/stop, NvsBondStore & release_classic_bt() | [nimble][S0][HIL][lifecycle][memory_release]       |
// | CPP-01 | ADR-003 / error.hpp                                    | HostError & BleHciError categories, zero ESP_ERR collision, name   | [nimble][S0][QEMU][error]                          |
// | CPP-02 | ADR-003 / types.hpp                                    | BleAddress MacAddress roundtrip, subtypes, parse & formatting      | [nimble][S0][QEMU][types]                          |
// | CPP-03 | ADR-003 / types.hpp                                    | BleUuid SIG-Base normalization, identical_encoding, parse/format   | [nimble][S0][QEMU][types]                          |
// | CPP-04 | ADR-003 / config,host,mbuf,gap_service,bond_store.hpp  | Compile-time static_assert(!requires{...}) & move-only proofs      | compile-time static_assert                         |
// | CPP-05 | ADR-003 / host,mbuf,gap_service,bond_store.hpp         | Pre-init Disabled/Invalid guards & empty UniqueMbuf invariants     | [nimble][S0][QEMU][lifecycle]                      |
// +--------+--------------------------------------------------------+--------------------------------------------------------------------+----------------------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/task.h"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "esp_err.h"
#include "esp_mac.h"
#include "idf_cpp/bt/nimble/nimble.hpp"
#include "idf_cpp/core/core.hpp"
#include "sdkconfig.h"
#include "soc/soc_caps.h"
#include "unity.h"

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
#include "freertos/semphr.h"

#include <atomic>

#include "esp_heap_caps.h"
#if __has_include("nvs_flash.h")
#include "nvs_flash.h"
#endif
#endif

#if (defined(CONFIG_BT_SMP_CRYPTO_STACK_NATIVE) && (CONFIG_BT_SMP_CRYPTO_STACK_NATIVE) && \
     __has_include("p_256_ecc_pp.h")) ||                                                   \
    (defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&                                  \
     defined(CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT) &&                                      \
     (CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT) && __has_include("tinycrypt/ecc.h"))
#include <cstring>

#include "esp_random.h"
#endif

#if defined(CONFIG_BT_SMP_CRYPTO_STACK_NATIVE) && (CONFIG_BT_SMP_CRYPTO_STACK_NATIVE) && \
    __has_include("p_256_ecc_pp.h")
#include "p_256_ecc_pp.h"
#endif

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&               \
    defined(CONFIG_BT_BLUEDROID_ENABLED) && (CONFIG_BT_BLUEDROID_ENABLED) && \
    defined(CONFIG_BT_BLE_ENABLED) && (CONFIG_BT_BLE_ENABLED) &&       \
    defined(CONFIG_BT_BLE_SMP_ENABLE) && (CONFIG_BT_BLE_SMP_ENABLE) && \
    __has_include("esp_gap_ble_api.h")
#include "esp_bt_device.h"
#include "esp_bt_main.h"
#include "esp_gap_ble_api.h"
#endif

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&                       \
    defined(CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT) && (CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT) && \
    __has_include("tinycrypt/ecc.h")
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-const-variable"
#include "tinycrypt/ecc.h"
#pragma GCC diagnostic pop
#endif

#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32) && \
    defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&             \
    defined(CONFIG_BT_CONTROLLER_ENABLED) && (CONFIG_BT_CONTROLLER_ENABLED)
extern "C" bool btdm_controller_compile_version_check(void);
#endif

namespace {

// ---------------------------------------------------------------------------
// CPP-04: Compile-Time Contracts & Negative `static_assert(!requires{...})`
// ---------------------------------------------------------------------------

template <typename T>
concept CanBoolCast = requires(T val) { static_cast<bool>(val); };

// Error types: trivially copyable, zero implicit/explicit bool conversion, DomainErrorConvertible
static_assert(std::is_trivially_copyable_v<idf_cpp::bt::nimble::HostError>);
static_assert(!std::is_convertible_v<idf_cpp::bt::nimble::HostError, bool>);
static_assert(!CanBoolCast<idf_cpp::bt::nimble::HostError>);
static_assert(!std::is_convertible_v<int, idf_cpp::bt::nimble::HostError>);
static_assert(!std::is_convertible_v<idf_cpp::bt::nimble::HostError::Code, idf_cpp::bt::nimble::HostError>);
static_assert(idf_cpp::core::DomainErrorConvertible<idf_cpp::bt::nimble::HostError>);
static_assert(idf_cpp::core::DomainErrorConvertible<idf_cpp::bt::nimble::BleHciError>);

// Value types: BleAddress & BleUuid
static_assert(std::is_trivially_copyable_v<idf_cpp::bt::nimble::BleAddress>);
static_assert(idf_cpp::bt::nimble::BleAddress::kAddressBytes == 6U);
static_assert(std::is_trivially_copyable_v<idf_cpp::bt::nimble::BleUuid>);
static_assert(idf_cpp::bt::nimble::BleUuid::kStrBufferLen == 37U);

// Config trait consistency
static_assert(idf_cpp::bt::nimble::kSupported == idf_cpp::soc::caps::kHasBle);
static_assert(idf_cpp::bt::nimble::kHasClassicBt == idf_cpp::soc::caps::kHasBtClassic);
static_assert(idf_cpp::bt::nimble::BondStore::kPersistsInNvs == idf_cpp::bt::nimble::kNvsPersistEnabled);
static_assert(idf_cpp::bt::nimble::BondStore::kSmScSupported == idf_cpp::bt::nimble::kSmScEnabled);
static_assert(idf_cpp::bt::nimble::BondStore::kMaxBonds == idf_cpp::bt::nimble::kMaxBonds);
static_assert(idf_cpp::bt::nimble::GapService::kServiceUuid16 == 0x1800U);
static_assert(idf_cpp::bt::nimble::GapService::kMaxDeviceNameLen ==
              idf_cpp::bt::nimble::kMaxGapDeviceNameLen);

// Move-only RAII invariants
static_assert(!std::is_copy_constructible_v<idf_cpp::bt::nimble::UniqueMbuf>);
static_assert(!std::is_copy_assignable_v<idf_cpp::bt::nimble::UniqueMbuf>);
static_assert(std::is_move_constructible_v<idf_cpp::bt::nimble::UniqueMbuf>);
static_assert(std::is_move_assignable_v<idf_cpp::bt::nimble::UniqueMbuf>);

static_assert(!std::is_copy_constructible_v<idf_cpp::bt::nimble::HostSessionInitialized>);
static_assert(!std::is_copy_assignable_v<idf_cpp::bt::nimble::HostSessionInitialized>);
static_assert(std::is_move_constructible_v<idf_cpp::bt::nimble::HostSessionInitialized>);
static_assert(std::is_move_assignable_v<idf_cpp::bt::nimble::HostSessionInitialized>);

static_assert(!std::is_copy_constructible_v<idf_cpp::bt::nimble::HostSessionRunning>);
static_assert(!std::is_copy_assignable_v<idf_cpp::bt::nimble::HostSessionRunning>);
static_assert(std::is_move_constructible_v<idf_cpp::bt::nimble::HostSessionRunning>);
static_assert(std::is_move_assignable_v<idf_cpp::bt::nimble::HostSessionRunning>);

// Dependent concept helpers (required so GCC evaluates deleted / requires-gated expressions cleanly)
template <typename Session>
concept CanLvalueStart = requires(Session &session) { session.start(); };
template <typename Session>
concept CanRvalueStart = requires(Session &&session) { std::move(session).start(); };
template <typename Session>
concept CanLvalueStop = requires(Session &session) { session.stop(); };
template <typename Session>
concept CanRvalueStop = requires(Session &&session) { std::move(session).stop(); };

static_assert(!CanLvalueStart<idf_cpp::bt::nimble::HostSessionInitialized>,
              "HostSessionInitialized::start() must reject lvalues");
static_assert(CanRvalueStart<idf_cpp::bt::nimble::HostSessionInitialized>,
              "HostSessionInitialized::start() must accept rvalue std::move(session)");
static_assert(!CanLvalueStop<idf_cpp::bt::nimble::HostSessionRunning>,
              "HostSessionRunning::stop() must reject lvalues");
static_assert(CanRvalueStop<idf_cpp::bt::nimble::HostSessionRunning>,
              "HostSessionRunning::stop() must accept rvalue std::move(session)");

// TC-003 C++26 parity: strongly typed SmIoCap, KeyDistFlags, and optional static passkey
template <typename Cfg>
concept CanAssignIntIoCap = requires(Cfg &cfg) { cfg.sm_io_cap = 0; };
template <typename Cfg>
concept CanAssignNullPasskey = requires(Cfg &cfg) { cfg.sm_static_passkey = nullptr; };
template <typename Cfg>
concept CanAssignRawKeyDist = requires(Cfg &cfg) { cfg.sm_our_key_dist = 0x03U; };

static_assert(!std::is_convertible_v<int, idf_cpp::bt::nimble::SmIoCap>);
static_assert(!std::is_convertible_v<uint8_t, idf_cpp::bt::nimble::KeyDistFlag>);
static_assert(idf_cpp::core::BitmaskEnum<idf_cpp::bt::nimble::KeyDistFlag>);
static_assert(!CanAssignIntIoCap<idf_cpp::bt::nimble::HostConfig>);
static_assert(!CanAssignNullPasskey<idf_cpp::bt::nimble::HostConfig>);
static_assert(!CanAssignRawKeyDist<idf_cpp::bt::nimble::HostConfig>);

// Explicit `<false>` template gate concepts (always rejected regardless of Kconfig)
template <typename Session, bool En>
concept CanSessionCreateEn = requires { Session::template create<En>(); };
template <typename Mbuf, bool En>
concept CanMbufAttPktEn = requires { Mbuf::template att_packet<En>(); };
template <typename Mbuf, bool En>
concept CanMbufFromBytesEn = requires { Mbuf::template from_bytes<En>(std::span<const std::byte>{}); };
template <typename Mbuf, bool En>
concept CanMbufAllocHdrEn = requires { Mbuf::template allocate_pkthdr<En>(); };
template <typename Mbuf, bool En>
concept CanMbufStatsEn = requires { Mbuf::template msys_stats<En>(); };
template <typename Id, bool En>
concept CanIdEnsureEn = requires { Id::template ensure_address<En>(); };
template <typename Id, bool En>
concept CanIdGenRndEn = requires { Id::template generate_random<En>(); };
template <typename Id, bool En>
concept CanIdSetRndEn =
    requires(const idf_cpp::bt::nimble::BleAddress &addr) { Id::template set_random<En>(addr); };
template <typename Id, bool En>
concept CanIdCopyAddrEn =
    requires { Id::template copy_address<En>(idf_cpp::bt::nimble::AddressType::Public); };
template <typename Id, bool En>
concept CanIdInferOwnEn = requires { Id::template infer_own_address_type<En>(); };
template <typename Store, bool En>
concept CanStoreInitDefEn = requires { Store::template init_default_store<En>(); };
template <typename Store, bool En>
concept CanStoreCountEn =
    requires { Store::template count<En>(idf_cpp::bt::nimble::StoreObjectType::PeerSec); };
template <typename Store, bool En>
concept CanStoreClearEn = requires { Store::template clear<En>(); };
template <typename Gap, bool En>
concept CanGapInitEn = requires { Gap::template init<En>(); };
template <typename Gap, bool En>
concept CanGapSetNameEn = requires { Gap::template set_device_name<En>("dev"); };
template <typename Session, bool En>
concept CanSessionGapInitEn = requires(Session &s) { s.template init_gap_service<En>(); };
template <typename Session, bool En>
concept CanSessionGapNameEn = requires(Session &s) { s.template set_gap_device_name<En>("dev"); };
template <typename Nvs, bool En>
concept CanNvsBondInitEn = requires { Nvs::template init<En>(); };
template <bool En>
concept CanReleaseClassicFnEn = requires { idf_cpp::bt::nimble::release_classic_bt_memory<En>(); };
template <bool En>
concept CanReleaseAllFnEn = requires { idf_cpp::bt::nimble::release_all_bt_memory<En>(); };
template <typename CtrlMem, bool En>
concept CanCtrlRelClassicEn = requires { CtrlMem::template release_classic_bt<En>(); };
template <typename CtrlMem, bool En>
concept CanCtrlRelAllEn = requires { CtrlMem::template release_all_bt<En>(); };

static_assert(!CanSessionCreateEn<idf_cpp::bt::nimble::HostSessionInitialized, false>);
static_assert(!CanMbufAttPktEn<idf_cpp::bt::nimble::UniqueMbuf, false>);
static_assert(!CanMbufFromBytesEn<idf_cpp::bt::nimble::UniqueMbuf, false>);
static_assert(!CanMbufAllocHdrEn<idf_cpp::bt::nimble::UniqueMbuf, false>);
static_assert(!CanMbufStatsEn<idf_cpp::bt::nimble::UniqueMbuf, false>);
static_assert(!CanIdEnsureEn<idf_cpp::bt::nimble::HostIdentity, false>);
static_assert(!CanIdGenRndEn<idf_cpp::bt::nimble::HostIdentity, false>);
static_assert(!CanIdSetRndEn<idf_cpp::bt::nimble::HostIdentity, false>);
static_assert(!CanIdCopyAddrEn<idf_cpp::bt::nimble::HostIdentity, false>);
static_assert(!CanIdInferOwnEn<idf_cpp::bt::nimble::HostIdentity, false>);
static_assert(!CanStoreInitDefEn<idf_cpp::bt::nimble::BondStore, false>);
static_assert(!CanStoreCountEn<idf_cpp::bt::nimble::BondStore, false>);
static_assert(!CanStoreClearEn<idf_cpp::bt::nimble::BondStore, false>);
static_assert(!CanGapInitEn<idf_cpp::bt::nimble::GapService, false>);
static_assert(!CanGapSetNameEn<idf_cpp::bt::nimble::GapService, false>);
static_assert(!CanSessionGapInitEn<idf_cpp::bt::nimble::HostSessionInitialized, false>);
static_assert(!CanSessionGapNameEn<idf_cpp::bt::nimble::HostSessionInitialized, false>);
static_assert(!CanNvsBondInitEn<idf_cpp::bt::nimble::NvsBondStore, false>);
static_assert(!CanReleaseClassicFnEn<false>);
static_assert(!CanReleaseAllFnEn<false>);
static_assert(!CanCtrlRelClassicEn<idf_cpp::bt::nimble::ControllerMemory, false>);
static_assert(!CanCtrlRelAllEn<idf_cpp::bt::nimble::ControllerMemory, false>);

// Default-arg concept checks for Kconfig / silicon gating
template <typename Session>
concept CanSessionCreateDefault = requires { Session::create(); };
template <typename Mbuf>
concept CanMbufAttPktDefault = requires { Mbuf::att_packet(); };
template <typename Mbuf>
concept CanMbufFromBytesDefault = requires { Mbuf::from_bytes(std::span<const std::byte>{}); };
template <typename Mbuf>
concept CanMbufAllocHdrDefault = requires { Mbuf::allocate_pkthdr(); };
template <typename Mbuf>
concept CanMbufStatsDefault = requires { Mbuf::msys_stats(); };
template <typename Id>
concept CanIdEnsureDefault = requires { Id::ensure_address(); };
template <typename Id>
concept CanIdGenRndDefault = requires { Id::generate_random(); };
template <typename Id>
concept CanIdSetRndDefault =
    requires(const idf_cpp::bt::nimble::BleAddress &addr) { Id::set_random(addr); };
template <typename Id>
concept CanIdCopyAddrDefault =
    requires { Id::copy_address(idf_cpp::bt::nimble::AddressType::Public); };
template <typename Id>
concept CanIdInferOwnDefault = requires { Id::infer_own_address_type(); };
template <typename Store>
concept CanStoreInitDefDefault = requires { Store::init_default_store(); };
template <typename Store>
concept CanStoreCountDefault =
    requires { Store::count(idf_cpp::bt::nimble::StoreObjectType::PeerSec); };
template <typename Store>
concept CanStoreClearDefault = requires { Store::clear(); };
template <typename Gap>
concept CanGapInitDefault = requires { Gap::init(); };
template <typename Gap>
concept CanGapSetNameDefault = requires { Gap::set_device_name("dev"); };
template <typename Gap>
concept CanGapRejectSv = requires(std::string_view sv) { Gap::set_device_name(sv); };
template <typename Gap>
concept CanGapRejectMutArr = requires(char (&buf)[8]) { Gap::set_device_name(buf); };
template <typename Session>
concept CanSessionGapInitDefault = requires(Session &s) { s.init_gap_service(); };
template <typename Session>
concept CanSessionGapNameDefault = requires(Session &s) { s.set_gap_device_name("dev"); };
template <typename Session>
concept CanSessionGapRejectSv =
    requires(Session &s, std::string_view sv) { s.set_gap_device_name(sv); };
template <typename Nvs>
concept CanNvsBondInitDefault = requires { Nvs::init(); };
template <typename CtrlMem>
concept CanCtrlRelClassicDefault = requires { CtrlMem::release_classic_bt(); };
template <typename CtrlMem>
concept CanCtrlRelAllDefault = requires { CtrlMem::release_all_bt(); };

// When NimBLE is disabled (or target lacks BT/BLE such as esp32s2), default calls are rejected
#if !(defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&             \
      defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)) || \
    !defined(SOC_BLE_SUPPORTED) || !(SOC_BLE_SUPPORTED)
static_assert(!idf_cpp::bt::nimble::kEnabled);
static_assert(!CanSessionCreateDefault<idf_cpp::bt::nimble::HostSessionInitialized>);
static_assert(!CanMbufAttPktDefault<idf_cpp::bt::nimble::UniqueMbuf>);
static_assert(!CanMbufFromBytesDefault<idf_cpp::bt::nimble::UniqueMbuf>);
static_assert(!CanMbufAllocHdrDefault<idf_cpp::bt::nimble::UniqueMbuf>);
static_assert(!CanMbufStatsDefault<idf_cpp::bt::nimble::UniqueMbuf>);
static_assert(!CanIdEnsureDefault<idf_cpp::bt::nimble::HostIdentity>);
static_assert(!CanIdGenRndDefault<idf_cpp::bt::nimble::HostIdentity>);
static_assert(!CanIdSetRndDefault<idf_cpp::bt::nimble::HostIdentity>);
static_assert(!CanIdCopyAddrDefault<idf_cpp::bt::nimble::HostIdentity>);
static_assert(!CanIdInferOwnDefault<idf_cpp::bt::nimble::HostIdentity>);
static_assert(!CanStoreInitDefDefault<idf_cpp::bt::nimble::BondStore>);
static_assert(!CanStoreCountDefault<idf_cpp::bt::nimble::BondStore>);
static_assert(!CanStoreClearDefault<idf_cpp::bt::nimble::BondStore>);
#else
static_assert(idf_cpp::bt::nimble::kEnabled);
static_assert(CanSessionCreateDefault<idf_cpp::bt::nimble::HostSessionInitialized>);
static_assert(CanMbufAttPktDefault<idf_cpp::bt::nimble::UniqueMbuf>);
static_assert(CanIdEnsureDefault<idf_cpp::bt::nimble::HostIdentity>);
static_assert(CanStoreClearDefault<idf_cpp::bt::nimble::BondStore>);
#endif

// When target lacks BT silicon altogether (esp32s2), memory release APIs are rejected
#if !defined(SOC_BT_SUPPORTED) || !(SOC_BT_SUPPORTED)
static_assert(!idf_cpp::soc::caps::kHasBt);
static_assert(!CanReleaseClassicFnEn<idf_cpp::soc::caps::kHasBt>);
static_assert(!CanReleaseAllFnEn<idf_cpp::soc::caps::kHasBt>);
static_assert(!CanCtrlRelClassicDefault<idf_cpp::bt::nimble::ControllerMemory>);
static_assert(!CanCtrlRelAllDefault<idf_cpp::bt::nimble::ControllerMemory>);
#else
static_assert(idf_cpp::soc::caps::kHasBt);
static_assert(CanReleaseClassicFnEn<idf_cpp::soc::caps::kHasBt>);
static_assert(CanReleaseAllFnEn<idf_cpp::soc::caps::kHasBt>);
static_assert(CanCtrlRelClassicDefault<idf_cpp::bt::nimble::ControllerMemory>);
static_assert(CanCtrlRelAllDefault<idf_cpp::bt::nimble::ControllerMemory>);
#endif

// GapService compile-time gate + null-termination safety (`zstring_view`)
#if !(defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&                   \
      defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED) &&     \
      defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && \
      defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)) || \
    !defined(SOC_BLE_SUPPORTED) || !(SOC_BLE_SUPPORTED)
static_assert(!idf_cpp::bt::nimble::kGapServiceEnabled);
static_assert(!CanGapInitDefault<idf_cpp::bt::nimble::GapService>);
static_assert(!CanGapSetNameDefault<idf_cpp::bt::nimble::GapService>);
static_assert(!CanSessionGapInitDefault<idf_cpp::bt::nimble::HostSessionInitialized>);
static_assert(!CanSessionGapNameDefault<idf_cpp::bt::nimble::HostSessionInitialized>);
#else
static_assert(idf_cpp::bt::nimble::kGapServiceEnabled);
static_assert(CanGapInitDefault<idf_cpp::bt::nimble::GapService>);
static_assert(CanGapSetNameDefault<idf_cpp::bt::nimble::GapService>);
static_assert(!CanGapRejectSv<idf_cpp::bt::nimble::GapService>);
static_assert(!CanGapRejectMutArr<idf_cpp::bt::nimble::GapService>);
static_assert(!CanSessionGapRejectSv<idf_cpp::bt::nimble::HostSessionInitialized>);
#endif

// NvsBondStore compile-time gate
#if !(defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&                     \
      defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED) &&       \
      defined(CONFIG_BT_NIMBLE_SECURITY_ENABLE) && (CONFIG_BT_NIMBLE_SECURITY_ENABLE) && \
      defined(CONFIG_BT_NIMBLE_NVS_PERSIST) && (CONFIG_BT_NIMBLE_NVS_PERSIST)) || \
    !defined(SOC_BLE_SUPPORTED) || !(SOC_BLE_SUPPORTED)
static_assert(!idf_cpp::bt::nimble::kNvsPersistEnabled);
static_assert(!CanNvsBondInitDefault<idf_cpp::bt::nimble::NvsBondStore>);
#else
static_assert(idf_cpp::bt::nimble::kNvsPersistEnabled);
static_assert(CanNvsBondInitDefault<idf_cpp::bt::nimble::NvsBondStore>);
#endif

// ---------------------------------------------------------------------------
// Helpers (QEMU vs Physical Silicon Detection & TinyCrypt / Crypto Helpers)
// ---------------------------------------------------------------------------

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

#if defined(CONFIG_BT_SMP_CRYPTO_STACK_NATIVE) && (CONFIG_BT_SMP_CRYPTO_STACK_NATIVE) && \
    __has_include("p_256_ecc_pp.h")
constexpr std::size_t kNativeP256Dwords = 8U;

void native_bt_rand(std::span<uint8_t> out) noexcept {
    std::memset(out.data(), 0x55, out.size());
    const std::size_t words = out.size() / sizeof(uint32_t);
    for (std::size_t i = 0; i < words; ++i) {
        const uint32_t r = esp_random();
        std::memcpy(out.data() + (i * sizeof(uint32_t)), &r, sizeof(uint32_t));
    }
}
#endif

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&                       \
    defined(CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT) && (CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT) && \
    __has_include("tinycrypt/ecc.h")

void tinycrypt_fill_private(std::span<uint8_t> priv) noexcept {
    for (std::size_t i = 0; i < priv.size(); ++i) {
        priv[i] = static_cast<uint8_t>(0x10U + (i & 0x0FU));
    }
}

void tinycrypt_rand_private(std::span<uint8_t> priv) noexcept {
    std::memset(priv.data(), 0x55, priv.size());
    const std::size_t words = priv.size() / sizeof(uint32_t);
    for (std::size_t i = 0; i < words; ++i) {
        const uint32_t r = esp_random();
        std::memcpy(priv.data() + (i * sizeof(uint32_t)), &r, sizeof(uint32_t));
    }
}

#endif

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)

void ensure_nvs_ready() noexcept {
#if __has_include("nvs_flash.h")
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        TEST_ASSERT_EQUAL(ESP_OK, nvs_flash_erase());
        ret = nvs_flash_init();
    }
    TEST_ASSERT_EQUAL(ESP_OK, ret);
#endif
}

[[nodiscard]] std::array<std::byte, 6> make_test_bytes() noexcept {
    return {std::byte{0x10}, std::byte{0x21}, std::byte{0x32},
            std::byte{0x43}, std::byte{0x54}, std::byte{0x65}};
}

#endif // CONFIG_BT_ENABLED && CONFIG_BT_NIMBLE_ENABLED

} // namespace

// ===========================================================================
// TC-001: bt_controller_git_commit_check (ESP32 S0 BTDM Controller)
// ===========================================================================
#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32) && \
    defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&             \
    defined(CONFIG_BT_CONTROLLER_ENABLED) && (CONFIG_BT_CONTROLLER_ENABLED)
TEST_CASE("bt_controller_git_commit_check [TC-001]",
          "[nimble][S0][QEMU][bt_common][TC-001]") {
    TEST_ASSERT_TRUE(btdm_controller_compile_version_check());
}
#endif

// ===========================================================================
// TC-002: ble_smp_public_key_check (Legacy Native Bluedroid, inactive v6.1)
// ===========================================================================
#if defined(CONFIG_BT_SMP_CRYPTO_STACK_NATIVE) && (CONFIG_BT_SMP_CRYPTO_STACK_NATIVE) && \
    __has_include("p_256_ecc_pp.h")
TEST_CASE("ble_smp_public_key_check [TC-002]",
          "[nimble][S0][ble_smp][native_crypto][TC-002]") {
    vTaskDelay(pdMS_TO_TICKS(200));
    Point public_key{};
    std::array<DWORD, kNativeP256Dwords> private_key{};
    private_key.fill(0x12345678U);

    p_256_init_curve(kNativeP256Dwords);
    ECC_PointMult_Bin_NAF(&public_key, &(curve_p256.G), private_key.data(), kNativeP256Dwords);
    TEST_ASSERT_TRUE(ECC_CheckPointIsInElliCur_P256(&public_key));

    for (std::size_t i = 0; i < kNativeP256Dwords; ++i) {
        public_key.y[i] = 0x0U;
    }
    TEST_ASSERT_FALSE(ECC_CheckPointIsInElliCur_P256(&public_key));
    TEST_ASSERT_TRUE(ECC_CheckPointIsInElliCur_P256(&(curve_p256.G)));

    for (int j = 0; j < 100; ++j) {
        native_bt_rand(std::span<uint8_t>{reinterpret_cast<uint8_t *>(private_key.data()),
                                          private_key.size() * sizeof(DWORD)});
        ECC_PointMult_Bin_NAF(&public_key, &(curve_p256.G), private_key.data(), kNativeP256Dwords);
        TEST_ASSERT_TRUE(ECC_CheckPointIsInElliCur_P256(&public_key));
    }
}
#endif

// ===========================================================================
// TC-003: ble_smp_set_clear_static_passkey + C++26 HostConfig Security Parity
// ===========================================================================
#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&               \
    defined(CONFIG_BT_BLUEDROID_ENABLED) && (CONFIG_BT_BLUEDROID_ENABLED) && \
    defined(CONFIG_BT_BLE_ENABLED) && (CONFIG_BT_BLE_ENABLED) &&       \
    defined(CONFIG_BT_BLE_SMP_ENABLE) && (CONFIG_BT_BLE_SMP_ENABLE) && \
    __has_include("esp_gap_ble_api.h")
TEST_CASE("ble_smp_set_clear_static_passkey [TC-003]",
          "[nimble][S0][QEMU][ble_smp][TC-003]") {
    vTaskDelay(pdMS_TO_TICKS(200));
    esp_ble_auth_req_t auth_req = ESP_LE_AUTH_BOND;
    uint32_t passkey = 123456U;

    TEST_ASSERT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_AUTHEN_REQ_MODE, &auth_req, 0));
    TEST_ASSERT_NOT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_AUTHEN_REQ_MODE, &auth_req,
                                       sizeof(esp_ble_auth_req_t)));
    TEST_ASSERT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_MAX_PARAM, &passkey, sizeof(uint32_t)));
    TEST_ASSERT_NOT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_SET_STATIC_PASSKEY, &passkey, sizeof(uint8_t)));
    TEST_ASSERT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_SET_STATIC_PASSKEY, nullptr, sizeof(uint8_t)));
    TEST_ASSERT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_SET_STATIC_PASSKEY, nullptr, 0));
    TEST_ASSERT_NOT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_SET_STATIC_PASSKEY, &passkey, sizeof(uint32_t)));
    TEST_ASSERT_NOT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_CLEAR_STATIC_PASSKEY, &passkey,
                                       sizeof(uint32_t)));
    TEST_ASSERT_NOT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_CLEAR_STATIC_PASSKEY, nullptr, sizeof(uint32_t)));
    TEST_ASSERT_NOT_EQUAL(
        ESP_ERR_INVALID_ARG,
        esp_ble_gap_set_security_param(ESP_BLE_SM_CLEAR_STATIC_PASSKEY, nullptr, 0));
}
#endif

TEST_CASE("HostConfig SmIoCap KeyDistFlags and static passkey parity [TC-003]",
          "[nimble][S0][QEMU][ble_smp][TC-003]") {
    using idf_cpp::bt::nimble::HostConfig;
    using idf_cpp::bt::nimble::HostInitMode;
    using idf_cpp::bt::nimble::KeyDistFlag;
    using idf_cpp::bt::nimble::KeyDistFlags;
    using idf_cpp::bt::nimble::SmIoCap;
    using idf_cpp::bt::nimble::StoreStatusPolicy;

    using idf_cpp::operator|;
    const KeyDistFlags both_keys = KeyDistFlag::EncKey | KeyDistFlag::IdKey;
    TEST_ASSERT_TRUE(both_keys.test(KeyDistFlag::EncKey));
    TEST_ASSERT_TRUE(both_keys.test(KeyDistFlag::IdKey));
    TEST_ASSERT_EQUAL_UINT8(0x03U, both_keys.bits());

    // Declaration-order C++26 designated initializers (zero nested designators)
    HostConfig cfg{
        .on_sync = {},
        .on_reset = {},
        .store_status_policy = StoreStatusPolicy::RoundRobinEvictOldest,
        .on_store_status = {},
        .sm_io_cap = SmIoCap::DisplayOnly,
        .sm_oob_data = false,
        .sm_bonding = true,
        .sm_mitm = true,
        .sm_sc = true,
        .sm_sc_only = false,
        .sm_sec_lvl = std::nullopt,
        .sm_keypress = false,
        .eatt_channels = std::nullopt,
        .sm_our_key_dist = both_keys,
        .sm_their_key_dist = KeyDistFlags{KeyDistFlag::EncKey},
        .gatt_use_cache = true,
        .sm_static_passkey = 123456U,
        .host_task_stack_size = HostConfig::kDefaultStackSize,
        .host_task_priority = HostConfig::kUseIdfDefaultPriority,
        .host_task_core_id = idf_cpp::bt::nimble::kDefaultHostTaskCore,
        .init_mode = HostInitMode::FullPort,
        .init_bond_store_on_create = true,
    };

    TEST_ASSERT_TRUE(cfg.sm_io_cap.has_value());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(SmIoCap::DisplayOnly),
                            static_cast<uint8_t>(*cfg.sm_io_cap));
    TEST_ASSERT_TRUE(cfg.sm_bonding.has_value() && *cfg.sm_bonding);
    TEST_ASSERT_TRUE(cfg.sm_mitm.has_value() && *cfg.sm_mitm);
    TEST_ASSERT_TRUE(cfg.sm_sc.has_value() && *cfg.sm_sc);
    TEST_ASSERT_TRUE(cfg.sm_our_key_dist.has_value() &&
                     cfg.sm_our_key_dist->has_all(both_keys));
    TEST_ASSERT_TRUE(cfg.sm_static_passkey.has_value());
    TEST_ASSERT_EQUAL_UINT32(123456U, *cfg.sm_static_passkey);

    // Clearing static passkey via std::nullopt eliminates pointer/length mismatch bugs
    cfg.sm_static_passkey = std::nullopt;
    TEST_ASSERT_FALSE(cfg.sm_static_passkey.has_value());
}

// ===========================================================================
// TC-004..TC-007: TinyCrypt ECC P-256 & P-192 Verification
// ===========================================================================
#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) &&                       \
    defined(CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT) && (CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT) && \
    __has_include("tinycrypt/ecc.h")

TEST_CASE("tinycrypt_ecc_p256_public_key_check [TC-004]",
          "[nimble][S0][QEMU][ble_smp][tinycrypt_ecc][TC-004]") {
    vTaskDelay(pdMS_TO_TICKS(200));

    uECC_Curve curve = uECC_secp256r1();
    std::array<uint8_t, NUM_ECC_BYTES> private_key{};
    std::array<uint8_t, NUM_ECC_BYTES * 2> public_key{};

    tinycrypt_fill_private(private_key);
    TEST_ASSERT_EQUAL_INT(1, uECC_compute_public_key(private_key.data(), public_key.data(), curve));
    TEST_ASSERT_EQUAL_INT(0, uECC_valid_public_key(public_key.data(), curve));

    for (std::size_t i = 0; i < NUM_ECC_BYTES; ++i) {
        public_key[NUM_ECC_BYTES + i] = 0U;
    }
    TEST_ASSERT_NOT_EQUAL(0, uECC_valid_public_key(public_key.data(), curve));

    std::array<uint8_t, NUM_ECC_BYTES * 2> g_pub{};
    uECC_vli_nativeToBytes(g_pub.data(), NUM_ECC_BYTES, curve->G);
    uECC_vli_nativeToBytes(g_pub.data() + NUM_ECC_BYTES, NUM_ECC_BYTES, curve->G + NUM_ECC_WORDS);
    TEST_ASSERT_EQUAL_INT(-4, uECC_valid_public_key(g_pub.data(), curve));

    for (int j = 0; j < 100; ++j) {
        tinycrypt_rand_private(private_key);
        if (uECC_compute_public_key(private_key.data(), public_key.data(), curve) != 1) {
            continue;
        }
        TEST_ASSERT_EQUAL_INT(0, uECC_valid_public_key(public_key.data(), curve));
    }
}

TEST_CASE("tinycrypt_ecc_p256_vli_mmod_fast [TC-005]",
          "[nimble][S0][QEMU][ble_smp][tinycrypt_ecc][TC-005]") {
    vTaskDelay(pdMS_TO_TICKS(200));

    uECC_Curve curve = uECC_secp256r1();
    std::array<unsigned int, NUM_ECC_WORDS * 2> prod{};
    std::array<unsigned int, NUM_ECC_WORDS> res{};

    uECC_vli_set(prod.data(), curve->p, NUM_ECC_WORDS);
    vli_mmod_fast_secp256r1(res.data(), prod.data());
    TEST_ASSERT_TRUE(uECC_vli_isZero(res.data(), NUM_ECC_WORDS) != 0U);
}

#if uECC_SUPPORTS_secp192r1
TEST_CASE("tinycrypt_ecc_p192_public_key_check [TC-006]",
          "[nimble][S0][QEMU][ble_smp][tinycrypt_ecc][TC-006]") {
    vTaskDelay(pdMS_TO_TICKS(200));

    uECC_Curve curve = uECC_secp192r1();
    std::array<uint8_t, NUM_ECC_BYTES_SECP192R1> private_key{};
    std::array<uint8_t, NUM_ECC_BYTES_SECP192R1 * 2> public_key{};

    tinycrypt_fill_private(private_key);
    TEST_ASSERT_EQUAL_INT(1, uECC_compute_public_key(private_key.data(), public_key.data(), curve));
    TEST_ASSERT_EQUAL_INT(0, uECC_valid_public_key(public_key.data(), curve));

    for (std::size_t i = 0; i < NUM_ECC_BYTES_SECP192R1; ++i) {
        public_key[NUM_ECC_BYTES_SECP192R1 + i] = 0U;
    }
    TEST_ASSERT_NOT_EQUAL(0, uECC_valid_public_key(public_key.data(), curve));

    std::array<uint8_t, NUM_ECC_BYTES_SECP192R1 * 2> g_pub{};
    uECC_vli_nativeToBytes(g_pub.data(), NUM_ECC_BYTES_SECP192R1, curve->G);
    uECC_vli_nativeToBytes(g_pub.data() + NUM_ECC_BYTES_SECP192R1, NUM_ECC_BYTES_SECP192R1,
                           curve->G + NUM_ECC_WORDS_SECP192R1);
    TEST_ASSERT_EQUAL_INT(-4, uECC_valid_public_key(g_pub.data(), curve));

    for (int j = 0; j < 100; ++j) {
        tinycrypt_rand_private(private_key);
        if (uECC_compute_public_key(private_key.data(), public_key.data(), curve) != 1) {
            continue;
        }
        TEST_ASSERT_EQUAL_INT(0, uECC_valid_public_key(public_key.data(), curve));
    }
}

TEST_CASE("tinycrypt_ecc_p192_vli_mmod_fast [TC-007]",
          "[nimble][S0][QEMU][ble_smp][tinycrypt_ecc][TC-007]") {
    vTaskDelay(pdMS_TO_TICKS(200));

    uECC_Curve curve = uECC_secp192r1();
    std::array<unsigned int, NUM_ECC_WORDS_SECP192R1 * 2> prod{};
    std::array<unsigned int, NUM_ECC_WORDS_SECP192R1> res{};

    uECC_vli_set(prod.data(), curve->p, NUM_ECC_WORDS_SECP192R1);
    vli_mmod_fast_secp192r1(res.data(), prod.data());
    TEST_ASSERT_TRUE(uECC_vli_isZero(res.data(), NUM_ECC_WORDS_SECP192R1) != 0U);
}
#endif // uECC_SUPPORTS_secp192r1

#endif // CONFIG_BT_ENABLED && CONFIG_BT_SMP_CRYPTO_STACK_TINYCRYPT

// ===========================================================================
// CPP-01: HostError & BleHciError Unit Coverage
// ===========================================================================
TEST_CASE("HostError and BleHciError categories, zero collision, and conversion",
          "[nimble][S0][QEMU][error]") {
    using idf_cpp::bt::nimble::BleHciError;
    using idf_cpp::bt::nimble::HostError;
    using idf_cpp::bt::nimble::HostResult;
    using idf_cpp::bt::nimble::HostStatus;
    using idf_cpp::bt::nimble::to_idf_result;
    using idf_cpp::bt::nimble::to_idf_status;

    const HostError ok_err = HostError::ok();
    TEST_ASSERT_TRUE(ok_err.is_ok());
    TEST_ASSERT_FALSE(ok_err.is_error());
    TEST_ASSERT_EQUAL_INT(0, ok_err.raw());
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::Ok),
                      static_cast<uint8_t>(ok_err.category()));
    TEST_ASSERT_TRUE(ok_err.core_code().has_value());
    TEST_ASSERT_EQUAL_INT(0, static_cast<int>(*ok_err.core_code()));
    TEST_ASSERT_TRUE(ok_err == HostError::Code::Ok);
    TEST_ASSERT_TRUE(ok_err.to_error().is_ok());
    TEST_ASSERT_FALSE(ok_err.name().empty());

    const HostError no_mem = HostError::from_code(HostError::Code::NoMem);
    TEST_ASSERT_FALSE(no_mem.is_ok());
    TEST_ASSERT_TRUE(no_mem.is_error());
    TEST_ASSERT_EQUAL_INT(6, no_mem.raw());
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::HostCore),
                      static_cast<uint8_t>(no_mem.category()));
    TEST_ASSERT_TRUE(no_mem == HostError::Code::NoMem);
    TEST_ASSERT_TRUE(no_mem.to_error().is_error());
    TEST_ASSERT_FALSE(no_mem.name().empty());

    // Critical zero-collision invariant: raw ATT error 0x101 == ESP_ERR_NO_MEM numerically,
    // but HostError::att(1).to_error() must NOT collide with idf_cpp::errc::no_mem.
    const HostError att_err = HostError::att(1U);
    TEST_ASSERT_EQUAL_INT(0x101, att_err.raw());
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::Att),
                      static_cast<uint8_t>(att_err.category()));
    TEST_ASSERT_EQUAL_UINT8(1U, att_err.sub_code());
    TEST_ASSERT_FALSE(att_err.core_code().has_value());
    TEST_ASSERT_FALSE(att_err.hci_error().has_value());
    TEST_ASSERT_TRUE(att_err.to_error().is_error());
    TEST_ASSERT_TRUE(att_err.to_error() != idf_cpp::errc::no_mem);

    const HostError hci_err = HostError::from_hci(BleHciError::AuthFail);
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::Hci),
                      static_cast<uint8_t>(hci_err.category()));
    TEST_ASSERT_EQUAL_UINT8(0x05U, hci_err.sub_code());
    TEST_ASSERT_TRUE(hci_err.hci_error().has_value());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(BleHciError::AuthFail),
                            static_cast<uint8_t>(*hci_err.hci_error()));
    TEST_ASSERT_TRUE(hci_err.to_error().is_error());
    TEST_ASSERT_FALSE(idf_cpp::bt::nimble::error_name(BleHciError::AuthFail).empty());
    TEST_ASSERT_TRUE(idf_cpp::core::to_error(BleHciError::AuthFail).is_error());
    TEST_ASSERT_TRUE(idf_cpp::core::to_error(BleHciError::Success).is_ok());

    const HostError l2c_err = HostError::l2cap(2U);
    const HostError sm_loc = HostError::sm_local(3U);
    const HostError sm_peer = HostError::sm_peer(4U);
    const HostError hw_err = HostError::hw(5U);
    const HostError unk_err = HostError::from_raw(0x701);
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::L2cap),
                      static_cast<uint8_t>(l2c_err.category()));
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::SmLocal),
                      static_cast<uint8_t>(sm_loc.category()));
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::SmPeer),
                      static_cast<uint8_t>(sm_peer.category()));
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::Hardware),
                      static_cast<uint8_t>(hw_err.category()));
    TEST_ASSERT_EQUAL(static_cast<uint8_t>(HostError::Category::Unknown),
                      static_cast<uint8_t>(unk_err.category()));
    TEST_ASSERT_EQUAL_UINT8(2U, l2c_err.sub_code());
    TEST_ASSERT_EQUAL_UINT8(3U, sm_loc.sub_code());
    TEST_ASSERT_EQUAL_UINT8(4U, sm_peer.sub_code());
    TEST_ASSERT_EQUAL_UINT8(5U, hw_err.sub_code());

    const HostResult<int> hr_ok{42};
    const HostResult<int> hr_fail{std::unexpected(HostError::from_code(HostError::Code::Invalid))};
    const idf_cpp::Result<int> ir_ok = to_idf_result(hr_ok);
    const idf_cpp::Result<int> ir_fail = to_idf_result(hr_fail);
    TEST_ASSERT_TRUE(ir_ok.has_value());
    TEST_ASSERT_EQUAL_INT(42, *ir_ok);
    TEST_ASSERT_FALSE(ir_fail.has_value());
    TEST_ASSERT_TRUE(ir_fail.error().is_error());

    const HostStatus hs_ok{};
    const HostStatus hs_fail{std::unexpected(HostError::from_code(HostError::Code::Disabled))};
    const idf_cpp::Status is_ok = to_idf_status(hs_ok);
    const idf_cpp::Status is_fail = to_idf_status(hs_fail);
    TEST_ASSERT_TRUE(is_ok.has_value());
    TEST_ASSERT_FALSE(is_fail.has_value());
    TEST_ASSERT_TRUE(is_fail.error().is_error());
}

// ===========================================================================
// CPP-02: BleAddress Unit Coverage
// ===========================================================================
TEST_CASE("BleAddress MacAddress conversion, subtypes, parse, and ordering",
          "[nimble][S0][QEMU][types]") {
    using idf_cpp::bt::nimble::AddressType;
    using idf_cpp::bt::nimble::BleAddress;
    using idf_cpp::bt::nimble::RandomAddressSubtype;

    const BleAddress any_addr = BleAddress::any();
    TEST_ASSERT_TRUE(any_addr.is_any());
    TEST_ASSERT_TRUE(any_addr.is_zero_address());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(AddressType::Public),
                            static_cast<uint8_t>(any_addr.type()));

    const idf_cpp::MacAddress mac{0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
    const BleAddress pub = BleAddress::from_mac(AddressType::Public, mac);
    TEST_ASSERT_FALSE(pub.is_any());
    TEST_ASSERT_FALSE(pub.is_zero_address());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(AddressType::Public),
                            static_cast<uint8_t>(pub.type()));
    const std::array<uint8_t, 6> expected_le{0x66U, 0x55U, 0x44U, 0x33U, 0x22U, 0x11U};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expected_le.data(), pub.le_bytes().data(), 6U);
    TEST_ASSERT_TRUE(pub.to_mac() == mac);
    TEST_ASSERT_FALSE(pub.random_subtype().has_value());
    TEST_ASSERT_TRUE(pub.to_fixed_string().view() == "11:22:33:44:55:66");
    TEST_ASSERT_TRUE(pub.to_fixed_string('-', false).view() == "11-22-33-44-55-66");

    const auto parsed_ok = BleAddress::parse(AddressType::Public, "11:22:33:44:55:66");
    TEST_ASSERT_TRUE(parsed_ok.has_value());
    TEST_ASSERT_TRUE(*parsed_ok == pub);

    const auto parsed_bad = BleAddress::parse(AddressType::Public, "zz:22:33:44:55:66");
    TEST_ASSERT_FALSE(parsed_bad.has_value());

    // Random address top-2-MSB subtype classification (le_bytes[5] & 0xC0)
    const BleAddress static_rnd =
        BleAddress::from_le_bytes(AddressType::Random, {0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0xC1U});
    const BleAddress rpa =
        BleAddress::from_le_bytes(AddressType::Random, {0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x41U});
    const BleAddress nrpa =
        BleAddress::from_le_bytes(AddressType::Random, {0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x01U});
    const BleAddress reserved =
        BleAddress::from_le_bytes(AddressType::Random, {0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x81U});

    TEST_ASSERT_TRUE(static_rnd.random_subtype().has_value() &&
                     *static_rnd.random_subtype() == RandomAddressSubtype::Static);
    TEST_ASSERT_TRUE(static_rnd.is_static_random());
    TEST_ASSERT_FALSE(static_rnd.is_rpa());
    TEST_ASSERT_FALSE(static_rnd.is_nrpa());

    TEST_ASSERT_TRUE(rpa.random_subtype().has_value() &&
                     *rpa.random_subtype() == RandomAddressSubtype::ResolvablePrivate);
    TEST_ASSERT_TRUE(rpa.is_rpa());
    TEST_ASSERT_FALSE(rpa.is_nrpa());
    TEST_ASSERT_FALSE(rpa.is_static_random());

    TEST_ASSERT_TRUE(nrpa.random_subtype().has_value() &&
                     *nrpa.random_subtype() == RandomAddressSubtype::NonResolvablePrivate);
    TEST_ASSERT_TRUE(nrpa.is_nrpa());
    TEST_ASSERT_FALSE(nrpa.is_rpa());
    TEST_ASSERT_FALSE(nrpa.is_static_random());

    TEST_ASSERT_TRUE(reserved.random_subtype().has_value() &&
                     *reserved.random_subtype() == RandomAddressSubtype::Reserved);
    TEST_ASSERT_FALSE(reserved.is_rpa());
    TEST_ASSERT_FALSE(reserved.is_nrpa());
    TEST_ASSERT_FALSE(reserved.is_static_random());

    TEST_ASSERT_TRUE((nrpa <=> rpa) == std::strong_ordering::less);
}

// ===========================================================================
// CPP-03: BleUuid Unit Coverage
// ===========================================================================
TEST_CASE("BleUuid SIG-Base normalization, identical_encoding, parse, and format",
          "[nimble][S0][QEMU][types]") {
    using idf_cpp::bt::nimble::BleUuid;
    using idf_cpp::bt::nimble::UuidKind;

    const BleUuid u16 = BleUuid::from_u16(0x1800U);
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(UuidKind::Uuid16),
                            static_cast<uint8_t>(u16.kind()));
    TEST_ASSERT_TRUE(u16.u16().has_value() && *u16.u16() == 0x1800U);
    TEST_ASSERT_FALSE(u16.u32().has_value());
    TEST_ASSERT_TRUE(u16.to_fixed_string().view() == "0x1800");
    TEST_ASSERT_TRUE(u16.to_fixed_string(false).view() == "0x1800");

    const BleUuid u32 = BleUuid::from_u32(0x12345678U);
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(UuidKind::Uuid32),
                            static_cast<uint8_t>(u32.kind()));
    TEST_ASSERT_TRUE(u32.u32().has_value() && *u32.u32() == 0x12345678U);
    TEST_ASSERT_FALSE(u32.u16().has_value());
    TEST_ASSERT_TRUE(u32.to_fixed_string().view() == "0x12345678");

    // SIG Base UUID 00001800-0000-1000-8000-00805F9B34FB in big-endian
    const std::array<uint8_t, 16> sig_be{0x00U, 0x00U, 0x18U, 0x00U, 0x00U, 0x00U, 0x10U, 0x00U,
                                         0x80U, 0x00U, 0x00U, 0x80U, 0x5FU, 0x9BU, 0x34U, 0xFBU};
    const BleUuid shortened = BleUuid::from_u128_be(sig_be, true);
    const BleUuid full_128 = BleUuid::from_u128_be(sig_be, false);

    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(UuidKind::Uuid16),
                            static_cast<uint8_t>(shortened.kind()));
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(UuidKind::Uuid128),
                            static_cast<uint8_t>(full_128.kind()));
    TEST_ASSERT_TRUE(shortened.identical_encoding(u16));
    TEST_ASSERT_FALSE(full_128.identical_encoding(u16));
    // Semantic operator== normalizes against SIG Base UUID
    TEST_ASSERT_TRUE(full_128 == u16);
    TEST_ASSERT_TRUE((full_128 <=> u16) == std::strong_ordering::equal);

    const BleUuid le_roundtrip = BleUuid::from_u128_le(u16.bytes128_le(), false);
    TEST_ASSERT_TRUE(le_roundtrip.identical_encoding(full_128));

    // from_bytes valid (2, 4, 16) and invalid (3)
    const std::array<std::byte, 2> bytes2{std::byte{0x0AU}, std::byte{0x18U}};
    const auto fb2 = BleUuid::from_bytes(bytes2);
    TEST_ASSERT_TRUE(fb2.has_value());
    TEST_ASSERT_TRUE(fb2->u16().has_value() && *fb2->u16() == 0x180AU);

    const std::array<std::byte, 3> bytes3{std::byte{0x01U}, std::byte{0x02U}, std::byte{0x03U}};
    const auto fb3 = BleUuid::from_bytes(bytes3);
    TEST_ASSERT_FALSE(fb3.has_value());
    TEST_ASSERT_TRUE(fb3.error() == idf_cpp::errc::invalid_arg);

    // Parse variants & format_to
    const auto p16 = BleUuid::parse("0x180f");
    const auto p32 = BleUuid::parse("0x12345678");
    const auto p128_dash = BleUuid::parse("12345678-1234-5678-9abc-def012345678");
    const auto p128_flat = BleUuid::parse("12345678123456789abcdef012345678");
    const auto p_bad = BleUuid::parse("not-a-uuid");
    TEST_ASSERT_TRUE(p16.has_value() && p16->u16() == 0x180FU);
    TEST_ASSERT_TRUE(p32.has_value() && p32->u32() == 0x12345678U);
    TEST_ASSERT_TRUE(p128_dash.has_value() && p128_flat.has_value());
    TEST_ASSERT_TRUE(*p128_dash == *p128_flat);
    TEST_ASSERT_FALSE(p_bad.has_value());
    TEST_ASSERT_TRUE(p_bad.error() == idf_cpp::errc::invalid_arg);

    std::array<char, BleUuid::kStrBufferLen> out_buf{};
    const auto fmt_ok = p128_dash->format_to(out_buf, true);
    TEST_ASSERT_TRUE(fmt_ok.has_value());
    TEST_ASSERT_EQUAL_UINT32(36U, static_cast<uint32_t>(*fmt_ok));
    TEST_ASSERT_EQUAL_STRING("12345678-1234-5678-9abc-def012345678", out_buf.data());

    std::array<char, 8> tiny_buf{};
    const auto fmt_small = p128_dash->format_to(tiny_buf, true);
    TEST_ASSERT_FALSE(fmt_small.has_value());
    TEST_ASSERT_TRUE(fmt_small.error() == idf_cpp::errc::invalid_size);
}

// ===========================================================================
// CPP-05 & MEM-01: Pre-Init Guards, UniqueMbuf Empty Behavior, and Multi-Cycle HIL
// ===========================================================================
TEST_CASE("Empty UniqueMbuf and pre-init HostSession guards",
          "[nimble][S0][QEMU][lifecycle]") {
    using idf_cpp::bt::nimble::HostError;
    using idf_cpp::bt::nimble::UniqueMbuf;

    // Empty / default UniqueMbuf invariants hold regardless of Kconfig
    UniqueMbuf empty_mbuf{};
    TEST_ASSERT_FALSE(empty_mbuf.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_mbuf));
    TEST_ASSERT_NULL(empty_mbuf.native_handle());
    TEST_ASSERT_FALSE(empty_mbuf.is_pkthdr());
    TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(empty_mbuf.length()));
    TEST_ASSERT_FALSE(empty_mbuf.pkthdr_length().has_value());

    std::array<std::byte, 4> scratch{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const auto app_st = empty_mbuf.append(scratch);
    TEST_ASSERT_FALSE(app_st.has_value());
    TEST_ASSERT_TRUE(app_st.error() == HostError::Code::Invalid);

    const auto to_st = empty_mbuf.to_bytes(scratch);
    TEST_ASSERT_FALSE(to_st.has_value());
    TEST_ASSERT_TRUE(to_st.error() == HostError::Code::Invalid);

    const auto copy_st = empty_mbuf.copy_from(0U, scratch);
    TEST_ASSERT_FALSE(copy_st.has_value());
    TEST_ASSERT_TRUE(copy_st.error() == HostError::Code::Invalid);

    const auto dup_st = empty_mbuf.duplicate();
    TEST_ASSERT_FALSE(dup_st.has_value());
    TEST_ASSERT_TRUE(dup_st.error() == HostError::Code::Invalid);

    const auto concat_st = empty_mbuf.concat(UniqueMbuf{});
    TEST_ASSERT_FALSE(concat_st.has_value());
    TEST_ASSERT_TRUE(concat_st.error() == HostError::Code::Invalid);

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)
    using idf_cpp::bt::nimble::AddressType;
    using idf_cpp::bt::nimble::BondStore;
    using idf_cpp::bt::nimble::HostIdentity;
    using idf_cpp::bt::nimble::StoreObjectType;

    const auto pkt_pre = UniqueMbuf::att_packet();
    TEST_ASSERT_FALSE(pkt_pre.has_value());
    TEST_ASSERT_TRUE(pkt_pre.error() == HostError::Code::Disabled);

    const auto fb_pre = UniqueMbuf::from_bytes(scratch);
    TEST_ASSERT_FALSE(fb_pre.has_value());
    TEST_ASSERT_TRUE(fb_pre.error() == HostError::Code::Disabled);

    const auto hdr_pre = UniqueMbuf::allocate_pkthdr();
    TEST_ASSERT_FALSE(hdr_pre.has_value());
    TEST_ASSERT_TRUE(hdr_pre.error() == HostError::Code::Disabled);

    const auto stats_pre = UniqueMbuf::msys_stats();
    TEST_ASSERT_FALSE(stats_pre.has_value());
    TEST_ASSERT_TRUE(stats_pre.error() == HostError::Code::Disabled);

    const auto id_pre = HostIdentity::ensure_address();
    TEST_ASSERT_FALSE(id_pre.has_value());
    TEST_ASSERT_TRUE(id_pre.error() == HostError::Code::Disabled);

    const auto rnd_pre = HostIdentity::generate_random();
    TEST_ASSERT_FALSE(rnd_pre.has_value());
    TEST_ASSERT_TRUE(rnd_pre.error() == HostError::Code::Disabled);

    const auto copy_id_pre = HostIdentity::copy_address(AddressType::Public);
    TEST_ASSERT_FALSE(copy_id_pre.has_value());
    TEST_ASSERT_TRUE(copy_id_pre.error() == HostError::Code::Disabled);

    const auto infer_pre = HostIdentity::infer_own_address_type();
    TEST_ASSERT_FALSE(infer_pre.has_value());
    TEST_ASSERT_TRUE(infer_pre.error() == HostError::Code::Disabled);

    const auto bond_cnt_pre = BondStore::count(StoreObjectType::PeerSec);
    TEST_ASSERT_FALSE(bond_cnt_pre.has_value());
    TEST_ASSERT_TRUE(bond_cnt_pre.error() == HostError::Code::Disabled);

    const auto bond_clr_pre = BondStore::clear();
    TEST_ASSERT_FALSE(bond_clr_pre.has_value());
    TEST_ASSERT_TRUE(bond_clr_pre.error() == HostError::Code::Disabled);

    const auto bond_init_pre = BondStore::init_default_store();
    TEST_ASSERT_FALSE(bond_init_pre.has_value());
    TEST_ASSERT_TRUE(bond_init_pre.error() == HostError::Code::Disabled);
#endif
}

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)

TEST_CASE("Multi-cycle HostSession lifecycle, UniqueMbuf, GapService, BondStore, and memory release [MEM-01]",
          "[nimble][S0][HIL][lifecycle][memory_release]") {
    if (!has_hw_efuse_mac()) {
        // QEMU esp32 omits BT controller/PHY hardware emulation; skip RF controller init safely.
        TEST_IGNORE_MESSAGE("QEMU omits BT controller/PHY hardware; requires physical S0/S3 HIL");
    }

    ensure_nvs_ready();

    using idf_cpp::bt::nimble::AddressType;
    using idf_cpp::bt::nimble::BleAddress;
    using idf_cpp::bt::nimble::BondStore;
#if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && \
    defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)
    using idf_cpp::bt::nimble::GapAppearance;
    using idf_cpp::bt::nimble::GapService;
#endif
    using idf_cpp::bt::nimble::HostConfig;
    using idf_cpp::bt::nimble::HostError;
    using idf_cpp::bt::nimble::HostIdentity;
    using idf_cpp::bt::nimble::HostInitMode;
    using idf_cpp::bt::nimble::HostSessionInitialized;
    using idf_cpp::bt::nimble::HostStatus;
    using idf_cpp::bt::nimble::StoreObjectType;
    using idf_cpp::bt::nimble::StoreStatusPolicy;
    using idf_cpp::bt::nimble::UniqueMbuf;

    // Exercise real Classic BT DRAM release on S0 before cycle 0 (before FullPort nimble_port_init()).
    const std::size_t free_before_classic_rel = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
    const idf_cpp::Status rel_classic_pre = idf_cpp::bt::nimble::release_classic_bt_memory();
    const std::size_t free_after_classic_rel = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
    TEST_ASSERT_TRUE(rel_classic_pre.has_value());
    TEST_ASSERT_TRUE(free_after_classic_rel >= free_before_classic_rel);

    for (int cycle = 0; cycle < 2; ++cycle) {
        SemaphoreHandle_t sync_sem = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(sync_sem);

        struct CycleChecks {
            bool init_ok{false};
            bool init_valid{false};
            bool dup_create_rejected{false};
#if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && \
    defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)
            bool gap_init_ok{false};
            bool gap_name_set_ok{false};
            bool gap_app_set_ok{false};
            uint16_t gap_appearance{0U};
            bool gap_copy_name_ok{false};
            std::array<char, 32> gap_name_buf{};
            const char *expected_name{""};
#endif
            bool bond_init_ok{false};
#if defined(CONFIG_BT_NIMBLE_SECURITY_ENABLE) && (CONFIG_BT_NIMBLE_SECURITY_ENABLE) && \
    defined(CONFIG_BT_NIMBLE_NVS_PERSIST) && (CONFIG_BT_NIMBLE_NVS_PERSIST) &&         \
    defined(SOC_BLE_SUPPORTED) && (SOC_BLE_SUPPORTED)
            bool nvs_bond_init_ok{false};
#endif
            bool hook_ok{false};
            bool pre_start_ran{false};
            bool start_ok{false};
            bool run_valid_after_start{false};
            bool init_invalid_after_start{false};
            bool not_host_task{false};
            BaseType_t synced{pdFALSE};
            bool is_enabled{false};
            bool is_synced{false};
            bool id_ensure_ok{false};
            bool id_pub_ok{false};
            bool id_pub_non_any{false};
            bool id_gen_rnd_ok{false};
            bool id_gen_rnd_static{false};
            bool id_set_rnd_ok{false};
            bool id_copy_rnd_ok{false};
            bool id_copy_rnd_eq{false};
            bool id_gen_nrpa_ok{false};
            bool id_gen_nrpa_nrpa{false};
            bool id_infer_ok{false};
            bool msys_stats_ok{false};
            uint32_t msys_total_blocks{0U};
            uint32_t msys_free_blocks{0U};
            uint32_t msys_in_use_blocks{0U};
            bool att_ok{false};
            bool att_is_pkthdr{false};
            uint32_t att_initial_len{0U};
            bool att_append_ok{false};
            bool att_pkthdr_len_ok{false};
            uint32_t att_pkthdr_len{0U};
            bool att_copy_ok{false};
            std::array<std::byte, 3> att_sub_out{};
            bool pkthdr_ok{false};
            bool pkthdr_is_pkthdr{false};
            bool mbuf_ok{false};
            bool mbuf_valid{false};
            uint32_t mbuf_len{0U};
            bool dup_ok{false};
            uint32_t dup_len{0U};
            bool tb_ok{false};
            uint32_t tb_len{0U};
            std::array<std::byte, 6> read_back{};
            bool tb_small_rejected{false};
            bool tb_small_msgsize{false};
            bool cf_oob_rejected{false};
            bool cf_oob_msgsize{false};
            bool cat_ok{false};
            bool dup_invalid_after_cat{false};
            uint32_t cat_len{0U};
            bool trim_front_ok{false};
            bool trim_back_ok{false};
            uint32_t trimmed_len{0U};
            bool mbuf_invalid_after_reset{false};
            bool bond_cnt_ok{false};
            bool bond_peers_ok{false};
            bool bond_clr_ok{false};
            bool stop_ok{false};
            bool run_invalid_after_stop{false};
            int reset_count{0};
        } checks{};

        const auto raw_bytes = make_test_bytes();

        // Execute live host session inside a dedicated scope so all RAII handles, stack captures,
        // and sync_sem are torn down BEFORE any Unity TEST_ASSERT_* longjmp can fire.
        {
            std::atomic<int> reset_count{0};

            HostConfig cfg{
                .on_sync = [sync_sem]() { (void)xSemaphoreGive(sync_sem); },
                .on_reset = [&reset_count](HostError) {
                    reset_count.fetch_add(1, std::memory_order_relaxed);
                },
                .store_status_policy = StoreStatusPolicy::RoundRobinEvictOldest,
                .on_store_status = {},
                .sm_io_cap = std::nullopt,
                .sm_oob_data = std::nullopt,
                .sm_bonding = true,
                .sm_mitm = false,
                .sm_sc = idf_cpp::bt::nimble::kSmScEnabled,
                .sm_sc_only = false,
                .sm_sec_lvl = std::nullopt,
                .sm_keypress = false,
                .eatt_channels = std::nullopt,
                .sm_our_key_dist = std::nullopt,
                .sm_their_key_dist = std::nullopt,
                .gatt_use_cache = std::nullopt,
                .sm_static_passkey = std::nullopt,
                .host_task_stack_size = HostConfig::kDefaultStackSize,
                .host_task_priority = HostConfig::kUseIdfDefaultPriority,
                .host_task_core_id = idf_cpp::bt::nimble::kDefaultHostTaskCore,
                .init_mode = HostInitMode::FullPort,
                .init_bond_store_on_create = true,
            };

            auto init_res = HostSessionInitialized::create(std::move(cfg));
            checks.init_ok = init_res.has_value();
            if (init_res.has_value()) {
                checks.init_valid = init_res->is_valid();

                // Single-instance invariant: second create() while active must fail cleanly
                auto dup_create = HostSessionInitialized::create();
                checks.dup_create_rejected = !dup_create.has_value();
                if (dup_create.has_value()) {
                    dup_create->reset();
                }

#if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && \
    defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)
                {
                    const auto gap_init = init_res->init_gap_service();
                    checks.gap_init_ok = gap_init.has_value();
                    const idf_cpp::core::zstring_view dev_name =
                        (cycle == 0) ? idf_cpp::core::zstring_view{"esp-idf-cpp-c1"}
                                     : idf_cpp::core::zstring_view{"esp-idf-cpp-c2"};
                    checks.expected_name = dev_name.c_str();
                    const auto name_st = init_res->set_gap_device_name(dev_name);
                    checks.gap_name_set_ok = name_st.has_value();
                    const auto app_st = GapService::set_appearance(GapAppearance::GenericComputer);
                    checks.gap_app_set_ok = app_st.has_value();
                    checks.gap_appearance = GapService::appearance();
                    const auto copied = GapService::copy_device_name(checks.gap_name_buf);
                    checks.gap_copy_name_ok = copied.has_value();
                }
#endif

                const auto bond_st = init_res->init_bond_store();
                checks.bond_init_ok = bond_st.has_value();

#if defined(CONFIG_BT_NIMBLE_SECURITY_ENABLE) && (CONFIG_BT_NIMBLE_SECURITY_ENABLE) && \
    defined(CONFIG_BT_NIMBLE_NVS_PERSIST) && (CONFIG_BT_NIMBLE_NVS_PERSIST) &&         \
    defined(SOC_BLE_SUPPORTED) && (SOC_BLE_SUPPORTED)
                const auto nvs_bond_st = idf_cpp::bt::nimble::NvsBondStore::init();
                checks.nvs_bond_init_ok = nvs_bond_st.has_value();
#endif

                bool pre_start_ran = false;
                const auto hook_st =
                    init_res->run_pre_start([&pre_start_ran]() noexcept -> HostStatus {
                        pre_start_ran = true;
                        return {};
                    });
                checks.hook_ok = hook_st.has_value();
                checks.pre_start_ran = pre_start_ran;

                auto run_res = std::move(*init_res).start();
                checks.start_ok = run_res.has_value();
                if (run_res.has_value()) {
                    checks.run_valid_after_start = run_res->is_valid();
                    checks.init_invalid_after_start = !init_res->is_valid();
                    checks.not_host_task = !run_res->is_current_task_host_task();

                    checks.synced = xSemaphoreTake(sync_sem, pdMS_TO_TICKS(5000));
                    checks.is_enabled = run_res->is_enabled();
                    checks.is_synced = run_res->is_synced();

                    if (checks.synced == pdTRUE) {
                        // HostIdentity runtime checks
                        checks.id_ensure_ok = HostIdentity::ensure_address(false).has_value();
                        const auto pub_info = HostIdentity::copy_address(AddressType::Public);
                        checks.id_pub_ok = pub_info.has_value();
                        checks.id_pub_non_any = pub_info.has_value() && !pub_info->address.is_any();

                        const auto gen_rnd = HostIdentity::generate_random(false);
                        checks.id_gen_rnd_ok = gen_rnd.has_value();
                        checks.id_gen_rnd_static =
                            gen_rnd.has_value() && gen_rnd->is_static_random();
                        if (gen_rnd.has_value()) {
                            checks.id_set_rnd_ok = HostIdentity::set_random(*gen_rnd).has_value();
                            const auto rnd_info = HostIdentity::copy_address(AddressType::Random);
                            checks.id_copy_rnd_ok = rnd_info.has_value();
                            checks.id_copy_rnd_eq =
                                rnd_info.has_value() && (rnd_info->address == *gen_rnd);
                        }

                        const auto gen_nrpa = HostIdentity::generate_random(true);
                        checks.id_gen_nrpa_ok = gen_nrpa.has_value();
                        checks.id_gen_nrpa_nrpa = gen_nrpa.has_value() && gen_nrpa->is_nrpa();
                        checks.id_infer_ok =
                            HostIdentity::infer_own_address_type(false).has_value();

                        // UniqueMbuf pool stats & operations
                        const auto stats = UniqueMbuf::msys_stats();
                        checks.msys_stats_ok = stats.has_value();
                        if (stats.has_value()) {
                            checks.msys_total_blocks = stats->total_blocks;
                            checks.msys_free_blocks = stats->free_blocks;
                            checks.msys_in_use_blocks = stats->in_use_blocks();
                        }

                        auto att_res = UniqueMbuf::att_packet();
                        checks.att_ok = att_res.has_value();
                        if (att_res.has_value()) {
                            checks.att_is_pkthdr = att_res->is_pkthdr();
                            checks.att_initial_len = static_cast<uint32_t>(att_res->length());
                            checks.att_append_ok = att_res->append(raw_bytes).has_value();
                            const auto att_pkt_len = att_res->pkthdr_length();
                            checks.att_pkthdr_len_ok = att_pkt_len.has_value();
                            if (att_pkt_len.has_value()) {
                                checks.att_pkthdr_len = static_cast<uint32_t>(*att_pkt_len);
                            }
                            checks.att_copy_ok =
                                att_res->copy_from(1U, checks.att_sub_out).has_value();
                            att_res->reset();
                        }

                        auto pkthdr_res = UniqueMbuf::allocate_pkthdr(16U, 0U);
                        checks.pkthdr_ok = pkthdr_res.has_value();
                        if (pkthdr_res.has_value()) {
                            checks.pkthdr_is_pkthdr = pkthdr_res->is_pkthdr();
                            pkthdr_res->reset();
                        }

                        auto mbuf_res = UniqueMbuf::from_bytes(raw_bytes);
                        checks.mbuf_ok = mbuf_res.has_value();
                        if (mbuf_res.has_value()) {
                            checks.mbuf_valid = mbuf_res->is_valid();
                            checks.mbuf_len = static_cast<uint32_t>(mbuf_res->length());

                            auto dup_res = mbuf_res->duplicate();
                            checks.dup_ok = dup_res.has_value();
                            if (dup_res.has_value()) {
                                checks.dup_len = static_cast<uint32_t>(dup_res->length());
                            }

                            const auto tb_res = mbuf_res->to_bytes(checks.read_back);
                            checks.tb_ok = tb_res.has_value();
                            if (tb_res.has_value()) {
                                checks.tb_len = static_cast<uint32_t>(*tb_res);
                            }

                            std::array<std::byte, 2> tiny_out{};
                            const auto tb_small = mbuf_res->to_bytes(tiny_out);
                            checks.tb_small_rejected = !tb_small.has_value();
                            checks.tb_small_msgsize =
                                !tb_small.has_value() &&
                                (tb_small.error() == HostError::Code::MsgSize);

                            const auto cf_oob = mbuf_res->copy_from(4U, checks.read_back);
                            checks.cf_oob_rejected = !cf_oob.has_value();
                            checks.cf_oob_msgsize =
                                !cf_oob.has_value() &&
                                (cf_oob.error() == HostError::Code::MsgSize);

                            if (dup_res.has_value()) {
                                const auto cat_st = mbuf_res->concat(std::move(*dup_res));
                                checks.cat_ok = cat_st.has_value();
                                checks.dup_invalid_after_cat = !dup_res->is_valid();
                                checks.cat_len = static_cast<uint32_t>(mbuf_res->length());
                            }

                            checks.trim_front_ok = mbuf_res->trim_front(2U).has_value();
                            checks.trim_back_ok = mbuf_res->trim_back(2U).has_value();
                            checks.trimmed_len = static_cast<uint32_t>(mbuf_res->length());
                            mbuf_res->reset();
                            checks.mbuf_invalid_after_reset = !mbuf_res->is_valid();
                        }

                        // BondStore runtime query & clear
                        const auto cnt_res = BondStore::count(StoreObjectType::PeerSec);
                        std::array<BleAddress, 4> peer_buf{};
                        const auto peers_res = BondStore::bonded_peers(peer_buf);
                        const auto clr_res = BondStore::clear();
                        if constexpr (idf_cpp::bt::nimble::kSmEnabled) {
                            checks.bond_cnt_ok = cnt_res.has_value();
                            checks.bond_peers_ok = peers_res.has_value();
                            checks.bond_clr_ok = clr_res.has_value();
                        } else {
                            checks.bond_cnt_ok =
                                cnt_res.has_value() ||
                                (cnt_res.error() == HostError::Code::NotSupported);
                            checks.bond_peers_ok =
                                peers_res.has_value() ||
                                (peers_res.error() == HostError::Code::NotSupported);
                            checks.bond_clr_ok =
                                clr_res.has_value() ||
                                (clr_res.error() == HostError::Code::NotSupported);
                        }
                    }

                    const auto stop_st = std::move(*run_res).stop();
                    checks.stop_ok = stop_st.has_value();
                    checks.run_invalid_after_stop = !run_res->is_valid();
                } else {
                    init_res->reset();
                }
            }

            checks.reset_count = reset_count.load(std::memory_order_relaxed);
        }

        vSemaphoreDelete(sync_sem);
        sync_sem = nullptr;

        // Assertions run strictly AFTER HostSession teardown & semaphore deletion (longjmp-safe).
        TEST_ASSERT_TRUE(checks.init_ok);
        TEST_ASSERT_TRUE(checks.init_valid);
        TEST_ASSERT_TRUE(checks.dup_create_rejected);
#if defined(CONFIG_BT_NIMBLE_GAP_SERVICE) && (CONFIG_BT_NIMBLE_GAP_SERVICE) && \
    defined(CONFIG_BT_NIMBLE_GATT_SERVER) && (CONFIG_BT_NIMBLE_GATT_SERVER)
        TEST_ASSERT_TRUE(checks.gap_init_ok);
        TEST_ASSERT_TRUE(checks.gap_name_set_ok);
        TEST_ASSERT_TRUE(checks.gap_app_set_ok);
        TEST_ASSERT_EQUAL_UINT16(static_cast<uint16_t>(GapAppearance::GenericComputer),
                                 checks.gap_appearance);
        TEST_ASSERT_TRUE(checks.gap_copy_name_ok);
        TEST_ASSERT_EQUAL_STRING(checks.expected_name, checks.gap_name_buf.data());
#endif
        TEST_ASSERT_TRUE(checks.bond_init_ok);
#if defined(CONFIG_BT_NIMBLE_SECURITY_ENABLE) && (CONFIG_BT_NIMBLE_SECURITY_ENABLE) && \
    defined(CONFIG_BT_NIMBLE_NVS_PERSIST) && (CONFIG_BT_NIMBLE_NVS_PERSIST) &&         \
    defined(SOC_BLE_SUPPORTED) && (SOC_BLE_SUPPORTED)
        TEST_ASSERT_TRUE(checks.nvs_bond_init_ok);
#endif
        TEST_ASSERT_TRUE(checks.hook_ok);
        TEST_ASSERT_TRUE(checks.pre_start_ran);
        TEST_ASSERT_TRUE(checks.start_ok);
        TEST_ASSERT_TRUE(checks.run_valid_after_start);
        TEST_ASSERT_TRUE(checks.init_invalid_after_start);
        TEST_ASSERT_TRUE(checks.not_host_task);
        TEST_ASSERT_EQUAL(pdTRUE, checks.synced);
        TEST_ASSERT_TRUE(checks.is_enabled);
        TEST_ASSERT_TRUE(checks.is_synced);

        TEST_ASSERT_TRUE(checks.id_ensure_ok);
        TEST_ASSERT_TRUE(checks.id_pub_ok);
        TEST_ASSERT_TRUE(checks.id_pub_non_any);
        TEST_ASSERT_TRUE(checks.id_gen_rnd_ok);
        TEST_ASSERT_TRUE(checks.id_gen_rnd_static);
        TEST_ASSERT_TRUE(checks.id_set_rnd_ok);
        TEST_ASSERT_TRUE(checks.id_copy_rnd_ok);
        TEST_ASSERT_TRUE(checks.id_copy_rnd_eq);
        TEST_ASSERT_TRUE(checks.id_gen_nrpa_ok);
        TEST_ASSERT_TRUE(checks.id_gen_nrpa_nrpa);
        TEST_ASSERT_TRUE(checks.id_infer_ok);

        TEST_ASSERT_TRUE(checks.msys_stats_ok);
        TEST_ASSERT_TRUE(checks.msys_total_blocks > 0U);
        TEST_ASSERT_TRUE(checks.msys_free_blocks <= checks.msys_total_blocks);
        TEST_ASSERT_EQUAL_UINT32(checks.msys_total_blocks - checks.msys_free_blocks,
                                 checks.msys_in_use_blocks);

        TEST_ASSERT_TRUE(checks.att_ok);
        TEST_ASSERT_TRUE(checks.att_is_pkthdr);
        TEST_ASSERT_EQUAL_UINT32(0U, checks.att_initial_len);
        TEST_ASSERT_TRUE(checks.att_append_ok);
        TEST_ASSERT_TRUE(checks.att_pkthdr_len_ok);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(raw_bytes.size()), checks.att_pkthdr_len);
        TEST_ASSERT_TRUE(checks.att_copy_ok);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(raw_bytes.data() + 1, checks.att_sub_out.data(),
                                      checks.att_sub_out.size());

        TEST_ASSERT_TRUE(checks.pkthdr_ok);
        TEST_ASSERT_TRUE(checks.pkthdr_is_pkthdr);

        TEST_ASSERT_TRUE(checks.mbuf_ok);
        TEST_ASSERT_TRUE(checks.mbuf_valid);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(raw_bytes.size()), checks.mbuf_len);
        TEST_ASSERT_TRUE(checks.dup_ok);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(raw_bytes.size()), checks.dup_len);
        TEST_ASSERT_TRUE(checks.tb_ok);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(raw_bytes.size()), checks.tb_len);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(raw_bytes.data(), checks.read_back.data(), raw_bytes.size());
        TEST_ASSERT_TRUE(checks.tb_small_rejected);
        TEST_ASSERT_TRUE(checks.tb_small_msgsize);
        TEST_ASSERT_TRUE(checks.cf_oob_rejected);
        TEST_ASSERT_TRUE(checks.cf_oob_msgsize);
        TEST_ASSERT_TRUE(checks.cat_ok);
        TEST_ASSERT_TRUE(checks.dup_invalid_after_cat);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(raw_bytes.size() * 2U), checks.cat_len);
        TEST_ASSERT_TRUE(checks.trim_front_ok);
        TEST_ASSERT_TRUE(checks.trim_back_ok);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>((raw_bytes.size() * 2U) - 4U),
                                 checks.trimmed_len);
        TEST_ASSERT_TRUE(checks.mbuf_invalid_after_reset);

        TEST_ASSERT_TRUE(checks.bond_cnt_ok);
        TEST_ASSERT_TRUE(checks.bond_peers_ok);
        TEST_ASSERT_TRUE(checks.bond_clr_ok);

        TEST_ASSERT_TRUE(checks.stop_ok);
        TEST_ASSERT_TRUE(checks.run_invalid_after_stop);
        TEST_ASSERT_EQUAL_INT(0, checks.reset_count);
    }

    // MEM-01: Idempotent release_classic_bt_memory() after cycles + comprehensive heap integrity check
    const idf_cpp::Status rel_classic = idf_cpp::bt::nimble::release_classic_bt_memory();
    TEST_ASSERT_TRUE(rel_classic.has_value());
    TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
}

#endif // CONFIG_BT_ENABLED && CONFIG_BT_NIMBLE_ENABLED
