// Leg 3 Independent Blind Test Mirror (ADR-007) — Stage 1B Wave 1B.2 OTA (`idf_cpp_ota`)
//
// Mirrored Coverage & C++26 Contract Matrix:
// +---------+-----------------------------------------------+------------------------------------------------------------------------+--------------------------------------+
// | ID      | ESP-IDF v6.1 Source / Contract                | Mirrored C++26 TEST_CASE / Static Proof                                | Tags                                 |
// +---------+-----------------------------------------------+------------------------------------------------------------------------+--------------------------------------+
// | TC-001  | test_ota_ops.c:22                             | OtaUpdateSession::begin rejects running_partition & invalid Partition  | [ota][S0][QEMU][TC-001]              |
// | TC-002  | test_ota_ops.c:48                             | BootPartitionInfo::next_update_partition single-factory & dual-OTA     | [ota][S0][QEMU][TC-002]              |
// | TC-003  | test_ota_ops.c:92                             | AppDescription & BootloaderDescription::primary & non-app rejection    | [ota][S0][QEMU][TC-003]              |
// | TC-004  | test_ota_ops.c:118                            | running_partition address matches find_first/verify/boot_partition     | [ota][S0][QEMU][spi_flash][TC-004]   |
// | TC-005  | test_ota_partitions.c:137                     | Non-app OTA sequential write & abort into tail ExternalPartition       | [ota][S0][QEMU][nvs_ota][TC-005]     |
// | TC-006  | test_ota_partitions.c:218                     | Staged OTA with set_final_partition(..., true) & end() copy-back       | [ota][S0][QEMU][nvs_ota][TC-006]     |
// | TC-007  | test_switch_ota.c:519                         | Partition::sha256(), check_image_validity(), & passive-slot corruption | [ota][S0][QEMU][partitions][TC-007]  |
// +---------+-----------------------------------------------+------------------------------------------------------------------------+--------------------------------------+
// | Multi-Stage Reboot Tests (Accounted per ADR-007 / ota_test_ledger.json):                                                                                            |
// | UM-001  | test_bootloader_update.c:85                   | S2-S4-deferred (SOC_RECOVERY_BOOTLOADER_SUPPORTED; not on S0/S1)       | N/A (deferred S2-S4)                 |
// | UM-002..| test_ota_partitions.c:81..216                 | Deferred (multi-stage SW_CPU_RESET bootloader/table OTA; requires      | Single-boot staging & copy-back      |
// |  UM-007 |                                               | pytest-embedded multi-boot harness; not executed across resets)        | covered in TC-005/TC-006             |
// | UM-008..| test_switch_ota.c:75..668                     | Deferred (multi-stage DEEPSLEEP_RESET/SW_CPU_RESET slot switching &    | Single-boot state/rollback/offset    |
// |  UM-018 |                                               | rollback; requires pytest-embedded reset harness; not run across reset)| covered in TC-005/CPP-01/02/06       |
// +---------+-----------------------------------------------+------------------------------------------------------------------------+--------------------------------------+
// | C++-01  | ADR-003 / session.hpp & https_ota.hpp         | Move-only OtaUpdateSession/HttpsOtaClient; ErasePolicy constexpr       | compile-time static_assert           |
// | C++-02  | ADR-003 / events.hpp & boot.hpp & description | 10 HttpsOta*Event EventDescriptor; HttpsOtaEventBase; OtaImageState;   | compile-time static_assert           |
// |         |                                               | AppSpiFlashMode; S0 vs S1 revoke_secure_boot_public_key gating         | compile-time static_assert           |
// | C++-03  | ADR-003 / signature & negative proofs         | Exact-signature static_asserts & !requires{...} type-safety proofs     | compile-time static_assert           |
// | CPP-01  | BootPartitionInfo queries                     | running/boot/last_invalid/partition_state/rollback/app_partition_count | [ota][S0][QEMU][CPP-01]              |
// | CPP-02  | OtaUpdateSession error & state guards         | ErasePolicy::exact(0/sentinels/>size), write_with_offset, end, abort   | [ota][S0][QEMU][CPP-02]              |
// | CPP-03  | HttpsOtaClient::begin() config validation     | is_async, missing URL/host, !kOtaAllowHttp, !kHttpsOtaDecryptCbEnabled | [ota][S0][QEMU][CPP-03]              |
// | CPP-04  | receive_push_ota() pre-flight guards          | Invalid HttpRequest{}, chunk_buffer_size bounds, target == running     | [ota][S0][QEMU][CPP-04]              |
// | CPP-05  | Loopback Push-OTA pre-erase header rejection  | 127.0.0.1 HttpServer + HttpClient POST 0x00 -> validate_failed + 400   | [ota][S0][QEMU][CPP-05]              |
// | CPP-06  | Rollback marker safety on factory             | mark_app_valid_cancel_rollback / mark_app_invalid_rollback no-reboot   | [ota][S0][QEMU][CPP-06]              |
// +---------+-----------------------------------------------+------------------------------------------------------------------------+--------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <array>
#include <atomic>
#include <concepts>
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

#include "esp_err.h"
#include "esp_http_server.h"
#include "esp_netif.h"
#include "esp_partition.h"
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/event/event.hpp"
#include "idf_cpp/http/client.hpp"
#include "idf_cpp/http/server.hpp"
#include "idf_cpp/ota/ota.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "idf_cpp/tls/error.hpp"
#include "idf_cpp/tls/image_verify.hpp"
#include "lwip/sockets.h"
#include "sdkconfig.h"
#include "unity.h"

namespace {

using idf_cpp::ota::AppDescription;
using idf_cpp::ota::AppSpiFlashMode;
using idf_cpp::ota::BootloaderDescription;
using idf_cpp::ota::BootPartitionInfo;
using idf_cpp::ota::DecryptCallback;
using idf_cpp::ota::EraseMode;
using idf_cpp::ota::ErasePolicy;
using idf_cpp::ota::HttpsOtaAbortEvent;
using idf_cpp::ota::HttpsOtaBootPartitionEventData;
using idf_cpp::ota::HttpsOtaClient;
using idf_cpp::ota::HttpsOtaConfig;
using idf_cpp::ota::HttpsOtaConnectedEvent;
using idf_cpp::ota::HttpsOtaDecryptCbEvent;
using idf_cpp::ota::HttpsOtaEventBase;
using idf_cpp::ota::HttpsOtaEventId;
using idf_cpp::ota::HttpsOtaFinishEvent;
using idf_cpp::ota::HttpsOtaGetImgDescEvent;
using idf_cpp::ota::HttpsOtaStartEvent;
using idf_cpp::ota::HttpsOtaUpdateBootPartitionEvent;
using idf_cpp::ota::HttpsOtaVerifyChipIdEvent;
using idf_cpp::ota::HttpsOtaVerifyChipRevisionEvent;
using idf_cpp::ota::HttpsOtaWriteFlashEvent;
using idf_cpp::ota::OtaBufferCap;
using idf_cpp::ota::OtaErrc;
using idf_cpp::ota::OtaImageState;
using idf_cpp::ota::OtaPerformStatus;
using idf_cpp::ota::OtaPushResult;
using idf_cpp::ota::OtaUpdateSession;
using idf_cpp::ota::PushOtaConfig;
using idf_cpp::ota::SecureBootPublicKeyIndex;
using idf_cpp::storage::ExternalPartition;
using idf_cpp::storage::ExternalPartitionConfig;
using idf_cpp::storage::Partition;
using idf_cpp::storage::PartitionSubtype;
using idf_cpp::storage::PartitionType;

constexpr idf_cpp::core::zstring_view kTag{"test_ota_mirrored"};
constexpr std::uint32_t kOtaWorkerStackBytes = 8192U;

// ---------------------------------------------------------------------------
// C++-01: Move-Only Ownership & ErasePolicy Constexpr Proofs
// ---------------------------------------------------------------------------

static_assert(!std::is_copy_constructible_v<OtaUpdateSession>,
              "OtaUpdateSession must be move-only");
static_assert(!std::is_copy_assignable_v<OtaUpdateSession>,
              "OtaUpdateSession must not be copy-assignable");
static_assert(std::is_move_constructible_v<OtaUpdateSession>,
              "OtaUpdateSession must be move-constructible");
static_assert(std::is_move_assignable_v<OtaUpdateSession>,
              "OtaUpdateSession must be move-assignable");
static_assert(std::is_nothrow_move_constructible_v<OtaUpdateSession>);
static_assert(std::is_nothrow_move_assignable_v<OtaUpdateSession>);
static_assert(std::is_default_constructible_v<OtaUpdateSession>);

static_assert(!std::is_copy_constructible_v<HttpsOtaClient>,
              "HttpsOtaClient must be move-only");
static_assert(!std::is_copy_assignable_v<HttpsOtaClient>,
              "HttpsOtaClient must not be copy-assignable");
static_assert(std::is_move_constructible_v<HttpsOtaClient>,
              "HttpsOtaClient must be move-constructible");
static_assert(std::is_move_assignable_v<HttpsOtaClient>,
              "HttpsOtaClient must be move-assignable");
static_assert(std::is_nothrow_move_constructible_v<HttpsOtaClient>);
static_assert(std::is_nothrow_move_assignable_v<HttpsOtaClient>);
static_assert(std::is_default_constructible_v<HttpsOtaClient>);

template <typename T>
concept CanCopyConstruct = requires(const T &x) { T{x}; };
template <typename T>
concept CanCopyAssign = requires(T &a, const T &b) { a = b; };

static_assert(!CanCopyConstruct<OtaUpdateSession>);
static_assert(!CanCopyAssign<OtaUpdateSession>);
static_assert(!CanCopyConstruct<HttpsOtaClient>);
static_assert(!CanCopyAssign<HttpsOtaClient>);

// ErasePolicy constexpr positive & negative validation (without calling .value())
static_assert(ErasePolicy{}.mode() == EraseMode::Sequential);
static_assert(ErasePolicy::sequential().mode() == EraseMode::Sequential);
static_assert(ErasePolicy::sequential().size_bytes() == ErasePolicy::kSequentialSentinel);
static_assert(ErasePolicy::full_partition().mode() == EraseMode::FullPartition);
static_assert(ErasePolicy::full_partition().size_bytes() == ErasePolicy::kFullPartitionSentinel);

constexpr auto kValidExactPolicy = ErasePolicy::exact(4096U);
static_assert(kValidExactPolicy.has_value());
static_assert((*kValidExactPolicy).mode() == EraseMode::ExactSize);
static_assert((*kValidExactPolicy).size_bytes() == 4096U);

constexpr auto kZeroExactPolicy = ErasePolicy::exact(0U);
static_assert(!kZeroExactPolicy.has_value());
static_assert(kZeroExactPolicy.error() == idf_cpp::Error::invalid_arg());

constexpr auto kSeqSentinelExactPolicy = ErasePolicy::exact(0xFFFF'FFFEUL);
static_assert(!kSeqSentinelExactPolicy.has_value());
static_assert(kSeqSentinelExactPolicy.error() == idf_cpp::Error::invalid_arg());

constexpr auto kFullSentinelExactPolicy = ErasePolicy::exact(0xFFFF'FFFFUL);
static_assert(!kFullSentinelExactPolicy.has_value());
static_assert(kFullSentinelExactPolicy.error() == idf_cpp::Error::invalid_arg());

// ---------------------------------------------------------------------------
// C++-02: Event Descriptors, Enums, Type Identities & S0/S1 Compile-Time Gating
// ---------------------------------------------------------------------------

static_assert(idf_cpp::event::EventBaseDescriptor<HttpsOtaEventBase>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaStartEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaConnectedEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaGetImgDescEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaVerifyChipIdEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaVerifyChipRevisionEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaDecryptCbEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaWriteFlashEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaUpdateBootPartitionEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaFinishEvent>);
static_assert(idf_cpp::core::EventDescriptor<HttpsOtaAbortEvent>);

static_assert(HttpsOtaStartEvent::kId == static_cast<std::int32_t>(HttpsOtaEventId::Start));
static_assert(HttpsOtaAbortEvent::kId == static_cast<std::int32_t>(HttpsOtaEventId::Abort));
static_assert(sizeof(HttpsOtaBootPartitionEventData) == 4U);
static_assert(
    HttpsOtaBootPartitionEventData{static_cast<std::uint32_t>(PartitionSubtype::AppOta0)}
        .subtype() == PartitionSubtype::AppOta0);

// Type alias and enum value invariants
static_assert(std::is_same_v<OtaImageState, idf_cpp::tls::boot::OtaImageState>);
static_assert(static_cast<std::uint32_t>(OtaImageState::New) == 0U);
static_assert(static_cast<std::uint32_t>(OtaImageState::PendingVerify) == 1U);
static_assert(static_cast<std::uint32_t>(OtaImageState::Valid) == 2U);
static_assert(static_cast<std::uint32_t>(OtaImageState::Invalid) == 3U);
static_assert(static_cast<std::uint32_t>(OtaImageState::Aborted) == 4U);
static_assert(static_cast<std::uint32_t>(OtaImageState::Undefined) == 0xFFFF'FFFFU);

static_assert(static_cast<std::uint8_t>(AppSpiFlashMode::Unknown) == 0U);
static_assert(static_cast<std::uint8_t>(AppSpiFlashMode::Qio) == 1U);
static_assert(static_cast<std::uint8_t>(AppSpiFlashMode::Qout) == 2U);
static_assert(static_cast<std::uint8_t>(AppSpiFlashMode::Dio) == 3U);
static_assert(static_cast<std::uint8_t>(AppSpiFlashMode::Dout) == 4U);
static_assert(static_cast<std::uint8_t>(AppSpiFlashMode::Opi) == 5U);

// S0 vs S1 compile-time gating for revoke_secure_boot_public_key
template <bool Enabled>
concept CanRevokeSecureBootKey = requires(SecureBootPublicKeyIndex idx) {
    { idf_cpp::ota::revoke_secure_boot_public_key<Enabled>(idx) } noexcept
        -> std::same_as<idf_cpp::Status>;
};

template <typename Idx>
concept CanInvokeDefaultRevokeSecureBootKey = requires(Idx idx) {
    { idf_cpp::ota::revoke_secure_boot_public_key(idx) } noexcept -> std::same_as<idf_cpp::Status>;
};

static_assert(!CanRevokeSecureBootKey<false>,
              "revoke_secure_boot_public_key<false> must always be rejected");
static_assert(CanInvokeDefaultRevokeSecureBootKey<SecureBootPublicKeyIndex> ==
                  idf_cpp::ota::caps::kHasSecureBootRevokeKey,
              "revoke_secure_boot_public_key availability must match kHasSecureBootRevokeKey");

#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
static_assert(!idf_cpp::ota::caps::kHasSecureBootRevokeKey,
              "Classic ESP32 (S0) must report kHasSecureBootRevokeKey == false");
static_assert(!CanInvokeDefaultRevokeSecureBootKey<SecureBootPublicKeyIndex>,
              "S0 (esp32) must reject revoke_secure_boot_public_key at compile time");
#elif (defined(CONFIG_IDF_TARGET_ESP32S2) && (CONFIG_IDF_TARGET_ESP32S2)) || \
    (defined(CONFIG_IDF_TARGET_ESP32S3) && (CONFIG_IDF_TARGET_ESP32S3))
static_assert(idf_cpp::ota::caps::kHasSecureBootRevokeKey,
              "S1 (esp32s2/esp32s3) must report kHasSecureBootRevokeKey == true");
static_assert(CanInvokeDefaultRevokeSecureBootKey<SecureBootPublicKeyIndex>,
              "S1 (esp32s2/esp32s3) must accept revoke_secure_boot_public_key at compile time");
#endif

// ---------------------------------------------------------------------------
// C++-03: Paired Positive Exact-Signature Proofs & Negative Type-Safety Proofs
// ---------------------------------------------------------------------------

// Positive exact-signature proofs (detect API signature drift)
static_assert(std::same_as<decltype(&OtaUpdateSession::begin),
                           idf_cpp::Result<OtaUpdateSession> (*)(const Partition &, ErasePolicy) noexcept>);
static_assert(std::same_as<decltype(&OtaUpdateSession::resume),
                           idf_cpp::Result<OtaUpdateSession> (*)(const Partition &, std::size_t,
                                                             ErasePolicy) noexcept>);
static_assert(std::same_as<decltype(&OtaUpdateSession::write),
                           idf_cpp::Status (OtaUpdateSession::*)(std::span<const std::byte>) noexcept>);
static_assert(std::same_as<decltype(&OtaUpdateSession::write_with_offset),
                           idf_cpp::Status (OtaUpdateSession::*)(std::span<const std::byte>,
                                                             std::uint32_t) noexcept>);
static_assert(std::same_as<decltype(&OtaUpdateSession::set_final_partition),
                           idf_cpp::Status (OtaUpdateSession::*)(const Partition &, bool) noexcept>);
static_assert(std::same_as<decltype(&OtaUpdateSession::end),
                           idf_cpp::Status (OtaUpdateSession::*)() noexcept>);
static_assert(std::same_as<decltype(&OtaUpdateSession::abort),
                           idf_cpp::Status (OtaUpdateSession::*)() noexcept>);
static_assert(std::same_as<decltype(&BootPartitionInfo::running_partition),
                           idf_cpp::Result<Partition> (*)() noexcept>);
static_assert(std::same_as<decltype(&BootPartitionInfo::boot_partition),
                           idf_cpp::Result<Partition> (*)() noexcept>);
static_assert(std::same_as<decltype(&BootPartitionInfo::next_update_partition),
                           idf_cpp::Result<Partition> (*)(std::optional<Partition>) noexcept>);
static_assert(std::same_as<decltype(&AppDescription::from_partition),
                           idf_cpp::Result<AppDescription> (*)(const Partition &) noexcept>);
static_assert(std::same_as<decltype(&BootloaderDescription::primary),
                           idf_cpp::Result<BootloaderDescription> (*)() noexcept>);
static_assert(std::same_as<decltype(&HttpsOtaClient::begin),
                           idf_cpp::Result<HttpsOtaClient> (*)(HttpsOtaConfig, DecryptCallback) noexcept>);
static_assert(std::same_as<decltype(&idf_cpp::ota::receive_push_ota),
                           idf_cpp::Result<OtaPushResult> (*)(idf_cpp::http::HttpRequest,
                                                          const PushOtaConfig &) noexcept>);
static_assert(std::same_as<decltype(&idf_cpp::ota::check_image_validity),
                           idf_cpp::Status (*)(PartitionType, const idf_cpp::tls::boot::ImageHeader &,
                                           const AppDescription *) noexcept>);

// Negative compile-time proofs: C pointer / raw integer / unsafe span footguns eliminated
template <typename Arg>
concept CanBeginOtaWith = requires(Arg a) { OtaUpdateSession::begin(a); };
template <typename Arg>
concept CanBeginOtaWithPolicy = requires(const Partition &p, Arg pol) { OtaUpdateSession::begin(p, pol); };
template <typename Arg>
concept CanWriteSpan = requires(OtaUpdateSession &s, Arg data) { s.write(data); };
template <typename Arg>
concept CanSetBootWith = requires(Arg a) { idf_cpp::ota::set_boot_partition(a); };
template <typename Arg>
concept CanReadDescFrom = requires(Arg a) { AppDescription::from_partition(a); };

// Positive concept controls (paired with negative proofs below)
static_assert(CanBeginOtaWith<const Partition &>);
static_assert(CanBeginOtaWithPolicy<ErasePolicy>);
static_assert(CanWriteSpan<std::span<const std::byte>>);
static_assert(CanSetBootWith<const Partition &>);
static_assert(CanReadDescFrom<const Partition &>);

static_assert(!CanBeginOtaWith<std::nullptr_t>,
              "OtaUpdateSession::begin must reject nullptr");
static_assert(!CanBeginOtaWith<const void *>,
              "OtaUpdateSession::begin must reject raw esp_partition_t* pointers");
static_assert(!std::is_convertible_v<std::size_t, ErasePolicy>,
              "ErasePolicy must not be implicitly constructible from raw byte counts");
static_assert(!CanBeginOtaWithPolicy<std::size_t>,
              "OtaUpdateSession::begin must reject raw integer 0U bulk-erase footgun");
static_assert(!CanWriteSpan<std::span<const std::uint8_t>>,
              "OtaUpdateSession::write must require std::span<const std::byte>");
static_assert(!CanWriteSpan<const char *>,
              "OtaUpdateSession::write must reject raw C string pointers");
static_assert(!CanSetBootWith<std::nullptr_t>,
              "set_boot_partition must reject nullptr");
static_assert(!CanReadDescFrom<std::nullptr_t>,
              "AppDescription::from_partition must reject nullptr");

static_assert(!std::is_convertible_v<std::int32_t, OtaErrc>);
static_assert(!std::is_convertible_v<std::uint8_t, AppSpiFlashMode>);
static_assert(!std::is_convertible_v<std::uint8_t, EraseMode>);
static_assert(!std::is_convertible_v<std::uint8_t, OtaBufferCap>);
static_assert(!std::is_convertible_v<std::uint8_t, OtaPerformStatus>);
static_assert(!std::is_convertible_v<std::uint8_t, SecureBootPublicKeyIndex>);

// ---------------------------------------------------------------------------
// Helpers (Non-Destructive Tail Flash, TCP/IP Init & 8 KB Worker Dispatch)
// ---------------------------------------------------------------------------

[[nodiscard]] constexpr std::size_t align_up(std::size_t val, std::size_t align) noexcept {
    return ((val + align - 1U) / align) * align;
}

[[nodiscard]] std::size_t find_unused_tail_offset() noexcept {
    std::size_t max_end = 0U;
    auto it_res = idf_cpp::storage::find();
    if (!it_res.has_value()) {
        return 0U;
    }
    for (const Partition p : *it_res) {
        const std::size_t end =
            static_cast<std::size_t>(p.address()) + static_cast<std::size_t>(p.size());
        if (end > max_end) {
            max_end = end;
        }
    }
    return align_up(max_end, 0x10000U);
}

[[nodiscard]] idf_cpp::Result<ExternalPartition>
register_tail_scratch(std::size_t offset, std::size_t size, idf_cpp::core::zstring_view label) noexcept {
    const ExternalPartitionConfig cfg{
        .offset = offset,
        .size = size,
        .label = label,
        .type = PartitionType::Data,
        .subtype = PartitionSubtype::DataUndefined,
        .flash_chip = nullptr,
    };
    return ExternalPartition::create(cfg);
}

void ensure_tcpip_initialized() noexcept {
    static bool s_netif_initialized = false;
    if (!s_netif_initialized) {
        const esp_err_t err = esp_netif_init();
        TEST_ASSERT_EQUAL_HEX32(ESP_OK, err);
        s_netif_initialized = true;
    }
}

[[nodiscard]] std::uint16_t pick_ephemeral_loopback_port() noexcept {
    const int sock = lwip_socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return 18080U;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = lwip_htons(0U);
    addr.sin_addr.s_addr = lwip_htonl(INADDR_LOOPBACK);

    std::uint16_t port = 18080U;
    if (lwip_bind(sock, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) == 0) {
        socklen_t len = sizeof(addr);
        if (lwip_getsockname(sock, reinterpret_cast<sockaddr *>(&addr), &len) == 0) {
            const std::uint16_t bound = lwip_ntohs(addr.sin_port);
            if (bound != 0U) {
                port = bound;
            }
        }
    }
    (void)lwip_close(sock);
    return port;
}

struct WorkerOutcome {
    bool ok{false};
    const char *fail_msg{"Worker did not complete"};
    esp_err_t detail_err{ESP_OK};
    SemaphoreHandle_t done_sem{nullptr};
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
void run_in_ota_worker(const char *task_name, void (*fn)(Ctx &) noexcept, Ctx &ctx) noexcept {
    SemaphoreHandle_t sem = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(sem);
    ctx.outcome.done_sem = sem;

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
        xTaskCreate(worker_trampoline, task_name, kOtaWorkerStackBytes, &dispatch, 5, nullptr);
    if (created != pdPASS) {
        vSemaphoreDelete(sem);
        TEST_FAIL_MESSAGE("Failed to create 8192 B OTA worker task");
    }

    const BaseType_t taken = xSemaphoreTake(sem, pdMS_TO_TICKS(15000));
    vSemaphoreDelete(sem);
    vTaskDelay(pdMS_TO_TICKS(20));

    TEST_ASSERT_EQUAL_MESSAGE(pdTRUE, taken, "OTA worker task timed out");
    if (!ctx.outcome.ok) {
        idf_cpp::log::error(kTag, "Worker %s failed: %s (err=0x%x)", task_name, ctx.outcome.fail_msg,
                        static_cast<unsigned>(ctx.outcome.detail_err));
    }
    TEST_ASSERT_TRUE_MESSAGE(ctx.outcome.ok, ctx.outcome.fail_msg);
}

struct PushOtaLoopbackCtx {
    WorkerOutcome outcome{};
};

void push_ota_pre_erase_worker(PushOtaLoopbackCtx &ctx) noexcept {
    const auto fail = [&ctx](const char *msg, esp_err_t err = ESP_OK) noexcept {
        ctx.outcome.ok = false;
        ctx.outcome.fail_msg = msg;
        ctx.outcome.detail_err = err;
    };

    // Select a safe non-running target partition without touching live nvs or running app.
    std::optional<ExternalPartition> scratch_guard{};
    Partition target_part{};

    const auto next_ota = BootPartitionInfo::next_update_partition();
    if (next_ota.has_value()) {
        target_part = *next_ota;
    } else {
        const std::size_t tail_off = find_unused_tail_offset();
        if (tail_off == 0U) {
            fail("Failed to compute unused flash tail offset");
            return;
        }
        auto ext_res =
            register_tail_scratch(tail_off, 0x10000U, idf_cpp::core::zstring_view{"ota_push_tst"});
        if (!ext_res.has_value()) {
            fail("Unable to register tail scratch partition", ext_res.error().code());
            return;
        }
        scratch_guard.emplace(std::move(*ext_res));
        target_part = scratch_guard->partition();
    }

    // Snapshot first 256 bytes before push-OTA attempt to verify zero flash erase on rejection.
    std::array<std::byte, 256> pre_snapshot{};
    if (const auto rd_pre = target_part.read(0U, pre_snapshot); !rd_pre.has_value()) {
        fail("Failed to read target partition pre-snapshot", rd_pre.error().code());
        return;
    }

    const std::uint16_t port = pick_ephemeral_loopback_port();
    idf_cpp::http::HttpServerConfig srv_cfg{};
    srv_cfg.server_port = port;
    srv_cfg.ctrl_port = static_cast<std::uint16_t>(idf_cpp::http::kDefaultCtrlPort + 17U);
    srv_cfg.stack_size = 8192U;

    auto srv_res = idf_cpp::http::HttpServer::create(srv_cfg);
    if (!srv_res.has_value()) {
        fail("HttpServer::create failed", srv_res.error().code());
        return;
    }
    idf_cpp::http::HttpServer server = std::move(*srv_res);

    std::atomic<bool> handler_called{false};
    std::atomic<esp_err_t> handler_err{ESP_OK};

    const idf_cpp::http::UriConfig uri_cfg{
        .uri = idf_cpp::core::zstring_view{"/ota"},
        .method = idf_cpp::http::HttpMethod::Post,
    };

    const idf_cpp::Status reg_res = server.register_uri(
        uri_cfg,
        [target_part, &handler_called, &handler_err](idf_cpp::http::HttpRequest req) noexcept
            -> idf_cpp::Status {
            const PushOtaConfig push_cfg{
                .target_partition = target_part,
                .max_image_size = 0U,
                .chunk_buffer_size = 1024U,
                .max_recv_timeouts = 3U,
                .validate_image_header = true,
                .set_boot_partition = false,
            };
            const auto push_res = idf_cpp::ota::receive_push_ota(req, push_cfg);
            if (!push_res.has_value()) {
                handler_err.store(push_res.error().code(), std::memory_order_release);
                handler_called.store(true, std::memory_order_release);
                const idf_cpp::Status err_st = req.send_err(
                    idf_cpp::http::HttpErrorCode::BadRequest,
                    idf_cpp::core::zstring_view{"Invalid OTA image header"});
                if (!err_st.has_value()) {
                    return std::unexpected(err_st.error());
                }
                return {};
            }
            handler_err.store(ESP_OK, std::memory_order_release);
            handler_called.store(true, std::memory_order_release);
            const idf_cpp::Status ok_st = req.send(std::string_view{"OK"});
            if (!ok_st.has_value()) {
                return std::unexpected(ok_st.error());
            }
            return {};
        });

    if (!reg_res.has_value()) {
        const idf_cpp::Status stop_st = server.stop();
        if (!stop_st.has_value()) {
            idf_cpp::log::warn(kTag, "server.stop() failed after register_uri error");
        }
        fail("HttpServer::register_uri failed", reg_res.error().code());
        return;
    }

    // 512-byte invalid firmware payload starting with bad magic byte 0x00 (!= 0xE9).
    std::array<std::byte, 512> bad_payload{};
    bad_payload[0] = std::byte{0x00};
    bad_payload[1] = std::byte{0x01};

    idf_cpp::http::HttpClientConfig cli_cfg{};
    cli_cfg.host = idf_cpp::core::zstring_view{"127.0.0.1"};
    cli_cfg.port = port;
    cli_cfg.path = idf_cpp::core::zstring_view{"/ota"};
    cli_cfg.method = idf_cpp::http::HttpMethod::Post;
    cli_cfg.transport_type = idf_cpp::http::HttpTransportType::OverTcp;

    auto cli_res = idf_cpp::http::HttpClient::create(std::move(cli_cfg));
    if (!cli_res.has_value()) {
        const idf_cpp::Status stop_st = server.stop();
        if (!stop_st.has_value()) {
            idf_cpp::log::warn(kTag, "server.stop() failed after HttpClient::create error");
        }
        fail("HttpClient::create failed", cli_res.error().code());
        return;
    }

    const idf_cpp::Status post_st = cli_res->set_post_field(bad_payload);
    if (!post_st.has_value()) {
        const idf_cpp::Status stop_st = server.stop();
        if (!stop_st.has_value()) {
            idf_cpp::log::warn(kTag, "server.stop() failed after set_post_field error");
        }
        fail("HttpClient::set_post_field failed", post_st.error().code());
        return;
    }

    const idf_cpp::Status perf_st = cli_res->perform();
    const int http_status = cli_res->status_code();
    cli_res->reset();

    const idf_cpp::Status stop_st = server.stop();

    if (!perf_st.has_value()) {
        fail("HttpClient::perform failed", perf_st.error().code());
        return;
    }
    if (!stop_st.has_value()) {
        fail("HttpServer::stop failed", stop_st.error().code());
        return;
    }
    if (!handler_called.load(std::memory_order_acquire)) {
        fail("Push-OTA URI handler was not invoked");
        return;
    }
    if (handler_err.load(std::memory_order_acquire) != idf_cpp::ota::errc::validate_failed.code()) {
        fail("Expected errc::validate_failed on 0x00 magic byte",
             handler_err.load(std::memory_order_acquire));
        return;
    }
    if (http_status != 400) {
        fail("Expected HTTP 400 response status", static_cast<esp_err_t>(http_status));
        return;
    }

    std::array<std::byte, 256> post_snapshot{};
    if (const auto rd_post = target_part.read(0U, post_snapshot); !rd_post.has_value()) {
        fail("Failed to read target partition post-snapshot", rd_post.error().code());
        return;
    }
    if (std::memcmp(pre_snapshot.data(), post_snapshot.data(), pre_snapshot.size()) != 0) {
        fail("Target partition flash was modified despite pre-erase rejection");
        return;
    }

    ctx.outcome.ok = true;
}

} // namespace

// ===========================================================================
// TC-001: OtaUpdateSession::begin() argument & running-partition validation
// ===========================================================================
TEST_CASE("OtaUpdateSession::begin validates running and invalid partitions [TC-001]",
          "[ota][S0][QEMU][TC-001]") {
    // Default-constructed session is invalid
    OtaUpdateSession empty{};
    TEST_ASSERT_FALSE(empty.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty));
    TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(empty.bytes_written()));
    TEST_ASSERT_FALSE(empty.staging_partition().is_valid());
    TEST_ASSERT_FALSE(empty.final_partition().is_valid());

    const auto running_res = BootPartitionInfo::running_partition();
    TEST_ASSERT_TRUE(running_res.has_value());
    TEST_ASSERT_TRUE(running_res->is_valid());

    // Reject starting OTA on currently running partition (both FullPartition and Sequential)
    auto running_full =
        OtaUpdateSession::begin(*running_res, ErasePolicy::full_partition());
    TEST_ASSERT_FALSE(running_full.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::ota::errc::partition_conflict.code(), running_full.error().code());

    auto running_seq = OtaUpdateSession::begin(*running_res, ErasePolicy::sequential());
    TEST_ASSERT_FALSE(running_seq.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::ota::errc::partition_conflict.code(), running_seq.error().code());

    // Reject default/invalid Partition{} -> Error::invalid_arg()
    auto invalid_part = OtaUpdateSession::begin(Partition{}, ErasePolicy::full_partition());
    TEST_ASSERT_FALSE(invalid_part.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), invalid_part.error().code());

    auto invalid_resume = OtaUpdateSession::resume(Partition{}, 0U, ErasePolicy::sequential());
    TEST_ASSERT_FALSE(invalid_resume.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), invalid_resume.error().code());

    // Mirror test_ota_ops.c:40-45: modified-address copy of running -> Error::not_found()
    esp_partition_t fake_raw = *static_cast<const esp_partition_t *>(running_res->native_handle());
    fake_raw.address -= 1U;
    const Partition fake_part = Partition::from_native_handle(&fake_raw);
    auto not_found_begin = OtaUpdateSession::begin(fake_part, ErasePolicy::full_partition());
    TEST_ASSERT_FALSE(not_found_begin.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), not_found_begin.error().code());

    auto not_found_resume = OtaUpdateSession::resume(fake_part, 0U, ErasePolicy::sequential());
    TEST_ASSERT_FALSE(not_found_resume.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), not_found_resume.error().code());
}

// ===========================================================================
// TC-002: BootPartitionInfo::next_update_partition() single-factory & dual-OTA
// ===========================================================================
TEST_CASE("BootPartitionInfo::next_update_partition single-factory and dual-OTA logic [TC-002]",
          "[ota][S0][QEMU][TC-002]") {
    const auto running = BootPartitionInfo::running_partition();
    TEST_ASSERT_TRUE(running.has_value());

    const std::uint8_t ota_count = BootPartitionInfo::app_partition_count();
    const auto factory =
        idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::AppFactory);
    const auto ota_0 = idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::AppOta0);
    const auto ota_1 = idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::AppOta1);
    const auto ota_2 = idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::AppOta2);

    // Invalid start_from Partition{} must fail cleanly with Error::not_found() (no C assert)
    const auto invalid_next = BootPartitionInfo::next_update_partition(Partition{});
    TEST_ASSERT_FALSE(invalid_next.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), invalid_next.error().code());

    if (ota_count == 0U) {
        // Single-factory partition table (default QEMU build/)
        TEST_ASSERT_FALSE(ota_0.has_value());
        TEST_ASSERT_FALSE(ota_1.has_value());

        const auto next_default = BootPartitionInfo::next_update_partition();
        TEST_ASSERT_FALSE(next_default.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), next_default.error().code());

        const auto next_from_run = BootPartitionInfo::next_update_partition(*running);
        TEST_ASSERT_FALSE(next_from_run.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), next_from_run.error().code());
    } else if (ota_count >= 2U && ota_0.has_value() && ota_1.has_value()) {
        // Always assert default-argument BootPartitionInfo::next_update_partition() (std::nullopt)
        const auto from_null = BootPartitionInfo::next_update_partition();
        TEST_ASSERT_TRUE(from_null.has_value());
        if (*running == *ota_0) {
            TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionSubtype::AppOta1),
                                    static_cast<uint8_t>(from_null->subtype()));
            TEST_ASSERT_TRUE(*from_null == *ota_1);
        } else if (*running == *ota_1 && !ota_2.has_value()) {
            TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionSubtype::AppOta0),
                                    static_cast<uint8_t>(from_null->subtype()));
            TEST_ASSERT_TRUE(*from_null == *ota_0);
        } else if (factory.has_value() && *running == *factory) {
            TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionSubtype::AppOta0),
                                    static_cast<uint8_t>(from_null->subtype()));
            TEST_ASSERT_TRUE(*from_null == *ota_0);

            const auto from_factory = BootPartitionInfo::next_update_partition(*factory);
            TEST_ASSERT_TRUE(from_factory.has_value());
            TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionSubtype::AppOta0),
                                    static_cast<uint8_t>(from_factory->subtype()));
            TEST_ASSERT_TRUE(*from_factory == *ota_0);
        }

        const auto from_ota0 = BootPartitionInfo::next_update_partition(*ota_0);
        TEST_ASSERT_TRUE(from_ota0.has_value());
        TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionSubtype::AppOta1),
                                static_cast<uint8_t>(from_ota0->subtype()));
        TEST_ASSERT_TRUE(*from_ota0 == *ota_1);

        if (!ota_2.has_value()) {
            const auto from_ota1 = BootPartitionInfo::next_update_partition(*ota_1);
            TEST_ASSERT_TRUE(from_ota1.has_value());
            TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionSubtype::AppOta0),
                                    static_cast<uint8_t>(from_ota1->subtype()));
            TEST_ASSERT_TRUE(*from_ota1 == *ota_0);
        }
    } else if (ota_0.has_value() && factory.has_value() && *running == *factory) {
        const auto from_null = BootPartitionInfo::next_update_partition();
        TEST_ASSERT_TRUE(from_null.has_value());
        TEST_ASSERT_TRUE(*from_null == *ota_0);
    }
}

// ===========================================================================
// TC-003: AppDescription, BootloaderDescription & non-app rejection
// ===========================================================================
TEST_CASE("AppDescription and BootloaderDescription retrieval and non-app rejection [TC-003]",
          "[ota][S0][QEMU][TC-003]") {
    const auto running = BootPartitionInfo::running_partition();
    TEST_ASSERT_TRUE(running.has_value());

    const AppDescription run_desc = idf_cpp::ota::running_app_description();
    TEST_ASSERT_TRUE(run_desc.has_valid_magic());
    TEST_ASSERT_EQUAL_UINT32(AppDescription::kMagicWord, run_desc.magic_word());
    TEST_ASSERT_FALSE(run_desc.project_name().empty());
    TEST_ASSERT_FALSE(run_desc.version().empty());
    TEST_ASSERT_FALSE(run_desc.idf_version().empty());
    TEST_ASSERT_TRUE(run_desc.mmu_page_size_bytes() > 0U);

    const auto part_desc_res = AppDescription::from_partition(*running);
    TEST_ASSERT_TRUE(part_desc_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(run_desc.magic_word(), part_desc_res->magic_word());
    TEST_ASSERT_EQUAL_UINT32(run_desc.secure_version(), part_desc_res->secure_version());
    TEST_ASSERT_TRUE(run_desc.project_name() == part_desc_res->project_name());
    TEST_ASSERT_TRUE(run_desc.version() == part_desc_res->version());
    TEST_ASSERT_TRUE(run_desc.idf_version() == part_desc_res->idf_version());
    TEST_ASSERT_TRUE(run_desc.date() == part_desc_res->date());
    TEST_ASSERT_TRUE(run_desc.time() == part_desc_res->time());
    TEST_ASSERT_EQUAL_UINT8(run_desc.spi_flash_mode_raw(),
                            part_desc_res->spi_flash_mode_raw());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(run_desc.spi_flash_mode()),
                            static_cast<uint8_t>(part_desc_res->spi_flash_mode()));
    TEST_ASSERT_EQUAL_MEMORY(run_desc.app_elf_sha256().data(),
                             part_desc_res->app_elf_sha256().data(),
                             AppDescription::kSha256Bytes);

    // ELF SHA-256 string formatting parity
    std::array<char, idf_cpp::ota::caps::kElfShaStrBufBytes> sha_buf{};
    const std::size_t sha_written = idf_cpp::ota::running_app_elf_sha256(sha_buf);
    TEST_ASSERT_TRUE(sha_written >= 2U);
    TEST_ASSERT_EQUAL_UINT8(0U, static_cast<uint8_t>(sha_buf[sha_written - 1U]));

    const idf_cpp::core::zstring_view sha_zstr = idf_cpp::ota::running_app_elf_sha256_str();
    TEST_ASSERT_FALSE(sha_zstr.empty());
    TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(sha_written - 1U),
                             static_cast<uint32_t>(sha_zstr.size()));
    TEST_ASSERT_EQUAL_MEMORY(sha_buf.data(), sha_zstr.data(), sha_zstr.size());

    std::array<char, 65> full_hex{};
    const std::string_view formatted_full = run_desc.format_elf_sha256(full_hex);
    TEST_ASSERT_EQUAL_UINT32(64U, static_cast<uint32_t>(formatted_full.size()));
    TEST_ASSERT_TRUE(formatted_full.starts_with(sha_zstr.view()));

    std::array<char, 1> tiny_buf{};
    TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(idf_cpp::ota::running_app_elf_sha256(tiny_buf)));
    TEST_ASSERT_TRUE(run_desc.format_elf_sha256(std::span<char>{}).empty());

    // BootloaderDescription::primary() and negative checks
    const auto bl_res = BootloaderDescription::primary();
    TEST_ASSERT_TRUE(bl_res.has_value());
    TEST_ASSERT_TRUE(bl_res->has_valid_magic());
    TEST_ASSERT_EQUAL_UINT8(BootloaderDescription::kMagicByte, bl_res->magic_byte());
    TEST_ASSERT_FALSE(bl_res->idf_version().empty());

    const auto bl_invalid_part = BootloaderDescription::from_partition(Partition{});
    TEST_ASSERT_FALSE(bl_invalid_part.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), bl_invalid_part.error().code());

    // Non-app data partition must fail AppDescription::from_partition() with Error::not_supported()
    auto data_part = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataOta);
    if (!data_part.has_value()) {
        data_part = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataNvs);
    }
    TEST_ASSERT_TRUE(data_part.has_value());

    const auto non_app_desc = AppDescription::from_partition(*data_part);
    TEST_ASSERT_FALSE(non_app_desc.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_supported().code(), non_app_desc.error().code());

    // Corrupt/zero bytes rejected by from_bytes()
    const std::array<std::byte, AppDescription::kBinarySizeBytes> zero_bytes{};
    const auto bad_app_bytes = AppDescription::from_bytes(zero_bytes);
    TEST_ASSERT_FALSE(bad_app_bytes.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), bad_app_bytes.error().code());

    const auto bad_bl_bytes = BootloaderDescription::from_bytes(zero_bytes);
    TEST_ASSERT_FALSE(bad_bl_bytes.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), bad_bl_bytes.error().code());
}

// ===========================================================================
// TC-004: running_partition() address parity with partition table & boot_partition
// ===========================================================================
TEST_CASE("running_partition matches partition table lookup, verify(), and boot_partition [TC-004]",
          "[ota][S0][QEMU][spi_flash][TC-004]") {
    const auto running = BootPartitionInfo::running_partition();
    const auto boot = BootPartitionInfo::boot_partition();
    TEST_ASSERT_TRUE(running.has_value());
    TEST_ASSERT_TRUE(boot.has_value());

    const auto verified = running->verify();
    TEST_ASSERT_TRUE(verified.has_value());
    TEST_ASSERT_TRUE(*verified == *running);
    TEST_ASSERT_EQUAL_HEX32(boot->address(), running->address());

    const auto matching_subtype = idf_cpp::storage::find_first(PartitionType::App, running->subtype());
    TEST_ASSERT_TRUE(matching_subtype.has_value());
    TEST_ASSERT_EQUAL_HEX32(matching_subtype->address(), running->address());

    const auto factory = idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::Any,
                                                  idf_cpp::core::zstring_view{"factory"});
    if (factory.has_value() && running->subtype() == PartitionSubtype::AppFactory) {
        TEST_ASSERT_EQUAL_HEX32(factory->address(), running->address());
    }
}

// ===========================================================================
// TC-005: Non-app OTA sequential write & abort into unused tail ExternalPartition
// ===========================================================================
TEST_CASE("OtaUpdateSession sequential write and abort on non-app ExternalPartition [TC-005]",
          "[ota][S0][QEMU][nvs_ota][TC-005]") {
    const std::size_t tail_off = find_unused_tail_offset();
    TEST_ASSERT_TRUE(tail_off > 0U);

    constexpr std::size_t kScratchSize = 0x10000U;
    auto ext_res =
        register_tail_scratch(tail_off, kScratchSize, idf_cpp::core::zstring_view{"ota_tc005"});
    if (!ext_res.has_value()) {
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), ext_res.error().code());
        idf_cpp::log::info(kTag, "TC-005: No unused tail flash available; non-destructive guard ok");
        return;
    }

    const Partition scratch = ext_res->partition();
    TEST_ASSERT_TRUE(scratch.is_valid());

    // Deterministic multi-sector pattern (> 4096 B) to exercise sequential sector erases.
    // Heap-allocate to keep main task stack usage well below 8 KiB.
    constexpr std::size_t kPatternBytes = 4352U;
    std::unique_ptr<std::byte[]> pattern_buf(new (std::nothrow) std::byte[kPatternBytes]);
    TEST_ASSERT_NOT_NULL(pattern_buf.get());
    const std::span<std::byte> pattern{pattern_buf.get(), kPatternBytes};
    for (std::size_t i = 0U; i < pattern.size(); ++i) {
        pattern[i] = static_cast<std::byte>((i * 37U + 0x5AU) & 0xFFU);
    }

    {
        auto ses_res = OtaUpdateSession::begin(scratch, ErasePolicy::sequential());
        TEST_ASSERT_TRUE(ses_res.has_value());
        TEST_ASSERT_TRUE(ses_res->is_valid());
        TEST_ASSERT_TRUE(static_cast<bool>(*ses_res));
        TEST_ASSERT_TRUE(ses_res->is_sequential_erase());
        TEST_ASSERT_TRUE(ses_res->staging_partition() == scratch);
        TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(ses_res->bytes_written()));

        // Empty span write is a safe no-op
        TEST_ASSERT_TRUE(ses_res->write(std::span<const std::byte>{}).has_value());
        TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(ses_res->bytes_written()));

        // Two sequential writes across sector boundary
        const std::span<const std::byte> first_half{pattern.data(), 2048U};
        const std::span<const std::byte> second_half{pattern.data() + 2048U, pattern.size() - 2048U};
        TEST_ASSERT_TRUE(ses_res->write(first_half).has_value());
        TEST_ASSERT_EQUAL_UINT32(2048U, static_cast<uint32_t>(ses_res->bytes_written()));

        TEST_ASSERT_TRUE(ses_res->write(second_half).has_value());
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(pattern.size()),
                                 static_cast<uint32_t>(ses_res->bytes_written()));

        TEST_ASSERT_TRUE(ses_res->end().has_value());
        TEST_ASSERT_FALSE(ses_res->is_valid());
    }

    std::unique_ptr<std::byte[]> readback_buf(new (std::nothrow) std::byte[kPatternBytes]);
    TEST_ASSERT_NOT_NULL(readback_buf.get());
    const std::span<std::byte> readback{readback_buf.get(), kPatternBytes};
    TEST_ASSERT_TRUE(scratch.read(0U, readback).has_value());
    TEST_ASSERT_EQUAL_MEMORY(pattern.data(), readback.data(), pattern.size());

    // Abort path also leaves session invalid cleanly
    {
        auto ses_abort = OtaUpdateSession::begin(scratch, ErasePolicy::sequential());
        TEST_ASSERT_TRUE(ses_abort.has_value());
        const std::span<const std::byte> chunk{pattern.data(), 256U};
        TEST_ASSERT_TRUE(ses_abort->write(chunk).has_value());
        TEST_ASSERT_TRUE(ses_abort->abort().has_value());
        TEST_ASSERT_FALSE(ses_abort->is_valid());
    }

    // Exact-size ErasePolicy + write_with_offset() + post-write set_final_partition rejection
    {
        const auto exact_pol = ErasePolicy::exact(4096U);
        TEST_ASSERT_TRUE(exact_pol.has_value());
        auto ses_off = OtaUpdateSession::begin(scratch, *exact_pol);
        TEST_ASSERT_TRUE(ses_off.has_value());
        const std::span<const std::byte> block_a{pattern.data(), 256U};
        const std::span<const std::byte> block_b{pattern.data() + 256U, 256U};
        TEST_ASSERT_TRUE(ses_off->write_with_offset(block_b, 256U).has_value());
        TEST_ASSERT_TRUE(ses_off->write_with_offset(block_a, 0U).has_value());
        // Post-write set_final_partition must reject with Error::invalid_state()
        const idf_cpp::Status late_final = ses_off->set_final_partition(scratch, false);
        TEST_ASSERT_FALSE(late_final.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), late_final.error().code());
        TEST_ASSERT_TRUE(ses_off->end().has_value());

        std::array<std::byte, 512> off_rb{};
        TEST_ASSERT_TRUE(scratch.read(0U, off_rb).has_value());
        TEST_ASSERT_EQUAL_MEMORY(pattern.data(), off_rb.data(), off_rb.size());
    }

    // Resume path (write first 256B, abort, resume at offset 256B, verify 512B)
    {
        const auto exact_pol = ErasePolicy::exact(4096U);
        TEST_ASSERT_TRUE(exact_pol.has_value());
        auto ses_r1 = OtaUpdateSession::begin(scratch, *exact_pol);
        TEST_ASSERT_TRUE(ses_r1.has_value());
        TEST_ASSERT_TRUE(ses_r1->write(std::span<const std::byte>{pattern.data(), 256U}).has_value());
        TEST_ASSERT_TRUE(ses_r1->abort().has_value());

        auto ses_r2 = OtaUpdateSession::resume(scratch, 256U, ErasePolicy::sequential());
        TEST_ASSERT_TRUE(ses_r2.has_value());
        TEST_ASSERT_EQUAL_UINT32(256U, static_cast<uint32_t>(ses_r2->bytes_written()));
        TEST_ASSERT_TRUE(
            ses_r2->write(std::span<const std::byte>{pattern.data() + 256U, 256U}).has_value());
        TEST_ASSERT_EQUAL_UINT32(512U, static_cast<uint32_t>(ses_r2->bytes_written()));
        TEST_ASSERT_TRUE(ses_r2->end().has_value());

        std::array<std::byte, 512> res_rb{};
        TEST_ASSERT_TRUE(scratch.read(0U, res_rb).has_value());
        TEST_ASSERT_EQUAL_MEMORY(pattern.data(), res_rb.data(), res_rb.size());
    }
}

// ===========================================================================
// TC-006: Staged OTA via set_final_partition(..., true) & end() copy-back
// ===========================================================================
TEST_CASE("OtaUpdateSession staged update with set_final_partition and copy-back [TC-006]",
          "[ota][S0][QEMU][nvs_ota][TC-006]") {
    const std::size_t tail_off = find_unused_tail_offset();
    TEST_ASSERT_TRUE(tail_off > 0U);

    constexpr std::size_t kPartSize = 0x10000U;
    const auto next_ota = BootPartitionInfo::next_update_partition();

    std::optional<ExternalPartition> stg_ext{};
    std::optional<ExternalPartition> dst_ext{};
    Partition staging{};
    Partition final_dst{};

    if (next_ota.has_value()) {
        staging = *next_ota;
        auto dst_res =
            register_tail_scratch(tail_off, kPartSize, idf_cpp::core::zstring_view{"ota_tc006_d"});
        if (!dst_res.has_value()) {
            TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), dst_res.error().code());
            idf_cpp::log::info(kTag, "TC-006: Tail flash unavailable; guarded cleanly");
            return;
        }
        dst_ext.emplace(std::move(*dst_res));
        final_dst = dst_ext->partition();
    } else {
        auto stg_res =
            register_tail_scratch(tail_off, kPartSize, idf_cpp::core::zstring_view{"ota_tc006_s"});
        auto dst_res = register_tail_scratch(tail_off + kPartSize, kPartSize,
                                             idf_cpp::core::zstring_view{"ota_tc006_d"});
        if (!stg_res.has_value() || !dst_res.has_value()) {
            idf_cpp::log::info(kTag, "TC-006: Insufficient tail flash for dual scratch partitions");
            return;
        }
        stg_ext.emplace(std::move(*stg_res));
        dst_ext.emplace(std::move(*dst_res));
        staging = stg_ext->partition();
        final_dst = dst_ext->partition();
    }

    // Pre-erase final destination to ensure copy-back populates fresh bytes
    TEST_ASSERT_TRUE(final_dst.erase_range(0U, final_dst.erase_size()).has_value());

    std::array<std::byte, 512> payload{};
    for (std::size_t i = 0U; i < payload.size(); ++i) {
        payload[i] = static_cast<std::byte>((i ^ 0xA5U) & 0xFFU);
    }

    auto ses_res = OtaUpdateSession::begin(staging, ErasePolicy::sequential());
    TEST_ASSERT_TRUE(ses_res.has_value());

    // Invalid final partition must fail cleanly
    const auto bad_final = ses_res->set_final_partition(Partition{}, true);
    TEST_ASSERT_FALSE(bad_final.has_value());

    TEST_ASSERT_TRUE(ses_res->set_final_partition(final_dst, true).has_value());
    TEST_ASSERT_TRUE(ses_res->final_partition() == final_dst);
    TEST_ASSERT_TRUE(ses_res->write(payload).has_value());
    TEST_ASSERT_TRUE(ses_res->end().has_value());
    TEST_ASSERT_FALSE(ses_res->is_valid());

    std::array<std::byte, 512> copied{};
    TEST_ASSERT_TRUE(final_dst.read(0U, copied).has_value());
    TEST_ASSERT_EQUAL_MEMORY(payload.data(), copied.data(), payload.size());
}

// ===========================================================================
// TC-007: Partition SHA-256 & check_image_validity()
// ===========================================================================
TEST_CASE("Partition sha256(), check_image_validity(), and corrupt image detection [TC-007]",
          "[ota][S0][QEMU][partitions][TC-007]") {
    const auto running = BootPartitionInfo::running_partition();
    TEST_ASSERT_TRUE(running.has_value());

    const auto running_sha = running->sha256();
    TEST_ASSERT_TRUE(running_sha.has_value());

    bool any_nonzero = false;
    for (const uint8_t b : *running_sha) {
        if (b != 0U) {
            any_nonzero = true;
            break;
        }
    }
    TEST_ASSERT_TRUE(any_nonzero);

    // Retrieve ImageHeader via idf_cpp::tls::boot::get_image_metadata and check_image_validity
    const idf_cpp::tls::boot::PartitionRange range{
        .offset = running->address(),
        .size = running->size(),
    };
    const auto meta_res = idf_cpp::tls::boot::get_image_metadata(range);
    TEST_ASSERT_TRUE(meta_res.has_value());

    const AppDescription app_desc = idf_cpp::ota::running_app_description();
    TEST_ASSERT_TRUE(
        idf_cpp::ota::check_image_validity(PartitionType::App, meta_res->image, &app_desc)
            .has_value());
    TEST_ASSERT_TRUE(
        idf_cpp::ota::check_image_validity(PartitionType::App, meta_res->image, nullptr).has_value());

    // Reject non-App/Bootloader PartitionType -> Error::invalid_arg()
    const auto bad_type =
        idf_cpp::ota::check_image_validity(PartitionType::Data, meta_res->image, nullptr);
    TEST_ASSERT_FALSE(bad_type.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), bad_type.error().code());

    // Reject invalid chip_id in ImageHeader
    idf_cpp::tls::boot::ImageHeader bad_hdr = meta_res->image;
    bad_hdr.chip_id = idf_cpp::tls::boot::ChipId::Invalid;
    TEST_ASSERT_FALSE(
        idf_cpp::ota::check_image_validity(PartitionType::App, bad_hdr, &app_desc).has_value());

    // If a passive OTA slot exists (dual-OTA layout), mirror full C test corruption check
    const auto next_ota = BootPartitionInfo::next_update_partition();
    if (next_ota.has_value() && *next_ota != *running && next_ota->size() >= running->size()) {
        TEST_ASSERT_TRUE(next_ota->copy_from(*running).has_value());
        const auto other_sha = next_ota->sha256();
        TEST_ASSERT_TRUE(other_sha.has_value());
        TEST_ASSERT_EQUAL_MEMORY(running_sha->data(), other_sha->data(),
                                 idf_cpp::storage::kSha256Size);

        // Regression (OTA-AUD-001): identical SHA-256 content in passive OTA slot must NOT
        // falsely trigger errc::partition_conflict (physical slot/range differs from running).
        {
            auto same_sha_ses = OtaUpdateSession::begin(*next_ota, ErasePolicy::sequential());
            TEST_ASSERT_TRUE(same_sha_ses.has_value());
            TEST_ASSERT_TRUE(same_sha_ses->abort().has_value());
        }

        // Corrupt 4 bytes at offset 0x50 (bit-clear 1->0) and verify ESP_ERR_IMAGE_INVALID
        const std::array<std::byte, 4> zeros{};
        TEST_ASSERT_TRUE(next_ota->write_raw(0x50U, zeros).has_value());

        const auto corrupted_sha = next_ota->sha256();
        TEST_ASSERT_FALSE(corrupted_sha.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::tls::errc::kImageInvalid, corrupted_sha.error().code());
    }
}

// ===========================================================================
// CPP-01: BootPartitionInfo queries & app_partition_count consistency
// ===========================================================================
TEST_CASE("BootPartitionInfo partition state, rollback, and count queries [CPP-01]",
          "[ota][S0][QEMU][CPP-01]") {
    const auto running = BootPartitionInfo::running_partition();
    const auto boot = BootPartitionInfo::boot_partition();
    TEST_ASSERT_TRUE(running.has_value());
    TEST_ASSERT_TRUE(boot.has_value());
    TEST_ASSERT_TRUE(*running == *boot);

    const std::optional<Partition> last_inv = BootPartitionInfo::last_invalid_partition();
    if (last_inv.has_value()) {
        TEST_ASSERT_TRUE(last_inv->is_valid());
    }

    // Count AppOta0..AppOta15 manually and match BootPartitionInfo::app_partition_count()
    std::uint8_t manual_ota_count = 0U;
    auto app_it = idf_cpp::storage::find(PartitionType::App, PartitionSubtype::Any);
    TEST_ASSERT_TRUE(app_it.has_value());
    for (const Partition p : *app_it) {
        const auto sub = static_cast<std::uint8_t>(p.subtype());
        if (sub >= static_cast<std::uint8_t>(PartitionSubtype::AppOtaMin) &&
            sub < static_cast<std::uint8_t>(PartitionSubtype::AppOtaMax)) {
            ++manual_ota_count;
        }
    }
    TEST_ASSERT_EQUAL_UINT8(manual_ota_count, BootPartitionInfo::app_partition_count());

    // partition_state() on invalid Partition{} fails
    TEST_ASSERT_FALSE(BootPartitionInfo::partition_state(Partition{}).has_value());

    // partition_state() on factory or DataNvs returns Error::not_supported()
    if (running->subtype() == PartitionSubtype::AppFactory) {
        const auto fac_st = BootPartitionInfo::partition_state(*running);
        TEST_ASSERT_FALSE(fac_st.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_supported().code(), fac_st.error().code());
    }
    const auto nvs = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataNvs);
    TEST_ASSERT_TRUE(nvs.has_value());
    const auto nvs_st = BootPartitionInfo::partition_state(*nvs);
    TEST_ASSERT_FALSE(nvs_st.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_supported().code(), nvs_st.error().code());

    // is_rollback_possible() runs safely without crashing
    const bool rollback_ok = BootPartitionInfo::is_rollback_possible();
    if (manual_ota_count == 0U) {
        TEST_ASSERT_FALSE(rollback_ok);
    }
}

// ===========================================================================
// CPP-02: OtaUpdateSession error/state guards & move semantics
// ===========================================================================
TEST_CASE("OtaUpdateSession ErasePolicy, write_with_offset, end, and double abort guards [CPP-02]",
          "[ota][S0][QEMU][CPP-02]") {
    // Runtime ErasePolicy::exact() boundary rejections
    const auto e0 = ErasePolicy::exact(0U);
    TEST_ASSERT_FALSE(e0.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), e0.error().code());

    const auto e_seq = ErasePolicy::exact(ErasePolicy::kSequentialSentinel);
    TEST_ASSERT_FALSE(e_seq.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), e_seq.error().code());

    const auto e_full = ErasePolicy::exact(ErasePolicy::kFullPartitionSentinel);
    TEST_ASSERT_FALSE(e_full.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), e_full.error().code());

    // Empty session state guards
    OtaUpdateSession empty{};
    const std::array<std::byte, 16> buf{};
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.write(buf).error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(),
                            empty.write_with_offset(buf, 0U).error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(),
                            empty.set_final_partition(Partition{}, false).error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.end().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.abort().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.abort().error().code());

    // Acquire a safe non-running scratch partition for active session guard tests
    std::optional<ExternalPartition> scratch_guard{};
    Partition target{};
    if (const auto next_ota = BootPartitionInfo::next_update_partition(); next_ota.has_value()) {
        target = *next_ota;
    } else {
        const std::size_t tail_off = find_unused_tail_offset();
        if (tail_off != 0U) {
            auto ext_res =
                register_tail_scratch(tail_off, 0x10000U, idf_cpp::core::zstring_view{"ota_cpp02"});
            if (ext_res.has_value()) {
                scratch_guard.emplace(std::move(*ext_res));
                target = scratch_guard->partition();
            }
        }
    }

    if (target.is_valid()) {
        // ErasePolicy::exact(size > part.size()) -> Error::invalid_size() before erasing flash
        const auto oversized_policy = ErasePolicy::exact(static_cast<std::size_t>(target.size()) + 4096U);
        TEST_ASSERT_TRUE(oversized_policy.has_value());
        auto oversized_ses = OtaUpdateSession::begin(target, *oversized_policy);
        TEST_ASSERT_FALSE(oversized_ses.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), oversized_ses.error().code());

        // write_with_offset() on sequential session -> Error::invalid_state()
        auto seq_ses = OtaUpdateSession::begin(target, ErasePolicy::sequential());
        TEST_ASSERT_TRUE(seq_ses.has_value());
        const auto mixed_write = seq_ses->write_with_offset(buf, 0U);
        TEST_ASSERT_FALSE(mixed_write.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), mixed_write.error().code());

        // Move transfer + double abort() safety
        OtaUpdateSession moved = std::move(*seq_ses);
        TEST_ASSERT_FALSE(seq_ses->is_valid());
        TEST_ASSERT_TRUE(moved.is_valid());
        TEST_ASSERT_TRUE(moved.abort().has_value());
        TEST_ASSERT_FALSE(moved.is_valid());

        const idf_cpp::Status second_abort = moved.abort();
        TEST_ASSERT_FALSE(second_abort.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), second_abort.error().code());
    }
}

// ===========================================================================
// CPP-03: HttpsOtaClient::begin() config & invalid-state validation
// ===========================================================================
TEST_CASE("HttpsOtaClient::begin() configuration and invalid-state guards [CPP-03]",
          "[ota][S0][QEMU][CPP-03]") {
    // Default-constructed HttpsOtaClient guards
    HttpsOtaClient empty{};
    TEST_ASSERT_FALSE(empty.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty));
    TEST_ASSERT_FALSE(empty.is_complete_data_received());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(),
                            empty.image_len_read().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.image_size().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.status_code().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(),
                            empty.get_img_desc().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(),
                            empty.get_bootloader_img_desc().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.perform().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.finish().error().code());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), empty.abort().error().code());

    // 1. is_async == true -> Error::invalid_arg()
    {
        HttpsOtaConfig cfg{};
        cfg.http.url = idf_cpp::core::zstring_view{"https://127.0.0.1/firmware.bin"};
        cfg.http.is_async = true;
        cfg.http.use_global_ca_store = true;
        auto res = HttpsOtaClient::begin(std::move(cfg));
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), res.error().code());
    }

    // 2. Missing URL and host -> Error::invalid_arg()
    {
        HttpsOtaConfig cfg{};
        cfg.http.use_global_ca_store = true;
        auto res = HttpsOtaClient::begin(std::move(cfg));
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), res.error().code());
    }

    // 3. !kOtaAllowHttp plain HTTP / missing CA & cert bundle -> Error::invalid_arg()
    if constexpr (!idf_cpp::ota::caps::kOtaAllowHttp) {
        HttpsOtaConfig plain_cfg{};
        plain_cfg.http.url = idf_cpp::core::zstring_view{"http://127.0.0.1/firmware.bin"};
        auto plain_res = HttpsOtaClient::begin(std::move(plain_cfg));
        TEST_ASSERT_FALSE(plain_res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), plain_res.error().code());

        HttpsOtaConfig no_ca_cfg{};
        no_ca_cfg.http.url = idf_cpp::core::zstring_view{"https://127.0.0.1/firmware.bin"};
        auto no_ca_res = HttpsOtaClient::begin(std::move(no_ca_cfg));
        TEST_ASSERT_FALSE(no_ca_res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), no_ca_res.error().code());
    }

    // 4. !kHttpsOtaDecryptCbEnabled with non-empty decrypt_cb -> Error::not_supported()
    if constexpr (!idf_cpp::ota::caps::kHttpsOtaDecryptCbEnabled) {
        HttpsOtaConfig dec_cfg{};
        dec_cfg.http.url = idf_cpp::core::zstring_view{"https://127.0.0.1/firmware.bin"};
        dec_cfg.http.use_global_ca_store = true;
        DecryptCallback dec_cb =
            [](std::span<const std::byte>,
               std::span<std::byte>) noexcept -> idf_cpp::Result<std::size_t> { return 0U; };
        auto dec_res = HttpsOtaClient::begin(std::move(dec_cfg), std::move(dec_cb));
        TEST_ASSERT_FALSE(dec_res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_supported().code(), dec_res.error().code());
    }

    // 5. upgrade() propagates pre-flight config errors cleanly
    {
        HttpsOtaConfig upg_cfg{};
        upg_cfg.http.is_async = true;
        const idf_cpp::Status upg_st = HttpsOtaClient::upgrade(std::move(upg_cfg));
        TEST_ASSERT_FALSE(upg_st.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), upg_st.error().code());
    }
}

// ===========================================================================
// CPP-04: receive_push_ota() pre-flight guards
// ===========================================================================
TEST_CASE("receive_push_ota() pre-flight invalid request, buffer size, and running target [CPP-04]",
          "[ota][S0][QEMU][CPP-04]") {
    // 1. Invalid HttpRequest{} -> Error::invalid_arg()
    {
        const auto res = idf_cpp::ota::receive_push_ota(idf_cpp::http::HttpRequest{}, PushOtaConfig{});
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), res.error().code());
    }

    // Construct a syntactically valid non-null HttpRequest shell for pre-flight checks
    // (rejected before any httpd_req_recv() socket I/O).
    httpd_req_t dummy_raw_req{};
    dummy_raw_req.method = HTTP_POST;
    dummy_raw_req.content_len = 512U;
    const idf_cpp::http::HttpRequest dummy_req{dummy_raw_req};
    TEST_ASSERT_TRUE(dummy_req.is_valid());

    const auto running = BootPartitionInfo::running_partition();
    TEST_ASSERT_TRUE(running.has_value());

    // 2. chunk_buffer_size < 1024 -> Error::invalid_arg()
    {
        const PushOtaConfig cfg{
            .target_partition = *running,
            .chunk_buffer_size = 512U,
        };
        const auto res = idf_cpp::ota::receive_push_ota(dummy_req, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), res.error().code());
    }

    // 3. chunk_buffer_size > 4096 -> Error::invalid_arg()
    {
        const PushOtaConfig cfg{
            .target_partition = *running,
            .chunk_buffer_size = 8192U,
        };
        const auto res = idf_cpp::ota::receive_push_ota(dummy_req, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), res.error().code());
    }

    // 4. target == running -> errc::partition_conflict
    {
        const PushOtaConfig cfg{
            .target_partition = *running,
            .chunk_buffer_size = idf_cpp::ota::kMinPushOtaChunkBufferBytes,
        };
        const auto res = idf_cpp::ota::receive_push_ota(dummy_req, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::ota::errc::partition_conflict.code(), res.error().code());
    }
}

// ===========================================================================
// CPP-05: Loopback Push-OTA pre-erase header rejection over HttpServer (8 KB task)
// ===========================================================================
TEST_CASE("Loopback push-OTA rejects 0x00 header before flash erase with HTTP 400 [CPP-05]",
          "[ota][S0][QEMU][CPP-05]") {
    ensure_tcpip_initialized();
    PushOtaLoopbackCtx ctx{};
    run_in_ota_worker("ota_push_cpp05", push_ota_pre_erase_worker, ctx);
}

// ===========================================================================
// CPP-06: mark_app_valid_cancel_rollback() / mark_app_invalid_rollback() safety
// ===========================================================================
TEST_CASE("Rollback state helpers return safe errors without rebooting [CPP-06]",
          "[ota][S0][QEMU][CPP-06]") {
    const auto running = BootPartitionInfo::running_partition();
    TEST_ASSERT_TRUE(running.has_value());

    const auto run_state = BootPartitionInfo::partition_state(*running);
    const bool blank_otadata =
        !run_state.has_value() && (run_state.error().code() == idf_cpp::Error::not_found().code());

    if (running->subtype() == PartitionSubtype::AppFactory || blank_otadata) {
        // On factory slot or blank otadata (fresh dual-OTA boot), ESP-IDF returns non-mutating
        // failure without erasing flash or rebooting (esp_ota_ops.c:1187-1215).
        const idf_cpp::Status valid_st = idf_cpp::ota::mark_app_valid_cancel_rollback();
        TEST_ASSERT_FALSE(valid_st.has_value());

        const idf_cpp::Status invalid_st = idf_cpp::ota::mark_app_invalid_rollback();
        TEST_ASSERT_FALSE(invalid_st.has_value());

        const idf_cpp::Status erase_last_st = idf_cpp::ota::erase_last_boot_app_partition();
        TEST_ASSERT_FALSE(erase_last_st.has_value());

        if (!BootPartitionInfo::is_rollback_possible()) {
            const idf_cpp::Status reboot_rb_st = idf_cpp::ota::mark_app_invalid_rollback_and_reboot();
            TEST_ASSERT_FALSE(reboot_rb_st.has_value());
        }
    } else if (!BootPartitionInfo::is_rollback_possible()) {
        // Active OTA slot with rollback impossible -> safe errc::rollback_failed without reboot.
        const idf_cpp::Status invalid_st = idf_cpp::ota::mark_app_invalid_rollback();
        TEST_ASSERT_FALSE(invalid_st.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::ota::errc::rollback_failed.code(), invalid_st.error().code());

        const idf_cpp::Status reboot_rb_st = idf_cpp::ota::mark_app_invalid_rollback_and_reboot();
        TEST_ASSERT_FALSE(reboot_rb_st.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::ota::errc::rollback_failed.code(),
                                reboot_rb_st.error().code());
    } else {
        idf_cpp::log::info(kTag, "CPP-06: Rollback is active on live OTA slot; avoiding destructive reboot");
    }
}
