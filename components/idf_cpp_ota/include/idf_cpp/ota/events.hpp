#pragma once

/**
 * @file events.hpp
 * @brief Seam #2 (`idf_cpp::event`) typed descriptors for `ESP_HTTPS_OTA_EVENT`.
 *
 * Uses C's `ESP_HTTPS_OTA_EVENT` pointer identity out-of-line so pointer-comparison dispatch in
 * `esp_event` matches `EventLoop::subscribe<E>()` without leaking `esp_event*.h` in `.hpp`.
 */

#include <cstdint>

#include "idf_cpp/core/dma_and_event_concepts.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "idf_cpp/tls/image_verify.hpp"

namespace idf_cpp::ota {

/// Event base adapter returning `ESP_HTTPS_OTA_EVENT` pointer identity (`esp_https_ota.c`).
IDF_CPP_EXPORT struct HttpsOtaEventBase final {
    [[nodiscard]] static const char *base() noexcept;
};

/// Event IDs matching `esp_https_ota_event_t` in `esp_https_ota.h`.
IDF_CPP_EXPORT enum class HttpsOtaEventId : std::int32_t {
    Start = 0,
    Connected = 1,
    GetImgDesc = 2,
    VerifyChipId = 3,
    VerifyChipRevision = 4,
    DecryptCb = 5,
    WriteFlash = 6,
    UpdateBootPartition = 7,
    Finish = 8,
    Abort = 9,
};

/// 4-byte ABI-exact wrapper matching C `sizeof(esp_partition_subtype_t)` dispatched at `UpdateBootPartition`.
IDF_CPP_EXPORT struct HttpsOtaBootPartitionEventData {
    std::uint32_t raw_subtype{0U};

    [[nodiscard]] constexpr storage::PartitionSubtype subtype() const noexcept {
        return static_cast<storage::PartitionSubtype>(raw_subtype & 0xFFU);
    }
};

/// Typed event descriptor template sharing `ESP_HTTPS_OTA_EVENT` base pointer identity.
IDF_CPP_EXPORT template <HttpsOtaEventId Id, core::EventPayload PayloadT = void>
struct HttpsOtaEventTag {
    using Payload = PayloadT;
    static constexpr std::int32_t kId = static_cast<std::int32_t>(Id);

    [[nodiscard]] static const char *base() noexcept { return HttpsOtaEventBase::base(); }
};

IDF_CPP_EXPORT using HttpsOtaStartEvent = HttpsOtaEventTag<HttpsOtaEventId::Start>;
IDF_CPP_EXPORT using HttpsOtaConnectedEvent = HttpsOtaEventTag<HttpsOtaEventId::Connected>;
IDF_CPP_EXPORT using HttpsOtaGetImgDescEvent = HttpsOtaEventTag<HttpsOtaEventId::GetImgDesc>;
IDF_CPP_EXPORT using HttpsOtaVerifyChipIdEvent =
    HttpsOtaEventTag<HttpsOtaEventId::VerifyChipId, tls::boot::ChipId>;
IDF_CPP_EXPORT using HttpsOtaVerifyChipRevisionEvent =
    HttpsOtaEventTag<HttpsOtaEventId::VerifyChipRevision, std::uint16_t>;
IDF_CPP_EXPORT using HttpsOtaDecryptCbEvent = HttpsOtaEventTag<HttpsOtaEventId::DecryptCb>;
IDF_CPP_EXPORT using HttpsOtaWriteFlashEvent =
    HttpsOtaEventTag<HttpsOtaEventId::WriteFlash, int>;
IDF_CPP_EXPORT using HttpsOtaUpdateBootPartitionEvent =
    HttpsOtaEventTag<HttpsOtaEventId::UpdateBootPartition, HttpsOtaBootPartitionEventData>;
IDF_CPP_EXPORT using HttpsOtaFinishEvent = HttpsOtaEventTag<HttpsOtaEventId::Finish>;
IDF_CPP_EXPORT using HttpsOtaAbortEvent = HttpsOtaEventTag<HttpsOtaEventId::Abort>;

static_assert(core::EventDescriptor<HttpsOtaStartEvent>);
static_assert(core::EventDescriptor<HttpsOtaConnectedEvent>);
static_assert(core::EventDescriptor<HttpsOtaGetImgDescEvent>);
static_assert(core::EventDescriptor<HttpsOtaVerifyChipIdEvent>);
static_assert(core::EventDescriptor<HttpsOtaVerifyChipRevisionEvent>);
static_assert(core::EventDescriptor<HttpsOtaDecryptCbEvent>);
static_assert(core::EventDescriptor<HttpsOtaWriteFlashEvent>);
static_assert(core::EventDescriptor<HttpsOtaUpdateBootPartitionEvent>);
static_assert(core::EventDescriptor<HttpsOtaFinishEvent>);
static_assert(core::EventDescriptor<HttpsOtaAbortEvent>);

} // namespace idf_cpp::ota
