#include "idf_cpp/bt/nimble/mbuf.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <optional>
#include <span>

#include "host_internal.h"
#include "sdkconfig.h" // IWYU pragma: keep

#if defined(CONFIG_BT_ENABLED) && (CONFIG_BT_ENABLED) && \
    defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED)

#include "os/os.h" // IWYU pragma: keep
#include "host/ble_hs_mbuf.h"
#include "os/os_error.h"
#include "os/os_mbuf.h"

namespace idf_cpp::bt::nimble {

namespace {

constexpr std::size_t kMaxUint16 = 0xFFFFU;
constexpr std::size_t kMaxInt = static_cast<std::size_t>(std::numeric_limits<int>::max());

[[nodiscard]] HostError os_error_to_host(int rc) noexcept {
    switch (rc) {
    case OS_OK:
        return HostError::ok();
    case OS_ENOMEM:
        return HostError::from_code(HostError::Code::NoMem);
    case OS_EINVAL:
    case OS_INVALID_PARM:
        return HostError::from_code(HostError::Code::Invalid);
    case OS_TIMEOUT:
        return HostError::from_code(HostError::Code::Timeout);
    case OS_ERR_IN_ISR:
    case OS_ERR_PRIV:
    case OS_NOT_STARTED:
        return HostError::from_code(HostError::Code::Disabled);
    case OS_ENOENT:
        return HostError::from_code(HostError::Code::NoEnt);
    case OS_EBUSY:
        return HostError::from_code(HostError::Code::Busy);
    case OS_MEM_NOT_ALIGNED:
    case OS_BAD_MUTEX:
    case OS_ERROR:
    default:
        return HostError::from_code(HostError::Code::Os);
    }
}

[[nodiscard]] bool msys_ready() noexcept {
    return detail::is_host_initialized() && (os_msys_count() > 0);
}

[[nodiscard]] HostStatus trim_mbuf(UniqueMbuf &self, std::size_t bytes, bool from_front) noexcept {
    if (!self.is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    if (bytes == 0U) {
        return {};
    }
    const std::size_t current_len = self.length();
    if (bytes > kMaxInt || bytes > current_len) {
        return std::unexpected(HostError::from_code(HostError::Code::MsgSize));
    }
    const int signed_len = static_cast<int>(bytes);
    os_mbuf_adj(self.native_handle(), from_front ? signed_len : -signed_len);
    return {};
}

} // namespace

void MbufTraits::destroy(Pointer mbuf) noexcept {
    if (mbuf != nullptr) {
        (void)os_mbuf_free_chain(mbuf);
    }
}

HostResult<UniqueMbuf> UniqueMbuf::att_packet_impl() noexcept {
    if (!msys_ready()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    ::os_mbuf *om = ble_hs_mbuf_att_pkt();
    if (om == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::NoMem));
    }
    return adopt(om);
}

HostResult<UniqueMbuf> UniqueMbuf::from_bytes_impl(std::span<const std::byte> data) noexcept {
    if (!msys_ready()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    if (data.size() > kMaxUint16) {
        return std::unexpected(HostError::from_code(HostError::Code::MsgSize));
    }
    ::os_mbuf *om = ble_hs_mbuf_from_flat(data.empty() ? nullptr : data.data(),
                                          static_cast<uint16_t>(data.size()));
    if (om == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::NoMem));
    }
    return adopt(om);
}

HostResult<UniqueMbuf> UniqueMbuf::allocate_pkthdr_impl(uint16_t reserve_data_len,
                                                        uint16_t user_hdr_len) noexcept {
    if (!msys_ready()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    ::os_mbuf *om = os_msys_get_pkthdr(reserve_data_len, user_hdr_len);
    if (om == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::NoMem));
    }
    return adopt(om);
}

HostResult<MbufPoolStats> UniqueMbuf::msys_stats_impl() noexcept {
    if (!detail::is_host_initialized()) {
        return std::unexpected(HostError::from_code(HostError::Code::Disabled));
    }
    const int total = os_msys_count();
    const int free = os_msys_num_free();
    return MbufPoolStats{
        .total_blocks = total > 0 ? static_cast<uint32_t>(total) : 0U,
        .free_blocks = free > 0 ? static_cast<uint32_t>(free) : 0U,
    };
}

bool UniqueMbuf::is_pkthdr() const noexcept {
    const ::os_mbuf *om = native_handle();
    return (om != nullptr) && OS_MBUF_IS_PKTHDR(om);
}

std::size_t UniqueMbuf::length() const noexcept {
    const ::os_mbuf *om = native_handle();
    if (om == nullptr) {
        return 0U;
    }
    if (OS_MBUF_IS_PKTHDR(om)) {
        return static_cast<std::size_t>(OS_MBUF_PKTLEN(om));
    }
    return static_cast<std::size_t>(os_mbuf_len(om));
}

std::optional<std::size_t> UniqueMbuf::pkthdr_length() const noexcept {
    const ::os_mbuf *om = native_handle();
    if (om == nullptr || !OS_MBUF_IS_PKTHDR(om)) {
        return std::nullopt;
    }
    return static_cast<std::size_t>(OS_MBUF_PKTLEN(om));
}

HostStatus UniqueMbuf::append(std::span<const std::byte> data) noexcept {
    ::os_mbuf *om = native_handle();
    if (om == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    if (data.empty()) {
        return {};
    }
    if (data.size() > kMaxUint16) {
        return std::unexpected(HostError::from_code(HostError::Code::MsgSize));
    }
    const int rc = os_mbuf_append(om, data.data(), static_cast<uint16_t>(data.size()));
    if (rc != 0) {
        return std::unexpected(os_error_to_host(rc));
    }
    return {};
}

HostResult<std::size_t> UniqueMbuf::to_bytes(std::span<std::byte> out) const noexcept {
    const ::os_mbuf *om = native_handle();
    if (om == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    const std::size_t total_len = length();
    if (total_len > kMaxInt || total_len > out.size()) {
        return std::unexpected(HostError::from_code(HostError::Code::MsgSize));
    }
    if (total_len == 0U) {
        return std::size_t{0U};
    }
    const int rc = os_mbuf_copydata(om, 0, static_cast<int>(total_len), out.data());
    if (rc != 0) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return total_len;
}

HostStatus UniqueMbuf::copy_from(std::size_t offset, std::span<std::byte> out) const noexcept {
    const ::os_mbuf *om = native_handle();
    if (om == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    const std::size_t total_len = length();
    if (offset > kMaxInt || out.size() > kMaxInt || offset > total_len ||
        out.size() > (total_len - offset)) {
        return std::unexpected(HostError::from_code(HostError::Code::MsgSize));
    }
    if (out.empty()) {
        return {};
    }
    const int rc =
        os_mbuf_copydata(om, static_cast<int>(offset), static_cast<int>(out.size()), out.data());
    if (rc != 0) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return {};
}

HostStatus UniqueMbuf::trim_front(std::size_t bytes) noexcept {
    return trim_mbuf(*this, bytes, true);
}

HostStatus UniqueMbuf::trim_back(std::size_t bytes) noexcept {
    return trim_mbuf(*this, bytes, false);
}

HostStatus UniqueMbuf::concat(UniqueMbuf &&tail) noexcept {
    ::os_mbuf *first = native_handle();
    ::os_mbuf *second = tail.native_handle();
    if (first == nullptr || second == nullptr || this == &tail || first == second) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    const std::size_t tail_len = tail.length();
    if (OS_MBUF_IS_PKTHDR(first)) {
        const std::size_t head_len = static_cast<std::size_t>(OS_MBUF_PKTLEN(first));
        if (tail_len > (kMaxUint16 - head_len)) {
            return std::unexpected(HostError::from_code(HostError::Code::MsgSize));
        }
    }
    os_mbuf_concat(first, tail.release());
    return {};
}

HostResult<UniqueMbuf> UniqueMbuf::duplicate() const noexcept {
    ::os_mbuf *om = native_handle();
    if (om == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    ::os_mbuf *dup = os_mbuf_dup(om);
    if (dup == nullptr) {
        return std::unexpected(HostError::from_code(HostError::Code::NoMem));
    }
    return adopt(dup);
}

} // namespace idf_cpp::bt::nimble

#else

namespace idf_cpp::bt::nimble {

void MbufTraits::destroy(Pointer /*mbuf*/) noexcept {}

HostResult<UniqueMbuf> UniqueMbuf::att_packet_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<UniqueMbuf> UniqueMbuf::from_bytes_impl(std::span<const std::byte> /*data*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<UniqueMbuf> UniqueMbuf::allocate_pkthdr_impl(uint16_t /*reserve_data_len*/,
                                                        uint16_t /*user_hdr_len*/) noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<MbufPoolStats> UniqueMbuf::msys_stats_impl() noexcept {
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

bool UniqueMbuf::is_pkthdr() const noexcept {
    return false;
}

std::size_t UniqueMbuf::length() const noexcept {
    return 0U;
}

std::optional<std::size_t> UniqueMbuf::pkthdr_length() const noexcept {
    return std::nullopt;
}

HostStatus UniqueMbuf::append(std::span<const std::byte> /*data*/) noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<std::size_t> UniqueMbuf::to_bytes(std::span<std::byte> /*out*/) const noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus UniqueMbuf::copy_from(std::size_t /*offset*/,
                                 std::span<std::byte> /*out*/) const noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus UniqueMbuf::trim_front(std::size_t /*bytes*/) noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus UniqueMbuf::trim_back(std::size_t /*bytes*/) noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostStatus UniqueMbuf::concat(UniqueMbuf && /*tail*/) noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

HostResult<UniqueMbuf> UniqueMbuf::duplicate() const noexcept {
    if (!is_valid()) {
        return std::unexpected(HostError::from_code(HostError::Code::Invalid));
    }
    return std::unexpected(HostError::from_code(HostError::Code::NotSupported));
}

} // namespace idf_cpp::bt::nimble

#endif
