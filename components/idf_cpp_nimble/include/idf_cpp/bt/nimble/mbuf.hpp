#pragma once

/**
 * @file mbuf.hpp
 * @brief Move-only RAII ownership over NimBLE `os_mbuf` chains (`UniqueMbuf` / `BorrowedMbuf`).
 *
 * Isolates `os/os_mbuf.h` and `host/ble_hs_mbuf.h` completely inside `src/mbuf.cpp`.
 * Empty/moved-from handles report `is_pkthdr() == false`, `length() == 0`,
 * `pkthdr_length() == std::nullopt`, and return `HostError::Code::Invalid` on mutations/reads.
 */

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "idf_cpp/bt/nimble/config.hpp"
#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/handle.hpp"

struct os_mbuf;

namespace idf_cpp::bt::nimble {

/// Non-owning traits binding NimBLE `os_mbuf*` chains to `idf_cpp::core::UniqueHandle`.
IDF_CPP_EXPORT struct MbufTraits {
    using Pointer = ::os_mbuf *;

    [[nodiscard]] static constexpr Pointer invalid() noexcept { return nullptr; }

    static void destroy(Pointer mbuf) noexcept;
};

static_assert(core::HandleTraits<MbufTraits>);

/// Non-owning borrowed view over an `os_mbuf` chain whose lifetime stays owned by caller.
IDF_CPP_EXPORT using BorrowedMbuf = core::BorrowedHandle<MbufTraits>;

/// Snapshot of NimBLE `os_msys` shared packet-pool capacity and free block count.
IDF_CPP_EXPORT struct MbufPoolStats {
    uint32_t total_blocks{0U};
    uint32_t free_blocks{0U};

    [[nodiscard]] constexpr uint32_t in_use_blocks() const noexcept {
        return total_blocks >= free_blocks ? (total_blocks - free_blocks) : 0U;
    }
};

/**
 * @brief Move-only RAII owner for a NimBLE `os_mbuf` chain (`sizeof == sizeof(void *)`).
 */
IDF_CPP_EXPORT class [[nodiscard]] UniqueMbuf {
public:
    UniqueMbuf() noexcept = default;
    UniqueMbuf(const UniqueMbuf &) =
        delete("UniqueMbuf owns an os_mbuf chain; use borrow() for non-owning inspection");
    UniqueMbuf &operator=(const UniqueMbuf &) =
        delete("UniqueMbuf owns an os_mbuf chain; use borrow() for non-owning inspection");
    UniqueMbuf(UniqueMbuf &&) noexcept = default;
    UniqueMbuf &operator=(UniqueMbuf &&) noexcept = default;
    ~UniqueMbuf() noexcept = default;

    /// Takes ownership of an existing `os_mbuf*` chain; freed via `os_mbuf_free_chain` on drop.
    [[nodiscard]] static UniqueMbuf adopt(::os_mbuf *raw) noexcept {
        UniqueMbuf mbuf;
        mbuf.handle_.reset(raw);
        return mbuf;
    }

    /// Allocates an ATT packet mbuf with leading HCI/L2CAP/ATT headroom (`ble_hs_mbuf_att_pkt`).
    /// Returns `HostError::Code::Disabled` if `HostSession` is not initialized.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<UniqueMbuf> att_packet() noexcept {
        return att_packet_impl();
    }

    /// Allocates an ATT packet mbuf populated from `data`.
    /// Returns `Disabled` when uninitialized, `MsgSize` if `data.size() > UINT16_MAX`, or `NoMem`.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<UniqueMbuf> from_bytes(std::span<const std::byte> data) noexcept {
        return from_bytes_impl(data);
    }

    /// Allocates a general packet-header mbuf from `os_msys` (`os_msys_get_pkthdr`).
    /// Returns `Disabled` when `HostSession` is not initialized or msys pools are unconfigured.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<UniqueMbuf>
    allocate_pkthdr(uint16_t reserve_data_len = 0U, uint16_t user_hdr_len = 0U) noexcept {
        return allocate_pkthdr_impl(reserve_data_len, user_hdr_len);
    }

    /// Queries total and free blocks across configured `os_msys` pools (`os_msys_count` / `os_msys_num_free`).
    /// Returns `Disabled` if `HostSession` is not initialized.
    template <bool Enabled = kEnabled>
        requires(Enabled && kEnabled)
    [[nodiscard]] static HostResult<MbufPoolStats> msys_stats() noexcept {
        return msys_stats_impl();
    }

    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] ::os_mbuf *native_handle() const noexcept { return handle_.get(); }
    [[nodiscard]] BorrowedMbuf borrow() const noexcept { return handle_.borrow(); }

    /// Releases raw `os_mbuf*` ownership to a consuming NimBLE C API (prevents double-free).
    [[nodiscard]] ::os_mbuf *release() noexcept { return handle_.release(); }

    void reset() noexcept { handle_.reset(); }

    [[nodiscard]] bool is_pkthdr() const noexcept;
    [[nodiscard]] std::size_t length() const noexcept;
    [[nodiscard]] std::optional<std::size_t> pkthdr_length() const noexcept;

    [[nodiscard]] HostStatus append(std::span<const std::byte> data) noexcept;

    /// Copies the entire chain into `out`, returning byte count copied (`MsgSize` if `out` is too small).
    [[nodiscard]] HostResult<std::size_t> to_bytes(std::span<std::byte> out) const noexcept;

    /// Copies `out.size()` bytes starting at `offset` (`MsgSize` if `[offset, offset + out.size())` exceeds length).
    [[nodiscard]] HostStatus copy_from(std::size_t offset, std::span<std::byte> out) const noexcept;

    [[nodiscard]] HostStatus trim_front(std::size_t bytes) noexcept;
    [[nodiscard]] HostStatus trim_back(std::size_t bytes) noexcept;

    /// Appends `tail`'s buffer chain onto `*this` (`os_mbuf_concat`), consuming `tail` only on success.
    /// Rejects invalid `*this`, invalid `tail`, or self-concat with `HostError::Code::Invalid`.
    [[nodiscard]] HostStatus concat(UniqueMbuf &&tail) noexcept;

    /// Clones the chain (`os_mbuf_dup`); returns `Invalid` when empty or `NoMem` on pool exhaustion.
    [[nodiscard]] HostResult<UniqueMbuf> duplicate() const noexcept;

private:
    [[nodiscard]] static HostResult<UniqueMbuf> att_packet_impl() noexcept;
    [[nodiscard]] static HostResult<UniqueMbuf>
    from_bytes_impl(std::span<const std::byte> data) noexcept;
    [[nodiscard]] static HostResult<UniqueMbuf>
    allocate_pkthdr_impl(uint16_t reserve_data_len, uint16_t user_hdr_len) noexcept;
    [[nodiscard]] static HostResult<MbufPoolStats> msys_stats_impl() noexcept;

    core::UniqueHandle<MbufTraits> handle_{};
};

} // namespace idf_cpp::bt::nimble
