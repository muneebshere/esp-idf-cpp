#pragma once

/**
 * @file buffer.hpp
 * @brief Move-only C malloc/free RAII byte buffer for protocomm payloads.
 *
 * Guarantees non-throwing OOM propagation (Error::no_mem() instead of
 * std::vector::__throw_bad_alloc abort()) and clean raw malloc adoption for
 * C protocomm *outbuf / *outlen boundaries.
 */

#include <cstddef>
#include <expected>
#include <span>
#include <string_view>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov {

/**
 * @brief Move-only RAII buffer owning a `std::malloc`-allocated payload.
 *
 * `allocate(0)` succeeds without heap allocation (`is_valid() == false`, `empty() == true`).
 * Raw adoption requires `adopt_malloc()` with a `malloc`/`calloc`/`strdup`-owned pointer.
 */
IDF_CPP_EXPORT class [[nodiscard]] ProtocommBuffer {
public:
    ProtocommBuffer() noexcept = default;

    ProtocommBuffer(const ProtocommBuffer &) = delete("ProtocommBuffer is move-only");
    ProtocommBuffer &operator=(const ProtocommBuffer &) = delete("ProtocommBuffer is move-only");

    ProtocommBuffer(ProtocommBuffer &&other) noexcept
        : ptr_{std::exchange(other.ptr_, nullptr)}, size_{std::exchange(other.size_, 0U)} {}

    ProtocommBuffer &operator=(ProtocommBuffer &&other) noexcept;
    ~ProtocommBuffer() noexcept;

    /// Adopts ownership of a `malloc`-family pointer (`nullptr` yields an empty buffer).
    [[nodiscard]] static ProtocommBuffer adopt_malloc(std::byte *ptr, std::size_t size) noexcept;

    /// Allocates `size` uninitialized bytes via `std::malloc` (`0` succeeds as an empty buffer).
    [[nodiscard]] static core::Result<ProtocommBuffer> allocate(std::size_t size) noexcept;

    [[nodiscard]] static core::Result<ProtocommBuffer>
    copy_from(std::span<const std::byte> bytes) noexcept;

    /// Copies exact `text.size()` bytes without appending a trailing NUL byte.
    [[nodiscard]] static core::Result<ProtocommBuffer> copy_text(std::string_view text) noexcept;

    [[nodiscard]] bool is_valid() const noexcept { return ptr_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] std::span<const std::byte> bytes() const noexcept { return {ptr_, size_}; }
    [[nodiscard]] std::span<std::byte> mutable_bytes() noexcept { return {ptr_, size_}; }

    [[nodiscard]] std::string_view as_text() const noexcept {
        if (ptr_ == nullptr || size_ == 0U) {
            return {};
        }
        return {reinterpret_cast<const char *>(ptr_), size_};
    }

    [[nodiscard]] bool empty() const noexcept { return size_ == 0U; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }

    /// Transfers `malloc` ownership to C `*outbuf` / `*outlen` without copying.
    [[nodiscard]] std::byte *release(std::size_t *out_size = nullptr) noexcept;

private:
    ProtocommBuffer(std::byte *ptr, std::size_t size) noexcept : ptr_{ptr}, size_{size} {}

    std::byte *ptr_{nullptr};
    std::size_t size_{0U};
};

} // namespace idf_cpp::prov
