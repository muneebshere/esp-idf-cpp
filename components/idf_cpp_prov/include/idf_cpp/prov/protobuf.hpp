#pragma once

/**
 * @file protobuf.hpp
 * @brief Move-only RAII ownership and span-safe unpack/pack/check wrappers over protobuf-c.
 *
 * Isolates <protobuf-c/protobuf-c.h> out of public headers via opaque
 * ProtobufDescriptorRef and type-erased ProtobufCMessage base pointers.
 */

#include <concepts>
#include <cstddef>
#include <expected>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/prov/buffer.hpp"

namespace idf_cpp::prov {

/// Opaque non-owning handle to a `const ProtobufCMessageDescriptor *`.
IDF_CPP_EXPORT struct ProtobufDescriptorRef {
    const void *raw{nullptr};

    [[nodiscard]] constexpr bool is_valid() const noexcept { return raw != nullptr; }
};

/// Customization point binding a generated `protoc-c` struct `MsgT` to its descriptor.
IDF_CPP_EXPORT template <typename MsgT>
struct ProtobufMessageTraits;

/**
 * @brief Concept satisfied by standard-layout `protoc-c` structs with a valid descriptor trait.
 *
 * `MsgT::base` must be the initial `ProtobufCMessage` member at offset 0.
 */
IDF_CPP_EXPORT template <typename MsgT>
concept ProtobufMessage =
    std::is_standard_layout_v<MsgT> && requires(MsgT *m, const MsgT *cm) {
        { ProtobufMessageTraits<MsgT>::descriptor() } noexcept -> std::same_as<ProtobufDescriptorRef>;
        { &m->base };
        { ProtobufMessageTraits<MsgT>::descriptor().is_valid() };
        requires !std::is_pointer_v<decltype(m->base)>;
        requires std::is_standard_layout_v<decltype(m->base)>;
        requires sizeof(*cm) >= sizeof(cm->base);
    };

namespace pb_detail {

[[nodiscard]] void *unpack_raw(ProtobufDescriptorRef desc,
                               std::span<const std::byte> wire) noexcept;
[[nodiscard]] std::size_t packed_size_raw(const void *base_msg) noexcept;
[[nodiscard]] std::size_t pack_raw(const void *base_msg, std::byte *out) noexcept;
[[nodiscard]] bool check_raw(const void *base_msg) noexcept;
void free_unpacked_raw(void *base_msg) noexcept;

} // namespace pb_detail

/**
 * @brief Move-only RAII owner for heap-allocated `protobuf-c` unpacked message trees.
 *
 * Frees owned trees via `protobuf_c_message_free_unpacked(msg, nullptr)` with a
 * self-reset guard (`reset(raw)` is a no-op when `raw == get()`).
 */
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
class [[nodiscard]] UniqueProtobufMessage {
    static_assert(offsetof(MsgT, base) == 0U,
                  "ProtobufCMessage base must be the first member of MsgT");

public:
    UniqueProtobufMessage() noexcept = default;
    explicit UniqueProtobufMessage(MsgT *raw) noexcept : ptr_{raw} {}

    UniqueProtobufMessage(const UniqueProtobufMessage &) =
        delete("UniqueProtobufMessage is move-only");
    UniqueProtobufMessage &operator=(const UniqueProtobufMessage &) =
        delete("UniqueProtobufMessage is move-only");

    UniqueProtobufMessage(UniqueProtobufMessage &&other) noexcept
        : ptr_{std::exchange(other.ptr_, nullptr)} {}

    UniqueProtobufMessage &operator=(UniqueProtobufMessage &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    ~UniqueProtobufMessage() noexcept { reset(); }

    /// Unpacks wire bytes using `ProtobufMessageTraits<MsgT>::descriptor()`.
    [[nodiscard]] static core::Result<UniqueProtobufMessage<MsgT>>
    unpack(std::span<const std::byte> wire) noexcept {
        const ProtobufDescriptorRef desc = ProtobufMessageTraits<MsgT>::descriptor();
        if (!desc.is_valid()) {
            return std::unexpected(core::Error::invalid_state());
        }
        if (wire.size() > 0U && wire.data() == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        void *raw = pb_detail::unpack_raw(desc, wire);
        if (raw == nullptr) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return UniqueProtobufMessage<MsgT>{static_cast<MsgT *>(raw)};
    }

    [[nodiscard]] bool is_valid() const noexcept { return ptr_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] MsgT *get() noexcept { return ptr_; }
    [[nodiscard]] const MsgT *get() const noexcept { return ptr_; }

    [[nodiscard]] MsgT *operator->() noexcept { return ptr_; }
    [[nodiscard]] const MsgT *operator->() const noexcept { return ptr_; }
    [[nodiscard]] MsgT &operator*() noexcept { return *ptr_; }
    [[nodiscard]] const MsgT &operator*() const noexcept { return *ptr_; }

    void reset(MsgT *replacement = nullptr) noexcept {
        if (ptr_ == replacement) {
            return;
        }
        MsgT *old = std::exchange(ptr_, replacement);
        if (old != nullptr) {
            pb_detail::free_unpacked_raw(&old->base);
        }
    }

    [[nodiscard]] MsgT *release() noexcept { return std::exchange(ptr_, nullptr); }

private:
    MsgT *ptr_{nullptr};
};

/// Returns exact wire byte length required to serialize `msg`.
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
[[nodiscard]] inline std::size_t protobuf_packed_size(const MsgT &msg) noexcept {
    static_assert(offsetof(MsgT, base) == 0U,
                  "ProtobufCMessage base must be the first member of MsgT");
    return pb_detail::packed_size_raw(&msg.base);
}

/// Serializes `msg` into caller-supplied `out`, failing with `Error::invalid_size()` if too small.
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
[[nodiscard]] inline core::Result<std::span<const std::byte>>
protobuf_pack_into(const MsgT &msg, std::span<std::byte> out) noexcept {
    static_assert(offsetof(MsgT, base) == 0U,
                  "ProtobufCMessage base must be the first member of MsgT");
    const std::size_t needed = pb_detail::packed_size_raw(&msg.base);
    if (out.size() < needed) {
        return std::unexpected(core::Error::invalid_size());
    }
    if (needed > 0U && out.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    const std::size_t written = pb_detail::pack_raw(&msg.base, out.data());
    return out.first(written);
}

/// Serializes `msg` into a `malloc`-backed `ProtocommBuffer` (`Error::no_mem()` on OOM).
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
[[nodiscard]] inline core::Result<ProtocommBuffer> protobuf_pack(const MsgT &msg) noexcept {
    const std::size_t needed = protobuf_packed_size(msg);
    auto buf_res = ProtocommBuffer::allocate(needed);
    if (!buf_res.has_value()) {
        return std::unexpected(buf_res.error());
    }
    auto packed = protobuf_pack_into(msg, buf_res->mutable_bytes());
    if (!packed.has_value()) {
        return std::unexpected(packed.error());
    }
    return buf_res;
}

/// Validates required fields and nested submessages via `protobuf_c_message_check()`.
IDF_CPP_EXPORT template <ProtobufMessage MsgT>
[[nodiscard]] inline bool protobuf_check(const MsgT &msg) noexcept {
    static_assert(offsetof(MsgT, base) == 0U,
                  "ProtobufCMessage base must be the first member of MsgT");
    return pb_detail::check_raw(&msg.base);
}

/// Returns the linked `libprotobuf-c` version string.
IDF_CPP_EXPORT [[nodiscard]] std::string_view protobuf_c_version() noexcept;

} // namespace idf_cpp::prov
