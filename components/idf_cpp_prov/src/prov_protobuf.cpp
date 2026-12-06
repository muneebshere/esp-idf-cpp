#include "idf_cpp/prov/buffer.hpp"
#include "idf_cpp/prov/protobuf.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <span>
#include <string_view>
#include <utility>

#include <protobuf-c/protobuf-c.h>

#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov {

ProtocommBuffer &ProtocommBuffer::operator=(ProtocommBuffer &&other) noexcept {
    if (this != &other) {
        std::free(ptr_);
        ptr_ = std::exchange(other.ptr_, nullptr);
        size_ = std::exchange(other.size_, 0U);
    }
    return *this;
}

ProtocommBuffer::~ProtocommBuffer() noexcept {
    std::free(ptr_);
}

ProtocommBuffer ProtocommBuffer::adopt_malloc(std::byte *ptr, std::size_t size) noexcept {
    if (ptr == nullptr) {
        return ProtocommBuffer{};
    }
    return ProtocommBuffer{ptr, size};
}

core::Result<ProtocommBuffer> ProtocommBuffer::allocate(std::size_t size) noexcept {
    if (size == 0U) {
        return ProtocommBuffer{};
    }
    void *raw = std::malloc(size);
    if (raw == nullptr) {
        return std::unexpected(core::Error::no_mem());
    }
    return ProtocommBuffer{static_cast<std::byte *>(raw), size};
}

core::Result<ProtocommBuffer> ProtocommBuffer::copy_from(std::span<const std::byte> bytes) noexcept {
    if (bytes.size() > 0U && bytes.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    auto res = allocate(bytes.size());
    if (!res.has_value()) {
        return std::unexpected(res.error());
    }
    if (!bytes.empty()) {
        std::memcpy(res->mutable_bytes().data(), bytes.data(), bytes.size());
    }
    return res;
}

core::Result<ProtocommBuffer> ProtocommBuffer::copy_text(std::string_view text) noexcept {
    if (text.size() > 0U && text.data() == nullptr) {
        return std::unexpected(core::Error::invalid_arg());
    }
    auto res = allocate(text.size());
    if (!res.has_value()) {
        return std::unexpected(res.error());
    }
    if (!text.empty()) {
        std::memcpy(res->mutable_bytes().data(), text.data(), text.size());
    }
    return res;
}

std::byte *ProtocommBuffer::release(std::size_t *out_size) noexcept {
    if (out_size != nullptr) {
        *out_size = size_;
    }
    size_ = 0U;
    return std::exchange(ptr_, nullptr);
}

namespace pb_detail {

void *unpack_raw(ProtobufDescriptorRef desc, std::span<const std::byte> wire) noexcept {
    const auto *c_desc = static_cast<const ProtobufCMessageDescriptor *>(desc.raw);
    if (c_desc == nullptr || c_desc->magic != PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC) {
        return nullptr;
    }
    static constexpr uint8_t kEmptyWireByte = 0U;
    const uint8_t *wire_ptr =
        wire.empty() ? &kEmptyWireByte : reinterpret_cast<const uint8_t *>(wire.data());
    return protobuf_c_message_unpack(c_desc, nullptr, wire.size(), wire_ptr);
}

std::size_t packed_size_raw(const void *base_msg) noexcept {
    const auto *msg = static_cast<const ProtobufCMessage *>(base_msg);
    if (msg == nullptr) {
        return 0U;
    }
    return protobuf_c_message_get_packed_size(msg);
}

std::size_t pack_raw(const void *base_msg, std::byte *out) noexcept {
    const auto *msg = static_cast<const ProtobufCMessage *>(base_msg);
    if (msg == nullptr || out == nullptr) {
        return 0U;
    }
    return protobuf_c_message_pack(msg, reinterpret_cast<uint8_t *>(out));
}

bool check_raw(const void *base_msg) noexcept {
    return protobuf_c_message_check(static_cast<const ProtobufCMessage *>(base_msg)) != 0;
}

void free_unpacked_raw(void *base_msg) noexcept {
    if (base_msg != nullptr) {
        protobuf_c_message_free_unpacked(static_cast<ProtobufCMessage *>(base_msg), nullptr);
    }
}

} // namespace pb_detail

std::string_view protobuf_c_version() noexcept {
    const char *ver = ::protobuf_c_version();
    return ver != nullptr ? std::string_view{ver} : std::string_view{"unknown"};
}

} // namespace idf_cpp::prov
