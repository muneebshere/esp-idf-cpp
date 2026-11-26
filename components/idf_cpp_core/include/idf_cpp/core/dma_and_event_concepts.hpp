#pragma once

/**
 * @file dma_and_event_concepts.hpp
 * @brief DMA/Cache buffer safety concepts, AsyncTransferHandle, and pointer-identity
 *        EventDescriptor / EventTag primitives (Archetypes 6 and 8).
 */

#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/soc_caps.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::core {

// ---------------------------------------------------------------------------
// Archetype 6: Buffers, DMA & Cache Safety Concepts
// ---------------------------------------------------------------------------

/**
 * @brief Concept satisfied by non-empty, standard-layout, trivially copyable,
 *        non-polymorphic, non-pointer wire/DMA payloads.
 */
IDF_CPP_EXPORT template <typename T>
concept DmaSafePayload =
    std::is_trivially_copyable_v<T> && std::is_standard_layout_v<T> && !std::is_polymorphic_v<T> &&
    !std::is_pointer_v<T> && requires { sizeof(T); };

/**
 * @brief Concept satisfied by contiguous DMA/cache-aligned buffer types.
 */
IDF_CPP_EXPORT template <typename B>
concept CacheAlignedBuffer = requires(B &buf, const B &cbuf) {
    typename std::remove_cvref_t<B>::value_type;
    { std::remove_cvref_t<B>::kAlignment } -> std::convertible_to<std::size_t>;
    { buf.data() } noexcept -> std::same_as<typename std::remove_cvref_t<B>::value_type *>;
    { cbuf.data() } noexcept -> std::same_as<const typename std::remove_cvref_t<B>::value_type *>;
    { cbuf.size() } noexcept -> std::convertible_to<std::size_t>;
    requires std::has_single_bit(static_cast<std::size_t>(std::remove_cvref_t<B>::kAlignment));
    requires static_cast<std::size_t>(std::remove_cvref_t<B>::kAlignment) >=
                 idf_cpp::soc::caps::kInternalDmaAlignment;
    requires std::same_as<typename std::remove_cvref_t<B>::value_type, std::byte> ||
                 std::same_as<typename std::remove_cvref_t<B>::value_type, uint8_t> ||
                 DmaSafePayload<typename std::remove_cvref_t<B>::value_type>;
};

/**
 * @brief Concept satisfied by move-only RAII asynchronous DMA transfer tokens.
 *
 * Binding lifetime invariant: destructors MUST cancel or await hardware
 * completion before any referenced DMA buffer is released.
 */
IDF_CPP_EXPORT template <typename H>
concept AsyncTransferHandle =
    !std::copy_constructible<H> && !std::is_copy_assignable_v<H> && std::movable<H> &&
    requires(H &h, const H &ch) {
        { ch.is_done() } noexcept -> std::same_as<bool>;
        { h.cancel() } noexcept -> std::same_as<Status>;
        { h.wait() } noexcept;
    };

// ---------------------------------------------------------------------------
// Archetype 8: Typed Event Loop Descriptors (Pointer-Identity Safe)
// ---------------------------------------------------------------------------

/**
 * @brief Concept satisfied by event payloads safe for esp_event_post memcpy().
 *
 * Permits `void` (payload-less events) and trivially copyable non-polymorphic
 * types including opaque C handle pointers (e.g. esp_eth_handle_t).
 */
IDF_CPP_EXPORT template <typename T>
concept EventPayload =
    std::is_void_v<T> || (std::is_trivially_copyable_v<T> && !std::is_polymorphic_v<T>);

/**
 * @brief Concept satisfied by both C `ESP_EVENT_DECLARE_BASE` wrappers and C++ EventTag<...>.
 *
 * Uses static `E::base()` so non-constexpr `extern esp_event_base_t const` C symbols
 * and canonical C++ EventBaseStorage pointers satisfy the exact same interface.
 */
IDF_CPP_EXPORT template <typename E>
concept EventDescriptor = requires {
    { E::base() } noexcept -> std::convertible_to<const char *>;
    { E::kId } -> std::convertible_to<int32_t>;
    typename E::Payload;
    requires EventPayload<typename E::Payload>;
};

/**
 * @brief Canonical inline storage per event base name guaranteeing pointer identity
 *        (`base_a == base_b`) across distinct event IDs, payloads, and TUs.
 */
IDF_CPP_EXPORT template <FixedString Base>
struct EventBaseStorage {
    static inline constexpr FixedString<Base.capacity() + 1U> kValue = Base;

    [[nodiscard]] static constexpr const char *base() noexcept { return kValue.c_str(); }
};

/**
 * @brief Compile-time typed event descriptor sharing canonical base pointer identity.
 */
IDF_CPP_EXPORT template <FixedString Base, int32_t Id, EventPayload PayloadT = void>
struct EventTag {
    using Payload = PayloadT;
    static constexpr int32_t kId = Id;

    [[nodiscard]] static constexpr const char *base() noexcept {
        return EventBaseStorage<Base>::base();
    }
};

} // namespace idf_cpp::core

namespace idf_cpp {

IDF_CPP_EXPORT using core::AsyncTransferHandle;
IDF_CPP_EXPORT using core::CacheAlignedBuffer;
IDF_CPP_EXPORT using core::DmaSafePayload;
IDF_CPP_EXPORT using core::EventBaseStorage;
IDF_CPP_EXPORT using core::EventDescriptor;
IDF_CPP_EXPORT using core::EventPayload;
IDF_CPP_EXPORT using core::EventTag;

} // namespace idf
