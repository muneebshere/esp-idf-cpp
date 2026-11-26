#pragma once

/**
 * @file handle.hpp
 * @brief Opaque Resource RAII, FSM Typestate Lifecycle, and Parent-Child Lifetime Anchors
 *        (Archetypes 2, 3, and 4).
 */

#include <atomic>
#include <concepts>
#include <cstdint>
#include <expected>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::core {

/**
 * @brief Traits concept describing an opaque ESP-IDF C handle (pointer, FD, NVS/PSA handle).
 */
IDF_CPP_EXPORT template <typename Traits>
concept HandleTraits =
    std::default_initializable<Traits> && std::is_nothrow_move_constructible_v<Traits> &&
    std::is_nothrow_move_assignable_v<Traits> &&
    requires(typename Traits::Pointer p, Traits &t) {
        typename Traits::Pointer;
        requires std::is_trivially_copyable_v<typename Traits::Pointer>;
        requires std::equality_comparable<typename Traits::Pointer>;
        { Traits::invalid() } noexcept -> std::same_as<typename Traits::Pointer>;
        { t.destroy(p) } noexcept;
    };

/**
 * @brief Non-owning, trivially copyable view of a handle governed by HandleTraits.
 */
IDF_CPP_EXPORT template <HandleTraits Traits>
class BorrowedHandle {
public:
    using Pointer = typename Traits::Pointer;

    constexpr BorrowedHandle() noexcept = default;
    constexpr explicit BorrowedHandle(Pointer raw) noexcept : handle_(raw) {}

    [[nodiscard]] constexpr Pointer get() const noexcept { return handle_; }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != Traits::invalid(); }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] friend constexpr bool operator==(BorrowedHandle,
                                                   BorrowedHandle) noexcept = default;

private:
    Pointer handle_{Traits::invalid()};
};

/**
 * @brief Zero-overhead, move-only RAII owner for opaque C handles.
 *
 * When Traits is stateless (empty), [[no_unique_address]] guarantees
 * sizeof(UniqueHandle<Traits>) == sizeof(typename Traits::Pointer).
 */
IDF_CPP_EXPORT template <HandleTraits Traits>
class [[nodiscard]] UniqueHandle {
public:
    using TraitsType = Traits;
    using Pointer = typename Traits::Pointer;

    constexpr UniqueHandle() noexcept = default;
    constexpr explicit UniqueHandle(Pointer raw) noexcept : handle_(raw) {}
    constexpr UniqueHandle(Pointer raw, Traits traits) noexcept
        : handle_(raw), traits_(std::move(traits)) {}

    UniqueHandle(const UniqueHandle &) =
        delete("UniqueHandle is move-only; use borrow() for non-owning access");
    UniqueHandle &operator=(const UniqueHandle &) =
        delete("UniqueHandle is move-only; use borrow() for non-owning access");

    constexpr UniqueHandle(UniqueHandle &&other) noexcept
        : handle_(std::exchange(other.handle_, Traits::invalid())),
          traits_(std::move(other.traits_)) {}

    constexpr UniqueHandle &operator=(UniqueHandle &&other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, Traits::invalid());
            traits_ = std::move(other.traits_);
        }
        return *this;
    }

    constexpr ~UniqueHandle() noexcept { reset(); }

    [[nodiscard]] constexpr Pointer get() const noexcept { return handle_; }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != Traits::invalid(); }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] constexpr BorrowedHandle<Traits> borrow() const noexcept {
        return BorrowedHandle<Traits>{handle_};
    }

    [[nodiscard]] constexpr Pointer release() noexcept {
        return std::exchange(handle_, Traits::invalid());
    }

    constexpr void reset(Pointer next = Traits::invalid()) noexcept {
        if (handle_ == next) {
            return;
        }
        const Pointer old = std::exchange(handle_, next);
        if (old != Traits::invalid()) {
            traits_.destroy(old);
        }
    }

    [[nodiscard]] constexpr Traits &traits() noexcept { return traits_; }
    [[nodiscard]] constexpr const Traits &traits() const noexcept { return traits_; }

    constexpr void swap(UniqueHandle &other) noexcept {
        using std::swap;
        swap(handle_, other.handle_);
        swap(traits_, other.traits_);
    }

    [[nodiscard]] friend constexpr bool operator==(const UniqueHandle &lhs,
                                                   const UniqueHandle &rhs) noexcept {
        return lhs.handle_ == rhs.handle_;
    }

private:
    Pointer handle_{Traits::invalid()};
    [[no_unique_address]] Traits traits_{};
};

// ---------------------------------------------------------------------------
// Archetype 3: FSM / Typestate Lifecycle Handle
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII handle parameterized by a compile-time StateTag.
 *
 * Enforces valid FSM transitions via rvalue-qualified consuming transitions
 * (`std::move(h).transition<NextState>(fn)`). Supports optional per-state
 * teardown via `traits.destroy(StateTag{}, p)`, falling back to `traits.destroy(p)`.
 */
IDF_CPP_EXPORT template <HandleTraits Traits, typename StateTag>
class [[nodiscard]] TypestateHandle {
public:
    using TraitsType = Traits;
    using State = StateTag;
    using Pointer = typename Traits::Pointer;

    constexpr TypestateHandle() noexcept = default;
    constexpr explicit TypestateHandle(Pointer raw) noexcept : handle_(raw) {}
    constexpr TypestateHandle(Pointer raw, Traits traits) noexcept
        : handle_(raw), traits_(std::move(traits)) {}

    TypestateHandle(const TypestateHandle &) =
        delete("TypestateHandle is move-only to preserve single-state ownership");
    TypestateHandle &operator=(const TypestateHandle &) =
        delete("TypestateHandle is move-only to preserve single-state ownership");

    constexpr TypestateHandle(TypestateHandle &&other) noexcept
        : handle_(std::exchange(other.handle_, Traits::invalid())),
          traits_(std::move(other.traits_)) {}

    constexpr TypestateHandle &operator=(TypestateHandle &&other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, Traits::invalid());
            traits_ = std::move(other.traits_);
        }
        return *this;
    }

    constexpr ~TypestateHandle() noexcept { reset(); }

    [[nodiscard]] constexpr Pointer get() const noexcept { return handle_; }
    [[nodiscard]] constexpr bool is_valid() const noexcept { return handle_ != Traits::invalid(); }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] constexpr BorrowedHandle<Traits> borrow() const noexcept {
        return BorrowedHandle<Traits>{handle_};
    }

    [[nodiscard]] constexpr Pointer release() noexcept {
        return std::exchange(handle_, Traits::invalid());
    }

    constexpr void reset(Pointer next = Traits::invalid()) noexcept {
        if (handle_ == next) {
            return;
        }
        const Pointer old = std::exchange(handle_, next);
        if (old != Traits::invalid()) {
            if constexpr (requires(Traits &t, Pointer p) {
                              { t.destroy(StateTag{}, p) } noexcept;
                          }) {
                traits_.destroy(StateTag{}, old);
            } else {
                traits_.destroy(old);
            }
        }
    }

    [[nodiscard]] constexpr Traits &traits() noexcept { return traits_; }
    [[nodiscard]] constexpr const Traits &traits() const noexcept { return traits_; }

    /**
     * @brief Consume-on-success state transition (requires rvalue `std::move(h)`).
     *
     * On success, transfers handle ownership into TypestateHandle<Traits, NextStateTag>.
     * On failure, `*this` remains intact in StateTag (prvalues clean up automatically).
     */
    template <typename NextStateTag, typename Fn>
        requires(std::is_nothrow_invocable_r_v<Status, Fn &&, Pointer> ||
                 std::is_nothrow_invocable_r_v<esp_err_t, Fn &&, Pointer>)
    [[nodiscard]] constexpr Result<TypestateHandle<Traits, NextStateTag>>
    transition(Fn &&fn) && noexcept {
        if (!is_valid()) {
            return std::unexpected(Error::invalid_state());
        }
        Status st = invoke_transition(std::forward<Fn>(fn), handle_);
        if (!st.has_value()) {
            return std::unexpected(st.error());
        }
        const Pointer raw = std::exchange(handle_, Traits::invalid());
        return TypestateHandle<Traits, NextStateTag>{raw, std::move(traits_)};
    }

    template <typename NextStateTag, typename Fn>
    auto transition(Fn &&) & = delete(
        "TypestateHandle::transition requires std::move(handle) to consume the prior state");

    /**
     * @brief Unconditionally consuming transition that returns the preserved prior-state
     *        handle alongside Error on failure so callers can recover without losing ownership.
     */
    template <typename NextStateTag, typename Fn>
        requires(std::is_nothrow_invocable_r_v<Status, Fn &&, Pointer> ||
                 std::is_nothrow_invocable_r_v<esp_err_t, Fn &&, Pointer>)
    [[nodiscard]] constexpr std::expected<TypestateHandle<Traits, NextStateTag>,
                                          std::pair<TypestateHandle<Traits, StateTag>, Error>>
    transition_preserving(Fn &&fn) && noexcept {
        TypestateHandle current{std::move(*this)};
        if (!current.is_valid()) {
            return std::unexpected(std::pair{std::move(current), Error::invalid_state()});
        }
        Status st = invoke_transition(std::forward<Fn>(fn), current.handle_);
        if (!st.has_value()) {
            return std::unexpected(std::pair{std::move(current), st.error()});
        }
        const Pointer raw = std::exchange(current.handle_, Traits::invalid());
        return TypestateHandle<Traits, NextStateTag>{raw, std::move(current.traits_)};
    }

    template <typename NextStateTag, typename Fn>
    auto transition_preserving(Fn &&) & =
        delete("TypestateHandle::transition_preserving requires std::move(handle) to consume the "
               "prior state");

private:
    template <typename Fn>
    static constexpr Status invoke_transition(Fn &&fn, Pointer raw) noexcept {
        if constexpr (std::is_same_v<std::invoke_result_t<Fn &&, Pointer>, Status>) {
            return std::forward<Fn>(fn)(raw);
        } else {
            return make_status(std::forward<Fn>(fn)(raw));
        }
    }

    Pointer handle_{Traits::invalid()};
    [[no_unique_address]] Traits traits_{};
};

// ---------------------------------------------------------------------------
// Archetype 4: Parent-Child & Bus-Device Lifetime Anchors
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT template <HandleTraits Traits, typename ParentTag>
class ChildHandle;

/**
 * @brief Pinned (non-copyable, non-movable) lifetime anchor embedded in parent bus objects.
 *
 * Tracks active child handles with atomic acquire/release ordering so parent
 * teardown can verify all child devices have been destroyed first.
 */
IDF_CPP_EXPORT template <typename ParentTag>
class ParentAnchor {
public:
    using Tag = ParentTag;

    constexpr ParentAnchor() noexcept = default;
    ~ParentAnchor() noexcept = default;

    ParentAnchor(const ParentAnchor &) =
        delete("ParentAnchor cannot be copied; each bus owns a unique anchor");
    ParentAnchor &operator=(const ParentAnchor &) =
        delete("ParentAnchor cannot be copied; each bus owns a unique anchor");
    ParentAnchor(ParentAnchor &&) =
        delete("ParentAnchor must stay pinned in memory while ChildHandles reference it");
    ParentAnchor &operator=(ParentAnchor &&) =
        delete("ParentAnchor must stay pinned in memory while ChildHandles reference it");

    [[nodiscard]] uint32_t active_children() const noexcept {
        return active_children_.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool has_active_children() const noexcept { return active_children() != 0U; }

private:
    template <HandleTraits Traits, typename TagT>
    friend class ChildHandle;

    void retain_child() const noexcept {
        active_children_.fetch_add(1U, std::memory_order_acq_rel);
    }

    void release_child() const noexcept {
        active_children_.fetch_sub(1U, std::memory_order_acq_rel);
    }

    mutable std::atomic<uint32_t> active_children_{0U};
};

/**
 * @brief Move-only child resource handle bound at compile time to ParentAnchor<ParentTag>.
 *
 * Invariant: `parent_ != nullptr` iff `handle_.is_valid()`.
 * Move operations transfer `parent_` without atomic inc/dec, eliminating any
 * transient `active_children() == 0` cross-core race window during ownership transfer.
 */
IDF_CPP_EXPORT template <HandleTraits Traits, typename ParentTag>
class [[nodiscard]] ChildHandle {
public:
    using TraitsType = Traits;
    using Pointer = typename Traits::Pointer;
    using Anchor = ParentAnchor<ParentTag>;

    constexpr ChildHandle() noexcept = default;

    ChildHandle(const Anchor &parent, Pointer raw) noexcept : handle_(raw), parent_(nullptr) {
        if (handle_.is_valid()) {
            parent.retain_child();
            parent_ = &parent;
        }
    }

    ChildHandle(const Anchor &parent, Pointer raw, Traits traits) noexcept
        : handle_(raw, std::move(traits)), parent_(nullptr) {
        if (handle_.is_valid()) {
            parent.retain_child();
            parent_ = &parent;
        }
    }

    ChildHandle(const ChildHandle &) = delete("ChildHandle is move-only");
    ChildHandle &operator=(const ChildHandle &) = delete("ChildHandle is move-only");

    ChildHandle(ChildHandle &&other) noexcept
        : handle_(std::move(other.handle_)), parent_(std::exchange(other.parent_, nullptr)) {}

    ChildHandle &operator=(ChildHandle &&other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::move(other.handle_);
            parent_ = std::exchange(other.parent_, nullptr);
        }
        return *this;
    }

    ~ChildHandle() noexcept { reset(); }

    [[nodiscard]] Pointer get() const noexcept { return handle_.get(); }
    [[nodiscard]] bool is_valid() const noexcept { return handle_.is_valid(); }
    [[nodiscard]] explicit operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] const Anchor *parent() const noexcept { return parent_; }

    [[nodiscard]] BorrowedHandle<Traits> borrow() const noexcept { return handle_.borrow(); }

    [[nodiscard]] Pointer release() noexcept {
        const Pointer raw = handle_.release();
        if (parent_ != nullptr) {
            std::exchange(parent_, nullptr)->release_child();
        }
        return raw;
    }

    void reset() noexcept {
        // Destroy child hardware handle BEFORE decrementing parent's active count.
        handle_.reset();
        if (parent_ != nullptr) {
            std::exchange(parent_, nullptr)->release_child();
        }
    }

    [[nodiscard]] Traits &traits() noexcept { return handle_.traits(); }
    [[nodiscard]] const Traits &traits() const noexcept { return handle_.traits(); }

private:
    UniqueHandle<Traits> handle_{};
    const Anchor *parent_{nullptr};
};

} // namespace idf_cpp::core

namespace idf_cpp {

IDF_CPP_EXPORT using core::BorrowedHandle;
IDF_CPP_EXPORT using core::ChildHandle;
IDF_CPP_EXPORT using core::HandleTraits;
IDF_CPP_EXPORT using core::ParentAnchor;
IDF_CPP_EXPORT using core::TypestateHandle;
IDF_CPP_EXPORT using core::UniqueHandle;

} // namespace idf
