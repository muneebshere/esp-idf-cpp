#pragma once

/**
 * @file callback_and_isr.hpp
 * @brief Synchronous 8-byte FunctionRef (ISO P0792), owning TaskCallback,
 *        IsrYieldToken, IsrContext, and IRAM-safe non-virtual IsrCallback (Archetype 7).
 *
 * CRITICAL IRAM RULE (WS 1.1 Empirical Probe):
 * Never annotate external-linkage (inline or class::static) C++ templates with
 * IDF_CPP_IRAM_ATTR — GCC places all instantiations in one TU into a single COMDAT
 * group, silently evicting non-overlapping instantiations across TUs. All
 * IsrCallback trampolines MUST live in internal-linkage `static IDF_CPP_IRAM_ATTR`
 * free function templates inside `namespace detail`.
 */

#include <cstddef>
#include <functional>
#include <memory>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/export.hpp"

namespace idf_cpp::core {

// ---------------------------------------------------------------------------
// Compile-Time Non-Type Tag (ISO P0792 std::nontype_t equivalent)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT template <auto V>
struct nontype_t { // NOLINT(readability-identifier-naming)
    explicit nontype_t() = default; // NOLINT(readability-identifier-naming)
};

IDF_CPP_EXPORT template <auto V>
inline constexpr nontype_t<V> nontype{}; // NOLINT(readability-identifier-naming)

// ---------------------------------------------------------------------------
// FunctionRef<Sig>: 8-Byte Non-Owning Synchronous Callable View (ISO P0792)
// ---------------------------------------------------------------------------

namespace detail {

union FunctionRefStorage {
    void *mut_ptr{nullptr};
    const void *const_ptr;
    void (*fn_ptr)();
};

template <typename Sig>
struct FunctionRefBase;

template <bool IsConst, bool IsNoexcept, typename R, typename... Args>
class FunctionRefImpl {
protected:
    using Thunk = R (*)(FunctionRefStorage, Args...) noexcept(IsNoexcept);

    FunctionRefStorage storage_{};
    Thunk thunk_{nullptr};

    template <typename F>
    static constexpr bool kInvocable = [] {
        if constexpr (IsNoexcept) {
            if constexpr (IsConst) {
                return std::is_nothrow_invocable_r_v<R, const F &, Args...>;
            } else {
                return std::is_nothrow_invocable_r_v<R, F &, Args...>;
            }
        } else {
            if constexpr (IsConst) {
                return std::is_invocable_r_v<R, const F &, Args...>;
            } else {
                return std::is_invocable_r_v<R, F &, Args...>;
            }
        }
    }();

    template <auto Fn>
    static constexpr bool kNontypeInvocable = [] {
        if constexpr (IsNoexcept) {
            return std::is_nothrow_invocable_r_v<R, decltype(Fn), Args...>;
        } else {
            return std::is_invocable_r_v<R, decltype(Fn), Args...>;
        }
    }();

    template <typename FnPtr>
    static R invoke_fn_ptr(FunctionRefStorage s, Args... args) noexcept(IsNoexcept) {
        auto fn = reinterpret_cast<FnPtr>(s.fn_ptr);
        if constexpr (std::is_void_v<R>) {
            fn(std::forward<Args>(args)...);
        } else {
            return fn(std::forward<Args>(args)...);
        }
    }

    template <typename F>
    static R invoke_obj(FunctionRefStorage s, Args... args) noexcept(IsNoexcept) {
        if constexpr (IsConst) {
            const auto *obj = static_cast<const F *>(s.const_ptr);
            if constexpr (std::is_void_v<R>) {
                std::invoke(*obj, std::forward<Args>(args)...);
            } else {
                return std::invoke(*obj, std::forward<Args>(args)...);
            }
        } else {
            auto *obj = static_cast<F *>(s.mut_ptr);
            if constexpr (std::is_void_v<R>) {
                std::invoke(*obj, std::forward<Args>(args)...);
            } else {
                return std::invoke(*obj, std::forward<Args>(args)...);
            }
        }
    }

    template <auto Fn>
    static R invoke_nontype(FunctionRefStorage, Args... args) noexcept(IsNoexcept) {
        if constexpr (std::is_void_v<R>) {
            std::invoke(Fn, std::forward<Args>(args)...);
        } else {
            return std::invoke(Fn, std::forward<Args>(args)...);
        }
    }

public:
    FunctionRefImpl() = delete("FunctionRef is non-nullable and must bind to a callable");
    FunctionRefImpl(std::nullptr_t) =
        delete("FunctionRef is non-nullable and cannot be constructed from nullptr");

    constexpr FunctionRefImpl(const FunctionRefImpl &) noexcept = default;
    constexpr FunctionRefImpl &operator=(const FunctionRefImpl &) noexcept = default;

    /// Bind to a free function pointer matching the signature.
    template <typename Fn>
        requires(std::is_function_v<Fn> &&
                 (IsNoexcept ? std::is_nothrow_invocable_r_v<R, Fn *, Args...>
                             : std::is_invocable_r_v<R, Fn *, Args...>))
    FunctionRefImpl(Fn *fn) noexcept
        : storage_{.fn_ptr = reinterpret_cast<void (*)()>(fn)},
          thunk_(&invoke_fn_ptr<Fn *>) {}

    /// Bind to a synchronous lvalue or temporary callable (ISO P0792 parameter-view semantics).
    template <typename F>
        requires(!std::is_same_v<std::remove_cvref_t<F>, FunctionRefImpl> &&
                 !std::is_pointer_v<std::remove_cvref_t<F>> &&
                 !std::is_function_v<std::remove_reference_t<F>> &&
                 (!IsConst ? !std::is_const_v<std::remove_reference_t<F>> : true) &&
                 kInvocable<std::remove_cvref_t<F>>)
    constexpr FunctionRefImpl(F &&callable) noexcept : storage_{}, thunk_(&invoke_obj<std::remove_cvref_t<F>>) {
        if constexpr (IsConst) {
            storage_.const_ptr = std::addressof(callable);
        } else {
            storage_.mut_ptr = std::addressof(callable);
        }
    }

    /// Bind to a compile-time function / callable constant with zero captured state.
    template <auto Fn>
        requires(kNontypeInvocable<Fn>)
    constexpr FunctionRefImpl(nontype_t<Fn>) noexcept
        : storage_{}, thunk_(&invoke_nontype<Fn>) {}

    R operator()(Args... args) const noexcept(IsNoexcept) {
        return thunk_(storage_, std::forward<Args>(args)...);
    }
};

} // namespace detail

IDF_CPP_EXPORT template <typename Sig>
class FunctionRef;

IDF_CPP_EXPORT template <typename R, typename... Args>
class FunctionRef<R(Args...)> : public detail::FunctionRefImpl<false, false, R, Args...> {
public:
    using detail::FunctionRefImpl<false, false, R, Args...>::FunctionRefImpl;
};

IDF_CPP_EXPORT template <typename R, typename... Args>
class FunctionRef<R(Args...) const> : public detail::FunctionRefImpl<true, false, R, Args...> {
public:
    using detail::FunctionRefImpl<true, false, R, Args...>::FunctionRefImpl;
};

IDF_CPP_EXPORT template <typename R, typename... Args>
class FunctionRef<R(Args...) noexcept> : public detail::FunctionRefImpl<false, true, R, Args...> {
public:
    using detail::FunctionRefImpl<false, true, R, Args...>::FunctionRefImpl;
};

IDF_CPP_EXPORT template <typename R, typename... Args>
class FunctionRef<R(Args...) const noexcept>
    : public detail::FunctionRefImpl<true, true, R, Args...> {
public:
    using detail::FunctionRefImpl<true, true, R, Args...>::FunctionRefImpl;
};

static_assert(sizeof(FunctionRef<void(int) noexcept>) == 2U * sizeof(void *),
              "FunctionRef must be exactly 2 pointers wide");
static_assert(std::is_trivially_copyable_v<FunctionRef<void(int) noexcept>>,
              "FunctionRef must remain trivially copyable");

// ---------------------------------------------------------------------------
// TaskCallback<Sig>: Owning Task-Context Callback (12-Byte SBO Ceiling)
// ---------------------------------------------------------------------------

/**
 * @brief Owning move-only task-context callback backed by std::move_only_function.
 *
 * Empirical Xtensa GCC 15.2.0 layout: sizeof == 20 B, inline SBO ceiling == 12 B
 * (captures >= 16 B call operator new). Strictly forbidden inside ISRs or when
 * Flash cache is disabled.
 */
IDF_CPP_EXPORT template <typename Sig>
using TaskCallback = std::move_only_function<Sig>;

// ---------------------------------------------------------------------------
// IsrYieldToken & IsrContext (Compile-Time ISR Capability Tokens)
// ---------------------------------------------------------------------------

/**
 * @brief Type-safe wrapper replacing raw FreeRTOS `BaseType_t* pxHigherPriorityTaskWoken`.
 *
 * Non-copyable and non-movable; all accessors are IDF_CPP_FORCE_INLINE to guarantee
 * zero Flash calls from IRAM interrupt handlers.
 */
IDF_CPP_EXPORT class IsrYieldToken {
public:
    constexpr IsrYieldToken() noexcept = default;
    IsrYieldToken(const IsrYieldToken &) = delete("IsrYieldToken cannot be copied");
    IsrYieldToken &operator=(const IsrYieldToken &) = delete("IsrYieldToken cannot be copied");
    IsrYieldToken(IsrYieldToken &&) = delete("IsrYieldToken cannot be moved");
    IsrYieldToken &operator=(IsrYieldToken &&) = delete("IsrYieldToken cannot be moved");

    IDF_CPP_FORCE_INLINE void request_yield() noexcept { woken_ = 1; }
    [[nodiscard]] IDF_CPP_FORCE_INLINE bool yield_requested() const noexcept { return woken_ != 0; }
    [[nodiscard]] IDF_CPP_FORCE_INLINE int *raw_woken_ptr() noexcept { return &woken_; }

private:
    int woken_{0};
};

/**
 * @brief Zero-overhead compile-time capability token proving execution inside an ISR.
 */
IDF_CPP_EXPORT class IsrContext {
public:
    IsrContext() = delete("IsrContext can only be constructed with an active IsrYieldToken");

    IDF_CPP_FORCE_INLINE constexpr explicit IsrContext(IsrYieldToken &token) noexcept
        : token_(&token) {}

    [[nodiscard]] IDF_CPP_FORCE_INLINE IsrYieldToken &yield_token() const noexcept { return *token_; }
    IDF_CPP_FORCE_INLINE void request_yield() const noexcept { token_->request_yield(); }

private:
    IsrYieldToken *token_;
};

// ---------------------------------------------------------------------------
// IsrCallback<Sig>: Non-Virtual, IRAM-Safe C-ABI Trampoline Callback
// ---------------------------------------------------------------------------

/**
 * @brief Concept enforcing IRAM / Flash-cache safety on ISR callable objects.
 *
 * Rejects polymorphic types (Flash vtables) and non-trivially-copyable objects.
 */
IDF_CPP_EXPORT template <typename F, typename R, typename... Args>
concept IsrSafeCallable = std::is_trivially_copyable_v<std::remove_const_t<F>> &&
                          !std::is_polymorphic_v<std::remove_const_t<F>> &&
                          std::is_nothrow_invocable_r_v<R, F &, IsrContext, Args...>;

namespace detail {

// Internal-linkage (`static`) free templates prevent GCC 15.2.0 COMDAT `.group`
// multi-TU eviction of `.iram1.<COUNTER>` sections (WS 1.1 Probe §5.1).
template <auto Fn, typename R, typename... Args>
static IDF_CPP_IRAM_ATTR R isr_fn_trampoline(void *, IsrContext ctx, Args... args) noexcept {
    if constexpr (std::is_void_v<R>) {
        Fn(ctx, std::forward<Args>(args)...);
    } else {
        return Fn(ctx, std::forward<Args>(args)...);
    }
}

template <typename Callable, typename R, typename... Args>
static IDF_CPP_IRAM_ATTR R isr_obj_trampoline(void *ctx, IsrContext isr, Args... args) noexcept {
    auto *obj = static_cast<Callable *>(ctx);
    if constexpr (std::is_void_v<R>) {
        (*obj)(isr, std::forward<Args>(args)...);
    } else {
        return (*obj)(isr, std::forward<Args>(args)...);
    }
}

template <typename Callable, typename R, typename... Args>
static IDF_CPP_IRAM_ATTR R isr_const_obj_trampoline(void *ctx, IsrContext isr, Args... args) noexcept {
    const auto *obj = static_cast<const Callable *>(ctx);
    if constexpr (std::is_void_v<R>) {
        (*obj)(isr, std::forward<Args>(args)...);
    } else {
        return (*obj)(isr, std::forward<Args>(args)...);
    }
}

} // namespace detail

IDF_CPP_EXPORT template <typename Sig>
class IsrCallback;

/**
 * @brief Non-virtual, trivially copyable 2-word IRAM-safe ISR callback descriptor.
 */
IDF_CPP_EXPORT template <typename R, typename... Args>
class IsrCallback<R(IsrContext, Args...) noexcept> {
public:
    using TrampolineFn = R (*)(void *, IsrContext, Args...) noexcept;

    constexpr IsrCallback() noexcept = default;

    /// Bind an IDF_CPP_IRAM_ATTR free/static function (zero context state).
    template <auto Fn>
        requires std::is_nothrow_invocable_r_v<R, decltype(Fn), IsrContext, Args...>
    [[nodiscard]] IDF_CPP_FORCE_INLINE static constexpr IsrCallback from_function() noexcept {
        return IsrCallback{&detail::isr_fn_trampoline<Fn, R, Args...>, nullptr};
    }

    /// Bind a DRAM/static mutable trivially-copyable, non-polymorphic callable lvalue.
    template <typename Callable>
        requires(!std::is_const_v<Callable> && IsrSafeCallable<Callable, R, Args...>)
    [[nodiscard]] IDF_CPP_FORCE_INLINE static constexpr IsrCallback bind(Callable &state) noexcept {
        return IsrCallback{&detail::isr_obj_trampoline<Callable, R, Args...>,
                           static_cast<void *>(std::addressof(state))};
    }

    /// Bind a DRAM/static const trivially-copyable, non-polymorphic callable lvalue.
    template <typename Callable>
        requires IsrSafeCallable<const Callable, R, Args...>
    [[nodiscard]] IDF_CPP_FORCE_INLINE static constexpr IsrCallback
    bind(const Callable &state) noexcept {
        // Passed through C-ABI void* and immediately restored to `const Callable*`
        // inside isr_const_obj_trampoline without mutating the pointee.
        return IsrCallback{&detail::isr_const_obj_trampoline<Callable, R, Args...>,
                           const_cast<void *>(static_cast<const void *>(std::addressof(state)))};
    }

    template <typename Callable>
    static auto bind(const Callable &&) =
        delete("IsrCallback::bind requires a DRAM/static lvalue whose lifetime outlives ISR "
               "registration");

    [[nodiscard]] IDF_CPP_FORCE_INLINE constexpr bool is_bound() const noexcept {
        return trampoline_ != nullptr;
    }
    [[nodiscard]] IDF_CPP_FORCE_INLINE constexpr explicit operator bool() const noexcept {
        return is_bound();
    }

    [[nodiscard]] IDF_CPP_FORCE_INLINE constexpr TrampolineFn trampoline() const noexcept {
        return trampoline_;
    }
    [[nodiscard]] IDF_CPP_FORCE_INLINE constexpr void *context() const noexcept { return context_; }

    IDF_CPP_FORCE_INLINE R invoke(IsrContext ctx, Args... args) const noexcept {
        if constexpr (std::is_void_v<R>) {
            if (trampoline_ != nullptr) {
                trampoline_(context_, ctx, std::forward<Args>(args)...);
            }
        } else {
            return trampoline_(context_, ctx, std::forward<Args>(args)...);
        }
    }

private:
    IDF_CPP_FORCE_INLINE constexpr IsrCallback(TrampolineFn fn, void *ctx) noexcept
        : trampoline_(fn), context_(ctx) {}

    TrampolineFn trampoline_{nullptr};
    void *context_{nullptr};
};

/// Non-noexcept spelling forwards to the canonical noexcept ISR callback contract.
IDF_CPP_EXPORT template <typename R, typename... Args>
class IsrCallback<R(IsrContext, Args...)> : public IsrCallback<R(IsrContext, Args...) noexcept> {
public:
    using Base = IsrCallback<R(IsrContext, Args...) noexcept>;
    using Base::Base;
    IDF_CPP_FORCE_INLINE constexpr IsrCallback(const Base &base) noexcept : Base(base) {}
};

static_assert(sizeof(IsrCallback<void(IsrContext) noexcept>) == 2U * sizeof(void *),
              "IsrCallback must be exactly 2 pointers wide");
static_assert(std::is_trivially_copyable_v<IsrCallback<void(IsrContext) noexcept>>,
              "IsrCallback must remain trivially copyable");

} // namespace idf_cpp::core

namespace idf_cpp {

IDF_CPP_EXPORT using core::FunctionRef;
IDF_CPP_EXPORT using core::IsrCallback;
IDF_CPP_EXPORT using core::IsrContext;
IDF_CPP_EXPORT using core::IsrSafeCallable;
IDF_CPP_EXPORT using core::IsrYieldToken;
IDF_CPP_EXPORT using core::TaskCallback;
IDF_CPP_EXPORT using core::nontype;
IDF_CPP_EXPORT using core::nontype_t;

} // namespace idf
