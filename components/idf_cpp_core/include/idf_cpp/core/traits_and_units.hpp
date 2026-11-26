#pragma once

/**
 * @file traits_and_units.hpp
 * @brief Type-safe bitmask Flags<E>, deducing-this StrongValue<Tag, Rep>,
 *        canonical strong units, and noexcept ScopeExit<F> (Archetype 5).
 */

#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/export.hpp"

namespace idf_cpp::core {

// ---------------------------------------------------------------------------
// Type-Safe Bitmask Flags<E>
// ---------------------------------------------------------------------------

/// Opt-in customization point enabling Flags<E> and bitwise operators for unsigned scoped enum E.
IDF_CPP_EXPORT template <typename E>
inline constexpr bool enable_bitmask_operators = false; // NOLINT(readability-identifier-naming)

IDF_CPP_EXPORT template <typename E>
concept BitmaskEnum = std::is_enum_v<E> && std::is_unsigned_v<std::underlying_type_t<E>> &&
                      enable_bitmask_operators<E>;

/// Zero-overhead unsigned bitmask wrapper; bitwise ops on E always yield Flags<E>, never out-of-range E.
IDF_CPP_EXPORT template <BitmaskEnum E>
class Flags {
public:
    using Enum = E;
    using Underlying = std::underlying_type_t<E>;

    constexpr Flags() noexcept = default;
    constexpr Flags(E bit) noexcept : bits_(static_cast<Underlying>(bit)) {}

    [[nodiscard]] static constexpr Flags from_bits(Underlying raw) noexcept {
        return Flags{raw, FromBitsTag{}};
    }

    [[nodiscard]] constexpr Underlying bits() const noexcept { return bits_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return bits_ == 0U; }
    [[nodiscard]] constexpr bool any() const noexcept { return bits_ != 0U; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return any(); }

    [[nodiscard]] constexpr bool test(E bit) const noexcept {
        const auto mask = static_cast<Underlying>(bit);
        return (bits_ & mask) == mask && mask != 0U;
    }

    [[nodiscard]] constexpr bool has_any(Flags other) const noexcept {
        return (bits_ & other.bits_) != 0U;
    }

    [[nodiscard]] constexpr bool has_all(Flags other) const noexcept {
        return (bits_ & other.bits_) == other.bits_;
    }

    constexpr Flags &set(E bit) noexcept {
        bits_ = static_cast<Underlying>(bits_ | static_cast<Underlying>(bit));
        return *this;
    }

    constexpr Flags &clear(E bit) noexcept {
        bits_ = static_cast<Underlying>(bits_ & static_cast<Underlying>(~static_cast<Underlying>(bit)));
        return *this;
    }

    constexpr Flags &toggle(E bit) noexcept {
        bits_ = static_cast<Underlying>(bits_ ^ static_cast<Underlying>(bit));
        return *this;
    }

    constexpr Flags &operator|=(Flags rhs) noexcept {
        bits_ = static_cast<Underlying>(bits_ | rhs.bits_);
        return *this;
    }

    constexpr Flags &operator&=(Flags rhs) noexcept {
        bits_ = static_cast<Underlying>(bits_ & rhs.bits_);
        return *this;
    }

    constexpr Flags &operator^=(Flags rhs) noexcept {
        bits_ = static_cast<Underlying>(bits_ ^ rhs.bits_);
        return *this;
    }

    [[nodiscard]] friend constexpr Flags operator|(Flags lhs, Flags rhs) noexcept {
        return Flags::from_bits(static_cast<Underlying>(lhs.bits_ | rhs.bits_));
    }

    [[nodiscard]] friend constexpr Flags operator&(Flags lhs, Flags rhs) noexcept {
        return Flags::from_bits(static_cast<Underlying>(lhs.bits_ & rhs.bits_));
    }

    [[nodiscard]] friend constexpr Flags operator^(Flags lhs, Flags rhs) noexcept {
        return Flags::from_bits(static_cast<Underlying>(lhs.bits_ ^ rhs.bits_));
    }

    [[nodiscard]] friend constexpr Flags operator~(Flags val) noexcept {
        return Flags::from_bits(static_cast<Underlying>(~val.bits_));
    }

    [[nodiscard]] friend constexpr bool operator==(Flags, Flags) noexcept = default;

private:
    struct FromBitsTag {};
    constexpr explicit Flags(Underlying raw, FromBitsTag) noexcept : bits_(raw) {}

    Underlying bits_{0U};
};

IDF_CPP_EXPORT template <BitmaskEnum E>
[[nodiscard]] constexpr Flags<E> operator|(E lhs, E rhs) noexcept {
    return Flags<E>{lhs} | Flags<E>{rhs};
}

IDF_CPP_EXPORT template <BitmaskEnum E>
[[nodiscard]] constexpr Flags<E> operator&(E lhs, E rhs) noexcept {
    return Flags<E>{lhs} & Flags<E>{rhs};
}

IDF_CPP_EXPORT template <BitmaskEnum E>
[[nodiscard]] constexpr Flags<E> operator^(E lhs, E rhs) noexcept {
    return Flags<E>{lhs} ^ Flags<E>{rhs};
}

IDF_CPP_EXPORT template <BitmaskEnum E>
[[nodiscard]] constexpr Flags<E> operator~(E val) noexcept {
    return ~Flags<E>{val};
}

// ---------------------------------------------------------------------------
// StrongValue<Tag, Rep> (C++26 Deducing This, P0847) & Strong Units
// ---------------------------------------------------------------------------

/// Opt-in trait enabling same-unit +, -, *, / on StrongValue<Tag, Rep>.
IDF_CPP_EXPORT template <typename Tag>
inline constexpr bool enable_strong_arithmetic = false; // NOLINT(readability-identifier-naming)

IDF_CPP_EXPORT template <typename Tag, typename Rep>
    requires std::is_arithmetic_v<Rep>
class StrongValue {
public:
    using TagType = Tag;
    using ValueType = Rep;

    constexpr StrongValue() noexcept = default;
    constexpr explicit StrongValue(Rep value) noexcept : value_(value) {}

    template <typename U>
        requires(!std::same_as<std::remove_cvref_t<U>, Rep> && std::is_floating_point_v<U> &&
                 std::is_integral_v<Rep>)
    explicit StrongValue(U) = delete("narrowing floating-point conversion to integral unit");

    /// C++26 deducing-this accessor preserving value category and constness.
    template <typename Self>
    [[nodiscard]] constexpr auto &&raw(this Self &&self) noexcept {
        return std::forward_like<Self>(self.value_);
    }

    [[nodiscard]] friend constexpr bool operator==(StrongValue, StrongValue) noexcept = default;
    [[nodiscard]] friend constexpr std::compare_three_way_result_t<Rep>
    operator<=>(StrongValue, StrongValue) noexcept = default;

    constexpr StrongValue &operator+=(StrongValue rhs) noexcept
        requires(enable_strong_arithmetic<Tag>)
    {
        value_ = static_cast<Rep>(value_ + rhs.value_);
        return *this;
    }

    constexpr StrongValue &operator-=(StrongValue rhs) noexcept
        requires(enable_strong_arithmetic<Tag>)
    {
        value_ = static_cast<Rep>(value_ - rhs.value_);
        return *this;
    }

    [[nodiscard]] friend constexpr StrongValue operator+(StrongValue lhs,
                                                         StrongValue rhs) noexcept
        requires(enable_strong_arithmetic<Tag>)
    {
        return StrongValue{static_cast<Rep>(lhs.value_ + rhs.value_)};
    }

    [[nodiscard]] friend constexpr StrongValue operator-(StrongValue lhs,
                                                         StrongValue rhs) noexcept
        requires(enable_strong_arithmetic<Tag>)
    {
        return StrongValue{static_cast<Rep>(lhs.value_ - rhs.value_)};
    }

    [[nodiscard]] friend constexpr StrongValue operator*(StrongValue lhs, Rep scalar) noexcept
        requires(enable_strong_arithmetic<Tag>)
    {
        return StrongValue{static_cast<Rep>(lhs.value_ * scalar)};
    }

    [[nodiscard]] friend constexpr StrongValue operator*(Rep scalar, StrongValue rhs) noexcept
        requires(enable_strong_arithmetic<Tag>)
    {
        return StrongValue{static_cast<Rep>(scalar * rhs.value_)};
    }

    [[nodiscard]] friend constexpr StrongValue operator/(StrongValue lhs, Rep scalar) noexcept
        requires(enable_strong_arithmetic<Tag>)
    {
        return StrongValue{static_cast<Rep>(lhs.value_ / scalar)};
    }

private:
    Rep value_{};
};

namespace detail {
struct HzTag {};
struct KHzTag {};
struct MHzTag {};
struct BaudTag {};
struct BytesTag {};
struct GpioPinTag {};
struct MillivoltsTag {};
struct MicrovoltsTag {};
struct PercentTag {};
struct DecibelMilliwattsTag {};
} // namespace detail

// NOLINTBEGIN(readability-identifier-naming)
template <>
inline constexpr bool enable_strong_arithmetic<detail::HzTag> = true;
template <>
inline constexpr bool enable_strong_arithmetic<detail::KHzTag> = true;
template <>
inline constexpr bool enable_strong_arithmetic<detail::MHzTag> = true;
template <>
inline constexpr bool enable_strong_arithmetic<detail::BaudTag> = true;
template <>
inline constexpr bool enable_strong_arithmetic<detail::BytesTag> = true;
template <>
inline constexpr bool enable_strong_arithmetic<detail::MillivoltsTag> = true;
template <>
inline constexpr bool enable_strong_arithmetic<detail::MicrovoltsTag> = true;
template <>
inline constexpr bool enable_strong_arithmetic<detail::PercentTag> = true;
template <>
inline constexpr bool enable_strong_arithmetic<detail::DecibelMilliwattsTag> = true;
// NOLINTEND(readability-identifier-naming)
// GpioPin intentionally has enable_strong_arithmetic == false.

IDF_CPP_EXPORT using Hz = StrongValue<detail::HzTag, uint32_t>;
IDF_CPP_EXPORT using Baud = StrongValue<detail::BaudTag, uint32_t>;
IDF_CPP_EXPORT using Bytes = StrongValue<detail::BytesTag, std::size_t>;
IDF_CPP_EXPORT using Millivolts = StrongValue<detail::MillivoltsTag, int32_t>;
IDF_CPP_EXPORT using Microvolts = StrongValue<detail::MicrovoltsTag, int32_t>;
IDF_CPP_EXPORT using Percent = StrongValue<detail::PercentTag, uint8_t>;
IDF_CPP_EXPORT using DecibelMilliwatts = StrongValue<detail::DecibelMilliwattsTag, int16_t>;

IDF_CPP_EXPORT struct KHz : StrongValue<detail::KHzTag, uint32_t> {
    using StrongValue::StrongValue;

    [[nodiscard]] constexpr uint64_t to_hz_u64() const noexcept {
        return static_cast<uint64_t>(raw()) * 1'000ULL;
    }

    /// Valid for frequencies <= 4,294,967 KHz.
    [[nodiscard]] constexpr Hz to_hz() const noexcept {
        return Hz{static_cast<uint32_t>(raw() * 1'000U)};
    }
};

IDF_CPP_EXPORT struct MHz : StrongValue<detail::MHzTag, uint32_t> {
    using StrongValue::StrongValue;

    [[nodiscard]] constexpr uint64_t to_hz_u64() const noexcept {
        return static_cast<uint64_t>(raw()) * 1'000'000ULL;
    }

    [[nodiscard]] constexpr KHz to_khz() const noexcept {
        return KHz{static_cast<uint32_t>(raw() * 1'000U)};
    }

    /// Valid for frequencies <= 4,294 MHz.
    [[nodiscard]] constexpr Hz to_hz() const noexcept {
        return Hz{static_cast<uint32_t>(raw() * 1'000'000U)};
    }
};

/// Non-arithmetic GPIO pin ID (mirrors GPIO_NUM_NC == -1 via nc()).
IDF_CPP_EXPORT struct GpioPin : StrongValue<detail::GpioPinTag, int32_t> {
    using StrongValue::StrongValue;

    [[nodiscard]] static constexpr GpioPin nc() noexcept { return GpioPin{-1}; }
    [[nodiscard]] constexpr bool is_connected() const noexcept { return raw() >= 0; }
};

// ---------------------------------------------------------------------------
// ScopeExit<F> (noexcept move-only RAII scope guard)
// ---------------------------------------------------------------------------

/**
 * @brief Zero-overhead, move-only RAII scope-exit cleanup guard.
 */
IDF_CPP_EXPORT template <typename F>
    requires(std::is_nothrow_invocable_v<F &> && std::is_nothrow_move_constructible_v<F>)
class [[nodiscard]] ScopeExit {
public:
    constexpr explicit ScopeExit(F &&fn) noexcept : func_(std::move(fn)), active_(true) {}
    constexpr explicit ScopeExit(const F &fn) noexcept(std::is_nothrow_copy_constructible_v<F>)
        requires std::is_nothrow_copy_constructible_v<F>
        : func_(fn), active_(true) {}

    ScopeExit(const ScopeExit &) = delete("ScopeExit is move-only to guarantee single execution");
    ScopeExit &operator=(const ScopeExit &) =
        delete("ScopeExit is move-only to guarantee single execution");
    ScopeExit &operator=(ScopeExit &&) = delete("ScopeExit cannot be move-assigned");

    constexpr ScopeExit(ScopeExit &&other) noexcept
        : func_(std::move(other.func_)), active_(std::exchange(other.active_, false)) {}

    constexpr ~ScopeExit() noexcept {
        if (active_) {
            func_();
        }
    }

    constexpr void release() noexcept { active_ = false; }
    [[nodiscard]] constexpr bool is_active() const noexcept { return active_; }

private:
    F func_;
    bool active_{false};
};

template <typename F>
ScopeExit(F) -> ScopeExit<std::decay_t<F>>;

IDF_CPP_EXPORT template <typename F>
[[nodiscard]] constexpr auto make_scope_exit(F &&fn) noexcept {
    return ScopeExit<std::decay_t<F>>{std::forward<F>(fn)};
}

} // namespace idf_cpp::core

namespace idf_cpp {

IDF_CPP_EXPORT using core::Baud;
IDF_CPP_EXPORT using core::BitmaskEnum;
IDF_CPP_EXPORT using core::Bytes;
IDF_CPP_EXPORT using core::DecibelMilliwatts;
IDF_CPP_EXPORT using core::Flags;
IDF_CPP_EXPORT using core::GpioPin;
IDF_CPP_EXPORT using core::Hz;
IDF_CPP_EXPORT using core::KHz;
IDF_CPP_EXPORT using core::MHz;
IDF_CPP_EXPORT using core::Microvolts;
IDF_CPP_EXPORT using core::Millivolts;
IDF_CPP_EXPORT using core::Percent;
IDF_CPP_EXPORT using core::ScopeExit;
IDF_CPP_EXPORT using core::StrongValue;
IDF_CPP_EXPORT using core::enable_bitmask_operators;
IDF_CPP_EXPORT using core::enable_strong_arithmetic;
IDF_CPP_EXPORT using core::make_scope_exit;
IDF_CPP_EXPORT using core::operator|;
IDF_CPP_EXPORT using core::operator&;
IDF_CPP_EXPORT using core::operator^;
IDF_CPP_EXPORT using core::operator~;

} // namespace idf
