// Leg 3 Independent Archetype Contract & Negative Compile-Time Proof Suite (ADR-007)
// Covers all 12 core archetypes across export, result, traits_and_units, string_and_bytes,
// handle, callback_and_isr, dma_and_event_concepts, soc_caps, and log (no <format> bloat).

#include <array>
#include <compare>
#include <concepts>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"
#include "esp_log_config.h"
#include "esp_log_level.h"
#include "idf_cpp/idf_cpp.hpp"
#include "unity.h"

namespace {

// ===========================================================================
// 1. export.hpp: Version, VerificationTier, Placement Macros
// ===========================================================================
static_assert(idf_cpp::idf_version() ==
              idf_cpp::Version{ESP_IDF_VERSION_MAJOR, ESP_IDF_VERSION_MINOR, ESP_IDF_VERSION_PATCH});
static_assert(idf_cpp::library_version() ==
              idf_cpp::Version{IDF_CPP_VERSION_MAJOR, IDF_CPP_VERSION_MINOR,
                           IDF_CPP_VERSION_PATCH});
static_assert(idf_cpp::Version{1, 2, 3} == idf_cpp::Version{1, 2, 3});
static_assert(idf_cpp::Version{1, 2, 3} < idf_cpp::Version{1, 2, 4});
static_assert(idf_cpp::Version{1, 2, 3} < idf_cpp::Version{1, 3, 0});
static_assert(idf_cpp::Version{1, 9, 9} < idf_cpp::Version{2, 0, 0});
static_assert((idf_cpp::Version{1, 2, 3} <=> idf_cpp::Version{1, 2, 3}) == std::strong_ordering::equal);
static_assert(idf_cpp::Version{1, 2, 3}.packed() < idf_cpp::Version{1, 2, 4}.packed());
static_assert(idf_cpp::Version{1, 2, 3}.packed() < idf_cpp::Version{2, 0, 0}.packed());
static_assert(static_cast<uint8_t>(idf_cpp::VerificationTier::HilS0) == 0U);
static_assert(static_cast<uint8_t>(idf_cpp::VerificationTier::CompileS1) == 1U);
static_assert(static_cast<uint8_t>(idf_cpp::VerificationTier::Qemu) == 2U);

// ===========================================================================
// 2. result.hpp: Error, errc, DomainErrorConvertible, Result<T>, Status
// ===========================================================================
template <typename T>
concept CanBoolCast = requires(T e) { static_cast<bool>(e); };

static_assert(sizeof(idf_cpp::Error) == sizeof(esp_err_t));
static_assert(std::is_trivially_copyable_v<idf_cpp::Error>);
static_assert(!CanBoolCast<idf_cpp::Error>, "Error must intentionally omit operator bool()");
static_assert(!std::is_convertible_v<idf_cpp::Error, bool>);
static_assert(!std::is_convertible_v<esp_err_t, idf_cpp::Error>,
              "Error(esp_err_t) must remain explicit");

static_assert(idf_cpp::Error::ok().is_ok() && !idf_cpp::Error::ok().is_error());
static_assert(!idf_cpp::Error::fail().is_ok() && idf_cpp::Error::fail().is_error());
static_assert(idf_cpp::errc::ok == ESP_OK);
static_assert(idf_cpp::errc::fail == ESP_FAIL);
static_assert(idf_cpp::errc::no_mem == ESP_ERR_NO_MEM);
static_assert(idf_cpp::errc::invalid_arg == ESP_ERR_INVALID_ARG);
static_assert(idf_cpp::errc::invalid_state == ESP_ERR_INVALID_STATE);
static_assert(idf_cpp::errc::invalid_size == ESP_ERR_INVALID_SIZE);
static_assert(idf_cpp::errc::not_found == ESP_ERR_NOT_FOUND);
static_assert(idf_cpp::errc::not_supported == ESP_ERR_NOT_SUPPORTED);
static_assert(idf_cpp::errc::timeout == ESP_ERR_TIMEOUT);
static_assert(idf_cpp::errc::invalid_response == ESP_ERR_INVALID_RESPONSE);
static_assert(idf_cpp::errc::invalid_crc == ESP_ERR_INVALID_CRC);
static_assert(idf_cpp::errc::invalid_version == ESP_ERR_INVALID_VERSION);
static_assert(idf_cpp::errc::invalid_mac == ESP_ERR_INVALID_MAC);
static_assert(idf_cpp::errc::not_finished == ESP_ERR_NOT_FINISHED);
static_assert(idf_cpp::errc::not_allowed == ESP_ERR_NOT_ALLOWED);

static_assert(idf_cpp::Error::ok() == idf_cpp::errc::ok);
static_assert(idf_cpp::Error::fail() == idf_cpp::errc::fail);
static_assert(idf_cpp::Error::no_mem() == idf_cpp::errc::no_mem);
static_assert(idf_cpp::Error::invalid_arg() == idf_cpp::errc::invalid_arg);
static_assert(idf_cpp::Error::invalid_state() == idf_cpp::errc::invalid_state);
static_assert(idf_cpp::Error::invalid_size() == idf_cpp::errc::invalid_size);
static_assert(idf_cpp::Error::not_found() == idf_cpp::errc::not_found);
static_assert(idf_cpp::Error::not_supported() == idf_cpp::errc::not_supported);
static_assert(idf_cpp::Error::timeout() == idf_cpp::errc::timeout);
static_assert(idf_cpp::Error::invalid_response() == idf_cpp::errc::invalid_response);
static_assert(idf_cpp::Error::invalid_crc() == idf_cpp::errc::invalid_crc);
static_assert(idf_cpp::Error::invalid_version() == idf_cpp::errc::invalid_version);
static_assert(idf_cpp::Error::invalid_mac() == idf_cpp::errc::invalid_mac);
static_assert(idf_cpp::Error::not_finished() == idf_cpp::errc::not_finished);
static_assert(idf_cpp::Error::not_allowed() == idf_cpp::errc::not_allowed);

struct MemberDomainErr {
    esp_err_t code{ESP_ERR_INVALID_CRC};
    [[nodiscard]] constexpr idf_cpp::Error to_error() const noexcept {
        return idf_cpp::Error{code};
    }
};

struct NonTrivialDomainErr {
    ~NonTrivialDomainErr() {}
    [[nodiscard]] idf_cpp::Error to_error() const noexcept {
        return idf_cpp::Error::fail();
    }
};

struct ThrowingDomainErr {
    [[nodiscard]] idf_cpp::Error to_error() const {
        return idf_cpp::Error::fail();
    }
};

namespace adl_err_ns {
struct AdlDomainErr {
    esp_err_t raw{ESP_ERR_TIMEOUT};
};
[[nodiscard]] constexpr idf_cpp::Error to_idf_error(const AdlDomainErr &e) noexcept {
    return idf_cpp::Error{e.raw};
}
} // namespace adl_err_ns

static_assert(idf_cpp::DomainErrorConvertible<MemberDomainErr>);
static_assert(idf_cpp::DomainErrorConvertible<adl_err_ns::AdlDomainErr>);
static_assert(!idf_cpp::DomainErrorConvertible<NonTrivialDomainErr>);
static_assert(!idf_cpp::DomainErrorConvertible<ThrowingDomainErr>);
static_assert(!idf_cpp::DomainErrorConvertible<int>);
static_assert(idf_cpp::to_error(MemberDomainErr{ESP_ERR_INVALID_CRC}) == idf_cpp::errc::invalid_crc);
static_assert(idf_cpp::to_error(adl_err_ns::AdlDomainErr{ESP_ERR_TIMEOUT}) == idf_cpp::errc::timeout);
static_assert(idf_cpp::to_result(ESP_OK, 77).has_value());
static_assert(!idf_cpp::to_result(ESP_ERR_NO_MEM, 77).has_value());

// ===========================================================================
// 3. traits_and_units.hpp: Flags<E>, StrongValue, Units, ScopeExit
// ===========================================================================
enum class GoodFlag : uint32_t {
    Read = 1U << 0,
    Write = 1U << 1,
    Exec = 1U << 2,
};

enum class PlainEnum : uint32_t {
    One = 1U,
    Two = 2U,
};

enum class SignedOptedEnum : int32_t {
    Neg = -1,
    Pos = 1,
};

} // namespace

template <>
inline constexpr bool idf_cpp::core::enable_bitmask_operators<GoodFlag> = true;

template <>
inline constexpr bool idf_cpp::core::enable_bitmask_operators<SignedOptedEnum> = true;

namespace {

using idf_cpp::core::operator|;
using idf_cpp::core::operator&;
using idf_cpp::core::operator^;
using idf_cpp::core::operator~;

template <typename E>
concept CanInstantiateFlags = requires { typename idf_cpp::Flags<E>; };
template <typename E>
concept CanBitwiseOr = requires(E a, E b) { a | b; };
template <typename E>
concept CanBitwiseAnd = requires(E a, E b) { a & b; };
template <typename E>
concept CanBitwiseXor = requires(E a, E b) { a ^ b; };
template <typename E>
concept CanBitwiseNot = requires(E a) { ~a; };

static_assert(idf_cpp::BitmaskEnum<GoodFlag>);
static_assert(!idf_cpp::BitmaskEnum<PlainEnum>);
static_assert(!idf_cpp::BitmaskEnum<SignedOptedEnum>);
static_assert(!CanInstantiateFlags<PlainEnum>);
static_assert(!CanInstantiateFlags<SignedOptedEnum>);
static_assert(!CanBitwiseOr<PlainEnum>);
static_assert(!CanBitwiseOr<SignedOptedEnum>);
static_assert(!CanBitwiseAnd<PlainEnum>);
static_assert(!CanBitwiseXor<PlainEnum>);
static_assert(!CanBitwiseNot<PlainEnum>);
static_assert(std::same_as<decltype(GoodFlag::Read | GoodFlag::Write), idf_cpp::Flags<GoodFlag>>);
static_assert(std::same_as<decltype(GoodFlag::Read & GoodFlag::Write), idf_cpp::Flags<GoodFlag>>);
static_assert(std::same_as<decltype(GoodFlag::Read ^ GoodFlag::Write), idf_cpp::Flags<GoodFlag>>);
static_assert(std::same_as<decltype(~GoodFlag::Read), idf_cpp::Flags<GoodFlag>>);
static_assert((GoodFlag::Read | GoodFlag::Write).has_all(GoodFlag::Read | GoodFlag::Write));
static_assert((GoodFlag::Read | GoodFlag::Write).has_any(GoodFlag::Write | GoodFlag::Exec));
static_assert(!(GoodFlag::Read | GoodFlag::Write).has_all(GoodFlag::Read | GoodFlag::Exec));
static_assert(((GoodFlag::Read | GoodFlag::Write) & GoodFlag::Read) == idf_cpp::Flags<GoodFlag>{GoodFlag::Read});
static_assert(((GoodFlag::Read ^ GoodFlag::Write) & GoodFlag::Exec).empty());
static_assert((~GoodFlag::Read).test(GoodFlag::Write));

// StrongValue deducing-this raw() value category preservation & cross-unit prevention
constexpr bool check_strong_value_constexpr() noexcept {
    idf_cpp::Hz freq{1'000'000U};
    const idf_cpp::Hz cfreq{2'000'000U};
    static_assert(std::same_as<decltype(freq.raw()), uint32_t &>);
    static_assert(std::same_as<decltype(cfreq.raw()), const uint32_t &>);
    static_assert(std::same_as<decltype(idf_cpp::Hz{10U}.raw()), uint32_t &&>);
    static_assert(std::same_as<decltype(std::move(cfreq).raw()), const uint32_t &&>);
    freq.raw() += 500U;
    return freq == idf_cpp::Hz{1'000'500U};
}
static_assert(check_strong_value_constexpr());

template <typename A, typename B>
concept CanAdd = requires(A a, B b) { a + b; };
template <typename A, typename B>
concept CanSub = requires(A a, B b) { a - b; };
template <typename A, typename B>
concept CanEq = requires(A a, B b) { a == b; };
template <typename A>
concept CanAddAssign = requires(A a) { a += a; };
template <typename A>
concept CanMulScalar = requires(A a) { a * 2; };
template <typename Unit, typename Arg>
concept CanConstructUnit = requires(Arg v) { Unit{v}; };
template <typename Unit, typename Arg>
concept CanConstructUnitParen = requires(Arg v) { Unit(v); };

static_assert(!CanAdd<idf_cpp::Hz, idf_cpp::Baud>);
static_assert(!CanEq<idf_cpp::Hz, idf_cpp::Baud>);
static_assert(!CanConstructUnit<idf_cpp::Hz, double>,
              "Floating-point narrowing to integral unit must fail");
static_assert(!CanConstructUnitParen<idf_cpp::Hz, double>,
              "Deleted float constructor must reject parenthesized narrowing too");
static_assert(!CanAdd<idf_cpp::GpioPin, idf_cpp::GpioPin>);
static_assert(!CanSub<idf_cpp::GpioPin, idf_cpp::GpioPin>);
static_assert(!CanAddAssign<idf_cpp::GpioPin>);
static_assert(!CanMulScalar<idf_cpp::GpioPin>);
static_assert(idf_cpp::GpioPin::nc().raw() == -1);
static_assert(!idf_cpp::GpioPin::nc().is_connected());
static_assert(idf_cpp::GpioPin{4}.is_connected());

static_assert(idf_cpp::KHz{400U}.to_hz() == idf_cpp::Hz{400'000U});
static_assert(idf_cpp::KHz{5'000'000U}.to_hz_u64() == 5'000'000'000ULL);
static_assert(idf_cpp::MHz{80U}.to_khz() == idf_cpp::KHz{80'000U});
static_assert(idf_cpp::MHz{80U}.to_hz() == idf_cpp::Hz{80'000'000U});
static_assert(idf_cpp::MHz{5'000U}.to_hz_u64() == 5'000'000'000ULL);
static_assert((idf_cpp::Hz{100U} + idf_cpp::Hz{50U}) == idf_cpp::Hz{150U});
static_assert((idf_cpp::Hz{100U} * 3U) == idf_cpp::Hz{300U});
static_assert((3U * idf_cpp::Hz{100U}) == idf_cpp::Hz{300U});
static_assert((idf_cpp::Hz{300U} / 3U) == idf_cpp::Hz{100U});

// ScopeExit move-only contract
static_assert(!std::copy_constructible<idf_cpp::ScopeExit<decltype([]() noexcept {})>>);
static_assert(!std::is_copy_assignable_v<idf_cpp::ScopeExit<decltype([]() noexcept {})>>);
static_assert(!std::is_move_assignable_v<idf_cpp::ScopeExit<decltype([]() noexcept {})>>);
static_assert(std::move_constructible<idf_cpp::ScopeExit<decltype([]() noexcept {})>>);

// ===========================================================================
// 4. string_and_bytes.hpp: FixedString, zstring_view, MacAddress
// ===========================================================================
template <std::size_t N>
concept CanFixedString = requires { typename idf_cpp::FixedString<N>; };

static_assert(!CanFixedString<0U>);
constexpr idf_cpp::FixedString kFixedTag{"WIFI"};
static_assert(sizeof(kFixedTag.data) == 5U);
static_assert(kFixedTag.capacity() == 4U);
static_assert(kFixedTag.size() == 4U);
static_assert(!kFixedTag.empty());
static_assert(kFixedTag.view() == std::string_view{"WIFI"});
static_assert(idf_cpp::FixedString{""}.empty());

template <typename T>
concept CanConstructZsv = requires(T &&v) { idf_cpp::zstring_view{std::forward<T>(v)}; };

static_assert(!CanConstructZsv<std::string_view>);
static_assert(!std::constructible_from<idf_cpp::zstring_view, std::string_view>);
static_assert(!CanConstructZsv<std::nullptr_t>);
static_assert(!std::constructible_from<idf_cpp::zstring_view, std::nullptr_t>);
static_assert(!CanConstructZsv<const char *>);
static_assert(!CanConstructZsv<char *>);
static_assert(!CanConstructZsv<char (&)[16]>,
              "Mutable runtime char[N] arrays must be rejected at compile time");

struct StringLikeDummy {
    const char *ptr{"dummy"};
    std::size_t len{5U};
    [[nodiscard]] const char *c_str() const noexcept {
        return ptr;
    }
    [[nodiscard]] std::size_t size() const noexcept {
        return len;
    }
};

constexpr idf_cpp::zstring_view kLitView{"esp32_cpp"};
constexpr idf_cpp::zstring_view kFixedView{kFixedTag};
static_assert(kLitView.size() == 11U);
static_assert(kFixedView == std::string_view{"WIFI"});
static_assert(std::same_as<decltype(kLitView.remove_prefix(6U)), idf_cpp::zstring_view>);
static_assert(kLitView.remove_prefix(6U) == std::string_view{"cpp"});
static_assert(std::same_as<decltype(kLitView.substr(0U, 5U)), std::string_view>);
static_assert(kLitView.substr(0U, 5U) == std::string_view{"esp32"});
static_assert(idf_cpp::zstring_view::from_c_str(nullptr).empty());
static_assert(!idf_cpp::zstring_view::try_from_c_str(nullptr).has_value());
static_assert(idf_cpp::zstring_view::try_from_c_str("ok").has_value());

constexpr auto kParsedMac = idf_cpp::MacAddress::parse("0a:1B:2c:3D:4e:5F");
static_assert(kParsedMac.has_value());
static_assert(kParsedMac->to_fixed_string(':', true).view() ==
              std::string_view{"0A:1B:2C:3D:4E:5F"});
static_assert(kParsedMac->to_fixed_string('-', false).view() ==
              std::string_view{"0a-1b-2c-3d-4e-5f"});
static_assert(!idf_cpp::MacAddress::parse("0A:1B-2C:3D:4E:5F").has_value());
static_assert(!idf_cpp::MacAddress::parse("ZZ:1B:2C:3D:4E:5F").has_value());

// ===========================================================================
// 5. handle.hpp: UniqueHandle, TypestateHandle, ParentAnchor, ChildHandle
// ===========================================================================
struct StatelessPtrTraits {
    using Pointer = void *;
    static constexpr Pointer invalid() noexcept {
        return nullptr;
    }
    void destroy(Pointer) noexcept {}
};

static_assert(sizeof(idf_cpp::UniqueHandle<StatelessPtrTraits>) == sizeof(void *),
              "[[no_unique_address]] must preserve zero size overhead for stateless traits");
static_assert(!std::copy_constructible<idf_cpp::UniqueHandle<StatelessPtrTraits>>);
static_assert(!std::is_copy_assignable_v<idf_cpp::UniqueHandle<StatelessPtrTraits>>);
static_assert(std::is_trivially_copyable_v<idf_cpp::BorrowedHandle<StatelessPtrTraits>>);

struct TrackedHandleState {
    int destroy_count{0};
    int last_destroyed_id{0};
    int state_a_destroy_count{0};
    int state_b_destroy_count{0};
    int fallback_destroy_count{0};
};

struct TrackedPtrTraits {
    using Pointer = int;
    TrackedHandleState *tracker{nullptr};

    static constexpr Pointer invalid() noexcept {
        return -1;
    }
    void destroy(Pointer p) noexcept {
        if (tracker != nullptr) {
            ++tracker->destroy_count;
            tracker->last_destroyed_id = p;
        }
    }
};

struct StateInit {};
struct StateConfigured {};
struct StateRunning {};

struct PerStateTraits {
    using Pointer = int;
    TrackedHandleState *tracker{nullptr};

    static constexpr Pointer invalid() noexcept {
        return -1;
    }
    void destroy(StateInit, Pointer p) noexcept {
        if (tracker != nullptr) {
            ++tracker->state_a_destroy_count;
            tracker->last_destroyed_id = p;
        }
    }
    void destroy(StateConfigured, Pointer p) noexcept {
        if (tracker != nullptr) {
            ++tracker->state_b_destroy_count;
            tracker->last_destroyed_id = p;
        }
    }
    void destroy(Pointer p) noexcept {
        if (tracker != nullptr) {
            ++tracker->fallback_destroy_count;
            tracker->last_destroyed_id = p;
        }
    }
};

template <typename H>
concept CanLvalueTransition = requires(H &h) {
    h.template transition<StateConfigured>([](int) noexcept { return idf_cpp::Status{}; });
};
template <typename H>
concept CanLvalueTransitionPreserving = requires(H &h) {
    h.template transition_preserving<StateConfigured>([](int) noexcept { return idf_cpp::Status{}; });
};
template <typename H, typename Fn>
concept CanRvalueTransitionWith = requires(H h, Fn fn) {
    std::move(h).template transition<StateConfigured>(fn);
};

static_assert(!CanLvalueTransition<idf_cpp::TypestateHandle<PerStateTraits, StateInit>>,
              "TypestateHandle::transition must reject lvalues without std::move");
static_assert(!CanLvalueTransitionPreserving<idf_cpp::TypestateHandle<PerStateTraits, StateInit>>,
              "TypestateHandle::transition_preserving must reject lvalues without std::move");
static_assert(!CanRvalueTransitionWith<idf_cpp::TypestateHandle<PerStateTraits, StateInit>,
                                       decltype([](int) { return idf_cpp::Status{}; })>,
              "TypestateHandle::transition must reject non-noexcept callbacks");

struct BusTagA {};
struct BusTagB {};

template <typename AnchorT>
concept CanConstructBusAChild = requires(const AnchorT &b) {
    idf_cpp::ChildHandle<TrackedPtrTraits, BusTagA>{b, 1};
};

static_assert(!std::copy_constructible<idf_cpp::ParentAnchor<BusTagA>>);
static_assert(!std::is_copy_assignable_v<idf_cpp::ParentAnchor<BusTagA>>);
static_assert(!std::movable<idf_cpp::ParentAnchor<BusTagA>>);
static_assert(!std::constructible_from<idf_cpp::ChildHandle<TrackedPtrTraits, BusTagA>,
                                       const idf_cpp::ParentAnchor<BusTagB> &, int>,
              "ChildHandle must reject mismatched ParentAnchor tag at compile time");
static_assert(!CanConstructBusAChild<idf_cpp::ParentAnchor<BusTagB>>);

idf_cpp::Result<idf_cpp::UniqueHandle<TrackedPtrTraits>>
make_tracked_handle(bool succeed, int id, TrackedHandleState &tracker) noexcept {
    if (!succeed) {
        return std::unexpected{idf_cpp::Error::no_mem()};
    }
    return idf_cpp::UniqueHandle<TrackedPtrTraits>{id, TrackedPtrTraits{&tracker}};
}

idf_cpp::Result<int> forward_move_only_handle(bool succeed, int id,
                                          TrackedHandleState &tracker) noexcept {
    auto res = make_tracked_handle(succeed, id, tracker);
    IDF_CPP_RETURN_IF_ERROR(res);
    return res->get();
}

idf_cpp::Status forward_esp_err(esp_err_t rc) noexcept {
    IDF_CPP_RETURN_IF_ESP_ERR(rc);
    return {};
}

// ===========================================================================
// 6. callback_and_isr.hpp: FunctionRef, TaskCallback, IsrYieldToken, IsrContext, IsrCallback
// ===========================================================================
static_assert(sizeof(idf_cpp::FunctionRef<int(int)>) == 2U * sizeof(void *));
static_assert(sizeof(idf_cpp::FunctionRef<int(int) const>) == 2U * sizeof(void *));
static_assert(sizeof(idf_cpp::FunctionRef<int(int) noexcept>) == 2U * sizeof(void *));
static_assert(sizeof(idf_cpp::FunctionRef<int(int) const noexcept>) == 2U * sizeof(void *));
static_assert(!std::default_initializable<idf_cpp::FunctionRef<void(int)>>);
static_assert(!std::constructible_from<idf_cpp::FunctionRef<void(int)>, std::nullptr_t>);

int free_add_ten(int x) noexcept {
    return x + 10;
}

int free_throwing_add(int x) {
    return x + 1;
}

struct MutableOnlyOp {
    int acc{0};
    int operator()(int x) noexcept {
        acc += x;
        return acc;
    }
};

static_assert(!std::constructible_from<idf_cpp::FunctionRef<int(int) const>, MutableOnlyOp &>);
static_assert(!std::constructible_from<idf_cpp::FunctionRef<int(int) noexcept>,
                                       decltype(free_throwing_add) &>);

static_assert(sizeof(idf_cpp::TaskCallback<void()>) == 20U);

static_assert(!std::copy_constructible<idf_cpp::IsrYieldToken>);
static_assert(!std::movable<idf_cpp::IsrYieldToken>);
static_assert(!std::default_initializable<idf_cpp::IsrContext>);

struct PolyIsrFunctor {
    virtual ~PolyIsrFunctor() = default;
    virtual void operator()(idf_cpp::IsrContext) noexcept {}
};

struct NonTrivialIsrFunctor {
    ~NonTrivialIsrFunctor() {}
    void operator()(idf_cpp::IsrContext) noexcept {}
};

struct ThrowingIsrFunctor {
    void operator()(idf_cpp::IsrContext) {}
};

struct TrivialMutableIsrFunctor {
    uint32_t *counter;
    IDF_CPP_IRAM_ATTR void operator()(idf_cpp::IsrContext ctx, uint32_t inc) noexcept {
        *counter += inc;
        ctx.request_yield();
    }
};

struct TrivialConstIsrFunctor {
    uint32_t *counter;
    IDF_CPP_IRAM_ATTR void operator()(idf_cpp::IsrContext ctx, uint32_t inc) const noexcept {
        *counter += inc;
        ctx.request_yield();
    }
};

template <typename Cb, typename F>
concept CanIsrBindLvalue = requires(F &f) { Cb::bind(f); };
template <typename Cb, typename F>
concept CanIsrBindRvalue = requires { Cb::bind(F{nullptr}); };

using TestIsrCb0 = idf_cpp::IsrCallback<void(idf_cpp::IsrContext) noexcept>;
using TestIsrCbU32 = idf_cpp::IsrCallback<void(idf_cpp::IsrContext, uint32_t) noexcept>;

static_assert(!CanIsrBindLvalue<TestIsrCb0, PolyIsrFunctor>);
static_assert(!CanIsrBindLvalue<TestIsrCb0, NonTrivialIsrFunctor>);
static_assert(!CanIsrBindLvalue<TestIsrCb0, ThrowingIsrFunctor>);
static_assert(!CanIsrBindRvalue<TestIsrCbU32, TrivialMutableIsrFunctor>);

static IDF_CPP_DRAM_ATTR uint32_t g_isr_dram_counter = 0U;

void IDF_CPP_IRAM_ATTR iram_isr_free_fn(idf_cpp::IsrContext ctx, uint32_t inc) noexcept {
    g_isr_dram_counter += inc;
    ctx.request_yield();
}

bool IDF_CPP_IRAM_ATTR invoke_isr_cb_from_iram(
    const idf_cpp::IsrCallback<void(idf_cpp::IsrContext, uint32_t) noexcept> &cb,
    uint32_t inc) noexcept {
    idf_cpp::IsrYieldToken token;
    idf_cpp::IsrContext ctx{token};
    cb.invoke(ctx, inc);
    return token.yield_requested();
}

// ===========================================================================
// 7. dma_and_event_concepts.hpp: DMA, Cache, AsyncTransferHandle, EventTag
// ===========================================================================
struct GoodDmaPacket {
    uint32_t seq;
    uint16_t length;
    uint16_t crc;
};

struct PolyPayload {
    virtual ~PolyPayload() = default;
    uint32_t x{0};
};

struct NonTrivialPayload {
    ~NonTrivialPayload() {}
    uint32_t x{0};
};

class NonStandardLayoutPayload {
public:
    int a{0};
    [[nodiscard]] int get_b() const noexcept {
        return b;
    }

private:
    int b{0};
};

static_assert(idf_cpp::DmaSafePayload<GoodDmaPacket>);
static_assert(!idf_cpp::DmaSafePayload<PolyPayload>);
static_assert(!idf_cpp::DmaSafePayload<uint8_t *>);
static_assert(!idf_cpp::DmaSafePayload<NonTrivialPayload>);
static_assert(!idf_cpp::DmaSafePayload<NonStandardLayoutPayload>);
static_assert(!idf_cpp::DmaSafePayload<void>);

template <std::size_t Align, typename ValT>
struct MockAlignedBuf {
    static constexpr std::size_t kAlignment = Align;
    using value_type = ValT;
    ValT *data() noexcept {
        return nullptr;
    }
    const ValT *data() const noexcept {
        return nullptr;
    }
    std::size_t size() const noexcept {
        return 0U;
    }
};

static_assert(idf_cpp::CacheAlignedBuffer<MockAlignedBuf<32U, std::byte>>);
static_assert(idf_cpp::CacheAlignedBuffer<MockAlignedBuf<idf_cpp::caps::kInternalDmaAlignment, uint8_t>>);
static_assert(idf_cpp::CacheAlignedBuffer<MockAlignedBuf<16U, GoodDmaPacket>>);
static_assert(!idf_cpp::CacheAlignedBuffer<MockAlignedBuf<6U, std::byte>>,
              "Non-power-of-two alignment must be rejected");
static_assert(!idf_cpp::CacheAlignedBuffer<MockAlignedBuf<2U, std::byte>>,
              "Under-aligned buffer below kInternalDmaAlignment must be rejected");
static_assert(!idf_cpp::CacheAlignedBuffer<MockAlignedBuf<32U, int *>>,
              "Pointer element types are not DMA-safe");

struct MoveOnlyTransfer {
    MoveOnlyTransfer() = default;
    MoveOnlyTransfer(const MoveOnlyTransfer &) = delete;
    MoveOnlyTransfer &operator=(const MoveOnlyTransfer &) = delete;
    MoveOnlyTransfer(MoveOnlyTransfer &&) noexcept = default;
    MoveOnlyTransfer &operator=(MoveOnlyTransfer &&) noexcept = default;
    [[nodiscard]] bool is_done() const noexcept {
        return true;
    }
    [[nodiscard]] idf_cpp::Status cancel() noexcept {
        return {};
    }
    void wait() noexcept {}
};

struct CopyableTransfer {
    [[nodiscard]] bool is_done() const noexcept {
        return true;
    }
    [[nodiscard]] idf_cpp::Status cancel() noexcept {
        return {};
    }
    void wait() noexcept {}
};

static_assert(idf_cpp::AsyncTransferHandle<MoveOnlyTransfer>);
static_assert(!idf_cpp::AsyncTransferHandle<CopyableTransfer>);

struct OpaqueHandleTag;
using OpaqueEventHandle = OpaqueHandleTag *;

static_assert(idf_cpp::EventPayload<void>);
static_assert(idf_cpp::EventPayload<GoodDmaPacket>);
static_assert(idf_cpp::EventPayload<OpaqueEventHandle>);
static_assert(!idf_cpp::EventPayload<PolyPayload>);
static_assert(!idf_cpp::EventPayload<NonTrivialPayload>);

using EvBaseId1 = idf_cpp::EventTag<"MY_BASE", 1, int>;
using EvBaseId2 = idf_cpp::EventTag<"MY_BASE", 2, void>;
using EvOtherBase = idf_cpp::EventTag<"OTHER_BASE", 1, int>;

static_assert(idf_cpp::EventDescriptor<EvBaseId1>);
static_assert(idf_cpp::EventDescriptor<EvBaseId2>);
static_assert(EvBaseId1::base() == EvBaseId2::base(),
              "Canonical EventBaseStorage must preserve pointer identity across IDs");
static_assert(EvBaseId1::base() != EvOtherBase::base());

// ===========================================================================
// 8. soc_caps.hpp: Normalized S0 / S1 SoC Traits & Capability Concepts
// ===========================================================================
static_assert(idf_cpp::caps::kCpuCores >= 1U);
static_assert(idf_cpp::caps::kGpioPinCount > 0U);
static_assert(idf_cpp::caps::kInternalDmaAlignment >= 4U);
static_assert(idf_cpp::caps::kDataCacheLineSize >= 16U);
static_assert(idf_cpp::caps::kIsEsp32 || idf_cpp::caps::kIsEsp32S2 || idf_cpp::caps::kIsEsp32S3);
static_assert(!idf_cpp::caps::kIsEsp32 ||
              (idf_cpp::caps::kHasDac && !idf_cpp::caps::kHasDedicatedGpio &&
               !idf_cpp::caps::kHasAsyncMemcpy && !idf_cpp::caps::kHasHmac &&
               !idf_cpp::caps::kHasDigSign && idf_cpp::caps::kHasBt));
static_assert(!idf_cpp::caps::kIsEsp32S2 ||
              (idf_cpp::caps::kHasDac && idf_cpp::caps::kHasDedicatedGpio &&
               idf_cpp::caps::kHasAsyncMemcpy && idf_cpp::caps::kHasHmac &&
               idf_cpp::caps::kHasDigSign && !idf_cpp::caps::kHasBt));
static_assert(!idf_cpp::caps::kIsEsp32S3 ||
              (!idf_cpp::caps::kHasDac && idf_cpp::caps::kHasDedicatedGpio &&
               idf_cpp::caps::kHasAsyncMemcpy && idf_cpp::caps::kHasGdma &&
               idf_cpp::caps::kHasHmac && idf_cpp::caps::kHasDigSign &&
               idf_cpp::caps::kHasBle && !idf_cpp::caps::kHasBtClassic));
static_assert(!idf_cpp::caps::kHasEtm);
static_assert(!idf_cpp::caps::kHasParlio);
static_assert(idf_cpp::caps::kHasRmt);
static_assert(idf_cpp::caps::HasRmt<>);
static_assert(!idf_cpp::caps::HasEtm<>);
static_assert(!idf_cpp::caps::HasParlio<>);

// ===========================================================================
// 9. log.hpp extra contract assertions
// ===========================================================================
static_assert(idf_cpp::log::kLevelCount == 6U);
static_assert(static_cast<uint8_t>(idf_cpp::log::Level::Verbose) == 5U);
static_assert(idf_cpp::log::from_esp_level(ESP_LOG_MAX) == idf_cpp::log::Level::Verbose);
static_assert(idf_cpp::log::from_esp_level(ESP_LOG_NONE) == idf_cpp::log::Level::None);
static_assert(idf_cpp::log::from_esp_level(static_cast<esp_log_level_t>(7)) ==
              idf_cpp::log::Level::Verbose);
static_assert(idf_cpp::log::to_esp_level(idf_cpp::log::Level::None) == ESP_LOG_NONE);
static_assert(idf_cpp::log::to_esp_level(static_cast<idf_cpp::log::Level>(99)) == ESP_LOG_VERBOSE);
static_assert(idf_cpp::log::is_level_enabled(idf_cpp::log::Level::Info, idf_cpp::log::Level::Info));
static_assert(!idf_cpp::log::is_level_enabled(idf_cpp::log::Level::Debug, idf_cpp::log::Level::Info));
static_assert(!std::default_initializable<idf_cpp::log::ScopedVprintfRedirect>);
static_assert(!std::constructible_from<idf_cpp::log::ScopedVprintfRedirect, std::nullptr_t>);

constexpr auto kConstrainedCfg = idf_cpp::log::LogConfig::constrained(idf_cpp::log::Level::Warn);
static_assert(kConstrainedCfg.constrained_env);
static_assert(kConstrainedCfg.level == idf_cpp::log::Level::Warn);
static_assert((kConstrainedCfg.to_esp_config().data & ESP_LOG_CONFIG_CONSTRAINED_ENV) != 0U);
static_assert((kConstrainedCfg.to_esp_config().data & ESP_LOG_CONFIG_LEVEL_MASK) ==
              static_cast<uint32_t>(ESP_LOG_WARN));

// Capture buffer for log.hpp tests
constexpr std::size_t kArchLogBufSize = 512U;
std::size_t g_arch_log_len = 0U;
char g_arch_log_buf[kArchLogBufSize]{};

int arch_vprintf_capture(const char *fmt, va_list args) {
    if (g_arch_log_len >= kArchLogBufSize) {
        return 0;
    }
    const std::size_t rem = kArchLogBufSize - g_arch_log_len;
    const int n = std::vsnprintf(&g_arch_log_buf[g_arch_log_len], rem, fmt, args);
    if (n > 0) {
        const std::size_t added =
            (static_cast<std::size_t>(n) < rem) ? static_cast<std::size_t>(n) : (rem - 1U);
        g_arch_log_len += added;
    }
    g_arch_log_buf[g_arch_log_len] = '\0';
    return n;
}

} // namespace

// ===========================================================================
// Unity Test Cases for All 12 Core Archetypes
// ===========================================================================

TEST_CASE("Archetypes: export.hpp, result.hpp, monadic Status/Result", "[idf_core][archetypes]") {
    const std::string_view idf_str = idf_cpp::idf_version_string();
    TEST_ASSERT_FALSE(idf_str.empty());
    TEST_ASSERT_NOT_EQUAL(std::string_view::npos, idf_str.find("6.1"));

    // error_name & error_name_to_buf (normal, truncated, empty, null)
    TEST_ASSERT_TRUE(idf_cpp::error_name(ESP_ERR_NOT_FOUND) == std::string_view{"ESP_ERR_NOT_FOUND"});

    char ok_buf[64]{};
    const std::string_view full_name = idf_cpp::error_name_to_buf(ESP_ERR_INVALID_ARG, ok_buf);
    TEST_ASSERT_TRUE(full_name == std::string_view{"ESP_ERR_INVALID_ARG"});

    char small_buf[6]{};
    const std::string_view trunc_name = idf_cpp::error_name_to_buf(ESP_ERR_INVALID_ARG, small_buf);
    TEST_ASSERT_TRUE(trunc_name.size() < sizeof(small_buf));

    TEST_ASSERT_TRUE(idf_cpp::error_name_to_buf(ESP_FAIL, std::span<char>{}).empty());
    TEST_ASSERT_TRUE(
        idf_cpp::error_name_to_buf(ESP_FAIL, std::span<char>{static_cast<char *>(nullptr), 0U})
            .empty());

    const idf_cpp::Error err = idf_cpp::Error::invalid_state();
    TEST_ASSERT_TRUE(err.name() == std::string_view{"ESP_ERR_INVALID_STATE"});
    TEST_ASSERT_TRUE(err.name_to_buf(ok_buf) == std::string_view{"ESP_ERR_INVALID_STATE"});

    // Monadic .and_then / .transform / .or_else (never calling .value())
    const idf_cpp::Result<int> r_start{21};
    const auto r_chained =
        r_start.transform([](int v) noexcept { return v * 2; })
            .and_then([](int v) noexcept -> idf_cpp::Result<int> {
                if (v == 42) {
                    return v + 8;
                }
                return std::unexpected{idf_cpp::Error::fail()};
            });
    TEST_ASSERT_TRUE(r_chained.has_value());
    TEST_ASSERT_EQUAL_INT(50, *r_chained);

    const idf_cpp::Result<int> r_recovered =
        idf_cpp::Result<int>{std::unexpected{idf_cpp::Error::timeout()}}.or_else(
            [](idf_cpp::Error e) noexcept -> idf_cpp::Result<int> {
                return (e == idf_cpp::errc::timeout) ? idf_cpp::Result<int>{-1}
                                                 : idf_cpp::Result<int>{std::unexpected{e}};
            });
    TEST_ASSERT_TRUE(r_recovered.has_value());
    TEST_ASSERT_EQUAL_INT(-1, *r_recovered);

    // IDF_CPP_RETURN_IF_ERROR with move-only Result<UniqueHandle<...>>
    TrackedHandleState tracker{};
    const auto fwd_ok = forward_move_only_handle(true, 123, tracker);
    TEST_ASSERT_TRUE(fwd_ok.has_value());
    TEST_ASSERT_EQUAL_INT(123, *fwd_ok);
    TEST_ASSERT_EQUAL_INT(1, tracker.destroy_count);

    const auto fwd_err = forward_move_only_handle(false, 999, tracker);
    TEST_ASSERT_FALSE(fwd_err.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NO_MEM, fwd_err.error().code());
    TEST_ASSERT_EQUAL_INT(1, tracker.destroy_count);

    TEST_ASSERT_TRUE(forward_esp_err(ESP_OK).has_value());
    const auto esp_err_res = forward_esp_err(ESP_ERR_TIMEOUT);
    TEST_ASSERT_FALSE(esp_err_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_TIMEOUT, esp_err_res.error().code());
}

TEST_CASE("Archetypes: Flags, StrongValue, Units, ScopeExit", "[idf_core][archetypes]") {
    using idf_cpp::core::operator|;
    using idf_cpp::core::operator&;
    using idf_cpp::core::operator^;
    using idf_cpp::core::operator~;

    idf_cpp::Flags<GoodFlag> f = GoodFlag::Read;
    TEST_ASSERT_TRUE(static_cast<bool>(f));
    TEST_ASSERT_TRUE(f.any());
    TEST_ASSERT_FALSE(f.empty());
    f.set(GoodFlag::Write);
    TEST_ASSERT_TRUE(f.test(GoodFlag::Read));
    TEST_ASSERT_TRUE(f.test(GoodFlag::Write));
    f.toggle(GoodFlag::Read);
    TEST_ASSERT_FALSE(f.test(GoodFlag::Read));
    f.clear(GoodFlag::Write);
    TEST_ASSERT_TRUE(f.empty());

    f |= GoodFlag::Exec;
    f &= (GoodFlag::Exec | GoodFlag::Write);
    f ^= GoodFlag::Write;
    TEST_ASSERT_EQUAL_UINT32((GoodFlag::Exec | GoodFlag::Write).bits(), f.bits());
    TEST_ASSERT_EQUAL_UINT32(0U, (GoodFlag::Read & GoodFlag::Write).bits());
    TEST_ASSERT_TRUE((~GoodFlag::Read).test(GoodFlag::Write));
    TEST_ASSERT_FALSE((~GoodFlag::Read).test(GoodFlag::Read));
    TEST_ASSERT_EQUAL_UINT32(0x1234U, idf_cpp::Flags<GoodFlag>::from_bits(0x1234U).bits());

    // Remaining strong units runtime checks
    const idf_cpp::Baud b = idf_cpp::Baud{9600U} + idf_cpp::Baud{19200U};
    TEST_ASSERT_EQUAL_UINT32(28800U, b.raw());
    const idf_cpp::Bytes bytes = idf_cpp::Bytes{1024U} * 4U;
    TEST_ASSERT_EQUAL_UINT32(4096U, static_cast<uint32_t>(bytes.raw()));
    const idf_cpp::Millivolts mv = idf_cpp::Millivolts{3300} - idf_cpp::Millivolts{300};
    TEST_ASSERT_EQUAL_INT32(3000, mv.raw());
    const idf_cpp::Microvolts uv{500};
    TEST_ASSERT_EQUAL_INT32(500, uv.raw());
    const idf_cpp::Percent pct{85U};
    TEST_ASSERT_EQUAL_UINT8(85U, pct.raw());
    const idf_cpp::DecibelMilliwatts dbm{20};
    TEST_ASSERT_EQUAL_INT16(20, dbm.raw());

    // ScopeExit: move construction transfers active state, single execution, release()
    int cleanup_runs = 0;
    {
        auto g1 = idf_cpp::make_scope_exit([&cleanup_runs]() noexcept { ++cleanup_runs; });
        TEST_ASSERT_TRUE(g1.is_active());
        auto g2 = std::move(g1);
        TEST_ASSERT_FALSE(g1.is_active());
        TEST_ASSERT_TRUE(g2.is_active());
        TEST_ASSERT_EQUAL_INT(0, cleanup_runs);
    }
    TEST_ASSERT_EQUAL_INT(1, cleanup_runs);

    {
        auto g_rel = idf_cpp::make_scope_exit([&cleanup_runs]() noexcept { ++cleanup_runs; });
        g_rel.release();
        TEST_ASSERT_FALSE(g_rel.is_active());
    }
    TEST_ASSERT_EQUAL_INT(1, cleanup_runs);
}

TEST_CASE("Archetypes: zstring_view and MacAddress parse/format", "[idf_core][archetypes]") {
    const StringLikeDummy str_like{};
    const idf_cpp::zstring_view from_like{str_like};
    TEST_ASSERT_EQUAL_STRING("dummy", from_like.c_str());
    TEST_ASSERT_EQUAL_UINT32(5U, static_cast<uint32_t>(from_like.size()));

    const char *runtime_cstr = "runtime_ok";
    const auto opt_view = idf_cpp::zstring_view::try_from_c_str(runtime_cstr);
    TEST_ASSERT_TRUE(opt_view.has_value());
    TEST_ASSERT_EQUAL_STRING("runtime_ok", opt_view->c_str());

    const auto parsed_dash = idf_cpp::MacAddress::parse("aa-bb-cc-dd-ee-ff");
    TEST_ASSERT_TRUE(parsed_dash.has_value());
    TEST_ASSERT_EQUAL_UINT8(0xAAU, parsed_dash->bytes()[0]);
    TEST_ASSERT_EQUAL_UINT8(0xFFU, parsed_dash->bytes()[5]);

    const auto bad_mac = idf_cpp::MacAddress::parse("invalid-mac");
    TEST_ASSERT_FALSE(bad_mac.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_MAC, bad_mac.error().code());

    const auto short_mac = idf_cpp::MacAddress::parse("AA:BB:CC:DD:EE");
    TEST_ASSERT_FALSE(short_mac.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_MAC, short_mac.error().code());

    char fmt_buf[18]{};
    const auto fmt_ok = parsed_dash->format_to(fmt_buf, ':', true);
    TEST_ASSERT_TRUE(fmt_ok.has_value());
    TEST_ASSERT_EQUAL_UINT32(17U, static_cast<uint32_t>(*fmt_ok));
    TEST_ASSERT_EQUAL_STRING("AA:BB:CC:DD:EE:FF", fmt_buf);

    char too_small[17]{};
    const auto fmt_err = parsed_dash->format_to(too_small);
    TEST_ASSERT_FALSE(fmt_err.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_SIZE, fmt_err.error().code());

    const std::array<uint8_t, 6> bcast_bytes{0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU};
    const auto bcast_res = idf_cpp::MacAddress::from_span(bcast_bytes);
    TEST_ASSERT_TRUE(bcast_res.has_value());
    TEST_ASSERT_TRUE(bcast_res->is_broadcast());
    TEST_ASSERT_TRUE(bcast_res->is_multicast());
    TEST_ASSERT_TRUE(bcast_res->is_locally_administered());
    TEST_ASSERT_FALSE(bcast_res->is_zero());
    TEST_ASSERT_TRUE(idf_cpp::MacAddress{}.is_zero());

    const std::array<uint8_t, 5> bad_span{1, 2, 3, 4, 5};
    TEST_ASSERT_FALSE(idf_cpp::MacAddress::from_span(bad_span).has_value());
}

TEST_CASE("Archetypes: UniqueHandle, TypestateHandle, ParentAnchor/ChildHandle",
          "[idf_core][archetypes]") {
    TrackedHandleState tracker{};

    // UniqueHandle: self-reset, move, release, borrow, equality
    {
        idf_cpp::UniqueHandle<TrackedPtrTraits> h1{10, TrackedPtrTraits{&tracker}};
        TEST_ASSERT_TRUE(h1.is_valid());
        TEST_ASSERT_EQUAL_INT(10, h1.borrow().get());
        h1.reset(10); // self-reset must NOT destroy
        TEST_ASSERT_EQUAL_INT(0, tracker.destroy_count);
        TEST_ASSERT_TRUE(h1.is_valid());

        idf_cpp::UniqueHandle<TrackedPtrTraits> h2 = std::move(h1);
        TEST_ASSERT_FALSE(h1.is_valid());
        TEST_ASSERT_TRUE(h2.is_valid());

        idf_cpp::UniqueHandle<TrackedPtrTraits> *alias = &h2;
        h2 = std::move(*alias); // self-move safety
        TEST_ASSERT_TRUE(h2.is_valid());
        TEST_ASSERT_EQUAL_INT(0, tracker.destroy_count);

        h2.reset(20);
        TEST_ASSERT_EQUAL_INT(1, tracker.destroy_count);
        TEST_ASSERT_EQUAL_INT(10, tracker.last_destroyed_id);

        const int released = h2.release();
        TEST_ASSERT_EQUAL_INT(20, released);
        TEST_ASSERT_FALSE(h2.is_valid());
    }
    TEST_ASSERT_EQUAL_INT(1, tracker.destroy_count);

    // TypestateHandle: transition success, transition failure, transition_preserving, per-state destroy
    {
        idf_cpp::TypestateHandle<PerStateTraits, StateInit> ts_init{101, PerStateTraits{&tracker}};

        // Failure via transition() leaves ts_init intact in StateInit
        auto fail_res = std::move(ts_init).transition<StateConfigured>(
            [](int) noexcept -> idf_cpp::Status { return std::unexpected{idf_cpp::Error::invalid_arg()}; });
        TEST_ASSERT_FALSE(fail_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, fail_res.error().code());
        TEST_ASSERT_TRUE(ts_init.is_valid());
        TEST_ASSERT_EQUAL_INT(0, tracker.state_a_destroy_count);

        // transition_preserving() returns prior handle + error on failure
        auto pres_fail = std::move(ts_init).transition_preserving<StateConfigured>(
            [](int) noexcept -> esp_err_t { return ESP_ERR_TIMEOUT; });
        TEST_ASSERT_FALSE(pres_fail.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_TIMEOUT, pres_fail.error().second.code());
        idf_cpp::TypestateHandle<PerStateTraits, StateInit> recovered =
            std::move(pres_fail.error().first);
        TEST_ASSERT_TRUE(recovered.is_valid());

        // Succeed into StateConfigured -> runs destroy(StateConfigured, p)
        auto ok_cfg = std::move(recovered).transition<StateConfigured>(
            [](int) noexcept -> idf_cpp::Status { return {}; });
        TEST_ASSERT_TRUE(ok_cfg.has_value());
        TEST_ASSERT_FALSE(recovered.is_valid());
    }
    TEST_ASSERT_EQUAL_INT(0, tracker.state_a_destroy_count);
    TEST_ASSERT_EQUAL_INT(1, tracker.state_b_destroy_count);
    TEST_ASSERT_EQUAL_INT(0, tracker.fallback_destroy_count);

    // Fallback destroy(p) when StateTag has no specific overload
    {
        idf_cpp::TypestateHandle<PerStateTraits, StateRunning> ts_run{202, PerStateTraits{&tracker}};
        TEST_ASSERT_TRUE(ts_run.is_valid());
    }
    TEST_ASSERT_EQUAL_INT(1, tracker.fallback_destroy_count);
    TEST_ASSERT_EQUAL_INT(202, tracker.last_destroyed_id);

    // ParentAnchor & ChildHandle lifetime tracking
    tracker = TrackedHandleState{};
    idf_cpp::ParentAnchor<BusTagA> anchor;
    TEST_ASSERT_FALSE(anchor.has_active_children());
    TEST_ASSERT_EQUAL_UINT32(0U, anchor.active_children());

    {
        idf_cpp::ChildHandle<TrackedPtrTraits, BusTagA> c1{anchor, 1, TrackedPtrTraits{&tracker}};
        TEST_ASSERT_TRUE(anchor.has_active_children());
        TEST_ASSERT_EQUAL_UINT32(1U, anchor.active_children());
        TEST_ASSERT_EQUAL_PTR(&anchor, c1.parent());

        idf_cpp::ChildHandle<TrackedPtrTraits, BusTagA> c1_moved{std::move(c1)};
        TEST_ASSERT_FALSE(c1.is_valid());
        TEST_ASSERT_NULL(c1.parent());
        TEST_ASSERT_TRUE(c1_moved.is_valid());
        TEST_ASSERT_EQUAL_UINT32(1U, anchor.active_children());

        idf_cpp::ChildHandle<TrackedPtrTraits, BusTagA> c2{anchor, 2, TrackedPtrTraits{&tracker}};
        TEST_ASSERT_EQUAL_UINT32(2U, anchor.active_children());

        const int released_child = c2.release();
        TEST_ASSERT_EQUAL_INT(2, released_child);
        TEST_ASSERT_FALSE(c2.is_valid());
        TEST_ASSERT_EQUAL_UINT32(1U, anchor.active_children());
        TEST_ASSERT_EQUAL_INT(0, tracker.destroy_count);

        c1_moved.reset();
        TEST_ASSERT_EQUAL_UINT32(0U, anchor.active_children());
        TEST_ASSERT_FALSE(anchor.has_active_children());
        TEST_ASSERT_EQUAL_INT(1, tracker.destroy_count);
    }
    TEST_ASSERT_EQUAL_UINT32(0U, anchor.active_children());
}

TEST_CASE("Archetypes: FunctionRef, TaskCallback, IsrCallback IRAM invocation",
          "[idf_core][archetypes]") {
    // FunctionRef: inline temporary lambda, nontype<fn>, const/mutable/noexcept
    const auto call_ref = [](idf_cpp::FunctionRef<int(int)> f, int v) { return f(v); };
    int bias = 5;
    TEST_ASSERT_EQUAL_INT(15, call_ref([&bias](int x) { return x + bias; }, 10));

    const idf_cpp::FunctionRef<int(int) noexcept> ref_nontype{idf_cpp::nontype<free_add_ten>};
    TEST_ASSERT_EQUAL_INT(25, ref_nontype(15));

    MutableOnlyOp mut_op{};
    const idf_cpp::FunctionRef<int(int)> ref_mut{mut_op};
    TEST_ASSERT_EQUAL_INT(7, ref_mut(7));
    TEST_ASSERT_EQUAL_INT(10, ref_mut(3));

    const idf_cpp::FunctionRef<int(int) const noexcept> ref_cne{idf_cpp::nontype<free_add_ten>};
    TEST_ASSERT_EQUAL_INT(11, ref_cne(1));

    // TaskCallback: 12-byte SBO ceiling (0 bytes heap allocation) + move-only invocation
    const std::size_t free_before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    {
        uint32_t sbo_a = 10U;
        uint32_t sbo_b = 20U;
        uint32_t sbo_c = 12U;
        idf_cpp::TaskCallback<uint32_t()> tc = [sbo_a, sbo_b, sbo_c]() noexcept {
            return sbo_a + sbo_b + sbo_c;
        };
        const std::size_t free_while_alive = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(free_before),
                                 static_cast<uint32_t>(free_while_alive));
        auto tc_moved = std::move(tc);
        TEST_ASSERT_TRUE(static_cast<bool>(tc_moved));
        TEST_ASSERT_EQUAL_UINT32(42U, tc_moved());
    }

    // IsrCallback: from_function, mutable bind, const bind, non-noexcept wrapper, IRAM invocation
    g_isr_dram_counter = 0U;
    static TrivialMutableIsrFunctor s_mut_isr{&g_isr_dram_counter};
    static const TrivialConstIsrFunctor s_const_isr{&g_isr_dram_counter};

    const auto cb_free =
        idf_cpp::IsrCallback<void(idf_cpp::IsrContext, uint32_t) noexcept>::from_function<iram_isr_free_fn>();
    const auto cb_mut =
        idf_cpp::IsrCallback<void(idf_cpp::IsrContext, uint32_t) noexcept>::bind(s_mut_isr);
    const auto cb_const =
        idf_cpp::IsrCallback<void(idf_cpp::IsrContext, uint32_t) noexcept>::bind(s_const_isr);
    const idf_cpp::IsrCallback<void(idf_cpp::IsrContext, uint32_t)> cb_compat = cb_free;

    TEST_ASSERT_TRUE(cb_free.is_bound());
    TEST_ASSERT_NOT_NULL(cb_free.trampoline());
    TEST_ASSERT_NULL(cb_free.context());
    TEST_ASSERT_TRUE(static_cast<bool>(cb_mut));
    TEST_ASSERT_NOT_NULL(cb_mut.context());

    TEST_ASSERT_TRUE(invoke_isr_cb_from_iram(cb_free, 1U));
    TEST_ASSERT_TRUE(invoke_isr_cb_from_iram(cb_mut, 2U));
    TEST_ASSERT_TRUE(invoke_isr_cb_from_iram(cb_const, 4U));
    TEST_ASSERT_TRUE(invoke_isr_cb_from_iram(cb_compat, 8U));
    TEST_ASSERT_EQUAL_UINT32(15U, g_isr_dram_counter);
}

TEST_CASE("Archetypes: EventTag pointer identity and log.hpp extra coverage",
          "[idf_core][archetypes]") {
    TEST_ASSERT_EQUAL_PTR(EvBaseId1::base(), EvBaseId2::base());
    TEST_ASSERT_EQUAL_STRING("MY_BASE", EvBaseId1::base());
    TEST_ASSERT_TRUE(EvBaseId1::base() != EvOtherBase::base());

    // ScopedVprintfRedirect::create(nullptr) returns Error::invalid_arg()
    auto null_res = idf_cpp::log::ScopedVprintfRedirect::create(nullptr);
    TEST_ASSERT_FALSE(null_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, null_res.error().code());

    // Timestamp queries
    const uint32_t ts = idf_cpp::log::timestamp_ms();
    const uint32_t early_ts = idf_cpp::log::early_timestamp_ms();
    const idf_cpp::zstring_view sys_ts = idf_cpp::log::system_timestamp();
    (void)ts;
    (void)early_ts;
    TEST_ASSERT_FALSE(sys_ts.empty());

    // Hex / chars / hexdump logging over std::span<const std::byte>
    idf_cpp::log::set_all_levels(idf_cpp::log::Level::Info);
    const std::array<std::byte, 4> sample_bytes{
        std::byte{0x41U}, std::byte{0x42U}, std::byte{0x43U}, std::byte{0x44U}};

    auto cap = idf_cpp::log::ScopedVprintfRedirect::create(arch_vprintf_capture);
    TEST_ASSERT_TRUE(cap.has_value());
    const bool active_initial = cap->is_active();
    const bool prev_non_null = (cap->previous() != nullptr);

    g_arch_log_len = 0U;
    g_arch_log_buf[0] = '\0';
    idf_cpp::log::log_hex("HEX_TEST", sample_bytes);
    idf_cpp::log::log_chars("HEX_TEST", sample_bytes);
    idf_cpp::log::log_hexdump("HEX_TEST", sample_bytes);
    idf_cpp::log::Logger<"HEX_TEST">::hex(sample_bytes);
    idf_cpp::log::Logger<"HEX_TEST">::chars(sample_bytes);
    idf_cpp::log::Logger<"HEX_TEST">::hexdump(sample_bytes);

    // Move ScopedVprintfRedirect & restore BEFORE asserting (Unity longjmp safety).
    auto cap_moved = std::move(*cap);
    const bool src_active_after_move = cap->is_active();
    const bool dst_active_after_move = cap_moved.is_active();
    cap_moved.restore();
    const bool dst_active_after_restore = cap_moved.is_active();

    TEST_ASSERT_TRUE(active_initial);
    TEST_ASSERT_TRUE(prev_non_null);
    TEST_ASSERT_FALSE(src_active_after_move);
    TEST_ASSERT_TRUE(dst_active_after_move);
    TEST_ASSERT_FALSE(dst_active_after_restore);

#if CONFIG_IDF_TARGET_ESP32S3
    // QEMU 9.2.2 -M esp32s3 leaves EXTMEM_DCACHE_CTRL_REG == 0, forcing constrained_env=1
    // and bypassing esp_log_set_vprintf. Real ESP32-S3 silicon captures non-zero bytes.
    if (g_arch_log_len == 0U) {
        TEST_IGNORE_MESSAGE("QEMU esp32s3 unemulated EXTMEM_DCACHE_CTRL_REG forces "
                            "constrained_env=1, bypassing esp_log_set_vprintf");
    }
#endif

    TEST_ASSERT_GREATER_THAN_UINT32(0U, static_cast<uint32_t>(g_arch_log_len));
    TEST_ASSERT_NOT_NULL(std::strstr(g_arch_log_buf, "ABCD"));
}
