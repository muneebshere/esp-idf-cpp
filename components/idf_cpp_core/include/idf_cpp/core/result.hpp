#pragma once

/**
 * @file result.hpp
 * @brief Zero-overhead non-throwing error model (Archetype 1, ADR-003).
 *
 * Wraps esp_err_t into trivially copyable idf_cpp::core::Error plus
 * std::expected<T, Error> (Result<T>) and std::expected<void, Error> (Status).
 * Never call std::expected::value() under -fno-exceptions (emits abort()).
 */

#include <concepts>
#include <expected>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "esp_err.h" // IWYU pragma: export
#include "idf_cpp/core/export.hpp"

namespace idf_cpp::core {

/// Wraps esp_err_to_name(); returns "UNKNOWN" on null (subject to CONFIG_ESP_ERR_TO_NAME_LOOKUP).
IDF_CPP_EXPORT [[nodiscard]] std::string_view error_name(esp_err_t code) noexcept;

/// Wraps esp_err_to_name_r(); returns {} if buf is empty/null or lookup fails.
IDF_CPP_EXPORT [[nodiscard]] std::string_view error_name_to_buf(esp_err_t code,
                                                            std::span<char> buf) noexcept;

/**
 * @brief Zero-overhead, trivially copyable value wrapper around ESP-IDF esp_err_t.
 *
 * Intentionally omits `operator bool()` to prevent polarity-inversion bugs
 * between C/std::error_code (truthy = error) and std::expected (truthy = ok).
 * Query explicitly via `is_ok()` or `is_error()`.
 */
IDF_CPP_EXPORT class [[nodiscard]] Error {
public:
    constexpr Error() noexcept = default;
    constexpr explicit Error(esp_err_t code) noexcept : code_(code) {}

    [[nodiscard]] static constexpr Error ok() noexcept { return Error{ESP_OK}; }
    [[nodiscard]] static constexpr Error fail() noexcept { return Error{ESP_FAIL}; }
    [[nodiscard]] static constexpr Error no_mem() noexcept { return Error{ESP_ERR_NO_MEM}; }
    [[nodiscard]] static constexpr Error invalid_arg() noexcept {
        return Error{ESP_ERR_INVALID_ARG};
    }
    [[nodiscard]] static constexpr Error invalid_state() noexcept {
        return Error{ESP_ERR_INVALID_STATE};
    }
    [[nodiscard]] static constexpr Error invalid_size() noexcept {
        return Error{ESP_ERR_INVALID_SIZE};
    }
    [[nodiscard]] static constexpr Error not_found() noexcept { return Error{ESP_ERR_NOT_FOUND}; }
    [[nodiscard]] static constexpr Error not_supported() noexcept {
        return Error{ESP_ERR_NOT_SUPPORTED};
    }
    [[nodiscard]] static constexpr Error timeout() noexcept { return Error{ESP_ERR_TIMEOUT}; }
    [[nodiscard]] static constexpr Error invalid_response() noexcept {
        return Error{ESP_ERR_INVALID_RESPONSE};
    }
    [[nodiscard]] static constexpr Error invalid_crc() noexcept {
        return Error{ESP_ERR_INVALID_CRC};
    }
    [[nodiscard]] static constexpr Error invalid_version() noexcept {
        return Error{ESP_ERR_INVALID_VERSION};
    }
    [[nodiscard]] static constexpr Error invalid_mac() noexcept {
        return Error{ESP_ERR_INVALID_MAC};
    }
    [[nodiscard]] static constexpr Error not_finished() noexcept {
        return Error{ESP_ERR_NOT_FINISHED};
    }
    [[nodiscard]] static constexpr Error not_allowed() noexcept {
        return Error{ESP_ERR_NOT_ALLOWED};
    }

    [[nodiscard]] constexpr esp_err_t code() const noexcept { return code_; }
    [[nodiscard]] constexpr bool is_ok() const noexcept { return code_ == ESP_OK; }
    [[nodiscard]] constexpr bool is_error() const noexcept { return code_ != ESP_OK; }

    [[nodiscard]] std::string_view name() const noexcept { return error_name(code_); }

    [[nodiscard]] std::string_view name_to_buf(std::span<char> buf) const noexcept {
        return error_name_to_buf(code_, buf);
    }

    [[nodiscard]] friend constexpr bool operator==(Error lhs, Error rhs) noexcept = default;
    [[nodiscard]] friend constexpr bool operator==(Error lhs, esp_err_t rhs) noexcept {
        return lhs.code_ == rhs;
    }

private:
    esp_err_t code_{ESP_OK};
};

static_assert(std::is_trivially_copyable_v<Error>,
              "idf_cpp::core::Error must remain trivially copyable");
static_assert(sizeof(Error) == sizeof(esp_err_t),
              "idf_cpp::core::Error must have zero size overhead relative to esp_err_t");

/// Generic esp_err_t constants (Charter §4 Archetype 1, std::errc-aligned lowercase).
// NOLINTBEGIN(readability-identifier-naming)
namespace errc {

IDF_CPP_EXPORT inline constexpr Error ok{ESP_OK};
IDF_CPP_EXPORT inline constexpr Error fail{ESP_FAIL};
IDF_CPP_EXPORT inline constexpr Error no_mem{ESP_ERR_NO_MEM};
IDF_CPP_EXPORT inline constexpr Error invalid_arg{ESP_ERR_INVALID_ARG};
IDF_CPP_EXPORT inline constexpr Error invalid_state{ESP_ERR_INVALID_STATE};
IDF_CPP_EXPORT inline constexpr Error invalid_size{ESP_ERR_INVALID_SIZE};
IDF_CPP_EXPORT inline constexpr Error not_found{ESP_ERR_NOT_FOUND};
IDF_CPP_EXPORT inline constexpr Error not_supported{ESP_ERR_NOT_SUPPORTED};
IDF_CPP_EXPORT inline constexpr Error timeout{ESP_ERR_TIMEOUT};
IDF_CPP_EXPORT inline constexpr Error invalid_response{ESP_ERR_INVALID_RESPONSE};
IDF_CPP_EXPORT inline constexpr Error invalid_crc{ESP_ERR_INVALID_CRC};
IDF_CPP_EXPORT inline constexpr Error invalid_version{ESP_ERR_INVALID_VERSION};
IDF_CPP_EXPORT inline constexpr Error invalid_mac{ESP_ERR_INVALID_MAC};
IDF_CPP_EXPORT inline constexpr Error not_finished{ESP_ERR_NOT_FINISHED};
IDF_CPP_EXPORT inline constexpr Error not_allowed{ESP_ERR_NOT_ALLOWED};

} // namespace errc
// NOLINTEND(readability-identifier-naming)

/// Requires trivial copyability and noexcept member `.to_error()` or ADL `to_idf_error(e)`.
IDF_CPP_EXPORT template <typename E>
concept DomainErrorConvertible =
    std::is_trivially_copyable_v<E> &&
    (requires(const E e) {
        { e.to_error() } noexcept -> std::same_as<Error>;
    } || requires(const E e) {
        { to_idf_error(e) } noexcept -> std::same_as<Error>;
    });

IDF_CPP_EXPORT template <DomainErrorConvertible E>
[[nodiscard]] constexpr Error to_error(const E &err) noexcept {
    if constexpr (requires {
                      { err.to_error() } noexcept -> std::same_as<Error>;
                  }) {
        return err.to_error();
    } else {
        return to_idf_error(err);
    }
}

/// Non-throwing value-or-error alias; never call `.value()` under -fno-exceptions (emits abort()).
IDF_CPP_EXPORT template <typename T>
using Result = std::expected<T, Error>;

/// Non-throwing status alias; never call `.value()` under -fno-exceptions (emits abort()).
IDF_CPP_EXPORT using Status = std::expected<void, Error>;

IDF_CPP_EXPORT [[nodiscard]] constexpr Status make_status(esp_err_t err) noexcept {
    if (err == ESP_OK) {
        return {};
    }
    return std::unexpected(Error{err});
}

IDF_CPP_EXPORT template <typename T>
[[nodiscard]] constexpr Result<std::remove_cvref_t<T>> to_result(esp_err_t err, T &&value) noexcept(
    std::is_nothrow_constructible_v<std::remove_cvref_t<T>, T &&>) {
    if (err == ESP_OK) {
        return Result<std::remove_cvref_t<T>>{std::in_place, std::forward<T>(value)};
    }
    return std::unexpected(Error{err});
}

} // namespace idf_cpp::core

namespace idf_cpp {

IDF_CPP_EXPORT using core::DomainErrorConvertible;
IDF_CPP_EXPORT using core::Error;
IDF_CPP_EXPORT using core::Result;
IDF_CPP_EXPORT using core::Status;
IDF_CPP_EXPORT using core::error_name;
IDF_CPP_EXPORT using core::error_name_to_buf;
IDF_CPP_EXPORT using core::make_status;
IDF_CPP_EXPORT using core::to_error;
IDF_CPP_EXPORT using core::to_result;

namespace errc = core::errc; // NOLINT(misc-unused-alias-decls)

} // namespace idf

#define IDF_CPP_DETAIL_CONCAT_IMPL(a, b) a##b
#define IDF_CPP_DETAIL_CONCAT(a, b) IDF_CPP_DETAIL_CONCAT_IMPL(a, b)

/**
 * @brief Statement-expression-free early return for idf_cpp::Status / idf_cpp::Result<T>.
 *
 * Uses forwarding reference binding (`auto&&`) so lvalue move-only Result<T>
 * expressions work without copying. Enclosing function must return Status or Result<U>.
 */
#define IDF_CPP_RETURN_IF_ERROR(expr)                                                  \
    do {                                                                           \
        if (auto &&IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__) = (expr);                 \
            !IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__).has_value()) {                  \
            return ::std::unexpected(IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__).error()); \
        }                                                                          \
    } while (false)

/**
 * @brief Statement-expression-free early return for raw C esp_err_t expressions.
 */
#define IDF_CPP_RETURN_IF_ESP_ERR(expr)                                                \
    do {                                                                           \
        if (const esp_err_t IDF_CPP_DETAIL_CONCAT(idf_raw_, __LINE__) = (expr);        \
            IDF_CPP_DETAIL_CONCAT(idf_raw_, __LINE__) != ESP_OK) {                     \
            return ::std::unexpected(                                              \
                ::idf_cpp::core::Error{IDF_CPP_DETAIL_CONCAT(idf_raw_, __LINE__)});        \
        }                                                                          \
    } while (false)

/**
 * @brief Statement-expression-free early return with cleanup actions on error.
 *
 * Exposes `const idf_cpp::core::Error idf_err_` inside cleanup statements.
 * Do not nest IDF_CPP_RETURN_IF_ERROR_CLEANUP inside another cleanup block.
 */
#define IDF_CPP_RETURN_IF_ERROR_CLEANUP(expr, ...)                                     \
    do {                                                                           \
        if (auto &&IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__) = (expr);                 \
            !IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__).has_value()) {                  \
            const ::idf_cpp::core::Error idf_err_ =                                    \
                IDF_CPP_DETAIL_CONCAT(idf_res_, __LINE__).error();                     \
            (void)idf_err_;                                                        \
            __VA_ARGS__;                                                           \
            return ::std::unexpected(idf_err_);                                    \
        }                                                                          \
    } while (false)
