#pragma once

/**
 * @file log_format.hpp
 * @brief STRICTLY OPT-IN stack-buffered std::format_to_n logging facade.
 *
 * WARNING — BINARY SIZE FOOTPRINT (WS 1.1 Empirical Measurement):
 * Including <format> and instantiating std::format_to_n adds ~37.8 KB per TU
 * object and ~350 KB (~342 KB) linked Flash on Xtensa GCC 15.2.0 (-Os) due to
 * Unicode 16 tables, Ryu floating-point tables, and std::locale.
 *
 * This header is STRICTLY EXCLUDED from idf_cpp/core/core.hpp and idf_cpp/idf_cpp.hpp.
 * Include it only in specific application translation units that accept this
 * Flash budget.
 */

#include <cstddef>
#include <format>
#include <utility>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/log.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::log::fmt {

/**
 * @brief Format a log message into a bounded stack buffer and emit via idf_cpp::log.
 *
 * Truncates cleanly without buffer overflow: terminates at `*res.out = '\0'`
 * (never `buf[res.size]`, which would overflow on truncation).
 */
IDF_CPP_EXPORT template <std::size_t StackBufSize = 192U, Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL,
                     typename... Args>
    requires(StackBufSize >= 2U)
inline void log(Level level, idf_cpp::core::zstring_view tag, std::format_string<Args...> fmt_str,
                Args &&...args) noexcept {
    if (!is_level_enabled(level, LocalMax)) {
        return;
    }
    char buf[StackBufSize];
    const auto res =
        std::format_to_n(buf, static_cast<std::ptrdiff_t>(StackBufSize - 1U), fmt_str,
                         std::forward<Args>(args)...);
    *res.out = '\0';
    detail::write_formatted_line(level, tag.c_str(), buf);
}

IDF_CPP_EXPORT template <std::size_t StackBufSize = 192U, Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL,
                     typename... Args>
    requires(StackBufSize >= 2U)
inline void error(idf_cpp::core::zstring_view tag, std::format_string<Args...> fmt_str,
                  Args &&...args) noexcept {
    if constexpr (is_level_enabled(Level::Error, LocalMax)) {
        log<StackBufSize, LocalMax>(Level::Error, tag, fmt_str, std::forward<Args>(args)...);
    }
}

IDF_CPP_EXPORT template <std::size_t StackBufSize = 192U, Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL,
                     typename... Args>
    requires(StackBufSize >= 2U)
inline void warn(idf_cpp::core::zstring_view tag, std::format_string<Args...> fmt_str,
                 Args &&...args) noexcept {
    if constexpr (is_level_enabled(Level::Warn, LocalMax)) {
        log<StackBufSize, LocalMax>(Level::Warn, tag, fmt_str, std::forward<Args>(args)...);
    }
}

IDF_CPP_EXPORT template <std::size_t StackBufSize = 192U, Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL,
                     typename... Args>
    requires(StackBufSize >= 2U)
inline void info(idf_cpp::core::zstring_view tag, std::format_string<Args...> fmt_str,
                 Args &&...args) noexcept {
    if constexpr (is_level_enabled(Level::Info, LocalMax)) {
        log<StackBufSize, LocalMax>(Level::Info, tag, fmt_str, std::forward<Args>(args)...);
    }
}

IDF_CPP_EXPORT template <std::size_t StackBufSize = 192U, Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL,
                     typename... Args>
    requires(StackBufSize >= 2U)
inline void debug(idf_cpp::core::zstring_view tag, std::format_string<Args...> fmt_str,
                  Args &&...args) noexcept {
    if constexpr (is_level_enabled(Level::Debug, LocalMax)) {
        log<StackBufSize, LocalMax>(Level::Debug, tag, fmt_str, std::forward<Args>(args)...);
    }
}

IDF_CPP_EXPORT template <std::size_t StackBufSize = 192U, Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL,
                     typename... Args>
    requires(StackBufSize >= 2U)
inline void verbose(idf_cpp::core::zstring_view tag, std::format_string<Args...> fmt_str,
                    Args &&...args) noexcept {
    if constexpr (is_level_enabled(Level::Verbose, LocalMax)) {
        log<StackBufSize, LocalMax>(Level::Verbose, tag, fmt_str, std::forward<Args>(args)...);
    }
}

/**
 * @brief Compile-time tagged std::format logger (opt-in companion to idf_cpp::log::Logger).
 */
IDF_CPP_EXPORT template <idf_cpp::core::FixedString Tag, std::size_t StackBufSize = 192U,
                     Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
    requires(StackBufSize >= 2U)
struct FormatLogger {
    static inline constexpr idf_cpp::core::FixedString<Tag.capacity() + 1U> kTag = Tag;

    [[nodiscard]] static constexpr idf_cpp::core::zstring_view tag() noexcept {
        return idf_cpp::core::zstring_view{kTag};
    }

    template <typename... Args>
    static void error(std::format_string<Args...> fmt_str, Args &&...args) noexcept {
        idf_cpp::log::fmt::error<StackBufSize, LocalMax>(tag(), fmt_str, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void warn(std::format_string<Args...> fmt_str, Args &&...args) noexcept {
        idf_cpp::log::fmt::warn<StackBufSize, LocalMax>(tag(), fmt_str, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void info(std::format_string<Args...> fmt_str, Args &&...args) noexcept {
        idf_cpp::log::fmt::info<StackBufSize, LocalMax>(tag(), fmt_str, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void debug(std::format_string<Args...> fmt_str, Args &&...args) noexcept {
        idf_cpp::log::fmt::debug<StackBufSize, LocalMax>(tag(), fmt_str, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void verbose(std::format_string<Args...> fmt_str, Args &&...args) noexcept {
        idf_cpp::log::fmt::verbose<StackBufSize, LocalMax>(tag(), fmt_str, std::forward<Args>(args)...);
    }
};

} // namespace idf_cpp::log::fmt
