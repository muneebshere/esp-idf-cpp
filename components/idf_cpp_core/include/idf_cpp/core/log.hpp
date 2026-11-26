#pragma once

/**
 * @file log.hpp
 * @brief Zero-bloat printf-checked ESP-IDF Log v2/v1 wrapper (Archetype 11B).
 *
 * Excludes <format> completely (0 B <format> overhead). For opt-in stack-buffered
 * std::format_to_n logging (~350 KB linked Flash), include "idf_cpp/core/log_format.hpp"
 * directly in specific translation units only.
 */

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

#include "esp_log.h"
#include "esp_log_config.h"
#include "esp_log_level.h"
#include "esp_log_write.h"
#include "esp_rom_sys.h" // IWYU pragma: keep
#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"
#include "sdkconfig.h" // IWYU pragma: keep

static_assert(!ESP_LOG_MODE_BINARY_EN,
              "idf_cpp::log C++ printf wrappers require text log mode (CONFIG_LOG_MODE_TEXT_EN)");
static_assert(sizeof(esp_log_config_t) == sizeof(uint32_t),
              "esp_log_config_t layout mismatch with uint32_t raw word");

namespace idf_cpp::log {

/**
 * @brief Type-safe log verbosity level (strictly 0..5; omits ESP_LOG_MAX sentinel
 *        to prevent OOB indexing into ESP-IDF's log level tables).
 */
IDF_CPP_EXPORT enum class Level : uint8_t {
    None = ESP_LOG_NONE,
    Error = ESP_LOG_ERROR,
    Warn = ESP_LOG_WARN,
    Info = ESP_LOG_INFO,
    Debug = ESP_LOG_DEBUG,
    Verbose = ESP_LOG_VERBOSE,
};

/// Count of valid log levels (ESP_LOG_MAX == 6).
IDF_CPP_EXPORT inline constexpr std::size_t kLevelCount = static_cast<std::size_t>(ESP_LOG_MAX);

/// Clamps values > Level::Verbose safely to ESP_LOG_VERBOSE.
IDF_CPP_EXPORT [[nodiscard]] IDF_CPP_FORCE_INLINE constexpr esp_log_level_t
to_esp_level(Level level) noexcept {
    const auto raw = static_cast<uint8_t>(level);
    if (raw > static_cast<uint8_t>(Level::Verbose)) {
        return ESP_LOG_VERBOSE;
    }
    return static_cast<esp_log_level_t>(raw);
}

/// Clamps raw values outside [ESP_LOG_NONE, ESP_LOG_VERBOSE].
IDF_CPP_EXPORT [[nodiscard]] IDF_CPP_FORCE_INLINE constexpr Level
from_esp_level(esp_log_level_t level) noexcept {
    if (level <= ESP_LOG_NONE) {
        return Level::None;
    }
    if (level >= ESP_LOG_VERBOSE) {
        return Level::Verbose;
    }
    return static_cast<Level>(static_cast<uint8_t>(level));
}

/// ODR-safe global maximum compiled log level (from CONFIG_LOG_MAXIMUM_LEVEL).
IDF_CPP_EXPORT inline constexpr Level kGlobalMaxCompiledLevel =
    from_esp_level(static_cast<esp_log_level_t>(CONFIG_LOG_MAXIMUM_LEVEL));

/// Whether CONFIG_LOG_MASTER_LEVEL is enabled in sdkconfig.
#if defined(CONFIG_LOG_MASTER_LEVEL) && (CONFIG_LOG_MASTER_LEVEL)
IDF_CPP_EXPORT inline constexpr bool kHasMasterLevel = true;
#else
IDF_CPP_EXPORT inline constexpr bool kHasMasterLevel = false;
#endif

/// Whether esp_log() supports constrained_env routing via esp_rom_vprintf.
IDF_CPP_EXPORT inline constexpr bool kConstrainedEnvSafe =
    (ESP_LOG_VERSION == 2) && (ESP_LOG_API_CONSTRAINED_ENV_SAFE != 0);

/// TU-local compiled level macro (ODR-safe: evaluated at each call site).
#define IDF_CPP_LOG_LOCAL_LEVEL ::idf_cpp::log::from_esp_level(static_cast<esp_log_level_t>(LOG_LOCAL_LEVEL))

/// Pure constexpr helper checking whether `level` passes a TU's `local_max`.
IDF_CPP_EXPORT [[nodiscard]] IDF_CPP_FORCE_INLINE constexpr bool
is_level_enabled(Level level, Level local_max) noexcept {
    return level != Level::None &&
           static_cast<uint8_t>(level) <= static_cast<uint8_t>(local_max);
}

/**
 * @brief Statement-expression-free C++26 configuration aggregate for esp_log_config_t.
 */
IDF_CPP_EXPORT struct LogConfig {
    Level level{Level::Info};
    bool constrained_env{ESP_LOG_CONSTRAINED_ENV != 0};
    bool require_formatting{ESP_LOG_FORMATTING_DISABLED == 0};
    bool disable_color{ESP_LOG_COLOR_DISABLED != 0};
    bool disable_timestamp{ESP_LOG_TIMESTAMP_DISABLED != 0};
    bool binary_mode{false};

    [[nodiscard]] IDF_CPP_FORCE_INLINE static constexpr LogConfig defaults(Level lvl) noexcept {
        return LogConfig{
            .level = lvl,
            .constrained_env = (ESP_LOG_CONSTRAINED_ENV != 0),
            .require_formatting = (ESP_LOG_FORMATTING_DISABLED == 0),
            .disable_color = (ESP_LOG_COLOR_DISABLED != 0),
            .disable_timestamp = (ESP_LOG_TIMESTAMP_DISABLED != 0),
            .binary_mode = false,
        };
    }

    [[nodiscard]] IDF_CPP_FORCE_INLINE static constexpr LogConfig constrained(Level lvl) noexcept {
        return LogConfig{
            .level = lvl,
            .constrained_env = true,
            .require_formatting = (ESP_LOG_FORMATTING_DISABLED == 0),
            .disable_color = true,
            .disable_timestamp = true,
            .binary_mode = false,
        };
    }

    [[nodiscard]] IDF_CPP_FORCE_INLINE constexpr esp_log_config_t to_esp_config() const noexcept {
        uint32_t bits = static_cast<uint32_t>(to_esp_level(level)) &
                        static_cast<uint32_t>(ESP_LOG_CONFIG_LEVEL_MASK);
        if (constrained_env) {
            bits |= static_cast<uint32_t>(ESP_LOG_CONFIG_CONSTRAINED_ENV);
        }
        if (require_formatting) {
            bits |= static_cast<uint32_t>(ESP_LOG_CONFIG_REQUIRE_FORMATTING);
        }
        if (disable_color) {
            bits |= static_cast<uint32_t>(ESP_LOG_CONFIG_DIS_COLOR);
        }
        if (disable_timestamp) {
            bits |= static_cast<uint32_t>(ESP_LOG_CONFIG_DIS_TIMESTAMP);
        }
        if (binary_mode) {
            bits |= static_cast<uint32_t>(ESP_LOG_CONFIG_BINARY_MODE);
        }
        esp_log_config_t cfg{};
        cfg.data = bits;
        return cfg;
    }
};

// ---------------------------------------------------------------------------
// Out-of-Line Implementation Hooks (src/log.cpp)
// ---------------------------------------------------------------------------
namespace detail {

void write_va_impl(LogConfig cfg, const char *tag, const char *fmt, va_list args) noexcept;
void write_formatted_line(Level level, const char *tag, const char *line) noexcept;
void log_hex_impl(const char *tag, std::span<const std::byte> data, Level level) noexcept;
void log_chars_impl(const char *tag, std::span<const std::byte> data, Level level) noexcept;
void log_hexdump_impl(const char *tag, std::span<const std::byte> data, Level level) noexcept;

} // namespace detail

// ---------------------------------------------------------------------------
// Runtime Level Control & Timestamps
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT void set_level(idf_cpp::core::zstring_view tag, Level level) noexcept;
IDF_CPP_EXPORT void set_all_levels(Level level) noexcept;
IDF_CPP_EXPORT [[nodiscard]] Level get_level(idf_cpp::core::zstring_view tag) noexcept;
IDF_CPP_EXPORT [[nodiscard]] Level default_level() noexcept;

#if defined(CONFIG_LOG_MASTER_LEVEL) && (CONFIG_LOG_MASTER_LEVEL)
IDF_CPP_EXPORT void set_master_level(Level level) noexcept;
IDF_CPP_EXPORT [[nodiscard]] Level get_master_level() noexcept;
#endif

IDF_CPP_EXPORT [[nodiscard]] uint32_t timestamp_ms() noexcept;
IDF_CPP_EXPORT [[nodiscard]] uint32_t early_timestamp_ms() noexcept;
IDF_CPP_EXPORT [[nodiscard]] idf_cpp::core::zstring_view system_timestamp() noexcept;

// ---------------------------------------------------------------------------
// ODR-Safe Per-TU LocalMax Printf-Checked Logging Frontends (Task Context)
// ---------------------------------------------------------------------------

/// Task-context log with explicit LogConfig (NOT for cache-disabled/ISR use;
/// use constrained_log() for cache-disabled or ISR paths).
IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
__attribute__((format(printf, 3, 4))) inline void
log_with_config(LogConfig cfg, idf_cpp::core::zstring_view tag, const char *fmt, ...) noexcept {
    if (!is_level_enabled(cfg.level, LocalMax)) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    detail::write_va_impl(cfg, tag.c_str(), fmt, args);
    va_end(args);
}

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
__attribute__((format(printf, 3, 4))) inline void
write(Level level, idf_cpp::core::zstring_view tag, const char *fmt, ...) noexcept {
    if (!is_level_enabled(level, LocalMax)) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    detail::write_va_impl(LogConfig::defaults(level), tag.c_str(), fmt, args);
    va_end(args);
}

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
__attribute__((format(printf, 2, 3))) inline void error(idf_cpp::core::zstring_view tag,
                                                        const char *fmt, ...) noexcept {
    if constexpr (is_level_enabled(Level::Error, LocalMax)) {
        va_list args;
        va_start(args, fmt);
        detail::write_va_impl(LogConfig::defaults(Level::Error), tag.c_str(), fmt, args);
        va_end(args);
    } else {
        (void)tag;
        (void)fmt;
    }
}

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
__attribute__((format(printf, 2, 3))) inline void warn(idf_cpp::core::zstring_view tag, const char *fmt,
                                                       ...) noexcept {
    if constexpr (is_level_enabled(Level::Warn, LocalMax)) {
        va_list args;
        va_start(args, fmt);
        detail::write_va_impl(LogConfig::defaults(Level::Warn), tag.c_str(), fmt, args);
        va_end(args);
    } else {
        (void)tag;
        (void)fmt;
    }
}

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
__attribute__((format(printf, 2, 3))) inline void info(idf_cpp::core::zstring_view tag, const char *fmt,
                                                       ...) noexcept {
    if constexpr (is_level_enabled(Level::Info, LocalMax)) {
        va_list args;
        va_start(args, fmt);
        detail::write_va_impl(LogConfig::defaults(Level::Info), tag.c_str(), fmt, args);
        va_end(args);
    } else {
        (void)tag;
        (void)fmt;
    }
}

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
__attribute__((format(printf, 2, 3))) inline void debug(idf_cpp::core::zstring_view tag,
                                                        const char *fmt, ...) noexcept {
    if constexpr (is_level_enabled(Level::Debug, LocalMax)) {
        va_list args;
        va_start(args, fmt);
        detail::write_va_impl(LogConfig::defaults(Level::Debug), tag.c_str(), fmt, args);
        va_end(args);
    } else {
        (void)tag;
        (void)fmt;
    }
}

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
__attribute__((format(printf, 2, 3))) inline void verbose(idf_cpp::core::zstring_view tag,
                                                          const char *fmt, ...) noexcept {
    if constexpr (is_level_enabled(Level::Verbose, LocalMax)) {
        va_list args;
        va_start(args, fmt);
        detail::write_va_impl(LogConfig::defaults(Level::Verbose), tag.c_str(), fmt, args);
        va_end(args);
    } else {
        (void)tag;
        (void)fmt;
    }
}

/**
 * @brief IRAM/cache-disabled-safe logging entry point.
 *
 * Callers MUST pass DRAM-resident tag and format strings (e.g., IDF_CPP_DRAM_STR_LITERAL).
 * Inlined directly into caller's IRAM function via IDF_CPP_FORCE_INLINE:
 *   - When ESP_LOG_VERSION == 2 && ESP_LOG_API_CONSTRAINED_ENV_SAFE: calls esp_log()
 *     with ESP_LOG_CONFIG_CONSTRAINED_ENV | DIS_COLOR | DIS_TIMESTAMP.
 *   - Otherwise: routes through esp_rom_printf() directly so Flash vprintf is never
 *     touched and ~1.2 KB esp_rom_vprintf is never pulled into IRAM.
 */
IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL, typename... Args>
IDF_CPP_FORCE_INLINE void constrained_log(Level level, const char *dram_tag, const char *dram_fmt,
                                      Args &&...args) noexcept {
    if (!is_level_enabled(level, LocalMax)) {
        return;
    }
#if (ESP_LOG_VERSION == 2) && (ESP_LOG_API_CONSTRAINED_ENV_SAFE)
    esp_log(LogConfig::constrained(level).to_esp_config(), dram_tag, dram_fmt,
            std::forward<Args>(args)...);
#else
    if (static_cast<uint8_t>(level) <= static_cast<uint8_t>(from_esp_level(esp_log_get_default_level()))) {
        (void)dram_tag;
        esp_rom_printf(dram_fmt, std::forward<Args>(args)...);
    }
#endif
}

// ---------------------------------------------------------------------------
// Buffer / Hex Dump Helpers (Safe uint16_t 16-Byte-Aligned Chunking)
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
inline void log_hex(idf_cpp::core::zstring_view tag, std::span<const std::byte> data,
                    Level level = Level::Info) noexcept {
    if (!is_level_enabled(level, LocalMax) || data.empty()) {
        return;
    }
    detail::log_hex_impl(tag.c_str(), data, level);
}

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
inline void log_chars(idf_cpp::core::zstring_view tag, std::span<const std::byte> data,
                      Level level = Level::Info) noexcept {
    if (!is_level_enabled(level, LocalMax) || data.empty()) {
        return;
    }
    detail::log_chars_impl(tag.c_str(), data, level);
}

IDF_CPP_EXPORT template <Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
inline void log_hexdump(idf_cpp::core::zstring_view tag, std::span<const std::byte> data,
                        Level level = Level::Info) noexcept {
    if (!is_level_enabled(level, LocalMax) || data.empty()) {
        return;
    }
    detail::log_hexdump_impl(tag.c_str(), data, level);
}

// ---------------------------------------------------------------------------
// Compile-Time Tagged Logger<FixedString Tag>
// ---------------------------------------------------------------------------

IDF_CPP_EXPORT template <idf_cpp::core::FixedString Tag, Level LocalMax = IDF_CPP_LOG_LOCAL_LEVEL>
class Logger {
public:
    static inline constexpr idf_cpp::core::FixedString<Tag.capacity() + 1U> kTag = Tag;

    [[nodiscard]] static constexpr idf_cpp::core::zstring_view tag() noexcept {
        return idf_cpp::core::zstring_view{kTag};
    }

    static void set_level(Level level) noexcept { idf_cpp::log::set_level(tag(), level); }
    [[nodiscard]] static Level get_level() noexcept { return idf_cpp::log::get_level(tag()); }

    __attribute__((format(printf, 1, 2))) static void error(const char *fmt, ...) noexcept {
        if constexpr (is_level_enabled(Level::Error, LocalMax)) {
            va_list args;
            va_start(args, fmt);
            detail::write_va_impl(LogConfig::defaults(Level::Error), kTag.c_str(), fmt, args);
            va_end(args);
        } else {
            (void)fmt;
        }
    }

    __attribute__((format(printf, 1, 2))) static void warn(const char *fmt, ...) noexcept {
        if constexpr (is_level_enabled(Level::Warn, LocalMax)) {
            va_list args;
            va_start(args, fmt);
            detail::write_va_impl(LogConfig::defaults(Level::Warn), kTag.c_str(), fmt, args);
            va_end(args);
        } else {
            (void)fmt;
        }
    }

    __attribute__((format(printf, 1, 2))) static void info(const char *fmt, ...) noexcept {
        if constexpr (is_level_enabled(Level::Info, LocalMax)) {
            va_list args;
            va_start(args, fmt);
            detail::write_va_impl(LogConfig::defaults(Level::Info), kTag.c_str(), fmt, args);
            va_end(args);
        } else {
            (void)fmt;
        }
    }

    __attribute__((format(printf, 1, 2))) static void debug(const char *fmt, ...) noexcept {
        if constexpr (is_level_enabled(Level::Debug, LocalMax)) {
            va_list args;
            va_start(args, fmt);
            detail::write_va_impl(LogConfig::defaults(Level::Debug), kTag.c_str(), fmt, args);
            va_end(args);
        } else {
            (void)fmt;
        }
    }

    __attribute__((format(printf, 1, 2))) static void verbose(const char *fmt, ...) noexcept {
        if constexpr (is_level_enabled(Level::Verbose, LocalMax)) {
            va_list args;
            va_start(args, fmt);
            detail::write_va_impl(LogConfig::defaults(Level::Verbose), kTag.c_str(), fmt, args);
            va_end(args);
        } else {
            (void)fmt;
        }
    }

    static void hex(std::span<const std::byte> data, Level level = Level::Info) noexcept {
        idf_cpp::log::log_hex<LocalMax>(tag(), data, level);
    }

    static void chars(std::span<const std::byte> data, Level level = Level::Info) noexcept {
        idf_cpp::log::log_chars<LocalMax>(tag(), data, level);
    }

    static void hexdump(std::span<const std::byte> data, Level level = Level::Info) noexcept {
        idf_cpp::log::log_hexdump<LocalMax>(tag(), data, level);
    }
};

// ---------------------------------------------------------------------------
// ScopedVprintfRedirect: Null-Safe Move-Only RAII vprintf Hook Guard
// ---------------------------------------------------------------------------

/**
 * @brief Move-only RAII guard for esp_log_set_vprintf().
 *
 * Rejects nullptr (avoiding null function pointer crashes in esp_log_vprintf)
 * and restores the previous handler only when active. Callbacks must be
 * re-entrant across tasks; nested guards must follow LIFO destruction order.
 */
IDF_CPP_EXPORT class [[nodiscard]] ScopedVprintfRedirect {
public:
    ScopedVprintfRedirect() = delete("Use ScopedVprintfRedirect::create(fn)");
    ScopedVprintfRedirect(std::nullptr_t) =
        delete("vprintf redirect callback must be non-null; use ScopedVprintfRedirect::create()");

    [[nodiscard]] static idf_cpp::core::Result<ScopedVprintfRedirect>
    create(vprintf_like_t fn) noexcept;

    ScopedVprintfRedirect(const ScopedVprintfRedirect &) =
        delete("ScopedVprintfRedirect is move-only");
    ScopedVprintfRedirect &operator=(const ScopedVprintfRedirect &) =
        delete("ScopedVprintfRedirect is move-only");

    ScopedVprintfRedirect(ScopedVprintfRedirect &&other) noexcept
        : prev_(std::exchange(other.prev_, nullptr)) {}

    ScopedVprintfRedirect &operator=(ScopedVprintfRedirect &&other) noexcept {
        if (this != &other) {
            restore();
            prev_ = std::exchange(other.prev_, nullptr);
        }
        return *this;
    }

    ~ScopedVprintfRedirect() noexcept { restore(); }

    void restore() noexcept;
    [[nodiscard]] bool is_active() const noexcept { return prev_ != nullptr; }
    [[nodiscard]] vprintf_like_t previous() const noexcept { return prev_; }

private:
    explicit ScopedVprintfRedirect(vprintf_like_t prev) noexcept : prev_(prev) {}

    vprintf_like_t prev_{nullptr};
};

} // namespace idf_cpp::log
