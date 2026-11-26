#include "idf_cpp/core/log.hpp"

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <utility>

#include "esp_log.h"
#include "esp_log_buffer.h"
#include "esp_log_config.h"
#include "esp_log_level.h"
#include "esp_log_timestamp.h"
#include "esp_log_write.h"
#if ESP_LOG_VERSION == 1
#  include <cinttypes>
#  include "esp_log_color.h"
#endif
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::log {

namespace {

/// 16-byte-aligned maximum chunk fitting cleanly inside uint16_t (4095 * 16).
constexpr std::size_t kMaxBufferDumpChunk = 65520U;

#if ESP_LOG_VERSION == 1
constexpr char level_letter(Level level) noexcept {
    switch (level) {
    case Level::Error:
        return 'E';
    case Level::Warn:
        return 'W';
    case Level::Info:
        return 'I';
    case Level::Debug:
        return 'D';
    case Level::Verbose:
        return 'V';
    case Level::None:
    default:
        return '?';
    }
}

constexpr const char *level_color(Level level) noexcept {
    switch (level) {
    case Level::Error:
        return LOG_COLOR_E;
    case Level::Warn:
        return LOG_COLOR_W;
    case Level::Info:
        return LOG_COLOR_I;
    case Level::Debug:
        return LOG_COLOR_D;
    case Level::Verbose:
        return LOG_COLOR_V;
    case Level::None:
    default:
        return "";
    }
}
#endif

} // namespace

namespace detail {

void write_va_impl(LogConfig cfg, const char *tag, const char *fmt, va_list args) noexcept {
    if (fmt == nullptr) {
        return;
    }
#if ESP_LOG_VERSION == 2
    esp_log_va(cfg.to_esp_config(), tag, fmt, args);
#else
    const esp_log_level_t esp_lvl = to_esp_level(cfg.level);
    if (cfg.require_formatting) {
        const char *color = cfg.disable_color ? "" : level_color(cfg.level);
        const char *reset = cfg.disable_color ? "" : LOG_RESET_COLOR;
        const char *safe_tag = tag != nullptr ? tag : "";
        if (cfg.disable_timestamp) {
            esp_log_write(esp_lvl, tag, "%s%c %s: ", color, level_letter(cfg.level), safe_tag);
        } else {
            esp_log_write(esp_lvl, tag, "%s%c (%" PRIu32 ") %s: ", color, level_letter(cfg.level),
                          esp_log_timestamp(), safe_tag);
        }
        esp_log_writev(esp_lvl, tag, fmt, args);
        esp_log_write(esp_lvl, tag, "%s\n", reset);
    } else {
        esp_log_writev(esp_lvl, tag, fmt, args);
    }
#endif
}

void write_formatted_line(Level level, const char *tag, const char *line) noexcept {
    if (line == nullptr) {
        return;
    }
    const LogConfig cfg = LogConfig::defaults(level);
#if ESP_LOG_VERSION == 2
    esp_log(cfg.to_esp_config(), tag, "%s", line);
#else
    const esp_log_level_t esp_lvl = to_esp_level(level);
    const char *color = cfg.disable_color ? "" : level_color(level);
    const char *reset = cfg.disable_color ? "" : LOG_RESET_COLOR;
    const char *safe_tag = tag != nullptr ? tag : "";
    if (cfg.disable_timestamp) {
        esp_log_write(esp_lvl, tag, "%s%c %s: %s%s\n", color, level_letter(level), safe_tag, line,
                      reset);
    } else {
        esp_log_write(esp_lvl, tag, "%s%c (%" PRIu32 ") %s: %s%s\n", color, level_letter(level),
                      esp_log_timestamp(), safe_tag, line, reset);
    }
#endif
}

void log_hex_impl(const char *tag, std::span<const std::byte> data, Level level) noexcept {
    const esp_log_level_t esp_lvl = to_esp_level(level);
    std::size_t offset = 0U;
    while (offset < data.size()) {
        const std::size_t rem = data.size() - offset;
        const auto chunk = static_cast<uint16_t>(rem < kMaxBufferDumpChunk ? rem : kMaxBufferDumpChunk);
        esp_log_buffer_hex_internal(tag, data.data() + offset, chunk, esp_lvl);
        offset += chunk;
    }
}

void log_chars_impl(const char *tag, std::span<const std::byte> data, Level level) noexcept {
    const esp_log_level_t esp_lvl = to_esp_level(level);
    std::size_t offset = 0U;
    while (offset < data.size()) {
        const std::size_t rem = data.size() - offset;
        const auto chunk = static_cast<uint16_t>(rem < kMaxBufferDumpChunk ? rem : kMaxBufferDumpChunk);
        esp_log_buffer_char_internal(tag, data.data() + offset, chunk, esp_lvl);
        offset += chunk;
    }
}

void log_hexdump_impl(const char *tag, std::span<const std::byte> data, Level level) noexcept {
    const esp_log_level_t esp_lvl = to_esp_level(level);
    std::size_t offset = 0U;
    while (offset < data.size()) {
        const std::size_t rem = data.size() - offset;
        const auto chunk = static_cast<uint16_t>(rem < kMaxBufferDumpChunk ? rem : kMaxBufferDumpChunk);
        esp_log_buffer_hexdump_internal(tag, data.data() + offset, chunk, esp_lvl);
        offset += chunk;
    }
}

} // namespace detail

void set_level(idf_cpp::core::zstring_view tag, Level level) noexcept {
    esp_log_level_set(tag.c_str(), to_esp_level(level));
}

void set_all_levels(Level level) noexcept {
    esp_log_level_set("*", to_esp_level(level));
}

Level get_level(idf_cpp::core::zstring_view tag) noexcept {
    return from_esp_level(esp_log_level_get(tag.c_str()));
}

Level default_level() noexcept {
    return from_esp_level(esp_log_get_default_level());
}

#if defined(CONFIG_LOG_MASTER_LEVEL) && (CONFIG_LOG_MASTER_LEVEL)
void set_master_level(Level level) noexcept {
    esp_log_set_level_master(to_esp_level(level));
}

Level get_master_level() noexcept {
    return from_esp_level(esp_log_get_level_master());
}
#endif

uint32_t timestamp_ms() noexcept {
    return esp_log_timestamp();
}

uint32_t early_timestamp_ms() noexcept {
    return esp_log_early_timestamp();
}

idf_cpp::core::zstring_view system_timestamp() noexcept {
    return idf_cpp::core::zstring_view::from_c_str(esp_log_system_timestamp());
}

idf_cpp::core::Result<ScopedVprintfRedirect> ScopedVprintfRedirect::create(vprintf_like_t fn) noexcept {
    if (fn == nullptr) {
        return std::unexpected(idf_cpp::core::Error::invalid_arg());
    }
    const vprintf_like_t prev = esp_log_set_vprintf(fn);
    return ScopedVprintfRedirect{prev};
}

void ScopedVprintfRedirect::restore() noexcept {
    if (prev_ != nullptr) {
        esp_log_set_vprintf(std::exchange(prev_, nullptr));
    }
}

} // namespace idf_cpp::log
