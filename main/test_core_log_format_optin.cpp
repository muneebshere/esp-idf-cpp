// Leg 3 Isolated Opt-In <format> Logging Test TU (ADR-007)
// Deliberately isolated into its own TU so idf_cpp/core/log_format.hpp (~350 KB <format> tables)
// is never pulled into core.hpp, idf.hpp, or zero-bloat TUs.

#include <cstdarg>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string_view>

#include "idf_cpp/core/log.hpp"
#include "idf_cpp/core/log_format.hpp"
#include "unity.h"

namespace {

// Compile-time negative proof: StackBufSize < 2 is rejected (needs >= 1 char + NUL terminator)
template <std::size_t N>
concept CanFmtInfoN = requires { idf_cpp::log::fmt::info<N>("T", "x"); };
template <std::size_t N>
concept CanFmtLogN = requires { idf_cpp::log::fmt::log<N>(idf_cpp::log::Level::Info, "T", "x"); };
template <std::size_t N>
concept CanFmtLoggerN = requires { idf_cpp::log::fmt::FormatLogger<"T", N>::info("x"); };

static_assert(!CanFmtInfoN<1U>);
static_assert(!CanFmtInfoN<0U>);
static_assert(!CanFmtLogN<1U>);
static_assert(!CanFmtLoggerN<1U>);
static_assert(CanFmtInfoN<2U>);
static_assert(CanFmtLogN<2U>);
static_assert(CanFmtLoggerN<2U>);

static_assert(idf_cpp::log::fmt::FormatLogger<"FMT_OPT">::tag().view() ==
              std::string_view{"FMT_OPT"});

constexpr std::size_t kFmtCaptureSize = 1024U;
std::size_t g_fmt_len = 0U;
char g_fmt_buf[kFmtCaptureSize]{};

void reset_fmt_buf() noexcept {
    g_fmt_len = 0U;
    g_fmt_buf[0] = '\0';
}

int fmt_vprintf_capture(const char *format, va_list args) {
    if (g_fmt_len >= kFmtCaptureSize) {
        return 0;
    }
    const std::size_t rem = kFmtCaptureSize - g_fmt_len;
    const int n = std::vsnprintf(&g_fmt_buf[g_fmt_len], rem, format, args);
    if (n > 0) {
        const std::size_t added =
            (static_cast<std::size_t>(n) < rem) ? static_cast<std::size_t>(n) : (rem - 1U);
        g_fmt_len += added;
    }
    g_fmt_buf[g_fmt_len] = '\0';
    return n;
}

} // namespace

TEST_CASE("Opt-in idf_cpp::log::fmt formatted logging and truncation safety",
          "[idf_core][log_format]") {
    idf_cpp::log::set_all_levels(idf_cpp::log::Level::Info);

    auto cap = idf_cpp::log::ScopedVprintfRedirect::create(fmt_vprintf_capture);
    TEST_ASSERT_TRUE(cap.has_value());

    reset_fmt_buf();
    idf_cpp::log::fmt::log(idf_cpp::log::Level::Info, "FMT_OPT", "val={} hex={:#x}", 42, 0xABU);
    idf_cpp::log::fmt::info("FMT_OPT", "info msg {}", 123);
    idf_cpp::log::fmt::warn("FMT_OPT", "warn msg {}", "abc");
    idf_cpp::log::fmt::error("FMT_OPT", "err msg {}", -7);

    using FmtLog = idf_cpp::log::fmt::FormatLogger<"FMT_OPT">;
    FmtLog::info("logger info {}", 77);
    FmtLog::warn("logger warn {}", 88);
    FmtLog::error("logger err {}", 99);

    const std::size_t first_pass_len = g_fmt_len;
    const bool has_log = (std::strstr(g_fmt_buf, "val=42 hex=0xab") != nullptr);
    const bool has_info = (std::strstr(g_fmt_buf, "info msg 123") != nullptr);
    const bool has_warn = (std::strstr(g_fmt_buf, "warn msg abc") != nullptr);
    const bool has_err = (std::strstr(g_fmt_buf, "err msg -7") != nullptr);
    const bool has_fl_info = (std::strstr(g_fmt_buf, "logger info 77") != nullptr);
    const bool has_fl_warn = (std::strstr(g_fmt_buf, "logger warn 88") != nullptr);
    const bool has_fl_err = (std::strstr(g_fmt_buf, "logger err 99") != nullptr);

    // Bounded stack-buffer truncation check (StackBufSize = 16 -> 15 chars + NUL = "0123456789ABCDE")
    reset_fmt_buf();
    idf_cpp::log::fmt::info<16>("TRUNC", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    const std::size_t trunc_pass_len = g_fmt_len;
    const bool has_trunc_prefix = (std::strstr(g_fmt_buf, "0123456789ABCDE") != nullptr);
    const bool has_overflow_char = (std::strstr(g_fmt_buf, "0123456789ABCDEF") != nullptr);

    cap->restore();
    idf_cpp::log::set_all_levels(idf_cpp::log::Level::Info);

#if CONFIG_IDF_TARGET_ESP32S3
    if (first_pass_len == 0U && trunc_pass_len == 0U) {
        TEST_IGNORE_MESSAGE("QEMU esp32s3 unemulated EXTMEM_DCACHE_CTRL_REG forces "
                            "constrained_env=1, bypassing esp_log_set_vprintf");
    }
#else
    (void)first_pass_len;
    (void)trunc_pass_len;
#endif

    TEST_ASSERT_TRUE(has_log);
    TEST_ASSERT_TRUE(has_info);
    TEST_ASSERT_TRUE(has_warn);
    TEST_ASSERT_TRUE(has_err);
    TEST_ASSERT_TRUE(has_fl_info);
    TEST_ASSERT_TRUE(has_fl_warn);
    TEST_ASSERT_TRUE(has_fl_err);
    TEST_ASSERT_TRUE(has_trunc_prefix);
    TEST_ASSERT_FALSE(has_overflow_char);
}
