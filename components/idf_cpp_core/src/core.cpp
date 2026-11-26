#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

#include <cstddef>
#include <span>
#include <string_view>

#include "esp_err.h"
#include "esp_idf_version.h"

namespace idf_cpp::core {

std::string_view idf_version_string() noexcept {
    const char *raw = esp_get_idf_version();
    return raw != nullptr ? std::string_view{raw} : std::string_view{"UNKNOWN"};
}

std::string_view error_name(esp_err_t code) noexcept {
    const char *raw = esp_err_to_name(code);
    return raw != nullptr ? std::string_view{raw} : std::string_view{"UNKNOWN"};
}

std::string_view error_name_to_buf(esp_err_t code, std::span<char> buf) noexcept {
    if (buf.empty() || buf.data() == nullptr) {
        return {};
    }
    const char *out = esp_err_to_name_r(code, buf.data(), buf.size());
    if (out == nullptr) {
        return {};
    }
    std::size_t len = 0U;
    while (len < buf.size() && out[len] != '\0') {
        ++len;
    }
    return std::string_view{out, len};
}

} // namespace idf_cpp::core
