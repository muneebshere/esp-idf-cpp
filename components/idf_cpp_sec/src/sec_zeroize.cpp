#include "idf_cpp/sec/zeroize.hpp"

#include <cstddef>
#include <span>

#include "mbedtls/platform_util.h"

extern "C" {
#include "mbedtls/constant_time.h"
}

namespace idf_cpp::sec {

void zeroize(std::span<std::byte> buf) noexcept {
    if (!buf.empty()) {
        mbedtls_platform_zeroize(buf.data(), buf.size());
    }
}

bool constant_time_equal(std::span<const std::byte> lhs, std::span<const std::byte> rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    if (lhs.empty()) {
        return true;
    }
    return mbedtls_ct_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
}

} // namespace idf_cpp::sec
