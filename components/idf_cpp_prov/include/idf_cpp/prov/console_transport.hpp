#pragma once

/**
 * @file console_transport.hpp
 * @brief UART/REPL console transport configuration for protocomm.
 *
 * Note: `protocomm_console_stop()` signals shutdown asynchronously via `xTaskNotifyGive`
 * (exits on its ~10 ms polling loop) and leaves the UART0 driver installed (`uart_driver_install`).
 */

#include <cstdint>
#include <expected>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov {

IDF_CPP_EXPORT struct ConsoleTransportConfig {
    uint32_t stack_size{4096U};
    uint8_t task_priority{3U};

    [[nodiscard]] constexpr core::Status validate() const noexcept {
        if (stack_size == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
};

} // namespace idf_cpp::prov
