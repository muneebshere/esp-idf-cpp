#pragma once

/**
 * @file httpd_transport.hpp
 * @brief Standalone and borrowed-HttpServerView HTTP transport configs for protocomm.
 */

#include <cstdint>
#include <expected>
#include <variant>

#include "idf_cpp/core/export.hpp"
#include "idf_cpp/core/result.hpp"
#include "idf_cpp/http/server.hpp"

namespace idf_cpp::prov {

/**
 * @brief Standalone HTTP server config (`protocomm` owns the internal `httpd_handle_t`).
 *
 * `protocomm_httpd_start()` sets `lru_purge_enable = true`, `max_open_sockets = 1`, and rejects
 * HTTP request bodies > 4096 B. `stack_size` defaults to 8192 B for Sec2 SRP6a/MPI headroom.
 */
IDF_CPP_EXPORT struct HttpdStandaloneConfig {
    uint16_t port{80U};
    uint16_t stack_size{8192U};
    uint8_t task_priority{5U};

    [[nodiscard]] constexpr core::Status validate() const noexcept {
        if (port == 0U || stack_size == 0U) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
};

/**
 * @brief Configuration borrowing an existing `idf_cpp::http::HttpServer` (`ext_handle_provided = true`).
 *
 * The owning `HttpServer` MUST outlive `ProtocommStarted`, reserve `max_uri_handlers` slots
 * for provisioning endpoints (+5 recommended), and allocate `>= 6144..8192 B` stack for Sec2.
 */
IDF_CPP_EXPORT struct HttpdBorrowedConfig {
    http::HttpServerView server{};

    [[nodiscard]] core::Status validate() const noexcept {
        if (!server.is_valid()) {
            return std::unexpected(core::Error::invalid_arg());
        }
        return {};
    }
};

IDF_CPP_EXPORT struct HttpdTransportConfig {
    std::variant<HttpdStandaloneConfig, HttpdBorrowedConfig> mode{HttpdStandaloneConfig{}};

    [[nodiscard]] static HttpdTransportConfig standalone(HttpdStandaloneConfig cfg = {}) noexcept {
        return HttpdTransportConfig{.mode = cfg};
    }

    [[nodiscard]] static HttpdTransportConfig borrowed(http::HttpServerView server) noexcept {
        return HttpdTransportConfig{.mode = HttpdBorrowedConfig{.server = server}};
    }

    [[nodiscard]] core::Status validate() const noexcept {
        if (const auto *sc = std::get_if<HttpdStandaloneConfig>(&mode)) {
            return sc->validate();
        }
        if (const auto *bc = std::get_if<HttpdBorrowedConfig>(&mode)) {
            return bc->validate();
        }
        return std::unexpected(core::Error::invalid_state());
    }
};

} // namespace idf_cpp::prov
