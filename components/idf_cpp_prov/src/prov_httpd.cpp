#include "idf_cpp/prov/httpd_transport.hpp"
#include "idf_cpp/prov/protocomm.hpp"

#include <expected>
#include <variant>

#include <esp_err.h>
#include <protocomm.h>
#include <protocomm_httpd.h>

#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov::detail {

core::Status httpd_start_native(void *pc_raw, const HttpdTransportConfig &config,
                                void **ext_httpd_storage, TransportKind *kind_out) noexcept {
    IDF_CPP_RETURN_IF_ERROR(config.validate());

    protocomm_httpd_config_t raw{};
    if (const auto *sc = std::get_if<HttpdStandaloneConfig>(&config.mode)) {
        raw.ext_handle_provided = false;
        raw.data.config.port = sc->port;
        raw.data.config.stack_size = sc->stack_size;
        raw.data.config.task_priority = sc->task_priority;

        const esp_err_t err = protocomm_httpd_start(static_cast<protocomm_t *>(pc_raw), &raw);
        if (err != ESP_OK) {
            return std::unexpected(core::Error{err});
        }
        *kind_out = TransportKind::HttpdStandalone;
        return {};
    }

    const auto *bc = std::get_if<HttpdBorrowedConfig>(&config.mode);
    if (bc == nullptr) {
        return std::unexpected(core::Error::invalid_state());
    }
    // protocomm_httpd.c casts pc->priv as httpd_handle_t* (`*server`), requiring a pinned double pointer.
    *ext_httpd_storage = bc->server.native_handle();
    raw.ext_handle_provided = true;
    raw.data.handle = static_cast<void *>(ext_httpd_storage);

    const esp_err_t err = protocomm_httpd_start(static_cast<protocomm_t *>(pc_raw), &raw);
    if (err != ESP_OK) {
        *ext_httpd_storage = nullptr;
        return std::unexpected(core::Error{err});
    }
    *kind_out = TransportKind::HttpdBorrowed;
    return {};
}

core::Status httpd_stop_native(void *pc_raw, void **ext_httpd_storage) noexcept {
    const esp_err_t err = protocomm_httpd_stop(static_cast<protocomm_t *>(pc_raw));
    if (err == ESP_OK && ext_httpd_storage != nullptr) {
        *ext_httpd_storage = nullptr;
    }
    return core::make_status(err);
}

} // namespace idf_cpp::prov::detail
