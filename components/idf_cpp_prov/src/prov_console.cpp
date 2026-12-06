#include "idf_cpp/prov/console_transport.hpp"

#include <esp_err.h>
#include <protocomm.h>
#include <protocomm_console.h>

#include "idf_cpp/core/result.hpp"

namespace idf_cpp::prov::detail {

core::Status console_start_native(void *pc_raw, const ConsoleTransportConfig &config) noexcept {
    IDF_CPP_RETURN_IF_ERROR(config.validate());

    protocomm_console_config_t raw{};
    raw.stack_size = config.stack_size;
    raw.task_priority = config.task_priority;
    return core::make_status(protocomm_console_start(static_cast<protocomm_t *>(pc_raw), &raw));
}

core::Status console_stop_native(void *pc_raw) noexcept {
    return core::make_status(protocomm_console_stop(static_cast<protocomm_t *>(pc_raw)));
}

} // namespace idf_cpp::prov::detail
