#pragma once

/**
 * @file host_internal.h
 * @brief Internal cross-translation-unit coordination hooks for `idf_cpp_nimble`.
 */

#include <cstdint>

#include "idf_cpp/bt/nimble/error.hpp"
#include "idf_cpp/core/string_and_bytes.hpp"

namespace idf_cpp::bt::nimble::detail {

enum class SingletonPhase : uint8_t {
    Idle = 0,
    Initialized = 1,
    Running = 2,
    Stopping = 3,
};

[[nodiscard]] SingletonPhase singleton_phase() noexcept;
[[nodiscard]] bool is_host_initialized() noexcept;

[[nodiscard]] HostStatus init_default_bond_store_impl() noexcept;
[[nodiscard]] HostStatus gap_service_init_impl() noexcept;
[[nodiscard]] HostStatus gap_service_set_name_impl(core::zstring_view name) noexcept;
void reset_gap_service_state() noexcept;

} // namespace idf_cpp::bt::nimble::detail
