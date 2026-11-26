#pragma once

/**
 * @file core.hpp
 * @brief Umbrella public header for idf_cpp_core (zero <format> bloat).
 *
 * Intentionally excludes idf_cpp/core/log_format.hpp (opt-in only).
 */

#include "idf_cpp/core/callback_and_isr.hpp"       // IWYU pragma: export
#include "idf_cpp/core/dma_and_event_concepts.hpp" // IWYU pragma: export
#include "idf_cpp/core/export.hpp"                 // IWYU pragma: export
#include "idf_cpp/core/handle.hpp"                 // IWYU pragma: export
#include "idf_cpp/core/log.hpp"                    // IWYU pragma: export
#include "idf_cpp/core/result.hpp"                 // IWYU pragma: export
#include "idf_cpp/core/soc_caps.hpp"               // IWYU pragma: export
#include "idf_cpp/core/string_and_bytes.hpp"       // IWYU pragma: export
#include "idf_cpp/core/traits_and_units.hpp"       // IWYU pragma: export
