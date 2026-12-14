#pragma once

/**
 * @file sec.hpp
 * @brief Umbrella include for idf_cpp_sec (Seam #5 / Chunk C10A).
 */

#include "idf_cpp/sec/config.hpp"            // IWYU pragma: export
#include "idf_cpp/sec/crypto_ops.hpp"        // IWYU pragma: export
#include "idf_cpp/sec/entropy_and_locks.hpp" // IWYU pragma: export
#include "idf_cpp/sec/error.hpp"             // IWYU pragma: export
#include "idf_cpp/sec/nvs_sec.hpp"           // IWYU pragma: export
#include "idf_cpp/sec/polyfill.hpp"          // IWYU pragma: export
#include "idf_cpp/sec/types.hpp"             // IWYU pragma: export
#include "idf_cpp/sec/zeroize.hpp"           // IWYU pragma: export
