#pragma once

/**
 * @file idf_cpp.hpp
 * @brief Umbrella public header for the esp-idf-cpp multi-component library.
 *
 * Re-exports all enabled domain umbrellas while intentionally excluding opt-in
 * heavy headers such as idf_cpp/core/log_format.hpp. Optional and registry-backed
 * domains (NimBLE, Provisioning, mDNS) are guarded on Kconfig / __has_include
 * so consumers not enabling them incur zero extra dependencies or registry pulls.
 */

#include "idf_cpp/core/core.hpp"         // IWYU pragma: export
#include "idf_cpp/event/event.hpp"       // IWYU pragma: export
#include "idf_cpp/http/http.hpp"         // IWYU pragma: export
#include "idf_cpp/net/ip_address.hpp"    // IWYU pragma: export
#include "idf_cpp/ota/ota.hpp"           // IWYU pragma: export
#include "idf_cpp/sec/sec.hpp"           // IWYU pragma: export
#include "idf_cpp/storage/partition.hpp" // IWYU pragma: export
#include "idf_cpp/timer/timer.hpp"       // IWYU pragma: export
#include "idf_cpp/tls/tls.hpp"           // IWYU pragma: export
#include "sdkconfig.h"               // IWYU pragma: keep

#if defined(CONFIG_BT_NIMBLE_ENABLED) && (CONFIG_BT_NIMBLE_ENABLED) && \
    __has_include("idf_cpp/bt/nimble/nimble.hpp")
#include "idf_cpp/bt/nimble/nimble.hpp" // IWYU pragma: export
#endif

#if __has_include("idf_cpp/prov/prov.hpp")
#include "idf_cpp/prov/prov.hpp" // IWYU pragma: export
#endif

#if __has_include("idf_cpp/mdns/mdns.hpp")
#include "idf_cpp/mdns/mdns.hpp" // IWYU pragma: export
#endif
