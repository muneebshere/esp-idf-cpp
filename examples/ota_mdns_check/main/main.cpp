#include "idf_cpp/core/core.hpp"
#include "idf_cpp/mdns/mdns.hpp"
#include "idf_cpp/net/ip_address.hpp"
#include "idf_cpp/ota/ota.hpp"

namespace {

constexpr idf_cpp::core::zstring_view kTag{"ota_mdns"};

idf_cpp::Status inspect_firmware_and_mdns() noexcept {
    // 1. Running app metadata & boot partition info
    const auto desc = idf_cpp::ota::running_app_description();
    idf_cpp::log::info(kTag, "App: %.*s v%.*s",
                       static_cast<int>(desc.project_name().size()), desc.project_name().data(),
                       static_cast<int>(desc.version().size()), desc.version().data());

    auto running = idf_cpp::ota::BootPartitionInfo::running_partition();
    IDF_CPP_RETURN_IF_ERROR(running);
    idf_cpp::log::info(kTag, "Running partition: %.*s (offset 0x%lx)",
                       static_cast<int>(running->label().size()), running->label().data(),
                       static_cast<unsigned long>(running->address()));

    // 2. Constexpr IPv4 address check
    constexpr auto kLoopback = idf_cpp::net::Ipv4Address::loopback();
    static_assert(kLoopback.is_loopback());

    // 3. Configure mDNS daemon (requires esp_netif_init() in full networked firmware)
    idf_cpp::mdns::ServiceDaemon daemon;
    (void)daemon;
    return {};
}

} // namespace

extern "C" void app_main(void) {
    if (const auto st = inspect_firmware_and_mdns(); !st) {
        idf_cpp::log::error(kTag, "Failed: %.*s",
                            static_cast<int>(st.error().name().size()),
                            st.error().name().data());
    }
}
