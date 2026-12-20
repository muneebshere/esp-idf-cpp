# `ota_mdns_check` Example

Minimal ESP-IDF v6.1+ C++26 example demonstrating `idf_cpp_ota`, `idf_cpp_partition`, `idf_cpp_ip`, and `idf_cpp_mdns`:

- Running firmware metadata readout via `idf_cpp::ota::running_app_description()`
- Active boot partition inspection via `idf_cpp::ota::BootPartitionInfo::running_partition()`
- `constexpr` IPv4 value checks with `idf_cpp::net::Ipv4Address`
- RAII `idf_cpp::mdns::ServiceDaemon` setup

## Build

```bash
idf.py set-target esp32
idf.py build
```
