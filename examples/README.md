# `esp-idf-cpp` Examples

Runnable minimal ESP-IDF v6.1+ C++26 projects demonstrating `esp-idf-cpp` components.

| Example | Components Demonstrated | Description |
| :--- | :--- | :--- |
| [`core_timer_events`](core_timer_events/) | `idf_cpp_core`, `idf_cpp_event`, `idf_cpp_timer` | Non-throwing `Result<T>`, typed `EventTag` + `EventLoop`, and RAII `HighResTimer` |
| [`ota_mdns_check`](ota_mdns_check/) | `idf_cpp_partition`, `idf_cpp_ota`, `idf_cpp_ip`, `idf_cpp_mdns` | Running/next OTA slot inspection, app descriptor readout, `IpAddress`, and `mdns::ServiceDaemon` setup |

## Building an Example

Each example points `EXTRA_COMPONENT_DIRS` at `../../components` so it builds directly against the local repository checkout:

```bash
cd examples/core_timer_events
idf.py set-target esp32
idf.py build
```

To use `esp-idf-cpp` from the **ESP Component Registry** in your own standalone project instead of `EXTRA_COMPONENT_DIRS`, remove `EXTRA_COMPONENT_DIRS` and run:

```bash
idf.py add-dependency "muneebshere/idf_cpp^0.3.1"
```
