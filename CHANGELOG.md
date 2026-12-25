# Changelog

All notable changes to `esp-idf-cpp` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-1.0 experimental `0.x`).

## [0.3.3] - 2026-12-25

### Added
- **HTTP (`idf_cpp_http`):** Exposed `esp_https_server` TLS session lifecycle callbacks (`user_cb`) and safe peer client-certificate inspection via `HttpsSessionEvent` (`Create`, `Close`, `Error`), non-owning `HttpsSessionView` (`sock_fd()`, `peer_cert_der()`, `peer_cert_sha256()`, `ciphersuite()`, `native_tls_handle()`, `ssl_userdata()`), `HttpsSessionCallback`, `kHttpsKeepPeerCertificateEnabled`, `kMaxHttpsSessionCallbackSlots`, and the backwards-compatible 2-argument `HttpsServer::create(const HttpsServerConfig &, HttpsSessionCallback)` overload.
- **TLS (`idf_cpp_tls`):** Added `tls::caps::kKeepPeerCertificateEnabled` normalizing `CONFIG_MBEDTLS_SSL_KEEP_PEER_CERTIFICATE`.
- **Tests & Docs (`idf_cpp_http`):** Added `CPP-07` and `CPP-08` loopback mTLS tests (DER & SHA-256 verification, `Create`/`Close`/`Error`, active `stop()` teardown, slot reclamation, fail-closed `Insecure` rejection) verified on physical `esp32` hardware (`31/31` `[http_s1b]` PASS) and updated `docs/api/http.md` with an mTLS revocation recipe.

### Changed
- **Umbrella (`idf_cpp`) & Lockstep Versioning:** Bumped `IDF_CPP_VERSION_PATCH` to `3` (`0.3.3`) and updated all component manifests and registry references in lockstep per `.github/workflows/release.yml`.

## [0.3.2] - 2026-12-21

### Added
- Component-level `README.md` files for all 13 `idf_cpp*` components so `components.espressif.com` renders per-component documentation on every package page.
- Registry `examples:` integration on `muneebshere/idf_cpp` (`core_timer_events` and `ota_mdns_check`) with standalone `main/idf_component.yml` manifests and example `README.md` guides.

### Changed
- Bumped `IDF_CPP_VERSION_PATCH` to `2` (`0.3.2`) across headers, component manifests, lockfile, and docs.

## [0.3.1] - 2026-12-20

### Changed
- Standardized the project and repository name to `esp-idf-cpp` (`https://github.com/muneebshere/esp-idf-cpp`) while keeping the C++ namespace (`idf_cpp::`), include root (`#include "idf_cpp/..."`), macros (`IDF_CPP_*`), and component names (`idf_cpp_*`) unchanged.
- Switched the ESP Component Registry publishing namespace to `muneebshere` across all 13 `idf_component.yml` manifests, `.github/workflows/release.yml`, `dependencies.lock`, and docs (resolving the `idf-cpp` namespace-not-found failure).
- Bumped `IDF_CPP_VERSION_PATCH` to `1` (`0.3.1`).

## [0.3.0] - 2026-12-18

Initial public release of `esp-idf-cpp` (renamed from internal development work, sanitized, and packaged for the ESP Component Registry).

### Added
- **Core (`idf_cpp_core`):** `Error` / `Result<T>` / `Status`, `UniqueHandle`, `BorrowedHandle`, `TypestateHandle`, `ParentAnchor` / `ChildHandle`, `IsrCallback` / `TaskCallback`, `zstring_view`, `FixedString<N>`, `MacAddress`, `Flags<E>`, `ScopeExit`, normalized `idf_cpp::soc::caps`, zero-bloat `idf_cpp::log`, and opt-in `log_format.hpp`.
- **Events & Timers (`idf_cpp_event`, `idf_cpp_timer`):** Typed `EventLoop`, `DefaultEventLoop`, self-unregister-safe `EventSubscription`, `HighResTimer` (Task & ISR dispatch), and `std::chrono`-compatible `SteadyClock`.
- **Security & TLS (`idf_cpp_sec`, `idf_cpp_tls`):** Bounded PSA Crypto wrappers (`Signer`/`MacEngine` polyfill), zeroizing `SecretBuffer`, hardware locks, NVS encryption helpers, `CrtBundle`, `TlsClientSession`, `TlsServerSession`, and app image verification.
- **Partitions & OTA (`idf_cpp_partition`, `idf_cpp_ota`):** Bounds-checked flash `Partition` & `MmapGuard`, `HttpsOtaClient` pull OTA, zero-pre-erase `OtaUpdateSession` / push OTA, and dual-slot anti-rollback helpers.
- **HTTP, IP & mDNS (`idf_cpp_http`, `idf_cpp_ip`, `idf_cpp_mdns`):** `HttpServer`, `HttpsServer`, `HttpClient`, TCP/SSL/WebSocket/SOCKS transports, `constexpr` IPv4/IPv6 value types, and `ServiceDaemon` over `espressif/mdns`.
- **BLE & Provisioning (`idf_cpp_nimble`, `idf_cpp_prov`):** Typestate NimBLE `HostSession`, `UniqueMbuf`, `GapService`, `NvsBondStore`, and modular `protocomm` + BLE/SoftAP/HTTP/Console provisioning without shadow manager tasks.
- **Umbrella (`idf_cpp`), Docs, CI & Examples:** `idf_component.yml` manifests for all 13 components, Tier-B self-contained guides (`docs/api/`), `docs/ROADMAP.md`, `CONTRIBUTING.md`, GitHub Actions CI, and runnable `examples/`.

### Changed
- Standardized component names, namespaces (`idf_cpp::`), include paths (`#include "idf_cpp/..."`), and macro prefixes (`IDF_CPP_*`) for public distribution and coexistence with `espressif/esp-idf-cxx`.
- Made `tools/lint_charter.py` cross-platform using `IDF_TOOLS_PATH` / `PATH` discovery.
