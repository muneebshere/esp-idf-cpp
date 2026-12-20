# Security Policy

## Supported Versions

`esp-idf-cpp` is currently pre-1.0 (`0.x`). Security fixes are applied to the latest `0.x` minor release on `main`:

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | No (upgrade to latest `0.3.x`) |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (especially issues affecting `idf_cpp_sec`, `idf_cpp_tls`, `idf_cpp_ota`, `idf_cpp_prov`, or `idf_cpp_http`).

Instead, report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` on the repository).

Please include:
- Affected component(s) and version (`0.3.x` / commit hash)
- Target SoC (`esp32`, `esp32s2`, `esp32s3`) and relevant `sdkconfig` options
- Minimal reproduction or proof of concept
- Impact assessment (e.g., Flash-cache/IRAM fault, buffer safety, certificate verification bypass, rollback bypass)

We aim to acknowledge reports within **72 hours** and coordinate a fix and advisory before public disclosure.
