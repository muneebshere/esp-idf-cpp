# Contributing to `esp-idf-cpp`

Thank you for your interest in contributing to `esp-idf-cpp`! This guide covers environment setup, coding rules, static checks, testing, and how pull requests are reviewed.

---

## 1. Prerequisites & Environment Setup

- **ESP-IDF:** `v6.1+` (exported in your shell via `export.sh` / `export.ps1`, so `IDF_PATH` and `IDF_TOOLS_PATH` are set)
- **Compiler:** Xtensa GCC `15.2.0+` (`xtensa-esp32-elf-g++`, `-std=gnu++26`)
- **Static Analysis (recommended):** `esp-clang` / `clang-tidy` `21.1.3+`
- **Python:** `3.10+` (inside the ESP-IDF Python environment)

Clone the repository and build the unified verification harness:

```bash
git clone https://github.com/muneebshere/esp-idf-cpp.git
cd esp-idf-cpp
idf.py set-target esp32
idf.py build
```

`CMakeLists.txt` automatically copies `build/compile_commands.json` to the repository root via `touch_sync` for `clangd` and `lint_charter.py`.

---

## 2. Verification & Lint Gates

Before opening a pull request, run:

1. **Full Firmware Harness Build:**
   ```bash
   idf.py build
   ```
2. **Static Charter Lint & Two-Layer `clang-tidy` Gate:**
   ```bash
   python tools/lint_charter.py --profile repo
   # If build/ exists, also verify zero <format>/__cxa_* bloat and zero Flash vtables:
   python tools/lint_charter.py --profile repo --check-elf
   ```
   Use `--skip-clang-tidy` for a fast static/CMake/header-DAG pass when `clang-tidy` is not installed locally.
3. **Strict S0/S1 Syntax-Only Header Check:**
   Verify public headers compile cleanly under `-std=gnu++26 -fno-exceptions -fno-rtti -Wall -Wextra -Werror` for `esp32`, `esp32s2`, and `esp32s3`.
4. **Examples:**
   Build any example affected by your change (`idf.py -C examples/<name> build`).

---

## 3. Coding Standards Summary

All library code must uphold the guarantees documented in [`AGENTS.md`](AGENTS.md) and [`docs/DECISIONS.md`](docs/DECISIONS.md):

- **Zero Exceptions, Zero RTTI:** Never use `throw`, `try`, `catch`, `dynamic_cast`, `typeid`, or throwing stdlib functions (`std::stoi`, `std::stol`, `std::stof`). Use `<charconv>` (`std::from_chars`) for integer parsing.
- **Explicit Error Propagation:** Fallible functions return `[[nodiscard]] idf_cpp::Result<T>` (`std::expected<T, idf_cpp::Error>`) or `idf_cpp::Status`. Never call `std::expected::value()` (emits `abort()` under `-fno-exceptions`).
- **IRAM / ISR Safety:** C++ vtables live in Flash and crash when Flash cache is disabled. Never use virtual dispatch, heap allocation, or RTTI/exceptions inside `IDF_CPP_IRAM_ATTR` or ISR callbacks. Separate `IsrCallback` (static `IRAM_ATTR` trampoline + `IsrContext`) from `TaskCallback`.
- **RAII & Lifetimes:** Wrap C handles in move-only `UniqueHandle<Traits>` / `TypestateHandle` / `ParentAnchor` + `ChildHandle` with two-phase `create(...)` factories. Use `zstring_view` when passing strings across C FFI boundaries requiring NUL termination.
- **Zero Binary Bloat:** Never include `<iostream>` in library or runtime paths. Never include `idf_cpp/core/log_format.hpp` (`<format>`) in umbrella or library headers.
- **C++26 Designated Initializers:** Keep aggregate members in exact declaration order without nested/array designators.
- **Strict IWYU & FreeRTOS Header Order:** Always include `freertos/FreeRTOS.h // IWYU pragma: keep` before any other `freertos/*.h` header. Use `// IWYU pragma: export` in umbrella headers.

---

## 4. Documentation & Test Mirroring

- **Two-Tier Documentation:**
  - **Tier A (`.hpp`):** Document non-obvious contracts, thread/ISR safety, lifetime preconditions, and error semantics. Avoid redundant boilerplate.
  - **Tier B (`docs/api/<domain>.md`):** Self-contained domain guide covering concepts, state machines, `CONFIG_*` options, S0/S1 matrices, and usage recipes.
- **Mirrored Unity Tests (`main/`):** New features and bug fixes should include Unity tests under `main/` mirroring ESP-IDF's `test_apps/` behavior, plus compile-time `static_assert(!requires{ ... })` proofs for invalid states eliminated by the type system.
- **Honest Verification Labels:** In PR descriptions and docs, only check `HIL-verified [S0]`, `QEMU-verified`, or `Compile-verified [S1]` for checks you actually executed. Never claim S1 hardware execution unless tested on physical S1 silicon.

---

## 5. How This Project Is Built

`esp-idf-cpp` was built using a specification-driven, multi-perspective audit workflow (combining deterministic ESP-IDF API surface manifests, clean-room test-spec extraction, independent architectural/red-team reviews, and strict compiler/ELF gates).

If you are using AI coding agents, follow [`AGENTS.md`](AGENTS.md) for the exact C++26 constraints and tooling rules. Historical design records and audit reports are archived under `docs/internal/` for reference.

---

## 6. Pull Request & Commit Policy

- **Signed Commits Required:** Sign all commits (`git commit -S`) using a GPG or SSH key. Do not submit unsigned commits.
- **Keep PRs Focused:** One domain or cohesive fix per PR; keep `main` link-complete and CI-green.
- **Community Standards:** All contributors agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
