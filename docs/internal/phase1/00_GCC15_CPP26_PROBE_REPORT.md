# 00 — Xtensa GCC 15.2.0 C++26, Stdlib & IRAM Empirical Probe Report

> **Phase 1 Authoritative Deliverable (Workstream 1.1).**
> Reproducible probe script: [`tools/phase1/gcc15_cpp_probe.py`](../../../tools/phase1/gcc15_cpp_probe.py)
> Executed empirically on **2026-11-25** across `S0` (`esp32`) and `S1` (`esp32s2`, `esp32s3`) Xtensa GCC `15.2.0` + `esp-clangd 21.1.3` + `xtensa-esp32*-elf-{nm,objdump,size}` with zero mutation to workspace `sdkconfig` (`SHA256: 721bfe87e9e6...`) or root `compile_commands.json` (`SHA256: 9915453db9ef...`).

---

## 1. Executive Summary & Charter-Locking Findings

All three empirical probe suites passed across `esp32` (`S0`), `esp32s2` (`S1`), `esp32s3` (`S1`), and `esp-clangd 21.1.3` under strict flags (`-std=gnu++26 -fno-exceptions -fno-rtti -Os -Wall -Wextra -Wunused-parameter -Wsign-compare -Wenum-conversion -Werror`, after stripping ESP-IDF's global `-Wno-*` relaxations per [`01_MCP_CONCURRENCY_AND_QEMU_REPORT.md`](../phase0/01_MCP_CONCURRENCY_AND_QEMU_REPORT.md) §3.2).

### Critical Architectural Findings Locked for the Phase 1 Core Charter (`WS 1.2`)

1. **HIGH-SEVERITY LINKER HAZARD CAUGHT (`IRAM_ATTR` on External-Linkage C++ Templates):**
   ESP-IDF's `IRAM_ATTR` (`__attribute__((section(".iram1." #__COUNTER__)))`) expands `__COUNTER__` **once** at template definition time. On an **external-linkage** template (`inline` or `class::static` member template), GCC `15.2.0` places all instantiations in a TU into that same `.iram1.<N>` section and emits a COMDAT `.group` keyed solely by the **first instantiation symbol**. When two TUs share an overlapping instantiation (e.g., `comdat_a.cpp` instantiates `ext_iram_tmpl<3>`, `comdat_b.cpp` instantiates `ext_iram_tmpl<3>` + `ext_iram_tmpl<7>`), the linker discards the second TU's entire `.iram1.<N>` section—**silently evicting `ext_iram_tmpl<7>` and resolving its literal call target to `0x00000000` (`ill` crash)**.
   - **Mandatory Charter Rule:** Never put `IRAM_ATTR` on external-linkage (`inline` / static-member) template functions. Instead, delegate `IsrCallback::bind()` to an **internal-linkage (`static`) free template** (`namespace detail { template <typename Callable> static IRAM_ATTR void isr_trampoline(...) }`), which emits **zero COMDAT `.group` sections** and preserves 100% of instantiations across multi-TU links (`tu1` + `tu2` verified across `esp32`, `esp32s2`, `esp32s3`, plus `esp-clangd 21.1.3`).
2. **IRAM Switch Safety Depends on ESP-IDF Flags:**
   Without `-fno-jump-tables -fno-tree-switch-conversion`, GCC `15.2.0` at `-Os` compiles switches inside `IRAM_ATTR` functions to `.rodata` jump tables (`32 B`) and `.rodata.CSWTCH$1` lookup arrays (`24 B`) referenced via `R_XTENSA_32` from `.iram1.*.literal`—a guaranteed Flash-cache panic when Flash cache is disabled. With ESP-IDF's `-fno-jump-tables -fno-tree-switch-conversion`, **zero** `.rodata` sections or relocations are emitted across all 3 Xtensa targets.
3. **`std::expected` Under `-fno-exceptions`:**
   Monadic operations (`.and_then`, `.transform`, `.or_else`, `.transform_error`, `.has_value()`, `*res`, `.error()`) emit **zero** `__cxa_*`, `_Unwind_*`, `bad_expected_access`, or `abort` symbols in both `.o` and `--gc-sections` linked ELFs. Calling `.value()` compiles cleanly (`rc=0`) and emits a branch to **`abort()`** when `!has_value()`—confirming the Charter rule forbidding `.value()` in library and application paths.
4. **`std::move_only_function` vs. Custom `FunctionRef`:**
   `std::move_only_function<void(int) noexcept>` is **`20` bytes** (`alignof == 4`) on Xtensa GCC `15.2.0` and `esp-clangd 21.1.3`, with an exact **12-byte** zero-heap SBO capacity (`0..12 B` captures emit zero `operator new`/`delete`; `>=16 B` captures emit heap allocation via `_Znwj` / `_ZdlPvj`). Non-owning `FunctionRef<R(Args...) noexcept>` is **`8` bytes** (`alignof == 4`), passes in registers (`a2`, `a3`), and invokes via a single `callx8 a3` (`14 B` `.text`) with zero memory load.
5. **`<format>` vs. `<charconv>` Size Shock:**
   `std::format_to_n` pulls **`37,795 B`** (`17,319 B .text + 2,188 B .literal + 18,288 B .rodata`) into the calling `.o` (including Unicode 16.0.0 `__gcb_edges`/`__escape_edges`/`__incb_edges` and `__formatter_fp`), and **`+350,108 B` (`~341.9 KB`)** at link time (`libstdc++.a` Ryu tables + `std::locale` + `time_get`/`money_get` + `vfprintf`/`vfwprintf`). Integer `<charconv>` costs only `+412 B` (`from_chars`) / `+1,009 B` (`to_chars`) linked, whereas floating-point `<charconv>` links `fast_float` (`+41,104 B`) and Ryu (`+146,828 B`). This strictly validates separating opt-in [`idf_cpp/core/log_format.hpp`](../../../components/idf_cpp_core/include/idf_cpp/core/log_format.hpp) from default [`idf_cpp/core/log.hpp`](../../../components/idf_cpp_core/include/idf_cpp/core/log.hpp).
6. **GCC `15.2.0` vs. `esp-clangd 21.1.3` Discrepancy & Config Findings:**
   All 15 C++26 language/negative probes and all 14 header `__has_include` checks agree **100%** once `.clangd` sits in an ancestor directory of checked TUs and `@.../toolchain/cxxflags` (`-specs=.../picolibc.specs`) is preserved for `--query-driver`. Only one feature-test macro differs: `__cpp_structured_bindings` is **`202403L`** in GCC `15.2.0` (`P0963R3`) vs. **`202411L`** in `esp-clangd 21.1.3` (`P1061R10`), while both compile `if (auto [x, y] = ...)` cleanly.

---

## 2. Verified Toolchain Environment & Isolation

| Target / Tool | Tier | Exact Version / Configuration | Setup Latency |
| :--- | :---: | :--- | :---: |
| **`xtensa-esp32-elf-g++.exe`** | `S0` | `xtensa-esp-elf-g++.exe (crosstool-NG esp-15.2.0_20251204) 15.2.0` | Workspace `build/compile_commands.json` |
| **`xtensa-esp32s2-elf-g++.exe`** | `S1` | `xtensa-esp-elf-g++.exe (crosstool-NG esp-15.2.0_20251204) 15.2.0` | `44.49 s` isolated `reconfigure` |
| **`xtensa-esp32s3-elf-g++.exe`** | `S1` | `xtensa-esp-elf-g++.exe (crosstool-NG esp-15.2.0_20251204) 15.2.0` | `39.57 s` isolated `reconfigure` |
| **`esp-clangd`** | IDE | `clangd version 21.1.3 (https://github.com/espressif/llvm-project.git esp-21.1.3_20260408)` | `--check` + `beruang-lsp-mcp` live (`0` diags on `core.cpp`) |
| **Binutils** | `S0`/`S1` | `xtensa-esp32{,s2,s3}-elf-{nm,objdump,size}.exe` (`esp-15.2.0_20251204`) | Same toolchain `bin/` |

### Crucial `esp-clangd 21.1.3` Calibration Observations
- **Preserve `-specs=.../picolibc.specs` in `compile_commands.json`:** Stripping `-specs=.../picolibc.specs` before `--query-driver` invokes `xtensa-esp32-elf-g++.exe` breaks system include order for `picolibc` + `libstdc++ 15.2.0`, causing `unknown type name '__IMPORT'` / `'__FILE'` inside `<format>`/`<charconv>` headers. Preserving `@.../toolchain/cxxflags` resolves all C++26 headers with `0` errors.
- **Ancestor `.clangd` Placement & `--check` Tweak Noise:** `.clangd`'s `Remove:` list (`-fno-shrink-wrap`, `-fstrict-volatile-bitfields`, `-fno-tree-switch-conversion`, etc.) applies only to files under the `.clangd` directory tree. In standalone `clangd --check` mode, code-action verification logs benign `tweak: ExpandDeducedType ==> FAIL` messages on `auto` in dependent/pack contexts (`p2662`, `p0847`); these are IDE tweak probes, not compiler errors (`compiler_error_count == 0`).

---

## 3. Suite 1 — C++26 Core Language Matrix & Stdlib Availability

### 3.1 Core Language & Negative Probes (`S0` + `S1` GCC 15.2.0 vs. `esp-clangd 21.1.3`)

| Probe ID | Feature / Paper | Expected | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | `esp-clangd 21.1.3` | Agree | Key Observed Diagnostic / Behavior |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `p2662_pack_indexing_pos` | Pack indexing `Ts...[0]`, `args...[1]` (`P2662`) | PASS | PASS (`645 ms`) | PASS (`390 ms`) | PASS (`363 ms`) | PASS (`800 ms`) | **Yes** | `__cpp_pack_indexing >= 202311L` verified |
| `p2573_delete_reason_pos` | `= delete("reason")` declaration (`P2573`) | PASS | PASS (`190 ms`) | PASS (`164 ms`) | PASS (`166 ms`) | PASS (`550 ms`) | **Yes** | Compiles cleanly with `-Wall -Wextra -Werror` |
| `p2573_delete_reason_neg` | `= delete("reason")` call diagnostic (`P2573`) | FAIL | FAIL (`376 ms`) | FAIL (`988 ms`) | FAIL (`426 ms`) | FAIL (`1097 ms`) | **Yes** | Both emit `"Use SafeApi::create() instead"` |
| `p0847_deducing_this_pos` | Deducing `this` + `forward_like` + CRTP + rec lambda (`P0847`) | PASS | PASS (`683 ms`) | PASS (`335 ms`) | PASS (`339 ms`) | PASS (`1068 ms`) | **Yes** | `&`/`const&`/`&&` value categories preserved |
| `p2169_placeholder_pos` | Placeholder `_` locals, SB, init-captures (`P2169`) | PASS | PASS (`151 ms`) | PASS (`190 ms`) | PASS (`120 ms`) | PASS (`332 ms`) | **Yes** | `auto _ = 1; auto _ = 2; [_ = 3, _ = 4]` valid |
| `p2169_placeholder_ambig_neg` | Capture ambiguous outer `_` (`[_]`) (`P2169`) | FAIL | FAIL (`118 ms`) | FAIL (`107 ms`) | FAIL (`115 ms`) | FAIL (`356 ms`) | **Yes** | Both reject: `reference to '_' is ambiguous` |
| `p2738_constexpr_void_ptr_pos` | `constexpr` `void*` → `T*` `static_cast` (`P2738`) | PASS | PASS (`130 ms`) | PASS (`130 ms`) | PASS (`112 ms`) | PASS (`292 ms`) | **Yes** | `consteval` `static_cast<int*>(void*)` passes |
| `p2747_constexpr_placement_new_pos` | `constexpr` placement `new` into union typed storage (`P2747`) | PASS | PASS (`133 ms`) | PASS (`130 ms`) | PASS (`121 ms`) | PASS (`445 ms`) | **Yes** | `::new (static_cast<void*>(&s.obj)) T(...)` passes |
| `p2747_placement_new_bytebuf_probe` | `constexpr` placement `new` into `unsigned char[]` | FAIL | FAIL (`143 ms`) | FAIL (`135 ms`) | FAIL (`128 ms`) | FAIL (`341 ms`) | **Yes** | Both reject: `unsigned char[4]` not similar to `Item` |
| `p0963_structured_binding_condition_pos` | `if (auto [x, y] = expr)` in condition (`P0963`) | **Empirical** | **PASS** (`109 ms`) | **PASS** (`96 ms`) | **PASS** (`115 ms`) | **PASS** (`339 ms`) | **Yes** | Supported in both GCC 15.2.0 & Clangd 21.1.3 |
| `desig_out_of_order_neg` | `Cfg{.b = 20, .a = 10}` (tested w/ & w/o `-Werror`) | FAIL | FAIL (`127 ms`) | FAIL (`118 ms`) | FAIL (`106 ms`) | FAIL (`272 ms`) | **Yes** | GCC hard error (`rc=1` even w/o `-Werror`); clangd `-Werror=reorder-init-list` |
| `desig_nested_neg` | Nested designator `Outer{.in.x = 5}` | FAIL | FAIL (`131 ms`) | FAIL (`98 ms`) | FAIL (`100 ms`) | FAIL (`256 ms`) | **Yes** | Rejected by both (`expected primary-expression` / `-Wc99-designator`) |
| `desig_mixed_neg` | Mixed positional + designated `Cfg{10, .b = 20}` | FAIL | FAIL (`101 ms`) | FAIL (`93 ms`) | FAIL (`89 ms`) | FAIL (`294 ms`) | **Yes** | Rejected by both |
| `desig_array_neg` | Array designator `int arr[4] = {[2] = 7}` | FAIL | FAIL (`102 ms`) | FAIL (`99 ms`) | FAIL (`105 ms`) | FAIL (`266 ms`) | **Yes** | GCC `sorry, unimplemented`; clangd `-Wc99-designator` |
| `stdlib_headers_and_symbols_pos` | Available C++23/26 stdlib symbols compile check | PASS | PASS (`4711 ms`) | PASS (`2389 ms`) | PASS (`2276 ms`) | PASS (`2752 ms`) | **Yes** | Clean `0`-warning pass across all 3 targets + clangd |

### 3.2 Header Availability & Feature-Test Macro Matrix (`GCC 15.2.0` vs. `esp-clangd 21.1.3`)

| Header | `__has_include` (GCC & Clangd) | Relevant Macro(s) | GCC `15.2.0` Value | `esp-clangd 21.1.3` Match | Notes for Core Charter |
| :--- | :---: | :--- | :---: | :---: | :--- |
| `<version>` | `true` | `__cplusplus` | `202400L` | **Exact Match** | `-std=gnu++26` experimental C++26 mode |
| *(Core)* | — | `__cpp_pack_indexing` | `202311L` | **Exact Match** | Usable everywhere (`P2662`) |
| *(Core)* | — | `__cpp_deleted_function` | `202403L` | **Exact Match** | Usable for diagnostic guidance (`P2573`) |
| *(Core)* | — | `__cpp_explicit_this_parameter` | `202110L` | **Exact Match** | Usable for `StrongValue`/builders (`P0847`) |
| *(Core)* | — | `__cpp_placeholder_variables` | `202306L` | **Exact Match** | Usable for `_` RAII/unused bindings (`P2169`) |
| *(Core)* | — | `__cpp_constexpr` | `202406L` | **Exact Match** | Includes `P2738` & `P2747` |
| *(Core)* | — | **`__cpp_structured_bindings`** | **`202403L`** | **DIFF (`202411L`)** | GCC = P0963R3 (`if(auto[...])`); Clangd also defines P1061R10 pack SB (`202411L`). **Do not use structured-binding packs** (`C++26` P1061) since GCC 15.2.0 lacks P1061. |
| `<expected>` | `true` | `__cpp_lib_expected` | `202211L` | **Exact Match** | `std::expected`, `std::unexpected`, monadic ops |
| `<functional>` | `true` | `__cpp_lib_move_only_function` | `202110L` | **Exact Match** | `std::move_only_function` present (`20 B` / `12 B` SBO) |
| `<functional>` | `true` | `__cpp_lib_function_ref` | *undefined* | **Exact Match** | **`std::function_ref` absent** → implement custom 8-byte `idf_cpp::FunctionRef` |
| `<charconv>` | `true` | `__cpp_lib_to_chars` / `__cpp_lib_constexpr_charconv` | `202306L` / `202207L` | **Exact Match** | `from_chars`/`to_chars` int & float available |
| `<format>` | `true` | `__cpp_lib_format` | `202311L` | **Exact Match** | Opt-in `log_format.hpp` ONLY (~37 KB `.o` / ~342 KB linked) |
| `<source_location>` | `true` | `__cpp_lib_source_location` | `201907L` | **Exact Match** | Available for diagnostics / constrained logging |
| `<span>` | `true` | `__cpp_lib_span` / `__cpp_lib_span_initializer_list` | `202311L` / `202311L` | **Exact Match** | Primary byte/array view type |
| `<utility>` | `true` | `__cpp_lib_forward_like` / `__cpp_lib_unreachable` | `202207L` / `202202L` | **Exact Match** | Supports deducing `this` forwarding |
| `<inplace_vector>` | **`false`** | `__cpp_lib_inplace_vector` | *undefined* | **Exact Match** | Absent in GCC 15.2.0 (implement minimal fixed storage if needed) |
| `<debugging>` | **`false`** | `__cpp_lib_debugging` | *undefined* | **Exact Match** | Absent in GCC 15.2.0 |
| `<scope>` / `<mdspan>` | **`false`** | — | *undefined* | **Exact Match** | `<scope>` absent → provide `idf_cpp::ScopeExit<F>` |
| `<print>` / `<execution>` / `<flat_map>` | `true` | — | *present* | **Exact Match** | `<print>` pulls `<format>` bloat; Layer-1 stays `<format>`-free |

---

## 4. Suite 2 — Stdlib `-fno-exceptions -fno-rtti` & Binary Size Audit (`-Os`)

### 4.1 `std::expected<T, Error>` Exception-Free Proof (`xtensa-esp32*-elf-nm` + `objdump`)

| Probe | Compile (`S0`/`S1`) | Link (`--gc-sections`) | `.o` `.text` (Berkeley) | Linked ELF `.text` (`S0` / `S2` / `S3`) | Exception / Abort Symbols (`nm`) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`monadic_no_value`** (`.and_then`, `.transform`, `.or_else`, `.transform_error`, `has_value()`, `*res`, `.error()`) | `0` | `0` | `250 B` | `751 B` / `783 B` / `751 B` | **0 `__cxa_*`**, **0 `_Unwind_*`**, **0 `bad_expected_access`**, **`abort` stripped by `--gc-sections`** |
| **`with_value`** (calls `e.value()`) | `0` | `0` | `139 B` | `663 B` / `695 B` / `663 B` | Compiles cleanly; **`00000006 T abort` retained** (`R_XTENSA_32 abort` in `.literal._Z20call_value_unchecked...`) |

Disassembly of `call_value_unchecked(std::expected<int, Error>)` (`xtensa-esp32-elf-objdump -d -C`):
```asm
00000000 <call_value_unchecked(std::expected<int, Error>)>:
   0:  006136    entry   a1, 48
   3:  0129      s32i.n  a2, a1, 0
   5:  743030    extui   a3, a3, 0, 8       # test _M_has_value
   8:  43cc      bnez.n  a3, 10
   a:  000081    l32r    a8, fffc000c       # reloc: R_XTENSA_32 abort
   d:  0008e0    callx8  a8                 # calls abort()!
  10:  0128      l32i.n  a2, a1, 0
  12:  f01d      retw.n
```
**Charter Implication:** `std::expected<T, idf_cpp::Error>` is 100% exception-free when `.value()` is never called. Forbid `.value()` in Charter/reviews (use `has_value()`/`*res`, monadic combinators, or `IDF_CPP_RETURN_IF_ERROR`).

### 4.2 `std::move_only_function<void(int) noexcept>` SBO Threshold & `FunctionRef` Call Overhead

Measured with `Cap` of exact byte sizes `0..24 B` (captured alone without extra pointers) across `esp32`, `esp32s2`, `esp32s3`:

| Capture Size | `sizeof` / `alignof` | `.o` `.text` (`S0`/`S2`/`S3`) | Undefined Alloc Symbols (`nm -u`) | Storage Mode |
| :---: | :---: | :---: | :--- | :--- |
| **`0 B`** (stateless) | `20 B` / `4 B` | `41 B` | *none* | Inline SBO (zero heap) |
| **`4 B`** | `20 B` / `4 B` | `76 B` | *none* | Inline SBO (zero heap) |
| **`8 B`** | `20 B` / `4 B` | `73 B` | *none* | Inline SBO (zero heap) |
| **`12 B`** | `20 B` / `4 B` | `76 B` | *none* | **Exact SBO Ceiling (zero heap)** |
| **`16 B`** | `20 B` / `4 B` | `149 B` | `U operator new(unsigned int)`, `U operator delete(void*, unsigned int)` | **Heap-allocated** |
| **`20 B`** | `20 B` / `4 B` | `173 B` | `U operator new(unsigned int)`, `U operator delete(void*, unsigned int)` | **Heap-allocated** |
| **`24 B`** | `20 B` / `4 B` | `173 B` | `U operator new(unsigned int)`, `U operator delete(void*, unsigned int)` | **Heap-allocated** |

**Indirect Call Overhead Comparison (`esp32` / `esp32s2` / `esp32s3`, `-Os`):**
- **`std::move_only_function<int(int) noexcept>` (`sizeof == 20 B`, `alignof == 4 B`, `clangd` agrees):**
  `invoke_mof(Mof&, int)` = **`16 B` `.text`**, loads `_M_invoke` from offset `+16` (`l32i.n a8, a2, 16; mov.n a10, a2; mov.n a11, a3; callx8 a8; mov.n a2, a10; retw.n`). Note: if constructed with capture `> 12 B`, libstdc++ calls `operator new(unsigned int)` even under `-fno-exceptions`.
- **Custom 2-Pointer `FunctionRef<int(int) noexcept>` (`sizeof == 8 B`, `alignof == 4 B`, `clangd` agrees):**
  `invoke_ref(FunctionRef, int)` = **`14 B` `.text`**, passed by value in `a2`/`a3` with **zero** pointer-chase load (`mov.n a10, a2; mov.n a11, a4; callx8 a3; mov.n a2, a10; retw.n`).

### 4.3 `<charconv>` vs. `<format>` Binary Size Audit (`-Os`, `-ffunction-sections -fdata-sections -Wl,--gc-sections`)

All probes use `volatile` runtime inputs so GCC cannot constant-fold calls away:

| Probe | `.o` `.text` (`esp32`) | `.o` `.literal` | `.o` `.rodata` | `.o` Berkeley `text` (`S0`/`S2`/`S3`) | Linked ELF `.text` (`S0` / `S2` / `S3`) | Linked Δ vs. Baseline (`S0`) | Major Linked Contributors (`nm --size-sort`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `baseline_empty` | `111 B` | `0 B` | `0 B` | `111` / `111` / `111 B` | `639` / `671` / `639 B` | `0 B` | Minimal crt0 + empty `main` |
| `charconv_int_from` (`int32_t`, `uint64_t`) | `483 B` | `16 B` | `28 B` | `527` / `523` / `523 B` | `1,051` / `1,083` / `1,051 B` | **`+412 B`** | Header-inline integer parser only |
| `charconv_int_to` (`int32_t`, `uint64_t`) | `389 B` | `32 B` | `201 B` | `622` / `622` / `622 B` | `1,648` / `1,752` / `1,720 B` | **`+1,009 B`** | `__digits` 200 B LUT + integer formatter |
| `charconv_float_from` (`float`, `double`) | `196 B` | `36 B` | `20 B` | `252` / `252` / `252 B` | `41,743` / `44,749` / `41,719 B` | **`+41,104 B`** | `libstdc++.a` `fast_float` (`power_of_five_128` 10,416 B + parsers) |
| `charconv_float_to` (`float`, `double`) | `175 B` | `20 B` | `0 B` | `195` / `195` / `195 B` | `147,467` / `149,661` / `147,683 B` | **`+146,828 B`** | `libstdc++.a` Ryu (`POW10_SPLIT_2` 75,192 B, `POW10_SPLIT` 29,376 B, `DOUBLE_POW5_*`) |
| `format_to_n_int` (`"{}"`, `int`) | `17,319 B` | `2,188 B` | `18,288 B` | **`37,795`** / `37,910` / `37,791 B` | `350,747` / `352,444` / `351,051 B` | **`+350,108 B`** | `.o` Unicode 16 tables (17.4 KB) + `__formatter_fp`; ELF pulls Ryu + `std::locale` + `time_get`/`money_get` + `vfprintf` |
| `format_to_n_int_sv` (`"[{}] val={}"`) | `17,379 B` | `2,196 B` | `18,298 B` | **`37,873`** / `37,988` / `37,869 B` | `350,819` / `352,524` / `351,131 B` | **`+350,180 B`** | Same core machinery + `88 B` arg/literal delta |

*(Note: `08_PHASE_1_EXECUTION_PLAN.md` cited `34,650 B .text` per TU; exact `-Os` measurement here is `37,795 B` Berkeley `.o` `text` [`17,319 B` `.text*` + `2,188 B` `.literal*` + `18,288 B` `.rodata*`] and `+350,108 B` linked ELF `.text`, reinforcing why `<format>` is strictly isolated in opt-in `log_format.hpp`.)*

### 4.4 `[[no_unique_address]]` Zero-Overhead Proof (`UniqueHandle<Traits>`)

Verified via `static_assert` on `esp32`, `esp32s2`, `esp32s3`, and `esp-clangd 21.1.3` (`0` errors, `0` warnings):
- `sizeof(void*) == 4`, `alignof(void*) == 4`
- `sizeof(UniqueHandle<EmptyTraits>) == 4` (`alignof == 4`, `std::is_standard_layout_v == true`)
- `sizeof(UniqueHandleNoAttr<EmptyTraits>) == 8` (without `[[no_unique_address]]`)
- `sizeof(UniqueHandle<StatefulTraits>) == 8` (1 `int` trait member)

---

## 5. Suite 3 — IRAM / Flash-Cache Safety & Disassembly Check

### 5.1 Multi-TU `IRAM_ATTR` Template COMDAT Hazard vs. Verified `static` Fix (`objdump -h -t -r -d`)

| Probe | `esp32` | `esp32s2` | `esp32s3` | `esp-clangd 21.1.3` | Empirical Outcome |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`comdat_hazard`** (`template<int K> IRAM_ATTR int ext_iram_tmpl(int)` across `a.o` `<3>` + `b.o` `<3>,<7>`) | Link `rc=0` (**Silent Eviction!**) | — | — | — | `b.o`'s `.iram1.0` evicted by COMDAT `[_Z13ext_iram_tmplILi3EEii]`; `ext_iram_tmpl<7>` **missing from ELF**, caller literal = **`0x00000000`** (`ill` crash!) |
| **`isr_template`** (`static IRAM_ATTR` `detail::isr_trampoline<Callable>` + `detail::iram_static_tmpl_fn<K>` + `inline IRAM_ATTR` across `tu1.o` + `tu2.o`) | `tu1=0, tu2=0, link=0` | `tu1=0, tu2=0, link=0` | `tu1=0, tu2=0, link=0` | PASS (`0` errs, `556 ms`) | **Zero COMDAT groups**; **all 6 distinct symbols** (`CallableA`, `CallableB`, `CallableC`, `<3>`, `<7>`, `iram_inline_helper`) survive in `.iram1.*`; **0** `.rodata._ZTV*` vtables; **0** `.rodata` relocs; **0** `-Wunused-function` warnings on uninstantiated `static IRAM_ATTR` template |
| **`section_conflict_neg`** (`extern const int` + function in same literal `.iram1.same`) | `rc=1` | — | — | — | GCC error: `'kBadConst' causes a section type conflict with 'int bad_fn()' in section '.iram1.same'` |

Excerpts from `isr_tu1_esp32.o` (`xtensa-esp32-elf-objdump -t -d -C`):
```asm
Disassembly of section .iram1.1:
00000000 <void detail::isr_trampoline<CallableA>(void*, IsrContext)>:
   0:  004136    entry   a1, 32
   3:  0288      l32i.n  a8, a2, 0
   5:  1298      l32i.n  a9, a2, 4
   7:  0020c0    memw
   a:  0899      s32i.n  a9, a8, 0
   c:  438c      beqz.n  a3, 14
   e:  01a082    movi    a8, 1
  11:  004382    s8i     a8, a3, 0
  14:  f01d      retw.n

00000018 <void detail::isr_trampoline<CallableB>(void*, IsrContext)>:
  18:  004136    entry   a1, 32
  ...
  23:  f01d      retw.n
```
Linked ELF (`isr_multi_esp32.elf`) `.iram1.*` symbol table confirms zero vtables and zero dropped instantiations:
- `10000288 l F .iram1.3 ... detail::iram_static_tmpl_fn<3>(int)`
- `100002a0 l F .iram1.3 ... detail::iram_static_tmpl_fn<3>(int)`
- `100002b8 l F .iram1.3 ... detail::iram_static_tmpl_fn<7>(int)`
- `100002d0 l F .iram1.1 ... detail::isr_trampoline<CallableA>(void*, IsrContext)`
- `100002e8 l F .iram1.1 ... detail::isr_trampoline<CallableB>(void*, IsrContext)`
- `100002f8 l F .iram1.1 ... detail::isr_trampoline<CallableA>(void*, IsrContext)`
- `10000310 l F .iram1.1 ... detail::isr_trampoline<CallableC>(void*, IsrContext)`
- `10000328 w F .iram1.5 ... iram_inline_helper(int)`

### 5.2 `IRAM_ATTR` `switch` Statement Disassembly (`-fno-jump-tables` / `-fno-tree-switch-conversion`)

| Compiler Flag Mode | Targets Tested | `.iram1.*` Sections | `.rodata*` Sections Emitted | `.iram1.*` → `.rodata` Relocations | Safety Verdict |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **Without `-fno-jump-tables -fno-tree-switch-conversion`** | `S0` + `S1` (all 3 identical) | `.iram1.0` (`0x1a B`), `.iram1.1` (`0xb4 B`) | `.rodata` (`0x20 B`), `.rodata.CSWTCH$1` (`0x18 B`) | `.iram1.0.literal: R_XTENSA_32 .rodata.CSWTCH$1`, `.iram1.1.literal: R_XTENSA_32 .rodata` | **UNSAFE (Flash-cache panic!)** |
| **With ESP-IDF `-fno-jump-tables -fno-tree-switch-conversion`** | `S0` + `S1` (all 3 identical) | `.iram1.0` (`0x6e B`), `.iram1.1` (`0xd2 B`) | **`0` sections** | **`[]` (Zero Flash relocs)** | **IRAM-SAFE** (`beqi`/`bgeui`/`movi` trees) |

---

## 6. Reproducibility

Run the full self-contained probe suite (leaves workspace `sdkconfig` and `compile_commands.json` byte-identical):

```powershell
& "${USER_HOME}\AppData\Local\Python\bin\python.exe" "${WORKSPACE_ROOT}\tools\phase1\gcc15_cpp_probe.py"
```
