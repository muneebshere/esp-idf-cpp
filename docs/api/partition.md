# `idf_cpp::storage` (`idf_cpp_partition`) — Self-Contained Developer Reference

> **Status & Verification Tiers (`ADR-008`, `ADR-015` Seam #4 Micro-Slice):**
> - **Classic `esp32` (`S0`):** `Compile-verified [S1]` via strict `xtensa-esp32-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3` *(pending Wave 1B.2 Unity mirror + QEMU/HIL execution)*.
> - **`esp32s2` / `esp32s3` (`S1`):** `Compile-verified [S1]` via strict `xtensa-esp32{s2,s3}-elf-g++ -std=gnu++26` & `esp-clangd 21.1.3`.
> - **Stage Scope:** Seam #4 micro-slice wrapping `esp_partition.h` (`REQUIRES idf_cpp_core`, `PRIV_REQUIRES esp_partition spi_flash`) with zero NVS/VFS/FatFS/SDMMC coupling. Later re-exported via `idf_cpp_storage` in Stage 2 (alongside the Block Device Layer).

This guide is **100% self-contained**: it covers ESP-IDF's flash partition table layout, alignment constraints, Flash Encryption & `readonly` rules, MMU `mmap` page budgeting, iterator and external-partition lifetimes, and `CONFIG_PARTITION_TABLE_*` tuning so downstream projects never need to consult Espressif's C documentation. Individual method contracts live in [`partition.hpp`](../../components/idf_cpp_partition/include/idf_cpp/storage/partition.hpp) and are linked rather than duplicated here.

---

## 1. Component Integration & Header Topology

Require `idf_cpp_partition` in your component or application `CMakeLists.txt` and include [`idf_cpp/storage/partition.hpp`](../../components/idf_cpp_partition/include/idf_cpp/storage/partition.hpp):

```cmake
idf_component_register(
    SRCS "app_main.cpp"
    REQUIRES idf_cpp_partition
)
```

| Symbol / Header | Purpose | Notes |
| :--- | :--- | :--- |
| [`partition.hpp`](../../components/idf_cpp_partition/include/idf_cpp/storage/partition.hpp) | `Partition`, `PartitionType`, `PartitionSubtype`, `ota_subtype()`, `PartitionIterator`, `find_first()`, `find()`, `PartitionMmapGuard`, `PartitionMmapMemory`, `PartitionMmapFlag`, `ExternalPartition`, `reload_table()` | Isolates `esp_partition.h` and `spi_flash_mmap.h` inside [`partition.cpp`](../../components/idf_cpp_partition/src/partition.cpp); **zero C macro leakage** into consumer TUs. |
| **Seam #4 OTA Interop** | `Partition::native_handle()` / `Partition::from_native_handle(const void*)` | Allows `idf_cpp_ota` (`esp_ota_ops.h`) to cast cleanly to/from `const esp_partition_t*` in its `.cpp` without exposing `esp_partition.h` in public `.hpp` headers. |

---

## 2. Flash Layout & Partition Table Model

### Flash Memory Map & Table Placement
ESP-IDF stores a binary partition table at `CONFIG_PARTITION_TABLE_OFFSET` (default `0x8000`, immediately following the 2nd-stage bootloader):

- **Table Capacity & Footprint:** The table holds up to **95 entries** (`0xC00` bytes) followed by an optional 16-byte MD5 checksum (`CONFIG_PARTITION_TABLE_MD5=y`), occupying a full **4 KB (`0x1000`) flash sector**. The first partition must start at or after `CONFIG_PARTITION_TABLE_OFFSET + 0x1000` (default `0x9000`).
- **Lazy Load & Verification:** Calling `find()` or `find_first()` lazily memory-maps and validates the partition table once (checking `ESP_PARTITION_MAGIC` and MD5 if enabled, returning `Error::invalid_state()` on MD5 mismatch).
- **Predefined Partition Tables (`CONFIG_PARTITION_TABLE_TYPE`):**
  - *Single factory app:* `nvs` (`0x9000`, 24 KB), `phy_init` (`0xf000`, 4 KB), `factory` (`0x10000`, 1 MB or 1.5 MB).
  - *Factory + two OTA slots:* `nvs` (16 KB), `otadata` (`0xd000`, 8 KB = 2 sectors), `phy_init` (4 KB), `factory` (1 MB), `ota_0` (1 MB), `ota_1` (1 MB).
  - *Two large OTA slots (`CONFIG_PARTITION_TABLE_TWO_OTA_LARGE`):* `ota_0` + `ota_1` at `1700K` each (fits 4 MB flash when `factory` is omitted).

### Partition Types, Subtypes & Alignment Rules
1. **Types (`PartitionType`):**
   - `0x00..0x3F` are reserved for ESP-IDF (`App = 0x00`, `Data = 0x01`, `Bootloader = 0x02`, `PartitionTable = 0x03`).
   - `0x40..0xFE` are available for **application-defined types** via `PartitionType{0x40}` (alongside arbitrary `PartitionSubtype{value}`). The bootloader ignores types other than `App` and `Data`.
   - `PartitionType::Any` (`0xFF`) matches all types during searches, **provided** `subtype == PartitionSubtype::Any` (searching `(PartitionType::Any, specific_subtype)` fails with `Error::invalid_arg()`).
2. **Subtypes (`PartitionSubtype`):**
   - **`App`:** `AppFactory` (`0x00`), `AppOta0`..`AppOta15` (`0x10..0x1F`, indexed via `ota_subtype(index)`), `AppTest` (`0x20`), `AppTee0`..`AppTee1` (`0x30..0x31`).
   - **`Data`:** `DataOta` (`0x00`), `DataPhy` (`0x01`), `DataNvs` (`0x02`), `DataCoredump` (`0x03`), `DataNvsKeys` (`0x04`), `DataEfuseEm` (`0x05`), `DataUndefined` (`0x06`), `DataEspHttpd` (`0x80`), `DataFat` (`0x81`), `DataSpiffs` (`0x82`), `DataLittlefs` (`0x83`), `DataTeeOta` (`0x90`).
   - **`Bootloader` / `PartitionTable`:** `BootloaderPrimary`/`Ota`/`Recovery`, `PartitionTablePrimary`/`Ota`.
3. **Partition Labels (`kMaxLabelLength == 16`):** Labels in flash are up to 16 ASCII bytes plus a NUL terminator (`char[17]`). Longer names in CSV files are truncated by `gen_esp32part.py`.
4. **Flash Alignment Rules:**
   - **All partitions:** Offset must be a multiple of the flash sector size (`main_flash_sector_size()` == `4096 B` / `0x1000`).
   - **`App` partitions:** Offset **must be 64 KB (`0x10000`) aligned** (MMU mapping requirement); size must be 4 KB aligned (or 64 KB aligned when Secure Boot V1 is enabled).

---

## 3. Encryption, Read-Only Flags & Erase Rules

### Ownership & Value Semantics

| Type | Ownership | Copy / Move | Lifetime & Validity Contract |
| :--- | :--- | :--- | :--- |
| **`Partition`** | Non-owning view (`4 B`) | Trivially copyable | Valid iff `is_valid()` (`native_handle() != nullptr`). Table entries remain valid until `reload_table()`; external entries die on `ExternalPartition::deregister()`/drop. All methods guard against invalid views without asserting (`Error::invalid_state()`). |
| **`PartitionIterator`** | Move-only RAII | Move-only | Releases `esp_partition_iterator_t` on `reset()` or drop (safe on exhaustion because `esp_partition_next()` frees at end). **Label pointer lifetime:** if `find()` received a label, its string storage must outlive the iterator. |
| **`PartitionMmapGuard`** | Move-only RAII | Move-only | Releases MMU mapping via `esp_partition_munmap()` on `unmap()` or drop. |
| **`ExternalPartition`** | Move-only RAII | Move-only | Registers a non-overlapping flash range and calls `esp_partition_deregister_external()` on `deregister()` or drop (unless `release()`d). Must be deregistered or dropped before `reload_table()`. |

### Flash Encryption (`is_encrypted()`)
1. **Runtime Evaluation:** `is_encrypted()` is `true` **only** when hardware/virtual Flash Encryption is enabled in eFuses **and** either the CSV `encrypted` flag is set or the partition type/subtype is unconditionally encrypted:
   - Always encrypted when Flash Encryption is active: `App`, `Bootloader`, `PartitionTable`, `Data/DataOta`, `Data/DataTeeOta`, and `Data/DataNvsKeys`.
   - When `CONFIG_NVS_COMPATIBLE_PRE_V4_3_ENCRYPTION_FLAG=y`, the CSV `encrypted` flag on `Data/DataNvs` is ignored (`is_encrypted() == false`).
2. **`read()` vs `read_raw()` / `write()` vs `write_raw()`:**
   - `read()` transparently decrypts encrypted partitions via an internal `mmap(..., Data | BlocksWrite)` + `memcpy`, requiring **`CONFIG_SPI_FLASH_ENABLE_ENCRYPTED_READ_WRITE=y`** and internal flash (`Error::not_supported()` otherwise). `read_raw()` always returns raw ciphertext from flash.
   - `write()` transparently encrypts on encrypted partitions via `esp_flash_write_encrypted()`, which **requires both `offset` and `src.size()` to be multiples of 16 bytes** (and internal flash). Unencrypted partitions and `write_raw()` have no 16-byte alignment constraint.

### Read-Only Partitions (`is_readonly()`) & Erase Physics
- Setting `readonly` in the partition CSV (supported on `Data` partitions other than `ota` and `coredump`) protects factory/calibration data: `write()`, `write_raw()`, `erase_range()`, and `copy_from()` immediately return **`Error::not_allowed()`**.
- **Erase Before Write:** SPI NOR flash writes can only clear bits (`1 -> 0`). Always erase target sectors via `erase_range(offset, size)` before programming (`0xFF` erased state).
- **4 KB Erase Alignment:** Both `offset` (`Error::invalid_arg()`) and `size` (`Error::invalid_size()`) passed to `erase_range()` **must be exact multiples of `erase_size()`** (`4096 B`). `copy_from()` likewise requires `dst_offset` to be sector-aligned and rounds the erased destination length up to a sector boundary.

### SHA-256 Digest & Identity (`sha256()`, `check_identity()`)
- For `PartitionType::App`, `sha256()` validates the application image and returns its appended SHA-256 digest (returning `ESP_ERR_IMAGE_INVALID` if corrupt), or computes the SHA-256 over the image bytes if none was appended.
- For all other partition types (`Data`, `Bootloader`, `PartitionTable`, custom), `sha256()` hashes the entire `size()` bytes of the partition.
- `check_identity(other)` returns `true` iff both partitions are valid, hash cleanly, and have identical 32-byte SHA-256 digests.

---

## 4. MMU `mmap` Page Budget & Safety Rules

`Partition::mmap(offset, size, memory, flags)` maps flash pages into CPU virtual address space via the SPI0 flash MMU:

1. **64 KB (`CONFIG_MMU_PAGE_SIZE`) Page Granularity:** MMU pages are 64 KB (`65536 B`) on `esp32`, `esp32s2`, and `esp32s3`. Unlike raw `spi_flash_mmap()`, `Partition::mmap()` does **not** require `offset` to be 64 KB aligned — ESP-IDF rounds the physical address down to the lower 64 KB boundary and adjusts `guard.data()` to point directly to `offset`.
2. **Page Budget & Reuse (`get_free_mmap_pages()`):** Virtual MMU address space is finite (`4 MB` DROM data window on `esp32` / `32 MB` on `esp32s2` / shared cache windows on `esp32s3`). Query `Partition::get_free_mmap_pages(memory)` before large mappings; overlapping calls reuse existing MMU pages and reference-count handles until the last handle unmaps.
3. **`PartitionMmapMemory::Data` vs `PartitionMmapMemory::Inst`:**
   - `Data`: maps into data cache (DROM); supports arbitrary byte-aligned reads via `guard.bytes()` or `guard.data()`.
   - `Inst`: maps into instruction cache (IROM); **supports 4-byte-aligned 32-bit reads ONLY** (byte or halfword reads fault with a LoadStore alignment exception). Consequently, `guard.bytes()` intentionally returns an empty span when `guard.memory() == PartitionMmapMemory::Inst`; use `guard.data()` for 32-bit-aligned access.
4. **Flash Cache & `PartitionMmapFlag::BlocksWrite`:**
   - By default (`PartitionMmapFlag::None`), ESP-IDF creates a "permanent" mapping that releases the MMU lock immediately, but requires disabling the flash cache and suspending the other core during flash erase/write operations.
   - Passing `PartitionMmapFlag::BlocksWrite` keeps ESP-IDF's internal MMU write lock held until `guard.unmap()` or destruction (avoiding cache-disable penalties when XIP from PSRAM is active). **Critical:** Never call `write()`, `erase_range()`, `copy_from()`, or NVS writes while a `BlocksWrite` guard is active — doing so will deadlock waiting on the MMU lock.
5. **Internal Flash & Zero-Size Rejection:** `mmap()` only supports partitions on the internal default SPI flash chip (`Error::not_supported()` on external flash chips; check `is_main_flash()`) and rejects `size == 0` with `Error::invalid_arg()`.

---

## 5. Multi-SoC Matrix (`esp32` / `esp32s2` / `esp32s3`)

| Feature / Property | `esp32` (`S0`) | `esp32s2` (`S1`) | `esp32s3` (`S1`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Verification Status (`ADR-008`)** | `Compile-verified [S1]` | `Compile-verified [S1]` | `Compile-verified [S1]` | Pending Wave 1B.2 Unity mirror + QEMU/HIL |
| **Main Flash Sector Size (`erase_size()`)** | `4096 B` | `4096 B` | `4096 B` | `main_flash_sector_size()` |
| **MMU Page Size (`CONFIG_MMU_PAGE_SIZE`)** | `65536 B` (64 KB) | `65536 B` (64 KB) | `65536 B` (64 KB) | Configurable `64K` on S0/S1 (`32K`/`16K` on newer chips) |
| **Encrypted R/W (`read()` / `write()`)** | Supported | Supported | Supported | Requires `CONFIG_SPI_FLASH_ENABLE_ENCRYPTED_READ_WRITE=y` |
| **`PartitionMmapFlag::BlocksWrite`** | Ignored (ROM MMU) | Supported | Supported | Useful with `CONFIG_SPIRAM_XIP_FROM_PSRAM` on S1+ |

---

## 6. Complete `sdkconfig` Reference

| Option | Default | Effect on `idf_cpp::storage` |
| :--- | :---: | :--- |
| `CONFIG_PARTITION_TABLE_TYPE` | `SINGLE_APP` | Selects predefined CSV (`SINGLE_APP`, `TWO_OTA`, `TWO_OTA_LARGE`, `CUSTOM`, etc.). |
| `CONFIG_PARTITION_TABLE_CUSTOM_FILENAME` | `"partitions.csv"` | Custom CSV path (relative to project root or absolute) when `PARTITION_TABLE_CUSTOM=y`. |
| `CONFIG_PARTITION_TABLE_OFFSET` | `0x8000` | Flash address of the binary partition table (must be `0x1000`-aligned; match bootloader and app). |
| `CONFIG_PARTITION_TABLE_MD5` | `y` | Appends MD5 checksum to partition table; `find()`/`find_first()` return `Error::invalid_state()` if corrupt. |
| `CONFIG_SPI_FLASH_ENABLE_ENCRYPTED_READ_WRITE` | `y` | Required for `Partition::read()` / `Partition::write()` on encrypted partitions (`Error::not_supported()` if `n`). |
| `CONFIG_NVS_COMPATIBLE_PRE_V4_3_ENCRYPTION_FLAG` | `n` | When `y`, ignores CSV `encrypted` flag on `DataNvs` partitions. |
| `CONFIG_MMU_PAGE_SIZE` | `0x10000` | Flash MMU page granularity (64 KB) governing `mmap()` alignment & `get_free_mmap_pages()`. |
| `CONFIG_SPIRAM_XIP_FROM_PSRAM` | `n` | When `y` (S1+), `PartitionMmapFlag::BlocksWrite` prevents cache-disable stalls during concurrent reads. |

---

## 7. Idiomatic C++26 Recipes

### Lookup, Sector Erase, Write & Verified Read
```cpp
#include <array>
#include <cstddef>
#include <span>
#include "idf_cpp/storage/partition.hpp"

idf_cpp::Status write_factory_blob(std::span<const std::byte> payload) noexcept {
    auto part_res = idf_cpp::storage::find_first(
        idf_cpp::storage::PartitionType::Data,
        idf_cpp::storage::PartitionSubtype::DataUndefined,
        "blob");
    if (!part_res) {
        return std::unexpected(part_res.error());
    }
    const idf_cpp::storage::Partition part = *part_res;
    if (part.is_readonly()) {
        return std::unexpected(idf_cpp::Error::not_allowed());
    }

    IDF_CPP_RETURN_IF_ERROR(part.erase_range(0U, part.erase_size()));
    IDF_CPP_RETURN_IF_ERROR(part.write(0U, payload));

    std::array<std::byte, 64> readback{};
    const std::size_t n = payload.size() < readback.size() ? payload.size() : readback.size();
    return part.read(0U, std::span{readback}.first(n));
}
```

### Enumerating All OTA App Slots & Zero-Copy MMU Mapping
```cpp
#include "idf_cpp/storage/partition.hpp"

void inspect_app_partitions() noexcept {
    auto it_res = idf_cpp::storage::find(idf_cpp::storage::PartitionType::App,
                                     idf_cpp::storage::PartitionSubtype::Any);
    if (!it_res) {
        return;
    }
    for (idf_cpp::storage::Partition app : *it_res) {
        const auto digest = app.sha256();
        (void)digest;
    }

    if (auto ota0 = idf_cpp::storage::find_first(idf_cpp::storage::PartitionType::App,
                                             idf_cpp::storage::ota_subtype(0U))) {
        if (idf_cpp::storage::get_free_mmap_pages() >= 1U) {
            if (auto mapped = ota0->mmap(0U, 4096U, idf_cpp::storage::PartitionMmapMemory::Data)) {
                const std::span<const std::byte> view = mapped->bytes();
                (void)view;
            } // Automatically unmapped on scope exit
        }
    }
}
```

### Runtime External / Mirrored Partition Guard
```cpp
#include "idf_cpp/storage/partition.hpp"

idf_cpp::Status mirror_region_temporarily() noexcept {
    auto ext_res = idf_cpp::storage::ExternalPartition::create({
        .offset = 0x3F0000U,
        .size = 0x10000U,
        .label = "scratch",
        .type = idf_cpp::storage::PartitionType::Data,
        .subtype = idf_cpp::storage::PartitionSubtype::DataUndefined,
    });
    if (!ext_res) {
        return std::unexpected(ext_res.error());
    }
    return ext_res->partition().erase_range(0U, 4096U);
} // Automatically calls esp_partition_deregister_external() on return
```
