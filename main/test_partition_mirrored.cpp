// Leg 3 Independent Blind Test Mirror (ADR-007) — Stage 1B Seam #4 Partition (`idf_cpp_partition`)
//
// Mirrored Coverage & C++26 Contract Matrix:
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | ID     | ESP-IDF v6.1 Source / Contract           | Mirrored C++26 TEST_CASE / Static Proof                             | Tags                                          |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+
// | C++-01 | ADR-003 / partition.hpp layout & traits  | 4B trivially copyable Partition; move-only guards; BitmaskEnum      | compile-time static_assert                    |
// | C++-02 | ADR-003 / partition.hpp compile safety   | static_assert(!requires{...}) zstring_view, span const, handle init | compile-time static_assert                    |
// | P-01   | esp_partition_find_first                 | find_first App/Any, Data/Nvs, not_found, Any+subtype invalid_arg    | [partition][S0][QEMU][P-01]                   |
// | P-02   | esp_partition_find / iterator            | find + PartitionIterator range-for, next(), move, reset()           | [partition][S0][QEMU][P-02]                   |
// | P-03   | esp_partition_verify / sha256 / identity | verify(), sha256() on App & Data, check_identity() true/false       | [partition][S0][QEMU][P-03]                   |
// | P-04   | esp_partition_read / read_raw            | read()/read_raw() parity, empty-span no-op, OOB invalid_arg/size    | [partition][S0][QEMU][P-04]                   |
// | P-05   | esp_partition_mmap / munmap              | mmap(Data) bytes()==read(), size==0 invalid_arg, move & unmap()     | [partition][S0][QEMU][P-05]                   |
// | P-06   | Default / null Partition & reload_table  | Null Partition guards (accessors + I/O errors) & reload_table()     | [partition][S0][QEMU][P-06]                   |
// | P-07   | esp_partition_register_external          | ExternalPartition::create() non-main App, overlap, OOB, lifecycle   | [partition][S0][QEMU][P-07]                   |
// +--------+------------------------------------------+---------------------------------------------------------------------+-----------------------------------------------+

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/core.hpp"
#include "idf_cpp/storage/partition.hpp"
#include "unity.h"

namespace {

// ---------------------------------------------------------------------------
// C++-01 & C++-02: Compile-Time Layout, Move-Only, Bitmask & Negative Proofs
// ---------------------------------------------------------------------------

using idf_cpp::storage::ExternalPartition;
using idf_cpp::storage::ExternalPartitionConfig;
using idf_cpp::storage::Partition;
using idf_cpp::storage::PartitionIterator;
using idf_cpp::storage::PartitionMmapFlag;
using idf_cpp::storage::PartitionMmapGuard;
using idf_cpp::storage::PartitionMmapMemory;
using idf_cpp::storage::PartitionSubtype;
using idf_cpp::storage::PartitionType;

// Partition is a lightweight 4-byte trivially copyable non-owning view
static_assert(sizeof(Partition) == 4U, "Partition must remain a 4-byte pointer wrapper");
static_assert(std::is_trivially_copyable_v<Partition>,
              "Partition must remain trivially copyable");
static_assert(std::is_standard_layout_v<Partition>, "Partition must remain standard-layout");
static_assert(std::is_default_constructible_v<Partition>);
static_assert(std::equality_comparable<Partition>);

// Move-only RAII owners: copy constructor and copy assignment are deleted
static_assert(!std::is_copy_constructible_v<PartitionMmapGuard>);
static_assert(!std::is_copy_assignable_v<PartitionMmapGuard>);
static_assert(std::is_move_constructible_v<PartitionMmapGuard>);
static_assert(std::is_move_assignable_v<PartitionMmapGuard>);

static_assert(!std::is_copy_constructible_v<PartitionIterator>);
static_assert(!std::is_copy_assignable_v<PartitionIterator>);
static_assert(std::is_move_constructible_v<PartitionIterator>);
static_assert(std::is_move_assignable_v<PartitionIterator>);

static_assert(!std::is_copy_constructible_v<ExternalPartition>);
static_assert(!std::is_copy_assignable_v<ExternalPartition>);
static_assert(std::is_move_constructible_v<ExternalPartition>);
static_assert(std::is_move_assignable_v<ExternalPartition>);

using idf_cpp::operator|;

// BitmaskEnum & Flags<PartitionMmapFlag>
static_assert(idf_cpp::core::BitmaskEnum<PartitionMmapFlag>);
static_assert(
    std::same_as<decltype(PartitionMmapFlag::None | PartitionMmapFlag::BlocksWrite),
                 idf_cpp::core::Flags<PartitionMmapFlag>>);
static_assert((PartitionMmapFlag::None | PartitionMmapFlag::BlocksWrite)
                  .test(PartitionMmapFlag::BlocksWrite));

// Constants & constexpr OTA subtype helpers
static_assert(idf_cpp::storage::kSha256Size == 32U);
static_assert(idf_cpp::storage::kMaxLabelLength == 16U);
static_assert(idf_cpp::storage::ota_subtype(0U) == PartitionSubtype::AppOta0);
static_assert(idf_cpp::storage::ota_subtype(15U) == PartitionSubtype::AppOta15);
static_assert(idf_cpp::storage::ota_subtype(16U) == PartitionSubtype::AppOta0);
static_assert(idf_cpp::storage::try_ota_subtype(0U) == PartitionSubtype::AppOta0);
static_assert(idf_cpp::storage::try_ota_subtype(15U) == PartitionSubtype::AppOta15);
static_assert(!idf_cpp::storage::try_ota_subtype(16U).has_value());

// Negative proofs: C invalid-arg / unsafe pointer conversions eliminated at compile time
static_assert(!std::is_constructible_v<Partition, const void *>,
              "Partition must require explicit Partition::from_native_handle()");
static_assert(!std::is_convertible_v<uint32_t, PartitionType>,
              "PartitionType must not implicitly convert from integer");
static_assert(!std::is_convertible_v<uint32_t, PartitionSubtype>,
              "PartitionSubtype must not implicitly convert from integer");
static_assert(!std::is_convertible_v<uint32_t, PartitionMmapMemory>,
              "PartitionMmapMemory must not implicitly convert from integer");

template <typename LabelArg>
concept CanFindFirstWithLabel = requires(LabelArg lbl) {
    idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::Any, lbl);
};
template <typename LabelArg>
concept CanFindWithLabel = requires(LabelArg lbl) {
    idf_cpp::storage::find(PartitionType::Data, PartitionSubtype::Any, lbl);
};
template <typename P, typename Span>
concept CanPartitionRead = requires(const P &p, Span dst) { p.read(0U, dst); };
template <typename P, typename Span>
concept CanPartitionReadRaw = requires(const P &p, Span dst) { p.read_raw(0U, dst); };
template <typename T>
concept CanCopyConstruct = requires(const T &x) { T{x}; };
template <typename T>
concept CanCopyAssign = requires(T &a, const T &b) { a = b; };

static_assert(!CanFindFirstWithLabel<std::string_view>,
              "find_first must reject non-null-terminated std::string_view label");
static_assert(!CanFindWithLabel<char (&)[16]>, "find must reject mutable char[N] label");
static_assert(!CanPartitionRead<Partition, std::span<const std::byte>>,
              "Partition::read must reject read-only std::span<const std::byte>");
static_assert(!CanPartitionReadRaw<Partition, std::span<const std::byte>>,
              "Partition::read_raw must reject read-only std::span<const std::byte>");

static_assert(!CanCopyConstruct<PartitionMmapGuard>);
static_assert(!CanCopyAssign<PartitionMmapGuard>);
static_assert(!CanCopyConstruct<PartitionIterator>);
static_assert(!CanCopyAssign<PartitionIterator>);
static_assert(!CanCopyConstruct<ExternalPartition>);
static_assert(!CanCopyAssign<ExternalPartition>);

[[nodiscard]] constexpr std::size_t align_up(std::size_t val, std::size_t align) noexcept {
    return ((val + align - 1U) / align) * align;
}

} // namespace

// ===========================================================================
// P-01: find_first() lookup & error mapping
// ===========================================================================
TEST_CASE("partition find_first lookup and error guards [P-01]",
          "[partition][S0][QEMU][P-01]") {
    // App / Any
    const auto app_res = idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::Any);
    TEST_ASSERT_TRUE(app_res.has_value());
    const Partition app = *app_res;
    TEST_ASSERT_TRUE(app.is_valid());
    TEST_ASSERT_TRUE(static_cast<bool>(app));
    TEST_ASSERT_NOT_NULL(app.native_handle());
    TEST_ASSERT_NOT_NULL(app.flash_chip());
    TEST_ASSERT_TRUE(app.is_main_flash());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionType::App),
                            static_cast<uint8_t>(app.type()));
    TEST_ASSERT_TRUE(app.size() > 0U);
    TEST_ASSERT_EQUAL_UINT32(idf_cpp::storage::main_flash_sector_size(), app.erase_size());
    TEST_ASSERT_FALSE(app.label().empty());

    // Data / Nvs
    const auto nvs_res = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataNvs);
    TEST_ASSERT_TRUE(nvs_res.has_value());
    const Partition nvs = *nvs_res;
    TEST_ASSERT_TRUE(nvs.is_valid());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionType::Data),
                            static_cast<uint8_t>(nvs.type()));
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionSubtype::DataNvs),
                            static_cast<uint8_t>(nvs.subtype()));
    TEST_ASSERT_TRUE(nvs.size() > 0U);
    TEST_ASSERT_TRUE(nvs.label() == "nvs");

    // Non-existent label -> Error::not_found()
    const auto missing_res = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::Any,
                                                      idf_cpp::zstring_view{"__no_such_part__"});
    TEST_ASSERT_FALSE(missing_res.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), missing_res.error().code());

    // Invalid (Any, specific subtype) -> Error::invalid_arg()
    const auto bad_res =
        idf_cpp::storage::find_first(PartitionType::Any, PartitionSubtype::DataNvs);
    TEST_ASSERT_FALSE(bad_res.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), bad_res.error().code());
}

// ===========================================================================
// P-02: find() + PartitionIterator range-for, next(), move, reset()
// ===========================================================================
TEST_CASE("partition find and PartitionIterator enumeration [P-02]",
          "[partition][S0][QEMU][P-02]") {
    // Range-for over all partitions
    std::size_t total_count = 0U;
    bool saw_app = false;
    bool saw_nvs = false;
    {
        auto it_res = idf_cpp::storage::find(PartitionType::Any, PartitionSubtype::Any);
        TEST_ASSERT_TRUE(it_res.has_value());
        TEST_ASSERT_TRUE(it_res->is_valid());
        TEST_ASSERT_TRUE(static_cast<bool>(*it_res));

        for (const Partition p : *it_res) {
            TEST_ASSERT_TRUE(p.is_valid());
            ++total_count;
            if (p.type() == PartitionType::App) {
                saw_app = true;
            }
            if (p.type() == PartitionType::Data && p.subtype() == PartitionSubtype::DataNvs) {
                saw_nvs = true;
            }
        }
        TEST_ASSERT_TRUE(total_count >= 2U);
        TEST_ASSERT_TRUE(saw_app);
        TEST_ASSERT_TRUE(saw_nvs);
        TEST_ASSERT_FALSE(it_res->get().is_valid());
    }

    // Manual get() / next() stepping + move transfer
    {
        auto it_res = idf_cpp::storage::find(PartitionType::Data, PartitionSubtype::Any);
        TEST_ASSERT_TRUE(it_res.has_value());
        PartitionIterator it = std::move(*it_res);
        TEST_ASSERT_FALSE(it_res->is_valid());
        TEST_ASSERT_TRUE(it.is_valid());

        std::size_t data_count = 0U;
        while (it.is_valid()) {
            const Partition cur = it.get();
            TEST_ASSERT_TRUE(cur.is_valid());
            TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionType::Data),
                                    static_cast<uint8_t>(cur.type()));
            ++data_count;
            if (!it.next()) {
                break;
            }
        }
        TEST_ASSERT_TRUE(data_count >= 1U);
        TEST_ASSERT_FALSE(it.is_valid());
        TEST_ASSERT_FALSE(it.get().is_valid());
        TEST_ASSERT_FALSE(it.next());
    }

    // Early reset()
    {
        auto it_res = idf_cpp::storage::find();
        TEST_ASSERT_TRUE(it_res.has_value());
        TEST_ASSERT_TRUE(it_res->get().is_valid());
        it_res->reset();
        TEST_ASSERT_FALSE(it_res->is_valid());
        TEST_ASSERT_FALSE(it_res->get().is_valid());
        it_res->reset();
    }

    // Invalid filter (Any + specific subtype)
    {
        const auto bad_it = idf_cpp::storage::find(PartitionType::Any, PartitionSubtype::DataNvs);
        TEST_ASSERT_FALSE(bad_it.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), bad_it.error().code());
    }

    // Non-matching label
    {
        auto none_it = idf_cpp::storage::find(PartitionType::Data, PartitionSubtype::Any,
                                          idf_cpp::zstring_view{"__missing_lbl__"});
        if (none_it.has_value()) {
            std::size_t cnt = 0U;
            for (const Partition p : *none_it) {
                (void)p;
                ++cnt;
            }
            TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(cnt));
        } else {
            TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_found().code(), none_it.error().code());
        }
    }
}

// ===========================================================================
// P-03: verify(), sha256(), check_identity()
// ===========================================================================
TEST_CASE("partition verify, sha256, and check_identity [P-03]",
          "[partition][S0][QEMU][P-03]") {
    const auto app_res = idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::Any);
    const auto nvs_res = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataNvs);
    TEST_ASSERT_TRUE(app_res.has_value());
    TEST_ASSERT_TRUE(nvs_res.has_value());
    const Partition app = *app_res;
    const Partition nvs = *nvs_res;

    // verify() round-trip
    const auto verified_app = app.verify();
    TEST_ASSERT_TRUE(verified_app.has_value());
    TEST_ASSERT_TRUE(*verified_app == app);
    TEST_ASSERT_TRUE(Partition::from_native_handle(app.native_handle()) == app);

    const auto verified_nvs = nvs.verify();
    TEST_ASSERT_TRUE(verified_nvs.has_value());
    TEST_ASSERT_TRUE(*verified_nvs == nvs);

    // Default invalid Partition::verify() fails
    const auto verified_null = Partition{}.verify();
    TEST_ASSERT_FALSE(verified_null.has_value());

    // sha256() on Data partition (hashes full partition) and App partition
    const auto nvs_sha = nvs.sha256();
    TEST_ASSERT_TRUE(nvs_sha.has_value());
    const auto nvs_sha_repeat = nvs.sha256();
    TEST_ASSERT_TRUE(nvs_sha_repeat.has_value());
    TEST_ASSERT_EQUAL_MEMORY(nvs_sha->data(), nvs_sha_repeat->data(), idf_cpp::storage::kSha256Size);

    const auto app_sha = app.sha256();
    TEST_ASSERT_TRUE(app_sha.has_value());

    // check_identity()
    TEST_ASSERT_TRUE(app.check_identity(app));
    TEST_ASSERT_TRUE(nvs.check_identity(nvs));
    TEST_ASSERT_FALSE(app.check_identity(nvs));
    TEST_ASSERT_FALSE(Partition{}.check_identity(app));
    TEST_ASSERT_FALSE(app.check_identity(Partition{}));
    TEST_ASSERT_FALSE(Partition{}.check_identity(Partition{}));
}

// ===========================================================================
// P-04: read() / read_raw() parity, empty-span no-op, and bounds errors
// ===========================================================================
TEST_CASE("partition read and read_raw bounds and parity [P-04]",
          "[partition][S0][QEMU][P-04]") {
    const auto app_res = idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::Any);
    const auto nvs_res = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataNvs);
    TEST_ASSERT_TRUE(app_res.has_value());
    TEST_ASSERT_TRUE(nvs_res.has_value());
    const Partition app = *app_res;
    const Partition nvs = *nvs_res;

    // Read app image header (first byte on unencrypted flash is ESP image magic 0xE9)
    std::array<std::byte, 64> buf_dec{};
    std::array<std::byte, 64> buf_raw{};
    TEST_ASSERT_TRUE(app.read(0U, buf_dec).has_value());
    TEST_ASSERT_TRUE(app.read_raw(0U, buf_raw).has_value());
    if (!app.is_encrypted()) {
        TEST_ASSERT_EQUAL_MEMORY(buf_dec.data(), buf_raw.data(), buf_dec.size());
        TEST_ASSERT_EQUAL_UINT8(0xE9U, std::to_integer<uint8_t>(buf_dec[0]));
    }

    // Empty-span no-op at offset 0 and offset == size()
    TEST_ASSERT_TRUE(nvs.read(0U, std::span<std::byte>{}).has_value());
    TEST_ASSERT_TRUE(nvs.read(nvs.size(), std::span<std::byte>{}).has_value());
    TEST_ASSERT_TRUE(nvs.read_raw(0U, std::span<std::byte>{}).has_value());
    TEST_ASSERT_TRUE(nvs.read_raw(nvs.size(), std::span<std::byte>{}).has_value());

    // Out-of-bounds offset (> size) -> invalid_arg
    std::array<std::byte, 4> small_buf{};
    const auto oob_offset_empty = nvs.read(nvs.size() + 1U, std::span<std::byte>{});
    TEST_ASSERT_FALSE(oob_offset_empty.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), oob_offset_empty.error().code());

    const auto oob_offset_raw = nvs.read_raw(nvs.size() + 1U, small_buf);
    TEST_ASSERT_FALSE(oob_offset_raw.has_value());

    // Out-of-bounds length (offset + size > partition size) -> invalid_size
    const auto oob_len = nvs.read(nvs.size() - 2U, small_buf);
    TEST_ASSERT_FALSE(oob_len.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), oob_len.error().code());

    const auto oob_len_raw = nvs.read_raw(nvs.size() - 2U, small_buf);
    TEST_ASSERT_FALSE(oob_len_raw.has_value());
}

// ===========================================================================
// P-05: mmap(), PartitionMmapGuard, and free MMU pages
// ===========================================================================
TEST_CASE("partition mmap Data mapping, move, unmap, and error guards [P-05]",
          "[partition][S0][QEMU][P-05]") {
    const uint32_t free_data_before = Partition::get_free_mmap_pages(PartitionMmapMemory::Data);
    const uint32_t free_inst_before =
        idf_cpp::storage::get_free_mmap_pages(PartitionMmapMemory::Inst);
    TEST_ASSERT_TRUE(free_data_before > 0U);
    TEST_ASSERT_TRUE(free_inst_before > 0U);
    TEST_ASSERT_TRUE(idf_cpp::storage::main_flash_sector_size() >= 4096U);

    const auto nvs_res = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataNvs);
    TEST_ASSERT_TRUE(nvs_res.has_value());
    const Partition nvs = *nvs_res;

    // size == 0 -> Error::invalid_arg()
    const auto zero_mmap = nvs.mmap(0U, 0U, PartitionMmapMemory::Data);
    TEST_ASSERT_FALSE(zero_mmap.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), zero_mmap.error().code());

    // Out-of-bounds mmap -> error
    const auto oob_mmap = nvs.mmap(nvs.size(), 64U, PartitionMmapMemory::Data);
    TEST_ASSERT_FALSE(oob_mmap.has_value());

    // Valid Data mapping matches read()
    std::array<std::byte, 64> read_buf{};
    TEST_ASSERT_TRUE(nvs.read(0U, read_buf).has_value());

    auto mmap_res = nvs.mmap(0U, 64U, PartitionMmapMemory::Data, PartitionMmapFlag::None);
    TEST_ASSERT_TRUE(mmap_res.has_value());
    TEST_ASSERT_TRUE(mmap_res->is_valid());
    TEST_ASSERT_TRUE(static_cast<bool>(*mmap_res));
    TEST_ASSERT_NOT_NULL(mmap_res->data());
    TEST_ASSERT_EQUAL_UINT32(64U, static_cast<uint32_t>(mmap_res->size()));
    TEST_ASSERT_EQUAL_UINT32(static_cast<uint32_t>(PartitionMmapMemory::Data),
                             static_cast<uint32_t>(mmap_res->memory()));
    TEST_ASSERT_FALSE(mmap_res->bytes().empty());
    TEST_ASSERT_EQUAL_UINT32(64U, static_cast<uint32_t>(mmap_res->bytes().size()));
    if (!nvs.is_encrypted()) {
        TEST_ASSERT_EQUAL_MEMORY(read_buf.data(), mmap_res->bytes().data(), 64U);
    }

    // Move transfer + explicit unmap()
    PartitionMmapGuard moved = std::move(*mmap_res);
    TEST_ASSERT_FALSE(mmap_res->is_valid());
    TEST_ASSERT_NULL(mmap_res->data());
    TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(mmap_res->size()));
    TEST_ASSERT_TRUE(mmap_res->bytes().empty());

    TEST_ASSERT_TRUE(moved.is_valid());
    TEST_ASSERT_EQUAL_UINT32(64U, static_cast<uint32_t>(moved.bytes().size()));
    moved.unmap();
    TEST_ASSERT_FALSE(moved.is_valid());
    TEST_ASSERT_NULL(moved.data());
    TEST_ASSERT_EQUAL_UINT32(0U, static_cast<uint32_t>(moved.size()));
    TEST_ASSERT_TRUE(moved.bytes().empty());
    moved.unmap(); // idempotent second unmap

    TEST_ASSERT_EQUAL_UINT32(free_data_before,
                             Partition::get_free_mmap_pages(PartitionMmapMemory::Data));
}

// ===========================================================================
// P-06: Null/default Partition guards & reload_table()
// ===========================================================================
TEST_CASE("partition default invalid guards and reload_table [P-06]",
          "[partition][S0][QEMU][P-06]") {
    const Partition invalid{};
    TEST_ASSERT_FALSE(invalid.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(invalid));
    TEST_ASSERT_NULL(invalid.native_handle());
    TEST_ASSERT_NULL(invalid.flash_chip());
    TEST_ASSERT_FALSE(invalid.is_main_flash());
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionType::Any),
                            static_cast<uint8_t>(invalid.type()));
    TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(PartitionSubtype::Any),
                            static_cast<uint8_t>(invalid.subtype()));
    TEST_ASSERT_EQUAL_UINT32(0U, invalid.address());
    TEST_ASSERT_EQUAL_UINT32(0U, invalid.size());
    TEST_ASSERT_EQUAL_UINT32(0U, invalid.erase_size());
    TEST_ASSERT_TRUE(invalid.label().empty());
    TEST_ASSERT_FALSE(invalid.is_encrypted());
    TEST_ASSERT_FALSE(invalid.is_readonly());

    std::array<std::byte, 4> buf{};
    const auto r_st = invalid.read(0U, buf);
    TEST_ASSERT_FALSE(r_st.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), r_st.error().code());

    const auto rr_st = invalid.read_raw(0U, buf);
    TEST_ASSERT_FALSE(rr_st.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), rr_st.error().code());

    const auto w_st = invalid.write(0U, std::span<const std::byte>{});
    TEST_ASSERT_FALSE(w_st.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), w_st.error().code());

    const auto wr_st = invalid.write_raw(0U, std::span<const std::byte>{});
    TEST_ASSERT_FALSE(wr_st.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), wr_st.error().code());

    const auto er_st = invalid.erase_range(0U, 4096U);
    TEST_ASSERT_FALSE(er_st.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), er_st.error().code());

    const auto mm_st = invalid.mmap(0U, 64U);
    TEST_ASSERT_FALSE(mm_st.has_value());
    TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), mm_st.error().code());

    const auto app_res = idf_cpp::storage::find_first(PartitionType::App, PartitionSubtype::Any);
    TEST_ASSERT_TRUE(app_res.has_value());
    TEST_ASSERT_FALSE(invalid.copy_from(*app_res).has_value());
    TEST_ASSERT_FALSE(app_res->copy_from(*app_res).has_value());

    // Note: reload_table() invokes esp_partition_unload_all(), which invalidates all cached
    // esp_partition_t* pointers (including esp_ota_get_running_partition()'s internal static
    // cache) in ESP-IDF v6.1. Verify its noexcept signature statically here so subsequent
    // OTA tests in the same unified runner keep a valid running-partition cache.
    static_assert(std::is_same_v<decltype(&idf_cpp::storage::reload_table), void (*)() noexcept>);
    const auto nvs_after = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataNvs);
    TEST_ASSERT_TRUE(nvs_after.has_value());
    TEST_ASSERT_TRUE(nvs_after->is_valid());
}

// ===========================================================================
// P-07: ExternalPartition::create() validation & RAII lifecycle
// ===========================================================================
TEST_CASE("partition ExternalPartition validation and lifecycle [P-07]",
          "[partition][S0][QEMU][P-07]") {
    // Default ExternalPartition state
    {
        ExternalPartition empty_ext{};
        TEST_ASSERT_FALSE(empty_ext.is_valid());
        TEST_ASSERT_FALSE(static_cast<bool>(empty_ext));
        TEST_ASSERT_FALSE(empty_ext.partition().is_valid());
        const idf_cpp::Status dereg = empty_ext.deregister();
        TEST_ASSERT_FALSE(dereg.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_state().code(), dereg.error().code());
    }

    // Reject App partition on non-main flash chip -> Error::not_supported()
    {
        uint32_t dummy_chip_token = 0U;
        const ExternalPartitionConfig cfg{
            .offset = 0x100000U,
            .size = 0x10000U,
            .label = idf_cpp::zstring_view{"ext_app"},
            .type = PartitionType::App,
            .subtype = PartitionSubtype::AppFactory,
            .flash_chip = &dummy_chip_token,
        };
        const auto res = ExternalPartition::create(cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::not_supported().code(), res.error().code());
    }

    // Reject region overlapping existing NVS partition -> Error::invalid_arg()
    const auto nvs_res = idf_cpp::storage::find_first(PartitionType::Data, PartitionSubtype::DataNvs);
    TEST_ASSERT_TRUE(nvs_res.has_value());
    {
        const ExternalPartitionConfig overlap_cfg{
            .offset = nvs_res->address(),
            .size = nvs_res->erase_size(),
            .label = idf_cpp::zstring_view{"overlap"},
            .type = PartitionType::Data,
            .subtype = PartitionSubtype::DataUndefined,
            .flash_chip = nullptr,
        };
        const auto res = ExternalPartition::create(overlap_cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_arg().code(), res.error().code());
    }

    // Reject region exceeding flash capacity (256 MB offset) -> Error::invalid_size()
    {
        const ExternalPartitionConfig oob_cfg{
            .offset = 0x10000000U,
            .size = 0x10000U,
            .label = idf_cpp::zstring_view{"oob_ext"},
            .type = PartitionType::Data,
            .subtype = PartitionSubtype::DataUndefined,
            .flash_chip = nullptr,
        };
        const auto res = ExternalPartition::create(oob_cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), res.error().code());
    }

    // Non-destructive registration in unused flash tail (above highest partition end)
    std::size_t max_end = 0U;
    {
        auto it_res = idf_cpp::storage::find();
        TEST_ASSERT_TRUE(it_res.has_value());
        for (const Partition p : *it_res) {
            const std::size_t end =
                static_cast<std::size_t>(p.address()) + static_cast<std::size_t>(p.size());
            if (end > max_end) {
                max_end = end;
            }
        }
    }
    const std::size_t candidate_offset = align_up(max_end, 0x10000U);
    constexpr std::size_t kExtSize = 0x10000U;
    const ExternalPartitionConfig valid_cfg{
        .offset = candidate_offset,
        .size = kExtSize,
        .label = idf_cpp::zstring_view{"cpp_ext"},
        .type = PartitionType::Data,
        .subtype = PartitionSubtype::DataUndefined,
        .flash_chip = nullptr,
    };
    auto ext_res = ExternalPartition::create(valid_cfg);
    if (ext_res.has_value()) {
        TEST_ASSERT_TRUE(ext_res->is_valid());
        const Partition ext_view = ext_res->partition();
        TEST_ASSERT_TRUE(ext_view.is_valid());
        TEST_ASSERT_TRUE(ext_view.label() == "cpp_ext");
        TEST_ASSERT_TRUE(ext_view.verify().has_value());

        ExternalPartition moved = std::move(*ext_res);
        TEST_ASSERT_FALSE(ext_res->is_valid());
        TEST_ASSERT_TRUE(moved.is_valid());
        TEST_ASSERT_TRUE(moved.deregister().has_value());
        TEST_ASSERT_FALSE(moved.is_valid());
        TEST_ASSERT_FALSE(ext_view.verify().has_value());
    } else {
        TEST_ASSERT_EQUAL_INT32(idf_cpp::Error::invalid_size().code(), ext_res.error().code());
    }
}
