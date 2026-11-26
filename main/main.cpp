#include <string_view>
#include <type_traits>

#include "esp_err.h"
#include "idf_cpp/idf_cpp.hpp"
#include "unity.h"

namespace {

static_assert(std::is_trivially_copyable_v<idf_cpp::Error>,
              "idf_cpp::Error must remain trivially copyable for zero-overhead register passing");
static_assert(sizeof(idf_cpp::Error) == sizeof(esp_err_t),
              "idf_cpp::Error must have zero size overhead relative to esp_err_t");
static_assert(idf_cpp::make_status(ESP_OK).has_value(),
              "idf_cpp::make_status(ESP_OK) must be constexpr-evaluable");
static_assert(!idf_cpp::make_status(ESP_ERR_INVALID_ARG).has_value(),
              "idf_cpp::make_status(error) must evaluate to unexpected at compile time");

} // namespace

TEST_CASE("idf_cpp::core::Error and Status zero-overhead smoke check", "[idf_core][smoke]") {
    const idf_cpp::Status ok = idf_cpp::make_status(ESP_OK);
    TEST_ASSERT_TRUE(ok.has_value());

    const idf_cpp::Status err = idf_cpp::make_status(ESP_ERR_INVALID_ARG);
    TEST_ASSERT_FALSE(err.has_value());
    TEST_ASSERT_EQUAL(ESP_ERR_INVALID_ARG, err.error().code());
    TEST_ASSERT_TRUE(err.error().name() == std::string_view{"ESP_ERR_INVALID_ARG"});

    const idf_cpp::Result<int> val = 42;
    TEST_ASSERT_TRUE(val.has_value());
    TEST_ASSERT_EQUAL(42, *val);
}

extern "C" void app_main(void) {
    UNITY_BEGIN();
    unity_run_all_tests();
    UNITY_END();
}
