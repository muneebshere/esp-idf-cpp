#include <chrono>
#include <cstdint>

#include "idf_cpp/core/core.hpp"
#include "idf_cpp/event/event.hpp"
#include "idf_cpp/timer/timer.hpp"

using namespace std::chrono_literals;

namespace {

constexpr idf_cpp::core::zstring_view kTag{"example"};

struct TickPayload {
    std::uint32_t seq{};
};

using TickEvent = idf_cpp::EventTag<"APP_EVT", 1, TickPayload>;

idf_cpp::Status run_demo() noexcept {
    auto loop = idf_cpp::event::EventLoop::create({.queue_size = 8, .task_name = "demo_evt"});
    IDF_CPP_RETURN_IF_ERROR(loop);

    std::uint32_t count = 0U;
    auto sub = loop->subscribe<TickEvent>([](const TickPayload &msg) noexcept {
        idf_cpp::log::info(kTag, "Received tick #%u", static_cast<unsigned>(msg.seq));
    });
    IDF_CPP_RETURN_IF_ERROR(sub);

    auto timer = idf_cpp::timer::HighResTimer::create(
        {.name = "tick_timer"},
        [view = loop->view(), &count]() noexcept {
            ++count;
            (void)view.post<TickEvent>(TickPayload{.seq = count}, 10ms);
        });
    IDF_CPP_RETURN_IF_ERROR(timer);
    IDF_CPP_RETURN_IF_ERROR(timer->start_periodic(500ms));

    // Wait briefly via ESP-IDF steady clock or let scoped objects cleanly unwind.
    const auto deadline = idf_cpp::timer::now() + 1600ms;
    while (idf_cpp::timer::now() < deadline) {
        // Yield by sleeping with FreeRTOS / esp_timer ticks in real firmware
    }

    // Explicitly verify clean teardown order (subscriptions before loop)
    timer->reset();
    sub->reset();
    return loop->close();
}

} // namespace

extern "C" void app_main(void) {
    if (const auto st = run_demo(); !st) {
        idf_cpp::log::error(kTag, "Demo failed: %.*s",
                            static_cast<int>(st.error().name().size()),
                            st.error().name().data());
    }
}
