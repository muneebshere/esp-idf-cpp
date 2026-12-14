#pragma once

namespace idf_cpp::ota::detail {

void lock_ota_mutex() noexcept;
void unlock_ota_mutex() noexcept;

class OtaMutexLockGuard final {
public:
    OtaMutexLockGuard() noexcept { lock_ota_mutex(); }
    ~OtaMutexLockGuard() noexcept { unlock_ota_mutex(); }

    OtaMutexLockGuard(const OtaMutexLockGuard &) = delete;
    OtaMutexLockGuard &operator=(const OtaMutexLockGuard &) = delete;
};

} // namespace idf_cpp::ota::detail
