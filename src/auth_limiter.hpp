#pragma once
#include "storage_guard.hpp"
#include "util.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>

namespace spm {
// One persistent gate per data directory, shared by unlock and re-authentication.
// The Linux/WSL release serializes authentication across processes with flock.
// Reserve a failed attempt BEFORE hashing so termination cannot avoid the delay.
class AuthAttempt {
public:
    static std::uint64_t nowSeconds() {
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (seconds < 0) throw std::runtime_error("Authentication unavailable");
        return static_cast<std::uint64_t>(seconds);
    }

    explicit AuthAttempt(const std::filesystem::path& directory, std::uint64_t now = nowSeconds()) {
#ifndef _WIN32
        try {
            const auto path = directory / "auth.state";
            rejectLinks(path);
            std::filesystem::create_directories(directory);
            descriptor_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
            if (descriptor_ < 0) throw std::runtime_error("Authentication unavailable");
            struct stat info{};
            if (::fstat(descriptor_, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
                info.st_uid != ::geteuid() || info.st_size > 64) {
                throw std::runtime_error("Authentication unavailable");
            }
            if (::flock(descriptor_, LOCK_EX | LOCK_NB) != 0) return;
            std::array<char, 65> bytes{};
            const auto size = ::pread(descriptor_, bytes.data(), bytes.size(), 0);
            if (size < 0 || size > 64) throw std::runtime_error("Authentication unavailable");
            std::uint64_t failures = 0;
            std::uint64_t next = 0;
            if (size != 0) {
                const std::string_view state(bytes.data(), static_cast<std::size_t>(size));
                const auto separator = state.find(' ');
                if (separator == std::string_view::npos) throw std::runtime_error("Authentication unavailable");
                const auto parsedFailures = parseUint64(state.substr(0, separator));
                const auto parsedNext = parseUint64(state.substr(separator + 1));
                if (!parsedFailures || *parsedFailures > 5 || !parsedNext) throw std::runtime_error("Authentication unavailable");
                failures = *parsedFailures;
                next = *parsedNext;
            }
            if (now < next) return;
            failures = std::min<std::uint64_t>(failures + 1, 5);
            const auto delay = std::min<std::uint64_t>(std::uint64_t{1} << failures, 30);
            if (now > UINT64_MAX - delay) throw std::runtime_error("Authentication unavailable");
            store(failures, now + delay);
            allowed_ = true;
        } catch (...) {
            if (descriptor_ >= 0) ::close(descriptor_);
            descriptor_ = -1;
            throw;
        }
#else
        (void)directory;
        (void)now;
        throw std::runtime_error("Authentication unavailable on this platform");
#endif
    }

    ~AuthAttempt() {
#ifndef _WIN32
        if (descriptor_ >= 0) ::close(descriptor_);
#endif
    }
    AuthAttempt(const AuthAttempt&) = delete;
    AuthAttempt& operator=(const AuthAttempt&) = delete;
    bool allowed() const noexcept { return allowed_; }
    void succeeded() {
        if (!allowed_) throw std::runtime_error("Authentication unavailable");
        store(0, 0);
    }
private:
    void store(std::uint64_t failures, std::uint64_t next) {
#ifndef _WIN32
        const auto state = std::to_string(failures) + " " + std::to_string(next);
        if (::pwrite(descriptor_, state.data(), state.size(), 0) != static_cast<ssize_t>(state.size()) ||
            ::ftruncate(descriptor_, static_cast<off_t>(state.size())) != 0 || ::fsync(descriptor_) != 0) {
            throw std::runtime_error("Authentication unavailable");
        }
#else
        (void)failures;
        (void)next;
#endif
    }
    int descriptor_ = -1;
    bool allowed_ = false;
};
}
