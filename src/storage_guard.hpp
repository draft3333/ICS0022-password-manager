#pragma once
#include <filesystem>
#include <stdexcept>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace spm {
// Reject existing symlink components. This is defense in depth, not a defense
// against an attacker concurrently renaming parents with the same OS identity.
inline void rejectLinks(const std::filesystem::path& path) {
    std::filesystem::path current;
    for (const auto& component : std::filesystem::absolute(path)) {
        current /= component;
        std::error_code error;
        const auto status = std::filesystem::symlink_status(current, error);
        if (error == std::errc::no_such_file_or_directory) continue;
        if (error || std::filesystem::is_symlink(status)) throw std::runtime_error("Storage unavailable");
    }
}

class StorageLock {
public:
    explicit StorageLock(const std::filesystem::path& directory) {
        rejectLinks(directory);
#ifndef _WIN32
        descriptor_ = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (descriptor_ < 0) throw std::runtime_error("Storage unavailable");
        if (::flock(descriptor_, LOCK_EX | LOCK_NB) != 0) {
            ::close(descriptor_);
            descriptor_ = -1;
            throw std::runtime_error("Storage busy");
        }
#endif
    }
    ~StorageLock() {
#ifndef _WIN32
        if (descriptor_ >= 0) ::close(descriptor_);
#endif
    }
    StorageLock(const StorageLock&) = delete;
    StorageLock& operator=(const StorageLock&) = delete;
private:
#ifndef _WIN32
    int descriptor_ = -1;
#endif
};
}
