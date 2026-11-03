#pragma once

#include "secure_buffer.hpp"

#include <filesystem>
#include <optional>

namespace spm {

class VaultManager {
public:
    explicit VaultManager(std::filesystem::path dataDirectory);

    bool exists() const;
    void create(const SecureBuffer& masterPassword);
    std::optional<SecureBuffer> unlock(const SecureBuffer& masterPassword) const;

private:
    std::filesystem::path metadataPath() const;
    std::filesystem::path vaultPath() const;
    std::filesystem::path dataDirectory_;
};

} // namespace spm
