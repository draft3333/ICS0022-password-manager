#pragma once

#include "secure_buffer.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace spm {

struct Credential {
    std::string service;
    std::string login;
    SecureBuffer password;
};

struct VaultSession {
    SecureBuffer key;
    std::vector<Credential> credentials;
};

class VaultManager {
public:
    explicit VaultManager(std::filesystem::path dataDirectory);

    bool exists() const;
    void create(const SecureBuffer& masterPassword);
    std::optional<VaultSession> unlock(const SecureBuffer& masterPassword) const;
    void save(const VaultSession& session) const;

private:
    std::filesystem::path metadataPath() const;
    std::filesystem::path vaultPath() const;
    std::filesystem::path dataDirectory_;
};

} // namespace spm
