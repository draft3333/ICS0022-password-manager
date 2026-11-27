#pragma once

#include "secure_buffer.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spm {

struct Credential {
    std::string service;
    std::string login;
    SecureBuffer password;
};

struct VaultSession {
    std::string account;
    SecureBuffer key;
    std::vector<Credential> credentials;
    std::string snapshot; // Encrypted bytes only; detects stale/replaced storage.
    std::string metadataSnapshot;
};

class VaultManager {
public:
    explicit VaultManager(std::filesystem::path dataDirectory);

    bool exists(std::string_view account) const;
    bool isAvailable(std::string_view account) const;
    void create(std::string_view account, const SecureBuffer& masterPassword);
    std::optional<VaultSession> unlock(std::string_view account, const SecureBuffer& masterPassword) const;
    void save(VaultSession& session) const;
    bool reauthenticate(const VaultSession& session, const SecureBuffer& password) const;

private:
    std::filesystem::path accountDirectory(std::string_view account) const;
    std::filesystem::path metadataPath(std::string_view account) const;
    std::filesystem::path vaultPath(std::string_view account) const;
    std::filesystem::path dataDirectory_;
};

} // namespace spm
