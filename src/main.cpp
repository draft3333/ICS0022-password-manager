#include "util.hpp"
#include "vault.hpp"
#include "auth_limiter.hpp"

#include <sodium.h>

#include <cstddef>
#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

spm::SecureBuffer copySecret(const spm::SecureBuffer& source) {
    spm::SecureBuffer copy(source.size());
    for (std::size_t index = 0; index < source.size(); ++index) copy.pushBack(source.data()[index]);
    return copy;
}

bool sameCredential(const spm::Credential& left, const spm::Credential& right) {
    return left.service == right.service && left.login == right.login;
}

bool authorize(spm::VaultManager& vault, const spm::VaultSession& session, const std::filesystem::path& dataDirectory) {
    auto password = spm::readSecret("Master password: ", spm::MAX_MASTER_PASSWORD);
    spm::AuthAttempt attempt(dataDirectory);
    if (!attempt.allowed()) {
        password.clear();
        spm::writeAuditEvent(dataDirectory, "authentication_throttled");
        std::cout << "Authentication temporarily unavailable. Wait and try again.\n";
        return false;
    }
    const bool allowed = vault.reauthenticate(session, password);
    password.clear();
    if (allowed) attempt.succeeded();
    spm::writeAuditEvent(dataDirectory, allowed ? "reauthentication_succeeded" : "reauthentication_failed");
    if (!allowed) std::cout << "Authentication failed or vault changed. Lock and unlock again.\n";
    return allowed;
}

bool hasMatchingCredential(const spm::VaultSession& session, const spm::Credential& candidate,
                           std::optional<std::size_t> excluded = std::nullopt) {
    for (std::size_t index = 0; index < session.credentials.size(); ++index) {
        if (excluded && index == *excluded) continue;
        if (sameCredential(session.credentials[index], candidate)) return true;
    }
    return false;
}

bool ensureVaultAvailable(const spm::VaultManager& vault, const spm::VaultSession& session,
                          const std::filesystem::path& dataDirectory) {
    if (vault.isAvailable(session.account)) return true;
    spm::writeAuditEvent(dataDirectory, "vault_storage_unavailable");
    std::cout << "Vault storage is unavailable. Vault locked.\n";
    return false;
}

void listCredentials(const spm::VaultSession& session) {
    if (session.credentials.empty()) {
        std::cout << "No credentials saved.\n";
        return;
    }
    for (std::size_t index = 0; index < session.credentials.size(); ++index) {
        const auto& credential = session.credentials[index];
        std::cout << (index + 1) << ". " << credential.service << " - " << credential.login << '\n';
    }
}

std::optional<std::size_t> chooseCredential(const spm::VaultSession& session) {
    if (session.credentials.empty()) {
        std::cout << "No credentials saved.\n";
        return std::nullopt;
    }
    listCredentials(session);
    const auto choice = spm::parseUint64(spm::readLine(std::cin, std::cout, "Record number: ", 16));
    if (!choice || *choice == 0 || *choice > session.credentials.size()) {
        std::cout << "Invalid record number.\n";
        return std::nullopt;
    }
    return static_cast<std::size_t>(*choice - 1);
}

bool persist(spm::VaultManager& vault, spm::VaultSession& session, const std::filesystem::path& dataDirectory,
             std::string_view successEvent, std::string_view failureEvent, const char* successMessage) {
    try {
        vault.save(session);
        spm::writeAuditEvent(dataDirectory, successEvent);
        std::cout << successMessage << '\n';
        return true;
    } catch (const std::exception&) {
        spm::writeAuditEvent(dataDirectory, failureEvent);
        std::cout << "Unable to save credential.\n";
        return false;
    }
}

void addCredential(spm::VaultManager& vault, spm::VaultSession& session, const std::filesystem::path& dataDirectory) {
    if (!authorize(vault, session, dataDirectory)) return;
    auto service = spm::readLine(std::cin, std::cout, "Service: ", spm::MAX_SERVICE);
    auto login = spm::readLine(std::cin, std::cout, "Login: ", spm::MAX_LOGIN);
    auto password = spm::readSecret("Credential password: ", spm::MAX_CREDENTIAL_PASSWORD);
    if (!spm::validTextField(service, 1, spm::MAX_SERVICE) || !spm::validTextField(login, 1, spm::MAX_LOGIN) ||
        !spm::validCredentialPassword(password)) {
        std::cout << "Credential fields are invalid.\n";
        return;
    }
    spm::Credential credential;
    credential.service = std::move(service);
    credential.login = std::move(login);
    credential.password = std::move(password);
    if (hasMatchingCredential(session, credential)) {
        std::cout << "A matching credential already exists.\n";
        return;
    }
    session.credentials.push_back(std::move(credential));
    if (!persist(vault, session, dataDirectory, "credential_added", "vault_save_failed", "Credential saved.")) {
        session.credentials.pop_back();
    }
}

void editCredential(spm::VaultManager& vault, spm::VaultSession& session, const std::filesystem::path& dataDirectory) {
    if (!authorize(vault, session, dataDirectory)) return;
    const auto selected = chooseCredential(session);
    if (!selected) return;
    std::cout << "Leave a text field or the password blank to keep its current value.\n";
    auto service = spm::readLine(std::cin, std::cout, "New service: ", spm::MAX_SERVICE);
    auto login = spm::readLine(std::cin, std::cout, "New login: ", spm::MAX_LOGIN);
    auto password = spm::readSecret("New credential password: ", spm::MAX_CREDENTIAL_PASSWORD);

    const auto& current = session.credentials[*selected];
    if ((!service.empty() && !spm::validTextField(service, 1, spm::MAX_SERVICE)) ||
        (!login.empty() && !spm::validTextField(login, 1, spm::MAX_LOGIN)) ||
        (!password.empty() && !spm::validCredentialPassword(password))) {
        std::cout << "Credential fields are invalid.\n";
        return;
    }
    spm::Credential updated;
    updated.service = service.empty() ? current.service : std::move(service);
    updated.login = login.empty() ? current.login : std::move(login);
    updated.password = password.empty() ? copySecret(current.password) : std::move(password);
    if (hasMatchingCredential(session, updated, *selected)) {
        std::cout << "A matching credential already exists.\n";
        return;
    }

    spm::Credential original = std::move(session.credentials[*selected]);
    session.credentials[*selected] = std::move(updated);
    if (!persist(vault, session, dataDirectory, "credential_edited", "vault_save_failed", "Credential updated.")) {
        session.credentials[*selected] = std::move(original);
    }
}

void deleteCredential(spm::VaultManager& vault, spm::VaultSession& session, const std::filesystem::path& dataDirectory) {
    if (!authorize(vault, session, dataDirectory)) return;
    const auto selected = chooseCredential(session);
    if (!selected) return;
    const auto confirmation = spm::readLine(std::cin, std::cout, "Type DELETE to confirm: ", 16);
    if (confirmation != "DELETE") {
        std::cout << "Deletion cancelled.\n";
        return;
    }
    spm::Credential removed = std::move(session.credentials[*selected]);
    session.credentials.erase(session.credentials.begin() + static_cast<std::ptrdiff_t>(*selected));
    if (!persist(vault, session, dataDirectory, "credential_deleted", "vault_save_failed", "Credential deleted.")) {
        session.credentials.insert(session.credentials.begin() + static_cast<std::ptrdiff_t>(*selected), std::move(removed));
    }
}

void copyCredentialPassword(spm::VaultManager& vault, const spm::VaultSession& session,
                            const std::filesystem::path& dataDirectory) {
    const auto selected = chooseCredential(session);
    if (!selected) return;
    std::cout << "Re-enter the master password to copy this password.\n";
    if (!authorize(vault, session, dataDirectory)) {
        spm::writeAuditEvent(dataDirectory, "password_copy_failed");
        std::cout << "Unable to copy password.\n";
        return;
    }
    if (!spm::copySecretToClipboard(session.credentials[*selected].password)) {
        spm::writeAuditEvent(dataDirectory, "password_copy_failed");
        std::cout << "Unable to copy password.\n";
        return;
    }
    spm::writeAuditEvent(dataDirectory, "password_copy_succeeded");
    std::cout << "Password copied to the clipboard.\n";
}

void runUnlockedMenu(spm::VaultManager& vault, spm::VaultSession& session, const std::filesystem::path& dataDirectory) {
    while (true) {
        try {
            if (!ensureVaultAvailable(vault, session, dataDirectory)) return;
            const auto choice = spm::parseUint64(spm::readLine(std::cin, std::cout,
                "\n1. List credentials\n2. Add credential\n3. Edit credential\n4. Delete credential\n5. Copy password\n0. Lock vault\nChoose: ", 16));
            if (!ensureVaultAvailable(vault, session, dataDirectory)) return;
            if (choice && *choice == 0) {
                spm::writeAuditEvent(dataDirectory, "vault_locked");
                std::cout << "Vault locked.\n";
                return;
            }
            if (choice && *choice == 1) listCredentials(session);
            else if (choice && *choice == 2) addCredential(vault, session, dataDirectory);
            else if (choice && *choice == 3) editCredential(vault, session, dataDirectory);
            else if (choice && *choice == 4) deleteCredential(vault, session, dataDirectory);
            else if (choice && *choice == 5) copyCredentialPassword(vault, session, dataDirectory);
            else std::cout << "Invalid choice. Enter 0, 1, 2, 3, 4 or 5.\n";
        } catch (const spm::InputClosed&) {
            spm::writeAuditEvent(dataDirectory, "vault_locked");
            std::cout << "\nInput closed. Vault locked.\n";
            return;
        } catch (const std::exception&) {
            std::cout << "Invalid input.\n";
        }
    }
}

std::optional<std::string> readAccount() {
    auto account = spm::canonicalizeAccountName(spm::readLine(std::cin, std::cout, "Account name: ", 32));
    if (!spm::validAccountName(account)) {
        std::cout << "Account name is invalid.\n";
        return std::nullopt;
    }
    return account;
}

int runApplication(const std::filesystem::path& dataDirectory) {
    spm::VaultManager vault(dataDirectory);
    while (true) {
        try {
            const auto choice = spm::parseUint64(spm::readLine(std::cin, std::cout,
                "\n1. Create vault\n2. Unlock vault\n0. Exit\nChoose: ", 16));
            if (choice && *choice == 0) {
                const auto confirmation = spm::readLine(std::cin, std::cout, "Type EXIT to confirm: ", 16);
                if (confirmation != "EXIT") {
                    std::cout << "Exit cancelled.\n";
                    continue;
                }
                spm::writeAuditEvent(dataDirectory, "application_exit");
                return 0;
            }
            if (choice && *choice == 1) {
                const auto account = readAccount();
                if (!account) continue;
                if (vault.exists(*account)) {
                    std::cout << "A vault already exists for this account.\n";
                    continue;
                }
                auto first = spm::readSecret("New master password: ", spm::MAX_MASTER_PASSWORD);
                auto second = spm::readSecret("Repeat master password: ", spm::MAX_MASTER_PASSWORD);
                const bool match = !first.empty() && first.size() == second.size() &&
                    sodium_memcmp(first.data(), second.data(), first.size()) == 0;
                if (!match || !spm::validMasterPassword(first)) {
                    spm::writeAuditEvent(dataDirectory, "vault_create_failed");
                    std::cout << "Master password must be 12-128 valid UTF-8 bytes and match.\n";
                    continue;
                }
                try {
                    vault.create(*account, first);
                    spm::writeAuditEvent(dataDirectory, "vault_created");
                    std::cout << "Vault created.\n";
                } catch (const std::exception&) {
                    spm::writeAuditEvent(dataDirectory, "vault_create_failed");
                    std::cout << "Unable to create vault. Choose a unique strong passphrase and check storage.\n";
                }
            } else if (choice && *choice == 2) {
                const auto account = readAccount();
                if (!account) continue;
                auto password = spm::readSecret("Master password: ", spm::MAX_MASTER_PASSWORD);
                // Scope the gate to authentication, not the unlocked menu.
                std::optional<spm::VaultSession> session;
                {
                    spm::AuthAttempt attempt(dataDirectory);
                    if (!attempt.allowed()) {
                        password.clear();
                        spm::writeAuditEvent(dataDirectory, "authentication_throttled");
                        std::cout << "Authentication temporarily unavailable. Wait and try again.\n";
                        continue;
                    }
                    session = vault.unlock(*account, password);
                    password.clear();
                    if (session) attempt.succeeded();
                }
                if (!session) {
                    spm::writeAuditEvent(dataDirectory, "vault_unlock_failed");
                    std::cout << "Unable to unlock vault.\n";
                    continue;
                }
                spm::writeAuditEvent(dataDirectory, "vault_unlock_succeeded");
                runUnlockedMenu(vault, *session, dataDirectory);
                session->key.clear();
            } else {
                std::cout << "Invalid choice. Enter 0, 1 or 2.\n";
            }
        } catch (const spm::InputClosed&) {
            spm::writeAuditEvent(dataDirectory, "application_exit");
            std::cout << "\nInput closed. Exiting.\n";
            return 0;
        } catch (const std::exception&) {
            std::cout << "Operation failed.\n";
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        std::vector<std::string_view> arguments;
        for (int index = 1; index < argc; ++index) arguments.emplace_back(argv[index]);
        const auto options = spm::parseOptions(arguments);
        if (options.help) {
            std::cout << "Usage: password_manager [--data-dir NAME] | --help\n"
                         "NAME is a safe local directory name, for example data.\n";
            return 0;
        }
        if (sodium_init() < 0) {
            std::cerr << "Cryptographic subsystem unavailable.\n";
            return 1;
        }
        return runApplication(options.dataDirectory);
    } catch (const std::invalid_argument&) {
        std::cerr << "Usage: password_manager [--data-dir NAME] | --help\n";
        return 2;
    } catch (const std::exception&) {
        std::cerr << "Unable to run application.\n";
        return 1;
    }
}
