#include "util.hpp"
#include "vault.hpp"
#include <sodium.h>
#include <exception>
#include <iostream>
#include <string_view>
#include <vector>

namespace {
void runUnlockedMenu() {
    while (true) {
        try {
            const auto choice = spm::parseUint64(spm::readLine(std::cin, std::cout, "\n1. Vault status\n0. Lock vault\nChoose: ", 16));
            if (choice && *choice == 0) {
                std::cout << "Vault locked.\n";
                return;
            }
            if (choice && *choice == 1) {
                std::cout << "Vault unlocked. Credential management will be added next.\n";
            } else {
                std::cout << "Invalid choice. Enter 0 or 1.\n";
            }
        } catch (const spm::InputClosed&) {
            std::cout << "\nInput closed. Vault locked.\n";
            return;
        } catch (const std::runtime_error&) {
            std::cout << "Invalid input. Enter 0 or 1.\n";
        }
    }
}

int runApplication(const std::filesystem::path& dataDirectory) {
    spm::VaultManager vault(dataDirectory);
    while (true) {
        try {
            const auto choice = spm::parseUint64(spm::readLine(std::cin, std::cout,
                "\n1. Create vault\n2. Unlock vault\n0. Exit\nChoose: ", 16));
            if (choice && *choice == 0) return 0;
            if (choice && *choice == 1) {
                if (vault.exists()) { std::cout << "A vault already exists.\n"; continue; }
                auto first = spm::readSecret("New master password: ", spm::MAX_MASTER_PASSWORD);
                auto second = spm::readSecret("Repeat master password: ", spm::MAX_MASTER_PASSWORD);
                const bool match = first.size() == second.size() && sodium_memcmp(first.data(), second.data(), first.size()) == 0;
                if (!match || !spm::validMasterPassword(first)) {
                    std::cout << "Master password must be 12-128 valid UTF-8 bytes and match.\n";
                    continue;
                }
                vault.create(first);
                std::cout << "Vault created.\n";
            } else if (choice && *choice == 2) {
                auto password = spm::readSecret("Master password: ", spm::MAX_MASTER_PASSWORD);
                const auto key = vault.unlock(password);
                if (!key) {
                    std::cout << "Unable to unlock vault.\n";
                    continue;
                }
                runUnlockedMenu();
            } else {
                std::cout << "Invalid choice. Enter 0, 1 or 2.\n";
            }
        } catch (const spm::InputClosed&) {
            std::cout << "\nInput closed. Exiting.\n";
            return 0;
        } catch (const std::exception&) {
            std::cout << "Operation failed.\n";
        }
    }
}
}

int main(int argc, char** argv) {
    try {
        std::vector<std::string_view> arguments;
        for (int index = 1; index < argc; ++index) arguments.emplace_back(argv[index]);
        const auto options = spm::parseOptions(arguments);
        if (options.help) {
            std::cout << "Usage: password_manager [--data-dir PATH] | --help\n"
                         "Use --data-dir PATH to choose vault storage.\n";
            return 0;
        }
        if (sodium_init() < 0) {
            std::cerr << "Cryptographic subsystem unavailable.\n";
            return 1;
        }
        return runApplication(options.dataDirectory);
    } catch (const std::invalid_argument&) {
        std::cerr << "Usage: password_manager [--data-dir PATH] | --help\n";
        return 2;
    } catch (const std::exception&) {
        std::cerr << "Unable to run application.\n";
        return 1;
    }
}
