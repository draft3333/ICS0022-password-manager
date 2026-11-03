#include "util.hpp"
#include <sodium.h>
#include <exception>
#include <iostream>
#include <string_view>
#include <vector>

int main(int argc, char** argv) {
    try {
        std::vector<std::string_view> arguments;
        for (int index = 1; index < argc; ++index) arguments.emplace_back(argv[index]);
        const auto options = spm::parseOptions(arguments);
        if (options.help) {
            std::cout << "Usage: password_manager [--data-dir PATH] | --help\n"
                         "Foundation only: --data-dir is validated but no files are created.\n";
            return 0;
        }
        if (sodium_init() < 0) {
            std::cerr << "Cryptographic subsystem unavailable.\n";
            return 1;
        }
        return spm::runFoundationMenu(std::cin, std::cout);
    } catch (const std::invalid_argument&) {
        std::cerr << "Usage: password_manager [--data-dir PATH] | --help\n";
        return 2;
    } catch (const std::exception&) {
        std::cerr << "Unable to run application.\n";
        return 1;
    }
}
