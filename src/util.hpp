#pragma once
#include "secure_buffer.hpp"
#include <cstddef>
#include <cstdint>
#include <istream>
#include <optional>
#include <ostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace spm {
constexpr std::size_t MAX_MASTER_PASSWORD = 128;
constexpr std::size_t MIN_MASTER_PASSWORD = 12;
constexpr std::size_t MAX_CREDENTIAL_PASSWORD = 256;
constexpr std::size_t MAX_SERVICE = 128;
constexpr std::size_t MAX_LOGIN = 128;
constexpr std::size_t MAX_NOTES = 1024;

std::string canonicalizeAccountName(std::string value);
bool validAccountName(std::string_view value);
bool validTextField(std::string_view value, std::size_t minLen, std::size_t maxLen);
bool validMasterPassword(const SecureBuffer& value);
bool validCredentialPassword(const SecureBuffer& value);

class InputClosed : public std::runtime_error {
public:
    InputClosed() : std::runtime_error("Input closed") {}
};

// For non-secret input only. Oversized lines are drained before rejection.
std::string readLine(std::istream& input, std::ostream& output,
                     const std::string& prompt, std::size_t maxLen);
SecureBuffer readSecret(const std::string& prompt, std::size_t maxLen);
std::optional<std::uint64_t> parseUint64(std::string_view text);

struct Options {
    bool help = false;
    std::string_view dataDirectory = "data";
};

Options parseOptions(std::span<const std::string_view> arguments);
int runFoundationMenu(std::istream& input, std::ostream& output);
}
