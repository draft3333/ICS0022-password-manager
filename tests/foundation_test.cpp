#include "util.hpp"
#include "vault.hpp"
#include <sodium.h>
#include <array>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>
#include <utility>
#include <filesystem>
#include <fstream>

namespace {
int checks = 0;
void check(bool condition) {
    ++checks;
    if (!condition) throw std::runtime_error("Check failed: " + std::to_string(checks));
}
template<class Exception, class Function> void rejects(Function function) {
    bool rejected = false;
    try { function(); } catch (const Exception&) { rejected = true; }
    check(rejected);
}
spm::SecureBuffer secret(std::string_view text) {
    spm::SecureBuffer value(text.size());
    for (unsigned char ch : text) value.pushBack(ch);
    return value;
}
bool sameSecret(const spm::SecureBuffer& value, std::string_view expected) {
    return value.size() == expected.size() && sodium_memcmp(value.data(), expected.data(), expected.size()) == 0;
}
void validation() {
    check(spm::validAccountName(spm::canonicalizeAccountName("ALIce_01")));
    for (auto text : {"ab", "../alice", "con", "con.txt", "lpt1", "a/b", "a\\b", "a..b"})
        check(!spm::validAccountName(text));
    check(spm::validTextField("\xd0\xa2\xd0\xb5\xd1\x81\xd1\x82", 1, 128));
    for (auto text : {"\x1b[31m", "\xc0\xaf", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xe2\x80\xae", "a\nb"})
        check(!spm::validTextField(text, 1, 128));
    check(!spm::validTextField(std::string("a\0b", 3), 1, 128));
    check(!spm::validMasterPassword(secret(std::string(11, 'x'))));
    check(spm::validMasterPassword(secret(std::string(12, 'x'))));
    check(spm::validMasterPassword(secret(std::string(128, 'x'))));
    check(!spm::validMasterPassword(secret(std::string(129, 'x'))));
    check(!spm::validCredentialPassword(spm::SecureBuffer{}));
    check(spm::parseUint64("18446744073709551615").has_value());
    for (auto text : {"", "-1", "+1", "1x", " 1", "18446744073709551616"})
        check(!spm::parseUint64(text));
}
void memory() {
    static_assert(!std::is_copy_constructible_v<spm::SecureBuffer>);
    static_assert(!std::is_copy_assignable_v<spm::SecureBuffer>);
    auto original = secret("test-only-secret");
    original.setSize(4);
    for (std::size_t index = 4; index < original.capacity(); ++index)
        check(original.data()[index] == 0);
    auto* address = original.data();
    spm::SecureBuffer moved(std::move(original));
    check(original.data() == nullptr && original.size() == 0 && original.capacity() == 0);
    check(moved.data() == address && moved.size() == 4);
    moved.clear();
    check(moved.empty());
    for (std::size_t index = 0; index < moved.capacity(); ++index)
        check(moved.data()[index] == 0);
    rejects<std::out_of_range>([&] { moved.setSize(moved.capacity() + 1); });
    auto full = secret("x");
    rejects<std::out_of_range>([&] { full.pushBack('y'); });
    full = std::move(moved);
    check(moved.data() == nullptr && full.data() == address);
    spm::SecureBuffer empty;
    empty.clear();
    empty.setSize(0);
    check(empty.empty());
}
void input() {
    std::ostringstream output;
    std::istringstream lines("1234\r\n12345\n0\n\x1b[31m\n1");
    check(spm::readLine(lines, output, "", 4) == "1234");
    rejects<std::runtime_error>([&] { spm::readLine(lines, output, "", 4); });
    check(spm::readLine(lines, output, "", 4) == "0");
    rejects<std::runtime_error>([&] { spm::readLine(lines, output, "", 16); });
    check(spm::readLine(lines, output, "", 4) == "1");
    rejects<spm::InputClosed>([&] { spm::readLine(lines, output, "", 4); });
    std::istringstream huge(std::string(100000, 'x') + "\n0\n");
    rejects<std::runtime_error>([&] { spm::readLine(huge, output, "", 16); });
    check(spm::readLine(huge, output, "", 16) == "0");
    std::istringstream broken;
    broken.setstate(std::ios::badbit);
    rejects<spm::InputClosed>([&] { spm::readLine(broken, output, "", 16); });
    check(output.str().empty()); // Input content is never echoed by this reader.
}
void cli() {
    check(!spm::parseOptions({}).help);
    const std::array<std::string_view, 1> help{"--help"};
    check(spm::parseOptions(help).help);
    const std::array<std::string_view, 2> path{"--data-dir", "folder with spaces"};
    check(spm::parseOptions(path).dataDirectory == "folder with spaces");
    const std::array<std::string_view, 1> missing{"--data-dir"};
    rejects<std::invalid_argument>([&] { spm::parseOptions(missing); });
    const std::array<std::string_view, 2> empty{"--data-dir", ""};
    rejects<std::invalid_argument>([&] { spm::parseOptions(empty); });
    const std::array<std::string_view, 2> control{"--data-dir", "bad\npath"};
    rejects<std::invalid_argument>([&] { spm::parseOptions(control); });
    std::istringstream menu("test-only-secret\n" + std::string(64, 'x') + "\n1\n0\n");
    std::ostringstream output;
    check(spm::runFoundationMenu(menu, output) == 0);
    check(output.str().find("Invalid") != std::string::npos);
    check(output.str().find("Goodbye") != std::string::npos);
    check(output.str().find("test-only-secret") == std::string::npos);
    std::istringstream eof;
    check(spm::runFoundationMenu(eof, output) == 0);
    check(output.str().find("Input closed") != std::string::npos);
}
struct TemporaryDirectory {
    std::filesystem::path path;
    TemporaryDirectory() {
        path = std::filesystem::temp_directory_path() / ("spm-test-" + std::to_string(randombytes_random()));
        if (!std::filesystem::create_directory(path)) throw std::runtime_error("Unable to create test directory");
    }
    ~TemporaryDirectory() { std::error_code ignored; std::filesystem::remove_all(path, ignored); }
};
std::string contents(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
void vaultAuthentication() {
    TemporaryDirectory temporary;
    spm::VaultManager vault(temporary.path / "data");
    const auto password = secret("correct master password");
    vault.create(password);
    check(vault.exists());
    auto session = vault.unlock(password);
    check(session.has_value());
    check(session->credentials.empty());
    check(!vault.unlock(secret("incorrect master password")).has_value());
    spm::Credential credential;
    credential.service = "example.com";
    credential.login = "alice@example.com";
    credential.password = secret("credential password 123");
    session->credentials.push_back(std::move(credential));
    vault.save(*session);
    const auto metadata = contents(temporary.path / "data" / "vault.meta");
    const auto encryptedVault = contents(temporary.path / "data" / "vault.bin");
    for (const auto plaintext : {"correct master password", "example.com", "alice@example.com", "credential password 123"}) {
        check(metadata.find(plaintext) == std::string::npos);
        check(encryptedVault.find(plaintext) == std::string::npos);
    }
    auto reopened = vault.unlock(password);
    check(reopened.has_value());
    check(reopened->credentials.size() == 1);
    check(reopened->credentials[0].service == "example.com");
    check(reopened->credentials[0].login == "alice@example.com");
    check(sameSecret(reopened->credentials[0].password, "credential password 123"));
    rejects<std::runtime_error>([&] { vault.create(password); });
    { std::ofstream corrupt(temporary.path / "data" / "vault.bin", std::ios::binary | std::ios::trunc); corrupt << "broken"; }
    check(!vault.unlock(password).has_value());
}
}
int main(int argc, char** argv) {
    if (sodium_init() < 0) return 1;
    try {
        if (argc != 2) throw std::invalid_argument("Select a test suite");
        const std::string_view suite(argv[1]);
        if (suite == "validation") validation();
        else if (suite == "memory") memory();
        else if (suite == "input") input();
        else if (suite == "cli") cli();
        else if (suite == "vault_authentication") vaultAuthentication();
        else throw std::invalid_argument("Unknown suite");
        std::cout << checks << " checks passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
