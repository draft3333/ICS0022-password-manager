#include "util.hpp"
#include "vault.hpp"
#include "storage_guard.hpp"
#include "auth_limiter.hpp"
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
    check(spm::validCredentialPassword(secret("$(not-a-command); && | `text`")));
    check(spm::validCredentialPassword(secret(std::string(256, 'p'))));
    check(!spm::validCredentialPassword(secret(std::string(257, 'p'))));
    check(spm::validCredentialPassword(secret("password-\xf0\x9f\x94\x90")));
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
    check(!spm::copySecretToClipboard(empty));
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
    for (const auto unsafe : {"../data", "data/other", "data\\other", "C:\\vault", ".", ".."}) {
        const std::array<std::string_view, 2> unsafePath{"--data-dir", unsafe};
        rejects<std::invalid_argument>([&] { spm::parseOptions(unsafePath); });
    }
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
    constexpr std::string_view account = "alice_01";
    const auto password = secret("correct master password");
    vault.create(account, password);
    check(vault.exists(account));
    check(vault.isAvailable(account));
    auto session = vault.unlock(account, password);
    check(session.has_value());
    check(session->account == account);
    check(session->credentials.empty());
    check(!vault.unlock(account, secret("incorrect master password")).has_value());
    spm::Credential credential;
    credential.service = "example.com";
    credential.login = "alice@example.com";
    credential.password = secret("credential password 123");
    session->credentials.push_back(std::move(credential));
    vault.save(*session);
    const auto metadata = contents(temporary.path / "data" / "accounts" / "alice_01" / "vault.meta");
    const auto encryptedVault = contents(temporary.path / "data" / "accounts" / "alice_01" / "vault.bin");
    for (const auto plaintext : {"correct master password", "example.com", "alice@example.com", "credential password 123"}) {
        check(metadata.find(plaintext) == std::string::npos);
        check(encryptedVault.find(plaintext) == std::string::npos);
    }
    auto reopened = vault.unlock(account, password);
    check(reopened.has_value());
    check(reopened->credentials.size() == 1);
    check(reopened->credentials[0].service == "example.com");
    check(reopened->credentials[0].login == "alice@example.com");
    check(sameSecret(reopened->credentials[0].password, "credential password 123"));
    rejects<std::runtime_error>([&] { vault.create(account, password); });
    rejects<std::runtime_error>([&] { vault.create(spm::canonicalizeAccountName("ALICE_01"), password); });
    rejects<std::invalid_argument>([&] { vault.create("../other", password); });

    spm::Credential duplicate;
    duplicate.service = "example.com";
    duplicate.login = "alice@example.com";
    duplicate.password = secret("credential password 123");
    session->credentials.push_back(std::move(duplicate));
    rejects<std::runtime_error>([&] { vault.save(*session); });
    session->credentials.pop_back();

    const auto otherPassword = secret("another master password");
    vault.create("bob_02", otherPassword);
    auto otherSession = vault.unlock("bob_02", otherPassword);
    check(otherSession.has_value() && otherSession->credentials.empty());
    check(!vault.unlock("bob_02", password).has_value());

    { std::ofstream corrupt(temporary.path / "data" / "accounts" / "alice_01" / "vault.bin", std::ios::binary | std::ios::trunc); corrupt << "broken"; }
    check(!vault.unlock(account, password).has_value());

    TemporaryDirectory deletedVault;
    spm::VaultManager deletionManager(deletedVault.path / "data");
    deletionManager.create("delete_me", password);
    check(deletionManager.isAvailable("delete_me"));
    std::filesystem::remove(deletedVault.path / "data" / "accounts" / "delete_me" / "vault.bin");
    check(!deletionManager.isAvailable("delete_me"));
    check(!deletionManager.unlock("delete_me", password).has_value());
}
void securityRegression() {
    TemporaryDirectory temporary;
    const auto root = temporary.path / "data";
    spm::VaultManager vault(root);
    rejects<std::runtime_error>([&] { vault.create("weak", secret("123456789012")); });
    rejects<std::runtime_error>([&] { vault.create("spaces", secret("            ")); });
    auto password = secret("security regression password");
    vault.create("alice", password);
    auto first = vault.unlock("alice", password);
    auto stale = vault.unlock("alice", password);
    check(first.has_value() && stale.has_value());
#ifndef _WIN32
    {
        spm::StorageLock locked(root / "accounts/alice");
        rejects<std::runtime_error>([&] { vault.save(*first); });
    }
#endif
    check(vault.reauthenticate(*first, password));
    check(!vault.reauthenticate(*first, secret("incorrect password")));
    vault.save(*first);
    rejects<std::runtime_error>([&] { vault.save(*stale); });
    check(!vault.reauthenticate(*stale, password));

    spm::Credential entry;
    entry.service = "example";
    entry.login = "alice";
    entry.password = secret("first-secret");
    first->credentials.push_back(std::move(entry));
    vault.save(*first);
    spm::Credential duplicate;
    duplicate.service = "example";
    duplicate.login = "alice";
    duplicate.password = secret("different-guess");
    first->credentials.push_back(std::move(duplicate));
    rejects<std::runtime_error>([&] { vault.save(*first); });
    first->credentials.pop_back();

    vault.create("bob", secret("another regression password"));
    const auto alice = root / "accounts/alice";
    const auto bob = root / "accounts/bob";
    const auto metadata = contents(alice / "vault.meta");
    std::filesystem::copy_file(alice / "vault.meta", bob / "vault.meta", std::filesystem::copy_options::overwrite_existing);
    std::filesystem::copy_file(alice / "vault.bin", bob / "vault.bin", std::filesystem::copy_options::overwrite_existing);
    check(!vault.unlock("bob", password)); // New format binds the account name.

    auto altered = metadata;
    const auto parameter = altered.find("m=65536");
    check(parameter != std::string::npos);
    altered.replace(parameter, 7, "m=999999999");
    { std::ofstream out(alice / "vault.meta"); out << altered; }
    check(!vault.unlock("alice", password)); // Rejected before Argon2 execution.
    { std::ofstream out(alice / "vault.meta"); out << metadata; }

    // Replace both files with a valid vault having a different key, same account.
    spm::VaultManager replacement(temporary.path / "replacement");
    auto replacementPassword = secret("replacement master password");
    replacement.create("alice", replacementPassword);
    const auto replacementPath = temporary.path / "replacement/accounts/alice";
    std::filesystem::copy_file(replacementPath / "vault.meta", alice / "vault.meta", std::filesystem::copy_options::overwrite_existing);
    std::filesystem::copy_file(replacementPath / "vault.bin", alice / "vault.bin", std::filesystem::copy_options::overwrite_existing);
    check(vault.unlock("alice", replacementPassword).has_value());
    check(!vault.reauthenticate(*first, replacementPassword));
    // Construct a legacy empty vault fixture; the new reader must retain access.
    auto legacy = replacement.unlock("alice", replacementPassword);
    check(legacy.has_value());
    std::array<unsigned char, 4> emptyPayload{};
    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
    randombytes_buf(nonce.data(), nonce.size());
    std::string legacyBytes = "SPMVLT01";
    legacyBytes.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
    std::array<unsigned char, 4 + crypto_aead_xchacha20poly1305_ietf_ABYTES> cipher{};
    unsigned long long length = 0;
    constexpr std::string_view oldAd = "SPM-VAULT-1";
    check(crypto_aead_xchacha20poly1305_ietf_encrypt(cipher.data(), &length, emptyPayload.data(), emptyPayload.size(),
        reinterpret_cast<const unsigned char*>(oldAd.data()), oldAd.size(), nullptr, nonce.data(), legacy->key.data()) == 0);
    legacyBytes.append(reinterpret_cast<const char*>(cipher.data()), cipher.size());
    { std::ofstream out(replacementPath / "vault.bin", std::ios::binary); out << legacyBytes; }
    legacy = replacement.unlock("alice", replacementPassword);
    check(legacy.has_value());
    replacement.save(*legacy);
    check(contents(replacementPath / "vault.bin")[7] == '2');
#ifndef _WIN32
    const auto target = temporary.path / "sentinel";
    { std::ofstream out(target); out << "unchanged"; }
    std::filesystem::create_symlink(target, root / "audit.log");
    spm::writeAuditEvent(root, "vault_created");
    check(contents(target) == "unchanged");
#endif
}

void rateLimiting() {
#ifndef _WIN32
    TemporaryDirectory temporary;
    const auto root = temporary.path / "data";
    const std::array<std::uint64_t, 6> delays{2, 4, 8, 16, 30, 30};
    std::uint64_t now = 1000;
    for (const auto delay : delays) {
        {
            spm::AuthAttempt attempt(root, now);
            check(attempt.allowed());
            spm::AuthAttempt parallel(root, now);
            check(!parallel.allowed());
        } // Release OS lock; restart-equivalent reopening retains the counter.
        {
            spm::AuthAttempt early(root, now + delay - 1);
            check(!early.allowed());
        }
        now += delay;
    }
    {
        spm::AuthAttempt correct(root, now);
        check(correct.allowed());
        correct.succeeded();
    }
    {
        spm::AuthAttempt next(root, now);
        check(next.allowed()); // Success resets the counter.
    }
    check(contents(root / "auth.state") == "1 " + std::to_string(now + 2));
    { std::ofstream corrupt(root / "auth.state"); corrupt << "bad state"; }
    rejects<std::runtime_error>([&] { spm::AuthAttempt corrupt(root, now + 100); });
    const auto linkedRoot = temporary.path / "linked";
    std::filesystem::create_directory(linkedRoot);
    std::filesystem::create_symlink(root / "auth.state", linkedRoot / "auth.state");
    rejects<std::runtime_error>([&] { spm::AuthAttempt linked(linkedRoot, now); });
#endif
}

void logging() {
    TemporaryDirectory temporary;
    spm::writeAuditEvent(temporary.path, "vault_created");
    spm::writeAuditEvent(temporary.path, "credential_added");
    spm::writeAuditEvent(temporary.path, "password_copy_succeeded");
    spm::writeAuditEvent(temporary.path, "not-an-allowed-event");
    spm::writeAuditEvent(temporary.path, "private-secret\"}\n{\"injected\":true}");
    spm::writeAuditEvent(temporary.path, "authentication_throttled");
    spm::writeAuditEvent(temporary.path, "reauthentication_failed");
    const auto audit = contents(temporary.path / "audit.log");
    check(audit.find("\"timestamp_unix\":") != std::string::npos);
    check(audit.find("\"event\":\"vault_created\"") != std::string::npos);
    check(audit.find("\"event\":\"password_copy_succeeded\"") != std::string::npos);
    check(audit.find("credential password 123") == std::string::npos);
    check(audit.find("correct master password") == std::string::npos);
    check(audit.find("private-secret") == std::string::npos);
    check(audit.find("injected") == std::string::npos);
    check(audit.find("authentication_throttled") != std::string::npos);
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
        else if (suite == "logging") logging();
        else if (suite == "security_regression") securityRegression();
        else if (suite == "rate_limiting") rateLimiting();
        else throw std::invalid_argument("Unknown suite");
        std::cout << checks << " checks passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
