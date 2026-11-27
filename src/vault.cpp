#include "vault.hpp"

#include "util.hpp"
#include "storage_guard.hpp"

#include <array>
#include <cstdint>
#include <fstream>
#include <sodium.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#endif

namespace spm {
namespace {
constexpr std::string_view METADATA_MAGIC = "SPM-META-1";
constexpr std::array<unsigned char, 8> VAULT_MAGIC{'S', 'P', 'M', 'V', 'L', 'T', '0', '1'};
constexpr std::string_view VAULT_AD = "SPM-VAULT-1";
constexpr std::size_t MAX_METADATA_BYTES = 4096;
constexpr std::size_t MAX_VAULT_BYTES = 1024 * 1024;
constexpr std::size_t MAX_CREDENTIALS = 1000;

std::string hexEncode(const unsigned char* bytes, std::size_t length) {
    std::string encoded(length * 2 + 1, '\0');
    sodium_bin2hex(encoded.data(), encoded.size(), bytes, length);
    encoded.resize(length * 2);
    return encoded;
}

bool hexDecode(std::string_view encoded, unsigned char* bytes, std::size_t length) {
    std::size_t written = 0;
    return encoded.size() == length * 2 &&
           sodium_hex2bin(bytes, length, encoded.data(), encoded.size(), nullptr, &written, nullptr) == 0 &&
           written == length;
}

std::string readBoundedFile(const std::filesystem::path& path, std::size_t maximum) {
    rejectLinks(path);
#ifndef _WIN32
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) throw std::runtime_error("Vault unavailable");
    struct stat info{};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0 ||
        static_cast<unsigned long long>(info.st_size) > maximum || info.st_nlink != 1) {
        ::close(fd);
        throw std::runtime_error("Vault unavailable");
    }
    std::string bytes;
    try { bytes.resize(static_cast<std::size_t>(info.st_size)); }
    catch (...) { ::close(fd); throw; }
    std::size_t position = 0;
    while (position < bytes.size()) {
        const auto count = ::read(fd, bytes.data() + position, bytes.size() - position);
        if (count <= 0) { ::close(fd); throw std::runtime_error("Vault unavailable"); }
        position += static_cast<std::size_t>(count);
    }
    ::close(fd);
    return bytes;
#else
    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    if (error || size == 0 || size > maximum) throw std::runtime_error("Vault unavailable");
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Vault unavailable");
    std::string bytes(static_cast<std::size_t>(size), '\0');
    input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (!input || input.gcount() != static_cast<std::streamsize>(bytes.size())) {
        sodium_memzero(bytes.data(), bytes.size());
        throw std::runtime_error("Vault unavailable");
    }
    return bytes;
#endif
}

[[maybe_unused]] void protectFileBestEffort(const std::filesystem::path& path) {
#ifndef _WIN32
    std::error_code error;
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                 std::filesystem::perm_options::replace, error);
    if (error) throw std::runtime_error("Unable to protect vault");
#else
    (void)path;
#endif
}

void protectDirectory(const std::filesystem::path& path) {
#ifndef _WIN32
    std::error_code error;
    std::filesystem::permissions(path, std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::replace, error);
    if (error) throw std::runtime_error("Unable to protect vault");
#else
    (void)path;
#endif
}

void writeNewFile(const std::filesystem::path& path, std::string_view bytes) {
    rejectLinks(path);
#ifndef _WIN32
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) throw std::runtime_error("Unable to create vault");
    std::size_t position = 0;
    while (position < bytes.size()) {
        const auto count = ::write(fd, bytes.data() + position, bytes.size() - position);
        if (count <= 0) { ::close(fd); throw std::runtime_error("Unable to write vault"); }
        position += static_cast<std::size_t>(count);
    }
    const bool flushed = ::fsync(fd) == 0;
    const int closed = ::close(fd);
    if (!flushed || closed != 0) throw std::runtime_error("Unable to write vault");
#else
    std::ofstream output(path, std::ios::binary | std::ios::out | std::ios::trunc);
    if (!output) throw std::runtime_error("Unable to create vault");
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.flush();
    if (!output) throw std::runtime_error("Unable to create vault");
    protectFileBestEffort(path);
#endif
}

void replaceFile(const std::filesystem::path& path, std::string_view bytes) {
    std::array<unsigned char, 8> suffix{};
    randombytes_buf(suffix.data(), suffix.size());
    auto temporary = path;
    temporary += ".tmp-" + hexEncode(suffix.data(), suffix.size());
    try {
        writeNewFile(temporary, bytes);
#ifdef _WIN32
        if (!MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw std::runtime_error("Unable to save vault");
        }
#else
        std::error_code error;
        std::filesystem::rename(temporary, path, error);
        if (error) throw std::runtime_error("Unable to save vault");
        // The replacement has committed; a directory-sync failure must not be
        // reported as an uncommitted save (which would roll back only memory).
        const int directory = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directory >= 0) { (void)::fsync(directory); ::close(directory); }
#endif
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        throw;
    }
}

SecureBuffer deriveKey(const SecureBuffer& password,
                       const std::array<unsigned char, crypto_pwhash_SALTBYTES>& salt) {
    SecureBuffer key(crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
    if (crypto_pwhash(key.data(), key.capacity(), reinterpret_cast<const char*>(password.data()),
                      static_cast<unsigned long long>(password.size()), salt.data(),
                      crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("Unable to unlock vault");
    }
    key.setSize(key.capacity());
    return key;
}

void appendU32(SecureBuffer& bytes, std::uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        bytes.pushBack(static_cast<unsigned char>((value >> shift) & 0xffU));
    }
}

std::uint32_t readU32(const SecureBuffer& bytes, std::size_t& position) {
    if (position > bytes.size() || bytes.size() - position < 4) throw std::runtime_error("Invalid vault data");
    std::uint32_t value = 0;
    for (unsigned shift = 0; shift < 32; shift += 8) {
        value |= static_cast<std::uint32_t>(bytes.data()[position++]) << shift;
    }
    return value;
}

void appendBytes(SecureBuffer& output, std::string_view text) {
    for (const auto character : text) output.pushBack(static_cast<unsigned char>(character));
}

void appendBytes(SecureBuffer& output, const SecureBuffer& text) {
    for (std::size_t index = 0; index < text.size(); ++index) output.pushBack(text.data()[index]);
}

std::string readText(const SecureBuffer& input, std::size_t& position, std::size_t maximum) {
    const auto length = readU32(input, position);
    if (length > maximum || position > input.size() || input.size() - position < length) {
        throw std::runtime_error("Invalid vault data");
    }
    std::string value(reinterpret_cast<const char*>(input.data() + position), length);
    position += length;
    if (!validTextField(value, 1, maximum)) throw std::runtime_error("Invalid vault data");
    return value;
}

SecureBuffer readSecret(const SecureBuffer& input, std::size_t& position) {
    const auto length = readU32(input, position);
    if (length == 0 || length > MAX_CREDENTIAL_PASSWORD || position > input.size() || input.size() - position < length) {
        throw std::runtime_error("Invalid vault data");
    }
    SecureBuffer value(length);
    for (std::size_t index = 0; index < length; ++index) value.pushBack(input.data()[position++]);
    if (!validCredentialPassword(value)) throw std::runtime_error("Invalid vault data");
    return value;
}

SecureBuffer serialize(const VaultSession& session) {
    if (session.credentials.size() > MAX_CREDENTIALS) throw std::runtime_error("Too many credentials");
    std::size_t total = 4;
    for (std::size_t index = 0; index < session.credentials.size(); ++index) {
        const auto& credential = session.credentials[index];
        if (!validTextField(credential.service, 1, MAX_SERVICE) || !validTextField(credential.login, 1, MAX_LOGIN) ||
            !validCredentialPassword(credential.password)) {
            throw std::runtime_error("Invalid credential");
        }
        for (std::size_t previous = 0; previous < index; ++previous) {
            const auto& other = session.credentials[previous];
            if (credential.service == other.service && credential.login == other.login) {
                throw std::runtime_error("Duplicate credential");
            }
        }
        const auto fieldSize = 12 + credential.service.size() + credential.login.size() + credential.password.size();
        if (fieldSize > MAX_VAULT_BYTES - total) throw std::runtime_error("Vault is too large");
        total += fieldSize;
    }
    SecureBuffer plaintext(total);
    appendU32(plaintext, static_cast<std::uint32_t>(session.credentials.size()));
    for (const auto& credential : session.credentials) {
        appendU32(plaintext, static_cast<std::uint32_t>(credential.service.size()));
        appendBytes(plaintext, credential.service);
        appendU32(plaintext, static_cast<std::uint32_t>(credential.login.size()));
        appendBytes(plaintext, credential.login);
        appendU32(plaintext, static_cast<std::uint32_t>(credential.password.size()));
        appendBytes(plaintext, credential.password);
    }
    return plaintext;
}

std::vector<Credential> parseCredentials(const SecureBuffer& plaintext) {
    std::size_t position = 0;
    const auto count = readU32(plaintext, position);
    if (count > MAX_CREDENTIALS) throw std::runtime_error("Invalid vault data");
    std::vector<Credential> credentials;
    credentials.reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
        Credential credential;
        credential.service = readText(plaintext, position, MAX_SERVICE);
        credential.login = readText(plaintext, position, MAX_LOGIN);
        credential.password = readSecret(plaintext, position);
        credentials.push_back(std::move(credential));
    }
    if (position != plaintext.size()) throw std::runtime_error("Invalid vault data");
    return credentials;
}

std::string encryptPayload(const SecureBuffer& plaintext, const SecureBuffer& key, std::string_view account) {
    const std::string associated = std::string(VAULT_AD) + ":account:" + std::string(account);
    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
    randombytes_buf(nonce.data(), nonce.size());
    std::string ciphertext(plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES, '\0');
    unsigned long long length = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(reinterpret_cast<unsigned char*>(ciphertext.data()), &length,
            plaintext.data(), static_cast<unsigned long long>(plaintext.size()),
            reinterpret_cast<const unsigned char*>(associated.data()), associated.size(), nullptr, nonce.data(), key.data()) != 0 ||
        length != ciphertext.size()) {
        sodium_memzero(ciphertext.data(), ciphertext.size());
        throw std::runtime_error("Unable to encrypt vault");
    }
    std::string bytes;
    bytes.reserve(VAULT_MAGIC.size() + nonce.size() + ciphertext.size());
    bytes.append(reinterpret_cast<const char*>(VAULT_MAGIC.data()), VAULT_MAGIC.size());
    bytes[7] = '2';
    bytes.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
    bytes.append(ciphertext);
    sodium_memzero(ciphertext.data(), ciphertext.size());
    return bytes;
}

SecureBuffer decryptPayload(std::string_view bytes, const SecureBuffer& key, std::string_view account) {
    const auto minimumSize = VAULT_MAGIC.size() + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (bytes.size() < minimumSize || sodium_memcmp(bytes.data(), VAULT_MAGIC.data(), VAULT_MAGIC.size() - 1) != 0 ||
        (bytes[7] != '1' && bytes[7] != '2')) {
        throw std::runtime_error("Invalid vault data");
    }
    const auto* nonce = reinterpret_cast<const unsigned char*>(bytes.data() + VAULT_MAGIC.size());
    const auto* ciphertext = nonce + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    const auto ciphertextLength = bytes.size() - VAULT_MAGIC.size() - crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    SecureBuffer plaintext(ciphertextLength - crypto_aead_xchacha20poly1305_ietf_ABYTES);
    const std::string associated = bytes[7] == '2' ? std::string(VAULT_AD) + ":account:" + std::string(account) : std::string(VAULT_AD);
    unsigned long long length = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(plaintext.data(), &length, nullptr, ciphertext,
            static_cast<unsigned long long>(ciphertextLength),
            reinterpret_cast<const unsigned char*>(associated.data()), associated.size(), nonce, key.data()) != 0 ||
        length > plaintext.capacity()) {
        throw std::runtime_error("Invalid vault data");
    }
    plaintext.setSize(static_cast<std::size_t>(length));
    return plaintext;
}
} // namespace

VaultManager::VaultManager(std::filesystem::path dataDirectory) : dataDirectory_(std::move(dataDirectory)) {}

std::filesystem::path VaultManager::accountDirectory(std::string_view account) const {
    if (!validAccountName(account)) throw std::invalid_argument("Invalid account");
    auto path = dataDirectory_ / "accounts" / std::string(account);
    rejectLinks(path);
    return path;
}

std::filesystem::path VaultManager::metadataPath(std::string_view account) const {
    return accountDirectory(account) / "vault.meta";
}

std::filesystem::path VaultManager::vaultPath(std::string_view account) const {
    return accountDirectory(account) / "vault.bin";
}

bool VaultManager::exists(std::string_view account) const {
    try {
        return std::filesystem::exists(metadataPath(account)) || std::filesystem::exists(vaultPath(account));
    } catch (const std::exception&) {
        return false;
    }
}

bool VaultManager::isAvailable(std::string_view account) const {
    try {
        std::error_code error;
        const bool metadataAvailable = std::filesystem::is_regular_file(metadataPath(account), error) && !error;
        error.clear();
        const bool vaultAvailable = std::filesystem::is_regular_file(vaultPath(account), error) && !error;
        return metadataAvailable && vaultAvailable;
    } catch (const std::exception&) {
        return false;
    }
}

void VaultManager::create(std::string_view account, const SecureBuffer& masterPassword) {
    if (exists(account)) throw std::runtime_error("A vault already exists");
    const auto directory = accountDirectory(account);
    if (!std::filesystem::create_directories(directory) && !std::filesystem::is_directory(directory)) {
        throw std::runtime_error("Unable to create data directory");
    }
    protectDirectory(dataDirectory_ / "accounts");
    protectDirectory(directory);
    StorageLock lock(directory);
    if (exists(account)) throw std::runtime_error("A vault already exists");
    if (!validMasterPassword(masterPassword)) throw std::runtime_error("Invalid master password");
    const std::string_view passwordText(reinterpret_cast<const char*>(masterPassword.data()), masterPassword.size());
    if (passwordText.find_first_not_of(passwordText.front()) == std::string_view::npos ||
        passwordText == "123456789012" || passwordText == "1234567890123456" ||
        passwordText == "password1234" || passwordText == "qwertyuiop12") {
        throw std::runtime_error("Choose a stronger master password");
    }
    std::array<unsigned char, crypto_pwhash_SALTBYTES> salt{};
    randombytes_buf(salt.data(), salt.size());
    std::array<char, crypto_pwhash_STRBYTES> verifier{};
    if (crypto_pwhash_str_alg(verifier.data(), reinterpret_cast<const char*>(masterPassword.data()),
            static_cast<unsigned long long>(masterPassword.size()), crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("Unable to create vault");
    }
    VaultSession session;
    session.key = deriveKey(masterPassword, salt);
    auto plaintext = serialize(session);
    auto vault = encryptPayload(plaintext, session.key, account);
    const std::string metadata = std::string(METADATA_MAGIC) + "\n" + hexEncode(salt.data(), salt.size()) + "\n" + verifier.data() + "\n";
    try {
        writeNewFile(vaultPath(account), vault);
        writeNewFile(metadataPath(account), metadata);
    } catch (...) {
        sodium_memzero(vault.data(), vault.size());
        sodium_memzero(verifier.data(), verifier.size());
        throw;
    }
    sodium_memzero(vault.data(), vault.size());
    sodium_memzero(verifier.data(), verifier.size());
}

std::optional<VaultSession> VaultManager::unlock(std::string_view account, const SecureBuffer& masterPassword) const {
    try {
        auto metadata = readBoundedFile(metadataPath(account), MAX_METADATA_BYTES);
        const auto first = metadata.find('\n');
        const auto second = first == std::string::npos ? std::string::npos : metadata.find('\n', first + 1);
        const auto third = second == std::string::npos ? std::string::npos : metadata.find('\n', second + 1);
        if (first == std::string::npos || second == std::string::npos || third == std::string::npos || third + 1 != metadata.size() ||
            metadata.substr(0, first) != METADATA_MAGIC) throw std::runtime_error("Vault unavailable");
        std::array<unsigned char, crypto_pwhash_SALTBYTES> salt{};
        const auto saltText = std::string_view(metadata).substr(first + 1, second - first - 1);
        std::string verifier(std::string_view(metadata).substr(second + 1, third - second - 1));
        // Reject unsupported costs before libsodium allocates Argon2 memory.
        const std::string supported = "$argon2id$v=19$m=" +
            std::to_string(crypto_pwhash_MEMLIMIT_INTERACTIVE / 1024) + ",t=" +
            std::to_string(crypto_pwhash_OPSLIMIT_INTERACTIVE) + ",p=1$";
        if (!verifier.starts_with(supported)) return std::nullopt;
        if (!hexDecode(saltText, salt.data(), salt.size()) || verifier.empty() || verifier.size() >= crypto_pwhash_STRBYTES ||
            crypto_pwhash_str_verify(verifier.c_str(), reinterpret_cast<const char*>(masterPassword.data()),
                                     static_cast<unsigned long long>(masterPassword.size())) != 0) {
            sodium_memzero(verifier.data(), verifier.size());
            throw std::runtime_error("Vault unavailable");
        }
        sodium_memzero(verifier.data(), verifier.size());
        VaultSession session;
        session.account = std::string(account);
        session.key = deriveKey(masterPassword, salt);
        auto vault = readBoundedFile(vaultPath(account), MAX_VAULT_BYTES);
        auto plaintext = decryptPayload(vault, session.key, account);
        session.credentials = parseCredentials(plaintext);
        session.snapshot = vault;
        session.metadataSnapshot = metadata;
        sodium_memzero(vault.data(), vault.size());
        sodium_memzero(metadata.data(), metadata.size());
        return session;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

bool VaultManager::reauthenticate(const VaultSession& session, const SecureBuffer& password) const {
    auto verified = unlock(session.account, password);
    return verified && session.key.size() == crypto_aead_xchacha20poly1305_ietf_KEYBYTES &&
        verified->key.size() == session.key.size() &&
        sodium_memcmp(verified->key.data(), session.key.data(), session.key.size()) == 0 &&
        verified->snapshot == session.snapshot && verified->metadataSnapshot == session.metadataSnapshot;
}

void VaultManager::save(VaultSession& session) const {
    StorageLock lock(accountDirectory(session.account));
    if (session.key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES || !validAccountName(session.account)) {
        throw std::runtime_error("Invalid session");
    }
    auto plaintext = serialize(session);
    if (readBoundedFile(vaultPath(session.account), MAX_VAULT_BYTES) != session.snapshot ||
        readBoundedFile(metadataPath(session.account), MAX_METADATA_BYTES) != session.metadataSnapshot) {
        throw std::runtime_error("Vault changed");
    }
    auto vault = encryptPayload(plaintext, session.key, session.account);
    try {
        replaceFile(vaultPath(session.account), vault);
        session.snapshot.swap(vault); // No allocation can fail after commit.
    } catch (...) {
        sodium_memzero(vault.data(), vault.size());
        throw;
    }
    sodium_memzero(vault.data(), vault.size());
}

} // namespace spm
