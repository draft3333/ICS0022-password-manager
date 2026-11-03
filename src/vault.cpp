#include "vault.hpp"

#include <array>
#include <fstream>
#include <sodium.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace spm {
namespace {
constexpr std::string_view METADATA_MAGIC = "SPM-META-1";
constexpr std::array<unsigned char, 8> VAULT_MAGIC{'S', 'P', 'M', 'V', 'L', 'T', '0', '1'};
constexpr std::string_view VAULT_AD = "SPM-VAULT-1";
constexpr std::size_t MAX_METADATA_BYTES = 4096;
constexpr std::size_t MAX_VAULT_BYTES = 1024 * 1024;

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
}

void writeNewFile(const std::filesystem::path& path, std::string_view bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::out | std::ios::trunc);
    if (!output) throw std::runtime_error("Unable to create vault");
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.flush();
    if (!output) throw std::runtime_error("Unable to create vault");
#ifndef _WIN32
    std::error_code error;
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                 std::filesystem::perm_options::replace, error);
    if (error) throw std::runtime_error("Unable to protect vault");
#endif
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

std::string encryptEmptyVault(const SecureBuffer& key) {
    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
    randombytes_buf(nonce.data(), nonce.size());
    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_ABYTES> ciphertext{};
    unsigned long long length = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(ciphertext.data(), &length, nullptr, 0,
            reinterpret_cast<const unsigned char*>(VAULT_AD.data()), VAULT_AD.size(), nullptr,
            nonce.data(), key.data()) != 0 || length != ciphertext.size()) {
        throw std::runtime_error("Unable to create vault");
    }
    std::string bytes;
    bytes.reserve(VAULT_MAGIC.size() + nonce.size() + ciphertext.size());
    bytes.append(reinterpret_cast<const char*>(VAULT_MAGIC.data()), VAULT_MAGIC.size());
    bytes.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
    bytes.append(reinterpret_cast<const char*>(ciphertext.data()), ciphertext.size());
    sodium_memzero(ciphertext.data(), ciphertext.size());
    return bytes;
}

bool decryptAndVerifyEmptyVault(std::string_view bytes, const SecureBuffer& key) {
    constexpr std::size_t expectedSize = VAULT_MAGIC.size() + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (bytes.size() != expectedSize || sodium_memcmp(bytes.data(), VAULT_MAGIC.data(), VAULT_MAGIC.size()) != 0) return false;
    const auto* nonce = reinterpret_cast<const unsigned char*>(bytes.data() + VAULT_MAGIC.size());
    const auto* ciphertext = nonce + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    std::array<unsigned char, 1> plaintext{};
    unsigned long long length = 0;
    return crypto_aead_xchacha20poly1305_ietf_decrypt(plaintext.data(), &length, nullptr, ciphertext,
        crypto_aead_xchacha20poly1305_ietf_ABYTES,
        reinterpret_cast<const unsigned char*>(VAULT_AD.data()), VAULT_AD.size(), nonce, key.data()) == 0 && length == 0;
}
} // namespace

VaultManager::VaultManager(std::filesystem::path dataDirectory) : dataDirectory_(std::move(dataDirectory)) {}

std::filesystem::path VaultManager::metadataPath() const { return dataDirectory_ / "vault.meta"; }
std::filesystem::path VaultManager::vaultPath() const { return dataDirectory_ / "vault.bin"; }
bool VaultManager::exists() const { return std::filesystem::exists(metadataPath()) || std::filesystem::exists(vaultPath()); }

void VaultManager::create(const SecureBuffer& masterPassword) {
    if (exists()) throw std::runtime_error("A vault already exists");
    if (!std::filesystem::create_directories(dataDirectory_) && !std::filesystem::is_directory(dataDirectory_)) {
        throw std::runtime_error("Unable to create data directory");
    }
    std::array<unsigned char, crypto_pwhash_SALTBYTES> salt{};
    randombytes_buf(salt.data(), salt.size());
    std::array<char, crypto_pwhash_STRBYTES> verifier{};
    if (crypto_pwhash_str_alg(verifier.data(), reinterpret_cast<const char*>(masterPassword.data()),
            static_cast<unsigned long long>(masterPassword.size()), crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("Unable to create vault");
    }
    auto key = deriveKey(masterPassword, salt);
    auto vault = encryptEmptyVault(key);
    const std::string metadata = std::string(METADATA_MAGIC) + "\n" + hexEncode(salt.data(), salt.size()) + "\n" + verifier.data() + "\n";
    try {
        writeNewFile(vaultPath(), vault);
        writeNewFile(metadataPath(), metadata);
    } catch (...) {
        sodium_memzero(vault.data(), vault.size());
        sodium_memzero(verifier.data(), verifier.size());
        throw;
    }
    sodium_memzero(vault.data(), vault.size());
    sodium_memzero(verifier.data(), verifier.size());
}

std::optional<SecureBuffer> VaultManager::unlock(const SecureBuffer& masterPassword) const {
    try {
        auto metadata = readBoundedFile(metadataPath(), MAX_METADATA_BYTES);
        const auto first = metadata.find('\n');
        const auto second = first == std::string::npos ? std::string::npos : metadata.find('\n', first + 1);
        const auto third = second == std::string::npos ? std::string::npos : metadata.find('\n', second + 1);
        if (first == std::string::npos || second == std::string::npos || third == std::string::npos || third + 1 != metadata.size() ||
            metadata.substr(0, first) != METADATA_MAGIC) throw std::runtime_error("Vault unavailable");
        std::array<unsigned char, crypto_pwhash_SALTBYTES> salt{};
        const auto saltText = std::string_view(metadata).substr(first + 1, second - first - 1);
        std::string verifier(std::string_view(metadata).substr(second + 1, third - second - 1));
        if (!hexDecode(saltText, salt.data(), salt.size()) || verifier.empty() || verifier.size() >= crypto_pwhash_STRBYTES ||
            crypto_pwhash_str_verify(verifier.c_str(), reinterpret_cast<const char*>(masterPassword.data()),
                                     static_cast<unsigned long long>(masterPassword.size())) != 0) {
            sodium_memzero(verifier.data(), verifier.size());
            throw std::runtime_error("Vault unavailable");
        }
        sodium_memzero(verifier.data(), verifier.size());
        auto key = deriveKey(masterPassword, salt);
        auto vault = readBoundedFile(vaultPath(), MAX_VAULT_BYTES);
        const bool valid = decryptAndVerifyEmptyVault(vault, key);
        sodium_memzero(vault.data(), vault.size());
        sodium_memzero(metadata.data(), metadata.size());
        if (!valid) return std::nullopt;
        return key;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

} // namespace spm
