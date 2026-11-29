#include "util.hpp"
#include "storage_guard.hpp"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>

#ifdef _WIN32
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace spm {
std::string canonicalizeAccountName(std::string value) {
    for (char& c : value) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc >= 'A' && uc <= 'Z') {
            c = static_cast<char>(uc - 'A' + 'a');
        }
    }
    return value;
}

bool validAccountName(std::string_view value) {
    if (value.size() < 3 || value.size() > 32) {
        return false;
    }
    if (value.front() == '.' || value.back() == '.' || value.find("..") != std::string_view::npos) return false;
    const auto stem = value.substr(0, value.find('.'));
    if (stem == "con" || stem == "prn" || stem == "aux" || stem == "nul" ||
        (stem.size() == 4 && (stem.substr(0, 3) == "com" || stem.substr(0, 3) == "lpt") &&
         stem[3] >= '0' && stem[3] <= '9')) return false;
    return std::all_of(value.begin(), value.end(), [](char c) {
        const unsigned char uc = static_cast<unsigned char>(c);
        return (uc >= 'a' && uc <= 'z') ||
               (uc >= '0' && uc <= '9') || c == '_' || c == '-' || c == '.';
    });
}

bool validStorageDirectoryName(std::string_view value) {
    if (value.empty() || value.size() > 64 || value == "." || value == "..") return false;
    return std::all_of(value.begin(), value.end(), [](char c) {
        const unsigned char uc = static_cast<unsigned char>(c);
        return (uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
               (uc >= '0' && uc <= '9') || c == '_' || c == '-' || c == '.' || c == ' ';
    });
}

bool validTextField(std::string_view value, std::size_t minLen, std::size_t maxLen) {
    if (value.size() < minLen || value.size() > maxLen) {
        return false;
    }
    // Validate UTF-8 and reject terminal control characters, bidi controls and newlines.
    for (std::size_t i = 0; i < value.size();) {
        const auto first = static_cast<unsigned char>(value[i++]);
        std::uint32_t cp = first;
        unsigned extra = 0;
        if (first >= 0xc2 && first <= 0xdf) { cp = first & 0x1fU; extra = 1; }
        else if (first >= 0xe0 && first <= 0xef) { cp = first & 0x0fU; extra = 2; }
        else if (first >= 0xf0 && first <= 0xf4) { cp = first & 0x07U; extra = 3; }
        else if (first >= 0x80) return false;
        for (unsigned j = 0; j < extra; ++j) {
            if (i >= value.size()) return false;
            const auto next = static_cast<unsigned char>(value[i++]);
            if ((next & 0xc0U) != 0x80U) return false;
            cp = (cp << 6U) | (next & 0x3fU);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ||
            cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || cp == 0x061c || cp == 0x200e || cp == 0x200f ||
            (cp >= 0x2028 && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return false;
    }
    return true;
}

bool validMasterPassword(const SecureBuffer& value) {
    if (value.empty()) return false;
    return validTextField({reinterpret_cast<const char*>(value.data()), value.size()},
                          MIN_MASTER_PASSWORD, MAX_MASTER_PASSWORD);
}

bool validCredentialPassword(const SecureBuffer& value) {
    if (value.empty()) return false;
    return validTextField({reinterpret_cast<const char*>(value.data()), value.size()}, 1, MAX_CREDENTIAL_PASSWORD);
}

std::string readLine(std::istream& input, std::ostream& output, const std::string& prompt, std::size_t maxLen) {
    output << prompt << std::flush;
    std::string value;
    value.reserve(std::min<std::size_t>(maxLen, 256));
    bool overflow = false;
    char ch = 0;

    while (input.get(ch)) {
        if (ch == '\n') {
            break;
        }
        if (ch == '\r') {
            // Accept CR only as part of a Windows CRLF line ending.
            if (input.peek() == '\n') continue;
        }
        if (value.size() < maxLen) {
            value.push_back(ch);
        } else {
            overflow = true;
        }
    }

    if (!input && !input.eof()) {
        throw InputClosed();
    }
    if (input.eof() && value.empty() && !overflow) {
        throw InputClosed();
    }
    if (overflow) {
        throw std::runtime_error("Input too long");
    }
    if (!validTextField(value, 0, maxLen)) throw std::runtime_error("Invalid input");
    return value;
}

SecureBuffer readSecret(const std::string& prompt, std::size_t maxLen) {
    SecureBuffer result(maxLen); // Allocate before disabling terminal echo.
    std::cout << prompt << std::flush;
#ifdef _WIN32
    const HANDLE inputHandle = GetStdHandle(STD_INPUT_HANDLE);
    DWORD originalMode = 0;
    if (inputHandle == INVALID_HANDLE_VALUE || !GetConsoleMode(inputHandle, &originalMode)) {
        throw std::runtime_error("Secure input requires an interactive terminal");
    }
    if (!SetConsoleMode(inputHandle, originalMode & ~ENABLE_ECHO_INPUT)) {
        throw std::runtime_error("Unable to configure secure input");
    }
#else
    termios originalMode{};
    if (tcgetattr(STDIN_FILENO, &originalMode) != 0) {
        throw std::runtime_error("Secure input requires an interactive terminal");
    }
    termios hiddenMode = originalMode;
    hiddenMode.c_lflag &= static_cast<tcflag_t>(~ECHO);
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &hiddenMode) != 0) {
        throw std::runtime_error("Unable to configure secure input");
    }
#endif

    bool overflow = false;
    try {
        char character = 0;
        while (std::cin.get(character)) {
            if (character == '\n') break;
            if (character == '\r') continue;
            if (result.size() < maxLen) result.pushBack(static_cast<unsigned char>(character));
            else overflow = true;
        }
        sodium_memzero(&character, sizeof(character));
    } catch (...) {
#ifdef _WIN32
        (void)SetConsoleMode(inputHandle, originalMode);
#else
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &originalMode);
#endif
        throw;
    }
#ifdef _WIN32
    (void)SetConsoleMode(inputHandle, originalMode);
#else
    (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &originalMode);
#endif
    std::cout << '\n';
    if (!std::cin && !std::cin.eof()) throw InputClosed();
    if (std::cin.eof() && result.empty() && !overflow) throw InputClosed();
    if (overflow || !validTextField({reinterpret_cast<const char*>(result.data()), result.size()}, 0, maxLen)) {
        result.clear();
        throw std::runtime_error("Invalid secret input");
    }
    return result;
}

bool copySecretToClipboard(const SecureBuffer& secret) noexcept {
    if (secret.empty()) return false;
#ifdef _WIN32
    try {
        const auto inputLength = static_cast<int>(secret.size());
        const int wideLength = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            reinterpret_cast<const char*>(secret.data()), inputLength, nullptr, 0);
        if (wideLength <= 0) return false;
        const auto bytes = (static_cast<std::size_t>(wideLength) + 1U) * sizeof(wchar_t);
        HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (memory == nullptr) return false;
        auto* text = static_cast<wchar_t*>(GlobalLock(memory));
        if (text == nullptr) {
            GlobalFree(memory);
            return false;
        }
        const int converted = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            reinterpret_cast<const char*>(secret.data()), inputLength, text, wideLength);
        if (converted != wideLength) {
            sodium_memzero(text, bytes);
            GlobalUnlock(memory);
            GlobalFree(memory);
            return false;
        }
        text[wideLength] = L'\0';
        GlobalUnlock(memory);
        if (!OpenClipboard(nullptr)) {
            text = static_cast<wchar_t*>(GlobalLock(memory));
            if (text != nullptr) {
                sodium_memzero(text, bytes);
                GlobalUnlock(memory);
            }
            GlobalFree(memory);
            return false;
        }
        const bool copied = EmptyClipboard() != 0 && SetClipboardData(CF_UNICODETEXT, memory) != nullptr;
        CloseClipboard();
        if (!copied) {
            text = static_cast<wchar_t*>(GlobalLock(memory));
            if (text != nullptr) {
                sodium_memzero(text, bytes);
                GlobalUnlock(memory);
            }
            GlobalFree(memory);
        }
        return copied;
    } catch (...) {
        return false;
    }
#elif defined(__linux__)
    // These commands are fixed constants; no user input is used to construct a
    // command. If no platform clipboard bridge exists, fail instead of printing
    // a password in the terminal.
    const auto copyToCommand = [&secret](const char* command) noexcept {
        FILE* pipe = popen(command, "w");
        if (pipe == nullptr) return false;
        const auto written = std::fwrite(secret.data(), 1, secret.size(), pipe);
        const int status = pclose(pipe);
        return written == secret.size() && status == 0;
    };
    std::error_code error;
    constexpr const char* wslClip = "/mnt/c/Windows/System32/clip.exe";
    if (std::filesystem::is_regular_file(wslClip, error) && !error) return copyToCommand("/mnt/c/Windows/System32/clip.exe >/dev/null 2>/dev/null");
    error.clear();
    if (std::filesystem::is_regular_file("/usr/bin/wl-copy", error) && !error) return copyToCommand("/usr/bin/wl-copy >/dev/null 2>/dev/null");
    error.clear();
    if (std::filesystem::is_regular_file("/usr/bin/xclip", error) && !error) {
        return copyToCommand("/usr/bin/xclip -selection clipboard -in >/dev/null 2>/dev/null");
    }
    return false;
#else
    return false;
#endif
}

std::optional<std::uint64_t> parseUint64(std::string_view text) {
    if (text.empty()) return std::nullopt;
    std::uint64_t value = 0;
    const auto* begin = text.data();
    const auto* end = text.data() + text.size();
    const auto [ptr, ec] = std::from_chars(begin, end, value);
    if (ec != std::errc{} || ptr != end) {
        return std::nullopt;
    }
    return value;
}

Options parseOptions(std::span<const std::string_view> arguments) {
    if (arguments.empty()) return {};
    if (arguments.size() == 1 && arguments[0] == "--help") return {true, "data"};
    if (arguments.size() == 2 && arguments[0] == "--data-dir" &&
        validStorageDirectoryName(arguments[1]) && !arguments[1].starts_with("--")) {
        return {false, arguments[1]};
    }
    throw std::invalid_argument("Invalid command-line arguments");
}

void writeAuditEvent(const std::filesystem::path& dataDirectory, std::string_view event) noexcept {
    // Event strings are application constants, not user input. Keep the whitelist
    // here so log records remain valid JSON even if this function is misused later.
    if (event != "vault_created" && event != "vault_create_failed" &&
        event != "vault_unlock_succeeded" && event != "vault_unlock_failed" &&
        event != "credential_added" && event != "credential_edited" &&
        event != "credential_deleted" && event != "password_copy_succeeded" &&
        event != "password_copy_failed" && event != "vault_save_failed" &&
        event != "vault_storage_unavailable" &&
        event != "authentication_throttled" && event != "reauthentication_succeeded" && event != "reauthentication_failed" &&
        event != "vault_locked" && event != "application_exit") {
        return;
    }
    try {
        std::error_code error;
        rejectLinks(dataDirectory / "audit.log");
        std::filesystem::create_directories(dataDirectory, error);
        if (error) return;
        const auto now = std::chrono::system_clock::now().time_since_epoch();
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now).count();
        const std::string record = "{\"timestamp_unix\":" + std::to_string(seconds) + ",\"event\":\"" + std::string(event) + "\"}\n";
#ifndef _WIN32
        const int fd = ::open((dataDirectory / "audit.log").c_str(), O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) throw std::runtime_error("Audit unavailable");
        struct stat info{};
        if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 || info.st_uid != ::geteuid()) {
            ::close(fd);
            throw std::runtime_error("Audit unavailable");
        }
        const auto written = ::write(fd, record.data(), record.size());
        const int closed = ::close(fd);
        if (written != static_cast<ssize_t>(record.size()) || closed != 0) throw std::runtime_error("Audit unavailable");
#else
        std::ofstream output(dataDirectory / "audit.log", std::ios::binary | std::ios::app);
        output << record;
        output.flush();
        if (!output) throw std::runtime_error("Audit unavailable");
#endif
    } catch (...) {
        try { std::cerr << "Audit logging unavailable.\n"; } catch (...) {}
    }
}

int runFoundationMenu(std::istream& input, std::ostream& output) {
    output << "Password Manager - application foundation\n"
              "Vault storage and authentication are not available in this increment.\n";
    while (true) {
        output << "\n1. Project status\n0. Exit\n";
        try {
            const auto choice = parseUint64(readLine(input, output, "Choose: ", 16));
            if (choice && *choice == 0) {
                output << "Goodbye.\n";
                return 0;
            }
            if (choice && *choice == 1) {
                output << "Build, input validation and secret-buffer foundation available.\n";
            } else {
                output << "Invalid choice. Enter 0 or 1.\n";
            }
        } catch (const InputClosed&) {
            output << "\nInput closed. Exiting.\n";
            return 0;
        } catch (const std::runtime_error&) {
            output << "Invalid input. Enter 0 or 1.\n";
        }
    }
}

}
