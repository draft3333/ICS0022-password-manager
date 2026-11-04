# Password Manager

A local, terminal-based password manager for the ICS0022 Secure Programming course.
It stores credentials in an encrypted vault protected by a master password.

## Features

- Create a vault protected by a master password.
- Unlock an existing vault only after successful password verification.
- Add credentials containing a service name, login and password.
- List saved services and logins without printing passwords.
- Lock the vault or exit the application.

The application is local and single-user. It does not send vault data over the
network or synchronize it with another device.

## Security design

The master password is verified with Argon2id. A separate Argon2id derivation
creates the key used to encrypt the vault. The vault uses XChaCha20-Poly1305,
which provides confidentiality and tamper detection. A fresh random nonce is
used whenever the vault is saved.

Master-password and credential-password prompts do not echo input. The
application does not print saved passwords. Application-owned password and key
buffers use libsodium secure-memory functions and are cleared when released.

The files in the selected data directory are:

```text
vault.meta  # password verifier and key-derivation salt; no plaintext password
vault.bin   # encrypted credential data
```

Both files are required to reopen a vault. Copy them together when making an
encrypted backup.

## Build and test

The project was verified on Ubuntu WSL using CMake, Ninja, GCC and libsodium.
On a clean Ubuntu or WSL environment, install the prerequisites:

```bash
sudo apt update
sudo apt install cmake ninja-build g++ libsodium-dev
```

From the repository root, configure, build and test:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

For Windows development, the same project can be built in an MSYS2 UCRT64
terminal after installing the matching compiler, CMake, Ninja and libsodium:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-libsodium
```

Run the three build commands above from that terminal.

## Run

Start the application after building:

```bash
./build/password_manager --data-dir ./data
```

On Windows, the executable is `build\\password_manager.exe`. Use a separate
data directory for testing because creating a vault will create files there.

Choose **Create vault**, enter a master password of 12 to 128 valid UTF-8 bytes
twice, then unlock the vault. After unlocking, choose **Add credential** or
**List credentials**. Credential passwords are accepted through a hidden prompt
and are not shown in the list.

## Current limits

This Checkpoint 2 version supports adding and listing credentials. Editing,
deleting and password retrieval are planned for the next checkpoint. There is
no master-password recovery or automatic idle lock. A compromised operating
system, keylogger or other process running as the same user is outside the
application's protection boundary.

## Documents

- [Architecture and vault design](docs/checkpoint-1.md)
- [Threat model](docs/threat-model.md)
- [Checkpoint 2 progress note](docs/checkpoint-2.md)
