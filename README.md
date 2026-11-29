# Password Manager

A local terminal password manager for the ICS0022 Secure Programming course. It stores credentials in account-specific encrypted vaults and never prints saved passwords.

## Features

Security review update: add, edit, delete and copy require the master password
again. Duplicate service/login pairs are rejected regardless of password.
Stale saves fail instead of overwriting another session's changes; lock and
unlock again to reload. New vaults and saves use account-bound format v2.
Old vaults remain readable and upgrade on save; back them up first, as older
executables cannot open upgraded files. Linux/WSL is the verified release target.
See [security review and remaining limitations](docs/security-review.md).

- Create and unlock a local account vault with a master password.
- Add, list, edit and delete credentials after unlocking.
- Copy a selected password to the system clipboard after re-entering the master password, it is never printed in the terminal.
- Keep separate encrypted vaults for separate local account profiles.
- Use hidden password prompts. Passwords are not included in normal output or audit logs.
- Record fixed-schema security events in `audit.log` without logging secrets.

The application is local only. It does not synchronize data or send it over a network.

## Security design

Unlock and record-action authentication share a persistent cooldown in
`data/auth.state`: consecutive failures wait 2, 4, 8, 16, then 30 seconds
(maximum). Success resets it. Attempts during cooldown do not check passwords.
The gate survives normal restarts and serializes concurrent application attempts
on Linux/WSL. It is shared across profiles in one data directory, so failures
can temporarily delay other profiles too. Deleting/modifying this local state,
changing the system clock, or attacking copied vaults offline bypasses these
application controls; Argon2id and a strong master password remain necessary.

Errors use fixed messages without paths, exception text or credentials. JSON
audit events contain only a timestamp and an allow-listed event name. Clipboard
helper diagnostics are suppressed. The authenticated list view intentionally
shows service/login summaries; this information never enters the audit log.

Master-password verification uses Argon2id. A separate Argon2id derivation with a random salt creates the encryption key. Credential data is encrypted as one authenticated payload with XChaCha20-Poly1305. A fresh random nonce is used on each save. Incorrect master passwords, altered ciphertext and missing vault files all fail with a generic unlock error.

Keys and entered passwords are stored in move-only libsodium secure-memory buffers and wiped when cleared or released. Input is length-bounded and valid UTF-8 text without terminal-control or bidi characters is required. Account names and the data-directory argument are restricted to safe names, preventing path traversal and shell injection. The program never executes a shell command using user input.

Vault files are organised as follows (for an account called `alice_01`):

```text
data/
  auth.state  # cooldown counter and deadline only; no passwords
  audit.log
  accounts/
    alice_01/
      vault.meta  # verifier and key-derivation salt; no plaintext password
      vault.bin   # authenticated encrypted credentials
```

Back up the complete account directory, including both vault files. On POSIX systems, application-created vault files and directories are restricted to the owner. On all platforms the encrypted contents remain protected by the account's master password.

## Build and test

### Ubuntu or WSL

Install prerequisites on a clean system:

```bash
sudo apt update
sudo apt install cmake ninja-build g++ libsodium-dev
```

From the repository root:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

### Windows development

The final supported delivery target is Linux/WSL. Native Windows authentication
currently fails closed because the persistent POSIX lock implementation has no
Windows equivalent in this version. Use WSL; the following toolchain notes are
historical development information, not a verified native release recipe.

Use an MSYS2 UCRT64 terminal and install the required packages once:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-libsodium
```

Run the same CMake, build and CTest commands from that UCRT64 terminal. The native executable is `build\\password_manager.exe`.

## Run

```bash
./build/password_manager --data-dir data
```

`--data-dir` accepts one safe local directory name, such as `data` or `demo-data`. Paths, drive letters and traversal components are rejected. An account name is 3-32 characters and may contain lowercase letters, digits, `_`, `-` and `.`. Uppercase input is converted to lowercase.

Create a vault with a 12-128-byte master password, then unlock the same account to manage its records. The list view shows only record number, service and login. Edit accepts blank fields to retain their existing value. Delete requires typing `DELETE`. **Copy password** asks for the master password again, then sends the selected password to the system clipboard without displaying it. WSL uses Windows clip.exe. On a native Linux desktop, copying requires `wl-copy` or `xclip` and a graphical session; otherwise the app reports a generic failure rather than printing the password.

Duplicate service/login pairs are rejected regardless of password. Selecting `0` in the main menu requires typing `EXIT` to confirm. Closing the terminal with Alt+F4 cannot reliably show a confirmation because it ends the terminal host. Entries are saved immediately after each successful add, edit or delete, and saving uses temporary-file replacement to preserve the previous vault on interruption.


## Limits

There is no master-password recovery, shared-vault access, automatic idle lock or password display. Clipboard copying is deliberately explicit and requires master-password re-authentication. Clipboard contents are controlled by the OS and may be readable by other applications. Malware, a keylogger, an administrator, or another process running as the same OS user is outside this application's protection boundary.

## Documents

- [Architecture and vault design](docs/checkpoint-1.md)
- [Threat model](docs/threat-model.md)
- [Checkpoint 2 progress note](docs/checkpoint-2.md)
- [Checkpoint 3 progress note](docs/checkpoint-3.md)
- [Draft report](docs/report-draft.md)
