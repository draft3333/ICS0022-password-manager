# Checkpoint 2 progress note

Date: 4 November 2026

The repository now contains a buildable C++20 password-manager foundation using
libsodium. It was built from a clean exported copy on Ubuntu WSL with CMake and
Ninja. All seven CTest checks passed.

## Core requirement status

| Requirement | Status |
| --- | --- |
| Basic vault storage | A data directory contains `vault.meta` and encrypted `vault.bin` files. |
| Credentials encrypted at rest | The vault encrypts service, login and password fields with XChaCha20-Poly1305. |
| Master-password authentication | Argon2id verification is required before a vault is decrypted. Incorrect passwords and altered vaults are rejected. |
| Usable password-safe interface | The terminal menu can create and unlock a vault, add credentials and list service/login pairs. Password prompts do not echo and passwords are not printed. |
| Build and run instructions | README commands install dependencies, build, test and run the application. |
| Incremental history | Build foundation, authenticated vault and encrypted credential storage were committed separately. |

## Verification

The automated tests cover input validation, secret-buffer behaviour, command-line
handling, vault creation, successful and failed unlocking, encrypted credential
persistence, plaintext absence from stored files and rejection of a corrupted
vault.

## Remaining work

Checkpoint 3 will add credential editing, deletion and password retrieval, then
extend failure and interruption testing. The project will also be reviewed with
SonarQube and tested on the Windows build path before final presentation.

