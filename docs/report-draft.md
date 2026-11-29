# Password Manager: draft report

Final validation (29 November 2026): persistent CLI authentication throttling
now covers unlock and record-action re-authentication, with 2/4/8/16/30-second
cooldowns. Fixed application errors and allow-listed JSON events exclude secret
values and internal exception details. PTY integration tests verify hidden input,
throttling across actions and restart, recovery, and output/log confidentiality.
This limits guessing through the program; copied-file offline attacks still
depend on Argon2id and master-password strength. Linux/WSL is the release target.

Security review addendum: see [the finding register](security-review.md) for
V01–V15, implemented fixes, regression coverage and remaining limitations.
The implementation now binds re-authentication to session keys and storage
snapshots, bounds verifier costs, rejects stale writes, requires authentication
for record changes and uses account-bound v2 encryption on new saves. Legacy
vaults upgrade on save. Claims below about exact duplicates are superseded:
service/login pairs define duplicates without comparing passwords.

## Introduction

This project is a local, terminal-based password manager written in C++20 for the ICS0022 Secure Programming course. Its purpose is to store credentials on one device without exposing saved passwords in ordinary terminal output. The application supports separate local account profiles. Each profile has an independently authenticated encrypted vault. Network synchronization, password recovery and sharing are intentionally outside the project scope.

The protected assets are master passwords, derived encryption keys and saved credentials. The assumed threat model includes an attacker who reads or modifies vault files, supplies malformed input or uses an unattended unlocked terminal. A compromised operating system, keylogger or process running as the same OS user is outside the application boundary.

## Implementation

The implementation is split into a small command-line interface, validation and secure-memory utilities, and a vault-storage module. CMake builds the project and CTest runs the automated suite. libsodium provides the cryptographic primitives and secure-memory allocation.

When a profile is created, its master password is stored only as an Argon2id password verifier. A separate Argon2id derivation using a random salt creates the XChaCha20-Poly1305 key used to encrypt the complete serialized credential collection. Every save uses a fresh random nonce. Authenticated decryption rejects modified, truncated or wrongly keyed ciphertext before entries are used. Service name, login and credential password are all inside the encrypted payload.

Passwords and keys use a move-only `SecureBuffer` backed by libsodium secure memory. Its contents are wiped on clear or release. Text input is length-bounded, valid UTF-8 is required and control/bidi characters are rejected. Account names and the `--data-dir` value have stricter allow-lists, so record paths are constructed only from validated profile names and cannot contain path separators or traversal components. The program never invokes a shell with user data.

After a successful profile unlock, a session can list non-secret summaries, add records, edit records or delete records. Exact duplicate records are rejected. These operations use only the currently authenticated profile held in the session. A selected password can be copied to the system clipboard only after the master password is entered again; it is never printed. The session checks that both vault files still exist before each menu action and locks if storage has disappeared. Saves use a temporary encrypted file and replacement so an interrupted save does not first delete the previous vault.

The application appends fixed-schema JSON Lines audit records for successful and failed authentication, vault creation, record changes, password-copy events, locks and normal exits. Events are constants rather than user strings. No password, master password, key, service or login is recorded. User-facing errors are generic, so malformed storage and wrong-password failures do not reveal internals.

## Security analysis

Argon2id makes offline guesses more expensive than a fast hash, but it cannot protect a weak master password. XChaCha20-Poly1305 gives confidentiality and integrity for the vault. It does not prevent rollback to an older valid vault. The metadata is readable because it must be available before unlock, but it contains no plaintext secret.

Input bounds limit memory use and parser checks verify lengths before reading fields. The vault reader limits file and credential counts, validates loaded text and rejects trailing or malformed data. A missing or altered vault produces the same generic unlock failure as an incorrect password. Vault files and audit logs are restricted to the owner on POSIX systems. On Windows the vault is additionally protected cryptographically by its account master password. Account profile names are canonicalized and validated before every filesystem operation, and an unlocked session carries its own account identity so it cannot access another profile through the interface.

Secure memory reduces the lifetime and exposure of application-owned secret copies, but it cannot guarantee removal from CPU registers, operating-system crash dumps or a compromised host. Forced terminal closure such as Alt+F4 may bypass normal destructors and cannot reliably present an application confirmation; the encrypted on-disk format and temporary-file replacement are therefore designed to preserve confidentiality and avoid an in-place partial write. The user should use the confirmed Exit action, lock an unattended session and maintain encrypted backups of the whole data directory.

## Conclusion

The near-final implementation provides locally scoped account vaults, authenticated encryption, validated input, secret-safe interaction, clipboard retrieval with re-authentication, audit logging and automated tests. The test suite covers validation boundaries, secret-buffer semantics, command-line parsing, encryption persistence, incorrect-password handling, cross-profile isolation, corrupt and deleted vault files and audit-log secrecy. Before final delivery, the release build will be scanned with the SonarQube configuration.
