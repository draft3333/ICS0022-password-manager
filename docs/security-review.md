# Security review and remediation

## Final submission check (29 November 2026)

An explicit rate limiter was missing despite the Argon2id cost. The CLI now
shares a persistent authentication gate across unlock and record actions in
one data directory. Failed attempts reserve a 2/4/8/16/30-second cooldown before
hashing; success resets it. An OS file lock serializes attempts, and normal
restart retains the state. Invalid state fails closed. A user who controls the
local files/clock or attacks a copied vault can bypass this gate; it is not an
offline brute-force defence. Native Windows authentication fails closed; this
release targets Linux/WSL.

All production output sites were reviewed. Errors and log events contain no
passwords, keys, credential fields, exception details or file paths. Clipboard
helper stdout/stderr are suppressed. Logs retain timestamps/event types, and
the authenticated list intentionally shows service/login summaries. PTY tests
exercise failed re-authentication, shared cooldown, restart, recovery, hidden
input and absence of dummy secrets from output and parsed JSON logs.

This register tracks the external review V01–V15. Severity depends on attacker
access; passing functional tests does not establish that all security threats
are mitigated. The earlier claim that Checkpoint 3 was fully secure was too broad.

| ID | Assessment | Required treatment |
| --- | --- | --- |
| V01 | Confirmed: disk re-authentication can authorize an unrelated in-memory vault. | Bind re-authentication to the existing key and vault snapshot. |
| V02 | Confirmed: untrusted verifier parameters can consume excessive resources. | Accept only the application's supported Argon2id parameters before verification. |
| V03 | Confirmed: safe path strings do not prevent symlink traversal. | Reject symlinks and harden file creation; descriptor-relative traversal remains necessary against hostile same-user races. |
| V04 | Confirmed: concurrent writers can lose updates. | Serialize writes and reject stale sessions. |
| V05 | Confirmed: master password lifetime exceeds authentication. | Clear immediately after unlock and re-authentication. |
| V06 | Confirmed unattended-session risk. | Require re-authentication for modifications; manual locking still required for visible summaries. |
| V07 | Confirmed: password-dependent duplicate responses leak guesses. | Compare service/login only. |
| V08 | Confirmed identity weakness, not decryption bypass. | Account binding requires a versioned format/migration; legacy format remains a documented limitation. |
| V09 | Clipboard retention is real. | OS clipboard histories and other applications cannot be reliably erased by this application; explicitly document retention. |
| V10 | Confirmed durability limitations. | Flush file contents before replacement; power-loss and interrupted two-file creation remain limitations. |
| V11 | Confirmed locking is best effort. | Check memory locking explicitly and fail allocation if unavailable. |
| V12 | Length alone does not imply strength. | Encourage unique random passphrases; no comprehensive offline breached-password list is bundled. |
| V13 | Local audit logs are not tamper-proof. | Harden append handling; same-user deletion requires external trusted logging to prevent. |
| V14 | Confirmed allocation/exception terminal-restoration gap. | Allocate before changing terminal mode; restore on all normal exception paths. SIGKILL/terminal destruction cannot be handled reliably. |
| V15 | Native Windows uses inherited ACLs. | Windows ACL/reparse-point hardening requires separate implementation and native validation; Linux/WSL is the verified target. |

The Sonar temporary-directory warning is test-only. Its risk is conditional on
directory permissions and local attackers; random names alone are not a general
proof of safety. It is retained for review rather than called a proven false positive.

Do not use elevated privileges. Keep data in a private directory. Host compromise,
clipboard history, and rollback of all local files require controls outside this
program. Deferred feasible improvements are not described as impossible.

## Implemented changes and verification

- V01: re-authentication now compares keys in constant time and requires the
  encrypted vault and metadata snapshots to match the unlocked session.
- V02: only Argon2id v19 with the application's interactive memory/iteration
  settings and parallelism 1 is accepted before hashing starts.
- V03: existing symlink path components are rejected. POSIX reads use O_NOFOLLOW
  and descriptor size/type checks; new files use O_EXCL and mode 0600. Audit
  append rejects symlinks, hard links and a different owner. Parent-directory
  rename races by the same OS identity are still outside this implementation's
  guarantees; this is partial hardening, not complete filesystem isolation.
- V04: POSIX directory flock serializes creates/saves; snapshot comparison
  rejects stale saves. Native Windows still needs equivalent locking validation.
- V05: the master password is cleared immediately after unlock/reauthentication.
- V06: add/edit/delete/copy now require session-bound re-authentication. Summaries
  remain visible in an unlocked session; manual lock is still necessary.
- V07: duplicates depend only on service/login, never stored-password equality.
- V08: new files and successful saves use SPMVLT02 with the canonical account
  name in authenticated associated data. SPMVLT01 remains readable for migration.
  Existing files acquire binding on their next successful save. Keep an encrypted
  backup first; older executables cannot open v2 files. Unmigrated legacy vaults
  retain the original account-substitution limitation.
- V10: new POSIX files are fsynced before replacement; directory fsync is attempted
  after rename. Sudden termination during initial two-file creation can still
  leave an unusable partial account. No claim of full power-loss durability.
- V11: sodium_mlock failure now aborts allocation instead of silently proceeding.
  A restrictive OS memory-lock limit may therefore prevent large-vault operations.
- V13: failed log writes report a generic warning; logs remain local and mutable.
- V14: secret allocation happens before disabling echo, closing the exception gap.
  Existing exception cleanup restores mode; forced termination remains a limitation.

V09, V12 and V15 are retained as documented environment/policy limitations:
clipboard history cannot be reliably revoked, password entropy is not guaranteed
by a length rule, and native Windows ACLs are not implemented. Users must clear
the clipboard after pasting and choose a unique random master passphrase. Native
Windows is not the security-verified delivery target. Timed clipboard cleanup,
idle locking and full Windows support are feasible future work, not impossible.

V12 additional guard: new accounts reject repeated single-character passwords
(including all spaces) and a small list of obvious examples. This is not a
comprehensive breached-password check or entropy measurement; existing master
passwords are still accepted when unlocking to preserve access.

Regression tests exercise substituted-vault re-authentication, unsupported KDF
costs, stale writers, lock exclusion, password-independent duplicate rejection,
cross-account v2 rejection, legacy migration, and symlink log redirection.
