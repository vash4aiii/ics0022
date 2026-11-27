# pwman: a secure command-line password manager (draft report)

## 1. Introduction

People reuse weak passwords because strong, unique ones are hard to remember. A
password manager solves this by keeping every credential in one encrypted store
that opens with a single master password. The tool has to be safe, because one
store holds all of a user's secrets: a bug in it exposes everything at once.

This project, pwman, is a small password manager for the command line, written in
Python. Its goals:

- keep every credential encrypted at rest, with keys derived from the master
  password;
- let several users share one vault file, where each user can read and change
  only their own records;
- check every input and never show a password on screen, in an error message or
  in the log;
- keep secrets in memory for as short a time as Python allows.

The security requirements are:

| # | Requirement |
|---|---|
| R1 | Credentials are confidential and tamper-evident at rest. |
| R2 | Only the right master password opens an account. |
| R3 | A user can access only their own records. |
| R4 | All input is validated. Malformed input cannot corrupt the vault, the log or the terminal. |
| R5 | Passwords never appear on screen, in logs or in error messages. |
| R6 | Keys and plaintext are wiped from memory after use. |
| R7 | Key events are logged in a structured format, and errors reveal no internals. |

## 2. Implementation

### 2.1 Overview

The program is one module, `pmanage.py` (about 600 lines), with the test suite in
`tests/test_pmanage.py`. Its only dependency is the `cryptography` library. The
code has five layers:

1. **Validation:** `validate_account`, `validate_entry_name`,
   `validate_record_username`, `validate_password`, `validate_path`.
2. **Cryptography:** `derive_key`, `encrypt_records`, `decrypt_records`.
3. **Vault file:** `load_users` and `write_users` read and write the JSON file
   and check its structure strictly.
4. **Session:** `register` creates an account. `Session` is an unlocked account:
   it holds the key and the decrypted records, and runs every record operation
   through an access-control check.
5. **CLI:** argument parsing, prompts, clipboard, and central error handling in
   `main()`.

Commands: `register`, `add`, `list`, `get`, `delete`. Each one takes
`--user ACCOUNT`.

### 2.2 Vault format and cryptography

```json
{
  "version": 2,
  "users": {
    "alice": {"salt": "<16 B>", "nonce": "<12 B>", "ciphertext": "<records + 16 B tag>"}
  }
}
```

- **Key derivation:** scrypt with N = 2^17, r = 8, p = 1, a 32-byte output and a
  random 16-byte salt per account. Each attempt costs about 128 MiB of memory and
  0.5 s, which makes offline guessing expensive.
- **Encryption:** AES-256-GCM over the account's records (a JSON object), with a
  fresh random 96-bit nonce on every save. The associated data is
  `"pwman-v2:" + account`. This binds a section to its account, so swapping two
  sections in the file is detected.
- **Authentication:** the GCM tag is checked before any plaintext is released, so
  the same check proves the master password is correct and the section is
  unmodified. No separate password hash is stored.
- **Atomic writes:** the vault is written to `vault.json.tmp` (mode `0600`) and
  moved into place with `os.replace`. On every save the file is read again, so
  other accounts' sections stay as they are.

### 2.3 Per-user access control

Two independent mechanisms protect each account:

1. **Cryptographic separation:** each account has its own salt and key, so one
   master password decrypts only one section.
2. **Explicit authorization:** each record stores an `owner`. `Session._authorize`
   runs before every `get` and `delete` and raises `AccessDenied` (and logs
   `access_denied`) if the owner is not the logged-in account. `list` returns only
   owned records and logs any it skips. `add` always sets `owner` to the session
   user. All operations refuse to run once the session is closed.

The second check is defense in depth. It still holds if a future change (for
example shared records) or a bug ever puts another user's record in a session.

### 2.4 Input validation and sanitization

| Field | Rule |
|---|---|
| Account name | `[a-z0-9]` at both ends, `[a-z0-9._-]` inside, 1-32 characters |
| Entry name | ASCII allowlist `A-Z a-z 0-9 space . _ @ + -`, 1-64 characters, no leading or trailing space |
| Record username | at most 100 printable characters, no leading or trailing whitespace, may be empty |
| Password | 1-1024 characters, no control characters or lone surrogates |
| Master password | 8-1024 characters (on registration), no control characters |
| File paths | not empty, no NUL, not a directory |
| Vault file | at most 10 MiB, exact key set, version 2, strict base64, exact salt and nonce lengths |
| Decrypted records | checked again with the same rules as user input |

All text is normalized to Unicode NFC, so the same password typed on different
systems gives the same key. Names use allowlists, which blocks terminal escape
sequences, newlines (log or terminal injection), path characters and shell
metacharacters. Passwords may hold any printable character, because their
content is never interpreted. The only external command is the clipboard tool,
run with a fixed argument list and `shell=False`. The password goes to its
standard input and never to its command line.

### 2.5 Secure memory handling

- The master password is turned into a `bytearray` right after `getpass`. scrypt
  derives the key straight into a `bytearray` (`Scrypt.derive_into`).
- Decryption uses `AESGCM.decrypt_into` into a `bytearray`. The buffer is parsed
  and then overwritten.
- The JSON being encrypted is a `bytearray` that is wiped after encryption.
- `wipe()` zeroes a buffer in place with `ctypes.memset`.
- `Session` is a context manager. `close()` wipes the key and clears the
  decrypted records. Failed logins and `register` wipe their keys at once.
- Core dumps are disabled (`RLIMIT_CORE = 0`) so a crash cannot write secrets to
  disk.

### 2.6 Logging and error handling

Events are written as JSON lines to `pwman.log`, a file created with mode `0600`.
Each line holds `ts` (UTC), `level`, `event` and the optional fields `user`,
`entry` and `reason`.

Logged events: `account_registered`, `login_ok`, `login_failed`
(`unknown_account` / `wrong_password`), `record_added`, `records_listed`,
`record_read`, `record_deleted`, `access_denied`, `invalid_input` (field name
only), `vault_damaged`, `unexpected_error` (exception class only).

`audit()` accepts only the three allowed fields, so a password cannot be passed
to it by mistake. Field values are truncated and non-printable characters are
replaced, and `json.dumps` escapes the rest, so log lines cannot be forged.

Errors are typed (`ValidationError`, `AuthError`, `AccessDenied`, `VaultError`)
and carry generic, fixed messages. `main()` catches every exception: users never
see a traceback, a path or an exception message, only "an unexpected error
occurred". An unknown account and a wrong password give the same message. They
also take the same time, because scrypt runs with a random salt even when the
account does not exist.

### 2.7 Testing

`tests/test_pmanage.py` has 51 `unittest` tests. They need nothing beyond the
standard library and run in under a second with reduced scrypt cost.

| Area | What is checked |
|---|---|
| Encryption | round trip, salted key derivation, unique nonces, wrong key, modified ciphertext, section moved to another account, no plaintext in the file, file mode `0600` |
| Authentication | wrong password, unknown account (same message, scrypt still runs), one user's password does not open another account, swapped sections, eight kinds of damaged vault file, oversized file |
| Access control | another user cannot list, get or delete; saving keeps other accounts intact; a foreign record is denied on get, delete and list and is logged; a closed session refuses all operations |
| Input validation | allowed and rejected values for every field (empty, too long, control characters, ANSI escapes, `../`, shell metacharacters, bidi override, non-ASCII), NFC normalization, session-level checks, CLI messages, clipboard runs without a shell |
| Memory | `wipe` zeroes in place; keys are `bytearray`; key wiped on close, after failed logins and after register; plaintext buffers wiped; every master password and key buffer from the CLI ends as zeros; core dumps disabled |
| Logging and errors | all key events logged as valid JSON with only allowed fields; no password, master password or record username in the log after a full session; `audit` rejects unknown fields; log injection; passwords never on stdout or stderr; generic messages for auth, damaged-vault and unexpected errors |

## 3. Security analysis

### 3.1 Threat model

| Attacker | Capability | Defense |
|---|---|---|
| Thief of the vault file | offline access to `vault.json` | AES-256-GCM, with scrypt making each password guess cost about 0.5 s and 128 MiB |
| File tamperer | can modify `vault.json` | GCM tag and account binding in associated data, strict parsing |
| Another local user of the program | has their own account in the same vault | separate keys and the owner check on every operation |
| Shoulder surfer or log reader | sees the terminal or `pwman.log` | no echo, masked output, fixed log fields |
| Malicious input | crafted names, paths or vault content | allowlists, length limits, strict schema, no shell |

Out of scope: malware running as the same OS user while the vault is open
(keylogger, memory reader, clipboard sniffer), and a compromised Python
interpreter or `cryptography` library.

### 3.2 STRIDE summary

- **Spoofing:** an account opens only with a key that verifies the GCM tag. Error
  messages and timing do not reveal which account names exist.
- **Tampering:** any change to a section is detected. Swapping sections is
  detected through the associated data. Writes are atomic.
- **Repudiation:** logins, failures, reads, changes and denials are logged with a
  timestamp and an account.
- **Information disclosure:** encryption at rest, `0600` files, no secrets in
  output or logs, generic errors, memory wiping.
- **Denial of service:** the vault file is limited to 10 MiB and every field has
  a length limit. Damaged input gives a clean error, not a crash.
- **Elevation of privilege:** the owner check on every record operation, and no
  shell is used anywhere.

### 3.3 Known limitations

- **Python memory:** `getpass` returns an immutable `str`, and `json` produces
  `str` objects for the parsed records. These copies cannot be wiped reliably and
  stay in memory until the garbage collector reuses it. pwman wipes every buffer
  it controls and keeps sessions short, but cannot guarantee that no copy is left.
  Memory locking (`mlock`) is not used, so pages could be swapped to disk.
- **Clipboard:** a copied password stays in the clipboard until it is overwritten
  and is visible to other programs of the same user.
- **Guessing online:** there is no lockout after failed attempts. scrypt's cost
  slows guessing, and every failure is logged.
- **Log metadata:** account names and entry names are logged (not passwords).
  This tells a reader which services a user has accounts with.
- **Concurrency:** two processes saving at the same moment can lose one update
  (there is no file lock).
- **Windows:** the `0600` mode and the core-dump setting have no effect there.
  The file inherits the folder's ACL.
- **No password change or recovery:** a forgotten master password cannot be
  recovered, which is by design.

## 4. Conclusion

pwman meets requirements R1-R7. Credentials are protected by scrypt and
AES-256-GCM with per-account keys. Every record operation enforces access by
owner. All fields and the vault file are validated against allowlists and length
limits. Logs are structured and hold no secrets. Error messages are generic, and
keys and plaintext buffers are wiped after use. 51 automated tests back these
claims, including checks that the log and the terminal never contain a secret.

The main weakness is the language: Python cannot guarantee that immutable string
copies of secrets are erased. A production version would keep secrets in
lockable native memory. Next steps for the final version: clear the clipboard
after a timeout, add a file lock for concurrent saves, add a master-password
change command, and possibly a delay or lockout after repeated failed logins.
