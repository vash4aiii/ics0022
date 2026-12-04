# pwman: user manual

pwman is a command-line password manager written in Python (ICS0022 Secure
Programming, Project 2). Several users can share one vault file. Each user's
credentials are encrypted with a key derived from their own master password,
every record operation checks that the record belongs to the logged-in user, and
passwords are never shown on screen.

## 1. Installation

Requirements: Python 3.9 or newer and the `cryptography` library (version 42 or
newer). Nothing else is needed.

**Windows** (PowerShell, in this folder):

```powershell
py -m pip install -r requirements.txt
py pmanage.py --help
```

**macOS / Linux**:

```bash
python3 -m venv .venv && . .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 pmanage.py --help
```

On Linux the `get` command also needs a clipboard tool: `wl-clipboard`
(Wayland) or `xclip` (X11). Windows (`clip`) and macOS (`pbcopy`) have one built
in.

The examples below use `py pmanage.py`; on macOS/Linux write `python3 pmanage.py`.

## 2. Commands

Every command names the account with `--user` and then asks for that account's
master password. The account opens only if the password is correct.

| Command | What it does |
|---|---|
| `register` | create an account and choose a master password (asked twice, at least 8 characters) |
| `add NAME [--generate [LENGTH]]` | add a credential: asks for a username and a password (asked twice), or generates a random password |
| `list` | show your entry names and usernames (never passwords) |
| `get NAME [--clear-after SECONDS]` | show the username and copy the password to the clipboard; the clipboard is cleared after 20 s by default |
| `update NAME [--generate [LENGTH]]` | change the username and/or the password; press Enter to keep a value |
| `delete NAME [--yes]` | delete a credential after typing `yes` to confirm |
| `passwd` | change your master password (the account is re-encrypted with a new salt and key) |

Global options (before the command):

| Option | Default | Meaning |
|---|---|---|
| `--user NAME` | required | your account name |
| `--vault FILE` | `vault.json` | the vault file |
| `--log FILE` | `pwman.log` | the event log (JSON lines) |

### Example session

```text
> py pmanage.py --user alice register
Master password:
Repeat master password:
Created account 'alice' in vault.json

> py pmanage.py --user alice add github
Master password:
Username: alice@example.com
Password:
Repeat password:
Added 'github'

> py pmanage.py --user alice add gitlab --generate
Master password:
Username: alice
Added 'gitlab' with a generated password

> py pmanage.py --user alice list
Master password:
github                   alice@example.com
gitlab                   alice

> py pmanage.py --user alice get github
Master password:
Username: alice@example.com
Password: ********
Password copied to the clipboard.
The clipboard will be cleared in 20 s (Ctrl-C clears it now).
Clipboard cleared.

> py pmanage.py --user alice update github
Master password:
New username (Enter keeps the current one):
New password (Enter keeps the current one):
Repeat password:
Updated 'github'

> py pmanage.py --user alice delete gitlab
Master password:
Delete 'gitlab'? Type yes to confirm: yes
Deleted 'gitlab'

> py pmanage.py --user alice passwd
Master password:
New master password:
Repeat new master password:
Master password changed.
```

Passwords are typed without echo, so nothing appears while you type them.

### Allowed input

| Field | Rule |
|---|---|
| Account name | 1-32 characters `a-z 0-9 . _ -`, starting and ending with a letter or digit |
| Entry name | 1-64 characters `A-Z a-z 0-9 space . _ @ + -`, no space at either end |
| Username | at most 100 printable characters, may be empty |
| Password | 1-1024 characters, no control characters |
| Master password | 8-1024 characters, no control characters |
| Generated password length | 12-128 (default 20) |
| `--clear-after` | 0-600 seconds, 0 = do not clear |

### Messages

| Message | Meaning |
|---|---|
| `authentication failed` | wrong master password **or** unknown account (deliberately the same message) |
| `too many failed attempts - try again in N s` | 5 wrong passwords in a row locked the account; the lock doubles with every further failure, up to 15 minutes |
| `invalid <field> (<rule>)` | the input does not match the rule shown |
| `the vault file is damaged or cannot be read` | the file was modified or is not a pwman vault |
| `the vault is in use by another pwman process` | another pwman command is saving; try again |
| `the vault was changed by another pwman process` | the account was saved by another command while this one ran; nothing was lost, run the command again |
| `an unexpected error occurred` | an internal error; details are not shown (the log records only the error type) |

A forgotten master password cannot be recovered. This is by design: nobody,
including the program, can open the vault without it.

## 3. Files

| File | Contents |
|---|---|
| `vault.json` | `version` and, per account, `salt`, `nonce`, `ciphertext` (base64) and the failed-login counters. Entry names, usernames and passwords exist only inside the ciphertext. |
| `vault.json.lock` | empty lock file, used so that two pwman processes never write the vault at the same time |
| `pwman.log` | one JSON object per line: `ts`, `level`, `event`, `outcome`, `sid`, `source` and optionally `user`, `entry`, `reason`. Never passwords. |

All three are created with permissions `0600` (owner only) on macOS/Linux.
Vaults from version 2 are read and upgraded automatically on the next save.

## 4. Tests

```bash
python3 -m unittest -v        # Windows: py -m unittest -v
```

84 tests, about one second. They use fast scrypt parameters and temporary files,
so they never touch your vault or your clipboard. See [TESTING.md](TESTING.md)
for the test cases and results.

## 5. How the vault is protected

- **Key derivation:** scrypt(master password, random 16-byte salt per account),
  N = 2^17, r = 8, p = 1 (128 MiB, about 0.5 s per guess).
- **Encryption:** AES-256-GCM over each account's records, with a new random
  12-byte nonce on every save. The account name is authenticated data, so a
  section cannot be moved to another account.
- **Master password check:** AES-GCM verifies its authentication tag before
  decrypting, so a wrong password or a modified file is rejected. No password and
  no password hash is stored; the scrypt output is used only as the key.
- **Online guessing:** 5 failures in a row lock the account (30 s, doubling, at
  most 15 min). Unknown accounts and wrong passwords give the same message and
  take the same time.
- **Access control:** every record carries its owner, and every operation checks
  it against the logged-in account.
- **Memory:** the key, the master password and decrypted data are held in
  `bytearray` buffers and overwritten with zeros after use; core dumps are
  disabled; the session is closed (key wiped) before the clipboard timer starts.
- **Clipboard:** passwords go to the clipboard tool's standard input (no shell,
  never on a command line) and are cleared after the timeout.
- **Logging:** JSON lines with a fixed set of fields. There is no field for
  passwords, so they cannot reach the log.
- **Concurrency:** saves take an exclusive file lock and refuse to overwrite a
  section that another process changed in the meantime.

The full design and security analysis is in the final report
(`Report_pwman.docx` / `.pdf`).
