# pwman

Command-line password manager written in Python. Several users can share one
vault file; each user's credentials are encrypted with a key derived from their
own master password, and passwords are never shown on screen.

## Setup (Windows)

1. Install Python 3 from https://www.python.org/downloads/ (default options).
2. Open PowerShell in this folder and install the only dependency:

   ```powershell
   py -m pip install -r requirements.txt
   ```

On Linux/macOS use `python3` instead of `py`; on Linux `get` also needs
`xclip` or `wl-clipboard`.

## Usage

Every command names the account with `--user`:

```powershell
py pmanage.py --user alice register        # create an account and choose a master password
py pmanage.py --user alice add example     # add a credential: username + password
py pmanage.py --user alice list            # show your entry names and usernames
py pmanage.py --user alice get example     # show the username, copy the password to the clipboard
py pmanage.py --user alice delete example  # delete a credential
```

Every command asks for the master password, and the account opens only if it is
correct. A user sees and changes only their own records. Passwords are typed
without echo and are never printed.

Files (in the current folder by default):

- `vault.json`: the vault, change it with `--vault FILE`;
- `pwman.log`: the event log (JSON lines), change it with `--log FILE`.

Allowed input: account names have 1-32 characters `a-z 0-9 . _ -`; entry names
have 1-64 characters `A-Z a-z 0-9 space . _ @ + -`; master passwords have at
least 8 characters.

Vaults from the previous version (`"version": 1`) are not supported. Create a
new account with `register`.

## Tests

```powershell
py -m unittest -v
```

The tests use fast scrypt parameters and temporary files, so they do not touch
your vault.

## How the vault is protected

- Library: `cryptography`.
- Key: scrypt(master password, random 16-byte salt per account), N=2^17, r=8, p=1.
- Encryption: AES-256-GCM over each account's records, with a new random 12-byte
  nonce on every save. The account name is authenticated data, so a section
  cannot be moved to another account.
- Master password check: AES-GCM verifies its authentication tag before
  decrypting, so a wrong password or a modified file is rejected and the account
  stays locked. Unknown accounts and wrong passwords give the same message.
- Access control: every record carries its owner, and every operation checks it
  against the logged-in account.
- Memory: the key, the master password and decrypted data are held in
  `bytearray` buffers and overwritten with zeros after use; core dumps are
  disabled.
- Logging: JSON lines with a fixed set of fields (`user`, `entry`, `reason`).
  There is no field for passwords, so they cannot reach the log.
- `vault.json` holds only `version` and, per account, `salt`, `nonce` and
  `ciphertext` (base64); entry names, usernames and passwords exist only inside
  the ciphertext.
