# pwman

Simple command-line password manager written in Python. Credentials are kept
encrypted in one vault file; passwords are never shown on screen.

## Setup (Windows)

1. Install Python 3 from https://www.python.org/downloads/ (default options).
2. Open PowerShell in this folder and install the only dependency:

   ```powershell
   py -m pip install -r requirements.txt
   ```

On Linux/macOS use `python3` instead of `py`; on Linux `get` also needs
`xclip` or `wl-clipboard`.

## Usage

```powershell
py pmanage.py init            # create the vault and choose a master password
py pmanage.py add example     # add a credential: username + password
py pmanage.py list            # show names and usernames
py pmanage.py get example     # show the username, copy the password to the clipboard
py pmanage.py delete example  # delete a credential
```

Every command asks for the master password, and the vault opens only if it is
correct. Passwords are typed without echo and are never printed.

The vault is `vault.json` in the current folder; use `--vault FILE` for another
one, e.g. `py pwman.py --vault work.json list`.

## How the vault is protected

- Library: `cryptography`.
- Key: scrypt(master password, random 16-byte salt), N=2^17, r=8, p=1.
- Encryption: AES-256-GCM over all entries, with a new random 12-byte nonce on
  every save.
- Master password check: AES-GCM verifies its authentication tag before
  decrypting, so a wrong password or a modified file is rejected and the vault
  stays locked.
- `vault.json` holds only `version`, `salt`, `nonce` and `ciphertext` (base64);
  names, usernames and passwords exist only inside the ciphertext.
