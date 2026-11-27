"""pwman - a simple command-line password manager.

Credentials are stored in an encrypted vault file (default: vault.json).
Key derivation: scrypt. Encryption: AES-256-GCM. Library: cryptography.
"""
import argparse
import base64
import getpass
import json
import os
import subprocess
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VAULT_VERSION = 1
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**17, 8, 1   # 128 MiB of memory, about 0.5 s
MIN_MASTER_LENGTH = 8
MAX_TEXT_LENGTH = 100


def fail(message):
    sys.exit("Error: " + message)


# ---- encrypted vault ---------------------------------------------------------

def derive_key(master_password, salt):
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(master_password.encode("utf-8"))


def save_vault(path, salt, key, entries):
    """Encrypt all entries with a new random nonce and write the vault file."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, json.dumps(entries).encode("utf-8"), None)
    vault = {
        "version": VAULT_VERSION,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(vault, f, indent=2)
    os.replace(tmp_path, path)   # atomic: the vault is never left half-written


def unlock_vault(path):
    """Ask for the master password; return (salt, key, entries) only if it is correct."""
    if not os.path.exists(path):
        fail(f"no vault at {path} - create one with: pwman.py init")
    try:
        with open(path, encoding="utf-8") as f:
            vault = json.load(f)
        if vault["version"] != VAULT_VERSION:
            raise ValueError("unsupported version")
        salt, nonce, ciphertext = (base64.b64decode(vault[field])
                                   for field in ("salt", "nonce", "ciphertext"))
        if len(salt) != 16 or len(nonce) != 12 or len(ciphertext) < 16:
            raise ValueError("bad field length")
    except (OSError, ValueError, KeyError, TypeError):
        fail(f"{path} is not a valid vault file")

    key = derive_key(getpass.getpass("Master password: "), salt)
    try:
        # AES-GCM checks the authentication tag before decrypting: a wrong
        # password (= wrong key) or a modified file is rejected here.
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        fail("wrong master password (or the vault file was modified)")
    return salt, key, json.loads(plaintext)


# ---- commands ------------------------------------------------------------------

def ask_new_password(prompt, min_length=1):
    password = getpass.getpass(prompt)
    if len(password) < min_length:
        fail(f"the password must be at least {min_length} characters long")
    if getpass.getpass("Repeat password: ") != password:
        fail("the passwords do not match")
    return password


def check_text(value, what, allow_empty=False):
    """Names and usernames get printed, so control characters are not allowed."""
    if (not value and not allow_empty) or len(value) > MAX_TEXT_LENGTH \
            or not value.isprintable():
        fail(f"invalid {what}")


def copy_to_clipboard(text):
    """Give the text to the system clipboard tool; it is never printed."""
    if sys.platform == "win32":
        tools = [(["clip"], text.encode("utf-16"))]      # built into Windows
    elif sys.platform == "darwin":
        tools = [(["pbcopy"], text.encode("utf-8"))]
    else:
        tools = [(["wl-copy"], text.encode("utf-8")),
                 (["xclip", "-selection", "clipboard"], text.encode("utf-8"))]
    for command, data in tools:
        try:
            subprocess.run(command, input=data, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except (OSError, subprocess.CalledProcessError):
            pass
    return False


def cmd_init(args):
    if os.path.exists(args.vault):
        fail(f"a vault already exists at {args.vault}")
    master_password = ask_new_password("New master password: ", MIN_MASTER_LENGTH)
    salt = os.urandom(16)
    save_vault(args.vault, salt, derive_key(master_password, salt), {})
    print(f"Created vault {args.vault}")


def cmd_add(args):
    salt, key, entries = unlock_vault(args.vault)
    if args.name in entries:
        fail(f"an entry named '{args.name}' already exists")
    username = input("Username: ").strip()
    check_text(username, "username", allow_empty=True)
    password = ask_new_password("Password: ")
    entries[args.name] = {"username": username, "password": password}
    save_vault(args.vault, salt, key, entries)
    print(f"Added '{args.name}'")


def cmd_list(args):
    _, _, entries = unlock_vault(args.vault)
    if not entries:
        print("The vault is empty.")
    for name in sorted(entries):
        print(f"{name:<24} {entries[name]['username'] or '-'}")


def cmd_get(args):
    _, _, entries = unlock_vault(args.vault)
    if args.name not in entries:
        fail(f"no entry named '{args.name}'")
    entry = entries[args.name]
    print(f"Username: {entry['username'] or '-'}")
    print("Password: ********")
    if not copy_to_clipboard(entry["password"]):
        fail("could not copy the password to the clipboard")
    print("Password copied to the clipboard.")


def cmd_delete(args):
    salt, key, entries = unlock_vault(args.vault)
    if args.name not in entries:
        fail(f"no entry named '{args.name}'")
    del entries[args.name]
    save_vault(args.vault, salt, key, entries)
    print(f"Deleted '{args.name}'")


def main():
    parser = argparse.ArgumentParser(
        prog="pwman", description="Simple password manager. Passwords are never printed.")
    parser.add_argument("--vault", default="vault.json",
                        help="vault file (default: vault.json in the current folder)")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, func, takes_name, help_text in [
        ("init", cmd_init, False, "create a new vault"),
        ("add", cmd_add, True, "add a credential"),
        ("list", cmd_list, False, "list entries (names and usernames)"),
        ("get", cmd_get, True, "copy a password to the clipboard"),
        ("delete", cmd_delete, True, "delete a credential"),
    ]:
        sub = commands.add_parser(name, help=help_text)
        if takes_name:
            sub.add_argument("name", help="entry name, e.g. github")
        sub.set_defaults(run=func)

    args = parser.parse_args()
    if "name" in args:
        check_text(args.name, "entry name")
    try:
        args.run(args)
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nCancelled.")


if __name__ == "__main__":
    main()
