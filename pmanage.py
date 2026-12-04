"""pwman - a command-line password manager with per-user encrypted vaults.

All accounts live in one vault file (default: vault.json). Every account has its
own salt, its own key and its own encrypted section, so one user's master
password opens only that user's records.

Key derivation: scrypt. Encryption: AES-256-GCM. Library: cryptography.
"""
import argparse
import base64
import contextlib
import ctypes
import datetime
import getpass
import json
import logging
import os
import re
import secrets
import string
import subprocess
import sys
import time
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VAULT_VERSION = 3
READABLE_VERSIONS = (2, 3)      # version 2 files are upgraded on the next save
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**17, 8, 1   # 128 MiB of memory, about 0.5 s
SALT_LENGTH, NONCE_LENGTH, KEY_LENGTH, TAG_LENGTH = 16, 12, 32, 16
MIN_MASTER_LENGTH = 8
MAX_SECRET_LENGTH = 1024
MAX_TEXT_LENGTH = 100
MAX_VAULT_BYTES = 10 * 1024 * 1024

# Online guessing: after MAX_FAILURES wrong passwords in a row the account is
# locked, first for LOCKOUT_BASE seconds, doubling with every further failure,
# up to LOCKOUT_MAX seconds.
MAX_FAILURES = 5
LOCKOUT_BASE = 30
LOCKOUT_MAX = 15 * 60
MAX_FAILURE_COUNT = 10**6

LOCK_TIMEOUT = 10               # seconds to wait for another pwman process
CLIPBOARD_CLEAR_DEFAULT = 20    # seconds a copied password stays in the clipboard
GENERATED_DEFAULT, GENERATED_MIN, GENERATED_MAX = 20, 12, 128
GENERATOR_ALPHABET = string.ascii_letters + string.digits + "!#$%&()*+,-./:;<=>?@[]^_{|}~"

# Account names: 1-32 characters, lowercase letters, digits, '.', '_' or '-',
# starting and ending with a letter or digit (so no "..", "/" or spaces).
ACCOUNT_RE = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?")
# Entry names: 1-64 characters from a fixed ASCII set, no leading/trailing space.
ENTRY_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 ._@+-]{0,62}[A-Za-z0-9._@+-])?")

FIELD_HINTS = {
    "account name": "1-32 characters: a-z, 0-9, '.', '_', '-'",
    "entry name": "1-64 characters: A-Z, a-z, 0-9, space, '.', '_', '@', '+', '-'",
    "username": f"at most {MAX_TEXT_LENGTH} printable characters",
    "password": f"1-{MAX_SECRET_LENGTH} characters, no control characters",
    "master password": f"{MIN_MASTER_LENGTH}-{MAX_SECRET_LENGTH} characters, no control characters",
    "file path": "a path to a regular file",
}


# ---- errors: every message here is safe to show to the user -------------------

class AppError(Exception):
    """An expected failure. The message is generic and reveals no internals."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message


class ValidationError(AppError):
    def __init__(self, field):
        hint = FIELD_HINTS.get(field)
        super().__init__(f"invalid {field}" + (f" ({hint})" if hint else ""))
        self.field = field


class AuthError(AppError):
    def __init__(self):
        # Same message for an unknown account, a wrong password and a modified
        # section, so the message does not tell which accounts exist.
        super().__init__("authentication failed")


class AccessDenied(AppError):
    def __init__(self):
        super().__init__("access denied")


class VaultError(AppError):
    def __init__(self, message="the vault file is damaged or cannot be read"):
        super().__init__(message)


class LockedOut(AppError):
    def __init__(self, seconds):
        super().__init__(f"too many failed attempts - try again in {seconds} s")
        self.seconds = seconds


# ---- secure memory ------------------------------------------------------------

def wipe(buf):
    """Overwrite a mutable buffer (bytearray) with zeros in place."""
    if buf is None or len(buf) == 0:
        return
    ctypes.memset((ctypes.c_char * len(buf)).from_buffer(buf), 0, len(buf))


def harden_process():
    """Disable core dumps, so a crash cannot write keys or passwords to disk."""
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass   # not available on Windows


# ---- input validation ---------------------------------------------------------

def _normalize(value, field):
    if not isinstance(value, str):
        raise ValidationError(field)
    return unicodedata.normalize("NFC", value)


def validate_account(value):
    value = _normalize(value, "account name")
    if not ACCOUNT_RE.fullmatch(value):
        raise ValidationError("account name")
    return value


def validate_entry_name(value):
    value = _normalize(value, "entry name")
    if not ENTRY_RE.fullmatch(value):
        raise ValidationError("entry name")
    return value


def validate_record_username(value):
    """Usernames are printed, so only printable characters; may be empty."""
    value = _normalize(value, "username")
    if len(value) > MAX_TEXT_LENGTH or not value.isprintable() or value != value.strip():
        raise ValidationError("username")
    return value


def validate_password(value, field="password", min_length=1):
    value = _normalize(value, field)
    if not min_length <= len(value) <= MAX_SECRET_LENGTH:
        raise ValidationError(field)
    if any(unicodedata.category(c) in ("Cc", "Cs") for c in value):
        raise ValidationError(field)
    return value


def validate_path(value):
    if not isinstance(value, str) or not value or "\0" in value or len(value) > 4096 \
            or os.path.isdir(value):
        raise ValidationError("file path")
    return value


# ---- structured logging -------------------------------------------------------

# Only these fields may be logged. There is no field for a password, a key or a
# record username, so a secret cannot be written to the log by mistake.
LOG_FIELDS = ("user", "entry", "reason")
log = logging.getLogger("pwman")


def _log_safe(value):
    text = str(value)[:64]
    return "".join(c if c.isprintable() else "?" for c in text)


# A random id for this run of the program, so the events of one command can be
# grouped, and the local OS account that ran it (the "source" of a CLI action).
SESSION_ID = secrets.token_hex(4)


def _os_user():
    try:
        return getpass.getuser()
    except Exception:   # no user name in the environment or password database
        return "unknown"


class JsonFormatter(logging.Formatter):
    """One JSON object per line: easy to parse and immune to log injection."""

    def format(self, record):
        data = {
            "ts": datetime.datetime.fromtimestamp(record.created, datetime.timezone.utc)
                  .isoformat(timespec="seconds"),
            "level": record.levelname,
            "event": record.getMessage(),
            "outcome": "success" if record.levelno <= logging.INFO else "failure",
            "sid": SESSION_ID,
            "source": "local:" + _log_safe(_os_user()),
        }
        for field in LOG_FIELDS:
            if hasattr(record, field):
                data[field] = _log_safe(getattr(record, field))
        return json.dumps(data, ensure_ascii=True)


def setup_logging(path):
    for handler in list(log.handlers):
        log.removeHandler(handler)
        handler.close()
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600))
    handler = logging.FileHandler(path, mode="a", encoding="utf-8")
    handler.setFormatter(JsonFormatter())
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False


def audit(event, level=logging.INFO, **fields):
    unknown = set(fields) - set(LOG_FIELDS)
    if unknown:
        raise ValueError("fields not allowed in the log: " + ", ".join(sorted(unknown)))
    log.log(level, event, extra=fields)


# ---- cryptography -------------------------------------------------------------

def derive_key(master_password, salt):
    """scrypt(master password bytes, salt) written straight into a bytearray."""
    kdf = Scrypt(salt=salt, length=KEY_LENGTH, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    key = bytearray(KEY_LENGTH)
    if hasattr(kdf, "derive_into"):
        kdf.derive_into(master_password, key)
    else:   # older cryptography: the key briefly exists as an immutable copy
        key[:] = kdf.derive(bytes(master_password))
    return key


def _aad(user):
    # The account name is authenticated with the section, so a section cannot be
    # moved to another account in the file.
    return b"pwman-v2:" + user.encode("utf-8")


def encrypt_records(key, user, records):
    nonce = os.urandom(NONCE_LENGTH)
    plaintext = bytearray(json.dumps(records, ensure_ascii=False), "utf-8")
    try:
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, _aad(user))
    finally:
        wipe(plaintext)
    return nonce, ciphertext


def decrypt_records(key, user, nonce, ciphertext):
    """Decrypt into a buffer that is wiped right after parsing.

    AES-GCM checks the authentication tag before it releases any plaintext, so a
    wrong key (wrong password) or a modified section raises AuthError.
    """
    aes = AESGCM(key)
    plaintext = bytearray(len(ciphertext) - TAG_LENGTH)
    try:
        try:
            if hasattr(aes, "decrypt_into"):
                aes.decrypt_into(nonce, ciphertext, _aad(user), plaintext)
            else:
                plaintext[:] = aes.decrypt(nonce, ciphertext, _aad(user))
        except InvalidTag:
            raise AuthError() from None
        try:
            records = json.loads(plaintext)
        except ValueError:
            raise VaultError() from None
    finally:
        wipe(plaintext)
    check_records(records)
    return records


def check_records(records):
    """Decrypted data is validated with the same rules as user input."""
    try:
        if not isinstance(records, dict):
            raise VaultError()
        for name, record in records.items():
            validate_entry_name(name)
            if not isinstance(record, dict) or set(record) != {"owner", "username", "password"}:
                raise VaultError()
            validate_account(record["owner"])
            validate_record_username(record["username"])
            validate_password(record["password"])
    except ValidationError:
        raise VaultError() from None


# ---- vault file ---------------------------------------------------------------

SECTION_KEYS = {"salt", "nonce", "ciphertext", "failures", "locked_until"}


def _now():
    return int(time.time())


def _check_counter(value, limit):
    # bool is a subclass of int in Python, so it is excluded explicitly.
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= limit:
        raise ValueError
    return value


def load_users(path):
    """Read and strictly check the vault file.

    Returns {account: {"salt", "nonce", "ciphertext", "failures", "locked_until"}}
    or None if there is no file.
    """
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_VAULT_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError:
        raise VaultError() from None
    if len(raw) > MAX_VAULT_BYTES:
        raise VaultError()
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or set(data) != {"version", "users"} \
                or data["version"] not in READABLE_VERSIONS or not isinstance(data["users"], dict):
            raise ValueError
        users = {}
        for user, section in data["users"].items():
            validate_account(user)
            expected = SECTION_KEYS if data["version"] == 3 else {"salt", "nonce", "ciphertext"}
            if not isinstance(section, dict) or set(section) != expected:
                raise ValueError
            salt, nonce, ciphertext = (base64.b64decode(section[k], validate=True)
                                       for k in ("salt", "nonce", "ciphertext"))
            if len(salt) != SALT_LENGTH or len(nonce) != NONCE_LENGTH \
                    or len(ciphertext) < TAG_LENGTH:
                raise ValueError
            users[user] = {
                "salt": salt, "nonce": nonce, "ciphertext": ciphertext,
                "failures": _check_counter(section.get("failures", 0), MAX_FAILURE_COUNT),
                "locked_until": _check_counter(section.get("locked_until", 0), 2**40),
            }
    except (ValueError, TypeError, ValidationError):
        raise VaultError() from None
    return users


def write_users(path, users):
    data = {"version": VAULT_VERSION, "users": {}}
    for user, section in users.items():
        data["users"][user] = {k: base64.b64encode(section[k]).decode("ascii")
                               for k in ("salt", "nonce", "ciphertext")}
        data["users"][user]["failures"] = section.get("failures", 0)
        data["users"][user]["locked_until"] = section.get("locked_until", 0)
    tmp_path = path + ".tmp"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)   # atomic: the vault is never left half-written
    except OSError:
        raise VaultError("the vault file could not be saved") from None


@contextlib.contextmanager
def vault_lock(path):
    """Exclusive lock on PATH.lock for one read-modify-write of the vault.

    Without it, two pwman processes saving at the same time could each write
    their own copy of the file and one change would be lost.
    """
    try:
        fd = os.open(path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        raise VaultError("the vault lock file cannot be opened") from None
    try:
        if os.name == "nt":
            import msvcrt
            lock = lambda: msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)       # noqa: E731
            unlock = lambda: msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)     # noqa: E731
        else:
            import fcntl
            lock = lambda: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # noqa: E731
            unlock = lambda: fcntl.flock(fd, fcntl.LOCK_UN)                # noqa: E731
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                lock()
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise AppError("the vault is in use by another pwman process - "
                                   "try again") from None
                time.sleep(0.1)
        try:
            yield
        finally:
            if os.name == "nt":
                os.lseek(fd, 0, os.SEEK_SET)
            unlock()
    finally:
        os.close(fd)


def lockout_seconds(failures):
    """How long an account stays locked after this many failures in a row."""
    if failures < MAX_FAILURES:
        return 0
    return min(LOCKOUT_BASE * 2 ** min(failures - MAX_FAILURES, 20), LOCKOUT_MAX)


def register(path, user, master_password):
    """Create an account with an empty encrypted section (and the file if needed).

    master_password is a bytearray; the caller wipes it.
    """
    user = validate_account(user)
    with vault_lock(path):
        users = load_users(path) or {}
        if user in users:
            raise AppError("this account already exists")
        salt = os.urandom(SALT_LENGTH)
        key = derive_key(master_password, salt)
        try:
            nonce, ciphertext = encrypt_records(key, user, {})
        finally:
            wipe(key)
        users[user] = {"salt": salt, "nonce": nonce, "ciphertext": ciphertext,
                       "failures": 0, "locked_until": 0}
        write_users(path, users)
    audit("account_registered", user=user)


class Session:
    """An unlocked account. Every record operation goes through _authorize()."""

    def __init__(self, path, user, salt, nonce, key, records):
        self.path, self.user = path, user
        self._salt, self._nonce, self._key, self._records = salt, nonce, key, records

    @classmethod
    def open(cls, path, user, master_password):
        """Unlock an account; master_password is a bytearray the caller wipes."""
        user = validate_account(user)
        with vault_lock(path):
            users = load_users(path)
            if users is None:
                raise AppError("no vault file - create an account with: register")
            section = users.get(user)
            if section is not None:
                remaining = section["locked_until"] - _now()
                if remaining > LOCKOUT_MAX:      # clock moved back or file edited
                    remaining = LOCKOUT_MAX
                if remaining > 0:
                    audit("login_blocked", logging.WARNING, user=user, reason="locked_out")
                    raise LockedOut(remaining)
            # An unknown account still costs one scrypt run, so the response time
            # does not reveal which accounts exist.
            salt = section["salt"] if section else os.urandom(SALT_LENGTH)
            key = derive_key(master_password, salt)
            if section is None:
                wipe(key)
                audit("login_failed", logging.WARNING, user=user, reason="unknown_account")
                raise AuthError()
            try:
                records = decrypt_records(key, user, section["nonce"], section["ciphertext"])
            except AuthError:
                wipe(key)
                section["failures"] += 1
                delay = lockout_seconds(section["failures"])
                section["locked_until"] = _now() + delay if delay else 0
                write_users(path, users)
                audit("login_failed", logging.WARNING, user=user, reason="wrong_password")
                if delay:
                    audit("account_locked", logging.WARNING, user=user,
                          reason=f"{delay}s_after_{section['failures']}_failures")
                raise
            except VaultError:
                wipe(key)
                audit("vault_damaged", logging.ERROR, user=user)
                raise
            if section["failures"] or section["locked_until"]:
                section["failures"] = section["locked_until"] = 0
                write_users(path, users)
        audit("login_ok", user=user)
        return cls(path, user, salt, section["nonce"], key, records)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        """Wipe the key and drop the decrypted records."""
        wipe(self._key)
        self._key = None
        self._records.clear()

    # -- access control --

    def _require_open(self):
        if self._key is None:
            raise AppError("the session is closed")

    def _owns(self, record):
        return record.get("owner") == self.user

    def _authorize(self, name, action):
        """Return the record only if it exists and belongs to this session's user."""
        self._require_open()
        record = self._records.get(name)
        if record is None:
            raise AppError(f"no entry named '{name}'")
        if not self._owns(record):
            audit("access_denied", logging.WARNING, user=self.user, entry=name, reason=action)
            raise AccessDenied()
        return record

    # -- record operations --

    def require_absent(self, name):
        name = validate_entry_name(name)
        self._require_open()
        if name in self._records:
            raise AppError(f"an entry named '{name}' already exists")
        return name

    def require_owned(self, name, action):
        """Check before prompting the user that the entry can be changed."""
        name = validate_entry_name(name)
        self._authorize(name, action)
        return name

    def add(self, name, username, password):
        name = self.require_absent(name)
        username = validate_record_username(username)
        password = validate_password(password)
        self._records[name] = {"owner": self.user, "username": username, "password": password}
        self._save()
        audit("record_added", user=self.user, entry=name)

    def list(self):
        """(name, username) of this user's own records, sorted by name."""
        self._require_open()
        result = []
        for name in sorted(self._records):
            record = self._records[name]
            if self._owns(record):
                result.append((name, record["username"]))
            else:
                audit("access_denied", logging.WARNING, user=self.user, entry=name,
                      reason="list")
        audit("records_listed", user=self.user)
        return result

    def get(self, name):
        """(username, password) of one of this user's records."""
        name = validate_entry_name(name)
        record = self._authorize(name, "get")
        audit("record_read", user=self.user, entry=name)
        return record["username"], record["password"]

    def update(self, name, username=None, password=None):
        """Change the username and/or the password of an owned record.

        None keeps the current value. Returns False if nothing was changed.
        """
        name = validate_entry_name(name)
        record = self._authorize(name, "update")
        changes = {}
        if username is not None:
            changes["username"] = validate_record_username(username)
        if password is not None:
            changes["password"] = validate_password(password)
        changes = {k: v for k, v in changes.items() if record[k] != v}
        if not changes:
            return False
        old = dict(record)
        record.update(changes)
        try:
            self._save()
        except AppError:
            record.update(old)      # keep the session consistent with the file
            raise
        audit("record_updated", user=self.user, entry=name, reason="+".join(sorted(changes)))
        return True

    def delete(self, name):
        name = validate_entry_name(name)
        record = self._authorize(name, "delete")
        del self._records[name]
        try:
            self._save()
        except AppError:
            self._records[name] = record
            raise
        audit("record_deleted", user=self.user, entry=name)

    def change_master_password(self, new_master):
        """Re-encrypt this account under a new salt and a key from new_master.

        new_master is a bytearray the caller wipes. The old key is wiped.
        """
        self._require_open()
        new_salt = os.urandom(SALT_LENGTH)
        new_key = derive_key(new_master, new_salt)
        try:
            self._save(new_salt, new_key)
        except BaseException:
            wipe(new_key)
            raise
        wipe(self._key)
        self._salt, self._key = new_salt, new_key
        audit("master_password_changed", user=self.user)

    def _save(self, salt=None, key=None):
        """Encrypt the records and write them, under the vault lock.

        The file is read again so other accounts' sections are kept as they are.
        If this account's section changed since the session was opened (another
        pwman process saved it), the save is refused instead of overwriting it.
        """
        self._require_open()
        with vault_lock(self.path):
            users = load_users(self.path)
            current = users.get(self.user) if users else None
            if current is None or current["salt"] != self._salt:
                raise VaultError()
            if current["nonce"] != self._nonce:
                raise AppError("the vault was changed by another pwman process - "
                               "run the command again")
            nonce, ciphertext = encrypt_records(key or self._key, self.user, self._records)
            current.update({"salt": salt or self._salt, "nonce": nonce,
                            "ciphertext": ciphertext})
            write_users(self.path, users)
            self._nonce = nonce


def generate_password(length=GENERATED_DEFAULT):
    """Random password from the OS CSPRNG (secrets), with every character class."""
    if not GENERATED_MIN <= length <= GENERATED_MAX:
        raise AppError(f"the generated length must be {GENERATED_MIN}-{GENERATED_MAX}")
    classes = (string.ascii_lowercase, string.ascii_uppercase, string.digits,
               GENERATOR_ALPHABET[62:])
    while True:
        password = "".join(secrets.choice(GENERATOR_ALPHABET) for _ in range(length))
        if all(any(c in cls for c in password) for cls in classes):
            return password


# ---- command-line interface ---------------------------------------------------

def read_master_password(confirm=False, prompt="Master password: "):
    """Read the master password without echo into a bytearray (caller wipes it)."""
    min_length = MIN_MASTER_LENGTH if confirm else 1
    text = validate_password(getpass.getpass(prompt), "master password", min_length)
    if confirm and getpass.getpass("Repeat " + prompt[0].lower() + prompt[1:]) != text:
        raise AppError("the passwords do not match")
    buf = bytearray(text, "utf-8")
    del text
    return buf


def read_record_password(allow_empty=False):
    """Read a record password twice without echo. '' (if allowed) means keep."""
    prompt = "New password (Enter keeps the current one): " if allow_empty else "Password: "
    text = getpass.getpass(prompt)
    if allow_empty and text == "":
        return None
    text = validate_password(text)
    if getpass.getpass("Repeat password: ") != text:
        raise AppError("the passwords do not match")
    return text


def open_session(args):
    master = read_master_password()
    try:
        return Session.open(args.vault, args.user, master)
    finally:
        wipe(master)


def copy_to_clipboard(text):
    """Give the text to the system clipboard tool; it is never printed.

    Fixed argument lists and no shell, so nothing in the text can run a command.
    """
    if sys.platform == "win32":
        tools = [(["clip"], text.encode("utf-16"))]      # built into Windows
    elif sys.platform == "darwin":
        tools = [(["pbcopy"], text.encode("utf-8"))]
    else:
        tools = [(["wl-copy"], text.encode("utf-8")),
                 (["xclip", "-selection", "clipboard"], text.encode("utf-8"))]
    for command, data in tools:
        try:
            subprocess.run(command, input=data, check=True, shell=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except (OSError, subprocess.CalledProcessError):
            pass
    return False


def clear_clipboard_later(seconds):
    """Wait, then overwrite the clipboard. Ctrl-C clears it at once."""
    if seconds <= 0:
        return
    print(f"The clipboard will be cleared in {seconds} s (Ctrl-C clears it now).")
    try:
        time.sleep(seconds)
    except KeyboardInterrupt:
        pass
    if copy_to_clipboard(""):
        print("Clipboard cleared.")
        audit("clipboard_cleared")
    else:
        raise AppError("could not clear the clipboard")


def cmd_register(args):
    master = read_master_password(confirm=True)
    try:
        register(args.vault, args.user, master)
    finally:
        wipe(master)
    print(f"Created account '{args.user}' in {args.vault}")


def cmd_add(args):
    with open_session(args) as session:
        name = session.require_absent(args.name)
        username = validate_record_username(input("Username: ").strip())
        if args.generate:
            password = generate_password(args.generate)
        else:
            password = read_record_password()
        session.add(name, username, password)
        del password
    print(f"Added '{args.name}'" + (" with a generated password" if args.generate else ""))


def cmd_list(args):
    with open_session(args) as session:
        rows = session.list()
    if not rows:
        print("The vault is empty.")
    for name, username in rows:
        print(f"{name:<24} {username or '-'}")


def cmd_get(args):
    with open_session(args) as session:
        username, password = session.get(args.name)
        print(f"Username: {username or '-'}")
        print("Password: ********")
        copied = copy_to_clipboard(password)
        del password
    if not copied:
        raise AppError("could not copy the password to the clipboard")
    print("Password copied to the clipboard.")
    clear_clipboard_later(args.clear_after)


def cmd_update(args):
    with open_session(args) as session:
        name = session.require_owned(args.name, "update")
        username = input("New username (Enter keeps the current one): ").strip() or None
        if args.generate:
            password = generate_password(args.generate)
        else:
            password = read_record_password(allow_empty=True)
        changed = session.update(name, username, password)
        del password
    print(f"Updated '{args.name}'" if changed else "Nothing changed.")


def cmd_delete(args):
    with open_session(args) as session:
        name = session.require_owned(args.name, "delete")
        if not args.yes and input(f"Delete '{name}'? Type yes to confirm: ").strip() != "yes":
            print("Not deleted.")
            return
        session.delete(name)
    print(f"Deleted '{args.name}'")


def cmd_passwd(args):
    with open_session(args) as session:
        new_master = read_master_password(confirm=True, prompt="New master password: ")
        try:
            session.change_master_password(new_master)
        finally:
            wipe(new_master)
    print("Master password changed.")


def _generated_length(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number") from None
    if not GENERATED_MIN <= value <= GENERATED_MAX:
        raise argparse.ArgumentTypeError(f"must be {GENERATED_MIN}-{GENERATED_MAX}")
    return value


def _clear_seconds(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number") from None
    if not 0 <= value <= 600:
        raise argparse.ArgumentTypeError("must be 0-600")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pwman", description="Password manager. Passwords are never printed.")
    parser.add_argument("--vault", default="vault.json",
                        help="vault file (default: vault.json in the current folder)")
    parser.add_argument("--log", default="pwman.log",
                        help="log file (default: pwman.log in the current folder)")
    parser.add_argument("--user", required=True, help="your account name")
    commands = parser.add_subparsers(dest="command", required=True)
    subs = {}
    for name, func, takes_name, help_text in [
        ("register", cmd_register, False, "create an account"),
        ("add", cmd_add, True, "add a credential"),
        ("list", cmd_list, False, "list entries (names and usernames)"),
        ("get", cmd_get, True, "copy a password to the clipboard"),
        ("update", cmd_update, True, "change the username and/or password of a credential"),
        ("delete", cmd_delete, True, "delete a credential"),
        ("passwd", cmd_passwd, False, "change your master password"),
    ]:
        sub = subs[name] = commands.add_parser(name, help=help_text)
        if takes_name:
            sub.add_argument("name", help="entry name, e.g. github")
        sub.set_defaults(run=func)
    for name in ("add", "update"):
        subs[name].add_argument(
            "--generate", nargs="?", const=GENERATED_DEFAULT, default=None,
            type=_generated_length, metavar="LENGTH",
            help=f"generate a random password instead of typing one "
                 f"(default length {GENERATED_DEFAULT})")
    subs["get"].add_argument(
        "--clear-after", type=_clear_seconds, default=CLIPBOARD_CLEAR_DEFAULT,
        metavar="SECONDS",
        help=f"clear the clipboard after this many seconds, 0 = never "
             f"(default {CLIPBOARD_CLEAR_DEFAULT})")
    subs["delete"].add_argument("--yes", action="store_true",
                                help="do not ask for confirmation")
    return parser


def main(argv=None):
    harden_process()
    args = build_parser().parse_args(argv)
    try:
        validate_path(args.log)
        setup_logging(args.log)
    except (AppError, OSError):
        print("Error: the log file cannot be opened", file=sys.stderr)
        return 1
    try:
        validate_path(args.vault)
        args.user = validate_account(args.user)
        if "name" in args:
            args.name = validate_entry_name(args.name)
        args.run(args)
        return 0
    except AppError as error:
        if isinstance(error, ValidationError):
            audit("invalid_input", logging.WARNING, reason=error.field)
        print("Error: " + error.message, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        return 130
    except Exception as error:   # never show a traceback or internal details
        audit("unexpected_error", logging.ERROR, reason=type(error).__name__)
        print("Error: an unexpected error occurred", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
