"""Test suite for pwman. Run from the project folder:  python -m unittest -v"""
import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pmanage  # noqa: E402

ALICE_MASTER = "alice-master-Secret!1"
BOB_MASTER = "bob-master-Secret!2"
SECRET = "S3cr3t-Github-P@ss"


def pw(text):
    return bytearray(text, "utf-8")


class VaultTestCase(unittest.TestCase):
    """Fast scrypt parameters and a fresh temporary vault and log per test."""

    def setUp(self):
        self._n = pmanage.SCRYPT_N
        pmanage.SCRYPT_N = 2**10
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = os.path.join(self.tmp.name, "vault.json")
        self.logfile = os.path.join(self.tmp.name, "pwman.log")
        pmanage.setup_logging(self.logfile)

    def tearDown(self):
        for handler in list(pmanage.log.handlers):
            pmanage.log.removeHandler(handler)
            handler.close()
        pmanage.SCRYPT_N = self._n
        self.tmp.cleanup()

    def register(self, user="alice", master=ALICE_MASTER):
        pmanage.register(self.vault, user, pw(master))

    def session(self, user="alice", master=ALICE_MASTER):
        return pmanage.Session.open(self.vault, user, pw(master))

    def read_file(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    def log_events(self):
        return [json.loads(line) for line in self.read_file(self.logfile).splitlines()]

    def run_cli(self, argv, secrets=(), inputs=()):
        """Run main() with getpass/input answers; return (exit code, stdout, stderr)."""
        secrets, inputs = iter(secrets), iter(inputs)
        out, err = io.StringIO(), io.StringIO()
        argv = ["--vault", self.vault, "--log", self.logfile] + argv
        with mock.patch("getpass.getpass", lambda prompt="": next(secrets)), \
                mock.patch("builtins.input", lambda prompt="": next(inputs)), \
                mock.patch.object(pmanage, "copy_to_clipboard", return_value=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pmanage.main(argv)
        return code, out.getvalue(), err.getvalue()


# ---- encryption and decryption -----------------------------------------------

class EncryptionTests(VaultTestCase):

    def test_round_trip(self):
        key = pmanage.derive_key(pw("password123"), os.urandom(16))
        records = {"github": {"owner": "alice", "username": "a@x.ee", "password": "pä$$ wörd"}}
        nonce, ciphertext = pmanage.encrypt_records(key, "alice", records)
        self.assertEqual(pmanage.decrypt_records(key, "alice", nonce, ciphertext), records)

    def test_key_derivation_is_deterministic_and_salted(self):
        salt = os.urandom(16)
        self.assertEqual(pmanage.derive_key(pw("password123"), salt),
                         pmanage.derive_key(pw("password123"), salt))
        self.assertNotEqual(pmanage.derive_key(pw("password123"), salt),
                            pmanage.derive_key(pw("password123"), os.urandom(16)))
        self.assertEqual(len(pmanage.derive_key(pw("password123"), salt)), 32)

    def test_new_nonce_on_every_encryption(self):
        key = pmanage.derive_key(pw("password123"), os.urandom(16))
        n1, c1 = pmanage.encrypt_records(key, "alice", {})
        n2, c2 = pmanage.encrypt_records(key, "alice", {})
        self.assertNotEqual(n1, n2)
        self.assertNotEqual(c1, c2)

    def test_wrong_key_is_rejected(self):
        salt = os.urandom(16)
        nonce, ciphertext = pmanage.encrypt_records(
            pmanage.derive_key(pw("password123"), salt), "alice", {})
        with self.assertRaises(pmanage.AuthError):
            pmanage.decrypt_records(pmanage.derive_key(pw("password124"), salt),
                                    "alice", nonce, ciphertext)

    def test_modified_ciphertext_is_rejected(self):
        key = pmanage.derive_key(pw("password123"), os.urandom(16))
        nonce, ciphertext = pmanage.encrypt_records(key, "alice", {})
        tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        with self.assertRaises(pmanage.AuthError):
            pmanage.decrypt_records(key, "alice", nonce, tampered)

    def test_section_is_bound_to_its_account(self):
        key = pmanage.derive_key(pw("password123"), os.urandom(16))
        nonce, ciphertext = pmanage.encrypt_records(key, "alice", {})
        with self.assertRaises(pmanage.AuthError):
            pmanage.decrypt_records(key, "bob", nonce, ciphertext)

    def test_vault_file_holds_no_plaintext(self):
        self.register()
        with self.session() as s:
            s.add("github", "alice@example.com", SECRET)
        content = self.read_file(self.vault)
        for text in (SECRET, "alice@example.com", "github", ALICE_MASTER):
            self.assertNotIn(text, content)

    def test_records_survive_reopening(self):
        self.register()
        with self.session() as s:
            s.add("github", "alice", SECRET)
        with self.session() as s:
            self.assertEqual(s.get("github"), ("alice", SECRET))

    def test_vault_file_is_private_on_posix(self):
        if os.name != "posix":
            self.skipTest("file modes are POSIX-only")
        self.register()
        self.assertEqual(os.stat(self.vault).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.logfile).st_mode & 0o777, 0o600)


# ---- authentication failure paths --------------------------------------------

class AuthenticationTests(VaultTestCase):

    def test_wrong_master_password(self):
        self.register()
        with self.assertRaises(pmanage.AuthError) as cm:
            self.session(master="wrong-password")
        self.assertEqual(cm.exception.message, "authentication failed")

    def test_unknown_account_gives_same_message(self):
        self.register()
        with self.assertRaises(pmanage.AuthError) as cm:
            self.session(user="mallory")
        self.assertEqual(cm.exception.message, "authentication failed")

    def test_unknown_account_still_runs_key_derivation(self):
        self.register()
        with mock.patch.object(pmanage, "derive_key", wraps=pmanage.derive_key) as derive:
            with self.assertRaises(pmanage.AuthError):
                self.session(user="mallory")
        derive.assert_called_once()

    def test_failed_logins_are_logged(self):
        self.register()
        for user, master in (("alice", "wrong-password"), ("mallory", ALICE_MASTER)):
            with self.assertRaises(pmanage.AuthError):
                self.session(user=user, master=master)
        reasons = [e.get("reason") for e in self.log_events() if e["event"] == "login_failed"]
        self.assertEqual(reasons, ["wrong_password", "unknown_account"])

    def test_one_users_password_does_not_open_another_account(self):
        self.register("alice", ALICE_MASTER)
        self.register("bob", BOB_MASTER)
        with self.assertRaises(pmanage.AuthError):
            self.session("alice", BOB_MASTER)

    def test_no_vault_file(self):
        with self.assertRaises(pmanage.AppError):
            self.session()

    def test_duplicate_account(self):
        self.register()
        with self.assertRaises(pmanage.AppError):
            self.register()

    def test_swapped_sections_are_rejected(self):
        self.register("alice", ALICE_MASTER)
        self.register("bob", ALICE_MASTER)   # same password, different account
        with open(self.vault, encoding="utf-8") as f:
            data = json.load(f)
        data["users"]["alice"], data["users"]["bob"] = data["users"]["bob"], data["users"]["alice"]
        with open(self.vault, "w", encoding="utf-8") as f:
            json.dump(data, f)
        with self.assertRaises(pmanage.AuthError):
            self.session("alice", ALICE_MASTER)

    def test_damaged_vault_files(self):
        self.register()
        with open(self.vault, encoding="utf-8") as f:
            good = json.load(f)
        section = good["users"]["alice"]
        cases = {
            "not json": "{",
            "not an object": "[]",
            "old version": json.dumps({"version": 1, "users": {}}),
            "extra key": json.dumps({**good, "x": 1}),
            "bad base64": json.dumps({"version": 2, "users": {"alice": {**section, "salt": "!!"}}}),
            "short salt": json.dumps({"version": 2, "users": {"alice": {
                **section, "salt": base64.b64encode(b"x").decode()}}}),
            "bad account name": json.dumps({"version": 2, "users": {"../x": section}}),
            "salt is a number": json.dumps({"version": 2, "users": {"alice": {**section, "salt": 5}}}),
        }
        for label, content in cases.items():
            with self.subTest(label):
                with open(self.vault, "w", encoding="utf-8") as f:
                    f.write(content)
                with self.assertRaises(pmanage.VaultError):
                    self.session()

    def test_oversized_vault_file(self):
        with open(self.vault, "wb") as f:
            f.write(b" " * (pmanage.MAX_VAULT_BYTES + 1))
        with self.assertRaises(pmanage.VaultError):
            self.session()


# ---- per-user access control --------------------------------------------------

class AccessControlTests(VaultTestCase):

    def setUp(self):
        super().setUp()
        self.register("alice", ALICE_MASTER)
        self.register("bob", BOB_MASTER)
        with self.session("alice", ALICE_MASTER) as s:
            s.add("github", "alice", SECRET)

    def test_other_user_cannot_see_records(self):
        with self.session("bob", BOB_MASTER) as s:
            self.assertEqual(s.list(), [])
            with self.assertRaises(pmanage.AppError):
                s.get("github")
            with self.assertRaises(pmanage.AppError):
                s.delete("github")
        with self.session("alice", ALICE_MASTER) as s:
            self.assertEqual(s.get("github"), ("alice", SECRET))

    def test_saving_keeps_other_accounts_intact(self):
        with self.session("bob", BOB_MASTER) as s:
            s.add("gitlab", "bob", "bob-secret")
        with self.session("alice", ALICE_MASTER) as s:
            self.assertEqual([n for n, _ in s.list()], ["github"])

    def test_foreign_record_is_denied_on_every_operation(self):
        with self.session("bob", BOB_MASTER) as s:
            # A record owned by alice that somehow ended up in bob's session.
            s._records["github"] = {"owner": "alice", "username": "alice", "password": SECRET}
            with self.assertRaises(pmanage.AccessDenied):
                s.get("github")
            with self.assertRaises(pmanage.AccessDenied):
                s.delete("github")
            self.assertEqual(s.list(), [])
        denied = [e for e in self.log_events() if e["event"] == "access_denied"]
        self.assertEqual([e["reason"] for e in denied], ["get", "delete", "list"])
        self.assertTrue(all(e["user"] == "bob" for e in denied))

    def test_closed_session_refuses_operations(self):
        s = self.session("alice", ALICE_MASTER)
        s.close()
        for operation in (lambda: s.get("github"), s.list, lambda: s.delete("github"),
                          lambda: s.add("new", "u", "p")):
            with self.assertRaises(pmanage.AppError):
                operation()

    def test_add_get_delete(self):
        with self.session("alice", ALICE_MASTER) as s:
            with self.assertRaises(pmanage.AppError):
                s.add("github", "x", "y")            # duplicate
            s.delete("github")
            self.assertEqual(s.list(), [])
            with self.assertRaises(pmanage.AppError):
                s.get("github")


# ---- input validation edge cases ----------------------------------------------

class ValidationTests(VaultTestCase):

    def assertRejected(self, func, values):
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(pmanage.ValidationError):
                    func(value)

    def test_account_names(self):
        for ok in ("a", "alice", "bob.smith", "u_1-2", "a" * 32):
            self.assertEqual(pmanage.validate_account(ok), ok)
        self.assertRejected(pmanage.validate_account, [
            "", "a" * 33, "Alice", "../etc", "a/b", "a\\b", ".alice", "alice.", "al ice",
            "alice\n", "al\x00ice", "élise", "a;rm -rf /", "$(id)", None, 5])

    def test_entry_names(self):
        for ok in ("github", "GitHub Work", "me@mail.ee", "a", "a+b.c_d-e", "x" * 64):
            self.assertEqual(pmanage.validate_entry_name(ok), ok)
        self.assertRejected(pmanage.validate_entry_name, [
            "", " github", "github ", "x" * 65, "git\nhub", "git\thub", "\x1b[31mred",
            "a;b", "a|b", "`id`", "$(id)", "../x", "a/b", "名前", "‮github", None])

    def test_record_usernames(self):
        for ok in ("", "alice", "alice@example.com", "Jüri Õun", "u" * 100):
            self.assertEqual(pmanage.validate_record_username(ok), ok)
        self.assertRejected(pmanage.validate_record_username, [
            "u" * 101, "a\nb", "a\x00b", "\x1b[2J", " alice", "alice ", "a​b", None])

    def test_passwords(self):
        for ok in ("x", "p" * 1024, "pä$$ wörd 🔑", "' OR 1=1 --", "$(rm -rf ~)"):
            self.assertEqual(pmanage.validate_password(ok), ok)
        self.assertRejected(pmanage.validate_password, [
            "", "p" * 1025, "a\x00b", "a\nb", "a\tb", "\x7f", "\ud800", None])

    def test_master_password_length(self):
        self.assertRejected(lambda v: pmanage.validate_password(v, "master password", 8),
                            ["", "1234567"])
        self.assertEqual(pmanage.validate_password("12345678", "master password", 8),
                         "12345678")

    def test_unicode_is_normalized(self):
        composed, decomposed = "Jüri", "Jüri"
        self.assertEqual(pmanage.validate_record_username(decomposed), composed)

    def test_paths(self):
        pmanage.validate_path(self.vault)
        self.assertRejected(pmanage.validate_path, ["", "a\x00b", self.tmp.name, "x" * 5000])

    def test_session_validates_its_own_input(self):
        self.register()
        with self.session() as s:
            self.assertRejected(lambda v: s.add(v, "u", "p"), ["", "a\nb", "x" * 65])
            self.assertRejected(lambda v: s.add("ok", v, "p"), ["u" * 101, "a\x00"])
            self.assertRejected(lambda v: s.add("ok", "u", v), ["", "a\x00b"])
            self.assertRejected(s.get, ["../vault", "a\nb"])
            self.assertRejected(s.delete, ["", "a;b"])
            self.assertEqual(s.list(), [])

    def test_register_validates_account(self):
        with self.assertRaises(pmanage.ValidationError):
            pmanage.register(self.vault, "../evil", pw(ALICE_MASTER))
        self.assertFalse(os.path.exists(self.vault))

    def test_cli_rejects_bad_input_with_safe_message(self):
        code, out, err = self.run_cli(["--user", "Bad User", "list"])
        self.assertEqual(code, 1)
        self.assertIn("invalid account name", err)
        code, _, err = self.run_cli(["--user", "alice", "get", "a;rm -rf ~"])
        self.assertEqual(code, 1)
        self.assertIn("invalid entry name", err)

    def test_clipboard_never_uses_a_shell(self):
        with mock.patch("subprocess.run") as run:
            self.assertTrue(pmanage.copy_to_clipboard("$(touch pwned); rm -rf ~"))
        args, kwargs = run.call_args
        self.assertIsInstance(args[0], list)
        self.assertFalse(kwargs.get("shell"))
        self.assertNotIn("rm -rf", " ".join(args[0]))


# ---- memory handling ----------------------------------------------------------

class MemoryTests(VaultTestCase):

    def test_wipe_zeroes_buffer_in_place(self):
        buf = bytearray(b"top secret key material")
        address = id(buf)
        pmanage.wipe(buf)
        self.assertEqual(buf, bytearray(len(b"top secret key material")))
        self.assertEqual(id(buf), address)
        pmanage.wipe(bytearray())   # empty buffer is fine
        pmanage.wipe(None)

    def test_key_is_a_mutable_buffer(self):
        self.assertIsInstance(pmanage.derive_key(pw("password123"), os.urandom(16)), bytearray)

    def test_key_wiped_and_records_dropped_on_close(self):
        self.register()
        with self.session() as s:
            s.add("github", "alice", SECRET)
            key = s._key
            self.assertNotEqual(key, bytearray(32))
        self.assertEqual(key, bytearray(32))
        self.assertIsNone(s._key)
        self.assertEqual(s._records, {})

    def test_key_wiped_after_failed_login(self):
        self.register()
        keys = []
        real = pmanage.derive_key

        def capture(*a):
            keys.append(real(*a))
            return keys[-1]
        with mock.patch.object(pmanage, "derive_key", capture):
            for user, master in (("alice", "wrong-password"), ("mallory", ALICE_MASTER)):
                with self.assertRaises(pmanage.AuthError):
                    self.session(user, master)
        self.assertEqual(len(keys), 2)
        for key in keys:
            self.assertEqual(key, bytearray(32))

    def test_key_wiped_after_register(self):
        keys = []
        real = pmanage.derive_key

        def capture(*a):
            keys.append(real(*a))
            return keys[-1]
        with mock.patch.object(pmanage, "derive_key", capture):
            self.register()
        self.assertEqual(keys, [bytearray(32)])

    def test_plaintext_buffers_are_wiped(self):
        wiped = []
        real = pmanage.wipe

        def capture(buf):
            if buf is not None:
                wiped.append(buf)
            real(buf)
        key = pmanage.derive_key(pw("password123"), os.urandom(16))
        with mock.patch.object(pmanage, "wipe", capture):
            nonce, ct = pmanage.encrypt_records(
                key, "alice", {"x": {"owner": "alice", "username": "", "password": SECRET}})
            pmanage.decrypt_records(key, "alice", nonce, ct)
        self.assertEqual(len(wiped), 2)   # serialized plaintext, decrypted plaintext
        for buf in wiped:
            self.assertGreater(len(buf), 0)
            self.assertEqual(buf, bytearray(len(buf)))

    def test_cli_wipes_master_password_and_key(self):
        buffers = []
        real = pmanage.derive_key

        def capture(master, salt):
            key = real(master, salt)
            buffers.extend([master, key])
            return key
        with mock.patch.object(pmanage, "derive_key", capture):
            self.run_cli(["--user", "alice", "register"], [ALICE_MASTER, ALICE_MASTER])
            self.run_cli(["--user", "alice", "add", "github"],
                         [ALICE_MASTER, SECRET, SECRET], ["alice"])
            self.run_cli(["--user", "alice", "get", "github"], [ALICE_MASTER])
            self.run_cli(["--user", "alice", "list"], ["wrong-password"])
        self.assertEqual(len(buffers), 8)
        for buf in buffers:
            self.assertEqual(buf, bytearray(len(buf)))

    def test_core_dumps_disabled(self):
        try:
            import resource
        except ImportError:
            self.skipTest("POSIX only")
        old = resource.getrlimit(resource.RLIMIT_CORE)
        try:
            pmanage.harden_process()
            self.assertEqual(resource.getrlimit(resource.RLIMIT_CORE)[0], 0)
        finally:
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(resource.RLIMIT_CORE, old)


# ---- logging and error handling -----------------------------------------------

class LoggingTests(VaultTestCase):

    def full_cli_session(self):
        self.run_cli(["--user", "alice", "register"], [ALICE_MASTER, ALICE_MASTER])
        self.run_cli(["--user", "alice", "add", "github"],
                     [ALICE_MASTER, SECRET, SECRET], ["alice@example.com"])
        self.run_cli(["--user", "alice", "list"], [ALICE_MASTER])
        self.run_cli(["--user", "alice", "get", "github"], [ALICE_MASTER])
        self.run_cli(["--user", "alice", "get", "github"], ["wrong-" + ALICE_MASTER])
        self.run_cli(["--user", "alice", "add", "bad"], [ALICE_MASTER, "a\x00" + SECRET],
                     ["alice"])
        self.run_cli(["--user", "alice", "delete", "github"], [ALICE_MASTER])

    def test_key_events_are_logged_as_json(self):
        self.full_cli_session()
        events = [e["event"] for e in self.log_events()]
        for event in ("account_registered", "login_ok", "record_added", "records_listed",
                      "record_read", "login_failed", "invalid_input", "record_deleted"):
            self.assertIn(event, events)
        for entry in self.log_events():
            self.assertTrue({"ts", "level", "event"} <= set(entry))
            self.assertTrue(set(entry) <= {"ts", "level", "event", "user", "entry", "reason"})

    def test_no_secret_is_ever_written_to_the_log(self):
        self.full_cli_session()
        log_text = self.read_file(self.logfile)
        for secret in (SECRET, ALICE_MASTER, "alice@example.com"):
            self.assertNotIn(secret, log_text)
        with open(self.vault, encoding="utf-8") as f:
            ciphertext = json.load(f)["users"]["alice"]["ciphertext"]
        self.assertNotIn(ciphertext[:20], log_text)

    def test_audit_refuses_unknown_fields(self):
        with self.assertRaises(ValueError):
            pmanage.audit("record_added", user="alice", password=SECRET)
        self.assertNotIn(SECRET, self.read_file(self.logfile))

    def test_log_lines_cannot_be_injected(self):
        pmanage.audit("test", entry='x"}\n{"event":"fake')
        lines = self.read_file(self.logfile).splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["event"], "test")

    def test_cli_never_prints_passwords(self):
        _, out1, err1 = self.run_cli(["--user", "alice", "register"], [ALICE_MASTER, ALICE_MASTER])
        _, out2, err2 = self.run_cli(["--user", "alice", "add", "github"],
                                     [ALICE_MASTER, SECRET, SECRET], ["alice"])
        code, out3, err3 = self.run_cli(["--user", "alice", "get", "github"], [ALICE_MASTER])
        self.assertEqual(code, 0)
        self.assertIn("Password: ********", out3)
        for text in (out1, err1, out2, err2, out3, err3):
            self.assertNotIn(SECRET, text)
            self.assertNotIn(ALICE_MASTER, text)

    def test_error_messages_are_generic(self):
        self.run_cli(["--user", "alice", "register"], [ALICE_MASTER, ALICE_MASTER])
        _, _, wrong_pw = self.run_cli(["--user", "alice", "list"], ["wrong-password"])
        _, _, no_user = self.run_cli(["--user", "nobody", "list"], [ALICE_MASTER])
        self.assertEqual(wrong_pw, no_user)
        self.assertEqual(wrong_pw.strip(), "Error: authentication failed")

    def test_damaged_vault_message_reveals_nothing(self):
        with open(self.vault, "w", encoding="utf-8") as f:
            f.write('{"version": 2, "users": {"alice": {"salt": "!!"}}}')
        code, _, err = self.run_cli(["--user", "alice", "list"], [ALICE_MASTER])
        self.assertEqual(code, 1)
        self.assertEqual(err.strip(), "Error: the vault file is damaged or cannot be read")

    def test_unexpected_error_shows_no_internals(self):
        self.run_cli(["--user", "alice", "register"], [ALICE_MASTER, ALICE_MASTER])
        boom = RuntimeError("internal detail /secret/path " + SECRET)
        with mock.patch.object(pmanage.Session, "list", side_effect=boom):
            code, out, err = self.run_cli(["--user", "alice", "list"], [ALICE_MASTER])
        self.assertEqual(code, 1)
        self.assertEqual(err.strip(), "Error: an unexpected error occurred")
        self.assertNotIn("Traceback", err)
        self.assertNotIn("/secret/path", err + self.read_file(self.logfile))
        self.assertNotIn(SECRET, self.read_file(self.logfile))
        last = self.log_events()[-1]
        self.assertEqual((last["event"], last["reason"]), ("unexpected_error", "RuntimeError"))


if __name__ == "__main__":
    unittest.main()
