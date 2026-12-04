# pwman: test cases and results

This document lists the test cases of pwman and their results for the final
version. There are two kinds of tests:

1. **Automated tests** (`tests/test_pmanage.py`, 84 `unittest` tests). They run the
   real code with reduced scrypt cost (N = 2^10) on temporary files, and mock only
   the keyboard (`getpass`, `input`), the clipboard tool and `time.sleep`.
2. **Manual end-to-end tests** of the real program in a terminal (full scrypt cost,
   real `getpass`), including inspection of the vault file and the log.

Run the automated tests with:

```bash
python3 -m unittest -v        # Windows: py -m unittest -v
```

## 1. Results summary

| | |
|---|---|
| Date | 4 December 2026 |
| Environment | macOS 26.7, Python 3.15.2, cryptography 50.0.2 |
| Automated tests | **84 run, 84 passed, 0 failed, 0 skipped** (about 1 s) |
| Manual end-to-end tests | **14 run, 14 passed** |
| Static analysis (bandit 1.9.4) | 0 high, 0 medium, 2 low (both reviewed, not vulnerabilities, see Section 5) |
| Dependency audit (pip-audit) | no known vulnerabilities in `cryptography` |

## 2. Coverage of the security requirements

| Requirement (project instructions, Section 4.2) | Covered by |
|---|---|
| Secure storage: strong encryption; add, retrieve, update, delete | Encryption, Updating credentials, Per-user access control, Vault format upgrade, M1-M6 |
| Master password, stored securely, never in plaintext | Authentication failure paths, Master password change, Lockout, M7-M9, M12 |
| Secure memory management | Memory handling, Master password change (key wiping), Clipboard (key wiped before waiting) |
| Input validation and sanitization | Input validation edge cases, Lockout (file counters), Authentication (damaged files), M10 |
| Interface never displays passwords in cleartext | Logging and error handling (`test_cli_never_prints_passwords`), Clipboard, Generator, M2-M5, M13 |
| Per-user access control on every record operation | Per-user access control, Updating credentials (`update` denied and logged) |
| Error handling and structured logging without secrets | Logging and error handling, Updating credentials, M14 |

## 3. Automated test cases

#### Encryption and decryption (`EncryptionTests`, 9 tests)

| # | Test | Result |
|---|---|---|
| 1 | Key derivation is deterministic and salted | pass |
| 2 | Modified ciphertext is rejected | pass |
| 3 | New nonce on every encryption | pass |
| 4 | Records survive reopening | pass |
| 5 | Round trip | pass |
| 6 | Section is bound to its account | pass |
| 7 | Vault file holds no plaintext | pass |
| 8 | Vault file is private on posix | pass |
| 9 | Wrong key is rejected | pass |

#### Authentication failure paths (`AuthenticationTests`, 10 tests)

| # | Test | Result |
|---|---|---|
| 10 | Damaged vault files | pass |
| 11 | Duplicate account | pass |
| 12 | Failed logins are logged | pass |
| 13 | No vault file | pass |
| 14 | One users password does not open another account | pass |
| 15 | Oversized vault file | pass |
| 16 | Swapped sections are rejected | pass |
| 17 | Unknown account gives same message | pass |
| 18 | Unknown account still runs key derivation | pass |
| 19 | Wrong master password | pass |

#### Per-user access control (`AccessControlTests`, 5 tests)

| # | Test | Result |
|---|---|---|
| 20 | Add get delete | pass |
| 21 | Closed session refuses operations | pass |
| 22 | Foreign record is denied on every operation | pass |
| 23 | Other user cannot see records | pass |
| 24 | Saving keeps other accounts intact | pass |

#### Input validation edge cases (`ValidationTests`, 11 tests)

| # | Test | Result |
|---|---|---|
| 25 | Account names | pass |
| 26 | Cli rejects bad input with safe message | pass |
| 27 | Clipboard never uses a shell | pass |
| 28 | Entry names | pass |
| 29 | Master password length | pass |
| 30 | Passwords | pass |
| 31 | Paths | pass |
| 32 | Record usernames | pass |
| 33 | Register validates account | pass |
| 34 | Session validates its own input | pass |
| 35 | Unicode is normalized | pass |

#### Memory handling (`MemoryTests`, 8 tests)

| # | Test | Result |
|---|---|---|
| 36 | Cli wipes master password and key | pass |
| 37 | Core dumps disabled | pass |
| 38 | Key is a mutable buffer | pass |
| 39 | Key wiped after failed login | pass |
| 40 | Key wiped after register | pass |
| 41 | Key wiped and records dropped on close | pass |
| 42 | Plaintext buffers are wiped | pass |
| 43 | Wipe zeroes buffer in place | pass |

#### Logging and error handling (`LoggingTests`, 8 tests)

| # | Test | Result |
|---|---|---|
| 44 | Audit refuses unknown fields | pass |
| 45 | Cli never prints passwords | pass |
| 46 | Damaged vault message reveals nothing | pass |
| 47 | Error messages are generic | pass |
| 48 | Key events are logged as json | pass |
| 49 | Log lines cannot be injected | pass |
| 50 | No secret is ever written to the log | pass |
| 51 | Unexpected error shows no internals | pass |

#### Updating credentials (`UpdateTests`, 9 tests)

| # | Test | Result |
|---|---|---|
| 52 | Cli update enter keeps values | pass |
| 53 | Cli update of missing entry fails before prompting | pass |
| 54 | Cli update password mismatch | pass |
| 55 | Failed save leaves session unchanged | pass |
| 56 | Update is logged without values | pass |
| 57 | Update of foreign record is denied and logged | pass |
| 58 | Update username password or both | pass |
| 59 | Update validates input | pass |
| 60 | Update without changes does not save | pass |

#### Delete confirmation (`DeleteConfirmationTests`, 1 tests)

| # | Test | Result |
|---|---|---|
| 61 | Delete needs confirmation | pass |

#### Master password change (`MasterPasswordChangeTests`, 3 tests)

| # | Test | Result |
|---|---|---|
| 62 | Cli passwd | pass |
| 63 | New password works old one does not | pass |
| 64 | Old and unused keys are wiped | pass |

#### Password generator (`GeneratorTests`, 4 tests)

| # | Test | Result |
|---|---|---|
| 65 | Cli add and update with generated password | pass |
| 66 | Invalid lengths | pass |
| 67 | Length and character classes | pass |
| 68 | Passwords are unique and use the csprng | pass |

#### Lockout after failed logins (`LockoutTests`, 7 tests)

| # | Test | Result |
|---|---|---|
| 69 | Account locks after max failures | pass |
| 70 | Cli message | pass |
| 71 | Counters in the file are validated | pass |
| 72 | Lock expires and success resets counter | pass |
| 73 | Lock time far in the future is capped | pass |
| 74 | Lockout doubles up to the maximum | pass |
| 75 | Success before limit resets counter | pass |

#### Vault format upgrade (`VaultFormatTests`, 2 tests)

| # | Test | Result |
|---|---|---|
| 76 | Version 2 vault is read and upgraded | pass |
| 77 | Version 2 with version 3 keys is rejected | pass |

#### Concurrent use of one vault (`ConcurrencyTests`, 3 tests)

| # | Test | Result |
|---|---|---|
| 78 | Session can save repeatedly | pass |
| 79 | Stale session cannot overwrite newer changes | pass |
| 80 | Writer waits for the lock and gives up cleanly | pass |

#### Clipboard handling (`ClipboardTests`, 4 tests)

| # | Test | Result |
|---|---|---|
| 81 | Clipboard is cleared after the timeout | pass |
| 82 | Ctrl c clears at once | pass |
| 83 | Custom and disabled timeout | pass |
| 84 | Key is wiped before waiting | pass |

### Full output

```text
test_add_get_delete (AccessControlTests.test_add_get_delete) ... ok
test_closed_session_refuses_operations (AccessControlTests.test_closed_session_refuses_operations) ... ok
test_foreign_record_is_denied_on_every_operation (AccessControlTests.test_foreign_record_is_denied_on_every_operation) ... ok
test_other_user_cannot_see_records (AccessControlTests.test_other_user_cannot_see_records) ... ok
test_saving_keeps_other_accounts_intact (AccessControlTests.test_saving_keeps_other_accounts_intact) ... ok
test_damaged_vault_files (AuthenticationTests.test_damaged_vault_files) ... ok
test_duplicate_account (AuthenticationTests.test_duplicate_account) ... ok
test_failed_logins_are_logged (AuthenticationTests.test_failed_logins_are_logged) ... ok
test_no_vault_file (AuthenticationTests.test_no_vault_file) ... ok
test_one_users_password_does_not_open_another_account (AuthenticationTests.test_one_users_password_does_not_open_another_account) ... ok
test_oversized_vault_file (AuthenticationTests.test_oversized_vault_file) ... ok
test_swapped_sections_are_rejected (AuthenticationTests.test_swapped_sections_are_rejected) ... ok
test_unknown_account_gives_same_message (AuthenticationTests.test_unknown_account_gives_same_message) ... ok
test_unknown_account_still_runs_key_derivation (AuthenticationTests.test_unknown_account_still_runs_key_derivation) ... ok
test_wrong_master_password (AuthenticationTests.test_wrong_master_password) ... ok
test_clipboard_is_cleared_after_the_timeout (ClipboardTests.test_clipboard_is_cleared_after_the_timeout) ... ok
test_ctrl_c_clears_at_once (ClipboardTests.test_ctrl_c_clears_at_once) ... ok
test_custom_and_disabled_timeout (ClipboardTests.test_custom_and_disabled_timeout) ... ok
test_key_is_wiped_before_waiting (ClipboardTests.test_key_is_wiped_before_waiting) ... ok
test_session_can_save_repeatedly (ConcurrencyTests.test_session_can_save_repeatedly) ... ok
test_stale_session_cannot_overwrite_newer_changes (ConcurrencyTests.test_stale_session_cannot_overwrite_newer_changes) ... ok
test_writer_waits_for_the_lock_and_gives_up_cleanly (ConcurrencyTests.test_writer_waits_for_the_lock_and_gives_up_cleanly) ... ok
test_delete_needs_confirmation (DeleteConfirmationTests.test_delete_needs_confirmation) ... ok
test_key_derivation_is_deterministic_and_salted (EncryptionTests.test_key_derivation_is_deterministic_and_salted) ... ok
test_modified_ciphertext_is_rejected (EncryptionTests.test_modified_ciphertext_is_rejected) ... ok
test_new_nonce_on_every_encryption (EncryptionTests.test_new_nonce_on_every_encryption) ... ok
test_records_survive_reopening (EncryptionTests.test_records_survive_reopening) ... ok
test_round_trip (EncryptionTests.test_round_trip) ... ok
test_section_is_bound_to_its_account (EncryptionTests.test_section_is_bound_to_its_account) ... ok
test_vault_file_holds_no_plaintext (EncryptionTests.test_vault_file_holds_no_plaintext) ... ok
test_vault_file_is_private_on_posix (EncryptionTests.test_vault_file_is_private_on_posix) ... ok
test_wrong_key_is_rejected (EncryptionTests.test_wrong_key_is_rejected) ... ok
test_cli_add_and_update_with_generated_password (GeneratorTests.test_cli_add_and_update_with_generated_password) ... ok
test_invalid_lengths (GeneratorTests.test_invalid_lengths) ... ok
test_length_and_character_classes (GeneratorTests.test_length_and_character_classes) ... ok
test_passwords_are_unique_and_use_the_csprng (GeneratorTests.test_passwords_are_unique_and_use_the_csprng) ... ok
test_account_locks_after_max_failures (LockoutTests.test_account_locks_after_max_failures) ... ok
test_cli_message (LockoutTests.test_cli_message) ... ok
test_counters_in_the_file_are_validated (LockoutTests.test_counters_in_the_file_are_validated) ... ok
test_lock_expires_and_success_resets_counter (LockoutTests.test_lock_expires_and_success_resets_counter) ... ok
test_lock_time_far_in_the_future_is_capped (LockoutTests.test_lock_time_far_in_the_future_is_capped) ... ok
test_lockout_doubles_up_to_the_maximum (LockoutTests.test_lockout_doubles_up_to_the_maximum) ... ok
test_success_before_limit_resets_counter (LockoutTests.test_success_before_limit_resets_counter) ... ok
test_audit_refuses_unknown_fields (LoggingTests.test_audit_refuses_unknown_fields) ... ok
test_cli_never_prints_passwords (LoggingTests.test_cli_never_prints_passwords) ... ok
test_damaged_vault_message_reveals_nothing (LoggingTests.test_damaged_vault_message_reveals_nothing) ... ok
test_error_messages_are_generic (LoggingTests.test_error_messages_are_generic) ... ok
test_key_events_are_logged_as_json (LoggingTests.test_key_events_are_logged_as_json) ... ok
test_log_lines_cannot_be_injected (LoggingTests.test_log_lines_cannot_be_injected) ... ok
test_no_secret_is_ever_written_to_the_log (LoggingTests.test_no_secret_is_ever_written_to_the_log) ... ok
test_unexpected_error_shows_no_internals (LoggingTests.test_unexpected_error_shows_no_internals) ... ok
test_cli_passwd (MasterPasswordChangeTests.test_cli_passwd) ... ok
test_new_password_works_old_one_does_not (MasterPasswordChangeTests.test_new_password_works_old_one_does_not) ... ok
test_old_and_unused_keys_are_wiped (MasterPasswordChangeTests.test_old_and_unused_keys_are_wiped) ... ok
test_cli_wipes_master_password_and_key (MemoryTests.test_cli_wipes_master_password_and_key) ... ok
test_core_dumps_disabled (MemoryTests.test_core_dumps_disabled) ... ok
test_key_is_a_mutable_buffer (MemoryTests.test_key_is_a_mutable_buffer) ... ok
test_key_wiped_after_failed_login (MemoryTests.test_key_wiped_after_failed_login) ... ok
test_key_wiped_after_register (MemoryTests.test_key_wiped_after_register) ... ok
test_key_wiped_and_records_dropped_on_close (MemoryTests.test_key_wiped_and_records_dropped_on_close) ... ok
test_plaintext_buffers_are_wiped (MemoryTests.test_plaintext_buffers_are_wiped) ... ok
test_wipe_zeroes_buffer_in_place (MemoryTests.test_wipe_zeroes_buffer_in_place) ... ok
test_cli_update_enter_keeps_values (UpdateTests.test_cli_update_enter_keeps_values) ... ok
test_cli_update_of_missing_entry_fails_before_prompting (UpdateTests.test_cli_update_of_missing_entry_fails_before_prompting) ... ok
test_cli_update_password_mismatch (UpdateTests.test_cli_update_password_mismatch) ... ok
test_failed_save_leaves_session_unchanged (UpdateTests.test_failed_save_leaves_session_unchanged) ... ok
test_update_is_logged_without_values (UpdateTests.test_update_is_logged_without_values) ... ok
test_update_of_foreign_record_is_denied_and_logged (UpdateTests.test_update_of_foreign_record_is_denied_and_logged) ... ok
test_update_username_password_or_both (UpdateTests.test_update_username_password_or_both) ... ok
test_update_validates_input (UpdateTests.test_update_validates_input) ... ok
test_update_without_changes_does_not_save (UpdateTests.test_update_without_changes_does_not_save) ... ok
test_account_names (ValidationTests.test_account_names) ... ok
test_cli_rejects_bad_input_with_safe_message (ValidationTests.test_cli_rejects_bad_input_with_safe_message) ... ok
test_clipboard_never_uses_a_shell (ValidationTests.test_clipboard_never_uses_a_shell) ... ok
test_entry_names (ValidationTests.test_entry_names) ... ok
test_master_password_length (ValidationTests.test_master_password_length) ... ok
test_passwords (ValidationTests.test_passwords) ... ok
test_paths (ValidationTests.test_paths) ... ok
test_record_usernames (ValidationTests.test_record_usernames) ... ok
test_register_validates_account (ValidationTests.test_register_validates_account) ... ok
test_session_validates_its_own_input (ValidationTests.test_session_validates_its_own_input) ... ok
test_unicode_is_normalized (ValidationTests.test_unicode_is_normalized) ... ok
test_version_2_vault_is_read_and_upgraded (VaultFormatTests.test_version_2_vault_is_read_and_upgraded) ... ok
test_version_2_with_version_3_keys_is_rejected (VaultFormatTests.test_version_2_with_version_3_keys_is_rejected) ... ok

----------------------------------------------------------------------
Ran 84 tests in 0.960s

OK
```

## 4. Manual end-to-end tests

The real program was driven through a pseudo-terminal (so `getpass` behaves as
with a person typing), with the default scrypt cost. A fake `pbcopy` was placed
first in `PATH` to capture what the program sends to the clipboard.

| # | Steps | Expected | Result |
|---|---|---|---|
| M1 | `register` for alice, master password twice | account created, password not echoed | pass |
| M2 | `add github`, username and password twice | entry added, password not echoed | pass |
| M3 | `add gitlab --generate` | entry added, the generated password is never printed | pass |
| M4 | `list` | names and usernames only | pass |
| M5 | `get github --clear-after 0` | `Password: ********`, clipboard holds the password | pass |
| M6 | `get github --clear-after 1` | clipboard empty after 1 s, `Clipboard cleared.` | pass |
| M7 | `update github`, Enter for username, new password twice | `Updated 'github'`, log reason `password` | pass |
| M8 | `list` with a wrong master password | `Error: authentication failed`, `login_failed` logged | pass |
| M9 | `delete gitlab`, confirm with `yes` | entry deleted | pass |
| M10 | `passwd`: new master password twice | old password rejected afterwards, new one opens all records | pass |
| M11 | 5 wrong master passwords, then the right one | `too many failed attempts - try again in 30 s`; works after the lock expires | pass |
| M12 | Open `vault.json` in a text editor | only base64 salt/nonce/ciphertext and counters; no entry names, usernames or passwords | pass |
| M13 | Search the whole terminal transcript, `vault.json` and `pwman.log` for every password and master password used | not found | pass |
| M14 | Edit one character of a ciphertext, then `list` | `authentication failed`; no traceback | pass |

Transcript of M1-M10 (the terminal shows no password at any point):

```text
$ pwman --user alice register
Master password:
Repeat master password:
Created account 'alice' in vault.json

$ pwman --user alice add github
Master password:
Username: alice@example.com
Password:
Repeat password:
Added 'github'

$ pwman --user alice add gitlab --generate
Master password:
Username: alice
Added 'gitlab' with a generated password

$ pwman --user alice list
Master password:
github                   alice@example.com
gitlab                   alice

$ pwman --user alice get github --clear-after 1
Master password:
Username: alice@example.com
Password: ********
Password copied to the clipboard.
The clipboard will be cleared in 1 s (Ctrl-C clears it now).
Clipboard cleared.

$ pwman --user alice update github
Master password:
New username (Enter keeps the current one):
New password (Enter keeps the current one):
Repeat password:
Updated 'github'

$ pwman --user alice list
Master password:
Error: authentication failed

$ pwman --user alice delete gitlab
Master password:
Delete 'gitlab'? Type yes to confirm: yes
Deleted 'gitlab'

$ pwman --user alice passwd
Master password:
New master password:
Repeat new master password:
Master password changed.

$ pwman --user alice list
Master password:
github                   alice@example.com
```

Log written during the run (excerpt):

```text
{"ts": "2026-12-04T18:12:01+00:00", "level": "INFO", "event": "record_updated", "outcome": "success", "sid": "…", "source": "local:…", "user": "alice", "entry": "github", "reason": "password"}
{"ts": "2026-12-04T18:12:02+00:00", "level": "WARNING", "event": "login_failed", "outcome": "failure", "sid": "…", "source": "local:…", "user": "alice", "reason": "wrong_password"}
{"ts": "2026-12-04T18:12:03+00:00", "level": "INFO", "event": "master_password_changed", "outcome": "success", "sid": "…", "source": "local:…", "user": "alice"}
```

## 5. Static analysis and dependency audit

```text
$ bandit -q pmanage.py
B404 (Low, CWE-78)  import of the subprocess module            pmanage.py:21
B603 (Low, CWE-78)  subprocess call without shell=True          pmanage.py:716
Total lines of code: 731   High: 0   Medium: 0   Low: 2

$ pip-audit -r requirements.txt
No known vulnerabilities found
```

Both bandit findings are the clipboard call. They are informational: the
program runs one of a fixed list of tools (`clip`, `pbcopy`, `wl-copy`, `xclip`)
with a constant argument list and `shell=False`, and the password is passed on
standard input, never on the command line. No user input reaches the argument
list (`test_clipboard_never_uses_a_shell` checks this).
