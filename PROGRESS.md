# Checkpoint 2 progress note

| Requirement | Status |
|---|---|
| Basic vault storage | done: `init`, `add`, `list`, `get`, `delete`; one vault file, written atomically |
| Credentials encrypted at rest | done: scrypt key derivation + AES-256-GCM (`cryptography`) |
| Master password authentication | done: the vault unlocks only if the AES-GCM tag verifies with the key derived from the entered password |
| Interface never prints passwords | done: typed with `getpass` (no echo), shown as `********`; `get` copies the password to the clipboard |
| Build/run instructions, commit history | done: README.md, incremental commits |

Tested through a pseudo-terminal: wrong master password, modified and broken
vault files, duplicate and unknown entries, invalid input, Ctrl-C. Passwords
never appear in the terminal output or in `vault.json`.

Next: automated tests in the repository; clear the clipboard after a timeout.
