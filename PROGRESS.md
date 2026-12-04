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

# Final version (4 December 2026)

| Change | Why |
|---|---|
| `update` command | the requirements ask for add, retrieve, **update** and delete |
| `passwd` command | change the master password; re-encrypts under a new salt and key |
| `--generate` for `add` / `update` | random passwords from the OS CSPRNG (`secrets`) |
| clipboard cleared after 20 s (`--clear-after`) | a copied password no longer stays in the clipboard |
| lockout after 5 failed logins (30 s, doubling, max 15 min) | limits online guessing |
| file lock + stale-section check | two pwman processes can no longer lose an update |
| `delete` asks for confirmation (`--yes` to skip) | usability |
| log lines carry `outcome`, `sid`, `source` | structured logging of who, what, when and the result |
| vault format version 3 (version 2 read and upgraded) | stores the lockout counters |

Tests: 84 automated (was 51), 14 manual end-to-end, bandit, pip-audit; all pass.
Final report: `Report_pwman.docx`. Test results: `TESTING.md`. Demo script: `DEMO.md`.
