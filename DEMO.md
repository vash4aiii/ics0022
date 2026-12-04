# Live demonstration script (about 10 minutes)

Prepare a clean folder before the presentation so the demo is reproducible:

```bash
mkdir demo && cd demo
python3 ../pmanage.py --help
```

Use a large terminal font. Keep a second terminal open for `cat`/`grep`.

| Time | Step | Command | What to point out |
|---|---|---|---|
| 0:00 | Overview | (slides) | Goal, the 7 security requirements R1-R7, architecture figure |
| 2:00 | Register | `python3 ../pmanage.py --user alice register` | no echo; master password asked twice; minimum 8 characters |
| 2:30 | Add | `... --user alice add github` | username + password twice, nothing echoed |
| 3:00 | Generate | `... --user alice add gitlab --generate` | CSPRNG password, never printed |
| 3:20 | List / get | `... --user alice list` then `... get github --clear-after 10` | `********`, clipboard; paste once, then show it is cleared after 10 s |
| 4:00 | Update | `... --user alice update github` | Enter keeps the username; new password twice |
| 4:30 | Vault at rest | `cat vault.json` | only salt, nonce, ciphertext, counters; no names, no usernames |
| 5:00 | Second user | `... --user bob register`, `... --user bob list`, `... --user bob get github` | bob sees nothing of alice: `no entry named 'github'` |
| 5:30 | Wrong password / enumeration | `... --user alice list` (wrong pw), `... --user nobody list` | identical message `authentication failed` |
| 6:00 | Lockout | 5 wrong passwords, then the right one | `too many failed attempts - try again in 30 s`; no scrypt runs while locked |
| 6:45 | Tampering | edit one character of alice's `ciphertext` in `vault.json`, then `list` | GCM tag rejects it; no traceback (restore the file afterwards) |
| 7:15 | Hostile input | `... --user alice get '$(rm -rf ~)'`, `... --user '../x' list` | `invalid entry name (...)`, `invalid account name (...)` |
| 7:45 | Log | `cat pwman.log` and `grep -c <a password> pwman.log` | JSON lines with event, outcome, sid, source; 0 matches for any secret |
| 8:15 | Master password change | `... --user alice passwd` | old password rejected afterwards, records intact |
| 8:45 | Tests | `cd .. && python3 -m unittest` | 84 tests pass in about 1 s |
| 9:15 | Challenges | (slides) | Python memory, timing side channel, lockout design, concurrency |

Tip for the tampering step: make a copy first (`cp vault.json vault.bak`) and
restore it with `cp vault.bak vault.json`.

## Likely questions

- **Why no bcrypt hash of the master password?** scrypt is a password hash of the
  same family (OWASP lists both). Its output is used only as the AES key; the GCM
  tag proves the key is right. A stored hash would be a second offline target and
  add nothing.
- **Can a user read another user's entries?** Not cryptographically (different
  key per account) and not logically (owner check on every operation, tested
  with a foreign record injected into a session).
- **Is memory really wiped?** Every buffer pwman controls (`bytearray`) is zeroed
  and the tests check it; immutable `str` copies made by Python cannot be wiped.
  This is the main documented limitation.
- **What if two commands save at once?** An exclusive file lock serialises writes,
  and a session whose section changed in the meantime refuses to save instead of
  overwriting.
- **Why does the lockout reveal that an account exists?** After 5 failures, yes.
  Before that, unknown accounts and wrong passwords are indistinguishable by
  message and by time. The trade-off is documented in the report (4.4).
