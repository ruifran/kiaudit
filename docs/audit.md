# Audit before installation

On 16 November 2026, version 2b-1 was read and checked in full before its first installation (pyflakes, vermin,
shellcheck, replaying the recordings, reproducing individual findings with the daemon code). Version 2c fixes most
findings. For each fix there is a case in `tests/test_2c.py`. Against 2b-1 all cases fail, so the tests detect the
bugs.

Severity: H = high, M = medium, L = low.

| Finding | Description | Status |
|---|---|---|
| H1 | The list of own helper processes was never cleared. After PIDs wrapped around, other processes with an old PID were ignored completely. | fixed: the pid is released on `exit` (and on a new `fork`) |
| H2 | `sudo bash installieren.sh` ran from a folder that agents are allowed to write to. | fixed: copy into a root-owned folder, check against `PRUEFSUMMEN.sha256`, install only from the copy. Can only be checked on the Mac, no automated test |
| H3 | Writes by Claude.app to `claude_desktop_config.json` and `Claude Extensions/` counted as the app's own housekeeping. A new desktop extension (MCP server) went unnoticed. | fixed: `beobachten_pfade` (HINWEIS), the inventory compares names in configuration folders |
| M1 | Any process with user rights could switch off the notification service unnoticed. | fixed: inventory watchdog, WARNUNG on `launchctl` with «kiaudit», the state folder is a sensitive path |
| M2 | Sensitive paths were missing (`/opt/homebrew/`, `~/.local/bin/`, `~/.condarc`, `~/.config/gh/`), `/etc/` never took effect. | fixed; reports are summarised per area so that e.g. `brew upgrade` does not produce hundreds of lines |
| M3 | «Interner Fehler» (internal error) without a rate limit. | fixed: at most 5 per hour, the rest counted |
| M4 | False WARNUNG «Rohprotokoll verändert» (raw log modified) after every unclean shutdown. | fixed: look for the state hash in the file; half lines with an entry `abbruch`, `kiaudit_pruefen.py` accepts them |
| M5 | Dependency on `/usr/bin/python3` (Xcode licence after updates). | open; the installer checks before installing, the shared dependency with the notification service is documented (2c-6) |
| M6 | The gap check depended on eslogger's exact text format. | fixed: regex allowing spaces, WARNUNG after 100 events without a sequence number |
| L1 | Retention deleted before recording the hash. | fixed |
| L2 | Queue of 200,000 lines (up to about 400 MB RAM on backlog). | fixed: 20,000 lines; since 2c-10 at most 2,000 blocks of up to 16 KB |
| L3 | The notification service wrote its state every 5 s. | fixed: only on change |
| L4 | The osascript fallback showed umlauts as `\u` sequences. | fixed |
| L5 | A clock jump back across midnight produces a false chain error. | open (rare) |
| L6 | `launchctl print \| grep -q` with `pipefail` could wrongly report «läuft nicht» (not running). | fixed |
| L7 | `deinstallieren.sh` deleted the last hash. | fixed: saved next to the logs |
| L8 | At system startup the first user from uid 501 counts as the user. | open (no problem with a single account) |

Also in 2c:

- Narrower pattern for browser downloads (exactly 6 characters after the prefix). Before, settings files of the
  app could appear as downloads.
- Separate write path «App (atomar)» (app, atomic) for Claude.app's atomic writes.
- Narrower copy-back pattern (6 characters).
- Removed: `/etc/` and duplicate KIAudit paths in `heikle_pfade`, unused variable in the installer.

Not yet cleaned up: inactive signals (`unified_log`, `es_prozess`) and `Inventar.letzte`.

## Limits

See [architektur.md](architektur.md#limits).
