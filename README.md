# KIAudit

**A local audit log of what AI agents do on a Mac.**

[Deutsch: LIESMICH.md](LIESMICH.md)

KIAudit records what AI agents such as Claude Desktop, Claude Code, Gemini CLI or Codex do on macOS: which files
they create, change or delete, which programs they start, which background items they register, and when their own
configuration changes (for example a new MCP server). It also keeps an inventory of background processes and
listening ports, and logs every command typed in the terminal. Warnings appear as macOS notifications, and a daily
report summarises the day.

It is built on Apple's Endpoint Security framework via `/usr/bin/eslogger`, runs as a root LaunchDaemon, uses
only the Python 3.9 standard library that ships with macOS, and never opens a network connection.

> **Status: experimental.** KIAudit has been tested by replaying real `eslogger` recordings and synthetic events
> (see [Tests](#tests)). It has been running on one real Mac since December 2026 (trial run). Expect rough edges. Read the code
> before you install anything that runs as root.

Code, comments and log output are in German. The documentation in `docs/` is in English; a German overview is in
[LIESMICH.md](LIESMICH.md).

## What it does

| Area | What is logged |
|---|---|
| Files | Creates, changes, renames and deletes by an agent, including its child processes. Atomic writes (temp file + rename) become one line. |
| Programs | Programs started by an agent or under a terminal app, with secrets in arguments replaced by `[ENTFERNT]`. |
| Terminal | Every typed command (zsh hook), matched against the program starts seen by Endpoint Security. Mismatches are flagged. |
| Background | Every 15 minutes: detached processes, agent processes (e.g. MCP servers), listening ports, LaunchAgents/Daemons, agent configuration. Changes go to a history log. |
| Sensitive paths | Writes to shell startup files, `~/.ssh`, `~/.aws`, LaunchAgents, `/opt/homebrew/` and similar. |
| Computer use | While Claude's computer-use helper runs, actions of GUI apps are marked as `Benutzer/<agent>?` (source «Computer Use?»), i.e. user or agent via computer use. |
| Warnings | Mass changes or deletions (per agent within 60 seconds), writes to sensitive paths, gaps in the event stream, an agent registering a background item, KIAudit being switched off. A possibly new AI agent is a HINWEIS (notice) in the system log, not a WARNUNG. |

Every log line has the same format:

```
Time | Level | Agent | Source | Action | Target | ID
2026-11-16 12:07:37 | INFO | claude-desktop | Browser-Download | heruntergeladen | ~/Downloads/Hello-World-master.zip | #13163
```

A raw log (`roh/*.jsonl`) holds a SHA-256 hash chain so that later edits can be detected with `kiaudit_pruefen.py`.

## How it works

```
launchd ─▶ kiaudit-starter (C, the only binary with Full Disk Access)
              └─▶ /usr/bin/python3 kiaudit_daemon.py
                     ├─▶ /usr/bin/eslogger  (Endpoint Security events as JSON)
                     ├─ process tree in memory, attribution to agent profiles
                     ├─ inventory thread (ps, lsof, launchctl) every 15 min
                     └─▶ /Library/Logs/KIAudit/  (root-owned, readable by admin group)

LaunchAgent (runs as the user) ─▶ kiaudit_mitteilung.py ─▶ terminal-notifier
zsh hook (root-owned file, sourced from ~/.zshrc) ─▶ ~/Library/Logs/KIAudit-zsh/
```

Each event is attributed in this order: the process itself matches an agent profile, its *responsible process*
matches (this is how writes from Claude's Linux VM are recognised), an ancestor in the process tree is an agent,
otherwise "user". Agent profiles live in `kiaudit/agenten.conf`; adding an agent means adding a JSON entry.

Details: [docs/architektur.md](docs/architektur.md) (architecture), [docs/messungen.md](docs/messungen.md)
(measurements that the design is based on), [docs/audit.md](docs/audit.md) (pre-installation audit and fixes).

## Requirements

- macOS 13 or later (`eslogger`), tested on macOS 27
- `/usr/bin/python3` (Xcode or Command Line Tools), `clang` and `codesign` to build the small starter binary
- An admin account to run the installer with `sudo`
- Optional: [`terminal-notifier`](https://github.com/julienXX/terminal-notifier) for clickable notifications

## Install

KIAudit runs as root. Install it only from a folder that no AI agent can write to, and verify the files first.

1. Clone the repository into a folder that is **not** shared with any agent:
   ```sh
   git clone https://github.com/ruifran/kiaudit.git
   cd kiaudit/kiaudit
   ```
2. Check the files and compare the checksum of the checksum file with the value below:
   ```sh
   shasum -a 256 -c PRUEFSUMMEN.sha256
   shasum -a 256 PRUEFSUMMEN.sha256
   ```
   SHA-256 of `kiaudit/PRUEFSUMMEN.sha256` for version 2c-15:
   `6267e7bb4a174c59134576a0211ebd0005c14df9277f082369840a4e6c9bf5d1`
   Compare it with a second source outside this repository (for example the value you noted when you
   reviewed this version). A checksum stored only next to the code protects against transfer errors, not against
   someone who can change the repository.
3. Dry run, changes nothing:
   ```sh
   sudo bash installieren.sh --nur-pruefen
   ```
4. Install. The script copies all files into a root-owned folder, verifies them there and installs only from that
   copy. Every step is explained and waits for Enter:
   ```sh
   sudo bash installieren.sh --pruefsumme <value from step 2>
   ```
5. Grant Full Disk Access to `kiaudit-starter` when the installer asks (System Settings → Privacy & Security).

Own sensitive paths (for example a private folder) go into `/Library/Application Support/KIAudit/agenten-lokal.conf`
(`{"heikle_pfade": ["~/Folder/"]}`). The installer creates it empty once and never overwrites it; updates replace
only `agenten.conf`. Reload the daemon afterwards with `sudo launchctl kickstart -k system/ch.kiaudit.daemon`.

After every macOS update, run a short function test: let an agent create a file in a shared folder and check that
it appears in `agenten/<name>/`. eslogger has no guaranteed output format; renamed fields would stop the analysis
silently (only a missing `global_seq_num` is detected).

Uninstall with `sudo bash deinstallieren.sh`. It asks whether to keep the logs.

## Tests

All tests run without root on macOS or Linux with Python 3.7 or later:

```sh
bash tests/alle_tests.sh
```

- Three real `eslogger` recordings, reduced and anonymised (`tests/aufnahmen/`), are replayed and compared with
  reference output (`tests/erwartet/`). The reduced recordings produce exactly the same logs as the originals.
- Synthetic core cases, the 2b features (zsh matching, inventory, daily report, retention), and one case per audit
  fix (`tests/test_2c.py`, 14 cases; all of them fail against the previous version 2b-1), plus 46 cases from
  the external reviews and operation in versions 2c-2 to 2c-15 ([docs/review-2026-12.md](docs/review-2026-12.md)).
  Each case fails against the version before its fix.
- A synthetic load test (`tests/lasttest.py`) checks throughput and that the process tree stays bounded. It does
  not replace a trial run on a real Mac.

The installer and the starter binary can only be tested on a real Mac.

## Limitations

- What Claude runs inside its Linux VM (commands, network) is invisible to macOS. Only file changes in shared
  folders are visible.
- Computer use can only be attributed by time window, because the controlled app writes the file itself.
- CLI agents are recognised by program path and arguments, optionally by code signature. A renamed binary without
  a matching signature counts as "user". Profiles may need updates when an agent changes its helpers or paths.
- Programs that an agent starts through launchd instead of as a child (`open`, `launchctl submit`) appear as
  "user". Measured in December 2026: no field points to the caller ([docs/messungen.md](docs/messungen.md)).
- Any process running as the user can read the logs (admin group) and tamper with the zsh hook. That can distort
  the matching of typed commands, not the program starts recorded by Endpoint Security.
- Under heavy load the Python analysis may fall behind; Endpoint Security then drops events. Gaps are reported,
  not prevented. KIAudit writes metrics every 10 minutes to measure this.
- The analysis runs as root with Full Disk Access; there is no privilege separation yet.
- The hash chain detects changes but does not prevent them: whoever has root can recompute it. Protection relies on
  agents not having root.
- eslogger's JSON format is not guaranteed by Apple. If fields are renamed in a macOS update, filtering and
  attribution can fail silently. Run a short function test after each update.
- Changes are seen when a file is closed. Writes through `mmap` or into files kept open for a long time can appear
  late or not at all.
- Notifications can be stopped by any process with user rights (`launchctl bootout`, Focus, notification
  settings). Stopping the service is reported in `WARNUNGEN.log`, muting is not.
- KIAudit only observes and warns. It does not block or undo anything.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

[GNU General Public License v3.0](LICENSE). You may use, study, change and share KIAudit; modified versions that
you distribute must be released under the same license.
