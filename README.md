# KIAudit

**A local audit log of what AI agents do on a Mac.**

[Deutsch: LIESMICH.md](LIESMICH.md)

KIAudit records what AI agents such as Claude Desktop, Claude Code, the Gemini app or Codex do on macOS: which files
they create, change or delete, which programs they start, which background items they register, and when their own
configuration changes (for example a new MCP server). It also keeps an inventory of background processes and
listening ports, and logs every command typed in the terminal. Warnings appear as macOS notifications, and a daily
report summarises the day.

It is built on Apple's Endpoint Security framework via `/usr/bin/eslogger`, runs as a root LaunchDaemon, uses
only the Python 3.9 standard library that ships with macOS, and never opens a network connection.

> **Status: experimental.** KIAudit has been tested by replaying real `eslogger` recordings and synthetic events
> (see [Tests](#tests)). Version 2c-22 runs on one real Mac, where it passed a trial run from 9 to 31 December 2026
> (see [Trial run](#trial-run)). Expect rough edges. Read the code before you install anything that runs as root.

Code, comments and log output are in German. The documentation in `docs/` is in English; a German overview is in
[LIESMICH.md](LIESMICH.md).

## Why

AI agents now edit files, run shell commands, install packages and add MCP servers on their own. Their chat
transcripts say what they *intended* to do; the operating system knows what actually happened. KIAudit writes down
the operating system's view, per agent, in plain text files you can read with `less` or `grep`, without sending
anything anywhere. It is meant for people who let agents work on their own Mac and want to be able to answer
"what did it touch?" afterwards.

## Example output

The lines below are made up for illustration, but use the real format and wording. Log text is German; the
translation of the key terms is in the comments.

`WARNUNGEN.log` (warnings, each one also triggers a macOS notification):

```
2026-12-10 14:21:07 | WARNUNG | claude-code | CLI | heikler Pfad: geändert | ~/.zshrc | #482113
2026-12-10 14:23:40 | WARNUNG | codex | Wächter | Massenlöschung: 50 Dateien in einer Minute |  |
2026-12-10 15:02:11 | WARNUNG | gemini-cli | CLI | LaunchAgent registriert | ~/Library/LaunchAgents/com.example.sync.plist → ~/code/sync/run.sh | #501877
2026-12-10 15:40:52 | WARNUNG | KIAudit | Daemon | Lücke im ES-Strom: 5 Ereignisse fehlen |  | #511020–511024
```

`heikler Pfad: geändert` = sensitive path changed, `Wächter` = watchdog, `Massenlöschung` = mass deletion,
`LaunchAgent registriert` = LaunchAgent registered, `Lücke im ES-Strom: 5 Ereignisse fehlen` = gap in the Endpoint
Security stream, 5 events missing. The ID column holds the `global_seq_num` of the event in the raw log.

`agenten/claude-desktop/2026-12-10.log` (everything one agent did):

```
2026-12-10 10:02:14 | INFO | claude-desktop | Shell | angelegt | ~/code/webapp/src/api.ts | #401233
2026-12-10 10:02:15 | INFO | claude-desktop | Shell | geändert | ~/code/webapp/package.json | #401240
2026-12-10 10:02:31 | INFO | claude-desktop | Shell | Sammel: 1840 Dateien (angelegt 1840) | ~/code/webapp/node_modules/ | #401251–403090
2026-12-10 10:05:02 | INFO | claude-desktop | Rückkopie | angelegt | ~/code/webapp/README.md | #403311
2026-12-10 10:07:45 | INFO | claude-desktop | Browser-Download | heruntergeladen | ~/Downloads/dataset.zip | #403590
```

`Shell` = written from Claude's Linux VM, `Rückkopie` = copied back from the cloud by the app, `angelegt` /
`geändert` = created / changed, `Sammel` = many files grouped into one line.

`tagesbericht/2026-12-10.md` (daily report at 20:00, only on days with agent activity, shortened):

```markdown
# KIAudit Tagesbericht 10.12.2026

Zeitraum: 09.12.2026 20:00 bis 10.12.2026 20:00

Kurz: claude-code: 1 Datei, 0 Programme; claude-desktop: 1846 Dateien, 3 Programme; codex: 212 Dateien, 0 Programme; gemini-cli: 2 Dateien, 0 Programme; 4 Warnungen; Überwachung mit Lücken

Überwachung: mit Lücken: 1 Lücke (5 Ereignisse fehlen) (Einzelheiten unter «KIAudit selbst»)

## Agenten

**claude-desktop**: 9 Zeilen
- Dateien: angelegt 1843, geändert 3
- Programmstarts: 3
- Einzelheiten: agenten/claude-desktop/

## Warnungen (4)

- 10.12. 14:21 claude-code, CLI: heikler Pfad: geändert ~/.zshrc
- 10.12. 14:23 codex, Wächter: Massenlöschung: 50 Dateien in einer Minute
- 10.12. 15:02 gemini-cli, CLI: LaunchAgent registriert ~/Library/LaunchAgents/com.example.sync.plist → ~/code/sync/run.sh
- 10.12. 15:40 KIAudit, Daemon: Lücke im ES-Strom: 5 Ereignisse fehlen

## Hintergrund-Inventar (2 Änderungen)

- 10.12. 10:15 claude-code Konfiguration geändert: ~/.claude.json (mcpServers neu: web)
- 10.12. 15:15 unbekannt launchd-Datei neu: ~/Library/LaunchAgents/com.example.sync.plist (com.example.sync → ~/code/sync/run.sh)
```

`Überwachung: mit Lücken` = monitoring with gaps, `mcpServers neu: web` = new MCP server "web",
`launchd-Datei neu` = new launchd file (`unbekannt`: the inventory does not know who added it).
The mass deletion line names the threshold (50), not the number of files.

## Trial run

KIAudit has run on the author's Mac (macOS 27, one admin account plus a second test account) since 9 December
2026 (installed that day), with Claude Desktop, Claude Code, the Gemini app with Google Antigravity, and Ollama
installed, and Hermes Agent since 23 December. The logs were checked every few days with
`tests/werkzeuge/probebetrieb.py` (almost daily in the first week). The trial run passed on 31 December, after seven
days in a row without an unexplained warning, with gaps only right after waking from sleep and an intact hash chain.
The check now runs once a week. What happened:

- **A new agent was recognised without a new profile.** When Google Antigravity ran on the Mac to review KIAudit,
  its helper (`agy` inside the Gemini app) was attributed to the Gemini app's profile from the first event. Its own
  working files below `~/.gemini/antigravity/` first raised warnings; since 2c-16 they count as its own operation,
  while writes to its settings (`~/.gemini/config/`, sandbox profiles) still raise a warning.
- **An agent without a profile counts as the user.** Hermes Agent runs its gateway as a background service through
  launchd, not under its app, and was logged as "user" for its first week. Since 2c-21 it has its own profile.
- **False alarms showed up quickly and were fixed.** A shell started by Claude Desktop touched KIAudit's own
  terminal log and raised a warning; closing a terminal window raised a notice about the zsh hook; the Gemini app
  clearing its Google caches looked like a mass deletion; each write of `claude_desktop_config.json` produced two
  notices. Each was fixed within a day, with a test case that fails against the previous version
  (2c-17 to 2c-20, see [CHANGELOG.md](CHANGELOG.md)).
- **Gaps are reported, not hidden.** After waking from sleep, especially with a login, Endpoint Security drops
  events (up to about 145,000 at once). These gaps appear in the logs; the check matches them with wake times
  from `pmset -g log`. A few series of gaps came without a wake, for example on 16 December: a burst of file events and program
  starts by Claude Code cost about 10,700 events, although the daemon itself kept up.
- **Updating KIAudit pauses the log.** The installer stops the daemon and then waits for Enter at each step. During
  the update to 2c-22 it was left waiting, and 36 minutes were not logged (see [Update](#update)).
- **Working with Claude Code produces many warnings.** On the first full working day with Claude Code
  (16 December) about 200 warnings came up, mostly its own files below `~/.claude/` (sessions, history, caches). They
  are deliberately not silenced.
- **Load.** The busiest 10 minutes had about 3.1 million events (25 December); the daemon handled that without a gap,
  with about 35 MB of memory. Shortly after midnight on
  18 and 20 December the queue was briefly full (2,000 blocks); no events were lost through this.
- **First macOS update.** On 15 December the Mac updated itself overnight from macOS 27.2.1 to 27.3. KIAudit
  logged the restart as a 7-minute interruption and started again on its own. The function test after the update
  (see [Install](#install)) was green: a file created by Claude was still attributed to
  `claude-desktop`, and the hash chain was intact.
- **External reviews.** Besides Claude, which wrote most of the code, ChatGPT, Mistral, Gemini, DeepSeek and
  Google Antigravity reviewed or tested it; their findings are in [docs/review-2026-12.md](docs/review-2026-12.md).

It has not yet caught an agent doing something unexpected. That is the point of a log, but it also means the
warnings have so far mostly been tested by tests, not by real incidents.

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
otherwise "user". Agent profiles live in `kiaudit/agenten.conf`; adding an agent means adding a JSON entry. Shipped
profiles: Claude Desktop, Claude Code, Gemini app (with Antigravity), Gemini CLI, Codex, GitHub Copilot (app and CLI),
Hermes Agent, aider and Ollama (inventory only). Only some of them have been measured on a real Mac, see
[docs/messungen.md](docs/messungen.md).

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
   SHA-256 of `kiaudit/PRUEFSUMMEN.sha256` for version 2c-22:
   `7919d1fcc28af6011b9d6b667f6a35a658776656733253e9d3fdfab494123a5a`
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

### Update

Run `git pull`, then steps 2 to 4 again with the new checksum. The installer stops the running daemon and starts the
new version at the end; nothing is logged in between. Go through the steps without a break and check that the script
reaches the end.

## Tests

All tests run without root on macOS or Linux with Python 3.7 or later:

```sh
bash tests/alle_tests.sh
```

- Three real `eslogger` recordings, reduced and anonymised (`tests/aufnahmen/`), are replayed and compared with
  reference output (`tests/erwartet/`). The reduced recordings produce exactly the same logs as the originals.
- Synthetic core cases, the 2b features (zsh matching, inventory, daily report, retention), and one case per audit
  fix (`tests/test_2c.py`, 14 cases; all of them fail against the previous version 2b-1), plus 59 cases from
  the external reviews and operation in versions 2c-2 to 2c-22 ([docs/review-2026-12.md](docs/review-2026-12.md)).
  Each case fails against the version before its fix.
- A synthetic load test (`tests/lasttest.py`) checks throughput and that the process tree stays bounded. It does
  not replace a trial run on a real Mac.

The installer and the starter binary can only be tested on a real Mac.

For regular checks, `tests/werkzeuge/probebetrieb.py` summarises the logs since its last run (at most 7 days; use
`--tage` for a longer period): daemon and eslogger health, hash chain, warnings marked «NEU» (new: not seen in the
7 days before), gaps compared with wake times from `pmset -g log`, notices, terminal, busiest folders and a per-day
trend. It only reads, needs no sudo (admin account) and writes the summary to
`~/Projekte/KIAudit-Archiv/probebetrieb/` (`--ausgabe`). It is not part of the installation.
Everything that needs a look is listed at the top under «Zu prüfen» (to check). Because agents may be able to write to
that folder, the script never follows a symlink there and flags a marker (`letzter-lauf.txt`) that does not match the
last saved summary.

```sh
/usr/bin/python3 -I tests/werkzeuge/probebetrieb.py
```

## Limitations

In short, KIAudit is **not**:

- **a sandbox or blocker.** It observes and warns afterwards; it does not stop, block or undo anything.
- **tamper-proof against root.** The hash chain shows changes, but whoever has root can rewrite it. Never give an
  agent root or passwordless `sudo`.
- **a network monitor.** It opens no connections and records none. Use a separate firewall (for example LuLu).
- **a transcript of the conversation.** It sees processes and files, not prompts, answers or the agent's reasoning.
- **complete for every agent.** Agents in a browser or editor cannot be told apart from the user, and what runs
  inside Claude's Linux VM is invisible apart from file changes in shared folders.
- **tested on many Macs.** So far it runs on one Mac. Reports from other setups are welcome.

In detail:

- What Claude runs inside its Linux VM (commands, network) is invisible to macOS. Only file changes in shared
  folders are visible.
- Computer use can only be attributed by time window, because the controlled app writes the file itself.
- CLI agents are recognised by program path and arguments, optionally by code signature. A renamed binary without
  a matching signature counts as "user". Profiles may need updates when an agent changes its helpers or paths.
- Programs that an agent starts through launchd instead of as a child (`open`, `launchctl submit`) appear as
  "user". Measured in December 2026: no field points to the caller ([docs/messungen.md](docs/messungen.md)).
- Any process running as the user can read the logs (admin group) and tamper with the zsh hook. That can distort
  the matching of typed commands, not the program starts recorded by Endpoint Security.
- Under heavy load the Python analysis may fall behind; Endpoint Security then drops events. Short bursts (waking
  from sleep, an agent starting hundreds of programs) can cause drops even when the analysis keeps up. Gaps are
  reported, not prevented. KIAudit writes metrics every 10 minutes to measure this.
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
