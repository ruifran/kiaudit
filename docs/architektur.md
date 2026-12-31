# Architecture

Status: version 2c-22. Short summary in the [README](../README.md).

Code, comments and log output are in German. German terms that appear in logs or in `agenten.conf` are quoted
verbatim, with a translation in parentheses where it helps. The log levels are `INFO`, `HINWEIS` (notice) and
`WARNUNG` (warning).

KIAudit logs what AI agents do on a Mac: file changes, program starts, background items, changes to their own
configuration. In addition it keeps an inventory of background processes and records all commands typed in the
terminal. It is based on Apple's Endpoint Security via `/usr/bin/eslogger`.

Principles:

- A LaunchDaemon runs as root. No agent gets root.
- macOS's `/usr/bin/python3` (3.9), standard library only, no network connections.
- Log and warn only. KIAudit blocks nothing and undoes nothing.
- No screenshots, no conversation content.

## Files and locations

| File | Location on the Mac | Permissions |
|---|---|---|
| `kiaudit-starter` (from `kiaudit-starter.c`) | `/Library/Application Support/KIAudit/bin/` | root:wheel 0755, ad-hoc signed |
| `kiaudit_daemon.py`, `kiaudit_zusatz.py`, `kiaudit_pruefen.py`, `kiaudit_mitteilung.py` | `/Library/Application Support/KIAudit/bin/` | root:wheel 0644 |
| `agenten.conf` (JSON), `kiaudit.zsh` (hook) | `/Library/Application Support/KIAudit/` | root:wheel 0644 |
| `zustand.json` (last hash), `zusatz.json`, `inventar.json` | `/Library/Application Support/KIAudit/` | root 0600 |
| `ch.kiaudit.daemon.plist` | `/Library/LaunchDaemons/` | root:wheel 0644 |
| `ch.kiaudit.mitteilung.plist` (runs as the user) | `/Library/LaunchAgents/` | root:wheel 0644 |
| Logs | `/Library/Logs/KIAudit/` | root:admin 0750/0640 |
| Transport file of the zsh hook | `~/Library/Logs/KIAudit-zsh/befehle.tsv` | user, folder 0700 |
| State of the notification service | `~/Library/Application Support/KIAudit-Mitteilung/stand.json` | user |

The notification service deliberately lives in `/Library/LaunchAgents/` and not in `~/Library/LaunchAgents/`:
there, any process with user rights could remove it.

## Startup and Full Disk Access

`launchd` → `kiaudit-starter` → `/usr/bin/python3 -I -B kiaudit_daemon.py` → `/usr/bin/eslogger`

eslogger requires Full Disk Access for the responsible process. That is `kiaudit-starter`, a small C program that
only starts the daemon, forwards signals and keeps running itself. This way only this program gets Full Disk
Access, and not `python3`, which could run any script at all. The ad-hoc signature depends on the program's
content. `installieren.sh` therefore only rebuilds the starter if `kiaudit-starter.c` has changed; otherwise Full
Disk Access would have to be granted again.

## Processing in the daemon

1. eslogger subscribes to `create`, `rename`, `unlink`, `close`, `clone`, `copyfile`, `link`, `truncate`, `exec`,
   `fork`, `exit`, `btm_launch_item_add/remove`, `tcc_modify` (only those that `eslogger --list-events` knows).
2. Prefilter without JSON parsing: lines with `"modified":false` (about 90 % of the stream) are only counted.
   `global_seq_num` is read beforehand with a regex, so the gap check covers the whole stream.
3. `fork`/`exit` maintain a process tree in memory. At startup it is filled from `ps` and libproc. Each node
   remembers its parent at start and that parent's agent, even if the process is later reparented to launchd.
   Each node carries the `pidversion` from the `audit_token` (2c-3). `exec` increments it (measured). If an event
   arrives with a known pid but a different version, without a `fork` or `exec` having been seen (after a gap), it
   counts as a new process and does not inherit the agent label of the old one. Since 2c-4 only if the program or
   the parent process also differ (parent process since 2c-5 via `original_ppid`, which stays the same when the
   process is reparented to launchd; if it is missing, via `ppid`): a failed or rejected `exec` also increments
   the version, without an event (Apple forum, thread 759939). Every version change is counted.
4. Own processes (daemon, eslogger, the inventory's `ps`/`lsof`/`launchctl` and their children) are discarded.
   When such a process ends, its pid is released again (2c, finding H1).
5. Attribution per event, in this order:
   1. the process itself matches an agent profile (a recognised CLI agent takes precedence over a desktop app, 2c-4),
   2. the *responsible process* matches (this is how Claude's Linux VM is recognised),
   3. an ancestor in the process tree is an agent (source `CLI` for a CLI agent, «Kindprozess» (child process) for a
      desktop app),
   4. otherwise «Benutzer» (user) (source «Terminal» if the responsible process is a terminal app).
6. Kept are: everything from agents; program starts under a terminal; writes by the user to sensitive paths;
   deleting or renaming files that an agent wrote; background items; TCC changes; access by other processes to
   KIAudit's own files (always WARNUNG). The rest is discarded.
7. Main loop: fetch the hook file every 2 s; the inventory thread delivers a snapshot every 15 min.; on every tick
   the zsh matching, once a day retention, from 20:00 the daily report.

## Agent profiles (`agenten.conf`)

Classes:

- **desktop**: desktop app, recognised by signing_id or app path. Several write paths possible. The team_id no
  longer counts since 2c-4 (the field `team_ids` remains in the profile as information): Anthropic signs Claude
  Desktop and Claude Code with the same team ID `Q6L2SF6YDW`. Claude Code has the signing ID
  `com.anthropic.claude-code` (measured on 9 December 2026, see `messungen.md`) and its own pattern in the profile
  `claude-code`.
- **cli**: CLI agent, recognised by exec patterns (program and arguments, e.g. `node …/@google/gemini-cli`).
  The agent label is inherited by all children in the process tree. A pattern can contain `programm_regex`,
  `arg_regex`, `signing_ids` and `team_ids`; all given parts must match (2c-2). On `exec`, ES reports the resolved
  path, so for Claude Code from the native installer `~/.local/share/claude/versions/<version>` instead of
  `~/.local/bin/claude`.
  Since 2c-21 a desktop profile can carry such patterns too. `hermes` needs them: launchd starts its gateway through
  `osascript`, so neither the responsible process nor the parent is the app.
- **modellserver** (model server): local model server, inventory only.

Own additions go into `agenten-lokal.conf` next to `agenten.conf` (2c-13). It may only contain `heikle_pfade` (a
list of paths), which are added to those from `agenten.conf`. The installer creates it empty once and never
overwrites it, so private paths survive updates and stay out of the repository. If the file is broken, a symlink,
or (when running as root) not owned by root or writable by others, the daemon ignores it and reports a WARNUNG.

Shipped: `claude-desktop`, `github-copilot` (detection only), `gemini-desktop` (Google's Gemini app for macOS,
since 2c-14), `hermes` (Hermes Agent by Nous Research, since 2c-21), `claude-code`, `gemini-cli`, `codex`,
`copilot-cli`, `aider`, `ollama`. A new agent is a new entry.

Per profile:

- `eigenbetrieb_pfade` (the app's own housekeeping): caches, settings, logs of the app. Only counted (one summary
  line per minute in the raw log), not logged individually.
  Housekeeping never hides a write to a sensitive path, with one exception:
- `eigenbetrieb_heikel` (2c-15): housekeeping of this agent under a sensitive path, e.g. the logs, conversation
  data and summaries that Antigravity (`agy`) keeps under `~/.gemini/antigravity/` (the whole folder since 2c-16).
  Measured in the trial run: without this list one WARNUNG per minute. Settings such as `~/.gemini/settings.json`,
  `~/.gemini/config/` and `~/.gemini/GEMINI.md` stay sensitive, and the exception applies only to this agent. A path
  that is also in `beobachten_pfade` stays sensitive (2c-16).
- `beobachten_pfade` (paths to watch, 2c, H3): paths inside the housekeeping area that are still reported as
  HINWEIS, e.g. `claude_desktop_config.json` (MCP servers) and `Claude Extensions/`.
  The HINWEIS stands once, in the system log; the agent log lists the write as INFO (2c-18). An atomic write
  (temporary file and rename) gives one line «Agenten-Konfiguration: überschrieben» with the file's name, and the
  daily report merges identical lines into one with a count.
- `konfig`: configuration files and folders for the inventory. For JSON with `json_schluessel` only these keys
  are compared and only names are shown (e.g. MCP server names, without arguments and tokens).

Agents in a browser or in an editor cannot be separated from the user and appear as browser or editor.

### Write paths of Claude Desktop

Measured in the recordings from [messungen.md](messungen.md):

| Write path | Detection |
|---|---|
| Shell | process `com.apple.Virtualization.VirtualMachine`, ppid 1, responsible process = Claude.app |
| Browser download | Claude.app itself, temp file `.Q6L2SF6YDW.com.anthropic.claudefordesktop.<6 characters>` |
| App (atomic) | Claude.app, temp file `.Q6L2SF6YDW.com.anthropic.claudefordesktop.<name>.<6 characters>` (2c) |
| Copy back | Claude.app, temp file `.<name>.<pid>.<6 characters>.tmp` + rename |
| Child process | via the process tree (Claude starts children via `Contents/Helpers/disclaimer`, e.g. local MCP servers) |
| App | everything else from Claude.app |

In the logs the write paths appear under their German names: `Shell`, `Browser-Download`, `App (atomar)`,
`Rückkopie`, `Kindprozess`, `App`.

Atomic writes (temp file + rename) are combined into one line in the readable log.

## Computer Use

When an app controlled by Claude (e.g. TextEdit) writes, macOS only sees the app. The event contains no direct
link to Claude. KIAudit therefore works with a time window:

- Signal: Claude starts `Claude.app/Contents/Helpers/app-cu-helper`. Window = run time of the helper + 120 s.
- Within the window, files that GUI apps write in the home folder (outside `~/Library`), app starts, program
  starts in the terminal and typed commands are marked as «Benutzer/claude-desktop?» (user or claude-desktop?).
  Since 2c-13 this also applies to writes to sensitive paths anywhere (e.g. `~/Library/LaunchAgents/`); these are
  a WARNUNG in `WARNUNGEN.log`.
- Limit: actions before the helper starts do not fall into the window.

## Readable logs

Uniform line format:

```
Zeit | Stufe | Agent | Quelle | Aktion | Ziel | ID
2026-11-16 12:07:37 | INFO | claude-desktop | Browser-Download | heruntergeladen | ~/Downloads/Hello-World-master.zip | #13163
```

The column names mean: time | level | agent | source | action | target | ID.

Levels: INFO, HINWEIS (notice), WARNUNG (warning). ID = `#global_seq_num` or a range.

```
/Library/Logs/KIAudit/
  WARNUNGEN.log                 all WARNUNG lines, continuous
  agenten/<name>/JJJJ-MM-TT.log per agent, summarised per minute
  terminal/JJJJ-MM-TT.log       typed commands and program starts under a terminal
  hintergrund/AKTUELL.md        inventory, current state
  hintergrund/verlauf.log       changes to the inventory
  system/JJJJ-MM-TT.log         daemon, gaps, sensitive paths, Computer Use
  tagesbericht/JJJJ-MM-TT.md    daily report
  roh/JJJJ-MM-TT.jsonl          raw log with hash chain
```

(`JJJJ-MM-TT` = `YYYY-MM-DD`.)

Agent lines are buffered per minute: atomic write → one line, summary lines from 20 files per folder and minute,
leftover temp files as «angelegt» (created). Passwords and tokens in command lines are replaced by `[ENTFERNT]`
(removed) (rules in `argumente_entfernen_regex`).

## Raw log and hash chain

`roh/JJJJ-MM-TT.jsonl` (local date), abbreviated fields. Each line carries
`h = sha256(h of the previous line + line without h)`. The header line of each file refers to the last hash of the
previous file. Files older than yesterday are compressed with gzip. `kiaudit_pruefen.py` checks the whole chain.

Unclean shutdown (2c, M4): the state is saved every minute. If, after a crash, the saved hash is found further up
in the same file, the daemon reports a HINWEIS «nicht sauber beendet» (not shut down cleanly) instead of a
WARNUNG. A half-written last line is completed and followed by an entry `abbruch` (abort). `kiaudit_pruefen.py`
accepts exactly this pattern.

The hash chain shows later modifications. It does not prevent them: whoever has root can recompute the chain.
Real protection only comes from a copy outside the Mac (e.g. syslog to a NAS, not built yet).

## Watchdogs

- Gap in `global_seq_num` → WARNUNG; counter restart → HINWEIS; the same number twice → only counted
  (`seq_doppelt`, 2c-3); eslogger ends → WARNUNG and restart.
- Restart of the daemon after more than 2 min. without a raw line → «Überwachung unterbrochen: X Min.»
  (monitoring interrupted: X min., 2c-3), INFO after a clean stop (Mac off, daemon stopped), HINWEIS after a crash.
  Sleep does not trigger this, because the daemon keeps running during sleep.
- `WARNUNGEN.log` larger than `warnungen_log_hinweis_mb` (20 MB) → HINWEIS, once a day (2c-3).
- At startup the last raw line lies more than 2 min. in the future → HINWEIS «Uhr zurückgestellt?» (clock set
  back?, 2c-4).
- Log folder checked at startup and every 10 min. (2c-4): not a symlink, owned by root, the same folder since
  startup, parent folder owned by root and not writable by group or others. Otherwise WARNUNG, once a day. The
  installer aborts in the same case. On macOS `/Library/Logs` is `root:wheel 755`.
- 100 events in a row without `global_seq_num` → WARNUNG «Lückenprüfung ausgesetzt» (gap check suspended, 2c, M6).
- Mass change ≥ 500, mass deletion ≥ 50 within 60 seconds per agent (sliding window since 2c-15; moving to the
  Trash counts as deletion, deleting temporary files of atomic writes does not) → WARNUNG.
- An agent writes to a sensitive path → WARNUNG (one per agent, area and minute, 2c) or registers a background
  item → WARNUNG.
- `launchctl bootout/unload/disable/remove/kill/stop` with «kiaudit» in the command → WARNUNG (2c, M1).
- Storage: total > 2 GB or today's raw log > 200 MB → WARNUNG; one event type > 10× average → HINWEIS.
- Program with an AI characteristic (team ID or name) but without a profile → HINWEIS «möglicher neuer Agent»
  (possible new agent).
- «Interner Fehler» (internal error) at most 5× per hour as WARNUNG, the rest is counted (2c, M3).
- Queue between eslogger and processing half full → HINWEIS «Rückstau» (backlog) (at most once per hour, 2c-2). Since
  2c-10 the reader takes eslogger output in blocks of up to 16 KB (whole lines only); the queue holds at most 2000 blocks.
- eslogger runs in its own process group (2c-11). eslogger hides events from processes in its own process group
  (man eslogger) but still uses up their `global_seq_num`. Started in the daemon's group, it turned the daemon's own
  activity (inventory, start-up) into «Lücke im ES-Strom» (gap in the ES stream) warnings. The daemon filters its own
  processes itself (`eigene_pids`, inherited through fork).

## Metrics (2c-2)

Every 10 minutes the daemon writes an entry `kennzahlen` (metrics) to the raw log, and once per hour a line to the
system log:

| Field | Meaning |
|---|---|
| `ereignisse_10min` | ES events read in the last 10 minutes, including the prefilter |
| `gelesen`, `behalten` | totals read and kept since startup |
| `luecke_ereignisse` | total of missing `global_seq_num` since startup |
| `baum`, `agent_pfade`, `zsh_offen`, `zsh_es` | size of the structures in memory |
| `versionswechsel` | events with a different `pidversion` without `fork`/`exec` (2c-3) |
| `prozess_ersetzt` | of these, treated as a different process because the program or parent process also differ (2c-4) |
| `rss_max_mb`, `cpu_s` | peak memory and CPU time used by the daemon (live only) |
| `warteschlange` | blocks of eslogger output waiting for processing (live only, at most 2000) |

This makes it possible to check during the trial run whether memory and load stay stable and whether gaps coincide
with load peaks. `tests/lasttest.py` checks throughput and the size of the process tree with an artificial stream.

## Inventory (every 15 min.)

A thread only collects (`ps`, `lsof` for TCP LISTEN and UDP, `launchctl list` for system and user, files).
Evaluation happens in the main loop, because it needs the process tree.

- Detached processes (ppid 1, excluding system paths), agent processes (excluding app helpers, e.g. MCP servers),
  listening ports, launchd files, agent configuration, open apps.
- Launcher: launchd label, otherwise the parent process at start, otherwise «abgekoppelt, Starter unbekannt»
  (detached, launcher unknown).
- Configuration folders: count, size, newest file and now the names of the first level (2c, H3). A new desktop
  extension thus appears as «Konfiguration geändert (neu: …)» (configuration changed (new: …)).
- Notification service watchdog (2c, M1): if the Dock is running (graphical session) but no
  `kiaudit_mitteilung.py`, a WARNUNG follows.
- Changes → `verlauf.log`, state → `AKTUELL.md`.

## zsh hook and matching

- The daemon reads the transport file relative to the opened folder (`dir_fd`, 2c-2): the folder is opened once
  without following symlinks and its owner is checked; renaming, reading and deleting then go through this
  descriptor. A symlink smuggled in later no longer affects other folders.
- The hook is owned by root in `/Library/Application Support/KIAudit/kiaudit.zsh` and is sourced from `~/.zshrc`.
  It starts no external programs, so that it does not create program starts itself.
- Two lines per command: B (number, kind of the first word, folder, command as typed) and E (exit code).
- The daemon matches the ES program starts under a terminal to the typed commands. One line per command, e.g.
  `eingegeben (Exit 0, 6.0 s, ES: 31 Programme (make, cc))` (typed (exit 0, 6.0 s, ES: 31 programs (make, cc))).
- HINWEIS on: an external command without a program start, a command during Computer Use, a login shell without
  the hook, a shell whose hook has gone silent.
- A command is evaluated after its E line (+ 2 s), at the latest after 15 s («läuft noch», still running).
  Programs that a still running command starts later appear as «gestartet (während Befehl N läuft)» (started
  while command N is running) for up to `befehl_max_sekunden` (3600 s) and do not count as programs without a
  typed command (2c-13, B3).
- Limit: any process with user rights can write lines to the transport file or switch off the hook. Endpoint
  Security remains authoritative; the hook provides the exact wording and shows discrepancies.

## Daily report and notifications

- Daily report every day from 20:00 (caught up if the Mac was asleep), only on days with agent activity.
- Header line «Überwachung» (monitoring, 2c-3): «lückenlos» (complete) or «mit Lücken: …» (with gaps: …) (gaps
  with the number of missing events, interruptions after a crash, eslogger restarts, suspended gap check). Times
  when the Mac was off are shown in brackets and do not count as a gap. If there are gaps, this also appears in the
  summary of the notification.
- `kiaudit_mitteilung.py` runs as the user: new warnings (bundled, at most every minute), new daily report, daemon
  has not written for 5 min. Via `terminal-notifier`, otherwise `osascript`. The state is only saved when it
  changes (2c, L3).

## Retention

Raw log 90 days, readable daily files 365 days, `WARNUNGEN.log` unlimited. Before deleting old raw files, the daemon
records their last hash in the entry `aufbewahrung` (retention) and saves it (2c, L1). This keeps the chain
verifiable even if the daemon aborts while deleting.

## Installation

`installieren.sh` (2c, H2):

1. Copies all files into a folder under `/private/var/root` that only root can write to.
2. Checks them there against `PRUEFSUMMEN.sha256` and shows the checksum of this file. It is compared with an
   independent source (README on GitHub or `--pruefsumme <value>`).
3. Installs only from this verified copy. Whatever is changed in the source folder afterwards has no effect.

Then step by step with explanations: prerequisites, folders, starter, files, hook line in `~/.zshrc`, Full Disk
Access (by hand), notification service, daemon (in this order since 2c-13, so that the first inventory does not
report a missing notification service), check of the hash chain. `--nur-pruefen` (check only) changes
nothing.

An update runs the same script. It stops the daemon before it copies the files and waits for Enter at every step, so
nothing is logged until the new daemon starts. The interruption appears in the system log.

`deinstallieren.sh` removes everything and saves the last hash next to the logs, in case they are kept (2c, L7).

## Limits

- What Claude runs in its Linux VM (commands, network) is invisible to macOS. Only file changes in shared folders
  are visible.
- Computer Use only via a time window.
- CLI agents are recognised by program path and arguments, optionally also by signature. A renamed program, or one
  copied to another location, without a matching signature counts as «Benutzer» (user). After agent updates (new
  helpers, other paths) profiles can become outdated.
- If an agent starts a program via launchd instead of as a child (e.g. `open -a Terminal skript.command`,
  `launchctl submit`), launchd is the parent process, and the *responsible process* is not the agent. The
  resulting process then appears as «Benutzer» (user). Only the call of `open` or `launchctl` under the agent
  remains visible. Measured in December 2026: no field points to the caller, see
  [messungen.md](messungen.md#6-start-via-launchd-december-2026).
- Processes with user rights can read the logs (group admin).
- The daemon and the notification service both run with `/usr/bin/python3`. If python3 does not start (e.g. Xcode
  licence not accepted after an update), both fail, and no notification arrives. The installer checks python3
  before installing; in operation, only an independent receiver (NAS syslog, phase 4) notices the missing pulse.
- The daemon opens its log files by path. The permissions of `/Library/Logs` (root only) protect against the folder
  being swapped; KIAudit checks this and warns, but does not write via `dir_fd` (2c-4).
- The zsh hook runs in the user context: any process with user rights can switch it off or write false lines to
  the transport file and so falsify the matching of typed commands. The program starts from Endpoint Security are
  not affected.
- Load peaks: if the Python processing cannot keep up, eslogger slows down and Endpoint Security drops events. This
  is reported as a gap, but not prevented. In the trial run the daemon kept up even at about 3.1 million events in
  10 minutes; the gaps came from Endpoint Security itself, after a wake or in short bursts by an agent
  ([messungen.md](messungen.md#10-trial-run-december-2026)).
- Processing runs as root with Full Disk Access (inherited from the starter). Input from the user's home folder is
  read without following symlinks, but there is no privilege separation.
- Protection against forgery relies on agents not having root.
- eslogger's JSON format is not guaranteed. A renamed field (`modified`, `responsible_audit_token`) would make
  filtering or attribution fail silently; only a missing `global_seq_num` is detected. Function test after each
  macOS update.
- File changes are seen on `close` with `modified`. Writes via `mmap` or into files that stay open appear late or
  not at all.
- Moving files to the Trash is a `rename`. Since 2c-13 it appears as «in den Papierkorb» (to the Trash) and counts
  towards mass deletion.
- Notifications can be stopped or muted by any process with user rights. Stopping (`launchctl bootout`) is reported
  in `WARNUNGEN.log` at the next inventory, muting (Focus, notification settings) is not.
- A CLI agent that was already running when the daemon started is known from `ps` only, without signature; a
  profile that matches only by signature does not recognise it until its next `exec`.
- KIAudit only reports after something has happened. It blocks nothing.

## Outlook

Not implemented, recorded as options (see [review-2026-12.md](review-2026-12.md)):

- **Privilege separation:** only eslogger and the inventory (`ps`, `lsof`) run as root, the processing under a
  dedicated system user (e.g. `_kiaudit`) without Full Disk Access.
- **Santa (File Access Authorization):** block sensitive paths such as `~/.ssh` for agents instead of only
  reporting. Blocking needs ES AUTH events; that is not possible with eslogger.
- **NAS copy** (syslog to a NAS): the only effective protection of the logs against root.
- **Installer package** (signed and notarised), only once others are meant to use KIAudit.
