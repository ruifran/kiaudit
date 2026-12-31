# Measurements (November and December 2026)

Before KIAudit was built, `eslogger` was used to measure how Claude Desktop writes on a Mac. Measurements were made
on macOS 27.2.1 with Claude Desktop (as of November 2026). Newer versions may behave differently. The recordings
are in `tests/aufnahmen/`, reduced and anonymised (see below).

## 1. Claude's shell (Linux VM)

From Claude's point of view:

- The shell runs in a Linux VM (Ubuntu 22.04, aarch64), additionally inside a bwrap sandbox.
- A throwaway user per session, no sudo.
- `/Users`, `/Library`, `/System`, `/Volumes` are missing. Only the shared folder is visible, mounted via FUSE.
- Folder shares and permission to delete only apply per session.

From macOS's point of view (recording `es-test`, subscribed: create, rename, unlink, close):

| Action in Claude's shell | ES event | captured |
|---|---|---|
| Create a file | create + close (modified=true) | yes |
| Append a line | close (modified=true) | yes |
| Rename | rename | yes |
| Create a folder | create | yes |
| File in a subfolder | create + close (modified=true) | yes |
| Delete (permission denied) | – | no, the block already applies in the bridge |

Writing process for all shell actions:

- `/System/Library/Frameworks/Virtualization.framework/…/com.apple.Virtualization.VirtualMachine`
- signing_id `com.apple.Virtualization.VirtualMachine`, no team_id (Apple platform binary)
- uid of the logged-in user, **ppid 1**, **responsible process = Claude.app**

Attribution to Claude therefore only works via the responsible process.

## 2. Deleting and copying back (recording `es-test-1b`)

Subscribed: create, rename, unlink, close, exec, fork, exit. 8474 events, `global_seq_num` without gaps.

| Action | Writing process | ES event |
|---|---|---|
| Create, append, rename (shell) | VM | create, close modified=true, rename |
| Delete **with** permission | VM | unlink, captured |
| Copy back from the cloud into the shared folder | **Claude.app itself**, signing_id `com.anthropic.claudefordesktop`, team_id `Q6L2SF6YDW` | create `.<name>.<pid>.<random>.tmp` → close → rename |

PIDs change. They are always resolved at run time via the program path.

## 3. Browser download and Computer Use (recording `eslogger-1b2`)

152 MB in about 3 minutes (≈ 0.8 MB/s, 73,833 events), `global_seq_num` without gaps. So the daemon must not
write eslogger's output unfiltered to disk; it has to filter immediately.

### Download in Claude's built-in browser

- Writing process: the main process of Claude.app, no separate helper.
- Sequence: hidden temp file `.Q6L2SF6YDW.com.anthropic.claudefordesktop.<6 characters>` in the target folder, at
  the end `create` of the target file (size 0) and `rename` temp → target.
- Afterwards Claude.app starts `/usr/bin/xattr` and sets `com.apple.quarantine` with the name «Claude». Downloads
  can therefore be recognised as Claude downloads later on as well.
- On a name conflict, «… (1).zip» is created first and immediately renamed to the original name. So the second
  download overwrites the first. KIAudit marks this.

Claude.app also writes its own files using a similar pattern
(`.Q6L2SF6YDW.com.anthropic.claudefordesktop.<name>.<6 characters>`). Since 2c this is recognised as a separate
write path «App (atomar)» (app, atomic) and no longer as a download.

### Computer Use: TextEdit saves a document

- Writing process: **TextEdit**, responsible process = TextEdit. The ES event contains no link to Claude.
- Saving is atomic via `~/Library/Containers/com.apple.TextEdit/Data/tmp/TemporaryItems/NSIRD_TextEdit_<random>/`
  and a rename into the target.
- During Computer Use, `Claude.app/Contents/Helpers/app-cu-helper` runs. KIAudit uses its start as the signal for
  a time window.

## 4. Further observations

- Claude starts processes via `Contents/Helpers/disclaimer`, which disclaims responsibility: children are their own
  responsible process. Attribution only via the process tree. Important for local MCP servers.
- Every minute Claude queries the process list via `disclaimer` (`/bin/ps -axwwo …`). KIAudit suppresses this.
- Claude.app's own housekeeping (caches, settings, logs): about 240 events per minute. KIAudit only counts them.
- The GitHub Copilot desktop app (signing_id `com.github.githubapp`, team_id `VEKTX9H2N7`) creates `~/.copilot`
  and `~/.github-copilot-cli` and ships Computer Use as a separate program `computer-use-mcp` (not measured).

## 5. Claude Code: signature (December 2026)

Measured on 9 December 2026 with `codesign -dvv` on the same Mac, Claude Desktop with Claude Code 2.1.335.

| File | Kind | Signature |
|---|---|---|
| `~/Library/Application Support/Claude/claude-code/<version>/<hash>/claude.app/Contents/MacOS/claude` | macOS program (app bundle, arm64), shipped with Claude Desktop | Identifier `com.anthropic.claude-code`, TeamIdentifier `Q6L2SF6YDW`, Authority «Developer ID Application: Anthropic PBC (Q6L2SF6YDW)» |
| `~/Library/Application Support/Claude/claude-code-vm/<version>/claude` | Linux program (ELF, aarch64) | none (runs only in Claude's VM, see section 1) |

- The signing ID `com.anthropic.claude-code` in the profile `claude-code` is correct. The team ID is the same as
  for Claude Desktop, so distinguishing by signing ID (since 2c-4) is necessary.
- The Linux version never appears on the Mac as a process of its own. What it writes comes from
  `com.apple.Virtualization.VirtualMachine`, as in section 1.
- The native installer (`~/.local/share/claude/versions/<version>`) was not installed on this Mac and `claude` was
  not in the `PATH`. Its path and signature are therefore **not measured**; detection continues to rely on
  Anthropic's instructions and on the signing ID.

## 6. Start via launchd (December 2026)

Measured on 9 December 2026 with `sudo eslogger exec fork exit` (257 events, about 10 seconds). The calls came
from a zsh in Terminal, not from an agent. For the question this makes no difference: what we look for is whether
any field of the started process still points to the caller. Evaluated with a small script that only prints the
fields below; the raw recording is not published.

**`original_ppid` and `parent_audit_token`:** eslogger prints both, in every process object. The fields in the
process object: `audit_token`, `cdhash`, `codesigning_flags`, `cs_validation_category`, `executable`, `group_id`,
`is_es_client`, `is_platform_binary`, `original_ppid`, `parent_audit_token`, `ppid`, `responsible_audit_token`,
`session_id`, `signing_id`, `start_time`, `team_id`, `tty`. So the change from 2c-5 (R16) takes effect.

| Case | Started process | ppid / original_ppid / parent_audit_token | responsible process | Delay after the call | Link to the caller |
|---|---|---|---|---|---|
| `launchctl submit -l test.kiaudit -- /bin/sh -c 'touch …'` | `xpcproxy test.kiaudit`, then exec `/bin/sh` → `/bin/bash` → `/usr/bin/touch` (same PID) | 1 / 1 / 1 (launchd) | the process itself | 15 ms until `xpcproxy` | **none** |
| `osascript -e 'do shell script "touch …"'` | `sh -c 'touch …'` | osascript / osascript / osascript | Terminal | 120 ms | complete, normal child |
| `open -a Terminal test.command` (Terminal was already running) | new zsh in a new window, inside it `/bin/sh test.command` | zsh of the new window (under Terminal) | Terminal | 0.4 s until the new zsh | only by chance, because the caller also ran in Terminal |
| `open -a TextEdit datei.txt` (TextEdit was already running) | no new process | – | – | – | none; the running app opens the file itself |

Result:

- A process started via `launchctl submit` has **no** link to the caller in any field: parent process,
  `original_ppid` and `parent_audit_token` are launchd, the *responsible process* is the process itself.
  `original_ppid` does not help here either, because the process was never a child of the caller.
- `open -a` goes through LaunchServices. If the app is already running, nothing new starts; the app acts on its own
  behalf (for Terminal: a new shell under Terminal). An agent that calls `open -a Terminal skript.command`
  therefore appears as «Benutzer (Terminal)» (user (Terminal)).
- `osascript … do shell script` is unproblematic: the shell is a normal child and inherits the agent.
- The call of `open` or `launchctl` itself is in the log with all arguments under the caller. A connection to the
  resulting process could only be made via timing (here 15 ms to 0.4 s).
- Not measured: starting an app that is not running yet (TextEdit was still open from the first attempt).

Starting via launchd therefore remains a limit. Whether a timing rule is added («agent calls `open`/`launchctl`,
within seconds a new process with ppid 1 → HINWEIS») has not been decided.

## 7. Permission changes: setmode, setowner, setflags, setextattr (December 2026)

Measured on 9 December 2026 with `sudo eslogger setmode setowner setflags setextattr`, 77 seconds.
`eslogger --list-events` offers all four events. During the recording: `git clone` of this repo, `chmod +x`,
`chmod 600`, `chflags hidden` and `nohidden` on a test file, otherwise normal operation. Time Machine (`backupd`)
happened to be running. Evaluated only as a count (program name, attribute, hits on the sensitive paths from
`agenten.conf`).

| Event | Count | per minute | Main sources |
|---|---|---|---|
| `setflags` | 1777 | ≈ 1385 | `backupd` 1769 (Time Machine), Outlook 5, `chflags` 2 |
| `setmode` | 292 | ≈ 228 | `cfprefsd` 234, `git` 13, `duetexpertd` 11, WhatsApp 10, Gemini 8, `chmod` 2 |
| `setowner` | 235 | ≈ 183 | `cfprefsd` 234 (always together with `setmode`) |
| `setextattr` | 37 | ≈ 29 | `logd` 20, `iconservicesagent` 6; attributes include `com.apple.logd.metadata`, `com.apple.runningboard.can-suspend-locked`, once `com.apple.quarantine` |

Result:

- All four events are available and arrive reliably (`chmod` and `chflags` on the test file captured).
- Without Time Machine the volume is small (a few hundred per minute, almost all `cfprefsd` writing preferences).
  With Time Machine, over 1000 `setflags` per minute are added. For comparison: `exec fork exit` alone was about
  25 per second in section 6, Claude.app's own housekeeping about 240 per minute.
- There was **no** hit on sensitive paths in the recording. For sensitive paths a prefilter by path (as with
  `close` with `modified:false`) would be needed and would be sufficient.
- As expected, `setextattr` is of little use; the quarantine attribute of downloads is already visible via the
  start of `xattr` (section 3).
- Short recording: a longer measurement is missing for a statement about a whole working day (builds,
  `npm install`).

## 8. Gemini app for macOS: signature (December 2026)

After installing 2c-13, KIAudit reported a HINWEIS «möglicher neuer Agent: Name «Gemini.app»» (possible new
agent) for `/Applications/Gemini.app/Contents/PlugIns/FinderSyncExtension.appex/…`. Google's Gemini app for macOS
has been available since April 2026. Measured on 9 December 2026 with `codesign -dv`:

| Item | Value |
|---|---|
| Identifier | `com.google.GeminiMacOS` |
| TeamIdentifier | `EQHXZ8M8AV` (Developer ID Application: Google LLC); Google also signs Chrome and Drive with it |
| `Contents/Helpers` | `agy`, `apple_apps_mcp_server`, `autodesk_mcp_server`, `blender_mcp_server`, `git_mcp_server`, `obsidian_mcp_server`, `crashpad_handler`, `GeminiAppLauncher.app` |
| `Contents/PlugIns` | `FinderSyncExtension.appex`, `GeminiWidgetExtension.appex` |
| Data folders | `~/Library/Application Support/com.google.GeminiMacOS` and `….launcher`, `~/Library/Containers/com.google.GeminiMacOS.FinderSync` and `….WidgetExtension` |

The bundled MCP servers give the app agent abilities on the Mac (git, controlling Apple apps). Profile
`gemini-desktop` since 2c-14. Not yet measured with eslogger: which processes write, whether helpers carry their
own signing IDs, and when `apple_apps_mcp_server` runs (signal for a computer-use window, off until measured).

First observation in the trial run (9 December 2026): Google Antigravity ran through the bundled `agy`
(`/Applications/Gemini.app/Contents/Helpers/agy`) and was attributed to `gemini-desktop` with write path «agy».
It keeps its logs, conversation data and summaries under `~/.gemini/antigravity/` (`brain/`, `log/`,
`conversation_summaries.db`, `agyhub_summaries_proto.pb…`). Because `~/.gemini/` is a sensitive path, this gave one
WARNUNG per minute; since 2c-15 these paths are housekeeping of this profile (`eigenbetrieb_heikel`). Its test
runs also triggered the mass change and mass deletion warnings, which was correct.

Second observation after installing 2c-15 (same day): `agy` also writes `conversations/*.db` and
`annotations/*.tmp` under `~/.gemini/antigravity/`, which the 2c-15 list did not name, so the WARNUNGEN continued.
Since 2c-16 the whole folder is housekeeping of this profile. According to the Antigravity documentation its
settings live in `~/.gemini/config/`, `~/.gemini/GEMINI.md` and `~/.gemini/AGENTS.md`, which stay sensitive. Older
setting locations inside the folder (`mcp_config.json`, `global_workflows/`, `skills/`) are listed in
`beobachten_pfade` and stay sensitive as well.

## 9. Hermes Agent: signature, processes and data folder (December 2026)

Hermes Agent by Nous Research came to the Mac on 23 December 2026 and was logged as «Benutzer» (user) until 2c-20.
Measured on 31 December with `codesign`, `ps`, `lsof`, `launchctl print` and by listing names and times under
`~/.hermes/` (no contents), app version 1.1.1:

| Item | Value |
|---|---|
| App | `com.nousresearch.hermes-bundled`, helpers `….helper`, `.GPU`, `.Plugin`, `.Renderer`, team `763K57MW7Z` |
| Command `hermes` | `~/.local/bin/hermes` → unsigned bash script in `Contents/Resources/agent-payload/bin/`, which runs the bundled Python |
| Bundled Python | `agent-payload/tools/python-3.14.9+…/bin/python3.14`, signing ID only `python3`, same team |
| Gateway service | LaunchAgent `ai.hermes.gateway`: launchd → `/usr/bin/osascript` → `python3` → `python3`; not a child of the app |
| Computer use | bundled `cua-driver` (`com.trycua.driver`), started through `/usr/bin/open`; not running at the time |

So neither the responsible process nor the parent of the gateway is the app. The bundled Python lies inside the app
bundle and matches the path, but a tool it starts would lose the link once it detaches. Hence the `exec_muster` in the
desktop profile (2c-21).

In 3 minutes the idle gateway rewrote `state/gateway.heartbeat` (6 times), `cron/ticker_heartbeat` and
`cron/ticker_last_success` (4 each), `gateway_state.json` (3), `logs/agent.log` and `state.db-wal`. These are
housekeeping. According to the source, temporary files are called `.<name>_<random>.tmp` or `.hb_<random>.tmp`.

After installing 2c-21 (same day): the running gateway was recognised right after the daemon started, without a
warning. It also creates and deletes `~/.hermes/.space-probe-<8 characters>` about once a minute, too short-lived for
the listing above; housekeeping since 2c-22. A test order in the app («create `~/hermes-test.txt` with the terminal»)
gave the file and every program started (`bash`, `mktemp`, `ls`, `cat` …) under `hermes`, write path «App», because
the responsible process of these commands is the app.

Not yet measured: computer use, and whether `cua-driver` keeps running
after a session (its signal for a computer-use window is off until then). KIAudit sees only the Mac: what a Hermes on
another machine does, for example on a NAS, is not logged.

## 10. Trial run (December 2026)

KIAudit ran on one Mac from 9 to 31 December 2026, checked with `tests/werkzeuge/probebetrieb.py` (`kicheck`). The
entries are in order of time.

Trial run after installing 2c-16 (same evening): the Antigravity noise stopped. Two «Lücke im ES-Strom» (gap in the
ES stream) warnings with about 800 and 1,700 missing events came a few seconds after the Mac woke from sleep
(`pmset -g log`: DarkWake 18:48:42, Wake 20:18:38); the burst of events on wake exceeds what Endpoint Security
buffers. Not caused by KIAudit; possible later improvement: rate a gap right after a wake as HINWEIS. One WARNUNG
«heikler Pfad» (sensitive path) for `claude-desktop` creating `~/Library/Logs/KIAudit-zsh/befehle.tsv` is most
likely the app starting a zsh to read the user's environment, which loads the hook. It recurred daily (e.g. 02:01).
Since 2c-17, `/bin/zsh` creating or appending to exactly this file counts as housekeeping (a summary line in the raw
log, no warning). Any other program writing it, and zsh deleting or renaming it, still raises «heikler Pfad».

Trial run after installing 2c-17 (10 December): Claude.app rewrites
`~/Library/Application Support/Claude/claude_desktop_config.json` about nine times a day, atomically (temporary file
`.Q6L2SF6YDW.com.anthropic.claudefordesktop.claude_desktop_config.json.<6 characters>`, then rename). Each write gave
two HINWEIS lines: one in the agent log and one «Agenten-Konfiguration: umbenannt» (agent configuration: renamed) in
the system log with the long temporary name. Since 2c-18 each write gives one HINWEIS line in the system log,
«Agenten-Konfiguration: überschrieben» (overwritten) with the name of the file only; the agent log keeps the write as
INFO, and the raw log keeps every event. The daily report merges identical lines of this kind into one summary line
with a count, e.g. «9× claude-desktop, App (atomar): Agenten-Konfiguration: überschrieben … (10.12. 08:12 bis 19:40)».

Trial run after installing 2c-18 (10 December, first run of `tests/werkzeuge/probebetrieb.py`): 14 notices
«zsh-Hook meldet keine Befehle mehr, Programme laufen aber» (zsh hook reports no more commands, but programs are
running) in two days. Each came when a Terminal window or tab was closed after more than a minute without a command:
on exit, zsh runs `cat`, `mv`, `rm`, `touch` and `find` without a typed command (saving the session,
`/etc/zshrc_Apple_Terminal`), and on start `path_helper`, `locale`, conda's `python` and `atuin`. Since 2c-19 the
notice only comes if the shell is still running when the starts are evaluated; the starts stay in the terminal log.

Trial run with 2c-19 (12 December, `kicheck` on 13 December): the Gemini app writes constantly to
`~/Library/Caches/PHTPhenotype/` and `~/Library/Caches/CCTClearcutLogger/` (Google libraries for configuration and
telemetry). These were the most frequent folders in the agent logs, and a cache clean-up at 08:14 raised
«Massenlöschung» (mass deletion). Since 2c-20 both folders count as housekeeping of `gemini-desktop`; other agents
writing there are still logged. The same day, gaps in the ES stream totalling about 67,000 events (12 December
15:02) and 145,000 events (13 December 01:30) came within about two minutes of a wake followed by a login (the
second account at 15:02); the burst of a new session exceeds what Endpoint Security buffers.

Check of `kicheck` on 14 December (Antigravity ran it on the Mac): in `pmset -g log` over 7 days, 898 of 1,834 lines
the script took for a wake were «Wake Requests» (scheduled wake requests while the Mac is awake), and 38 «FullWake»
lines were missed. Since then only «Wake», «DarkWake» and «FullWake» count. The window after a wake stays at 2 minutes
(decision 14 December). The hourly «Kennzahlen» line in the system log holds one 10-minute sample per hour; `kicheck`
now reads the maxima from the raw log, where a value is written every 10 minutes.

First macOS update in the trial run (15 December, 2c-20): the Mac installed macOS 27.3 (build 26C62, from 27.2.1)
overnight. Before the restart, the system log showed notices of «Starker Anstieg» (sharp rise) for `create`,
`close`, `unlink`, `truncate` and `link` (about 2.3 million events in 10 minutes, `link` 33,282 instead of about 10)
without an agent; the daemon kept up without a gap (queue at most 327, 34 MB). The restart appears as «Daemon beendet
SIGTERM» at 02:01 and «Überwachung unterbrochen: 7 Min. nicht aktiv» at 02:09. The function test from the README
was green: daemon, eslogger and notification service running, `/usr/bin/python3` still 3.9.6, SDK path updated to
27.3, a file created through Claude's shell logged as `claude-desktop | Shell | angelegt` (created), the test command
in the terminal log, the hash chain intact with `zustand.json`, and no «kennt diese Ereignisse nicht» (does not know
these events). So the eslogger fields KIAudit relies on did not change in 27.3. Also seen that day: Claude Desktop
starts `claude --rc-folder-check` about every 10 minutes, which accounts for most «Agent gestartet» lines of
`claude-code`.

First working days with Claude Code (16 and 17 December, 2c-20): about 200 WARNUNGEN per day, most of them «heikler
Pfad» (sensitive path) for Claude Code's own files under `~/.claude/` (`projects/`, `sessions/`, `session-env/`,
`backups/`, `cache/`, `telemetry/`). Decision 16 December: they stay, unlike Antigravity's folder. The mass change and
mass deletion warnings (20 and 42) were almost all in Claude Code's scratch folder `/private/tmp/claude-501/`.
`claude_desktop_config.json` is written more often on such days (30 and 45 times, up to 24 HINWEIS lines).

Two groups of gaps in these days were not within 2 minutes of a wake:

| When | Gaps | Events missing | Cause |
|---|---|---|---|
| 16 December 21:34 | 46 | 10,666 | burst by Claude Code in the same minute (8,160 `close`, 631 `exec`, mostly `python3.12` and `cat`); the Mac was awake |
| 17 December 07:44 | 33 | 12,350 | 3¼ minutes after a wake (07:40:48), during an update of the Gemini app and a wave of `close` events (461,000 in 10 minutes) |

The daemon's queue stayed small on both days (at most 266 and 195 blocks), so Endpoint Security dropped the events
before they reached the daemon. `eslogger` has no option for buffer size or filtering, so this cannot be fixed in the
code; the gaps are reported correctly.

Check on 22 December (17 December 21:31 to 22 December 15:46): hash chain intact, no gaps from 19 to 22 December. The
13 gaps on 18 December (8,146 events) all came right after a wake. The queue reached its limit of 2,000 blocks on
18 December 00:01 and 20 December 00:07, and stood at 446 and 397 shortly after midnight on the 21st and 22nd. Nothing
was lost through this: the counter of missing events rose by exactly the 8,146 events of the 13 gaps. Likely cause
(not measured): the first entry of a new day compresses the raw file from two days before in the main loop, on top of
the backlog after sleep.

Check on 31 December (22 to 31 December): hash chain intact. On 23 December 21:24, 6 gaps (1,944 events) came without
a wake, during a burst of `close` events (279,802 in 10 minutes, 8,972 in the 10 minutes before) without agent lines;
what caused the burst is not known. 6 more gaps (171,804 events) followed the start of the daemon at 22:36 the same
evening, most likely a restart of the Mac. From 24 to 31 December there were no warnings except 6 gaps right after a
wake. The new maximum was 3,135,640 events in 10 minutes (25 December), without a gap, with a queue of at most 318
blocks. With seven days in a row without an unexplained warning the trial run passed; the check now runs once a week.

Update to 2c-22 (31 December): the installer stopped the daemon at 12:18:59 and waited for Enter; the new version
started at 12:55:27. These 36 minutes were not logged and appear as «Überwachung unterbrochen» (monitoring
interrupted).

## Test data

`tests/aufnahmen/*.jsonl.gz` were created from the three original recordings with `tests/werkzeuge/reduzieren.py`:

- Only events from Claude, the VM, Terminal/zsh, TextEdit, Docker, tccd (permission changes) and xattr are kept.
  All other events become neutral placeholders with the same time and the same `global_seq_num`.
- An event with a path outside a list of allowed locations is dropped entirely.
- Only the fields that the daemon reads are kept. Environment variables and signature details are dropped.
- User name → `user`, UUIDs and `/private/var/folders/<id>/` → placeholders.

When replayed, the reduced recordings produce the same readable logs as the originals. The original recordings
contain file and program names of the whole machine and are not published.
