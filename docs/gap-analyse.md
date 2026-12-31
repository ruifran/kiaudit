# Gap analysis (December 2026)

State of the analysis: 2c-2 (commit `1623726`), with the tables unchanged since 2c-4. The overall review of 2c-12
(December 2026) is in [review-2026-12.md](review-2026-12.md#overall-review-of-2c-12-gemini-and-mistral); its open
points (crontab and launchd jobs without plist in the inventory, `setmode`, noise from terminal helpers) are listed
there. Basis: the reviews in [review-2026-12.md](review-2026-12.md) and
ChatGPT's follow-up question on them. Checked against the source code, not the documentation.

Decision: only what improves existing functions is implemented. This was done in version 2c-3 and is marked below
with «(2c-3)». New event types, signatures, NAS and architecture changes remain open.

Categories: **complete**, **partial**, **missing**, **not sensible**, **planned** (phase or outlook).

## 1. Collector downtime

| Topic | Status | Evidence |
|---|---|---|
| eslogger ends → WARNUNG and restart (up to 20×, with a pause) | complete | `main_live`, branch `art == "ende"` |
| Daemon crashes → launchd restarts it | complete | `ch.kiaudit.daemon.plist`: `KeepAlive`, `ThrottleInterval` 10 |
| Detect unclean shutdown (state, half line) | complete | `Roh._letzten_hash_laden` (M4) |
| Count lost events | complete | gap in `global_seq_num` → WARNUNG and entry `luecke`; total `luecke_ereignisse` (2c-2) |
| Pulse every minute in the raw log | complete | `Daemon.takt`, entry `puls` |
| Daemon stops writing → notification | complete | `kiaudit_mitteilung.py` (5 min.) |
| Duration of an interruption | complete (2c-3) | `Daemon.ausfall_melden`: time since the last raw line, entry `ausfall`, INFO after a clean stop, HINWEIS after a crash |
| Distinguish sleep from an outage | not needed | During sleep the daemon keeps running and does not restart; only real restarts are reported. |
| Daily report shows whether monitoring was complete | complete (2c-3) | header line «Überwachung: lückenlos / mit Lücken: …» (monitoring: complete / with gaps: …) (`ueberwachung_text`). The report is still only produced on days with agent activity. |

## 2. File permissions and metadata

| Event | Status | Remark |
|---|---|---|
| `setmode` (chmod) | **missing** | Not subscribed (`ES_EREIGNISSE`). Important for `chmod +x` on scripts and permissions in `~/.ssh`. Expected volume: medium (git checkout, npm install, builds). |
| `setowner` (chown) | **missing** | Rare; hardly possible as a user, so of little use. |
| `setflags` (chflags) | **missing** | E.g. hidden or immutable files. Rare. |
| `setextattr` | **missing** | Very frequent (quarantine, Spotlight, Finder, provenance). High volume, little use. `com.apple.quarantine` on Claude's browser downloads is already seen indirectly via the start of `xattr`. |
| Availability | **measured** | `eslogger --list-events` offers all four on macOS 27 (`messungen.md`, section 7). |
| Cost | **measured (briefly)** | 77 s: about 230 `setmode`/min, almost all `cfprefsd`; with Time Machine over 1000 `setflags`/min. No hits on sensitive paths. eslogger does not filter by path; the daemon would have to prefilter (like `modified:false`). |

**Proposal:** add `setmode` for sensitive paths (including `~/.ssh/`, `~/.aws/`, shell profiles, LaunchAgents),
`setowner` and `setflags` along with it, not `setextattr`. First record 30 minutes of everyday use on the Mac with
`eslogger setmode setowner setflags` and note the volume in `messungen.md`. Effort small to medium.

## 3. Process attribution

| Topic | Status | Evidence |
|---|---|---|
| Process tree from `fork`/`exec`/`exit`, inheritance of the agent | complete | `Prozessbaum` |
| PID reuse with a seen `fork` | complete | `Prozessbaum.fork` replaces the old node |
| Release own helper processes | complete | H1 |
| Remember the parent at start (process later reparented to launchd) | complete | fields `sp`, `sx`, `sa` |
| Attribution via the *responsible process* | complete | `zuordnen`, step 2 |
| PID reuse with a **missed** `fork` or `exit` | complete (2c-3, 2c-4) | Nodes carry `pidversion`; `exec` increments it (measured in the recordings: 13 of 13). A different version without `fork`/`exec` → new node, since 2c-4 only if the program or parent process also differ (a failed `exec` also increments the version). |
| Claude Code (native) not as Claude Desktop | complete (2c-4) | Same team ID; desktop only via signing ID or app path, the CLI label takes precedence, pattern with signing ID. |
| Agent's file renamed | complete (2c-4) | The originator moves to the new name, the old name is forgotten. |
| Start via launchd (`open`, `launchctl submit`) | **missing** | Documented as a limit. Measured (December 2026): no field points to the caller, only timing connects the call and the resulting process (`messungen.md`, section 6). |
| Mark uncertain attribution | complete, without numbers | «Benutzer/claude-desktop?» (Computer Use), «unbekannt» (unknown) with HINWEIS «möglicher neuer Agent» (possible new agent). Confidence values as numbers: **not sensible**. |

## 4. Log integrity

| Topic | Status |
|---|---|
| SHA-256 chain per line, chained across daily files | complete |
| Verification (`kiaudit_pruefen.py`), unclean shutdown, retention anchor | complete |
| Detect truncation of the last file (state not in the file) | complete |
| Copy outside the Mac (NAS syslog) | planned (phase 4) |
| Local signature, Secure Enclave, signed checkpoints | not sensible: does not protect against root on the same Mac |

## 5. Architecture

| Topic | Status |
|---|---|
| Local, no network connections, standard library only | complete |
| Network via LuLu, not in KIAudit | complete (deliberately) |
| Privilege separation | planned (outlook) |
| Santa for sensitive paths | planned (outlook) |
| Dashboard, visualisation, cloud, own network monitoring | not sensible for this project |
| Behaviour rules across several events | partial: mass change, mass deletion, sensitive paths, persistence, service stopped. Further correlation not planned. |

## 6. Tests

| Topic | Status |
|---|---|
| Real recordings, synthetic core cases, 73 audit, review and operation cases (2c-22), load test | complete |
| PID reuse with a missed `exit` | complete (2c-3, R4) |
| Garbled output from `ps`, `lsof`, `launchctl` | complete (2c-3, R8) |
| Duplicate `global_seq_num` | complete (2c-3, R5; previously wrongly «Zähler neu begonnen» (counter restarted)) |
| Fixes from review 3 | complete (2c-4, R9–R15; each case fails against 2c-3) |
| Load test without prefilter | missing |
| Real eslogger, installer, starter | done by hand on the Mac (installation 9 December 2026, trial run until 31 December); not automated |

## Further small items (2c-3)

- `fsync` for atomic writes (`schreibe_text_atomar`, `schreibe_json_atomar`).
- `codesign --verify --strict` for the starter in the installer.
- HINWEIS when `WARNUNGEN.log` grows larger than 20 MB.

## Fixes in 2c-4 (third round)

- Log folder: check for symlink, owner, swapping and permissions of the parent folder (daemon and installer).
- A crash shortly after midnight no longer produces a false WARNUNG «Hash fehlt» (hash missing).
- zsh transport file: must belong to the user and may have only one name (no hard link).
- Clock set back at restart → HINWEIS instead of no report.

## Open

1. **`setmode` for sensitive paths** (section 2): a new event type, so not for now. Volume briefly measured
   (`messungen.md`, section 7).
2. **Load test without prefilter**, figure in `messungen.md`.
3. **Measurements on the Mac** (launchd start, signature of Claude Code and `setmode` volume have been measured
   since December 2026) and trial run with the metrics: done, see `messungen.md`, sections 5 to 7 and 10.
4. **NAS copy** (phase 4), **privilege separation** and **Santa** (outlook).
