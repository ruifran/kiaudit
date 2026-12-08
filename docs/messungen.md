# Messungen (November und Dezember 2026)

Bevor KIAudit gebaut wurde, wurde mit `eslogger` gemessen, wie Claude Desktop auf einem Mac schreibt. Gemessen
wurde auf macOS 27.2.1 mit Claude Desktop (Stand November 2026). Neuere Versionen können sich anders verhalten.
Die Aufnahmen liegen gekürzt und anonymisiert in `tests/aufnahmen/` (siehe unten).

## 1. Claudes Shell (Linux-VM)

Aus Sicht von Claude:

- Die Shell läuft in einer Linux-VM (Ubuntu 22.04, aarch64), zusätzlich in einer bwrap-Sandbox.
- Wegwerf-Benutzer pro Sitzung, kein sudo.
- `/Users`, `/Library`, `/System`, `/Volumes` fehlen. Sichtbar ist nur der freigegebene Ordner, per FUSE eingebunden.
- Ordnerfreigaben und Löscherlaubnis gelten nur pro Sitzung.

Aus Sicht von macOS (Aufnahme `es-test`, abonniert: create, rename, unlink, close):

| Aktion in Claudes Shell | ES-Ereignis | erfasst |
|---|---|---|
| Datei anlegen | create + close (modified=true) | ja |
| Zeile anhängen | close (modified=true) | ja |
| Umbenennen | rename | ja |
| Ordner anlegen | create | ja |
| Datei in Unterordner | create + close (modified=true) | ja |
| Löschen (Erlaubnis verweigert) | – | nein, die Sperre greift schon in der Brücke |

Schreibender Prozess bei allen Shell-Aktionen:

- `/System/Library/Frameworks/Virtualization.framework/…/com.apple.Virtualization.VirtualMachine`
- signing_id `com.apple.Virtualization.VirtualMachine`, keine team_id (Apple-Plattform-Programm)
- uid des angemeldeten Benutzers, **ppid 1**, **responsible process = Claude.app**

Die Zuordnung zu Claude gelingt also nur über den responsible process.

## 2. Löschen und Rückkopie (Aufnahme `es-test-1b`)

Abonniert: create, rename, unlink, close, exec, fork, exit. 8474 Ereignisse, `global_seq_num` lückenlos.

| Aktion | Schreibender Prozess | ES-Ereignis |
|---|---|---|
| Anlegen, Anhängen, Umbenennen (Shell) | VM | create, close modified=true, rename |
| Löschen **mit** Erlaubnis | VM | unlink, erfasst |
| Rückkopie aus der Cloud in den freigegebenen Ordner | **Claude.app selbst**, signing_id `com.anthropic.claudefordesktop`, team_id `Q6L2SF6YDW` | create `.<name>.<pid>.<zufall>.tmp` → close → rename |

PIDs ändern sich. Sie werden immer zur Laufzeit über den Programmpfad aufgelöst.

## 3. Browser-Download und Computer Use (Aufnahme `eslogger-1b2`)

152 MB in rund 3 Minuten (≈ 0,8 MB/s, 73'833 Ereignisse), `global_seq_num` lückenlos. Der Daemon darf eslogger
also nicht ungefiltert auf die Platte schreiben, er muss sofort filtern.

### Download im eingebauten Browser von Claude

- Schreibender Prozess: der Hauptprozess von Claude.app, kein eigener Helfer.
- Ablauf: verstecktes Temp-File `.Q6L2SF6YDW.com.anthropic.claudefordesktop.<6 Zeichen>` im Zielordner, am Ende
  `create` der Zieldatei (Grösse 0) und `rename` Temp → Ziel.
- Danach startet Claude.app `/usr/bin/xattr` und setzt `com.apple.quarantine` mit dem Namen «Claude». Downloads
  sind so auch nachträglich als Claude-Download erkennbar.
- Bei Namenskonflikt entsteht zuerst «… (1).zip», das sofort auf den ursprünglichen Namen umbenannt wird. Der
  zweite Download überschreibt also den ersten. KIAudit markiert das.

Claude.app schreibt auch eigene Dateien über ein ähnliches Muster (`.Q6L2SF6YDW.com.anthropic.claudefordesktop.<Name>.<6 Zeichen>`).
Seit 2c wird das als eigener Schreibweg «App (atomar)» erkannt und nicht mehr als Download.

### Computer Use: TextEdit speichert ein Dokument

- Schreibender Prozess: **TextEdit**, responsible process = TextEdit. Im ES-Ereignis gibt es keinen Bezug zu Claude.
- Speichern atomar über `~/Library/Containers/com.apple.TextEdit/Data/tmp/TemporaryItems/NSIRD_TextEdit_<zufall>/`
  und rename ins Ziel.
- Während Computer Use läuft `Claude.app/Contents/Helpers/app-cu-helper`. KIAudit nutzt diesen Start als Signal
  für ein Zeitfenster.

## 4. Weitere Beobachtungen

- Claude startet Prozesse über `Contents/Helpers/disclaimer`, das die Verantwortung abgibt: Kinder sind ihr eigener
  responsible process. Zuordnung nur über den Prozessbaum. Wichtig für lokale MCP-Server.
- Claude fragt jede Minute über `disclaimer` die Prozessliste ab (`/bin/ps -axwwo …`). KIAudit unterdrückt das.
- Eigenbetrieb von Claude.app (Caches, Einstellungen, Logs): rund 240 Ereignisse pro Minute. KIAudit zählt nur.
- Die Desktop-App von GitHub Copilot (signing_id `com.github.githubapp`, team_id `VEKTX9H2N7`) legt
  `~/.copilot` und `~/.github-copilot-cli` an und bringt Computer Use als eigenes Programm `computer-use-mcp` mit
  (nicht gemessen).

## 5. Claude Code: Signatur (Dezember 2026)

Gemessen am 9.12.2026 mit `codesign -dvv` auf demselben Mac, Claude Desktop mit Claude Code 2.1.335.

| Datei | Art | Signatur |
|---|---|---|
| `~/Library/Application Support/Claude/claude-code/<Version>/<Hash>/claude.app/Contents/MacOS/claude` | macOS-Programm (App-Bundle, arm64), von Claude Desktop mitgeliefert | Identifier `com.anthropic.claude-code`, TeamIdentifier `Q6L2SF6YDW`, Authority «Developer ID Application: Anthropic PBC (Q6L2SF6YDW)» |
| `~/Library/Application Support/Claude/claude-code-vm/<Version>/claude` | Linux-Programm (ELF, aarch64) | keine (läuft nur in Claudes VM, siehe Abschnitt 1) |

- Die Signing-ID `com.anthropic.claude-code` im Profil `claude-code` stimmt. Die Team-ID ist dieselbe wie bei
  Claude Desktop, die Unterscheidung über die Signing-ID (seit 2c-4) ist also nötig.
- Die Linux-Fassung erscheint auf dem Mac nie als eigener Prozess. Was sie schreibt, kommt wie in Abschnitt 1 von
  `com.apple.Virtualization.VirtualMachine`.
- Der native Installer (`~/.local/share/claude/versions/<Version>`) war auf diesem Mac nicht installiert und
  `claude` nicht im `PATH`. Dessen Pfad und Signatur sind darum **nicht gemessen**; die Erkennung beruht weiter auf
  der Anleitung von Anthropic und auf der Signing-ID.

## 6. Start über launchd (Dezember 2026)

Gemessen am 9.12.2026 mit `sudo eslogger exec fork exit` (257 Ereignisse, rund 10 Sekunden). Die Aufrufe kamen aus
einer zsh in Terminal, nicht aus einem Agenten. Für die Frage spielt das keine Rolle: Gesucht ist, ob irgendein Feld
des gestarteten Prozesses noch auf den Aufrufer zeigt. Ausgewertet mit einem kleinen Skript, das nur die Felder unten
ausgibt; die Rohaufnahme wird nicht veröffentlicht.

**`original_ppid` und `parent_audit_token`:** eslogger gibt beide aus, in jedem Prozessobjekt. Die Felder im
Prozessobjekt: `audit_token`, `cdhash`, `codesigning_flags`, `cs_validation_category`, `executable`, `group_id`,
`is_es_client`, `is_platform_binary`, `original_ppid`, `parent_audit_token`, `ppid`, `responsible_audit_token`,
`session_id`, `signing_id`, `start_time`, `team_id`, `tty`. Die Änderung aus 2c-5 (R16) greift also.

| Fall | Gestarteter Prozess | ppid / original_ppid / parent_audit_token | responsible process | Abstand zum Aufruf | Bezug zum Aufrufer |
|---|---|---|---|---|---|
| `launchctl submit -l test.kiaudit -- /bin/sh -c 'touch …'` | `xpcproxy test.kiaudit`, dann exec `/bin/sh` → `/bin/bash` → `/usr/bin/touch` (gleiche PID) | 1 / 1 / 1 (launchd) | der Prozess selbst | 15 ms bis `xpcproxy` | **keiner** |
| `osascript -e 'do shell script "touch …"'` | `sh -c 'touch …'` | osascript / osascript / osascript | Terminal | 120 ms | vollständig, normales Kind |
| `open -a Terminal test.command` (Terminal lief schon) | neue zsh im neuen Fenster, darin `/bin/sh test.command` | zsh des neuen Fensters (unter Terminal) | Terminal | 0,4 s bis zur neuen zsh | nur zufällig, weil auch der Aufrufer in Terminal lief |
| `open -a TextEdit datei.txt` (TextEdit lief schon) | kein neuer Prozess | – | – | – | keiner; die laufende App öffnet die Datei selbst |

Ergebnis:

- Ein über `launchctl submit` gestarteter Prozess hat in **keinem** Feld einen Bezug zum Aufrufer: Elternprozess,
  `original_ppid` und `parent_audit_token` sind launchd, der *responsible process* ist er selbst. Auch
  `original_ppid` hilft hier nicht, weil der Prozess nie ein Kind des Aufrufers war.
- `open -a` geht über LaunchServices. Läuft die App schon, startet nichts Neues; die App handelt in eigenem Namen
  (bei Terminal: neue Shell unter Terminal). Ein Agent, der `open -a Terminal skript.command` aufruft, erscheint
  darum als «Benutzer (Terminal)».
- `osascript … do shell script` ist unproblematisch: Die Shell ist ein normales Kind und erbt den Agenten.
- Der Aufruf von `open` bzw. `launchctl` selbst steht mit allen Argumenten unter dem Aufrufer im Protokoll. Eine
  Verbindung zum Folgeprozess liesse sich nur über die Zeit herstellen (hier 15 ms bis 0,4 s).
- Nicht gemessen: Start einer App, die noch nicht läuft (TextEdit war vom ersten Versuch noch offen).

Damit bleibt der Start über launchd eine Grenze. Ob eine Zeitregel («Agent ruft `open`/`launchctl` auf, innert
Sekunden neuer Prozess mit ppid 1 → HINWEIS») ergänzt wird, ist nicht entschieden.

## 7. Rechteänderungen: setmode, setowner, setflags, setextattr (Dezember 2026)

Gemessen am 9.12.2026 mit `sudo eslogger setmode setowner setflags setextattr`, 77 Sekunden. `eslogger
--list-events` bietet alle vier Ereignisse an. Während der Aufnahme: `git clone` dieses Repos, `chmod +x`,
`chmod 600`, `chflags hidden` und `nohidden` auf eine Testdatei, sonst normaler Betrieb. Time Machine (`backupd`)
lief gerade. Ausgewertet nur als Zählung (Programmname, Attribut, Treffer auf den heiklen Pfaden aus
`agenten.conf`).

| Ereignis | Anzahl | pro Minute | Hauptquellen |
|---|---|---|---|
| `setflags` | 1777 | ≈ 1385 | `backupd` 1769 (Time Machine), Outlook 5, `chflags` 2 |
| `setmode` | 292 | ≈ 228 | `cfprefsd` 234, `git` 13, `duetexpertd` 11, WhatsApp 10, Gemini 8, `chmod` 2 |
| `setowner` | 235 | ≈ 183 | `cfprefsd` 234 (immer zusammen mit `setmode`) |
| `setextattr` | 37 | ≈ 29 | `logd` 20, `iconservicesagent` 6; Attribute u.a. `com.apple.logd.metadata`, `com.apple.runningboard.can-suspend-locked`, einmal `com.apple.quarantine` |

Ergebnis:

- Alle vier Ereignisse sind verfügbar und kommen zuverlässig an (`chmod` und `chflags` der Testdatei erfasst).
- Das Volumen ist ohne Time Machine klein (einige hundert pro Minute, fast alles `cfprefsd` beim Schreiben von
  Einstellungen). Mit Time Machine kommen über 1000 `setflags` pro Minute dazu. Zum Vergleich: `exec fork exit`
  allein lag in Abschnitt 6 bei rund 25 pro Sekunde, der Eigenbetrieb von Claude.app bei rund 240 pro Minute.
- Auf heiklen Pfaden gab es in der Aufnahme **keinen** Treffer. Für heikle Pfade wäre ein Vorfilter nach Pfad (wie
  bei `close` mit `modified:false`) nötig und reichte aus.
- `setextattr` hat wie erwartet wenig Nutzen; die Quarantäne von Downloads ist schon über den Start von `xattr`
  sichtbar (Abschnitt 3).
- Kurze Aufnahme: Für eine Aussage über einen ganzen Arbeitstag (Builds, `npm install`) fehlt eine längere Messung.

## Testdaten

`tests/aufnahmen/*.jsonl.gz` sind aus den drei Originalaufnahmen mit `tests/werkzeuge/reduzieren.py` entstanden:

- Nur Ereignisse von Claude, der VM, Terminal/zsh, TextEdit, Docker, tccd (Rechteänderungen) und xattr bleiben.
  Alle anderen Ereignisse werden zu neutralen Platzhaltern mit gleicher Zeit und gleicher `global_seq_num`.
- Ein Ereignis mit einem Pfad ausserhalb einer Liste erlaubter Orte fällt ganz weg.
- Nur die Felder, die der Daemon liest, bleiben. Umgebungsvariablen und Signaturdetails fallen weg.
- Benutzername → `user`, UUIDs und `/private/var/folders/<id>/` → Platzhalter.

Die gekürzten Aufnahmen liefern beim Nachspielen dieselben lesbaren Protokolle wie die Originale. Die
Originalaufnahmen enthalten Datei- und Programmnamen des ganzen Rechners und werden nicht veröffentlicht.
