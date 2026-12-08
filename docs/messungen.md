# Messungen (November 2026)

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

## Offen: Start über launchd

Aus dem Review (2c-2, [review-2026-12.md](review-2026-12.md)). Noch nicht gemessen.

Frage: Wie sieht ein Programm aus, das ein Agent nicht als Kind startet, sondern über launchd oder LaunchServices?

Zu messen mit `eslogger exec fork exit` aus einem CLI-Agenten heraus:

1. `open -a Terminal test.command` (Skript im Testordner)
2. `open -a TextEdit datei.txt`
3. `launchctl submit -l test.kiaudit -- /bin/sh -c 'touch <Testordner>/launchd.txt'`
4. `osascript -e 'do shell script "touch <Testordner>/osa.txt"'` (Kind von osascript, zum Vergleich)

Pro Fall festhalten: ppid, `responsible_audit_token`, Zeitabstand zum Aufruf. Danach entscheiden: Regel im Daemon
(Agent ruft `open`/`launchctl` auf, kurz darauf neuer Prozess mit ppid 1 → HINWEIS) oder nur Grenze dokumentieren.

## Offen: Claude Code aus dem nativen Installer

Die Erkennung in 2c-2 beruht auf dem Pfad aus der Anleitung von Anthropic. Zu bestätigen mit einer Aufnahme:
Pfad beim `exec`, `signing_id` und `team_id`. Ist das Programm signiert, die Signatur zusätzlich ins Profil
`claude-code` eintragen.

## Testdaten

`tests/aufnahmen/*.jsonl.gz` sind aus den drei Originalaufnahmen mit `tests/werkzeuge/reduzieren.py` entstanden:

- Nur Ereignisse von Claude, der VM, Terminal/zsh, TextEdit, Docker, tccd (Rechteänderungen) und xattr bleiben.
  Alle anderen Ereignisse werden zu neutralen Platzhaltern mit gleicher Zeit und gleicher `global_seq_num`.
- Ein Ereignis mit einem Pfad ausserhalb einer Liste erlaubter Orte fällt ganz weg.
- Nur die Felder, die der Daemon liest, bleiben. Umgebungsvariablen und Signaturdetails fallen weg.
- Benutzername → `user`, UUIDs und `/private/var/folders/<id>/` → Platzhalter.

Die gekürzten Aufnahmen liefern beim Nachspielen dieselben lesbaren Protokolle wie die Originale. Die
Originalaufnahmen enthalten Datei- und Programmnamen des ganzen Rechners und werden nicht veröffentlicht.
