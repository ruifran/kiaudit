# KIAudit

**Ein lokales Protokoll dessen, was KI-Agenten auf einem Mac tun.**

[English: README.md](README.md)

KIAudit hält fest, was KI-Agenten wie Claude Desktop, Claude Code, Gemini CLI oder Codex unter macOS tun: welche
Dateien sie anlegen, ändern oder löschen, welche Programme sie starten, welche Hintergrundobjekte sie registrieren
und wann sich ihre eigene Konfiguration ändert (zum Beispiel ein neuer MCP-Server). Dazu kommen ein Inventar der
Hintergrundprozesse und lauschenden Ports sowie alle im Terminal eingegebenen Befehle. Warnungen erscheinen als
macOS-Mitteilung, ein Tagesbericht fasst den Tag zusammen.

Grundlage ist Apples Endpoint Security über `/usr/bin/eslogger`. KIAudit läuft als root-LaunchDaemon, braucht nur
die Standardbibliothek von Python 3.9 aus macOS und baut nie eine Netzwerkverbindung auf.

> **Stand: experimentell.** KIAudit ist mit echten `eslogger`-Aufnahmen und künstlichen Ereignissen getestet
> (siehe [Tests](#tests)). Im **Dauerbetrieb auf einem echten Mac lief es noch nicht**. Lies den Code, bevor du
> etwas installierst, das als root läuft.

## Was erfasst wird

| Bereich | Was protokolliert wird |
|---|---|
| Dateien | Anlegen, Ändern, Umbenennen, Löschen durch einen Agenten und seine Kindprozesse. Atomares Schreiben (Temp-Datei + rename) wird zu einer Zeile. |
| Programme | Programmstarts unter einem Agenten oder einer Terminal-App. Passwörter und Token in Argumenten werden zu `[ENTFERNT]`. |
| Terminal | Jeder eingegebene Befehl (zsh-Hook), abgeglichen mit den Programmstarts aus Endpoint Security. Abweichungen werden markiert. |
| Hintergrund | Alle 15 Minuten: abgekoppelte Prozesse, Agenten-Prozesse (z.B. MCP-Server), lauschende Ports, LaunchAgents/-Daemons, Agenten-Konfiguration. Änderungen kommen in einen Verlauf. |
| Heikle Pfade | Schreibzugriffe auf Shell-Startdateien, `~/.ssh`, `~/.aws`, LaunchAgents, `/opt/homebrew/` und ähnliches. |
| Computer Use | Solange Claudes Computer-Use-Helfer läuft, werden Aktionen von Apps als «Benutzer oder Agent via Computer Use» markiert. |
| Warnungen | Massenänderungen und -löschungen, heikle Pfade, Lücken im Ereignisstrom, Hintergrundobjekte von Agenten, möglicher neuer KI-Agent, Abschalten von KIAudit. |

Zeilenformat in allen Protokollen:

```
Zeit | Stufe | Agent | Quelle | Aktion | Ziel | ID
2026-11-16 12:07:37 | INFO | claude-desktop | Browser-Download | heruntergeladen | ~/Downloads/Hello-World-master.zip | #13163
```

Das Rohprotokoll (`roh/*.jsonl`) trägt eine SHA-256-Hash-Kette. `kiaudit_pruefen.py` erkennt damit nachträgliche
Änderungen.

## Aufbau

```
launchd ─▶ kiaudit-starter (C, als einziges Programm mit Festplattenvollzugriff)
              └─▶ /usr/bin/python3 kiaudit_daemon.py
                     ├─▶ /usr/bin/eslogger  (Endpoint-Security-Ereignisse als JSON)
                     ├─ Prozessbaum im Speicher, Zuordnung zu Agentenprofilen
                     ├─ Inventar-Thread (ps, lsof, launchctl) alle 15 Min.
                     └─▶ /Library/Logs/KIAudit/  (gehört root, lesbar für die Gruppe admin)

LaunchAgent (läuft als Benutzer) ─▶ kiaudit_mitteilung.py ─▶ terminal-notifier
zsh-Hook (root-eigene Datei, aus ~/.zshrc eingebunden) ─▶ ~/Library/Logs/KIAudit-zsh/
```

Zuordnung pro Ereignis: Der Prozess selbst passt auf ein Agentenprofil, sonst sein *responsible process* (so
werden Schreibzugriffe aus Claudes Linux-VM erkannt), sonst ein Vorfahre im Prozessbaum, sonst «Benutzer».
Die Profile stehen in `kiaudit/agenten.conf`. Ein neuer Agent ist ein neuer JSON-Eintrag.

Mehr dazu: [docs/architektur.md](docs/architektur.md), [docs/messungen.md](docs/messungen.md) (Messungen, auf
denen der Aufbau beruht), [docs/audit.md](docs/audit.md) (Audit vor der Installation und Korrekturen).

## Voraussetzungen

- macOS 13 oder neuer (`eslogger`), getestet mit macOS 27
- `/usr/bin/python3` (Xcode oder Command Line Tools), `clang` und `codesign` für das kleine Startprogramm
- ein Administratorkonto für `sudo`
- optional [`terminal-notifier`](https://github.com/julienXX/terminal-notifier) für anklickbare Mitteilungen

## Installation

KIAudit läuft als root. Installiere es nur aus einem Ordner, in den kein KI-Agent schreiben kann, und prüfe die
Dateien vorher.

1. Repository in einen Ordner klonen, der für **keinen** Agenten freigegeben ist:
   ```sh
   git clone https://github.com/ruifran/kiaudit.git
   cd kiaudit/kiaudit
   ```
2. Dateien prüfen und die Prüfsumme der Prüfsummendatei mit dem Wert unten vergleichen:
   ```sh
   shasum -a 256 -c PRUEFSUMMEN.sha256
   shasum -a 256 PRUEFSUMMEN.sha256
   ```
   SHA-256 von `kiaudit/PRUEFSUMMEN.sha256` für Version 2c-1r:
   `3c3680dd0a62b3d709e857aab4407794835c0eaadaa8a341a6ee7a72b9653a2a`
3. Trockenlauf, ändert nichts:
   ```sh
   sudo bash installieren.sh --nur-pruefen
   ```
4. Installieren. Das Skript kopiert alle Dateien in einen root-eigenen Ordner, prüft sie dort und installiert nur
   aus dieser Kopie. Jeder Schritt wird erklärt und wartet auf Enter:
   ```sh
   sudo bash installieren.sh --pruefsumme <Wert aus Schritt 2>
   ```
5. Wenn das Skript danach fragt: `kiaudit-starter` Festplattenvollzugriff geben (Systemeinstellungen →
   Datenschutz & Sicherheit).

Entfernen mit `sudo bash deinstallieren.sh`. Das Skript fragt, ob die Protokolle bleiben sollen.

## Tests

Alle Tests laufen ohne root unter macOS oder Linux, ab Python 3.7:

```sh
bash tests/alle_tests.sh
```

- Drei echte `eslogger`-Aufnahmen, gekürzt und anonymisiert (`tests/aufnahmen/`), werden nachgespielt und mit
  Referenzausgaben (`tests/erwartet/`) verglichen. Die gekürzten Aufnahmen liefern genau dieselben Protokolle wie
  die Originale.
- Künstliche Kernfälle, die Teile aus 2b (zsh-Abgleich, Inventar, Tagesbericht, Aufbewahrung) und ein Fall pro
  Audit-Korrektur (`tests/test_2c.py`, 14 Fälle; gegen die Vorversion 2b-1 schlagen alle fehl).

Installer und Startprogramm lassen sich nur auf einem echten Mac prüfen.

## Grenzen

- Was Claude in seiner Linux-VM ausführt (Befehle, Netzwerk), sieht macOS nicht. Sichtbar sind nur
  Dateiänderungen in freigegebenen Ordnern.
- Computer Use lässt sich nur über ein Zeitfenster zuordnen, weil die gesteuerte App selbst schreibt.
- CLI-Agenten werden über Programmname und Argumente erkannt. Ein umbenanntes Programm gilt als «Benutzer».
- Jeder Prozess mit Benutzerrechten kann die Protokolle lesen (Gruppe admin) und den zsh-Hook fälschen.
- Die Hash-Kette zeigt Änderungen, verhindert sie aber nicht: Wer root hat, kann sie neu berechnen. Der Schutz
  beruht darauf, dass Agenten kein root haben.
- KIAudit beobachtet und warnt nur. Es blockiert nichts und macht nichts rückgängig.

## Sicherheit

Wie du eine Schwachstelle meldest, steht in [SECURITY.md](SECURITY.md).

## Lizenz

[GNU General Public License v3.0](LICENSE). Du darfst KIAudit nutzen, untersuchen, verändern und weitergeben.
Veränderte Versionen, die du weitergibst, müssen unter derselben Lizenz stehen.
