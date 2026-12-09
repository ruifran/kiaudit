# Audit vor der Installation

Am 16.11.2026 wurde Version 2b-1 vor der ersten Installation vollständig gelesen und geprüft (pyflakes, vermin,
shellcheck, Nachspielen der Aufnahmen, Nachstellen einzelner Befunde mit dem Daemon-Code). Version 2c behebt die
meisten Befunde. Für jede Korrektur gibt es einen Fall in `tests/test_2c.py`. Gegen 2b-1 schlagen alle Fälle fehl,
die Tests erkennen die Fehler also.

| Befund | Beschreibung | Stand |
|---|---|---|
| H1 | Die Liste eigener Hilfsprozesse wurde nie geleert. Nach dem Umlauf der PIDs wurden fremde Prozesse mit einer alten PID komplett ignoriert. | behoben: pid wird bei `exit` (und bei neuem `fork`) freigegeben |
| H2 | `sudo bash installieren.sh` lief aus einem Ordner, in den Agenten schreiben dürfen. | behoben: Kopie in root-eigenen Ordner, Prüfung gegen `PRUEFSUMMEN.sha256`, nur aus der Kopie installieren. Nur auf dem Mac prüfbar, kein automatischer Test |
| H3 | Schreibzugriffe von Claude.app auf `claude_desktop_config.json` und `Claude Extensions/` galten als Eigenbetrieb. Eine neue Desktop-Extension (MCP-Server) blieb unbemerkt. | behoben: `beobachten_pfade` (HINWEIS), Inventar vergleicht Namen in Konfigurationsordnern |
| M1 | Jeder Prozess mit Benutzerrechten konnte den Mitteilungsdienst unbemerkt abschalten. | behoben: Inventar-Wächter, WARNUNG bei `launchctl` mit «kiaudit», Zustandsordner ist heikler Pfad |
| M2 | Heikle Pfade fehlten (`/opt/homebrew/`, `~/.local/bin/`, `~/.condarc`, `~/.config/gh/`), `/etc/` wirkte nie. | behoben; Meldungen pro Bereich zusammengefasst, damit z.B. `brew upgrade` nicht hunderte Zeilen erzeugt |
| M3 | «Interner Fehler» ohne Mengenbegrenzung. | behoben: höchstens 5 pro Stunde, Rest gezählt |
| M4 | Falsche WARNUNG «Rohprotokoll verändert» nach jedem unsauberen Ende. | behoben: Zustands-Hash in der Datei suchen; halbe Zeilen mit Eintrag `abbruch`, `kiaudit_pruefen.py` akzeptiert sie |
| M5 | Abhängigkeit von `/usr/bin/python3` (Xcode-Lizenz nach Updates). | offen; Installer prüft vor der Installation, gemeinsame Abhängigkeit mit dem Mitteilungsdienst dokumentiert (2c-6) |
| M6 | Lückenprüfung hing am exakten Textformat von eslogger. | behoben: Regex mit Leerzeichen, WARNUNG nach 100 Ereignissen ohne Sequenznummer |
| L1 | Aufbewahrung löschte vor dem Festhalten des Hashes. | behoben |
| L2 | Warteschlange 200'000 Zeilen (bis rund 400 MB RAM bei Rückstau). | behoben: 20'000 |
| L3 | Mitteilungsdienst schrieb seinen Zustand alle 5 s. | behoben: nur bei Änderung |
| L4 | osascript-Ersatzweg zeigte Umlaute als `\u`-Folgen. | behoben |
| L5 | Uhrsprung zurück über Mitternacht ergibt einen falschen Kettenfehler. | offen (selten) |
| L6 | `launchctl print \| grep -q` mit `pipefail` konnte fälschlich «läuft nicht» melden. | behoben |
| L7 | `deinstallieren.sh` löschte den letzten Hash. | behoben: wird zu den Protokollen gesichert |
| L8 | Beim Systemstart gilt der erste Benutzer ab uid 501 als Benutzer. | offen (bei einem Konto kein Problem) |

Zusätzlich in 2c:

- Muster für Browser-Downloads enger (genau 6 Zeichen nach dem Präfix). Vorher konnten Einstellungsdateien der App
  als Download erscheinen.
- Eigener Schreibweg «App (atomar)» für das atomare Schreiben von Claude.app.
- Rückkopie-Muster enger (6 Zeichen).
- Entfernt: `/etc/` und doppelte KIAudit-Pfade in `heikle_pfade`, ungenutzte Variable im Installer.

Noch nicht aufgeräumt: inaktive Signale (`unified_log`, `es_prozess`) und `Inventar.letzte`.

## Grenzen

Siehe [architektur.md](architektur.md#grenzen).
