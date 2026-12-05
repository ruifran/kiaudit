# KIAudit

Automatisches, manipulationsgeschütztes Protokoll aller KI-Agenten auf dem Mac. Es hält fest, welche Dateien, Befehle und Netzwerkverbindungen Claude und andere Agenten auslösen, sodass man nachträglich prüfen kann, was sie verändert haben.

## Auf einen Blick

| | |
|---|---|
| **Zweck** | Nachvollziehen, was KI-Agenten auf dem eigenen Mac tun |
| **Status** | **Auf Eis seit 16.11.2026.** Code fertig (Version 2b-1), getestet und auditiert, aber **nicht installiert** |
| **Plattform** | macOS (Apple Silicon) |
| **Technik** | Python-Daemon auf Basis von `eslogger` (Endpoint Security von macOS), kleiner C-Starter, LaunchDaemon, Mitteilungen über `terminal-notifier` |
| **Letzter Stand** | 16.11.2026 |

## Wie es funktioniert

- Ein LaunchDaemon startet `kiaudit_daemon.py` mit Root-Rechten.
- Der Daemon liest die Ereignisse von `eslogger` und ordnet sie über `agenten.conf` den bekannten Agenten zu.
- Er schreibt sie in ein Protokoll, das die Benutzer*in lesen, aber nicht verändern kann.
- `kiaudit_pruefen.py` prüft das Protokoll auf Lücken und Manipulation.
- `kiaudit_mitteilung.py` meldet Auffälliges als macOS-Mitteilung.

## Versionen

| Version | Commit | Inhalt |
|---|---|---|
| 2a | `b949c51` | Erste lauffähige Architektur (Daemon, Starter, Prüfung) |
| 2b-1 | `021a416` | Aktueller Stand: Mitteilungen, Zusatzmodul, Installer und Deinstaller, erweiterte Tests |

## Wiedereinstieg

1. Prüfen, ob sich macOS, Claude.app oder `/usr/bin/python3` seit November 2026 geändert haben. Bei grösseren Updates eine kurze `eslogger`-Aufnahme wiederholen.
2. Audit-Befunde beheben: H1–H3, M1–M4, M6, L1–L4, L7.
3. Erst danach installieren: `sudo kiaudit/installieren.sh`. Rückgängig mit `deinstallieren.sh`.

## Nicht in diesem Repo

- `eslogger`-Testaufnahmen. Sie enthalten Systemdaten des Macs und liegen lokal im Ordner `KIAudit-Archiv`.
- Befundtexte und Umgebungsnotizen aus Phase 1.
- Planung, Audit-Befunde und Bauplan. Sie liegen im claude.ai-Projekt «Claude-Protokoll Mac».

## Platzhalter

Benutzerpfade sind durch `/Users/benutzer` ersetzt. Das Token `ghp_ABCD…` im Test ist erfunden und gehört zum Test.

## Dateien

| Pfad | Inhalt |
|---|---|
| `kiaudit/kiaudit_daemon.py` | Hauptprogramm |
| `kiaudit/kiaudit_zusatz.py` | Zusatzauswertungen |
| `kiaudit/agenten.conf` | Welche Prozesse als welcher Agent gelten |
| `kiaudit/installieren.sh`, `deinstallieren.sh` | Installation |
| `kiaudit/test_*.py`, `test_2b.sh` | Tests (die Regressionstests brauchen die lokalen Aufnahmen) |
| `VERSIONEN.md` | Versionsverlauf |
