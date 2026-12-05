# KIAudit

Automatisches, manipulationsgeschütztes Protokoll aller KI-Agenten auf dem Mac (Basis: `eslogger`).

**Stand:** Projekt auf Eis seit 16.11.2026. Code fertig (Version 2b-1), getestet und auditiert, aber **nicht installiert**.

## Versionen

| Version | Commit | Inhalt |
|---|---|---|
| 2a | `08e70ff` | Erste lauffähige Architektur (Daemon, Starter, Prüfung) |
| 2b-1 | `e0655c9` | Aktueller Stand: Mitteilungen, Zusatzmodul, Installer/Deinstaller, erweiterte Tests |

## Nicht in diesem Repo

- eslogger-Testaufnahmen (enthalten Systemdaten des Macs), lokal im Ordner `KIAudit-Archiv`
- Befundtexte und Umgebungsnotizen aus Phase 1
- Planung und Audit-Befunde (im claude.ai-Projekt «Claude-Protokoll Mac»)

## Wiedereinstieg

Nächster Schritt: Audit-Befunde beheben (H1–H3, M1–M4, M6, L1–L4, L7), erst danach installieren.
Vorher prüfen, ob sich macOS, Claude.app oder `/usr/bin/python3` geändert haben.

## Hinweis zu dieser GitHub-Kopie

Benutzerpfade sind durch `/Users/benutzer` ersetzt. Die Regressionstests mit echten Aufnahmen brauchen die lokalen Testaufnahmen.
