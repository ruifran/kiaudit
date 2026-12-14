#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
KIAudit: Zusammenfassung für den Probebetrieb («kicheck»). Liest nur, braucht kein sudo, schreibt nichts in
/Library. Gedacht für den Benutzer (Admin), der die Protokolle (root:admin 0640) lesen darf.

  /usr/bin/python3 -I tests/werkzeuge/probebetrieb.py
  alias kicheck='/usr/bin/python3 -I ~/KIAudit-Installation/kiaudit-2c-6/tests/werkzeuge/probebetrieb.py'

Zeitraum: seit dem letzten Lauf (Merker letzter-lauf.txt im Ausgabeordner), höchstens 7 Tage, beim ersten Lauf
2 Tage. Für «NEU» und den Verlauf werden zusätzlich die 7 Tage davor gelesen.
Ausgabe: Bildschirm und <ausgabe>/JJJJ-MM-TT_HHMM.txt. Keine Befehlstexte aus dem Terminal, nur Anzahlen.

Python 3.9 (macOS /usr/bin/python3), nur Standardbibliothek, kein Netz.
"""

import argparse
import calendar
import collections
import datetime
import errno
import gzip
import json
import os
import re
import subprocess
import sys
import time

LOGS = "/Library/Logs/KIAudit"
PRUEFEN = "/Library/Application Support/KIAudit/bin/kiaudit_pruefen.py"
ZUSTAND = "/Library/Application Support/KIAudit/zustand.json"
AUSGABE = "~/Projekte/KIAudit-Archiv/probebetrieb"
TAG = 86400
WAKE_FENSTER = 120          # Lücke bis 2 Min. nach Wake/DarkWake/FullWake gilt als «nach Aufwachen» (Entscheid 14.12.)
START_FENSTER = 120         # Lücke bis 2 Min. nach «Daemon gestartet»: Prozessbaum wird aufgebaut
ROH_ALTER_MAX = 180         # Puls jede Minute: ältere letzte Rohzeile = Daemon steht
ZAHL_RE = re.compile(r"\d+")
# Kennungen in Pfaden (Hash, UUID, Temp-Namen): für Gruppen wie Zahlen behandeln, sonst wäre jede Wiederholung NEU
KENNUNG_RE = re.compile(r"[0-9A-Fa-f]{8,}(?:-[0-9A-Fa-f]{4,})*|\d+")
STEUER_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")
KONFIG_MAX = 20             # mehr «Agenten-Konfiguration: überschrieben» pro Tag als normal (5–15)
ZEITRAUM_MIN = 6 * 3600     # kürzerer Zeitraum seit dem letzten Lauf: Merker prüfen
LISTE_MAX = 25
LUECKE_RE = re.compile(r"^Lücke im ES-Strom: (\d+) Ereignisse fehlen")
# Nur echtes Aufwachen: «Wake», «DarkWake», «FullWake» als ganze Spalte (danach Leerraum bis zum Tab), nicht
# «Wake Requests» (geplante Weckaufträge im laufenden Betrieb, Antigravity 2.1, 14.12.2026)
WAKE_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) [+-]\d{4} +(Wake|DarkWake|FullWake)(?:\t| {2,})")
VERSION_RE = re.compile(r"^Version (\S+?),")
DATUM_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.(log|md|jsonl|jsonl\.gz)$")


def datum(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def hm(ts):
    return time.strftime("%d.%m. %H:%M", time.localtime(ts))


def lokal_zu_ts(text):
    return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))


LESEFEHLER = []         # Dateien, die es gibt, die aber nicht lesbar sind (kommt unter «Zu prüfen»)


def maskiert(text):
    """Steuerzeichen sichtbar machen (der Daemon maskiert schon; das hier schützt das Terminal zusätzlich)."""
    return STEUER_RE.sub(lambda m: "\\x%02x" % ord(m.group(0)), text)


def gekuerzt(text, n):
    return text if len(text) <= n else text[:n - 1] + "…"


def oeffnen(pfad):
    """Zum Lesen öffnen; fehlende Datei still, andere Fehler merken. Nur «\\n» trennt Zeilen."""
    try:
        return open(pfad, encoding="utf-8", errors="replace", newline="\n")
    except OSError as e:
        if e.errno != errno.ENOENT:
            LESEFEHLER.append("%s (%s)" % (pfad, e.strerror))
        return None


def zeilen(pfad, von, bis):
    """Zeilen im Format Zeit | Stufe | Agent | Quelle | Aktion | Ziel | ID -> [ts, stufe, agent, quelle, aktion, ziel]"""
    f = oeffnen(pfad)
    if f is None:
        return
    with f:
        for z in f:
            t = maskiert(z.rstrip("\n")).split(" | ")
            if len(t) < 7:
                continue
            try:
                ts = lokal_zu_ts(t[0])
            except ValueError:
                continue
            if von <= ts < bis:
                yield [ts] + t[1:6]


def tage_zwischen(von, bis):
    """Kalendertage von «von» bis «bis» (einschliesslich). Nach Kalender, nicht in Schritten von 86400 s: sonst
    fehlt beim Wechsel auf Sommerzeit ein Tag (Antigravity 2.6)."""
    d = datetime.date.fromtimestamp(von)
    ende = datetime.date.fromtimestamp(bis)
    aus = []
    while d <= ende:
        aus.append(d.isoformat())
        d += datetime.timedelta(days=1)
    return aus


class Leser:
    def __init__(self, logs, home):
        self.logs = logs
        self.home = home.rstrip("/")

    def kurz(self, pfad):
        if self.home and (pfad == self.home or pfad.startswith(self.home + "/")):
            return "~" + pfad[len(self.home):]
        return re.sub(r"^/Users/[^/]+", "~", pfad)

    @staticmethod
    def pfad_teil(ziel):
        """Nur der Pfad: bei Umbenennen das Ziel nach « → », bei Programmen ohne Argumente und Starter."""
        p = re.split(r" → | -> ", ziel)[-1]
        p = p.split(" (Starter:")[0]
        p = re.split(r" -{1,2}[A-Za-z]| \(", p)[0]
        return p.strip()

    def ordner(self, ziel):
        p = self.kurz(self.pfad_teil(ziel))
        if "/" not in p:
            return p
        return p.rsplit("/", 1)[0] + "/"

    def gruppe(self, z):
        """Schlüssel für Warnungen und Hinweise: Agent, Quelle, Aktion ohne Zahlen, Ziel ohne Kennungen.
        Warnungen: ganzer Dateiname (eine neue heikle Datei im selben Ordner ist NEU, Antigravity 2.4).
        Sonst: Ordner bzw. Programm. Hash-, UUID- und Zahlenteile werden zu «N» (sonst Dauer-NEU)."""
        aktion = ZAHL_RE.sub("N", z[4])
        # erster Pfad im Ziel (auch nach «TCP *:4444 » oder relativ wie «Contents/…»)
        m = re.search(r"(?:^|\s)([~/]\S*|[A-Za-z][^\s/]*/\S*)", z[5])
        if not m:
            return (z[2], z[3], aktion, "")
        vor = KENNUNG_RE.sub("N", z[5][:m.start(1)])
        ziel = z[5][m.start(1):]
        teil = self.kurz(self.pfad_teil(ziel)) if z[1] == "WARNUNG" else self.ordner(ziel)
        return (z[2], z[3], aktion, vor + KENNUNG_RE.sub("N", teil))

    def warnungen(self, von, bis):
        return list(zeilen(os.path.join(self.logs, "WARNUNGEN.log"), von, bis))

    def system(self, von, bis):
        aus = []
        for d in tage_zwischen(von, bis):
            aus += list(zeilen(os.path.join(self.logs, "system", d + ".log"), von, bis))
        return aus

    def hinweise(self, von, bis):
        h = [z for z in self.system(von, bis) if z[1] == "HINWEIS"]
        h += [z for z in self.inventar(von, bis) if z[1] == "HINWEIS"]
        return sorted(h, key=lambda z: z[0])

    def inventar(self, von, bis):
        return list(zeilen(os.path.join(self.logs, "hintergrund", "verlauf.log"), von, bis))

    def terminal(self, von, bis):
        aus = []
        for d in tage_zwischen(von, bis):
            aus += list(zeilen(os.path.join(self.logs, "terminal", d + ".log"), von, bis))
        return aus

    def agenten(self, von, bis):
        aus = []
        try:
            namen = sorted(os.listdir(os.path.join(self.logs, "agenten")))
        except OSError:
            namen = []
        for n in namen:
            for d in tage_zwischen(von, bis):
                aus += list(zeilen(os.path.join(self.logs, "agenten", n, d + ".log"), von, bis))
        return aus


def gruppieren(leser, liste, frueher, vergleich=True):
    """-> [(anzahl, schluessel, erstes_ts, letztes_ts, neu, ziel)], NEU zuerst, dann nach Anzahl absteigend.
    Ohne Vergleichsdaten (erster Lauf, Protokolle jünger als der Zeitraum) ist nichts NEU."""
    alt = set(leser.gruppe(z) for z in frueher)
    g = collections.OrderedDict()
    for z in liste:
        k = leser.gruppe(z)
        if k not in g:
            g[k] = [0, z[0], z[0], z[5]]
        g[k][0] += 1
        g[k][2] = z[0]
    aus = [(v[0], k, v[1], v[2], vergleich and k not in alt, v[3]) for k, v in g.items()]
    aus.sort(key=lambda e: (not e[4], -e[0], e[2]))
    return aus


def gruppe_text(leser, e):
    n, k, t0, t1, neu, ziel = e
    agent, quelle, aktion, ordner = k
    zeit = hm(t0) if n == 1 else "%s bis %s" % (hm(t0), hm(t1))
    beispiel = gekuerzt(leser.kurz(ziel), 160) if n == 1 else ordner
    if beispiel and beispiel in aktion:
        beispiel = ""       # z.B. «Starker Anstieg bei Ereignistyp fork: …» mit Ziel «fork»
    return "%s%d× %s, %s: %s%s (%s)" % ("NEU  " if neu else "     ", n, agent, quelle, aktion,
                                         " " + beispiel if beispiel else "", zeit)


KZ_ROH = ("ereignisse_10min", "warteschlange", "baum", "rss_max_mb")


def kennzahlen_roh(logs, tage):
    """Höchstwerte pro Tag aus den Kennzahlen im Rohprotokoll (alle 10 Min.). Das Systemprotokoll hat nur eine
    Zeile pro Stunde (Antigravity 2.5, Mistral 2.1). rss_max_mb ist die Spitze seit Daemon-Start.
    -> {tag: {name: wert}} oder None, wenn kein Rohprotokoll lesbar ist."""
    tage = set(tage)
    aus, gelesen = collections.defaultdict(dict), False
    for n in sorted(os.listdir(os.path.join(logs, "roh"))) if os.path.isdir(os.path.join(logs, "roh")) else []:
        m = DATUM_RE.match(n)
        # Einträge kurz nach Mitternacht können in der Datei des Vortags stehen: Nachbartage mitlesen
        if not m or not m.group(2).startswith("jsonl"):
            continue
        d0 = datetime.date.fromisoformat(m.group(1))
        if not tage & {(d0 + datetime.timedelta(days=k)).isoformat() for k in (-1, 0, 1)}:
            continue
        pfad = os.path.join(logs, "roh", n)
        try:
            f = gzip.open(pfad, "rt", encoding="utf-8", errors="replace") if n.endswith(".gz") \
                else open(pfad, encoding="utf-8", errors="replace")
        except OSError as e:
            if e.errno != errno.ENOENT:
                LESEFEHLER.append("%s (%s)" % (pfad, e.strerror))
            continue
        try:
            with f:
                gelesen = True
                for z in f:
                    if '"kennzahlen"' not in z:
                        continue
                    try:
                        k = json.loads(z)
                        ts = calendar.timegm(time.strptime(k["t"][:19], "%Y-%m-%dT%H:%M:%S"))
                    except (ValueError, KeyError, TypeError):
                        continue
                    if k.get("e") != "kennzahlen":
                        continue
                    d = datum(ts)
                    if d not in tage:
                        continue
                    for name in KZ_ROH:
                        w = k.get(name)
                        if isinstance(w, (int, float)) and not isinstance(w, bool):
                            aus[d][name] = max(aus[d].get(name, w), w)
        except (OSError, EOFError):     # kaputte .gz: BadGzipFile ist ein OSError
            continue
    return aus if gelesen else None


def kennzahlen(system_zeilen):
    """Höchstwerte der stündlichen Kennzahlen-Zeilen pro Tag (Ersatz, wenn das Rohprotokoll nicht lesbar ist)."""
    tage = collections.defaultdict(dict)
    for z in system_zeilen:
        if z[3] != "Kennzahlen":
            continue
        for teil in z[5].split(", "):
            t = teil.rsplit(" ", 1)
            if len(t) != 2:
                continue
            try:
                w = float(t[1])
            except ValueError:
                continue
            d = tage[datum(z[0])]
            d[t[0]] = max(d.get(t[0], w), w)
    return tage


def befehl(args, timeout=30):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)


def launchd_status(ziel):
    code, text = befehl(["/bin/launchctl", "print", ziel])
    if code is None:
        return "nicht prüfbar (%s)" % text.strip()[:60]
    if code != 0:
        return "NICHT GELADEN"
    m = re.search(r"^\s*state = (\S+)", text, re.M)
    p = re.search(r"^\s*pid = (\d+)", text, re.M)
    s = m.group(1) if m else "?"
    return ("läuft (pid %s)" % p.group(1)) if s == "running" and p else s.upper()


def wake_zeiten(pmset_text):
    aus = []
    for z in pmset_text.splitlines():
        m = WAKE_RE.match(z)
        if m:
            try:
                aus.append((lokal_zu_ts(m.group(1)), m.group(2)))
            except ValueError:
                pass
    return sorted(aus)


def letzter_wake(wakes, ts):
    v = None
    for w in wakes:
        if w[0] <= ts + 5:
            v = w
        else:
            break
    return v


def groesse(pfad):
    gesamt = 0
    for wurzel, ordner, dateien in os.walk(pfad):
        for n in dateien:
            try:
                gesamt += os.lstat(os.path.join(wurzel, n)).st_size
            except OSError:
                pass
    return gesamt


def mb(b):
    return "%.1f" % (b / 1048576.0)


def roh_dateien(logs):
    aus = {}
    try:
        for n in os.listdir(os.path.join(logs, "roh")):
            m = DATUM_RE.match(n)
            if m and m.group(2).startswith("jsonl"):
                try:
                    st = os.lstat(os.path.join(logs, "roh", n))
                except OSError:
                    continue
                aus[m.group(1)] = (st.st_size, st.st_mtime, n.endswith(".gz"))
    except OSError:
        pass
    return aus


def kette(pruefen, roh, zustand):
    """Hash-Kette mit kiaudit_pruefen.py. Ohne sudo ist der Zustand nicht lesbar; die Kette selbst wird geprüft."""
    if not os.path.isfile(pruefen):
        return ["nicht prüfbar: %s fehlt" % pruefen], True
    py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
    code, text = befehl([py, "-I", pruefen, "--roh", roh, "--zustand", zustand], timeout=600)
    if code is None:
        return ["nicht prüfbar: %s" % text.strip()[:80]], True
    aus, luecken, pausen, ohne_zustand = [], 0, 0, False
    for z in text.splitlines():
        if z.startswith("LÜCKE"):
            luecken += 1
        elif z.startswith("HINWEIS") and "ohne Ereignis mit Zeitstempel" in z:
            pausen += 1     # Ruhezustand des Mac, normal
        elif z.startswith("HINWEIS Zustand") and "fehlt oder ist nicht lesbar" in z:
            ohne_zustand = True
        elif z.startswith(("FEHLER", "HINWEIS")):
            aus.append(z)
    ende = text.strip().splitlines()[-1] if text.strip() else "keine Ausgabe"
    aus.insert(0, "%s%s; über alle Rohdateien (nicht nur Zeitraum) %d Pausen ohne Puls (Ruhezustand), "
                  "%d gemeldete Lücken" % (
        "intakt" if code == 0 else "FEHLER: " + ende, ", ohne Zustand (dafür sudo)" if ohne_zustand else "",
        pausen, luecken))
    return aus, code != 0


AUSGABE_RE = re.compile(r"^(\d{4}-\d\d-\d\d)_(\d\d)(\d\d)\.txt$")


def ordner_oeffnen(ordner, anlegen):
    """Ausgabeordner als Verzeichnis-Deskriptor, nie über einen Symlink (Antigravity 3.2). Alle Dateien werden
    relativ dazu geöffnet. Ein Agent mit Schreibrecht im Archiv kann den Ordner sonst umleiten."""
    if anlegen:
        os.makedirs(ordner, 0o755, exist_ok=True)
    return os.open(ordner, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def schreiben(ordner, name, text):
    """Als Benutzer in den Archivordner. Kein Symlink als Ziel (O_NOFOLLOW), nie überschreiben (O_EXCL)."""
    dfd = ordner_oeffnen(ordner, True)
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dfd)
    finally:
        os.close(dfd)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return os.path.join(ordner, name)


def merker_lesen(ordner):
    """-> (ts oder None, Text für «Zu prüfen» oder None)"""
    try:
        dfd = ordner_oeffnen(ordner, False)
    except OSError as e:
        if e.errno == errno.ENOENT:
            return None, None
        return None, "Ausgabeordner nicht als Ordner lesbar (Symlink?): %s" % ordner
    try:
        fd = os.open("letzter-lauf.txt", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
        with os.fdopen(fd, encoding="utf-8") as f:
            return lokal_zu_ts(f.read().strip()[:19]), None
    except OSError as e:
        if e.errno == errno.ENOENT:
            return None, None
        return None, "Merker letzter-lauf.txt nicht lesbar (%s)" % e.strerror
    except ValueError:
        return None, "Merker letzter-lauf.txt unlesbar"
    finally:
        os.close(dfd)


def letzte_ausgabe(ordner):
    """Zeit (Minute) der jüngsten gespeicherten Zusammenfassung, None wenn keine."""
    try:
        namen = os.listdir(ordner)
    except OSError:
        return None
    zeiten = []
    for n in namen:
        m = AUSGABE_RE.match(n)
        if m:
            try:
                zeiten.append(lokal_zu_ts("%s %s:%s:00" % m.groups()))
            except ValueError:
                pass
    return max(zeiten) if zeiten else None


def merker_schreiben(ordner, ts):
    """Temp-Datei mit zufälligem Namen und O_EXCL, dann umbenennen: ein vorbereiteter Symlink oder harter Link
    wird nie beschrieben (Antigravity 3.2)."""
    dfd = ordner_oeffnen(ordner, True)
    try:
        tmp = "letzter-lauf.txt.%s.tmp" % os.urandom(6).hex()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dfd)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) + "\n")
        os.rename(tmp, "letzter-lauf.txt", src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)


def bericht(a, jetzt, seit, rot_vorab=()):
    L, rot = [], list(rot_vorab)
    del LESEFEHLER[:]
    leser = Leser(a.logs, a.home)
    vorher = seit - 7 * TAG

    L.append("KIAudit Probebetrieb: %s bis %s (Zeitraum; Abschnitte 1, 2, 9: auch die Tage davor)"
             % (hm(seit), hm(jetzt)))
    L.append("")

    # 1. Gesundheit
    L.append("## 1. Gesundheit")
    roh = roh_dateien(a.logs)
    if a.ohne_system:
        L.append("- Dienste, eslogger, Aufwachzeiten: nicht geprüft (--ohne-system)")
    else:
        d = launchd_status("system/ch.kiaudit.daemon")
        m = launchd_status("gui/%d/ch.kiaudit.mitteilung" % os.getuid())
        code, text = befehl(["/usr/bin/pgrep", "-x", "eslogger"])
        es = "läuft" if code == 0 else "LÄUFT NICHT"
        L.append("- Daemon: %s; eslogger: %s; Mitteilungsdienst: %s" % (d, es, m))
        if not d.startswith("läuft"):
            rot.append("Daemon läuft nicht")
        if code != 0:
            rot.append("eslogger läuft nicht")
        if not m.startswith("läuft"):
            rot.append("Mitteilungsdienst läuft nicht")
        if roh:
            alter = jetzt - max(v[1] for v in roh.values())
            L.append("- letzte Rohzeile vor %d s (Puls jede Minute, Grenze %d s)" % (alter, ROH_ALTER_MAX))
            if alter > ROH_ALTER_MAX:
                rot.append("Rohprotokoll seit %d s nicht geschrieben" % alter)
    if not roh:
        L.append("- KEINE Rohdateien in %s/roh (nicht lesbar?)" % a.logs)
        rot.append("Rohprotokoll nicht lesbar")
    L.append("- Platz: KIAudit gesamt %s MB, Rohdateien %d" % (mb(groesse(a.logs)), len(roh)))
    sys_alle = leser.system(vorher, jetzt)
    kz_alle = kennzahlen_roh(a.logs, tage_zwischen(jetzt - 6 * TAG, jetzt))
    quelle_kz = "alle 10 Min. aus dem Rohprotokoll"
    if kz_alle is None:
        kz_alle = kennzahlen(sys_alle)
        quelle_kz = "nur 1 Messung pro Stunde aus dem Systemprotokoll"
    namen = (("ereignisse_10min", "Ereignisse/10 Min."), ("warteschlange", "Warteschlange"), ("baum", "Prozessbaum"),
             ("rss_max_mb", "Speicher MB (Spitze seit Start)"))
    for d in tage_zwischen(seit, jetzt):
        if kz_alle.get(d):
            L.append("- Höchstwerte %s: %s" % (d, ", ".join(
                "%s %d" % (t, kz_alle[d][k]) for k, t in namen if k in kz_alle[d])))
    L.append("  (%s; Lücken pro Tag siehe Abschnitt 9)" % quelle_kz)
    L.append("")

    # 2. Hash-Kette
    L.append("## 2. Hash-Kette")
    k_text, k_fehler = kette(a.pruefen, os.path.join(a.logs, "roh"), a.zustand)
    L += ["- " + z for z in k_text]
    if k_fehler:
        rot.append("Hash-Kette " + ("nicht prüfbar" if k_text[0].startswith("nicht prüfbar") else "fehlerhaft"))
    L.append("")

    # 3. Warnungen
    w_jetzt = leser.warnungen(seit, jetzt)
    w_alt = leser.warnungen(vorher, seit)
    w_ohne = [z for z in w_jetzt if not LUECKE_RE.match(z[4])]
    # NEU nur, wenn es vor dem Zeitraum schon Protokolle gab (sonst wäre beim ersten Lauf alles NEU)
    vergleich = any(z[0] < seit for z in sys_alle)
    L.append("## 3. Warnungen ohne Lücken (%d, %s)" % (len(w_ohne), "NEU = in den 7 Tagen davor nicht vorgekommen"
                                                       if vergleich else "keine Vortage: ohne NEU-Markierung"))
    gruppen = gruppieren(leser, w_ohne, w_alt, vergleich)
    neu = [e for e in gruppen if e[4]]
    # NEU über alle Gruppen, nicht nur die angezeigten (Antigravity 2.2, Mistral 1.4); NEU steht zuerst
    if neu:
        arten = list(dict.fromkeys("%s, %s" % (e[1][0], e[1][2]) for e in neu))
        rot.append("%s: %s%s" % ("neue Warnung" if len(neu) == 1 else "%d neue Warnungen" % len(neu),
                                 "; ".join(arten[:3]), " und weitere" if len(arten) > 3 else ""))
    for e in gruppen[:LISTE_MAX]:
        L.append(gruppe_text(leser, e))
    if len(gruppen) > LISTE_MAX:
        L.append("     … weitere %d Gruppen" % (len(gruppen) - LISTE_MAX))
    if not gruppen:
        L.append("Keine (ausser Lücken).")
    L.append("")

    # 4. Lücken und Unterbrüche
    wakes = []
    if not a.ohne_system or a.pmset:
        if a.pmset:
            try:
                with open(a.pmset, encoding="utf-8", errors="replace") as f:
                    wakes = wake_zeiten(f.read())
            except OSError:
                pass
        else:
            code, text = befehl(["/usr/bin/pmset", "-g", "log"], timeout=60)
            wakes = wake_zeiten(text or "")
    L.append("## 4. Lücken und Unterbrüche")
    starts = []         # (ts, version)
    for z in sys_alle:
        if z[4] == "Daemon gestartet":
            m = VERSION_RE.match(z[5])
            starts.append((z[0], m.group(1) if m else "?"))
    aktuell = starts[-1][1] if starts else None
    luecken = collections.OrderedDict()     # (minute, art) -> [anzahl, ereignisse]
    ohne_wake = []
    for z in w_jetzt:
        m = LUECKE_RE.match(z[4])
        if not m:
            continue
        st = None
        for s_ts, s_v in starts:
            if s_ts <= z[0] + 5:
                st = (s_ts, s_v)
        version = st[1] if st else "?"
        w = letzter_wake(wakes, z[0])
        if w and z[0] - w[0] <= WAKE_FENSTER:
            art = "nach Aufwachen (%s %s)" % (w[1], time.strftime("%H:%M:%S", time.localtime(w[0])))
        elif st and z[0] - st[0] <= START_FENSTER:
            art = "nach Daemon-Start"
        elif aktuell and version not in ("?", aktuell):
            art = "unter älterer Version, nur zur Info"
        elif not wakes:
            art = "Aufwachzeiten unbekannt, prüfen"
            ohne_wake.append(z[0])
        else:
            art = "OHNE AUFWACHEN, prüfen"
            ohne_wake.append(z[0])
        k = (hm(z[0]), "%s, %s" % (art, version))
        e = luecken.setdefault(k, [0, 0])
        e[0] += 1
        e[1] += int(m.group(1))
    if ohne_wake:
        rot.append("%s %s (%s)" % ("1 Lücke" if len(ohne_wake) == 1 else "%d Lücken" % len(ohne_wake),
                                   "ohne Aufwachen" if wakes else "ohne Aufwachzeiten (pmset)",
                                   hm(ohne_wake[0]) if len(ohne_wake) == 1 else
                                   "%s bis %s" % (hm(ohne_wake[0]), hm(ohne_wake[-1]))))
    for i, ((minute, art), (n, ereignisse)) in enumerate(luecken.items()):
        if i == LISTE_MAX:
            L.append("- … weitere %d Minuten mit Lücken" % (len(luecken) - LISTE_MAX))
            break
        L.append("- %s %s, %d Ereignisse: %s" % (minute, "1 Lücke" if n == 1 else "%d Lücken" % n, ereignisse, art))
    neu_st = [v for t, v in starts if t >= seit]
    if neu_st:
        versionen = list(dict.fromkeys(neu_st))
        L.append("- Daemon gestartet: %d×, Version%s %s" % (len(neu_st), "en" if len(versionen) > 1 else "",
                                                             " → ".join(versionen)))
    ereignisse4 = collections.OrderedDict()     # Aktion ohne Zahlen -> [anzahl, erste Zeile]
    for z in sys_alle:
        if z[0] < seit or z[0] >= jetzt:
            continue
        if not z[4].startswith(("Daemon beendet", "Daemon wurde nicht sauber", "Rückstau",
                                "Lückenprüfung", "Überwachung unterbrochen", "ES-Zähler neu", "eslogger beendet",
                                "Interner Fehler")):
            continue
        if z[4] == "Daemon beendet" and z[5] == "Ende der Aufnahme":
            continue        # nur beim Nachspielen
        # SIGTERM = gewöhnlicher Stopp (Neustart des Mac, Update, Installation): anzeigen, nicht rot.
        # Unterbruch nach sauberem Stopp ebenso. Alles andere ist rot (Antigravity 2.3, Mistral 1.1, 1.2).
        gewoehnlich = (z[4] == "Daemon beendet" and z[5] == "SIGTERM") or \
            (z[4].startswith("Überwachung unterbrochen") and z[1] == "INFO")
        if not gewoehnlich:
            rot.append("Überwachung unterbrochen, nicht sauber beendet" if "nicht sauber" in z[4]
                       and z[4].startswith("Überwachung") else gekuerzt(ZAHL_RE.sub("N", z[4]), 60))
        k = ZAHL_RE.sub("N", z[4])
        e = ereignisse4.setdefault(k, [0, z])
        e[0] += 1
    for k, (n, z) in ereignisse4.items():
        L.append("- %s %s %s%s" % (hm(z[0]), z[4], gekuerzt(leser.kurz(z[5]), 80),
                                   " (%d×, erstes)" % n if n > 1 else ""))
    if L[-1].startswith("## 4"):
        L.append("Keine.")
    L.append("")

    # 5. Hinweise
    h_jetzt = leser.hinweise(seit, jetzt)
    L.append("## 5. Hinweise (%d)" % len(h_jetzt))
    hg = gruppieren(leser, h_jetzt, leser.hinweise(vorher, seit), vergleich)
    konfig = collections.Counter((datum(z[0]), z[2]) for z in h_jetzt
                                 if z[4].startswith("Agenten-Konfiguration: überschrieben"))
    for (d, agent), n in sorted(konfig.items()):
        if n > KONFIG_MAX:
            rot.append("%d× Agenten-Konfiguration überschrieben am %s durch %s" % (n, d[8:10] + "." + d[5:7] + ".",
                                                                               agent))
    if any(z[4].startswith("zsh-Hook meldet keine Befehle") for z in h_jetzt):
        rot.append("zsh-Hook meldet keine Befehle mehr")
    for e in hg[:20]:
        L.append(gruppe_text(leser, e))
    if len(hg) > 20:
        L.append("     … weitere %d Gruppen" % (len(hg) - 20))
    if not hg:
        L.append("Keine.")
    L.append("")

    # 6. Terminal
    term = leser.terminal(seit, jetzt)
    hook = sum(1 for z in term if z[3].startswith("zsh-Hook"))
    nur_es = sum(1 for z in term if not z[3].startswith("zsh-Hook") and z[4].startswith("gestartet"))
    L.append("## 6. Terminal")
    L.append("- eingegebene Befehle (zsh-Hook): %d; Programmstarts ohne Hook-Eintrag: %d" % (hook, nur_es))
    if hook == 0 and nur_es > 0:
        rot.append("keine Hook-Einträge trotz Programmstarts im Terminal")
    abw = collections.Counter(ZAHL_RE.sub("N", z[4]) for z in term if z[1] != "INFO")
    for aktion, n in abw.most_common(10):
        L.append("- %d× %s" % (n, aktion))
    L.append("")

    # 7. Rauschen
    ag = leser.agenten(seit, jetzt)
    L.append("## 7. Häufigste Agent + Ordner (%d Zeilen in Agentenprotokollen)" % len(ag))
    rc = collections.Counter((z[2], z[3], "(Programmstarts)" if "gestartet" in z[4] else leser.ordner(z[5]))
                             for z in ag)
    for (agent, quelle, ordner), n in rc.most_common(10):
        L.append("- %d %s, %s: %s" % (n, agent, quelle, ordner))
    L.append("")

    # 8. Inventar
    inv = leser.inventar(seit, jetzt)
    L.append("## 8. Hintergrund-Inventar (%d Änderungen)" % len(inv))
    # Benutzer-Änderungen (Ports, XPC-Dienste) nur gezählt, Agenten und KIAudit einzeln
    arten = collections.Counter((z[2], ZAHL_RE.sub("N", z[4])) for z in inv if z[2] == "Benutzer")
    for (agent, aktion), n in arten.most_common(8):
        L.append("- %d× %s: %s" % (n, agent, aktion))
    einzeln = [z for z in inv if z[2] != "Benutzer"]
    for z in einzeln[:15]:
        L.append("- %s %s %s: %s" % (hm(z[0]), z[2], z[4], gekuerzt(leser.kurz(z[5]), 90)))
    if len(einzeln) > 15:
        L.append("- … weitere %d in hintergrund/verlauf.log" % (len(einzeln) - 15))
    L.append("")

    # 9. Verlauf
    L.append("## 9. Verlauf pro Tag (7 Tage, auch vor dem Zeitraum)")
    L.append("Tag        | Warn | Lücken (Ereign.) | Hinw | Agent-Zeilen | Hook | Roh MB | max Ereign./10 Min")
    w_alle = w_alt + w_jetzt
    h_alle = leser.hinweise(vorher, jetzt)
    ag_alle = leser.agenten(vorher, jetzt)
    term_alle = leser.terminal(vorher, jetzt)
    for d in tage_zwischen(jetzt - 6 * TAG, jetzt):
        wd = [z for z in w_alle if datum(z[0]) == d]
        lk = [int(LUECKE_RE.match(z[4]).group(1)) for z in wd if LUECKE_RE.match(z[4])]
        r = roh.get(d)
        L.append("%s | %4d | %3d (%6d)     | %4d | %12d | %4d | %6s | %s" % (
            d, len(wd) - len(lk), len(lk), sum(lk), sum(1 for z in h_alle if datum(z[0]) == d),
            sum(1 for z in ag_alle if datum(z[0]) == d),
            sum(1 for z in term_alle if datum(z[0]) == d and z[3].startswith("zsh-Hook")),
            (mb(r[0]) + ("z" if r[2] else "")) if r else "-",
            "%d" % kz_alle[d]["ereignisse_10min"] if "ereignisse_10min" in kz_alle.get(d, {}) else "-"))
    L.append("(Roh MB mit z = gepackt)")
    L.append("")

    # 10. Tagesberichte
    L.append("## 10. Tagesberichte")
    n_tb = 0
    for d in tage_zwischen(seit, jetzt):
        f = oeffnen(os.path.join(a.logs, "tagesbericht", d + ".md"))
        if f is None:
            continue
        with f:
            for z in f:
                if z.startswith("Kurz:"):
                    L.append("- %s %s" % (d, maskiert(z.strip())))
                    n_tb += 1
                    break
    if not n_tb:
        L.append("Keiner im Zeitraum (nur an Tagen mit Agenten-Aktivität).")
    L.append("")

    for p in dict.fromkeys(LESEFEHLER):
        rot.append("nicht lesbar: " + p)
    rot = list(dict.fromkeys(rot))
    if len(rot) > 12:
        rot = rot[:12] + ["und %d weitere" % (len(rot) - 12)]
    kopf = ["Zu prüfen: " + ("; ".join(rot) if rot else "nichts")]
    if time.localtime(jetzt).tm_wday == 6:
        kopf.append("Sonntag: volle Prüfung mit Zustand: sudo /usr/bin/python3 -I '%s'" % PRUEFEN)
    return "\n".join(L[:1] + kopf + L[1:]) + "\n"


def main():
    ap = argparse.ArgumentParser(description="KIAudit: Zusammenfassung für den Probebetrieb (nur lesen)")
    ap.add_argument("--logs", default=LOGS)
    ap.add_argument("--ausgabe", default=AUSGABE, help="Ordner für JJJJ-MM-TT_HHMM.txt (Standard %(default)s)")
    ap.add_argument("--home", default=os.path.expanduser("~"))
    ap.add_argument("--pruefen", default=PRUEFEN, help="kiaudit_pruefen.py (Standard: installierte Fassung)")
    ap.add_argument("--zustand", default=ZUSTAND)
    ap.add_argument("--tage", type=float, help="Zeitraum in Tagen statt seit dem letzten Lauf")
    ap.add_argument("--jetzt", help="Endzeit 'JJJJ-MM-TT HH:MM:SS' (Tests)")
    ap.add_argument("--pmset", help="Datei mit Ausgabe von 'pmset -g log' (Tests)")
    ap.add_argument("--ohne-system", action="store_true", help="launchctl, pgrep, pmset nicht aufrufen (Tests)")
    ap.add_argument("--nur-anzeigen", action="store_true", help="nichts schreiben, Merker nicht nachführen")
    a = ap.parse_args()
    if sys.platform != "darwin":
        a.ohne_system = True

    jetzt = lokal_zu_ts(a.jetzt) if a.jetzt else float(int(time.time()))
    ordner = os.path.expanduser(a.ausgabe)
    rot_vorab = []
    if a.tage is not None:
        if a.tage <= 0:
            ap.error("--tage muss grösser als 0 sein")
        seit = jetzt - a.tage * TAG
    else:
        m, fehler = merker_lesen(ordner)
        if fehler:
            rot_vorab.append(fehler)
        if m and m >= jetzt:
            rot_vorab.append("Merker liegt in der Zukunft")
        seit = max(m, jetzt - 7 * TAG) if m and m < jetzt else jetzt - 2 * TAG
        # Der Merker liegt in einem Ordner, in den auch Agenten schreiben dürfen. Ein verschobener Merker würde
        # Warnungen aus dem Zeitraum fallen lassen (Antigravity 3.1, Mistral 4.1): auffällig kurzer Zeitraum oder
        # ein Merker, der nicht zur letzten gespeicherten Zusammenfassung passt, kommt unter «Zu prüfen».
        if m and m < jetzt:
            if jetzt - m < ZEITRAUM_MIN:
                rot_vorab.append("Zeitraum nur %d Min. (normal nur, wenn kicheck kurz vorher lief; sonst Merker "
                                 "prüfen)" % ((jetzt - m) // 60))
            la = letzte_ausgabe(ordner)
            if la is not None and not (la <= m < la + 60):
                rot_vorab.append("Merker %s passt nicht zur letzten Zusammenfassung %s" % (hm(m), hm(la)))

    text = bericht(a, jetzt, seit, rot_vorab)
    sys.stdout.write(text)
    if not a.nur_anzeigen:
        try:
            pfad = schreiben(ordner, time.strftime("%Y-%m-%d_%H%M", time.localtime(jetzt)) + ".txt", text)
            merker_schreiben(ordner, jetzt)
            sys.stderr.write("\nGespeichert: %s\nIm Chat «check» schreiben.\n" % pfad)
        except OSError as e:
            sys.stderr.write("\nNICHT GESPEICHERT (%s). Eine vorhandene Datei mit diesem Namen stammt nicht von "
                             "diesem Lauf. Ausgabe oben kopieren.\n" % e)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
