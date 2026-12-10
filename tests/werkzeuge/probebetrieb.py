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
import collections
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
WAKE_FENSTER = 120          # Lücke bis 2 Min. nach Wake/DarkWake gilt als «nach Aufwachen»
START_FENSTER = 120         # Lücke bis 2 Min. nach «Daemon gestartet»: Prozessbaum wird aufgebaut
ROH_ALTER_MAX = 180         # Puls jede Minute: ältere letzte Rohzeile = Daemon steht
ZAHL_RE = re.compile(r"\d+")
LUECKE_RE = re.compile(r"^Lücke im ES-Strom: (\d+) Ereignisse fehlen")
WAKE_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) [+-]\d{4} +(Wake|DarkWake) ")
VERSION_RE = re.compile(r"^Version (\S+?),")
DATUM_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.(log|md|jsonl|jsonl\.gz)$")


def datum(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def hm(ts):
    return time.strftime("%d.%m. %H:%M", time.localtime(ts))


def lokal_zu_ts(text):
    return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))


def zeilen(pfad, von, bis):
    """Zeilen im Format Zeit | Stufe | Agent | Quelle | Aktion | Ziel | ID -> [ts, stufe, agent, quelle, aktion, ziel]"""
    try:
        f = open(pfad, encoding="utf-8", errors="replace")
    except OSError:
        return
    with f:
        for z in f:
            t = z.rstrip("\n").split(" | ")
            if len(t) < 7:
                continue
            try:
                ts = lokal_zu_ts(t[0])
            except ValueError:
                continue
            if von <= ts < bis:
                yield [ts] + t[1:6]


def tage_zwischen(von, bis):
    aus, t = [], von
    while t < bis + TAG:
        d = datum(t)
        if d not in aus:
            aus.append(d)
        t += TAG
    return aus


class Leser:
    def __init__(self, logs, home):
        self.logs = logs
        self.home = home.rstrip("/")

    def kurz(self, pfad):
        if self.home and (pfad == self.home or pfad.startswith(self.home + "/")):
            return "~" + pfad[len(self.home):]
        return re.sub(r"^/Users/[^/]+", "~", pfad)

    def ordner(self, ziel):
        p = self.kurz(ziel.split(" -> ")[0].strip())
        if "/" not in p:
            return p
        return p.rsplit("/", 1)[0] + "/"

    def gruppe(self, z):
        """Schlüssel für Warnungen und Hinweise: Agent, Quelle, Aktion ohne Zahlen, Ordner des Ziels."""
        return (z[2], z[3], ZAHL_RE.sub("N", z[4]), self.ordner(z[5]) if z[5].startswith(("/", "~")) else "")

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
    """-> [(anzahl, schluessel, erstes_ts, letztes_ts, neu)] nach Anzahl absteigend. Ohne Vergleichsdaten
    (erster Lauf, Protokolle jünger als der Zeitraum) ist nichts NEU."""
    alt = set(leser.gruppe(z) for z in frueher)
    g = collections.OrderedDict()
    for z in liste:
        k = leser.gruppe(z)
        if k not in g:
            g[k] = [0, z[0], z[0], z[5]]
        g[k][0] += 1
        g[k][2] = z[0]
    aus = [(v[0], k, v[1], v[2], vergleich and k not in alt, v[3]) for k, v in g.items()]
    aus.sort(key=lambda e: (-e[0], e[2]))
    return aus


def gruppe_text(leser, e):
    n, k, t0, t1, neu, ziel = e
    agent, quelle, aktion, ordner = k
    zeit = hm(t0) if n == 1 else "%s bis %s" % (hm(t0), hm(t1))
    beispiel = leser.kurz(ziel) if n == 1 else ordner
    return "%s%d× %s, %s: %s%s (%s)" % ("NEU  " if neu else "     ", n, agent, quelle, aktion,
                                         " " + beispiel if beispiel else "", zeit)


def kennzahlen(system_zeilen):
    """Höchstwerte der stündlichen Kennzahlen-Zeilen pro Tag."""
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
        return ["nicht prüfbar: %s fehlt" % pruefen], False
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
    aus.insert(0, "%s%s; über alle Rohdateien %d Pausen ohne Puls (Ruhezustand), %d gemeldete Lücken" % (
        "intakt" if code == 0 else "FEHLER: " + ende, ", ohne Zustand (dafür sudo)" if ohne_zustand else "",
        pausen, luecken))
    return aus, code != 0


def schreiben(ordner, name, text):
    """Als Benutzer in den Archivordner. Kein Symlink als Ziel (O_NOFOLLOW), nie überschreiben (O_EXCL)."""
    os.makedirs(ordner, 0o755, exist_ok=True)
    pfad = os.path.join(ordner, name)
    fd = os.open(pfad, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return pfad


def merker_lesen(ordner):
    try:
        with open(os.path.join(ordner, "letzter-lauf.txt"), encoding="utf-8") as f:
            return lokal_zu_ts(f.read().strip()[:19])
    except (OSError, ValueError):
        return None


def merker_schreiben(ordner, ts):
    pfad = os.path.join(ordner, "letzter-lauf.txt")
    tmp = pfad + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) + "\n")
    os.rename(tmp, pfad)


def bericht(a, jetzt, seit):
    L, rot = [], []
    leser = Leser(a.logs, a.home)
    vorher = seit - 7 * TAG

    L.append("KIAudit Probebetrieb: %s bis %s" % (hm(seit), hm(jetzt)))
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
    kz = kennzahlen([z for z in sys_alle if z[0] >= seit])
    for d in sorted(kz):
        L.append("- Kennzahlen %s (Höchstwerte): %s" % (d, ", ".join(
            "%s %g" % (k, kz[d][k]) for k in ("ereignisse_10min", "luecke_ereignisse", "rss_max_mb", "cpu_s",
                                               "warteschlange", "baum") if k in kz[d])))
    L.append("")

    # 2. Hash-Kette
    L.append("## 2. Hash-Kette")
    k_text, k_fehler = kette(a.pruefen, os.path.join(a.logs, "roh"), a.zustand)
    L += ["- " + z for z in k_text]
    if k_fehler:
        rot.append("Hash-Kette")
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
    for e in gruppen[:25]:
        L.append(gruppe_text(leser, e))
        if e[4]:
            rot.append("neue Warnung: %s, %s" % (e[1][0], e[1][2]))
    if len(gruppen) > 25:
        L.append("     … weitere %d Gruppen" % (len(gruppen) - 25))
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
            art = "Aufwachzeiten unbekannt"
        else:
            art = "OHNE AUFWACHEN, prüfen"
            rot.append("Lücke ohne Aufwachen %s" % hm(z[0]))
        k = (hm(z[0]), "%s, %s" % (art, version))
        e = luecken.setdefault(k, [0, 0])
        e[0] += 1
        e[1] += int(m.group(1))
    for (minute, art), (n, ereignisse) in luecken.items():
        L.append("- %s %s, %d Ereignisse: %s" % (minute, "1 Lücke" if n == 1 else "%d Lücken" % n, ereignisse, art))
    neu_st = [v for t, v in starts if t >= seit]
    if neu_st:
        versionen = list(dict.fromkeys(neu_st))
        L.append("- Daemon gestartet: %d×, Version%s %s" % (len(neu_st), "en" if len(versionen) > 1 else "",
                                                             " → ".join(versionen)))
    for z in sys_alle:
        if z[0] < seit:
            continue
        if z[4] == "Daemon beendet" and z[5] in ("SIGTERM", "Ende der Aufnahme"):
            continue        # gewöhnlicher Neustart (Update, Installation)
        if z[4].startswith(("Daemon beendet", "Daemon wurde nicht sauber", "Rückstau",
                            "Lückenprüfung", "Überwachung unterbrochen", "ES-Zähler neu", "eslogger beendet",
                            "Interner Fehler")):
            L.append("- %s %s %s" % (hm(z[0]), z[4], leser.kurz(z[5])[:80]))
            if z[4].startswith(("Daemon wurde nicht sauber", "Interner Fehler", "Lückenprüfung ausgesetzt")):
                rot.append(z[4][:40])
    if L[-1].startswith("## 4"):
        L.append("Keine.")
    L.append("")

    # 5. Hinweise
    h_jetzt = leser.hinweise(seit, jetzt)
    L.append("## 5. Hinweise (%d)" % len(h_jetzt))
    hg = gruppieren(leser, h_jetzt, leser.hinweise(vorher, seit), vergleich)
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
        L.append("- %s %s %s: %s" % (hm(z[0]), z[2], z[4], leser.kurz(z[5])[:90]))
    if len(einzeln) > 15:
        L.append("- … weitere %d in hintergrund/verlauf.log" % (len(einzeln) - 15))
    L.append("")

    # 9. Verlauf
    L.append("## 9. Verlauf pro Tag")
    L.append("Tag        | Warn | Lücken (Ereign.) | Hinw | Agent-Zeilen | Hook | Roh MB | max Ereign./10 Min")
    w_alle = w_alt + w_jetzt
    h_alle = leser.hinweise(vorher, jetzt)
    ag_alle = leser.agenten(vorher, jetzt)
    term_alle = leser.terminal(vorher, jetzt)
    kz_alle = kennzahlen(sys_alle)
    for d in tage_zwischen(jetzt - 6 * TAG, jetzt):
        if d > datum(jetzt):
            continue
        wd = [z for z in w_alle if datum(z[0]) == d]
        lk = [int(LUECKE_RE.match(z[4]).group(1)) for z in wd if LUECKE_RE.match(z[4])]
        r = roh.get(d)
        L.append("%s | %4d | %3d (%6d)     | %4d | %12d | %4d | %6s | %s" % (
            d, len(wd) - len(lk), len(lk), sum(lk), sum(1 for z in h_alle if datum(z[0]) == d),
            sum(1 for z in ag_alle if datum(z[0]) == d),
            sum(1 for z in term_alle if datum(z[0]) == d and z[3].startswith("zsh-Hook")),
            (mb(r[0]) + ("z" if r[2] else "")) if r else "-",
            "%g" % kz_alle[d]["ereignisse_10min"] if "ereignisse_10min" in kz_alle.get(d, {}) else "-"))
    L.append("(Roh MB mit z = gepackt)")
    L.append("")

    # 10. Tagesberichte
    L.append("## 10. Tagesberichte")
    n_tb = 0
    for d in tage_zwischen(seit, jetzt):
        try:
            with open(os.path.join(a.logs, "tagesbericht", d + ".md"), encoding="utf-8", errors="replace") as f:
                for z in f:
                    if z.startswith("Kurz:"):
                        L.append("- %s %s" % (d, z.strip()))
                        n_tb += 1
                        break
        except OSError:
            pass
    if not n_tb:
        L.append("Keiner im Zeitraum (nur an Tagen mit Agenten-Aktivität).")
    L.append("")

    kopf = ["Zu prüfen: " + ("; ".join(dict.fromkeys(rot)) if rot else "nichts")]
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

    jetzt = lokal_zu_ts(a.jetzt) if a.jetzt else time.time()
    ordner = os.path.expanduser(a.ausgabe)
    if a.tage:
        seit = jetzt - a.tage * TAG
    else:
        m = merker_lesen(ordner)
        seit = max(m, jetzt - 7 * TAG) if m and m < jetzt else jetzt - 2 * TAG

    text = bericht(a, jetzt, seit)
    sys.stdout.write(text)
    if not a.nur_anzeigen:
        try:
            pfad = schreiben(ordner, time.strftime("%Y-%m-%d_%H%M", time.localtime(jetzt)) + ".txt", text)
            merker_schreiben(ordner, jetzt)
            sys.stderr.write("\nGespeichert: %s\nIm Chat «check» schreiben.\n" % pfad)
        except OSError as e:
            sys.stderr.write("\nNicht gespeichert (%s). Ausgabe oben kopieren.\n" % e)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
