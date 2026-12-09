#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
KIAudit Mitteilungen (Phase 2b)

LaunchAgent, läuft als angemeldeter Benutzer (nicht root), liest nur:
  - neue Zeilen in /Library/Logs/KIAudit/WARNUNGEN.log -> sofort Mitteilung
    (gebündelt: höchstens eine Mitteilung pro Minute, Klick öffnet WARNUNGEN.log in der Konsole)
  - neuer Tagesbericht in tagesbericht/ -> Mitteilung, Klick öffnet den Bericht
  - Rohprotokoll seit mehr als 5 Min. unverändert -> «KIAudit schreibt nicht mehr»
    (einmal, bis es wieder läuft; nach Ruhezustand 3 Min. Schonfrist)

Ort: /Library/Application Support/KIAudit/bin/kiaudit_mitteilung.py
Start: /Library/LaunchAgents/ch.kiaudit.mitteilung.plist
Test ohne Mitteilung: python3 kiaudit_mitteilung.py --logs <ordner> --einmal --trocken
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import time

LOGS = "/Library/Logs/KIAudit"
KONFIG = "/Library/Application Support/KIAudit/agenten.conf"
STAND = os.path.expanduser("~/Library/Application Support/KIAudit-Mitteilung/stand.json")
FEHLERLOG = os.path.expanduser("~/Library/Logs/KIAudit-Mitteilung.log")


def lade(pfad):
    try:
        with open(pfad, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def sichern(pfad, daten):
    os.makedirs(os.path.dirname(pfad), mode=0o700, exist_ok=True)
    tmp = pfad + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(daten, f)
    os.replace(tmp, pfad)


def applescript_text(s):
    """L4: AppleScript-Zeichenkette. json.dumps machte aus Umlauten \\u-Folgen, die AppleScript nicht kennt."""
    s = s.replace("\\", "\\\\").replace('"', '\\"')
    s = s.replace("\r", " ").replace("\n", " ")
    return '"' + s + '"'


def fehler(text):
    try:
        with open(FEHLERLOG, "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), text))
    except OSError:
        pass


class Melder(object):
    def __init__(self, a):
        self.logs = a.logs
        self.trocken = a.trocken
        k = lade(a.konfig).get("mitteilung", {})
        self.tn = None
        for p in k.get("terminal_notifier", ["/opt/homebrew/bin/terminal-notifier", "/usr/local/bin/terminal-notifier"]):
            if os.access(p, os.X_OK):
                self.tn = p
                break
        self.abstand = float(k.get("warnung_hoechstens_alle_sekunden", 60))
        self.puls_grenze = float(k.get("puls_alarm_minuten", 5)) * 60
        self.st = lade(a.stand)
        self.stand_pfad = a.stand
        self.gesichert = json.dumps(self.st, sort_keys=True)  # L3: nur bei Änderung schreiben
        self.schreibvorgaenge = 0
        self.offen = []          # noch nicht gemeldete Warnungszeilen
        self.letzte_meldung = 0.0
        self.letzte_runde = time.time()
        self.schonfrist_bis = time.time() + 180
        self.gesendet = []       # für Tests

    # ---- Ausgabe ----
    def melden(self, titel, text, gruppe, oeffnen, laut=False):
        self.gesendet.append((titel, text))
        if self.trocken:
            print("MITTEILUNG [%s] %s" % (titel, text))
            return
        text = text if not text.startswith(("-", "[")) else " " + text
        try:
            if self.tn:
                cmd = [self.tn, "-title", "KIAudit", "-subtitle", titel, "-message", text[:240],
                       "-group", gruppe, "-execute", oeffnen]
                if laut:
                    cmd += ["-sound", "Basso"]
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            else:
                skript = 'display notification %s with title "KIAudit" subtitle %s' % (
                    applescript_text(text[:240]), applescript_text(titel))
                subprocess.run(["/usr/bin/osascript", "-e", skript], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=20)
        except Exception as e:
            fehler("Mitteilung fehlgeschlagen: %r" % (e,))

    # ---- Warnungen ----
    def warnungen(self, jetzt):
        pfad = os.path.join(self.logs, "WARNUNGEN.log")
        try:
            st = os.stat(pfad)
        except FileNotFoundError:
            if self.st.get("w") is None:
                self.st["w"] = {"ino": None, "pos": 0}  # Datei entsteht später: dann alles melden
            return
        except OSError as e:
            return self.einmal("zugriff", "Kein Zugriff auf die Protokolle", str(e))
        w = self.st.get("w")
        if w is None:
            self.st["w"] = {"ino": st.st_ino, "pos": st.st_size}  # erster Start: Altes nicht melden
            return
        # 2c-16 (Antigravity 3.4): erst lesen, wenn sofort gemeldet werden darf. Sonst stünde die Position schon in
        # stand.json, die Zeilen aber nur im Speicher, und ein Neustart im Bündelungsfenster verlöre sie.
        if jetzt - self.letzte_meldung < self.abstand:
            return
        if w.get("ino") != st.st_ino or st.st_size < w.get("pos", 0):
            w = {"ino": st.st_ino, "pos": 0}
        if st.st_size > w["pos"]:
            with open(pfad, "rb") as f:
                f.seek(w["pos"])
                daten = f.read(1024 * 1024)
            ende = daten.rfind(b"\n")
            if ende >= 0:
                w["pos"] += ende + 1
                for z in daten[:ende].decode("utf-8", "replace").splitlines():
                    if z.strip():
                        self.offen.append(z)
        self.st["w"] = w
        if self.offen and jetzt - self.letzte_meldung >= self.abstand:
            t = self.offen[-1].split(" | ")
            kurz = "%s %s: %s %s" % (t[0][11:16], t[2], t[4], t[5]) if len(t) >= 6 else self.offen[-1]
            if len(self.offen) == 1:
                titel = "WARNUNG"
            else:
                titel = "%d Warnungen" % len(self.offen)
                kurz = "zuletzt " + kurz
            self.melden(titel, kurz, "kiaudit-warnung", "/usr/bin/open -a Console " + shlex.quote(pfad), laut=True)
            self.offen = []
            self.letzte_meldung = jetzt

    # ---- Tagesbericht ----
    def bericht(self, jetzt):
        ordner = os.path.join(self.logs, "tagesbericht")
        try:
            namen = sorted(n for n in os.listdir(ordner) if n.endswith(".md"))
        except FileNotFoundError:
            namen = []
        except OSError:
            return
        if not namen:
            # 2c-15 (Antigravity 4.7): noch kein Bericht vorhanden -> der erste wird gemeldet
            self.st.setdefault("b", "")
            return
        neu = namen[-1]
        if "b" not in self.st:
            self.st["b"] = neu
            return
        if neu == self.st["b"]:
            return
        self.st["b"] = neu
        pfad = os.path.join(ordner, neu)
        try:
            if jetzt - os.stat(pfad).st_mtime > 12 * 3600:
                return
            kurz = ""
            with open(pfad, encoding="utf-8") as f:
                for z in f:
                    if z.startswith("Kurz: "):
                        kurz = z[6:].strip()
                        break
        except OSError:
            return
        self.melden("Tagesbericht " + neu[8:10] + "." + neu[5:7] + ".", kurz or "Bericht liegt bereit",
                    "kiaudit-bericht", "/usr/bin/open -t " + shlex.quote(pfad))

    # ---- Lebenszeichen des Daemons ----
    def puls(self, jetzt):
        if jetzt < self.schonfrist_bis:
            return
        ordner = os.path.join(self.logs, "roh")
        try:
            neuste = max((os.stat(os.path.join(ordner, n)).st_mtime for n in os.listdir(ordner)
                          if n.endswith(".jsonl")), default=0)
        except OSError as e:
            return self.einmal("zugriff", "Kein Zugriff auf die Protokolle", str(e))
        alt = jetzt - neuste > self.puls_grenze
        if alt and not self.st.get("alarm"):
            self.st["alarm"] = True
            minuten = int((jetzt - neuste) // 60) if neuste else 0
            self.melden("Daemon schreibt nicht mehr",
                        "Rohprotokoll seit %d Min. unverändert. Läuft ch.kiaudit.daemon?" % minuten if neuste
                        else "Kein Rohprotokoll gefunden.",
                        "kiaudit-puls", "/usr/bin/open -a Console " + shlex.quote(os.path.join(self.logs, "system")),
                        laut=True)
        elif not alt and self.st.get("alarm"):
            self.st["alarm"] = False
            self.melden("Daemon läuft wieder", "Rohprotokoll wird wieder geschrieben.", "kiaudit-puls",
                        "/usr/bin/open -a Console " + shlex.quote(os.path.join(self.logs, "WARNUNGEN.log")))

    def einmal(self, art, titel, text):
        if self.st.get("einmal_" + art):
            return
        self.st["einmal_" + art] = True
        self.melden(titel, text, "kiaudit-" + art, "/usr/bin/open " + shlex.quote(self.logs), laut=True)

    def runde(self):
        jetzt = time.time()
        if jetzt - self.letzte_runde > 30:          # Mac hat geschlafen: Daemon Zeit geben
            self.schonfrist_bis = jetzt + 180
        self.letzte_runde = jetzt
        for teil in (self.warnungen, self.bericht, self.puls):
            try:
                teil(jetzt)
            except Exception as e:
                fehler("%s: %r" % (teil.__name__, e))
        jetzt_json = json.dumps(self.st, sort_keys=True)
        if jetzt_json != self.gesichert:
            sichern(self.stand_pfad, self.st)
            self.gesichert = jetzt_json
            self.schreibvorgaenge += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", default=LOGS)
    ap.add_argument("--konfig", default=KONFIG)
    ap.add_argument("--stand", default=STAND)
    ap.add_argument("--einmal", action="store_true", help="eine Runde, dann Ende (Test)")
    ap.add_argument("--trocken", action="store_true", help="Mitteilungen nur ausgeben (Test)")
    ap.add_argument("--ohne-schonfrist", action="store_true")
    a = ap.parse_args()
    m = Melder(a)
    if a.ohne_schonfrist:
        m.schonfrist_bis = 0
    if a.einmal:
        m.runde()
        return 0
    if not m.tn:
        fehler("terminal-notifier nicht gefunden, nutze osascript (ohne Klick-Aktion)")
    while True:
        m.runde()
        time.sleep(5)


if __name__ == "__main__":
    sys.exit(main())
