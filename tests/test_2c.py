#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests für die Korrekturen aus dem Audit (Version 2c). Ein Fall pro Befund.

  python3 test_2c.py                  # gegen den Code im selben Ordner
  python3 test_2c.py --code <ordner>  # gegen einen anderen Stand (z.B. 2b-1: die Fälle sollen dort scheitern)

Ohne root, auch unter Linux. Nur Standardbibliothek, ab Python 3.7.
"""
import argparse
import gzip
import importlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import types

CL = {"audit_token": {"pid": 54927, "pidversion": 1}, "ppid": 1, "responsible_audit_token": {"pid": 54927},
      "executable": {"path": "/Applications/Claude.app/Contents/MacOS/Claude"},
      "signing_id": "com.anthropic.claudefordesktop", "team_id": "Q6L2SF6YDW"}


def P(pid, ppid, exe, sid=None, tid=None, rp=None):
    return {"audit_token": {"pid": pid, "pidversion": 1}, "ppid": ppid,
            "responsible_audit_token": {"pid": rp if rp is not None else pid},
            "executable": {"path": exe}, "signing_id": sid, "team_id": tid}


VM_EXE = ("/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/"
          "com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine")


def VM(pid):
    return P(pid, 1, VM_EXE, "com.apple.Virtualization.VirtualMachine", rp=54927)


class Umgebung(object):
    """Ein Daemon im Nachspiel-Modus mit frischem Ausgabeordner und künstlichem Home."""

    def __init__(self, code, name):
        self.code = code
        self.tmp = tempfile.mkdtemp(prefix="kiaudit-2c-%s-" % name)
        self.home = os.path.join(self.tmp, "home", "user")
        os.makedirs(self.home)
        self.aus = os.path.join(self.tmp, "aus")
        self.D = M
        self.konf = M.Konfig(os.path.join(code, "agenten.conf"), self.home)
        self.exe = {54927: CL["executable"]["path"]}
        self.d = None
        self.seq = 1000
        self.t = 1794830400.0  # 2026-11-16 12:00 UTC

    def daemon(self):
        self.d = M.Daemon(self.konf, self.aus, os.path.join(self.aus, "zustand.json"), False,
                          lambda pid: self.exe.get(pid))
        self.d.inventar = Z.Inventar(self.d, os.path.join(self.aus, "inventar.json"), None)
        self.d.start(self.t, M.ES_EREIGNISSE, "Test")
        return self.d

    def ev(self, proc, typ, body, seq=True, dt=0.01):
        self.t += dt
        o = {"time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.t)) + ".%06dZ" % int((self.t % 1) * 1e6),
             "process": proc, "event": {typ: body}}
        if seq:
            o["global_seq_num"] = self.seq
            self.seq += 1
        z = json.dumps(o, separators=(",", ":")).encode()
        self.d.verarbeite(z)
        self.d.takt(self.d.jetzt)

    def ende(self):
        self.d.stopp(self.t + 120, "Testende")

    def lesen(self, rel):
        try:
            with open(os.path.join(self.aus, rel), encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""

    def alle(self):
        teile = []
        for w, _, ds in os.walk(self.aus):
            for d in ds:
                if d.endswith(".log"):
                    with open(os.path.join(w, d), encoding="utf-8") as f:
                        teile.append(f.read())
        return "".join(teile)

    def weg(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def datei(p):
    return {"path": p}


# ---------------------------------------------------------------------------
# Fälle
# ---------------------------------------------------------------------------

def fall_h1(code):
    """H1: Hilfsprozess des Daemons endet, seine pid wird an die Claude-VM vergeben -> Schreibzugriff sichtbar."""
    u = Umgebung(code, "h1")
    d = u.daemon()
    d.eigene_pids.add(100)
    u.ev(P(100, 1, "/usr/bin/python3"), "fork", {"child": P(4711, 100, "/usr/bin/python3")})
    u.ev(P(4711, 100, "/bin/ps"), "exit", {"stat": 0})
    vm = VM(4711)
    u.exe[4711] = VM_EXE
    ziel = u.home + "/Claude-Test/neu.txt"
    u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(vm, "close", {"modified": True, "target": datei(ziel)})
    u.ende()
    ok = "neu.txt" in u.lesen("agenten/claude-desktop/2026-11-16.log")
    u.weg()
    return ok, "Schreibzugriff der VM mit wiederverwendeter pid erfasst"


def fall_h3_datei(code):
    """H3: Claude.app schreibt claude_desktop_config.json (atomar) -> HINWEIS statt nur Eigenbetrieb."""
    u = Umgebung(code, "h3a")
    u.daemon()
    ordner = u.home + "/Library/Application Support/Claude/"
    tmp = ordner + ".Q6L2SF6YDW.com.anthropic.claudefordesktop.claude_desktop_config.json.Ab12Cd"
    u.ev(CL, "create", {"destination_type": 0, "destination": {"existing_file": datei(tmp)}})
    u.ev(CL, "close", {"modified": True, "target": datei(tmp)})
    u.ev(CL, "rename", {"source": datei(tmp), "destination_type": 0,
                        "destination": {"existing_file": datei(ordner + "claude_desktop_config.json")}})
    u.ev(CL, "create", {"destination_type": 0, "destination": {"existing_file":
                        datei(ordner + "Claude Extensions/ant.dir.neu/manifest.json")}})
    u.ende()
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    s = u.lesen("system/2026-11-16.log")
    ok = "claude_desktop_config.json" in a and "Claude Extensions/ant.dir.neu" in a and "HINWEIS" in s \
        and "Agenten-Konfiguration" in s
    u.weg()
    return ok, "MCP-Konfiguration und neue Extension als HINWEIS gemeldet"


def fall_h3_inventar(code):
    """H3: Inventar vergleicht bei Konfigurationsordnern die Namen der ersten Ebene."""
    u = Umgebung(code, "h3b")
    ext = u.home + "/Library/Application Support/Claude/Claude Extensions"
    os.makedirs(ext + "/ant.dir.alt")
    d = u.daemon()
    r = {"ps": "", "tcp": "", "udp": "", "lc_system": "", "lc_benutzer": "", "exe": {}}
    r["dateien"] = d.inventar.dateien_lesen()
    d.inventar.auswerten(u.t, dict(r))
    os.makedirs(ext + "/ant.dir.neu")
    r["dateien"] = d.inventar.dateien_lesen()
    d.inventar.auswerten(u.t + 900, dict(r))
    u.ende()
    v = u.lesen("hintergrund/verlauf.log")
    ok = "ant.dir.neu" in v and "HINWEIS" in v
    u.weg()
    return ok, "neue Desktop-Extension im Inventar erkannt"


def fall_m1_launchctl(code):
    """M1: launchctl bootout des Mitteilungsdienstes -> WARNUNG."""
    u = Umgebung(code, "m1a")
    u.daemon()
    sh = P(700, 1, "/bin/sh", rp=700)
    lc = P(701, 700, "/bin/launchctl", "com.apple.xpc.launchctl", rp=700)
    u.ev(sh, "fork", {"child": lc})
    u.ev(lc, "exec", {"target": lc, "args": ["launchctl", "bootout", "gui/501/ch.kiaudit.mitteilung"]})
    u.ende()
    ok = "launchctl" in u.lesen("WARNUNGEN.log")
    u.weg()
    return ok, "Abschalten des Mitteilungsdienstes gewarnt"


def fall_m1_waechter(code):
    """M1: Inventar sieht eine grafische Sitzung (Dock), aber keinen Mitteilungsdienst -> WARNUNG."""
    u = Umgebung(code, "m1b")
    d = u.daemon()
    ps = ("  1   0   0 1-00:00:00 /sbin/launchd\n"
          "400   1 501 1-00:00:00 /System/Library/CoreServices/Dock.app/Contents/MacOS/Dock\n")
    r = {"ps": ps, "tcp": "", "udp": "", "lc_system": "", "lc_benutzer": "",
         "exe": {1: "/sbin/launchd", 400: "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock"},
         "dateien": d.inventar.dateien_lesen()}
    d.inventar.auswerten(u.t, r)
    u.ende()
    ok = "Mitteilungsdienst" in u.lesen("WARNUNGEN.log")
    u.weg()
    return ok, "fehlender Mitteilungsdienst gewarnt"


def fall_m2(code):
    """M2: /opt/homebrew/ ist heikel; viele Dateien ergeben eine WARNUNG pro Minute, nicht hunderte."""
    u = Umgebung(code, "m2")
    u.daemon()
    vm = VM(54990)
    for k in range(40):
        u.ev(vm, "close", {"modified": True, "target": datei("/opt/homebrew/bin/werkzeug%02d" % k)})
    u.ende()
    w = [z for z in u.lesen("WARNUNGEN.log").splitlines() if "/opt/homebrew/" in z]
    ok = len(w) == 1
    u.weg()
    return ok, "1 WARNUNG für 40 Dateien in /opt/homebrew/ (gefunden: %d)" % len(w)


def fall_m3(code):
    """M3: «Interner Fehler» ist begrenzt (höchstens 5 pro Stunde)."""
    u = Umgebung(code, "m3")
    d = u.daemon()
    if not hasattr(d, "interner_fehler"):
        u.weg()
        return False, "keine Begrenzung vorhanden"
    for _ in range(1000):
        d.interner_fehler(u.t, ValueError("x"))
    d.interner_fehler(u.t + 3600, ValueError("y"))
    u.ende()
    w = [z for z in u.lesen("WARNUNGEN.log").splitlines() if "Interner Fehler" in z]
    ok = len(w) <= 8 and any("unterdrückt" in z for z in w)
    u.weg()
    return ok, "%d Warnungszeilen für 1001 Fehler" % len(w)


def fall_m4_unsauber(code):
    """M4: Daemon endet ohne stopp (Absturz) -> beim Neustart HINWEIS, keine WARNUNG «verändert»."""
    u = Umgebung(code, "m4a")
    d = u.daemon()
    d.roh.sichern()
    for k in range(5):
        u.ev(VM(54990), "close", {"modified": True, "target": datei(u.home + "/Claude-Test/a%d" % k)})
    d.roh.f.flush()
    d.roh.f.close()  # kein sichern(): Zustand bleibt zurück
    d.roh.f = None
    u.d = None
    d2 = u.daemon()
    d2.roh.schliessen()
    w = u.lesen("WARNUNGEN.log")
    ok = "verändert" not in w and "nicht sauber beendet" in u.lesen("system/2026-11-16.log")
    u.weg()
    return ok, "unsauberes Ende als HINWEIS erkannt"


def fall_m4_halbe_zeile(code):
    """M4: halb geschriebene letzte Rohzeile -> «abbruch», kiaudit_pruefen.py meldet Kette intakt."""
    u = Umgebung(code, "m4b")
    d = u.daemon()
    u.ev(VM(54990), "close", {"modified": True, "target": datei(u.home + "/Claude-Test/a")})
    d.roh.sichern()
    d.roh.f.write('{"e":"puls","n":1')  # Stromausfall mitten in der Zeile
    d.roh.f.close()
    d.roh.f = None
    u.daemon()
    u.ende()
    alt = sys.argv
    sys.argv = ["kiaudit_pruefen.py", "--roh", os.path.join(u.aus, "roh"), "--zustand",
                os.path.join(u.aus, "zustand.json")]
    puffer = io.StringIO()
    ausgabe = sys.stdout
    sys.stdout = puffer
    try:
        rc = PR.main()
    finally:
        sys.stdout = ausgabe
        sys.argv = alt
    ok = rc == 0 and "abbruch" in puffer.getvalue()
    u.weg()
    return ok, "Kette nach halber Zeile intakt (Rückgabe %s)" % rc


def fall_m6(code):
    """M6: Ereignisse ohne global_seq_num -> WARNUNG; Sequenznummer auch mit Leerzeichen erkannt."""
    u = Umgebung(code, "m6")
    d = u.daemon()
    for _ in range(120):
        u.ev(P(5, 1, "/usr/bin/true"), "exit", {"stat": 0}, seq=False)
    d.verarbeite(b'{"global_seq_num" : 7, "time":"2026-11-16T12:10:00.000000Z","process":{},"event":{}}')
    u.ende()
    ok = "Lückenprüfung" in u.lesen("WARNUNGEN.log") and d.letzte_seq == 7
    u.weg()
    return ok, "fehlende Sequenznummern gewarnt, Format mit Leerzeichen gelesen"


def fall_l1(code):
    """L1: Aufbewahrung hält den Hash fest, bevor sie löscht (Absturz beim Löschen -> Kette prüfbar)."""
    u = Umgebung(code, "l1")
    roh = os.path.join(u.aus, "roh")
    os.makedirs(roh)
    with gzip.open(os.path.join(roh, "2025-01-01.jsonl.gz"), "wt") as f:
        f.write('{"e":"kopf","h":"%s"}\n' % ("a" * 64))
    d = u.daemon()

    class Abbruch(Exception):
        pass

    echt = os.unlink

    def unlink(p, *a, **k):
        if p.endswith(".jsonl.gz"):
            raise Abbruch()
        return echt(p, *a, **k)
    os.unlink = unlink
    try:
        try:
            Z.aufbewahrung(d, u.t)
        except Abbruch:
            pass
    finally:
        os.unlink = echt
    d.roh.f.flush()
    with open(os.path.join(roh, "2026-11-16.jsonl"), encoding="utf-8") as f:
        inhalt = f.read()
    d.roh.schliessen()
    ok = '"e":"aufbewahrung"' in inhalt
    u.weg()
    return ok, "Aufbewahrungs-Eintrag vor dem Löschen geschrieben"


def fall_l3(code):
    """L3: Mitteilungsdienst schreibt stand.json nur bei Änderung."""
    tmp = tempfile.mkdtemp(prefix="kiaudit-2c-l3-")
    logs = os.path.join(tmp, "logs")
    os.makedirs(os.path.join(logs, "roh"))
    open(os.path.join(logs, "roh", "2026-11-16.jsonl"), "w").close()
    a = types.SimpleNamespace(logs=logs, konfig=os.path.join(code, "agenten.conf"),
                              stand=os.path.join(tmp, "stand.json"), trocken=True)
    zaehler = [0]
    echt = MI.sichern

    def sichern(p, daten):
        zaehler[0] += 1
        echt(p, daten)
    MI.sichern = sichern
    try:
        m = MI.Melder(a)
        for _ in range(10):
            m.runde()
    finally:
        MI.sichern = echt
    shutil.rmtree(tmp, ignore_errors=True)
    return zaehler[0] <= 1, "stand.json %d× geschrieben in 10 Runden ohne Änderung" % zaehler[0]


def fall_l4(code):
    """L4: osascript-Ersatzweg zeigt Umlaute direkt, nicht als \\u-Folgen."""
    tmp = tempfile.mkdtemp(prefix="kiaudit-2c-l4-")
    a = types.SimpleNamespace(logs=tmp, konfig=os.path.join(code, "agenten.conf"),
                              stand=os.path.join(tmp, "stand.json"), trocken=False)
    befehle = []
    echt = MI.subprocess.run
    MI.subprocess.run = lambda cmd, **k: befehle.append(cmd)
    try:
        m = MI.Melder(a)
        m.tn = None
        m.melden("Prüfung", "Änderung in «Ordner»", "g", "x")
    finally:
        MI.subprocess.run = echt
    shutil.rmtree(tmp, ignore_errors=True)
    skript = befehle[0][-1] if befehle else ""
    return "Änderung" in skript and "\\u" not in skript, "AppleScript: %s" % skript[:70]


def fall_download(code):
    """2c: Atomares Schreiben von Claude.app (Name.6 Zeichen) gilt nicht mehr als Browser-Download."""
    u = Umgebung(code, "dl")
    u.daemon()
    o = u.home + "/Claude-Test/"
    tmp = o + ".Q6L2SF6YDW.com.anthropic.claudefordesktop.notiz.md.Xy12Ab"
    u.ev(CL, "create", {"destination_type": 0, "destination": {"existing_file": datei(tmp)}})
    u.ev(CL, "close", {"modified": True, "target": datei(tmp)})
    u.ev(CL, "rename", {"source": datei(tmp), "destination_type": 1,
                        "destination": {"new_path": {"dir": datei(o.rstrip("/")), "filename": "notiz.md"}}})
    u.ende()
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    ok = "notiz.md" in a and "heruntergeladen" not in a
    u.weg()
    return ok, "als %s protokolliert" % ("Download" if "heruntergeladen" in a else "Schreibzugriff der App")


def fall_r48_zsh_hook_unter_agent(code):
    """R48 (2c-17, Probebetrieb): Claude.app startet eine zsh, der Hook legt befehle.tsv an -> keine WARNUNG.
    Ein anderes Programm des Agenten in derselben Datei und zsh beim Löschen bleiben heikel."""
    u = Umgebung(code, "r48")
    u.daemon()
    tsv = u.home + "/Library/Logs/KIAudit-zsh/befehle.tsv"
    sh = P(54930, 54927, "/bin/zsh", "com.apple.zsh", rp=54927)
    u.ev(CL, "fork", {"child": sh})
    u.ev(sh, "exec", {"target": sh, "args": ["/bin/zsh", "-ilc", "env"]})
    u.ev(sh, "create", {"destination_type": 0, "destination": {"existing_file": datei(tsv)}})
    u.ev(sh, "close", {"modified": True, "target": datei(tsv)})
    still = u.lesen("WARNUNGEN.log")
    py = P(54931, 54927, "/usr/bin/python3", "com.apple.python3", rp=54927)
    u.ev(CL, "fork", {"child": py})
    u.ev(py, "exec", {"target": py, "args": ["python3"]})
    u.ev(py, "close", {"modified": True, "target": datei(tsv)}, dt=61)
    u.ev(sh, "unlink", {"target": datei(tsv)}, dt=61)
    u.ende()
    w = u.lesen("WARNUNGEN.log")
    ok = "befehle.tsv" not in still and "geändert" in w and "gelöscht" in w
    u.weg()
    return ok, "Hook still, fremdes Schreiben und Löschen gewarnt" if ok else "still=%r w=%r" % (still[:200], w[:300])


def fall_r49_konfig_atomar(code):
    """R49 (2c-18, Probebetrieb): Claude.app schreibt claude_desktop_config.json mehrmals atomar -> pro Schreibvorgang
    eine HINWEIS-Zeile «Agenten-Konfiguration: überschrieben» ohne Temp-Namen, im Agentenprotokoll INFO, im
    Tagesbericht eine Sammelzeile mit Anzahl. Ein neuer Ordner unter Claude Extensions/ bleibt ein eigener HINWEIS."""
    u = Umgebung(code, "r49")
    u.daemon()
    ordner = u.home + "/Library/Application Support/Claude/"
    for k in range(3):
        tmp = ordner + ".Q6L2SF6YDW.com.anthropic.claudefordesktop.claude_desktop_config.json.Ab12C%d" % k
        u.ev(CL, "create", {"destination_type": 0, "destination": {"existing_file": datei(tmp)}}, dt=120)
        u.ev(CL, "close", {"modified": True, "target": datei(tmp)})
        u.ev(CL, "rename", {"source": datei(tmp), "destination_type": 0,
                            "destination": {"existing_file": datei(ordner + "claude_desktop_config.json")}})
    u.ev(CL, "create", {"destination_type": 0, "destination": {"existing_file":
                        datei(ordner + "Claude Extensions/ant.dir.neu/manifest.json")}}, dt=120)
    u.ende()
    s = u.lesen("system/2026-11-16.log")
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    md = Z.tagesbericht(u.aus, u.t - 86400, u.t + 60)[0]
    hin = [z for z in s.splitlines() if "| HINWEIS |" in z and "Agenten-Konfiguration" in z]
    konf = [z for z in hin if "claude_desktop_config.json" in z]
    teil = md[md.index("## Hinweise"):md.index("## Terminal")]
    ok = len(konf) == 3 and all("Agenten-Konfiguration: überschrieben" in z and ".Q6L2SF6YDW" not in z
                                for z in konf) \
        and any("ant.dir.neu" in z for z in hin) and "| HINWEIS |" not in a and a.count("überschrieben") == 3 \
        and "- 3× claude-desktop, App (atomar): Agenten-Konfiguration: überschrieben" in teil \
        and teil.count("claude_desktop_config.json") == 1 and "ant.dir.neu" in teil
    u.weg()
    return ok, "eine Zeile pro Schreibvorgang, Sammelzeile im Bericht" if ok else "s=%r teil=%r" % (s[-600:], teil)


FAELLE = [("H1", fall_h1), ("H3 Datei", fall_h3_datei), ("H3 Inventar", fall_h3_inventar),
          ("M1 launchctl", fall_m1_launchctl), ("M1 Wächter", fall_m1_waechter), ("M2", fall_m2),
          ("M3", fall_m3), ("M4 unsauber", fall_m4_unsauber), ("M4 halbe Zeile", fall_m4_halbe_zeile),
          ("M6", fall_m6), ("L1", fall_l1), ("L3", fall_l3), ("L4", fall_l4), ("Download-Muster", fall_download)]


# ---------------------------------------------------------------------------
# 2c-2: Fälle aus dem externen Review (docs/review-2026-12.md)
# ---------------------------------------------------------------------------

def fall_r1_claude_code(code):
    """R1: Claude Code aus dem nativen Installer (aufgelöster Pfad ~/.local/share/claude/versions/<Version>)."""
    u = Umgebung(code, "r1")
    u.daemon()
    sh = P(700, 1, "/bin/zsh", "com.apple.zsh", rp=700)
    exe = u.home + "/.local/share/claude/versions/2.1.336"
    cc = P(701, 700, exe, rp=700)
    u.ev(sh, "fork", {"child": cc})
    u.ev(cc, "exec", {"target": cc, "args": ["claude"], "cwd": datei(u.home + "/proj")})
    kind = P(702, 701, "/bin/bash", "com.apple.bash", rp=700)
    u.ev(cc, "fork", {"child": kind})
    u.ev(kind, "exec", {"target": kind, "args": ["bash", "-c", "echo hallo > notiz.txt"]})
    ziel = u.home + "/proj/notiz.txt"
    u.ev(kind, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(kind, "close", {"modified": True, "target": datei(ziel)})
    u.ende()
    a = u.lesen("agenten/claude-code/2026-11-16.log")
    ok = "Agent gestartet" in a and "notiz.txt" in a
    u.weg()
    return ok, "Claude Code im Versionsordner erkannt, Kindprozess zugeordnet"


def fall_r1_signatur(code):
    """R1: exec-Muster nur mit team_ids erkennt ein umbenanntes Programm."""
    u = Umgebung(code, "r1s")
    for p in u.konf.cli:
        if p["name"] == "codex":
            p["_exec"].append(M.exec_muster_laden({"team_ids": ["TEAMTEST01"]}))
    u.daemon()
    sh = P(700, 1, "/bin/zsh", "com.apple.zsh", rp=700)
    x = P(701, 700, "/tmp/irgendwas", "com.example.umbenannt", "TEAMTEST01", rp=700)
    u.ev(sh, "fork", {"child": x})
    u.ev(x, "exec", {"target": x, "args": ["irgendwas"]})
    u.ende()
    ok = "Agent gestartet" in u.lesen("agenten/codex/2026-11-16.log")
    leer = not M.exec_passt(M.exec_muster_laden({}), "/bin/ls", "ls")
    u.weg()
    return ok and leer, "Erkennung über Team-ID, leeres Muster passt nie"


def _zsh_umgebung(code, name):
    u = Umgebung(code, name)
    d = u.daemon()
    ordner = os.path.join(u.home, "Library", "Logs", "KIAudit-zsh")
    os.makedirs(ordner)
    d.zsh.datei = os.path.join(ordner, "befehle.tsv")
    d.zsh.uid = os.getuid()
    fremd = os.path.join(u.tmp, "fremd")
    os.makedirs(fremd)
    with open(os.path.join(fremd, "befehle.tsv"), "w") as f:
        f.write("fremd\n")
    return u, d, ordner, fremd


ZSH_ZEILE = "K1\t1794830400.5\t600\t500\t/dev/ttys003\tS\t1\n"


def fall_r2_zsh_normal(code):
    """R2: Transportdatei wird normal übernommen und gelöscht."""
    u, d, ordner, _ = _zsh_umgebung(code, "r2a")
    with open(d.zsh.datei, "w") as f:
        f.write(ZSH_ZEILE)
    d.zsh.datei_lesen(u.t)
    ok = d.statistik["zsh"] == 1 and os.listdir(ordner) == []
    u.weg()
    return ok, "Zeile gelesen, Datei entfernt"


def fall_r2_zsh_symlink(code):
    """R2: Ordner ist ein Symlink auf einen fremden Ordner -> nicht anfassen, WARNUNG."""
    u, d, ordner, fremd = _zsh_umgebung(code, "r2b")
    os.rmdir(ordner)
    os.symlink(fremd, ordner)
    d.zsh.datei_lesen(u.t)
    u.ende()
    ok = os.path.exists(os.path.join(fremd, "befehle.tsv")) and "Symlink" in u.lesen("WARNUNGEN.log")
    u.weg()
    return ok, "fremde Datei unberührt, gewarnt"


def fall_r2_zsh_wettlauf(code):
    """R2: Ordner wird nach der Prüfung durch einen Symlink ersetzt (TOCTOU) -> fremde Datei bleibt."""
    u, d, ordner, fremd = _zsh_umgebung(code, "r2c")
    with open(d.zsh.datei, "w") as f:
        f.write(ZSH_ZEILE)
    echt_lstat, echt_stat = Z.os.lstat, Z.os.stat
    weg = os.path.join(u.tmp, "beiseite")
    getauscht = []

    def tauschen():
        if not getauscht:
            getauscht.append(1)
            os.rename(ordner, weg)
            os.symlink(fremd, ordner)

    def lstat(p, *a, **k):  # alter Code: Prüfung mit lstat, danach tauschen
        r = echt_lstat(p, *a, **k)
        if p == d.zsh.datei:
            tauschen()
        return r

    def stat_(p, *a, **k):  # neuer Code: Prüfung über dir_fd, danach tauschen
        r = echt_stat(p, *a, **k)
        if k.get("dir_fd") is not None:
            tauschen()
        return r
    Z.os.lstat, Z.os.stat = lstat, stat_
    try:
        d.zsh.datei_lesen(u.t)
    finally:
        Z.os.lstat, Z.os.stat = echt_lstat, echt_stat
    ok = getauscht and os.path.exists(os.path.join(fremd, "befehle.tsv")) and d.statistik["zsh"] == 1
    u.weg()
    return bool(ok), "Umbenennen und Löschen bleiben im geprüften Ordner"


def fall_r3_kennzahlen(code):
    """R3: Kennzahlen im Rohprotokoll und im Systemprotokoll, HINWEIS bei Rückstau."""
    u = Umgebung(code, "r3")
    d = u.daemon()
    d.kennzahlen_live = lambda: {"rss_max_mb": 42, "cpu_s": 7, "warteschlange": 3}
    sh = P(700, 1, "/bin/zsh", "com.apple.zsh", rp=700)
    u.ev(sh, "fork", {"child": P(701, 700, "/bin/ls", rp=700)})
    u.ev(sh, "fork", {"child": P(702, 700, "/bin/ls", rp=700)}, dt=700)
    M.rueckstau(d, u.t, M.WARTESCHLANGE - 1)
    M.rueckstau(d, u.t + 1, M.WARTESCHLANGE - 1)
    u.ende()
    roh = u.lesen("roh/2026-11-16.jsonl")
    sy = u.lesen("system/2026-11-16.log")
    ok = '"e":"kennzahlen"' in roh and '"rss_max_mb":42' in roh and "Kennzahlen" in sy \
        and sy.count("Rückstau") == 1
    u.weg()
    return ok, "Kennzahlen geschrieben, Rückstau einmal gemeldet"


FAELLE += [("R1 Claude Code", fall_r1_claude_code), ("R1 Signatur", fall_r1_signatur),
           ("R2 zsh normal", fall_r2_zsh_normal), ("R2 zsh Symlink", fall_r2_zsh_symlink),
           ("R2 zsh Wettlauf", fall_r2_zsh_wettlauf), ("R3 Kennzahlen", fall_r3_kennzahlen)]


# ---------------------------------------------------------------------------
# 2c-3: Bestehendes verbessert (docs/gap-analyse.md)
# ---------------------------------------------------------------------------

def PV(pid, pv, ppid, exe, sid=None, tid=None, rp=None):
    p = P(pid, ppid, exe, sid, tid, rp)
    p["audit_token"]["pidversion"] = pv
    return p


def _agent_mit_kind(u):
    """zsh (700) -> Claude Code (701) -> Kind 702 (pidversion 50). Liefert das Kind."""
    sh = PV(700, 10, 1, "/bin/zsh", "com.apple.zsh", rp=700)
    cc = PV(701, 20, 700, u.home + "/.local/share/claude/versions/2.1.336", rp=700)
    u.ev(sh, "fork", {"child": cc})
    cc2 = PV(701, 21, 700, cc["executable"]["path"], rp=700)
    u.ev(cc, "exec", {"target": cc2, "args": ["claude"]})
    kind = PV(702, 50, 701, "/bin/bash", "com.apple.bash", rp=700)
    u.ev(cc2, "fork", {"child": kind})
    return kind


def fall_r4_pid_version(code):
    """R4: exit des Agenten-Kinds verpasst, pid neu vergeben (andere pidversion) -> nicht dem Agenten zuordnen."""
    u = Umgebung(code, "r4")
    u.daemon()
    _agent_mit_kind(u)
    fremd = PV(702, 90, 1, "/usr/local/bin/werkzeug", rp=702)  # neuer Prozess, fork und exit verpasst
    ziel = u.home + "/Documents/fremd.txt"
    u.ev(fremd, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(fremd, "close", {"modified": True, "target": datei(ziel)})
    u.ende()
    ok = "fremd.txt" not in u.lesen("agenten/claude-code/2026-11-16.log")
    u.weg()
    return ok, "neuer Prozess mit alter pid nicht als Agent protokolliert"


def fall_r4_exec_version(code):
    """R4: exec erhöht die pidversion; Ereignisse danach gehören weiter zum Agenten."""
    u = Umgebung(code, "r4e")
    d = u.daemon()
    kind = _agent_mit_kind(u)
    kind2 = PV(702, 51, 701, "/usr/bin/python3", rp=700)
    u.ev(kind, "exec", {"target": kind2, "args": ["python3", "skript.py"]})
    ziel = u.home + "/proj/ausgabe.txt"
    u.ev(kind2, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(kind2, "close", {"modified": True, "target": datei(ziel)})
    u.ende()
    ok = "ausgabe.txt" in u.lesen("agenten/claude-code/2026-11-16.log") and d.baum.versionswechsel == 0
    u.weg()
    return ok, "Zuordnung über exec hinweg erhalten, kein falscher Versionswechsel"


def fall_r5_seq_doppelt(code):
    """R5: dieselbe global_seq_num zweimal -> kein HINWEIS «Zähler neu begonnen»."""
    u = Umgebung(code, "r5")
    d = u.daemon()
    sh = P(700, 1, "/bin/zsh", rp=700)
    u.ev(sh, "fork", {"child": P(701, 700, "/bin/ls", rp=700)})
    u.seq -= 1
    u.ev(sh, "fork", {"child": P(702, 700, "/bin/ls", rp=700)})
    u.ev(sh, "fork", {"child": P(703, 700, "/bin/ls", rp=700)})
    u.ende()
    sy = u.lesen("system/2026-11-16.log")
    ok = "neu begonnen" not in sy and "Lücke" not in sy and d.statistik["seq_doppelt"] == 1
    u.weg()
    return ok, "doppelte Nummer gezählt, keine Meldung"


def fall_r6_ausfall(code):
    """R6: Neustart nach 30 Min. (sauber gestoppt) -> INFO; nach Absturz -> HINWEIS mit Dauer."""
    u = Umgebung(code, "r6")
    u.daemon()
    u.ende()                       # sauberer Stopp bei t+120
    u.t += 120 + 30 * 60
    u.daemon()                     # zweiter Start, 30 Min. später
    u.d.roh.sichern()
    u.d.roh.f.flush()              # Absturz: kein Stopp
    u.t += 45 * 60
    u.daemon()
    u.ende()
    sy = u.lesen("system/2026-11-16.log")
    ok = "INFO | KIAudit | Daemon | Überwachung unterbrochen: 30 Min." in sy \
        and "HINWEIS | KIAudit | Daemon | Überwachung unterbrochen: 45 Min." in sy
    u.weg()
    return ok, "Unterbrechungen mit Dauer gemeldet"


def fall_r6_tagesbericht(code):
    """R6: Kopfzeile «Überwachung» im Tagesbericht."""
    def zl(stufe, aktion):
        return (0, stufe, "KIAudit", "Daemon", aktion, "", "")
    a = Z.ueberwachung_text([])
    b = Z.ueberwachung_text([zl("INFO", "Überwachung unterbrochen: 8 h 0 Min. nicht aktiv")])
    c = Z.ueberwachung_text([zl("WARNUNG", "Lücke im ES-Strom: 5 Ereignisse fehlen"),
                             zl("WARNUNG", "Lücke im ES-Strom: 2 Ereignisse fehlen"),
                             zl("HINWEIS", "Überwachung unterbrochen: 3 Min. nicht aktiv"),
                             zl("WARNUNG", "eslogger beendet (Code 1), Neustart 1")])
    ok = a == "lückenlos" and b.startswith("lückenlos (1× aus") and c.startswith("mit Lücken: 2 Lücken (7 Ereignisse") \
        and "1× unterbrochen" in c and "1× eslogger" in c
    return ok, c


def fall_r7_warnungen_gross(code):
    """R7: WARNUNGEN.log über der Grenze -> HINWEIS, einmal pro Tag."""
    u = Umgebung(code, "r7")
    u.konf.schwellen["warnungen_log_hinweis_mb"] = 0
    u.daemon()
    with open(os.path.join(u.aus, "WARNUNGEN.log"), "a") as f:
        f.write("x\n")
    sh = P(700, 1, "/bin/zsh", rp=700)
    u.ev(sh, "fork", {"child": P(701, 700, "/bin/ls", rp=700)})
    u.ev(sh, "fork", {"child": P(702, 700, "/bin/ls", rp=700)}, dt=700)
    u.ev(sh, "fork", {"child": P(703, 700, "/bin/ls", rp=700)}, dt=700)
    u.ende()
    ok = u.lesen("system/2026-11-16.log").count("WARNUNGEN.log ist") == 1
    u.weg()
    return ok, "Grössenhinweis einmal gemeldet"


def fall_r8_parser(code):
    """R8: verstümmelte Ausgaben von ps, lsof, launchctl -> keine Ausnahme, nur gültige Einträge."""
    ps = Z.parse_ps("  PID\nabc def\n 12 1 501 01:02 /bin/zsh -l\n13 x 0 1 y\n\x00\xff\n14 1 0\n")
    ls = Z.parse_lsof("p\npx12\nP\nn*:80\np55\ncnode\nn*:3000\nPTCP\nn127.0.0.1:1->2.2.2.2:3\n", "TCP")
    lc = Z.parse_launchctl("PID\tStatus\tLabel\n-\t0\tcom.x\n77\t0\tcom.y\nkaputt\n")
    ok = [x["pid"] for x in ps] == [12] and [(x["pid"], x["adr"]) for x in ls] == [(55, "*:3000")] \
        and lc == {77: "com.y"} and Z.parse_ps(None) == [] and Z.etime_text("kaputt") is not None
    return ok, "Parser robust gegen kaputte Zeilen"


FAELLE += [("R4 PID-Version", fall_r4_pid_version), ("R4 exec-Version", fall_r4_exec_version),
           ("R5 Seq doppelt", fall_r5_seq_doppelt), ("R6 Ausfall", fall_r6_ausfall),
           ("R6 Tagesbericht", fall_r6_tagesbericht), ("R7 WARNUNGEN", fall_r7_warnungen_gross),
           ("R8 Parser", fall_r8_parser)]


# ---------------------------------------------------------------------------
# 2c-4: Review 3 (Antworten von Gemini, ChatGPT, DeepSeek, Mistral). Jeder Fall scheitert gegen 2c-3.
# ---------------------------------------------------------------------------

def _ordner_umgebung(code, name):
    """Daemon mit eingeschalteter Ordnerprüfung (erwartete uid = eigene, statt root)."""
    u = Umgebung(code, name)
    os.chmod(u.tmp, 0o755)
    d = u.daemon()
    d.ordner_uid = os.getuid()
    d.ordner_inode = None
    d.pruefen(u.t)  # merkt sich den Ordner
    return u, d


def fall_r9_ordner_ersetzt(code):
    """R9: Protokollordner wird im Betrieb durch einen Symlink ersetzt -> WARNUNG, einmal am Tag."""
    u, d = _ordner_umgebung(code, "r9a")
    vorher = "Protokollordner unsicher" in u.lesen("WARNUNGEN.log")
    os.rename(u.aus, u.aus + ".alt")
    os.symlink(u.aus + ".alt", u.aus)
    d.pruefen(u.t + 700)
    d.pruefen(u.t + 1400)
    u.ende()
    w = u.lesen("WARNUNGEN.log")
    ok = not vorher and w.count("Protokollordner unsicher") == 1 and "Symlink" in w
    u.weg()
    return ok, "Austausch erkannt, keine Meldung im Normalfall"


def fall_r9_eltern_offen(code):
    """R9: Elternordner für andere beschreibbar -> WARNUNG."""
    u, d = _ordner_umgebung(code, "r9b")
    os.chmod(u.tmp, 0o777)
    d.pruefen(u.t + 700)
    u.ende()
    os.chmod(u.tmp, 0o755)
    ok = "Elternordner" in u.lesen("WARNUNGEN.log")
    u.weg()
    return ok, "beschreibbarer Elternordner gemeldet"


CC_SID, ANTHROPIC_TID = "com.anthropic.claude-code", "Q6L2SF6YDW"


def fall_r10_claude_code_team(code):
    """R10: Natives Claude Code trägt dieselbe Team-ID wie Claude Desktop -> trotzdem claude-code."""
    u = Umgebung(code, "r10a")
    u.daemon()
    sh = P(700, 1, "/bin/zsh", "com.apple.zsh", rp=700)
    exe = u.home + "/.local/share/claude/versions/2.1.336"
    cc = P(701, 700, exe, CC_SID, ANTHROPIC_TID, rp=700)
    u.ev(sh, "fork", {"child": cc})
    u.ev(cc, "exec", {"target": cc, "args": ["claude"]})
    ziel = u.home + "/proj/selbst.txt"
    u.ev(cc, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(cc, "close", {"modified": True, "target": datei(ziel)})
    u.ende()
    ok = "selbst.txt" in u.lesen("agenten/claude-code/2026-11-16.log") \
        and "selbst.txt" not in u.lesen("agenten/claude-desktop/2026-11-16.log")
    u.weg()
    return ok, "Schreibzugriff von Claude Code selbst nicht als Claude Desktop"


def fall_r10_claude_code_signatur(code):
    """R10: Claude Code an unbekanntem Ort, nur über die Signing-ID erkennbar."""
    u = Umgebung(code, "r10b")
    u.daemon()
    sh = P(700, 1, "/bin/zsh", "com.apple.zsh", rp=700)
    cc = P(701, 700, "/opt/werkzeuge/cc", CC_SID, ANTHROPIC_TID, rp=700)
    u.ev(sh, "fork", {"child": cc})
    u.ev(cc, "exec", {"target": cc, "args": ["cc"]})
    u.ende()
    ok = "Agent gestartet" in u.lesen("agenten/claude-code/2026-11-16.log") \
        and "Agent gestartet" not in u.lesen("agenten/claude-desktop/2026-11-16.log")
    u.weg()
    return ok, "umbenanntes Claude Code über Signing-ID erkannt"


def fall_r11_exec_fehlgeschlagen(code):
    """R11: Fehlgeschlagener exec im Agentenprozess selbst erhöht die pidversion ohne Ereignis -> Agent bleibt,
    Zähler läuft. (Bei einem Kind fällt es nicht auf: dort erbt der neue Knoten das Label vom Elternprozess.)"""
    u = Umgebung(code, "r11")
    d = u.daemon()
    _agent_mit_kind(u)  # Claude Code ist pid 701, pidversion 21
    gleich = PV(701, 22, 700, u.home + "/.local/share/claude/versions/2.1.336", rp=700)
    ziel = u.home + "/proj/nach-exec-fehler.txt"
    u.ev(gleich, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(gleich, "close", {"modified": True, "target": datei(ziel)})
    u.ende()
    ok = "nach-exec-fehler.txt" in u.lesen("agenten/claude-code/2026-11-16.log") and d.baum.versionswechsel == 1
    u.weg()
    return ok, "gleicher Prozess trotz neuer Version, versionswechsel = %d" % d.baum.versionswechsel


def fall_r12_mitternacht(code):
    """R12: Absturz kurz nach Mitternacht (Zustand noch vom Vortag) -> HINWEIS, keine WARNUNG «fehlt»."""
    u = Umgebung(code, "r12")
    u.t = 1794869940.0  # 2026-11-16 23:59:00 in Zürich
    d = u.daemon()
    d.roh.sichern()
    d.roh.schreibe({"e": "test"}, u.t + 90)  # 00:00:30, neue Rohdatei, Zustand nicht mehr gesichert
    d.roh.f.flush()
    d.roh.f.close()
    d.roh.f = None
    u.t += 120
    d2 = u.daemon()
    d2.roh.schliessen()
    ok = "fehlt" not in u.lesen("WARNUNGEN.log") and "nicht sauber beendet" in u.lesen("system/2026-11-17.log")
    u.weg()
    return ok, "Hash des Vortags in der Kopfzeile erkannt"


def fall_r13_umbenennen(code):
    """R13: Datei des Agenten wird umbenannt -> der neue Name gehört dem Agenten, der alte nicht mehr."""
    u = Umgebung(code, "r13")
    u.daemon()
    vm = VM(54990)
    u.exe[54990] = VM_EXE
    a, b, c = (u.home + "/Claude-Test/" + n for n in ("a.txt", "b.txt", "c.txt"))
    u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(a)}})
    u.ev(vm, "close", {"modified": True, "target": datei(a)})
    u.ev(vm, "rename", {"source": datei(a), "destination_type": 0, "destination": {"existing_file": datei(b)}})
    sh = P(700, 1, "/bin/zsh", "com.apple.zsh", rp=700)
    mv = P(701, 700, "/bin/mv", "com.apple.mv", rp=700)
    u.ev(mv, "rename", {"source": datei(b), "destination_type": 0, "destination": {"existing_file": datei(c)}})
    rm = P(702, 700, "/bin/rm", "com.apple.rm", rp=700)
    u.ev(rm, "unlink", {"target": datei(c)})
    u.ev(rm, "unlink", {"target": datei(a)})  # neue Datei des Benutzers mit dem alten Namen
    u.ende()
    log = u.lesen("agenten/claude-desktop/2026-11-16.log")
    geloescht = [z for z in log.splitlines() if "gelöscht (Datei von" in z]
    ok = len(geloescht) == 1 and "c.txt" in geloescht[0]
    del sh
    u.weg()
    return ok, "Urheber folgt der Datei: %d Löschnotiz(en)" % len(geloescht)


def fall_r14_zsh_hardlink(code):
    """R14: Transportdatei ist ein Hardlink auf eine fremde Datei -> nicht lesen, WARNUNG, fremde Datei bleibt."""
    u, d, ordner, fremd = _zsh_umgebung(code, "r14")
    ziel = os.path.join(fremd, "befehle.tsv")
    os.link(ziel, d.zsh.datei)
    d.zsh.datei_lesen(u.t)
    u.ende()
    with open(ziel) as f:
        inhalt = f.read()
    ok = inhalt == "fremd\n" and d.statistik["zsh"] == 0 and d.statistik["zsh_kaputt"] == 0 \
        and "Hardlink" in u.lesen("WARNUNGEN.log")
    u.weg()
    return ok, "Hardlink erkannt, nicht gelesen"


def fall_r15_uhr_zurueck(code):
    """R15: Uhr beim Neustart eine Stunde zurückgestellt -> HINWEIS statt stillschweigend nichts."""
    u = Umgebung(code, "r15")
    u.daemon()
    u.ende()
    u.t -= 3600
    u.daemon()
    u.ende()
    ok = "Uhr zurückgestellt" in u.lesen("system/2026-11-16.log")
    u.weg()
    return ok, "zurückgestellte Uhr gemeldet"


FAELLE += [("R9 Ordner ersetzt", fall_r9_ordner_ersetzt), ("R9 Eltern offen", fall_r9_eltern_offen),
           ("R10 CC Team-ID", fall_r10_claude_code_team), ("R10 CC Signatur", fall_r10_claude_code_signatur),
           ("R11 exec-Fehler", fall_r11_exec_fehlgeschlagen), ("R12 Mitternacht", fall_r12_mitternacht),
           ("R13 Umbenennen", fall_r13_umbenennen), ("R14 zsh Hardlink", fall_r14_zsh_hardlink),
           ("R15 Uhr zurück", fall_r15_uhr_zurueck)]


# ---------------------------------------------------------------------------
# 2c-5: Rückmeldung von Gemini (original_ppid)
# ---------------------------------------------------------------------------

def fall_r16_reparent(code):
    """R16: Claude Code endet, sein Kind fällt an launchd (ppid 1) und hat gleichzeitig eine neue pidversion
    (fehlgeschlagener exec) -> original_ppid ist gleich, das Kind bleibt beim Agenten."""
    u = Umgebung(code, "r16")
    d = u.daemon()
    kind = _agent_mit_kind(u)
    u.ev(PV(701, 21, 700, u.home + "/.local/share/claude/versions/2.1.336", rp=700), "exit", {"stat": 0})
    waise = PV(702, 51, 1, kind["executable"]["path"], "com.apple.bash", rp=700)
    waise["original_ppid"] = 701
    ziel = u.home + "/proj/waise.txt"
    u.ev(waise, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(waise, "close", {"modified": True, "target": datei(ziel)})
    neu = PV(702, 90, 1, kind["executable"]["path"], "com.apple.bash", rp=702)  # andere Herkunft
    neu["original_ppid"] = 1
    ziel2 = u.home + "/Documents/fremd.txt"
    u.ev(neu, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel2)}})
    u.ev(neu, "close", {"modified": True, "target": datei(ziel2)})
    u.ende()
    log = u.lesen("agenten/claude-code/2026-11-16.log")
    ok = "waise.txt" in log and "fremd.txt" not in log and d.baum.prozess_ersetzt == 1
    u.weg()
    return ok, "Waise bleibt beim Agenten, anderer Prozess mit gleicher pid nicht"


FAELLE += [("R16 Reparenting", fall_r16_reparent)]


# ---------------------------------------------------------------------------
# 2c-6: fünftes externes Review (Schwärzung freistehender Schlüssel)
# ---------------------------------------------------------------------------

def fall_r17_schluessel(code):
    """R17: Schlüssel ohne Variablennamen davor werden geschwärzt, gewöhnliche Befehle bleiben gleich.
    Die Beispielwerte sind erfunden (Muster aus der Doku der Anbieter)."""
    k = M.Konfig(os.path.join(code, "agenten.conf"), "/Users/user")
    geheim = [
        ("echo xoxb-1234567890-abcdefghij", "xoxb-1234567890"),
        ("curl -d xoxp-1234567890-1234567890-abcdefABCDEF https://slack.com/api", "abcdefABCDEF"),
        ("foo AIzaSyA1234567890abcdefghijklmnopqrstuv", "SyA1234567890"),
        ("curl https://maps.example.com/x?key=geheim123&q=1", "geheim123"),
        ("env AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE aws s3 ls", "IOSFODNN7EXAMPLE"),
        ("aws configure set aws_secret_access_key wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
        ("git clone https://github_pat_11ABCDEFG0123456789_abc@github.com/x/y", "11ABCDEFG0123456789"),
    ]
    fehlt = [b for b, w in geheim if w in k.entfernen(b) or "[ENTFERNT]" not in k.entfernen(b)]
    harmlos = ["git checkout main", "ls /Users/user/AKIAbuch", "open https://example.com/?keys=1&q=2",
               "python3 -m http.server 8000"]
    veraendert = [b for b in harmlos if k.entfernen(b) != b]
    ok = not fehlt and not veraendert
    return ok, "freistehende Schlüssel geschwärzt" if ok else "ungeschwärzt: %r, verändert: %r" % (fehlt, veraendert)


FAELLE += [("R17 Schlüssel", fall_r17_schluessel)]


# ---------------------------------------------------------------------------
# 2c-10: Lücken im ES-Strom bei der Inventaraufnahme (Installation auf dem Mac)
# ---------------------------------------------------------------------------

def fall_r18_leser_bloecke(code):
    """R18: Der Leser liest eslogger in Blöcken. Alle Zeilen kommen vollständig und in der richtigen Reihenfolge an,
    auch wenn eine Zeile über eine Blockgrenze geht, und am Schluss kommt «ende». Weniger Einträge als Zeilen."""
    import io
    import queue as qmod
    zeilen = [("{\"global_seq_num\":%d,\"x\":\"%s\"}\n" % (i, "a" * (i * 37 % 3000))).encode() for i in range(2000)]
    zeilen.append(b'{"global_seq_num":2000,"ohne_zeilenende":1}')
    q = qmod.Queue()
    M.leser(io.BufferedReader(io.BytesIO(b"".join(zeilen)), buffer_size=M.LESEBLOCK), q, "es")
    eintraege = []
    while not q.empty():
        eintraege.append(q.get())
    ende = eintraege and eintraege[-1] == ("ende", "es")
    gelesen = [z for art, inhalt in eintraege[:-1] for z in inhalt]
    ok = ende and gelesen == zeilen and len(eintraege) - 1 < len(zeilen) // 5
    return ok, "%d Zeilen in %d Blöcken, vollständig" % (len(gelesen), len(eintraege) - 1) if ok else \
        "Zeilen %d von %d, gleich %s, Blöcke %d, ende %s" % (len(gelesen), len(zeilen), gelesen == zeilen,
                                                          len(eintraege) - 1, ende)


FAELLE += [("R18 Leser-Blöcke", fall_r18_leser_bloecke)]


def fall_r19_eslogger_eigene_gruppe(code):
    """R19: eslogger läuft in eigener Prozessgruppe. Sonst blendet eslogger die Ereignisse des Daemons und seiner
    Hilfsprozesse aus, verbraucht aber ihre global_seq_num, und jede Inventaraufnahme erscheint als Lücke."""
    import inspect
    import re
    quelle = inspect.getsource(M.main_live)
    m = re.search(r"subprocess\.Popen\(\[ESLOGGER\][^)]*\)", quelle, re.S)
    ok = bool(m) and "start_new_session=True" in m.group(0)
    return ok, "eslogger mit start_new_session=True" if ok else "eslogger ohne eigene Prozessgruppe"


FAELLE += [("R19 eslogger eigene Prozessgruppe", fall_r19_eslogger_eigene_gruppe)]


def fall_r20_eslogger_beenden(code):
    """R20: Beim Neustart von eslogger verlässt seine alte pid eigene_pids (sein exit ist ausgeblendet). Beim Beenden
    wartet der Daemon auf eslogger und beendet ihn notfalls hart."""
    import inspect
    import re
    quelle = inspect.getsource(M.main_live)
    m = re.search(r'elif art == "ende" and inhalt == "es":(.*?)es_starten\(\)', quelle, re.S)
    neustart = bool(m) and "eigene_pids.discard(es.pid)" in m.group(1)
    ende = quelle[quelle.rfind("STOPP.set()"):]
    beenden = "es.wait(timeout=" in ende and "es.kill()" in ende
    ok = neustart and beenden
    return ok, "pid bei Neustart entfernt, Beenden mit wait/kill" if ok else \
        "Neustart entfernt pid: %s, Beenden mit wait/kill: %s" % (neustart, beenden)


FAELLE += [("R20 eslogger beenden", fall_r20_eslogger_beenden)]


# ---------------------------------------------------------------------------
# 2c-13: Gesamtprüfung durch Gemini und Mistral (Dezember 2026)
# ---------------------------------------------------------------------------

def fall_r21_papierkorb(code):
    """R21 (Gemini 1.1): Agent verschiebt viele Dateien in den Papierkorb -> WARNUNG Massenlöschung, Zeile «in den
    Papierkorb». Vorher zählte das als Änderung (Schwelle 500 statt 50)."""
    u = Umgebung(code, "r21")
    d = u.daemon()
    vm = VM(54991)
    u.exe[54991] = VM_EXE
    n = d.w_loesch
    for k in range(n):
        q = u.home + "/Claude-Test/d%03d.txt" % k
        u.ev(vm, "rename", {"source": datei(q), "destination_type": 0,
                            "destination": {"existing_file": datei(u.home + "/.Trash/d%03d.txt" % k)}})
    u.ende()
    w = u.lesen("WARNUNGEN.log")
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    ok = "Massenlöschung" in w and "Papierkorb" in a
    u.weg()
    return ok, "%d Dateien in den Papierkorb: Massenlöschung %s" % (n, "gemeldet" if ok else "fehlt")


def fall_r22_plist_pipe(code):
    """R22 (Gemini 3.4): Zwischen lstat und open wird aus der plist eine Pipe -> plist_stand hängt nicht."""
    import threading
    tmp = tempfile.mkdtemp(prefix="kiaudit-2c-r22-")
    echt = os.path.join(tmp, "echt.plist")
    with open(echt, "wb") as f:
        f.write(b"<plist></plist>")
    fifo = os.path.join(tmp, "x.plist")
    os.mkfifo(fifo)
    alt = os.lstat
    os.lstat = lambda p, *a, **k: alt(echt) if p == fifo else alt(p, *a, **k)  # Austausch nach lstat
    erg = []
    t = threading.Thread(target=lambda: erg.append(Z.plist_stand(fifo)), daemon=True)
    try:
        t.start()
        t.join(3)
    finally:
        os.lstat = alt
    haengt = t.is_alive()
    if haengt:
        try:  # Thread aus dem open() befreien
            fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)
        except OSError:
            pass
        t.join(1)
    shutil.rmtree(tmp, ignore_errors=True)
    ok = not haengt and bool(erg) and "sha" not in erg[0]
    return ok, "Pipe nicht gelesen: %s" % (erg[0] if erg else "hängt")


def fall_r23_cu_heikel(code):
    """R23 (Gemini 2.2): Während Computer Use schreibt eine App nach ~/Library/LaunchAgents -> «Computer Use?» und
    WARNUNG (vorher nur eine INFO-Zeile pro Tag als «Benutzer»)."""
    u = Umgebung(code, "r23")
    d = u.daemon()
    d.cu_aktivieren(u.t, "claude-desktop", "Test")
    te = P(5300, 1, "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit", "com.apple.TextEdit")
    u.exe[5300] = te["executable"]["path"]
    ziel = u.home + "/Library/LaunchAgents/com.example.neu.plist"
    u.ev(te, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(te, "close", {"modified": True, "target": datei(ziel)})
    u.ende()
    w = u.lesen("WARNUNGEN.log")
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    ok = "com.example.neu.plist" in a and "Computer Use?" in a and "com.example.neu.plist" in w
    u.weg()
    return ok, "Schreiben in LaunchAgents während Computer Use markiert und gewarnt"


def fall_r24_zsh_langer_befehl(code):
    """R24 (B3, Mistral 3.2): Ein Befehl läuft länger als die Wartezeit und startet weiter Programme -> kein
    HINWEIS «zsh-Hook meldet keine Befehle mehr»."""
    u, d, ordner, fremd = _zsh_umgebung(code, "r24")
    z = d.zsh
    sh = 47808
    t0 = u.t
    z.zeile("K1\t%.3f\t%d\t1\tttys000\tS\t1" % (t0, sh))
    z.zeile("K1\t%.3f\t%d\t1\tttys000\tB\t1\textern\t/tmp\twhile true; do date; sleep 1; done" % (t0 + 1, sh))
    for k in range(200):
        ts = t0 + 2 + k
        z.es_exec(ts, 9000 + k, [sh], "date", "/bin/date", "Benutzer", "Terminal", 5000 + k)
        z.takt(ts)
    z.zeile("K1\t%.3f\t%d\t1\tttys000\tE\t1\t130" % (t0 + 205, sh))
    z.takt(t0 + 260)
    u.ende()
    alle = u.alle()
    ok = "meldet keine Befehle mehr" not in alle and "während Befehl 1 läuft" in alle
    u.weg()
    return ok, "langer Befehl ohne falschen HINWEIS"


def fall_r50_zsh_fenster_zu(code):
    """R50 (2c-19, Probebetrieb): Beim Schliessen eines Terminal-Fensters startet zsh ohne eingegebenen Befehl
    cat, mv, rm, touch, find (zshexit, /etc/zshrc_Apple_Terminal) und endet -> kein HINWEIS «zsh-Hook meldet keine
    Befehle mehr». Eine Shell, die weiterläuft und ohne Hook-Zeile Programme startet, meldet ihn weiterhin."""
    u, d, ordner, fremd = _zsh_umgebung(code, "r50")
    z = d.zsh
    login = P(500, 1, "/usr/bin/login")
    offen, zu = P(700, 500, "/bin/zsh"), P(701, 500, "/bin/zsh")
    u.ev(login, "fork", {"child": offen})
    u.ev(login, "fork", {"child": zu})
    t0 = u.t
    for sh in (700, 701):
        z.zeile("K1\t%.3f\t%d\t500\tttys00%d\tS\t1" % (t0, sh, sh - 700))
        for k, p in enumerate(("path_helper", "locale", "python", "dirname", "atuin")):
            z.es_exec(t0 - 1 + k * 0.1, 9000 + sh * 10 + k, [sh], p, "/usr/bin/" + p, "Benutzer", "Terminal", None)
    z.takt(t0 + 30)
    for k, p in enumerate(("cat", "mv", "rm", "touch", "find")):
        z.es_exec(t0 + 100 + k * 0.1, 9500 + k, [701], p, "/bin/" + p, "Benutzer", "Terminal", None)
        z.es_exec(t0 + 100 + k * 0.1, 9600 + k, [700], "sleep", "/bin/sleep", "Benutzer", "Terminal", None)
    u.t = t0 + 101
    u.ev(zu, "exit", {"stat": 0})
    z.takt(t0 + 200)
    u.ende()
    s = u.lesen("system/2026-11-16.log")
    hin = [x for x in s.splitlines() if "meldet keine Befehle mehr" in x]
    ok = len(hin) == 1 and "zsh pid 700" in hin[0]
    u.weg()
    return ok, "Fenster zu ohne HINWEIS, laufende Shell ohne Hook mit HINWEIS" if ok else "hin=%r" % hin


def fall_r51_gemini_caches(code):
    """R51 (2c-20, Probebetrieb 12.12.): Die Gemini-App räumt ~/Library/Caches/PHTPhenotype/ und
    ~/Library/Caches/CCTClearcutLogger/ auf (60 Löschungen in einer Minute) -> keine WARNUNG Massenlöschung, keine
    Zeile im Agentenprotokoll. 60 Löschungen in einem anderen Ordner geben weiterhin die WARNUNG, und die VM
    (claude-desktop) bleibt in den Google-Caches sichtbar."""
    u = Umgebung(code, "r51")
    u.daemon()
    app = "/Applications/Gemini.app/Contents/"
    gm = P(6400, 1, app + "MacOS/Gemini", "com.google.GeminiMacOS", "EQHXZ8M8AV")
    u.exe[6400] = gm["executable"]["path"]
    for k in range(30):
        u.ev(gm, "unlink", {"target": datei(u.home + "/Library/Caches/PHTPhenotype/flat_file/committed/f%02d" % k)},
             dt=0.5)
        u.ev(gm, "unlink", {"target": datei(u.home + "/Library/Caches/CCTClearcutLogger/0/327-x/log%02d" % k)},
             dt=0.5)
    u.t += 120
    still = "Massenlöschung" not in u.lesen("WARNUNGEN.log")
    vm = VM(6401)
    u.exe[6401] = VM_EXE
    u.ev(vm, "close", {"modified": True, "target": datei(u.home + "/Library/Caches/PHTPhenotype/fremd.pb")}, dt=1)
    u.t += 120
    for k in range(60):
        u.ev(gm, "unlink", {"target": datei(u.home + "/Dokumente/Projekt/d%02d.txt" % k)}, dt=0.5)
    u.ende()
    w = u.lesen("WARNUNGEN.log")
    agenten = u.alle()
    ok = still and "Massenlöschung" in w and "Dokumente/Projekt" in agenten and "fremd.pb" in agenten and \
        "flat_file/committed/f00" not in agenten and "327-x/log00" not in agenten
    u.weg()
    return ok, "Google-Caches still, andere Ordner und andere Agenten sichtbar" if ok else \
        "still=%s w=%r" % (still, w[:300])


def fall_r25_lokal_conf(code):
    """R25 (Mistral 4.1): agenten-lokal.conf ergänzt heikle Pfade; eine kaputte Datei stoppt den Daemon nicht.
    Der Installer legt sie nur an, wenn sie fehlt."""
    tmp = tempfile.mkdtemp(prefix="kiaudit-2c-r25-")
    shutil.copy(os.path.join(code, "agenten.conf"), tmp)
    home = "/Users/user"
    with open(os.path.join(tmp, "agenten-lokal.conf"), "w") as f:
        f.write('{"heikle_pfade": ["~/Privat/Admin/"]}')
    k = M.Konfig(os.path.join(tmp, "agenten.conf"), home)
    gut = k.ist_heikel(home + "/Privat/Admin/steuer.pdf") and k.ist_heikel(home + "/.ssh/id_ed25519")
    with open(os.path.join(tmp, "agenten-lokal.conf"), "w") as f:
        f.write('{"heikle_pfade": "kaputt"')
    k2 = M.Konfig(os.path.join(tmp, "agenten.conf"), home)
    kaputt = not k2.ist_heikel(home + "/Privat/Admin/steuer.pdf") and k2.ist_heikel(home + "/.ssh/x") \
        and any(st == "WARNUNG" for st, _ in k2.lokal_meldungen)
    shutil.rmtree(tmp, ignore_errors=True)
    with open(os.path.join(code, "installieren.sh"), encoding="utf-8") as f:
        inst = f.read()
    installer = 'elif [[ ! -e $ZIEL/agenten-lokal.conf ]]; then' in inst
    ok = gut and kaputt and installer
    return ok, "lokal: %s, kaputt abgefangen: %s, Installer legt nur an: %s" % (gut, kaputt, installer)


def fall_r26_installer_reihenfolge(code):
    """R26 (B4, Mistral 4.2): Der Installer startet den Mitteilungsdienst vor dem Daemon."""
    with open(os.path.join(code, "installieren.sh"), encoding="utf-8") as f:
        inst = f.read()
    a = inst.find('schritt "Mitteilungsdienst starten"')
    b = inst.find('schritt "Daemon starten und prüfen"')
    ok = 0 <= a < b
    return ok, "Mitteilungsdienst vor dem Daemon" if ok else "Daemon vor dem Mitteilungsdienst"


def fall_r27_puffer_schreibfehler(code):
    """R27 (Mistral 2.2): Schreiben des Minutenpuffers scheitert einmal -> die Zeilen kommen beim nächsten Mal."""
    u = Umgebung(code, "r27")
    d = u.daemon()
    vm = VM(54992)
    u.exe[54992] = VM_EXE
    ziel = u.home + "/Claude-Test/puffer.txt"
    u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(vm, "close", {"modified": True, "target": datei(ziel)})
    echt = d.les._anhaengen

    def kaputt(rel, text):
        raise OSError(28, "No space left on device")
    d.les._anhaengen = kaputt
    try:
        d.les.ausgeben()
    except OSError:
        pass
    d.les._anhaengen = echt
    u.ende()
    ok = "puffer.txt" in u.lesen("agenten/claude-desktop/2026-11-16.log")
    u.weg()
    return ok, "Zeile nach Schreibfehler nachgeholt" if ok else "Zeile verloren"


FAELLE += [("R21 Papierkorb", fall_r21_papierkorb), ("R22 plist Pipe", fall_r22_plist_pipe),
           ("R23 CU heikler Pfad", fall_r23_cu_heikel), ("R24 zsh langer Befehl", fall_r24_zsh_langer_befehl),
           ("R25 agenten-lokal.conf", fall_r25_lokal_conf), ("R26 Installer Reihenfolge", fall_r26_installer_reihenfolge),
           ("R27 Puffer Schreibfehler", fall_r27_puffer_schreibfehler)]


def fall_r28_gemini_desktop(code):
    """R28 (2c-14): Gemini-App für macOS. Ein mitgelieferter MCP-Server schreibt eine Datei -> Agent gemini-desktop,
    Schreibweg «MCP-Server». Die FinderSync-Erweiterung gilt nicht mehr als «möglicher neuer Agent»."""
    u = Umgebung(code, "r28")
    u.daemon()
    app = "/Applications/Gemini.app/Contents/"
    gm = P(6100, 1, app + "MacOS/Gemini", "com.google.GeminiMacOS", "EQHXZ8M8AV")
    fs = P(6101, 1, app + "PlugIns/FinderSyncExtension.appex/Contents/MacOS/FinderSyncExtension",
           "com.google.GeminiMacOS.FinderSync", "EQHXZ8M8AV")
    u.ev(fs, "exec", {"target": fs, "args": ["FinderSyncExtension"]})
    mcp = P(6102, 6100, app + "Helpers/git_mcp_server", "git_mcp_server", "EQHXZ8M8AV", rp=6100)
    u.ev(gm, "fork", {"child": mcp})
    u.ev(mcp, "exec", {"target": mcp, "args": ["git_mcp_server"]})
    ziel = u.home + "/proj/README.md"
    u.ev(mcp, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ev(mcp, "close", {"modified": True, "target": datei(ziel)})
    u.ende()
    a = u.lesen("agenten/gemini-desktop/2026-11-16.log")
    ok = "README.md" in a and "MCP-Server" in a and "möglicher neuer Agent" not in u.alle()
    u.weg()
    return ok, "Gemini-App erkannt, Schreibweg MCP-Server" if ok else "Gemini-App nicht erkannt"


FAELLE += [("R28 Gemini-App", fall_r28_gemini_desktop)]


# ---------------------------------------------------------------------------
# 2c-15: Prüfung durch Ausführen (Google Antigravity, Dezember 2026)
# ---------------------------------------------------------------------------

def _kette_ok(u):
    alt = sys.argv
    sys.argv = ["kiaudit_pruefen.py", "--roh", os.path.join(u.aus, "roh"), "--zustand",
                os.path.join(u.aus, "zustand.json")]
    puffer = io.StringIO()
    ausgabe = sys.stdout
    sys.stdout = puffer
    try:
        rc = PR.main()
    finally:
        sys.stdout = ausgabe
        sys.argv = alt
    return rc == 0


def _loeschen(u, proc, ordner, n, dt=0.01, seq=True):
    for k in range(n):
        u.ev(proc, "unlink", {"target": datei(u.home + "/%s/d%03d.txt" % (ordner, k))}, seq=seq, dt=dt)


def fall_r29_mitternacht(code):
    """R29 (Antigravity 3.1, 4.1): Ein Eintrag mit Zeit vor Mitternacht kommt erst nach Mitternacht an (zsh-Befehl
    über Mitternacht, Uhr zurück) -> die Hash-Kette bleibt intakt, die Vortagesdatei wird nicht wieder geöffnet."""
    u = Umgebung(code, "r29")
    u.t = 1794869990.0  # 2026-11-16 23:59:50 Zürich
    d = u.daemon()
    vm = VM(54993)
    u.exe[54993] = VM_EXE
    u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(u.home + "/a.txt")}}, dt=5)
    u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(u.home + "/b.txt")}}, dt=10)
    d.roh.schreibe({"e": "zsh", "cmd": "sleep 10", "t0": "vor Mitternacht"}, 1794869997.0)
    u.ende()
    with open(os.path.join(u.aus, "roh", "2026-11-17.jsonl"), encoding="utf-8") as f:
        neu_zsh = "sleep 10" in f.read()
    ok = _kette_ok(u) and neu_zsh
    u.weg()
    return ok, "Kette intakt, Eintrag in der Datei des neuen Tages" if ok else "Kette gebrochen"


def fall_r30_nfd(code):
    """R30 (Antigravity 3.2): Heikler Pfad mit Umlaut in agenten-lokal.conf (NFC), macOS meldet ihn zerlegt (NFD)
    -> trotzdem WARNUNG."""
    import unicodedata
    u = Umgebung(code, "r30")
    konf = os.path.join(u.tmp, "konf")
    os.makedirs(konf)
    shutil.copy(os.path.join(code, "agenten.conf"), konf)
    with open(os.path.join(konf, "agenten-lokal.conf"), "w", encoding="utf-8") as f:
        f.write(json.dumps({"heikle_pfade": [unicodedata.normalize("NFC", "~/Finanzen/Überweisungen/")]}))
    u.konf = M.Konfig(os.path.join(konf, "agenten.conf"), u.home)
    u.daemon()
    vm = VM(54994)
    u.exe[54994] = VM_EXE
    ziel = unicodedata.normalize("NFD", u.home + "/Finanzen/Überweisungen/konto.pdf")
    u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(ziel)}})
    u.ende()
    ok = "heikler Pfad" in u.lesen("WARNUNGEN.log")
    u.weg()
    return ok, "NFD-Pfad als heikel erkannt" if ok else "NFD-Pfad verpasst"


def fall_r31_sammel_ohne_seq(code):
    """R31 (Antigravity 4.2): Ein Ereignis ohne global_seq_num in einer Sammelgruppe blockiert die Ausgabe nicht."""
    u = Umgebung(code, "r31")
    u.daemon()
    vm = VM(54995)
    u.exe[54995] = VM_EXE
    _loeschen(u, vm, "Claude-Test/viele", 24)
    _loeschen(u, vm, "Claude-Test/viele/x", 0)
    u.ev(vm, "unlink", {"target": datei(u.home + "/Claude-Test/viele/ohne.txt")}, seq=False)
    u.ende()
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    ok = "Sammel: 25 Dateien" in a
    u.weg()
    return ok, "Sammelzeile geschrieben" if ok else "Agentenprotokoll blockiert"


def fall_r32_tagesbericht_papierkorb(code):
    """R32 (Antigravity 4.3): Der Tagesbericht zählt «in den Papierkorb» als gelöscht und «verknüpft» mit."""
    u = Umgebung(code, "r32")
    u.daemon()
    vm = VM(54996)
    u.exe[54996] = VM_EXE
    for k in range(3):
        u.ev(vm, "rename", {"source": datei(u.home + "/Claude-Test/p%d.txt" % k), "destination_type": 0,
                            "destination": {"existing_file": datei(u.home + "/.Trash/p%d.txt" % k)}}, dt=30)
    u.ev(vm, "link", {"source": datei(u.home + "/Claude-Test/q.txt"), "target_dir": datei(u.home + "/Claude-Test"),
                      "target_filename": "q2.txt"}, dt=30)
    u.ende()
    _, _, kurz = Z.tagesbericht(u.aus, u.t - 86400, u.t + 3600)
    ok = "claude-desktop: 4 Dateien" in kurz
    u.weg()
    return ok, kurz


def fall_r33_minutenwechsel(code):
    """R33 (Antigravity 2.1, 4.4): Das erste Ereignis einer neuen Minute gehört zur neuen Minute: 20 Löschungen
    ergeben eine Sammelzeile, nicht eine Einzelzeile plus 19."""
    u = Umgebung(code, "r33")
    u.t += 50
    u.daemon()
    vm = VM(54997)
    u.exe[54997] = VM_EXE
    u.ev(vm, "close", {"modified": True, "target": datei(u.home + "/Claude-Test/vorher.txt")})
    u.t += 15  # nächste Minute
    _loeschen(u, vm, "Claude-Test/batch", 20)
    u.ende()
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    ok = "Sammel: 20 Dateien" in a and a.count("\n") == 2
    u.weg()
    return ok, "%d Zeilen" % a.count("\n")


def fall_r34_cu_helfer_weg(code):
    """R34 (Antigravity 4.5): exit des CU-Helfers verpasst -> das Fenster schliesst nach der 10-Minuten-Prüfung."""
    u = Umgebung(code, "r34")
    d = u.daemon()
    d.cu_laeufer[7777] = "claude-desktop"
    d.cu_aktivieren(u.t, "claude-desktop", "Test", offen=True)
    d.cu_aufraeumen(u.t + 600, lambda pid: False)
    d.takt(u.t + 900)
    ok = "claude-desktop" not in d.cu_bis and not d.cu_laeufer
    u.weg()
    return ok, "Fenster geschlossen" if ok else "Fenster bleibt offen"


def fall_r35_masse_gleitend(code):
    """R35 (Antigravity 4.6): 49 Löschungen vor und 49 nach dem Minutenwechsel -> WARNUNG; 50 gelöschte Temp-Dateien
    -> keine WARNUNG."""
    u = Umgebung(code, "r35")
    u.t += 55
    u.daemon()
    vm = VM(54998)
    u.exe[54998] = VM_EXE
    _loeschen(u, vm, "Claude-Test/a", 49, dt=0.05)
    u.t += 5
    _loeschen(u, vm, "Claude-Test/b", 49, dt=0.05)
    u.ende()
    gleitend = "Massenlöschung" in u.lesen("WARNUNGEN.log")
    u.weg()
    u = Umgebung(code, "r35b")
    u.daemon()
    u.exe[54998] = VM_EXE
    for k in range(60):
        u.ev(vm, "unlink", {"target": datei(u.home + "/Claude-Test/x%02d.tmp" % k)})
    u.ende()
    tmp = "Massenlöschung" not in u.lesen("WARNUNGEN.log")
    u.weg()
    return gleitend and tmp, "gleitend: %s, Temp-Dateien ohne Warnung: %s" % (gleitend, tmp)


def fall_r36_erster_bericht(code):
    """R36 (Antigravity 4.7): Der allererste Tagesbericht nach der Installation wird gemeldet."""
    tmp = tempfile.mkdtemp(prefix="kiaudit-2c-r36-")
    logs = os.path.join(tmp, "logs")
    os.makedirs(os.path.join(logs, "tagesbericht"))
    a = types.SimpleNamespace(logs=logs, konfig=os.path.join(code, "agenten.conf"),
                              stand=os.path.join(tmp, "stand.json"), trocken=True)
    ausgabe = sys.stdout
    sys.stdout = io.StringIO()
    try:
        m = MI.Melder(a)
        m.bericht(time.time())
        with open(os.path.join(logs, "tagesbericht", "2026-12-09.md"), "w", encoding="utf-8") as f:
            f.write("Kurz: claude-desktop: 3 Dateien\n")
        m.bericht(time.time())
    finally:
        sys.stdout = ausgabe
    shutil.rmtree(tmp, ignore_errors=True)
    ok = any(t.startswith("Tagesbericht") for t, _ in m.gesendet)
    return ok, "erster Bericht gemeldet" if ok else "erster Bericht still übergangen"


def fall_r37_falsche_typen(code):
    """R37 (Antigravity 3.3): Gültiges JSON mit falschen Typen (null, Liste, Ziel fehlt) -> keine Ausnahme,
    als «kaputt» gezählt."""
    u = Umgebung(code, "r37")
    d = u.daemon()
    vm = VM(54999)
    u.exe[54999] = VM_EXE
    for z in (b"null", b"[]", b'{"event":["close"]}', b'{"event":{"close":{}},"process":"x"}'):
        d.verarbeite(z)
    u.ev(vm, "rename", {"source": datei(u.home + "/a.txt"), "destination": {"existing_file": None}})
    u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(u.home + "/danach.txt")}})
    u.ende()
    ok = d.statistik["kaputt"] >= 4 and "danach.txt" in u.lesen("agenten/claude-desktop/2026-11-16.log")
    u.weg()
    return ok, "%d Zeilen als kaputt gezählt, Verarbeitung läuft weiter" % d.statistik["kaputt"]


def fall_r38_steuerzeichen(code):
    """R38 (Antigravity 3.4): Steuerzeichen im Dateinamen (ESC, Nullbyte, U+2028) erscheinen sichtbar maskiert."""
    u = Umgebung(code, "r38")
    u.daemon()
    vm = VM(55000)
    u.exe[55000] = VM_EXE
    for name in ("rot\x1b[31m.txt", "null\x00.txt", "ls\u2028x.txt"):
        u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(u.home + "/" + name)}})
    u.ende()
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    ok = "\\x1b[31m" in a and "\\x00" in a and "\\u2028" in a and not any(c in a for c in "\x1b\x00\u2028")
    u.weg()
    return ok, "maskiert" if ok else "roh im Protokoll"


def fall_r39_antigravity_eigenbetrieb(code):
    """R39 (2c-15, Probebetrieb): agy (Antigravity in der Gemini-App) schreibt Logs unter ~/.gemini/antigravity/
    -> keine WARNUNG; ~/.gemini/settings.json bleibt heikel."""
    u = Umgebung(code, "r39")
    u.daemon()
    app = "/Applications/Gemini.app/Contents/"
    gm = P(6200, 1, app + "MacOS/Gemini", "com.google.GeminiMacOS", "EQHXZ8M8AV")
    agy = P(6201, 6200, app + "Helpers/agy", "agy", "EQHXZ8M8AV", rp=6200)
    u.exe[6200] = gm["executable"]["path"]
    u.ev(gm, "fork", {"child": agy})
    u.ev(agy, "exec", {"target": agy, "args": ["agy"]})
    for rel in ("brain/1800/.system_generated/logs/transcript.jsonl", "log/cli-20261209.log",
                "conversation_summaries.db", "agyhub_summaries_proto.pb.fbeb.tmp"):
        u.ev(agy, "close", {"modified": True, "target": datei(u.home + "/.gemini/antigravity/" + rel)}, dt=61)
    rausch = u.lesen("WARNUNGEN.log")
    u.ev(agy, "close", {"modified": True, "target": datei(u.home + "/.gemini/settings.json")}, dt=61)
    u.ende()
    w = u.lesen("WARNUNGEN.log")
    ok = "antigravity" not in rausch and "settings.json" in w
    u.weg()
    return ok, "Eigenbetrieb still, settings.json gewarnt" if ok else "w=%r" % w[:200]


def fall_r40_antigravity_ganzer_ordner(code):
    """R40 (2c-16, Probebetrieb): agy schreibt auch conversations/ und annotations/ -> keine WARNUNG;
    ~/.gemini/config/mcp_config.json, ~/.gemini/GEMINI.md und ~/.gemini/antigravity/mcp_config.json bleiben heikel."""
    u = Umgebung(code, "r40")
    u.daemon()
    app = "/Applications/Gemini.app/Contents/"
    gm = P(6300, 1, app + "MacOS/Gemini", "com.google.GeminiMacOS", "EQHXZ8M8AV")
    agy = P(6301, 6300, app + "Helpers/agy", "agy", "EQHXZ8M8AV", rp=6300)
    u.exe[6300] = gm["executable"]["path"]
    u.ev(gm, "fork", {"child": agy})
    u.ev(agy, "exec", {"target": agy, "args": ["agy"]})
    for rel in ("annotations/a1b2.pbtxt.3f9c.tmp", "conversations/a1b2.db", "conversation_summaries.db",
                "neu/irgendwas.bin"):
        u.ev(agy, "close", {"modified": True, "target": datei(u.home + "/.gemini/antigravity/" + rel)}, dt=61)
    rausch = u.lesen("WARNUNGEN.log")
    for rel in ("config/mcp_config.json", "GEMINI.md", "antigravity/mcp_config.json"):
        u.ev(agy, "close", {"modified": True, "target": datei(u.home + "/.gemini/" + rel)}, dt=61)
    # Mistral F7: ein anderer Agent im Ordner von Antigravity bleibt heikel
    vm = VM(6302)
    u.exe[6302] = VM_EXE
    u.ev(vm, "close", {"modified": True, "target": datei(u.home + "/.gemini/antigravity/brain/fremd.md")}, dt=61)
    u.ende()
    w = u.lesen("WARNUNGEN.log")
    ok = "annotations" not in rausch and "conversations" not in rausch and "summaries" not in rausch and \
        "irgendwas" not in rausch and "config/mcp_config.json" in w and "GEMINI.md" in w and \
        "antigravity/mcp_config.json" in w and "fremd.md" in w
    u.weg()
    return ok, "ganzer Ordner still, Einstellungen gewarnt" if ok else "rausch=%r w=%r" % (rausch[:200], w[:300])


def fall_r41_viele_dateien(code):
    """R41 (Antigravity 4.2): über 50'000 Dateien in einer Minute erscheinen als Sammelzeile, statt still zu
    verschwinden."""
    u = Umgebung(code, "r41")
    u.daemon()
    vm = VM(55001)
    u.exe[55001] = VM_EXE
    for k in range(50001):
        u.ev(vm, "unlink", {"target": datei(u.home + "/Claude-Test/gross/f%05d.txt" % k)}, dt=0.0005)
    u.ende()
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    ok = "Sammel: 50001 Dateien" in a
    u.weg()
    return ok, "Sammelzeile geschrieben" if ok else "Agentenprotokoll: %r" % a[:200]


def fall_r42_pruefen_gz_zustand(code):
    """R42 (Antigravity 3.1): kaputte .gz ergibt FEHLER statt Absturz; ein Zustand mit einem Hash, der in der Kette
    nicht vorkommt (Ende abgeschnitten, Zustand verändert), ergibt FEHLER."""
    u = Umgebung(code, "r42")
    u.daemon()
    vm = VM(55002)
    u.exe[55002] = VM_EXE
    u.ev(vm, "close", {"modified": True, "target": datei(u.home + "/Claude-Test/a.txt")})
    u.ende()
    gut = _kette_ok(u)
    zpfad = os.path.join(u.aus, "zustand.json")
    with open(zpfad, encoding="utf-8") as f:
        z = json.load(f)
    z["h"] = "f" * 64
    with open(zpfad, "w", encoding="utf-8") as f:
        json.dump(z, f)
    zustand = not _kette_ok(u)
    with open(os.path.join(u.aus, "roh", "2026-11-15.jsonl.gz"), "wb") as f:
        f.write(b"kein gzip")
    try:
        gz = not _kette_ok(u)
    except Exception as e:
        gz = False
    u.weg()
    ok = gut and zustand and gz
    return ok, "intakt: %s, Zustand erkannt: %s, .gz erkannt: %s" % (gut, zustand, gz)


def fall_r43_mitteilung_neustart(code):
    """R43 (Antigravity 3.4): Eine Warnung im 60-s-Bündelungsfenster geht bei einem Neustart des Mitteilungsdienstes
    nicht verloren."""
    tmp = tempfile.mkdtemp(prefix="kiaudit-2c-r43-")
    logs = os.path.join(tmp, "logs")
    os.makedirs(logs)
    wpfad = os.path.join(logs, "WARNUNGEN.log")
    with open(wpfad, "w", encoding="utf-8") as f:
        f.write("alt\n")
    a = types.SimpleNamespace(logs=logs, konfig=os.path.join(code, "agenten.conf"),
                              stand=os.path.join(tmp, "stand.json"), trocken=True)
    ausgabe = sys.stdout
    sys.stdout = io.StringIO()
    try:
        m1 = MI.Melder(a)
        m1.runde()
        with open(wpfad, "a", encoding="utf-8") as f:
            f.write("2026-12-09 18:00:00 | WARNUNG | x | y | erste | ~/a | #1\n")
        m1.runde()
        with open(wpfad, "a", encoding="utf-8") as f:
            f.write("2026-12-09 18:00:10 | WARNUNG | x | y | zweite | ~/VERLOREN | #2\n")
        m1.runde()
        m2 = MI.Melder(a)
        m2.runde()
    finally:
        sys.stdout = ausgabe
    shutil.rmtree(tmp, ignore_errors=True)
    ok = any("VERLOREN" in t for _, t in m1.gesendet + m2.gesendet)
    return ok, "zweite Warnung gemeldet" if ok else "zweite Warnung verloren"


def fall_r44_bericht_sammel(code):
    """R44 (Antigravity 2.3): «angelegt, dann gelöscht» in einer Sammelzeile zählt im Tagesbericht."""
    u = Umgebung(code, "r44")
    u.daemon()
    vm = VM(55004)
    u.exe[55004] = VM_EXE
    for k in range(25):
        p = u.home + "/Claude-Test/kurz/k%02d.txt" % k
        u.ev(vm, "create", {"destination_type": 0, "destination": {"existing_file": datei(p)}})
        u.ev(vm, "unlink", {"target": datei(p)})
    u.ende()
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    _, _, kurz = Z.tagesbericht(u.aus, u.t - 86400, u.t + 3600)
    # wie bei Einzelzeilen zählen «angelegt» und «gelöscht» je einmal
    ok = "dann gelöscht 25" in a and "claude-desktop: 50 Dateien" in kurz
    u.weg()
    return ok, kurz


def fall_r45_uhr_zurueck(code):
    """R45 (Antigravity 2.1): Nach dem Zurückstellen der Uhr um eine Stunde schreibt der Daemon die Agentenprotokolle
    und den Puls weiter, statt eine Stunde zu warten."""
    u = Umgebung(code, "r45")
    d = u.daemon()
    vm = VM(55005)
    u.exe[55005] = VM_EXE
    u.ev(vm, "close", {"modified": True, "target": datei(u.home + "/Claude-Test/vorher.txt")}, dt=30)
    u.t -= 3600
    u.ev(vm, "close", {"modified": True, "target": datei(u.home + "/Claude-Test/nachher.txt")}, dt=1)
    u.ev(vm, "close", {"modified": True, "target": datei(u.home + "/Claude-Test/spaeter.txt")}, dt=130)
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    puls = d.letzter_puls is not None and d.letzter_puls <= u.t
    u.ende()
    ok = "nachher.txt" in a and puls
    u.weg()
    return ok, "weiter geschrieben" if ok else "Protokoll steht: %r" % a[-200:]


def fall_r46_ziel_ohne_ordner(code):
    """R46 (Antigravity 2.4): rename ohne Zielordner zählt als kaputt statt «→ /» zu protokollieren; Zahlen als
    Pfad oder Argumente lösen keine Ausnahme aus."""
    u = Umgebung(code, "r46")
    d = u.daemon()
    vm = VM(55006)
    u.exe[55006] = VM_EXE
    k0 = d.statistik["kaputt"]
    u.ev(vm, "rename", {"source": datei(u.home + "/Claude-Test/a.txt"), "destination_type": 1,
                        "destination": {"new_path": {"filename": "b.txt"}}})
    u.ev(vm, "close", {"modified": True, "target": {"path": 123}})
    u.ev(vm, "exec", {"target": VM(55007), "args": 123})
    u.ende()
    a = u.lesen("agenten/claude-desktop/2026-11-16.log")
    ok = d.statistik["kaputt"] == k0 + 1 and "→ /" not in a and not d.statistik.get("interne_fehler")
    u.weg()
    return ok, "kaputt +%d, interne Fehler %s" % (d.statistik["kaputt"] - k0, d.statistik.get("interne_fehler"))


def fall_r47_bericht_ohne_agenten(code):
    """R47 (Antigravity 3.3): An einem Tag ohne Agenten entsteht kein Bericht, aber der Zeitraum bleibt offen, damit
    Warnungen dieses Tages in den nächsten Bericht kommen."""
    u = Umgebung(code, "r47")
    u.t = 1794855660.0  # 2026-11-16 20:01 Zürich
    d = u.daemon()
    d.meldung(u.t, "WARNUNG", "Testwarnung ohne Agent")
    d.bericht_pruefen(u.t)
    ok = d.zusatz.get("bericht") == "2026-11-16" and not d.zusatz.get("bericht_bis")
    u.weg()
    return ok, "Zeitraum offen" if ok else "Zeitraum abgeschlossen: %r" % d.zusatz.get("bericht_bis")


FAELLE += [("R29 Mitternacht", fall_r29_mitternacht), ("R30 Umlaute NFD", fall_r30_nfd),
           ("R31 Sammel ohne seq", fall_r31_sammel_ohne_seq),
           ("R32 Bericht Papierkorb", fall_r32_tagesbericht_papierkorb),
           ("R33 Minutenwechsel", fall_r33_minutenwechsel), ("R34 CU-Helfer weg", fall_r34_cu_helfer_weg),
           ("R35 Masse gleitend", fall_r35_masse_gleitend), ("R36 erster Bericht", fall_r36_erster_bericht),
           ("R37 falsche Typen", fall_r37_falsche_typen), ("R38 Steuerzeichen", fall_r38_steuerzeichen),
           ("R39 Antigravity", fall_r39_antigravity_eigenbetrieb),
           ("R40 Antigravity Ordner", fall_r40_antigravity_ganzer_ordner),
           ("R41 50'000 Dateien", fall_r41_viele_dateien), ("R42 Prüfen gz/Zustand", fall_r42_pruefen_gz_zustand),
           ("R43 Mitteilung Neustart", fall_r43_mitteilung_neustart),
           ("R44 Bericht Sammel", fall_r44_bericht_sammel), ("R45 Uhr zurück", fall_r45_uhr_zurueck),
           ("R46 Ziel ohne Ordner", fall_r46_ziel_ohne_ordner),
           ("R47 Bericht ohne Agent", fall_r47_bericht_ohne_agenten),
           ("R48 zsh-Hook unter Agent", fall_r48_zsh_hook_unter_agent),
           ("R49 Konfig atomar", fall_r49_konfig_atomar), ("R50 zsh Fenster zu", fall_r50_zsh_fenster_zu),
           ("R51 Gemini-Caches", fall_r51_gemini_caches)]


def fall_r52_hermes(code):
    """R52 (2c-21): Hermes Agent. Der Gateway läuft über launchd -> osascript -> mitgeliefertes python3, nicht unter
    der App. Ein Kindprozess schreibt eine Datei, auch nachdem er sich abgelöst hat -> Agent hermes. Laufender
    Zustand unter ~/.hermes/ ist still, eigene config.yaml und hooks/ geben eine WARNUNG, die eigene Anmeldung
    (auth.json) nicht, claude-desktop auf auth.json schon. Fremdes osascript und python3 bleiben ohne Label."""
    u = Umgebung(code, "r52")
    u.daemon()
    app = "/Applications/Hermes Agent.app/Contents/"
    py = app + "Resources/agent-payload/tools/python-3.14.9+20261021-darwin-arm64/bin/python3.14"
    team = "763K57MW7Z"
    hb = u.home + "/.hermes/"

    def schreiben(proc, ziel, tmp=None):
        q = tmp or ziel
        u.ev(proc, "create", {"destination_type": 0, "destination": {"existing_file": datei(q)}})
        u.ev(proc, "close", {"modified": True, "target": datei(q)})
        if tmp:
            u.ev(proc, "rename", {"source": datei(tmp), "destination_type": 0,
                                  "destination": {"existing_file": datei(ziel)}})

    # Gateway: launchd -> osascript -> sh -> python3
    osa = P(7000, 1, "/usr/bin/osascript", "com.apple.osascript")
    u.ev(osa, "exec", {"target": osa, "args": [
        "/usr/bin/osascript", "-l", "JavaScript", "-e",
        "const status=$.system(\"exec '" + app + "Resources/agent-payload/bin/hermes' --run-module "
        "hermes_cli.stderr_timestamp -- '" + app + "Resources/agent-payload/bin/hermes' gateway run\")"]})
    sh = P(7001, 7000, "/bin/sh", "com.apple.sh", rp=7000)
    u.ev(osa, "fork", {"child": P(7001, 7000, "/usr/bin/osascript", "com.apple.osascript", rp=7000)})
    gw = P(7001, 7000, py, "python3", team, rp=7000)
    u.ev(sh, "exec", {"target": gw, "args": ["python3", "-P", "-c", "from hermes_cli.main import main", "gateway"]})
    # Werkzeug des Gateways: zsh schreibt, danach abgelöst (ppid 1)
    zsh = P(7002, 7001, "/bin/zsh", "com.apple.zsh", rp=7000)
    u.ev(gw, "fork", {"child": P(7002, 7001, py, "python3", team, rp=7000)})
    u.ev(zsh, "exec", {"target": zsh, "args": ["/bin/zsh", "-c", "echo x > notiz.md"]})
    schreiben(zsh, u.home + "/proj/notiz.md")
    schreiben(P(7002, 1, "/bin/zsh", "com.apple.zsh", rp=7002), u.home + "/proj/abgeloest.md")
    # Eigenbetrieb und sichtbare, aber unkritische Dateien
    schreiben(gw, hb + "state.db-wal")
    schreiben(gw, hb + "gateway_state.json", hb + ".gateway_state_ab12cd34.tmp")
    schreiben(gw, hb + "cron/ticker_heartbeat", hb + "cron/.hb_ab12cd34.tmp")
    schreiben(gw, hb + ".space-probe-i8gu46p3")  # 2c-22: jede Minute angelegt und gelöscht
    u.ev(gw, "unlink", {"target": datei(hb + ".space-probe-i8gu46p3")})
    schreiben(gw, hb + "skills/neu/SKILL.md")
    schreiben(gw, hb + "auth.json", hb + ".auth_ab12cd34.tmp")
    still = u.lesen("WARNUNGEN.log")
    # Einstellungen
    schreiben(gw, hb + "config.yaml", hb + ".config_ab12cd34.tmp")
    schreiben(gw, hb + "hooks/start.py")
    # App
    ha = P(7100, 1, app + "MacOS/Hermes Agent", "com.nousresearch.hermes-bundled", team)
    schreiben(ha, u.home + "/Downloads/bild.png")
    schreiben(ha, u.home + "/Library/Application Support/Hermes/window-state.json")
    # cua-driver: über /usr/bin/open gestartet, kein Kind von Hermes
    cua = P(7101, 1, app + "Resources/agent-payload/tools/cua-driver-0.82.1-darwin-arm64/CuaDriver.app/Contents/MacOS/"
            "cua-driver", "com.trycua.driver", team)
    u.ev(cua, "exec", {"target": cua, "args": ["cua-driver", "serve"]})
    schreiben(cua, u.home + "/proj/cua.txt")
    # Fremde Prozesse
    vm = VM(7200)
    u.exe[7200] = VM_EXE
    schreiben(vm, hb + "auth.json")
    for pid, exe, arg in ((7300, "/usr/bin/osascript", "display dialog 1"), (7301, "/usr/bin/python3", "x.py")):
        f = P(pid, 1, exe)
        u.ev(f, "exec", {"target": f, "args": [exe, arg]})
        schreiben(f, u.home + "/proj/fremd%d.txt" % pid)
    u.ende()
    a = u.lesen("agenten/hermes/2026-11-16.log")
    w = u.lesen("WARNUNGEN.log").splitlines()
    pruef = {
        "Dateien": all(x in a for x in ("notiz.md", "abgeloest.md", "bild.png", "cua.txt", "skills/neu/SKILL.md")),
        "Eigenbetrieb": not any(x in a for x in ("state.db", "gateway_state", "ticker_", "space-probe", "window-state")),
        "still": still == "",
        "config": sum(" | hermes | " in x and "config.yaml" in x for x in w) == 1,
        "hooks": any(" | hermes | " in x and "hooks/" in x for x in w),
        "auth": [x.split(" | ")[2] for x in w if "auth.json" in x] == ["claude-desktop"],
        "fremd": "fremd7" not in u.alle(),
        "neuer Agent": "möglicher neuer Agent" not in u.alle(),
    }
    u.weg()
    schlecht = [k for k, v in pruef.items() if not v]
    return not schlecht, "Gateway, App und Kindprozesse als hermes erkannt" if not schlecht else \
        "falsch: " + ", ".join(schlecht)


FAELLE += [("R52 Hermes", fall_r52_hermes)]


def main():
    global M, Z, PR, MI
    ap = argparse.ArgumentParser()
    ap.add_argument("--code", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "kiaudit"))
    a = ap.parse_args()
    code = os.path.abspath(a.code)
    if not os.path.exists(os.path.join(code, "kiaudit_daemon.py")):
        code = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, code)
    sys.dont_write_bytecode = True
    os.environ.setdefault("TZ", "Europe/Zurich")
    if hasattr(time, "tzset"):
        time.tzset()
    M = importlib.import_module("kiaudit_daemon")
    Z = importlib.import_module("kiaudit_zusatz")
    PR = importlib.import_module("kiaudit_pruefen")
    MI = importlib.import_module("kiaudit_mitteilung")
    Z.einrichten(M)
    print("Code: %s (Version %s)" % (code, M.VERSION))
    fehler = 0
    for name, fn in FAELLE:
        try:
            ok, text = fn(code)
        except Exception as e:
            ok, text = False, "Ausnahme: %r" % (e,)
        fehler += 0 if ok else 1
        print("%s %-16s %s" % ("OK    " if ok else "FEHLER", name, text))
    print("%d von %d Fällen bestanden." % (len(FAELLE) - fehler, len(FAELLE)))
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
