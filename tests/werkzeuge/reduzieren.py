#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Echte eslogger-Aufnahme kürzen und anonymisieren, damit sie als Testdatei veröffentlicht werden kann.

  python3 reduzieren.py <aufnahme.jsonl> <ziel.jsonl.gz> --benutzer <kurzname>

Was passiert:
  - Nur Ereignisse, die mit den Testfällen zu tun haben, bleiben (Claude.app, Claude-VM, Terminal/zsh,
    TextEdit, Docker, tccd, xattr). Alle anderen Programme fallen weg.
  - Ein Ereignis fällt ganz weg, wenn irgendein Pfad darin nicht auf der Liste erlaubter Orte steht
    (z.B. Dokumente, Mail, andere Apps im Home).
  - Von jedem Ereignis bleiben nur die Felder, die der Daemon liest (Prozess: pid, ppid, responsible pid,
    Programmpfad, signing_id, team_id; Dateien: path; exec: args, cwd). Umgebungsvariablen, cdhash,
    Signaturdetails usw. fallen weg.
  - «close» ohne Änderung (liest der Daemon ohnehin nicht) und Abfragen von tccd werden immer zu Platzhaltern.
  - Benutzername -> «user», UUIDs und /private/var/folders/<id>/ -> Platzhalter,
    Argumente der Electron-Helfer von Claude.app auf Programm und --type gekürzt.
  - Weggelassene Ereignisse werden durch neutrale Platzhalter mit derselben Zeit und derselben
    global_seq_num ersetzt (close ohne Änderung bzw. exit eines unbekannten Prozesses). So bleiben die
    Sequenznummern, echte Lücken und der Zeitablauf beim Nachspielen genau wie im Original.
Das Ergebnis muss nach dem Nachspielen dieselben lesbaren Protokolle liefern (nur IDs verschoben);
tests/alle_tests.sh prüft das gegen tests/erwartet/.
"""
import argparse
import gzip
import json
import re
import sys

BEHALTEN = re.compile(r"/Claude\.app/|Virtualization\.VirtualMachine|/Terminal\.app/|^/bin/zsh$|/TextEdit\.app/"
                      r"|com\.docker|/tccd$|^/usr/bin/xattr$")
TMP_RE = re.compile(r"/private/var/folders/[^/]+/[^/]+/")
UUID_RE = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
PROZESS_FELDER = ("ppid", "signing_id", "team_id")


def erlaubte_orte(home):
    h = re.escape(home)
    return re.compile(
        r"^(/$|/System/|/usr/(bin|sbin|lib|libexec)/|/bin/|/sbin/|/private/var/folders/|/dev/"
        r"|/Applications/Claude\.app/|/Applications/Docker\.app/|/usr/local/bin/"
        r"|/Library/Apple/|/private/var/db/|/private/etc/"
        r"|%(h)s/Downloads/~:Claude-Test(/|$)|%(h)s/Downloads/Hello-World-master|%(h)s/Downloads/\.Q6L2SF6YDW\."
        r"|%(h)s/Downloads/?$|%(h)s/Desktop/Ohne Titel\.rtf|%(h)s/Desktop/?$"
        r"|%(h)s/Library/Application Support/Claude(-3p)?/|%(h)s/Library/Caches/(com\.anthropic|Claude)"
        r"|%(h)s/Library/Logs/Claude/|%(h)s/Library/(HTTPStorages|Preferences|WebKit|Saved Application State)"
        r"/com\.anthropic\.|%(h)s/Library/Group Containers/Q6L2SF6YDW\."
        r"|%(h)s/Library/Containers/com\.apple\.TextEdit/|%(h)s/?$)" % {"h": h})


def prozess(p):
    if not isinstance(p, dict):
        return p
    at = p.get("audit_token") or {}
    rt = p.get("responsible_audit_token") or {}
    aus = {"audit_token": {"pid": at.get("pid"), "pidversion": at.get("pidversion")},
           "responsible_audit_token": {"pid": rt.get("pid")},
           "executable": {"path": (p.get("executable") or {}).get("path")}}
    for k in PROZESS_FELDER:
        if k in p:
            aus[k] = p[k]
    return aus


def datei(d):
    if isinstance(d, dict) and "path" in d:
        return {"path": d["path"]}
    return d


def koerper(typ, b):
    b = b or {}
    if typ == "exec":
        args = b.get("args") or []
        ziel = ((b.get("target") or {}).get("executable") or {}).get("path") or ""
        if "/Claude.app/Contents/Frameworks/" in ziel:
            # Electron-Helfer: nur Programm und --type behalten (Rest sind Sitzungs-IDs, Salts, Feature-Listen)
            args = args[:1] + [x for x in args if isinstance(x, str) and x.startswith("--type=")]
        return {"target": prozess(b.get("target")), "args": args, "cwd": datei(b.get("cwd"))}
    if typ == "fork":
        return {"child": prozess(b.get("child"))}
    if typ == "exit":
        return {"stat": b.get("stat")}
    if typ in ("create", "rename"):
        aus = {"destination_type": b.get("destination_type")}
        if "source" in b:
            aus["source"] = datei(b["source"])
        z = b.get("destination") or {}
        if "existing_file" in z:
            aus["destination"] = {"existing_file": datei(z["existing_file"])}
        else:
            np_ = z.get("new_path") or {}
            aus["destination"] = {"new_path": {"dir": datei(np_.get("dir")), "filename": np_.get("filename")}}
        return aus
    if typ == "close":
        return {"modified": b.get("modified"), "target": datei(b.get("target"))}
    if typ in ("unlink", "truncate"):
        return {"target": datei(b.get("target"))}
    if typ in ("btm_launch_item_add", "btm_launch_item_remove"):
        item = b.get("item") or {}
        return {"instigator": prozess(b.get("instigator")), "executable_path": b.get("executable_path"),
                "item": {"item_type": item.get("item_type"), "item_url": item.get("item_url")}}
    if typ == "tcc_modify":
        return {k: b.get(k) for k in ("service", "identity", "right", "update_type")} \
            | ({"instigator": prozess(b["instigator"])} if b.get("instigator") else {})
    out = {}
    for k, v in b.items():
        if isinstance(v, dict) and "path" in v:
            out[k] = datei(v)
        elif isinstance(v, (str, int, float, bool)) or v is None:
            out[k] = v
    return out


PLATZHALTER_PROZESS = {"audit_token": {"pid": 99999, "pidversion": 1}, "ppid": 1,
                       "responsible_audit_token": {"pid": 99999}, "executable": {"path": "/usr/bin/true"},
                       "signing_id": "com.apple.true", "team_id": None}


def platzhalter(d, typ):
    """Neutrales Ereignis: hält Zeit und Sequenznummer, sagt nichts über das Original."""
    if typ == "close" and not ((d.get("event") or {}).get("close") or {}).get("modified"):
        ev = {"close": {"modified": False, "target": {"path": "/dev/null"}}}
    else:
        ev = {"exit": {"stat": 0}}
    return {"time": d.get("time"), "global_seq_num": d.get("global_seq_num"),
            "process": PLATZHALTER_PROZESS, "event": ev}


def pfade(o, aus):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "path" and isinstance(v, str):
                aus.append(v)
            else:
                pfade(v, aus)
    elif isinstance(o, list):
        for v in o:
            pfade(v, aus)
    return aus


def programme(o, aus):
    if isinstance(o, dict):
        if "executable" in o:
            aus.append((o.get("executable") or {}).get("path") or "")
        for v in o.values():
            programme(v, aus)
    elif isinstance(o, list):
        for v in o:
            programme(v, aus)
    return aus


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("quelle")
    ap.add_argument("ziel")
    ap.add_argument("--benutzer", required=True)
    a = ap.parse_args()
    home = "/Users/" + a.benutzer
    orte = erlaubte_orte(home)
    behalten_pids = set()
    zeilen = []
    with open(a.quelle, "rb") as f:
        for z in f:
            try:
                zeilen.append(json.loads(z))
            except ValueError:
                continue
    # 1. Ereignisse auswählen, den Rest durch Platzhalter ersetzen
    gewaehlt = []
    for d in zeilen:
        ev = d.get("event") or {}
        if not ev:
            continue
        typ = next(iter(ev))
        neu = {"time": d.get("time"), "global_seq_num": d.get("global_seq_num"),
               "process": prozess(d.get("process") or {}), "event": {typ: koerper(typ, ev[typ])}}
        pid = neu["process"]["audit_token"]["pid"]
        rpid = neu["process"]["responsible_audit_token"]["pid"]
        progs = programme(neu, [])
        relevant = any(BEHALTEN.search(p) for p in progs) or pid in behalten_pids or rpid in behalten_pids
        ok_pfade = all(orte.search(p) for p in pfade(neu["event"], []) if p)
        # close ohne Änderung liest der Daemon nicht (Vorfilter): immer Platzhalter, verrät nichts
        unveraendert = typ == "close" and not neu["event"]["close"].get("modified")
        if typ != "tcc_modify" and progs and progs[0].endswith("/tccd"):
            relevant = False  # von tccd nur Rechteänderungen, nicht seine Abfragen zu anderen Apps
        if relevant and ok_pfade and not unveraendert:
            gewaehlt.append(neu)
            behalten_pids.add(pid)
            if typ == "fork":
                behalten_pids.add(neu["event"]["fork"]["child"]["audit_token"]["pid"])
        else:
            gewaehlt.append(platzhalter(d, typ))
    # 2. anonymisieren
    uuids = {}

    def uuid_ersatz(m):
        u = m.group(0).upper()
        if u not in uuids:
            uuids[u] = "00000000-0000-4000-8000-%012d" % (len(uuids) + 1)
        return uuids[u]
    with gzip.open(a.ziel, "wt", encoding="utf-8", compresslevel=9) as fo:
        for d in gewaehlt:
            t = json.dumps(d, ensure_ascii=False, separators=(",", ":"))
            t = t.replace(home, "/Users/user").replace(a.benutzer, "user")
            t = UUID_RE.sub(uuid_ersatz, t)
            t = TMP_RE.sub("/private/var/folders/xx/platzhalter/", t)
            fo.write(t + "\n")
    echt = sum(1 for d in gewaehlt if d["process"] is not PLATZHALTER_PROZESS)
    print("%s: %d von %d Ereignissen behalten, Rest als Platzhalter" % (a.quelle, echt, len(zeilen)),
          file=sys.stderr)


if __name__ == "__main__":
    main()
