#!/usr/bin/env python3
"""
Künstliche Testdaten für Phase 2b. Aufruf: python3 test_synth_2b.py <ordner> <fake-home>
Erzeugt in <ordner>: es1.jsonl, zsh1.tsv, inv1.json (Lauf 1), es2.jsonl, inv2.json (Lauf 2 nach Neustart)
"""
import json
import os
import sys

O, H = sys.argv[1], sys.argv[2].rstrip("/")
seq = [1000]


def P(pid, ppid, exe, sid=None, tid=None, rp=None):
    return {"audit_token": {"pid": pid, "pidversion": 1}, "ppid": ppid,
            "responsible_audit_token": {"pid": rp if rp is not None else pid},
            "executable": {"path": exe}, "signing_id": sid, "team_id": tid}


def f(p):
    return {"path": p}


class Aufnahme(object):
    def __init__(self):
        self.out = []

    def ev(self, t, proc, typ, body):
        self.out.append({"time": t, "process": proc, "event": {typ: body}})

    def start(self, t, eltern, kind, args, cwd=None):
        self.ev(t, eltern, "fork", {"child": kind})
        b = {"target": kind, "args": args}
        if cwd:
            b["cwd"] = f(cwd)
        self.ev(t, kind, "exec", b)

    def schreiben(self, name):
        self.out.sort(key=lambda o: o["time"])  # stabil: Reihenfolge innerhalb gleicher Zeit bleibt
        for o in self.out:
            o["global_seq_num"] = seq[0]
            seq[0] += 1
        with open(os.path.join(O, name), "w") as fo:
            for o in self.out:
                fo.write(json.dumps(o, separators=(",", ":")) + "\n")
        return len(self.out)


CL = P(54927, 1, "/Applications/Claude.app/Contents/MacOS/Claude", "com.anthropic.claudefordesktop", "Q6L2SF6YDW")
VM = P(54990, 1, "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/"
       "com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine",
       "com.apple.Virtualization.VirtualMachine", None, rp=54927)


def zt(tag, hms, frac=0):
    return "%sT%s.%06dZ" % (tag, hms, frac)


# ---------------- Lauf 1 ----------------
a = Aufnahme()
# Aufbewahrung: Agentenaktivität an drei weit auseinanderliegenden Tagen
for tag in ("2025-10-01", "2026-07-01", "2026-11-16"):
    a.ev(zt(tag, "06:00:00"), CL, "close", {"modified": False, "target": f(H + "/x")})
    a.ev(zt(tag, "06:00:01"), VM, "create", {"destination_type": 0, "destination": {"existing_file": f(H + "/Claude-Test/%s.txt" % tag)}})
    a.ev(zt(tag, "06:00:01", 5000), VM, "close", {"modified": True, "target": f(H + "/Claude-Test/%s.txt" % tag)})

T = "2026-11-16"
term = P(500, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "com.apple.Terminal")
zsh = P(600, 500, "/bin/zsh", "com.apple.zsh", rp=500)
a.start(zt(T, "16:00:00"), term, zsh, ["-zsh"], H)

zl = []  # Hook-Zeilen


def hook(utc_hms, art, *felder, sh=600, frac=0):
    import calendar
    import time
    e = calendar.timegm(time.strptime(T + " " + utc_hms, "%Y-%m-%d %H:%M:%S")) + frac / 1e6
    zl.append("\t".join(["K1", "%.6f" % e, str(sh), "500", "/dev/ttys003", art] + list(felder)))


def esc(s):
    return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")


hook("16:00:01", "S", "2b-1")
# 1 ls -la (extern, ES vorhanden)
hook("16:00:10", "B", "1", "extern", esc(H), "ls -la")
a.start(zt(T, "16:00:10", 200000), zsh, P(601, 600, "/bin/ls", "com.apple.ls", rp=500), ["ls", "-la"], H)
hook("16:00:10", "E", "1", "0", frac=300000)
# 2 cd (builtin, kein ES)
hook("16:00:20", "B", "2", "builtin", esc(H), "cd ~/proj")
hook("16:00:20", "E", "2", "0", frac=10000)
# 3 mysql mit Passwort
hook("16:00:30", "B", "3", "extern", esc(H + "/proj"), "mysql -u root --password=geheim123")
a.start(zt(T, "16:00:30", 100000), zsh, P(602, 600, "/opt/homebrew/bin/mysql", rp=500),
        ["mysql", "-u", "root", "--password=geheim123"], H + "/proj")
hook("16:00:35", "E", "3", "1")
# 4 extern, aber kein ES-Programmstart -> HINWEIS
hook("16:00:40", "B", "4", "extern", esc(H + "/proj"), "/usr/local/bin/tool --x")
hook("16:00:40", "E", "4", "0", frac=200000)
# 5 make mit 30 Compileraufrufen (Enkel der Shell)
hook("16:00:50", "B", "5", "extern", esc(H + "/proj"), "make")
mk = P(603, 600, "/usr/bin/make", rp=500)
a.start(zt(T, "16:00:50", 100000), zsh, mk, ["make"], H + "/proj")
for k in range(30):
    a.start(zt(T, "16:00:%02d" % (51 + k // 8)), mk, P(610 + k, 603, "/usr/bin/cc", rp=500), ["cc", "-c", "f%d.c" % k])
hook("16:00:56", "E", "5", "0")
# 6 mehrzeilig mit Tab, builtin
hook("16:01:00", "B", "6", "builtin", esc(H + "/proj"), esc("printf 'a\tb'\necho x"))
hook("16:01:00", "E", "6", "0", frac=50000)
# 7 sleep 100: Auswertung nach Wartezeit, noch laufend
hook("16:01:10", "B", "7", "extern", esc(H + "/proj"), "sleep 100")
a.start(zt(T, "16:01:10", 100000), zsh, P(604, 600, "/bin/sleep", rp=500), ["sleep", "100"])
hook("16:02:50", "E", "7", "0")
# Computer Use: app-cu-helper läuft 16:03:00–16:03:30
cu = P(900, 54927, "/Applications/Claude.app/Contents/Helpers/app-cu-helper", "app-cu-helper", "Q6L2SF6YDW", rp=54927)
a.start(zt(T, "16:03:00"), CL, cu, ["app-cu-helper"])
hook("16:03:10", "B", "8", "extern", esc(H), "open -a Notes")
a.start(zt(T, "16:03:10", 100000), zsh, P(605, 600, "/usr/bin/open", "com.apple.open", rp=500), ["open", "-a", "Notes"])
hook("16:03:10", "E", "8", "0", frac=500000)
a.ev(zt(T, "16:03:30"), cu, "exit", {"stat": 0})
# zweite Login-Shell ohne Hook (bleibt offen)
zsh2 = P(650, 500, "/bin/zsh", "com.apple.zsh", rp=500)
a.start(zt(T, "16:06:00"), term, zsh2, ["-zsh"], H)
# Shell 600: Programme ohne eingegebenen Befehl (Hook abgeschaltet?)
for k in range(6):
    a.start(zt(T, "16:07:%02d" % k), zsh, P(660 + k, 600, "/usr/bin/git", rp=500), ["git", "status", "--porcelain"])
# Claude -> disclaimer -> MCP-Server (16:30), disclaimer endet 17:10 -> MCP-Server abgekoppelt
dis = P(800, 54927, "/Applications/Claude.app/Contents/Helpers/disclaimer", "disclaimer", "Q6L2SF6YDW", rp=54927)
a.start(zt(T, "16:30:00"), CL, dis, ["disclaimer", "--", H + "/mcp/server.py"])
mcp = P(801, 800, "/usr/bin/python3", "com.apple.python3", rp=801)
a.start(zt(T, "16:30:00", 100), dis, mcp, ["python3", H + "/mcp/server.py", "--port", "8765"])
a.ev(zt(T, "17:10:00"), dis, "exit", {"stat": 0})
# Takt-Ereignisse und Agentenaktivität vor und nach 20:00 Lokalzeit
TAKT = P(4242, 1, "/usr/bin/true")  # exit-Ereignisse treiben im Nachspielen die Uhr (close ohne Änderung nicht)
for hms in ("16:20:00", "16:40:00", "17:00:00", "17:05:00", "17:15:00", "17:20:00", "18:00:00", "18:30:00"):
    a.ev(zt(T, hms), TAKT, "exit", {"stat": 0})
a.ev(zt(T, "18:30:01"), VM, "create", {"destination_type": 0, "destination": {"existing_file": f(H + "/Claude-Test/abend.txt")}})
a.ev(zt(T, "18:30:02"), VM, "unlink", {"target": f(H + "/Claude-Test/abend.txt")})
a.ev(zt(T, "19:01:00"), TAKT, "exit", {"stat": 0})
a.ev(zt(T, "19:02:00"), TAKT, "exit", {"stat": 0})
print("es1:", a.schreiben("es1.jsonl"))
with open(os.path.join(O, "zsh1.tsv"), "w") as fo:
    fo.write("\n".join(zl) + "\n")
print("zsh1:", len(zl))

PS1 = """    1     0     0 10-00:00:00 /sbin/launchd
  300     1     0 10-00:00:00 /usr/libexec/logd
  500     1   501    02:00:00 /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal
  600   500   501    01:59:00 -zsh
  650   500   501    01:55:00 -zsh
54927     1   501  1-02:00:00 /Applications/Claude.app/Contents/MacOS/Claude
55000 54927   501  1-02:00:00 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=gpu
  800 54927   501    00:30:00 /Applications/Claude.app/Contents/Helpers/disclaimer -- %(H)s/mcp/server.py
  801   800   501    00:30:00 /usr/bin/python3 %(H)s/mcp/server.py --port 8765
 1100     1   501  2-00:00:00 /Applications/Ollama.app/Contents/Resources/ollama serve
 1200     1   501    05:00:00 /usr/bin/python3 %(H)s/bot.py --token=abc123def
  700     1   501  3-00:00:00 /System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter
""" % {"H": H}
PS2 = PS1.replace("  800 54927", "#").replace("  801   800", "  801     1").replace(
    " 1200     1   501    05:00:00 /usr/bin/python3 %s/bot.py --token=abc123def\n" % H, "")
TCP1 = "p1100\ncollama\nf5\nPTCP\nn127.0.0.1:11434\np700\ncControlCe\nf9\nPTCP\nn*:7000\n"
TCP2 = TCP1 + "p801\ncpython3\nf7\nPTCP\nn*:8765\n"
UDP = "p300\ncmDNSRespo\nf5\nPUDP\nn*:5353\np1100\ncollama\nf8\nPUDP\nn127.0.0.1:5000->127.0.0.1:6000\n"
LC_U = "PID\tStatus\tLabel\n1100\t0\tcom.ollama.ollama\n-\t0\tcom.apple.x\n"
EXE = {"1": "/sbin/launchd", "300": "/usr/libexec/logd",
       "500": "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
       "600": "/bin/zsh", "650": "/bin/zsh", "54927": "/Applications/Claude.app/Contents/MacOS/Claude",
       "55000": "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
       "800": "/Applications/Claude.app/Contents/Helpers/disclaimer", "801": "/usr/bin/python3",
       "1100": "/Applications/Ollama.app/Contents/Resources/ollama", "1200": "/usr/bin/python3",
       "700": "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter"}
inv1 = [{"t": zt(T, "17:00:00"), "ps": PS1, "tcp": TCP1, "udp": UDP, "lc_system": "", "lc_benutzer": LC_U, "exe": EXE},
        {"t": zt(T, "17:15:00"), "ps": PS2, "tcp": TCP2, "udp": UDP, "lc_system": "", "lc_benutzer": LC_U, "exe": EXE}]
json.dump(inv1, open(os.path.join(O, "inv1.json"), "w"))

# ---------------- Lauf 2 (nach Neustart, Konfiguration geändert) ----------------
b = Aufnahme()
for hms in ("19:20:00", "19:25:00", "19:30:00", "19:31:00", "19:33:00"):
    b.ev(zt(T, hms), TAKT, "exit", {"stat": 0})
print("es2:", b.schreiben("es2.jsonl"))
inv2 = [{"t": zt(T, "19:30:00"), "ps": PS2, "tcp": TCP2, "udp": UDP, "lc_system": "", "lc_benutzer": LC_U, "exe": EXE}]
json.dump(inv2, open(os.path.join(O, "inv2.json"), "w"))
