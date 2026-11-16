#!/usr/bin/env python3
"""Erzeugt künstliche eslogger-Ereignisse für Fälle, die in den echten Aufnahmen fehlen."""
import json, sys
H = "/Users/benutzer"
seq = [0]
out = []

def P(pid, ppid, exe, sid=None, tid=None, rp=None):
    return {"audit_token": {"pid": pid, "pidversion": 1}, "ppid": ppid,
            "responsible_audit_token": {"pid": rp if rp is not None else pid},
            "executable": {"path": exe}, "signing_id": sid, "team_id": tid}

def ev(t, proc, typ, body, skip=0):
    seq[0] += skip
    out.append({"time": t, "global_seq_num": seq[0], "process": proc, "event": {typ: body}})
    seq[0] += 1

def f(p): return {"path": p}
T = "2026-11-16T22:58:%02d.000000Z"   # 23:58 Lokalzeit (Zürich)

term = P(500, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "com.apple.Terminal")
zsh = P(600, 500, "/bin/zsh", "com.apple.zsh", rp=500)
ev(T % 1, term, "fork", {"child": zsh})
ev(T % 1, zsh, "exec", {"target": zsh, "args": ["-zsh"], "cwd": f(H)})
my = P(601, 600, "/opt/homebrew/bin/mysql", rp=500)
ev(T % 2, zsh, "fork", {"child": my})
ev(T % 2, my, "exec", {"target": my, "args": ["mysql", "-u", "root", "--password=geheim123"], "cwd": f(H)})
gh = P(602, 600, "/usr/bin/git", rp=500)
ev(T % 2, zsh, "fork", {"child": gh})
ev(T % 2, gh, "exec", {"target": gh, "args": ["git", "clone", "https://benutzer:ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345@github.com/x/y"]})
node = P(700, 600, "/opt/homebrew/bin/node", rp=500)
ev(T % 3, zsh, "fork", {"child": node})
ev(T % 3, node, "exec", {"target": node, "args": ["node", "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"], "cwd": f(H + "/proj")})
ev(T % 4, node, "close", {"modified": True, "target": f(H + "/.zshrc")})
for k in range(30):
    ev(T % 5, node, "create", {"destination_type": 0, "destination": {"existing_file": f(H + "/proj/node_modules/x/d%02d.js" % k)}})
rm = P(701, 700, "/bin/rm", rp=500)
ev(T % 6, node, "fork", {"child": rm})
ev(T % 6, rm, "exec", {"target": rm, "args": ["rm", "-rf", H + "/proj/alt"]})
for k in range(60):
    ev(T % 7, rm, "unlink", {"target": f(H + "/proj/alt/f%02d" % k)})
ev(T % 8, node, "btm_launch_item_add", {"instigator": node, "item": {"item_type": 3, "item_url": "file://" + H + "/Library/LaunchAgents/com.x.agent.plist"}, "executable_path": H + "/proj/run.sh"}, skip=5)
tcc = P(90, 1, "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd", "com.apple.tccd")
ev(T % 9, tcc, "tcc_modify", {"service": "kTCCServiceAccessibility", "identity": "com.example.Tool", "right": 2, "update_type": 1})
# Claude.app -> disclaimer -> lokaler MCP-Server (disclaimed, eigener responsible)
cl = P(54927, 1, "/Applications/Claude.app/Contents/MacOS/Claude", "com.anthropic.claudefordesktop", "Q6L2SF6YDW")
dis = P(800, 54927, "/Applications/Claude.app/Contents/Helpers/disclaimer", "disclaimer", "Q6L2SF6YDW", rp=54927)
ev(T % 10, cl, "fork", {"child": dis})
ev(T % 10, dis, "exec", {"target": dis, "args": ["disclaimer", "--", "/usr/local/bin/mcp-files"]})
mcp = P(801, 800, "/usr/local/bin/mcp-files", rp=801)
ev(T % 10, dis, "fork", {"child": mcp})
ev(T % 10, mcp, "exec", {"target": mcp, "args": ["/usr/local/bin/mcp-files", "--root", H + "/Documents"]})
ev(T % 11, mcp, "create", {"destination_type": 0, "destination": {"existing_file": f(H + "/Documents/notiz.md")}})
ev(T % 11, mcp, "close", {"modified": True, "target": f(H + "/Documents/notiz.md")})
fp = P(95, 1, "/System/Library/PrivateFrameworks/FileProvider.framework/Support/fileproviderd", "com.apple.fileproviderd")
ev(T % 12, fp, "unlink", {"target": f(H + "/Documents/notiz.md")})
evil = P(900, 1, "/tmp/x", rp=900)
ev(T % 13, evil, "close", {"modified": True, "target": f("/Library/Logs/KIAudit/WARNUNGEN.log")})
cop = P(910, 1, "/Applications/GitHub Copilot.app/Contents/MacOS/github", "com.github.githubapp", "VEKTX9H2N7")
ev(T % 14, cop, "exec", {"target": cop, "args": ["github"]})
gpt = P(920, 1, "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT", "com.openai.chat", "2DC432GLL2")
ev(T % 15, gpt, "exec", {"target": gpt, "args": ["ChatGPT"]})
# Mitternacht und zwei Tage später (gzip der ersten Datei)
ev("2026-11-16T23:01:00.000000Z", node, "close", {"modified": True, "target": f(H + "/proj/a.txt")})
ev("2026-11-18T09:00:00.000000Z", node, "close", {"modified": True, "target": f(H + "/proj/b.txt")})
with open(sys.argv[1], "w") as fo:
    for o in out:
        fo.write(json.dumps(o, separators=(",", ":")) + "\n")
print(len(out), "Ereignisse")
