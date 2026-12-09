#!/bin/bash
# Testlauf der 2b-Teile (zsh-Abgleich, Inventar, Tagesbericht, Aufbewahrung) ohne root, Linux oder Mac:
#   bash tests/test_2b.sh
# Gibt die erzeugten Protokolle aus; tests/alle_tests.sh vergleicht sie mit tests/erwartet/test_2b.txt.
set -u
cd "$(dirname "$0")" || exit 1
CODE=../kiaudit
export TZ=Europe/Zurich PYTHONDONTWRITEBYTECODE=1
T=/tmp/kiaudit-2b-test
HOME_F=$T/home/user
rm -rf "$T"; mkdir -p "$T/aus" "$HOME_F/.claude" "$HOME_F/Library/LaunchAgents" "$HOME_F/Library/Application Support/Claude"
echo '{"model":"x"}' > "$HOME_F/.claude/settings.json"
echo '{"mcpServers":{"dateien":{"command":"x","env":{"TOKEN":"geheim"}}},"numStartups":5}' > "$HOME_F/.claude.json"
echo '{"mcpServers":{}}' > "$HOME_F/Library/Application Support/Claude/claude_desktop_config.json"
# feste Änderungszeit, damit die Ausgabe vergleichbar bleibt
touch -t 202611161200 "$HOME_F/.claude/settings.json" "$HOME_F/.claude.json" \
  "$HOME_F/Library/Application Support/Claude/claude_desktop_config.json"
python3 test_synth_2b.py "$T" "$HOME_F"

# 2c-15 (Antigravity 1.1): Konfiguration ohne Ordner und Dateien ausserhalb des Test-Home, sonst liest das
# Inventar auf einem Mac das echte /Library/LaunchAgents und /Applications
python3 - "$CODE/agenten.conf" "$T/agenten.conf" <<'PY'
import json, sys
k = json.load(open(sys.argv[1], encoding="utf-8"))
k["inventar"]["launchd_ordner"] = [o for o in k["inventar"]["launchd_ordner"] if o.startswith("~/")]
for a in k["agenten"]:
    a["konfig"] = [e for e in a.get("konfig", []) if e["pfad"].startswith("~/")]
json.dump(k, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
D="python3 -B $CODE/kiaudit_daemon.py --konfig $T/agenten.conf --home $HOME_F --ausgabe $T/aus"
echo "== Lauf 1"; $D --eingabe "$T/es1.jsonl" --zsh "$T/zsh1.tsv" --inventar "$T/inv1.json"

# Änderungen zwischen den Läufen: MCP-Server dazu (nur Zähler geändert = keine Meldung), LaunchAgent neu
echo '{"mcpServers":{"dateien":{"command":"x"},"web":{"command":"y"}},"numStartups":6}' > "$HOME_F/.claude.json"
cat > "$HOME_F/Library/LaunchAgents/com.beispiel.agent.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.beispiel.agent</string>
<key>ProgramArguments</key><array><string>/Users/user/run.sh</string></array></dict></plist>
P
touch -t 202611161900 "$HOME_F/.claude.json" "$HOME_F/Library/LaunchAgents/com.beispiel.agent.plist"
echo "== Lauf 2 (Neustart)"; $D --eingabe "$T/es2.jsonl" --inventar "$T/inv2.json"

echo; echo "== Dateien"; (cd $T/aus && find . -type f | sort)
for f in terminal/2026-11-16.log system/2026-11-16.log hintergrund/verlauf.log; do
  echo; echo "== $f"; cat "$T/aus/$f"
done
echo; echo "== hintergrund/AKTUELL.md"; cat "$T/aus/hintergrund/AKTUELL.md"
echo; echo "== tagesbericht"; cat $T/aus/tagesbericht/*.md
# Hashes hängen an der pid des Testlaufs (Startzeile), darum für den Vergleich ausgeblendet
echo; echo "== Prüfung Hash-Kette"; python3 -B $CODE/kiaudit_pruefen.py --roh "$T/aus/roh" --zustand "$T/aus/zustand.json" \
  | sed 's/letzter Hash [0-9a-f]*…/letzter Hash …/' 
echo "== Passwort/Token im Klartext?"; grep -rl "geheim123\|abc123def\|TOKEN\":\"geheim" "$T/aus" || echo "nein"
echo "== zsh-Rohzeilen"; zcat -f $T/aus/roh/*.jsonl | grep '"e":"zsh"' | head -3 | sed 's/"h":"[0-9a-f]*"/"h":"…"/' 
