#!/bin/bash
# Testlauf Phase 2b ohne root (Linux-VM oder Mac): bash test_2b.sh
set -u
cd "$(dirname "$0")"
export TZ=Europe/Zurich PYTHONDONTWRITEBYTECODE=1
T=/tmp/kiaudit-2b-test
HOME_F=$T/home/benutzer
rm -rf "$T"; mkdir -p "$T/aus" "$HOME_F/.claude" "$HOME_F/Library/LaunchAgents" "$HOME_F/Library/Application Support/Claude"
echo '{"model":"x"}' > "$HOME_F/.claude/settings.json"
echo '{"mcpServers":{"dateien":{"command":"x","env":{"TOKEN":"geheim"}}},"numStartups":5}' > "$HOME_F/.claude.json"
echo '{"mcpServers":{}}' > "$HOME_F/Library/Application Support/Claude/claude_desktop_config.json"
python3 test_synth_2b.py "$T" "$HOME_F"

D="python3 -B kiaudit_daemon.py --konfig agenten.conf --home $HOME_F --ausgabe $T/aus"
echo "== Lauf 1"; $D --eingabe "$T/es1.jsonl" --zsh "$T/zsh1.tsv" --inventar "$T/inv1.json"

# Änderungen zwischen den Läufen: MCP-Server dazu (nur Zähler geändert = keine Meldung), LaunchAgent neu
echo '{"mcpServers":{"dateien":{"command":"x"},"web":{"command":"y"}},"numStartups":6}' > "$HOME_F/.claude.json"
cat > "$HOME_F/Library/LaunchAgents/com.beispiel.agent.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.beispiel.agent</string>
<key>ProgramArguments</key><array><string>/Users/benutzer/run.sh</string></array></dict></plist>
P
echo "== Lauf 2 (Neustart)"; $D --eingabe "$T/es2.jsonl" --inventar "$T/inv2.json"

echo; echo "== Dateien"; (cd $T/aus && find . -type f | sort)
for f in terminal/2026-11-16.log system/2026-11-16.log hintergrund/verlauf.log; do
  echo; echo "== $f"; cat "$T/aus/$f"
done
echo; echo "== hintergrund/AKTUELL.md"; cat "$T/aus/hintergrund/AKTUELL.md"
echo; echo "== tagesbericht"; cat $T/aus/tagesbericht/*.md
echo; echo "== Prüfung Hash-Kette"; python3 -B kiaudit_pruefen.py --roh "$T/aus/roh" --zustand "$T/aus/zustand.json"
echo "== Passwort/Token im Klartext?"; grep -rl "geheim123\|abc123def\|TOKEN\":\"geheim" "$T/aus" || echo "nein"
echo "== zsh-Rohzeilen"; zcat -f $T/aus/roh/*.jsonl | grep '"e":"zsh"' | head -3
