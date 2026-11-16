# KIAudit zsh-Hook (Phase 2b)
#
# Ort:  /Library/Application Support/KIAudit/kiaudit.zsh (root:wheel 0644, nicht von Agenten änderbar)
# Eingebunden aus ~/.zshrc (macht installieren.sh):
#   [[ -r "/Library/Application Support/KIAudit/kiaudit.zsh" ]] && source "/Library/Application Support/KIAudit/kiaudit.zsh"
#
# Schreibt pro eingegebenem Befehl zwei Zeilen in ~/Library/Logs/KIAudit-zsh/befehle.tsv:
#   B (vor dem Befehl): Nummer, Art des ersten Worts, Ordner, Befehl wie eingegeben
#   E (nach dem Befehl): Nummer, Exit-Code
# Der Daemon holt die Datei alle 2 s ab, gleicht sie mit den Programmstarts aus
# Endpoint Security ab, schreibt das Ergebnis ins Protokoll und löscht die Datei.
#
# Bewusst ohne externe Programme (kein date, mkdir, whence-Subshell): sonst
# erzeugte jeder Befehl zusätzliche Programmstarts im Protokoll.
# Grenze: Ein Prozess mit deinen Rechten kann in die Datei schreiben oder den
# Hook in seiner Shell abschalten. Massgebend bleibt Endpoint Security; der Hook
# liefert den Wortlaut und markiert Abweichungen.

[[ -o interactive ]] || return 0
(( ${+_kiaudit_v} )) && return 0
typeset -gr _kiaudit_v=2b-1
zmodload zsh/datetime 2>/dev/null || return 0
zmodload zsh/parameter 2>/dev/null
zmodload -F zsh/files b:zf_mkdir 2>/dev/null

typeset -g _kiaudit_datei=$HOME/Library/Logs/KIAudit-zsh/befehle.tsv
typeset -gi _kiaudit_nr=0
typeset -g _kiaudit_offen=

_kiaudit_esc() {
  local s=${1//\\/\\\\}
  s=${s//$'\t'/\\t}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  REPLY=$s
}

_kiaudit_schreibe() {
  [[ -d ${_kiaudit_datei:h} ]] || zf_mkdir -p -m 700 ${_kiaudit_datei:h} 2>/dev/null
  print -r -- "K1"$'\t'"$EPOCHREALTIME"$'\t'"$$"$'\t'"$PPID"$'\t'"${TTY:-?}"$'\t'"$1" >>| $_kiaudit_datei 2>/dev/null
}

# Art des ersten Worts: extern, alias:extern, alias, builtin, funktion, reserviert, unbekannt
_kiaudit_typ() {
  local -a ws
  ws=(${(z)1})
  local w=
  for w in $ws; do
    [[ $w =~ '^[A-Za-z_][A-Za-z0-9_]*=' ]] && continue   # VAR=wert vor dem Befehl
    [[ $w == (noglob|nocorrect) ]] && continue
    break
  done
  if [[ -z $w ]]; then
    REPLY=unbekannt
  elif (( ${+aliases[$w]} )); then
    local a=${${(z)aliases[$w]}[1]}
    if [[ $a == */* && -x $a ]] || (( ${+commands[$a]} )); then REPLY=alias:extern; else REPLY=alias; fi
  elif (( ${reswords[(Ie)$w]} )); then
    REPLY=reserviert
  elif (( ${+functions[$w]} )); then
    REPLY=funktion
  elif (( ${+builtins[$w]} )); then
    REPLY=builtin
  elif [[ $w == */* && -x $w ]] || (( ${+commands[$w]} )); then
    REPLY=extern
  else
    REPLY=unbekannt
  fi
}

_kiaudit_preexec() {
  (( _kiaudit_nr++ ))
  _kiaudit_typ "$1"
  local typ=$REPLY
  _kiaudit_esc "$PWD"
  local ort=$REPLY
  _kiaudit_esc "$1"
  _kiaudit_schreibe "B"$'\t'"$_kiaudit_nr"$'\t'"$typ"$'\t'"$ort"$'\t'"$REPLY"
  _kiaudit_offen=1
}

_kiaudit_precmd() {
  local rc=$?
  if [[ -n $_kiaudit_offen ]]; then
    _kiaudit_offen=
    _kiaudit_schreibe "E"$'\t'"$_kiaudit_nr"$'\t'"$rc"
  fi
  return $rc
}

# an erster Stelle, damit $? noch der Exit-Code des Befehls ist
typeset -ga precmd_functions preexec_functions
precmd_functions=(_kiaudit_precmd ${precmd_functions:#_kiaudit_precmd})
preexec_functions=(_kiaudit_preexec ${preexec_functions:#_kiaudit_preexec})

_kiaudit_schreibe "S"$'\t'"$_kiaudit_v"
