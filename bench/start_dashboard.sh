#!/bin/bash
# Dashboard-Start (M9-Härtung, 14.12.2026)
# Läuft die Queue nicht ab bzw. sterben Runs sofort ohne Fehlermeldung,
# war der Server fast sicher OHNE OPENROUTER_API_KEY gestartet —
# bekanntes Versagensmuster (DOKU.md, Root Cause 1, 30.11.).
#
# Ablauf:
#   1. Env laden: PATH um GNATprove erweitern (env.sh),
#      OPENROUTER_API_KEY aus secrets.sh (falls dort gepflegt).
#   2. Plausibilitäts-Check: Key vorhanden? GNATprove auffindbar?
#      -> Serverstart wird mit klarer Meldung abgelehnt, wenn nicht.
#   3. Alte Instanz sauber beenden, neue starten (Log: dashboard.log).
#
# Alternative (ohne secrets.sh): Key einmalig hier eintragen:
#   export OPENROUTER_API_KEY="sk-or-..."
# auskommentieren und Key einsetzen — secrets.sh ist git-ignored.
set -euo pipefail
cd "$(dirname "$0")"

# 1) Umgebung  —  set -a: alle danach gesetzten Variablen werden exportiert
#    (secrets.sh ist Dual-Purpose: Shell-source UND Python-exec, daher darf
#    sie selbst kein 'export' enthalten; siehe Root-Cause 15.12.)
set -a
[ -f env.sh ] && source env.sh
set +a
# 2) Prüfung
if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  echo "FEHLER: OPENROUTER_API_KEY ist nicht gesetzt." >&2
  echo "  Entweder in bench/secrets.sh eintragen:" >&2
  echo "    export OPENROUTER_API_KEY=\"sk-or-...\"" >&2
  echo "  oder in diesem Script die auskommentierte export-Zeile füllen." >&2
  exit 1
fi
GP_BIN="$HOME/tools/gnatprove-install/gnatprove_16.1.0_82528bef/bin"
if [ ! -d "$GP_BIN" ]; then
  echo "WARNUNG: GNATprove nicht unter $GP_BIN gefunden." >&2
  echo "  Runs werden beim Verify-Schritt fehlschlagen." >&2
fi

# 3) Alte Instanz weg, neue hoch
pkill -f "uvicorn bench.dashboard" 2>/dev/null || true
sleep 1
exec .venv/bin/uvicorn bench.dashboard:app --host 127.0.0.1 --port 8420 \
  </dev/null >> dashboard.log 2>&1
