"""bench-Paket: globale Pfade fuer State und Results."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
STATE_FILE = ROOT / "state.json"

# Kooperatives Stopp-Signal: Dashboard setzt STOP_REQUESTED[run_id]=True,
# der Agent-Loop prueft es zwischen den Phasen und beendet den Run sauber.
STOP_REQUESTED: dict[str, bool] = {}

