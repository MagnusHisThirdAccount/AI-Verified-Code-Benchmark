"""Skill-Injektion (M15): ada-spark SKILL.md als optionaler System-Prompt-Anteil.

Hintergrund (Magnus, 15.12.): Tobias' agentic-skills Repo enthaelt eine
ada-spark-SKILL.md mit verdichteter GNATprove-Erfahrung (Workflow, Diagnose-
Playbook, Hard-Won Findings). Der Benchmark soll messen, OB sie was bringt:
Arm A = ohne Skill, Arm B = mit Skill (in JEDEN Zyklus, da build_messages()
den Kontext pro Zyklus neu baut — der Skill muss also mitgehen, genau wie
Workspace und Feedback).

Die kombinierte Datei (SKILL.md + 3 Reference-Dokumente) liegt unter
bench/docs/ada-spark-skill-merged.md und wird einmal geladen und gecacht.

Erfasst wird alles: run_id enthaelt skill_T/F, DB (runs-Tabelle) und
results/*.json tragen skill + temperature, damit Sweeps spaeter sauber
auswertbar sind.
"""
from __future__ import annotations

from pathlib import Path
from functools import lru_cache

from bench import ROOT

SKILL_FILE = ROOT / "docs" / "ada-spark-skill-merged.md"


@lru_cache(maxsize=4)
def load_skill(path: str | None = None) -> str | None:
    """Skill-Text laden (gecacht). None = Datei fehlt/leer -> Arm 'ohne'."""
    p = Path(path) if path else SKILL_FILE
    try:
        text = p.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None
