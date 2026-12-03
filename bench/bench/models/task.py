"""TaskSpec: eine Benchmark-Aufgabe, modelliert nach PLAN.md.

Seit M2 gilt: Aufgaben leben als deklarative Task-Verzeichnisse unter
bench/tasks/<task_id>/ (Manifest task.json + files/ + solution/) und werden
per bench.tasks.registry geladen. Neue Felder unten sind optional und
abwaertskompatibel; examples/*-Writer bleiben als Spezialfall gueltig.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class TaskSpec:
    task_id: str                      # z.B. "toy_increment"
    subject: str                      # z.B. "toy_spark"
    repo_url: str                     # lokaler Pfad oder URL (leer = Templates im Task)
    mode: str = "A"                   # "A" = Spec sichtbar/geschützt, "B" = Prosaspec
    spec_prompt: str | None = None    # Modus B: natürlichsprachige Zielvorgabe
    template_dir: Path | None = None  # Workspace-Vorlage (bei kleinen Tasks: Dateien hier)
    protected_files: list[str] = field(default_factory=list)  # Checksummen-überwacht
    gates: list[str] = field(default_factory=lambda: ["prove"])
    max_cycles: int = 10
    model_hint: str | None = None     # Hinweis, welche Datei(en) zu editieren sind
    writer: object | None = None      # callable(ws) -> Template-Dateien anlegen
    gpr: str = "toy.gpr"              # Projektdatei fuer GNATprove
    # --- M2: deklaratives Task-Verzeichnis ---
    task_hash: str | None = None      # Fingerprint ueber Manifest+files/+solution/
    solution_dir: Path | None = None  # Referenzloesung (nie Teil des Agent-Workspace!)
    description: str | None = None    # Kurzbeschreibung fuer Dashboard/Reports
    upstream_commit: str | None = None  # Herkunfts-Commit (Tobias' Repo)
    prove_level: int | None = None      # GNATprove-Level (None = Harness-Default 2)

    def validate(self) -> None:
        assert self.task_id and self.subject, "task_id/subject fehlen"
        assert self.mode in ("A", "B"), f"mode muss A/B sein, nicht {self.mode!r}"
        if self.mode == "B":
            assert self.spec_prompt, "Modus B braucht spec_prompt"
