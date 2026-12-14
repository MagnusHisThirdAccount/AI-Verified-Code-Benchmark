"""RunResult + RunConfig: Ergebnisaufzeichnung und Laufkonfiguration."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

@dataclass
class RunConfig:
    model: str
    temperature: float = 0.2
    max_tokens: int = 8192
    workspace_root: Path = Path("/tmp/bench_ws")
    gnatprove_level: int = 2
    jobs: int = 4
    prover_endpoint: str = "local"    # "local" | "ssh://user@host" (M2)
    campaign_id: str = ""              # M5: Campaign-Kontext des Runs

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CycleRecord:
    cycle: int
    open_vcs: int
    proved_vcs: int
    wall_s: float
    llm_wall_s: float = 0.0             # Dauer des LLM-Calls in diesem Zyklus
    gnatprove_wall_s: float = 0.0       # Dauer des GNATprove-Laufs in diesem Zyklus
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    tampered: bool = False             # Checksum-Verstoß in diesem Zyklus
    oracle: str | None = None          # Orakel-Status dieses Zyklus:
                                       #   None = kein Orakel/abhängig vom Gate
                                       #   "passed" | "mismatch" | "error"
    error: str | None = None
    llm_output: str | None = None      # vollständige Modellantwort (Raw)
    unproved_list: list[str] = field(default_factory=list)  # GNATprove-Bewertung


@dataclass
class RunResult:
    run_id: str
    task_id: str
    model: str
    success: bool = False
    reason: str = ""                    # z.B. "max_cycles", "gate_passed"
    cycles: list[CycleRecord] = field(default_factory=list)
    workspace: Path | None = None
    started_at: str = ""
    finished_at: str = ""
    task_hash: str = ""                 # M4: Fingerprint des Task-Stands (Vergleichbarkeit)
    campaign_id: str = ""               # M5: Campaign, in deren Rahmen der Run lief

    @property
    def total_tokens(self) -> int:
        return sum(c.tokens_in + c.tokens_out for c in self.cycles)

    @property
    def total_cost(self) -> float:
        return round(sum(c.cost_usd for c in self.cycles), 4)

    def finalize(self) -> None:
        self.finished_at = datetime.now(timezone.utc).isoformat()

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)
