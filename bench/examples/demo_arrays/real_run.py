#!/usr/bin/env python
"""Echter Modelllauf: Demo-Arrays-Task gegen ein OpenRouter-Modell.

Verwendung:
    OPENROUTER_API_KEY=... .venv/bin/python examples/demo_arrays/real_run.py [modell-id]
Standard-Modell: openai/gpt-4o-mini (billig, kalibriert den Loop).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from examples.demo_arrays.task_files import write_workspace
from bench.agent.loop import run_loop
from bench.agent.openrouter_client import OpenRouterClient
from bench.models.task import TaskSpec
from bench.models.result import RunConfig

DEFAULT_MODEL = "openai/gpt-4o-mini"


def main():
    model = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_MODEL
    task = TaskSpec(
        task_id="demo_arrays_real",
        subject="demo_arrays",
        repo_url="",
        mode="A",
        protected_files=["array_utils.ads"],
        max_cycles=8,
        writer=write_workspace,
        gpr="demo.gpr",
    )
    task.validate()
    cfg = RunConfig(
        model=model,
        workspace_root=Path("/tmp/bench_ws"),
        temperature=0.2,
        max_tokens=8192,
    )
    client = OpenRouterClient()
    print(f"Starte echten Modelllauf: task=demo_arrays_real model={model}")
    run = run_loop(task, cfg, client)
    hist = [(c.cycle, c.open_vcs, c.proved_vcs, c.tokens_in, c.tokens_out,
             round(c.cost_usd, 5)) for c in run.cycles]
    print("\n--- Ergebnis ---")
    print("Erfolg:", run.success, "| reason:", run.reason)
    print("Konvergenz (cycle, open_vcs, proved, tok_in, tok_out, cost):")
    for h in hist:
        print("  ", h)
    print("Tokens gesamt:", run.total_tokens, "| Kosten: $", run.total_cost)
    print("Workspace:", run.workspace)
    print("Report:", Path(__file__).parent.parent.parent / "results" / f"{run.run_id}.json")
    sys.exit(0 if run.success else 1)


if __name__ == "__main__":
    main()
