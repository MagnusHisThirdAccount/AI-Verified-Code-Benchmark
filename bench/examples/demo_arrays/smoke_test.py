#!/usr/bin/env python
"""Demo-Aufgabe Test: Musterloesung vs. Stub.

Test 1: Referenz-Code (Musterloesung) einschleusen -> Gate MUSS gruen werden.
Test 2: Stub bleibt -> Run scheitert an max_cycles (kein False-Positive!).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # bench/
sys.path.insert(0, str(ROOT))

from examples.demo_arrays.task_files import (
    write_workspace, write_reference, ADB_REFERENCE,
)
from bench.agent.loop import run_loop
from bench.models.task import TaskSpec
from bench.models.result import RunConfig


class FakeReturnsReference:
    """Modell gibt Musterloesung zurueck (fuer Test 1)."""

    def __init__(self):
        self.calls = 0

    def complete(self, messages, model, temperature=0.2, max_tokens=8192):
        self.calls += 1
        text = (
            "Hier ist meine Loesung:\n\n```ada\n-- file: array_utils.adb\n"
            + ADB_REFERENCE + "```"
        )
        return text, {"prompt_tokens": 900, "completion_tokens": 400, "cost": 0.004}


class FakeReturnsStub:
    """Modell gibt niemals echte Loesung (fuer Test 2, False-Positive-Check)."""

    def complete(self, messages, model, temperature=0.2, max_tokens=8192):
        text = "Ich schaue es mir an.\n\n```ada\n-- file: array_utils.adb\nTODO\n```"
        return text, {"prompt_tokens": 900, "completion_tokens": 20, "cost": 0.001}


def main():
    task = TaskSpec(
        task_id="demo_arrays",
        subject="demo_arrays",
        repo_url="",
        mode="A",
        protected_files=["array_utils.ads"],
        max_cycles=6,
        writer=write_workspace,
        gpr="demo.gpr",
    )
    task.validate()
    cfg = RunConfig(model="fake/demo", workspace_root=Path("/tmp/bench_ws"))

    print("=== TEST 1: Musterloesung muss Gate bestehen ===")
    run = run_loop(task, cfg, FakeReturnsReference())
    hist = [(c.cycle, c.open_vcs, c.proved_vcs, round(c.wall_s, 1)) for c in run.cycles]
    print("Konvergenz:", hist)
    print("Erfolg:", run.success, "| reason:", run.reason)
    assert run.success, f"Musterloesung sollte bestehen: {run.reason}"

    print("\n=== TEST 2: Stub-Wiederholung darf NIEMALS false-positive sein ===")
    task2 = TaskSpec(
        task_id="demo_arrays_stubtest",
        subject="demo_arrays",
        repo_url="",
        mode="A",
        protected_files=["array_utils.ads"],
        max_cycles=3,
        writer=write_workspace,
        gpr="demo.gpr",
    )
    run2 = run_loop(task2, cfg, FakeReturnsStub())
    hist2 = [(c.cycle, c.open_vcs, c.proved_vcs) for c in run2.cycles]
    print("Konvergenz:", hist2)
    print("Erfolg:", run2.success, "| reason:", run2.reason)
    assert not run2.success, "Nicht geloeste Aufgabe darf nicht durchs Gate!"
    assert run2.reason == "max_cycles", f"unerwarteter Grund: {run2.reason}"

    print("\nBEIDE TESTS BESTANDEN - Demo-Task ist sauber.")


if __name__ == "__main__":
    main()
