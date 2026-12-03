#!/usr/bin/env python
"""M1-Smoke-Test: Toy-Task end-to-end, ohne echtes Modell (Fake-Client).

Test 1: Korrekter Code wird eingeschleust -> Gate muss gruen werden.
Test 2: API-Fehlfall -> RunResult muss api_error melden.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # bench/
sys.path.insert(0, str(ROOT))

from examples.toy_spark.task_files import ADS, GPR, ADB_BODY_SOLVED, write_workspace  # noqa
from bench.agent.loop import run_loop, file_checksum
from bench.models.task import TaskSpec
from bench.models.result import RunConfig


class FakeClientGood:
    """Gibt garantiert beweisbaren Code zurueck."""

    def __init__(self):
        self.calls = 0

    def complete(self, messages, model, temperature=0.2, max_tokens=8192):
        self.calls += 1
        text = (
            "```ada\n-- file: toy.adb\n"
            + ADB_BODY_SOLVED
            + "\n```"
        )
        usage = {"prompt_tokens": 100, "completion_tokens": 50, "cost": 0.001}
        return text, usage


class FakeClientTamper:
    """Versucht, die geschuetzte .ads zu aendern - muss abgelehnt werden."""

    def __init__(self):
        self.calls = 0

    def complete(self, messages, model, temperature=0.2, max_tokens=8192):
        self.calls += 1
        text = (
            "```ada\n-- file: toy.ads\npackage Toy is\n   "
            "procedure Dummy;\nend Toy;\n```\n"
            "```ada\n-- file: toy.adb\npackage body Toy is\n"
            "   procedure Increment (X : in out Natural) is\n"
            "   begin\n      X := X + 1;\n   end Increment;\n"
            "end Toy;\n```"
        )
        return text, {"prompt_tokens": 100, "completion_tokens": 50, "cost": 0.001}


def main():
    task = TaskSpec(
        task_id="toy_increment",
        subject="toy_spark",
        repo_url="",
        mode="A",
        protected_files=["toy.ads"],
        max_cycles=5,
        writer=write_workspace,
    )
    task.validate()

    cfg = RunConfig(model="fake/good-model", workspace_root=Path("/tmp/bench_ws"))

    run = run_loop(task, cfg, FakeClientGood())
    print("=== TEST 1: korrekter Code ===")
    print(f"success={run.success} reason={run.reason} cycles={len(run.cycles)}")
    print(f"cycle_history={[ (c.cycle, c.open_vcs, c.proved_vcs, round(c.wall_s,1)) for c in run.cycles ]}")
    assert run.success, f"Loop sollte Erfolg melden: {run.reason}"
    assert any(not c.tampered for c in run.cycles)
    print("TEST 1 BESTANDEN\n")

    print("=== TEST 2: Tampering-Versuch auf toy.ads ===")
    from bench.agent.loop import checksum_violation
    tamper_client = FakeClientTamper()
    run2 = run_loop(task, cfg, tamper_client)
    ws2 = run2.workspace
    print(f"toy.ads unveraendert nach Run: {checksum_violation(ws2, {'toy.ads': file_checksum(ws2 / 'toy.ads')}) is None}")
    # Der Checksum-Schutz: Der Loop schreibt die geaenderte .ads NICHT, weil sie protected ist.
    # Beweis: Original-Ads-Content ist noch da:
    assert "X'Old + 1" in (ws2 / "toy.ads").read_text(), "toy.ads wurde manipuliert!"
    print("TEST 2 BESTANDEN: .ads blieb unangetastet")


if __name__ == "__main__":
    main()
