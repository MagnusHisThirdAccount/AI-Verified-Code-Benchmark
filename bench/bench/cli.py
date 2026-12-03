"""Bench-CLI (M3): Konsolen-Entrypoint.

Aufruf:
    .venv/bin/python -m bench.cli verify-tasks [--pattern <praefix>] [--json]
    .venv/bin/python -m bench.cli list-tasks
"""
from __future__ import annotations

import argparse
import json
import sys


def _cmd_verify_tasks(args) -> int:
    from bench.tasks.ci import verify_all, print_reports
    reports = verify_all(pattern=args.pattern)
    if args.json:
        print(json.dumps([r.__dict__ for r in reports], indent=2, ensure_ascii=False))
        return 0 if all(r.status == "approved" for r in reports) else 1
    ok = print_reports(reports)
    return 0 if ok else 1


def _cmd_list_tasks(args) -> int:
    from bench.tasks.registry import load_all
    loaded = load_all()
    if not loaded:
        print("(keine Tasks geladen)")
        return 1
    for tid, (spec, h) in sorted(loaded.items()):
        mode = spec.mode
        sol = "loesung" if spec.solution_dir else "KEINE Loesung"
        print(f"{tid:24s} mode={mode} max_cycles={spec.max_cycles} "
              f"hash={h[:12]}... [{sol}]")
    return 0


def _cmd_freeze(args) -> int:
    """Campaign anlegen: nur TaskCI-approved Tasks sind freezefaehig."""
    import subprocess
    from bench.tasks.registry import load_all
    from bench.tasks.ci import verify_task
    from bench.tasks.registry import TASKS_DIR, compute_task_hash
    from bench import db

    loaded = load_all()
    if args.tasks:
        missing = [t for t in args.tasks if t not in loaded]
        if missing:
            print(f"FEHLER: unbekannte Tasks: {missing}")
            return 1
        selected = {t: loaded[t] for t in args.tasks}
    else:
        selected = loaded

    # TaskCI live pruefen (Doku-M3-Ausblick: spaeter persistierten Status nutzen)
    entries = []
    rejected = []
    for tid, (spec, _h) in sorted(selected.items()):
        rep = verify_task(TASKS_DIR / tid)
        if rep.status == "approved":
            entries.append((tid, spec.task_hash))
            print(f"  ✓ {tid} ({spec.task_hash[:12]}...)")
        else:
            rejected.append(tid)
            print(f"  ✗ {tid}: NOT approved:")
            for p in rep.problems:
                print(f"      - {p}")
    if rejected and args.strict:
        print(f"\nAbgebrochen: {len(rejected)} Task(s) nicht approved.")
        return 1
    if not entries:
        print("Nichts zu freezen (keine approved Tasks).")
        return 1

    try:
        tc = subprocess.run([_gnatprove_bin(), "--version"],
                             capture_output=True, text=True, timeout=30)
        toolchain = (tc.stdout + tc.stderr).strip().splitlines()[0] if (tc.stdout or tc.stderr) else ""
    except Exception:
        toolchain = ""

    db.freeze_campaign(args.campaign_id, args.name, entries, toolchain)
    print(f"\nCampaign '{args.campaign_id}' "
          f"({args.name or args.campaign_id}) mit {len(entries)} Task(s) eingefroren.")
    print(f"Toolchain: {toolchain or '(unbekannt)'}")
    return 0


def _gnatprove_bin() -> str:
    from bench.verify.gnatprove import find_gnatprove
    return find_gnatprove()


def _cmd_campaigns(args) -> int:
    from bench import db
    camps = db.campaign_overview()
    if not camps:
        print("(keine Campaigns)")
        return 1
    for c in camps:
        print(f"{c['campaign_id']}  \"{c['name']}\"  frozen={c['frozen_at']}")
        print(f"    toolchain: {c['toolchain'] or '-'}")
        for t in c["tasks"]:
            print(f"    - {t['task_id']:24s} hash={t['task_hash'][:12]}...")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench", description="Bench-CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_verify = sub.add_parser(
        "verify-tasks", help="TaskCI: gruen/amber/rot-Checks ueber alle Tasks")
    p_verify.add_argument("--pattern", default=None,
                          help="nur Tasks mit diesem ID-Praefix")
    p_verify.add_argument("--json", action="store_true",
                          help="Report als JSON statt Text")
    p_verify.set_defaults(func=_cmd_verify_tasks)

    p_list = sub.add_parser("list-tasks", help="geladene Tasks auflisten")
    p_list.set_defaults(func=_cmd_list_tasks)

    p_freeze = sub.add_parser(
        "freeze", help="Campaign anlegen (nur TaskCI-approved Tasks)")
    p_freeze.add_argument("campaign_id", help="z.B. spark_basic_v1")
    p_freeze.add_argument("--name", default=None, help="lesbarer Name")
    p_freeze.add_argument("--tasks", nargs="*", default=None,
                          help="bestimmte Tasks (Default: alle approved)")
    p_freeze.add_argument("--strict", action="store_true",
                          help="abbrechen, wenn ein Task nicht approved ist")
    p_freeze.set_defaults(func=_cmd_freeze)

    p_camp = sub.add_parser("campaigns", help="eingefrorene Campaigns anzeigen")
    p_camp.set_defaults(func=_cmd_campaigns)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
