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

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
