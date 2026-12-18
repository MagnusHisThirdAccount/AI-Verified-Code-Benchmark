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


def _cmd_task_similarity(args) -> int:
    from bench.tasks.similarity import (
        MERGE_THRESHOLD, analyze, print_report, merge_manifest_suggestion,
    )
    threshold = args.threshold if args.threshold is not None else MERGE_THRESHOLD
    rep = analyze(threshold=threshold)
    if args.json:
        payload = {
            "threshold": threshold,
            "pair_scores": rep.pair_scores,
            "families": rep.families,
        }
        if args.suggest_merge:
            payload["merge_suggestions"] = merge_manifest_suggestion(rep, threshold)
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    print_report(rep, threshold=threshold, top_n=args.top)
    if args.suggest_merge:
        sugg = merge_manifest_suggestion(rep, threshold)
        if sugg:
            print("\nfamily_id-Vorschlaege (nur Markierung, keine Loeschung):")
            for s in sugg:
                tag = " <- Repraesentant" if s["family_representative"] else ""
                print(f"  {s['task_id']:26s} family_id={s['family_id']}{tag}")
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


def _cmd_campaign_scores(args) -> int:
    """Modell-Vergleich pro Campaign: tasks_ok / tasks_total etc."""
    from bench import db
    camps = db.campaign_overview()
    ids = [args.campaign_id] if args.campaign_id else [c["campaign_id"] for c in camps]
    found = False
    for cid in ids:
        scores = db.campaign_model_scores(cid)
        if not scores:
            continue
        found = True
        total = scores[0]["tasks_total"]
        print(f"\n{cid}  ({total} Tasks)")
        print(f"{'model':40s} {'ok/total':>9s} {'tried':>6s} {'runs':>5s} {'ok':>4s} {'cycles':>6s} {'cost':>8s}")
        for s in scores:
            print(f"{s['model']:40s} {s['tasks_ok']:>3d}/{total:<3d} {s['tasks_tried']:>6d} "
                  f"{s['attempts']:>5d} {s['runs_ok']:>4d} "
                  f"{(str(s['best_cycles']) if s['best_cycles'] is not None else '-'):>6s} "
                  f"{s['cost_usd']:>7.4f}$")
    if not found:
        print("(keine Campaign mit Runs)")
    return 0


def _cmd_scan(args) -> int:
    from pathlib import Path
    from bench.tasks.scan_upstream import scan_upstream, rank, write_report, REPO_DEFAULT
    repo = Path(args.repo) if args.repo else REPO_DEFAULT
    cands = scan_upstream(repo)
    print(f"{len(cands)} Subprogramme mit Contracts/Ghost in {repo}")
    if args.json:
        import json as _json
        from dataclasses import asdict
        print(_json.dumps([asdict(c) for c in cands], indent=2, ensure_ascii=False))
        return 0
    top = rank(cands, min_score=args.min_score)
    print(f"\nTop-Kandidaten (Score >= {args.min_score}): {len(top)}\n")
    for c in top[:40]:
        print(f"  [{c.score:>2}] {c.project}/{c.file}:{c.line}  {c.name}"
              f"  ({', '.join(c.tags)})")
    if len(top) > 40:
        print(f"  ... und {len(top) - 40} weitere (--report fuer volle Liste)")
    if args.report:
        rp = Path(args.report)
        write_report(cands, rp, min_score=args.min_score)
        print(f"\nReport geschrieben: {rp}")
    return 0


def _cmd_slice_task(args) -> int:
    from bench.tasks.slice_task import slice_task, SliceResult
    kw = {}
    if args.spec_file:
        kw["spec_file"] = args.spec_file
    if args.prove_level is not None:
        kw["prove_level"] = args.prove_level
    try:
        res = slice_task(
            project=args.project,
            subprogram=args.subprogram,
            task_id=args.task_id,
            suite=args.suite,
            max_cycles=args.max_cycles,
            run_ci=not args.no_ci,
            force=args.force,
            **kw,
        )
    except (FileExistsError, FileNotFoundError, ValueError) as exc:
        print(f"FEHLER: {exc}")
        return 1
    print(f"Task geschnitten: {res.task_dir}")
    print(f"  Closure ({len(res.closure)}): {' '.join(res.closure)}")
    print(f"  Gestubbt: {res.stubbed_subprogram} in {res.stubbed_file}")
    if res.ci_report:
        det = res.ci_report.get("details", {})
        green = det.get("green", {})
        amber = det.get("amber", {})
        print(f"  TaskCI: {res.ci_report['status']}")
        if green:
            print(f"    GRUEN : proved={green.get('proved')} "
                  f"unproved={green.get('unproved')}")
        if amber:
            print(f"    AMBER : unproved={amber.get('unproved')} "
                  f"no_checks={amber.get('no_checks')}")
        for p in res.ci_report.get("problems", []):
            print(f"    PROBLEM: {p}")
    return 0 if res.ci_report.get("status", "no-ci") in ("approved", "no-ci") \
        else 1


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

    p_cs = sub.add_parser(
        "campaign-scores",
        help="Modell-Vergleich pro Campaign (tasks_ok/total, Kosten, Zyklen)")
    p_cs.add_argument("campaign_id", nargs="?", default=None,
                      help="Campaign-ID (Default: alle)")
    p_cs.set_defaults(func=_cmd_campaign_scores)

    p_scan = sub.add_parser(
        "scan-upstream",
        help="Tobias' Projekte nach Contract/Ghost-Kandidaten scannen")
    p_scan.add_argument("--repo", default=None, help="Repo-Pfad (Default: bekannt)")
    p_scan.add_argument("--min-score", type=int, default=4)
    p_scan.add_argument("--json", action="store_true")
    p_scan.add_argument("--report", default=None,
                        help="Markdown-Report in diese Datei schreiben")
    p_scan.set_defaults(func=_cmd_scan)

    p_sim = sub.add_parser(
        "task-similarity",
        help="pairwise Task-Aehnlichkeit + Familien-Vorschlag (M9)")
    p_sim.add_argument("--threshold", type=float, default=None,
                       help="Merge-Schwellwert total (Default 0.7)")
    p_sim.add_argument("--top", type=int, default=25,
                       help="Anzahl gezeigter Top-Paare")
    p_sim.add_argument("--json", action="store_true",
                       help="Report als JSON statt Text")
    p_sim.add_argument("--suggest-merge", action="store_true",
                       help="family_id-Manifest-Vorschlaege ausgeben")
    p_sim.set_defaults(func=_cmd_task_similarity)

    p_slice = sub.add_parser(
        "slice-task",
        help="Upstream-Kandidat halbautomatisch zum Task schneiden (M8)")
    p_slice.add_argument("--project", required=True,
                         help="Upstream-Projektname (z.B. ikev2, json)")
    p_slice.add_argument("--subprogram", required=True,
                         help="zu stubbendes Subprogramm (z.B. Get_U16)")
    p_slice.add_argument("--task-id", required=True)
    p_slice.add_argument("--spec-file", default=None,
                         help="Spec-Datei relativ zu <project>/src (Default: auto)")
    p_slice.add_argument("--suite", default="upstream_v3")
    p_slice.add_argument("--max-cycles", type=int, default=10)
    p_slice.add_argument("--prove-level", type=int, default=None)
    p_slice.add_argument("--no-ci", action="store_true",
                          help="TaskCI/Kalibrierung ueberspringen (Dry-Run)")
    p_slice.add_argument("--force", action="store_true",
                          help="existierendes Task-Verzeichnis ueberschreiben")
    p_slice.set_defaults(func=_cmd_slice_task)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
