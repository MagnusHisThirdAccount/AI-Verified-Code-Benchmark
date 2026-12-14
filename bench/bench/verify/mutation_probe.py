"""M13: Mutationsprobe — Audit-Tool fuer das Behavior-Oracle (15.12.2026).

Frage, die dieses Tool beantwortet: "Waere ein Modell mit einem plausiblen,
typischen Fehler durch das Orakel gerutscht?" — der Test fuer den Test.

Ablauf pro Mutation:
  1. Solution in Temp-Workspace kopieren (wie beim Kandidaten-Lauf)
  2. Mutationsregel anwenden (scoped Regex); Assertion: Regel MUSS greifen,
     sonst waere die Mutation eine Nullprobe ("leere Mutation")
  3. check_behavior() laufen lassen — Referenz kommt aus dem M12-Cache,
     Kosten pro Probe = 1 Kandidaten-Build (~1 s)
  4. Ergebnis: "killed" (Mismatches -> Orakel sieht den Fehler) oder
     "survived" (0 Mismatches -> Vektorluecke ODER Orakel-Bug)

Regeln pro Familie in MUTATION_RULES: jede Regel ist
  (name, anchor, pattern, replacement)
  anchor: (start, end) Teilstrings, die den Scope eingrenzen (z.B. den
          Body einer Funktion) — verhindert falsche Treffer in anderen
          Prozeduren derselben Datei.
Ohne Anchor wird die erste Regex-Beobachtung global ersetzt (mit Count-Check).

Nutzung:
  .venv/bin/python -m bench.verify.mutation_probe <task_id>   # einzelner Task
  .venv/bin/python -m bench.verify.mutation_probe --all       # alle Tasks mit Orakel

Report: results/mutation_reports/<task_id>.md (Audit-Tabelle fuer Doku/
Masterarbeit). Survival-Eintraege muessen manuell begruednet werden:
entweder Vektoren nachlegen oder Regel streichen (Mutation betrifft
Verhalten, das die Spec nicht festlegt -> unfair).
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

TASKS_DIR = Path(__file__).resolve().parents[2] / "tasks"

# ---------------------------------------------------------------------------
# Mutations-Regeln pro Task/Familie.
# Fuer jede Orakel-Familie: 2-3 Regeln, die die typischen Fehlerklassen
# abdecken (Off-by-one, Endianness, Grenzcheck umgangen, Flag nicht gesetzt).
# ---------------------------------------------------------------------------

# matrix_tls put-Familie: Put_U24 als Validierungstraeger (hat Orakel seit M12)
MUTATION_RULES: dict[str, list[dict]] = {
    # M13: IKEv2-Wire-Familie — dieselben Fehlerklassen, andere Anchors.
    # Der Familien-Treiber bedient alle 10 Tasks; Probe zuerst an den
    # U16-Vertretern (get + put decken Lesen/Schreiben ab).
    "ikev2_wire_get_u16": [
        {
            "name": "advance_off_by_one",
            "anchor": ("procedure Get_U16 ", "end Get_U16;"),
            "pattern": r"C\.Pos := C\.Pos \+ 2;",
            "replacement": "C.Pos := C.Pos + 3;",
            "rationale": "Cursor-Advance falsch: naechster Lesezugriff springt "
                         "1 Byte zu weit (typischer LLM-Fehler)",
        },
        {
            "name": "byte_order_swapped",
            "anchor": ("procedure Get_U16 ", "end Get_U16;"),
            "pattern": r"V := Shift_Left \(U16 \(Buf \(P\)\), 8\) or U16 \(Buf \(P \+ 1\)\);",
            "replacement": "V := Shift_Left (U16 (Buf (P + 1)), 8) or U16 (Buf (P));",
            "rationale": "Endianness-Fehler: little-endian statt big-endian "
                         "(RFC 7296 verlangt network order)",
        },
        {
            "name": "guard_widened",
            "anchor": ("procedure Get_U16 ", "end Get_U16;"),
            "pattern": r"Remaining \(Buf, C\) >= 2",
            "replacement": "Remaining (Buf, C) >= 1",
            "rationale": "Grenzcheck umgangen: liest 1 Byte hinter dem Ende "
                         "(AO RTE/Bounds-Faelle muessen das finden)",
        },
    ],
    "ikev2_wire_put_u16": [
        {
            "name": "advance_off_by_one",
            "anchor": ("procedure Put_U16 ", "end Put_U16;"),
            "pattern": r"C\.Pos := C\.Pos \+ 2;",
            "replacement": "C.Pos := C.Pos + 3;",
            "rationale": "Cursor-Advance falsch beim Schreiben",
        },
        {
            "name": "byte_order_swapped",
            "anchor": ("procedure Put_U16 ", "end Put_U16;"),
            "pattern": r"Buf \(P\)     := Octet \(Shift_Right \(V, 8\)\);",
            "replacement": "Buf (P)     := Octet (V and 16#FF#);",
            "rationale": "Endianness-Fehler beim Schreiben (low byte first)",
        },
    ],
    # M13: matrix-get-Seite (gleicher Familientreiber)
    "matrix_tls_get_u16": [
        {
            "name": "advance_off_by_one",
            "anchor": ("procedure Get_U16 ", "end Get_U16;"),
            "pattern": r"C\.Pos := C\.Pos \+ 2;",
            "replacement": "C.Pos := C.Pos + 3;",
            "rationale": "Cursor-Advance falsch beim Lesen",
        },
        {
            "name": "guard_widened",
            "anchor": ("procedure Get_U16 ", "end Get_U16;"),
            "pattern": r"Remaining \(Buf, C\) >= 2",
            "replacement": "Remaining (Buf, C) >= 1",
            "rationale": "Grenzcheck umgangen: Haertungstest — EXC-Zeile statt Crash",
        },
    ],
    "matrix_tls_put_u24": [
        {
            "name": "advance_off_by_one",
            "anchor": ("procedure Put_U24", "end Put_U24;"),
            "pattern": r"C\.Pos := C\.Pos \+ 3;",
            "replacement": "C.Pos := C.Pos + 4;",
            "rationale": "Cursor-Advance falsch: nachfolgende Leseoperationen "
                         "springen 1 Byte zu weit (typischer LLM-Fehler)",
        },
        {
            "name": "byte_order_swapped",
            "anchor": ("procedure Put_U24", "end Put_U24;"),
            "pattern": r"Buf \(P\)     := Octet \(Shift_Right \(V, 16\) and 16#FF#\);",
            "replacement": "Buf (P)     := Octet (V and 16#FF#);",
            "rationale": "Endianness-Fehler: niedrigstes statt hoechstem Byte "
                         "zuerst geschrieben (Big- vs. Little-Endian)",
        },
        {
            "name": "guard_widened",
            "anchor": ("procedure Put_U24", "end Put_U24;"),
            "pattern": r"Remaining \(Buf, C\) >= 3",
            "replacement": "Remaining (Buf, C) >= 2",
            "rationale": "Grenzcheck umgangen: schreibt 1 Byte zu viel am "
                         "Buffer-Ende (Boundary-Faelle muessen das finden)",
        },
    ],
}


@dataclass
class MutationOutcome:
    name: str
    rationale: str
    status: str          # "killed" | "survived" | "error"
    mismatches: int
    detail: str = ""
    wall_s: float = 0.0


def _apply_rule(src: str, rule: dict) -> str | None:
    """Wendet eine Regel an. Liefert None, wenn sie NICHT griff
    (leere Mutation — Programmfehler in der Regel, nicht im Orakel)."""
    pat = rule["pattern"]
    repl = rule["replacement"]
    anchor = rule.get("anchor")
    if anchor:
        start, end = anchor
        i = src.find(start)
        if i < 0:
            return None
        j = src.find(end, i)
        if j < 0:
            return None
        scope = src[i:j]
        scoped_new, n = re.subn(pat, repl, scope)
        if n == 0:
            return None
        return src[:i] + scoped_new + src[j:]
    out, n = re.subn(pat, repl, src, count=1)
    return out if n else None


def run_probe(task_id: str) -> list[MutationOutcome]:
    """Fuehrt alle Regeln eines Tasks aus (Solution als_mutiert als Kandidat)."""
    from bench.verify.behavior import check_behavior

    task_dir = TASKS_DIR / task_id
    rules = MUTATION_RULES.get(task_id)
    if not rules:
        return []  # kein Registry-Eintrag -> kein Audit fuer diesen Task
    outcomes: list[MutationOutcome] = []
    adb_files = list((task_dir / "solution").glob("*.adb"))
    if not adb_files:
        return []
    target = adb_files[0]  # Single-Body-Annahme (trifft fuer alle Wire-Tasks zu)

    for rule in rules:
        t0 = time.perf_counter()
        mutated = _apply_rule(target.read_text(), rule)
        if mutated is None:
            outcomes.append(MutationOutcome(
                rule["name"], rule["rationale"], "error", 0,
                detail="Regel griff nicht (leere Mutation — Regex pruefen!)"))
            continue
        with tempfile.TemporaryDirectory(prefix=f"mut_{task_id}_") as tmp:
            ws = Path(tmp) / "ws"
            shutil.copytree(task_dir / "solution", ws)
            (ws / target.name).write_text(mutated)
            # gnat.adc nachziehen (Build-Semantik wie beim echten Kandidaten)
            adc = task_dir / "files" / "gnat.adc"
            if adc.exists():
                shutil.copy2(adc, ws / "gnat.adc")
            res = check_behavior(task_dir, ws)
            wall = time.perf_counter() - t0
        if not res.compile_ok:
            outcomes.append(MutationOutcome(
                rule["name"], rule["rationale"], "error", 0,
                detail=f"Build fehlgeschlagen: {res.error[:100]}", wall_s=wall))
        elif res.passed:
            outcomes.append(MutationOutcome(
                rule["name"], rule["rationale"], "survived", 0, wall_s=wall))
        else:
            outcomes.append(MutationOutcome(
                rule["name"], rule["rationale"], "killed",
                len(res.mismatch),
                detail=(res.mismatch[0][:90] if res.mismatch else ""),
                wall_s=wall))
    return outcomes


def tasks_with_rules() -> list[str]:
    return sorted(MUTATION_RULES)


def write_report(task_id: str, outcomes: list[MutationOutcome]) -> Path:
    out_dir = Path(__file__).resolve().parents[2] / "results" / "mutation_reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    p = out_dir / f"{task_id}.md"
    lines = [f"# Mutationsprobe: {task_id}", "",
             "Audit des Behavior-Orakels (M13): jede Mutation ist ein "
             "plausibler, typischer Fehler in der Musterloesung. Killed = "
             "Orakel hat ihn gefunden. Survived = Vektorluecke oder "
             "Orakel-Bug (Handlungsbedarf).", ""]
    lines.append("| Mutation | Status | Mismatches | Dauer | Detail |")
    lines.append("|---|---|---|---|---|")
    for o in outcomes:
        icon = {"killed": "✅", "survived": "⚠️", "error": "🛑"}[o.status]
        lines.append(f"| `{o.name}` | {icon} {o.status} | {o.mismatches} | "
                     f"{o.wall_s:.1f}s | {o.detail or o.rationale} |")
    n_survived = sum(1 for o in outcomes if o.status == "survived")
    lines += ["", f"**Ergebnis: {len(outcomes) - n_survived}/{len(outcomes)} "
              f"killed.**" + ("" if n_survived == 0 else
                             f" {n_survived} SURVIVED — Vektoren nachlegen oder "
                             "Regel begruenden!")]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("task_id", nargs="?", help="task_id mit Orakel-Ausstattung")
    ap.add_argument("--all", action="store_true",
                    help="alle Tasks mit Registry-Eintrag auditieren")
    args = ap.parse_args(argv)

    targets = tasks_with_rules() if args.all else ([args.task_id] if args.task_id else [])
    if not targets:
        ap.error("task_id angeben oder --all nutzen")
    rc = 0
    for tid in targets:
        print(f"== Mutationsprobe: {tid} ==")
        outcomes = run_probe(tid)
        if not outcomes:
            print("   (kein Registry-Eintrag oder keine .adb in solution/)")
            continue
        for o in outcomes:
            mark = {"killed": "KILLED ✅", "survived": "SURVIVED ⚠️",
                    "error": "ERROR 🛑"}[o.status]
            print(f"   {o.name:24} {mark:14} mismatches={o.mismatches:4} "
                  f"{o.wall_s:.1f}s {o.detail}")
        rep = write_report(tid, outcomes)
        print(f"   Report: {rep}")
        if any(o.status != "killed" for o in outcomes):
            rc = 1  # Audit nicht bestanden — in CI/daily Use sichtbar
    return rc


if __name__ == "__main__":
    sys.exit(main())
