"""TaskCI (M3): prueft, ob ein Task-Verzeichnis ein gueltiger Benchmark-Task ist.

Drei Checks (jeder in frischem Temporaer-Workspace):

  GRUEN  files/ + solution/  -> gnatprove muss OHNE unproved Checks durchlaufen.
                            Fehlt solution/: Check entfaellt (WARNUNG).
  AMBER  files/ (Stub)      -> muss kompilieren; gnatprove muss unproved Checks
                            haben (kein Vakuum-Gruen, "no checks generated"
                            zaehlt als Fehler). Optional: erwartete Dateien via
                            "expected_stub_vcs" im Manifest eingrenzen.
  ROT    broken_solution/   -> falls vorhanden, MUSS scheitern (Sensitivitaet:
                            Gate bemerkt falsche Loesungen ueberhaupt).

Ergebnis: TaskCIReport mit Status "approved" | "failed" | "unknown".
Nur approved Tasks sind spaeter freezefähig (Campaigns, M4).
"""
from __future__ import annotations

import json
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from bench.verify import gnatprove as gp
from bench.tasks.registry import TASKS_DIR, load_task, MANIFEST_NAME
from bench.tasks.provecache import ws_fingerprint, get_cached_prove, store_prove


@dataclass
class TaskCIReport:
    task_id: str
    status: str = "unknown"          # approved | failed | unknown
    green_ok: bool | None = None      # None = nicht pruefbar (kein solution/)
    amber_ok: bool | None = None      # None = nicht pruefbar
    red_ok: bool | None = None        # None = broken_solution/ fehlt (ok)
    problems: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)  # raw Zahlen fuer Report/DB

    def add(self, problem: str) -> None:
        self.problems.append(problem)

    def finalize(self) -> "TaskCIReport":
        self.status = "approved" if not self.problems else "failed"
        return self


def _mk_workspace(spec) -> Path:
    ws = Path(tempfile.mkdtemp(prefix=f"bench_ci_{spec.task_id}_"))
    ws.mkdir(exist_ok=True)
    spec.writer(ws)
    return ws


def _copy_overlay(src: Path, ws: Path) -> None:
    """Dateien eines Overlay-Verzeichnisses flach in den Workspace kopieren."""
    for p in src.rglob("*"):
        if p.is_file():
            shutil.copy(p, ws / p.name)


def _prove(spec, ws: Path) -> "gp.ProveResult":
    """M14: TaskCI-Laeufe laufen ueber den persistenten GNATprove-Cache.

    Key = Workspace-Fingerprint (Inhalt NACH Overlay-Aufbau) + Level.
    Erster Lauf beweist echt und schreibt in den Cache; alle identischen
    Wiederholungen (Wiederholungs-AMBER nach Manifest-Update, Re-Verify,
    Freeze-Vorpruefung) sind Cache-Hits. Das spart bei verify_all massiv:
    die fuer ein einmal kalibriertes Task identischen Laeufe kosten ~0.
    """
    lvl = getattr(spec, "prove_level", None) or 2
    key = ws_fingerprint(ws, lvl)
    cached = get_cached_prove(key, lvl)
    if cached is not None:
        return cached
    res = gp.run_gnatprove(gpr=spec.gpr, workdir=ws, level=lvl)
    store_prove(key, lvl, res)
    return res


def verify_task(task_dir: Path) -> TaskCIReport:
    """Fuehrt gruen/amber/rot-Checks fuer ein Task-Verzeichnis aus."""
    spec = load_task(task_dir)
    spec.validate()
    rep = TaskCIReport(task_id=spec.task_id)

    # --- GRUEN: Referenzloesung muss komplett beweisbar sein ---
    if spec.solution_dir is None:
        rep.add("kein solution/ - Gruen-Check nicht moeglich (WARNUNG, "
                "Task nicht freezefaehig ohne Referenz)")
        rep.green_ok = None
    else:
        ws = _mk_workspace(spec)
        try:
            _copy_overlay(spec.solution_dir, ws)
            res = _prove(spec, ws)
            rep.details["green"] = {"proved": res.proved, "unproved": res.unproved,
                                    "exit": res.exit_code}
            if res.unproved > 0 or not res.compile_ok:
                rep.add(f"GRUEN fehlgeschlagen: Referenzloesung nicht beweisbar "
                        f"(proved={res.proved}, unproved={res.unproved}, "
                        f"compile_ok={res.compile_ok})")
                rep.green_ok = False
            else:
                rep.green_ok = True
        finally:
            shutil.rmtree(ws, ignore_errors=True)

    # --- AMBER: Stub muss kompilieren + gezielt scheitern ---
    expected = _expected_stub_vcs(task_dir)
    ws = _mk_workspace(spec)
    try:
        res = _prove(spec, ws)
        rep.details["amber"] = {"proved": res.proved, "unproved": res.unproved,
                                "no_checks": res.no_checks_generated,
                                "compile_ok": res.compile_ok}
        if not res.compile_ok:
            rep.add("AMBER fehlgeschlagen: Stub kompiliert nicht "
                    "(vergessene Abhaengigkeit? kaputtes GPR?)")
            rep.amber_ok = False
        elif res.no_checks_generated:
            rep.add("AMBER fehlgeschlagen: GNATprove generiert keine Checks "
                    "(SPARK_Mode fehlt / Vakuum-Gruen)")
            rep.amber_ok = False
        elif res.unproved == 0:
            rep.add("AMBER fehlgeschlagen: Stub ist bereits vollstaendig gruen "
                    "(Aufgabe zu trivial oder falsch gestubbt)")
            rep.amber_ok = False
        else:
            bad_files = _unexpected_vc_files(res, expected)
            if bad_files:
                rep.add(f"AMBER fehlgeschlagen: unproved VCs auch ausserhalb der "
                        f"erwarteten Dateien {sorted(expected)}: {sorted(bad_files)}")
                rep.amber_ok = False
            else:
                rep.amber_ok = True
    finally:
        shutil.rmtree(ws, ignore_errors=True)

    # --- ROT: Broken-Variante (optional) muss scheitern ---
    broken_dir = task_dir / "broken_solution"
    if broken_dir.is_dir():
        ws = _mk_workspace(spec)
        try:
            _copy_overlay(broken_dir, ws)
            res = _prove(spec, ws)
            rep.details["red"] = {"proved": res.proved, "unproved": res.unproved,
                                  "exit": res.exit_code}
            if res.unproved == 0 and res.compile_ok:
                rep.add("ROT fehlgeschlagen: broken_solution/ ist gruen "
                        "(Gate bemerkt diese Falschloesung nicht!)")
                rep.red_ok = False
            else:
                rep.red_ok = True
        finally:
            shutil.rmtree(ws, ignore_errors=True)
    else:
        rep.red_ok = None  # optionaler Check, fehlen ist ok

    return rep.finalize()


def _expected_stub_vcs(task_dir: Path) -> set[str]:
    """Manifest: "expected_stub_vcs": ["toy.ads", ...] = Dateien, in denen
    unproved VCs ERWARTET sind (i.d.R. die Spec-Dateien mit den Contracts,
    denn GNATprove meldet Post/Pre-VCs am Ort des Contracts, nicht im Body).

    Leer/fehlt = alle Dateien erlaubt (Check deaktiviert)."""
    manifest = json.loads((task_dir / MANIFEST_NAME).read_text(encoding="utf-8"))
    return set(manifest.get("expected_stub_vcs", []))


def _unexpected_vc_files(res, expected: set[str]) -> set[str]:
    """Dateien mit unproved VCs, die nicht in der erlaubten Liste stehen.

    Zaehlt NACHWEISLICH unproved Checks (kind == "unproved"); Flow-Warnings
    (kind == "other", z.B. 'V is not initialized') sind Hinweise, keine
    unproved VCs — sonst scheitert AMBER an Dateien, die gar keinen offenen
    VC tragen (gefundener Harness-Bug M8, s. DOKU).
    """
    if not expected:
        return set()
    bad = set()
    for m in res.messages:
        if not m["proved"] and m.get("kind") == "unproved":
            f = Path(m["file"]).name
            if f not in expected:
                bad.add(f)
    return bad


def verify_all(pattern: str | None = None) -> list[TaskCIReport]:
    """Alle Task-Verzeichnisse pruefen (optional nach Praefix filtern)."""
    reports: list[TaskCIReport] = []
    for task_dir in sorted(TASKS_DIR.iterdir()):
        if not (task_dir / MANIFEST_NAME).exists():
            continue
        if pattern and not task_dir.name.startswith(pattern):
            continue
        try:
            reports.append(verify_task(task_dir))
        except Exception as exc:
            rep = TaskCIReport(task_id=task_dir.name)
            rep.add(f"Ladefehler: {exc}")
            reports.append(rep.finalize())
    return reports


def print_reports(reports: list[TaskCIReport]) -> bool:
    """Konsolen-Report; Rueckgabe True = alle approved."""
    icon = {"approved": "✓", "failed": "✗", "unknown": "?"}
    all_ok = True
    for r in reports:
        print(f"{icon.get(r.status, '?')} {r.task_id}: {r.status.upper()}")
        for p in r.problems:
            print(f"    - {p}")
        if r.status != "approved":
            all_ok = False
    n_ok = sum(1 for r in reports if r.status == "approved")
    print(f"\n{n_ok}/{len(reports)} Tasks approved")
    return all_ok
