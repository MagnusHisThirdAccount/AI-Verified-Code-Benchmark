"""Behavior-Oracle (M10): Differential Testing gegen die Musterloesung.

Konzept (Magnus' Idee, 14.12. abends): GNATprove gruen beweist nur
"Code erfuellt die Spec". Ob die Spec das misst, was Tobias' Original
tut, ist eine orthogonale Eigenschaft. Dieser Kanal kompiliert daher
  1. die REFERENZLOESUNG  (solution/)  -> Oracle-Binary
  2. den KANDIDATEN       (Workspace)  -> Candidate-Binary
gegen denselben generischen Treiber, spielt identische Testvektoren ab
und vergleicht die Ausgaben. Ein Run zaehlt erst, wenn prove UND behave
beide gruen sind.

Drei Dateien pro Task (optional, sonst wird behave uebersprungen):
  oracle_driver.ada   — Treiber-Hauptprogramm (Task-spezifisch)
  oracle_vectors.json — Vektoren: [{"in": {...}, "out": {...}}, ...]
  oracle_gen.ada      — (optional) Vektor-Generator, der gegen die
                        Referenzloesung laeuft und die Vektoren ERZEUGT
                        (erschoepfend oder seeded, s. generate_vectors())

Alle drei liegen im Task-Verzeichnis, NICHT in files/ (die kommen 1:1
in den Agent-Workspace und der Agent soll den Oracle nicht sehen).

Ablauf check_behavior(task_dir, candidate_ws):
  1. Workspace = temp. Kopie von candidate_ws (Candidate-Bodies)
  2. Treiber + gpr reinlinken, bauen, Vektoren einspielen, ausfuehren
  3. Dasselbe mit solution/ als Bodies
  4. stdout beider Runs byte-identisch? -> behave ok

Der Treiber kommuniziert ausschliesslich ueber stdin/stdout-Zeilen im
vektor-Format (pro Zeile: in-Parameter als Key=Value, Ausgabe danach),
so bleibt der Vergleich ein diff zweier Textausgaben und die Vektoren-
Datei kann 1:1 als stdin dienen.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

DRIVER_GPR_TEMPLATE = """\
project OracleDriver
is
   for Object_Dir use "out";
   for Source_Dirs use (".");

   package Compiler is
      for Switches ("Ada") use
        ("-gnatwa", "-gnatw.X", "-gnaty-S", "-Wno-inline", "-gnatwe")
        & ("-O2")
        & ("-gnat2022")
        & ("-gnatwJ");
   end Compiler;
end OracleDriver;
"""


@dataclass
class BehaviorResult:
    task_id: str
    ran: bool                     # False = Task ohne Oracle-Dateien (Skip)
    compile_ok: bool
    vectors: int
    mismatch: list[str] = field(default_factory=list)  # Vektor-IDs mit Abweichung
    error: str = ""

    @property
    def passed(self) -> bool:
        return self.ran and self.compile_ok and not self.mismatch


def _has_oracle(task_dir: Path) -> bool:
    return (task_dir / "oracle_driver.ada").exists()


GNATPROVE_HOME = Path.home() / "tools" / "gnatprove-install" / \
    "gnatprove_16.1.0_82528bef"
_GPRBUILD = GNATPROVE_HOME / "libexec" / "spark" / "bin" / "gprbuild"


def find_gprbuild() -> str:
    which = shutil.which("gprbuild")
    if which:
        return which
    if _GPRBUILD.exists():
        return str(_GPRBUILD)
    raise FileNotFoundError(
        f"gprbuild nicht gefunden (PATH / SPARK-Install unter {_GPRBUILD}).")


def _build_and_run(ws: Path, driver_src: str, gpr_name: str,
                   vectors_json: str, timeout: int = 300) -> tuple[bool, str, str]:
    """Baut Workspace+Treiber und fuehrt ihn mit vectors auf stdin aus.
    Liefert (compile_ok, stdout, stderr)."""
    (ws / "oracle_driver.ada").write_text(driver_src)
    (ws / gpr_name).write_text(DRIVER_GPR_TEMPLATE)
    r = subprocess.run([find_gprbuild(), "-p", "-q", gpr_name],
                        cwd=ws, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        return False, "", (r.stderr or r.stdout)[-2000:]
    exe = ws / "out" / "oracle_driver"
    if not exe.exists():
        exe = ws / "out" / "oracle_driver.exe"
    r = subprocess.run([str(exe)], input=vectors_json,
                       capture_output=True, text=True, timeout=timeout)
    return True, r.stdout, (r.stderr or "")[-2000:]


def check_behavior(task_dir: Path, candidate_ws: Path) -> BehaviorResult:
    """Differential Test: Kandidat vs. Musterloesung, gleiche Vektoren."""
    task_id = task_dir.name
    res = BehaviorResult(task_id=task_id, ran=False, compile_ok=False, vectors=0)
    if not _has_oracle(task_dir):
        return res  # Task ohne Oracle -> behave-Kanal inaktiv, kein Fehler
    driver_src = (task_dir / "oracle_driver.ada").read_text(encoding="utf-8")
    vec_file = task_dir / "oracle_vectors.json"
    if not vec_file.exists():
        res.error = "oracle_driver.ada vorhanden, aber oracle_vectors.json fehlt"
        return res
    vectors = json.loads(vec_file.read_text(encoding="utf-8"))
    res.ran = True
    res.vectors = len(vectors)

    # 1) Oracle: Referenzloesung
    with tempfile.TemporaryDirectory(prefix=f"oracle_{task_id}_") as tmp:
        ws_ref = Path(tmp) / "ref"
        shutil.copytree(candidate_ws, ws_ref)
        # Bodies der Referenzloesung ueber die Kandidaten-Bodies kopieren
        for f in (task_dir / "solution").rglob("*.adb"):
            if f.name in {p.name for p in ws_ref.rglob("*.adb")}:
                (ws_ref / f.name).write_bytes(f.read_bytes())
        ok_ref, out_ref, err_ref = _build_and_run(
            ws_ref, driver_src, "oracle_ref.gpr", vec_file.read_text())
        if not ok_ref:
            res.error = f"Oracle-Build fehlgeschlagen: {err_ref}"
            res.compile_ok = False
            return res

    # 2) Kandidat
    with tempfile.TemporaryDirectory(prefix=f"cand_{task_id}_") as tmp:
        ws_cand = Path(tmp) / "cand"
        shutil.copytree(candidate_ws, ws_cand)
        ok_c, out_c, err_c = _build_and_run(
            ws_cand, driver_src, "oracle_cand.gpr", vec_file.read_text())
        if not ok_c:
            res.error = f"Kandidat-Build fehlgeschlagen: {err_c}"
            res.compile_ok = False
            return res
    res.compile_ok = True

    # 3) Vergleich: stdout muss byte-identisch sein
    if out_ref != out_c:
        ref_lines = out_ref.splitlines()
        cand_lines = out_c.splitlines()
        for i, (a, b) in enumerate(zip(ref_lines, cand_lines)):
            if a != b:
                res.mismatch.append(f"Zeile {i+1}: oracle='{a[:80]}' kand='{b[:80]}'")
        if len(ref_lines) != len(cand_lines):
            res.mismatch.append(
                f"Zeilenanzahl weicht ab: oracle={len(ref_lines)} kand={len(cand_lines)}")
    return res
