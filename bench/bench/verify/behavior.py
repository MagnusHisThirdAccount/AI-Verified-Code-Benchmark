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

M12 (14.12., Referenz-Cache): Die Referenzausgabe ist deterministisch
(gleiche Specs, gleiches Solution-Verzeichnis, gleicher Treiber, gleiche
Vektoren, deterministisches Initialmuster). Statt sie bei JEDEM
check_behavior-Aufruf neu zu bauen und laufen zu lassen (M11 laesst das
Orakel mehrfach pro Run zu), wird sie einmalig erzeugt und als
oracle_expected.txt neben den Vektoren abgelegt. Header-Zeile enthaelt
einen SHA-256-Fingerprint ueber Treiber + Vektoren; Aenderungen an beiden
invalidieren den Cache automatisch. Die Datei liegt im Task-Verzeichnis
und geht NICHT in compute_task_hash ein (keine Freeze-Drift).

Vektoren: oracle_vectors.txt (Zeilenformat, 1:1 als stdin) wird primaer
unterstuetzt; oracle_vectors.json gilt als Legacy-Alias mit identischer
Weiterreichung. Neue Vektoren erzeugt bench/verify/gen_vectors.py
(Grenzfaelle + seeded Zufall, deterministisch per Task-ID).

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

import hashlib
import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

# M12-Bugfix (14.12., Referenz-Build schlug immer fehl): Das alte Template
# hatte zwei Fehler: (1) kein 'for Main use' -> gprbuild kompilierte nur,
# linkte nie, es gab kein Binary. (2) "-gnatwa -gnatwe" stuften harmlose
# Unused-Use-Warnungen der Solution-Specs (z.B. types.ads) in Compile-
# Fehler hoch. Der Treiber ist Infrastruktur, kein verifizierter Code:
# minimale Switches + explizite Main.
DRIVER_GPR_TEMPLATE = """\
project OracleDriver
is
   for Object_Dir use "out";
   for Source_Dirs use (".");
   for Main use ("oracle_driver.adb");

   package Compiler is
      for Switches ("Ada") use
        ("-gnat2022", "-O2", "-gnatw.X", "-Wno-inline");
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
    cached: bool = False           # M12: Referenz aus Cache statt Neubau
    fingerprint: str = ""          # M12: Treiber+Vektoren-Fingerprint

    @property
    def passed(self) -> bool:
        return self.ran and self.compile_ok and not self.mismatch


def resolve_driver(task_dir: Path) -> Path | None:
    """Treiber-Quelle finden: task-lokal -> Alias -> family.json-Prefix.

    M13: Familien-Treiber liegen in bench/verify/oracle_drivers/<stem>.ada.
    Aufloesung: (1) task_dir/oracle_driver.ada (M12-Weg),
    (2) ORACLE_DRIVER_ALIASES[task_id] -> Stem,
    (3) family_id ohne "-fam", exakt oder als laengster Prefix-Match.
    """
    local = task_dir / "oracle_driver.ada"
    if local.exists():
        return local
    drv_dir = Path(__file__).parent / "oracle_drivers"

    alias = ORACLE_DRIVER_ALIASES.get(task_dir.name)
    if alias:
        cand = drv_dir / f"{alias}.ada"
        if cand.exists():
            return cand

    fam_file = task_dir / "family.json"
    if fam_file.exists():
        try:
            fid = json.loads(fam_file.read_text()).get("family_id", "")
            stem = fid.removesuffix("-fam")
            cand = drv_dir / f"{stem}.ada"
            if cand.exists():
                return cand
            matches = sorted(drv_dir.glob("*.ada"),
                             key=lambda f: len(f.stem), reverse=True)
            for m in matches:
                if stem.startswith(m.stem):
                    return m
        except Exception:  # noqa: BLE001
            pass
    return None

ORACLE_DRIVER_ALIASES: dict[str, str] = {
    "json_escape": "json_escape",
    "json_escape_unescape": "json_escape",
    "hashmap_fnv64": "fnv",
}


def _has_oracle(task_dir: Path) -> bool:
    return resolve_driver(task_dir) is not None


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
    # M12: GNAT erkennt ".ada" nicht im Standard-Namensschema (nur .ads/.adb)
    # -> der Treiber landet als oracle_driver.adb im Build-Workspace. Im
    # Task-Verzeichnis bleibt der Name oracle_driver.ada (Erkennungsdatei).
    (ws / "oracle_driver.adb").write_text(driver_src)
    # M12: gprbuild verlangt, dass der gpr-Basename (case-insensitive) dem
    # Projektnamen entspricht. Fester Name 'oracledriver.gpr' passt zu
    # 'project OracleDriver'; Ref-/Cand-Laeufe laufen in getrennten
    # Temp-Workspaces und kollidieren nicht.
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


def _oracle_fingerprint(driver_src: str, vectors_txt: str) -> str:
    """M12: SHA-256 ueber Treiber + Vektoren (Cache-Invalidierung)."""
    h = hashlib.sha256()
    h.update(driver_src.encode("utf-8"))
    h.update(b"\x00")
    h.update(vectors_txt.encode("utf-8"))
    return h.hexdigest()


def _build_reference(task_dir: Path, driver_src: str, gpr_name: str,
                     vectors_txt: str) -> tuple[str | None, str]:
    """M12: Referenz-Ausgabe einmalig bauen und laufen lassen.

    Liefert (stdout, error). Nur der Build/Ausfuehrung der SOLUTION.
    """
    task_id = task_dir.name
    with tempfile.TemporaryDirectory(prefix=f"oracle_{task_id}_") as tmp:
        ws_ref = Path(tmp) / "ref"
        shutil.copytree(task_dir / "solution", ws_ref)
        # gpr des Task-Workspaces nachziehen (Projektdatei gehoert zum Build)
        for g in task_dir.glob("*.gpr"):
            shutil.copy2(g, ws_ref / g.name)
        ok, out, err = _build_and_run(ws_ref, driver_src, gpr_name, vectors_txt)
        if not ok:
            return None, f"Oracle-Build fehlgeschlagen: {err}"
        return out, ""


def check_behavior(task_dir: Path, candidate_ws: Path) -> BehaviorResult:
    """Differential Test: Kandidat vs. Musterloesung, gleiche Vektoren."""
    task_id = task_dir.name
    res = BehaviorResult(task_id=task_id, ran=False, compile_ok=False, vectors=0)
    if not _has_oracle(task_dir):
        return res  # Task ohne Oracle -> behave-Kanal inaktiv, kein Fehler
    drv_path = resolve_driver(task_dir)
    driver_src = drv_path.read_text(encoding="utf-8")
    # M12: Vektor-Datei — .txt (Zeilenformat, 1:1 als stdin) primaer,
    # .json als Legacy-Alias (Inhalt wird genauso durchgereicht).
    vec_file = task_dir / "oracle_vectors.txt"
    if not vec_file.exists():
        vec_file = task_dir / "oracle_vectors.json"
    if not vec_file.exists():
        res.error = ("oracle_driver.ada vorhanden, aber weder "
                     "oracle_vectors.txt noch oracle_vectors.json")
        return res
    vectors_txt = vec_file.read_text(encoding="utf-8")
    try:
        res.vectors = len([l for l in vectors_txt.splitlines() if l.strip()])
    except Exception:  # noqa: BLE001
        res.vectors = 0
    res.fingerprint = _oracle_fingerprint(
        drv_path.name + "|" + driver_src, vectors_txt)
    res.ran = True

    # 1) Oracle: Referenz-Ausgabe — M12 mit Cache (oracle_expected.txt)
    #    Header-Zeile '#fp=<sha256>' enthaelt den Fingerprint ueber Treiber+
    #    Vektoren; Aenderungen an beiden invalidieren den Cache automatisch.
    gpr_name = "oracledriver.gpr"
    cache_file = task_dir / "oracle_expected.txt"
    out_ref: str | None = None
    cached = False
    if cache_file.exists():
        lines = cache_file.read_text(encoding="utf-8").splitlines()
        if lines and lines[0].startswith("#fp="):
            stored_fp = lines[0][4:].strip()
            body = "\n".join(lines[1:])
            if stored_fp == res.fingerprint:
                out_ref = body
                cached = True
    if out_ref is None:
        out_ref, err_ref = _build_reference(
            task_dir, driver_src, gpr_name, vectors_txt)
        if out_ref is None:
            res.error = err_ref
            res.compile_ok = False
            return res
        # M12: frische Referenzausgabe in den Cache schreiben (inkl.
        # Fingerprint-Header), damit kuenftige Laeufe den Neubau sparen.
        try:
            cache_file.write_text(
                f"#fp={res.fingerprint}\n{out_ref}", encoding="utf-8")
        except OSError:
            pass  # Cache ist Optimierung, kein Korrektheitsmerkmal
    res.cached = cached

    # 2) Kandidat
    with tempfile.TemporaryDirectory(prefix=f"cand_{task_id}_") as tmp:
        ws_cand = Path(tmp) / "cand"
        shutil.copytree(candidate_ws, ws_cand)
        ok_c, out_c, err_c = _build_and_run(
            ws_cand, driver_src, "oracledriver.gpr", vectors_txt)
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
