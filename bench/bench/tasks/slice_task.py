"""Task-Slicer (M8): schneidet halbautomatisch Benchmark-Tasks aus dem
Upstream-Repo (Tobias' Projekte, gepinnter Commit abc5a47).

Pipeline pro Kandidat (Mode A: Spec = Tobias = ground truth, nur Body stubben):

  1. Closure     : with-Abhaengigkeiten rekursiv aufloesen
  2. Scaffold    : files/ + solution/ anlegen (Upstream-Dateien 1:1),
                   GPR aus Template, gnat.adc (SPARK_Mode On), task.json-Geruest
  3. Stub        : GENAU EIN Subprogramm im Body durch kompilierenden
                   Skelett-Body ersetzen (Prozedur: null;, Funktion: Default-
                   Return). Rest bleibt 1:1 => M7-Pattern.
  4. CI-Loop     : TaskCI laufen lassen; unproved-VC-Dateien aus dem AMBER-Run
                   automatisch als expected_stub_vcs ins Manifest schreiben;
                   Vakuum-Gruen/no-checks = Problem-Report (Kandidat ungeeignet).
  4b. Dup-Gate   : M14 Fail-Fast — VOLLSTAENDIGE M9-Aehnlichkeitsmetrik gegen
                   alle bestehenden Tasks, BEVOR ein einziger GNATprove-Lauf
                   Geld kostet. total >= DUP_HARD (0.9) = Abbruch + Cleanup
                   (das ist exakt die Merge-Klasse aus M9: put_u24/put_u32 =
                   0.96, hashmap-Tripel = 1.0); 0.7 <= total < 0.9 = Warnung,
                   Task wird gebaut, aber im Report markiert.
  5. Report      : extraction.md-Geruest mit Prefill.

Bewusst NICHT automatisiert (Entscheidungen, keine Mechanik):
  - plausible Falsch-Mutation des Stubs (manuell, danach TaskCI erneut)
  - broken_solution/ (manuell)
  - Freeze/Doku (Review-Akt)

Aufruf (CLI):
  python -m bench.cli slice-task --project ikev2 --subprogram Get_U16 \
      --task-id ikev2_wire_get_u16
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from bench import ROOT
from bench.tasks.registry import TASKS_DIR, MANIFEST_NAME
from bench.verify import gnatprove as gp

UPSTREAM = ROOT.parent / "experimental-agentic-verified-software"

# M14 Fail-Fast: Aehnlichkeitsgrenzen (kalibriert an M9: Fast-Dubletten
# liegen bei total >= 0.9, klare Cross-Subject-Paare unter 0.2).
DUP_HARD = 0.9
DUP_WARN = 0.7

GPR_TEMPLATE = """\
project {name}
is
   for Object_Dir use "out";
   for Source_Dirs use (".");

   package Compiler is
      for Switches ("Ada") use
        ("-gnatwa", "-gnatw.X", "-gnaty-S", "-Wno-inline", "-gnatwe")
        & ("-fstack-usage")
        & ("-gnatp")
        & ("-O2")
        & ("-gnat2022")
        & ("-gnatwJ")
        & ("-fno-omit-frame-pointer")
        & ("-gnatR3s");
      for Local_Configuration_Pragmas use "gnat.adc";
   end Compiler;
end {name};
"""

GNAT_ADC = "pragma SPARK_Mode (On);\n"


# ----------------------------------------------------------------------------
# Ada-Mini-Parser: Subprogramm-Body heraustrennen
# ----------------------------------------------------------------------------

_DECL_RE = re.compile(
    r"^\s*(?:(?:not\s+)?overriding\s+)?"      # [not] overriding
    r"(procedure|function)\s+(\w+)",
    re.IGNORECASE,
)
_WITH_RE = re.compile(r"^\s*with\s+([\w.]+)", re.MULTILINE)


def _strip_comment(line: str) -> str:
    """Abschnitt hinter -- entfernen (naive String-Literal-Ignoranz; im
    Upstream-Stil kommen '--' in Strings praktisch nicht vor)."""
    return line.split("--", 1)[0]


def _find_body_block(text: str, subprogram: str) -> tuple[int, int] | None:
    """(start, ende_exkl) des Body-Blocks von <subprogram> in <text>.

    Strategie: Zeile finden, die 'procedure/function <subprogram>' beginnt;
    dann die zugehoerige Abschlusszeile 'end <subprogram>;' suchen. Innere
    Bloecke (innere Prozeduren, declare) koennen kein 'end <subprogram>;'
    erzeugen, da der Name eindeutig ist —匹配 auf 'end <name>;' am Zeilenende
    reicht deshalb (Klammerbalanz entfaellt).
    """
    lines = text.splitlines(keepends=True)
    start = None
    for i, ln in enumerate(lines):
        m = _DECL_RE.match(ln)
        if m and m.group(2).lower() == subprogram.lower():
            start = i
            break
    if start is None:
        return None

    end_re = re.compile(
        rf"^\s*end\s+{re.escape(subprogram)}\s*;",
        re.IGNORECASE,
    )
    for j in range(start + 1, len(lines)):
        if end_re.match(lines[j]):
            return start, j + 1
    return None


def _make_skeleton(block: str, subprogram: str) -> str:
    """Aus dem Original-Body-Block einen kompilierenden Skelett-Body bauen.

    Kopf (Deklarationsteil bis einschliesslich der 'is'-Zeile) bleibt 1:1;
    der Rest (lokale Deklarationen + Anweisungen) entfaellt:
      Prozedur  -> 'begin null;'
      Funktion  -> 'begin return <Typ>'First;' (falls skalar)
                   bzw. kleinsten Default; bei Nicht-Skalar-Typen versagt
                   der Slicer bewusst (String/Array-Returns von Hand).
    """
    lines = block.splitlines(keepends=True)
    head: list[str] = []
    is_seen = False
    for ln in lines:
        stripped = _strip_comment(ln)
        if not is_seen:
            head.append(ln)
            # Der Kopf endet mit '<...> is'. Innerhalb der Parameterliste
            # stehen '(' offen und ';': deshalb zaehlt 'is' nur, wenn die
            # Klammern der Zeile balanciert sind und die Zeile (ohne
            # Kommentar) auf 'is' endet.
            if stripped.count("(") - stripped.count(")") <= 0 \
                    and re.search(r"\bis\s*$", stripped, re.IGNORECASE):
                is_seen = True
            continue
        break
    if not is_seen:
        raise ValueError("kein 'is' im Body-Kopf gefunden (Parser-Grenze)")

    head_txt = "".join(head)
    if re.search(r"\bfunction\b", head_txt, re.IGNORECASE):
        m = re.search(r"\breturn\s+([\w.]+)\s*(?:;|\s+is\b|\s*\()", head_txt,
                      re.IGNORECASE)
        if m is None:
            m = re.search(r"\breturn\s+([\w.]+)", head_txt, re.IGNORECASE)
        if m is None:
            raise ValueError("Rueckgabetyp im Funktionskopf nicht erkannt")
        ret_type = m.group(1)
        stub = (head_txt
                + "\n   begin\n      return " + ret_type + "'First;\n"
                + "   end " + subprogram + ";\n")
    else:
        stub = head_txt + "\n   begin\n      null;\n   end " + subprogram + ";\n"
    return stub


_KNOWN_NONSCALAR_TYPES = re.compile(
    r"'First|record|array|\bString\b|\bByte_Buffer\b|\bByte_Array\b|"
    r"\bToken\b|\bElement\b|\bReply_Packet\b|\bMessage\b",
    re.IGNORECASE,
)


def _is_scalar_candidate(ret_type: str, closure_text: str) -> bool:
    """True, wenn 'T'First' fuer den Rueckgabetyp kompiliert & beweisbar ist.

    Skalar (Integer/Enum/Modular): ja. Record/Array/String: nein — der
    Skelett-Return muesste anders gebaut werden; der Slicer lehnt ab, damit
    solche Tasks von Hand geschnitten werden (bewusste Grenze).
    """
    if _KNOWN_NONSCALAR_TYPES.search(ret_type):
        return False
    m = re.search(rf"type\s+{re.escape(ret_type)}\b[^;]*\b(record|array)\b",
                  closure_text, re.IGNORECASE)
    return m is None


# ----------------------------------------------------------------------------
# Closure-Aufloesung
# ----------------------------------------------------------------------------

# Bekannte Cross-Projekt-Abhaengigkeiten (Root-Unit -> fremdes src/-Verzeichnis)
_CROSS_DEPS: dict[str, Path] = {}


def _register_cross_deps() -> None:
    """Root-Units, die in mehreren Projekten vorkommen, zuordnen.

    Praezedenz: Eigenes Projekt zuerst (wird vom Aufrufer durchgereicht);
    hier nur die bekannten Fremdbeziehungen:
      spark   -> crypto-lib/src    (SPARK.Crypto aus crypto-lib)
      spark   -> json/src          (SPARK.JSON aus json)  [Kontext-abhaengig]
    -> deshalb konfigurierbar ueber insert_project().
    """
    pass


def _unit_files(unit: str, search_dirs: list[Path]) -> list[Path]:
    """Unit-Name -> Spec/Body-Dateien. Sucht in search_dirs (Reihenfolge =
    Praezedenz). Child-Units (A.B) heissen a-b.ads|adb; Parent-Units
    (A, A.B) werden implizit mitgeliefert (benoetigt fuer kind-visibility)."""
    out: list[Path] = []
    parts = unit.lower().split(".")
    # alle Praefix-Units: A, A.B, A.B.C ...
    for k in range(len(parts), 0, -1):
        stem = "-".join(parts[:k])
        for sd in search_dirs:
            added = False
            for ext in (".ads", ".adb"):
                p = sd / (stem + ext)
                if p.exists():
                    out.append(p)
                    added = True
            if added:
                break
    return out


def resolve_closure(entry_spec: Path, own_src: Path,
                    extra_srcs: list[Path] | None = None) -> list[Path]:
    """Rekursiv alle Units einsammeln, die (transitiv) gebraucht werden.

    own_src = src/ des Projekts, in dem geschnitten wird (Praezedenz 1).
    extra_srcs = zusaetzliche Suchpfade in Praezedenz-Reihenfolge, z.B.
    [crypto-lib/src] wenn das Projekt SPARK.Crypto benutzt.
    Unbekannte Units (Interfaces, Ada.*) werden stillschweigend ignoriert
    (GNAT-Basis).
    """
    search_dirs = [own_src] + list(extra_srcs or [])
    todo_units: set[str] = set()
    done: set[str] = set()
    files: dict[str, list[Path]] = {}

    def add_unit(unit: str) -> None:
        u = unit.lower()
        if u in done:
            return
        done.add(u)
        fl = _unit_files(unit, search_dirs)
        if not fl:
            return  # Ada/System/Interfaces: GNAT-eigen
        files[u] = fl
        for f in fl:
            # with-Klauseln in Spec UND Body folgen (Bodies brauchen ihre
            # Deps zum Kompilieren; gefunden bei ssh_server, M8)
            for dep in _WITH_RE.findall(f.read_text(errors="ignore")):
                add_unit(dep)
        # Implizite Parent-Units: SPARK.JSON.Escape braucht spark-json.ads +
        # spark.ads zum Kompilieren, obwohl es KEINE with-Klausel gibt.
        parts = u.split(".")
        for k in range(len(parts) - 1):
            add_unit(".".join(parts[:k + 1]))

    txt = entry_spec.read_text(errors="ignore")
    # Entry-Unit selbst registrieren: ihre Parent-Units (spark-json.ads,
    # spark.ads) sind implizit benoetigt, auch ohne with-Klausel in der
    # Entry-Spec (gefunden bei json_escape_unescape, M8).
    stem = entry_spec.stem.lower()          # spark-json-escape -> spark.json.escape
    add_unit(stem.replace("-", "."))
    for dep in _WITH_RE.findall(txt):
        add_unit(dep)

    ordered: list[Path] = []
    seen: set[Path] = set()
    for u in sorted(files):
        for f in files[u]:
            if f not in seen:
                seen.add(f)
                ordered.append(f)
    return sorted(ordered)


# ----------------------------------------------------------------------------
# Slicer
# ----------------------------------------------------------------------------

@dataclass
class SliceResult:
    task_dir: Path
    closure: list[str] = field(default_factory=list)
    stubbed_file: str = ""
    stubbed_subprogram: str = ""
    ci_report: dict = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    # M14: Aehnlichkeits-Gate-Ergebnis (None = Gate lief nicht / deaktiviert)
    sim_gate: dict | None = None


def _duplicate_gate(res: SliceResult, files_dir: Path) -> dict | None:
    """M14 Fail-Fast: volle M9-Metrik gegen alle bestehenden Tasks.

    Lueftet NACH Scaffold+Stub, VOR jeder GNATprove-Kalibrierung. Rechnet
    exakt dieselbe Gewichtung wie similarity.analyze (0.5*ws + 0.4*sol +
    0.1*meta), damit die Grenzwerte direkt an die M9-Kalibrierung
    (put_u24/put_u32 = 0.96, hashmap-Tripel = 1.0) andocken.

    Rueckgabe: {"worst_total", "nearest", "hard", "warnings"} oder None,
    wenn keine Vergleichsbasis existiert (erster Task) oder die Metrik
    fehlschlaegt (best-effort: Gate soll nie den Slicer blockieren).
    """
    from bench.tasks.similarity import (
        workspace_similarity, solution_similarity, meta_similarity,
    )

    try:
        others = sorted(
            d for d in TASKS_DIR.iterdir()
            if d.is_dir() and (d / MANIFEST_NAME).exists()
        )
    except OSError:
        return None
    if not others:
        return None

    cand_ws = {}
    cand_sol = {}
    try:
        from bench.tasks.similarity import _file_tokens
        cand_ws = _file_tokens(files_dir)
        cand_sol = _file_tokens(res.task_dir / "solution")
    except Exception:
        return None  # keine Token-Basis -> Gate still deaktiviert

    worst: dict | None = None
    warnings: list[dict] = []
    for other in others:
        try:
            ws = workspace_similarity(
                cand_ws, _file_tokens(other / "files"))
            sol = solution_similarity(
                cand_sol, _file_tokens(other / "solution"))
            meta = meta_similarity(res.task_dir, other)
        except Exception:
            continue  # korrupte Nachbardaten: Paar ueberspringen
        total = 0.5 * ws + 0.4 * sol + 0.1 * meta
        score = {"a": res.task_dir.name, "b": other.name,
                 "total": round(total, 3)}
        if worst is None or total > worst["total"]:
            worst = score
        if total >= DUP_WARN:
            warnings.append(score)

    if worst is None:
        return None
    return {
        "worst_total": worst["total"],
        "nearest": worst,
        "hard": worst["total"] >= DUP_HARD,
        "warnings": sorted(warnings, key=lambda s: -s["total"]),
    }


def _upstream_commit() -> str:
    out = subprocess.run(
        ["git", "-C", str(UPSTREAM), "rev-parse", "--short", "HEAD"],
        capture_output=True, text=True, check=True)
    return out.stdout.strip()


def _gpr_ident(task_id: str) -> str:
    return "".join(w.capitalize() for w in re.split(r"_+", task_id))


def slice_task(
    project: str,
    subprogram: str,
    task_id: str,
    *,
    spec_file: str | None = None,       # relativ zu <project>/src
    extra_srcs: list[Path] | None = None,
    max_cycles: int = 10,
    prove_level: int | None = None,
    suite: str = "upstream_v3",
    run_ci: bool = True,
    force: bool = False,
) -> SliceResult:
    res = SliceResult(task_dir=TASKS_DIR / task_id)

    if res.task_dir.exists() and not force:
        raise FileExistsError(f"{res.task_dir} existiert schon (--force)")
    project_src = UPSTREAM / project / "src"
    if not project_src.is_dir():
        raise FileNotFoundError(f"Projekt {project} nicht im Upstream")

    # Ziel-Datei: Spec, in der das Subprogramm deklariert ist
    spec_rel = spec_file
    if spec_rel is None:
        hits = [p for p in sorted(project_src.glob("*.ads"))
                if re.search(rf"\b(procedure|function)\s+{subprogram}\b",
                             p.read_text(errors="ignore"))]
        if len(hits) != 1:
            raise ValueError(
                f"Subprogramm {subprogram}: {len(hits)} Spec-Treffer "
                f"{[p.name for p in hits]} -- bitte --spec-file angeben")
        spec_rel = hits[0].name
    spec_path = project_src / spec_rel
    body_path = spec_path.with_suffix(".adb")
    if not body_path.exists():
        raise FileNotFoundError(f"Kein Body zu {spec_rel}")

    # 1. Closure (Cross-Deps automatisch: Units, die das eigene src/ nicht
    #    kennt, werden in allen anderen Projekt-src/ gesucht)
    all_srcs: list[Path] = extra_srcs or []
    if not all_srcs:
        for p in sorted(UPSTREAM.iterdir()):
            if p.is_dir() and (p / "src").is_dir() and p != UPSTREAM / project:
                all_srcs.append(p / "src")
    closure = resolve_closure(spec_path, project_src, all_srcs)

    # Ziel-Dateipaar immer rein
    for f in (spec_path, body_path):
        if f not in closure:
            closure.append(f)
    closure = sorted(set(closure))
    res.closure = [p.name for p in closure]

    # 2. Scaffold: solution/ = 1:1 Upstream, files/ = Kopie (wird gestubbt)
    sol_dir = res.task_dir / "solution"
    files_dir = res.task_dir / "files"
    sol_dir.mkdir(parents=True)
    for f in closure:
        shutil.copy2(f, sol_dir / f.name)
    shutil.copytree(sol_dir, files_dir)

    # 3. Stub: GENAU EIN Subprogramm im Ziel-Body skelettieren
    body_text = (files_dir / body_path.name).read_text(encoding="utf-8")
    loc = _find_body_block(body_text, subprogram)
    if loc is None:
        raise ValueError(
            f"Body von {subprogram} in {body_path.name} nicht gefunden")
    start, end = loc
    block = "".join(body_text.splitlines(keepends=True)[start:end])
    stub_block = _make_skeleton(block, subprogram)
    if re.search(r"\bfunction\b", stub_block, re.IGNORECASE):
        m = re.search(r"\breturn\s+([\w.]+)", stub_block, re.IGNORECASE)
        closure_txt = "\n".join(
            (files_dir / f).read_text(errors="ignore")
            for f in res.closure if f.endswith(".ads"))
        if m and not _is_scalar_candidate(m.group(1), closure_txt):
            raise ValueError(
                f"Funktion {subprogram}: Rueckgabetyp {m.group(1)} ist "
                f"vermutlich nicht skalar — Skelett-'First' unbrauchbar; "
                f"diesen Task von Hand schneiden")
    lines = body_text.splitlines(keepends=True)
    new_body = "".join(lines[:start]) + stub_block + "".join(lines[end:])
    (files_dir / body_path.name).write_text(new_body, encoding="utf-8")
    res.stubbed_file = body_path.name
    res.stubbed_subprogram = subprogram

    # 4. GPR + gnat.adc + Manifest
    gpr_name = f"{task_id}.gpr"
    (files_dir / gpr_name).write_text(
        GPR_TEMPLATE.format(name=_gpr_ident(task_id)), encoding="utf-8")
    (files_dir / "gnat.adc").write_text(GNAT_ADC, encoding="utf-8")

    # 4b. M14 Dup-Gate: volle M9-Metrik gegen alle bestehenden Tasks,
    #     BEVOR irgendein GNATprove-Lauf Geld kostet. Hard-Dublette ->
    #     Abbruch + komplettes Aufräumen des Scaffolds.
    sim_gate = _duplicate_gate(res, files_dir)
    res.sim_gate = sim_gate
    if sim_gate is not None and sim_gate["hard"]:
        nearest = sim_gate["nearest"]
        shutil.rmtree(res.task_dir, ignore_errors=True)
        raise ValueError(
            f"Dup-Gate: {task_id} ist eine Fast-Dublette von "
            f"{nearest['b']} (total={sim_gate['worst_total']}, "
            f"Grenze {DUP_HARD}) — Kandidat abgelehnt, bevor TaskCI "
            f"lief. Unterverzeichnis entfernt.")

    manifest = {
        "task_id": task_id,
        "subject": project,
        "mode": "A",
        "repo_url": str(UPSTREAM / project),
        "upstream_commit": _upstream_commit(),
        "protected_files": [spec_path.name],
        "gates": ["prove"],
        "gpr": gpr_name,
        "expected_stub_vcs": [],
        "suites": [suite],
        "max_cycles": max_cycles,
        "description": (
            f"{subprogram} aus {project}/src/{spec_rel}: Body wiederherstellen, "
            f"bis GNATprove ohne unproved Checks durchlaeuft. "
            f"Spec (Tobias, abc5a47) ist ground truth."),
    }
    if prove_level is not None:
        manifest["prove_level"] = prove_level
    (res.task_dir / MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")

    # 5. extraction.md-Geruest
    (res.task_dir / "extraction.md").write_text(
        _extraction_md(task_id, project, spec_rel, subprogram,
                       res.closure, stub_block, sim_gate),
        encoding="utf-8")

    # 6. CI-Loop: GRUEN/AMBER messen, expected_stub_vcs kalibrieren
    if run_ci:
        _ci_calibrate(res)

    return res


def _ci_calibrate(res: SliceResult) -> None:
    """TaskCI-artige Pruefung: GRUEN (solution), dann AMBER-Kalibrierung.

    Schreibt bei bestandenem AMBER die gemessenen unproved-VC-Dateien als
    expected_stub_vcs ins Manifest (statt zu raten) und wiederholt den
    AMBER-Check einmal mit dem aktualisierten Manifest.
    """
    from bench.tasks.ci import verify_task
    rep = verify_task(res.task_dir)
    res.ci_report = {
        "status": rep.status,
        "problems": list(rep.problems),
        "details": rep.details,
    }

    if rep.amber_ok:
        vc_files = _measure_unproved_files(res)
        manifest_path = res.task_dir / MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["expected_stub_vcs"] = sorted(set(vc_files))
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        rep2 = verify_task(res.task_dir)
        res.ci_report = {
            "status": rep2.status,
            "problems": list(rep2.problems),
            "details": rep2.details,
        }
    if res.ci_report["status"] != "approved":
        res.problems.extend(res.ci_report["problems"])


def _measure_unproved_files(res: SliceResult) -> list[str]:
    """AMBER-Workspace aufbauen und unproved-VC-Dateien direkt messen."""
    from bench.tasks.registry import load_task
    from bench.tasks.ci import _mk_workspace, _prove
    spec = load_task(res.task_dir)
    ws = _mk_workspace(spec)
    try:
        pr = _prove(spec, ws)
        return sorted({m["file"] for m in pr.messages
                       if m.get("kind") == "unproved"})
    finally:
        shutil.rmtree(ws, ignore_errors=True)


def _extraction_md(task_id: str, project: str, spec_rel: str,
                   subprogram: str, closure: list[str],
                   stub_block: str, sim_gate: dict | None = None) -> str:
    stub_preview = "\n".join(stub_block.splitlines()[:12])
    clos = "\n".join(f"- `{f}`" for f in closure)
    if sim_gate is None:
        sim_section = ("## Aehnlichkeits-Gate (M14)\n\n"
                       "nicht ausgefuehrt (keine Vergleichsbasis oder "
                       "deaktiviert).\n")
    elif sim_gate["warnings"]:
        w = ", ".join(f"{s['b']} ({s['total']})" for s in sim_gate["warnings"])
        sim_section = (
            "## Aehnlichkeits-Gate (M14)\n\n"
            f"WARNUNG: nahe Paare unterhalb der Hard-Grenze {DUP_HARD}: {w}. "
            f"Bewusst behalten, aber im Review pruefen.\n")
    else:
        sim_section = (
            "## Aehnlichkeits-Gate (M14)\n\n"
            f"bestanden: naechster Nachbar {sim_gate['nearest']['b']} mit "
            f"total={sim_gate['worst_total']} (< {DUP_WARN}).\n")
    return f"""\
# Extraction: {task_id}

**Upstream:** experimental-agentic-verified-software @ {_upstream_commit()}
**Quelle:** {project}/src/{spec_rel} (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `{subprogram}` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

{sim_section}
## Closure

{clos}

## Gestubbtes Subprogramm

`{subprogram}` — Original-Body entfernt, ersetzt durch:

```ada
{stub_preview}
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
"""
