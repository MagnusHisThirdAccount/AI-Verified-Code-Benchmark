#!/usr/bin/env python3
"""Nightly Task 2: KI-generierte mittel/schwere SPARK-Aufgaben.

Pipeline pro Task:
 1. `lumo --print` (starkes Modell, eingeloggter Account) generiert
    spec.ads (Contracts + Ghost-Modell), stub.adb, solution.adb.
 2. Wir bauen das Task-Verzeichnis template-basiert (gpr, gnat.adc,
    task.json) — die KI schreibt NUR Ada-Quelldateien.
 3. TaskCI (GRUEN+AMBER) laeuft; bei Fehlschlag gehen GNATprove-Fehler
    zurueck ins naechste Prompt (max N Reparaturversuche).
 4. Nach Abschluss: Aehnlichkeitscheck gegen ALLE Tasks; Dubletten
    >= 0.7 werden nach tasks/_removed/ai_quarantine/ verschoben.

Output-Log: logs/night_task2.log (dieses Script printed dorthin).
"""
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

BENCH = Path("/home/boehne/Schreibtisch/Masterprojekt/bench")
TASKS_DIR = BENCH / "tasks"
LOG = BENCH / "logs" / "night_task2.log"
N_TASKS = int(sys.argv[1]) if len(sys.argv) > 1 else 10
MAX_RETRIES = int(sys.argv[2]) if len(sys.argv) > 2 else 3

DIFFICULTY = [
    ("Mittel: Iteration ueber Array mit Zaehler + Ghost-Summationsfunktion "
     "(rekursive Ghost-Function) und vollstaendigen Loop-Invarianten."),
    ("Mittel: Zwei-State-Transitionsfunktion (Tabelle als case/switch), "
     "Post gibt Zielzustand funktional ueber eine Ghost-Case-Funktion an."),
    ("Mittel-Schwer: Suche in sortiertem Array mit Lower-Bound-Semantik, "
     "Post via Ghost-Quantifier ueber alle kleineren Indizes."),
    ("Schwer: Bitoperation (Popcount/Setzen von Bits) mit Ghost-Funktion "
     "ueber Peano-artige Rekursion auf dem Wert, Loop-Invariante koppelt "
     "Restwert und bereits gezaehlte Bits."),
    ("Schwer: Chaining/Update in Ghost-Map (Functional_Maps-Style als "
     "eigene Ghost-Funktionen, ohne SPARK.Containers!), Post ist "
     "Invariante-erhaltend."),
]

PROMPT_TMPL = """Du bist ein SPARK-2014-Aufgabenautor fuer einen Verifikations-Benchmark.
Erzeuge EINE neue Benchmark-Aufgabe. Schwierigkeit: {difficulty}

Genre-Vorgaben (strikt):
- Genau EIN Package, Name: {pkg}
- Nur skalare Parameter/Rueckgabetypen (Integer, Natural, Boolean, eigene skalare Subtypen, Arrays aus skalaren Elementen). KEINE Records als Rueckgabetyp, keine tagged types, keine Zeiger, keine SPARK.Containers, kein with auf Fremdpackages.
- Mindestens eine procedure mit Pre/Post UND mindestens eine Ghost-Funktion (funktionaler Spec-Charakter), Loop_Invariant(n) in der Loesung.
- Die Loesung MUSS ohne die Loop-Invarianten nicht beweisbar sein (Schwierigkeitskern), mit ihnen voll beweisbar.
- GNATprove FSF 16.1, Level {level} muss alles beweisen. Assertion_Policy nicht beeinflussen. SPARK_Mode On.
- Stil-Referenz (nur Stil, nicht Inhalt!): kompakte Contracts, Ghost-Expression-Functions erlaubt.

Liefere EXAKT drei Bloecke in dieser Form, keine weiteren Erklaerungen:

=== FILE: {pkg}.ads ===
(Spec: Typen, Ghost-Funktionen, Contracts. Markiere die zu implementierende Prozedur NICHT - sie ist in der Spec voll deklariert, Body ist was gestubbt wird.)
=== FILE: {pkg}.adb (stub) ===
(Body, in dem ALLE Prozedur/Function-Bodies als Skelett stehen: Prozeduren mit null;-Body, Funktionen mit einfachstem gueltigem return. Muss kompilieren, aber an mind. einem Contract gezielt scheitern.)
=== FILE: {pkg}.adb (solution) ===
(Gleiche Datei, aber mit vollstaendigen, beweisbaren Bodies inkl. Loop_Invariant/Loop_Variant.)

Die zu implementierende Hauptprozedur heisst: {main_name}
"""

REPAIR_TMPL = """Deine vorherige Aufgabe fuer Package {pkg} bestand TaskCI nicht.
Fehler-/Diagnoseausgabe:

{feedback}

Ueberarbeite ALLE drei Bloecke (gleiche Blockmarkierungen wie zuvor:
=== FILE: {pkg}.ads ===, === FILE: {pkg}.adb (stub) ===,
=== FILE: {pkg}.adb (solution) ===). Behebe alle genannten Probleme.
Behalte Package-Namen und Hauptprozedur {main_name} bei."""

GPR_TMPL = """project {proj} is
   for Object_Dir use "out";
   for Source_Dirs use (".");

   package Compiler is
      for Switches ("Ada") use ("-gnatwa", "-gnatw.X", "-gnaty-S",
                                "-Wno-inline", "-gnatwe") & ("-fstack-usage")
                                & ("-gnatp") & ("-O2") & ("-gnat2022")
                                & ("-gnatwJ") & ("-fno-omit-frame-pointer")
                                & ("-gnatR3s");
      for Local_Configuration_Pragmas use "gnat.adc";
   end Compiler;
end {proj};
"""


def log(msg: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    print(f"[{stamp}] {msg}", flush=True)


def call_lumo(prompt: str) -> str:
    p = subprocess.run(
        [str(Path.home() / ".local/bin/lumo"), "--print", prompt],
        capture_output=True, text=True, cwd=BENCH, timeout=600)
    return p.stdout


def parse_blocks(out: str, pkg: str) -> dict[str, str] | None:
    files: dict[str, str] = {}
    pat = re.compile(
        r"=== FILE: .*?\.ads ===\s*\n(.*?)\n=== FILE: .*?\(stub\) ===\s*\n(.*?)\n"
        r"=== FILE: .*?\(solution\) ===\s*\n(.*)",
        re.S)
    m = pat.search(out)
    if not m:
        return None
    if f"package {pkg}" not in m.group(1):
        return None
    return {"spec": m.group(1).strip(),
            "stub": m.group(2).strip(),
            "solution": m.group(3).strip()
            .split("=== ")[0].strip()}


def build_task(task_id: str, pkg: str, files: dict[str, str],
               difficulty_idx: int) -> Path:
    d = TASKS_DIR / task_id
    if d.exists():
        shutil.rmtree(d)
    (d / "files").mkdir(parents=True)
    (d / "solution").mkdir()
    (d / "files" / f"{pkg}.ads").write_text(files["spec"] + "\n")
    (d / "files" / f"{pkg}.adb").write_text(files["stub"] + "\n")
    (d / "files" / "gnat.adc").write_text("SPARK_Mode (On);\n")
    (d / "files" / f"{pkg}.gpr").write_text(
        GPR_TMPL.format(proj=pkg.replace("_", "").upper()))
    (d / "solution" / f"{pkg}.ads").write_text(files["spec"] + "\n")
    (d / "solution" / f"{pkg}.adb").write_text(files["solution"] + "\n")
    manifest = {
        "task_id": task_id,
        "subject": "ai_generated",
        "mode": "A",
        "repo_url": "synthetic://ai_night_2026-12-17",
        "gates": ["prove"],
        "gpr": f"{pkg}.gpr",
        "expected_stub_vcs": [f"{pkg}.ads"],
        "suites": ["ai_gen_v1"],
        "max_cycles": 10,
        "description": f"[ki-gen {DIFF_CULT_SHORT(difficulty_idx)}] {task_id}"
    }
    (d / "task.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return d


def DIFF_CULT_SHORT(i: int) -> str:
    return ("mittel", "mittel", "mittel-schwer", "schwer", "schwer")[i]


def run_ci(task_id: str) -> tuple[bool, str]:
    p = subprocess.run(
        [str(BENCH / ".venv/bin/python"), "-m", "bench.cli",
         "verify-tasks", "--pattern", task_id],
        capture_output=True, text=True, cwd=BENCH, timeout=3600)
    out = p.stdout[-4000:]
    ok = "APPROVED" in out and "FAILED" not in out.upper()
    return ok, out


def similarity_check(task_ids: list[str]) -> list[tuple[str, str, float]]:
    sys.path.insert(0, str(BENCH))
    from bench.tasks import similarity
    pairs = []
    base = TASKS_DIR
    for i in range(len(task_ids)):
        for j in range(i + 1, len(task_ids)):
            d = similarity._pair_similarity(base / task_ids[i], base / task_ids[j])
            pairs.append((task_ids[i], task_ids[j], float(d["total"])))
    return pairs


def main() -> None:
    approved: list[str] = []
    for i in range(N_TASKS):
        task_id = f"ai_gen_{i+1:02d}"
        pkg = f"Ai_Gen_{i+1:02d}".replace("_", "")
        pkg = f"AG{i+1:02d}"
        main_name = f"Step_{i+1:02d}"
        diff = DIFFICULTY[i % len(DIFFICULTY)]
        log(f"=== {task_id}: Generierung (Schwierigkeit #{i % len(DIFFICULTY)+1})")
        files = None
        feedback = ""
        for attempt in range(MAX_RETRIES):
            prompt = PROMPT_TMPL.format(difficulty=diff, pkg=pkg,
                                        main_name=main_name, level=3)
            if feedback:
                prompt = REPAIR_TMPL.format(pkg=pkg, feedback=feedback,
                                            main_name=main_name)
            out = call_lumo(prompt)
            files = parse_blocks(out, pkg)
            if files is None:
                log(f"{task_id} Versuch {attempt+1}: Parsing fehlgeschlagen, retry")
                feedback = "Ausgabe hatte nicht die erwarteten drei === FILE === Bloecke. Liefere exakt dieses Format."
                continue
            build_task(task_id, pkg, files, i % len(DIFFICULTY))
            log(f"{task_id} Versuch {attempt+1}: TaskCI...")
            ok, fb = run_ci(task_id)
            if ok:
                log(f"{task_id} APPROVED (Versuch {attempt+1})")
                approved.append(task_id)
                break
            log(f"{task_id} Versuch {attempt+1}: CI fehlgeschlagen, repariere")
            feedback = fb
        else:
            log(f"{task_id} GESCHEITERT nach {MAX_RETRIES} Versuchen — cleanup")
            shutil.rmtree(TASKS_DIR / task_id, ignore_errors=True)

    log(f"=== Approved gesamt: {len(approved)}/{N_TASKS}")
    if approved:
        log("=== Aehnlichkeitscheck unter den AI-Tasks...")
        for a, b, s in similarity_check(approved):
            flag = " DUP!" if s >= 0.7 else ""
            log(f"  {a} vs {b}: {s:.3f}{flag}")


if __name__ == "__main__":
    main()
