"""Registry: laedt deklarative Task-Verzeichnisse aus bench/tasks/<task_id>/.

Seit M2 gilt: Eine Aufgabe ist ein Verzeichnis mit
    task.json       Manifest (task_id, subject, mode, protected_files, gpr, ...)
    files/          Workspace-Vorlage (kommt 1:1 in den Run-Workspace)
    solution/       Referenzloesung (nie Teil des Agent-Workspace; fuer CI)
    spec.md         nur bei mode B (Prosa-Spec)
    extraction.md   optional: wie der Task aus dem Upstream-Repo geschnitten wurde

Der Loader baut daraus TaskSpecs mit generischem Copy-Writer, berechnet einen
Inhalts-Hash (Fingerprint, KEIN RNG-Seed) und registriert alles in der DB
(tasks + Benchmark-Suiten laut "suites" im Manifest).

Alte Writer-basierte Tasks (examples/*) bleiben gueltig; die Registry nimmt
sie auf, wenn task.json "writer": "modul:function" angibt.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import shutil
from pathlib import Path
from typing import Callable

from bench import ROOT
from bench.models.task import TaskSpec

TASKS_DIR = ROOT / "tasks"

MANIFEST_NAME = "task.json"


def make_copy_writer(files_dir: Path) -> Callable[[Path], None]:
    """Generischer Writer: kopiert files/ 1:1 in den Run-Workspace."""

    def writer(ws: Path) -> None:
        shutil.copytree(files_dir, ws, dirs_exist_ok=True)

    return writer


def _load_writer(ref: str) -> Callable[[Path], None]:
    """"modulpfad:attr" -> Funktion (Legacy-Tasks mit eigenem Writer)."""
    modname, _, attr = ref.partition(":")
    mod = importlib.import_module(modname)
    fn = getattr(mod, attr)
    if not callable(fn):
        raise TypeError(f"writer {ref!r} ist nicht aufrufbar")
    return fn


def compute_task_hash(task_dir: Path) -> str:
    """SHA-256 ueber task.json (roh) + alle Dateien in files/, solution/, spec.md.

    Sortierte relative Pfade + Inhalt; Hash dient als Fingerprint zur
    Vergleichbarkeit von Runs, nicht als Zufalls-Seed.

    M9-Hinweis (14.12.): Scoring-Metadaten (family_id,
    family_representative) duerfen NIE in task.json stehen, weil das
    Manifest roh gehasht wird — sie liegen deshalb in der Sidecar-Datei
    family.json neben dem Manifest und beeinflussen den Hash nicht.
    """
    h = hashlib.sha256()
    manifest = task_dir / MANIFEST_NAME
    h.update(manifest.read_bytes())
    parts = [task_dir / "files", task_dir / "solution"]
    spec_md = task_dir / "spec.md"
    if spec_md.exists():
        parts.append(spec_md)
    for base in parts:
        for p in sorted(base.rglob("*")):
            if p.is_file():
                rel = p.relative_to(task_dir).as_posix()
                h.update(rel.encode("utf-8"))
                h.update(p.read_bytes())
    return h.hexdigest()


def load_task(task_dir: Path) -> TaskSpec:
    """Ein Task-Verzeichnis -> TaskSpec (writer wird live gebaut)."""
    manifest = json.loads((task_dir / MANIFEST_NAME).read_text(encoding="utf-8"))

    task_id = manifest["task_id"]
    if task_id != task_dir.name:
        raise ValueError(
            f"{task_dir}: task_id {task_id!r} != Verzeichnisname {task_dir.name!r}")

    files_dir = task_dir / "files"
    mode = manifest.get("mode", "A")
    if mode == "B":
        spec_prompt = (task_dir / "spec.md").read_text(encoding="utf-8")
    else:
        spec_prompt = manifest.get("spec_prompt")

    if "writer" in manifest:
        writer = _load_writer(manifest["writer"])
        if not files_dir.exists():
            files_dir = None  # Writer-basierter Task ohne files/
    else:
        if not files_dir.is_dir():
            raise FileNotFoundError(f"{task_dir}: files/ fehlt")
        writer = make_copy_writer(files_dir)

    return TaskSpec(
        task_id=task_id,
        subject=manifest.get("subject", task_id),
        repo_url=manifest.get("repo_url", ""),
        mode=mode,
        spec_prompt=spec_prompt,
        template_dir=files_dir,
        protected_files=list(manifest.get("protected_files", [])),
        max_cycles=int(manifest.get("max_cycles", 10)),
        model_hint=manifest.get("model_hint"),
        writer=writer,
        gpr=manifest.get("gpr", "toy.gpr"),
        description=manifest.get("description"),
        upstream_commit=manifest.get("upstream_commit"),
        prove_level=manifest.get("prove_level"),
        solution_dir=(task_dir / "solution") if (task_dir / "solution").is_dir() else None,
    )


def sync_db(task: TaskSpec, suites: list[str]) -> None:
    """Task + Suite-Zuordnung idempotent in die DB schreiben."""
    from bench import db
    db.register_task(task)
    for suite in suites:
        db.register_benchmark(suite)
        db.add_task_to_benchmark(suite, task.task_id)


def load_all(verbose: bool = False) -> dict[str, tuple[TaskSpec, str]]:
    """Alle Task-Verzeichnisse laden. Invalid-Tasks: Warnung + Skip.

    Rueckgabe: {task_id: (TaskSpec, task_hash)}. DB-Sync passiert hier
    zentral (einmal beim Laden, nicht pro Run).
    """
    registry: dict[str, tuple[TaskSpec, str]] = {}
    if not TASKS_DIR.is_dir():
        return registry
    for task_dir in sorted(TASKS_DIR.iterdir()):
        if not task_dir.is_dir() or not (task_dir / MANIFEST_NAME).exists():
            continue
        try:
            task = load_task(task_dir)
            task.validate()
            h = compute_task_hash(task_dir)
            task.task_hash = h  # auf den Spec legen, damit run_loop ihn loggt
            suites = _suites_of(task_dir)
            sync_db(task, suites)
            registry[task.task_id] = (task, h)
            if verbose:
                print(f"[registry] {task.task_id} geladen (hash {h[:12]}...)")
        except Exception as exc:  # bewusst breit: ein kaputter Task stoppt nicht alle
            print(f"[registry] WARNUNG: {task_dir.name} uebersprungen: {exc}")
    return registry


def _suites_of(task_dir: Path) -> list[str]:
    manifest = json.loads((task_dir / MANIFEST_NAME).read_text(encoding="utf-8"))
    return list(manifest.get("suites", []))
