"""Upstream-Scanner (M6): parst Tobias' Projekte nach Benchmark-Kandidaten.

Zweck: Vor der Task-Extraktion objektiv feststellen, welche Units bereits
Pre/Post/Ghost-Contracts tragen (ideal: Spec von Tobias = ground truth,
nur Body abstubben) und welche Spec-Luecken haetten (wie fnv_1a_64).

Heuristik pro Subprogramm-Deklaration (regex-basiert, bewusst pragmatisch):
  pre/post/ghost/global/cases-Tags; dazu ein Score: je reicher die Contracts,
  desto besser als Mode-A-Kandidat. Ghost-only-Lemmas (Lemma_*) werden
  markiert, aber tief gerankt: Das sind Beweis-Hilfsmittel, keine Aufgaben.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

REPO_DEFAULT = Path("/home/magnus/Desktop/Masterprojekt/"
                    "experimental-agentic-verified-software")

DECL = re.compile(r"^\s*(?:not\s+overriding\s+)?(?:procedure|function)\s+(\w+)", re.M)
SKIP_DIRS = (".git", "tests", "test_", "drivers", "tools", "scripts", "support",
             "bench", "interop", "references")


@dataclass
class Candidate:
    project: str
    file: str          # relativ zum Projekt
    name: str
    line: int
    tags: list[str] = field(default_factory=list)
    score: int = 0     # hoeher = besserer Kandidat
    kind: str = "task" # task | lemma | wrapper


def _is_lemma(name: str) -> bool:
    return name.lower().startswith("lemma_")


def _score(tags: dict[str, bool], name: str) -> int:
    s = 0
    if tags["pre"]:
        s += 2
    if tags["post"]:
        s += 3           # Post ist Kern des Beweisziels
    if tags["cases"]:
        s += 2
    if tags["global"]:
        s += 1
    if _is_lemma(name):
        s -= 5           # Lemmas sind Hilfsmittel, selten gute Aufgaben
    if "ghost" in tags and tags["ghost"] and not tags["post"]:
        s -= 1           # reine Ghost-Unterstuetzungsfunktion
    return s


def scan_upstream(repo: Path = REPO_DEFAULT) -> list[Candidate]:
    out: list[Candidate] = []
    for proj in sorted(repo.iterdir()):
        if not proj.is_dir() or proj.name.startswith("."):
            continue
        for spec in sorted(proj.rglob("*.ads")):
            rel = spec.relative_to(proj).as_posix()
            if any(part.startswith(SKIP_DIRS) for part in spec.parts):
                continue
            text = spec.read_text(errors="ignore")
            lines = text.splitlines()
            i = 0
            while i < len(lines):
                m = DECL.match(lines[i])
                if not m:
                    i += 1
                    continue
                # Block bis abschliessendem ';' sammeln (Aspekt-Teil inklusive)
                block = [lines[i]]
                j = i
                while j < len(lines) and not re.search(r";\s*$", block[-1]):
                    j += 1
                    if j < len(lines):
                        block.append(lines[j])
                b = "\n".join(block)
                tags = {
                    "pre":     bool(re.search(r"\bPre\b\s*=>", b)),
                    "post":    bool(re.search(r"\bPost\b\s*=>", b)),
                    "ghost":   bool(re.search(r"\bwith Ghost\b|\bGhost\b", b)),
                    "global":  bool(re.search(r"\bGlobal\b\s*=>", b)),
                    "cases":   "Contract_Cases" in b,
                }
                name = m.group(1)
                if any(tags.values()):
                    kind = "lemma" if _is_lemma(name) else "task"
                    out.append(Candidate(
                        project=proj.name, file=rel, name=name,
                        line=i + 1, tags=[k for k, v in tags.items() if v],
                        score=_score(tags, name), kind=kind))
                i = j + 1
    return out


def rank(candidates: list[Candidate], min_score: int = 4,
         kind: str | None = None) -> list[Candidate]:
    """Beste Kandidaten zuerst: Score, dann Projekt/File zum Gruppenblick."""
    sel = [c for c in candidates if c.score >= min_score
           and (kind is None or c.kind == kind)]
    return sorted(sel, key=lambda c: (-c.score, c.project, c.file, c.line))


def write_report(candidates: list[Candidate], out: Path,
                 min_score: int = 4) -> None:
    """Markdown-Report fuer die Aufgabenplanung (Campaign v3+)."""
    ranked = rank(candidates, min_score=min_score)
    with out.open("w", encoding="utf-8") as f:
        f.write("# Upstream-Kandidaten (auto-gescannt)\n\n")
        f.write("Ranking: Score (Pre=2, Post=3, Contract_Cases=2, Global=1,\n")
        f.write("Lemma_* -5). Hoher Score = Spec von Tobias traegt die Contracts,\n")
        f.write("Extraktion reduziert sich auf Body-Stubbing.\n\n")
        f.write("| Score | Projekt | File | Subprogramm | Tags |\n|---|---|---|---|---|\n")
        for c in ranked:
            f.write(f"| {c.score} | {c.project} | {c.file}:{c.line} "
                    f"| `{c.name}` | {' '.join(c.tags)} |\n")
    out.write_text(out.read_text(encoding="utf-8"))  # normalize
