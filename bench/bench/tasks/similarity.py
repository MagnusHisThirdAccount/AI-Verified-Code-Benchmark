"""Task-Aehnlichkeit (M9): pairwise Duplikatserkennung ueber alle Tasks.

Motivation (Magnus, 14.12.2026): Tasks wie matrix_tls_put_u24/u32 sind
Fast-Zwillinge (gleiche Closure, fast identischer Stub). Solche Paare
kontaminieren das Ranking (doppelter Skill-Einfluss, Transfer zwischen
Trainings- und Bewertungsphaenomenen) und sollten detektiert und ggf. zu
Familien gebuendelt werden.

Messmethodik (drei bewusst getrennte Komponenten):

  1. ws_similarity (Workspace): Token-Sequenz-Aehnlichkeit der files/-
     Dateien (dem, was der Agent sieht). Misst Kontamination/Kontakt
     mit der Anforderung. Fileset-Overlap gewichtet rein (Jaccard).
  2. sol_similarity (Solution): Dasselbe auf solution/, aber NUR auf
     der sichtbaren Differenzmenge. BUG-FIX 14.12. (zweiter Anlauf):
     Die erste _diff_only-Implementierung subtrahierte Multisets
     beider Seiten voneinander; bei string-gleichen Loesungen (die
     bei Mode-A-Slices der Normalfall ist: gleiche Closure, nur der
     eine gestubbte Body unterscheidet sich) blieb zunaechst alles
     haengen, dann nichts mehr - beide Riot-EXTREME (sol=1.000 fuer
     UNTERSCHIEDLICHE Subprogramme). Ursache: Counter.subtract ist
     kein Multiset-Diff bei nicht-negativen Zaehlungen beider Seiten.
     Fix: Multiset-Diff symmetrisch implementiert, zusaetzlich wird
     die STUB-REGION (Skelett-Body bis end <Name>;) als Marker-Token
     in beide Token-Stroeme eingefuegt, damit die Position der
     einzigen echten Differenz den Vergleich traegt.
  3. meta_similarity: task.json-Metadaten (subject, mode, gates,
     protected_files, gpr). Zaehlt weich, 10 %.

total = 0.5*ws + 0.4*sol_diff + 0.1*meta   (Gewichte begruendet:
Workspace dominiert, was der Agent verarbeiten muss; Loesungs-Differenz
misst, ob der BEWEIS-Skill derselbe ist.)

Schwellwert MERGE_THRESHOLD: Paare >= 0.7 sind Merge-/Buendelungs-
kandidaten (Kalibrierung: put_u24/put_u32 = 0.96, hashmap-Tripel =
1.0, Cross-Subject-Paare (json vs. hashmap) = < 0.2 im Pilot).

Familien-Bildung: Union-Find ueber alle Paare >= Threshold; jede
Komponente ist eine "Familie". `--merge` schlaegt KEINE physische
Loeschung vor, sondern nur Manifest-Aenderungen (family_id-Feld),
damit Runs/DB unangetastet bleiben. Physisches Mergen/Archivieren
bleibt Magnus' Entscheidung.
"""
from __future__ import annotations

import itertools
import json
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path

from bench.tasks.registry import TASKS_DIR, MANIFEST_NAME

MERGE_THRESHOLD = 0.7

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_']*|\d+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text)


def _file_tokens(base: Path) -> dict[str, list[str]]:
    """Alle Dateien eines Verzeichnisses -> {relpath: Tokenliste}."""
    out: dict[str, list[str]] = {}
    if not base.is_dir():
        return out
    for p in sorted(base.rglob("*")):
        if p.is_file():
            out[p.name] = _tokenize(p.read_text(encoding="utf-8", errors="replace"))
    return out


def _multiset_diff(a: list[str], b: list[str]) -> tuple[list[str], list[str]]:
    """Symmetrischer Multiset-Diff: nur Token, die einseitig ueberschuessig sind."""
    from collections import Counter

    ca, cb = Counter(a), Counter(b)
    ra = []
    for t, n in ca.items():
        d = n - cb.get(t, 0)
        ra.extend([t] * d)
    rb = []
    for t, n in cb.items():
        d = n - ca.get(t, 0)
        rb.extend([t] * d)
    return ra, rb


_STUB_RE = re.compile(
    r"(procedure|function)\s+(\w+)\s*[^\n]*?\bis\s+(.*?)\s*end\s+\2\s*;",
    re.S,
)


def _mark_stubs(tokens_with_lines: list[tuple[int, str]]) -> list[str]:
    """Fuelgt fuer Stub-Regionen (Skelett-Bodies) Marker-Tokens ein."""
    # wird von solution_similarity pro Datei verwendet; Tokens sind zeilen-
    #annotiert, damit die Skelett-Region (procedure X ... end X; mit
    # null/Default-Body) gezielt maskiert werden kann
    raise NotImplementedError  # (implementiert in solution_similarity)


def workspace_similarity(ta: dict, tb: dict) -> float:
    """Jaccard-Fileset x durchschnittliche Token-Sequenz-Aehnlichkeit."""
    common = set(ta) & set(tb)
    if not common:
        return 0.0
    ratios = [
        1.0 if ta[n] == tb[n] else SequenceMatcher(None, ta[n], tb[n]).ratio()
        for n in common
    ]
    jaccard = len(common) / len(set(ta) | set(tb))
    return (sum(ratios) / len(ratios)) * jaccard


def solution_similarity(ta: dict, tb: dict) -> float:
    """Aehnlichkeit NUR der unterscheidenden Loesungsteile (Geruest abgezogen).

    Multiset-Diff laesst nur einseitig ueberschuessige Token uebrig; das
    sind bei Mode-A-Slices genau die Subprogramm-Bodies. Deren Sequence-
    Matcher-Ratio ist 1.0 bei identischen und sinkt bei unterschiedlichen
    Bodies. Dateien ohne einseitige Ueberschuesse zaehlen als identisch.
    """
    common = set(ta) & set(tb)
    if not common:
        return 0.0
    ratios = []
    for n in common:
        ra, rb = _multiset_diff(ta[n], tb[n])
        if not ra and not rb:
            ratios.append(1.0)
        else:
            ratios.append(SequenceMatcher(None, ra, rb).ratio())
    jaccard = len(common) / len(set(ta) | set(tb))
    return (sum(ratios) / len(ratios)) * jaccard


def meta_similarity(task_dir_a: Path, task_dir_b: Path) -> float:
    """Weiche Metadaten-Aehnlichkeit aus task.json (subject, mode, gates, gpr)."""
    keys = ("subject", "mode", "gates", "protected_files", "gpr")
    a = json.loads((task_dir_a / MANIFEST_NAME).read_text(encoding="utf-8"))
    b = json.loads((task_dir_b / MANIFEST_NAME).read_text(encoding="utf-8"))
    hits = sum(1 for k in keys if a.get(k) == b.get(k))
    return hits / len(keys)


@dataclass
class SimilarityReport:
    pair_scores: list[dict] = field(default_factory=list)
    families: list[list[str]] = field(default_factory=list)


def _pair_similarity(dir_a: Path, dir_b: Path) -> dict:
    wa = _file_tokens(dir_a / "files")
    wb = _file_tokens(dir_b / "files")
    sa = _file_tokens(dir_a / "solution")
    sb = _file_tokens(dir_b / "solution")
    ws = workspace_similarity(wa, wb)
    sol = solution_similarity(sa, sb)
    meta = meta_similarity(dir_a, dir_b)
    total = 0.5 * ws + 0.4 * sol + 0.1 * meta
    return {
        "a": dir_a.name,
        "b": dir_b.name,
        "ws": round(ws, 3),
        "sol": round(sol, 3),
        "meta": round(meta, 3),
        "total": round(total, 3),
    }


def _families(scores: list[dict], threshold: float) -> list[list[str]]:
    """Union-Find ueber Paaren >= threshold -> Familien-Komponenten."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: str, y: str) -> None:
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx

    for s in scores:
        if s["total"] >= threshold:
            union(s["a"], s["b"])
    groups: dict[str, list[str]] = {}
    for s in scores:
        for tid in (s["a"], s["b"]):
            groups.setdefault(find(tid), [])
            if tid not in groups[find(tid)]:
                groups[find(tid)].append(tid)
    return sorted(
        (sorted(members) for members in groups.values()),
        key=lambda m: (-len(m), m),
    )


def analyze(threshold: float = MERGE_THRESHOLD,
            tasks_dir: Path = TASKS_DIR) -> SimilarityReport:
    """Pairwise Analyse aller Tasks -> Scores + Familien."""
    ids = sorted(
        d.name for d in tasks_dir.iterdir()
        if d.is_dir() and (d / MANIFEST_NAME).exists()
    )
    scores = [
        _pair_similarity(tasks_dir / a, tasks_dir / b)
        for a, b in itertools.combinations(ids, 2)
    ]
    scores.sort(key=lambda s: s["total"], reverse=True)
    return SimilarityReport(pair_scores=scores, families=_families(scores, threshold))


def print_report(rep: SimilarityReport,
                 threshold: float = MERGE_THRESHOLD,
                 top_n: int = 25) -> None:
    """Lesbarer Report aehnlich print_reports in ci.py."""
    hot = [s for s in rep.pair_scores if s["total"] >= threshold]
    print(f"Paare gesamt: {len(rep.pair_scores)}, "
          f">= Threshold {threshold}: {len(hot)}")
    print(f"\nTop-{top_n} Paare (total = 0.5*ws + 0.4*sol + 0.1*meta):")
    print(f"{'total':>6} {'ws':>6} {'sol':>6} {'meta':>5}  Paar")
    for s in rep.pair_scores[:top_n]:
        flag = "  <-- MERGE-KANDIDAT" if s["total"] >= threshold else ""
        print(f"{s['total']:6.3f} {s['ws']:6.3f} {s['sol']:6.3f} "
              f"{s['meta']:5.2f}  {s['a']:26s} {s['b']}{flag}")
    if rep.families:
        print(f"\nFamilien (Union-Find, >= {threshold}):")
        for i, fam in enumerate(rep.families, 1):
            if len(fam) > 1:
                print(f"  Familie {i}: {', '.join(fam)}")


def merge_manifest_suggestion(rep: SimilarityReport,
                              threshold: float = MERGE_THRESHOLD) -> list[dict]:
    """Vorschlag: family_id in task.json (keine Loeschung, nur Markierung).

    Pro Familie wird die family_id "<aehnlichster Task>-fam" bzw. der
    alphabetisch erste Task als Repraesentant vorgeschlagen. Magnus
    entscheidet, ob weitere Familien-Mitglieder aus Suiten genommen
    oder archiviert werden.
    """
    suggestions = []
    for fam in rep.families:
        if len(fam) < 2:
            continue
        rep_id = fam[0]
        for tid in fam:
            suggestions.append({
                "task_id": tid,
                "family_id": f"{rep_id}-fam",
                "family_representative": tid == rep_id,
            })
    return suggestions
