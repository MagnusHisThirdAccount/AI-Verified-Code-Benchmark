"""M12: Testvektor-Generator fuer das Behavior-Oracle (14.12.2026).

Erzeugt deterministische Vektorendateien (oracle_vectors.txt, Zeilenformat,
1:1 als stdin des Oracle-Treibers) aus zwei Kanaelen:

  1. Handkuratierte Grenzfaelle — pro Task eine GREEN-Liste konkreter
     Inputs, die Boundary-Verhalten provozieren (Buffer-Ende, Nullwerte,
     Extremwerte, Failure-Cases).
  2. Seeded Zufallsvektoren — Python-random mit festem Seed (abgeleitet
     aus der Task-ID), dadurch bei jedem Aufruf identische Vektoren.

Nutzung (CLI):

  .venv/bin/python -m bench.verify.gen_vectors <task_id> [--n N] [--dry-run]

Schreibt <task_dir>/oracle_vectors.txt (bestehende handkuratierte Zeilen
bleiben als erster Block erhalten, Zufallszeilen werden angehaengt und
dedupliziert). Vektoren sind Task-Familien-spezifisch: Das Format richtet
sich nach dem Treiber-Protokoll (aktuell: '<pos> <ok> <value-hex>' fuer
die Wire-Buffer-Tasks).
"""
from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

TASKS_DIR = Path(__file__).resolve().parents[2] / "tasks"

# Handkuratierte Grenzfaelle pro Taskfamilie. Jede Zeile ist ein Vektor im
# Treiber-Format. Diese bleiben immer VORNE in der Datei (sie sind bewusst
# gewaehlt, nicht zufaellig).
BOUNDARY_VECTORS: dict[str, list[str]] = {
    "matrix_tls": [
        # Buffer-Grenzen (Buffer_Size = 64 im Prototyp-Treiber)
        "1 1 000001",      # minimale Position, minimaler Wert
        "62 1 10d4ad",     # letzte volle U24-Position (3 Bytes ab 62)
        "63 1 10d4ad",     # exakt am Rand: 63+2 = letzter Index
        "64 1 10d4ad",     # ueber dem Rand: Muss als Failure behandelt werden
        "65 1 10d4ad",     # klar ausserhalb
        "10 0 10d4ad",     # ok=0: Cursor-Failure, Funktion darf nichts schreiben
        "10 1 000000",     # Nullwert
        "10 1 ffffff",     # Maximalwert (alle Bits)
        "10 1 800000",     # MSB gesetzt (Signedness-Falle)
        "10 1 7fffff",     # MSB aus (Komplement zu oben)
        "33 1 deadbe",     # Middle-of-buffer, Musterwert
    ],
}


def _seed_for(task_id: str) -> int:
    """Deterministischer Seed aus der Task-ID (Stabilitaet ueber Laeufe)."""
    return int.from_bytes(task_id.encode("utf-8")[:8], "little")


def _family_of(task_id: str) -> str | None:
    """Task-Familie nach Prefix matchen (matrix_tls_put_u24 -> matrix_tls)."""
    for fam in BOUNDARY_VECTORS:
        if task_id.startswith(fam):
            return fam
    return None


def generate_random_vectors(task_id: str, n: int = 200,
                            max_pos: int = 64) -> list[str]:
    """n seeded Zufallsvektoren im Wire-Format '<pos> <ok> <value-hex>'."""
    rng = random.Random(_seed_for(task_id))
    out = []
    for _ in range(n):
        pos = rng.randint(1, max_pos + 4)      # auch out-of-range Positionen
        ok = rng.choice([0, 1, 1, 1])          # 75% Success-Cases
        val = rng.getrandbits(24)
        out.append(f"{pos} {ok} {val:06x}")
    return out


def generate_vectors(task_id: str, n_random: int = 200) -> list[str]:
    """Gesamtes Vektorset: Grenzfaelle (falls Familie bekannt) + Zufall."""
    fam = _family_of(task_id)
    boundary = list(BOUNDARY_VECTORS.get(fam, []))
    randoms = generate_random_vectors(task_id, n_random)
    seen = set()
    out = []
    for v in boundary + randoms:  # Dedup, Reihenfolge bleibt stabil
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def write_vectors(task_id: str, n_random: int = 200,
                  dry_run: bool = False) -> Path | None:
    """Schreibt oracle_vectors.txt (bestehende kuratierte Zeilen bleiben vorn)."""
    task_dir = TASKS_DIR / task_id
    vec_file = task_dir / "oracle_vectors.txt"
    existing: list[str] = []
    if vec_file.exists():
        existing = [l.rstrip("\n") for l in vec_file.read_text().splitlines()
                    if l.strip() and not l.startswith("#")]
    new_vectors = generate_vectors(task_id, n_random)
    # Handkuratierte existierende Zeilen (aus vorherigen Laeufen) bewahren:
    curated = [l for l in existing if l in set(new_vectors)]
    fresh = [l for l in new_vectors if l not in existing]
    merged = curated + existing[len(curated):] + fresh
    seen: set[str] = set()
    final: list[str] = []
    for l in merged:
        if l not in seen:
            seen.add(l)
            final.append(l)
    if dry_run:
        print(f"[dry-run] {len(final)} Vektoren fuer {task_id} "
              f"(vorher: {len(existing)})")
        for l in final[:10]:
            print("  ", l)
        return None
    vec_file.write_text("\n".join(final) + "\n", encoding="utf-8")
    return vec_file


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("task_id")
    ap.add_argument("--n", type=int, default=200,
                    help="Anzahl Zufallsvektoren (default 200)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    path = write_vectors(args.task_id, args.n, args.dry_run)
    if path:
        print(f"geschrieben: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
