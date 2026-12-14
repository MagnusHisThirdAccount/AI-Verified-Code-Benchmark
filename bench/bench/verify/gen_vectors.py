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

# M13: IKEv2-Wire-Familie — Treiberformat "<fn> <pos> <arg>". Pro Task
# wird nur der Zeilensatz der ZIELFUNKTION erzeugt (gen_vectors._fn_lines).
IKEV2_BOUNDARY: dict[str, list[tuple[str, str]]] = {
    #  fn        Liste von (pos, arg)-Paaren. arg ist fn-abhaengig hex/dezimal.
    "ikev2_wire_get_u8": [
        ("1", "0"), ("10", "1"), ("63", "7f"), ("64", "ff"), ("65", "01"),
    ],
    "ikev2_wire_get_u16": [
        ("1", "0001"), ("10", "10d4"), ("62", "abcd"), ("63", "abcd"),
        ("64", "abcd"), ("65", "abcd"),
    ],
    "ikev2_wire_get_u32": [
        ("1", "00000001"), ("10", "10d4adde"), ("60", "deadbeef"),
        ("61", "deadbeef"), ("62", "deadbeef"), ("64", "deadbeef"),
    ],
    "ikev2_wire_get_bytes": [
        ("1", "3"), ("10", "8"), ("55", "10"), ("63", "1"), ("64", "4"),
    ],
    "ikev2_wire_get_span": [
        ("1", "3"), ("10", "16"), ("63", "1"), ("64", "4"), ("20", "0"),
    ],
    "ikev2_wire_skip": [
        ("1", "0"), ("1", "3"), ("10", "32"), ("63", "1"), ("64", "4"),
    ],
    "ikev2_wire_put_u8": [
        ("1", "00"), ("10", "5a"), ("63", "7f"), ("64", "ff"), ("65", "01"),
    ],
    "ikev2_wire_put_u16": [
        ("1", "0001"), ("10", "10d4"), ("62", "abcd"), ("63", "abcd"),
        ("64", "abcd"),
    ],
    "ikev2_wire_put_u32": [
        ("1", "00000001"), ("10", "10d4adde"), ("60", "deadbeef"),
        ("61", "deadbeef"), ("64", "deadbeef"),
    ],
    "ikev2_wire_put_bytes": [
        ("1", "0001020304050607"), ("10", "aabbccddeeff"), ("56", "0102030405060708"),
        ("61", "aabbcc"), ("63", "aabb"), ("64", "aa"),
    ],
}


# M13: matrix_tls-get-Seite — gleiches Familientreiber-Format wie ikev2
# ("<fn> <pos> <arg>"), der matrix_tls.ada-Treiber bedient get_u8/u16/u24/u32,
# skip (und put_u24/u32 falls ein Task ohne eigenen Treiber brauchen sollte).
MATRIX_GET_BOUNDARY: dict[str, list[tuple[str, str]]] = {
    "matrix_tls_get_u8": [
        ("1", "0"), ("10", "5a"), ("63", "7f"), ("64", "ff"), ("65", "01"),
    ],
    "matrix_tls_get_u16": [
        ("1", "0001"), ("10", "10d4"), ("62", "abcd"), ("63", "abcd"),
        ("64", "abcd"),
    ],
    "matrix_tls_get_u24": [
        ("1", "000001"), ("10", "10d4ad"), ("61", "deadbe"), ("62", "deadbe"),
        ("63", "deadbe"), ("64", "deadbe"),
    ],
    "matrix_tls_get_u32": [
        ("1", "00000001"), ("10", "10d4adde"), ("60", "deadbeef"),
        ("61", "deadbeef"), ("64", "deadbeef"),
    ],
    "matrix_tls_skip": [
        ("1", "0"), ("1", "3"), ("10", "32"), ("63", "1"), ("64", "4"),
    ],
}


def _ikev2_line(fn: str, pos: str, arg: str) -> str:
    """M13: eine Treiberzeile im ikev2-Format "<fn> <pos> <arg>"."""
    return f"{fn} {pos} {arg}"


def _fn_lines(task_id: str, fn: str, pairs: list[tuple[str, str]]) -> list[str]:
    return [_ikev2_line(fn, pos, arg) for pos, arg in pairs]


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
    """n seeded Zufallsvektoren im treiber-spezifischen Format.

    matrix_tls: "<pos> <ok> <value-hex>" (M12-Protokoll)
    ikev2_wire_*: "<fn> <pos> <arg>" (M13-Familientreiber)
    """
    rng = random.Random(_seed_for(task_id))
    out = []
    if task_id.startswith(("ikev2_wire_", "matrix_tls_get_", "matrix_tls_skip")):
        # fn aus task_id ableiten (get_u16 etc.)
        prefix = ("ikev2_wire_" if task_id.startswith("ikev2_wire_")
                  else "matrix_tls_")
        fn = task_id.removeprefix(prefix)
        if task_id.startswith("matrix_tls_skip"):
            fn = "skip"
        for _ in range(n):
            pos = rng.randint(1, max_pos + 4)
            if fn in ("get_span", "skip"):
                arg = str(rng.randint(0, max_pos + 4))
            elif fn == "get_bytes":
                arg = str(rng.randint(1, 16))
            elif fn == "put_bytes":
                nbytes = rng.randint(1, 8)
                arg = "".join(f"{rng.getrandbits(8):02x}" for _ in range(nbytes))
            elif fn == "put_u8" or fn == "get_u8":
                arg = f"{rng.getrandbits(8):02x}"
            elif fn == "put_u16" or fn == "get_u16":
                arg = f"{rng.getrandbits(16):04x}"
            else:
                arg = f"{rng.getrandbits(32):08x}"
            out.append(f"{fn} {pos} {arg}")
        return out
    # M12-Format (matrix_tls)
    for _ in range(n):
        pos = rng.randint(1, max_pos + 4)
        ok = rng.choice([0, 1, 1, 1])
        val = rng.getrandbits(24)
        out.append(f"{pos} {ok} {val:06x}")
    return out


def generate_vectors(task_id: str, n_random: int = 200) -> list[str]:
    """Gesamtes Vektorset: Grenzfaelle (falls Familie bekannt) + Zufall."""
    if task_id in IKEV2_BOUNDARY:
        fn = task_id.removeprefix("ikev2_wire_")
        boundary = _fn_lines(task_id, fn, IKEV2_BOUNDARY[task_id])
    elif task_id in MATRIX_GET_BOUNDARY:
        fn = task_id.removeprefix("matrix_tls_")
        boundary = _fn_lines(task_id, fn, MATRIX_GET_BOUNDARY[task_id])
    else:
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
