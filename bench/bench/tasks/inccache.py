"""Incremental GNATprove cache for the evolution loop (M16, 16.12.2026).

Problem: Every evolution cycle paid a FULL GNATprove run over the whole
environment, although the agent typically edits only one stub body. Most
of each cycle's wall time was spent re-proving VCs whose deciding input
had not changed at all.

Design: prove each source file SEPARATELY (project mode via gpr when
available, files= mode otherwise) and cache per file.

Cache key (per file, SHA-256):
    v{FORMAT} | toolchain-id | gpr-basename | level | jobs
    | sha256 of every *.ads in the workspace (sorted, path-tagged)
    | the file's own text

Rationale: SPARK proofs interact across units through the CONTRACTS
(specs: Pre/Post, predicates, state abstraction). Bodies of *other*
files do not feed a file's own VCs (the caller proves against the
callee's contract, not its body). Hence:

  * agent edits a BODY  -> other bodies' keys unchanged -> cache HITS;
                           the edited file re-proves FRESH
  * agent touches a SPEC (protected anyway) -> every key changes ->
                           full invalidation (sound fallback)
  * toolchain/level/jobs change -> every key changes

Soundness rules:
  * Only fully PROVED results are stored (compile_ok, no unproved, some
    checks generated). An unproved/timeout-ish result must not stick:
    prover runs near the timeout are flaky, and a poisoned cache would
    turn a one-off hiccup into permanent "green".
  * duration_s of a hit is 0.0; the cycle records real fresh wall time
    separately (gnatprove_wall_s) plus cache_hits, so cost metrics stay
    honest (cached proof effort happened ONCE in the past, not N times).
  * Errors on cache read/write degrade to a fresh run — never to a
    wrong result. ("Best effort", wie beim M14-CI-Cache.)

Residual risk (documented, accepted for M16): exotic cross-file channels
that route through a BODY instead of a spec (e.g. refinement-specific
aspects placed in a body that influence another unit's VCs). Specs are
checksum-protected in the benchmark tasks, so the practically relevant
channel (contract change) is always caught by the key. Strict mode can
bind all workspace texts into every key, but that eliminates the savings
for the common single-edit cycle, hence off by default.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from bench.verify import gnatprove as gp

CACHE_DIR = Path(__file__).resolve().parents[2] / "results" / "inc_cache"
FORMAT_VERSION = 1
TARGET: str | None = None  # set via set_target() before the cycle loop


def set_target(target: str | None) -> None:
    """Bound the cache to one task_id (separate subtree, easy to wipe)."""
    global TARGET
    TARGET = target or None


def toolchain_id() -> str:
    """Stable identity of the gnatprove binary (upgrade detector)."""
    gp_bin = Path(gp.find_gnatprove())
    st = gp_bin.stat()
    return f"{gp_bin.name}:{st.st_size}:{int(st.st_mtime)}"


def workspace_spec_digest(ws: Path) -> str:
    """Combined digest of all .ads files (sorted, path-tagged)."""
    h = hashlib.sha256()
    for p in sorted(ws.glob("*.ads")):
        h.update(p.name.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
        h.update(b"\n")
    return h.hexdigest()


def compute_key(path: Path, ws: Path, gpr: str | None,
                level: int, jobs: int) -> str:
    """SHA-256 over the decisive input of this file's proof."""
    h = hashlib.sha256()
    h.update(f"v{FORMAT_VERSION}\n".encode())
    h.update(f"toolchain={toolchain_id()}\n".encode())
    h.update(f"gpr={Path(gpr or '').name}\n".encode())
    h.update(f"level={level}\n".encode())
    h.update(f"jobs={jobs}\n".encode())
    h.update(f"specs={workspace_spec_digest(ws)}\n".encode())
    h.update(path.name.encode("utf-8"))
    h.update(b"\x00")
    h.update(path.read_bytes())
    return h.hexdigest()


def _path(key: str) -> Path:
    fname = hashlib.sha256(key.encode()).hexdigest()[:40]
    tgt = TARGET or "-"
    return CACHE_DIR / tgt / f"{fname}.json"


def get_cached(key: str) -> gp.ProveResult | None:
    """Rebuild a stored ProveResult (duration_s=0.0), or None on miss."""
    p = _path(key)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    r = data.get("result", {})
    try:
        return gp.ProveResult(
            exit_code=r["exit_code"],
            duration_s=0.0,  # hit: the real effort lies in the past
            compile_ok=r["compile_ok"],
            no_checks_generated=r.get("no_checks_generated", False),
            proved=r["proved"],
            unproved=r["unproved"],
            messages=r.get("messages", []),
            raw_output="(cached — M16)",
        )
    except KeyError:
        return None


def store_prove(key: str, res: gp.ProveResult) -> None:
    """Persist only fully PROVED results (sound under deterministic replay)."""
    if (
        res.unproved > 0
        or not res.compile_ok
        or res.no_checks_generated
        or res.proved <= 0
    ):
        return  # unsound to cache; force a fresh proof next time
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        _path(key).parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return
    payload = {
        "v": FORMAT_VERSION,
        "key": key,
        "target": TARGET or "-",
        "result": {
            "exit_code": res.exit_code,
            "compile_ok": res.compile_ok,
            "no_checks_generated": res.no_checks_generated,
            "proved": res.proved,
            "unproved": res.unproved,
            "messages": res.messages,
        },
    }
    p = _path(key)
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=str(CACHE_DIR), suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        os.replace(tmp, p)
    except OSError:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def prove_ws_incremental(
    ws: Path,
    gpr: str | None,
    level: int,
    jobs: int,
) -> tuple[gp.ProveResult, dict]:
    """Run GNATprove per file with per-file caching; merge into one result.

    Returns (merged ProveResult, stats). Stats:
      files_total, cache_hits, fresh_files, wall_s
    Wall time counts ONLY fresh proving work — cached VCs contribute 0 s
    (their real cost was paid once in an earlier cycle/run), so cost
    metrics keep comparing real compute, not cache luck.
    """
    files = sorted(ws.glob("*.ad?"))
    if not files:
        return gp.ProveResult(
            exit_code=1, duration_s=0.0, compile_ok=False,
            no_checks_generated=True, raw_output="",
        ), {"files_total": 0, "cache_hits": 0, "fresh_files": 0,
            "wall_s": 0.0}

    # ---- Phase 1: Cache-Lookup fuer alle Dateien (billig, sequenziell) ----
    work: list[tuple[Path, str, gp.ProveResult | None]] = []
    cache_hits = 0
    for f in files:
        key = compute_key(f, ws, gpr, level, jobs)
        cached = get_cached(key)
        if cached is not None:
            cache_hits += 1
        work.append((f, key, cached))

    fresh = [(f, key) for (f, key, cached) in work if cached is None]
    fresh_files = len(fresh)

    # ---- Phase 2: frische Dateien parallel beweisen ----
    # Budget: jobs = GNATprove-Worker GESAMT. Bei nur 1 frischen Datei
    # bekommt die den vollen -j (SNATprove verteilt die VCs selbst, das
    # ist immer noch die beste Parallelitaet). Bei mehreren frischen
    # Dateien clustern wir: max 4 Per-File-Laeufe parallel (mehr brachte
    # in Messungen nichts, da jedes Lauf den Projekt-Tree parst), mit
    # jobs_per_file = max(1, jobs // n_parallel) Workern je Lauf.
    n_parallel = min(len(fresh), 4, max(1, jobs // 4))
    jobs_per_file = max(1, jobs // max(1, n_parallel))
    fresh_wall = 0.0
    fresh_results: dict[str, gp.ProveResult] = {}
    compile_failed = False

    if fresh:
        from concurrent.futures import ThreadPoolExecutor
        import time as _time

    if fresh:
        # Parallel-Laeufe teilen sich den Workspace: out/ GENAU EINMAL
        # vorher raeumen (fresh=True pro Lauf wuerde parallelen Laeufen
        # gegenseitig das Obj-Dir loeschen — Race).
        import shutil as _sh
        out_dir = ws / "out"
        if out_dir.exists():
            _sh.rmtree(out_dir, ignore_errors=True)
        shutil_copy = _sh.copy

        def _prove_one(item):
            # Parallele GNATprove-Prozesse koennen sich NICHT ein out/-Dir
            # teilen (Obj-Datei-Race, s. Debug-Session 16.12.). Jeder Lauf
            # bekommt daher eine eigene Workspace-Kopie (nur Text-Dateien,
            # billig). Bei nur 1 frischen Datei (Normalfall: Agent editiert
            # genau eine Datei) wird KEINE Kopie angelegt und im Original-
            # Workspace mit vollem -j gelaufen.
            f, key = item
            if len(fresh) == 1:
                run_ws = ws
            else:
                import tempfile as _tf
                run_ws = Path(_tf.mkdtemp(prefix=f"inc_ws_{f.stem}_"))
                for p in ws.iterdir():
                    if p.is_file():
                        shutil_copy(p, run_ws / p.name)
            res = gp.run_gnatprove(run_ws, gpr=gpr, files=[f.name],
                                   level=level, jobs=jobs_per_file,
                                   fresh=(run_ws == ws))
            if run_ws != ws:
                import shutil as _s2
                _s2.rmtree(run_ws, ignore_errors=True)
            return f.name, key, res

        t_start = _time.monotonic()
        with ThreadPoolExecutor(max_workers=n_parallel) as pool:
            for fname, key, res in pool.map(_prove_one, fresh):
                store_prove(key, res)
                fresh_results[fname] = res
        fresh_wall = _time.monotonic() - t_start

    # ---- Phase 3: Mergen (Reihenfolge = sortierte Dateiliste) ----
    merged_msgs: list[dict] = []
    seen_keys: set[tuple] = set()
    total_proved = 0
    total_unproved = 0
    compile_ok = True
    no_checks_all = True  # flipped to False as soon as ANY file generates checks

    def _merge(res: gp.ProveResult) -> None:
        # GNATprove zieht im Projekt-/Dateimodus abhaengige Units mit rein
        # (callee-VCs, AD-Komplettheit) -> dieselbe Meldung kann in mehreren
        # Per-File-Laeufen auftauchen. Dedupe nach Position+Text, erst danach
        # zaehlen, sonst mehrfach-Gezaehl.
        nonlocal total_proved, total_unproved, no_checks_all, compile_ok
        for m in res.messages:
            k = (m["file"], m["line"], m["col"], m["message"])
            if k in seen_keys:
                continue
            seen_keys.add(k)
            merged_msgs.append(m)
            if m["kind"] == "proved":
                total_proved += 1
            elif m["kind"] == "unproved":
                total_unproved += 1
        if not res.no_checks_generated:
            no_checks_all = False
        if not res.compile_ok:
            compile_ok = False

    compile_failed_name = None
    for f, key, cached in work:
        if cached is not None:
            _merge(cached)
            continue
        res = fresh_results.get(f.name)
        if res is None:
            # Paralleler Lauf wurde nach Compile-Fehler abgebrochen
            # (siehe unten) oder fehlgeschlagen — konservativ als
            # compile_nicht_ok behandeln.
            compile_ok = False
            continue
        _merge(res)
        if not res.compile_ok and compile_failed_name is None:
            compile_failed_name = f.name

    # Compile-Fehler: Early-Bail-Information im Merge beruecksichtigen —
    # bei Compile-Fehlern dominiert der erste Fehler, Sekundaer-VCs aus
    # anderen Laeufen sind Rauschen. Wir behalten alle Meldungen im
    # Merge (Feedback braucht sie), markieren aber compile_ok global.

    merged = gp.ProveResult(
        exit_code=0 if compile_ok else 1,
        duration_s=fresh_wall,
        compile_ok=compile_ok,
        no_checks_generated=no_checks_all,
        proved=total_proved,
        unproved=total_unproved,
        messages=merged_msgs,
        raw_output="(incremental — per-file runs, M16)",
    )
    stats = {
        "files_total": len(files),
        "cache_hits": cache_hits,
        "fresh_files": fresh_files,
        "wall_s": round(fresh_wall, 3),
    }
    return merged, stats
