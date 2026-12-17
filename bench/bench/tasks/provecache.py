"""Persistenter GNATprove-Cache fuer TaskCI (M14, 15.12.2026).

Problem: TaskCI faehrt pro Task bis zu 4 GNATprove-Lauefe (GRUEN, AMBER,
unproved-Messung, Wiederholungs-AMBER nach Manifest-Update), und jede
Kalibrier-/Freeze-/Verify-Runde wiederholt alles. Das Ergebnis eines Laufs
haengt aber ausschliesslich ab von

  * Workspace-Inhalt (files/ + Overlay solution|broken_solution),
  * Prove-Level und
  * Toolchain (gnatprove-Binary).

Der Cache speichert ProveResults keyed by SHA-256 ueber genau diese
Groessen. Manifest-Aenderungen (expected_stub_vcs, family.json-Sidecars)
invalidieren bewusst NICHT — sie veraendern das Beweisergebnis nicht, nur
seine Interpretation. Dadurch kollabieren die Kalibrierlaeufe: GRUEN+AMBER
echt, alles danach Cache-Hit.

Design:
  - Hit: duration_s = 0.0, Meldungen/Zaehler voll rekonstruiert; raw_output
    wird NICHT gespeichert (gross, in CI-Checks ungenutzt; feedback_text im
    Agent-Loop laeuft bewusst OHNE Cache — frisch=True bleibt dort Standard).
  - Toolchain im Key = Name:Groesse:mtime des gnatprove-Binaries;
    Upgrades invalidieren automatisch.
  - Parallel-sicher: temp-File + os.replace.
  - Best-effort: Lesefehler/Schreibfehler = Cache-Miss bzw. Stille, nie
    ein Korrektheitsproblem.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from bench.verify import gnatprove as gp

CACHE_DIR = Path(__file__).resolve().parents[2] / "results" / "ci_cache"

FORMAT_VERSION = 1


def toolchain_id() -> str:
    """Stabile Identitaet des gnatprove-Binaries (Upgrade-Detektor)."""
    gp_bin = Path(gp.find_gnatprove())
    st = gp_bin.stat()
    return f"{gp_bin.name}:{st.st_size}:{int(st.st_mtime)}"


def ws_fingerprint(ws: Path, level: int) -> str:
    """SHA-256 ueber alle Workspace-Dateien (ohne GNATprove-Out-Dir).

    Der Fingerprint wird NACH Overlay-Aufbau gezogen, d.h. er deckt
    GRUEN (solutionOverlay), AMBER (rohes files/) und ROT
    (broken_solutionOverlay) konsistent ab — der Workspace-Inhalt IST
    die Wahrheit, nicht die Check-Art.
    """
    h = hashlib.sha256()
    h.update(f"level={level}\n".encode())
    for p in sorted(ws.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ws).as_posix()
        if rel == "out" or rel.startswith("out/"):
            continue  # Build-Output, vom Ergebnis unbeeinflusst
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
    return h.hexdigest()


def _path(key: str, level: int) -> Path:
    fname = hashlib.sha256(
        f"{FORMAT_VERSION}|{toolchain_id()}|{level}|{key}".encode()
    ).hexdigest()[:32]
    return CACHE_DIR / f"{fname}.json"


def get_cached_prove(key: str, level: int) -> gp.ProveResult | None:
    """Cache-Hit -> rekonstruiertes ProveResult (duration_s=0), sonst None."""
    p = _path(key, level)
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
            duration_s=0.0,          # Hit: echte Laufzeit lag in der Vergangenheit
            compile_ok=r["compile_ok"],
            no_checks_generated=r.get("no_checks_generated", False),
            proved=r["proved"],
            unproved=r["unproved"],
            messages=r.get("messages", []),
            raw_output="(cached — M14)",
        )
    except KeyError:
        return None


def store_prove(key: str, level: int, res: gp.ProveResult) -> None:
    """Ergebnis persistieren (best-effort, Fehler stumm)."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "v": FORMAT_VERSION,
        "toolchain": toolchain_id(),
        "level": level,
        "result": {
            "exit_code": res.exit_code,
            "compile_ok": res.compile_ok,
            "no_checks_generated": res.no_checks_generated,
            "proved": res.proved,
            "unproved": res.unproved,
            "messages": res.messages,
        },
    }
    p = _path(key, level)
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
