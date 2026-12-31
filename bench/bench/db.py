"""SQLite-Persistenz: tasks/runs/cycles (Query-Layer).

JSON-Dateien in results/ bleiben als Roharchiv bestehen; diese DB macht
die aggregierten Sichten (Task-Liste, Modell-Vergleiche) abfragbar.

WAL-Mode: Dashboard darf waehrend eines Runs mitlesen.
Alle Funktionen sind best-effort: DB-Fehler duerfen den Benchmark nie killen.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from bench import ROOT

DB_FILE = ROOT / "bench.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    task_id     TEXT PRIMARY KEY,
    subject     TEXT NOT NULL,
    mode        TEXT NOT NULL DEFAULT 'A',
    max_cycles  INTEGER NOT NULL DEFAULT 10,
    description TEXT,
    created_at  TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(task_id),
    model       TEXT NOT NULL,
    success     INTEGER NOT NULL DEFAULT 0,
    reason      TEXT DEFAULT '',
    started_at  TEXT DEFAULT '',
    finished_at TEXT DEFAULT '',
    workspace   TEXT
);
CREATE TABLE IF NOT EXISTS cycles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT NOT NULL REFERENCES runs(run_id),
    cycle       INTEGER NOT NULL,
    open_vcs    INTEGER,
    proved_vcs  INTEGER,
    wall_s      REAL,
    tokens_in   INTEGER DEFAULT 0,
    tokens_out  INTEGER DEFAULT 0,
    cost_usd    REAL DEFAULT 0,
    tampered    INTEGER DEFAULT 0,
    error       TEXT,
    llm_output  TEXT,
    unproved_list TEXT,
    llm_wall_s  REAL DEFAULT 0,
    gnatprove_wall_s REAL DEFAULT 0,
    cache_hits  INTEGER DEFAULT 0,
    fresh_files INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cycles_run ON cycles(run_id);
CREATE INDEX IF NOT EXISTS idx_runs_task ON runs(task_id);
CREATE TABLE IF NOT EXISTS prompts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT NOT NULL REFERENCES runs(run_id),
    cycle       INTEGER NOT NULL,
    role        TEXT NOT NULL,
    content     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prompts_run ON prompts(run_id);
CREATE TABLE IF NOT EXISTS benchmarks (
    benchmark_id TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    created_at   TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS benchmark_tasks (
    benchmark_id TEXT NOT NULL REFERENCES benchmarks(benchmark_id),
    task_id      TEXT NOT NULL REFERENCES tasks(task_id),
    PRIMARY KEY (benchmark_id, task_id)
);
CREATE TABLE IF NOT EXISTS campaigns (
    campaign_id TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    toolchain   TEXT DEFAULT '',
    frozen_at   TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS campaign_tasks (
    campaign_id TEXT NOT NULL REFERENCES campaigns(campaign_id),
    task_id     TEXT NOT NULL,
    task_hash   TEXT NOT NULL,
    PRIMARY KEY (campaign_id, task_id)
);
"""


import contextlib


@contextlib.contextmanager
def _conn():
    """FD-Leak-Fix (14.12., Root Cause des 'stuck at gnatprove'):

    sqlite3.Connection als Context-Manager macht nur Commit/Rollback,
    schliesst die Verbindung NICHT. Bei Dashboard-Poll (2s) summierte
    sich das zu 990+ offenen FDs -> Errno 24 -> Queue-Worker starb ->
    state.json fror in der letzten Phase ('gnatprove') ein.
    Jetzt: echter Context-Manager mit close() im finally-Zweig.
    """
    con = sqlite3.connect(DB_FILE, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def init_db() -> None:
    with _conn() as con:
        con.executescript(_SCHEMA)
        # Migration: Timer-Spalten in evtl. schon existierender cycles-Tabelle
        # nachziehen (CREATE TABLE IF NOT EXISTS aendert Bestands-Tabellen nicht).
        cols = {r[1] for r in con.execute("PRAGMA table_info(cycles)")}
        for col in ("llm_wall_s", "gnatprove_wall_s"):
            if col not in cols:
                con.execute(f"ALTER TABLE cycles ADD COLUMN {col} REAL DEFAULT 0")
        # M11: Orakel-Status pro Zyklus (passed|mismatch|error), damit das
        # Diagramm sieht, WARUM ein proof-gruener Zyklus weitergelaufen ist.
        if "oracle" not in cols:
            con.execute("ALTER TABLE cycles ADD COLUMN oracle TEXT")
        if "oracle_feedback" not in cols:
            con.execute("ALTER TABLE cycles ADD COLUMN oracle_feedback TEXT")
        # M16: Incremental-Cache-Kennzahlen pro Zyklus
        if "cache_hits" not in cols:
            con.execute("ALTER TABLE cycles ADD COLUMN cache_hits INTEGER DEFAULT 0")
        if "fresh_files" not in cols:
            con.execute("ALTER TABLE cycles ADD COLUMN fresh_files INTEGER DEFAULT 0")
        # M11: Zyklus wird pro Run genau einmal gefuehrt (Upsert-Ziel).
        # Der Agent-Loop persistiert einen Zyklus zweimal (nach GNATprove,
        # nach Orakel) — der Unique-Index + ON CONFLICT machen das zum Update.
        con.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_cycles_run_cycle
                       ON cycles(run_id, cycle)""")
        # M4: task_hash in runs nachziehen (Vergleichbarkeit von Runs)
        run_cols = {r[1] for r in con.execute("PRAGMA table_info(runs)")}
        if "task_hash" not in run_cols:
            con.execute("ALTER TABLE runs ADD COLUMN task_hash TEXT DEFAULT ''")
        # M5: campaign_id in runs nachziehen (Zuordnung zum eingefrorenen Satz)
        if "campaign_id" not in run_cols:
            con.execute("ALTER TABLE runs ADD COLUMN campaign_id TEXT DEFAULT ''")
        # M15: skill/temperature in runs nachziehen (Experiment-Auswertung:
        # bringt die SKILL.md was, bei welcher Temperatur?)
        if "skill" not in run_cols:
            con.execute("ALTER TABLE runs ADD COLUMN skill INTEGER NOT NULL DEFAULT 0")
        if "temperature" not in run_cols:
            con.execute("ALTER TABLE runs ADD COLUMN temperature REAL")


def register_task(task) -> None:
    """TaskSpec in DB eintragen/updaten (bei jedem Run-Aufruf idempotent).
    Subject bleibt als Legacy-Feld erhalten (alte Gruppierung); die
    Benchmark-Zuordnung passiert jetzt ueber benchmark_tasks."""
    try:
        with _conn() as con:
            con.execute(
                """INSERT INTO tasks (task_id, subject, mode, max_cycles, description)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(task_id) DO UPDATE SET
                     subject=excluded.subject, mode=excluded.mode,
                     max_cycles=excluded.max_cycles""",
                (
                    task.task_id,
                    task.subject,
                    task.mode,
                    task.max_cycles,
                    task.spec_prompt,
                ),
            )
    except sqlite3.Error:
        pass


def register_benchmark(benchmark_id: str, name: str | None = None) -> None:
    """Benchmark-Suite anlegen/umbenennen (idempotent)."""
    try:
        with _conn() as con:
            con.execute(
                """INSERT INTO benchmarks (benchmark_id, name)
                   VALUES (?,?)
                   ON CONFLICT(benchmark_id) DO UPDATE SET name=excluded.name""",
                (benchmark_id, name or benchmark_id),
            )
    except sqlite3.Error:
        pass


def add_task_to_benchmark(benchmark_id: str, task_id: str) -> None:
    """Task in eine Benchmark-Suite aufnehmen (n:m, idempotent)."""
    try:
        with _conn() as con:
            con.execute(
                "INSERT OR IGNORE INTO benchmark_tasks (benchmark_id, task_id) VALUES (?,?)",
                (benchmark_id, task_id),
            )
    except sqlite3.Error:
        pass


def benchmark_overview() -> list[dict]:
    """Alle Benchmark-Suiten mit ihren Tasks und Run-Aggregaten (fuer Dashboard)."""
    try:
        with _conn() as con:
            suites = con.execute(
                "SELECT benchmark_id, name FROM benchmarks ORDER BY benchmark_id"
            ).fetchall()
            rows = con.execute(
                """
                SELECT bt.benchmark_id, t.task_id, t.subject, t.mode, t.max_cycles,
                       COUNT(r.run_id)   AS runs_total,
                       SUM(r.success)    AS runs_ok,
                       MAX(r.started_at) AS last_run_at
                FROM benchmark_tasks bt
                JOIN tasks t   ON t.task_id = bt.task_id
                LEFT JOIN runs r ON r.task_id = t.task_id
                GROUP BY bt.benchmark_id, t.task_id
                ORDER BY bt.benchmark_id, t.task_id
                """
            ).fetchall()
            # Modell-Breakdown pro Suite (aus runs gejoint via benchmark_tasks).
            # FIX (14.12., zweiter Vorfall): Alle drei Queries muessen INNERHALB
            # des with-Blocks laufen. Beim FD-Leak-Fix von heute lag diese Query
            # ausserhalb -> ProgrammingError (connection closed), der vom
            # except sqlite3.Error geschluckt wurde -> leerer Endpoint
            # -> Dashboard-Dropdown ohne Tasks.
            models_rows = con.execute(
                """
                SELECT bt.benchmark_id, r.model,
                       COUNT(r.run_id) AS runs, SUM(r.success) AS ok
                FROM benchmark_tasks bt
                JOIN runs r ON r.task_id = bt.task_id
                GROUP BY bt.benchmark_id, r.model
                ORDER BY bt.benchmark_id, r.model
                """
            ).fetchall()
        by_suite: dict[str, dict] = {}
        for s in suites:
            by_suite[s["benchmark_id"]] = {
                "benchmark_id": s["benchmark_id"], "name": s["name"], "tasks": [],
            }
        suite_models: dict[str, list[str]] = {}
        for m in models_rows:
            suite_models.setdefault(m["benchmark_id"], []).append(
                f"{m['model'].split('/')[-1]}: {m['ok'] or 0}/{m['runs']}"
            )
        for r in rows:
            suite = by_suite.get(r["benchmark_id"])
            if suite is None:
                continue
            t = dict(r)
            suite["tasks"].append(t)
            # Suite-Aggregate
            suite["runs_total"] = suite.get("runs_total", 0) + (t["runs_total"] or 0)
            suite["runs_ok"] = suite.get("runs_ok", 0) + (t["runs_ok"] or 0)
        out = []
        for s in by_suite.values():
            n = len(s["tasks"])
            out.append({
                "benchmark_id": s["benchmark_id"], "name": s["name"],
                "task_count": n, "tasks": s["tasks"],
                "runs_total": s.get("runs_total", 0),
                "runs_ok": s.get("runs_ok", 0),
                "models": ", ".join(suite_models.get(s["benchmark_id"], [])) or "–",
            })
        return out
    except sqlite3.Error:
        return []


def start_run(run) -> None:
    th = getattr(run, "task_hash", "") or ""
    cid = getattr(run, "campaign_id", "") or ""
    # M15: skill/temperature mitschreiben (None = alter Code ohne M15)
    sk = getattr(run, "skill", None)
    tp = getattr(run, "temperature", None)
    try:
        with _conn() as con:
            con.execute(
                """INSERT OR REPLACE INTO runs
                   (run_id, task_id, model, success, reason, started_at, workspace, task_hash, campaign_id, skill, temperature)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (run.run_id, run.task_id, run.model, 0, "",
                 run.started_at, str(run.workspace) if run.workspace else None, th, cid,
                 1 if sk else 0 if sk is not None else None, tp),
            )
    except sqlite3.Error:
        pass


def campaign_hashes(campaign_id: str) -> dict[str, str]:
    """Eingefrorene {task_id: task_hash} einer Campaign."""
    try:
        with _conn() as con:
            rows = con.execute(
                "SELECT task_id, task_hash FROM campaign_tasks WHERE campaign_id=?",
                (campaign_id,),
            ).fetchall()
        return {r["task_id"]: r["task_hash"] for r in rows}
    except sqlite3.Error:
        return {}


# ===== M4: Campaigns (eingefrorene Task-Staende fuer vergleichbare Runs) =====

def freeze_campaign(campaign_id: str, name: str | None,
                    entries: list[tuple[str, str]], toolchain: str = "") -> None:
    """Campaign anlegen: Liste von (task_id, task_hash) einfrieren.

    Idempotent bei gleicher campaign_id NICHT: absichtlich INSERT, damit ein
    versehentliches Refreeze mit geaenderten Hashes sofort faelschlich laeuft.
    Bei gleichem Inhalt ist INSERT OR REPLACE unproblematisch.
    """
    try:
        with _conn() as con:
            con.execute(
                """INSERT INTO campaigns (campaign_id, name, toolchain)
                   VALUES (?,?,?)
                   ON CONFLICT(campaign_id) DO UPDATE SET
                     name=excluded.name, toolchain=excluded.toolchain""",
                (campaign_id, name or campaign_id, toolchain),
            )
            con.execute(
                "DELETE FROM campaign_tasks WHERE campaign_id=?", (campaign_id,))
            con.executemany(
                """INSERT INTO campaign_tasks (campaign_id, task_id, task_hash)
                   VALUES (?,?,?)""",
                [(campaign_id, tid, th) for tid, th in entries],
            )
    except sqlite3.Error:
        pass


def campaign_overview() -> list[dict]:
    """Alle Campaigns mit ihren Tasks + Hash-Kuerzel (fuer CLI/Dashboard)."""
    try:
        with _conn() as con:
            crows = con.execute(
                "SELECT campaign_id, name, toolchain, frozen_at FROM campaigns "
                "ORDER BY frozen_at DESC").fetchall()
            trows = con.execute(
                "SELECT campaign_id, task_id, task_hash FROM campaign_tasks "
                "ORDER BY task_id").fetchall()
        by_c: dict[str, list] = {}
        for t in trows:
            by_c.setdefault(t["campaign_id"], []).append(
                {"task_id": t["task_id"], "task_hash": t["task_hash"]})
        return [
            {"campaign_id": c["campaign_id"], "name": c["name"],
             "toolchain": c["toolchain"], "frozen_at": c["frozen_at"],
             "tasks": by_c.get(c["campaign_id"], [])}
            for c in crows
        ]
    except sqlite3.Error:
        return []


def record_cycle(run, rec) -> None:
    try:
        with _conn() as con:
            con.execute(
                """INSERT INTO cycles
                   (run_id, cycle, open_vcs, proved_vcs, wall_s,
                    tokens_in, tokens_out, cost_usd, tampered, error,
                    llm_output, unproved_list, llm_wall_s, gnatprove_wall_s,
                    oracle, oracle_feedback, cache_hits, fresh_files,
                    compile_ok, unproved_termination, unproved_invariant,
                    unproved_post, unproved_other)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(run_id, cycle) DO UPDATE SET
                     open_vcs=excluded.open_vcs, proved_vcs=excluded.proved_vcs,
                     wall_s=excluded.wall_s, cost_usd=excluded.cost_usd,
                     tampered=excluded.tampered, error=excluded.error,
                     llm_output=excluded.llm_output,
                     unproved_list=excluded.unproved_list,
                     gnatprove_wall_s=excluded.gnatprove_wall_s,
                     oracle=excluded.oracle,
                     oracle_feedback=excluded.oracle_feedback,
                     cache_hits=excluded.cache_hits,
                     fresh_files=excluded.fresh_files,
                     compile_ok=excluded.compile_ok,
                     unproved_termination=excluded.unproved_termination,
                     unproved_invariant=excluded.unproved_invariant,
                     unproved_post=excluded.unproved_post,
                     unproved_other=excluded.unproved_other""",
                (run.run_id, rec.cycle, rec.open_vcs, rec.proved_vcs, rec.wall_s,
                 rec.tokens_in, rec.tokens_out, rec.cost_usd,
                 1 if rec.tampered else 0, rec.error,
                 rec.llm_output,
                 json.dumps(rec.unproved_list, ensure_ascii=False)
                 if rec.unproved_list else None,
                 rec.llm_wall_s, rec.gnatprove_wall_s, rec.oracle,
                 rec.oracle_feedback, rec.cache_hits, rec.fresh_files,
                 None if rec.compile_ok is None else (1 if rec.compile_ok else 0),
                 rec.unproved_termination, rec.unproved_invariant,
                 rec.unproved_post, rec.unproved_other),
            )
    except sqlite3.Error:
        pass


def record_prompts(run, cycle: int, messages: list[dict]) -> None:
    """System-/User-Prompt eines Zyklus persistieren (fuer Reproduzierbarkeit)."""
    try:
        with _conn() as con:
            con.executemany(
                "INSERT INTO prompts (run_id, cycle, role, content) VALUES (?,?,?,?)",
                [(run.run_id, cycle, m["role"], m["content"]) for m in messages],
            )
    except sqlite3.Error:
        pass


def get_prompts(run_id: str) -> list[dict]:
    """Gespeicherte Prompts eines Runs (sortiert nach Einfuege-Reihenfolge)."""
    try:
        with _conn() as con:
            rows = con.execute(
                "SELECT cycle, role, content FROM prompts WHERE run_id=? ORDER BY id",
                (run_id,),
            ).fetchall()
            return [dict(r) for r in rows]
    except sqlite3.Error:
        return []


def finish_run(run) -> None:
    try:
        with _conn() as con:
            con.execute(
                """UPDATE runs SET success=?, reason=?, finished_at=?,
                     workspace=COALESCE(?, workspace)
                   WHERE run_id=?""",
                (1 if run.success else 0, run.reason, run.finished_at,
                 str(run.workspace) if run.workspace else None, run.run_id),
            )
    except sqlite3.Error:
        pass


def task_overview() -> list[dict]:
    """Aggregierte Task-Liste fuer das Dashboard, mit Modell-Breakdown."""
    try:
        with _conn() as con:
            rows = con.execute(
                """
                SELECT t.task_id, t.subject, t.mode, t.max_cycles,
                       COUNT(r.run_id)                       AS runs_total,
                       SUM(r.success)                       AS runs_ok,
                       MIN(CASE WHEN r.success = 1
                                THEN (
                                  SELECT COUNT(*) FROM cycles c
                                  WHERE c.run_id = r.run_id
                                ) END)                      AS best_cycles,
                       MAX(r.started_at)                    AS last_run_at
                FROM tasks t
                LEFT JOIN runs r ON r.task_id = t.task_id
                GROUP BY t.task_id
                ORDER BY t.task_id
                """
            ).fetchall()
            models = con.execute(
                """
                SELECT t.task_id            AS task_id,
                       r.model              AS model,
                       COUNT(r.run_id)      AS runs,
                       SUM(r.success)       AS ok
                FROM tasks t
                JOIN runs r ON r.task_id = t.task_id
                GROUP BY t.task_id, r.model
                ORDER BY t.task_id, r.model
                """
            ).fetchall()
            by_task: dict[str, list] = {}
            for m in models:
                by_task.setdefault(m["task_id"], []).append(
                    f"{m['model'].split('/')[-1]}: "
                    f"{m['ok'] or 0}/{m['runs']}"
                )
            out = []
            for r in rows:
                d = dict(r)
                d["models"] = ", ".join(by_task.get(r["task_id"], [])) or "–"
                out.append(d)
            return out
    except sqlite3.Error:
        return []


init_db()


# ---------------------------------------------------------------------------
# Campaign-Auswertung: Modell-Vergleich pro Campaign (18.12.2026)
# ---------------------------------------------------------------------------

def campaign_model_scores(campaign_id: str) -> list[dict]:
    """Modell-Vergleich innerhalb einer Campaign.

    Fuer jedes Modell: wie viele der eingefrorenen Campaign-Tasks hat es
    geloest (success=1)? Gezaehlt wird PRO TASK der BESTE Run (mehrere Runs
    auf demselben Task zaehlen nicht mehrfach). Zusaetzlich: Versuche, Kosten,
    Token, beste Zyklenzahl.

    Rueckgabe (sortiert nach tasks_ok absteigend, dann Modellname):
        [{model, tasks_total, tasks_ok, tasks_tried, attempts, runs_ok,
          cost_usd, tokens_in, tokens_out, best_cycles}]
    """
    try:
        with _conn() as con:
            total = con.execute(
                "SELECT COUNT(*) FROM campaign_tasks WHERE campaign_id=?",
                (campaign_id,)).fetchone()[0]
            rows = con.execute(
                """
                SELECT r.model                                        AS model,
                       COUNT(DISTINCT r.task_id)                       AS tasks_tried,
                       COUNT(DISTINCT CASE WHEN r.success=1
                                           THEN r.task_id END)         AS tasks_ok,
                       COUNT(*)                                        AS attempts,
                       SUM(CASE WHEN r.success=1 THEN 1 ELSE 0 END)   AS runs_ok,
                       MIN(CASE WHEN r.success=1 THEN
                             (SELECT COUNT(*) FROM cycles c
                              WHERE c.run_id = r.run_id) END)          AS best_cycles
                FROM runs r
                WHERE r.campaign_id = ?
                GROUP BY r.model
                """, (campaign_id,)).fetchall()
            # Kosten/Token aus cycles je Modell (nur Campaign-Runs)
            cost_rows = con.execute(
                """
                SELECT r.model                                    AS model,
                       COALESCE(SUM(c.cost_usd), 0)               AS cost_usd,
                       COALESCE(SUM(c.tokens_in), 0)              AS tokens_in,
                       COALESCE(SUM(c.tokens_out), 0)             AS tokens_out
                FROM runs r
                LEFT JOIN cycles c ON c.run_id = r.run_id
                WHERE r.campaign_id = ?
                GROUP BY r.model
                """, (campaign_id,)).fetchall()
        costs = {x["model"]: dict(x) for x in cost_rows}
        out = []
        for r in rows:
            co = costs.get(r["model"], {})
            out.append({
                "model": r["model"],
                "tasks_total": total,
                "tasks_ok": r["tasks_ok"] or 0,
                "tasks_tried": r["tasks_tried"] or 0,
                "attempts": r["attempts"] or 0,
                "runs_ok": r["runs_ok"] or 0,
                "cost_usd": round(float(co.get("cost_usd") or 0), 4),
                "tokens_in": int(co.get("tokens_in") or 0),
                "tokens_out": int(co.get("tokens_out") or 0),
                "best_cycles": r["best_cycles"],
            })
        out.sort(key=lambda x: (-x["tasks_ok"], x["model"]))
        return out
    except sqlite3.Error:
        return []


def campaign_matrix(campaign_id: str) -> dict:
    """Task x Modell - Matrix fuer eine Campaign.

    Liefert Zeilen = eingefrorene Campaign-Tasks (in Campaign-Reihenfolge),
    Spalten = Modelle, die in der Campaign mindestens einen Run haben.

    Zelle pro (task, model): {runs, ok, best_cycles, best_cost}
      - ok = 1 wenn mindestens ein Run auf dem Task success=1 hatte
      - best_cycles = Zyklen des kuerzesten erfolgreichen Runs (None sonst)
      - best_cost   = Kosten des erfolgreichsten (ersten ok-)Runs, sonst
                      Summe der Run-Kosten (spielendes Modell soll sichtbar sein)

    Rueckgabe:
        {campaign_id, models: [..], tasks: [..],
         rows: {task_id: {model: cell}}, totals: {model: {...}}}
    """
    try:
        with _conn() as con:
            tasks = [r["task_id"] for r in con.execute(
                "SELECT task_id FROM campaign_tasks WHERE campaign_id=? "
                "ORDER BY task_id", (campaign_id,)).fetchall()]
            runs = con.execute(
                """
                SELECT r.run_id, r.task_id, r.model, r.success,
                       (SELECT COUNT(*) FROM cycles c WHERE c.run_id=r.run_id) AS n_cyc,
                       (SELECT COALESCE(SUM(c.cost_usd),0) FROM cycles c
                        WHERE c.run_id=r.run_id) AS cost
                FROM runs r
                WHERE r.campaign_id = ?
                """, (campaign_id,)).fetchall()
        models = sorted({x["model"] for x in runs})
        cells: dict[str, dict[str, dict]] = {t: {} for t in tasks}
        for x in runs:
            tid, mod = x["task_id"], x["model"]
            if tid not in cells:
                continue
            c = cells[tid].setdefault(mod, {
                "runs": 0, "ok": 0, "best_cycles": None, "best_cost": 0.0,
                "cost": 0.0,
            })
            c["runs"] += 1
            c["cost"] += float(x["cost"] or 0)
            if x["success"]:
                c["ok"] = 1
                if c["best_cycles"] is None or x["n_cyc"] < c["best_cycles"]:
                    c["best_cycles"] = x["n_cyc"]
                    c["best_cost"] = float(x["cost"] or 0)
        for tid in cells:
            for m in cells[tid].values():
                m["best_cost"] = round(m["best_cost"], 4)
                m["cost"] = round(m["cost"], 4)
        totals: dict[str, dict] = {}
        for mod in models:
            done = sum(1 for t in tasks if cells[t].get(mod, {}).get("ok"))
            tried = sum(1 for t in tasks if mod in cells[t])
            runs_n = sum(cells[t][mod]["runs"] for t in tasks if mod in cells[t])
            cost = sum(cells[t][mod]["cost"] for t in tasks if mod in cells[t])
            totals[mod] = {"tasks_ok": done, "tasks_tried": tried,
                           "attempts": runs_n, "cost_usd": round(cost, 4)}
        return {"campaign_id": campaign_id, "models": models, "tasks": tasks,
                "rows": cells, "totals": totals}
    except sqlite3.Error:
        return {"campaign_id": campaign_id, "models": [], "tasks": [],
                "rows": {}, "totals": {}}
