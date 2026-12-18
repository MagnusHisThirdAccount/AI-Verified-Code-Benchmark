"""Dashboard-Backend (M1.6): FastAPI, liest state.json + results/ (reiner Leser).

Start:  .venv/bin/uvicorn bench.dashboard:app --port 8420
Panel:  http://localhost:8420/
"""
from __future__ import annotations

import hmac
import hashlib
import json
import secrets as _secrets
import threading
import time
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from bench import RESULTS_DIR, STATE_FILE, ROOT
from bench import db as _dbmod
app = FastAPI(title="Bench Dashboard")

TEMPLATE = ROOT / "dashboard.html"


# ---------------------------------------------------------------------------
# Basic-Auth (11.12.2026): schuetzt ALLE Routen (Seite + API). Zugangsdaten
# liegen in bench/secrets.sh (DASHBOARD_USER / DASHBOARD_PASS_HASH), die Datei
# liegt in .gitignore. Hash = PBKDF2-SHA256, 200k Iterationen, Salt wird beim
# Generieren fest im Hash-String kodiert (Format: pbkdf2$iter$salt$hash_hex).
# Ohne secrets.sh (z. B. lokal ohne Fernzugriff) laeuft das Dashboard ohne
# Auth weiter — Cloudflare-Tunnel + Auth sollen zusammengehören.
# ---------------------------------------------------------------------------
_DASH_USER = ""
_DASH_PASS_RECORD = ""  # "pbkdf2$<iter>$<salt_hex>$<hash_hex>"

_secrets_file = ROOT / "secrets.sh"
if _secrets_file.exists():
    _ns: dict = {}
    exec(compile(_secrets_file.read_text(), str(_secrets_file), "exec"), _ns)
    _DASH_USER = str(_ns.get("DASHBOARD_USER", ""))
    _DASH_PASS_RECORD = str(_ns.get("DASHBOARD_PASS_RECORD", ""))

_AUTH_REALM = 'Basic realm="Bench Dashboard"'


def _pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)


def _parse_record(record: str):
    """'pbkdf2$iter$salt_hex$hash_hex' -> (iterations, salt, hash) oder None."""
    try:
        scheme, iters, salt_hex, hash_hex = record.split("$")
        if scheme != "pbkdf2":
            return None
        return int(iters), bytes.fromhex(salt_hex), bytes.fromhex(hash_hex)
    except Exception:
        return None


def _auth_ok(header: str) -> bool:
    if not (_DASH_USER and _DASH_PASS_RECORD):
        return True  # keine secrets.sh -> lokale Nutzung ohne Auth
    try:
        scheme, _, cred = header.partition(" ")
        if scheme.lower() != "basic":
            return False
        import base64
        user, _, pw = base64.b64decode(cred).decode("utf-8", "ignore").partition(":")
    except Exception:
        return False
    if not hmac.compare_digest(user, _DASH_USER):
        return False
    parsed = _parse_record(_DASH_PASS_RECORD)
    if parsed is None:
        return False
    iters, salt, expected = parsed
    got = _pbkdf2(pw, salt, iters)
    return hmac.compare_digest(got, expected)


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if request.url.path.startswith("/stats"):
        return await call_next(request)
    if not (_DASH_USER and _DASH_PASS_RECORD) or _auth_ok(
        request.headers.get("authorization", "")
    ):
        return await call_next(request)
    return Response(
        status_code=401,
        headers={"WWW-Authenticate": _AUTH_REALM},
        content="Authentifizierung erforderlich",
    )

# Modell-Liste von OpenRouter (public Endpoint, kein Key noetig), 1h gecacht
_MODEL_CACHE: dict = {"ts": 0.0, "list": []}
_FALLBACK_MODELS = [
    {"id": "openai/gpt-4o-mini", "name": "OpenAI: GPT-4o-mini"},
    {"id": "openai/gpt-4.1", "name": "OpenAI: GPT-4.1"},
    {"id": "anthropic/claude-3.7-sonnet", "name": "Anthropic: Claude 3.7 Sonnet"},
    {"id": "google/gemini-2.5-flash", "name": "Google: Gemini 2.5 Flash"},
    {"id": "meta-llama/llama-3.1-70b-instruct", "name": "Meta: Llama 3.1 70B"},
    {"id": "mistralai/mistral-small-3.1-24b-instruct", "name": "Mistral: Small 3.1"},
]



def _with_lumo_models(base: list[dict]) -> list[dict]:
    """Lumo-Modelle vorn anhaengen, wenn LUMO_API_KEY verfuegbar ist.

    Idempotent (keine Duplikate), damit auch der Cache-Fallback stabil ist.
    """
    try:
        from bench.agent.lumo_client import LUMO_MODELS, _lumo_api_key
        if not _lumo_api_key():
            return base
    except Exception:
        return base
    have = {m["id"] for m in base}
    return [m for m in LUMO_MODELS if m["id"] not in have] + base


def _make_client(model: str):
    """Waehlt den Client anhand der Modell-ID.

    Lumo-IDs (lumo-*) -> LumoClient, alles andere -> OpenRouterClient.
    Ein expliziter Praefix gibt es nicht: die Lumo-Modell-IDs sind
    'lumo-lite' (ohne Provider-Slash), OpenRouter-IDs haben immer 'a/b'.
    """
    if model.startswith("lumo-"):
        from bench.agent.lumo_client import LumoClient
        return LumoClient()
    from bench.agent.openrouter_client import OpenRouterClient
    return OpenRouterClient()


@app.get("/api/models")
def models() -> list[dict]:
    """Verfuegbare Modelle (OpenRouter + Lumo, gecacht); Fallback Kurzliste.

    Lumo-Modelle stehen vorn (kleine eigene Liste, kein Remote-Call noetig)
    und werden nur angeboten, wenn LUMO_API_KEY gesetzt ist (env oder
    secrets.sh).
    """
    if _MODEL_CACHE["list"] and time.time() - _MODEL_CACHE["ts"] < 3600:
        return _MODEL_CACHE["list"]
    try:
        r = httpx.get("https://openrouter.ai/api/v1/models", timeout=10)
        r.raise_for_status()
        out = []
        for m in r.json().get("data", []):
            out.append({"id": m["id"], "name": m.get("name", m["id"])})
        out.sort(key=lambda x: x["name"].lower())
        if out:
            out = _with_lumo_models(out)
            _MODEL_CACHE.update(ts=time.time(), list=out)
        return out
    except Exception:
        return _with_lumo_models(_MODEL_CACHE["list"] or _FALLBACK_MODELS)


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    if TEMPLATE.exists():
        return HTMLResponse(TEMPLATE.read_text())
    raise HTTPException(404, "dashboard.html fehlt")

@app.get("/stats", response_class=HTMLResponse)
def stats_page() -> HTMLResponse:
    """M13-X: Statisch generierte Benchmark-Statistik (bench/stats_site.py)."""
    f = ROOT / "results" / "stats.html"
    if f.exists():
        return HTMLResponse(f.read_text(encoding="utf-8"))
    raise HTTPException(404, "stats.html fehlt - erst bench/stats_site.py ausfuehren")




@app.get("/api/state")
def state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except json.JSONDecodeError:
            return {"phase": "starting"}
    return {"phase": "idle", "hint": "Noch kein Run gestartet"}


@app.get("/api/tasks")
def tasks() -> list[dict]:
    """Aggregierte Task-Liste aus der SQLite-DB."""
    from bench import db
    return db.task_overview()


@app.get("/api/run/status")
def run_status() -> dict:
    """Ist gerade ein Run aktiv (frisch aus state.json gelesen)?"""
    if not STATE_FILE.exists():
        return {"running": False, "phase": "idle"}
    try:
        s = json.loads(STATE_FILE.read_text())
    except json.JSONDecodeError:
        return {"running": False, "phase": "idle"}
    running = s.get("phase") not in ("done", "idle", "starting", None)
    return {"running": running, **s}


# ===== Run-Start vom Dashboard aus =====
# Seit M2: Tasks kommen aus den deklarativen Task-Verzeichnissen
# (bench/tasks/<task_id>/) und werden von bench.tasks.registry geladen.
# Nur geladene (valide) Tasks sind ausfuehrbar; invalid-Tasks werden beim
# Laden mit Warnung uebersprungen (strikte Pruefung erfolgt spaeter via
# TaskCI/freeze).
from bench.tasks import registry as _registry


def _make_spec_builder(spec) -> callable:
    """Registry-Eintrag -> Builder, der beim Run-Start den TaskSpec liefert."""
    def builder():
        return spec
    return builder


try:
    _LOADED = _registry.load_all()
    _TASK_BUILDERS: dict[str, callable] = {tid: _make_spec_builder(spec)
                                           for tid, (spec, _h) in _LOADED.items()}
    _TASK_HASHES: dict[str, str] = {tid: h for tid, (_s, h) in _LOADED.items()}
except Exception as _exc:  # Registry-Fehler darf das Dashboard nicht killen
    print(f"[dashboard] WARNUNG: Task-Registry leer wegen Fehler: {_exc}")
    _TASK_BUILDERS, _TASK_HASHES = {}, {}

_RUN_STATE_LOCK = threading.Lock()

# ===== Run-Queue (Mehrfach-Auswahl im Dashboard) =====
# FIFO von {task_id, model}; ein Worker-Thread arbeitet sie nacheinander ab.
# Zustand nur im Speicher (Dashboard-Neustart = Queue weg) — Runs selbst
# landen ja wie gehabt in results/.
_QUEUE: list[dict] = []
_QUEUE_LOCK = threading.Lock()
_QUEUE_WORKER: threading.Thread | None = None


def _queue_watchdog() -> None:
    """Supervisor (14.12., FD-Leak-Vorfall): Startet den Queue-Worker neu,
    wenn er gestorben ist und noch Jobs anstehen. Ohne Watchdog stand die
    Queue still und state.json fror in der letzten Phase ein, ohne dass
    das Dashboard es bemerkte."""
    while True:
        time.sleep(30)
        with _QUEUE_LOCK:
            alive = _QUEUE_WORKER is not None and _QUEUE_WORKER.is_alive()
            pending = bool(_QUEUE)
        if pending and not alive:
            _spawn_queue_worker()


def _spawn_queue_worker() -> None:
    global _QUEUE_WORKER
    _QUEUE_WORKER = threading.Thread(target=_queue_worker_loop,
                                     name="bench-queue", daemon=True)
    _QUEUE_WORKER.start()


# Watchdog einmalig starten (daemon: stirbt mit dem Serverprozess)
threading.Thread(target=_queue_watchdog, name="bench-watchdog",
                 daemon=True).start()


def _write_failed_result(task_id: str, model: str, exc: Exception) -> None:
    """Abgestuerzter Queue-Run als minimalen Result-Datensatz ablegen,
    damit er in der Run-Historie auftaucht ( statt unsichtbar zu versinken)."""
    from datetime import datetime, timezone

    from bench import RESULTS_DIR

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    rid = f"{stamp}_{task_id}_{model.split('/')[-1]}"
    payload = {
        "run_id": rid,
        "task_id": task_id,
        "model": model,
        "success": False,
        "reason": f"queue_error: {exc}",
        "cycles": [],
        "config": {},
        "workspace": None,
    }
    try:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / f"{rid}.json").write_text(json.dumps(payload, indent=2))
        # und in die DB, damit /api/runs ihn sofort liefert
        from bench import db

        class _MinimalRun:
            def __init__(self, rid, task_id, model, reason, ts):
                self.run_id, self.task_id, self.model = rid, task_id, model
                self.success, self.reason = False, reason
                self.started_at, self.finished_at = "", ts
                self.workspace = None
                self.cycles = []

        mr = _MinimalRun(rid, task_id, model, f"queue_error: {exc}",
                         datetime.now(timezone.utc).isoformat())
        db.start_run(mr)
        db.finish_run(mr)
    except Exception:
        pass  # Fehler beim Fehler-Loggen darf den Worker nicht killen


def _queue_worker_loop() -> None:
    """Arbeitet _QUEUE nacheinander ab (ein Run nach dem anderen)."""
    while True:
        with _QUEUE_LOCK:
            item = _QUEUE[0] if _QUEUE else None
        if item is None:
            return  # Queue leer -> Thread beendet, neuer wird bei enqueue gestartet
        task_id = item.get("task_id")
        model = item.get("model")
        max_cycles = item.get("max_cycles")
        campaign_id = item.get("campaign_id") or ""
        skill = item.get("skill")
        temperature = item.get("temperature")
        try:
            _run_benchmark(task_id, model, max_cycles=max_cycles,
                           campaign_id=campaign_id,
                           skill=skill, temperature=temperature)
        except Exception as e:  # Run scheitert -> Ergebnis sichtbar machen + state
            _write_failed_result(task_id, model, e)
            try:
                STATE_FILE.write_text(json.dumps({
                    "phase": "done", "task_id": task_id, "model": model,
                    "cycle": 0, "success": False, "reason": f"queue_error: {e}",
                    "updated_at": __import__("datetime").datetime.now(
                        __import__("datetime").timezone.utc).isoformat()}))
            except OSError:
                pass
        with _QUEUE_LOCK:
            if _QUEUE and _QUEUE[0]["task_id"] == task_id \
               and _QUEUE[0]["model"] == model:
                _QUEUE.pop(0)


def _enqueue_runs(items: list[dict]) -> int:
    """Haengt Runs an die Queue an und startet bei Bedarf den Worker."""
    global _QUEUE_WORKER
    with _QUEUE_LOCK:
        _QUEUE.extend(items)
        n = len(_QUEUE)
        worker_dead = _QUEUE_WORKER is None or not _QUEUE_WORKER.is_alive()
        if worker_dead and _QUEUE:
            _QUEUE_WORKER = threading.Thread(
                target=_queue_worker_loop, daemon=True, name="bench-queue")
            _QUEUE_WORKER.start()
    return n


def _extract_max_cycles(body: dict) -> int | None:
    """max_cycles aus Request-Body lesen und validieren (None = Task-Standard)."""
    mc = body.get("max_cycles")
    if mc is None or (isinstance(mc, str) and not mc.strip()):
        return None
    try:
        mc = int(mc)
    except (TypeError, ValueError):
        raise HTTPException(400, "max_cycles muss eine Ganzzahl sein")
    if not 1 <= mc <= 99:
        raise HTTPException(400, "max_cycles muss zwischen 1 und 99 liegen")
    return mc


def _extract_skill_temperature(body: dict) -> tuple[bool, float | None]:
    """M15: skill (bool, Default False) + temperature (0.0-2.0, Default 0.2)."""
    skill = bool(body.get("skill", False))
    temp_raw = body.get("temperature")
    temperature: float | None = None  # None = RunConfig-Default (0.2)
    if temp_raw is not None and (not isinstance(temp_raw, str) or temp_raw.strip()):
        try:
            temperature = float(temp_raw)
        except (TypeError, ValueError):
            raise HTTPException(400, "temperature muss eine Zahl sein")
        if not 0.0 <= temperature <= 2.0:
            raise HTTPException(400, "temperature muss zwischen 0.0 und 2.0 liegen")
    return skill, temperature


def _run_benchmark(task_id: str, model: str, max_cycles: int | None = None,
                   campaign_id: str = "",
                   skill: bool | None = None,
                   temperature: float | None = None) -> None:
    """Laeuft im Hintergrund-Thread: echter Agent-Loop mit GNATprove."""
    import os
    from bench.agent.loop import run_loop
    from bench.agent.openrouter_client import OpenRouterClient
    from bench.models.result import RunConfig
    from pathlib import Path as _Path

    # GNATprove sicherstellen (env.sh wird beim Dashboard-Start oft nicht
    # gesourct) -> Standard-Installationspfad vorn an PATH haengen
    gp_bin = _Path.home() / "tools" / "gnatprove-install" / \
        "gnatprove_16.1.0_82528bef" / "bin"
    if gp_bin.exists():
        os.environ["PATH"] = f"{gp_bin}:{os.environ.get('PATH', '')}"

    builder = _TASK_BUILDERS.get(task_id)
    if builder is None:
        raise RuntimeError(f"Task {task_id} ist nicht ausfuehrbar (unbekannt)")
    task = builder()
    if max_cycles is not None:
        task.max_cycles = max_cycles
    task.validate()
    cfg = RunConfig(
        model=model,
        workspace_root=_Path("/tmp/bench_ws"),
        temperature=0.2 if temperature is None else temperature,
        max_tokens=8192,
        skill=bool(skill),
    )
    if campaign_id:
        cfg.campaign_id = campaign_id  # run_loop uebernimmt es in RunResult
    client = _make_client(model)  # Lumo (lumo-*) oder OpenRouter
    run_loop(task, cfg, client)


@app.get("/api/campaign-scores/{campaign_id}")
def campaign_scores(campaign_id: str) -> dict:
    """Task x Modell - Matrix einer Campaign (Dashboard-Panel)."""
    from bench import db
    return db.campaign_matrix(campaign_id)


@app.get("/api/campaigns")
def campaigns() -> list[dict]:
    """Alle Campaigns; mit current_hash = aktueller Stand aus der Registry,
    damit das Frontend Drift anzeigen kann (frozen != current)."""
    from bench import db
    from bench.tasks.registry import compute_task_hash, TASKS_DIR
    camps = db.campaign_overview()
    for c in camps:
        for t in c["tasks"]:
            try:  # Live-Hash (Ghost-Drift vermeiden, s. _validate_campaign)
                cur = compute_task_hash(TASKS_DIR / t["task_id"])
            except Exception:
                cur = _TASK_HASHES.get(t["task_id"])
            t["current_hash"] = cur if cur is not None else None
            t["drift"] = bool(cur) and cur != t["task_hash"]
        c["drift_tasks"] = sum(1 for t in c["tasks"] if t["drift"])
    return camps


def _validate_campaign(body: dict, task_ids: list[str]) -> dict:
    """campaign_id aus Body pruefen: existiert + Hashes passen zu den Tasks.

    Rueckgabe: {"campaign_id": ...} bei fehlender/leerer Auswahl auch "".
    Liefert None, wenn keine Campaign angegeben ist (Normal-Run ohne Campaign).
    """
    cid = str(body.get("campaign_id", "") or "").strip()
    if not cid:
        return {"campaign_id": ""}
    hashes = _dbmod.campaign_hashes(cid)
    if not hashes:
        raise HTTPException(400, f"Campaign '{cid}' unbekannt (zuerst freeze)")
    missing = [t for t in task_ids if t not in hashes]
    if missing:
        raise HTTPException(400,
            f"Task(s) {missing} sind nicht in Campaign '{cid}' eingefroren")
    drift = []
    for t in task_ids:
        # Live-Hash statt Start-Cache: sonst melden Manifest-Edits nach dem
        # Serverstart Ghost-Drift, obwohl Python/DB frisch sind (Lektion vom
        # 14.12., zweiter Vorfall: suites-Edit bei laufendem Server).
        try:
            from bench.tasks.registry import compute_task_hash, TASKS_DIR
            cur = compute_task_hash(TASKS_DIR / t)
        except Exception:
            cur = _TASK_HASHES.get(t)
        if cur is not None and cur != hashes[t]:
            drift.append(t)
    if drift:
        raise HTTPException(409,
            f"Aufgaben-Drift: {drift} wurde(n) seit dem Freeze geaendert - "
            f"neu freezen oder Campaign-Abgleich erzwingen")
    return {"campaign_id": cid}


@app.post("/api/run/start")
def run_start(body: dict) -> dict:
    """Startet einen Benchmark-Run (task_id + model) im Hintergrund-Thread."""
    task_id = str(body.get("task_id", "")).strip()
    model = str(body.get("model", "")).strip()
    if not task_id or not model:
        raise HTTPException(400, "task_id und model sind noetig")
    if task_id not in _TASK_BUILDERS:
        raise HTTPException(400,
            f"Task '{task_id}' ist nicht ausfuehrbar. "
            f"Verfuegbar: {', '.join(sorted(_TASK_BUILDERS))}")
    skill, temperature = _extract_skill_temperature(body)
    camp = _validate_campaign(body, [task_id]) if body.get("campaign_id") else {"campaign_id": ""}
    return _start_or_enqueue(task_id, model,
                             _extract_max_cycles(body), camp["campaign_id"],
                             skill=skill, temperature=temperature)


@app.post("/api/run/enqueue")
def run_enqueue(body: dict) -> dict:
    """Haengt mehrere Runs an die Queue an: {items: [{task_id, model}, ...]}."""
    max_cycles = _extract_max_cycles(body)
    skill, temperature = _extract_skill_temperature(body)
    items = body.get("items") or []
    if not isinstance(items, list) or not items:
        raise HTTPException(400, "items (Liste) noetig")
    clean: list[dict] = []
    camp = {"campaign_id": ""}
    for it in items:
        task_id = str(it.get("task_id", "")).strip()
        model = str(it.get("model", "")).strip()
        if not task_id or not model:
            raise HTTPException(400, "jedes Item braucht task_id + model")
        if task_id not in _TASK_BUILDERS:
            raise HTTPException(400,
                f"Task '{task_id}' ist nicht ausfuehrbar. "
                f"Verfuegbar: {', '.join(sorted(_TASK_BUILDERS))}")
        clean.append({"task_id": task_id, "model": model,
                      "max_cycles": max_cycles})
    if body.get("campaign_id"):
        camp = _validate_campaign(
            body, [c["task_id"] for c in clean])
    for c in clean:
        c["campaign_id"] = camp["campaign_id"]
        c["skill"] = skill
        c["temperature"] = temperature
    queue_len = _enqueue_runs(clean)
    with _QUEUE_LOCK:
        q = [dict(i) for i in _QUEUE]
    return {"queued": len(clean), "queue": q, "queue_len": queue_len}


@app.get("/api/run/queue")
def run_queue() -> dict:
    """Aktuelle Queue (fuer die Badge-Anzeige im Dashboard)."""
    with _QUEUE_LOCK:
        q = [dict(i) for i in _QUEUE]
    return {"queue": q, "running": bool(q)}


@app.delete("/api/run/queue")
def run_queue_clear() -> dict:
    """Queue leeren (laufender Run wird nicht abgebrochen)."""
    with _QUEUE_LOCK:
        _QUEUE.clear()
    return {"cleared": True}


def _start_or_enqueue(task_id: str, model: str,
                      max_cycles: int | None = None,
                      campaign_id: str = "",
                      skill: bool = False,
                      temperature: float | None = None) -> dict:
    """Sofort-Start wenn frei, sonst ans Ende der Queue anhaengen."""
    with _RUN_STATE_LOCK:
        with _QUEUE_LOCK:
            busy = bool(_QUEUE)
        st = run_status()
        if st.get("running") or busy:
            _enqueue_runs([{"task_id": task_id, "model": model,
                            "max_cycles": max_cycles,
                            "campaign_id": campaign_id,
                            "skill": skill, "temperature": temperature}])
            return {"started": False, "queued": True, "task_id": task_id,
                    "model": model, "queue_len": len(_QUEUE)}
        # Lock sofort setzen (state 'starting'), damit kein Doppelstart moeglich
        try:
            STATE_FILE.write_text(json.dumps({
                "phase": "starting", "task_id": task_id, "model": model,
                "cycle": 0, "success": False, "reason": "",
                "campaign_id": campaign_id,
                "skill": skill, "temperature": temperature,
                "updated_at": __import__("datetime").datetime.now(
                    __import__("datetime").timezone.utc).isoformat()}))
        except OSError:
            pass
    t = threading.Thread(
        target=_run_benchmark,
        args=(task_id, model, max_cycles, campaign_id, skill, temperature),
        daemon=True, name=f"bench-{task_id}")
    t.start()
    return {"started": True, "task_id": task_id, "model": model,
            "campaign_id": campaign_id, "skill": skill}


@app.post("/api/run/stop")
def run_stop() -> dict:
    """Stoppt den laufenden Run kooperativ (nach aktuellem Zyklus/Phase)
    und leert optional die Queue. Roher Kill ist nicht noetig: der Loop
    persistiert selbst sauber (reason='stopped_by_user')."""
    from bench import STOP_REQUESTED
    # 1) Laufenden Run stoppen
    st = run_status()
    run_id = st.get("run_id")
    stopped_running = False
    if st.get("running") and run_id:
        STOP_REQUESTED[run_id] = True
        stopped_running = True
    # 2) Queue leeren (laufender Run bleibt davon unberuehrt)
    with _QUEUE_LOCK:
        queued = len(_QUEUE)
        _QUEUE.clear()
    return {"stop_requested": stopped_running, "run_id": run_id,
            "queue_cleared": queued}


@app.get("/api/executable-tasks")
def executable_tasks() -> list[str]:
    """Tasks, die tatsaechlich ausfuehrbar sind (Registry _TASK_BUILDERS)."""
    return sorted(_TASK_BUILDERS)


@app.get("/api/benchmarks")
def benchmarks() -> list[dict]:
    """Benchmark-Suiten (n:m-Zuordnung) mit Task- und Run-Aggregaten."""
    from bench import db
    return db.benchmark_overview()


@app.get("/api/benchmark/{benchmark_id}")
def benchmark_tasks(benchmark_id: str) -> list[dict]:
    """Alle Tasks einer Benchmark-Suite (mit Run-Aggregaten)."""
    from bench import db
    for suite in db.benchmark_overview():
        if suite["benchmark_id"] == benchmark_id:
            out = []
            for t in suite["tasks"]:
                d = dict(t)
                d["models"] = _task_models(d["task_id"])
                out.append(d)
            return out
    return []


def _task_models(task_id: str) -> str:
    """Modell-Breakdown eines Tasks (fuer die Task-Zeilen)."""
    from bench import db
    try:
        with db._conn() as con:
            rows = con.execute(
                """SELECT model, COUNT(*) AS runs, SUM(success) AS ok
                   FROM runs WHERE task_id=? GROUP BY model ORDER BY model""",
                (task_id,),
            ).fetchall()
        return ", ".join(
            f"{r['model'].split('/')[-1]}: {r['ok'] or 0}/{r['runs']}" for r in rows
        ) or "–"
    except Exception:
        return "–"


@app.get("/api/task-families")
def task_families() -> dict:
    """Familien-Info (M9-Dedup) aus den Sidecars: task_id -> {family_id,
    representative} fuer alle Tasks mit family.json. Die Metadaten liegen
    bewusst NICHT in task.json, da das Manifest roh gehasht wird und
    Family-Markierung sonst jeden Campaign-Freeze invalidieren wuerde."""
    from bench.tasks.registry import TASKS_DIR
    out: dict[str, dict] = {}
    for d in sorted(TASKS_DIR.iterdir()):
        fam_file = d / "family.json"
        if not (d.is_dir() and fam_file.exists()):
            continue
        try:
            m = json.loads(fam_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if m.get("family_id"):
            out[d.name] = {
                "family_id": m["family_id"],
                "representative": bool(m.get("family_representative")),
            }
    return out


@app.get("/api/runs")
def runs() -> list[dict]:
    out = []
    if RESULTS_DIR.exists():
        for f in sorted(RESULTS_DIR.glob("*.json"), reverse=True):
            try:
                d = json.loads(f.read_text())
            except json.JSONDecodeError:
                continue
            out.append(
                {
                    "run_id": d.get("run_id"),
                    "task_id": d.get("task_id"),
                    "model": d.get("model"),
                    "success": d.get("success"),
                    "reason": d.get("reason"),
                    "skill": d.get("skill"),
                    "temperature": d.get("temperature"),
                    "cycles": len(d.get("cycles", [])),
                    "tokens": sum(
                        c.get("tokens_in", 0) + c.get("tokens_out", 0)
                        for c in d.get("cycles", [])
                    ),
                    "cost_usd": round(
                        sum(c.get("cost_usd", 0) for c in d.get("cycles", [])), 6
                    ),
                    "started_at": d.get("started_at"),
                    "finished_at": d.get("finished_at"),
                    "duration_s": _run_duration(d),
                    "llm_s": round(
                        sum(c.get("llm_wall_s") or 0 for c in d.get("cycles", [])), 1
                    ) or None,
                    "gnat_s": round(
                        sum(c.get("gnatprove_wall_s") or 0
                            for c in d.get("cycles", [])), 1
                    ) or None,
                    "file": f.name,
                }
            )
    return out


def _run_duration(d: dict) -> float | None:
    """Gesamtzeit eines Runs: Zeitstempel-Differenz, sonst Summe der Zykluszeiten."""
    try:
        from datetime import datetime
        s = datetime.fromisoformat(d["started_at"])
        e = datetime.fromisoformat(d["finished_at"])
        return round((e - s).total_seconds(), 1)
    except (KeyError, TypeError, ValueError):
        # Fallback: Summe der Zyklus-Zeiten (altere Results ohne finished_at)
        return round(
            sum(c.get("wall_s") or 0 for c in d.get("cycles", [])), 1
        ) or None


@app.get("/api/notes")
def get_notes() -> dict:
    """Checkliste/Notizen des Nutzers (persistente Notes-Datei)."""
    p = Path(_notes_path())
    if not p.exists():
        return {"text": ""}
    return {"text": p.read_text()}


def _notes_path() -> str:
    return str(ROOT / "notes.md")


@app.post("/api/notes")
def save_notes(body: dict) -> dict:
    """Notes speichern (einfaches Ueberschreiben)."""
    text = str(body.get("text", ""))
    if len(text) > 100_000:
        raise HTTPException(400, "Notizen zu lang (max 100k Zeichen)")
    p = Path(_notes_path())
    p.write_text(text)
    return {"saved": True, "chars": len(text)}


@app.get("/api/cycles/{run_file}")
def run_cycles(run_file: str) -> list[dict]:
    """Alle Zyklen eines Runs inkl. llm_output/unproved_list (fuer Zyklus-Wahl)."""
    p = RESULTS_DIR / Path(run_file).name
    if not p.exists():
        raise HTTPException(404, f"Run {run_file} nicht gefunden")
    d = json.loads(p.read_text())
    out = []
    for c in d.get("cycles", []):
        out.append(
            {
                "cycle": c.get("cycle"),
                "open_vcs": c.get("open_vcs"),
                "proved_vcs": c.get("proved_vcs"),
                "wall_s": c.get("wall_s"),
                "llm_wall_s": c.get("llm_wall_s"),
                "gnatprove_wall_s": c.get("gnatprove_wall_s"),
                "tokens_in": c.get("tokens_in"),
                "tokens_out": c.get("tokens_out"),
                "tampered": c.get("tampered"),
                "oracle": c.get("oracle"),
                "oracle_feedback": c.get("oracle_feedback"),
                "error": c.get("error"),
                "llm_output": c.get("llm_output"),
                "unproved_list": c.get("unproved_list"),
            }
        )
    return out


@app.get("/api/prompts/{run_file}")
def run_prompts(run_file: str) -> list[dict]:
    """Gespeicherte System-/User-Prompts eines Runs (Gruppierung nach Zyklus)."""
    run_id = Path(run_file).stem  # <run_id>.json -> run_id
    from bench import db
    prompts = db.get_prompts(run_id)
    out: dict[int, dict] = {}
    for p in prompts:
        entry = out.setdefault(p["cycle"], {"cycle": p["cycle"], "system": None,
                                            "user": None})
        if p["role"] == "system":
            entry["system"] = p["content"]
        else:
            entry["user"] = p["content"]
    return sorted(out.values(), key=lambda e: e["cycle"])


@app.get("/api/runs/{run_file}")
def run_detail(run_file: str) -> dict:
    p = RESULTS_DIR / Path(run_file).name  # Path-Traversal verhindern
    if not p.exists():
        raise HTTPException(404, f"Run {run_file} nicht gefunden")
    return json.loads(p.read_text())


@app.get("/api/workspace/{run_id}/{fname}")
def workspace_file(run_id: str, fname: str) -> dict:
    """Einzelne Workspace-Datei lesen (fuer den Delta-View/Vergleich)."""
    # run_id enthaelt nur [A-Za-z0-9_.-], fname muss auf .ads/.adb/.gpr enden
    safe_run = "".join(ch for ch in run_id if ch.isalnum() or ch in "._-")
    if "/" in fname or "\\" in fname or ".." in fname:
        raise HTTPException(400, "ungueltiger Dateiname")
    if not fname.endswith((".ads", ".adb", ".gpr")):
        raise HTTPException(400, "nur .ads/.adb/.gpr lesbar")
    ws = Path("/tmp/bench_ws") / safe_run / fname
    if not ws.exists():
        raise HTTPException(404, f"{fname} im Workspace nicht gefunden")
    return {"file": fname, "content": ws.read_text()}
