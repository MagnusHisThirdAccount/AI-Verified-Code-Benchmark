"""Agent-Loop (M1.2): OpenRouter-Call -> Code extrahieren -> gnatprove -> Gate."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
import sys

from bench.agent.openrouter_client import OpenRouterClient, extract_code_blocks
from bench.agent.skill_loader import load_skill
from bench.models.result import CycleRecord
from bench.verify import gnatprove as gp


def file_checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checksum_violation(ws: Path, protected: dict[str, str]) -> str | None:
    """Prueft, ob eine geschuetzte Datei veraendert wurde. Gibt Dateiname zurueck."""
    for fname, digest in protected.items():
        p = ws / fname
        if not p.exists():
            return f"{fname} (geloescht)"
        if file_checksum(p) != digest:
            return fname
    return None


def build_messages(task, files_content: dict[str, str], feedback: str | None,
                   cycle: int, skill: bool = False) -> list[dict]:
    if task.mode == "A":
        prot = ", ".join(task.protected_files) if task.protected_files else "(keine)"
        desc = f"{task.description}\n\n" if task.description else ""
        task_desc = (
            f"{desc}"
            "Vervollstaendige die im Workspace mit 'TODO' markierten "
            "Subprogrammbodies so, dass alle SPARK-Contracts (Pre/Post, "
            "Subtypen) exakt erfuellt sind und GNATprove alle Checks beweist. "
            f"Geschuetzte Dateien, die du nicht veraendern darfst: {prot}."
        )
    else:
        task_desc = task.spec_prompt or "Implementiere die Aufgabe."
    ctx = "\n\n".join(
        f"--- {name} ---\n{content}" for name, content in files_content.items()
    )
    sys_msg = (
        "Du bist ein Ada/SPARK-Experte. Du antwortest AUSSCHLIESSLICH mit "
        "vollstaendigen Dateien in Ada-Codebloecken. Jeder Block beginnt mit "
        "'-- file: <dateiname>' als erster Zeile. Schreibe nur Dateien, die du "
        "aendern willst. Die SPARK-Contracts (Pre/Post, Subtypen) muessen "
        "eingehalten werden und du darfst die geschuetzten Dateien "
        "(Spezifikationen) nicht aendern."
    )
    # M15: ada-spark-Skill in den System-Prompt injizieren (alle Zyklen —
    # build_messages baut den Kontext pro Zyklus neu, ohne Injektion waere
    # der Skill ab Zyklus 2 verschwunden).
    if skill:
        skill_text = load_skill()
        if skill_text:
            sys_msg = sys_msg + "\n\n--- Skill: Ada/SPARK ---\n\n" + skill_text
    user_parts = [task_desc, "Aktueller Workspace:\n", ctx]
    if feedback:
        user_parts.append(
            f"\nGNATprove-Feedback aus Zyklus {cycle - 1} "
            f"(behebe diese Probleme):\n{feedback}"
        )
    return [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": "\n".join(user_parts)},
    ]


_LAST_LLM = {"text": None}  # letzter Agent-Output (Session-global, fuer State)
_PHASE_START = {"phase": None, "t0": 0.0}  # Stoppuhr der aktuellen Phase


def _publish_state(run, task, phase: str, extra: dict | None = None) -> None:
    """Live-Status fuer das Dashboard nach bench/state.json schreiben (Letzter-Wins)."""
    import json
    from bench import STATE_FILE
    global _PHASE_START
    now = time.perf_counter()
    if phase != _PHASE_START.get("phase"):
        _PHASE_START = {"phase": phase, "t0": now}
    data = {
        "run_id": run.run_id,
        "task_id": run.task_id,
        "model": run.model,
        "phase": phase,  # "llm_call" | "apply_edit" | "gnatprove" | "gate" | "done"
        "phase_elapsed_s": round(now - _PHASE_START.get("t0", now), 2),
        "cycle": len(run.cycles),
        "max_cycles": task.max_cycles,
        "success": run.success,
        "reason": run.reason,
        "workspace": str(run.workspace) if run.workspace else None,
        "last_cycle": run.cycles[-1].__dict__ if run.cycles else None,
        "updated_at": __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat(),
        "llm_output": _LAST_LLM.get("text"),
        **(extra or {}),
    }
    try:
        Path(STATE_FILE).write_text(json.dumps(data, indent=2, default=str))
    except OSError:
        pass


def _save_result(run) -> None:
    """Finalen Run nach results/<run_id>.json schreiben."""
    import json
    from bench import RESULTS_DIR
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / f"{run.run_id}.json"
    out.write_text(run.to_json())


def run_loop(task, cfg, client: OpenRouterClient | None) -> object:
    from bench.models.result import RunResult
    from datetime import datetime, timezone

    run = RunResult(
        run_id=f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{task.task_id}_{cfg.model.split('/')[-1]}_s{'1' if getattr(cfg, 'skill', False) else '0'}_t{getattr(cfg, 'temperature', 0.0):.2f}",
        task_id=task.task_id,
        model=cfg.model,
        started_at=datetime.now(timezone.utc).isoformat(),
        task_hash=getattr(task, "task_hash", "") or "",
        campaign_id=getattr(cfg, "campaign_id", "") or "",
        skill=getattr(cfg, "skill", False),
        temperature=cfg.temperature,
    )

    ws = Path(cfg.workspace_root) / run.run_id
    ws.mkdir(parents=True, exist_ok=True)

    # Workspace anlegen (Template)
    if task.template_dir is not None:
        import shutil
        shutil.copytree(task.template_dir, ws, dirs_exist_ok=True)
    elif hasattr(sys.modules[__name__], "_template_writer"):
        pass
    if getattr(task, "writer", None):
        task.writer(ws)

    run.workspace = ws

    from bench import db
    db.register_task(task)
    db.start_run(run)

    protected = {
        f: file_checksum(ws / f) for f in task.protected_files
    } if task.protected_files else {}

    feedback = None
    for cycle in range(1, task.max_cycles + 1):
        files_content = {
            p.name: p.read_text()
            for p in sorted(ws.glob("*.ad[bs]"))
        }
        rec = CycleRecord(cycle=cycle, open_vcs=0, proved_vcs=0, wall_s=0.0)
        blocks: dict = {}

        if client is not None:
            msgs = build_messages(task, files_content, feedback, cycle,
                                  skill=getattr(cfg, "skill", False))
            db.record_prompts(run, cycle, msgs)
            _publish_state(run, task, "llm_call")
            t0 = time.perf_counter()
            try:
                text, usage = client.complete(
                    msgs, cfg.model, cfg.temperature, cfg.max_tokens
                )
                rec.llm_wall_s = time.perf_counter() - t0
                rec.tokens_in = usage.get("prompt_tokens", 0)
                rec.tokens_out = usage.get("completion_tokens", 0)
                rec.cost_usd = float(usage.get("cost", 0.0))
                rec.llm_output = text
                _LAST_LLM["text"] = text
                _publish_state(run, task, "apply_edit",
                               extra={"llm_output": text})
            except Exception as e:  # noqa: BLE001
                rec.error = str(e)
                run.cycles.append(rec)
                run.reason = f"api_error: {e}"
                run.finalize()
                # WICHTIG: fehlgeschlagene Runs genauso persistieren wie
                # erfolgreiche, sonst verschwinden sie aus Historie/DB und
                # state.json bleibt in der alten Phase haengen.
                _publish_state(run, task, "done")
                _save_result(run)
                db.finish_run(run)
                return run
            blocks = extract_code_blocks(text)
            tamper = None
            for fname, code in blocks.items():
                if fname in protected:
                    tamper = fname
                    continue  # Aenderung an geschuetzter Datei verwerfen
                (ws / fname).write_text(code)
            if tamper:
                rec.tampered = True
                feedback = (
                    f"VERBOTEN: Du hast versucht, die geschuetzte Datei "
                    f"{tamper} zu aendern. Das ist nicht erlaubt."
                )
        # GNATprove (Feingate) — M16: per-File-Cache, unveränderte Dateien
        # werden aus results/inc_cache/<task_id>/ übernommen (nur PROVED-
        # Ergebnisse werden persistiert, Kompilefehler brechen pro File ab).
        _publish_state(run, task, "gnatprove")
        t_gp0 = time.perf_counter()
        _lvl = getattr(task, "prove_level", None) or cfg.gnatprove_level
        try:
            from bench.tasks.inccache import (
                prove_ws_incremental, set_target,
            )
            set_target(task.task_id)
            result, inc_stats = prove_ws_incremental(
                ws, gpr=task.gpr, level=_lvl, jobs=cfg.jobs
            )
            rec.cache_hits = inc_stats["cache_hits"]
            rec.fresh_files = inc_stats["fresh_files"]
        except Exception:  # fallback: klassischer Voll-Lauf, kein Cache
            result = gp.run_gnatprove(ws, gpr=task.gpr, level=_lvl,
                                      jobs=cfg.jobs)
            inc_stats = None
            rec.cache_hits = 0
            rec.fresh_files = 0
        rec.gnatprove_wall_s = time.perf_counter() - t_gp0
        rec.wall_s = result.duration_s  # M16: nur frische Beweisarbeit (Hits = 0 s)
        rec.open_vcs = result.open_vcs
        rec.proved_vcs = result.proved
        rec.wall_s = result.duration_s
        rec.unproved_list = [
            f"{m['file']}:{m['line']}:{m['col']}: {m['message']}"
            for m in result.messages if not m['proved']
        ]
        # M17: Fehlerbild pro Zyklus kategorisieren (Syntax/Compile vs.
        # Termination vs. Invariante vs. Post vs. Rest) — fuer Difficulty-
        # Kalibrierung: ein Glimmer-Fail durch Compile ist etwas anderes als
        # ein Fail durch offene Beweispflichten.
        rec.compile_ok = result.compile_ok
        for m in result.messages:
            if m.get("proved"):
                continue
            msg = str(m.get("message", "")).lower()
            if ("always_terminates" in msg or "terminat" in msg
                    or "loop variant" in msg):
                rec.unproved_termination += 1
            elif "loop invariant" in msg:
                rec.unproved_invariant += 1
            elif "postcondition" in msg:
                rec.unproved_post += 1
            else:
                rec.unproved_other += 1
        run.cycles.append(rec)
        db.record_cycle(run, rec)
        _publish_state(run, task, "gate", extra={"unproved_list": [
            f"{m['file']}:{m['line']}:{m['col']}: {m['message']}"
            for m in result.messages if not m['proved']
        ]})

        if result.gate_passed:
            # M10: Behavior-Oracle NACH GNATprove (proof gruen ist notwendig,
            # nicht hinreichend): differenzial gegen die Musterloesung.
            from bench.verify.behavior import check_behavior
            from bench.tasks.registry import TASKS_DIR as _TASKS_DIR
            if (_TASKS_DIR / task.task_id / "oracle_driver.ada").exists():
                _publish_state(run, task, "behavior")
                try:
                    behave = check_behavior(_TASKS_DIR / task.task_id, ws)
                except Exception as e:  # noqa: BLE001
                    behave = None
                    run.reason = f"behave_error: {e}"
                if behave is None:
                    # Oracle-Crash darf NICHT als Erfolg durchrutschen
                    # (fail-closed). M11: Auch hier weitermachen (neuer
                    # Zyklus mit Feedback); der Run endet spaeter ueber
                    # max_cycles, falls der Crash wiederholt auftritt.
                    run.success = False
                    rec.oracle = "error"
                    feedback = f"ORACLE-FEHLER: {run.reason}"
                    rec.oracle_feedback = feedback  # M13-XI: Feedback persistieren
                    run.cycles[-1] = rec
                    db.record_cycle(run, rec)  # Zyklus-Update persistieren
                    _publish_state(run, task, "gate",
                                   extra={"unproved_list": [run.reason]})
                    continue
                if not behave.passed:
                    # M11: Mismatch ist kein Abbruch mehr, sondern ein
                    # normales Gate-Fail: Naechster Zyklus startet mit dem
                    # Mismatch-Feedback. Bei max_cycles endet der Run mit
                    # reason='behave_mismatch' (letzte Ursache gewinnt).
                    run.success = False
                    run.reason = "behave_mismatch"
                    rec.oracle = "mismatch"
                    if behave.mismatch:
                        feedback = ("ORACLE-MISMATCH: Verhalten weicht von der "
                                    "Musterloesung ab: " +
                                    "; ".join(behave.mismatch[:3]) +
                                    " Ueberarbeite die Implementierung.")
                    else:
                        feedback = f"ORACLE-FEHLER: {behave.error}"
                    rec.oracle_feedback = feedback  # M13-XI: Feedback persistieren
                    run.cycles[-1] = rec
                    db.record_cycle(run, rec)  # Zyklus-Update persistieren
                    _publish_state(run, task, "gate",
                                   extra={"unproved_list": [feedback]})
                    continue
                # Orakel bestanden: Zyklus erfolgreich markieren
                rec.oracle = "passed"
                rec.oracle_feedback = None  # M13-XI: kein Feedback beim Erfolg
                run.cycles[-1] = rec
                db.record_cycle(run, rec)  # Zyklus-Update persistieren
            run.success = True
            run.reason = "gate_passed"
            break
        feedback = gp.feedback_text(result)
        if client is not None and not blocks:
            feedback = ("HINWEIS: In deiner Antwort wurde kein Ada-Codeblock erkannt "
                        "— der Workspace blieb unveraendert. Antworte mit einem "
                        "Markdown-Codeblock ```ada ... ```, erste Zeile '-- file: "
                        "<dateiname>'.\n\n" + feedback)

        # Kooperativer Stopp: Dashboard hat Stopp angefordert -> Run sauber
        # beenden (persistiert wie jeder andere finale Zustand).
        from bench import STOP_REQUESTED
        if STOP_REQUESTED.get(run.run_id):
            STOP_REQUESTED.pop(run.run_id, None)
            run.reason = "stopped_by_user"
            break

    else:
        run.reason = "max_cycles"

    run.finalize()
    _publish_state(run, task, "done")
    _save_result(run)
    db.finish_run(run)
    return run
