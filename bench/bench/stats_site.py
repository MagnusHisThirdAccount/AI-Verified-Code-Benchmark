#!/usr/bin/env python3
"""Statistik-Seite fuer den SPARK/Ada-Benchmark (M13-X, 15.12.2026).

Liest bench.db und rendert eine selbststaendige HTML-Seite nach
results/stats.html. Reine Standardbibliothek + Inline-SVG, keine
externen Assets — die Datei funktioniert offline und im Tunnel.

Aufruf:  .venv/bin/python bench/stats_site.py
"""

from __future__ import annotations

import html
import json
import sqlite3
from collections import defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "bench.db"
OUT = ROOT / "results" / "stats.html"

QUEUE_ERR_PREFIX = "queue_error"
ACCENT = "#6d4aff"
GREEN = "#22a06b"
RED = "#e5484d"
GREY = "#8b8fa3"
LIGHT = "#e6e6ef"

C = "'"


def q(con: sqlite3.Connection, sql: str, args: tuple = ()) -> list[dict]:
    con.row_factory = sqlite3.Row
    return [dict(r) for r in con.execute(sql, args)]


# --------------------------------------------------------------------------
# Daten sammeln
# --------------------------------------------------------------------------

def collect() -> dict:
    con = sqlite3.connect(DB)
    runs = q(con, "SELECT * FROM runs ORDER BY started_at")
    cycles = q(con, "SELECT * FROM cycles ORDER BY run_id, cycle")

    real = [r for r in runs if not str(r["reason"] or "").startswith(QUEUE_ERR_PREFIX)]
    ok = [r for r in real if r["success"]]

    cyc_by_run: dict[str, list[dict]] = defaultdict(list)
    for c in cycles:
        cyc_by_run[c["run_id"]].append(c)

    models: dict[str, dict] = defaultdict(lambda: {"runs": 0, "ok": 0, "cost": 0.0, "tin": 0, "tout": 0})
    for r in real:
        m = models[r["model"]]
        m["runs"] += 1
        m["ok"] += int(r["success"])
        for c in cyc_by_run.get(r["run_id"], []):
            m["cost"] += c["cost_usd"] or 0
            m["tin"] += c["tokens_in"] or 0
            m["tout"] += c["tokens_out"] or 0

    tasks: dict[str, dict] = defaultdict(lambda: {"runs": 0, "ok": 0})
    for r in real:
        t = tasks[r["task_id"]]
        t["runs"] += 1
        t["ok"] += int(r["success"])

    reasons: dict[str, int] = defaultdict(int)
    for r in real:
        reasons[(r["reason"] or "unbekannt").split(":")[0] or "unbekannt"] += 1

    # Timing aus Zyklen echter Runs
    real_ids = {r["run_id"] for r in real}
    llm_s = sum(c["llm_wall_s"] or 0 for c in cycles if c["run_id"] in real_ids)
    gp_s = sum(c["gnatprove_wall_s"] or 0 for c in cycles if c["run_id"] in real_ids)
    n_cyc = sum(len(v) for k, v in cyc_by_run.items() if k in real_ids)

    total_cost = sum(m["cost"] for m in models.values())

    # Campaigns + Orakel-Bereitschaft
    camps = q(con, "SELECT * FROM campaigns ORDER BY frozen_at")
    for cp in camps:
        mem = q(con, "SELECT task_id FROM campaign_tasks WHERE campaign_id=? ORDER BY task_id",
                (cp["campaign_id"],))
        cp["members"] = [m["task_id"] for m in mem]
        drv_dir = ROOT / "bench" / "verify" / "oracle_drivers"
        ready = 0
        for tid in cp["members"]:
            tdir = ROOT / "tasks" / tid
            has_vec = (tdir / "oracle_vectors.txt").exists() or (tdir / "oracle_vectors.json").exists()
            has_cache = (tdir / "oracle_expected.txt").exists()
            has_drv = (tdir / "oracle_driver.ada").exists() or bool(drv_dir.exists() and list(drv_dir.glob("*.ada")))
            if has_vec and has_cache and has_drv:
                ready += 1
        cp["oracle_ready"] = ready

    con.close()
    return {
        "generated": datetime.now().strftime("%d.%m.%Y %H:%M"),
        "runs_total": len(runs),
        "runs_real": len(real),
        "runs_ok": len(ok),
        "models": dict(models),
        "tasks": dict(tasks),
        "reasons": dict(reasons),
        "llm_s": llm_s, "gp_s": gp_s, "n_cyc": n_cyc,
        "total_cost": total_cost,
        "campaigns": camps,
        "real_runs": real,
    }


# --------------------------------------------------------------------------
# SVG-Helfer
# --------------------------------------------------------------------------

def bar_h(items: list[tuple[str, float, float]], width: int = 640, unit: str = "",
          color_fn=None) -> str:
    """Horizontales Balkendiagramm: (Label, Wert1=ok, Wert2=fail)."""
    rows = []
    label_w, val_w, bh, gap = 190, width - 200, 18, 8
    vmax = max((a + b for _, a, b in items), default=1) or 1
    for i, (label, a, b) in enumerate(items):
        y = i * (bh + gap)
        wa = a / vmax * val_w
        wb = b / vmax * val_w
        ca = color_fn(i) if color_fn else GREEN
        cb = RED
        txt = html.escape(label)[:26]
        total = a + b
        rows.append(
            f'<text x="{label_w - 8}" y="{y + bh - 5}" text-anchor="end" class="lbl">{txt}</text>'
            f'<rect x="{label_w}" y="{y}" width="{max(wa, a > 0 and 2)}" height="{bh}" rx="3" fill="{ca}"/>'
            + (f'<rect x="{label_w + wa}" y="{y}" width="{max(wb, 2)}" height="{bh}" rx="3" fill="{cb}" opacity="0.75"/>'
               if b > 0 else '')
            + f'<text x="{label_w + wa + wb + 6}" y="{y + bh - 5}" class="val">{int(total)}</text>'
        )
    h = len(items) * (bh + gap) + 4
    return f'<svg viewBox="0 0 {width} {h}" class="chart">{"".join(rows)}</svg>'


def donut(parts: list[tuple[str, float, str]], size: int = 170) -> str:
    total = sum(v for _, v, _ in parts) or 1
    r, cx, cy, sw = size / 2 - 14, size / 2, size / 2, 22
    circ = 2 * 3.14159 * r
    segs, off, legend = [], 0.0, []
    for name, val, col in parts:
        frac = val / total
        segs.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{col}" '
                    f'stroke-width="{sw}" stroke-dasharray="{frac * circ:.1f} {circ:.1f}" '
                    f'stroke-dashoffset="{-off * circ:.1f}" transform="rotate(-90 {cx} {cy})"/>')
        off += frac
        legend.append(f'<span class="lg"><i style="background:{col}"></i>'
                      f'{html.escape(name)} <b>{int(val)}</b></span>')
    return (f'<svg viewBox="0 0 {size} {size}" class="donut">'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#26263a" stroke-width="{sw}"/>'
            + "".join(segs) + '</svg><div class="legend">' + "".join(legend) + "</div>")


def timebars(items: list[tuple[str, float, float]], width: int = 680, height: int = 200) -> str:
    """(Label, llm_s, prove_s) vertikal gestapelt."""
    n = len(items)
    if n == 0:
        return ""
    bw, gap = width / (n * 1.6), 10
    plot_w = n * (bw + gap)
    vmax = max(a + b for _, a, b in items) or 1
    ph = height - 34
    rows = []
    for i, (label, a, b) in enumerate(items):
        x = i * (bw + gap) + 4
        ha = a / vmax * ph
        hb = b / vmax * ph
        rows.append(f'<rect x="{x:.0f}" y="{34 + ph - ha:.0f}" width="{bw:.0f}" height="{ha:.0f}" fill="{ACCENT}" rx="3"/>'
                    f'<rect x="{x:.0f}" y="{34 + ph - ha - hb:.0f}" width="{bw:.0f}" height="{hb:.0f}" fill="{GREEN}" rx="3"/>'
                    f'<text x="{x + bw / 2:.0f}" y="{height - 8}" text-anchor="middle" class="lbl">{label}</text>')
    axis = f'<line x1="0" y1="{34 + ph}" x2="{plot_w}" y2="{34 + ph}" stroke="{LIGHT}" stroke-width="1"/>'
    return f'<svg viewBox="0 0 {plot_w:.0f} {height}" class="chart">{axis}{"".join(rows)}</svg>'


# --------------------------------------------------------------------------
# Render
# --------------------------------------------------------------------------

def render(d: dict) -> str:
    succ_rate = 100 * d["runs_ok"] / d["runs_real"] if d["runs_real"] else 0
    kpi = f"""
    <div class="kpis">
      <div class="kpi"><div class="kv">{d['runs_real']}</div><div class="kl">Echte Runs (ohne Queue-Fehler)</div></div>
      <div class="kpi"><div class="kv">{d['runs_ok']}</div><div class="kl">Gate bestanden</div></div>
      <div class="kpi"><div class="kv">{succ_rate:.0f}&nbsp;%</div><div class="kl">Erfolgsquote (echte Runs)</div></div>
      <div class="kpi"><div class="kv">${d['total_cost']:.2f}</div><div class="kl">Gesamtkosten LLM</div></div>
      <div class="kpi"><div class="kv">{d['n_cyc']}</div><div class="kl">Zyklen insgesamt</div></div>
    </div>"""

    # Modelle
    mitems = [(k.replace("anthropic/", "").replace("openai/", "").replace("deepseek/", ""),
               v["ok"], v["runs"] - v["ok"]) for k, v in sorted(d["models"].items(),
                                                                key=lambda kv: -kv[1]["runs"])]
    mcolors = lambda i: ACCENT
    model_chart = bar_h(mitems, color_fn=mcolors)
    mrows = "".join(
        f"<tr><td>{html.escape(k.split('/')[-1])}</td><td>{v['runs']}</td>"
        f"<td>{v['ok']}</td><td>{100 * v['ok'] / v['runs']:.0f}%</td>"
        f"<td>${v['cost']:.3f}</td><td>{v['tin']:,}</td><td>{v['tout']:,}</td></tr>"
        for k, v in sorted(d["models"].items(), key=lambda kv: -kv[1]["runs"]))

    # Tasks
    titems = sorted(d["tasks"].items(), key=lambda kv: -kv[1]["runs"])
    task_chart = bar_h([(k, v["ok"], v["runs"] - v["ok"]) for k, v in titems])

    # Reasons-Donut (echte Runs)
    col_map = {"gate_passed": GREEN, "stopped_by_user": GREY, "max_cycles": "#f5a524",
               "unbekannt": "#8884"}
    rparts = [(k, v, col_map.get(k, "#555")) for k, v in sorted(d["reasons"].items(),
                                                                key=lambda kv: -kv[1])]
    reason_donut = donut(rparts)

    # Zeitleiste: echte Runs kumulativ
    tl = defaultdict(lambda: [0, 0])
    for r in d["real_runs"]:
        t = (r["started_at"] or "")[11:16]
        tl[t][0] += 1
        tl[t][1] += int(r["success"])
    keys = sorted(tl)
    cum, cums = 0, 0
    tl_items = []
    for k in keys:
        cum += tl[k][0]
        cums += tl[k][1]
        tl_items.append((k, cum, cums))
    tl_svg = ""
    if tl_items:
        w, h, ph = 680, 210, 150
        n = len(tl_items)
        plot_w = n * 46
        rows = []
        prev = None
        pts = []
        for i, (k, tot, okc) in enumerate(tl_items):
            x = i * 46 + 23
            y = 30 + ph - okc / max(cum, 1) * ph
            pts.append((x, y))
            rows.append(f'<circle cx="{x}" cy="{y:.0f}" r="4" fill="{GREEN}"/>'
                        f'<text x="{x}" y="{h - 6}" text-anchor="middle" class="lbl">{k}</text>')
        path = "M" + " L".join(f"{x:.0f},{y:.0f}" for x, y in pts)
        rows.insert(0, f'<path d="{path}" fill="none" stroke="{GREEN}" stroke-width="2"/>')
        rows.insert(0, f'<line x1="0" y1="{30 + ph}" x2="{plot_w}" y2="{30 + ph}" stroke="{LIGHT}"/>')
        tl_svg = f'<svg viewBox="0 0 {plot_w} {h}" class="chart">{"".join(rows)}</svg>'

    # Timing
    tim_svg = ""
    if d["llm_s"] or d["gp_s"]:
        share_llm = d["llm_s"] / (d["llm_s"] + d["gp_s"]) * 100
        tim_svg = (
            '<div class="splitbar">'
            f'<div style="width:{share_llm:.1f}%; background:{ACCENT}"></div>'
            f'<div style="width:{100 - share_llm:.1f}%; background:{GREEN}"></div></div>'
            f'<div class="splitlbl"><span>LLM {d["llm_s"]:.0f}&nbsp;s ({share_llm:.0f}%)</span>'
            f'<span>GNATprove {d["gp_s"]:.0f}&nbsp;s ({100 - share_llm:.0f}%)</span></div>')

    # Campaigns
    crows = ""
    for cp in d["campaigns"]:
        crows += (f"<tr><td><b>{html.escape(cp['campaign_id'])}</b></td>"
                  f"<td>{html.escape(cp['name'])}</td>"
                  f"<td>{len(cp['members'])}</td>"
                  f"<td>{cp['oracle_ready']} / {len(cp['members'])}</td>"
                  f"<td>{(cp['frozen_at'] or '')[:16]}</td></tr>")

    return f"""<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Benchmark-Statistik</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font-family:'Inter',system-ui,sans-serif; background:#131320; color:#eaeaef; }}
  .wrap {{ max-width:1060px; margin:0 auto; padding:32px 20px 60px; }}
  h1 {{ font-size:1.7rem; margin:0 0 4px; }}
  h1 span {{ color:{ACCENT}; }}
  .sub {{ color:{GREY}; margin-bottom:28px; font-size:.9rem; }}
  h2 {{ font-size:1.05rem; margin:34px 0 12px; letter-spacing:.02em; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; }}
  .kpi {{ background:#1b1b2c; border:1px solid #2a2a40; border-radius:12px; padding:14px 16px; }}
  .kv {{ font-size:1.55rem; font-weight:700; }}
  .kl {{ color:{GREY}; font-size:.78rem; margin-top:2px; }}
  .card {{ background:#1b1b2c; border:1px solid #2a2a40; border-radius:12px; padding:16px 18px; }}
  .grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; }}
  @media (max-width:820px) {{ .grid2 {{ grid-template-columns:1fr; }} }}
  table {{ width:100%; border-collapse:collapse; font-size:.87rem; }}
  th,td {{ text-align:left; padding:7px 10px; border-bottom:1px solid #2a2a40; }}
  th {{ color:{GREY}; font-weight:600; font-size:.78rem; text-transform:uppercase; letter-spacing:.05em; }}
  .chart {{ width:100%; height:auto; }}
  .lbl {{ fill:{GREY}; font-size:11px; }}
  .val {{ fill:#eaeaef; font-size:11px; font-weight:600; }}
  .legend {{ display:flex; flex-wrap:wrap; gap:10px 18px; margin-top:10px; font-size:.85rem; }}
  .lg i {{ display:inline-block; width:10px; height:10px; border-radius:3px; margin-right:6px; vertical-align:-1px; }}
  .donut {{ width:150px; display:block; margin:0 auto; }}
  .splitbar {{ display:flex; height:26px; border-radius:8px; overflow:hidden; }}
  .splitlbl {{ display:flex; justify-content:space-between; color:{GREY}; font-size:.82rem; margin-top:6px; }}
  .note {{ color:{GREY}; font-size:.8rem; margin-top:8px; }}
  footer {{ margin-top:40px; color:{GREY}; font-size:.78rem; }}
</style></head><body><div class="wrap">
<h1>SPARK-Benchmark <span>Statistik</span></h1>
<div class="sub">Generiert {d['generated']} &middot; Quelle: bench.db &middot; Neuladen: <code>python bench/stats_site.py</code></div>
{kpi}

<h2>Modellvergleich</h2>
<div class="card">{model_chart}
<table><tr><th>Modell</th><th>Runs</th><th>Erfolg</th><th>Quote</th><th>Kosten</th><th>Tokens in</th><th>Tokens out</th></tr>{mrows}</table>
<div class="note">Queue-Fehler (fehlender API-Key) zaehlen nicht als Modellversuch.</div></div>

<h2>Erfolg je Task</h2>
<div class="card">{task_chart}</div>

<div class="grid2">
<div><h2>Run-Ausgaenge</h2><div class="card">{reason_donut}</div></div>
<div><h2>Zeit: LLM vs. Verifikation</h2><div class="card">{tim_svg}
<div class="note">Summe ueber {d['n_cyc']} Zyklen echter Runs.</div></div></div>
</div>

<h2>Erfolge ueber die Zeit (kumulativ)</h2>
<div class="card">{tl_svg or '<div class="note">Keine Daten.</div>'}</div>

<h2>Campaigns</h2>
<div class="card"><table><tr><th>ID</th><th>Name</th><th>Tasks</th><th>Orakel bereit</th><th>Freeze</th></tr>{crows}</table>
<div class="note">„Orakel bereit“ = Referenz-Cache + Testvektoren + Treiber vorhanden. Treiber sind familienweit, daher zaehlt vorhandener Familientreiber fuer jedes Mitglied.</div></div>

<footer>SPARK/Ada-LLM-Benchmark &middot; statisch generiert, keine externen Abhaengigkeiten.</footer>
</div></body></html>"""


def main() -> None:
    data = collect()
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(render(data), encoding="utf-8")
    print(f"geschrieben: {OUT} ({OUT.stat().st_size // 1024} KiB)")


if __name__ == "__main__":
    main()
