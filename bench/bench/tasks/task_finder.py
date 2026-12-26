#!/usr/bin/env python3
"""Task-Finder: findet potenzielle Benchmark-Aufgaben im Upstream-Repo.

Scannt alle .ads/.adb in Tobias' Projekten, extrahiert jedes Subprogramm mit
Spezifikation und Body und bewertet, ob daraus ein Benchmark-Task (Mode A:
Spec = ground truth, nur Body stubben) geschnitten werden koennte.

Kriterien (aus den Lehren der Runden 3/4, results/task_authoring_*):

  * Spezifikationsqualitaet : Pre/Post vorhanden? Post nicht-trivial?
                              Global/Depends/Contract_Cases?
  * Slicer-Tauglichkeit     : procedure, oder function mit skalarem
                              Rueckgabetyp (Records/Arrays -> Slicer lehnt ab)
  * Body                    : im .adb auffindbar, nicht expression/separate,
                              nicht trivial (nur null;/single return)
  * Closure-Umfang          : transitive with-Aufloesung; grosse Closures
                              (AES/SHA/vault) -> Timeout-Risiko
  * Inventar                : bereits im Pool (tasks/<id>/task.json) oder als
                              verworfen markiert (tasks/_removed/*)?
  * Funktionale Aehnlichkeit: Jaccard ueber Spec+Body-Tokens gegen die
                              Subprogramme aller Pool-Tasks (nicht die alte
                              closure-basierte Similarity, die Familien-
                              Duplikate fast erfunden hat)

Aufruf:
  cd ~/Schreibtisch/Masterprojekt/bench
  python -m bench.tasks.task_finder                  # Top 30 + Summary
  python -m bench.tasks.task_finder --all --json out.json
  python -m bench.tasks.task_finder --project matrix --top 10
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from bench import ROOT
from bench.tasks.registry import TASKS_DIR
from bench.tasks.slice_task import UPSTREAM, resolve_closure, _find_body_block

PROJECTS = [
    "crypto-lib", "hashmap", "ikev2", "json", "matrix",
    "pqc-composite-ca", "ssh_server",
]

# Bekannte nicht-skalare Rueckgabetypen, die in den alten Runden den Slicer
# blockiert haben, auch wenn die Typdefinition nicht im Projekt liegt.
_NONSCALAR_HINTS = re.compile(
    r"^(?:String|Byte_Array|Byte_Buffer|Element|Reply_Packet|Message|Token|"
    r"Document|Service_Decision|Userauth_Request|Access\b)",
    re.IGNORECASE,
)

_ADVICE = {
    "already_in_pool": "bereits als Task im Pool — nicht erneut schneiden",
    "previously_removed": "stand schon in _removed/ — nur mit neuer Begruendung erneut versuchen",
    "nonscalar_return": "Funktion mit Record/Array-Rueckgabe: Slicer-Ausbau noetig (out-Param-Stub)",
    "orphan_body": "Body nicht im .adb (expression function / separate) — kein Task",
    "trivial_body": "Body ist zu trivial (Stub waere sofort gruen)",
    "big_closure": "Closure gross — GNATprove-Timeout-Risiko, vorher prove-timeout abklaeren",
    "similar_to_pool": "funktionale Aehnlichkeit zu Pool-Task >= 0.7 — Dublette pruefen",
}


# ---------------------------------------------------------------------------
# Ada-Mini-Parser
# ---------------------------------------------------------------------------

def _strip_comments(text: str) -> str:
    """Zeilenkommentare entfernen, ohne Zeilenstruktur zu verlieren."""
    return "\n".join(
        (ln.split("--", 1)[0] if "--" in ln else ln)
        for ln in text.splitlines()
    )


def _split_top(text: str, sep: str = ";") -> list[str]:
    """Split auf sep nur auf Klammer-Ebene 0 (String-/Char-Literale beachtet)."""
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if in_str:
            cur.append(c)
            if c == '"':
                if i + 1 < n and text[i + 1] == '"':
                    cur.append('"')
                    i += 1
                else:
                    in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            cur.append(c)
            i += 1
            continue
        if c == "'":
            # Char-Literal 'x' (Attribut-Ticks wie X'Old bleiben einzeln)
            if i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
                cur.append(text[i:i + 3])
                i += 3
                continue
            cur.append(c)
            i += 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        if c == sep and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    if cur:
        out.append("".join(cur))
    return out


_DECL_HDR = re.compile(
    r"\s*(?:(?:not\s+)?overriding\s+)?(procedure|function)\s+(\w+)",
    re.IGNORECASE,
)
_ASPECT_RE = re.compile(
    r"\bwith\s+(?:Pre|Post|Global|Depends|Contract_Cases|"
    r"Pre'Class|Post'Class|Inline|Import|External_Name|Convention|"
    r"SPARK_Mode|Volatile_Function|Pure|Side_Effects)\b",
    re.IGNORECASE,
)


@dataclass
class Subprogram:
    project: str
    spec_file: str            # relativ zu <project>/src
    body_file: str
    name: str
    kind: str                 # procedure|function
    params: str = ""
    out_params: int = 0
    result_type: str = ""
    public: bool = True
    is_expr_spec: bool = False
    has_pre: bool = False
    has_post: bool = False
    aspect_names: list[str] = field(default_factory=list)
    pre_text: str = ""
    post_text: str = ""
    algorithm: str = ""       # Contract_Cases o.ae. Anhang
    # Body-Fakten
    body_status: str = "missing"   # ok | expr | separate | missing
    body_lines: int = 0
    body_trivial: bool = False
    body_loop_inv: bool = False
    body_loops: int = 0
    post_quant: bool = False
    difficulty_hint: str = "leicht"
    body_text: str = ""
    decl_text: str = ""
    # Closure
    closure_files: int = 0
    closure_lines: int = 0
    # Inventar / Aehnlichkeit
    in_pool: str | None = None
    removed_hit: str | None = None
    sim_task: str | None = None
    sim_score: float = 0.0
    score: int = 0
    flags: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.project, self.spec_file, self.name.lower())


def _parse_param_list(params_txt: str) -> tuple[int, list[tuple[str, str]]]:
    """Gibt (Anzahl out/out-Parameter, [(mode, type), ...]) zurueck."""
    res: list[tuple[str, str]] = []
    for p in _split_top(params_txt, ";"):
        p = p.strip()
        if not p or ":" not in p:
            continue
        lhs, rhs = p.split(":", 1)
        mode = "in"
        lhs_l = lhs.lower()
        if "in out" in lhs_l:
            mode = "in out"
        elif re.search(r"\bout\b", lhs_l):
            mode = "out"
        typ = rhs.strip()
        if ":=" in typ:
            typ = typ.split(":=", 1)[0].strip()
        typ = typ.split()[0] if typ.split() else ""
        res.append((mode, typ))
    n_out = sum(1 for m, _ in res if m in ("out", "in out"))
    return n_out, res


def _parse_aspects(aspect_txt: str):
    """Aspect-Liste 'with A => x, B => y' -> dict (Schluessel lowercase)."""
    body = re.sub(r"^\s*with\s+", "", aspect_txt.strip())
    out: dict[str, str] = {}
    for part in _split_top(body, ","):
        m = re.match(r"\s*(Pre'Class|Post'Class|\w+)\s*=>\s*(.*)", part, re.DOTALL)
        if m:
            out[m.group(1).lower()] = m.group(2).strip()
    return out


def _split_declarations(ads_text: str) -> list[tuple[int, str]]:
    """Top-Level-Deklarationen als (Zeichenoffset, Text)."""
    clean = _strip_comments(ads_text)
    out = []
    pos = 0
    for chunk in _split_top(clean, ";"):
        out.append((pos, chunk))
        pos += len(chunk) + 1
    return out


_SKIP_START = re.compile(
    r"^\s*(?:generic|type|subtype|package|use|pragma|for|private|"
    r"with|separate|end)\b",
    re.IGNORECASE,
)


def _scan_spec(project: str, spec_path: Path, rel: str) -> list[Subprogram]:
    text = spec_path.read_text(encoding="utf-8", errors="ignore")
    clean = _strip_comments(text)
    # Position des 'private'-Teils (erste Zeile, die nur 'private' ist)
    priv_m = re.search(r"^\s*private\s*$", clean, re.MULTILINE)
    priv_pos = priv_m.start() if priv_m else len(clean)

    # composite type names dieser Datei + Projektweite spaeter aufgeloest
    out: list[Subprogram] = []
    for off, chunk in _split_declarations(text):
        stripped = chunk.strip()
        if not stripped or _SKIP_START.match(stripped):
            continue
        m = _DECL_HDR.match(stripped)
        if not m:
            continue
        if re.search(r"\b(renames|is\s+new|is\s+separate)\b", stripped, re.IGNORECASE):
            continue
        # Aspects abspalten
        am = _ASPECT_RE.search(stripped)
        header = stripped[:am.start()] if am else stripped
        aspects_txt = stripped[am.start():] if am else ""
        aspects = _parse_aspects(aspects_txt) if aspects_txt else {}

        kind = m.group(1).lower()
        name = m.group(2)
        rest = header[m.end():]
        # Parameterliste: erste '(' bis passende ')'
        params_txt = ""
        if "(" in rest:
            depth = 0
            start = rest.index("(")
            for i in range(start, len(rest)):
                if rest[i] == "(":
                    depth += 1
                elif rest[i] == ")":
                    depth -= 1
                    if depth == 0:
                        params_txt = rest[start + 1:i]
                        rest = rest[i + 1:]
                        break
        result_type = ""
        if kind == "function":
            rm = re.search(r"\breturn\s+([\w.]+)", rest)
            if rm:
                result_type = rm.group(1)
        is_expr = bool(re.search(r"\bis\s*\(", header))

        n_out, _params = _parse_param_list(params_txt)
        sp = Subprogram(
            project=project, spec_file=rel, body_file=spec_path.with_suffix(".adb").name,
            name=name, kind=kind, params=params_txt, out_params=n_out,
            result_type=result_type, public=off < priv_pos,
            is_expr_spec=is_expr,
            has_pre="pre" in aspects, has_post="post" in aspects,
            aspect_names=sorted(aspects.keys()),
            pre_text=aspects.get("pre", ""),
            post_text=aspects.get("post", ""),
            algorithm=aspects.get("contract_cases", ""),
            post_quant=bool(re.search(
                r"\bfor\s+(?:all|some)\b",
                aspects.get("post", "") + " " + aspects.get("contract_cases", ""),
                re.IGNORECASE)),
            decl_text=stripped,
        )
        out.append(sp)
    return out


def _composite_types(project_src: Path) -> set[str]:
    """Namen aller Record/Array/Access-Typen im Projekt-src."""
    names: set[str] = set()
    for f in list(project_src.glob("*.ads")) + list(project_src.glob("*.adb")):
        t = _strip_comments(f.read_text(errors="ignore"))
        for m in re.finditer(r"\btype\s+(\w+)[^;]*?;\s*", t, re.DOTALL):
            decl = m.group(0)
            head = decl.split(";", 1)[0]
            if re.search(r"\b(record|array|access)\b", head, re.IGNORECASE) \
                    or re.search(r"\bnew\s+\w+", head):
                if re.search(r"\b(record|array|access)\b", head, re.IGNORECASE):
                    names.add(m.group(1).lower())
    return names


def _fill_body(sp: Subprogram, project_src: Path) -> None:
    body = project_src / sp.body_file
    if not body.exists():
        sp.body_status = "missing"
        return
    txt = body.read_text(errors="ignore")
    loc = _find_body_block(txt, sp.name)
    if loc is None:
        if re.search(rf"\bfunction\s+{re.escape(sp.name)}\b[^;]*\bis\s*\(",
                     txt, re.IGNORECASE | re.DOTALL):
            sp.body_status = "expr"
        elif re.search(rf"\b(is\s+separate|separate\s*\()", txt, re.IGNORECASE):
            sp.body_status = "separate"
        else:
            sp.body_status = "missing"
        return
    block = "".join(txt.splitlines(keepends=True)[loc[0]:loc[1]])
    sp.body_status = "ok"
    sp.body_text = block
    sp.body_lines = len(block.splitlines())
    clean = _strip_comments(block)
    inner = clean.split("begin", 1)[1] if "begin" in clean.lower() else ""
    stmts = [s.strip() for s in inner.split(";") if s.strip()]
    # 'end Name' traegt u.U. noch Reste - grob: trivial wenn nur null/return
    sp.body_trivial = all(
        re.match(r"^(null|return\b)", s, re.IGNORECASE) or s.startswith("end")
        or not s for s in stmts
    ) if stmts else True
    sp.body_loop_inv = bool(re.search(r"Loop_Invariant|Loop_Variant", block))
    sp.body_loops = len(re.findall(r"\bLoop_(?:Invariant|Variant)\b", block))


# ---------------------------------------------------------------------------
# Inventar: Pool-Tasks + _removed
# ---------------------------------------------------------------------------

def _load_inventory() -> tuple[list[dict], list[tuple[str, str]]]:
    """(Pool-Liste, Removed-Namen) aus task.json der Task-Verzeichnisse."""
    pool: list[dict] = []
    removed: list[tuple[str, str]] = []
    if not TASKS_DIR.is_dir():
        return pool, removed
    for d in sorted(TASKS_DIR.iterdir()):
        if not d.is_dir():
            continue
        if d.name == "_removed":
            for r in sorted(d.iterdir()):
                sub = ""
                spec = ""
                tj = r / "task.json"
                if tj.exists():
                    try:
                        meta = json.loads(tj.read_text())
                        mm = re.match(r"([\w]+)\s+aus\s+([\w.\-]+)/src/([\w.\-]+\.ads)",
                                      meta.get("description", ""))
                        if mm:
                            sub, spec = mm.group(1), mm.group(3)
                    except Exception:
                        pass
                removed.append((d.name + "/" + r.name, sub or "", spec))
            continue
        tj = d / "task.json"
        if not tj.exists():
            continue
        try:
            meta = json.loads(tj.read_text())
        except Exception:
            continue
        sub = ""
        spec = (meta.get("protected_files") or [""])[0]
        mm = re.match(r"([\w]+)\s+aus\s+([\w.\-]+)/src/([\w.\-]+\.ads)",
                      meta.get("description", ""))
        if mm:
            sub = mm.group(1)
        pool.append({
            "task_id": meta.get("task_id", d.name),
            "subject": meta.get("subject", ""),
            "subprogram": sub,
            "spec_file": spec,
        })
    return pool, removed


def _functional_tokens(project: str, spec_rel: str, subprogram: str) -> set[str]:
    """Token-Menge (Spec + Body des Subprogramms) fuer Aehnlichkeitsvergleich."""
    src = UPSTREAM / project / "src"
    spec = src / spec_rel
    toks: set[str] = set()
    if spec.exists():
        txt = spec.read_text(errors="ignore")
        for off, chunk in _split_declarations(txt):
            m = _DECL_HDR.match(chunk.strip())
            if m and m.group(2).lower() == subprogram.lower():
                toks |= _tokset(chunk)
                break
    adb = spec.with_suffix(".adb")
    if adb.exists() and subprogram:
        body = adb.read_text(errors="ignore")
        loc = _find_body_block(body, subprogram)
        if loc:
            toks |= _tokset("".join(body.splitlines()[loc[0]:loc[1]]))
    return toks


_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ADA_STOP = {
    "is", "in", "out", "and", "or", "not", "then", "else", "if", "end",
    "begin", "return", "with", "for", "all", "some", "of", "when", "case",
    "procedure", "function", "package", "use", "type", "subtype", "array",
    "record", "null", "new", "declare", "loop", "while", "subject", "the",
    "range", "others", "old", "result", "true", "false", "post", "pre",
}


def _tokset(text: str) -> set[str]:
    clean = _strip_comments(text)
    return {
        w.lower() for w in _WORD.findall(clean)
        if len(w) > 1 and w.lower() not in _ADA_STOP
    }


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


# ---------------------------------------------------------------------------
# Bewertung
# ---------------------------------------------------------------------------

def _score(sp: Subprogram) -> None:
    score = 50
    flags: list[str] = []

    # --- Spec-Qualitaet ---
    if sp.has_pre and sp.has_post:
        score += 15
    elif sp.has_post:
        score += 5
    if sp.has_post and len(sp.post_text) > 60:
        score += 5
    if not sp.has_pre and not sp.has_post:
        flags.append("no_contracts")
        score -= 20
    if "contract_cases" in sp.aspect_names:
        score += 5
    if "global" in sp.aspect_names or "depends" in sp.aspect_names:
        score += 3
    if sp.is_expr_spec:
        score -= 5

    # --- Slicer-Tauglichkeit ---
    if sp.kind == "function":
        rt = sp.result_type.lower()
        if not rt:
            flags.append("unknown_return")
            score -= 5
        elif _NONSCALAR_HINTS.match(sp.result_type) or rt in sp._composite:
            flags.append("nonscalar_return")
            score -= 25
    if sp.out_params and sp.kind == "procedure":
        score += 5
    if not sp.public:
        score -= 5

    # --- Body ---
    if sp.body_status == "ok":
        if sp.body_trivial:
            flags.append("trivial_body")
            score -= 20
        else:
            score += 10
            if 5 <= sp.body_lines <= 150:
                score += 5
            elif sp.body_lines > 250:
                score -= 5
            if sp.body_loop_inv:
                score += 5
    else:
        flags.append("orphan_body")
        score -= 15

    # --- Closure ---
    if sp.closure_lines > 15000:
        flags.append("big_closure")
        score -= 15
    elif sp.closure_lines > 5000:
        flags.append("medium_closure")
        score -= 5
    elif sp.closure_lines and sp.closure_lines < 1500:
        score += 5

    # --- Inventar ---
    if sp.in_pool:
        flags.append("already_in_pool")
        score -= 40
    if sp.removed_hit:
        flags.append("previously_removed")
        score -= 25

    # --- Aehnlichkeit ---
    if sp.sim_score >= 0.7:
        flags.append("similar_to_pool")
        score -= 20
    elif sp.sim_score >= 0.5:
        flags.append("moderately_similar")
        score -= 8

    sp.flags = flags
    sp.score = max(0, min(100, score))
    # Statischer Difficulty-Hinweis (KEIN GNATprove, nur Struktur):
    # Loops/Invarianten, quantorhaltige Postconditions und Body-Umfang
    # korrelieren mit dem Beweisaufwand der Loesung.
    if sp.body_status != "ok":
        sp.difficulty_hint = "?"
    elif (sp.body_lines >= 60 and (sp.body_loops >= 2 or sp.post_quant)) \
            or sp.body_loops >= 4 \
            or (sp.body_lines >= 100 and sp.body_loops >= 1):
        sp.difficulty_hint = "schwer"
    elif sp.body_lines >= 25 or sp.body_loops >= 1 or sp.post_quant:
        sp.difficulty_hint = "mittel"
    else:
        sp.difficulty_hint = "leicht"


# ---------------------------------------------------------------------------
# Hauptlauf
# ---------------------------------------------------------------------------

def find_candidates(projects: list[str] | None = None) -> list[Subprogram]:
    projects = projects or PROJECTS
    pool, removed = _load_inventory()
    # Tokens der Pool-Tasks einmal vorberechnen
    pool_tokens: list[tuple[str, set[str]]] = []
    for p in pool:
        if p["subprogram"] and p["spec_file"] and p["subject"]:
            pool_tokens.append((
                p["task_id"],
                _functional_tokens(p["subject"], p["spec_file"], p["subprogram"]),
            ))

    all_src_dirs = [UPSTREAM / pr / "src" for pr in PROJECTS
                    if (UPSTREAM / pr / "src").is_dir()]
    results: list[Subprogram] = []

    for proj in projects:
        src = UPSTREAM / proj / "src"
        if not src.is_dir():
            continue
        composite = _composite_types(src)
        closure_cache: dict[Path, tuple[int, int]] = {}
        others = [d for d in all_src_dirs if d != src]
        for spec in sorted(src.glob("*.ads")):
            for sp in _scan_spec(proj, spec, spec.name):
                sp._composite = composite  # type: ignore[attr-defined]
                _fill_body(sp, src)
                if spec not in closure_cache:
                    cl = resolve_closure(spec, src, others)
                    closure_cache[spec] = (
                        len(cl), sum(len(f.read_text(errors="ignore").splitlines())
                                     for f in cl),
                    )
                sp.closure_files, sp.closure_lines = closure_cache[spec]
                # Inventar-Treffer
                for p in pool:
                    if (p["subject"] == proj and p["spec_file"] == sp.spec_file
                            and p["subprogram"].lower() == sp.name.lower()):
                        sp.in_pool = p["task_id"]
                        break
                for rname, rsub, rspec in removed:
                    if rsub and rsub.lower() == sp.name.lower() and (
                            not rspec or rspec == sp.spec_file):
                        sp.removed_hit = rname
                        break
                # Funktionale Aehnlichkeit
                toks = _tokset(sp.decl_text) | (_tokset(sp.body_text) if sp.body_text else set())
                best = (None, 0.0)
                for tid, ptoks in pool_tokens:
                    s = _jaccard(toks, ptoks)
                    if s > best[1]:
                        best = (tid, s)
                sp.sim_task, sp.sim_score = best
                _score(sp)
                results.append(sp)
    results.sort(key=lambda x: (-x.score, x.project, x.spec_file, x.name))
    return results


# ---------------------------------------------------------------------------
# Ausgabe
# ---------------------------------------------------------------------------

def _fmt_table(rows: list[Subprogram]) -> str:
    hdr = (f"{'Sc':>3} {'Diff':<6} {'Projekt':<15} {'Datei':<28} {'Subprogramm':<26} "
           f"{'Art':<4} {'Body':>5} {'Loops':>5} {'Clos':>6} {'Flags'}")
    lines = [hdr, "-" * len(hdr)]
    for s in rows:
        art = "proc" if s.kind == "procedure" else "func"
        flags = ",".join(s.flags) or "-"
        lines.append(
            f"{s.score:>3} {s.difficulty_hint:<6} {s.project:<15} {s.spec_file[:28]:<28} "
            f"{s.name[:26]:<26} {art:<4} {s.body_lines:>5} {s.body_loops:>5} "
            f"{s.closure_lines:>6} {flags}"
        )
    return "\n".join(lines)


def _suggest_task_id(s: Subprogram) -> str:
    """Vorschlag im Stil vorhandener IDs: <proj>_<unit>_<name>."""
    unit = s.spec_file.rsplit(".", 1)[0]
    proj = s.project.split("-")[0]
    parts = [proj]
    if unit.startswith(proj + "-"):
        unit = unit[len(proj) + 1:]
    parts += unit.split("-")
    parts.append(s.name.lower())
    raw = "_".join(parts)
    return re.sub(r"[^a-z0-9_]+", "_", raw.lower())


def _to_dict(s: Subprogram) -> dict:
    return {
        "project": s.project, "spec_file": s.spec_file, "subprogram": s.name,
        "task_id_suggest": _suggest_task_id(s),
        "kind": s.kind, "public": s.public,
        "has_pre": s.has_pre, "has_post": s.has_post,
        "aspects": s.aspect_names, "result_type": s.result_type,
        "out_params": s.out_params, "body_status": s.body_status,
        "body_lines": s.body_lines, "body_trivial": s.body_trivial,
        "body_loop_inv": s.body_loop_inv, "body_loops": s.body_loops,
        "post_quant": s.post_quant, "difficulty_hint": s.difficulty_hint,
        "closure_files": s.closure_files, "closure_lines": s.closure_lines,
        "in_pool": s.in_pool, "removed_hit": s.removed_hit,
        "sim_task": s.sim_task, "sim_score": round(s.sim_score, 3),
        "score": s.score, "flags": s.flags,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Findet potenzielle Benchmark-Tasks")
    ap.add_argument("--project", action="append",
                    help="nur diese(s) Projekt(e), mehrfach erlaubt")
    ap.add_argument("--top", type=int, default=30, help="Anzahl Zeilen (Default 30)")
    ap.add_argument("--all", action="store_true", help="alle Kandidaten ausgeben")
    ap.add_argument("--min-score", type=int, default=0)
    ap.add_argument("--hide-flags", default="",
                    help="komma-getrennte Flags, die ausgeblendet werden")
    ap.add_argument("--difficulty", action="append",
                    choices=["leicht", "mittel", "schwer", "?"],
                    help="nur Kandidaten dieses statischen Difficulty-Hinweises")
    ap.add_argument("--min-body-lines", type=int, default=0,
                    help="nur Bodies mit mindestens N Zeilen")
    ap.add_argument("--min-loops", type=int, default=0,
                    help="nur Bodies mit mindestens N Loop-Invarianten/-Varianten")
    ap.add_argument("--quantified-post", action="store_true",
                    help="nur Kandidaten mit for-all/for-some in Post/Contract_Cases")
    ap.add_argument("--json", help="JSON-Output-Datei")
    ap.add_argument("--csv", help="CSV-Output-Datei")
    args = ap.parse_args(argv)

    cands = find_candidates(args.project)
    hide = {f for f in args.hide_flags.split(",") if f}
    if hide:
        cands = [c for c in cands if not (set(c.flags) & hide)]
    if args.difficulty:
        wanted = set(args.difficulty)
        cands = [c for c in cands if c.difficulty_hint in wanted]
    if args.min_body_lines:
        cands = [c for c in cands if c.body_lines >= args.min_body_lines]
    if args.min_loops:
        cands = [c for c in cands if c.body_loops >= args.min_loops]
    if args.quantified_post:
        cands = [c for c in cands if c.post_quant]
    shown = [c for c in cands if c.score >= args.min_score]
    print(f"Kandidaten gesamt: {len(cands)} (min-score {args.min_score}: {len(shown)})")
    n = len(shown) if args.all else min(args.top, len(shown))
    print(_fmt_table(shown[:n]))

    # Flag-Summary
    from collections import Counter
    fc: Counter = Counter()
    for c in cands:
        for f in c.flags:
            fc[f] += 1
        if not c.flags:
            fc["(sauber)"] += 1
    print("\nFlag-Verteilung: " + ", ".join(f"{k}={v}" for k, v in fc.most_common()))
    dc: Counter = Counter(c.difficulty_hint for c in cands)
    print("Difficulty-Hinweis: " + ", ".join(f"{k}={v}" for k, v in dc.most_common()))

    # Beratungshinweise fuer Top-Kandidaten
    print("\nHinweise:")
    for c in shown[:min(n, 10)]:
        notes = [ _ADVICE[f] for f in c.flags if f in _ADVICE ]
        if notes:
            print(f"  {c.project}/{c.name}: " + "; ".join(notes))

    out_json = args.json or str(ROOT / "results" / f"task_finder_{date.today()}.json")
    Path(out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(out_json).write_text(
        json.dumps([_to_dict(c) for c in cands], indent=1, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\nJSON: {out_json}")
    if args.csv:
        fields = list(_to_dict(cands[0]).keys()) if cands else []
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            for c in cands:
                row = _to_dict(c)
                row["aspects"] = ";".join(row["aspects"])
                row["flags"] = ";".join(row["flags"])
                w.writerow(row)
    return 0


if __name__ == "__main__":
    sys.exit(main())
