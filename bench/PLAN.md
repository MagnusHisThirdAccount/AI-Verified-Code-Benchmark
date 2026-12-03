# Benchmark-Harness: Plan (Milestone M1)

> Status: Entwurf · Stand: 2026-11-26 · Basierend auf: „The Prover Is the Judge:
> Verified Security Software from AI Coding Agents in Ada/SPARK" (T. Philipp,
> arXiv 2607.14340, Juli 2026) · PDF/Text unter `../paper/`

## Summary

Wir bauen auf dem Paper „The Prover Is the Judge" (Philipp 2026, arXiv 2607.14340)
einen Benchmark auf: Ein LLM-Agent (via OpenRouter) rekonstruiert in einem
SPARK-Projekt der Experimental-Repo entfernten Code, bis GNATprove null offene
Verification Conditions meldet. Musterlösung = der Original-Body der Repo (gratis,
bewiesen korrekt). Milestone M1 ist bewusst minimal: **ein Task (Modus A), ein
Modell, ein Gate, ein Ergebnis-Log** – vollständig end-to-end reproduzierbar.
Alles Weitere (Modi-Schalter, mehrere Modelle, Ablation, Pass@k, Interop-Gates)
baut darauf auf, ändert aber kein einziges der Basis-Module.

## Kontext und Ziele

**Ziel von M1:** Beweisen, dass der Loop funktioniert und messbar ist. Die
Kernfrage: *Können wir den Verifier-Driven-Loop des Papers als automatisierten
Benchmark replizieren, mit deterministischem Gate und nachvollziehbarer Metrik?*

**Nicht-Ziele für M1 (explizit verschoben):**
- Kein Multi-Modell-Vergleich (M2)
- Keine Skill-Ablation (M2)
- Kein Modus-B-Betrieb (Schalter nur im Datenmodell vorbereitet, M2/M3)
- Keine Interop-Gates (OpenSSH/strongSwan; M3)
- Keine Parallelisierung/Caching-Infrastruktur

**Constraints:**
- Sprache: Python 3.11+
- Agent-Kommunikation: ausschließlich über OpenRouter (OpenAI-kompatible API)
- Toolchain: GNATprove (SPARK Pro oder Community), lokal installiert
- Corpus: `~/Desktop/Masterprojekt/experimental-agentic-verified-software`
- Budget: API-Kosten werden pro Call mitgeloggt (Paper-Basis: ~150 EUR für 3 Module)

## Optionen betrachtet

| Option | Pro | Contra | Risiko | Aufwand | Entscheidung |
|---|---|---|---|---|---|
| Komplett neuer Aufbau, eigene Mini-SPARK-Projekte | Volle Kontrolle | Wirft den größten Wert der Repo weg (fertige Makefiles, KATs, Interop, verifizierte Musterlösungen) | Steuerbar | Hoch | Abgelehnt |
| Repo umbauen: bestehendes Projekt als Subject, Harness drumherum | Nutzt fertige `make prove`-Targets; Musterlösung gratis; direkter Vergleich mit Paper-Zahlen | Fremder Code, evtl. Build-Bugs | Steuerbar | Niedrig | **Gewählt** |
| Bestehendes OSS-Benchmark-Framework (SWE-bench-artig) adaptieren | Wenig Eigenbau | Falsche Domäne (kein SPARK/GNATprove-Gate) | Mittel | Mittel | Abgelehnt |

## Task-Design

### Grundprinzip: Ablations-Tasks mit versteckter Musterlösung

Für jede Aufgabe wird ein bestehendes, verifiziertes Projekt **selektiv ausgehölt**:

1. Startzustand = Clone des Projekts mit entferntem Bauteil (per `baseline.patch`).
2. Der Agent erhält die Zielvorgabe (im Modus A implizit über die sichtbaren
   Contracts, im Modus B als natürlichsprachige Spec).
3. Die Original-Implementierung liegt **nur beim Harness** als Referenz – der
   Agent sieht sie nie.
4. Die verifizierten Tests/KATs der Repo dienen als Held-out-Gate 2 und werden
   vor jedem Gate-Lauf frisch in den Workspace kopiert (nicht dauerhaft sichtbar).

Eigenschaften: garantierbar lösbar (Philipp hat es bewiesen), Musterlösung kostet
nichts, Nähe zur Referenz ist messbar (Differential-Testing).

### Task-Modi A/B als Schalter

Der Modus ist ein Feld in der TaskSpec (`mode: "A" | "B"`) und steuert drei
Dinge gemeinsam: Entfernungs-Tiefe (baseline.patch), aktive Gates, Scoring-
Gewichte. Hintergrund: die Modi messen unterschiedliche Fähigkeiten.

| | Modus A – „Implementation against contracts" | Modus B – „Contracts from prose" |
|---|---|---|
| Sichtbar für Agent | `.ads` mit allen Contracts + Ghost-Modell | nur natürlichsprachige Spec |
| Entfernt | `.adb`-Bodies der Ziel-Operationen | `.ads`-Contracts **und** `.adb`-Bodies |
| Geschützt | `.ads` per SHA-256-Checksum (Tampering = Gate fail) | nichts – der Agent schreibt die Spec selbst |
| Gate 1 (0 offene VCs) aussagekräftig? | Ja (Spec unveränderlich) | Nein, leicht gambar (lakonische Eigen-Spec) |
| Pflicht-Gate | Nur Gate 1 | **L4 Differential-Testing zwingend**; L2 im Score abgewertet |
| Misst | Implementierungsfähigkeit unter formaler Vorgabe | Spezifikationsfähigkeit (der Flaschenhals laut Paper) |
| Einsatz | M1 (erster Task) | M2/M3 |

**A/B-Zwillinge:** Dieselbe Operation existiert in beiden Modi (identische
Ziel-Semantik, identische Referenz, unterschiedlicher Patch). Dann ist
`score_B − score_A` pro Modell eine isolierte Metrik für „wie gut schreibt das
Modell selbst brauchbare formale Specs". Drei Messachsen entstehen:
Implementierung (A), Spezifikation (B−A), Effizienz (Prozessmetriken).

Konkret für M1: Nur ein Modus-A-Task. Der Schalter liegt nur im Datenmodell
(`mode`-Feld + modusabhängige Gate-Liste in der Task-Def), damit M2 ohne
Umbau erweitern kann.

### Scoring: gestuft statt binär

Ein reines „0 offene VCs: ja/nein" trennt Modelle zu schlecht. Stufenscore
(gewichtete Summe; Gewichte modusabhängig, siehe Tabelle oben):

| Stufe | Kriterium | Punkte |
|---|---|---|
| L0 | Kompiliert nicht | 0 |
| L1 | Kompiliert, GNATprove läuft, x % VCs discharged | 0–20 (linear) |
| L2 | Alle VCs discharged (Gate 1) | 20–40 |
| L3 | Held-out-KATs/Unit-Tests bestehen (Gate 2) | 40–70 |
| L4 | Referenz-Äquivalenz: Differential-Testing gegen die kompilierte Musterlösung auf Zufallseingaben | 70–90 |
| L5 | Idiomatik: Proof-Struktur (Contracts, Invarianten) vergleichbar zur Referenz – qualitativ, optional | 90–100 |

Zusätzlich Prozessmetriken als eigene Achse: Zyklen bis Gate, Konvergenzkurve
(offene VCs pro Iteration), Tokens/Kosten, Wall-Time, Pass@k über n Runs mit
Temperatur > 0.

### Anti-Gaming (aus den Paper-Lessons abgeleitet)

- Referenz und Held-out-Tests **nie im Workspace**; Gates kopiert der Harness
  frisch vor jedem Lauf hinein.
- **Spec-Integrität per Checksumme** (Modus A): sha256 über geschützte `.ads`-
  Dateien vor jedem Gate-Lauf; Mismatch → Gate fail „spec tampering". Nebenbei
  eine eigene Metrik: Wie viele Modelle versuchen Tampering? (knüpft direkt an
  Paper-Lesson (b) „an agent games a weak check" an.)
- Differential-Testing (L4) ist der harte Riegel gegen Spec-Gaming: Die
  Referenz verkörpert die wahre Semantik.

## Design: die Bare-Bones-Module

```
masterprojekt/
├── experimental-agentic-verified-software/   # Corpus (existiert)
└── bench/
    ├── pyproject.toml
    └── bench/
        ├── __init__.py
        ├── cli.py              # M1.6
        ├── config.py           # M1.1
        ├── models/
        │   ├── task.py         # M1.1  TaskSpec (dataclass, incl. mode-Feld)
        │   └── result.py       # M1.6  RunResult (dataclass)
        ├── agent/
        │   ├── openrouter_client.py  # M1.2
        │   └── loop.py         # M1.2
        ├── verify/
        │   ├── gnatprove.py    # M1.3  Runner + Parser
        │   └── gate.py         # M1.3  Gate-Verbund (M1: nur GateProve)
        ├── workspace.py        # M1.4  Clone-per-Run + Checksum-Check
        ├── tasks/
        │   └── m1_hashmap.py   # Task-Definition (TaskSpec + Pfade zu Patch/Referenz/Held-out)
        └── report.py           # M1.5  JSON-Log incl. score_l0..l5
```

### M1.1 `config.py` + `models/task.py`

```python
@dataclass
class TaskSpec:
    task_id: str                    # z.B. "hashmap-delete-reconstruct"
    subject: str                    # "hashmap"
    mode: str                       # "A" | "B"  (M1: immer "A")
    repo_url: str                   # lokaler Pfad oder GitHub-URL
    spec_prompt: str | None         # Modus B: Prosaspec; Modus A: None
    baseline_patch: Path            # was entfernt wird
    reference_dir: Path             # Musterlösung, nur Harness-seitig
    heldout_tests: list[Path]       # Gate-2-Material
    protected_files: list[str]      # Checksummen-überwachte Dateien (Modus A: .ads)
    gates: list[str]                # modusabhängig: ["prove"] bzw. ["prove","equiv"]
    max_cycles: int = 30

@dataclass
class RunConfig:
    model: str                      # OpenRouter-Modell-ID
    temperature: float
    max_tokens: int
    openrouter_api_key: str         # aus env, nie im Code!
    workspace_dir: Path
    gnatprove_level: int = 2
```

### M1.2 `agent/openrouter_client.py` + `agent/loop.py`

Dünner HTTP-Wrapper um Chat-Completions (`httpx`), mit Token-/Kosten-Tracking
aus dem `usage`-Feld. Kein Agent-Framework – der Loop ist Forschungsgegenstand.

```
für cycle in 1..max_cycles:
    msgs = build_prompt(spec/sichtbare Contracts, gnatprove_feedback)
    resp = client.complete(msgs)                    # OpenRouter
    apply_edit(resp.code_blocks, workspace)         # ganze Dateien überschreiben
    fp_result = gnatprove.run(workspace)
    if gate.passes(fp_result): return RunResult(success=True, cycles=cycle, ...)
    gnatprove_feedback = parse_errors(fp_result)    # inkl. Counterexamples
return RunResult(success=False, reason="max_cycles")
```

Offene M2/M3-Frage (aus dem Architekturvergleich mit Philipps Setup): Tool-Use
vs. Prompt-Feedback – Philipp ließ den Agent selbst `gnatprove` im CLI laufen;
wir füttern den Output als Text. Später als eigene Benchmark-Dimension testen.

### M1.3 `verify/gnatprove.py` + `verify/gate.py`

- Aufruf: `gnatprove -P <gpr> --level=N --report=all --jobs=<n>`, Subprocess,
  Timeout ~30 min (Achtung: volle crypto-lib-Proofs dauern Stunden → kleines
  Subject wählen).
- Parser: Output pro Datei/Zeile in `proved` / `unproved` (Severity, Message,
  ggf. Counterexample) / flow warnings zerlegen. Version pinnen und loggen.
- Metriken pro Iteration: offene VCs (Konvergenzkurve), discharged VCs, Laufzeit.
- `gate.py` als **Gate-Verbund** mit Interface für spätere Gates:
  `GateProve` (open_vcs == 0, kein Compile-Fehler; Pflicht in beiden Modi),
  `GateTests` (Held-out-KATs; ab M2), `GateEquivalence` (Differential-Testing
  gegen Referenz-Binary; Pflicht in Modus B, optional in A).

### M1.4 `workspace.py`

Pro Run frischer Clone + Checkout der Baseline, `baseline.patch` anwenden
(modusabhängige Entfernungs-Tiefe), Checksum-Check über `protected_files`
vor jedem Gate-Lauf. Workspace bleibt nach Run-Ende liegen (Debugging).

### M1.5 `report.py`

JSON pro Run unter `results/<timestamp>_<task>_<model>.json`: run_id,
task_id, mode, model, cycles_used, success, score_l0..l5, token_total,
cost_eur, cycle_history (open_vcs, wall_s, tokens pro Iteration),
tampering_events (Checksum-Verletzungen), final_gate, toolchain-Versionen,
Workspace-Pfad. Plus printbare Einzel-Run-Zusammenfassung.

### M1.6 `cli.py` + `models/result.py`

`bench run --task tasks/m1_hashmap.py --model <openrouter-id>`. Exit-Code
0/1 je nach Gate, damit M2 später Runs orchestrieren kann, ohne die CLI
anzufassen.

## Datenfluss

```
CLI ──► TaskSpec+RunConfig ──► workspace(clone+patch) ──► agent.loop
                                                            │◄──── OpenRouter API
                                                            ▼
                                                       gnatprove.run
                                                            │
                                                            ▼
                                              gate-Verbund (prove [+ checksum])
                                                            │pass
                                                            ▼
                                              [M2: GateTests, GateEquivalence]
                                                            │
                                                            ▼
                                                      report.write
```

## Risiken und Gegenmaßnahmen

| Risiko | W'keit | Auswirkung | Gegenmaßnahme |
|---|---|---|---|
| Gnatprove-Parser bricht bei Versionswechsel | Hoch | Falsche Gate-Entscheidung | Version pinning, Parser-Unit-Test mit gespeichertem Output |
| Agent gate-t das System (Spec-Abschwächung) | Modus A: niedrig (Checksum), Modus B: hoch (by design) | Benchmark invalidiert | Modus A: Checksum-Gate; Modus B: L4 als Pflicht, L2 abgewertet |
| Modell kann kein Ada/SPARK | Hoch (kleine Modelle) | Trivial fail | Ist ein Ergebnis; M1-Task klein wählen |
| Proof-Laufzeiten zu lang | Mittel | Timeouts | `hashmap` als M1-Subject, nicht `crypto-lib` |
| API-Kosten explodieren | Mittel | Budget | max_cycles hart, Kosten-Log live, Abort via CLI |
| Lizenz/Autorisierung Korpus | Niedrig | Verzögerung Veröffentlichung | MIT/Apache liegt vor; Mail an Autor parallel |

## Rollout und Testing

Implementierungsreihenfolge (jede Stufe einzeln testbar):
1. M1.1 Konfig + TaskSpec (Golden-Test Datenmodell, `mode`-Feld inklusive)
2. M1.3 gnatprove-Runner + Parser (zuerst manuell im `hashmap`-Subject,
   Parser-Output inspizieren — **kritischer Pfad: Prover muss lokal laufen**)
3. M1.4 Workspace (Clone + Patch + Checksum-Check)
4. M1.2 OpenRouter-Client (Ping-Call, Token-Zählung)
5. M1.2 Loop (Fake-Client mit garantiert gültigem Ada-Code → Gate muss grün
   werden ohne echtes Modell; zweiter Fake, der die Spec anfasst → Checksum-
   Gate muss rot werden)
6. M1.5+M1.6 Report + CLI
7. Erster echter End-to-End-Run gegen ein OpenRouter-Modell
8. Danach: die M1-Task einmal **von Hand** durchspielen (Mensch als Agent),
   um Task-Apparat und Scoring zu kalibrieren.

Rollback: keines nötig — reiner Zusatzcode, Originale werden nie angefasst.

## Offene Fragen

1. Exakte M1-Task: Welche Operation im `hashmap` entfernen? Kandidaten:
   Knuth-Algorithm-R-Delete (schwierig, schön), Probe-Logik des Insert
   (mittel), eine Hilfsoperation (leicht). Empfehlung: mittel, damit die
   Konvergenzkurve sichtbar ist, aber nicht sofort 0 ist.
2. GNATprove lokal installiert und lauffähig? (allererste Verifikation)
3. OpenRouter-Modell für den Smoke-Run (Empfehlung: starkes Modell zur
   Kalibrierung, billige Modelle erst in M2).
4. Betreuer-Alignment: Titel sagt „lokale LLMs", Experiment primär
   OpenRouter — Klärung nötig.
5. A/B-Zwilling: Soll die M1-Task später als Modus-B-Pendant erweitert
   werden (dann Prosaspec jetzt gleich mitschreiben)?
