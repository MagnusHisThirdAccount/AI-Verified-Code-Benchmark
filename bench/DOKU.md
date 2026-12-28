# Doku: Benchmark-Harness (Stand 26.11.2026)

> Arbeitsstand des M1-Gerüsts. Planungskontext und Milestones: [PLAN.md](PLAN.md).
> Grundlage: „The Prover Is the Judge" (Philipp, arXiv 2607.14340) – PDF/Text in `../paper/`.

## Übersicht

```
bench/
├── PLAN.md                  ← Planung, Task-Design, Modi A/B, Scoring, Meilensteine
├── DOKU.md                  ← diese Datei: aktueller Implementierungsstand
├── dashboard.html           ← Dashboard-Frontend (eine Seite, Vanilla JS + Chart.js)
├── notes.md                 ← Notizen/Checkliste des Nutzers (vom Dashboard beschrieben)
├── bench.db                 ← SQLite: Query-Layer (tasks/runs/cycles)
├── state.json               ← Live-Status des laufenden/letzten Runs (Letzter-Wins)
├── results/                 ← JSON-Roharchiv: ein File pro Run (git-diffbar)
├── .venv/                   ← Python-Umgebung (httpx, fastapi, uvicorn)
├── bench/                   ← Python-Paket
│   ├── __init__.py          ← globale Pfade (RESULTS_DIR, STATE_FILE)
│   ├── models/task.py       ← TaskSpec
│   ├── models/result.py     ← RunConfig, CycleRecord, RunResult
│   ├── agent/openrouter_client.py
│   ├── agent/loop.py        ← Evolutionszyklus + Live-State-Publishing
│   ├── verify/gnatprove.py  ← Runner + Parser + Gate-Entscheidung
│   ├── db.py                ← SQLite-Persistenz (best-effort)
│   └── dashboard.py         ← FastAPI-Backend (localhost:8420)
└── examples/toy_spark/       ← Minitask + Smoke-Tests
```

## Start / Betrieb

**Dashboard starten** (Terminal, läuft im Vordergrund; Port 8420):
```bash
cd ~/Desktop/Masterprojekt/bench
pkill -f "uvicorn bench.dashboard" 2>/dev/null; sleep 1   # alte Instanz weg
.venv/bin/uvicorn bench.dashboard:app --host 127.0.0.1 --port 8420
```
Danach im Browser: **http://127.0.0.1:8420** (Hard-Reload mit Ctrl+Shift+R nach
HTML-Änderungen, sonst cached der Browser die alte Version).

**Smoke-Tests** (ohne echtes LLM, ohne API-Kosten):
```bash
cd ~/Desktop/Masterprojekt/bench
PYTHONPATH=. .venv/bin/python examples/toy_spark/smoke_test.py
```

**Umgebungsvariablen:**
- `OPENROUTER_API_KEY` – muss gesetzt sein (liegt in `~/.bashrc`), wird nie
  im Code hinterlegt.

**Toolchain** (lokale Installation, kein root):
- Alire 2.1.1: `~/tools/alire/bin/alr` (in `~/.bashrc` im PATH)
- GNATprove 16.1.0 (FSF): `~/tools/gnatprove-install/gnatprove_16.1.0_82528bef/bin/`
  – inkl. Why3 1.8.2, Alt-Ergo 2.6.1, CVC5 1.3.2, Z3 4.15.4
- GNAT 16.1.0 + gprbuild 26.0.1 (via Alire-Toolchain)
- Wichtig: Community/GNATprove-FSF ≠ SPARK Pro 26.2 (das Paper nutzt Pro).
  Toolchain-Versionen pro Run ins Methodenkapitel der Arbeit dokumentieren.

## Kernmodule

### `bench/models/task.py` — TaskSpec

Eine Benchmark-Aufgabe. Wichtige Felder:

| Feld | Bedeutung |
|---|---|
| `task_id`, `subject` | Identifikation, z.B. `toy_increment`, `toy_spark` |
| `mode` | `"A"` (Spec sichtbar + geschützt) oder `"B"` (Prosa-Spec, Agent schreibt Contracts) |
| `spec_prompt` | Modus B: natürlichsprachliche Zielvorgabe |
| `protected_files` | Checksummen-überwachte Dateien (Modus A: alle `.ads`) |
| `writer` | Callable, das den Workspace anlegt (Template) |
| `max_cycles` | Obergrenze der Evolutionszyklen |
| `gates` | Gate-Liste (M1: `["prove"]`) |

### `bench/models/result.py` — RunConfig / CycleRecord / RunResult

- `RunConfig`: Modell-ID, Temperatur, max_tokens, Workspace-Root,
  `gnatprove_level` (Standard 2), `jobs`, `prover_endpoint` (`local` |
  `ssh://…` für M2 vorbereitet).
- `CycleRecord`: pro Zyklus `open_vcs`, `proved_vcs`, `wall_s`,
  Token-Zahlen, Kosten, `tampered`-Flag, Fehler-Text.
- `RunResult`: Zyklen-Liste, Erfolg/Grund, Start/Ende; Serialisierung als JSON.

### `bench/agent/openrouter_client.py`

Dünner httpx-Wrapper um `POST /api/v1/chat/completions` (OpenAI-kompatibel).
Liest `OPENROUTER_API_KEY` aus der env. Zählt Tokens und Kosten aus dem
`usage`-Feld (OpenRouter liefert `cost` direkt mit).

`extract_code_blocks()`: parst die Modellantwort nach Ada-Codeblöcken.
**Konvention:** jeder Block beginnt mit einer Marker-Zeile
`-- file: <dateiname>`; nur solche Blöcke werden übernommen und unter dem
angegebenen Namen in den Workspace geschrieben. Andere Blöcke/Text werden
ignoriert bzw. nur im LLM-Output-Panel angezeigt.

### `bench/agent/loop.py` — der Evolutionszyklus

```
für cycle in 1..max_cycles:
    publish(llm_call)                       → state.json
    text = client.complete(prompt)          → OpenRouter
    publish(apply_edit, llm_output=text)    → state.json (LLM-Output-Box!)
    Codeblöcke anwenden, geschützte Dateien NICHT überschreiben
    publish(gnatprove)
    result = gnatprove(...)                → Feingate, Sekunden
    record_cycle(...)                       → SQLite
    publish(gate, unproved_list)            → state.json
    wenn gate_passed: Erfolg, break
    sonst: feedback = unproved-Checks als Text → nächster Zyklus
finalize → publish(done) + results/<run_id>.json + db.finish_run
```

**Tampering-Schutz (Modus A):** Vor dem Run werden SHA-256-Checksummen der
`protected_files` gebildet. Versucht der Agent, eine geschützte Datei zu
schreiben, wird die Änderung verworfen, der Zyklus mit `tampered=True`
markiert und der Agent erhält im nächsten Feedback eine Verwarnung. Das
Banner im Dashboard erscheint, sobald ein Run-Zyklus `tampered` zeigt.

**Prompts:** System-Prompt fordert vollständige Dateien in Codeblöcken mit
`-- file:`-Marker und verbietet Änderungen an der Spezifikation. User-Prompt
enthält Workspace-Dateien + GNATprove-Feedback des letzten Zyklus.

**Dual-Persistenz:** Jeder Run landet als JSON in `results/` (Roharchiv,
git-diffbar) UND aggregiert in SQLite (Query-Layer). Live-Zwischenstände in
`state.json` (Letzter-Wins, wird vom Dashboard alle 2 s gepollt).

### `bench/verify/gnatprove.py` — Runner, Parser, Gate

Aufruf: `gnatprove -P <gpr> --level=N -jN --report=all` (Subprocess, Timeout
600 s Default). `find_gnatprove()` sucht erst im PATH, dann am bekannten
Installationspfad — dadurch läuft der Harness auch ohne gesetzten PATH.

**Parser (wichtigste Stelle für wissenschaftliche Validität):**
GNATprove 16.1 (FSF) schreibt zweizeilige Meldungen:
```
 high: overflow check might fail, cannot prove upper bound for X + 1
--> toy.adb:6:14
```
Der Parser (`ENTRY_RE`) extrahiert Schweregrad/Meldung + Position.
Klassifizierung: endet auf „proved" → proved; enthält „might fail"/„cannot
prove" → unproved.

**Gate-Regeln (gegen False Positives gehärtet):**
`gate_passed` ist nur wahr, wenn:
1. Exit-Code 0,
2. kein Kompilierfehler,
3. **nicht** „no checks generated by GNATprove" (Vakuum-Grün!),
4. `unproved == 0`,
5. `proved > 0`.

Punkte 3+5 sind Absicherung gegen den praktisch erlebten Fall: Ohne
`SPARK_Mode` (bzw. bei `null`-Bodies ohne Checks) liefert GNATprove
Exit-Code 0 und KEINE Checks — ein naives Gate würde „Erfolg" melden.
**Lehrsatz: Exit-Code 0 ist kein Beweis für Beweis-Erfolg.**

**Feedback-Kanal an den Agenten:** Unproved-Checks als
`file:line:col: message`-Liste (max. 40 Zeilen), bei Kompilierfehlern die
rohen letzten 3000 Zeichen des Outputs.

**Lessons zu Ada/SPARK-Details (bei der Toy-Task gelernt):**
- Aspektduplizierung: `Post` steht nur in der `.ads`; im Body wäre es
  `Refined_Post` — Duplikate des Specs-Aspekts im Body sind ein Fehler.
- Ohne `SPARK_Mode` (per `gnat.adc` + `Global_Configuration_Pragmas` ins
  Projekt gebunden) analysiert GNATprove keine Bodies.
- Umgehungs-VS-Checks (z.B. `X := X + 1`) brauchen eine `Pre`, die das
  Overflowfenster einschränkt — sonst ist die VC legitim unprovable.
  Toy-Aufgabe nutzt deshalb `Pre => X < Natural'Last`.

### `bench/db.py` — SQLite-Query-Layer

`bench.db` (WAL-Mode, Dashboard lißt while mit der Run schreibt). Schema:

```sql
tasks(task_id PK, subject, mode, max_cycles, description, created_at)
runs(run_id PK, task_id FK, model, success, reason, started_at, finished_at, workspace)
cycles(id PK, run_id FK, cycle, open_vcs, proved_vcs, wall_s,
       tokens_in, tokens_out, cost_usd, tampered, error)
```

Alle Schreibfunktionen sind best-effort (DB-Fehler killen nie den Run).
`task_overview()` aggregiert fürs Dashboard (Runs total/ok, beste
Zyklenzahl, letzter Lauf).

**Architektur-Entscheidung DB:** SQLite als Query-Layer + JSON-Files als
Roharchiv. PostgreSQL erst in M3 nötig (mehrere parallele Runner);
DuckDB später nur für Analysen direkt auf der SQLite-Datei. Migration auf
den vServer später: Datei mitnehmen oder Schema neu aufbauen (Schema-Init
läuft automatisch bei jedem Import).

### `bench/dashboard.py` — FastAPI-Backend

Reiner Leser (Orchestrierung bleibt CLI — bewusst!). Endpunkte:

| Route | Funktion |
|---|---|
| `GET /` | liefert `dashboard.html` |
| `GET /api/state` | Live-Status aus `state.json` (inkl. `llm_output`) |
| `GET /api/tasks` | Task-Aggregation aus SQLite (Aufgaben-Box) |
| `GET /api/runs` | Run-Historie (Kompaktdaten aus results/) |
| `GET /api/runs/{file}` | kompletter Run (Zyklus-Historie, Detail-Panel) |
| `GET /api/notes`, `POST /api/notes` | Notes-Panel (liest/schreibt `notes.md`) |
| `GET /api/workspace/{run_id}/{fname}` | Workspace-Dateien (.ads/.adb/.gpr) |

Sicherheitsmaßnahmen: Workspace-Route filtert Pfad-Traversierung und
erlaubt nur Ada/GPR-Endungen; Notes auf 100k Zeichen begrenzt. Kein
CORS, kein externes Binding — localhost only.

## Dashboard-UI (dashboard.html)

Vanilla JS + Chart.js (CDN), dunkles Theme, Poll-Betrieb (kein WebSocket).

Panels:
1. **KPI-Strip** – Zyklus x/max, offene VCs, Kosten, Status
2. **Konvergenzkurve** – offene VCs pro Zyklus (Chart.js-Canvas, Multi-Run-fähig)
3. **GNATprove-Feedback** – letzte unproved-Checks
4. **LLM-Output-Box** – vollständiger Rohtext der letzten Agent-Antwort
   (Analysen + Codeblöcke — sichtbar, bevor das Gate sie bewertet)
5. **Aufgaben-Box** – alle Tasks aus der DB, aktiver Task lila umrandet mit „◀ läuft”
6. **Run-Historie** – klickbare Tabelle (Erfolg, Zyklen, Tokens, Kosten)
7. **Run-Detail** – Zyklus-Tabelle des ausgewählten Runs + Tampering-Banner
8. **Notes** – Checkliste/Notizen, Auto-Save 1 s nach Tipppause, persistiert in `notes.md`

Poll-Intervalle: State 2 s, Runs 8 s, Tasks 8 s (via `pollAll`).

## Toy-Task (examples/toy_spark)

Minimalbeispiel für Loop-Kalibrierung; beweist in ~1 s.

- `toy.ads`: `Increment` mit `Pre => X < Natural'Last`, `Post => X = X'Old + 1`
- `toy.adb`: Stub mit `null; -- TODO` → Agent muss implementieren
- `toy.gpr` + `gnat.adc` (bindet `SPARK_Mode (On)` ein)
- Musterlösung in `ADB_BODY_SOLVED` (Reference)

**Bisher gelaufene (Fake-)Runs:** `toy_increment`, `toy_increment_dashboard`,
`toy_llm_box`, `toy_llm_box2` — alle erfolgreich, alle im JSON-Archiv + DB.

## Offene Punkte / nächste Schritte

1. **`cli.py`** (M1.6): `bench run --task … --model …` als Entrypoint, damit
   Runs ohne Inline-Python startbar sind; Exit-Code = Gate-Ergebnis.
2. **Erster echter Modelllauf** über OpenRouter (Vorschlag: günstiges Modell
   wie `openai/gpt-4o-mini` zur Kalibrierung der Token-Zahlen).
3. **Ernste Task:** Übergang von der Toy- zur echten Aufgabe (hashmap-Modus-A:
   Body-Operation entfernen, per `--limit-subp` Feingate, Vollgate am Ende).
4. **PLAN.md aktualisieren** (Dashboard-Features, zweizeiliges Parser-Format,
   SQLite-Schema sind noch nicht im PLAN).
5. **vServer für Proof-Auslagerung** (M2): SSH-Backend in gnatprove.py
   (`prover_endpoint` ist vorbereitet), Cache-Konzept pro Subject.
6. **Namen/Formalia:** Mapping task_id ↔ Modus-A/B-Paare, Lizenzklärung mit
   Repo-Autor (tobias.philipp@secunet.com) vor Veröffentlichung.
7. **Benchmark-Registry füllen:** Die echten Suite-Tasks (crypto-lib, hashmap,
   ikev2, …) als TaskSpecs definieren und via `register_benchmark()` +
   `add_task_to_benchmark()` den Suites zuordnen; Dashboard-Start-Button
   benötigt zudem Einträge in `_TASK_BUILDERS` (dashboard.py).

---

## Session 30.11.2026 (Lumo)

### Benchmarks n:m Tasks (Schema-Erweiterung)

**Vorher:** `tasks.subject` als 1:n-Attribut — jede Task gehört zu genau
einem „Subject", das als Benchmark fungierte. Verwirrend, weil Task-ID und
Subject sich überschnitten und dieselbe Task nicht in mehreren Suiten
laufen konnte.

**Nachher:** Eigenständige Benchmark-Entität, Zuordnung n:m:

```sql
CREATE TABLE benchmarks (benchmark_id TEXT PRIMARY KEY, name TEXT, created_at …);
CREATE TABLE benchmark_tasks (benchmark_id REFERENCES benchmarks,
                              task_id REFERENCES tasks,
                              PRIMARY KEY (benchmark_id, task_id));
```

- `db.register_benchmark(id, name)` / `db.add_task_to_benchmark(bid, tid)`
  (beides idempotent), `db.benchmark_overview()` für das Dashboard.
- `tasks.subject` bleibt als Legacy-Feld bestehen (alte Gruppierung in
  `task_overview()` nutzt es weiter).
- Migration der Dummy-Daten: Subjects `Dummy/*` → Suites `dummy_*`, Tasks
  zugeordnet. Echte Tasks sind noch in keiner Suite — nachziehen!

**API (geändert):**
- `GET /api/benchmarks` → jetzt `[{benchmark_id, name, task_count, tasks[],
  runs_total, runs_ok}]` statt Subject-Gruppierung
- `GET /api/benchmark/{benchmark_id}` → Tasks der Suite (suite_id statt
  Subject-String!), pro Task mit `models`-Breakdown

**Frontend:** Aufgaben-Box nutzt jetzt `benchmark_id` als Auswahl-Schlüssel,
anzeigter Name ist `benchmarks.name`. Rechte Spalte heißt „Tasks von <Suite>".
Grüner Rahmen: Suite, die den aktiven/letzten Task enthält (per
`tasks[].task_id`-Lookup statt Subject-Vergleich).

### Weitere Änderungen dieser Session (Kurzliste)

- **Prompts in DB:** Tabelle `prompts(run_id, cycle, role, content)`;
  `db.record_prompts()` wird im Loop vor jedem LLM-Call gefeuert;
  `GET /api/prompts/{run_file}` gruppiert nach Zyklus → Prompt-Box im
  Run-Detail (SYSTEM/USER getrennt).
- **Timer pro Phase:** `CycleRecord.llm_wall_s`/`gnatprove_wall_s` (neu),
  Spalten per `ALTER TABLE`-Migration in `cycles` nachgezogen; live
  `phase_elapsed_s` in state.json → Stoppuhr im Header; Zeiten in
  Zyklus-Liste, Zyklus-Bewertung und Run-Detail sichtbar.
- **Run-Historie:** Spalte „Zeit" (`duration_s` = finished−started, Fallback
  Summe wall_s), Formatierung s/min/h via `fmtDur()`.
- **Pipeline-Diagramm:** Umbau auf LLM ⇄ GNATprove (bidirektional, „Code /
  Edit" vor, „Feedback: nächster Zyklus" zurück) → pass ✓ → Fertig;
  fail × → Abbruch (zu viele Iterationen), nur sichtbar bei max_cycles.
- **Run-Start vom Dashboard:** `POST /api/run/start {task_id, model}` startet
  `run_loop()` in Hintergrund-Thread (Registry `_TASK_BUILDERS`, aktuell
  `demo_arrays_real`, `toy_increment`); Doppelstart-Schutz 409 via
  state.json-Check + „starting"-Phase; GNATprove-PATH wird im Thread
  sichergestellt. Button „▶ Run starten" nimmt Modell aus Header-Dropdown
  (472 OpenRouter-Modelle via `/api/models`, 1 h Cache) + Auswahl aus
  Aufgaben-Box. **Achtung:** Server braucht `OPENROUTER_API_KEY` in der Env!
- **Fehler aufgetreten & behoben:** DB-Verlust durch WAL-Swap (Daten aus
  results/*.json rekonstruiert — DB war verlustbehaftet); state.json wurde
  zweimal von Tests überschrieben → jedes Mal aus letztem Result
  restauriert; make_dummy.py eingeführt (Dummy-Prefix `dummy_`, idempotent,
  EXIT_UP Cleanup eingebaut).

### Dashboard-Kosmetik (30.11., zweite Runde, Lumo)

Live per Chrome-DevTools gegen laufenden Server (Port 8420) entwickelt und
verifiziert — nur Darstellung/Gruppierung, keine Funktion entfernt:

- **Header sticky:** bleibt beim Scrollen oben (Blur-Bkgd, z-20); Phase,
  Stoppuhr, Run-ID und Modell sichtbar bleiben. Deko-Punkt hinter „SPARK-Bench".
- **Layout zentriert:** `main` max-width 1500px + `margin:0 auto`, mehr
  Whitespace, Panel-Hover, feinere h2-Typografie (11–13px, mehr Letter-Spacing).
- **Tabellen:** Zebra-Streifen, Hover-Row (Accent), Uppercase-Spaltenköpfe,
  tabellarische Ziffern (`font-variant-numeric`), sticky `th` (top 53px,
  Panel-Bkgd) in der langen Run-Historie.
- **Run-Inspektor (Struktur):** Run-Detail + Zyklen/Prompts/LLM-Output in
  `<details id="inspector">` gruppiert (Zweispalten-Raster: Run-Detail |
  Zyklen; volle Breite: Prompt & Output & Bewertung). Zusammengeklappt spart
  das ~700px Scroll-Höhe; öffnet sich automatisch beim Klick auf „anzeigen"
  in der Run-Historie (plus glatter Scroll zur Box), Titelzeile zeigt
  Run/Task/Modell-Kurzinfo (`#inspector-hint`).
- **Bugfix:** `showDetail()` jointe Zyklus-Historie mit `" "` statt `"\n"`
  → Run-Detail war eine Zeile.
- **Bugfix (Intro):** eigene Regression aus dieser Session — falscher
  Variablenname in `pollAufgabenBox` blies „Tasks von <Suite>" weg;
  repaired via `activeSuite`-Fallback + Suite-Name.
- **Kleinzeug:** Favicon-Stub (`<link rel="icon" href="data:,">`) killt den
  404 in der Konsole; KPI-Werte nutzen tabular-nums; Smooth-Scroll global.

### Task-Auswahl-Dropdown + Run-Queue (30.11., dritte Runde, Lumo)

**Ziel:** Mehrere Tasks direkt im Header auswählen und als Queue
nacheinander laufen lassen (statt Lauf über Aufgaben-Box einzeln).

**Backend (dashboard.py):**
- `POST /api/run/enqueue` `{items:[{task_id,model},…]}` → FIFO-Queue
  (`_QUEUE`, Thread-Lock), Validierung gegen `_TASK_BUILDERS`.
- Worker-Thread `_queue_worker_loop()`: arbeitet Queue sequenziell ab;
  scheiternder Run schreibt `queue_error: …` in state.json, nächste Startet.
  Queue nur im Speicher (Neustart = Queue weg).
- `GET /api/run/queue`, `DELETE /api/run/queue` (leert Queue, laufender
  Run unberührt).
- `POST /api/run/start` queued jetzt statt 409, wenn bereits läuft.
- `GET /api/executable-tasks` → Registry als Liste (Frontend lädt die
  ausführbaren Tasks vom Server statt hardcodiert).

**Frontend (dashboard.html):**
- „Tasks wählen ▾"-Button neben Modell-Dropdown; Panel mit Suite-Checkbox
  (an/ab = ganze Suite, indeterminate bei Teilmenge), Task-Checkboxen
  darunter, nicht Ausführbare disabled/ausgegraut. Badge = Anzahl Auswahl.
  „alle auswählen"/„abwählen". Klick außerhalb schließt.
- „▶ Run starten": nutzt Checkbox-Auswahl (Fallback: Aufgaben-Box-Auswahl);
  1 Task → `/api/run/start`, >1 → `/api/run/enqueue`. Confirm-Dialog listet
  Modell + alle Tasks.
- Zusätzlich „⚡ Ohne Suite"-Gruppe im Dropdown für ausführbare Tasks ohne
  Suite-Zuordnung (Registrierungslücke sichtbar machen).

**Daten-Reset (auf Wunsch):**
- Alle Dummy-Datensätze gelöscht (tasks/runs/cycles/prompts/
  benchmark_tasks/benchmarks mit `dummy_`-Präfix) sowie alte
  Experiment-Tasks (`demo_arrays`, `demo_arrays_stubtest`,
  `toy_cycle_logs`, `toy_fresh_test`).
- Neue Suite `spark_basic` („SPARK Basics") angelegt, enthält die beiden
  ausführbaren Tasks `demo_arrays_real` + `toy_increment`
  (`toy_increment` musste als tasks-Zeile nachgetragen werden — der
  Builder-Registry-Eintrag allein reicht für die DB-Sicht nicht).
  Echter Run `20261126_162516_demo_arrays_real_gpt-4o-mini` blieb erhalten.

`make_dummy.py` wurde final entfernt (30.11.) — Dummy-Daten kommen nicht
mehr zurück.

### Bugfix: unsichtbare Runs (30.11., vierte Runde, Lumo)

**Symptom:** Run-Starts über die Queue „passierten einfach nichts" — keine
neue Zeile in der Run-Historie, state.json blieb auf der alten Phase hängen.

**Root Cause 1 — fehlender API-Key im Server-Env:** Nach dem manuellen
Neustart (bei den Kosmetik-Änderungen) lief uvicorn ohne
`OPENROUTER_API_KEY` (steht nur in `~/.bashrc`, non-interactive Shells
sourcen die nicht). Fix: Serverstart jetzt über `bash -ic '…'`, das
sourct die .bashrc — Key verified via `/proc/<pid>/environ` (Key=1).
Achtung: Wer den Server anders startet, muss den Key exportieren!

**Root Cause 2 (der eigentliche Bug) — `loop.py` verschluckt fehlgeschlagene
Runs:** Bei `api_error` kehrt `run_loop()` früh zurück OHNE
`_publish_state(done)`, `_save_result()` und `db.finish_run()`. Folge: kein
Results-JSON, keine DB-Zeile, state.json hängt ewig auf `llm_call`.
Das betraf JEDESMAL, wenn das Modell beim ersten Call scheitert (falsche
Modell-ID, Netzwerkfehler, etc.) — lief seit M1 so.
Fix in `bench/agent/loop.py`: except-Zweig persistiert jetzt vollständig
(done-State + Results-File + DB-Finish), bevor er zurückkehrt.

**Zusätzlich in `dashboard.py`:** `_write_failed_result()` — wenn der
Queue-Worker selbst crasht (Ausnahme um `run_loop` herum), wird ein
Minimal-Result in `results/` + DB geschrieben, damit der Fehlversuch
sichtbar bleibt.

**End-to-end verifiziert:** Run mit ungültiger Modell-ID via Queue-API →
nach ~12 s: state.json `phase:"done", reason:"api_error: OpenRouter HTTP
400: … is not a valid model ID"`, Result-File
`20261130_150411_toy_increment_nonexistent-model-xyz.json` in results/,
`/api/runs` führt den Run. Historie zeigt Fehlversuche ab sofort sofort.

**Betriebshinweis:** Beim Start des Dashboards immer sicherstellen, dass
`OPENROUTER_API_KEY` im Env ist (z. B. Start via interaktiver Shell oder
`export` davor). Der Proxy-Hinweis: openrouter.ai/models ging ohne Key —
Modell-Dropdown funktionierte also, nur der Run-Call nicht. Verwirrend,
ist aber so.


## 2026-11-30 — Feature: Max-Zyklen pro Run im Dashboard einstellbar

**Was:** Neben den Dropdowns (Modell, Tasks) gibt es jetzt ein Number-Input
„Zyklen" (Default 8, Bereich 1–99). Der Wert wird pro Run mitgegeben und
überschreibt `task.max_cycles`; leeres Feld = Task-Standard (derzeit 8).

**Wo geändert:**
- `dashboard.html`: Input-Feld `#max-cycles-input` im Header (zwischen
  Modell-Dropdown und Task-Auswahl), Validierung + `max_cycles` im Payload
  von `startBenchRun()` (beide Wege: `/api/run/start` und
  `/api/run/enqueue`), Confirm-Dialog zeigt den Wert mit an.
- `bench/dashboard.py`: `_extract_max_cycles()` validiert Body-Feld
  `max_cycles` (Ganzzahl 1–99, sonst HTTP 400; fehlt/leer → `None`);
  `_run_benchmark()` akzeptiert `max_cycles` und setzt es vor
  `task.validate()` am Task-Objekt; `_start_or_enqueue()`,
  `/api/run/enqueue` (setzt `max_cycles` auf jedes Queue-Item) und
  Queue-Worker (`_queue_worker_loop`) reichen den Wert durch.

**Verhalten:** Der Agent-Loop selbst (`loop.py`) ist unverändert — er liest
weiterhin `task.max_cycles`; das Dashboard setzt den Wert nur vor dem Run
am TaskSpec. Pro Run gilt also der eingestellte Wert, inkl. Queue-Items
(gleich Wert für alle Items einer Enqueue-Anfrage).

**Getestet:** `py_compile` OK; `_extract_max_cycles`-Unitchecks (None/12/5
ok; 0, "abc", 100 → HTTP 400); JS-Funktion `startBenchRun` syntaktisch
vorhanden, Payload enthält `max_cycles`. Kein echter API-Run gezogen
(spart Tokens) — Empfehlung: einmal Demo-Run mit Zyklen=1 starten, dann
muss `reason:"max_cycles"` nach genau 1 Zyklus erscheinen.

## 2026-11-30 — Redesign: Modernes Dashboard-Design (nur CSS/Präsentation)

**Was:** Kompletter visueller Relaunch der `dashboard.html`. Kein einziges
Element-ID, keine JS-Logik, kein API-Call verändert — nur `<style>`-Block,
Font-Loading und Chart.js-Farboptionen.

**Design-System:**
- **Fonts:** Inter (UI) + JetBrains Mono (Tabellen/Code) via Google Fonts
  (preconnect + display=swap).
- **Farbwelt:** Neues Dark-Theme `--bg:#0a0c12`, Akzent-Duo
  `--accent:#6d4aff` / `--accent2:#4f8bff` (Violett→Blau-Gradients);
  Statusfarben ok/bad/warn beibehalten, leicht modernisiert.
- **Body:** Subtile radiale Gradient-Aura (Violett rechts oben, Blau links)
  statt Flat-Background.
- **Header:** Glassmorphism (`backdrop-filter: blur(16px)`), Gradient-
  Unterlinie, Titel mit Text-Gradient, Phase-Pill mit Puls-Animation.
- **Panels/KPIs:** Größere Radii (14px), Hover-Schatten, KPI-Karten mit
  accent-seitigem Gradient-Balken (::before) und größerer Typo.
- **Panel-Überschriften:** Gradient-Balken-Symbol vor dem Titel.
- **Buttons:** Pill-Form (999px Radius), Gradient-Fill, Lift-Hover.
- **Tamper-Banner:** Glas-Stil mit innerem Rot-Schimmer statt harter Box.
- **Tabellen:** Dezentere Zeilenlinien, sanftere Hover-Tints.
- **Feinschliff:** Eigene Scrollbars (Webkit), `:focus-visible`-Ringe,
  `::selection` in Akzentfarbe, SVG-Pipeline-Stages mit Glow bei aktiv.

**Chart.js-Anpassungen:** `Chart.defaults` global auf Inter/Dim-Farbe/
Rasterfarbe gesetzt; Konvergenzkurve bekommt feste 7-Farb-Palette
(Violett, Blau, Grün, Amber, Rot, Cyan, Fuchsia), 2px Linien,
Punkt-Styling, `tension:0.25`, dezentes Grid, `interaction:
mode:"nearest"`.

**Kompatibilität geprüft (automatisiert):** Alle 34 Element-IDs
unverändert vorhanden, alle JS-Funktionen (startBenchRun, renderConv,
pollState, pollAll …) intakt, max-cycles-Feature unangetastet, alte
Hardcode-Farben vollständig entfernt, genau ein `<style>`-Block.

**Hinweis:** Google Fonts + Chart.js kommen via CDN — offline / im
abgekapselten Lab-Netz fällt das Design auf Systemfonts zurück und die
Konvergenzkurve rendert nicht (wie vorher auch). Dashboard-Server lief
während der Änderung nicht → visuelle Endkontrolle im Browser nach dem
nächsten Start empfohlen (ggf. Cache leeren: Ctrl+Shift+R).

## 2026-11-30 — Fix: Rohes `reason`-Feld kompakt anzeigen (api_error etc.)

**Problem:** KPI „Status" und Run-Historie zeigten bei Fehlern die ganze
raw reason inkl. OpenRouter-JSON-Payload im Browser, z. B.
`api_error: OpenRouter HTTP 400: {"error":{"message":"…"}}` —
unleserlich und in der Tabelle brechend.

**Fix (nur Frontend):** Neue JS-Hilfsfunktion `fmtReason(reason)` in
`dashboard.html`: schneidet beim ersten `:` ab und mappt bekannte Codes
in lesbares Deutsch (`api_error`→„API-Fehler", `queue_error`→„Queue-
Fehler", `max_cycles`→„max. Zyklen", `gate_passed`→„bestanden"),
unbekannte Codes bleiben kurz stehen. Eingebaut in:
- KPI „Status" (`#k-status`, statt rohem `s.reason`),
- Run-Historie-Tabelle (statt rohem `r.reason`; volle Meldung zusätzlich
  als HTML-escaped `title`-Tooltip beim Hovern),
- Run-Detail/Export (`lines.push(... (d.reason))`) unverändert — dort
  soll der Volltext weiterhin stehen.

**Nicht geändert:** Backend/DB speichern weiterhin die volle Reason
(Results-JSON, state.json) — nur die Darstellung ist kompakt.

## 2026-11-30 — Kosmetik: Spin-Pfeile aus dem Zyklen-Input entfernt

**Was:** Das Number-Input `#max-cycles-input` (Max-Zyklen-Regler) zeigte
die browser-eigenen Hoch-/Runter-Pfeile (Spin-Buttons) am rechten Rand.

**Fix:** Reines CSS in `dashboard.html`:
`appearance:textfield` (Firefox, `-moz-appearance` legacy) plus
`::-webkit-outer-spin-button`/`::-webkit-inner-spin-button` auf
`display:none` (Chrome/Edge/Safari). Direkte Zahleneingabe bleibt
erhalten, Validierung (1–99, Ganzzahl) unverändert.

## 2026-11-30 — Feature: Stopp-Knopf für laufende Runs

**Was:** Roter „■ Stopp"-Button neben „▶ Run starten". Sichtbar nur,
während ein Run aktiv ist; verschwindet automatisch bei done/idle.

**Architektur (kooperativer Stopp, kein Hardkill):**
- `bench/__init__.py`: globales Flag `STOP_REQUESTED: dict[run_id, bool]`.
- `bench/agent/loop.py`: prüft nach jedem GNATprove-Durchlauf (also
  zwischen den teuren LLM-Calls) das Flag. Falls gesetzt:
  `run.reason = "stopped_by_user"`, Loop bricht sauber aus und
  persistiert ganz normal (state done + Results-JSON + DB-Finish).
  Bis dahin läuft der aktuelle Zyklus (LLM-Call + GNATprove) noch
  fertig — gezielte Token-Verschwendung wird vermieden, aber mitten
  im API-Call kann nicht abgebrochen werden.
- `bench/dashboard.py`: `POST /api/run/stop` — setzt das Flag für den
  aktuell laufenden Run (aus state.json gelesen) UND leert die Queue.
  Antwort: `{stop_requested, run_id, queue_cleared}`.
- `dashboard.html`: Button + `stopBenchRun()` (Confirm-Dialog, ruft
  Endpoint, zeigt „⏳ stoppt…" bis der Loop das flaggt); Sichtbarkeit
  wird in `pollState()` gesteuert (nur bei aktiven Phasen).
  `fmtReason` kennt `stopped_by_user` → „vom Nutzer gestoppt".

**Verhalten-Details:**
- Stopp wirkt erst am Zyklus-Ende — der laufende LLM-Call/GNATprove
  wird nicht abgebrochen (kostenpflichtig bereits bezahlt, kein
  Zombie-Risiko durch Thread-Kill).
- Queue wird komplett geleert (bewusst einfach gehalten); wer nur
  einzelne Queue-Items entfernen will, kann das später ergänzt.
- Nach dem Stopp ist das Flag weggeräumt, Startknopf bleibt normal
  benutzbar.

**Getestet:** `py_compile` aller drei Python-Dateien OK; HTML/JS-Checks
(Button-Referenzen, `stopBenchRun`-Definition, `stopped_by_user` in
fmtReason) grün. Kein echter Stopp-Run gezogen (spart Tokens) —
Empfehlung für ersten praktischen Test: Demo-Run mit Zyklen=3 starten
und nach Zyklus 1 stoppen; dann muss reason=`stopped_by_user` nach
genau Zyklus 2 auftauchen und der KPI-Status „vom Nutzer gestoppt"
zeigen.

## 2026-11-30 — Pipeline-Diagramm: „Edit anwenden"-Box entfernt

**Was:** Im SVG-Pipeline-Diagramm die Stage-Box „Edit anwenden /
Workspace updaten" (`#stage-apply_edit`) entfernt — sie war rein
kosmetisch (Schreiben einer Datei, kein eigener denkbarer Schritt).

**Geändert in `dashboard.html`:**
- SVG: Box gelöscht; Abbruch-Pfeil (`#pipe-abort-arrow`) zeigt jetzt
  direkt von der GNATprove-Box (x=492) nach unten auf die
  Abbruch-Box; GNATprove-Box minimal verbreitert (145→155px), Loop-
  Pfeile an neue Geometrie angepasst.
- JS `STAGE_IDS`: `apply_edit` aus dem Array entfernt (4 Stages).
- JS `renderPipeline()`: Phase `apply_edit` (kommt weiterhin vom
  Backend!) wird visuell auf die LLM-Box gemappt — sonst würde während
  dieser kurzen Phase nichts glühen. Abbruch-Zweig zeigt sich nun auch
  bei `stopped_by_user` (nicht nur `max_cycles`), da das der neue
  Abbruch-Fall ist.

**Backend unverändert:** `loop.py` publiziert die Phase `apply_edit`
weiterhin in state.json — nur die Darstellung hat keine eigene Box mehr.
Damit bleibt die state-Machine vollständig beobachtbar (Logs/Inspector)
und nur das Diagramm ist reduziert.

## 2026-11-30 — Fix: Live-Poll überschreibt angewählten Zyklus-Output im Inspector

**Problem:** Klickte man in der Inspector-Zyklenliste auf einen älteren
Zyklus, erschien dessen LLM-Output kurz — nur um nach 1–2 s vom nächsten
`pollState()`-Tick wieder mit dem AKTUELLEN Live-Output aus state.json
überschrieben zu werden. Alte Outputs waren praktisch unlesbar.

**Root Cause:** `#llm-output` hatte zwei Schreiber: (a) `pollState()`
(läuft alle 2 s, schreibt `s.llm_output` bedingungslos rein), (b)
`showCycle()` (schreibt den Output des angeklickten Zyklus). Der Poll
wusste nicht, dass der Nutzer gerade etwas Bestimmtes betrachtet.

**Fix (Pin-Logik, nur Frontend in `dashboard.html`):**
- Neue Variable `inspectedCycleNum` (null = Live-Modus).
- `showCycle()` pinnt die gewählte Zyklusnummer.
- `pollState()` schreibt den Live-Output nur noch, wenn
  `inspectedCycleNum == null` ODER der gepinnte Zyklus gerade der
  laufende ist (dann ist Live-Update erwünscht).
- `loadCycles()` resettet den Pin beim Wechsel auf einen anderen Run
  (alter Pin könnte zu einer Zyklausnummer eines fremden Runs gehören).

**Verhalten jetzt:** Alter Zyklus angeklickt → bleibt stehen, solange
man will. Live-Verfolgung weiter möglich, wenn man den (einzigen)
aktuellen Zyklus ausgewählt hat oder noch nichts gewählt ist; neuer Run
im Inspector geöffnet → Pin-Reset, Live folgt wieder.

## 2026-11-30 — Fix: Phasen-Stoppuhr blieb dauerhaft bei 0:00

**Problem:** Header-Stoppuhr (`#phase-clock`) zeigte nach Run-Start
dauerhaft `⏱ 0:00`, obwohl GNATprove 20 s und der LLM-Call 7 s lief.

**Root Cause:** `state.json` bekommt `phase_elapsed_s` nur EINMAL pro
Phase geschrieben (beim Phasenwechsel in `_publish_state`, loop.py) —
zwischen den Phasenwechseln liegt die Datei still, der Wert friert
beim Phasenbeginn (≈ 0.0) ein. Das Frontend hatte aber keinen eigenen
Tick: es kopierte bei jedem 2s-Poll einfach den statischen Wert. Bei
einer 60-s-Phase stand die Uhr also 60 s auf 0:00.

**Fix (Frontend, `dashboard.html`):** Stoppuhr wird jetzt CLIENT-seitig
weitergerechnet:
- `phaseClock = {key, base, recvAt, running}` — bei jedem Poll wird
  `key = run_id|phase` geprüft. Neuer Key (Phasen- oder Run-Wechsel) →
  Basiswert `phase_elapsed_s` + Empfangszeit cachen.
- Neuer 500-ms-Ticker `renderPhaseClock()` rendert
  `base + (Date.now()-recvAt)/1000` und läuft damit fluessig, auch
  wenn state.json 60 s nicht aktualisiert wird.
- Genauigkeit: Drift maximal ~2 s (Poll-Intervall), Phasenwechsel
  synchronisieren sich automatisch über den kommenden Poll.

**Backend unverändert** (`loop.py` schreibt weiter einmal pro Phase) —
war bewusst: State-Datei-Rewrites jede Sekunde wären unnötiger IO.

## 2026-11-30 — Bugreport „4 eingestellt, 8 Iterationen": Stale Server-Prozess

**Symptom:** User stellte Max-Zyklen=4 ein, Run (`demo_arrays_real`,
qwen3.5-flash, 16:33) lief trotzdem 8 Zyklen (reason=max_cycles,
state.json zeigte max_cycles:8).

**Diagnose:** Kein Code-Bug — der laufende uvicorn-Prozess (PID 21255,
gestartet 16:02) hatte den Stand VOR der max_cycles-Backend-Änderung
(17:09) im Speicher. Der alte `/api/run/start` ignorierte das
`max_cycles`-Feld im Body → Task-Standard 8. Das Frontend-HTML wird
hingegen bei jedem Laden frisch serviert, deshalb waren die UI-Features
(redesign, Stopp-Knopf etc.) sichtbar, obwohl das Backend alt war.

**Fix:** Server-Neustart um 17:43 (alter Prozess gestoppt — vorher
geprüft: state.json phase=done, kein aktiver Run; Env-Check:
OPENROUTER_API_KEY=1 via /proc/<pid>/environ, Start via `bash -ic` für
.bashrc-Sourcing wie im Betriebshinweis). Danach verifiziert:
- `/` serviert das neue Design (200, neue Farben im HTML),
- `/api/runs` + `/api/run/stop` antworten (neue Endpoints aktiv),
- End-to-End-Simulation: `_extract_max_cycles({max_cycles:4})` → 4,
  TaskSpec-Override → task.max_cycles=4. ✓

**Lesson Learned:** Python-Backend-Änderungen erfordern IMMER einen
uvicorn-Neustart; nur dashboard.html ist Hot-Reload-fähig (statische
Datei). künftige Feature-Tests am besten erst nach Restart machen.

## 2026-11-30 — Fix: Abbruch-Pfeil GNATprove→Abbruch dauerhaft sichtbar

**Problem:** Der direkte Pfeil von GNATprove zur Abbruch-Box war nie zu
sehen — er hatte `display:none` als Default und wurde nur bei
`reason: max_cycles` (bzw. seit dem Stopp-Feature auch
`stopped_by_user`) eingeschaltet. Stand man auf einem erfolgreichen
Run (gate_passed) oder Idle, fehlte der Ast komplett — das Diagramm
sah aus, als gäbe es den Abbruchpfad gar nicht.

**Fix (`dashboard.html`):** Pfeil + „fail ×"-Label sind jetzt
STANDARDMÄSSIG sichtbar, aber gedimmt (opacity .35) — gleiche
Darstellungslogik wie der Feedback-Loop. Erst bei tatsächlichem
Scheitern schaltet die Klasse `.failed` auf volle Deckkraft + roten
Glow. Damit ist die Diagramm-Struktur (alle möglichen Pfade) immer
erkennbar, der Fail-Zustand nur visuell markiert — analog zum
Bidirektional-Loop, der auch immer da ist und nur „heiss" wird.

JS: `abortArrow.style.display = ...` → `classList.toggle("failed", ...)`.
CSS: neue Regeln `#pipe-abort-arrow(.failed)` / `#pipe-abort-label(.failed)`.

---

## 02.12.2026 — M2: Deklaratives Task-Format + Registry-Loader

**Designentscheidung:** Aufgaben leben ab jetzt nicht mehr als Python-Writer
(`examples/*/task_files.py`), sondern als **deklarative Task-Verzeichnisse**.
Damit sind Tasks reine Daten (diffbar, teilbar, von Hand editierbar), und ein
einziger generischer Loader ersetzt die pro-Aufgabe-Writer.

### Task-Verzeichnisformat (`bench/tasks/<task_id>/`)

```
bench/tasks/toy_increment/
├── task.json       ← Manifest (feldweise → TaskSpec, s.u.)
├── files/          ← Workspace-Vorlage (kommt 1:1 in den Run-Workspace)
├── solution/       ← Referenzlösung (NIEMALS in den Agent-Workspace!)
├── spec.md         ← nur Mode B: Prosaspec
└── extraction.md   ← optional: wie der Task aus dem Upstream-Repo geschnitten wurde
```

**Manifest-Felder (`task.json`):**

| Feld | Typ | Pflicht | Bedeutung |
|---|---|---|---|
| `task_id` | str | ✓ | == Verzeichnisname |
| `subject` | str | – | Gruppierung (Legacy) |
| `mode` | A/B | – | A = Spec sichtbar/geschützt, B = Prosaspec (`spec.md`) |
| `protected_files` | [str] | – | Checksummen-überwachte Dateien |
| `max_cycles` | int | – | Default 10 |
| `gpr` | str | – | Projektdatei für GNATprove |
| `description` | str | – | Kurzbeschreibung (Dashboard/Report) |
| `repo_url` | str | – | Upstream-Herkunft (Info) |
| `upstream_commit` | str | – | Tobias'-Repo-Commit, aus dem geschnitten wurde |
| `suites` | [str] | – | Benchmark-Suites, in denen der Task läuft (→ DB-Sync) |
| `writer` | str | – | Legacy-Ausnahme: `"modul:attr"` für Writer-basierte Tasks |

### Loader (`bench/tasks/registry.py`)

- `load_all()` scannt `bench/tasks/*/task.json`, validiert (task_id ==
  Verzeichnisname, Mode B braucht `spec.md`, `files/` muss existieren),
  baut TaskSpecs mit **generischem Copy-Writer** (`files/` → Workspace,
  `shutil.copytree`) und synchronisiert DB (`register_task` +
  Suite-Zuordnung aus `suites`).
- **Task-Hash** (`compute_task_hash`): SHA-256 über `task.json` + sortierte
  Dateien aus `files/`, `solution/`, `spec.md`. Wirkt als **Fingerprint**
  für Vergleichbarkeit/Integrität (zwei Runs mit gleichem Hash liefen über
  identische Inhalte) — ausdrücklich KEIN RNG-Seed.
- Invalid-Tasks werden **mit Warnung übersprungen** (Entscheidung: laden mit
  Warnung; strenge Prüfung übernimmt später TaskCI/freeze).
- `dashboard.py`: `_TASK_BUILDERS` wird beim Import aus der Registry gefüllt;
  `_register_builtin_tasks()` ist damit ersetzt. Alte `examples/`-Writer
  bleiben als Referenz/Smoke-Tests erhalten.

### Migration (beide Tasks bestätigt)

`toy_increment` + `demo_arrays_real` wurden von den Writer-Strings in
Verzeichnisse migriert (byte-identisch, per Script aus den alten Modulen
extrahiert). End-to-End-Verifikation mit GNATprove 16.1:

| Task | Solution | Stub |
|---|---|---|
| `toy_increment` | 3 proved / 0 unproved | kompiliert, 1 unproved |
| `demo_arrays_real` | 17 proved / 0 unproved | kompiliert, 3 unproved |

### Git (Repo-Init `Masterprojekt`)

Erstmalige Versionierung des gesamten Projekts. `.gitignore`: `.venv/`,
`bench.db*`, `state.json`, `results/`, `out/`, `dashboard.html`, `paper/` —
und **`experimental-agentic-verified-software/`** (Tobias' Upstream-Clone
bleibt unversioniert; er wird nur gelesen. Die versionierte Wahrheit sind
die Snapshots in `bench/tasks/` mit `upstream_commit` als Provenance).
Anfangs war das Upstream-Repo versehentlich als Gitlink (160000) committed
— entfernt, das war ein kaputter Pseudo-Submodule-Eintrag.

### Ausblick (noch offen, beschlossen)

- **TaskCI** (Phase 3): `verify_task()` mit grün/amber/rot-Checks
  (Solution grün, Stub kompiliert+failt gezielt, optional Broken-Variante
  rot), CLI `bench verify-tasks`. Nur approved Tasks sind freezefähig.
- **Campaigns** (Phase 4): `runs.task_hash`-Spalte, `campaigns`/`campaign_tasks`-
  Tabellen, `bench freeze`, Toolchain-Logging (`gnatprove --version`).
- **Erster echter Task:** hashmap-Extraktion nach genau diesem Format.

---

## 03.12.2026 — M3: TaskCI (grün/amber/rot) + Bench-CLI

**Zweck:** Automatische Prüfung, dass ein Task-Verzeichnis ein *lösbarer*
Benchmark-Task ist — bevor OpenRouter-Kredite in sinnlose Zyklen verbrannt
werden. Nur approved Tasks sind später freezefähig (M4).

### `bench/tasks/ci.py` — drei Checks, jeweils in frischem Temp-Workspace

| Check | Setup | Erwartung | Fängt ab |
|---|---|---|---|
| **GRÜN** | `files/` + `solution/` | gnatprove: 0 unproved, compile_ok | kaputte/nicht beweisbare Referenz („falsche Spezifikation") |
| **AMBER** | `files/` (Stub) | kompiliert, ≥1 unproved VC, kein „no checks generated", unproved VCs nur in `expected_stub_vcs`-Dateien | vergessene Abhängigkeiten (Build-Fail), Vakuum-Grün, zu aggressiv geschnittener Kontext |
| **ROT** | `files/` + `broken_solution/` (optional) | muss scheitern | Gate-Blindheit (Falschlösung, die das Gate nicht bemerkt) |

**Wichtige Erkenntnis beim ersten echten Lauf:** GNATprove meldet unproved
Pre/Post-VCs am **Ort des Contracts** (also in der `.ads`), nicht im Body —
`expected_stub_vcs` muss daher die *Spec-Dateien* enthalten (`toy.ads`,
`array_utils.ads`), nicht die Stubs. Erste Version hatte `.adb` erwartet und
fälschlich beide Tasks durchfallen lassen.

**Negativtests bestanden** (Ad-hoc mit manipulierten Kopien von `toy_increment`):
- Referenz mit `X := X + 2` → CI: failed, „GRÜN fehlgeschlagen … (proved=1, unproved=2)"
- Stub durch Lösung ersetzt → CI: failed, „AMBER … bereits vollständig grün"

### `bench/cli.py` — Konsolen-Entrypoint

```
.venv/bin/python -m bench.cli verify-tasks [--pattern X] [--json]   # Exit 0 = alle approved
.venv/bin/python -m bench.cli list-tasks                            # geladene Tasks + Hash-Kürzel
```

### Offene Punkte (nicht vergessen!)

- `demo_arrays_real`: `expected_stub_vcs` ist mit `array_utils.ads` gesetzt —
  bitte bei neuen Tasks direkt an die Contract-Dateien denken.
- TaskCI-Status könnte später persistiert werden (z. B. `tasks.ci_status`-
  Spalte), damit `freeze` nicht selbst neu beweisen muss. Aktuell: freeze (M4)
  ruft TaskCI live auf.

---

## 03.12.2026 (II) — M4: Campaigns & Freeze

**Designentscheidung (aus der Format-Diskussion):** Vergleichbarkeit entsteht
durch **Fixieren vor dem Lauf**, nicht durch Laufzeit-Generierung. Eine
Campaign = benannter Satz eingefrorener `(task_id, task_hash)`-Paare; alle
Modelle einer Campaign laufen auf byte-identischen Task-Ständen aus frischen
Workspaces.

### Schema-Erweiterung (`db.py`, Migration per `init_db`)

```sql
ALTER TABLE runs ADD COLUMN task_hash TEXT DEFAULT '';   -- pro Run geloggt
CREATE TABLE campaigns (campaign_id TEXT PRIMARY KEY, name, toolchain, frozen_at);
CREATE TABLE campaign_tasks (campaign_id, task_id, task_hash, PK(campaign_id, task_id));
```

`toolchain` = `gnatprove --version` beim Freeze (aktuell „FSF 16.1.0") —
Ebene 3 der Rekonstruktion: dieselbe Aufgabe kann mit anderer GNATprove-Version
rot sein, deshalb gehört die Toolchain zur Campaign.

### CLI (`bench.cli`)

```
python -m bench.cli freeze spark_basic_v1 [--name …] [--tasks t1 t2] [--strict]
python -m bench.cli campaigns
```

`freeze` ruft TaskCI **live** auf (Negativ: `--strict` bricht bei nicht
approved Task mit Exit 1 ab — getestet mit sabotierter toy_increment-Referenz);
nur approved Tasks werden eingefroren. Ohne `--tasks`: alle geladenen Tasks.

### Datenfluss task_hash

`registry.load_all()` setzt den Hash jetzt direkt auf den TaskSpec →
`run_loop` übernimmt ihn in `RunResult.task_hash` → `db.start_run()` loggt
ihn in `runs`. Damit ist jeder Run künftig seinem Task-Stand zugeordnet —
Vergleichsfilter: `WHERE task_hash = (campaign-Hash)`.

Erste Campaign angelegt: **`spark_basic_v1`** mit `toy_increment` +
`demo_arrays_real`.

### Offen (M5-Kandidaten)

- Dashboard: Campaign-Auswahl beim Run-Start (`GET /api/campaigns`) und
  Run-Historie nach Campaign filtern — aktuell CLI-only.
- TaskCI-Status persistieren, damit freeze nicht live beweist (Runtime).
- Hash-Differenzierung: bei Refreeze einer Campaign_ID mit anderen Hashes
  wird kommentarlos überschrieben — ggf. warnen.
- Erster echter Task: hashmap-Snapshot nach dem M2-Format.

---

## 03.12.2026 (III) — M5: Campaign-Auswahl im Dashboard

**Zweck:** Runs vergleichbarer Campaigns direkt aus dem UI starten — mit
serverseitiger Absicherung gegen Aufgaben-Drift.

### Backend

- `GET /api/campaigns` — alle Campaigns mit Tasks, `current_hash` (aktueller
  Registry-Stand), `drift`-Flag pro Task und `drift_tasks`-Zähler.
- `_validate_campaign(body, task_ids)` — prüft beim Run-Start:
  unbekannte Campaign → **400**; Task nicht im eingefrorenen Satz → **400**;
  `current_hash != frozen_hash` → **409 Drift** (Start verweigert, bis neu
  eingefroren). Ohne `campaign_id` verhält sich alles wie bisher.
- `/api/run/start` und `/api/run/enqueue` nehmen `campaign_id` entgegen und
  reichen ihn durch: Queue-Items → `_run_benchmark` → `RunConfig.campaign_id`
  → `RunResult.campaign_id` → `db.start_run` schreibt `runs.campaign_id`
  (neue Spalte, Migration in `init_db`). state.json enthält `campaign_id`.
- `db.campaign_hashes(campaign_id)` — eingefrorene Hashes für Validierung.

### Frontend (`dashboard.html`)

- **Campaign-Dropdown** im Header („ohne Campaign" + alle Campaigns; Name
  + Task-Anzahl, ⚠ bei Drift, Tooltip mit Freeze-Datum/Toolchain/Drift-Info).
  Auswahl wird in `localStorage` gemerkt; `/api/campaigns` Poll alle 30 s.
- Campaign-Wechsel wählt automatisch deren Tasks vor (mit Drift-Alert).
- `startBenchRun`: prüft Abweichungen zwischen angeklickten Tasks und
  Campaign-Satz (angebotener Fix: Campaign-Tasks übernehmen), Bestätigungs-
  dialog zeigt die Campaign, Payload enthält `campaign_id`.
- **409-Behandlung:** lesbarer Alert mit Hinweis auf `bench.cli freeze`
  statt kryptischem Fehler; Button wird korrekt zurückgesetzt.

### Getestet

- `GET /api/campaigns` 200, drift=false bei frischem Stand (TestClient)
- unbekannte Campaign → 400 (start + queue)
- Drift (manipulierter Hash) → korrekt 409, danach wieder ok
- JS-Syntax-Check (`node --check`) über das gesamte Inline-Script: OK

### Offen

- Run-Historie im Dashboard nach `campaign_id` filtern/anzeigen (Spalte ist
  in DB vorhanden; Auswertung aktuell via SQL/CLI möglich).
- Dashboard-Test mit echtem Browser-Rendering (statisch geprüft, nicht live).

---

## 03.12.2026 (IV) — Erster echter Upstream-Task: `hashmap_fnv64` + Campaign v2

**Dritter Task** nach dem M2-Format, erste echte Extraktion aus Tobias'
hashmap-Projekt (Upstream `abc5a47`), damit **Campaign `spark_basic_v2`**
mit 3 Aufgaben.

### Der Task

FNV-1a-64-Hashfunktion (`fnv_1a_64.adb` aus `hashmap/src`). Was zunächst
nach „Body abschneiden, fertig" aussah, entpuppte sich als Lehrstück —
**TaskCI hat exakt das abgefangen, wofür sie gebaut wurde**:

1. **Vakuum-Erkennung im_realen Fall:** Der Original-Spec hat *keine*
   Contracts auf `Hash`. Ohne Post ist jeder Body formal gleichwertig —
   der erste Stub (`return Basis`) war „vollständig grün" und scheiterte
   korrekt am Amber-Check („Aufgabe zu trivial oder falsch gestubbt").
   Genau der „falsche Spezifikation"-Fall aus der TaskCI-Design-Diskussion.
2. **Upstream-gnat.adc wirkungslos für den Zweck:** Das Original setzt
   `Assertion_Policy (Post => Ignore, ...)` — damit wäre auch eine
   ergänzte Post witzlos (Vakuum). Task-ADC deshalb `SPARK_Mode (On);`.
3. **Hash(String)-Wrapper entfernt:** Original nutzt `Import/Address`-
   Trick mit `SPARK_Mode => Off` — per Definition nicht beweisbar.

**Bewusste Benchmark-Erweiterung** (dokumentiert in `extraction.md`):
Funktionale Spezifikation als Ghost-Expression-Functions
(`FNV_1a` vorwärts-rekursiv über die Bytes + `FNV_1a_Total` mit Leerfall)
und `Post => Hash'Result = FNV_1a_Total (Bytes)`. Die Referenzlösung
(Original-Loop + `Loop_Invariant (Result = FNV_1a (Bytes, I - 1))`) ist
damit vollständig beweisbar — **aber nur mit der Invariante**: Ohne sie
läuft der Prover in Timeouts (_medium: postcondition might fail — time
limit_). Das ist der Schwierigkeitskern, den der Agent finden muss.

**Technische Hürde unterwegs:** Erste Variante mit Storage_Array +
Slice-Rekursion (`FNV_1a (S (S'First .. S'Last - 1))`) klemmte an (a)
Storage_Offset/Universal-Integer-Operator-Konflikten und (b) Prover-
Timeouts auf Slice-Induktion. Lösung: eigener Index-Typ
(`Byte_Index is range 1 .. 2**12`, Byte_Array über Interfaces.Unsigned_8)
mit vorwärts-Rekursion über `(S, J - 1)` statt Slices. Interessante
Erkenntnis für die Thesis: funktionale Specs über unbegrenzte Indizes
sind automatisiert kaum beweisbar, beschränkte Indizes + Ghost-
Zählfunktionen schon.

### Stand

```
✓ demo_arrays_real   APPROVED
✓ hashmap_fnv64      APPROVED   ← neu
✓ toy_increment      APPROVED

Campaign spark_basic_v2 (frozen 15:26, FSF 16.1.0):
  demo_arrays_real, hashmap_fnv64, toy_increment
```

Dashboard zeigen die Campaign v2 jetzt im Dropdown; Runs damit sind
Hash-gesichert vergleichbar (Drift → 409).

---

## 03.12.2026 (V) — Upstream-Scanner: systematische Kandidatensuche (M6)

**Auslöser:** Beim FNV-Task stellte sich heraus, dass die Spec-Datei von
vorneherein hätte gescannt werden müssen — Tobias' Specs tragen vielfach
volle Contracts, und die Extraktion reduziert sich dann auf reines
Body-Stubbing (Spec von Tobias = ground truth, kein eigenes
Spezifizieren nötig). Der fnv_1a_64-Zufallstreffer war die Ausnahme.

### `bench/tasks/scan_upstream.py` + CLI `scan-upstream`

Regex-Heuristik über alle `*.ads` (Tests/Tools/Support ausgeschlossen):
Pre/Post/Ghost/Global/Contract_Cases pro Subprogramm-Deklaration, Score
(Post=3, Pre=2, Cases=2, Global=1, `Lemma_*` −5 — Lemmas sind
Beweis-Hilfsmittel, keine Aufgaben), Ranking + optionaler
Markdown-Report (`--report`, `--json`, `--min-score`).

### Ergebnis (Stand 03.12., Upstream abc5a47)

| Projekt | Subprogramme mit Contracts | Top (Score≥4) |
|---|---|---|
| crypto-lib | 182 | 68 |
| pqc-composite-ca | ~50 | 25 |
| ssh_server | 34 | 25 |
| matrix | ~40 | 20 |
| hashmap | 36 | 12 |
| json | ~15 | 11 |
| ikev2 | 26 | 7 |
| **Total** | **444** | **168** |

**Korrigierte Erkenntnis:** Nicht „Tobias hat kaum Contracts" (das galt
nur für fnv_1a_64), sondern: das Korpus ist contract-reich — wir hatten
bislang im dünnsten Bereich gesucht.

### Konsequenz für Campaign v3

Extraktions-Priorität ab jetzt: **Score-6-Kandidaten** (Pre+Post+Global,
Spec 1:1 übernehmbar). Für hashmap konkret: `pools.ads` — `Is_Free`,
`Is_Used`, `Is_Full`, `Get` (je Pre+Post, kleine Bodies) — und
`hash_maps.ads`: `Find`, `Clear`, `Size` (Post+Global). Der
Count_Occupied-Lemmas-Block bleibt bewusst außen vor (Kind=lemma,
Score-Malus). Damit ist der Arbeitsaufwand pro Task drastisch kleiner
als beim FNV-Task (kein eigener Spec-Entwurf, kein ADC-Konflikt).

`upstream_candidates.md` liegt im bench/-Verzeichnis (nicht in Git
ignoriert? Doch: generated Report → .gitignore ergänzt? Nein — bewusst
committet als dokumentierter Stand der Kandidatensuche).

## 03.12.2026 (VI) — M7: Drei Pool-Tasks (`Is_Full`, `Get`, `Store`) — Option-1-Design + SPARKlib-Whitelist + `prove_level`

**Ziel:** Drei echte Upstream-Tasks aus `hashmap/src/pools.ads|adb` (Dross & Moy-Stil:
konkrete Freelist-Implementierung + abstraktes Ghost-Modell `Model (Pool)` =
Used-Map + Free-Sequenz). Erstmals Option-1-Design („Lemma-Geruest drinlassen"):
Der Agent arbeitet *in* bestehender Beweisinfrastruktur statt sie zu rekonstruieren.

### Task-Uebersicht (Schwierigkeitsgradient leicht → mittel)

| Task | Gestubbtes Subprogramm | Besonderheit |
|---|---|---|
| `hashmap_pool_isfull` | `Is_Full`: `is (Pool.First not in Index_Type)` → `is (False)` | Einzeiler, aber Post haengt am funktionalen Modell |
| `hashmap_pool_get` | `Get`: liefert `Pool.Cells (Index).Elem` → `Pool.Cells (Pool.First).Elem` | Plausibel klingender, aber falscher Stub |
| `hashmap_pool_store` | `Store`: 3 konkrete Mutationzeilen entfernt, `Store_Lemma`-Aufruf + `Old_Pool`-Ghost-Snapshot bleiben | Mittelschwer: Agent muss Mutation *und* Lemma-Verkabelung einpassen |

Alle drei: `pools.ads` + `pools.adb` 1:1 aus dem Upstream (Tobias' Contracts +
Ghost-Modell sind die ground truth — kein selbst geschriebener Spec noetig),
genau EIN Subprogramm pro Task gestubbt, komplette Lemma-Infrastruktur
(`Store_Lemma`, `Set_Lemma`, `Free_Lemma`, `Empty_Valid_Lemma`) bleibt im Body.

### Drei Fallstricke beim Schneiden (alle geloest, alle lehrreich)

1. **SPARKlib-Abhaengigkeit:** `Pools` ist generisch und benoetigt
   `SPARK.Containers.Functional.{Maps,Sets,Vectors,Base}` + `SPARK.Big_Integers`.
   Die Upstream-`sparklib.gpr` schliesst per Blacklist aus; fuer den Benchmark
   wurde das zu einer echten **Whitelist** invertiert: Skript berechnet die
   transitive Huelle der `with`-Abhaengigkeiten (plus `.adb`-Pendants und —
   wichtig! — die *Parent-Specs* der Kind-Packages, die Ada implizit braucht:
   `spark-containers-functional.ads`, und transitiv `...functional-holder.ads`,
   weil `Base` privat von `Holder` abhaengt). Ergebnis: 17 statt 117 Dateien
   im Beweiskontext → GNATprove 39 s/Run statt Timeout. Die Whitelist-GPR
   liegt pro Task in `files/sparklib.gpr` (generiert, im Git versioniert).
2. **Beweislevel:** Tobias' Original ist laut README mit 0 unproved VCs gruen —
   aber NICHT auf GNATprove-Level 2 (Harness-Default): ein `Store_Lemma`-VC
   (`Aux`-Aufruf, `Contains (S, I)`) bleibt unproved. Level 3 reicht.
   → Neues Manifest-Feld **`prove_level`** (default: Harness-Default 2),
   durchgereicht: Registry → TaskSpec → Agent-Loop *und* TaskCI. Tasks
   definieren damit selbststaendig, auf welchem Level sie gruen sein muessen.
   (Die drei Pool-Tasks: `prove_level: 3`.)
3. **Generic-Instanziierung:** GNATprove beweist generische Bodies pro Instanz;
   mit Tobias' Produktionsparametern (2**20 Zellen) unbrauchbar fuer den
   Benchmark. Pro Task liegt `pool_instance.ads` bei (16 Zellen, Integer) —
   dokumentierte Abweichung in `extraction.md`.

### Code-Aenderungen

- `bench/models/task.py`: `TaskSpec.prove_level: int | None`
- `bench/tasks/registry.py`: Laedt `prove_level` aus dem Manifest
- `bench/agent/loop.py`: Nutzt `task.prove_level or cfg.gnatprove_level`
- `bench/tasks/ci.py`: `_prove()` nutzt `task.prove_level or 2`
- `bench/tasks/hashmap_pool_{isfull,get,store}/`: 3 neue Task-Verzeichnisse
  (Manifest + files/ + solution/ + extraction.md)

### TaskCI-Ergebnis: 3/3 APPROVED

Erster Lauf schlug korrekt am AMBER-Check an — mit einem neuen Lern: Bei
generischen Tasks **wellt der kaputte Stub durch die Instanziierung**.
Unproved VCs entstehen nicht nur in der Contract-Datei (`pools.ads`),
sondern auch in `pools.adb` (`Model (Pool)` haengt vom gestubbten Subprogramm
ab) und in den instanziierten SPARK-Containern. Loesung: `expected_stub_vcs`
listet den vollen Ripple-Bereich (7 Dateien) statt nur der Contract-Datei.
Begruendung, warum das legitim ist: Der GRUEN-Check zeigt, dass die
Referenzloesung *alle* diese VCs beweist — wer den Stub korrekt fuellt,
bringt alle gleichzeitig zum Schweigen. Das Lern (drei Iterationen) haengt
je Task auch in `extraction.md`.

Gesamtergebnis: GRUEN (Level 3, Referenz komplett bewiesen), AMBER (Stub
kompiliert + scheitert gezielt im erlaubten Ripple-Bereich), 3/3 approved
(~40 s pro GNATprove-Run, Gesamtlauf ~11 min fuer 3 Tasks x 3 Checks).

### Offene Punkte

- `prove_level` ist ein Trade-off: hoeherer Level = mehr Rechenzeit pro Zyklus
  im Agent-Run; ggf. spaeter pro Campaign zentral konfigurieren
- Mode-B-Varianten (Prosa-Spec statt SPARK-Spec sichtbar) fuer die Pool-Tasks
  denkbar — `Get`/`Is_Full` als Kandidaten

## 08.12.2026 (I) — M8: Zwei Prompt-/Anzeige-Bugs gefunden und gefixt

Zwei Bugs, die sich in der Praxis erst nach den ersten echten Multi-Task-Runs
zeigten — beide aufgedeckt durch Magnush Hinweise im Dashboard.

### Bug 1: Hartkodierte Toy-Instruction im Mode-A-Prompt (Agent-Loop)

**Symptom:** Bei `hashmap_fnv64` zeigte der Prompt "Implementiere die Prozedur
in toy.adb ... Contracts aus toy.ads" — obwohl der Workspace-Dump korrekt
`fnv_1a_64.*` enthielt. Das Modell gehorchte der Instruction und lieferte
Toy-Code; der Run scheiterte korrekt am Gate, aber die Aufgabe war die falsche.

**Ursache:** `build_messages()` in `bench/agent/loop.py` hatte die
Mode-A-Instruction aus der Fruephase hartkodiert ("toy.adb/toy.ads"), als es
nur den Toy-Task gab. Der Workspace-Dump daneben war immer korrekt — nur die
Instruction nie.

**Fix:** Prompt jetzt datengetrieben aus dem Manifest:
- `task.json -> description` als erste Zeile
- Generische TODO-Anweisung ("Vervollstaendige die im Workspace mit 'TODO'
  markierten Subprogrammbodies ...")
- `protected_files` dynamisch statt pauschal ".ads" (bei Pool-Tasks ist nur
  `pools.ads` geschuetzt; `pool_instance.ads` etc. darf geaendert werden)

**Konsequenz fuer die Datenlage:** Alle Runs vor dem Fix mit Tasks
ungleich `toy_increment` sind inhaltlich unbrauchbar (falsche Aufgabe
gestellt). Betroffen: die 6 claude-opus-Runs vom 30.11./03.12. in
`demo_arrays_real`/`hashmap_fnv64`/Pool-Tasks. Bei Auswertung per
`task_hash`/Zeitraum ausschliessen. Die `prompts`-Tabelle erlaubt jederzeit
den Nachweis, welcher Prompt zu welchem Ergebnis gehoerte.

### Bug 2: Stale-state.json ueberschreibt Inspektor (Dashboard-Anzeige)

**Symptom:** Im Dashboard zeigte "Modellausgabe" unabhaengig vom gewaehlten
Run immer denselben Toy-Schnipsel.

**Ursache:** Kette aus drei Fakten:
1. `state.json` ist "Letzter-Wins" und enthielt noch den letzten Nacht-Run
   (`toy_increment`, erfolgreich, korrekter Toy-Output!)
2. Der 2s-Live-Poll ueberschreibt `llm-output`, wenn kein alter Zyklus
   angepinnt ist — Guard pruefte NUR die Zyklennummer
   (`inspectedCycleNum === runningCycle`)
3. Beim Auswaehlen eines Runs pinnen die meisten Runs auf Zyklus 1 — und das
   stale state meldete `cycle: 1` vom Toy-Run → Guard passe immer → Override

Zyklusnummern kollidieren quasi immer; run_id wurde nie verglichen. Cousin
des "Live-Overwrite-Bugs" von Ende November: Diesmal kollidierte der Pin
*zwischen Runs*, nicht nur zwischen Zyklen.

**Fix:** Guard erweitert (dashboard.html, pollState):
- `runningHere`: aktueller Inspector-Run == laufender Run (run_id-Vergleich)
- `s.phase !== "done"`: abgeschlossene Runs synchronisieren nie live

### Gute Nachricht (DB-Check)

Die Nacht-Runs vom 08.12. 00:58 (NACH dem Prompt-Fix) sind sauber:
`hashmap_fnv64` mit `claude-opus-5.5` — gate_passed in Zyklus 1, der Output
ist korrekt FNV-1a-Schleifen-Code MIT der noetigen Loop-Invariante (gekoppelt
an die Ghost-Funktion FNV_1a). Der Task ist also faktisch loesbar in einem
Zyklus von einem starken Modell — Kalibrierungsdatenpunkt fuer den
Schwierigkeitsgrad.

### Commits / Dateien

- `bench/agent/loop.py`: build_messages datengetrieben (Bug 1)
- `dashboard.html`: pollState-Guard run_id+phase (Bug 2)

## Fernzugriff via Cloudflare Quick Tunnel (11.12.2026)

**Ziel:** Dashboard temporär von außen (Internet) erreichbar machen, ohne
Portfreigaben am Router. Dauerlösung wäre SSH-Tunnel oder Named Tunnel.

**Setup:**
- `cloudflared` 2026.12.0 nach `~/tools/bin/cloudflared` (offizielles Binary
  von GitHub Releases, kein Paketmanager nötig).
- Quick Tunnel = kein Account/Token, dafür **zufällige URL bei jedem Start**
  und keine Authentifizierung — nur für kurze Sessions geeignet.

**Start (Headless, überlebt Terminal-Sitzung):**
```bash
cd ~/Desktop/Masterprojekt/bench
setsid nohup ~/tools/bin/cloudflared tunnel \
  --url http://127.0.0.1:8420 --protocol http2 \
  < /dev/null > cloudflared.log 2>&1 &
```
URL steht nach ~10 s im Log:
`grep -o "https://[a-z0-9-]*\.trycloudflare.com" cloudflared.log | head -1`
Dashboard bleibt lokal auf 127.0.0.1:8420 gebunden — der Tunnel ist der
einzige externe Zugangspunkt.

**Wichtig — `--protocol http2` ist Pflicht:** QUIC (UDP 7844) wird im
lokalen Netz blockiert; ohne den Flag scheitert die Edge-Verbindung mit
„failed to dial to edge with quic: timeout“ und der Tunnel registriert
nichts. http2 (TCP/TLS) geht sofort durch.

**Betriebsregeln (because no auth):**
- Kein Run mehr offen lassen, wenn niemand zusieht (Stopp-Knopf bzw.
  `POST /api/run/stop` ist nicht auth-geschützt).
- Stopp: `pkill -f "cloudflared tunnel"`; danach ist die URL sofort tot,
  neue Session = neue URL.

**Offen:** Dashboard selbst hat keinerlei Auth — für dauerhaften
Fernzugriff müsste eine Auth-Schicht (z. B. Cloudflare Access beim Named
Tunnel) davor.

## Basic-Auth vor dem Dashboard (11.12.2026)

**Anlass:** Im dashboard.log tauchten Requests einer fremden IP
(141.56.186.34, Hetzner-Range) auf — die public trycloudflare-URL wurde
von einem Bot/Crawler gefunden und hat /api/* abgefragt. Bestätigt:
Quick-Tunnel-URLs sind nicht „nur du kennst sie".

**Implementierung (Middleware in bench/dashboard.py):**
- HTTP-Basic-Auth als ASGI-Middleware, schützt **alle** Routen
  (Dashboard-Seite + komplette API, auch run/start & Co.)
- Zugangsdaten: `bench/secrets.sh` (liegt in .gitignore) mit
  `DASHBOARD_USER` + `DASHBOARD_PASS_RECORD` im Format
  `pbkdf2$<iterationen>$<salt_hex>$<hash_hex>` (PBKDF2-SHA256, 200k It.,
  16-Byte-Salt). Klartext-Passwort wird nirgendwo gespeichert.
- Vergleich per `hmac.compare_digest` (timing-safe), User + Passwort
  werden geprüft; fehlende secrets.sh = Auth aus (lokal ohne Tunnel).
- Frontend merkt sich die Credentials nach Browser-Login (Basic-Auth
  Session), poll-Requests laufen dann automatisch mit.

**Generieren neuer Zugangsdaten:**
```bash
python3 - << 'PY'
import secrets, hashlib
pw = secrets.token_urlsafe(12); print("Neues Passwort:", pw)
salt = secrets.token_bytes(16)
h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
print(f'DASHBOARD_PASS_RECORD="pbkdf2$200000${salt.hex()}${h.hex()}"')
PY
# Werte in bench/secrets.sh eintragen, dann uvicorn neu starten.
```

**Aktivierter Zugang:** User `magnus` (Passwort separat an Magnus
übermittelt, hier nicht dokumentiert).

**Getestet:** Unit-Checks (_auth_ok: richtiges/falsches Passwort,
falscher User, kein Header) grün; live lokal + über Tunnel:
ohne Login 401, mit Login 200.

**Bewertung:** Basic-Auth über HTTPS (Cloudflare-Tunnel terminiert TLS)
ist für diesen Zweck ausreichend; Grenzen: kein Logout pro Tab,
Brute-Force wird nicht rate-limited (Cloudflare fängt einen Großteil ab,
Named Tunnel + Access wäre die sauberere Dauerlösung).

---

## 12.12.2026 (I) — IPC-Umzug: Toolchain-Replikation auf ipc18634

**Ziel:** Gleiche Arbeitsbedingungen wie auf der Workstation, damit
TaskCI/Beweise auf diesem Rechner reproduzierbar laufen.

- Upstream-Klon bestätigt: `experimental-agentic-verified-software`
  @ `abc5a47` (origin github.com/tobiasphilipp/...), identisch zum Pin
  in allen task.json-Manifesten.
- GNATprove **FSF 16.1.0** über Alire 2.1.1 (gleiches alr-Binary wie
  Workstation) aus dem Index gepinnt und nach
  `~/tools/gnatprove-install/gnatprove_16.1.0_82528bef/bin/` gelegt —
  exakt der Pfad, den `GNATPROVE_DEFAULT` (gnatprove.py) und `env.sh`
  erwarten. Build-Hash `82528bef` identisch mit Workstation; Prover:
  Why3 1.8.2+git, Alt-Ergo 2.6.1, cvc5 1.3.2, Z3 4.15.4.
- Toolchain-Kontext: GNAT native 16.1.0 + gprbuild 26.0.1 via Alire.
- Vorhandene 16.2.0-Installation blieb unangetastet unter
  `~/tools/gnatprove-install/bin/` (nicht für Benchmark-Runs verwenden —
  Version-Mix bricht die Vergleichbarkeit).
- Smoke-Test: `verify-tasks --pattern hashmap_pool_get` → APPROVED.

## 12.12.2026 (II) — M8: Task-Slicer `slice-task` (halbautomatisch)

**Ausgangspunkt:** Bis M7 wurde jeder Task von Hand geschnitten
(Closure kopieren, Body stubben, expected_stub_vcs raten, TaskCI laufen
lassen). Das skalierter nicht für eine 12er-Campaign und driftet:
Manuelle Schnitte unterscheiden sich in GPR-Flags/gnat.adc →
Beweiszeit-Differenzen → unfairer Vergleich zwischen Tasks.

### `bench/tasks/slice_task.py` + CLI `slice-task`

Pipeline pro Kandidat (Mode A: Spec = Tobias = ground truth):

1. **Closure:** with-Ketten rekursiv auflösen — in Spec **und Body**
   (Body-Deps fehlten initial → ssh-Tasks kompilierten nicht),
   Parent-Units implizit mitliefern (`spark.ads`/`spark-json.ads` sind
   für Children pflicht, ohne eigene with-Klausel), Cross-Projekt-Suche
   über alle Projekt-src/ (ikev2 braucht SPARK.Crypto aus crypto-lib).
2. **Scaffold:** solution/ = 1:1-Upstream, files/ = Kopie; GPR aus
   Template (Pool-Task-Flags), gnat.adc (SPARK_Mode On), task.json.
3. **Stub:** GENAU EIN Subprogramm im Ziel-Body skelettieren
   (Prozedur: `null;`-Body; Funktion: `return T'First;` — nur skalar;
   Nicht-skalare Rückgabtypen lehnt der Slicer bewusst ab, z.B.
   `Channel_Decision`/`Reply_Packet`/DER-`Element` sind Records).
   Body-Parser: Startzeile per `procedure|function <name>`, Ende per
   `end <name>;`-Match; Kopf bis zur `is`-Zeile bleibt 1:1.
4. **CI-Loop:** TaskCI läuft automatisch; AMBER-Ergebnis wird
   **gemessen** und als `expected_stub_vcs` ins Manifest geschrieben
   (nicht geraten); TaskCI danach einmal wiederholt.
5. **Report:** extraction.md mit Prefill + TODO-Liste (Mutation,
   broken_solution, Schwierigkeits-Bewertung — bewusst manuell).

Bewusst NICHT automatisiert (Entscheidungen, keine Mechanik):
plausible Falsch-Mutation, broken_solution/, Freeze/Doku.

### Gefundene und gefixte Bugs (Lesson Material)

1. **Flow-Warnings zählten als unproved VCs** (`ci.py:
   _unexpected_vc_files`): `not m["proved"]` war bei kind="other"
   (z.B. 'V is not initialized') wahr → AMBER schlug an Dateien fehl,
   die gar keinen offenen VC trugen. Fix: nur `kind=="unproved"`
   zählen. klassischer Gate-Fehler: zu strenge Prüfung schlägt an
   irrelevanten Stellen aus.
2. **Body-Parser:** `'is' im Parameterblock (`V : out U16) is`)
   enthält Semikolons — naives `";" not in line` verwarf legitime
   Köpfe. Fix: nur Klammerbalance + Zeile endet auf `is`.
3. **-j4 statt -j16** in `run_gnatprove()` (Workstation-Erbe) — auf
   16 Kernen 58 % idle. Fix: jobs=16, timeout 600→1800 s. (GNATprove
   skaliert nicht linear; kleine Closures haben wenige unabhängige
   VCs. Faktor real eher 2–3.)
4. **Expression Functions sind als Stub-Ziele ungeeignet**:
   `Header_End` (https.ads) ist `function ... is (...)` — die
   beweisbare Expression steht in der Spec, Body-Skelettierung ist
   wirkungslos → Stub war vollständig grün (AMBER-Fail). Der Scanner
   sollte expression functions künftig überspringen.
5. **Beweislast der Closure ist ein eigenes Selektionskriterium:**
   Der Scanner (M6) misst nur Contract-Dichte. `pqc_to_hex` sah im
   Ranking wie `json_lexer_next` aus, zieht aber über `audit.adb`
   `with SPARK.Crypto.SHA2` die komplette SHA2-Lemma-Batterie in die
   Closure → GRÜN-Lauf 10+ min. Gleiches Muster: ssh vault (`Fill`),
   matrix transcript (`Append`). Konsequenz: GRÜN-Wallclock als
   Hardfilter in der Selektion dokumentiert (empirisch: alles > 120 s
   verwerfen). Scanner-Erweiterung möglich, aber die Slicer-CI-Loop
   fängt es heute schon ab — nur eben teuer (Laufzeit statt Lookup).

### Verworfene Kandidaten (dokumentiert, mit Grund)

| Kandidat | Grund |
|---|---|
| `ssh_fill` | GRÜN-Timeout bei -j4/600 s (Vault-Ghosts `Loaded`/`Strong`); nach Timeout-Fix nicht erneut versucht — Closure zu schwer für Benchmark-Massstab |
| `ssh_decide_channel_request` | Rückgabetyp `Channel_Decision` = Record → kein Skelett-Return |
| `ssh_build_service_accept` | Rückgabetyp `Reply_Packet` = Record, dito |
| `pqc_to_hex` | `audit.adb` → `SPARK.Crypto.SHA2`: Lemma-Batterie in der Closure, GRÜN > 10 min |
| `matrix_transcript_append` | SHA2 im Body **und** GRÜN rot: 2 unproved VCs in der Referenz (1862 proved) → Upstream-Beweislast; Task wäre unsolvable-by-construction |
| `matrix_https_header_end` | Expression Function: Stub grün, AMBER nicht erfüllbar |
| `ssh_server` allgemein | Alle Decide_*/Build_*/Parse_* geben Records zurück; `Mac_In/Mac_Out` hängen am selben Vault-Paket |

### Ergebnis: Campaign `upstream_v3` (12 Tasks, frozen 2026-12-12)

| Projekt | Tasks |
|---|---|
| ikev2 | get_u16, get_u32, put_u16, skip |
| json | escape, escape_unescape, lexer_next, numbers_format |
| matrix | https_content_length, tls_get_u8, tls_get_u24, tls_put_u24 |

Alle 12 TaskCI-APPROVED (GRÜN: Referenz voll beweisbar, 39–168 VCs
proved je Task; AMBER: exakt 1 unproved VC am Post-Contract in der
erwarteten Datei; kein Vakuum-Grün). Reserve approved, nicht in der
Campaign: `ikev2_wire_put_u8`, `matrix_tls_get_u16`.

Gesamtbestand: 20 Tasks im tasks/-Verzeichnis, **20/20 APPROVED** im
Final-Lauf (inkl. hashmap_pool_*, hashmap_fnv64, toy_increment,
demo_arrays_real). SSH ist nicht vertreten — alle geeigneten
Prozedur-Kandidaten scheiterten an Record-Rückgaben oder Vault-Last
(s.o.); crypto-lib bleibt wie besprochen außen vor (Library-Code, nicht
Tobias' eigenständige Applikationslogik).
Beweis-Last gilt ab jetzt als dokumentiertes Selektionskriterium.

**Betriebsnotiz:** Freeze (`cli freeze`) prüft TaskCI live nach — ein
Freeze über 12 Tasks dauert ~10 min seriell. Der M3-Ausblick
(„persistierten TaskCI-Status nutzen statt live") wird damit relevant,
sobald Campaigns größer werden.

## 13.12.2026 — M8-Fortsetzung: Campaign `upstream_v4`

**Ziel:** 12 weitere Tasks analog zu `upstream_v3` schneiden und
einfrieren — gleiche Slicer-Pipeline, gleiche Auswahlkriterien
(skalare Prozedur-Signaturen, leichte Closure, keine Record-Rückgaben),
gleiche GNATprove-16.1.0-Toolchain. Kandidatenliste vorab festgelegt
(Wire-Prozeduren aus ikev2 und matrix, json-Writer, zwei pqc-Kandidaten;
Nachrücker hashmap `Is_Free`/`Is_Used`).

### Vorgehen

Wie in 12.12.2026 (II): `slice-task` pro Kandidat (Closure lösen,
Solution 1:1, Body stubben, TaskCI-Loop mit gemessenem
`expected_stub_vcs`, Report). Nur APPROVED zählt (GRÜN + AMBER im
Slicer-Report); Fehlschläge → Verzeichnis löschen, weiter. Zwei
Kandidaten parallel (je ~2–5 min); bei beiden pqc-Läufen nach >15 min
GRÜN ohne Fortschritt abgebrochen (kill + Verzeichnis weg) —
SHA2-/Lemma-Batterie-Muster, diesmal über die Crypto-Pakete
(chain/composite_sig/curve25519/ecdsa/ed25519/ml_dsa …, bei `pqc_path_add`
38 Einheiten in der Closure).

### Approved (alle TaskCI-APPROVED, eingefroren)

| Task | Projekt | Stub (Unit) | GRÜN proved | AMBER unproved |
|---|---|---|---|---|
| `ikev2_wire_get_u8` | ikev2 | Get_U8 (ikev2-wire.adb) | 147 | 1 |
| `ikev2_wire_put_u32` | ikev2 | Put_U32 (ikev2-wire.adb) | 147 | 1 |
| `ikev2_wire_get_span` | ikev2 | Get_Span (ikev2-wire.adb) | 147 | 1 |
| `ikev2_wire_get_bytes` | ikev2 | Get_Bytes (ikev2-wire.adb) | 147 | 1 |
| `ikev2_wire_put_bytes` | ikev2 | Put_Bytes (ikev2-wire.adb) | 147 | 1 |
| `matrix_tls_get_u32` | matrix | Get_U32 (spark-network-tls-wire.adb) | 168 | 1 |
| `matrix_tls_put_u8` | matrix | Put_U8 (spark-network-tls-wire.adb) | 168 | 1 |
| `matrix_tls_put_u32` | matrix | Put_U32 (spark-network-tls-wire.adb) | 168 | 1 |
| `matrix_tls_skip` | matrix | Skip (spark-network-tls-wire.adb) | 168 | 1 |
| `json_writer_write` | json | Write (spark-json-writer.adb) | 451 | 1 |

Alle 10: GRÜN voll bewiesen, AMBER exakt 1 unproved VC am Post-Contract
in der erwarteten Datei (`expected_stub_vcs` je Spec-Datei), kein
Vakuum-Grün. `json_writer_write` bestätigt die Vorab-Einschätzung nicht:
die Closure (10 Units, inkl. SPARK.JSON.Documents) beweist komplett,
451 VCs in ~5 min — Documents-Beweislast kein Ausschlusskriterium.

### Verworfene Kandidaten (mit Grund)

| Kandidat | Grund |
|---|---|
| `pqc_certdb_format` | GRÜN-Lauf nach >15 min ohne Fortschritt abgebrochen; Closure über x509/der zieht Lemma-Batterie-Muster; GRÜN-Wallclock als Hardfilter (s.o.) greift |
| `pqc_path_add` | dito, deutlich schwerer: Closure 38 Einheiten inkl. chain/composite_sig/Crypto-Pakete (curve25519, ecdsa_p256, ed25519, ml_dsa); kein Abschluss innerhalb des Budgets |
| `hashmap_is_free` / `hashmap_is_used` (Nachrücker) | Existieren als eigene Subprogramme in `hash_maps.ads` nicht; Fundstellen sind nur `Tup_Pools.Is_Used`-Verwendungen in Ghosts/Prädikaten. Keine Namenkollision mit `hashmap_pool_*`, aber schlicht kein Stub-Ziel |
| crypto-lib (generell) | Wie beschlossen außen vor: Library-Code, nicht Tobias' eigenständige Applikationslogik |
| ssh_server (generell) | Wie M8: nur Record-Rückgaben (Decide_/Build_/Parse_*) bzw. Vault-Last |

pqc-Komposit-CAs bleiben damit weiter ohne Benchmark-Vertretung;
bekannt ungeeignet aus M8 unverändert (`matrix_transcript_append`,
`matrix_https_header_end`, `pqc_to_hex`).

### Freeze

Campaign `upstream_v4` mit 10 von 12 geplanten Tasks eingefroren
(`freeze --strict`, live TaskCI 10/10 ✓, Toolchain FSF 16.1.0,
2026-12-13). Weniger als 12, weil zwei pqc-Kandidaten am
GRÜN-Wallclock-Hardfilter scheiterten und beide Nachrücker als
eigene Subprogramme nicht existieren — Regeln aus M8
(„Verwerfen statt Retten"), keine Ersatztasks hereingezogen.

Reserve aus M8, nicht in der Campaign: `ikev2_wire_put_u8`,
`matrix_tls_get_u16`. Gesamtbestand: 30 Tasks im tasks/-Verzeichnis,
30/30 APPROVED (M8-Finallauf + Slicer-CI dieser Session).

**Betriebsnotiz:** Freeze-CLI erwartet `--tasks id1 id2 …` (Leerzeichen,
nicht Komma) und prüft live nach — 10 Tasks ≈ 4 min seriell.

## 14.12.2026 — M9: Task-Aehnlichkeit (`task-similarity`) + Familien-Dedup

**Ausgangspunkt (Magnus):** Verdacht, dass `matrix_tls_put_u24`/`u32` Fast-Zwillinge
sind. Bestaetigt und verallgemeinert: Die pairwise Analyse ueber alle 29 Tasks
zeigt 77/435 Paare ueber Schwellwert 0.7, **24 von 29 Tasks fallen in nur 4
Familien** (ikev2_wire ×10, matrix_tls ×8, hashmap_pool ×3, json_escape ×2).
Benchmark-Breite massiv uebergeschaetzt: Wire-Encoder/Cursor-Arithmetik dominiert.

**Neu: `bench/tasks/similarity.py` + CLI `task-similarity`** (`--threshold`,
`--top`, `--json`, `--suggest-merge`). Drei getrennte Komponenten pro Paar:
- `ws`  (0.5): Token-Sequenz-Aehnlichkeit der files/ (was der Agent sieht),
  Jaccard-Fileset-Gewichtung.
- `sol` (0.4): Aehnlichkeit NUR der einseitig ueberschuessigen Solution-Token
  (Multiset-Diff) — misst den Skill-Unterschied der Bodies statt des Geruests.
- `meta` (0.1): task.json-Metadaten (subject, mode, gates, protected_files, gpr).
Familien via Union-Find ueber Paare >= Threshold; MERGE_THRESHOLD=0.7.

**Bug-Fund beim Bau (lehrreich, fix dokumentiert im Modul-Docstring):** Erster
`sol`-Ansatz lief 1.000 fuer semantisch verschiedene Paare, weil Mode-A-Solutions
die komplette Closure enthalten (identisches Geruest dominiert den Rohtableau-
Vergleich). Fix: symmetrischer Multiset-Diff laesst nur die Body-Unterschiede
uebrig. Nebenbefund: `matrix_tls_put_u8` vs. `matrix_tls_skip` haben byte-
identische Solution-DIRECTORIES — Loesungen differieren nur im Stub-Bereich
(jeweils ein Skelett vs. Original-Body).

**Familien-Markierung:** Alle 23 Familien-Mitglieder haben jetzt `family_id` +
`family_representative` im Manifest (Repraesentant = hoechster mittlerer
intra-Familien-Score; bei den Wire-Familien sind das `*_skip`, da es mit allen
Nachbarn am aehnlichsten ist). Kein Task geloescht oder archiviert — alte
Campaigns und Runs bleiben valide, nur das Scoring-Fenster verschaerft sich.

**Campaign `upstream_dedup_v1`:** Freeze mit genau einem Repraesentanten pro
Familie plus den 7 familienlosen Tasks (11 Tasks statt 29). Zweck:
Scoring-Metrik ohne doppeltes Familiengewicht. Freeze lief im Hintergrund
(GNATprove-TaskCI pro Task einige Minuten), Log: `freeze_dedup.log`.


## 14.12.2026 (III) — M12: Orakel-Kanal produktionsreif (Cache, Vektoren, Build-Fixes)

### Ausgangslage

Nach M11 (Oracle-Fail -> neuer Zyklus) war klar: Das Orakel laeuft jetzt
potenziell mehrfach pro Run, und der einzige Task mit Treiber
(`matrix_tls_put_u24`) hatte genau 0 nutzbare Vektoren. Analyse des M10-
Prototyps zeigte zudem drei Build-Bugs, die den Referenz-Lauf *immer*
scheitern liessen — der Kanal war in der Praxis also nie gelaufen.

### Was neu ist

**1. Referenz-Cache (`oracle_expected.txt`, M12-Kern)**

Die Referenzausgabe ist deterministisch: gleiche Specs, gleiches
`solution/`, gleicher Treiber, gleiche Vektoren, deterministisches
Initialmuster im Treiber (`(I*7+13) mod 256`). Statt sie pro
`check_behavior`-Aufruf neu zu bauen (gprbuild + Exec, ~1 s), wird sie
einmalig erzeugt und als `oracle_expected.txt` im Task-Verzeichnis
abgelegt. Format:

    #fp=<sha256 ueber Treiber + Vektoren>
    <213 Ausgabezeilen der Referenz>

Beim naechsten Aufruf: Fingerprint vergleichen, bei Match die gecachten
Zeilen direkt als `out_ref` verwenden (`res.cached=True`). Aenderungen an
Treiber ODER Vektoren invalidieren den Cache automatisch (fingerprint
aendert sich). Messung: kalt 1.8 s -> warm 0.9 s pro Orakel-Aufruf; der
Ersparnisanteil waechst mit jeder Cortex-Cycle, weil M11 die Referenz
sonst pro Zyklus neu baut. Die Cache-Datei liegt bewusst neben dem Task
und geht NICHT in `compute_task_hash` ein (keine Freeze-Drift, gleiche
Logik wie `family.json` in M9).

**2. Vektor-Generator (`bench/verify/gen_vectors.py`)**

Zwei Kanaele, deterministisch:

- **Boundary-Vektoren** (handkuratiert, pro Taskfamilie in
  `BOUNDARY_VECTORS`): Buffer-Raender (Pos 62/63/64/65 bei Groesse 64),
  `ok=0`-Failure-Faelle, Wertextreme (`000000`, `ffffff`, `800000`,
  `7fffff` — Signedness-Falle MSB), Minimalwerte. Bleiben immer VORN in
  der Datei.
- **Seeded Zufallsvektoren**: `random.Random(seed aus Task-ID)`, default
  200 Stueck, inkl. Out-of-Range-Positionen. Seed deterministisch ->
  gleiche Vektoren bei jedem Lauf (Reproduzierbarkeit, kein "Orakel hat
  heute anders entschieden").

Nutzung: `.venv/bin/python -m bench.verify.gen_vectors <task_id>`
(`--dry-run` zum Ansehen, `--n` fuer Anzahl). Bestehende handkuratierte
Zeilen bleiben erhalten, Zufallszeilen werden dedupliziert angehaengt.
Aktuell: `matrix_tls_put_u24` mit 213 Vektoren (11 boundary + 202
random, nach Dedup).

**3. Build-Fixes in `behavior.py` (der Grund, warum das Orakel nie lief)**

Drei Bugs im M10-Prototyp, alle am echten Build isoliert:

1. `DRIVER_GPR_TEMPLATE` hatte **keine `for Main use`**-Direktive.
   gprbuild kompilierte alle Units, linkte aber nie -> es gab schlicht
   kein Binary (`out/oracle_driver` fehlt, rc=0). Fix: `for Main use
   ("oracle_driver.adb")`.
2. **`.ada` ist keine GNAT-Quell-Extension** (Namensschema: `.ads`/
   `.adb`). Die Treiber-Datei hiess `oracle_driver.ada` -> gprbuild:
   "oracle_driver.ada is not a source of project". Fix: Im Build-
   Workspace wird der Treiber als `oracle_driver.adb` geschrieben; im
   Task-Verzeichnis bleibt der Name `oracle_driver.ada` (Erkennungsdatei
   fuer `_has_oracle`).
3. **`-gnatwa -gnatwe` stuften harmlose Warnungen in Fehler hoch**: Die
   Solution-Specs (`spark-network-tls-types.ads`) produzieren
   Unused-Use-Clause-Warnungen; mit warnings-as-errors brach der Build
   an genau dieser Datei. Fix: minimale Switches (`-gnat2022 -O2
   -gnatw.X -Wno-inline`). Begruendung: Der Treiber ist Infrastruktur,
   kein verifizierter Code — die strenge Warnpolitik zielt auf den
   Agenten-Workspace, nicht auf unseren eigenen.

Zusaetzlich: fester gpr-Name `oracledriver.gpr` (gprbuild verlangt
case-insensitiv Basename == Projektname; Ref-/Cand-Laeufe laufen in
getrennten Temp-Dirs und kollidieren nicht). Vektor-Erkennung: `.txt`
(Zeilenformat) primaer, `.json` als Legacy-Alias.

### Verifikation

- E2E kalt/warm: `cached=False -> True`, beide `passed=True`, 213 Zeilen
  Cache, Fingerabdruck im Header.
- Negative Kontrolle: Cursor-Advance in `Put_U24` (+3 -> +4) erzeugt
  **133 von 213** Mismatch-Zeilen (`pos`-Versatz sichtbar in Zeile 2:
  oracle `pos=65` vs. kand `pos=66`). Der Kanal erkennt echte
  Verhaltensabweichungen zuverlaessig.
- Fingerprint-Invalidierung getestet: Vektor anhaengen -> Cache wird
  verworfen, Referenz neugebaut, Vektoren restauriert.
- Sabotage mit reinem Whitespace-Kommentar: 0 Mismatches — korrekt, denn
  der Code ist semantisch identisch (Orakel misst Verhalten, nicht Text).

### Offen / Naechste Schritte

- Weitere Tasks mit Orakel ausstatten: Treiber pro Taskfamilie ist ein
  Nachmittag pro Familie (stdin-Protokoll an Treiber-Format anlehnen,
  `BOUNDARY_VECTORS` ergaenzen, Vektoren generieren). Kandidaten: die
  Wire-Familien (`ikev2_*`, `matrix_tls_*`, `json_*`), weil dort
  Grenzfaelle naheliegend sind.
- `oracle_gen.ada`-Konzept (Task-seitiger Generator) bleibt verworfen
  zugunsten des Python-Generators: einfacher wartbar, deterministisch
  per Seed, kein zusaetzlicher Ada-Build.
- Langfristig: `cached`-Flag in die DB (cycles.oracle) uebernehmen, um im
  Dashboard sichtbar zu machen, ob ein Orakel-Ergebnis aus dem Cache
  stammt (Rein-Optimierung, kein Korrektheitsgewicht).


## 15.12.2026 (I) — M13: Mutationsprobe (`mutation_probe`) — der Test fuer den Test

### Motivation

Ein Orakel kann stillschweigend blind sein: Treiber-Logik, Vektorprotokoll,
Serialisierung, Vergleich — eine Schicht reicht, damit JEDE Implementation
durchrautscht. Die Mutationsprobe (Klassiker: DeMillo/Lipton/Sayward 1978)
injiziert absichtlich plausible Fehler in die Musterloesung und verlangt,
dass das Orakel sie findet. Ohne Probe weiss man nur, dass das Orakel
*laeuft*; mit Probe weiss man, dass es *misst*. Fuer die Masterarbeit ist
das die Auditierbarkeit des Differential-Kriteriums.

### Design (`bench/verify/mutation_probe.py`)

- **Regeln pro Task** in `MUTATION_RULES`: jede Regel ist
  `(name, anchor, pattern, replacement, rationale)`. Der Anchor scope't die
  Regex auf einen Funktionskoerper (z.B. `procedure Put_U24` bis
  `end Put_U24;`), damit keine Fehltreffer in Nachbarprozeduren entstehen.
- **Leere-Mutation-Assert**: Greift die Regel nicht (Regex trifft nicht),
  wird die Probe als `error` gefuehrt, nicht als Ergebnis — sonst wuerde
  man versehentlich eine Nullprobe auditieren.
- **Runner**: Solution kopieren, Transformation anwenden, gnat.adc
  nachziehen, `check_behavior()` — Referenz kommt aus dem M12-Cache, Kosten
  pro Probe ~1 s (nur Kandidaten-Build).
- **Ergebnisklassen**: `killed` (Mismatches -> Orakel sieht den Fehler),
  `survived` (0 Mismatches -> Vektorluecke ODER Orakel-Bug), `error`
  (Regel griff nicht / Build brach).
- **Exit-Code**: Nicht-0, wenn eine Mutation survives — damit ist das
  Audit in Daily-Tasks/CI schaltbar.
- **Report**: `results/mutation_reports/<task_id>.md` (Tabelle + Summary);
  Survival-Eintraege muessen manuell begruendet werden (Vektoren nachlegen
  oder Regel als "ausserhalb der Spec" streichen).

### Erste Probe: `matrix_tls_put_u24` (3/3 killed)

| Mutation | Status | Mismatches | Befund |
|---|---|---|---|
| `advance_off_by_one` (+3 -> +4) | killed | 133/213 | pos-Versatz sichtbar |
| `byte_order_swapped` (MSB->LSB zuerst) | killed | 30/213 | Endianness-Falle scharf |
| `guard_widened` (>=3 -> >=2) | killed | 213-vs-2 Zeilen | Boundary-Faelle fangen Randverletzungen; Kandidaten-Lauf bricht erwartbar |

Interpretation: Die drei Standard-Fehlerklassen (Off-by-one, Endianness,
Grenzcheck) werden vom Vektorset erkannt. Das Orakel ist fuer diesen Task
als messfaehig auditiert.

### Offen / Naechste Schritte

- Registry fuer weitere Familien fuellen, sobald deren Treiber stehen
  (ikev2/json-Mutationen sind die gleichen Klassen mit anderen Anchors).
- `guard_widened`-Befund beachten: Ein Borderline-Kandidatenlauf bricht
  mit Constraint-Error statt sauberem Mismatch — fuer sauberes Feedback
  ans LLM waere ein Catch-and-report im Treiber ideal (beobachten, nicht
  blockierend).
- Spaeter: Probe automatisch im TaskCI ausfuehren, wenn ein Orakel
  erstmalig freigeschaltet wird.


## 15.12.2026 (II) — M13-Fortsetzung: IKEv2-Familien-Orakel (10 Tasks, 1 Treiber)

### Familien-Treiber-Registry (`behavior.resolve_driver`)

Neu: Treiber muessen nicht mehr task-lokal liegen. Aufloesung in dieser
Reihenfolge: (1) `task_dir/oracle_driver.ada` (M12-Weg, bleibt优先),
(2) `bench/verify/oracle_drivers/<stem>.ada`, wobei <stem> exakt die
family_id ohne "-fam" ist, sonst (3) der laengste Prefix-Match — noetig,
weil die family_id nach dem Repraesentanten heisst
(`ikev2_wire_skip-fam`) und der Treiber die GANZE Familie bedient
(`ikev2_wire.ada`). Der Cache-Fingerprint hash't jetzt
`drvname|driver_src` mit, damit Treiber-Wechsel den Cache invalidieren.

### IKEv2-Treiber (`oracle_drivers/ikev2_wire.ada`)

Ein Treiber fuer alle 10 ikev2_wire_*-Tasks. Zeilenformat:
`<fn> <pos> <arg>` mit fn = get_u8/get_u16/get_u32/get_span/skip/put_u8/
put_u16/put_u32/put_bytes (+ poke_* implementiert). Buffer-Size 64,
deterministisches Initialmuster `(I*7+13) mod 256` (M12-konsistent).
Nach der Zielfunktion folgt eine Epilog-Sonde (1x Get_U8), deren Wert,
Cursor-Advance und Ok-Flag mit in der Ausgabezeile landen — dadurch
sind Cursor-Effekte der Zielfunktion sichtbar, auch bei Funktionen ohne
Rueckgabewert (skip/put_*). Die Task-Vektordatei enthaelt NUR Zeilen der
Zielfunktion des Tasks (Comparisons bleiben strikt Funktion-gegen-Funktion).

### Vektoren (gen_vectors erweitert)

`IKEV2_BOUNDARY` mit handkuratierten Randfaellen pro Funktion (Positions-
Raender 62/63/64/65, Len-Extreme bei span/skip/bytes, Wertextreme inkl.
`deadbeef`/`0x00000001`), dazu 200 seeded Zufallsvektoren pro Task
(deterministisch per Task-ID, Format folgt der Funktion). Generiert und
committed: 10 Dateien mit 189-206 Zeilen je Task.

### Verifikation

- Smoke: alle 10 ikev2-Tasks je ein Orakel-Lauf — ALLE passed=True,
  Referenz-Builds gecacht (189-206 Vektoren je Task).
- Warm: `cached=True`, 1.0 s pro Lauf.
- Negative Kontrolle get_u16 (Advance +2->+3 manuell): 191/206 Mismatches.
- Mutationsprobe `ikev2_wire_get_u16`: 3/3 killed (advance 191, endian 191,
  guard 206-vs-4). `ikev2_wire_put_u16`: 2/2 killed (advance 191, endian 30).
- Lehrreich: Die erste Endian-Regel fuer put_u16 griff nicht ("and 16#FF#"
  steht in der Solution nicht am High-Byte) — der Leere-Mutation-Schutz aus
  M13 hat genau das sichtbar gemacht statt still zu bestehen. Regel an
  echten Solution-Text angepasst, zweiter Lauf 2/2 killed.

### Stand Orakel-Ausstattung

Mit matrix_tls_put_u24 (M12) und der ikev2-Familie sind jetzt 11 von 30
Tasks orakel-bereit (alle mit gecachten Referenzen). Naechste Familie:
matrix_tls-get-Seite (7 weitere, Treiber fast identisch zur matrix-put-Datei)
und json_escape. Mutations-Registry hat Regeln fuer 3 Tasks; weitere folgen
mit den Familien.


## 15.12.2026 (III) — M13-III: matrix-TLS-get-Orakel (5 Tasks) + Treiber-Haertung

### Treiber-Haertung (beide Familientreiber)

Problem aus der M13-Probe: Ein Kandidat mit umgangenem Grenzcheck
("guard_widened") lasse die Orakel-Binary mit Constraint-Error abstuerzen
statt sauberes Feedback zu liefern. Fix: Der Dispatch+Epilog-Block pro
Vektorzeile steht jetzt unter einem Exception-Guard. Ein crashter
Kandidat produziert eine "EXC fn=<name>"-Zeile — die ist in der Referenz
nicht vorhanden und wird daher als Mismatch gezaehlt, der Lauf laeuft
weiter. Getestet an get_u16 (ikev2 UND matrix): passed=False,
mismatches an den Grenzvektoren, exakt die mutierten Zeilen.

Wichtig: Durch die Treiber-Aenderung aendert sich der Fingerprint, alle
Referenz-Caches wurden ordnungsgemaess invalidiert und neu gebaut
(Fingerprint-Invalidierung arbeitet wie designed).

### matrix-TLS-get-Seite (oracle_drivers/matrix_tls.ada)

Ein Treiber fuer matrix_tls_get_u8/u16/u24/u32/skip (und put_u24/u32,
falls ein Task keinen task-lokalen Treiber hat). Wie ikev2: Format
"<fn> <pos> <arg>", Buffer 64, Init (I*7+13) mod 256, Epilog-Sonde
Get_U8. Typ-Aliase gehen direkt auf SPARK.Network.TLS.Types (Octet/U16/
U32) und Wire.U24 (3-Octet-TLS-Feld), weil types.ads U24 nicht exportiert.

### Vektoren + Probe

- gen_vectors: MATRIX_GET_BOUNDARY (Randfaelle pro get-Funktion inkl.
  U24-Grenzen 61/62/63/64) + 200 seeded Zufallsvektoren je Task.
  Generiert: 202-206 Zeilen je Task (5 Dateien).
- Smoke: alle 5 matrix-get-Tasks passed=True, Referenzen gecacht.
- Mutationsprobe matrix_tls_get_u16: 2/2 killed (advance 182/205,
  guard-widened jetzt als EXC-Mismatch sichtbar statt Crash).
- Bestandsproben nach Treiber-Neuaufbau revalidiert: ikev2_wire_get_u16
  3/3 killed, matrix_tls_put_u24 3/3 killed.

### Stand Orakel-Ausstattung

16 von 30 Tasks orakel-bereit (matrix 6, ikev2 10), alle Referenzen
gecacht, Haertung in beiden Wire-Familien aktiv. Offen: json_escape
(2 Tasks, String-Protocol), matrix_tls_put_u8 (hat task-lokalen Treiber
bereits? nein — mit matrix_tls.ada abgedeckt), hashmap-Familie (3,
schwer), json writer/numbers (3, Einzel-Treiber), demo/toy (2, optional).
Naechster sinnvoller Schritt: json_escape (niedrigster Aufwand, 2 Tasks).


## Synthetische Basic-Aufgaben (16.12.2026)

### Neuer Aufgabenset: basic_v1 (9 Tasks)

Ziel: Testen, ob kleine Modelle (3B-Klasse, z.B. llama3.2:3b lokal) mit
SPARK umgehen koennen. Alle Tasks sind neu erstellt (keine Upstream-
Slices), sehr einfach gehalten, beweisbar auf GNATprove-Level 2. Sie
sind in einer neuen Suite `basic_v1` registriert (NICHT in upstream_v3)
und tragen im Manifest-Description das Praefix "[basic]".

### Task-Liste

| task_id | Mode | Kern-VC-Zahl (GREEN, Level 2) | Beschreibung |
|---------|------|-------------------------------|--------------|
| basic_inc | A | 3 (alle proved) | Inkrement mit Pre-Range |
| basic_clamp | A | 1 | Clamp auf 0..100, zwei IF-Zweige |
| basic_absdiff | A | 4 (3+1) | Abs-Differenz ueber Zweige |
| basic_maxof | A | 2 | Max zweier Werte, Disjunktion |
| basic_arrayfill | A | 9 | Array-Fill mit Muster + Loop-Invariant |
| basic_sum_ghost | A | 5 | Counter + Ghost-Zaehler synchron |
| basic_swap | A | 1 | Tausch zweier Variablen |
| basic_wrap_v2 | A | 6 | Zaehler mit Wraparound |
| basic_sentinel | B | 16 (11+3, mit Ghost-Helper) | Erster Index des Maximums, Prosa-Spec in spec.md |

Alle 9 approved (verify-tasks: GRUEN sauber + AMBER Stub kompiliert mit
erwarteten unproved VCs + ROT broken_solution faellt durch). VC-Zahlen
aus gnatprove.out-Summary-Table (Stand 16.12.2026, Level 2, FSF 16.1.0).

### Review-Protokoll (wurde probiert, wurde verworfen/gefixt)

1.  Erster Entwurf mit `Global_Configuration_Pragmas` im GPR: GNATprove
    16.1 (FSF) lehnt dieses Attribut ab. Fix: Projektformat von
    matrix_tls_get_u16 uebernommen (Local_Configuration_Pragmas im
    Compiler-Package, wie etablierte Tasks).
2.  basic_arrayfill: Erste Version mit offenem Positive-Indexraum
    (Cells array of Positive range <>) erzeugte Overflow-VCs auf
    Data'First + I, die abhaengig vom Stack-Framing des Aufrufers sind
    und von kleinen Modellen kaum selbststaendig losbar sind. Fix: fixes
    1..Max_Size-Array, Len nur noch als Written-Length-Grenze.
3.  basic_arrayfill: Loop-Invariant hatte zunaechst `1 .. I - 1` statt
    `1 .. I`, wodurch die frisch geschriebene Zelle im Protokoll fehlt
    und Post + Invarianten-Erhaltung unbeweisbar waren. Fix: Invariante
    auf `1 .. I` erweitert. Lehre: Off-by-One in der Beweisstruktur,
    nicht im Code.
4.  basic_sentinel: Erste Post-Condition `Index_Of_First_Max in
    Data'Range` fehlte der Data-Parameter (Syntaxfehler). Dann: generic
    `Positive`-Returntyp liess den Beweis von `Result in Data'Range`
    und `Data(Best)`-Indexchecks am Solver-Zeitlimit stranden. Fix:
    schmaler `subtype Index_Type is Positive range 1 .. Block_Length`
    als Return-/Variablentyp, dann beweist alles aus dem Typsystem
    heraus.
5.  Stubs von basic_arrayfill und basic_sentinel mussten nach Spec-
    Anpassungen nachgezogen werden (Conformance-Fehler beim ersten
    Re-Run), sonst"Stub kompiliert nicht"-Amber.

### Mess-Protokoll-Nebenbefund

GNATprove-Caching im `out/`-Verzeichnis verfaelscht Proben, wenn dieselbe
Workspace-Instanz nacheinander Solution/Stub/Broken enth�lt (ein Loop
mit allen drei kann den Broken-Lauf fälschlich grün melden). TaskCI
selbst arbeitet korrekt (frische Workspaces pro Gate). Für eigene
Manuellproben: immer frisches Tempverzeichnis nutzen.

### Status

- verify-tasks: 9/9 approved (Dup-Gate separat geprüft, kein Basic-Paar
  über Threshold 0.7, maximaler Basic-Wert 0.509 basic_absdiff/basic_maxof).
- Noch offen: Smoke-Run mit kleinem lokalem Modell (llama3.2:3b) — wartet
  laut Absprache auf Review durch Magnus.

## Drei Tier-Kampagnen (16.12.2026)

### Motivation

Aufteilung des Task-Pools in drei Schwierigkeits-/Kosten-Tiers:

- **Tier 1 (Basic):** KI-generierte Einfach-Aufgaben (Suite `basic_v1`, 16.12.
  09:25). GNATprove-Zeiten hier irrelevant — Ziel ist die Frage, ob kleine
  Modelle (3B-Klasse) SPARK-Grundmechanik lösen können.
- **Tier 2 (Medium):** Upstream-Slices mit gemessener GRÜN-Wallclock
  10,4–47,4 s (`results/gruen_wallclock_2026-12-15.json`). Band 1–3 min ist
  im aktuellen Pool leer — Tier 2 ist damit der komplette beweisbare
  Upstream-Pool; Nachmessung von `pqc_writer_append`/`ssh_vault_fill_v2`
  steht noch aus.
- **Tier 3 (Heavy):** GNATprove-Optimierungs-Spielwiese, NICHT für
  LM-Benchmarks. Kandidaten (aus iso-Messungen 15.12.): matrix_hs_build_
  empty_cert (409 s, 814 VCs, sauber GRÜN), matrix_hs_build_enc_ext
  (422 s, sauber GRÜN), pqc_ocsp_request_nonce (1510 s, 1 unproved),
  cryptolib_mldsa_bit_at (362 s, 1 unproved). Diese müssen erst wieder
  als Task-Verzeichnisse geschnitten werden (aus _removed rekonstruierbar
  bzw. neu slicen), bewusst ohne den 120-s-Hardfilter.

Wichtige Methodik-Notiz: GNATprove-Laufzeit misst Closure-Gewicht +
Lemma-Batterien, NICHT die konzeptionelle Schwierigkeit für den Agenten.
Laufzeit = Kosten pro Beweiszyklus; Schwierigkeit separat aus Run-
Ergebnissen ableiten statt a priori.

### Umsetzung

- Campaign `basic_campaign_v1` — Tier 1, 9 basic-Tasks, freeze 16.12.,
  alle 9 approved (verify-tasks: 9/9 APPROVED live geprüft vor Freeze),
  Toolchain FSF 16.1.0. Log: `logs/freeze_basic_campaign_v1.log`.
- Campaign `tier_medium_v1` — Tier 2, 13 Upstream-Tasks (ikev2_wire_put_u16,
  ikev2_wire_get_bytes, json_escape, json_escape_unescape, json_lexer_next,
  json_numbers_format, json_writer_write, matrix_https_content_length,
  matrix_tls_get_u16, matrix_tls_put_u24, pqc_http_path_is,
  pqc_writer_append, ssh_vault_fill_v2). Freeze läuft als Hintergrundprozess
  (TaskCI live über alle 13, erwartet 15–40 min GNATprove).
  Log: `logs/freeze_tier_medium_v1.log`.
- Tier 3: Suite-Name reserviert: `tier_heavy_v1` (noch keine Tasks drin).

---


## 17.12.2026 (I) — Incident: Stale-Run blockierte Dashboard-Start (Dashboard "hing")

**Symptom (Magnus):** Dashboard zeigte einen laufenden Run, Start-/Enqueue
nicht moeglich — haengender "Lauf".

**Root Cause (Kette aus 3 Funden):**
1. `state.json` frier auf Run `20261214_203100_json_escape_unescape_
   claude-opus-5` in Phase `llm_call` ein, `updated_at` 14.12. 21:34.
   Der Queue-Worker/Run-Thread starb hart (vermutlich Rechner- oder
   Prozess-Kill mitten im OpenRouter-Call), bevor `_write_failed_result`
   greifen konnte. Kein gnatprove-, kein LLM-Prozess aktiv, uvicorn
   trottete nur noch Polls.
2. Start-Guard `_start_or_enqueue()` wertet jede Phase ausser
   `done/idle/starting` als "busy" → Startknopf dauerhaft blockiert.
   DB passte dazu: 2 Runs mit `finished_at=''` (orphans), darunter der
   genannte + `20261214_171404_hashmap_pool_get_claude-opus-5`.
3. Seit dem 14.12. lief der uvicorn-Prozess ununterbrochen, WAEHREND
   mehrere Backend-Module geaendert wurden (M15 skill_loader/loop,
   M16 inccache, M17 jobs/Parallelisierung). Klassischer Stale-Server-
   Fall aus der Lesson-Learned-Liste (30.11.).

**Fix (Cleanup, kein Code-Change):**
- Beide orphan-Runs in der DB mit `reason='crashed_stale_state_cleanup',
  success=0, finished_at=jetzt` abgeschlossen (Datenverlust: keiner,
  Run war faktisch tot seit 14.12.).
- `state.json` manuell auf `phase=done, reason=crashed_stale_state_
  cleanup` gesetzt (Guard akzeptiert Start wieder).
- results/ bereinigt: `gruen_wallclock_2026-12-15.json` war ein ARRAY
  statt Run-Dict und warf in `/api/runs` (Zeile 623) tausendfach
  `AttributeError: 'list' object has no attribute 'get'` — Datei nach
  `./gruen_wallclock_2026-12-15.json.relocated` verschoben (ist kein
  Run-Result, sondern M14-Messreport).
- uvicorn-Neustart (alte PID 35767 vom 14.12. gekillt, neu via
  `bash -ic` fuer .bashrc-Sourcing laut Betriebsnotiz).

**Systemische Lücke (noch offen):** Der Run-Worker hat keinen
Stale-Detector: Hängt `state.json.updated_at` laenger als ein Schwell-
wert (> einige Minuten ohne Fortschritt), sollte der Guard den Run als
gesehen und freigeben. Nicht eingebaut, bewusst als offener Punkt
dokumentiert — Start-Guard bleibt strict bis dahin.

**Session-Log-Fund:** 1310 identische `AttributeError`-Tracebacks im
dashboard.log allein durch die eine kaputte Results-Datei. `/api/runs`
tossed bei jedem Poll. Frontend zeigte deshalb zwar vermeintlich
Aktuelles, aber Run-Historie war faktisch seit Tagen gerettet-haft.

---

## Synthetische Medium-Aufgaben (18.12.2026)

Kickoff-Lauf des wöchentlichen KI-Aufgaben-Generators (Donnerstags-Slot
vorziehend). Suite **`synthetic_medium_v1`**, 10 neue Tasks im Band
"mittel bis schwer", alle nach TaskCI APPROVED (GRÜN + AMBER + teilweise ROT),
Similarity max 0.231 (Threshold 0.7, kein Duplikat gegen basic_v1/upstream).

**Designmix** (vom Autor gewählt): 3 mittel, 4 schwer, 3 sehr schwer.
Mode A für 7 Tasks, Mode B (Prosa-Spec in spec.md, Ghost-Helper vorgegeben)
für 3: syn_longest_run, syn_max_window, syn_stable_partition.

| task_id | Mode | VC (GRÜN) | Wallclock (frisch) | Band | Beschreibung |
|---|---|---|---|---|---|
| syn_count_above | A | 15 | 2.1 s | mittel | Zählen über Schwellwert, Ghost Count_Above (rekursiv), 1 Loop-Invariante |
| syn_rotate_left | A | 16 | 1.6 s | mittel | In-place Left-Rotate eines Teilarrays, Post mit forall-Quantor |
| syn_ring_queue_push | A | 6 | 1.4 s | mittel | Ringpuffer Push/Pop, Slot_Type (0..7), if-then-else-Wraparound |
| syn_binary_search | A | 30 | 2.9 s | schwer | Lower-Bound per Binaersuche, while + Loop_Variant, 4 Invarianten |
| syn_insert_sorted | A | 37 | 3.6 s | schwer | Insert in sortiertes Praefix, while + Loop_Variant, 5 Invarianten |
| syn_dedup_sorted | A | 25 | 2.0 s | schwer | In-place Dedup (Zweizeiger W/R), Loop_Entry-Invariante |
| syn_max_prefix_ghost | A | 19 | 1.7 s | schwer | Maximum + Index mit 4 Invarianten, Ghost Max_Of |
| syn_max_window | B | 30 | 2.8 s | schwer | 3er-Fenster-Maximum, funktionale Ghost-Spec Window_Max_Of |
| syn_stable_partition | B | 23 | 2.1 s | schwer | Stabiles Partitionieren (Lomuto), Ghost Is_Partitioned |
| syn_longest_run | B | 52 | 3.0 s | sehr schwer | Längster gleicher Lauf, 8 Invarianten, Has_Run-Ghost, Maximalitäts-Quantor |

**VC-Zahl** = Total-Checks aus `gnatprove.out` (inkl. Pre/Post/Index/Overflow),
**Wallclock** = frische Messung in frischem Workspace (kein Cache).

### Lesson: Stub-Ghosts muessen die fixe Spezifikation respektieren

AMBER-Check ("Stub nicht vollstaendig gruen") schlug bei 4 Tasks fehl, weil
der Stub die Ghost-Funktion (z.B. `Is_Sorted := False`, `Count_Above := 0`)
falsch definierte. Dann wird die Post *trivial* wahr (weil die Ghost-Definition
aus dem Body ins Goal fliesst), statt unerfuellt → der Stub ist "gruen".
Fix: Ghost-Body in `files/*.adb` identisch zur Loesung, nur die zu
implementierende Prozedur bleibt leer (basic_sentinel-Muster).

### Lesson: Pre-Is_Strict macht Dedup beweisbar

`Dedup` mit Pre `Is_Strict (Data, Last)` + Post `Last <= Last'Old and then
Is_Strict (Data, Last)`: der Erhalt der Striktheit folgt aus der Invariante
`for all J in R .. Last => Data (J) = Data'Loop_Entry (J)` (die Loop_Entry-
Bindung traegt die Sortiertheit der Vergleichsdaten).

### Verworfene Designs (Solver-Fallen)

- `syn_prefix_sum` (rekursive Ghost-Summe): Range-/Overflow-Check des `+`
  in Natural-Subtyps, mehrfach umgebaut, am Solver-Limit gestrandet.
- `syn_popcount_ghost` (Bits_Of-Rekursion): gleiches Muster.
- `syn_merge_sorted` und `syn_two_sum`: quantorenlastige Post, Solver-Timeout
  an den Index-Checks (93 VCs, 3 unproved). Verworfen zugunsten billigerer
  Designs mit gleicher Beweisstruktur.
- `syn_dedup_sorted`-Erstversuch mit `W = 0 or else Data (W) <= Data (R)`:
  Zeitlimit; geloest durch die Loop_Entry-Invariante ueber den Restbereich.

## Nachtwerkstatt-Schedule (23.12.2026, Lumo)

Nächtliche Schedule-Tasks (00:00–08:00 Europe/Berlin) für die Nachtwerkstatt,
eingerichtet über **Hermes-Cron** (`hermes cron list`, Store
`~/.hermes/cron/jobs.json`, Ticker alle 60 s im Gateway-Prozess).

- **Aufgaben als .md**: `~/Dokumente/Lumo/Nachtwerkstatt/aufgaben/` — Registry
  `README.md` + `01-nachtwerkstatt-frei.md` (00:00), `02-research-agent.md` (01:30),
  `03-orchestrator-agent.md` (03:00), `04-benchmark-agent.md` (04:30),
  `05-aufraeum-agent.md` (06:00), `06-night-analyst.md` (07:15).
- **Cron-Prompts sind nur Verweise** auf die Aufgaben-Dateien
  (`--workdir ~/Dokumente/Lumo/Nachtwerkstatt`, `--timezone Europe/Berlin`,
  `--deliver signal:+4917627622249`, `--catch-up off`).
- Lauf-IDs: 00:00=6a813b9b084c, 01:30=7f9229335cb8, 03:00=4c53eb436c51,
  04:30=0c05d02dc816, 06:00=cfa6a8155934, 07:15=6b69ff0db578.
- Runbook (idempotent): `~/Dokumente/Lumo/Nachtwerkstatt/werkstatt_tools/nachtwerkstatt_setup.sh`.
- **Regel fürs Benchmark-Projekt**: Der Benchmark-Agent-Lauf (04:30) darf nur
  laufen, wenn kein Benchmark-Run aktiv ist (CPU-Last) — `pgrep -f gnatprove`;
  keine Campaign-Freezes/`bench.db`-Schreibzugriffe parallel zu laufenden Runs.
- Journal: `~/Dokumente/Lumo/Nachtwerkstatt/JOURNAL.md` (Abschnitt 23.12.2026).

---

## 25.12.2026 — Task-Finder + Campaign `upstream_v5`

Nach dem 0/10-Ausgang der Authoring-Runden 3/4 (17.12.) neuer Ansatz:
**statischer Task-Finder** `bench/bench/tasks/task_finder.py` (rein lesend,
kein GNATprove) scannt Tobias' Upstream-Repo, bewertet jedes Subprogramm
(Score 0–100: Contracts, Slicer-Tauglichkeit, Body, Closure-Größe, Pool/
`_removed`-Inventar, funktionale Ähnlichkeit per Spec+Body-Jaccard) und
filtert nach statischem Difficulty-Hinweis (`leicht/mittel/schwer` aus
Body-Länge, Loop-Invarianten-Zahl, Post-Quantoren).

- Scan: 781 Subprogramme, 167 „sauber"; JSON/CSV in `results/task_finder_*`
- **6 neue Tasks** geschnitten, TaskCI-approved, Campaign **`upstream_v5`**
  (frozen 25.12., FSF 16.1.0):
  `ikev2_message_parse_payloads`, `matrix_https_dechunk`,
  `matrix_https_parse_request`, `matrix_https_parse_response`,
  `ssh_types_decode_string`, `ssh_types_encode_mpint`
- 2 Schnittversuche nach `_removed/` dokumentiert:
  `pqc_composite_base64_decode_gruen_unproved2` (GRÜN 2 unproved),
  `cryptolib_aes_ctr_crypt_gruen_timeout_420s` (Timeout)
- Testläufe `upstream_v5`: claude-opus-5.6 **6/6** gate_passed (je 1. Zyklus,
  ~$0.74); muse-glimmer-1.5 ohne Skill **4/6** (2× max_cycles, ~$0.22) —
  brauchbarer mittlerer Schwierigkeitsbereich
- TaskCI-basierter Difficulty-Proxy verworfen (GNATprove-Zeiten explodieren
  bei AMBER/Cache-Miss); statischer Filter im Finder umgesetzt

**Details: `docs/task_finder.md`**

---

## 26.12.2026 — Bugfix `write_md_snapshot` (nacht_bench.py): Runs statt Zyklen

`werkstatt_tools/nacht_bench.py` → `write_md_snapshot()` zählte die Spalte `Runs`
mit `COUNT(*)` über `runs LEFT JOIN cycles` — dadurch standen dort die **Zyklenzahl**
statt der Run-Anzahl (z. B. `qwen/qwen3-coder-next 37` statt 7; im Journal vom
24.–26.12. mehrfach als „Snapshot-Bug“ gemeldet, bisher nur manuell umgangen).

- Fix: `COUNT(*)` nur auf `runs`; Zyklen-, Kosten- und Token-Summen je Modell aus
  Subqueries (`WHERE c.run_id IN (SELECT run_id FROM runs WHERE campaign_id=? AND model=?)`),
  damit die Summen nicht über JOIN-Duplikate laufen.
- Snapshot-Tabelle hat jetzt zusätzlich eine Spalte **`Zyklen`** (Runs, ok, ok%, Zyklen,
  kosten$, tokens in, tokens out).
- Verifiziert an `tier2_medium_v1`: opus 7/7 (7 Zyklen), muse 14/4 (65), nano 14/3 (74),
  qwen-30b 7/1 (39), qwen-next 7/1 (37) — deckungsgleich mit der DB-Abfrage.
- Datei-Backup vor der Änderung: `nacht_bench.py.bak-2026-12-26_0455`;
  Snapshot-Backup der fehlerhaften Fassung: `results/stats_2026-12-26.md.bak-buggy-qwennext-0452`.

---

## 27.12.2026 — `upstream_v5` auf 14 Tasks erweitert (8 nachgeruestet)

`upstream_v5` (6 Tasks, 25.12.) um 8 beim Task-Finder-Scan gefundene
Kandidaten ergaenzt; alle TaskCI-approved (AMBER unproved=1), per
`bench freeze upstream_v5 --strict` mit allen 14 Tasks neu eingefroren.
Achtung Falle: `freeze_campaign` loescht `campaign_tasks` der Campaign und
schreibt die uebergebene Liste neu — immer ALLE Tasks uebergeben.

**Nachgeruestet (approved):**

| Task | GRUEN | AMBER | Closure |
|---|---|---|---|
| `ssh_types_encode_string` | 163/0 | 1 | 3f/268L |
| `ssh_types_encode_blob` | 163/0 | 1 | 3f/268L |
| `ssh_transport_packets_encode` | 99/0 | 1 | 4f/138L |
| `ssh_transport_packets_decode` | 99/0 | 1 | 4f/138L |
| `matrix_https_server_build_response` | 215/0 | 1 | 9f/711L |
| `ssh_transport_kex_encode_kexinit` | 259/0 | 1 | 6f/455L |
| `matrix_https_client_build_request` | 261/0 | 1 | 9f/760L |
| `matrix_https_client_build_get` | 261/0 | 1 | 9f/760L |

**Verworfen (nach `tasks/_removed/`, mit Grund im Namen):**

- AMBER trivial (Stub bereits vollstaendig gruen): `matrix_https_header_end`,
  `ssh_channels_exec_run_command`, `json_numbers_parse`,
  `pqc_name_constraints_subject_within`, `ikev2_message_add_payload`,
  `ssh_transport_kex_negotiate`
- GRUEN unproved (Referenzloesung nicht beweisbar): `pqc_base64_encode`
  (unproved2, wie der decode-Zwilling), `pqc_x509_parse` (unproved1)

**Lesson:** Kleine Bodies (15–30 Z.) mit starken Contracts sind oft
schon durch den Stub gruen → AMBER trivial. Robuster sind Bodies ~45–70 Z.
oder Aufgaben mit wirklich breiter Spezifikation. TaskCI-Erfolg pro Schnitt
hier: 3/4, 1/3, 1/3, 2/2 nach Nachziehen.

**Stand:** `upstream_v5` 14 Tasks (frozen 25.12., ergaenzt 27.12.) +
`tier2_medium_v1` 7 = **21 mittlere Tasks** im Benchmark.
Scripts/Logs: `results/slice_upstream_v5_addon{,2,3}.sh|.log`.

---

## 27.12.2026 — Default-Temperatur 0.2 → 0.0

Auf Wunsch: Benchmark-Runs standardmaessig deterministisch.
Geaendert: `RunConfig.temperature` (result.py), Default in
`OpenRouterClient.complete`/`LumoClient.complete`, `_run_benchmark`
(dashboard.py), UI-Feld `#temperature-input` + Confirm-Text (dashboard.html),
run_id-Fallback in loop.py. Laufender Dashboard-Prozess muss neu gestartet
werden, damit die Python-Defaults greifen.

---

## 27.12.2026 — Extractor-Fix + Tier-2-Neulauf Glimmer: 4/14 → 7/7

Befund beim Vergleich Glimmer auf tier2_medium_v1 (4/14) vs upstream_v5
(9/14): Haupt-Ursache war kein Modellproblem, sondern Harness.
(a) `extract_code_blocks` akzeptierte nur ```-Fences; Glimmer lieferte
Antworten ohne Fences (`-- file: name.adb` direkt) -> Workspace blieb
unveraendert, proved-Zahl konstant ueber alle Zyklen, max_cycles.
Fallback-Parser fuer Marker ohne Fences + Feedback-Hinweis „kein
Ada-Codeblock erkannt" eingebaut (loop.py).
(b) `classify()` erkannte GNATprove-Meldungen „aspect ... has been proved,
subprogram will terminate" nicht als proved; echte GNAT-Fehler
(`error: expect name "Decreases"`) wurden bei Cache-proved>0 nicht als
Compile-Fehler gewertet -> irrefuehrendes Feedback.

Neulauf muse-glimmer-1.5 auf tier2_medium_v1 (temp 0.0, skill=False):
6/7 nach (a), 7/7 nach (a)+(b) (json_escape_unescape brauchte Repeat,
da zuerst falsches Feedback). Verbleibender Model-Fehler war ein echter
Ada-Syntaxfehler: `pragma Loop_Variant (Decrease => ...)` statt `Decreases`.

---

## 27.12.2026 — Campaign `medium_combined_v1` (21 Tasks)

`tier2_medium_v1` (7) + `upstream_v5` (14) zu einer grossen Campaign
zusammengefuehrt: **`medium_combined_v1`** — alle 21 Tasks per
`freeze --strict` live TaskCI-geprueft und eingefroren (FSF 16.1.0).
Task-Set = exakte Vereinigung der beiden alten Campaigns (keine Drift).
Die alten Campaigns bleiben fuer die Run-Historie bestehen und sind als
`[ARCHIV 27.12.] ... — ersetzt durch medium_combined_v1` umbenannt.

---

## 28.12.2026 — Schwer-Kandidaten fuer `tier3_hard_v1` + GNATprove-VC-Cache

**Vorschlag 3 schwere Tasks (aus `task_finder_schwer_2026-12-26.json`,
Body, Closure, Score):** `crypto_aes_gcm_decrypt` (71 Z., 10f/1773 L, 93),
`matrix_tls_parse_client_hello` (127 Z., 9f/1866 L, 73),
`hashmap_maps_remove` (188 Z., 5f/3334 L, 78). Sequenziell geschnitten
(`results/slice_tier3_addon.sh|.log`) — **alle 3 an TaskCI gescheitert**:

- `crypto_aes_gcm_decrypt`: GRUEN proved=1321 unproved=1 nach ~21 Min
  (Referenzloesung nicht komplett beweisbar; 69 Proof-Tasks, quantifizierte
  AES-GCM-Modell-Lemmata, ~11 Min pro vollem Lauf) -> `_removed/..._gruen_unproved1`
- `matrix_tls_parse_client_hello`: GRUEN 838/0 in 3 Min OK, aber AMBER
  „Stub schon vollstaendig gruen" -> `_removed/..._amber_stub_schon_gruen_trivial`
- `hashmap_maps_remove`: erst sparklib-Whitelist + `spark.ads`-Duplikat
  gefixt (Rezept im Skill), dann GRUEN OK, aber AMBER ebenfalls trivial
  -> `_removed/..._amber_stub_schon_gruen_trivial`

**Befund zu den 4 bestehenden `tier3_hard_v1`-Tasks:** nicht Beweiszeit,
sondern VC-Zahl (168–451 VCs) war Auswahlkriterium; GRUEN-Wanduhr 25–47 s
(`gruen_wallclock_2026-12-15.json.relocated`), neue Body-Zeilen 9–11
(ausser `json_writer_write` 138). `tier3_hard_v1` hat bislang null Runs.

**Cache-Bestand (Recherche):** M16 `bench/tasks/inccache.py` (per Datei,
`results/inc_cache/<task_id>/`, nur gruene Resultate, Key = Toolchain+GPR+
Level+Jobs+.ads-Digest+Dateiinhalt) ist im Loop aktiv; Messung `medium_combined_v1`
Glimmer: 457 Cache-Hits vs. 121 frisch bewiesene Dateien (~79 %). M14
`bench/tasks/provecache.py` (`results/ci_cache/`, Workspace-Fingerprint+Level+
Toolchain) macht wiederholte TaskCI-Laeufe instant.

**Neu: GNATprove-VC-Cache in `bench/verify/gnatprove.py` (Commit 821df47).**
`run_gnatprove` haengt standardmaessig `--memcached-server=file:<bench>/
results/gnatprove_vc_cache/<toolchain-id>` an (`vc_cache=True`; Verzeichnis
wird angelegt — sonst bricht gnatprove mit „file caching: no such directory"
ab; Unterordner pro gnatprove-Binary, damit Upgrades nichts Altes erben).
Greift automatisch fuer TaskCI (`ci._prove`) und Loop (`inccache._prove_one`);
Key = VC-Inhalt (why3), d. h. geaenderte VCs werden immer frisch bewiesen.
Messung `matrix_tls_get_u16` GRUEN: 8,95 s kalt -> 0,78 s warm (11x);
`matrix_tls_put_u24` mit Cache der Schwester-Closure: 25,2 s -> 0,76 s.
Cache 4,4 MB, liegt in gitignored `results/`. Alle drei Cache-Ebenen bleiben
nebeneinander: ci_cache ueberspringt den Prozess, inc_cache unveraenderte
Dateien, VC-Cache die uebrigen VCs (geaenderte Datei, GRUEN->AMBER, Tasks mit
gleicher Closure). Offen: Parallelitaet (bis 4 Threads in inccache teilen den
VC-Cache-Ordner) ungetestet; `--timeout` pro VC und „AMBER zuerst" in
`verify_task` weiter offen.

**Familien-Analyse:** `results/task_families.py` (gitignored, noch nicht in
`bench/tools`) gruppiert Tasks/Kandidaten per Projekt+Domain, parst Fehlergruende
aus `_removed`-Namen und listet offene Finder-Kandidaten. Befund: matrix/tls
10 approved / 12 removed (viele Duplikate, 2 Timeouts), pqc/base64 0/2
(unproved) meiden, crypto 2/7; uebrige schwere Kandidaten sind fast nur
crypto-lib mit Closure 2–4,6k L (x25519 2584, curve25519_pack 2030,
aes_bs_crypt 4471, ed25519_sign 4635; Rest >5k = Timeout-Risiko).
