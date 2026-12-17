

## 15.12.2026 (IV) — M14: Autoring-Beschleunigung (Fail-Fast-Gate + Persistenter Prove-Cache)

Ziel (Magnus): Aufgaben-Erstellung beschleunigen. Umgesetzt: Idee 2
(Fail-Fast-Reihenfolge), Idee 3 (persistenter Cache) und Idee 4
(zweistufige QS) als Untermenge von 1+2 — Dubletten kosten jetzt gar
kein GNATprove, Wiederholungs-Checks nichts mehr.

### Dup-Gate im Slicer (`bench/tasks/slice_task.py`)

- Neuer Schritt **4b** nach Scaffold+Stub, VOR jeder GNATprove-
  Kalibrierung: `_duplicate_gate()` rechnet die VOLLE M9-Metrik
  (0.5*ws + 0.4*sol + 0.1*meta, identische Gewichtung wie
  `similarity.analyze`) gegen alle bestehenden Tasks.
- `total >= 0.9` (DUP_HARD, kalibriert an put_u24/put_u32 = 0.96):
  Abbruch + Cleanup des Scaffolds mit erklaerender Fehlermeldung.
  GNATprove-Lauefe: 0.
- `0.7 <= total < 0.9` (DUP_WARN): Task wird gebaut, aber im Report
  markiert (naechster Nachbar + Score in extraction.md).
- Gate ist best-effort: Keine Vergleichsbasis (erster Task) oder
  korrupte Nachbardaten = still deaktiviert, blockiert nie.
- Getestet: kuenstliche Near-Dublette total=0.98 → hard=True (abgelehnt);
  voellig anderer Kandidat total=0.302 → durchgelassen.

### Persistenter GNATprove-Cache (`bench/tasks/provecache.py`, neu)

- Problem: `verify_task` faehrt bis zu 4 GNATprove-Lauefe pro Task
  (GRUEN, AMBER, unproved-Messung, Wiederholungs-AMBER), und jede
  Freeze-/Re-Verify-Runde wiederholt alles.
- Loesung: ProveResults keyed by SHA-256 ueber Workspace-Inhalt (NACH
  Overlay-Aufbau, out/-Dir ausgeschlossen) + Level + Toolchain-ID
  (Name:Groesse:mtime des gnatprove-Binaries → Upgrades invalidieren
  automatisch).
- Bewusst NICHT im Key: Manifest (expected_stub_vcs, family.json-
  Sidecars). Die aendern die Interpretation des Beweises, nicht den
  Beweis selbst → Kalibrierungs-Wiederholungs-AMBER ist ein Hit.
- Hit rekonstruiert ProveResult voll (duration_s=0); raw_output wird
  nicht gespeichert (gross, in CI-Checks ungenutzt). Der Agent-Loop
  nutzt den Cache bewusst NICHT (`fresh=True` bleibt dort Standard).
- Parallel-sicher (tempfile + os.replace), best-effort (Lesefehler =
  Miss, Schreibfehler = still).
- Gemessen: `verify_task(json_numbers_format)` Lauf 1 = 15.6 s,
  Lauf 2 = 0.0 s, Reports byte-identisch (status approved, details
  gleich). Cache-Dir: results/ci_cache/.

### Auswirkung auf den Autoring-Durchlauf

- Fast-Dublette (haufigster Abbruchgrund laut M9-Analyse: 17/29 waren
  Dupes): frueher komplette CI-Kalibrierung, jetzt ~1 s Gate.
- Ueberlebender Kandidat: 4 GNATprove-Lauefe wie gehabt, aber alle
  spaeteren Re-Verify-/Freeze-Runden kosten ~0 (Hits).
- Zweistufige QS entsteht implizit: Stufe 1 (billig) = Dup-Gate,
  Stufe 2 (teuer) = TaskCI nur fuer Gate-Überlebende.


## 15.12.2026 (V) — M15: Skill-Arm + Temperatur als Run-Parameter (A/B-faehig)

Hintergrund: Tobias' agentic-skills Repo enthaelt eine ada-spark-SKILL.md
(1229 Zeilen, plus 3 Reference-Dokumente). Die enthaulte GNATprove-
Erfahrung (Workflow, Diagnose-Playbook, Hard-Won Findings) soll als
experimentierbarer Arm in den Benchmark, um zu messen, ob sie einen
messbaren Unterschied macht (Fokus: kleine Modelle 3B-14B).

### Vorbereitung

- Skill-Einzeldateien zu EINER Datei zusammengeführt:
  bench/docs/ada-spark-skill-merged.md (44.008 Zeichen, ~11k Tokens),
  SKILL.md + references/ (spark_basics, adacore_summary, gnatprove_ref),
  Inhalt 1:1, nur Struktur vereinheitlicht, YAML-Frontmatter entfernt.
- Skill-Inhalt geprueft: sehr gut, EIN echter Fehler gefunden
  (prover-Name 'altergo' statt 'alt-ergo', 2x), sonst keine inhaltlichen
  Beanstandungen. Benchmark-Edition (Execution-Phasen raus) als
  Variante noch offen.

### Skill-Arm

- bench/agent/skill_loader.py (neu): load_skill() laedt die kombinierte
  Datei einmal und cached sie (lru_cache). Fehlende Datei = None = Arm
  'ohne Skill' (Graceful, nie ein haerter Fehler).
- bench/agent/loop.py: build_messages(..., skill=False) haengt den
  Skill an den System-Prompt (Trennzeile '--- Skill: Ada/SPARK ---').
  Wirkt in JEDEN Zyklus (build_messages wird pro Zyklus neu aufgerufen,
  es gibt keinen ueberdauernden Kontext, der mitgeschleppt wird).
  run_loop() setzt es aus RunConfig durch, RunResult.skill/temperature
  tragen die Werte nach außen.
- run_id erweitert: _s{0|1}_t{temperatur:.2f} Suffix -> Runs sind in
  results/ und in der DB direkt nach Experiment-Arm gruppierbar.

### Temperatur als Run-Parameter

- RunConfig.temperature war vorhanden, aber das Dashboard nagelte sie
  auf 0.2 fest. Jetzt: Temperatur-Eingabefeld im Header (0.0-2.0,
  Default 0.2), Validierung im Backend (400 bei out-of-range/nicht-
  numerisch), Durchreichen bis in den LLM-Call und in die Persistenz.

### Dashboard

- Header: neues Temperatur-Feld ('Temp', 0.0-2.0, Default 0.2) und
  Skill-Checkbox ('Skill', Titlelist mit Quelle = Tobias' agentic-skills
  Repo) neben dem Zyklen-Regler.
- Confirm-Dialog vor Run-Start zeigt Modell/Tasks/Campaign/Zyklen/
  Temperatur/Skill-Arm an, damit man nicht versehentlich den falschen
  Arm schießt.
- /api/run/start + /api/run/enqueue akzeptieren skill + temperature
  (Validierung via _extract_skill_temperature); die Queue-Items tragen
  beide Werte durch, damit auch mehrfach-Runs korrekt konfiguriert sind.
- /api/runs liefert skill + temperature je Run (fuer Statistik/Site).

### Persistenz

- runs-Tabelle um 'skill' (INTEGER 0/1) + 'temperature' (REAL)
  erweitert (init_db-Migration, ALTER TABLE fuer Bestands-DBs).
- results/*.json tragen beide Werte (asdict via to_json, automatisch).
- Alte Runs ohne die Felder: skill=0 (legacy default), temperature=NULL
  — keine Re-Migration noetig, kein Datenverlust.

### Verifikation

- load_skill(): 44.007 Zeichen.
- build_messages mit/ohne Skill: sys-Len 358 vs 44.393 (Delta = 44.035).
- RunResult/RunConfig Felder belegt, DB-Migration idempotent.
- _extract_skill_temperature: Defaults korrekt, Range-Check 400,
  Non-Numeric-Check 400.

### Offen

- Benchmark-Edition des Skills (Execution-Phasen raus, nur Prinzipien/
  Playbook/Findings) als dritter Arm — wartet auf Messergebnisse,
  ob der volle Skill kleine Modelle via Kontext-Overhead bremst.
- Stats-Site um Skill/Temperatur-Breakdown erweitern, sobald die
  ersten gepaarten Runs vorliegen (n >= paarweise pro Task arm-on/arm-off).

## 16.12.2026 (I) — M16: Inkrementeller Per-File-Prove-Cache für den Evolutionszyklus

Problem: Der Agent-Loop zahlte in JEDEM Evolutionszyklus den VOLLSTÄNDIGEN
GNATprove-Lauf über das ganze Environment, obwohl der Agent typischerweise
nur einen Stub-Body editiert. Bei großen Umgebungen (814-VC-Matrix-Tasks)
bestand ein Zyklus überwiegend aus Beweisarbeit, deren entscheidender Input
uns unverändert geblieben war. Der M14-CI-Cache (provecache.py) deckt nur
TaskCI-Kalibrierläufe ab; der Agent-Loop lief bewusst uncached (fresh=True).

### Design (`bench/tasks/inccache.py`, neu)

- Beweisen pro DATEI, nicht pro Workspace: prove_ws_incremental() führt
  GNATprove je Datei an (Projektmodus via gpr, files=[name]) und merged
  die ProveResults zu einem Gesamtergebnis.
- Cache-Key pro Datei = SHA-256 über: Format-Version | Toolchain-ID
  (Name:Größe:mtime des gnatprove-Binaries) | gpr-Basename | Level |
  Jobs | kombinierter Digest ALLER *.ads des Workspaces (sortiert,
  pfad-getaggt) | eigener Dateitext.
- Begründung der Key-Wahl: SPARK-Beweise interagieren über Units hinweg
  über die CONTRACTS (Pre/Post, Predicates, State). Bodies ANDERER
  Dateien fließen nicht in die eigenen VCs ein (Beweis gegen den
  Contract, nicht den Body). Damit: Agent editiert einen Body → alle
  anderen Bodies bleiben Hits, nur die editierte Datei wird frisch
  bewiesen. Spec-Änderung (protected, checksum-überwacht) → invaldiert
  ALLES (sounder Fallback). Restrisiko dokumentiert: exotische Kanäle
  über Bodies statt Specs (Refinement-Aspekte) — für Benchmark-Tasks
  irrelevant, da Specs protected sind; strikter Modus (alle Texte in
  jeden Key) bewusst nicht default, er würde die Ersparnis bei
  Single-Edit-Zyklen eliminieren.
- Soundness: gespeichert werden NUR vollständig bewiesene Ergebnisse
  (compile_ok, unproved==0, proved>0, checks generiert). Unproved-/
  Grenzfälle werden NICHT gecached → Prover-Flakiness kann nie als
  dauerhaftes grün einfrieren; kaputte Agent-Varianten müssen im
  nächsten Zyklus ohnehin frisch laufen.
- Dedup im Merge: GNATprove zieht im Per-File-Modus abhängige Units mit
  rein (Probe: files=[basic.ads] beweist auch basic.adb-VCs). Gleiche
  Meldung (Position+Text) wird über seen_keys nur EINMAL gezählt —
  Konsistenz mit Voll-Lauf verifiziert (9 VCs in beiden Varianten... 
  wobei: per-file-Läufe liefern je nach Closure leicht andere Sets,
  deshalb Nachricht-Dedupe statt bloßer Summenbildung).
- Compile-Fehler: Early-Bail (Sekundärfehler-Kaskade vermeiden),
  Feedback wie gehabt über feedback_text.
- Best-effort wie M14: Lesefehler = Miss, Schreibfehler = still;
  Parallel-sicher (tempfile + os.replace). Cache-Dir:
  results/inc_cache/<task_id>/ (set_target() bindet Cache an Task).

### Loop-Integration (`bench/agent/loop.py`)

- Feingate ruft prove_ws_incremental() statt run_gnatprove() auf;
  Exception-Fallback auf klassischen Voll-Lauf.
- rec.wall_s zählt jetzt NUR frische Beweisarbeit (Hits = 0 s);
  gnatprove_wall_s bleibt die Gesamtphasenzeit.
- NEU in CycleRecord/DB: cache_hits, fresh_files (Spalten via
  init_db-Migration, ALTER TABLE idempotent) → Auswertung kann echte
  Beweiskosten von Cache-Glück trennen (Kostentiers bleiben ehrlich).

### Verifikation (Smoke-Test, basic_inc)

- run1 (3 Dateien frisch): 2.8 s, 9 proved/0 unproved = identisch zum
  Voll-Lauf-Referenz.
- run2 (unverändert): 3 Hits, 0 frisch, 0.0 s, identisches Ergebnis.
- run3 (broken adb eingebracht): 2 Hits, 1 frisch, 1 unproved — kaputte
  Variante NICHT gecached.
- run4 (solution zurück): 3 Hits (adb kam aus run1 zurück), 0 frisch,
  Ergebnis = Referenz. Reparatur nach Break wird also gratis.
- Bugfix während der Implementierung: store_prove() legte nur CACHE_DIR
  an, nicht den Target-Unterordner → os.replace schlug still fehl
  (gefunden, weil Smoke-Test keine Hits lieferte); jetzt
  p.parent.mkdir(parents=True).

### Offen / nächste Schritte

- A/B-Messung an einem mittleren/schweren Task (z.B. matrix-814 oder
  pqc_writer_append): Zyklus-Kosten mit/ohne Cache über einen echten
  Multi-Zyklus-Run vergleichen; Erwartung aus Struktur (nicht gemessen):
  Faktor 2-5 weniger GNATprove-Walltime pro Zyklus bei Single-Edits.
- Cross-Unit-Verifikation an einem Task mit vielen Units (Reverse-Dep-
  Verhalten der Per-File-Läufe gegen Voll-Lauf vergleichen, VC-Set-
  Differenzen dokumentieren).
- Dashboard: cache_hits/fresh_files in Zyklustabelle anzeigen.
- M14- und M16-Caches sind getrennt (ci_cache vs inc_cache) — langfristig
  vereinheitlichen, M14 könnte per-File-Keys übernehmen.

## 16.12.2026 (II) — M17: Fresh-File-Parallelisierung + Volle Kernauslastung

Magnus' Sorge: 8 Kerne / 16 Threads, aber nur ~4 schienen bedient.
Diagnose bestätigt — RunConfig.jobs stand auf Default 4. Dazu war
GNATprove-Parallelität dreifach geschichtet zu verstehen:

1. GNATprove intern: Analyse + VC-Generierung SEQUENTIELL (skaliert
   nicht), Beweis-Phase verteilt jede VC als eigenes Why3-Goal auf
   Worker-Prozesse (-jN = max N parallele Solver-Worker).
2. M16 bewies frische Dateien noch sequenziell (Per-File-Läufe nachein-
   ander, jeder zahlt Project-Parsing extra).
3. jobs=4 drosselte Ebene 1 auf 4 von 16 Threads.

### Änderungen

- RunConfig.jobs Default: min(16, cpu_count) → 16 auf Magnus' Kiste.
  Dashboard setzt jobs nicht explizit → greift automatisch.
- prove_ws_incremental Phase 2: frische Dateien via ThreadPoolExecutor
  parallel. n_parallel = min(fresh, 4, jobs//4), jobs_per_file =
  jobs // n_parallel (Budget-Teilung statt 16x16-Oversubscription).
  Normalfall (1 frische Datei, Agent editiert genau eine): kein
  Extra-Aufwand, voller -j im Original-Workspace.
- Race-Fix (während des Debuggens gefunden): parallele Per-File-Läufe
  dürfen sich KEIN out/-Obj-Dir teilen — Objective-Dateien/Race ließ
  ganze Ergebnisse verschwinden (Symptom: 0 Hits nach Stored-Läufen,
  sequentieller Handnachbau funktionierte). Fix: bei >1 frischen
  Dateien bekommt jeder Lauf eine eigene Workspace-KOPPEL (flache
  Textdateien, billig, nach Lauf entsorgt); out/ wird genau einmal
  vorher im Original geräumt.

### Verifikation (Smoke, basic_inc, -j16)

- ref Voll-Lauf: 0.93 s / 3 VCs.
- run1 (3 frisch, parallel): 1.07 s; run2: 3 Hits, 0.0 s.
- run3 (alle editiert, parallel + WS-Kopien): 1.09 s, Ergebnisse korrekt;
  run4: wieder 3 Hits, 0.0 s.
- Multi-Edit-Parallelisierung auf basic_inc nicht messbar schneller
  (Task zu klein), Effekt erwartet bei Multi-Unit-Tasks (matrix/pqc).

### Messtechnik-Hinweis (wichtig für Kampagnen)

Solver-Timeouts sind WALL-CLOCK: unter -j16 ist der pro-VC-Timeout
real knapper als unter -j4. Runs derselben Kampagne müssen dieselbe
jobs-Zahl fahren, sonst sind wall_s-Vergleiche schief. jobs ist im
Cache-Key (M16) verankert → jobs-Wechsel invalidiert per Design.

### Offen

- Messung an matrix-/pqc-Tasks (Multi-Unit, hohe VC-Zahlen), wo
  Parallelisierung + Caching zusammen erst wirksam werden.
- n_parallel=4-Kappe ist geraten (Parsing-Overhead vs. Nutzen) — bei
  Messung auf großen Tasks ggf. anpassen.
