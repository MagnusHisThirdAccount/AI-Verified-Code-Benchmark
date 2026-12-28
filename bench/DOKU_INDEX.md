# DOKU-Index (auto-generiert)

> Erzeugt am 2026-12-28 aus DOKU.md (2167 Zeilen, ~108 KB).
> DOKU.md NICHT komplett laden — gezielt mit read_file(offset=<Zeile>, limit=...) die
> Abschnitte lesen, die die aktuelle Aufgabe betreffen.

## Alle Ueberschriften mit Zeilennummern
- Doku: Benchmark-Harness (Stand 26.11.2026) — Zeile 1
  - Übersicht — Zeile 6
  - Start / Betrieb — Zeile 30
  - Kernmodule — Zeile 59
    - `bench/models/task.py` — TaskSpec — Zeile 61
    - `bench/models/result.py` — RunConfig / CycleRecord / RunResult — Zeile 75
    - `bench/agent/openrouter_client.py` — Zeile 84
    - `bench/agent/loop.py` — der Evolutionszyklus — Zeile 96
    - `bench/verify/gnatprove.py` — Runner, Parser, Gate — Zeile 127
    - `bench/db.py` — SQLite-Query-Layer — Zeile 169
    - `bench/dashboard.py` — FastAPI-Backend — Zeile 190
  - Dashboard-UI (dashboard.html) — Zeile 208
  - Toy-Task (examples/toy_spark) — Zeile 225
  - Offene Punkte / nächste Schritte — Zeile 237
  - Session 30.11.2026 (Lumo) — Zeile 258
    - Benchmarks n:m Tasks (Schema-Erweiterung) — Zeile 260
    - Weitere Änderungen dieser Session (Kurzliste) — Zeile 294
    - Dashboard-Kosmetik (30.11., zweite Runde, Lumo) — Zeile 322
    - Task-Auswahl-Dropdown + Run-Queue (30.11., dritte Runde, Lumo) — Zeile 348
    - Bugfix: unsichtbare Runs (30.11., vierte Runde, Lumo) — Zeile 390
  - 2026-11-30 — Feature: Max-Zyklen pro Run im Dashboard einstellbar — Zeile 429
  - 2026-11-30 — Redesign: Modernes Dashboard-Design (nur CSS/Präsentation) — Zeile 458
  - 2026-11-30 — Fix: Rohes `reason`-Feld kompakt anzeigen (api_error etc.) — Zeile 500
  - 2026-11-30 — Kosmetik: Spin-Pfeile aus dem Zyklen-Input entfernt — Zeile 521
  - 2026-11-30 — Feature: Stopp-Knopf für laufende Runs — Zeile 532
  - 2026-11-30 — Pipeline-Diagramm: „Edit anwenden"-Box entfernt — Zeile 571
  - 2026-11-30 — Fix: Live-Poll überschreibt angewählten Zyklus-Output im Inspector — Zeile 594
  - 2026-11-30 — Fix: Phasen-Stoppuhr blieb dauerhaft bei 0:00 — Zeile 620
  - 2026-11-30 — Bugreport „4 eingestellt, 8 Iterationen": Stale Server-Prozess — Zeile 646
  - 2026-11-30 — Fix: Abbruch-Pfeil GNATprove→Abbruch dauerhaft sichtbar — Zeile 672
  - 02.12.2026 — M2: Deklaratives Task-Format + Registry-Loader — Zeile 694
    - Task-Verzeichnisformat (`bench/tasks/<task_id>/`) — Zeile 701
    - Loader (`bench/tasks/registry.py`) — Zeile 728
    - Migration (beide Tasks bestätigt) — Zeile 745
    - Git (Repo-Init `Masterprojekt`) — Zeile 756
    - Ausblick (noch offen, beschlossen) — Zeile 766
  - 03.12.2026 — M3: TaskCI (grün/amber/rot) + Bench-CLI — Zeile 777
    - `bench/tasks/ci.py` — drei Checks, jeweils in frischem Temp-Workspace — Zeile 783
    - `bench/cli.py` — Konsolen-Entrypoint — Zeile 801
    - Offene Punkte (nicht vergessen!) — Zeile 808
  - 03.12.2026 (II) — M4: Campaigns & Freeze — Zeile 818
    - Schema-Erweiterung (`db.py`, Migration per `init_db`) — Zeile 826
    - CLI (`bench.cli`) — Zeile 838
    - Datenfluss task_hash — Zeile 849
    - Offen (M5-Kandidaten) — Zeile 859
  - 03.12.2026 (III) — M5: Campaign-Auswahl im Dashboard — Zeile 870
    - Backend — Zeile 875
    - Frontend (`dashboard.html`) — Zeile 889
    - Getestet — Zeile 901
    - Offen — Zeile 908
  - 03.12.2026 (IV) — Erster echter Upstream-Task: `hashmap_fnv64` + Campaign v2 — Zeile 916
    - Der Task — Zeile 922
    - Stand — Zeile 958
  - 03.12.2026 (V) — Upstream-Scanner: systematische Kandidatensuche (M6) — Zeile 974
    - `bench/tasks/scan_upstream.py` + CLI `scan-upstream` — Zeile 982
    - Ergebnis (Stand 03.12., Upstream abc5a47) — Zeile 990
    - Konsequenz für Campaign v3 — Zeile 1007
  - 03.12.2026 (VI) — M7: Drei Pool-Tasks (`Is_Full`, `Get`, `Store`) — Option-1-Design + SPARKlib-Whitelist + `prove_level` — Zeile 1021
    - Task-Uebersicht (Schwierigkeitsgradient leicht → mittel) — Zeile 1028
    - Drei Fallstricke beim Schneiden (alle geloest, alle lehrreich) — Zeile 1041
    - Code-Aenderungen — Zeile 1065
    - TaskCI-Ergebnis: 3/3 APPROVED — Zeile 1074
    - Offene Punkte — Zeile 1091
  - 08.12.2026 (I) — M8: Zwei Prompt-/Anzeige-Bugs gefunden und gefixt — Zeile 1098
    - Bug 1: Hartkodierte Toy-Instruction im Mode-A-Prompt (Agent-Loop) — Zeile 1103
    - Bug 2: Stale-state.json ueberschreibt Inspektor (Dashboard-Anzeige) — Zeile 1129
    - Gute Nachricht (DB-Check) — Zeile 1151
    - Commits / Dateien — Zeile 1160
  - Fernzugriff via Cloudflare Quick Tunnel (11.12.2026) — Zeile 1165
  - Basic-Auth vor dem Dashboard (11.12.2026) — Zeile 1203
- Werte in bench/secrets.sh eintragen, dann uvicorn neu starten. — Zeile 1231
  - 12.12.2026 (I) — IPC-Umzug: Toolchain-Replikation auf ipc18634 — Zeile 1248
  - 12.12.2026 (II) — M8: Task-Slicer `slice-task` (halbautomatisch) — Zeile 1268
    - `bench/tasks/slice_task.py` + CLI `slice-task` — Zeile 1276
    - Gefundene und gefixte Bugs (Lesson Material) — Zeile 1302
    - Verworfene Kandidaten (dokumentiert, mit Grund) — Zeile 1332
    - Ergebnis: Campaign `upstream_v3` (12 Tasks, frozen 2026-12-12) — Zeile 1344
  - 13.12.2026 — M8-Fortsetzung: Campaign `upstream_v4` — Zeile 1370
    - Vorgehen — Zeile 1379
    - Approved (alle TaskCI-APPROVED, eingefroren) — Zeile 1391
    - Verworfene Kandidaten (mit Grund) — Zeile 1412
    - Freeze — Zeile 1426
  - 14.12.2026 — M9: Task-Aehnlichkeit (`task-similarity`) + Familien-Dedup — Zeile 1442
  - 14.12.2026 (III) — M12: Orakel-Kanal produktionsreif (Cache, Vektoren, Build-Fixes) — Zeile 1479
    - Ausgangslage — Zeile 1481
    - Was neu ist — Zeile 1489
    - Verifikation — Zeile 1559
    - Offen / Naechste Schritte — Zeile 1572
  - 15.12.2026 (I) — M13: Mutationsprobe (`mutation_probe`) — der Test fuer den Test — Zeile 1587
    - Motivation — Zeile 1589
    - Design (`bench/verify/mutation_probe.py`) — Zeile 1599
    - Erste Probe: `matrix_tls_put_u24` (3/3 killed) — Zeile 1620
    - Offen / Naechste Schritte — Zeile 1632
  - 15.12.2026 (II) — M13-Fortsetzung: IKEv2-Familien-Orakel (10 Tasks, 1 Treiber) — Zeile 1644
    - Familien-Treiber-Registry (`behavior.resolve_driver`) — Zeile 1646
    - IKEv2-Treiber (`oracle_drivers/ikev2_wire.ada`) — Zeile 1657
    - Vektoren (gen_vectors erweitert) — Zeile 1669
    - Verifikation — Zeile 1677
    - Stand Orakel-Ausstattung — Zeile 1690
  - 15.12.2026 (III) — M13-III: matrix-TLS-get-Orakel (5 Tasks) + Treiber-Haertung — Zeile 1699
    - Treiber-Haertung (beide Familientreiber) — Zeile 1701
    - matrix-TLS-get-Seite (oracle_drivers/matrix_tls.ada) — Zeile 1716
    - Vektoren + Probe — Zeile 1724
    - Stand Orakel-Ausstattung — Zeile 1735
  - Synthetische Basic-Aufgaben (16.12.2026) — Zeile 1745
    - Neuer Aufgabenset: basic_v1 (9 Tasks) — Zeile 1747
    - Task-Liste — Zeile 1755
    - Review-Protokoll (wurde probiert, wurde verworfen/gefixt) — Zeile 1773
    - Mess-Protokoll-Nebenbefund — Zeile 1800
    - Status — Zeile 1808
  - Drei Tier-Kampagnen (16.12.2026) — Zeile 1815
    - Motivation — Zeile 1817
    - Umsetzung — Zeile 1842
  - 17.12.2026 (I) — Incident: Stale-Run blockierte Dashboard-Start (Dashboard "hing") — Zeile 1859
  - Synthetische Medium-Aufgaben (18.12.2026) — Zeile 1907
    - Lesson: Stub-Ghosts muessen die fixe Spezifikation respektieren — Zeile 1934
    - Lesson: Pre-Is_Strict macht Dedup beweisbar — Zeile 1943
    - Verworfene Designs (Solver-Fallen) — Zeile 1950
  - Nachtwerkstatt-Schedule (23.12.2026, Lumo) — Zeile 1961
  - 25.12.2026 — Task-Finder + Campaign `upstream_v5` — Zeile 1984
  - 26.12.2026 — Bugfix `write_md_snapshot` (nacht_bench.py): Runs statt Zyklen — Zeile 2013
  - 27.12.2026 — `upstream_v5` auf 14 Tasks erweitert (8 nachgeruestet) — Zeile 2032
  - 27.12.2026 — Default-Temperatur 0.2 → 0.0 — Zeile 2073
  - 27.12.2026 — Extractor-Fix + Tier-2-Neulauf Glimmer: 4/14 → 7/7 — Zeile 2084
  - 27.12.2026 — Campaign `medium_combined_v1` (21 Tasks) — Zeile 2105
  - 28.12.2026 — Schwer-Kandidaten fuer `tier3_hard_v1` + GNATprove-VC-Cache — Zeile 2116

# Verdichteter Projektstand (manuell gepflegt, kurz halten)

## Kernfakten
- Benchmark-Harness: LLM-Agent (OpenRouter) schreibt SPARK-Ada, GNATprove FSF 16.1.0 ist der Judge (Gate pro Zyklus)
- Paper-Basis: 'The Prover Is the Judge' (arXiv 2607.14340), PDF in ../paper/
- Dashboard: FastAPI + Vanilla-JS, http://127.0.0.1:8420, Start siehe DOKU.md Abschnitt 'Start / Betrieb' (Zeile 30)
- Smoke-Tests: PYTHONPATH=. .venv/bin/python examples/toy_spark/smoke_test.py
- Caches (28.12.): M14 provecache (results/ci_cache, TaskCI) + M16 inccache (results/inc_cache, per Datei) + GNATprove VC-Cache (--memcached-server, results/gnatprove_vc_cache) — alle aktiv

## Suiten/Campaigns (Stand 25.12.2026)
- basic_v1: 9 einfache Tasks (Tier 1), frozen 16.12.
- tier_medium_v1: 13 Upstream-Slices (Tier 2), frozen
- synthetic_medium_v1: 10 KI-generierte mittel/schwere Tasks, approved 18.12.
- tier_heavy_v1: reserviert, leer
- upstream_v5: 14 Upstream-Tasks (6 vom 25.12. + 8 nachgeruestet 27.12., TaskCI-approved, frozen); 21 mittlere Tasks gesamt mit tier2_medium_v1 (7), Details DOKU 27.12.2026
- upstream_v3/v4: aeltere Campaigns
- medium_combined_v1: 21 mittlere Tasks (tier2_medium_v1 + upstream_v5), frozen 27.12.
- tier3_hard_v1: 4 schwere Tasks, frozen 16.12., bislang 0 Runs; 3 neue Schwer-Kandidaten am 28.12. an TaskCI gescheitert (aes_gcm unproved1, parse_client_hello + hashmap_maps_remove AMBER trivial)

## Offene Punkte
- Stale-Detector im Run-Worker fehlt (bewusst offen, 17.12.)
- Orakel-Ausbau: json_escape als naechster Schritt; hashmap/json-writer offen
- Nachmessung pqc_writer_append + ssh_vault_fill_v2 (Tier 2)
- Smoke-Run llama3.2:3b wartet auf Review durch Magnus
- Task-Finder: statischer Difficulty-Hinweis (leicht/mittel/schwer) im Finder, s. docs/task_finder.md
- GNATprove: --timeout pro VC + AMBER-zuerst in verify_task vorgeschlagen, nicht umgesetzt; VC-Cache-Parallelitaet ungetestet

## Regeneration des Ueberschriften-Teils
Alle '^#{1,3} '-Zeilen von DOKU.md mit Zeilennummern in DOKU_INDEX.md schreiben (gleiche Struktur wie oben).
