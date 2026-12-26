# Task-Finder & Campaign `upstream_v5` (25.12.2026)

Eigenes Dokument zur Session vom 25.12.2026. Verweis in `DOKU.md`:
Abschnitt „25.12.2026 — Task-Finder + Campaign upstream_v5".

## Ausgangslage

Die Task-Authoring-Runden 3 und 4 (17.12.) endeten bei **0/10** neuen Tasks
(`results/task_authoring_2026-12-17*.md`). Ursachen: GNATprove-Timeouts bei
riesigen Beweis-Closures (AES, SHA, vault), 1-unproved-VC-Closures (ML-DSA,
SHA/HMAC, x509), Slicer-Ablehnung bei Record-Rückgaben, und der
Similarity-Hardfilter ≥ 0.7, der den einzigen TaskCI-grünen Kandidaten killte
(Closure-basierte M9-Metrik bestraft Datei-Overlap statt funktionaler
Gleichheit).

Konsequenz: neues Werkzeug statt weiterer manueller/LLM-Authoring-Versuche —
ein **statischer Kandidaten-Finder** über Tobias' Upstream-Repo, rein lesend,
ohne GNATprove-Lauf.

## `bench/bench/tasks/task_finder.py`

Scannt alle `.ads`/`.adb` in `experimental-agentic-verified-software`
(Commit `abc5a47`, 7 Projekte, ~81k LOC, 236 `.ads` / 252 `.adb`).
Pro Subprogramm mit Spec in `.ads` und Body in `.adb` wird ein **Score 0–100**
(Start 50) gebildet:

| Block | Kriterien (+/-) |
|---|---|
| Spec-Qualität | Pre+Post +15 (nur Post +5), Post >60 Zeichen +5, weder/noch −20 (`no_contracts`), Contract_Cases +5, Global/Depends +3, Expression-Spec −5 |
| Slicer-Tauglichkeit | Funktion mit Record/Array/Access-Rückgabe −25 (`nonscalar_return`), unbekannter Rückgabetyp −5, Procedure mit out-Parametern +5, private-Teil −5 |
| Body | vorhanden & nicht trivial +10, 5–150 Zeilen +5, >250 −5, Loop-Invarianten/Varianten +5, trivial (nur `null;`/ein `return`) −20, fehlend/expression/separate −15 (`orphan_body`) |
| Closure-Größe | >15k Zeilen −15 (`big_closure`), >5k −5 (`medium_closure`), <1.5k +5 |
| Inventar | bereits im Pool −40 (`already_in_pool`), `_removed/`-Treffer −25 (`previously_removed`) |
| Funktionale Ähnlichkeit | Jaccard über Spec+Body-Tokens gegen jedes Pool-Subprogramm: ≥0.7 −20 (`similar_to_pool`), 0.5–0.7 −8 — **bewusst nicht** die alte closure-basierte M9-Metrik |

**Ergebnis (25.12.):** 781 Subprogramme, 167 „sauber" (keine Flags);
Flag-Verteilung u.a. `no_contracts=338`, `orphan_body=263`,
`nonscalar_return=121`, `big_closure=34`.
Output: `results/task_finder_<datum>.json` (+ `--csv`), mit `task_id_suggest`.

### Statischer Difficulty-Hinweis (seit 25.12.)

Nach den TaskCI-Erfahrungen (ein AMBER-Lauf auf dem ganzen Pool ließ
GNATprove-Zeiten explodieren) bewusst **ohne GNATprove** — nur Struktur:
- `body_loops`: Anzahl `Loop_Invariant`/`Loop_Variant` im Solution-Body
- `post_quant`: `for all`/`for some` in Post oder Contract_Cases
- Body-Länge

Regeln: `schwer` bei Body ≥60 mit (≥2 Loops oder Quantor), ≥4 Loops, oder
≥100 Zeilen mit ≥1 Loop; `mittel` bei Body ≥25, ≥1 Loop oder Quantor;
sonst `leicht`. Filter: `--difficulty`, `--min-body-lines`, `--min-loops`,
`--quantified-post` (kombinierbar mit `--hide-flags`).

Ein TaskCI-basierter Difficulty-Proxy (GRÜN/AMBER-VC-Zahlen) wurde
verworfen: Er hätte pro Task einen GNATprove-Lauf gebraucht und hing bei
Cache-Miss-Tasks (z.B. `pqc_ocsp_request_serial`) in langen Läufen.

## Verwendung

```bash
cd ~/Schreibtisch/Masterprojekt/bench
python -m bench.tasks.task_finder                          # Top 30 + Summary
python -m bench.tasks.task_finder --project matrix --top 10
python -m bench.tasks.task_finder --all --csv out.csv
python -m bench.tasks.task_finder --difficulty schwer \
  --hide-flags already_in_pool,previously_removed,no_contracts,orphan_body,nonscalar_return,trivial_body
```

Kandidaten danach über den bestehenden Slicer schneiden:
`python -m bench.cli slice-task --project <p> --subprogram <Name> --task-id <id> --spec-file <file>.ads`

## Neuer Task-Pool-Zuwachs (6 Tasks, Campaign `upstream_v5`)

Gewählt wurden saubere Top-Kandidaten, sequenziell geschnitten
(GNATprove-Parallelität vermeiden):

| task_id | Quelle | Closure | GRÜN | AMBER | Zyklen Testläufe |
|---|---|---|---|---|---|
| `ikev2_message_parse_payloads` | ikev2/ikev2-message.ads | 8 Dateien | 257/0 | 1 unproved | Opus 1, Glimmer 3 |
| `matrix_https_dechunk` | matrix/spark-network-https.ads | 7 | 146/0 | 1 | Opus 1, Glimmer **fail** (max_cycles, 1 VC offen) |
| `matrix_https_parse_request` | matrix/spark-network-https-server.ads | 9 | 215/0 | 2 | Opus 1, Glimmer 6 |
| `matrix_https_parse_response` | matrix/spark-network-https-client.ads | 9 | 261/0 | 2 | Opus 1, Glimmer 4 |
| `ssh_types_decode_string` | ssh_server/ssh-types.ads | 3 | 163/0 | 1 | Opus 1, Glimmer **fail** (max_cycles) |
| `ssh_types_encode_mpint` | ssh_server/ssh-types.ads | 3 | 163/0 | 1 | Opus 1, Glimmer 5 |

**Verworfene Schnittversuche** (in `tasks/_removed/`):
- `pqc_composite_base64_decode_gruen_unproved2` — Finder-Score 93, aber GRÜN
  2 unproved VCs (statische Analyse sieht Beweisbarkeit nicht).
- `cryptolib_aes_ctr_crypt_gruen_timeout_420s` — Finder-Score 93, GNATprove
  nach 420 s im Timeout (AES-Closure, wie Runde 3).

**Lehre:** Der Finder ist ein guter Vorfilter (6 von 8 Schnittversuchen
auffällig; 3 von 4 neuen Direktversuchen approved), aber TaskCI bleibt der
Schiedsrichter — GRÜN-Beweisbarkeit und Timeouts sind statisch nicht
vorhersagbar.

## Campaign `upstream_v5`

- eingefroren 25.12.2026, Toolchain FSF 16.1.0, 6 Tasks mit Hash in
  `campaign_tasks` (Freeze mit `--strict`, Live-TaskCI 6/6 approved)
- Name: „Upstream v5: 6 neue Tasks (25.12.2026)"

### Testläufe (Ergebnis)

| Modell | Skill | ok/total | Details | Kosten |
|---|---|---|---|---|
| anthropic/claude-opus-5.6 | nein | **6/6** | alle im 1. Zyklus `gate_passed` (~12 min) | $0.74 |
| meta/muse-glimmer-1.5 | nein | **4/6** | Passes in 3–6 Zyklen; Fails: `matrix_https_dechunk`, `ssh_types_decode_string` (max_cycles) | $0.22 |

Bewertung: Für Opus sind die Tasks offenbar (zu) leicht (Decke), für Glimmer
ohne Skill ergibt sich ein brauchbarer mittlerer Schwierigkeitsbereich
(zum Vergleich: an tier2-Tasks scheiterte Glimmer 5/7). Der statische
Difficulty-Hinweis lässt sich nutzen, um künftig gestufte Vergleichs-Campaigns
(leicht/mittel/schwer) zusammenzustellen.

## Reproduktion / Artefakte

- Tool: `bench/bench/tasks/task_finder.py`
- Finder-Output: `results/task_finder_2026-12-25.json` / `.csv` sowie
  `results/task_finder_schwer_2026-12-26.json`
- Task-Verzeichnisse: `tasks/<6 neue>` + `tasks/_removed/` (2 dokumentierte
  Fehlversuche)
- Campaign in `bench.db`: `upstream_v5` mit 6 Tasks; Runs mit `campaign_id='upstream_v5'`
