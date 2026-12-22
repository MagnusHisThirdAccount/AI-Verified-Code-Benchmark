# HTW_PC — Setup-Referenz des PCs (Stand 17.12.2026)

> Zweck: Wesentliche Scripts, Dienste, Programme und Einstellungen dieses PCs
> an einem Ort, damit neue Chats/Sessions sie kennen, ohne alles neu erfragen zu
> müssen. Pflegestatus: von Lumo geführt, Ergänzungen jederzeit willkommen.
> Nutzer: boehne (Magnus). Desktop-Pfad-Gepflogenheit: `~/Schreibtisch` (z.T.
> `~/Desktop` in Skripten — dasselbe Verzeichnis).

## 1. Custom systemd-User-Dienste (systemctl --user)

| Dienst | Was | Details |
|---|---|---|
| `drive-watch.service` | Event-gesteuerter Proton-Drive-Sync-Daemon | inotifywait auf `~/Dokumente/Lumo/Nachtwerkstatt` + `~/Schreibtisch/Masterprojekt/bench`, triggert `drive-sync.sh`, Debounce 120 s, Restart=always. Unit: `~/.config/systemd/user/` |
| `skilltree-sync.service` (+ `.timer`) | Bidirektionaler Skill-Tree-Sync via Proton Drive | Timer 08:30/18:30 (Persistent, RandomizedDelay 300 s). Script `~/.local/bin/skilltree-sync.sh`, Log+Manifest `~/.local/state/skilltree-sync/` |
| `ollama.service` | Ollama LLM-Server lokal | `~/tools/ollama/bin/ollama serve`. Ursprünglich für Kontext-Embeddings; läuft weiter, Kontextserver ist seit 17.12. stillgelegt |
| `localsearch-3.service` | "LocalSearch indexer" (system-unit) | `/usr/libexec/localsearch-3` — gehört zum OS, nicht selbst eingerichtet |

## 2. Scripts in ~/.local/bin

| Script | Zweck |
|---|---|
| `skilltree-sync.sh` | Hash-Manifest-basierter Pull+Push von `~/Dokumente/skilltrees` ↔ `/my-files/skilltrees` (proton-drive-cli). Nur lokal geänderte Dateien werden gepusht; Pull mit `-c replace` |
| `check-clock-drift.sh` | Bricht Sync ab, wenn lokale Uhr >120 s gegen proton.me-HTTP-Date vorgeht (Proton-Drive-Uploads brechen bei vorgehender Uhr mit nodeKey-Fehler, sdk#78) |
| `proton-drive-cli` | Custom CLI-Binary für Proton Drive (filesystem upload/download) |
| `lumo` | Lumo-CLI-Binary |

## 3. Proton-Drive-Sync-Automatik (Nachtwerkstatt → Drive)

- **`drive-sync.sh`** (`~/Dokumente/Lumo/Nachtwerkstatt/werkstatt_tools/`):
  spiegelt alle `.md` der Nachtwerkstatt + `bench/DOKU.md` nach
  `/my-files/Lumo/Kontext` (Staging per mktemp, Lockfile `/tmp/drive_sync.lock`,
  Ausschluss .venv/__pycache__/.git/logs/results etc.).
- **`drive-watch.sh`** (gleicher Ordner): inotify-Daemon, sammelt Events 120 s,
  dann ein Sync-Lauf. Läuft als user-Service `drive-watch.service`.
- Zuletzt gelaufen 17.12., läuft sauber. Logs: `/tmp/drive-watch_last_sync.log`.
- **Seit 17.12. wird auch dieser Ordner synchronisiert:** `~/Dokumente/Lumo/Kontext`
  → Drive `/my-files/Lumo/Kontext/setup/` (alle .md). Der Watch-Daemon überwacht
  den Ordner mit (WATCH_DIRS erweitert), der Sync-Script kopiert ihn ins Staging.
  Erster Sync: 17.12. 17:43 Uhr (32 Items inkl. HTW_PC.md).

## 4. Masterprojekt (Ada/SPARK-Benchmark)

- Pfad: `~/Schreibtisch/Masterprojekt/`, Harness in `bench/`
- Dashboard: `cd bench && .venv/bin/uvicorn bench.dashboard:app --host 127.0.0.1 --port 8420`
  (braucht `OPENROUTER_API_KEY` in der Env — in `~/.bashrc`, Start via `bash -ic`)
- Toolchain: Alire 2.1.1 (`~/tools/alire`), GNATprove 16.1.0 FSF
  (`~/tools/gnatprove-install/…`), GNAT 16.1.0 + gprbuild 26.0.1, Z3 in `~/.local/bin`
- Doku-Disziplin: Änderungen in `bench/DOKU.md` dokumentieren
- Lokaler Ollama für kleine Modelle verfügbar (z.B. llama3.2:3b-Smoke-Run für
  basic_v1 steht laut DOKU noch aus)

## 5. Kontext-/Index-Infrastruktur (Historie, 17.12.2026 stillgelegt)

- Lokaler MCP-Kontextserver (`~/Dokumente/Lumo/Nachtwerkstatt/projekte/mcp-kontextserver/`)
  ist seit 17.12. stillgelegt — Lumo übernimmt die Index-/Wissensfunktion direkt.
- Datenbestand `~/.local/share/kontext/` (SQLite: 157 Doku/1840 Chunks/39 Memos)
  gelöscht; Betriebs- und Stilllegungsdoku: `~/Dokumente/Lumo/Nachtwerkstatt/docs/kontext-index.md`
- **Dieser Ordner** (`~/Dokumente/Lumo/Kontext/`) ist der Ersatz-Ansatz: Setup-Infos
  als Markdown statt eigenem Indexserver.

## 6. Environment / Einstellungen

- `~/.bashrc` enthält u.a. `OPENROUTER_API_KEY` (Export) und Alire/Toolchain-PATH
- Proton-Lumo-Config: `~/.config/me.proton.lumo-app/` (für Tools gesperrt, nur manuell änderbar);
  MCP-Server dort: chrome-devtools, github, ~~kontext~~ (letzterer manuell von Magnus zu entfernen)
- Uhrenproblem (offen): `timedatectl` meldet "System clock synchronized: no" —
  NTP-Fix (`sudo timedatectl set-ntp true`) noch nicht durchgeführt. Betrifft
  Proton-Drive-Uploads und Skill-Tree-Push (Pull geht). Siehe kontext-index.md.
- Skill-Trees: `~/Dokumente/skilltrees` (README + Datum-präfixierte fv-updates,
  Themen-Dateien wie investieren.md, gesundheit.md)

## 7. Sonstige Programme / Binaries

- Python 3.14-venvs: `bench/.venv` (Masterprojekt), `mcp-kontextserver/.venv` (stillgelegt),
  pytest/httpx/numpy darin
- `~/.local/bin`: z3, pytest, uvicorn, pip, f2py, httpx2, jsonschema, idna,
  numpy-config, mcp (Konsolen-Entry-Points aus den venvs)
- Glitch-Monitor-Experiment: `werkstatt_tools/glitch_monitor.py` + Reports 13./14.12.

## Pflege

Diese Datei bei Setups-Änderungen aktualisieren (neue Dienste, neue Scripts,
geänderte Pfade). Verwaiste Einträge markieren oder streichen.
