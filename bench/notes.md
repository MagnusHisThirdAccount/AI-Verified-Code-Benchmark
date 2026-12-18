# Notes (Magnus + Lumo)

## Offene Todos (Magnus)
- [ ] Check ob verifizierter Code Sinn ergibt
- [ ] Front End überarbeiten

---

## Lumo-Notizen (Betrieb / AI-Artefakte)

### 17.12.2026 — Stale-Detector für den Run-Worker fehlt (offen)
Der Start-Guard `_start_or_enqueue()` (dashboard.py) hält jeden Run für aktiv,
dessen `state.json.phase` nicht `done/idle/starting` ist. Stirbt der Run-Thread
hart (Kill, Crash mitten im API-Call), friert state.json ein und das Dashboard
blockiert alle Starts — genau das ist am 17.12. passiert (Run vom 14.12.,
manuell aufgeräumt, siehe DOKU.md 17.12. (I)).
**Vorschlag:** Guard um Staleness-Check erweitern — `updated_at` älter als
Schwellwert (z. B. 30 min) ⇒ Run als gecrasht behandeln, freigeben + Orphan
in DB abschließen. Noch nicht eingebaut, bewusst als offener Punkt.

### 17.12.2026 (behoben) — DOKU-Dublette aufgelöst
Es gab zwei DOKU-Dateien: `bench/DOKU.md` (Hauptdoku bis 16.12.) und
`bench/bench/DOKU.md` (Teildublette M14–M17 + Incident 17.12.). Ursache:
Einträge landeten im falschen Pfad. Behoben am 17.12.: Incident-Abschnitt
in die Hauptdoku übernommen (jetzt 96 KB, bis 17.12.), Dublette lokal
gelöscht, Drive-Kopie (`DOKU_M14-M17.md`) in den Papierkorb verschoben.
**Regel ab jetzt:** Es gibt GENAU EINE DOKU — `bench/DOKU.md`
(Pfad relativ zum Projekt-Root, NICHT `bench/bench/DOKU.md`).
Header sagt noch „Stand 26.11.2026" — beim nächsten größeren Edit
mal auf den aktuellen Stand bringen.

### 17.12.2026 — Lesarten & Fallen aus dem Stale-Run-Incident
- uvicorn läuft gern tagelang mit Backend-Code im Speicher, der längst
  obsolete ist (Lesson 30.11., wieder passiert 17.12.). Nach JEDEM
  Python-Change: Neustart fällig. Nur `dashboard.html` ist hot.

### 17.12.2026 — Lumo-Tooling-Selbstbeobachtung
Lumo hat in einer Session 20+× denselben Shell-Befehl emittiert
(loop hing, kein Erkenntnisgewinn). Konsequenzen für Zusammenarbeit:
- Siehst du identische Calls in Serie ⇒ Loop hängt, Turn abbrechen ist safe.
- Für einmalige Kontroll-Checks gilt: ein `find`-Output reicht; wer denselben
  Befehl wiederholt, hat das Ergebnis nicht als „beantwortet" gebucht.
- Optional later: `once`-Wrapper (Sentinel-Datei in /tmp), der Re-Runs in
  „ALREADY-DONE" laufen lässt — noch nicht gebaut.
