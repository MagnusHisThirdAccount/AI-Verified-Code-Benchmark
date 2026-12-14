# Extraction: json_escape_unescape

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** json/src/spark-json-escape.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Unescape` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Closure

- `spark-json-escape.adb`
- `spark-json-escape.ads`
- `spark-json.ads`
- `spark.ads`

## Gestubbtes Subprogramm

`Unescape` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Unescape
     (Raw : String; Buf : out String; Last : out Natural; Ok : out Boolean)
   is

   begin
      null;
   end Unescape;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
