# Extraction: json_documents_new_object

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** json/src/spark-json-documents.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `New_Object` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-json-documents.adb`
- `spark-json-documents.ads`
- `spark-json-numbers.adb`
- `spark-json-numbers.ads`
- `spark-json.ads`
- `spark.ads`

## Gestubbtes Subprogramm

`New_Object` — Original-Body entfernt, ersetzt durch:

```ada
   procedure New_Object (D : in out Document; R : out Node_Ref; Ok : out Boolean) is

   begin
      null;
   end New_Object;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
