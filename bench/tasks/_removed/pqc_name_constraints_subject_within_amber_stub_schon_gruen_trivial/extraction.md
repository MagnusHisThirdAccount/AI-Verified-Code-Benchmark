# Extraction: pqc_name_constraints_subject_within

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** pqc-composite-ca/src/spark-certificates-name_constraints.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Subject_Within` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto.ads`
- `spark.ads`
- `spark-certificates-der.adb`
- `spark-certificates-der.ads`
- `spark-certificates-name_constraints.adb`
- `spark-certificates-name_constraints.ads`
- `spark-certificates.ads`

## Gestubbtes Subprogramm

`Subject_Within` — Original-Body entfernt, ersetzt durch:

```ada
   function Subject_Within (NC : Byte_Array; Subject : Byte_Array) return Boolean is

   begin
      return Boolean'First;
   end Subject_Within;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
