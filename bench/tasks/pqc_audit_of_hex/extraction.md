# Extraction: pqc_audit_of_hex

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** pqc-composite-ca/src/spark-certificates-audit.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Of_Hex` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto-sha2.adb`
- `spark-crypto-sha2.ads`
- `spark-crypto.ads`
- `spark.ads`
- `spark-certificates-audit.adb`
- `spark-certificates-audit.ads`
- `spark-certificates.ads`

## Gestubbtes Subprogramm

`Of_Hex` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Of_Hex (S : Hex_String; H : out Hash_Type; Ok : out Boolean) is

   begin
      null;
   end Of_Hex;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
