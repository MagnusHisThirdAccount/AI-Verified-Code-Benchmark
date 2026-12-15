# Extraction: cryptolib_mldsa_bit_at

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** crypto-lib/src/spark-crypto-ml_dsa-internal.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Bit_At` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Closure

- `spark-crypto-ml_dsa-internal.adb`
- `spark-crypto-ml_dsa-internal.ads`
- `spark-crypto-ml_dsa.ads`
- `spark-crypto-random.adb`
- `spark-crypto-random.ads`
- `spark-crypto-sha3.adb`
- `spark-crypto-sha3.ads`
- `spark-crypto.ads`
- `spark.ads`

## Gestubbtes Subprogramm

`Bit_At` — Original-Body entfernt, ersetzt durch:

```ada
   function Bit_At (Data : Byte_Array; Bit_Pos : Natural) return Natural is

   begin
      return Natural'First;
   end Bit_At;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
