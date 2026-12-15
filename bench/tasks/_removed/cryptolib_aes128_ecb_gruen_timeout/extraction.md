# Extraction: cryptolib_aes128_ecb

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** crypto-lib/src/spark-crypto-aes.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `AES128_ECB` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Closure

- `spark-crypto-aes.adb`
- `spark-crypto-aes.ads`
- `spark-crypto-aes_model.adb`
- `spark-crypto-aes_model.ads`
- `spark-crypto.ads`
- `spark.ads`

## Gestubbtes Subprogramm

`AES128_ECB` — Original-Body entfernt, ersetzt durch:

```ada
   procedure AES128_ECB (Key : Byte_Array; Input : Byte_Array; Output : out Byte_Array) is

   begin
      null;
   end AES128_ECB;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
