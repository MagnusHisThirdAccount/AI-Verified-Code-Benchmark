# Extraction: crypto_aes_gcm_decrypt

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** crypto-lib/src/spark-crypto-aes_gcm.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Decrypt` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto-aes.adb`
- `spark-crypto-aes.ads`
- `spark-crypto-aes_gcm.adb`
- `spark-crypto-aes_gcm.ads`
- `spark-crypto-aes_gcm_model.adb`
- `spark-crypto-aes_gcm_model.ads`
- `spark-crypto-aes_model.adb`
- `spark-crypto-aes_model.ads`
- `spark-crypto.ads`
- `spark.ads`

## Gestubbtes Subprogramm

`Decrypt` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Decrypt
     (Key        : Byte_Array;
      IV         : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      Plaintext  : out Byte_Array;
      Valid      : out Boolean)
   is

   begin
      null;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
