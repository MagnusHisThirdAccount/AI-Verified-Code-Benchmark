# Extraction: matrix_tls_records_open

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** matrix/src/spark-network-tls-records.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Open` — Skelett-Body statt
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
- `spark-network-tls-records.adb`
- `spark-network-tls-records.ads`
- `spark-network-tls-types.ads`
- `spark-network-tls.ads`
- `spark-network.ads`

## Gestubbtes Subprogramm

`Open` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Open
     (Key          : AEAD_Key;
      IV           : AEAD_IV;
      Seq          : U64;
      In_Record    : Byte_Buffer;
      Content      : out Byte_Buffer;
      Content_Len  : out Natural;
      Content_Type : out Octet;
      Err          : out Error_Kind)
   is

   begin
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
