# Extraction: pqc_ocsp_request_serial

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** pqc-composite-ca/src/spark-certificates-ocsp.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Request_Serial` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto-curve25519.adb`
- `spark-crypto-curve25519.ads`
- `spark-crypto-digest.adb`
- `spark-crypto-digest.ads`
- `spark-crypto-ecdsa_p256.adb`
- `spark-crypto-ecdsa_p256.ads`
- `spark-crypto-ed25519.adb`
- `spark-crypto-ed25519.ads`
- `spark-crypto-ml_dsa-internal.adb`
- `spark-crypto-ml_dsa-internal.ads`
- `spark-crypto-ml_dsa-mldsa_44.ads`
- `spark-crypto-ml_dsa-mldsa_65.ads`
- `spark-crypto-ml_dsa-mldsa_87.ads`
- `spark-crypto-ml_dsa-scheme.adb`
- `spark-crypto-ml_dsa-scheme.ads`
- `spark-crypto-ml_dsa.ads`
- `spark-crypto-random.adb`
- `spark-crypto-random.ads`
- `spark-crypto-rsa.adb`
- `spark-crypto-rsa.ads`
- `spark-crypto-sha2.adb`
- `spark-crypto-sha2.ads`
- `spark-crypto-sha3.adb`
- `spark-crypto-sha3.ads`
- `spark-crypto.ads`
- `spark.ads`
- `spark-certificates-algorithms.adb`
- `spark-certificates-algorithms.ads`
- `spark-certificates-composite_sig.adb`
- `spark-certificates-composite_sig.ads`
- `spark-certificates-der.adb`
- `spark-certificates-der.ads`
- `spark-certificates-ocsp.adb`
- `spark-certificates-ocsp.ads`
- `spark-certificates-oid.ads`
- `spark-certificates-writer.adb`
- `spark-certificates-writer.ads`
- `spark-certificates-x509.adb`
- `spark-certificates-x509.ads`
- `spark-certificates.ads`

## Gestubbtes Subprogramm

`Request_Serial` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Request_Serial
     (Buf : Byte_Array; Serial : out Byte_Array; Serial_Len : out Natural; Ok : out Boolean)
   is

   begin
      null;
   end Request_Serial;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
