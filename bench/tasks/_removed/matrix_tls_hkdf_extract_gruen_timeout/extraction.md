# Extraction: matrix_tls_hkdf_extract

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** matrix/src/spark-network-tls-hkdf.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Extract` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Closure

- `spark-crypto-hmac.adb`
- `spark-crypto-hmac.ads`
- `spark-crypto-sha2.adb`
- `spark-crypto-sha2.ads`
- `spark-crypto.ads`
- `spark.ads`
- `spark-network-tls-hkdf.adb`
- `spark-network-tls-hkdf.ads`
- `spark-network-tls-types.ads`
- `spark-network-tls.ads`
- `spark-network.ads`

## Gestubbtes Subprogramm

`Extract` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Extract
     (Salt : Byte_Buffer; IKM : Byte_Buffer; PRK : out Hash_Output)
   is

   begin
      null;
   end Extract;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
