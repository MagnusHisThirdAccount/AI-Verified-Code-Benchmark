# Extraction: matrix_tls_parse_certificate_chain

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** matrix/src/spark-network-tls-handshake.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Parse_Certificate_Chain` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto.ads`
- `spark.ads`
- `spark-network-tls-handshake.adb`
- `spark-network-tls-handshake.ads`
- `spark-network-tls-types.ads`
- `spark-network-tls-wire.adb`
- `spark-network-tls-wire.ads`
- `spark-network-tls.ads`
- `spark-network.ads`

## Gestubbtes Subprogramm

`Parse_Certificate_Chain` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Parse_Certificate_Chain
     (Msg   : Byte_Buffer;
      Certs : out Cert_Span_Array;
      Count : out Natural;
      Err   : out Error_Kind)
   is

   begin
      null;
   end Parse_Certificate_Chain;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
