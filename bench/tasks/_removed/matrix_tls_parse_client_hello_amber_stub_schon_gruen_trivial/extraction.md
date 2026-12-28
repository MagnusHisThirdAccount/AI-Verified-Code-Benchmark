# Extraction: matrix_tls_parse_client_hello

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** matrix/src/spark-network-tls-handshake.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Parse_Client_Hello` — Skelett-Body statt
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

`Parse_Client_Hello` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Parse_Client_Hello (Msg : Byte_Buffer; CH : out Client_Hello) is

   begin
      null;
   end Parse_Client_Hello;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
