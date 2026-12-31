# Extraction: ikev2_message_parse_header

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** ikev2/src/ikev2-message.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Parse_Header` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto.ads`
- `spark.ads`
- `ikev2-message.adb`
- `ikev2-message.ads`
- `ikev2-types.ads`
- `ikev2-wire.adb`
- `ikev2-wire.ads`
- `ikev2.ads`

## Gestubbtes Subprogramm

`Parse_Header` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Parse_Header (Buf : Byte_Buffer; H : out Header;
                           Err : out Error_Kind)
   is

   begin
      null;
   end Parse_Header;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
