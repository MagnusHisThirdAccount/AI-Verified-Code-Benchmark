# Extraction: matrix_parse_messages

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** matrix/src/spark-network-matrix.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Parse_Messages` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto.ads`
- `spark.ads`
- `spark-json-documents.adb`
- `spark-json-documents.ads`
- `spark-json-escape.adb`
- `spark-json-escape.ads`
- `spark-json-lexer.adb`
- `spark-json-lexer.ads`
- `spark-json-numbers.adb`
- `spark-json-numbers.ads`
- `spark-json-parser.adb`
- `spark-json-parser.ads`
- `spark-json-writer.adb`
- `spark-json-writer.ads`
- `spark-json.ads`
- `spark-network-matrix.adb`
- `spark-network-matrix.ads`
- `spark-network-tls-types.ads`
- `spark-network-tls.ads`
- `spark-network.ads`

## Gestubbtes Subprogramm

`Parse_Messages` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Parse_Messages
     (Body_Text : String;
      Msgs      : out Msg_List;
      Ok        : out Boolean)
   is

   begin
      null;
   end Parse_Messages;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
