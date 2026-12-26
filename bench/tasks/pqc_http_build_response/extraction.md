# Extraction: pqc_http_build_response

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** pqc-composite-ca/src/spark-certificates-http.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Build_Response` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto.ads`
- `spark.ads`
- `spark-certificates-http.adb`
- `spark-certificates-http.ads`
- `spark-certificates.ads`

## Gestubbtes Subprogramm

`Build_Response` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Build_Response
     (Code    : Status_Code;
      Kind    : Content_Kind;
      Payload : Byte_Array;
      Out_Buf : out Byte_Array;
      Last    : out Natural;
      Ok      : out Boolean)
   is

   begin
      null;
   end Build_Response;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
