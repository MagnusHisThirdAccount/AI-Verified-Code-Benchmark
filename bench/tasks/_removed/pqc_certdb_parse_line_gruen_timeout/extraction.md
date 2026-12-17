# Extraction: pqc_certdb_parse_line

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** pqc-composite-ca/src/spark-certificates-cert_db.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Parse_Line` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Closure

- `spark-crypto.ads`
- `spark.ads`
- `spark-certificates-cert_db.adb`
- `spark-certificates-cert_db.ads`
- `spark-certificates-der.adb`
- `spark-certificates-der.ads`
- `spark-certificates-oid.ads`
- `spark-certificates-x509.adb`
- `spark-certificates-x509.ads`
- `spark-certificates.ads`

## Gestubbtes Subprogramm

`Parse_Line` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Parse_Line (Line : String; R : out Cert_Record; Ok : out Boolean) is

   begin
      null;
   end Parse_Line;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
