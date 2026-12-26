# Extraction: ssh_types_encode_mpint

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** ssh_server/src/ssh-types.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Encode_Mpint` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `ssh-types.adb`
- `ssh-types.ads`
- `ssh.ads`

## Gestubbtes Subprogramm

`Encode_Mpint` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Encode_Mpint (Value : Ada.Streams.Stream_Element_Array;
                            Buffer : in out Stream_Element_Array;
                            Offset : in out Stream_Element_Offset) is

   begin
      null;
   end Encode_Mpint;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
