# Extraction: ssh_channels_exec_run_command

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** ssh_server/src/ssh-transport-channels-exec.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Run_Command` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `ssh-transport-channels-exec.adb`
- `ssh-transport-channels-exec.ads`
- `ssh-transport-channels.ads`
- `ssh-transport.ads`
- `ssh.ads`

## Gestubbtes Subprogramm

`Run_Command` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Run_Command
     (Command : String;
      Output  : out Ada.Streams.Stream_Element_Array;
      Last    : out Ada.Streams.Stream_Element_Offset;
      Status  : out Integer)
   is

   begin
      null;
   end Run_Command;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
