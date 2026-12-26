# Extraction: ssh_transport_kex_encode_kexinit

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** ssh_server/src/ssh-transport-kex.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Encode_KEXINIT` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `ssh-transport-kex.adb`
- `ssh-transport-kex.ads`
- `ssh-transport.ads`
- `ssh-types.adb`
- `ssh-types.ads`
- `ssh.ads`

## Gestubbtes Subprogramm

`Encode_KEXINIT` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Encode_KEXINIT (Cookie : Stream_Element_Array;
                             Payload : out Stream_Element_Array;
                             Last : out Stream_Element_Offset) is

   begin
      null;
   end Encode_KEXINIT;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
