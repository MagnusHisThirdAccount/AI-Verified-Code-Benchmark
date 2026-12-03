# Extraction: hashmap_fnv64

**Upstream:** experimental-agentic-verified-software @ abc5a47 ("Add License")
**Quelldateien:** hashmap/src/fnv_1a_64.ads + fnv_1a_64.adb

## Wie geschnitten

- Package FNV_1A_64 aus dem hashmap-Projekt übernommen; Implementierung
  (Solution-Body incl. Loop-Invariante) ist der Original-Algorithmus.
- `function Hash (Item : String)` entfernt (Original nutzt `Import`/Address-
  Trick mit SPARK_Mode => Off — nicht beweisbar, würde TaskCI verzerren).
- **gnat.adc ersetzt:** Upstream ignoriert Assertions (`Post => Ignore` u.a.);
  damit wäre die funktionale Post wirkungslos und jeder Body (auch der Stub)
  formal "grün" (Vakuum). Task-ADC ist `pragma SPARK_Mode (On);`.
- **Index-Typ:** Byte_Array nutzt eigenen `Byte_Index is range 1 .. 2**12`
  statt Storage_Offset — Bounds-Arithmetik der Rekursion bleibt sonst
  unbeweisbar (Universal-Integer-Konflikte, Prover-Timeouts).

## Bewusste Benchmark-Abweichung (wichtig!)

Der Upstream-Spec hat **keine Contracts auf Hash** — der Original-Code ist
grün, aber VC-technisch leer (jeder Body, auch `return Basis`, wäre formal
korrekt). Für den Benchmark wurde der Spec daher **erweitert**:

- `FNV_1a` als rekursive Ghost-Expression-Function (funktionales Modell,
  vorwärts über die Bytes),
- `FNV_1a_Total` mit Leerfall,
- `Post => Hash'Result = FNV_1a_Total (Bytes)`.

Die Referenzlösung braucht dafür eine Loop-Invariante
(`Result = FNV_1a (Bytes, I - 1)`) — ohne sie stößt der Prover in Timeouts.
Das ist der bewusste Schwierigkeitskern des Tasks: Der Agent muss die
Invariante selbst finden.

Erste Iteration mit reinem Storage_Array + Slice-Rekursion scheiterte an
Prover-Timeouts (kann in der Thesis als Fallstudie dienen: "funktionale
Specs auf unbegrenzten Indizes sind automatisiert schwer beweisbar").

## Reproduktion

```
cd experimental-agentic-verified-software && git checkout abc5a47
# fnv_1a_64.{ads,adb} + Upstream-Compiler-Switches; Spec-Erweiterung s.o.
```
