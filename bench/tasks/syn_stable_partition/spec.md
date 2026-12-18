# Aufgabe: Stabile Partition (Mode B)

Das Paket `Syn_Partition` definiert ein Array `Values` (Index 1 .. 16) und
die Ghost-Funktion `Is_Partitioned (Data, Last, Pivot, Cut)`:
alle Werte in `Data (1 .. Cut)` sind `<= Pivot`, alle nach `Cut` sind
`> Pivot`. Implementiere `Partition`.

## Anforderungen

1. `Cut` liegt in `0 .. Last`.
2. Nach der Prozedur gilt `Is_Partitioned (Data, Last, Pivot, Cut)`.
3. Die UAE (`syn_partition.ads`) ist geschuetzt und darf nicht geaendert
   werden. Die Ghost-Funktion `Is_Partitioned` ist fertig definiert.

## Hinweise

- Das Loesungsmuster ist Lomuto: ein Schreibzeiger `W` und ein Lesezeiger
  `R`, Tausch von `Data (W)` und `Data (R)` wenn `Data (R) <= Pivot`.
- Die Loop-Invarianten muessen die drei Bereiche tragen:
  `1 .. W` sind `<= Pivot`, `W + 1 .. R - 1` sind `> Pivot`, und `W <= R - 1`.
- Der Tausch inside der Schleife ist noetig, sonst stimmt die
  Zweiteilung nicht mehr (Lehre aus der Entwicklungsnotiz).
