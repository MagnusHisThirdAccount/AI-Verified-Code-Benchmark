# Aufgabe: Gebundener Stapel mit internem Array (Mode B)

Das Paket `Syn_Bounded_Stack` ist ein Stapel (LIFO) mit hoechstens `Max_Depth`
(8) Werten vom Typ `Value_Type` (1 .. 20) in `Data (1 .. Max_Depth)` und einer
`Depth`. Gegeben sind die Spezifikation mit den Vertraegen (inkl. der
Ghost-Funktion `Contains`) sowie die Stub-Bodies. Implementiere die Bodies.

## Anforderungen

1. `Contains (S, V)` ist genau dann wahr, wenn `V` in den belegten Zellen
   `Data (1 .. Depth)` vorkommt.
2. `Clear`: leerer Stapel (`Depth = 0`, kein `Contains`).
3. `Push (S, V)`: legt `V` oben drauf (`Pre`: `Depth < Max_Depth`), `Depth`
   steigt um eins; alle unteren Zellen bleiben unveraendert; danach gilt fuer
   jeden Wert `W`: `Contains (S, W)` genau dann, wenn er vorher enthalten war
   oder `W = V` ist.
4. `Pop (S, V)`: liefert den obersten Wert und verringert `Depth` (`Pre`:
   `Depth > 0`); die unteren Zellen bleiben unveraendert.
5. `Peek (S, V)`: liefert den obersten Wert, ohne den Stapel zu aendern.
6. Die ADS ist geschuetzt und darf nicht geaendert werden.

## Hinweise

- Die Operationen sind kurz, aber die Postconditions enthalten Quantoren
  ueber Zellen und Werte; die Bodies muessen exakt passen (Reihenfolge der
  Zuweisungen an `Depth`/`Data` beachten, damit die Indizes gueltig bleiben).
- `Contains` laesst sich als Ausdrucksfunktion mit `for some` schreiben.
