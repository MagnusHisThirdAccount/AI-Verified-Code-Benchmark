# Aufgabe: Gebundene Map mit interner Slot-Tabelle (Mode B)

Das Paket `Syn_Bounded_Map` speichert bis zu `Max_Keys` (8) Schluessel-Wert-Paare
in einem kompakten Array `Slots (1 .. Max_Keys)` von `(Key, Val)`-Zellen und
einer Laenge `Len` (0 .. Max_Keys). Die Schluessel muessen eindeutig sein
(Ghost-Praedikat `Unique`).

Gegeben sind nur die Spezifikation (`syn_bounded_map.ads`) mit den Vertraegen
der drei Ghost-Funktionen (`Unique`, `Has_Key`, `Value_Of`) und der vier
Operationen sowie die Stub-Bodies. Implementiere die Bodies.

## Anforderungen

1. `Unique (M)`: die belegten Zellen `1 .. Len` haben paarweise verschiedene
   Schluessel.
2. `Has_Key (M, K)`: `K` kommt unter den belegten Zellen vor.
3. `Value_Of (M, K)`: Wert der Zelle mit Schluessel `K` (nur sinnvoll unter
   `Unique`; liefert den Wert der passenden Zelle).
4. `Clear (M)`: leere Map (`Len = 0`, keine Schluessel, `Unique`).
5. `Fetch (M, K, V, Ok)`: `Ok` genau dann, wenn `K` vorhanden ist; dann ist
   `V` der zugehoerige Wert.
6. `Insert (M, K, V)`: haengt `(K, V)` an Position `Len + 1` an (`Pre`:
   `Len < Max_Keys` und `K` nicht vorhanden). Danach: `Unique`, `Len` um eins
   groesser, `K` vorhanden mit Wert `V`; fuer alle anderen Schluessel bleiben
   Vorhandensein und Werte unveraendert.
7. `Delete (M, K)`: entfernt `K` (`Pre`: `K` vorhanden), rueckt die restlichen
   Zellen lueckenlos nach links, `Len` um eins kleiner; `Unique` bleibt,
   alle anderen Schluessel/Werte bleiben unveraendert.
8. Die ADS ist geschuetzt und darf nicht geaendert werden.

## Hinweise

- Die Ghost-Funktionen haben Vertraege (Post) in der Spec; ihre Bodies
  muessen diese Vertraege erfuellen. `Has_Key` und `Unique` lassen sich als
  Ausdrucksfunktionen schreiben, `Value_Of` braucht eine Schleife.
- `Delete` braucht zwei Schleifen (Position suchen, dann links-verschieben)
  mit Invarianten ueber das `Loop_Entry`-Abbild der Slots.
- Die Postconditions der Operationen sind unbedingt (kein `if Ok`-Guard):
  jede der vier Operationen erzeugt eigene Beweispflichten.
