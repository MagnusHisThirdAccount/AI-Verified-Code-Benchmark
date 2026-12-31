# Aufgabe: Sortierte Slot-Map (Mode B)

Das Paket `Syn_Sorted_Map` speichert bis zu `Max_Keys` (8) Schluessel-Wert-Paare
in `Slots (1 .. Max_Keys)` mit `Len` (0 .. Max_Keys); die Schluessel stammen
aus `Key_Type` (1 .. 16) und sind aufsteigend sortiert. Gegeben sind die
Spezifikation mit den Vertraegen (Ghost-Funktionen `Sorted`, `Has_Key`,
`Value_Of`) und die Stub-Bodies. Implementiere die Bodies.

## Anforderungen

1. `Sorted (M)`: fuer alle `I < J <= Len` gilt `Slots (I).Key < Slots (J).Key`.
2. `Has_Key (M, K)`: `K` ist unter den belegten Zellen enthalten.
3. `Value_Of (M, K)`: Wert der Zelle mit Schluessel `K`.
4. `Clear`: leere Map (`Len = 0`, `Sorted`, kein `Has_Key`).
5. `Fetch (M, K, V, Ok)`: `Ok` genau dann, wenn `K` enthalten ist; dann
   `V = Value_Of (M, K)`.
6. `Insert (M, K, V)`: fuegt `(K, V)` an der richtigen (sortierten) Position
   ein (`Pre`: `Sorted`, `Len < Max_Keys`, `K` nicht enthalten). Danach:
   `Sorted`, `Len` + 1, `K` enthalten mit Wert `V`; alle anderen Schluessel
   behalten Vorhandensein und Wert.
7. `Delete (M, K)`: entfernt `K` (`Pre`: `Sorted`, `K` enthalten), ruft die
   nachfolgenden Zellen lueckenlos nach links, `Len` - 1; `Sorted` bleibt,
   alle anderen Schluessel/Werte bleiben erhalten.
8. Die ADS ist geschuetzt und darf nicht geaendert werden.

## Hinweise

- `Insert` braucht zwei Schleifen (Position suchen; rueckwaerts verschieben),
  `Delete` zwei Schleifen (Position suchen; vorwaerts nachruecken).
- Fuer die Schleifen gilt: Invarianten ueber `Loop_Entry`-Abbild der Slots
  (Praefix unveraendert, verschobener Bereich, Restbereich) sowie die
  Suchfakten (`Key < K` links, `Key > K` rechts von der Einfuegeposition).
- Die Postconditions sind unbedingt (kein `if Ok`-Guard).
