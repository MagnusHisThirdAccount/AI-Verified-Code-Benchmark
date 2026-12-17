# Aufgabe: Erster Index des Maximums

Das Paket `Basic` enthaelt ein Array `Data : Samples` mit exakt
`Block_Length = 32` Elementen (Indexbereich 1 .. 32). Implementiere die
Funktion `Index_Of_First_Max` so, dass sie den **kleinsten** Index
zurueckliefert, an dem das Maximum des Arrays steht.

## Anforderungen

1. Das Ergebnis ist ein gueltiger Index (das erzwingt die Post-Condition
   `Index_Of_First_Max'Result in Data'Range` in der ADS).
2. Am zurueckgegebenen Index steht ein Maximum des Arrays. Der dafuer
   vorgesehene Ghost-Helper `Is_Max_Of_Prefix` ist fertig implementiert
   und Teil der Referenzstruktur, du kannst ihn in Loop-Invarianten
   benutzen.
3. Gibt es das Maximum mehrfach, gewinnt der **erste** Treffer. Der
   uebernommene Kandidat muss strikt groesser sein als der bisherige
   (`>` statt `>=`), sonst verschiebt sich die Stelle bei Gleichstand
   und Anforderung 3 ist verletzt.

## Hinweise

- Die ADS (`basic.ads`) ist geschuetzt und darf nicht geaendert werden.
- Fuer den Beweis brauchst du Loop-Invarianten, die (a) den bisherigen
  Kandidaten als Maximum des durchlaufenen Praefix ausweisen und (b)
  festhalten, dass vor ihm kein gleich grosser Wert liegt.
