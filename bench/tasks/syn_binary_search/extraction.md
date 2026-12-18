# syn_binary_search

Synthetische Aufgabe (KI-generiert, Kickoff-Lauf 18.12.2026), Suite synthetic_medium_v1.

- Band: schwer
- Charakter: Lower-Bound per Binaersuche (while-Schleife, Loop_Variant, 4 Invarianten),
  Post mit Disjunktion (if-then-else auf Ergebnis) und for-all.
- Falle: Mid-Berechnung overflow-sicher (Lo + (Hi-Lo)/2), Invarianten brauchen
  die Prefix-Aussage "alles vor Lo ist < X" UND die Suffix-Aussage "Hi zeigt >= X".
- Nachfertigung: Is_Sorted als Quantor-Ghost liefert die Monotonie fuer den Beweis.
