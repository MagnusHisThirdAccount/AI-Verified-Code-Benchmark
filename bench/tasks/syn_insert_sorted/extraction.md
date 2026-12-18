# syn_insert_sorted

Synthetische Aufgabe (KI-generiert, Kickoff-Lauf 18.12.2026), Suite synthetic_medium_v1.

- Band: schwer
- Charakter: Insertion in ein sortiertes Praefix: while mit Loop_Variant (Decreases => P),
  4 Invarianten (Datenerhalt via Loop_Entry, Shift-Bereich, Schwellwertbereich),
  Post mit Disjunktion/for-all/for-some (X kommt vor).
- Falle: die Shift-Invariante muss den geschobenen Bereich P..Last an Data'Loop_Entry
  (J-1) koppeln, sonst verliert man den Praefix-Erhalt und die Post scheitert.
