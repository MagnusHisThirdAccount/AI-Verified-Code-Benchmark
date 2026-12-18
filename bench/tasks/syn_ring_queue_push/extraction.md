# syn_ring_queue_push

Synthetische Aufgabe (KI-generiert, Kickoff-Lauf 18.12.2026), Suite synthetic_medium_v1.

- Band: mittel-schwer (Ringpuffer-Grundfall: modularer Index, Count-Invariante,
  Post mit if-then-else-Disjunktion).
- Charakter: 1-Zeilen-Operation, aber mit Slot_Type (0..7), Wrap-around
  (if Tail = Capacity-1 then 0 else Tail+1), Count-Schranke.
- Falle: modulo-Ring-Grenze muss in der Postnacht gewuerdigt werden
  (Count <= Capacity); die if-then-else-Konstruktion loest den Wraparound
  overflow-frei.
