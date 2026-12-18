# syn_max_prefix_ghost

Synthetische Aufgabe (KI-generiert, Kickoff-Lauf 18.12.2026), Suite synthetic_medium_v1.

- Band: schwer
- Charakter: Maximum + erster Index mit 4 Loop-Invarianten (Kandidat in Range,
  Data(P)=M, M ist max des Praefix, strikt klein vor P).
- Post-Disjunktion: Position in 1..Last, Data(Position)=Maximum, Maximum=Max_Of (Ghost),
  forall J <= Last: <= Maximum, forall J < Position: < Maximum.
- Verwandt mit basic_sentinel (nur "erster Index des Maximums"), aber mit
  zusaetzlichem Praefix-Argument in der Post und Ghost-Modell Max_Of.
