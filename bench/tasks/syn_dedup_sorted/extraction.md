# syn_dedup_sorted

Synthetische Aufgabe (KI-generiert, Kickoff-Lauf 18.12.2026), Suite synthetic_medium_v1.

- Band: schwer
- Charakter: In-place-Dedup eines sortierten Arrays mit Lesepointer R und
  Schreibpointer W (Zweizeiger-Muster), 5 Loop-Invarianten (W <= R, Strictness,
  Loop_Entry-Erhalt, letzter gelesener Wert = Data (W)).
- Falle: die Invariante Data (W) = Data'Loop_Entry (R) ist der Kern der
  Duplikaterkennung; ohne sie ist die Strictness nicht zu halten.
