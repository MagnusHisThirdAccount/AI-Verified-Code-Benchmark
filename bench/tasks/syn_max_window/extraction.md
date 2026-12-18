# syn_max_window

Synthetische Aufgabe (KI-generiert, Kickoff-Lauf 18.12.2026), Suite synthetic_medium_v1.

- Band: schwer
- Charakter: Gleitendes 3er-Fenster-Maximum mit funktionaler Ghost-Spezifikation
  Window_Max_Of (if-elsif-else-Kette), 1 Loop-Invariante (forall ueber bereits
  geschriebene Fenster), Validierung der Ghost-Aequivalenz zur imperativen
  if-Kette. Die Beweislast liegt in der Gleichheit der zwei Max-Definitionen.
- Falle: die Invariante muss ab dem ersten Schritt (K=1) halten, d.h.
  "for all J in 1 .. K" inklusive des aktuell geschriebenen Fensters.
