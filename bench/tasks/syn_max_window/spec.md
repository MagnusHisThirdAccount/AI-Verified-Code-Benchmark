# Aufgabe: 3er-Fenster-Maximum (Mode B)

Das Paket `Syn_Max_Window` definiert ein Array `Values` (Index 1 .. 16) und
die Ghost-Funktion `Window_Max_Of (Data, K)` = Maximum von
`Data (K), Data (K + 1), Data (K + 2)`. Implementiere `Window_Max`.

## Anforderungen

1. `Len = Last - 2`.
2. Fuer alle `K` in 1 .. Last - 2 gilt:
   `Out_Arr (K) = Window_Max_Of (Data, K)`.
3. Die ADS (`syn_max_window.ads`) ist geschuetzt und darf nicht geaendert
   werden. Die Ghost-Funktion `Window_Max_Of` ist fertig definiert.

## Hinweise

- Die Prozedur durchlaeuft die Fenster mit einem for-Loop und berechnet das
  Maximum der drei Werte jeweils mit zwei if-Vergleichen.
- Die Loop-Invariante muss fuer alle bereits geschriebenen Fenster
  `Out_Arr (J) = Window_Max_Of (Data, J)` festhalten (obere Grenze
  inklusive des aktuellen Fensters).
- Die Gleichheit der Ghost-Spezifikation mit der imperativen if-Kette ist
  der Kern der Beweislast.
