# Aufgabe: Laengster gleicher Lauf (Mode B)

Das Paket `Syn_Longest_Run` definiert ein Array `Values` mit Indexbereich
1 .. Max_Size (16) und einen Ghost-Helper `Has_Run (Data, Last, Len)`.
Implementiere die Prozedur `Longest_Run`.

## Anforderungen

1. `Best_Len` ist die Laenge des **laengsten** Laufs gleicher Werte im
   Praefix `Data (1 .. Last)`; `Best_Start` ist der Startindex dieses Laufs.
   `Best_Len` liegt in 1 .. Last, `Best_Start` in 1 .. Last - Best_Len + 1.
2. Am zurueckgegebenen Start gilt: alle Werte bis `Best_Start + Best_Len - 1`
   sind gleich (`Data (J) = Data (Best_Start)`).
3. Es gibt keinen laengeren Lauf: fuer jedes `L` in 1 .. Last mit
   `Has_Run (Data, Last, L)` gilt `L <= Best_Len`.
4. Die ADS (`syn_longest_run.ads`) ist geschuetzt und darf nicht geaendert
   werden. Der Ghost-Helper `Has_Run` ist fertig definiert.

## Hinweise

- Fuehre mit einem Zweizeiger-Scan: `Cur_Len` / `Cur_Start` fuer den aktuell
  laufenden Block, `Best` / `B_Start` fuer das bisherige Optimum.
- Achte auf die Indexkopplung `Cur_Start + Cur_Len - 1 = I - 1` vor dem
  Schleifenschritt (I ist die aktuell zu lesende Position).
- Die Loop-Invarianten muessen die Maximalitaet ueber alle bereits
  gesehenen Laeufe festschreiben.
