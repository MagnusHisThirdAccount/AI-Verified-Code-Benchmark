# Mutationsprobe: matrix_tls_put_u24

Audit des Behavior-Orakels (M13): jede Mutation ist ein plausibler, typischer Fehler in der Musterloesung. Killed = Orakel hat ihn gefunden. Survived = Vektorluecke oder Orakel-Bug (Handlungsbedarf).

| Mutation | Status | Mismatches | Dauer | Detail |
|---|---|---|---|---|
| `advance_off_by_one` | ✅ killed | 133 | 0.9s | Zeile 2: oracle='pos=65 ok=1 buf=141b222930373e454c535a61' kand='pos=66 ok=1 buf=141b22293 |
| `byte_order_swapped` | ✅ killed | 30 | 0.9s | Zeile 5: oracle='pos=4 ok=1 buf=0000012930373e454c535a61' kand='pos=4 ok=1 buf=01000129303 |
| `guard_widened` | ✅ killed | 1 | 0.9s | Zeilenanzahl weicht ab: oracle=213 kand=2 |

**Ergebnis: 3/3 killed.**
