# Mutationsprobe: ikev2_wire_put_u16

Audit des Behavior-Orakels (M13): jede Mutation ist ein plausibler, typischer Fehler in der Musterloesung. Killed = Orakel hat ihn gefunden. Survived = Vektorluecke oder Orakel-Bug (Handlungsbedarf).

| Mutation | Status | Mismatches | Dauer | Detail |
|---|---|---|---|---|
| `advance_off_by_one` | ✅ killed | 191 | 1.0s | Zeile 1: oracle='fn=put_u16 pos=4 ok=1 tail=0001222930373e45' kand='fn=put_u16 pos=5 ok=1  |
| `byte_order_swapped` | ✅ killed | 30 | 1.0s | Zeile 1: oracle='fn=put_u16 pos=4 ok=1 tail=0001222930373e45' kand='fn=put_u16 pos=4 ok=1  |

**Ergebnis: 2/2 killed.**
