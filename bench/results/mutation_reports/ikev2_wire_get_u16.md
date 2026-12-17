# Mutationsprobe: ikev2_wire_get_u16

Audit des Behavior-Orakels (M13): jede Mutation ist ein plausibler, typischer Fehler in der Musterloesung. Killed = Orakel hat ihn gefunden. Survived = Vektorluecke oder Orakel-Bug (Handlungsbedarf).

| Mutation | Status | Mismatches | Dauer | Detail |
|---|---|---|---|---|
| `advance_off_by_one` | ✅ killed | 191 | 1.0s | Zeile 1: oracle='fn=get_u16 v=141b pos=4 ok=1 tail=141b222930373e45' kand='fn=get_u16 v=14 |
| `byte_order_swapped` | ✅ killed | 191 | 1.0s | Zeile 1: oracle='fn=get_u16 v=141b pos=4 ok=1 tail=141b222930373e45' kand='fn=get_u16 v=1b |
| `guard_widened` | ✅ killed | 2 | 1.0s | Zeile 5: oracle='fn=get_u16 v=0000 pos=64 ok=0 tail=141b222930373e45' kand='EXC fn=get_u16 |

**Ergebnis: 3/3 killed.**
