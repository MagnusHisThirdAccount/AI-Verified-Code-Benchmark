# Extraction: matrix_tls_wire_multi

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** matrix/src/spark-network-tls-wire.ads (+ Body) — Multi-Stub-Slice
(Prototyp 28.12.2026, manuell aus `matrix_tls_get_u16` abgeleitet; der
`slice-task`-CLI kann noch nicht mehrere Subprogramme gleichzeitig stubbeln).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Alle 15 oeffentlichen Prozeduren gestubbt** (Gruppe Reading / Writing /
  Poke): `Get_U8`, `Get_U16`, `Get_U24`, `Get_U32`, `Get_Bytes`, `Get_Span`,
  `Skip`, `Put_U8`, `Put_U16`, `Put_U24`, `Put_U32`, `Put_Bytes`, `Poke_U8`,
  `Poke_U16`, `Poke_U24` — je Skelett-Body (`null;`) statt Original
  (`slice_task._make_skeleton`). Die drei Inline-Hilfsfunktionen in der Spec
  (`Valid_Wire_Buffer`, `Remaining`, `Consumed`) bleiben unveraendert.
- `files/`-Body: 113 Zeilen Skelett; `solution/`-Body: 213 Zeilen → der Agent
  muss ~100 Zeilen Ada (8–18 Z. pro Prozedur) wiederherstellen.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: `spark-network-tls-wire.ads` (AMBER: 15 unproved,
  genau einer pro Stub).

## Closure

- `spark-crypto.ads`
- `spark.ads`
- `spark-network-tls-types.ads`
- `spark-network-tls-wire.adb`
- `spark-network-tls-wire.ads`
- `spark-network-tls.ads`
- `spark-network.ads`

## TaskCI (Kalt-Messung 28.12.2026)

- GRUEN: 168 proved, 0 unproved, compile ok (kalt ~9 s)
- AMBER: 45 proved, 15 unproved, no_checks=False, compile ok
- status: approved

## Besonderheiten

- Multi-Stub: 15 Vertraege gleichzeitig; Beweismuster ist der „sticky
  cursor" (Ok-Flag + Remaining-Bedingung in Post), Big-Endian-Wire-Codec
  nach RFC 8446, Schleifen in `Get_Bytes`/`Put_Bytes` brauchen je eine
  `Loop_Invariant`.
- Fuer die Frontier-Suite (`frontier_v1`) angelegt; Similarity gegen die
  Einzel-Tasks der `matrix_tls_*`-Familie ist hoch (gleiche Datei/Closure) —
  als eigenes Frontier-Band bewusst akzeptiert.

## TODO (manuell)

- [ ] `slice-task` um Multi-Stub erweitern (mehrere `--subprogram` bzw. Liste).
- [ ] Similarity-Regel fuer Frontier-Tasks klaeren (nur gegen Hard-Suite).
- [ ] Plausible Falsch-Mutation / broken_solution optional.
- [ ] Kalibrierlauf Opus + Glimmer (laeuft 28.12.).
