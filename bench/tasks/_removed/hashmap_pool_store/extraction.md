# Extraction: hashmap_pool_store

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** hashmap/src/pools.ads + pools.adb (Generic Pools, basierend auf
Dross & Moy, "Abstract Software Specifications and Automatic Proof of
Refinement", 2016)

## Wie geschnitten

- pools.ads + pools.adb 1:1 aus dem Upstream (Spec inkl. Ghost-Modell
  `Model (Pool)` = Used-Map + Free-Sequenz; das ist Tobia's ground truth).
- **Nur genau EIN Subprogramm gestubbt** (s.u.); alle anderen Bodies inkl.
  der Lemma-Infrastruktur (Store_Lemma, Set_Lemma, Free_Lemma,
  Empty_Valid_Lemma) bleiben als bewaehrtes Beweisgeruest im Body.
- Mini-Instanz `Pool_Instance` (Cell_Index 1..16, Integer): Benchmark-
  Abweichung — GNATprove beweist generische Bodies pro Instanz; 16 Zellen
  statt 2**20 haelt die Beweiszeit im Benchmark-Massstab.
- gnat.adc: `pragma SPARK_Mode (On);` (Upstream-hashmap setzt Assertions
  auf Ignore — fuer den Benchmark muss die Vertragspruefung aktiv sein).

## Gestubbtes Subprogramm
- `Store`: Die drei konkreten Mutationzeilen entfernt (Index-Uebergabe,
  First-Weiterschalten, Zellbelegung); Store_Lemma-Aufruf + Ghost-Snapshot
  Old_Pool bleiben als Beweisgeruest. Option-1-Design: Der Agent lernt/im-
  plementiert imexisting verifizierten System, statt die ~70-Zeilen-Lemmas
  selbst zu rekonstruieren.

## Ripple-Effekt bei Generic-Instanziierung (AMBER-Konfiguration)

Der gestubbte Code bricht nicht nur den eigenen VC, sondern wellt durch die
generische Instanziierung: Unproved VCs entstehen zusaetzlich in pools.adb
(`Model (Pool)` haengt vom gestubbten Subprogramm ab) und in den instanziierten
SPARK-Containern. Deshalb listet `expected_stub_vcs` hier nicht nur die
Contract-Datei, sondern den vollen Ripple-Bereich. Das ist kein Schneidefehler:
GRUEN-Check zeigt, dass die Referenz alle diese VCs beweist — der Agent, der
den Stub korrekt fuellt, bringt alle gleichzeitig zum Schweigen.
