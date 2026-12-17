# Extraction: ssh_vaultstore_fill

**Upstream:** experimental-agentic-verified-software @ abc5a47
**Quelle:** ssh_server/src/ssh-session_vault-store.ads (+ Body) — halbautomatisch geschnitten
mit `bench.cli slice-task` (M8).

## Wie geschnitten

- Closure automatisch aufgeloest (with-Ketten, Parent-Units), Dateien 1:1
  aus dem Upstream kopiert: Spec inkl. Contracts = Tobias' ground truth.
- **Genau ein Subprogramm gestubbt:** `Fill` — Skelett-Body statt
  Original (Details unten); alle anderen Bodies bleiben als bewaehrtes
  Beweisgeruest 1:1 drin.
- `gnat.adc`: `pragma SPARK_Mode (On);`
- `expected_stub_vcs`: aus dem gemessenen AMBER-Run kalibriert, nicht geraten.

## Aehnlichkeits-Gate (M14)

nicht ausgefuehrt (keine Vergleichsbasis oder deaktiviert).

## Closure

- `spark-crypto-aes.adb`
- `spark-crypto-aes.ads`
- `spark-crypto-aes_ctr.adb`
- `spark-crypto-aes_ctr.ads`
- `spark-crypto-aes_ctr_model.adb`
- `spark-crypto-aes_ctr_model.ads`
- `spark-crypto-aes_model.adb`
- `spark-crypto-aes_model.ads`
- `spark-crypto-curve25519.adb`
- `spark-crypto-curve25519.ads`
- `spark-crypto-ed25519.adb`
- `spark-crypto-ed25519.ads`
- `spark-crypto-hmac.adb`
- `spark-crypto-hmac.ads`
- `spark-crypto-ml_kem.adb`
- `spark-crypto-ml_kem.ads`
- `spark-crypto-random.adb`
- `spark-crypto-random.ads`
- `spark-crypto-sha2.adb`
- `spark-crypto-sha2.ads`
- `spark-crypto-sha3.adb`
- `spark-crypto-sha3.ads`
- `spark-crypto-x25519.adb`
- `spark-crypto-x25519.ads`
- `spark-crypto-x25519_model.ads`
- `spark-crypto.ads`
- `spark.ads`
- `ssh-crypto.adb`
- `ssh-crypto.ads`
- `ssh-session_vault-store.adb`
- `ssh-session_vault-store.ads`
- `ssh-session_vault.adb`
- `ssh-session_vault.ads`
- `ssh-transport-handshake.adb`
- `ssh-transport-handshake.ads`
- `ssh-transport-key_derivation.adb`
- `ssh-transport-key_derivation.ads`
- `ssh-transport.ads`
- `ssh-types.adb`
- `ssh-types.ads`
- `ssh.ads`

## Gestubbtes Subprogramm

`Fill` — Original-Body entfernt, ersetzt durch:

```ada
   procedure Fill (Shared, Hash, SessID : Byte_Array; K_As_String : Boolean) is

   begin
      null;
   end Fill;
```

## TODO (manuell)

- [ ] Plausible Falsch-Mutation des Stubs statt Skelett (z.B. Endianness
      drehen, Off-by-one) — danach TaskCI erneut: AMBER muss weiterhin
      unproved VCs zeigen, GRUEN unberuehrt.
- [ ] broken_solution/ anlegen (andersartige Falschloesung) fuer ROT.
- [ ] Schwierigkeit bewerten (VC-Anzahl vs. Pool-Tasks kalibrieren).
- [ ] DOKU.md-Eintrag.
