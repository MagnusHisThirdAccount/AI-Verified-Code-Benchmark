--  The composite signature combiner for id-MLDSA65-Ed25519-SHA512
--  (draft-ietf-lamps-pq-composite-sigs-19 §3.3).
--
--  Verify is TOTAL and never raises: it returns False on any wrong-length input
--  and otherwise reports the AND of the two component verifications over the
--  message representative
--     M' = Prefix || Label || len(ctx) || ctx || SHA512(Message)
--  with the ML-DSA-65 component taking ctx = Label and the Ed25519 component
--  taking M' directly.  Reuses the AoRTE-proven SPARK.Crypto primitives.

package SPARK.Certificates.Composite_Sig
  with SPARK_Mode => On
is
   --  Component and composite serialized sizes (draft Appendix A).
   MLDSA_PK_Len      : constant := 1952;
   MLDSA_SK_Len      : constant := 4032;  --  ML-DSA-65 Private_Key_Length
   MLDSA_Sig_Len     : constant := 3309;
   Ed_PK_Len         : constant := 32;
   Ed_Seed_Len       : constant := 32;
   Ed_Sig_Len        : constant := 64;
   Composite_PK_Len  : constant := MLDSA_PK_Len + Ed_PK_Len;    --  1984
   Composite_Sig_Len : constant := MLDSA_Sig_Len + Ed_Sig_Len;  --  3373

   --  Well-sized-key predicates, so callers' contracts read e.g.
   --  `Is_SK (SK) and then Is_Ed_Seed (Ed_Seed)` instead of repeating the
   --  `'Length = ..._Len` length checks at every signing entry point.
   function Is_SK      (B : Byte_Array) return Boolean is (B'Length = MLDSA_SK_Len);
   function Is_Ed_Seed (B : Byte_Array) return Boolean is (B'Length = Ed_Seed_Len);
   function Is_PK      (B : Byte_Array) return Boolean is (B'Length = Composite_PK_Len);
   function Is_Sig     (B : Byte_Array) return Boolean is (B'Length = Composite_Sig_Len);

   --  Upper bound on the message we pre-hash (a TBSCertificate is < 64 KiB).
   Max_Message : constant := SPARK.Certificates.Max_Object;

   --  True iff the composite signature is valid: PK and Sig have the exact
   --  composite lengths AND both component signatures verify over M'.
   --  Accepts arbitrary array bounds (X.509 spans are not 1-based); inputs are
   --  rebased internally.  Total; never raises.
   function Verify
     (PK      : Byte_Array;
      Message : Byte_Array;
      Sig     : Byte_Array;
      Ctx     : Byte_Array) return Boolean
     with Global => null,
          Pre => Message'Length <= Max_Message and then Ctx'Length <= 255;

   --  Produce a composite signature over Message with application context Ctx,
   --  using the ML-DSA-65 secret key and the Ed25519 seed.  Rnd is the 32-byte
   --  ML-DSA hedging randomness (all-zero ⇒ deterministic).  Ok is False only
   --  on the (negligible) ML-DSA rejection-loop exhaustion.  Total; never raises.
   procedure Sign
     (MLDSA_SK : Byte_Array;
      Ed_Seed  : Byte_Array;
      Message  : Byte_Array;
      Ctx      : Byte_Array;
      Rnd      : Byte_Array;
      Sig      : out Byte_Array;
      Ok       : out Boolean)
     with Global => null,
          Pre => Is_SK (MLDSA_SK)
                 and then Is_Ed_Seed (Ed_Seed)
                 and then Rnd'Length = 32
                 --  Sig is OUT: constrain its bounds only ('Length), not its value
                 --  (a predicate call would read the uninitialized array).
                 and then Sig'Length = Composite_Sig_Len
                 and then Sig'First = 1
                 and then Message'Length <= Max_Message
                 and then Ctx'Length <= 255;

end SPARK.Certificates.Composite_Sig;
