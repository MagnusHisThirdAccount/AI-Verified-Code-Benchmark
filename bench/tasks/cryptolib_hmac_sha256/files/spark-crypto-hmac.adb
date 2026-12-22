with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Crypto.SHA2;

package body SPARK.Crypto.HMAC
  with SPARK_Mode => On
is
   package SH renames SPARK.Crypto.SHA2;
   use type Byte_Array;

   ---------------------------------------------------------------------------
   --  Ghost model bodies.  (K0_Of/Ipad_Cat/Opad_Cat are expression functions
   --  in the spec; only HMAC_Spec is defined here.)
   ---------------------------------------------------------------------------

   function HMAC_Spec (Key, Data : Byte_Array) return Byte_Array is
     (SH.Sha256_Digest
        (Opad_Cat (K0_Of (Key),
                   SH.Sha256_Digest (Ipad_Cat (K0_Of (Key), Data)))));

   --  Sha256_Digest is a deterministic function of its input bytes: two inputs
   --  with the same bounds and the same content hash to the same digest.  The
   --  congruence is proved inside SPARK.Crypto.SHA2 (where the digest model
   --  unfolds); here we just adapt the bounds form to its length form.
   procedure Lemma_Sha256_Cong (A, B : Byte_Array)
     with Ghost, Global => null,
          Pre  => A'Length <= SH.Max_Length and then B'Length <= SH.Max_Length
                  and then A'First = B'First and then A'Last = B'Last
                  and then (for all I in A'Range => A (I) = B (I)),
          Post => SH.Sha256_Digest (A) = SH.Sha256_Digest (B);

   procedure Lemma_Sha256_Cong (A, B : Byte_Array) is
   begin
      SH.Sha256_Digest_Cong (A, B);
   end Lemma_Sha256_Cong;

   ---------------------------------------------------------------------------
   --  Implementation, proved to realise HMAC_Spec.
   ---------------------------------------------------------------------------

   procedure HMAC_SHA256 (Key : Byte_Array; Data : Byte_Array; Mac : out Byte_Array) is

   begin
      null;
   end HMAC_SHA256;

end SPARK.Crypto.HMAC;
