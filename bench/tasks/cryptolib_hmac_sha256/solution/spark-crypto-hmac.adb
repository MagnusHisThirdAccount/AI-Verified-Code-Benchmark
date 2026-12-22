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
      Ipad : constant Byte := 16#36#;
      Opad : constant Byte := 16#5C#;

      --  The Block_Size-byte padded key K0.  Trailing bytes stay zero, which is
      --  exactly the RFC 2104 zero-padding, so the initialization has effect.
      K0 : Byte_Array (1 .. Block_Size) := (others => 0);

      Inner_Digest : Byte_Array (1 .. 32);
   begin
      --  Step 1: derive K0.  Keys longer than the block are hashed first
      --  (leaving bytes 33..64 as the zero padding); shorter keys are copied.
      if Key'Length > Block_Size then
         SH.SHA256 (Key, K0 (1 .. 32));
         pragma Assert
           (for all J in 1 .. 32 => K0 (J) = SH.Sha256_Digest (Key) (J));
         pragma Assert (for all J in 33 .. 64 => K0 (J) = 0);
      else
         for I in 1 .. Key'Length loop
            K0 (I) := Key (Key'First + (I - 1));
            pragma Loop_Invariant
              (for all J in 1 .. I => K0 (J) = Key (Key'First + (J - 1)));
            pragma Loop_Invariant
              (for all J in I + 1 .. 64 => K0 (J) = 0);
         end loop;
      end if;

      --  K0 is the model's K0_Of(Key) (verify per byte, then by extensionality).
      for I in K0'Range loop
         pragma Assert (K0 (I) = K0_Byte (Key, I - 1));
         pragma Assert (K0 (I) = K0_Of (Key) (I));
         pragma Loop_Invariant (for all M in 1 .. I => K0 (M) = K0_Of (Key) (M));
      end loop;
      pragma Assert (K0 = K0_Of (Key));

      --  Step 2: inner hash over (K0 xor ipad) || Data.
      declare
         Inner_Input : Byte_Array (1 .. Block_Size + Data'Length) := (others => 0);
      begin
         for I in Inner_Input'Range loop
            if I <= Block_Size then
               Inner_Input (I) := K0 (I) xor Ipad;
            else
               Inner_Input (I) := Data (Data'First + (I - Block_Size - 1));
            end if;
            pragma Loop_Invariant
              (for all J in 1 .. I =>
                 (if J <= Block_Size then Inner_Input (J) = (K0 (J) xor Ipad)
                  else Inner_Input (J) = Data (Data'First + (J - Block_Size - 1))));
         end loop;
         --  Match the model's inner input byte-by-byte (loop for the per-J case).
         for J in Inner_Input'Range loop
            pragma Assert (K0'First = 1);
            pragma Assert (Inner_Input (J) = Ipad_Cat (K0, Data) (J));
            pragma Loop_Invariant
              (for all M in 1 .. J => Inner_Input (M) = Ipad_Cat (K0, Data) (M));
         end loop;
         pragma Assert (Inner_Input = Ipad_Cat (K0, Data));
         pragma Assert (Ipad_Cat (K0, Data) = Ipad_Cat (K0_Of (Key), Data));
         pragma Assert (Inner_Input = Ipad_Cat (K0_Of (Key), Data));
         SH.SHA256 (Inner_Input, Inner_Digest);
         --  Inner_Digest = Sha256_Digest(Inner_Input) (Sha256_Digest is opaque):
         --  restate the SHA256 Post in 'Range form, then array extensionality.
         for K in Inner_Digest'Range loop
            --  The SHA256 Post is in (Output'First + I) / (1 + I) form; give the
            --  instance at I = K - 1 so it lines up with index K.
            pragma Assert
              (Inner_Digest (Inner_Digest'First + (K - 1))
               = SH.Sha256_Digest (Inner_Input) (1 + (K - 1)));
            pragma Assert
              (Inner_Digest (K) = SH.Sha256_Digest (Inner_Input) (K));
            pragma Loop_Invariant
              (for all M in 1 .. K =>
                 Inner_Digest (M) = SH.Sha256_Digest (Inner_Input) (M));
         end loop;
         pragma Assert (Inner_Digest = SH.Sha256_Digest (Inner_Input));
         --  Congruence of the opaque hash over the equal inputs.
         Lemma_Sha256_Cong (Inner_Input, Ipad_Cat (K0_Of (Key), Data));
         pragma Assert
           (Inner_Digest = SH.Sha256_Digest (Ipad_Cat (K0_Of (Key), Data)));
      end;

      --  Step 3: outer hash over (K0 xor opad) || inner digest.
      declare
         Outer_Input : Byte_Array (1 .. Block_Size + 32) := (others => 0);
      begin
         for I in Outer_Input'Range loop
            if I <= Block_Size then
               Outer_Input (I) := K0 (I) xor Opad;
            else
               Outer_Input (I) := Inner_Digest (I - Block_Size);
            end if;
            pragma Loop_Invariant
              (for all J in 1 .. I =>
                 (if J <= Block_Size then Outer_Input (J) = (K0 (J) xor Opad)
                  else Outer_Input (J) = Inner_Digest (J - Block_Size)));
         end loop;
         for J in Outer_Input'Range loop
            pragma Assert (K0'First = 1 and then Inner_Digest'First = 1);
            pragma Assert (Outer_Input (J) = Opad_Cat (K0, Inner_Digest) (J));
            pragma Loop_Invariant
              (for all M in 1 .. J =>
                 Outer_Input (M) = Opad_Cat (K0, Inner_Digest) (M));
         end loop;
         pragma Assert (Outer_Input = Opad_Cat (K0, Inner_Digest));
         pragma Assert (Outer_Input = Opad_Cat (K0_Of (Key), Inner_Digest));
         pragma Assert
           (Opad_Cat (K0_Of (Key), Inner_Digest)
            = Opad_Cat (K0_Of (Key),
                        SH.Sha256_Digest (Ipad_Cat (K0_Of (Key), Data))));
         pragma Assert
           (Outer_Input
            = Opad_Cat (K0_Of (Key),
                        SH.Sha256_Digest (Ipad_Cat (K0_Of (Key), Data))));
         Lemma_Sha256_Cong
           (Outer_Input,
            Opad_Cat (K0_Of (Key),
                      SH.Sha256_Digest (Ipad_Cat (K0_Of (Key), Data))));
         SH.SHA256 (Outer_Input, Mac);
         --  Sha256_Digest(Outer_Input) is exactly HMAC_Spec(Key,Data) by the
         --  congruence chain above and the (unfolded) definition of HMAC_Spec.
         pragma Assert
           (SH.Sha256_Digest (Outer_Input) = HMAC_Spec (Key, Data));
         pragma Assert
           (for all I in 0 .. 31 =>
              Mac (Mac'First + I) = SH.Sha256_Digest (Outer_Input) (1 + I));
         pragma Assert
           (for all I in 0 .. 31 =>
              Mac (Mac'First + I) = HMAC_Spec (Key, Data) (1 + I));
      end;
   end HMAC_SHA256;

end SPARK.Crypto.HMAC;
