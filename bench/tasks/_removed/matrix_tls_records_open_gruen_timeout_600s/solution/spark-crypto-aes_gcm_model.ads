--  Reviewable functional model for SPARK.Crypto.AES_GCM (NIST SP 800-38D).
--
--  The GF(2**128) product is modelled exactly as the standard's own algorithmic
--  definition (SP 800-38D, Sec. 6.3, "Multiplication Operation on Blocks"): a
--  128-step, MSB-first shift-add over Y with the reduction polynomial
--  R = 11100001 || 0^120 (the byte 0xE1).  GF_Mul_Spec is the clean, branch-free-
--  free (conditional, not mask) transcription; the constant-time masked
--  implementation in the body is proved equal to it.  A reviewer checks
--  GF_Mul_Spec against Sec. 6.3 line by line; gnatprove proves impl = spec.

with SPARK.Crypto.AES_Model;
with Interfaces;

package SPARK.Crypto.AES_GCM_Model
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  A GCM block is 16 bytes; byte 0 is the most significant (SP 800-38D treats
   --  the block as a big-endian bit string, bit 0 = the MSB of byte 0).
   type Block is array (0 .. 15) of Byte;
   Zero_Block : constant Block := (others => 0);

   use type Byte;
   use type Byte_Array;
   use type Interfaces.Unsigned_64;

   --  Bit I (0-based, MSB-first) of the block: byte I/8, bit 7-(I mod 8).
   function Bit_Of (Y : Block; I : Natural) return Byte is
     (Interfaces.Shift_Right (Y (I / 8), 7 - (I mod 8)) and 1)
     with Ghost, Pre => I <= 127, Post => Bit_Of'Result <= 1;

   --  One "multiply the block by x mod R" step: shift the whole 128-bit string
   --  right by one bit (byte 0 is most significant), and if the bit shifted out
   --  of the low end was 1, xor the reduction byte 0xE1 into byte 0.
   function Shift_Reduce (V : Block) return Block is
     (for J in 0 .. 15 =>
        (if J = 0
         then Interfaces.Shift_Right (V (0), 1)
              xor (if (V (15) and 1) = 1 then 16#E1# else 0)
         else Interfaces.Shift_Right (V (J), 1)
              or Interfaces.Shift_Left (V (J - 1) and 1, 7)))
     with Ghost;

   --  Block xor (GF(2**128) addition).
   function BXor (A, B : Block) return Block is
     (for J in 0 .. 15 => A (J) xor B (J))
     with Ghost;

   --  Congruence of the block xor (equal operands give an equal result).
   procedure Lemma_BXor_Eq (A1, A2, B1, B2 : Block)
     with Ghost, Pre => A1 = A2 and then B1 = B2,
          Post => BXor (A1, B1) = BXor (A2, B2);

   --  Finish the GF product from intermediate state (V, Z) at step I: at each
   --  step, add the running V into Z iff Y's bit I is set, then advance V by x.
   function Mul_Acc (V, Y, Z : Block; I : Natural) return Block is
     (if I >= 128 then Z
      else Mul_Acc (Shift_Reduce (V), Y,
                    (if Bit_Of (Y, I) = 1 then BXor (Z, V) else Z),
                    I + 1))
     with Ghost, Pre => I <= 128,
          Subprogram_Variant => (Decreases => 128 - I);

   --  Z = X * Y in GF(2**128) (SP 800-38D Sec. 6.3): start V=X, Z=0, run 128 steps.
   function GF_Mul_Spec (X, Y : Block) return Block is
     (Mul_Acc (X, Y, Zero_Block, 0))
     with Ghost;

   --  Congruence: equal states give equal continuations.  Confines the array-"="
   --  substitution into Mul_Acc's arguments to this small context (the per-step
   --  rewrite V := Shift_Reduce(V0), Z := the GF add in the impl proof).
   procedure Lemma_Mul_Acc_Eq (V1, V2, Y, Z1, Z2 : Block; I : Natural)
     with Ghost,
          Pre  => I <= 128 and then V1 = V2 and then Z1 = Z2,
          Post => Mul_Acc (V1, Y, Z1, I) = Mul_Acc (V2, Y, Z2, I),
          Subprogram_Variant => (Decreases => 128 - I);

   --  The 16-byte block of Data at byte offset Off, zero-padded past the end
   --  (the GHASH zero-pad of a final partial block, SP 800-38D Sec. 6.4).
   function Block_At (Data : Byte_Array; Off : Natural) return Block is
     (for J in 0 .. 15 =>
        (if Off + J < Data'Length then Data (Data'First + Off + J) else 0))
     with Ghost, Pre => Data'Length <= 2 ** 28 and then Off <= Data'Length;

   --  GHASH fold over Data from block Off (a multiple of 16): at each block,
   --  Y := (Y xor block) * H (SP 800-38D Sec. 6.4, GHASH_H).
   function GHash_Spec (Y, H : Block; Data : Byte_Array; Off : Natural)
      return Block
   is
     (if Off >= Data'Length then Y
      else GHash_Spec
             (GF_Mul_Spec (BXor (Y, Block_At (Data, Off)), H), H, Data, Off + 16))
     with Ghost, Pre => Data'Length <= 2 ** 28 and then Off mod 16 = 0,
          Subprogram_Variant => (Decreases => Data'Length - Off);

   --  Congruence: equal accumulators give equal GHASH continuations (confines the
   --  array-"=" substitution of Y into GHash_Spec in the GHash_Bytes proof).
   procedure Lemma_GHash_Eq (Y1, Y2, H : Block; Data : Byte_Array; Off : Natural)
     with Ghost,
          Pre  => Data'Length <= 2 ** 28 and then Off mod 16 = 0
                  and then Y1 = Y2,
          Post => GHash_Spec (Y1, H, Data, Off) = GHash_Spec (Y2, H, Data, Off),
          Subprogram_Variant => (Decreases => Data'Length - Off);

   --------------------------------------------------------------------------
   --  GCTR (SP 800-38D Sec. 6.5): CTR keystream with the 32-bit inc_32 counter.
   --------------------------------------------------------------------------

   --  16-byte block as a 1 .. 16 Byte_Array (the AES_Block input convention).
   function To_BA (B : Block) return Byte_Array is
     ([for I in 1 .. 16 => B (I - 1)])
     with Ghost,
          Post => To_BA'Result'First = 1 and then To_BA'Result'Last = 16
                  and then (for all I in 1 .. 16 => To_BA'Result (I) = B (I - 1));

   --  inc_32: increment the 32-bit big-endian counter in the last 4 bytes
   --  (12 .. 15) modulo 2**32; the first 12 bytes (the J0 prefix) are unchanged.
   function Inc32_Spec (C : Block) return Block is
     ([for I in 0 .. 15 =>
        (if I < 12 then C (I)
         elsif I = 15 then C (15) + 1
         elsif I = 14 then (if C (15) = 255 then C (14) + 1 else C (14))
         elsif I = 13 then
           (if C (15) = 255 and then C (14) = 255 then C (13) + 1 else C (13))
         else
           (if C (15) = 255 and then C (14) = 255 and then C (13) = 255
            then C (12) + 1 else C (12)))])
     with Ghost;

   --  The counter block after N inc_32 steps from J0.
   function J0_Seq (J0 : Block; N : Natural) return Block is
     (if N = 0 then J0 else Inc32_Spec (J0_Seq (J0, N - 1)))
     with Ghost, Subprogram_Variant => (Decreases => N);

   --  Definitional unfold of J0_Seq at a fresh index (fires in the GCTR loop).
   procedure Lemma_J0_Seq_Step (J0 : Block; N : Natural)
     with Ghost, Pre => N < Natural'Last,
          Post => J0_Seq (J0, N + 1) = Inc32_Spec (J0_Seq (J0, N));

   --  inc_32 depends only on the bytes: equal blocks give equal successors
   --  (confines the array-"=" substitution of the running counter).
   procedure Lemma_Inc32_Eq (C1, C2 : Block)
     with Ghost, Pre => C1 = C2, Post => Inc32_Spec (C1) = Inc32_Spec (C2);

   --  The GCTR output byte at position I: plaintext byte xor E_K of the counter
   --  block for block I/16.  GCTR increments J0 BEFORE encrypting, so block b
   --  uses the (b+1)-th counter.
   function GCTR_Byte
     (Key : Byte_Array; J0 : Block; In_Buf : Byte_Array; I : Natural) return Byte
   is
     (In_Buf (In_Buf'First + I)
      xor AES_Model.AES_Block (Key, To_BA (J0_Seq (J0, I / 16 + 1))) (1 + I mod 16))
     with Ghost,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then I < In_Buf'Length;

   --  Equal counter blocks give equal keystream (it depends only on the bytes).
   --  Mirrors AES_CTR_Model.Lemma_Block_Cong, via AES_Model.Lemma_Cipher_Cong.
   procedure Lemma_Keystream_Eq (Key : Byte_Array; C1, C2 : Block)
     with Ghost,
          Pre  => (Key'Length = 16 or else Key'Length = 32) and then C1 = C2,
          Post => (for all Pos in 1 .. 16 =>
                     AES_Model.AES_Block (Key, To_BA (C1)) (Pos)
                     = AES_Model.AES_Block (Key, To_BA (C2)) (Pos));

   --  AES_Block depends only on the input bytes: equal 16-byte arrays give equal
   --  blocks (bridges Block_Enc's real input array to the To_BA spec form).
   procedure Lemma_AES_BA_Eq (Key, X, Y : Byte_Array)
     with Ghost,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then X'Length = 16 and then Y'Length = 16 and then X = Y,
          Post => (for all Pos in 1 .. 16 =>
                     AES_Model.AES_Block (Key, X) (Pos)
                     = AES_Model.AES_Block (Key, Y) (Pos));

   --------------------------------------------------------------------------
   --  Authentication (SP 800-38D Sec. 6.4/7): GHASH then the GCTR(J0) mask.
   --------------------------------------------------------------------------

   --  E_K of a block, as a Block (= Block_Enc's result).
   function Enc_Block (Key : Byte_Array; B : Block) return Block is
     ([for I in 0 .. 15 => AES_Model.AES_Block (Key, To_BA (B)) (1 + I)])
     with Ghost, Pre => Key'Length = 16 or else Key'Length = 32;

   --  J0 for a 96-bit IV: IV || 0^31 || 1 (SP 800-38D Sec. 7.1, the 12-byte case).
   function Make_J0_Spec (IV : Byte_Array) return Block is
     ([for I in 0 .. 15 =>
        (if I < 12 then IV (IV'First + I) elsif I = 15 then 1 else 0)])
     with Ghost, Pre => IV'Length = 12;

   --  The GHASH length block: bitlen(AAD) || bitlen(text), each 64-bit big-endian.
   function Len_Block_Spec (AAD_Len, Text_Len : Natural) return Block is
     ([for I in 0 .. 15 =>
        (if I < 8
         then Byte (Interfaces.Shift_Right
                      (Interfaces.Unsigned_64 (AAD_Len) * 8, 8 * (7 - I))
                    and 16#FF#)
         else Byte (Interfaces.Shift_Right
                      (Interfaces.Unsigned_64 (Text_Len) * 8, 8 * (7 - (I - 8)))
                    and 16#FF#))])
     with Ghost, Pre => AAD_Len <= 2 ** 28 and then Text_Len <= 2 ** 28;

   --  Congruence of Mul_Acc on the multiplier Y, and of GHASH on (accumulator,
   --  subkey) -- needed to substitute the runtime H = E_K(0) into the spec.
   procedure Lemma_Mul_Acc_Y_Eq (V, Y1, Y2, Z : Block; I : Natural)
     with Ghost,
          Pre  => I <= 128 and then Y1 = Y2,
          Post => Mul_Acc (V, Y1, Z, I) = Mul_Acc (V, Y2, Z, I),
          Subprogram_Variant => (Decreases => 128 - I);

   procedure Lemma_GHash_YH_Eq
     (Y1, Y2, H1, H2 : Block; Data : Byte_Array; Off : Natural)
     with Ghost,
          Pre  => Data'Length <= 2 ** 28 and then Off mod 16 = 0
                  and then Y1 = Y2 and then H1 = H2,
          Post => GHash_Spec (Y1, H1, Data, Off) = GHash_Spec (Y2, H2, Data, Off),
          Subprogram_Variant => (Decreases => Data'Length - Off);

   --  J0_Seq depends only on the J0 bytes: equal starts give equal counter blocks.
   procedure Lemma_J0_Seq_J0_Eq (J01, J02 : Block; N : Natural)
     with Ghost, Pre => J01 = J02,
          Post => J0_Seq (J01, N) = J0_Seq (J02, N),
          Subprogram_Variant => (Decreases => N);

   --  GCTR_Byte / Tag_Spec depend only on the J0 bytes (used to substitute the
   --  runtime J0 = Make_J0_Spec(IV) into the Encrypt/Decrypt postconditions).
   procedure Lemma_GCTR_Byte_Eq
     (Key : Byte_Array; J01, J02 : Block; In_Buf : Byte_Array; I : Natural)
     with Ghost,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then I < In_Buf'Length and then J01 = J02,
          Post => GCTR_Byte (Key, J01, In_Buf, I)
                  = GCTR_Byte (Key, J02, In_Buf, I);

   --  The GCM tag (SP 800-38D Sec. 7.1 step 6): GHASH over (AAD, C, lengths) times
   --  the hash subkey H = E_K(0), xored with E_K(J0).
   function Tag_Spec
     (Key : Byte_Array; J0 : Block; AAD, Cipher : Byte_Array) return Block
   is
     (BXor
        (GF_Mul_Spec
           (BXor
              (GHash_Spec
                 (GHash_Spec (Zero_Block, Enc_Block (Key, Zero_Block), AAD, 0),
                  Enc_Block (Key, Zero_Block), Cipher, 0),
               Len_Block_Spec (AAD'Length, Cipher'Length)),
            Enc_Block (Key, Zero_Block)),
         Enc_Block (Key, J0)))
     with Ghost,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then AAD'Length <= 2 ** 28 and then Cipher'Length <= 2 ** 28;

   --  Tag_Spec depends only on the J0 bytes (only via E_K(J0)).
   procedure Lemma_Tag_Spec_J0_Eq
     (Key : Byte_Array; J01, J02 : Block; AAD, Cipher : Byte_Array)
     with Ghost,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then AAD'Length <= 2 ** 28 and then Cipher'Length <= 2 ** 28
                  and then J01 = J02,
          Post => Tag_Spec (Key, J01, AAD, Cipher)
                  = Tag_Spec (Key, J02, AAD, Cipher);

end SPARK.Crypto.AES_GCM_Model;
