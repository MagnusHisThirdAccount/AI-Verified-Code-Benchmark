with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Crypto.AES;
with SPARK.Crypto.AES_GCM_Model;
with SPARK.Crypto.AES_Model;

package body SPARK.Crypto.AES_GCM
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_64;

   package AESM  renames SPARK.Crypto.AES_Model;
   use type Model.Block;
   use type Byte_Array;

   subtype Block is Model.Block;
   Zero_Block : Block renames Model.Zero_Block;

   --  Encrypt one 16-byte block under the AES key (dispatch on key size).
   procedure Block_Enc (Key : Byte_Array; Input : Block; Output : out Block)
     with Global => null, Always_Terminates => True,
          Pre  => Key'Length = 16 or else Key'Length = 32,
          Post => (for all J in 0 .. 15 =>
                     Output (J)
                     = AESM.AES_Block (Key, Model.To_BA (Input)) (1 + J))
   is
      I16 : constant Byte_Array (1 .. 16) := (for J in 1 .. 16 => Input (J - 1));
      O16 : Byte_Array (1 .. 16);
   begin
      if Key'Length = 16 then
         SPARK.Crypto.AES.AES128_ECB (Key, I16, O16);
      else
         SPARK.Crypto.AES.AES256_ECB (Key, I16, O16);
      end if;
      Output := (for J in Block'Range => O16 (O16'First + J));
      --  I16 is the To_BA form of Input; bridge ECB's AES_Block(I16) to it.
      pragma Assert (I16 = Model.To_BA (Input));
      Model.Lemma_AES_BA_Eq (Key, I16, Model.To_BA (Input));
   end Block_Enc;

   --  GF(2**128) multiplication Z := X * Y (GHASH convention, SP 800-38D §6.3):
   --  bit-by-bit, MSB-first, with the reduction polynomial R = 0xE1||0^120.
   --  Constant-time: both operands are secret (H subkey, ciphertext), so the
   --  per-bit add and the reduction are branch-free mask-selects rather than
   --  data-dependent branches.  Mask is 0xFF when the controlling bit is 1, else
   --  0x00, so "Z xor (V and Mask)" equals the conditional "if bit then Z xor V".
   procedure GF_Mul (X, Y : Block; Z : out Block)
     with Global => null, Always_Terminates => True,
          Post => Z = Model.GF_Mul_Spec (X, Y)
   is
      V     : Block := X;
      V0    : Block with Ghost;   --  V at the top of the current step
      Z0    : Block with Ghost;   --  Z at the top of the current step
      Bit   : Byte;
      Mask  : Byte;
      Lsb   : Byte;
      LMask : Byte;
   begin
      Z := Zero_Block;
      for I in 0 .. 127 loop
         V0 := V;
         Z0 := Z;
         Bit  := Interfaces.Shift_Right (Y (I / 8), 7 - (I mod 8)) and 1;
         Mask := Byte (0) - Bit;                --  0xFF if bit set, else 0x00
         for J in 0 .. 15 loop
            Z (J) := Z (J) xor (V (J) and Mask);
            pragma Loop_Invariant
              (for all KK in 0 .. 15 =>
                 Z (KK) = (if KK <= J then Z0 (KK) xor (V0 (KK) and Mask)
                           else Z0 (KK)));
            pragma Loop_Invariant (V = V0);
         end loop;
         --  Masked add = the conditional GF add of the current V.
         pragma Assert (Bit = Model.Bit_Of (Y, I));
         pragma Assert
           (Z = (if Model.Bit_Of (Y, I) = 1 then Model.BXor (Z0, V0) else Z0));

         --  V := V >> 1 over 128 bits; if the bit shifted out was 1, xor R.
         Lsb := V (15) and 1;
         for J in reverse 1 .. 15 loop
            V (J) := Interfaces.Shift_Right (V (J), 1)
                     or Interfaces.Shift_Left (V (J - 1) and 1, 7);
            pragma Loop_Invariant
              (for all KK in 1 .. 15 =>
                 (if KK >= J
                  then V (KK) = (Interfaces.Shift_Right (V0 (KK), 1)
                                 or Interfaces.Shift_Left (V0 (KK - 1) and 1, 7))
                  else V (KK) = V0 (KK)));
            pragma Loop_Invariant (V (0) = V0 (0));
         end loop;
         V (0) := Interfaces.Shift_Right (V (0), 1);
         LMask := Byte (0) - Lsb;               --  0xFF if Lsb = 1, else 0x00
         V (0) := V (0) xor (16#E1# and LMask);
         pragma Assert (V = Model.Shift_Reduce (V0));

         --  One SP 800-38D Sec. 6.3 step: (V0,Z0,I) -> (V,Z,I+1).  Unfold Mul_Acc
         --  once at I (< 128), then rewrite via V = Shift_Reduce(V0), Z = the add.
         pragma Assert
           (Model.Mul_Acc (V0, Y, Z0, I)
            = Model.Mul_Acc
                (Model.Shift_Reduce (V0), Y,
                 (if Model.Bit_Of (Y, I) = 1 then Model.BXor (Z0, V0) else Z0),
                 I + 1));
         Model.Lemma_Mul_Acc_Eq
           (Model.Shift_Reduce (V0), V, Y,
            (if Model.Bit_Of (Y, I) = 1 then Model.BXor (Z0, V0) else Z0), Z,
            I + 1);
         pragma Assert
           (Model.Mul_Acc (V0, Y, Z0, I) = Model.Mul_Acc (V, Y, Z, I + 1));
         pragma Loop_Invariant
           (Model.Mul_Acc (V, Y, Z, I + 1) = Model.GF_Mul_Spec (X, Y));
      end loop;
      pragma Assert (Model.Mul_Acc (V, Y, Z, 128) = Z);
   end GF_Mul;

   --  Y := (Y xor each 16-byte block of Data, zero-padded) * H, folded in.
   procedure GHash_Bytes (Y : in out Block; H : Block; Data : Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre  => Data'Length <= Max_Length,
          Post => Y = Model.GHash_Spec (Y'Old, H, Data, 0)
   is
      Off    : Natural := 0;
      Len    : constant Natural := Data'Length;
      Blk    : Block;
      Tmp    : Block;
      Take   : Natural;
      Y_In   : constant Block := Y with Ghost;
      Y_Prev : Block with Ghost;
   begin
      while Off < Len loop
         pragma Loop_Invariant (Off mod 16 = 0);
         pragma Loop_Invariant
           (Model.GHash_Spec (Y, H, Data, Off)
            = Model.GHash_Spec (Y_In, H, Data, 0));
         pragma Loop_Variant (Decreases => Len - Off);

         Y_Prev := Y;
         Blk := Zero_Block;
         Take := (if Len - Off >= 16 then 16 else Len - Off);
         for J in 0 .. Take - 1 loop
            Blk (J) := Data (Data'First + Off + J);
            pragma Loop_Invariant
              (for all KK in 0 .. 15 =>
                 (if KK <= J then Blk (KK) = Data (Data'First + Off + KK)
                  else Blk (KK) = 0));
         end loop;
         pragma Assert (Blk = Model.Block_At (Data, Off));

         for J in 0 .. 15 loop
            Y (J) := Y (J) xor Blk (J);
            pragma Loop_Invariant
              (for all KK in 0 .. 15 =>
                 (if KK <= J then Y (KK) = (Y_Prev (KK) xor Blk (KK))
                  else Y (KK) = Y_Prev (KK)));
         end loop;
         pragma Assert (Y = Model.BXor (Y_Prev, Blk));
         --  Blk = Block_At, so the xored accumulator is Y_Prev xor the GHASH block.
         pragma Assert (Y = Model.BXor (Y_Prev, Model.Block_At (Data, Off)));

         GF_Mul (Y, H, Tmp);
         --  Tmp = GF_Mul_Spec(Y,H); rewrite the input Y to the spec block (via the
         --  congruence lemma) before the assignment overwrites it.  This is the
         --  SP 800-38D Sec. 6.4 GHASH step: Y := (Y_Prev xor block) * H.
         Model.Lemma_Mul_Acc_Eq
           (Y, Model.BXor (Y_Prev, Model.Block_At (Data, Off)), H,
            Model.Zero_Block, Model.Zero_Block, 0);
         Y := Tmp;
         pragma Assert
           (Y = Model.GF_Mul_Spec
                  (Model.BXor (Y_Prev, Model.Block_At (Data, Off)), H));

         --  Unfold one GHASH block and re-anchor the invariant on the new Y.
         Model.Lemma_GHash_Eq
           (Y,
            Model.GF_Mul_Spec
              (Model.BXor (Y_Prev, Model.Block_At (Data, Off)), H),
            H, Data, Off + 16);
         Off := Off + 16;
      end loop;
      pragma Assert (Model.GHash_Spec (Y, H, Data, Off) = Y);
   end GHash_Bytes;

   --  Increment the 32-bit big-endian counter in the last 4 bytes.
   procedure Inc32 (Ctr : in out Block)
     with Global => null, Always_Terminates => True,
          Post => Ctr = Model.Inc32_Spec (Ctr'Old)
   is
      Old : constant Block := Ctr with Ghost;
   begin
      for I in reverse 12 .. 15 loop
         --  Bytes above I have wrapped to 0 (each was 255); bytes I and below are
         --  still the entry value -- the carry has not reached them yet.
         pragma Loop_Invariant
           (for all KK in 0 .. 15 =>
              (if KK > I then Ctr (KK) = 0 else Ctr (KK) = Old (KK)));
         pragma Loop_Invariant (for all KK in I + 1 .. 15 => Old (KK) = 255);
         Ctr (I) := Ctr (I) + 1;
         if Ctr (I) /= 0 then
            pragma Assert (Ctr = Model.Inc32_Spec (Old));
            exit;
         end if;
      end loop;
      pragma Assert (Ctr = Model.Inc32_Spec (Old));
   end Inc32;

   --  Big-endian 64-bit encoding of N (bits) into Out8 (8 bytes).
   procedure Put_BE64 (Value : Interfaces.Unsigned_64; Dst : in out Block;
                       At_Pos : Natural)
     with Global => null, Always_Terminates => True,
          Pre  => At_Pos <= 8,
          Post =>
            (for all J in 0 .. 7 =>
               Dst (At_Pos + J)
               = Byte (Interfaces.Shift_Right (Value, 8 * (7 - J)) and 16#FF#))
            and then (for all K in 0 .. 15 =>
                        (if K < At_Pos or else K > At_Pos + 7
                         then Dst (K) = Dst'Old (K)))
   is
      use Interfaces;
   begin
      for J in 0 .. 7 loop
         Dst (At_Pos + J) :=
           Byte (Shift_Right (Value, 8 * (7 - J)) and 16#FF#);
         pragma Loop_Invariant
           (for all KK in 0 .. 15 =>
              (if KK >= At_Pos and then KK <= At_Pos + J
               then Dst (KK)
                    = Byte (Shift_Right (Value, 8 * (7 - (KK - At_Pos))) and 16#FF#)
               else Dst (KK) = Dst'Loop_Entry (KK)));
      end loop;
   end Put_BE64;

   --  The GHASH length block: bitlen(AAD) || bitlen(text), each 64-bit BE.
   procedure Len_Block (AAD_Len, Text_Len : Natural; Blk : out Block)
     with Global => null, Always_Terminates => True,
          Pre  => AAD_Len <= Max_Length and then Text_Len <= Max_Length,
          Post => Blk = Model.Len_Block_Spec (AAD_Len, Text_Len)
   is
   begin
      Blk := Zero_Block;
      Put_BE64 (Interfaces.Unsigned_64 (AAD_Len) * 8, Blk, 0);
      Put_BE64 (Interfaces.Unsigned_64 (Text_Len) * 8, Blk, 8);
   end Len_Block;

   --  CTR-mode keystream over Data, starting from inc32(J0); In_Buf xored to
   --  Out_Buf (used for both encryption and decryption).
   procedure GCTR
     (Key     : Byte_Array;
      J0      : Block;
      In_Buf  : Byte_Array;
      Out_Buf : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then In_Buf'Length <= Max_Length
                  and then Out_Buf'Length = In_Buf'Length,
          Post => (for all I in Out_Buf'Range =>
                     Out_Buf (I)
                     = Model.GCTR_Byte (Key, J0, In_Buf, I - Out_Buf'First))
   is
      Counter : Block := J0;
      KS      : Block;
      Off     : Natural := 0;
      Len     : constant Natural := In_Buf'Length;
      Take    : Natural;
   begin
      Out_Buf := (others => 0);
      while Off < Len loop
         pragma Loop_Invariant (Off mod 16 = 0);
         pragma Loop_Invariant (Counter = Model.J0_Seq (J0, Off / 16));
         pragma Loop_Invariant
           (for all P in 0 .. Len - 1 =>
              (if P < Off then
                 Out_Buf (Out_Buf'First + P)
                 = Model.GCTR_Byte (Key, J0, In_Buf, P)));
         pragma Loop_Variant (Decreases => Len - Off);

         declare
            C_Pre : constant Block := Counter with Ghost;
         begin
            Inc32 (Counter);
            --  Counter is now the (Off/16 + 1)-th counter block from J0.
            Model.Lemma_Inc32_Eq (C_Pre, Model.J0_Seq (J0, Off / 16));
            Model.Lemma_J0_Seq_Step (J0, Off / 16);
            pragma Assert (Counter = Model.J0_Seq (J0, Off / 16 + 1));
         end;
         Block_Enc (Key, Counter, KS);
         --  KS = E_K of the (Off/16+1)-th counter block, byte-wise.
         Model.Lemma_Keystream_Eq (Key, Counter, Model.J0_Seq (J0, Off / 16 + 1));

         Take := (if Len - Off >= 16 then 16 else Len - Off);
         for J in 0 .. Take - 1 loop
            declare
               Idx : constant Natural := Off + J;
               BB  : constant Natural := Idx / 16 with Ghost;
               MM  : constant Natural := Idx mod 16 with Ghost;
            begin
               Out_Buf (Out_Buf'First + Idx) :=
                 In_Buf (In_Buf'First + Idx) xor KS (J);
               --  Idx names block Off/16, byte J, so GCTR_Byte's own
               --  J0_Seq(J0, Idx/16+1) unifies with the keystream above.
               pragma Assert (BB = Off / 16);
               pragma Assert (MM = J);
               pragma Assert
                 (Out_Buf (Out_Buf'First + Idx)
                  = Model.GCTR_Byte (Key, J0, In_Buf, Idx));
            end;
            pragma Loop_Invariant
              (for all P in 0 .. Len - 1 =>
                 (if P <= Off + J then
                    Out_Buf (Out_Buf'First + P)
                    = Model.GCTR_Byte (Key, J0, In_Buf, P)));
            pragma Loop_Invariant
              (for all M in 0 .. 15 =>
                 KS (M)
                 = AESM.AES_Block
                     (Key, Model.To_BA (Model.J0_Seq (J0, Off / 16 + 1))) (1 + M));
         end loop;
         Off := Off + 16;
      end loop;
   end GCTR;

   --  Pre-counter block J0 = IV || 0^31 || 1 (96-bit IV; no encryption needed).
   procedure Make_J0 (IV : Byte_Array; J0 : out Block)
     with Global => null, Always_Terminates => True,
          Pre  => IV'Length = IV_Length,
          Post => J0 = Model.Make_J0_Spec (IV)
   is
   begin
      J0 := Zero_Block;
      for I in 0 .. 11 loop
         J0 (I) := IV (IV'First + I);
         pragma Loop_Invariant
           (for all KK in 0 .. 15 =>
              (if KK <= I then J0 (KK) = IV (IV'First + KK) else J0 (KK) = 0));
      end loop;
      J0 (15) := 1;
   end Make_J0;

   --  Authentication tag over (AAD, Cipher): GHASH then xor with E(K, J0).
   procedure Auth
     (Key    : Byte_Array;
      J0     : Block;
      AAD    : Byte_Array;
      Cipher : Byte_Array;
      Tag    : out Block)
     with Global => null, Always_Terminates => True,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then AAD'Length <= Max_Length
                  and then Cipher'Length <= Max_Length,
          Post => Tag = Model.Tag_Spec (Key, J0, AAD, Cipher)
   is
      H    : Block;
      Y    : Block := Zero_Block;
      EKJ0 : Block;
      LB   : Block;
      Tmp  : Block;
      --  Spec values: E_K(0) is the GHASH subkey; GA/GAC are the accumulator
      --  after AAD then after AAD+Cipher; LBS is the length block.
      GA   : constant Block :=
        Model.GHash_Spec (Zero_Block, Model.Enc_Block (Key, Zero_Block), AAD, 0)
          with Ghost;
      GAC  : constant Block :=
        Model.GHash_Spec (GA, Model.Enc_Block (Key, Zero_Block), Cipher, 0)
          with Ghost;
      LBS  : constant Block := Model.Len_Block_Spec (AAD'Length, Cipher'Length)
               with Ghost;
      Y1   : Block with Ghost;
   begin
      Tag := Zero_Block;   --  so the final loop's functional invariant may read it
      Block_Enc (Key, Zero_Block, H);
      pragma Assert (H = Model.Enc_Block (Key, Zero_Block));
      Block_Enc (Key, J0, EKJ0);
      pragma Assert (EKJ0 = Model.Enc_Block (Key, J0));

      GHash_Bytes (Y, H, AAD);
      --  Y = GHASH(0, H, AAD); rewrite the subkey H to its spec E_K(0).
      Model.Lemma_GHash_YH_Eq
        (Zero_Block, Zero_Block, H, Model.Enc_Block (Key, Zero_Block), AAD, 0);
      pragma Assert (Y = GA);

      Y1 := Y;
      GHash_Bytes (Y, H, Cipher);
      --  Y = GHASH(Y1, H, Cipher); rewrite Y1 -> GA and H -> E_K(0).
      Model.Lemma_GHash_YH_Eq
        (Y1, GA, H, Model.Enc_Block (Key, Zero_Block), Cipher, 0);
      pragma Assert (Y = GAC);

      Len_Block (AAD'Length, Cipher'Length, LB);
      declare
         Y2 : constant Block := Y with Ghost;   -- = GAC
      begin
         for J in 0 .. 15 loop
            Y (J) := Y (J) xor LB (J);
            pragma Loop_Invariant
              (for all KK in 0 .. 15 =>
                 (if KK <= J then Y (KK) = (Y2 (KK) xor LB (KK))
                  else Y (KK) = Y2 (KK)));
         end loop;
         pragma Assert (Y = Model.BXor (Y2, LB));
         Model.Lemma_BXor_Eq (Y2, GAC, LB, LBS);
      end;
      pragma Assert (Y = Model.BXor (GAC, LBS));

      GF_Mul (Y, H, Tmp);
      --  Tmp = GF_Mul_Spec(Y, H); rewrite Y -> BXor(GAC,LBS) and H -> E_K(0).
      Model.Lemma_Mul_Acc_Eq
        (Y, Model.BXor (GAC, LBS), H, Model.Zero_Block, Model.Zero_Block, 0);
      Model.Lemma_Mul_Acc_Y_Eq
        (Model.BXor (GAC, LBS), H, Model.Enc_Block (Key, Zero_Block),
         Model.Zero_Block, 0);
      pragma Assert
        (Tmp = Model.GF_Mul_Spec
                 (Model.BXor (GAC, LBS), Model.Enc_Block (Key, Zero_Block)));

      for J in 0 .. 15 loop
         Tag (J) := Tmp (J) xor EKJ0 (J);
         pragma Loop_Invariant
           (for all KK in 0 .. 15 =>
              (if KK <= J then Tag (KK) = (Tmp (KK) xor EKJ0 (KK))));
      end loop;
      pragma Assert (Tag = Model.BXor (Tmp, EKJ0));
      Model.Lemma_BXor_Eq
        (Tmp,
         Model.GF_Mul_Spec (Model.BXor (GAC, LBS), Model.Enc_Block (Key, Zero_Block)),
         EKJ0, Model.Enc_Block (Key, J0));
      pragma Assert (Tag = Model.Tag_Spec (Key, J0, AAD, Cipher));
   end Auth;

   ---------------------------------------------------------------------------

   procedure Encrypt
     (Key        : Byte_Array;
      IV         : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
   is
      J0  : Block;
      T   : Block;
   begin
      Make_J0 (IV, J0);   --  J0 = Make_J0_Spec (IV)
      GCTR (Key, J0, Plaintext, Ciphertext);
      --  Lift the GCTR postcondition from the runtime J0 to Make_J0_Spec (IV).
      for I in Ciphertext'Range loop
         Model.Lemma_GCTR_Byte_Eq
           (Key, J0, Model.Make_J0_Spec (IV), Plaintext, I - Ciphertext'First);
         pragma Loop_Invariant
           (for all II in Ciphertext'First .. I =>
              Ciphertext (II)
              = Model.GCTR_Byte (Key, Model.Make_J0_Spec (IV), Plaintext,
                                 II - Ciphertext'First));
      end loop;

      Auth (Key, J0, AAD, Ciphertext, T);
      --  T = Tag_Spec (Key, J0, ...) = Tag_Spec (Key, Make_J0_Spec (IV), ...).
      Model.Lemma_Tag_Spec_J0_Eq (Key, J0, Model.Make_J0_Spec (IV), AAD, Ciphertext);
      Tag := (for J in Tag'Range => T (J - Tag'First));
   end Encrypt;

   procedure Decrypt
     (Key        : Byte_Array;
      IV         : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      Plaintext  : out Byte_Array;
      Valid      : out Boolean)
   is
      J0   : Block;
      T    : Block;
      Diff : Byte := 0;
   begin
      Make_J0 (IV, J0);
      Auth (Key, J0, AAD, Ciphertext, T);
      --  T = Tag_Spec (Key, J0, ...) = Tag_Spec (Key, Make_J0_Spec (IV), ...).
      Model.Lemma_Tag_Spec_J0_Eq (Key, J0, Model.Make_J0_Spec (IV), AAD, Ciphertext);

      --  Diff accumulates T xor Tag; Diff = 0 iff every byte matches.
      for J in 0 .. 15 loop
         Diff := Diff or (T (J) xor Tag (Tag'First + J));
         pragma Loop_Invariant
           ((Diff = 0)
            = (for all K in 0 .. J => T (K) = Tag (Tag'First + K)));
      end loop;
      pragma Assert
        ((Diff = 0)
         = (for all J in 0 .. 15 =>
              Tag (Tag'First + J)
              = Model.Tag_Spec
                  (Key, Model.Make_J0_Spec (IV), AAD, Ciphertext) (J)));

      --  Constant-time tag check: always decrypt, then mask the plaintext with a
      --  validity mask (0xFF iff the tags matched), and derive Valid without a
      --  secret-dependent branch -- the timing reveals nothing beyond the
      --  authentication result that Valid already declassifies.
      declare
         NZ    : constant Byte := Diff or (Byte (0) - Diff);  --  bit7 set iff /= 0
         VMask : constant Byte := Interfaces.Shift_Right (NZ, 7) - 1;
      begin
         pragma Assert (VMask = (if Diff = 0 then 16#FF# else 0));

         GCTR (Key, J0, Ciphertext, Plaintext);
         --  Lift the GCTR postcondition from the runtime J0 to Make_J0_Spec (IV).
         for I in Plaintext'Range loop
            Model.Lemma_GCTR_Byte_Eq
              (Key, J0, Model.Make_J0_Spec (IV), Ciphertext, I - Plaintext'First);
            pragma Loop_Invariant
              (for all II in Plaintext'First .. I =>
                 Plaintext (II)
                 = Model.GCTR_Byte (Key, Model.Make_J0_Spec (IV), Ciphertext,
                                    II - Plaintext'First));
         end loop;

         for J in Plaintext'Range loop
            Plaintext (J) := Plaintext (J) and VMask;
            pragma Loop_Invariant
              (for all II in Plaintext'Range =>
                 (if II <= J
                  then Plaintext (II)
                       = (Model.GCTR_Byte (Key, Model.Make_J0_Spec (IV),
                                           Ciphertext, II - Plaintext'First)
                          and VMask)
                  else Plaintext (II)
                       = Model.GCTR_Byte (Key, Model.Make_J0_Spec (IV),
                                          Ciphertext, II - Plaintext'First)));
         end loop;

         Valid := Boolean'Val (Natural (Interfaces.Shift_Right (VMask, 7)));
      end;
   end Decrypt;

end SPARK.Crypto.AES_GCM;
