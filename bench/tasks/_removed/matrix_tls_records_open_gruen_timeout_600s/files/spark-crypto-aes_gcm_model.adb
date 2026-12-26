package body SPARK.Crypto.AES_GCM_Model
  with SPARK_Mode => On
is

   use type SPARK.Crypto.AES_Model.Byte16;

   procedure Lemma_Mul_Acc_Eq (V1, V2, Y, Z1, Z2 : Block; I : Natural) is
   begin
      if I < 128 then
         --  Equal inputs give equal one-step images, then recurse on the rest.
         pragma Assert (Shift_Reduce (V1) = Shift_Reduce (V2));
         pragma Assert
           ((if Bit_Of (Y, I) = 1 then BXor (Z1, V1) else Z1)
            = (if Bit_Of (Y, I) = 1 then BXor (Z2, V2) else Z2));
         Lemma_Mul_Acc_Eq
           (Shift_Reduce (V1), Shift_Reduce (V2), Y,
            (if Bit_Of (Y, I) = 1 then BXor (Z1, V1) else Z1),
            (if Bit_Of (Y, I) = 1 then BXor (Z2, V2) else Z2),
            I + 1);
      end if;
   end Lemma_Mul_Acc_Eq;

   procedure Lemma_GHash_Eq (Y1, Y2, H : Block; Data : Byte_Array; Off : Natural)
   is
   begin
      if Off < Data'Length then
         --  Equal accumulators -> equal one-block images (the GF add then GF mul),
         --  then recurse on the rest of Data.
         pragma Assert
           (BXor (Y1, Block_At (Data, Off)) = BXor (Y2, Block_At (Data, Off)));
         Lemma_Mul_Acc_Eq
           (BXor (Y1, Block_At (Data, Off)), BXor (Y2, Block_At (Data, Off)),
            H, Zero_Block, Zero_Block, 0);
         Lemma_GHash_Eq
           (GF_Mul_Spec (BXor (Y1, Block_At (Data, Off)), H),
            GF_Mul_Spec (BXor (Y2, Block_At (Data, Off)), H),
            H, Data, Off + 16);
      end if;
   end Lemma_GHash_Eq;

   procedure Lemma_Keystream_Eq (Key : Byte_Array; C1, C2 : Block) is
   begin
      pragma Assert (for all J in 0 .. 15 => C1 (J) = C2 (J));
      pragma Assert
        (AES_Model.BA_To_B16 (To_BA (C1)) = AES_Model.BA_To_B16 (To_BA (C2)));
      declare
         Nr : constant Natural := (if Key'Length = 16 then 10 else 14);
         KE : constant AES_Model.Schedule :=
           AES_Model.KeyExpansion_Spec (Key, Key'Length / 4, Nr);
      begin
         AES_Model.Lemma_Cipher_Cong
           (AES_Model.BA_To_B16 (To_BA (C1)), AES_Model.BA_To_B16 (To_BA (C2)),
            KE, KE, Nr);
      end;
   end Lemma_Keystream_Eq;

   procedure Lemma_J0_Seq_Step (J0 : Block; N : Natural) is
   begin
      null;
   end Lemma_J0_Seq_Step;

   procedure Lemma_Inc32_Eq (C1, C2 : Block) is
   begin
      null;
   end Lemma_Inc32_Eq;

   procedure Lemma_BXor_Eq (A1, A2, B1, B2 : Block) is
   begin
      null;
   end Lemma_BXor_Eq;

   procedure Lemma_Mul_Acc_Y_Eq (V, Y1, Y2, Z : Block; I : Natural) is
   begin
      if I < 128 then
         pragma Assert (Bit_Of (Y1, I) = Bit_Of (Y2, I));
         Lemma_Mul_Acc_Y_Eq
           (Shift_Reduce (V), Y1, Y2,
            (if Bit_Of (Y1, I) = 1 then BXor (Z, V) else Z), I + 1);
      end if;
   end Lemma_Mul_Acc_Y_Eq;

   procedure Lemma_GHash_YH_Eq
     (Y1, Y2, H1, H2 : Block; Data : Byte_Array; Off : Natural) is
   begin
      if Off < Data'Length then
         Lemma_Mul_Acc_Eq
           (BXor (Y1, Block_At (Data, Off)), BXor (Y2, Block_At (Data, Off)),
            H1, Zero_Block, Zero_Block, 0);
         Lemma_Mul_Acc_Y_Eq
           (BXor (Y2, Block_At (Data, Off)), H1, H2, Zero_Block, 0);
         Lemma_GHash_YH_Eq
           (GF_Mul_Spec (BXor (Y1, Block_At (Data, Off)), H1),
            GF_Mul_Spec (BXor (Y2, Block_At (Data, Off)), H2),
            H1, H2, Data, Off + 16);
      end if;
   end Lemma_GHash_YH_Eq;

   procedure Lemma_J0_Seq_J0_Eq (J01, J02 : Block; N : Natural) is
   begin
      if N > 0 then
         Lemma_J0_Seq_J0_Eq (J01, J02, N - 1);
         Lemma_Inc32_Eq (J0_Seq (J01, N - 1), J0_Seq (J02, N - 1));
      end if;
   end Lemma_J0_Seq_J0_Eq;

   procedure Lemma_GCTR_Byte_Eq
     (Key : Byte_Array; J01, J02 : Block; In_Buf : Byte_Array; I : Natural) is
   begin
      Lemma_J0_Seq_J0_Eq (J01, J02, I / 16 + 1);
      Lemma_Keystream_Eq
        (Key, J0_Seq (J01, I / 16 + 1), J0_Seq (J02, I / 16 + 1));
   end Lemma_GCTR_Byte_Eq;

   procedure Lemma_Tag_Spec_J0_Eq
     (Key : Byte_Array; J01, J02 : Block; AAD, Cipher : Byte_Array)
   is
      GFP : constant Block :=
        GF_Mul_Spec
          (BXor
             (GHash_Spec
                (GHash_Spec (Zero_Block, Enc_Block (Key, Zero_Block), AAD, 0),
                 Enc_Block (Key, Zero_Block), Cipher, 0),
              Len_Block_Spec (AAD'Length, Cipher'Length)),
           Enc_Block (Key, Zero_Block))
          with Ghost;
   begin
      Lemma_Keystream_Eq (Key, J01, J02);
      pragma Assert (Enc_Block (Key, J01) = Enc_Block (Key, J02));
      Lemma_BXor_Eq (GFP, GFP, Enc_Block (Key, J01), Enc_Block (Key, J02));
   end Lemma_Tag_Spec_J0_Eq;

   procedure Lemma_AES_BA_Eq (Key, X, Y : Byte_Array) is
   begin
      pragma Assert
        (for all J in 0 .. 15 => X (X'First + J) = Y (Y'First + J));
      pragma Assert (AES_Model.BA_To_B16 (X) = AES_Model.BA_To_B16 (Y));
      declare
         Nr : constant Natural := (if Key'Length = 16 then 10 else 14);
         KE : constant AES_Model.Schedule :=
           AES_Model.KeyExpansion_Spec (Key, Key'Length / 4, Nr);
      begin
         AES_Model.Lemma_Cipher_Cong
           (AES_Model.BA_To_B16 (X), AES_Model.BA_To_B16 (Y), KE, KE, Nr);
      end;
   end Lemma_AES_BA_Eq;

end SPARK.Crypto.AES_GCM_Model;
