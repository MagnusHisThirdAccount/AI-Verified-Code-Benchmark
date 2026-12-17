package body SPARK.Crypto.AES_CTR_Model
  with SPARK_Mode => On
is

   procedure Lemma_Pw2_Add (A, B : Natural) is
   begin
      if B > 0 then
         Lemma_Pw2_Add (A, B - 1);
         pragma Assert (Pw2 (A + B) = 2 * Pw2 (A + B - 1));
         pragma Assert (Pw2 (B) = 2 * Pw2 (B - 1));
      end if;
   end Lemma_Pw2_Add;

   procedure Lemma_Ctr_Val_Ext (C : Byte_Array; M : Natural) is
   begin
      null;
   end Lemma_Ctr_Val_Ext;

   procedure Lemma_Ctr_Val_Frame (C1, C2 : Byte_Array; M : Natural) is
   begin
      if M >= 1 then
         Lemma_Ctr_Val_Frame (C1, C2, M - 1);
         Lemma_Ctr_Val_Ext (C1, M - 1);
         Lemma_Ctr_Val_Ext (C2, M - 1);
         pragma Assert
           (C1 (C1'First + (15 - (M - 1))) = C2 (C2'First + (15 - (M - 1))));
      end if;
   end Lemma_Ctr_Val_Frame;

   procedure Lemma_Ctr_Val_Upd (C0, C1 : Byte_Array; Pos, M : Natural) is
   begin
      if M >= 1 then
         Lemma_Ctr_Val_Upd (C0, C1, Pos, M - 1);
         Lemma_Ctr_Val_Ext (C1, M - 1);
         Lemma_Ctr_Val_Ext (C0, M - 1);
         if Pos /= M - 1 then
            pragma Assert
              (C1 (C1'First + (15 - (M - 1))) = C0 (C0'First + (15 - (M - 1))));
         end if;
      end if;
   end Lemma_Ctr_Val_Upd;

   procedure Lemma_Ctr_Bound (C : Byte_Array; M : Natural) is
   begin
      if M >= 1 then
         Lemma_Ctr_Bound (C, M - 1);
         Lemma_Ctr_Val_Ext (C, M - 1);
         Lemma_Pw2_Add (8 * (M - 1), 8);
         pragma Assert (Pw2 (8) = 256);
         pragma Assert (Pw2 (8 * (M - 1)) > 0);
         pragma Assert (To_Bi (C (C'First + (15 - (M - 1)))) >= 0);
         pragma Assert (To_Bi (C (C'First + (15 - (M - 1)))) <= 255);
         pragma Assert
           (To_Bi (C (C'First + (15 - (M - 1)))) * Pw2 (8 * (M - 1))
            <= 255 * Pw2 (8 * (M - 1)));
         pragma Assert (Ctr_Val_Aux (C, M)
                        <= Pw2 (8 * (M - 1)) - 1 + 255 * Pw2 (8 * (M - 1)));
      end if;
   end Lemma_Ctr_Bound;

   procedure Lemma_All_FF (C : Byte_Array; M : Natural) is
   begin
      if M >= 1 then
         Lemma_All_FF (C, M - 1);
         Lemma_Ctr_Val_Ext (C, M - 1);
         Lemma_Pw2_Add (8 * (M - 1), 8);
         pragma Assert (Pw2 (8) = 256);
         pragma Assert (C (C'First + (15 - (M - 1))) = 16#FF#);
         pragma Assert (To_Bi (C (C'First + (15 - (M - 1)))) = 255);
      end if;
   end Lemma_All_FF;

   procedure Lemma_Inc_Iter (Old_C, Top, New_C : Byte_Array; Pos : Natural) is
   begin
      --  Value moves by (new limb - old limb) * 2**(8*Pos).
      Lemma_Ctr_Val_Upd (Top, New_C, Pos, 16);
      Lemma_Pw2_Add (8 * Pos, 8);
      pragma Assert (Pw2 (8) = 256);
      pragma Assert (Pw2 (8 * (Pos + 1)) = 256 * Pw2 (8 * Pos));
      if New_C (New_C'First + (15 - Pos)) = 0 then
         --  Wrapped: old limb was 0xFF, so the delta is -255.
         pragma Assert (Top (Top'First + (15 - Pos)) = 16#FF#);
         pragma Assert
           (To_Bi (New_C (New_C'First + (15 - Pos)))
            - To_Bi (Top (Top'First + (15 - Pos))) = -To_Bi (Byte'(16#FF#)));
      else
         --  Settled: new limb = old limb + 1 (no wrap), so the delta is +1.
         pragma Assert
           (To_Bi (New_C (New_C'First + (15 - Pos)))
            = To_Bi (Top (Top'First + (15 - Pos))) + 1);
      end if;
   end Lemma_Inc_Iter;

   procedure Lemma_Ctr_Inj (X, Y : Byte_Array; M : Natural) is
   begin
      if M >= 1 then
         Lemma_Ctr_Val_Ext (X, M - 1);
         Lemma_Ctr_Val_Ext (Y, M - 1);
         Lemma_Ctr_Bound (X, M - 1);
         Lemma_Ctr_Bound (Y, M - 1);
         declare
            W  : constant Big.Big_Integer := Pw2 (8 * (M - 1));
            DX : constant Big.Big_Integer := To_Bi (X (X'First + (15 - (M - 1))));
            DY : constant Big.Big_Integer := To_Bi (Y (Y'First + (15 - (M - 1))));
         begin
            pragma Assert (W > 0);
            pragma Assert
              ((DX - DY) * W = Ctr_Val_Aux (Y, M - 1) - Ctr_Val_Aux (X, M - 1));
            --  The low parts differ by less than one top-limb weight, so the
            --  top limbs must be equal (else |(DX-DY)*W| >= W).
            pragma Assert (if DX > DY then (DX - DY) * W >= W);
            pragma Assert (if DX < DY then (DX - DY) * W <= -W);
            pragma Assert (DX = DY);
            pragma Assert
              (X (X'First + (15 - (M - 1))) = Y (Y'First + (15 - (M - 1))));
            pragma Assert (Ctr_Val_Aux (X, M - 1) = Ctr_Val_Aux (Y, M - 1));
            Lemma_Ctr_Inj (X, Y, M - 1);
         end;
      end if;
   end Lemma_Ctr_Inj;

   procedure Lemma_Block_Cong (Key, X, Y : Byte_Array) is
   begin
      Lemma_Ctr_Inj (X, Y, 16);   --  for all I: X limb I = Y limb I
      for J in 0 .. 15 loop
         --  Instantiate the limb equality at I = 15 - J (the limb of byte J).
         declare
            II : constant Natural := 15 - J;
         begin
            pragma Assert
              (X (X'First + (15 - II)) = Y (Y'First + (15 - II)));
            pragma Assert (15 - II = J);
            pragma Assert (X (X'First + J) = Y (Y'First + J));
         end;
         pragma Loop_Invariant
           (for all JJ in 0 .. J => X (X'First + JJ) = Y (Y'First + JJ));
      end loop;
      pragma Assert (AES_Model.BA_To_B16 (X) = AES_Model.BA_To_B16 (Y));
      --  Equal input states + identical schedule => equal ciphertext.
      declare
         Nr : constant Natural := (if Key'Length = 16 then 10 else 14);
         KE : constant AES_Model.Schedule :=
           AES_Model.KeyExpansion_Spec (Key, Key'Length / 4, Nr);
      begin
         AES_Model.Lemma_Cipher_Cong
           (AES_Model.BA_To_B16 (X), AES_Model.BA_To_B16 (Y), KE, KE, Nr);
      end;
      pragma Assert
        (for all Pos in 1 .. 16 =>
           AES_Model.AES_Block (Key, X) (Pos)
           = AES_Model.AES_Block (Key, Y) (Pos));
   end Lemma_Block_Cong;

   procedure Lemma_Block_Eq_At
     (Key : Byte_Array; A : Byte_Array; Off : Natural; Blk : Byte_Array)
   is
      Nr : constant Natural := (if Key'Length = 16 then 10 else 14);
      KE : constant AES_Model.Schedule :=
        AES_Model.KeyExpansion_Spec (Key, Key'Length / 4, Nr);
   begin
      --  BA_To_B16 of the sub-block (a slice expression of the whole A) equals
      --  BA_To_B16 of Blk, byte-for-byte; congruence then equates the ciphertext.
      pragma Assert
        (for all I in 0 .. 15 =>
           AES_Model.BA_To_B16 (A (A'First + Off .. A'First + Off + 15)) (I)
           = AES_Model.BA_To_B16 (Blk) (I));
      pragma Assert
        (AES_Model.BA_To_B16 (A (A'First + Off .. A'First + Off + 15))
         = AES_Model.BA_To_B16 (Blk));
      AES_Model.Lemma_Cipher_Cong
        (AES_Model.BA_To_B16 (A (A'First + Off .. A'First + Off + 15)),
         AES_Model.BA_To_B16 (Blk), KE, KE, Nr);
      pragma Assert
        (for all Pos in 1 .. 16 =>
           AES_Model.AES_Block
             (Key, A (A'First + Off .. A'First + Off + 15)) (Pos)
           = AES_Model.AES_Block (Key, Blk) (Pos));
   end Lemma_Block_Eq_At;

   procedure Lemma_Tail_FF_Step (C : Byte_Array; J : Natural) is
   begin
      null;
   end Lemma_Tail_FF_Step;

   --  Recursive engine for Lemma_Inc_Bytes_Val: over the low M limbs the +1
   --  carry either is still rippling (the low M limbs of C were all 0xFF, so
   --  Inc_Bytes turned them to 0) or has settled (value rose by exactly one).
   procedure Lemma_Inc_Bytes_Aux (C : Byte_Array; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => C'Length = 16 and then M <= 16,
          Post =>
            (if Tail_FF (C, C'Last - M)
             then Ctr_Val_Aux (Inc_Bytes (C), M) = 0
                  and then Ctr_Val_Aux (C, M) = Pw2 (8 * M) - 1
             else Ctr_Val_Aux (Inc_Bytes (C), M) = Ctr_Val_Aux (C, M) + 1)
   is
      R : constant Byte_Array := Inc_Bytes (C);
   begin
      if M >= 1 then
         Lemma_Inc_Bytes_Aux (C, M - 1);
         Lemma_Ctr_Val_Ext (R, M - 1);
         Lemma_Ctr_Val_Ext (C, M - 1);
         Lemma_Pw2_Add (8 * (M - 1), 8);
         pragma Assert (Pw2 (8) = 256);
         declare
            K0 : constant Natural := C'Last - (M - 1);   --  limb M-1 byte
         begin
            pragma Assert (K0 = C'First + (15 - (M - 1)));
            pragma Assert (K0 - 1 = C'Last - M);
            Lemma_Tail_FF_Step (C, K0);   --  Tail_FF(C,K0-1) = (C(K0)=0xFF & Tail_FF(C,K0))
            --  IH is conditioned on Tail_FF(C, C'Last-(M-1)) = Tail_FF(C, K0).
            pragma Assert (C'Last - (M - 1) = K0);
            --  R limb M-1 = R(K0), and R(K0)'s carry test is exactly Tail_FF(C,K0).
            pragma Assert (R (K0) = (if Tail_FF (C, K0) then C (K0) + 1 else C (K0)));
            pragma Assert (if Tail_FF (C, K0) and then C (K0) = 16#FF#
                           then R (K0) = 0);
            pragma Assert (if Tail_FF (C, K0) and then C (K0) /= 16#FF#
                           then To_Bi (R (K0)) = To_Bi (C (K0)) + 1);
            pragma Assert (if not Tail_FF (C, K0) then R (K0) = C (K0));
         end;
      end if;
   end Lemma_Inc_Bytes_Aux;

   procedure Lemma_Ctr_Seq_Step (C : Byte_Array; N : Natural) is
   begin
      null;
   end Lemma_Ctr_Seq_Step;

   procedure Lemma_Inc_Bytes_Val (C : Byte_Array) is
   begin
      Lemma_Inc_Bytes_Aux (C, 16);
      if Tail_FF (C, C'Last - 16) then
         Lemma_Mod_Self (Pw2 (128));
         pragma Assert (Ctr_Val (C) + 1 = Pw2 (128));
      else
         Lemma_Ctr_Bound (Inc_Bytes (C), 16);
         Lemma_Mod_Small (Ctr_Val (C) + 1, Pw2 (128));
      end if;
   end Lemma_Inc_Bytes_Val;

   procedure Lemma_Mod_Small (A, M : Big.Big_Integer) is
   begin
      pragma Assert (A mod M = A);
   end Lemma_Mod_Small;

   procedure Lemma_Mod_KM (Z, K, M : Big.Big_Integer) is
   begin
      pragma Assert ((Z - K * M) mod M = Z mod M);
   end Lemma_Mod_KM;

   procedure Lemma_Mod_Self (M : Big.Big_Integer) is
   begin
      Lemma_Mod_KM (M, Big.To_Big_Integer (1), M);
      Lemma_Mod_Small (Big.To_Big_Integer (0), M);
   end Lemma_Mod_Self;

end SPARK.Crypto.AES_CTR_Model;
