with Interfaces; use Interfaces;

package body SPARK.Crypto.AES_Model
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_8;

   function CT_SBox (X : Byte) return Byte is
      R : Byte := 0;
   begin
      for I in SBox'Range loop
         R := R or (SBox (I) and CT_Eq (I, X));
         pragma Loop_Invariant (R = (if X <= I then SBox (X) else 16#00#));
      end loop;
      return R;
   end CT_SBox;

   function KeyExpansion_Spec
     (Key : Byte_Array; Nk : Natural; Nr : Natural) return Schedule
   is
      R : Schedule := (others => (0, 0, 0, 0));
   begin
      for I in 0 .. 4 * (Nr + 1) - 1 loop
         R (I) := KS_Word (Key, Nk, I);
         pragma Loop_Invariant
           ((for all J in 0 .. I => R (J) = KS_Word (Key, Nk, J))
            and then (for all J in I + 1 .. 59 => R (J) = (0, 0, 0, 0)));
      end loop;
      pragma Assert (for all J in 0 .. 4 * (Nr + 1) - 1 =>
                       R (J) = KS_Word (Key, Nk, J));
      pragma Assert (for all J in 4 * (Nr + 1) .. 59 =>
                       R (J) = (0, 0, 0, 0));
      pragma Assert
        (for all J in 0 .. 59 =>
           R (J) = (if J < 4 * (Nr + 1) then KS_Word (Key, Nk, J)
                    else (0, 0, 0, 0)));
      return R;
   end KeyExpansion_Spec;

   procedure Lemma_KS_Word_Base (Key : Byte_Array; Nk : Natural; I : Natural)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", KS_Word);
   begin
      null;
   end Lemma_KS_Word_Base;

   procedure Lemma_KS_Word_Step (Key : Byte_Array; Nk : Natural; I : Natural)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", KS_Word);
   begin
      null;
   end Lemma_KS_Word_Step;

   procedure Lemma_Rounds_Fold_Step (S0 : Byte16; W : Schedule; N : Natural)
   is
   begin
      null;
   end Lemma_Rounds_Fold_Step;

   procedure Lemma_Rounds_Fold_Cong
     (S1, S2 : Byte16; W1, W2 : Schedule; N : Natural)
   is
   begin
      if N = 0 then
         pragma Assert (Rounds_Fold (S1, W1, N) = S1);
         pragma Assert (Rounds_Fold (S2, W2, N) = S2);
      else
         Lemma_Rounds_Fold_Cong (S1, S2, W1, W2, N - 1);
         Lemma_Rounds_Fold_Step (S1, W1, N);
         Lemma_Rounds_Fold_Step (S2, W2, N);
         pragma Assert
           (Round_Spec (Rounds_Fold (S1, W1, N - 1), W1, N)
            = Round_Spec (Rounds_Fold (S2, W2, N - 1), W2, N));
      end if;
   end Lemma_Rounds_Fold_Cong;

   procedure Lemma_Cipher_Cong
     (S1, S2 : Byte16; W1, W2 : Schedule; Nr : Natural)
   is
   begin
      pragma Assert
        (Add_Round_Key_Spec (S1, W1, 0) = Add_Round_Key_Spec (S2, W2, 0));
      Lemma_Rounds_Fold_Cong
        (Add_Round_Key_Spec (S1, W1, 0), Add_Round_Key_Spec (S2, W2, 0),
         W1, W2, Nr - 1);
      pragma Assert
        (Final_Round_Spec
           (Rounds_Fold (Add_Round_Key_Spec (S1, W1, 0), W1, Nr - 1), W1, Nr)
         = Final_Round_Spec
             (Rounds_Fold (Add_Round_Key_Spec (S2, W2, 0), W2, Nr - 1),
              W2, Nr));
   end Lemma_Cipher_Cong;

   --  Subprogram_Variant carried on the recursive declarations needs no body
   --  restatement; the spec contracts above are the proof obligations.

end SPARK.Crypto.AES_Model;
