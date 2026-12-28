with Interfaces; use Interfaces;
with SPARK.Crypto.AES_Model; use SPARK.Crypto.AES_Model;

package body SPARK.Crypto.AES
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_8;
   use type Byte_Array;   --  Byte_Array equality in the AES_Block postcondition

   --  The reviewable FIPS 197 model (round transforms, key schedule, Cipher,
   --  AES_Block) lives in SPARK.Crypto.AES_Model, shared with the bitsliced
   --  implementation.  The in-place procedures below are proved to realise it.

   procedure Add_Round_Key (S : in out Byte16; W : Schedule; Round : Natural)
     with Pre  => Round <= 14,
          Post => S = Add_Round_Key_Spec (S'Old, W, Round)
   is
   begin
      AK_Cols : for C in 0 .. 3 loop
         for R in 0 .. 3 loop
            S (4 * C + R) := S (4 * C + R) xor W (Round * 4 + C) (R);
            pragma Loop_Invariant
              (for all I in 0 .. 15 =>
                 (if I / 4 < C or else (I / 4 = C and then I mod 4 <= R)
                  then S (I) = (S'Loop_Entry (AK_Cols) (I)
                                xor W (Round * 4 + I / 4) (I mod 4))
                  else S (I) = S'Loop_Entry (AK_Cols) (I)));
         end loop;
         pragma Loop_Invariant
           (for all I in 0 .. 15 =>
              (if I / 4 <= C
               then S (I) = (S'Loop_Entry (AK_Cols) (I)
                             xor W (Round * 4 + I / 4) (I mod 4))
               else S (I) = S'Loop_Entry (AK_Cols) (I)));
      end loop AK_Cols;
   end Add_Round_Key;

   procedure Sub_Bytes (S : in out Byte16)
     with Post => S = Sub_Bytes_Spec (S'Old)
   is
   begin
      for I in S'Range loop
         S (I) := CT_SBox (S (I));
         pragma Loop_Invariant
           (for all J in 0 .. 15 =>
              (if J <= I then S (J) = SBox (S'Loop_Entry (J))
               else S (J) = S'Loop_Entry (J)));
      end loop;
   end Sub_Bytes;

   procedure Shift_Rows (S : in out Byte16)
     with Post => S = Shift_Rows_Spec (S'Old)
   is
      T : constant Byte16 := S;
   begin
      for R in 1 .. 3 loop
         for C in 0 .. 3 loop
            S (4 * C + R) := T (4 * ((C + R) mod 4) + R);
            pragma Loop_Invariant
              (for all I in 0 .. 15 =>
                 (if (I mod 4 >= 1 and then I mod 4 <= R - 1)
                     or else (I mod 4 = R and then I / 4 <= C)
                  then S (I)
                       = T (4 * (((I / 4) + (I mod 4)) mod 4) + (I mod 4))
                  else S (I) = T (I)));
         end loop;
         pragma Loop_Invariant
           (for all I in 0 .. 15 =>
              (if I mod 4 >= 1 and then I mod 4 <= R
               then S (I) = T (4 * (((I / 4) + (I mod 4)) mod 4) + (I mod 4))
               else S (I) = T (I)));
      end loop;
   end Shift_Rows;

   procedure Mix_Columns (S : in out Byte16)
     with Post => S = Mix_Columns_Spec (S'Old)
   is
      A0, A1, A2, A3 : Byte;
   begin
      for C in 0 .. 3 loop
         A0 := S (4 * C);     A1 := S (4 * C + 1);
         A2 := S (4 * C + 2); A3 := S (4 * C + 3);
         S (4 * C)     := XTime (A0) xor (XTime (A1) xor A1) xor A2 xor A3;
         S (4 * C + 1) := A0 xor XTime (A1) xor (XTime (A2) xor A2) xor A3;
         S (4 * C + 2) := A0 xor A1 xor XTime (A2) xor (XTime (A3) xor A3);
         S (4 * C + 3) := (XTime (A0) xor A0) xor A1 xor A2 xor XTime (A3);
         pragma Loop_Invariant
           (for all I in 0 .. 15 =>
              (if I / 4 <= C then S (I) = MC_Byte (S'Loop_Entry, I)
               else S (I) = S'Loop_Entry (I)));
      end loop;
   end Mix_Columns;

   procedure Key_Expansion
     (Key : Byte_Array; Nk : Natural; Nr : Natural; W : out Schedule)
     with Pre => (Nk = 4 or else Nk = 8)
                 and then Key'Length = 4 * Nk
                 and then ((Nk = 4 and then Nr = 10)
                           or else (Nk = 8 and then Nr = 14)),
          Post => W = KeyExpansion_Spec (Key, Nk, Nr)
   is
      Total : constant Natural := 4 * (Nr + 1);   --  44 or 60 words
      Temp  : Word;
   begin
      W := (others => (others => 0));
      for I in 0 .. Nk - 1 loop
         W (I) := (Key (Key'First + 4 * I),     Key (Key'First + 4 * I + 1),
                   Key (Key'First + 4 * I + 2), Key (Key'First + 4 * I + 3));
         pragma Assert (W (I) = KW_Init (Key, I));
         Lemma_KS_Word_Base (Key, Nk, I);
         pragma Assert (W (I) = KS_Word (Key, Nk, I));
         pragma Loop_Invariant
           ((for all J in 0 .. I => W (J) = KS_Word (Key, Nk, J))
            and then (for all J in I + 1 .. 59 => W (J) = (0, 0, 0, 0)));
      end loop;
      for I in Nk .. Total - 1 loop
         Temp := W (I - 1);
         if I mod Nk = 0 then
            Temp := Sub_Word (Rot_Word (Temp));
            Temp (0) := Temp (0) xor Rcon (I / Nk);
            pragma Assert
              (Temp = Apply_Rcon (Sub_Word (Rot_Word (W (I - 1))),
                                  Rcon (I / Nk)));
         elsif Nk > 6 and then I mod Nk = 4 then
            Temp := Sub_Word (Temp);
            pragma Assert (Temp = Sub_Word (W (I - 1)));
         else
            pragma Assert (Temp = W (I - 1));
         end if;
         --  Merge the branches: Temp is the §5.2 transform of w[i-1].
         pragma Assert
           (Temp =
              (if I mod Nk = 0
               then Apply_Rcon (Sub_Word (Rot_Word (W (I - 1))), Rcon (I / Nk))
               elsif Nk > 6 and then I mod Nk = 4 then Sub_Word (W (I - 1))
               else W (I - 1)));
         W (I) := (W (I - Nk) (0) xor Temp (0), W (I - Nk) (1) xor Temp (1),
                   W (I - Nk) (2) xor Temp (2), W (I - Nk) (3) xor Temp (3));
         --  W(I) is w[i-Nk] xor Temp; with both predecessors equal to KS_Word,
         --  the step lemma identifies W(I) with KS_Word(Key,Nk,I).
         pragma Assert (W (I) = Xor_Word (W (I - Nk), Temp));
         --  Case-split so I mod Nk is concrete (KS_Step unfolds to one Xor_Word).
         if I mod Nk = 0 then
            pragma Assert
              (KS_Step (W (I - 1), W (I - Nk), Nk, I)
               = Xor_Word (W (I - Nk),
                           Apply_Rcon (Sub_Word (Rot_Word (W (I - 1))),
                                       Rcon (I / Nk))));
            pragma Assert (W (I) = KS_Step (W (I - 1), W (I - Nk), Nk, I));
         elsif Nk > 6 and then I mod Nk = 4 then
            pragma Assert
              (KS_Step (W (I - 1), W (I - Nk), Nk, I)
               = Xor_Word (W (I - Nk), Sub_Word (W (I - 1))));
            pragma Assert (W (I) = KS_Step (W (I - 1), W (I - Nk), Nk, I));
         else
            pragma Assert
              (KS_Step (W (I - 1), W (I - Nk), Nk, I)
               = Xor_Word (W (I - Nk), W (I - 1)));
            pragma Assert (W (I) = KS_Step (W (I - 1), W (I - Nk), Nk, I));
         end if;
         pragma Assert (W (I) = KS_Step (W (I - 1), W (I - Nk), Nk, I));
         pragma Assert (W (I - 1) = KS_Word (Key, Nk, I - 1));
         pragma Assert (W (I - Nk) = KS_Word (Key, Nk, I - Nk));
         --  Rewrite the step over the KS_Word predecessors (congruence).
         if I mod Nk = 0 then
            pragma Assert
              (W (I) = KS_Step (KS_Word (Key, Nk, I - 1),
                                KS_Word (Key, Nk, I - Nk), Nk, I));
         elsif Nk > 6 and then I mod Nk = 4 then
            pragma Assert
              (W (I) = KS_Step (KS_Word (Key, Nk, I - 1),
                                KS_Word (Key, Nk, I - Nk), Nk, I));
         else
            pragma Assert
              (W (I) = KS_Step (KS_Word (Key, Nk, I - 1),
                                KS_Word (Key, Nk, I - Nk), Nk, I));
         end if;
         pragma Assert
           (W (I) = KS_Step (KS_Word (Key, Nk, I - 1),
                             KS_Word (Key, Nk, I - Nk), Nk, I));
         Lemma_KS_Word_Step (Key, Nk, I);
         pragma Assert (W (I) = KS_Word (Key, Nk, I));
         pragma Loop_Invariant
           ((for all J in 0 .. I => W (J) = KS_Word (Key, Nk, J))
            and then (for all J in I + 1 .. 59 => W (J) = (0, 0, 0, 0)));
      end loop;
      --  Match W against the spec aggregate per index, then extensionality.
      for J in 0 .. 59 loop
         pragma Assert
           (KeyExpansion_Spec (Key, Nk, Nr) (J)
            = (if J < 4 * (Nr + 1) then KS_Word (Key, Nk, J)
               else (0, 0, 0, 0)));
         pragma Assert (W (J) = KeyExpansion_Spec (Key, Nk, Nr) (J));
         pragma Loop_Invariant
           (for all M in 0 .. J => W (M) = KeyExpansion_Spec (Key, Nk, Nr) (M));
      end loop;
      pragma Assert (W = KeyExpansion_Spec (Key, Nk, Nr));
   end Key_Expansion;

   procedure Cipher (Input : Byte16; W : Schedule; Nr : Natural; Output : out Byte16)
     with Pre  => Nr = 10 or else Nr = 14,
          Post => Output = Cipher_Spec (Input, W, Nr)
   is
      S : Byte16 := Input;
   begin
      --  The fold seed is the spec term Add_Round_Key_Spec(Input,W,0) written
      --  literally throughout, so it matches Cipher_Spec's unfold by syntax.
      Add_Round_Key (S, W, 0);
      pragma Assert (S = Add_Round_Key_Spec (Input, W, 0));
      for Round in 1 .. Nr - 1 loop
         Sub_Bytes (S);
         Shift_Rows (S);
         Mix_Columns (S);
         Add_Round_Key (S, W, Round);
         --  The four transforms composed equal one Round_Spec; spell out the
         --  unfold so the cross-unit expression function need not be guessed.
         pragma Assert
           (S = Add_Round_Key_Spec
                  (Mix_Columns_Spec
                     (Shift_Rows_Spec
                        (Sub_Bytes_Spec
                           (Rounds_Fold
                              (Add_Round_Key_Spec (Input, W, 0), W, Round - 1)))),
                   W, Round));
         pragma Assert
           (S = Round_Spec
                  (Rounds_Fold (Add_Round_Key_Spec (Input, W, 0), W, Round - 1),
                   W, Round));
         Lemma_Rounds_Fold_Step (Add_Round_Key_Spec (Input, W, 0), W, Round);
         pragma Loop_Invariant
           (S = Rounds_Fold (Add_Round_Key_Spec (Input, W, 0), W, Round));
      end loop;
      pragma Assert
        (S = Rounds_Fold (Add_Round_Key_Spec (Input, W, 0), W, Nr - 1));
      Sub_Bytes (S);
      Shift_Rows (S);
      Add_Round_Key (S, W, Nr);
      pragma Assert (S = Cipher_Spec (Input, W, Nr));
      Output := S;
   end Cipher;

   procedure ECB
     (Key : Byte_Array; Nk : Natural; Nr : Natural;
      Input : Byte_Array; Output : out Byte_Array)
     with Pre => (Nk = 4 or else Nk = 8)
                 and then Key'Length = 4 * Nk
                 and then ((Nk = 4 and then Nr = 10)
                           or else (Nk = 8 and then Nr = 14))
                 and then Input'Length = 16 and then Output'Length = 16,
          Post => (for all I in 0 .. 15 =>
                     Output (Output'First + I) = AES_Block (Key, Input) (1 + I))
   is
      W      : Schedule;
      In16   : Byte16 := (others => 0);
      Out16  : Byte16;
   begin
      Output := (others => 0);
      for I in 0 .. 15 loop
         In16 (I) := Input (Input'First + I);
         pragma Loop_Invariant
           (for all J in 0 .. I => In16 (J) = Input (Input'First + J));
      end loop;
      pragma Assert (In16 = BA_To_B16 (Input));
      Key_Expansion (Key, Nk, Nr, W);
      Cipher (In16, W, Nr, Out16);
      pragma Assert (W = KeyExpansion_Spec (Key, Nk, Nr));
      Lemma_Cipher_Cong
        (In16, BA_To_B16 (Input), W, KeyExpansion_Spec (Key, Nk, Nr), Nr);
      pragma Assert
        (Out16 = Cipher_Spec (BA_To_B16 (Input),
                              KeyExpansion_Spec (Key, Nk, Nr), Nr));
      pragma Assert (Key'Length / 4 = Nk);
      pragma Assert ((if Key'Length = 16 then 10 else 14) = Nr);
      pragma Assert
        (AES_Block (Key, Input)
         = B16_To_BA (Cipher_Spec (BA_To_B16 (Input),
                                   KeyExpansion_Spec (Key, Nk, Nr), Nr)));
      for I in 0 .. 15 loop
         Output (Output'First + I) := Out16 (I);
         pragma Loop_Invariant
           (for all J in 0 .. I => Output (Output'First + J) = Out16 (J));
      end loop;
      pragma Assert
        (for all I in 0 .. 15 =>
           Output (Output'First + I) = AES_Block (Key, Input) (1 + I));
   end ECB;

   procedure AES128_ECB (Key : Byte_Array; Input : Byte_Array; Output : out Byte_Array) is
   begin
      ECB (Key, 4, 10, Input, Output);
   end AES128_ECB;

   procedure AES256_ECB (Key : Byte_Array; Input : Byte_Array; Output : out Byte_Array) is
   begin
      ECB (Key, 8, 14, Input, Output);
   end AES256_ECB;

end SPARK.Crypto.AES;
