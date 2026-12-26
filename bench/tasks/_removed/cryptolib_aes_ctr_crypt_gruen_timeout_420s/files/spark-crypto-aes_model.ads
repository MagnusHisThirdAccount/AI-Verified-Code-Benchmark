--  Reviewable FIPS 197 functional model of the AES block cipher, shared by the
--  table implementation (SPARK.Crypto.AES) and the bitsliced one
--  (SPARK.Crypto.AES_BS): the §5.1 round transforms, the §5.2 key schedule, the
--  Cipher composition, and AES_Block (the 16-byte ciphertext value).  The
--  transform specs are reviewable against FIPS 197 by eye; both implementations
--  are proved to compute AES_Block.  Most functions are ghost; SBox/XTime and
--  the constant-time CT_SBox/Sub_Word are shared runtime helpers.

with Interfaces;

package SPARK.Crypto.AES_Model
  with SPARK_Mode => On
is
   use type SPARK.Crypto.Byte;
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  AES state / words: byte order is column-major (FIPS 197 §3.4),
   --  state byte (col*4 + row).
   type Byte16 is array (Natural range 0 .. 15) of Byte;
   type Word   is array (Natural range 0 .. 3)  of Byte;
   --  Key schedule: up to 60 words (AES-256: 4*(14+1)).
   type Schedule is array (Natural range 0 .. 59) of Word;

   type SBox_T is array (Byte) of Byte;
   SBox : constant SBox_T :=
     (16#63#, 16#7c#, 16#77#, 16#7b#, 16#f2#, 16#6b#, 16#6f#, 16#c5#,
      16#30#, 16#01#, 16#67#, 16#2b#, 16#fe#, 16#d7#, 16#ab#, 16#76#,
      16#ca#, 16#82#, 16#c9#, 16#7d#, 16#fa#, 16#59#, 16#47#, 16#f0#,
      16#ad#, 16#d4#, 16#a2#, 16#af#, 16#9c#, 16#a4#, 16#72#, 16#c0#,
      16#b7#, 16#fd#, 16#93#, 16#26#, 16#36#, 16#3f#, 16#f7#, 16#cc#,
      16#34#, 16#a5#, 16#e5#, 16#f1#, 16#71#, 16#d8#, 16#31#, 16#15#,
      16#04#, 16#c7#, 16#23#, 16#c3#, 16#18#, 16#96#, 16#05#, 16#9a#,
      16#07#, 16#12#, 16#80#, 16#e2#, 16#eb#, 16#27#, 16#b2#, 16#75#,
      16#09#, 16#83#, 16#2c#, 16#1a#, 16#1b#, 16#6e#, 16#5a#, 16#a0#,
      16#52#, 16#3b#, 16#d6#, 16#b3#, 16#29#, 16#e3#, 16#2f#, 16#84#,
      16#53#, 16#d1#, 16#00#, 16#ed#, 16#20#, 16#fc#, 16#b1#, 16#5b#,
      16#6a#, 16#cb#, 16#be#, 16#39#, 16#4a#, 16#4c#, 16#58#, 16#cf#,
      16#d0#, 16#ef#, 16#aa#, 16#fb#, 16#43#, 16#4d#, 16#33#, 16#85#,
      16#45#, 16#f9#, 16#02#, 16#7f#, 16#50#, 16#3c#, 16#9f#, 16#a8#,
      16#51#, 16#a3#, 16#40#, 16#8f#, 16#92#, 16#9d#, 16#38#, 16#f5#,
      16#bc#, 16#b6#, 16#da#, 16#21#, 16#10#, 16#ff#, 16#f3#, 16#d2#,
      16#cd#, 16#0c#, 16#13#, 16#ec#, 16#5f#, 16#97#, 16#44#, 16#17#,
      16#c4#, 16#a7#, 16#7e#, 16#3d#, 16#64#, 16#5d#, 16#19#, 16#73#,
      16#60#, 16#81#, 16#4f#, 16#dc#, 16#22#, 16#2a#, 16#90#, 16#88#,
      16#46#, 16#ee#, 16#b8#, 16#14#, 16#de#, 16#5e#, 16#0b#, 16#db#,
      16#e0#, 16#32#, 16#3a#, 16#0a#, 16#49#, 16#06#, 16#24#, 16#5c#,
      16#c2#, 16#d3#, 16#ac#, 16#62#, 16#91#, 16#95#, 16#e4#, 16#79#,
      16#e7#, 16#c8#, 16#37#, 16#6d#, 16#8d#, 16#d5#, 16#4e#, 16#a9#,
      16#6c#, 16#56#, 16#f4#, 16#ea#, 16#65#, 16#7a#, 16#ae#, 16#08#,
      16#ba#, 16#78#, 16#25#, 16#2e#, 16#1c#, 16#a6#, 16#b4#, 16#c6#,
      16#e8#, 16#dd#, 16#74#, 16#1f#, 16#4b#, 16#bd#, 16#8b#, 16#8a#,
      16#70#, 16#3e#, 16#b5#, 16#66#, 16#48#, 16#03#, 16#f6#, 16#0e#,
      16#61#, 16#35#, 16#57#, 16#b9#, 16#86#, 16#c1#, 16#1d#, 16#9e#,
      16#e1#, 16#f8#, 16#98#, 16#11#, 16#69#, 16#d9#, 16#8e#, 16#94#,
      16#9b#, 16#1e#, 16#87#, 16#e9#, 16#ce#, 16#55#, 16#28#, 16#df#,
      16#8c#, 16#a1#, 16#89#, 16#0d#, 16#bf#, 16#e6#, 16#42#, 16#68#,
      16#41#, 16#99#, 16#2d#, 16#0f#, 16#b0#, 16#54#, 16#bb#, 16#16#);

   --  Round constants (low byte of the Rcon word).  Indexed by I/Nk in 1..10;
   --  sized 0..15 so the index can never be out of range.
   type Rcon_T is array (Natural range 0 .. 15) of Byte;
   Rcon : constant Rcon_T :=
     (1 => 16#01#, 2 => 16#02#, 3 => 16#04#, 4 => 16#08#, 5 => 16#10#,
      6 => 16#20#, 7 => 16#40#, 8 => 16#80#, 9 => 16#1b#, 10 => 16#36#,
      others => 0);

   --  The original (variable-time) xtime, kept as the reference for the proof
   --  of functional equivalence below.
   function XTime_Ref (B : Byte) return Byte is
     (Interfaces.Shift_Left (B, 1)
      xor (if (B and 16#80#) /= 0 then 16#1b# else 0))
     with Ghost;

   --  GF(2^8) multiply-by-x (xtime): <<1, reduce by 0x1b if bit 7 set.
   --  Branch-free; proved identical to the branching reference.
   function XTime (B : Byte) return Byte is
     (Interfaces.Shift_Left (B, 1)
      xor (16#1b# and (Byte (0) - Interfaces.Shift_Right (B, 7))))
     with Post => XTime'Result = XTime_Ref (B);

   --  Constant-time byte-equality mask: 16#FF# when A = B, else 0.
   function CT_Eq (A, B : Byte) return Byte is
     (Interfaces.Shift_Right ((A xor B) or (Byte (0) - (A xor B)), 7) - 1)
     with Post => CT_Eq'Result = (if A = B then 16#FF# else 16#00#);

   --  Constant-time S-box: scan the whole table, select by mask (no secret
   --  index).  Proved to return exactly SBox(X).
   function CT_SBox (X : Byte) return Byte
     with Post => CT_SBox'Result = SBox (X);

   function Sub_Word (W : Word) return Word is
     (CT_SBox (W (0)), CT_SBox (W (1)), CT_SBox (W (2)), CT_SBox (W (3)));

   function Rot_Word (W : Word) return Word is
     (W (1), W (2), W (3), W (0));

   --------------------------------------------------------------------------
   --  Reviewable FIPS 197 §5.1 functional model of the round transforms.
   --------------------------------------------------------------------------

   --  §5.1.1 SubBytes: S-box every state byte.
   function Sub_Bytes_Spec (S : Byte16) return Byte16 is
     ([for I in 0 .. 15 => SBox (S (I))])
     with Ghost;

   --  §5.1.2 ShiftRows: cyclically left-shift row r by r.  In column-major
   --  bytes, the new (col,row) byte is the old ((col+row) mod 4, row) byte.
   function Shift_Rows_Spec (S : Byte16) return Byte16 is
     ([for I in 0 .. 15 =>
         S (4 * (((I / 4) + (I mod 4)) mod 4) + (I mod 4))])
     with Ghost;

   --  §5.1.3 MixColumns: one output byte, the {02}/{03}/{01}/{01} circulant
   --  GF(2^8) combination of its column (XTime is multiply-by-{02}).
   function MC_Byte (S : Byte16; I : Natural) return Byte is
     (case I mod 4 is
        when 0 =>
          XTime (S (4 * (I / 4)))
          xor (XTime (S (4 * (I / 4) + 1)) xor S (4 * (I / 4) + 1))
          xor S (4 * (I / 4) + 2) xor S (4 * (I / 4) + 3),
        when 1 =>
          S (4 * (I / 4)) xor XTime (S (4 * (I / 4) + 1))
          xor (XTime (S (4 * (I / 4) + 2)) xor S (4 * (I / 4) + 2))
          xor S (4 * (I / 4) + 3),
        when 2 =>
          S (4 * (I / 4)) xor S (4 * (I / 4) + 1)
          xor XTime (S (4 * (I / 4) + 2))
          xor (XTime (S (4 * (I / 4) + 3)) xor S (4 * (I / 4) + 3)),
        when others =>
          (XTime (S (4 * (I / 4))) xor S (4 * (I / 4)))
          xor S (4 * (I / 4) + 1) xor S (4 * (I / 4) + 2)
          xor XTime (S (4 * (I / 4) + 3)))
     with Ghost, Pre => I <= 15;

   function Mix_Columns_Spec (S : Byte16) return Byte16 is
     ([for I in 0 .. 15 => MC_Byte (S, I)])
     with Ghost;

   --  §5.1.4 AddRoundKey: xor the round-key words into the state columns.
   function Add_Round_Key_Spec
     (S : Byte16; W : Schedule; Round : Natural) return Byte16 is
     ([for I in 0 .. 15 => S (I) xor W (Round * 4 + I / 4) (I mod 4)])
     with Ghost, Pre => Round <= 14;

   --------------------------------------------------------------------------
   --  Reviewable FIPS 197 §5.2 functional model of the key expansion.
   --------------------------------------------------------------------------

   --  The i-th key word taken verbatim from the cipher key (i < Nk).
   function KW_Init (Key : Byte_Array; I : Natural) return Word is
     ((Key (Key'First + 4 * I),     Key (Key'First + 4 * I + 1),
       Key (Key'First + 4 * I + 2), Key (Key'First + 4 * I + 3)))
     with Ghost, Pre => I <= 15 and then 4 * I + 3 < Key'Length;

   function Xor_Word (A, B : Word) return Word is
     ((A (0) xor B (0), A (1) xor B (1), A (2) xor B (2), A (3) xor B (3)))
     with Ghost;

   --  Apply the round constant to a word's first byte (Rcon is {R,0,0,0}).
   function Apply_Rcon (W : Word; R : Byte) return Word is
     ((W (0) xor R, W (1), W (2), W (3)))
     with Ghost;

   --  One key-schedule step over the two predecessor words P1 = w[i-1] and
   --  PNk = w[i-Nk] (FIPS 197 §5.2).  Non-recursive, so KS_Word unfolds to a
   --  single application of it.
   function KS_Step
     (P1, PNk : Word; Nk : Natural; I : Natural) return Word is
     (if I mod Nk = 0 then
        Xor_Word (PNk, Apply_Rcon (Sub_Word (Rot_Word (P1)), Rcon (I / Nk)))
      elsif Nk > 6 and then I mod Nk = 4 then
        Xor_Word (PNk, Sub_Word (P1))
      else
        Xor_Word (PNk, P1))
     with Ghost, Pre => (Nk = 4 or else Nk = 8) and then I <= 59;

   function KS_Word (Key : Byte_Array; Nk : Natural; I : Natural) return Word is
     (if I < Nk then KW_Init (Key, I)
      else KS_Step (KS_Word (Key, Nk, I - 1), KS_Word (Key, Nk, I - Nk), Nk, I))
     with Ghost,
          Pre => (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                 and then I <= 59,
          Subprogram_Variant => (Decreases => I);
   --  Opaque except in the unfold lemmas below.
   pragma Annotate (GNATprove, Hide_Info, "Expression_Function_Body", KS_Word);

   --  The full 0 .. 59 schedule: KS_Word up to the used count 4*(Nr+1), then
   --  the zero padding the implementations leave in the unused tail words.
   function KeyExpansion_Spec
     (Key : Byte_Array; Nk : Natural; Nr : Natural) return Schedule
     with Ghost,
          Pre => (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                 and then ((Nk = 4 and then Nr = 10)
                           or else (Nk = 8 and then Nr = 14)),
          Post => (for all I in 0 .. 59 =>
                     KeyExpansion_Spec'Result (I)
                     = (if I < 4 * (Nr + 1) then KS_Word (Key, Nk, I)
                        else (0, 0, 0, 0)));

   --  Definitional unfold of KS_Word for a key word (I < Nk).
   procedure Lemma_KS_Word_Base (Key : Byte_Array; Nk : Natural; I : Natural)
     with Ghost,
          Pre => (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                 and then I < Nk,
          Post => KS_Word (Key, Nk, I) = KW_Init (Key, I);

   --  Definitional unfold of KS_Word at a word index past the key (I >= Nk).
   procedure Lemma_KS_Word_Step (Key : Byte_Array; Nk : Natural; I : Natural)
     with Ghost,
          Pre => (Nk = 4 or else Nk = 8) and then Key'Length = 4 * Nk
                 and then I in Nk .. 59,
          Post => KS_Word (Key, Nk, I) =
                    KS_Step (KS_Word (Key, Nk, I - 1),
                             KS_Word (Key, Nk, I - Nk), Nk, I);

   --------------------------------------------------------------------------
   --  Reviewable FIPS 197 §5.1 functional model of the full cipher.
   --------------------------------------------------------------------------

   --  One full round (SubBytes, ShiftRows, MixColumns, AddRoundKey).
   function Round_Spec (S : Byte16; W : Schedule; Round : Natural) return Byte16
   is
     (Add_Round_Key_Spec
        (Mix_Columns_Spec (Shift_Rows_Spec (Sub_Bytes_Spec (S))), W, Round))
     with Ghost, Pre => Round <= 14;

   --  Rounds 1 .. N folded over the post-initial-AddRoundKey state S0.
   function Rounds_Fold (S0 : Byte16; W : Schedule; N : Natural) return Byte16
   is
     (if N = 0 then S0 else Round_Spec (Rounds_Fold (S0, W, N - 1), W, N))
     with Ghost, Pre => N <= 13, Subprogram_Variant => (Decreases => N);

   --  Final round: SubBytes, ShiftRows, then the last AddRoundKey.
   function Final_Round_Spec
     (S : Byte16; W : Schedule; Nr : Natural) return Byte16
   is
     (Add_Round_Key_Spec (Shift_Rows_Spec (Sub_Bytes_Spec (S)), W, Nr))
     with Ghost, Pre => Nr <= 14;

   --  FIPS 197 §5.1 Cipher() as a value.
   function Cipher_Spec
     (Input : Byte16; W : Schedule; Nr : Natural) return Byte16
   is
     (Final_Round_Spec
        (Rounds_Fold (Add_Round_Key_Spec (Input, W, 0), W, Nr - 1), W, Nr))
     with Ghost, Pre => Nr = 10 or else Nr = 14;

   --  Definitional unfold of Rounds_Fold at a fresh index N.
   procedure Lemma_Rounds_Fold_Step (S0 : Byte16; W : Schedule; N : Natural)
     with Ghost, Pre => N in 1 .. 13,
          Post => Rounds_Fold (S0, W, N)
                  = Round_Spec (Rounds_Fold (S0, W, N - 1), W, N);

   --  Congruence of the round fold over BOTH the seed state and the schedule.
   procedure Lemma_Rounds_Fold_Cong
     (S1, S2 : Byte16; W1, W2 : Schedule; N : Natural)
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre  => S1 = S2 and then W1 = W2 and then N <= 13,
          Post => Rounds_Fold (S1, W1, N) = Rounds_Fold (S2, W2, N);

   --  Hence the whole cipher is congruent in (input state, schedule).
   procedure Lemma_Cipher_Cong
     (S1, S2 : Byte16; W1, W2 : Schedule; Nr : Natural)
     with Ghost,
          Pre  => S1 = S2 and then W1 = W2 and then (Nr = 10 or else Nr = 14),
          Post => Cipher_Spec (S1, W1, Nr) = Cipher_Spec (S2, W2, Nr);

   --------------------------------------------------------------------------
   --  Public block-cipher value: Input bytes -> state, the FIPS 197 cipher
   --  over the schedule, state -> output bytes.
   --------------------------------------------------------------------------

   function BA_To_B16 (Input : Byte_Array) return Byte16 is
     ([for I in 0 .. 15 => Input (Input'First + I)])
     with Ghost, Pre => Input'Length = 16,
          Post => (for all I in 0 .. 15 =>
                     BA_To_B16'Result (I) = Input (Input'First + I));

   function B16_To_BA (S : Byte16) return Byte_Array is
     ([for I in 1 .. 16 => S (I - 1)])
     with Ghost,
          Post => B16_To_BA'Result'First = 1 and then B16_To_BA'Result'Last = 16
                  and then (for all I in 1 .. 16 => B16_To_BA'Result (I) = S (I - 1));

   --  The FIPS 197 AES block cipher as a 16-byte value (ghost): ciphertext of
   --  the 16-byte Input under Key (16 or 32 bytes).
   function AES_Block (Key : Byte_Array; Input : Byte_Array) return Byte_Array is
     (B16_To_BA
        (Cipher_Spec
           (BA_To_B16 (Input),
            KeyExpansion_Spec (Key, Key'Length / 4,
                               (if Key'Length = 16 then 10 else 14)),
            (if Key'Length = 16 then 10 else 14))))
     with Ghost,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then Input'Length = 16;

end SPARK.Crypto.AES_Model;
