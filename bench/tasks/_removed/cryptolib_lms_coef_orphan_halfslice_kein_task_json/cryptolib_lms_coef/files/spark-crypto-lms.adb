with Interfaces; use Interfaces;
with SPARK.Crypto.SHA2;

package body SPARK.Crypto.LMS
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_32;
   use type SPARK.Crypto.Byte_Array;

   --  Domain separation constants (RFC 8554 §4/§5), placed at hash-input bytes 20-21.
   D_PBLC : constant Unsigned_16 := 16#8080#;
   D_MESG : constant Unsigned_16 := 16#8181#;
   D_LEAF : constant Unsigned_16 := 16#8282#;
   D_INTR : constant Unsigned_16 := 16#8383#;

   ---------------------------------------------------------------------------
   --  Byte helpers
   ---------------------------------------------------------------------------

   --  Expression function (Hide_Info'd: opaque in the shared context as the
   --  former regular function was); Lemma_U32Str_Def reveals it on demand.
   function U32Str (X : Interfaces.Unsigned_32) return U32_Bytes is
     (1 => Byte (Shift_Right (X, 24) and 16#FF#),
      2 => Byte (Shift_Right (X, 16) and 16#FF#),
      3 => Byte (Shift_Right (X, 8)  and 16#FF#),
      4 => Byte (X and 16#FF#));
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", U32Str);

   --  Expression function (RFC 8554 §3.1.3): the i-th w-bit coefficient of S.
   function Coef (S : Byte_Array; I : Natural; Width : Positive) return Natural is
     (declare
        Per_Byte : constant Positive := 8 / Width;
        V        : constant Byte :=
          Shift_Right (S (S'First + I / Per_Byte),
                       8 - Width * ((I mod Per_Byte) + 1));
      begin
        (case Width is
           when 1      => Natural (V and 1),
           when 2      => Natural (V and 3),
           when 4      => Natural (V and 15),
           when others => Natural (V and 255)));

   --  Coefficient index in range: a coefficient number i < (N*8)/w selects byte
   --  i/(8/w) < N.  Needs 8 mod w = 0, so case-split A to make w concrete.
   procedure Lemma_Coef_Index (A : LMOTS_Algorithm; I : Natural)
     with Ghost,
          Pre  => I < (N * 8) / W (A),
          Post => I / (8 / W (A)) < N
   is
   begin
      case A is
         when LMOTS_SHA256_N32_W1 => null;
         when LMOTS_SHA256_N32_W2 => null;
         when LMOTS_SHA256_N32_W4 => null;
         when LMOTS_SHA256_N32_W8 => null;
      end case;
   end Lemma_Coef_Index;

   --  Coef congruence (array "=" does not auto-fire even for expression funcs).
   procedure Lemma_Coef_Cong (X, Y : Byte_Array; I : Natural; Width : Positive)
     with Ghost,
          Pre  => (Width = 1 or else Width = 2 or else Width = 4 or else Width = 8)
                  and then X'Length >= 1 and then I / (8 / Width) < X'Length
                  and then X = Y,
          Post => Coef (X, I, Width) = Coef (Y, I, Width)
   is
   begin
      null;
   end Lemma_Coef_Cong;

   --  Read a big-endian 32-bit word at byte offset Off into S.
   --  Big-endian 4-byte read.  Expression function (Hide_Info'd so it stays
   --  opaque in the shared context, exactly as the former regular function did);
   --  Lemma_Read_U32_Def reveals it on demand for the U32Str round-trip.
   function Read_U32 (S : Byte_Array; Off : Natural) return Unsigned_32 is
     (Shift_Left (Unsigned_32 (S (S'First + Off)), 24)
      or Shift_Left (Unsigned_32 (S (S'First + Off + 1)), 16)
      or Shift_Left (Unsigned_32 (S (S'First + Off + 2)), 8)
      or Unsigned_32 (S (S'First + Off + 3)))
     with Pre => Off <= S'Length - 4;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Read_U32);

   --  On-demand unfolds for the two Hide_Info'd big-endian codecs.
   procedure Lemma_U32Str_Def (X : Interfaces.Unsigned_32)
     with Ghost,
          Post => U32Str (X)
                  = (1 => Byte (Shift_Right (X, 24) and 16#FF#),
                     2 => Byte (Shift_Right (X, 16) and 16#FF#),
                     3 => Byte (Shift_Right (X, 8)  and 16#FF#),
                     4 => Byte (X and 16#FF#))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", U32Str);
   begin
      null;
   end Lemma_U32Str_Def;

   procedure Lemma_Read_U32_Def (S : Byte_Array; Off : Natural)
     with Ghost, Pre => Off <= S'Length - 4,
          Post => Read_U32 (S, Off)
                  = (Shift_Left (Unsigned_32 (S (S'First + Off)), 24)
                     or Shift_Left (Unsigned_32 (S (S'First + Off + 1)), 16)
                     or Shift_Left (Unsigned_32 (S (S'First + Off + 2)), 8)
                     or Unsigned_32 (S (S'First + Off + 3)))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Read_U32);
   begin
      null;
   end Lemma_Read_U32_Def;

   --  Codec round-trip: reading back a written u32str recovers the value.
   procedure Lemma_Read_Write_U32
     (V : Interfaces.Unsigned_32; S : Byte_Array; Off : Natural)
     with Ghost,
          Pre  => Off <= S'Length - 4
                  and then S (S'First + Off .. S'First + Off + 3) = U32Str (V),
          Post => Read_U32 (S, Off) = V
   is
   begin
      Lemma_U32Str_Def (V);
      Lemma_Read_U32_Def (S, Off);
   end Lemma_Read_Write_U32;

   --  Inverse codec: a 4-byte slice whose Read_U32 is V equals u32str(V) (the
   --  base-256 big-endian representation is unique).  Converse of
   --  Lemma_Read_Write_U32; foundation for recovering a public key's type-code
   --  bytes from its decoded Read_U32 codes (the HSS per-level Sub_Pub
   --  type-code chain that Lemma_RT_Recon consumes -- pending a keygen-loop
   --  extraction to fit its quantified invariant in the --level=2 budget).
   procedure Lemma_U32_Bytes
     (S : Byte_Array; Off : Natural; V : Interfaces.Unsigned_32)
     with Ghost,
          Pre  => Off <= S'Length - 4 and then Read_U32 (S, Off) = V,
          Post => S (S'First + Off .. S'First + Off + 3) = U32Str (V)
   is
   begin
      Lemma_Read_U32_Def (S, Off);
      Lemma_U32Str_Def (V);
   end Lemma_U32_Bytes;

   --  Two slices holding the same four bytes decode to the same u32 -- bridges a
   --  u32 read at an offset to the same read of an embedded sub-buffer (e.g. PKi
   --  embedded at Public_Key offset 4 in HSS_KeyGen).
   procedure Lemma_Read_U32_Cong
     (S1 : Byte_Array; O1 : Natural; S2 : Byte_Array; O2 : Natural)
     with Ghost,
          Pre  => O1 <= S1'Length - 4 and then O2 <= S2'Length - 4
                  and then (for all K in 0 .. 3 =>
                              S1 (S1'First + O1 + K) = S2 (S2'First + O2 + K)),
          Post => Read_U32 (S1, O1) = Read_U32 (S2, O2)
   is
   begin
      Lemma_Read_U32_Def (S1, O1);
      Lemma_Read_U32_Def (S2, O2);
   end Lemma_Read_U32_Cong;

   --  Constrained result subtypes for the byte helpers below -- a constrained
   --  return needs no secondary stack (No_Secondary_Stack / Muen).  N = 32.
   subtype Hash_Bytes  is Byte_Array (1 .. N);
   subtype Cksum_Bytes is Byte_Array (1 .. 2);

   --  SHA-256 of Input, returned as 32 bytes.  The postcondition exposes the
   --  verified SHA-256 digest model so equal-content inputs hash equal
   --  (Lemma_Hash_Cong) -- the structural basis of the hash-chain / Merkle proofs.
   function Hash (Input : Byte_Array) return Hash_Bytes
     with Pre  => Input'Length <= SPARK.Crypto.SHA2.Max_Length,
          Post => (for all I in 0 .. N - 1 =>
                              Hash'Result (1 + I)
                              = SPARK.Crypto.SHA2.Sha256_Digest (Input) (1 + I))
   is
      O : Byte_Array (1 .. N);
   begin
      SPARK.Crypto.SHA2.SHA256 (Input, O);
      return O;
   end Hash;

   --  Hash is a deterministic function of its input bytes: equal-length,
   --  equal-content inputs hash to the same 32 bytes (via the proved SHA-256
   --  digest congruence).  Discharges the opaque-Hash congruence that array "="
   --  does not auto-fire.
   procedure Lemma_Hash_Cong (A, B : Byte_Array)
     with Ghost,
          Pre  => A'Length <= SPARK.Crypto.SHA2.Max_Length
                  and then B'Length <= SPARK.Crypto.SHA2.Max_Length
                  and then A'Length = B'Length
                  and then (for all K in 0 .. A'Length - 1 =>
                              A (A'First + K) = B (B'First + K)),
          Post => Hash (A) = Hash (B)
   is
   begin
      SPARK.Crypto.SHA2.Sha256_Digest_Cong (A, B);
   end Lemma_Hash_Cong;

   --  LM-OTS checksum value model (RFC 8554 §4.4): the running sum
   --  Sum_{i<K} (2^w-1 - coef(Q,i,w)) and the final 16-bit checksum word, so
   --  Checksum is exposed as a deterministic function of Q (Lemma_Checksum_Cong).
   function Cksum_Sum (Q : Byte_Array; A : LMOTS_Algorithm; K : Natural)
      return Unsigned_32
   is (if K = 0 then 0
       else Cksum_Sum (Q, A, K - 1)
            + (Unsigned_32 (Max_Digit (A)) - Unsigned_32 (Coef (Q, K - 1, W (A)))))
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => Q'Length = N and then K <= (N * 8) / W (A),
          Post => Cksum_Sum'Result <= Unsigned_32 (K) * 255;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Cksum_Sum);

   procedure Lemma_Cksum_Sum_Zero (Q : Byte_Array; A : LMOTS_Algorithm)
     with Ghost, Pre => Q'Length = N, Post => Cksum_Sum (Q, A, 0) = 0
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cksum_Sum);
   begin
      null;
   end Lemma_Cksum_Sum_Zero;

   procedure Lemma_Cksum_Sum_Step (Q : Byte_Array; A : LMOTS_Algorithm; K : Natural)
     with Ghost, Pre => Q'Length = N and then K in 1 .. (N * 8) / W (A),
          Post => Cksum_Sum (Q, A, K)
                  = Cksum_Sum (Q, A, K - 1)
                    + (Unsigned_32 (Max_Digit (A))
                       - Unsigned_32 (Coef (Q, K - 1, W (A))))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cksum_Sum);
   begin
      null;
   end Lemma_Cksum_Sum_Step;

   function Cksum_Word (Q : Byte_Array; A : LMOTS_Algorithm) return Unsigned_32
   is (Shift_Left (Cksum_Sum (Q, A, (N * 8) / W (A)), Ls (A)) and 16#FFFF#)
     with Ghost, Pre => Q'Length = N;

   --  LM-OTS checksum of the n-byte string Q (RFC 8554 §4.4), as two bytes.
   function Checksum (Q : Byte_Array; A : LMOTS_Algorithm) return Cksum_Bytes
     with Pre  => Q'Length = N,
          Post => Checksum'Result (1)
                           = Byte (Shift_Right (Cksum_Word (Q, A), 8) and 16#FF#)
                  and then Checksum'Result (2)
                           = Byte (Cksum_Word (Q, A) and 16#FF#)
   is
      Width : constant Positive := W (A);
      Num   : constant Positive := (N * 8) / Width;   --  256 / w
      Maxd  : constant Unsigned_32 := Unsigned_32 (Max_Digit (A));
      Sum   : Unsigned_32 := 0;
   begin
      Lemma_Cksum_Sum_Zero (Q, A);
      for I in 0 .. Num - 1 loop
         Lemma_Coef_Index (A, I);
         Lemma_Cksum_Sum_Step (Q, A, I + 1);
         Sum := Sum + Maxd - Unsigned_32 (Coef (Q, I, Width));
         pragma Loop_Invariant (Sum = Cksum_Sum (Q, A, I + 1));
      end loop;
      pragma Assert (Sum = Cksum_Sum (Q, A, Num));
      Sum := Shift_Left (Sum, Ls (A)) and 16#FFFF#;
      return (1 => Byte (Shift_Right (Sum, 8) and 16#FF#),
              2 => Byte (Sum and 16#FF#));
   end Checksum;

   --  Cksum_Sum (hence Checksum) is a deterministic function of Q's bytes.
   procedure Lemma_Cksum_Sum_Cong
     (X, Y : Byte_Array; A : LMOTS_Algorithm; K : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre  => X'Length = N and then Y'Length = N
                  and then K <= (N * 8) / W (A) and then X = Y,
          Post => Cksum_Sum (X, A, K) = Cksum_Sum (Y, A, K)
   is
   begin
      if K > 0 then
         Lemma_Cksum_Sum_Cong (X, Y, A, K - 1);
         Lemma_Cksum_Sum_Step (X, A, K);
         Lemma_Cksum_Sum_Step (Y, A, K);
         Lemma_Coef_Index (A, K - 1);
         Lemma_Coef_Cong (X, Y, K - 1, W (A));
      else
         Lemma_Cksum_Sum_Zero (X, A);
         Lemma_Cksum_Sum_Zero (Y, A);
      end if;
   end Lemma_Cksum_Sum_Cong;

   procedure Lemma_Checksum_Cong (X, Y : Byte_Array; A : LMOTS_Algorithm)
     with Ghost,
          Pre  => X'Length = N and then Y'Length = N and then X = Y,
          Post => Checksum (X, A) = Checksum (Y, A)
   is
   begin
      Lemma_Cksum_Sum_Cong (X, Y, A, (N * 8) / W (A));
   end Lemma_Checksum_Cong;

   ---------------------------------------------------------------------------
   --  Algorithm decoding
   ---------------------------------------------------------------------------

   --  Total decode functions matching To_LMS / To_LMOTS (the "others" arm mirrors
   --  the body's default), so a verified signature can name the parsed type as a
   --  function of the public-key bytes.
   function LMS_Decode (Code : Unsigned_32) return LMS_Algorithm is
     (case Code is
        when 6 => LMS_SHA256_M32_H10, when 7 => LMS_SHA256_M32_H15,
        when 8 => LMS_SHA256_M32_H20, when 9 => LMS_SHA256_M32_H25,
        when others => LMS_SHA256_M32_H5)
     with Ghost;

   function LMOTS_Decode (Code : Unsigned_32) return LMOTS_Algorithm is
     (case Code is
        when 1 => LMOTS_SHA256_N32_W1, when 2 => LMOTS_SHA256_N32_W2,
        when 3 => LMOTS_SHA256_N32_W4, when others => LMOTS_SHA256_N32_W8)
     with Ghost;

   procedure To_LMOTS (Code : Unsigned_32; A : out LMOTS_Algorithm; Ok : out Boolean)
     with Post => Ok = (Code in 1 .. 4) and then A = LMOTS_Decode (Code)
   is
   begin
      Ok := True;
      case Code is
         when 1 => A := LMOTS_SHA256_N32_W1;
         when 2 => A := LMOTS_SHA256_N32_W2;
         when 3 => A := LMOTS_SHA256_N32_W4;
         when 4 => A := LMOTS_SHA256_N32_W8;
         when others => A := LMOTS_SHA256_N32_W8; Ok := False;
      end case;
   end To_LMOTS;

   procedure To_LMS (Code : Unsigned_32; A : out LMS_Algorithm; Ok : out Boolean)
     with Post => Ok = (Code in 5 .. 9) and then A = LMS_Decode (Code)
   is
   begin
      Ok := True;
      case Code is
         when 5 => A := LMS_SHA256_M32_H5;
         when 6 => A := LMS_SHA256_M32_H10;
         when 7 => A := LMS_SHA256_M32_H15;
         when 8 => A := LMS_SHA256_M32_H20;
         when 9 => A := LMS_SHA256_M32_H25;
         when others => A := LMS_SHA256_M32_H5; Ok := False;
      end case;
   end To_LMS;

   ---------------------------------------------------------------------------
   --  Winternitz hash-chain functional model (RFC 8554 §4.5) + composition.
   --  Chain_Spec(s, from, to) applies one hash step per index j in from..to-1,
   --  each step using the ABSOLUTE index j -- which makes the chain COMPOSE:
   --  signing chains 0..coef, verifying chains coef..max, together = 0..max.
   ---------------------------------------------------------------------------

   --  The 55-byte buffer hashed by one chain step (I || u32(Q) || u16(Idx) ||
   --  u8(J) || Tmp) -- exactly the buffer the impl Chain builds each iteration.
   function Step_Buf
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Tmp : Byte_Array;
      J : Natural) return Byte_Array
   is
     ([for K in 1 .. 16 + 4 + 2 + 1 + N =>
         (if K <= 16 then Ident (Ident'First + (K - 1))
          elsif K <= 20 then U32Str (Q) (K - 16)
          elsif K = 21 then Byte (Shift_Right (Unsigned_16 (Idx), 8) and 16#FF#)
          elsif K = 22 then Byte (Unsigned_16 (Idx) and 16#FF#)
          elsif K = 23 then Byte (J)
          else Tmp (Tmp'First + (K - 24)))])
     with Ghost,
          Pre  => Ident'Length = 16 and then Tmp'Length = N
                  and then Idx <= 65535 and then J <= 255,
          Post => Step_Buf'Result'Length = 16 + 4 + 2 + 1 + N
                  and then Step_Buf'Result'First = 1;

   function Chain_Hash
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Tmp : Byte_Array;
      J : Natural) return Byte_Array
   is (Hash (Step_Buf (Ident, Q, Idx, Tmp, J)))
     with Ghost,
          Pre  => Ident'Length = 16 and then Tmp'Length = N
                  and then Idx <= 65535 and then J <= 255,
          Post => Chain_Hash'Result'Length = N
                  and then Chain_Hash'Result'First = 1;

   function Chain_Spec
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Start : Byte_Array;
      From, To : Natural) return Byte_Array
   is
     (if To <= From then Start
      else Chain_Hash (Ident, Q, Idx,
                       Chain_Spec (Ident, Q, Idx, Start, From, To - 1), To - 1))
     with Ghost, Subprogram_Variant => (Decreases => To),
          Pre  => Ident'Length = 16 and then Start'Length = N
                  and then Idx <= 65535 and then To <= 255,
          Post => Chain_Spec'Result'Length = N;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Chain_Spec);

   procedure Lemma_Chain_Spec_Step
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Start : Byte_Array;
      From, To : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Start'Length = N
                  and then Idx <= 65535 and then To <= 255 and then From < To,
          Post => Chain_Spec (Ident, Q, Idx, Start, From, To)
                  = Chain_Hash (Ident, Q, Idx,
                                Chain_Spec (Ident, Q, Idx, Start, From, To - 1),
                                To - 1)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Chain_Spec);
   begin
      null;
   end Lemma_Chain_Spec_Step;

   procedure Lemma_Chain_Spec_Base
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Start : Byte_Array;
      From, To : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Start'Length = N
                  and then Idx <= 65535 and then To <= 255 and then To <= From,
          Post => Chain_Spec (Ident, Q, Idx, Start, From, To) = Start
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Chain_Spec);
   begin
      null;
   end Lemma_Chain_Spec_Base;

   --  Chain_Hash is congruent in its Tmp argument (array "=" does not auto-fire).
   procedure Lemma_Chain_Hash_Cong
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; T1, T2 : Byte_Array;
      J : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then T1'Length = N and then T2'Length = N
                  and then Idx <= 65535 and then J <= 255 and then T1 = T2,
          Post => Chain_Hash (Ident, Q, Idx, T1, J)
                  = Chain_Hash (Ident, Q, Idx, T2, J)
   is
   begin
      Lemma_Hash_Cong (Step_Buf (Ident, Q, Idx, T1, J),
                       Step_Buf (Ident, Q, Idx, T2, J));
   end Lemma_Chain_Hash_Cong;

   --  Chain composition (RFC 8554 §4.5 chaining): from..to = from..mid then
   --  mid..to.  This is the structural heart of the LM-OTS round-trip.
   procedure Lemma_Chain_Compose
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Start : Byte_Array;
      From, Mid, To : Natural)
     with Ghost, Subprogram_Variant => (Decreases => To),
          Pre  => Ident'Length = 16 and then Start'Length = N
                  and then Idx <= 65535 and then To <= 255
                  and then From <= Mid and then Mid <= To,
          Post => Chain_Spec (Ident, Q, Idx, Start, From, To)
                  = Chain_Spec
                      (Ident, Q, Idx,
                       Chain_Spec (Ident, Q, Idx, Start, From, Mid), Mid, To)
   is
   begin
      if To > Mid then
         Lemma_Chain_Compose (Ident, Q, Idx, Start, From, Mid, To - 1);
         Lemma_Chain_Spec_Step (Ident, Q, Idx, Start, From, To);
         Lemma_Chain_Spec_Step
           (Ident, Q, Idx, Chain_Spec (Ident, Q, Idx, Start, From, Mid), Mid, To);
         --  Both sides unfold to Chain_Hash(.,To-1) of equal (by IH) To-1 chains.
         Lemma_Chain_Hash_Cong
           (Ident, Q, Idx,
            Chain_Spec (Ident, Q, Idx, Start, From, To - 1),
            Chain_Spec
              (Ident, Q, Idx, Chain_Spec (Ident, Q, Idx, Start, From, Mid),
               Mid, To - 1),
            To - 1);
      else
         --  To = Mid: the inner chain mid..to is empty, both sides = ..from..mid.
         Lemma_Chain_Spec_Base
           (Ident, Q, Idx, Chain_Spec (Ident, Q, Idx, Start, From, Mid), Mid, To);
      end if;
   end Lemma_Chain_Compose;

   --  Chain_Spec is congruent in its Start argument (array "=" does not auto-fire);
   --  needed because the Verify side reads y[i] into a local that must bridge to
   --  the Sig_Y slice the spec uses.
   procedure Lemma_Chain_Spec_Start_Cong
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; S1, S2 : Byte_Array;
      From, To : Natural)
     with Ghost, Subprogram_Variant => (Decreases => To),
          Pre  => Ident'Length = 16 and then S1'Length = N and then S2'Length = N
                  and then Idx <= 65535 and then To <= 255 and then S1 = S2,
          Post => Chain_Spec (Ident, Q, Idx, S1, From, To)
                  = Chain_Spec (Ident, Q, Idx, S2, From, To)
   is
   begin
      if To > From then
         Lemma_Chain_Spec_Start_Cong (Ident, Q, Idx, S1, S2, From, To - 1);
         Lemma_Chain_Spec_Step (Ident, Q, Idx, S1, From, To);
         Lemma_Chain_Spec_Step (Ident, Q, Idx, S2, From, To);
         Lemma_Chain_Hash_Cong
           (Ident, Q, Idx,
            Chain_Spec (Ident, Q, Idx, S1, From, To - 1),
            Chain_Spec (Ident, Q, Idx, S2, From, To - 1), To - 1);
      else
         Lemma_Chain_Spec_Base (Ident, Q, Idx, S1, From, To);
         Lemma_Chain_Spec_Base (Ident, Q, Idx, S2, From, To);
      end if;
   end Lemma_Chain_Spec_Start_Cong;

   --  Chain_Hash / Chain_Spec are congruent in the Ident argument (array-"="
   --  wall).  Foundation of the round-trip's Ident bridge (Verify parses the
   --  identifier as a fresh copy of the public key's bytes).
   procedure Lemma_Chain_Hash_Ident_Cong
     (I1, I2 : Byte_Array; Q : Unsigned_32; Idx : Natural; Tmp : Byte_Array;
      J : Natural)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16 and then Tmp'Length = N
                  and then Idx <= 65535 and then J <= 255 and then I1 = I2,
          Post => Chain_Hash (I1, Q, Idx, Tmp, J)
                  = Chain_Hash (I2, Q, Idx, Tmp, J)
   is
   begin
      pragma Assert
        (for all K in 1 .. 16 + 4 + 2 + 1 + N =>
           Step_Buf (I1, Q, Idx, Tmp, J) (K) = Step_Buf (I2, Q, Idx, Tmp, J) (K));
      Lemma_Hash_Cong (Step_Buf (I1, Q, Idx, Tmp, J),
                       Step_Buf (I2, Q, Idx, Tmp, J));
   end Lemma_Chain_Hash_Ident_Cong;

   procedure Lemma_Chain_Spec_Ident_Cong
     (I1, I2 : Byte_Array; Q : Unsigned_32; Idx : Natural; Start : Byte_Array;
      From, To : Natural)
     with Ghost, Subprogram_Variant => (Decreases => To),
          Pre  => I1'Length = 16 and then I2'Length = 16 and then Start'Length = N
                  and then Idx <= 65535 and then To <= 255 and then I1 = I2,
          Post => Chain_Spec (I1, Q, Idx, Start, From, To)
                  = Chain_Spec (I2, Q, Idx, Start, From, To)
   is
   begin
      if To > From then
         Lemma_Chain_Spec_Ident_Cong (I1, I2, Q, Idx, Start, From, To - 1);
         Lemma_Chain_Spec_Step (I1, Q, Idx, Start, From, To);
         Lemma_Chain_Spec_Step (I2, Q, Idx, Start, From, To);
         --  Chain_Hash congruent in Tmp (IH) then in Ident.
         Lemma_Chain_Hash_Cong
           (I1, Q, Idx,
            Chain_Spec (I1, Q, Idx, Start, From, To - 1),
            Chain_Spec (I2, Q, Idx, Start, From, To - 1), To - 1);
         Lemma_Chain_Hash_Ident_Cong
           (I1, I2, Q, Idx,
            Chain_Spec (I2, Q, Idx, Start, From, To - 1), To - 1);
      else
         Lemma_Chain_Spec_Base (I1, Q, Idx, Start, From, To);
         Lemma_Chain_Spec_Base (I2, Q, Idx, Start, From, To);
      end if;
   end Lemma_Chain_Spec_Ident_Cong;

   --  Advance the Winternitz chain for element Idx from value Start, applying
   --  H(I || u32(q) || u16(Idx) || u8(j) || tmp) for j in From .. To-1.
   function Chain
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural;
      Start : Byte_Array; From : Natural; To : Natural) return Hash_Bytes
     with Pre  => Ident'Length = 16 and then Start'Length = N
                  and then Idx <= 65535 and then From <= To and then To <= 255,
          Post => Chain'Result
                           = Chain_Spec (Ident, Q, Idx, Start, From, To)
   is
      Tmp : Byte_Array (1 .. N) := Start;
      Buf : Byte_Array (1 .. 16 + 4 + 2 + 1 + N) := (others => 0);
   begin
      Buf (1 .. 16) := Ident;
      Buf (17 .. 20) := U32Str (Q);
      Buf (21) := Byte (Shift_Right (Unsigned_16 (Idx), 8) and 16#FF#);
      Buf (22) := Byte (Unsigned_16 (Idx) and 16#FF#);
      Lemma_Chain_Spec_Base (Ident, Q, Idx, Start, From, From);
      for J in From .. To - 1 loop
         pragma Loop_Invariant (Buf (1 .. 16) = Ident);
         pragma Loop_Invariant (Buf (17 .. 20) = U32Str (Q));
         pragma Loop_Invariant
           (Buf (21) = Byte (Shift_Right (Unsigned_16 (Idx), 8) and 16#FF#)
            and then Buf (22) = Byte (Unsigned_16 (Idx) and 16#FF#));
         pragma Loop_Invariant (Tmp = Chain_Spec (Ident, Q, Idx, Start, From, J));
         declare
            Tprev : constant Byte_Array (1 .. N) := Tmp with Ghost;
         begin
            Buf (23) := Byte (J);
            Buf (24 .. 23 + N) := Tmp;
            pragma Assert (Buf = Step_Buf (Ident, Q, Idx, Tprev, J));
            Tmp := Hash (Buf);
            Lemma_Hash_Cong (Buf, Step_Buf (Ident, Q, Idx, Tprev, J));
            Lemma_Chain_Spec_Step (Ident, Q, Idx, Start, From, J + 1);
            Lemma_Chain_Hash_Cong
              (Ident, Q, Idx, Tprev,
               Chain_Spec (Ident, Q, Idx, Start, From, J), J);
            pragma Assert
              (Tmp = Chain_Spec (Ident, Q, Idx, Start, From, J + 1));
         end;
      end loop;
      return Tmp;
   end Chain;

   --  'First-agnostic element access (slices / Chain_Spec 'First not pinned to 1).
   function Nth (A : Byte_Array; I : Natural) return Byte is (A (A'First + I))
     with Ghost, Pre => I < A'Length;

   --  Array extensionality via Nth: equal length + equal positional bytes => "="
   --  (handles the sliding "=" between arrays whose 'First differ).
   procedure Lemma_Bytes_Eq (A, B : Byte_Array)
     with Ghost,
          Pre  => A'Length = B'Length
                  and then (for all K in 0 .. A'Length - 1 => Nth (A, K) = Nth (B, K)),
          Post => A = B
   is
   begin
      null;
   end Lemma_Bytes_Eq;

   --  Boolean-equality congruence over array equalities: R = (A1 = B1) with
   --  A1 = A2 and B1 = B2 gives R = (A2 = B2).  Confined to a tiny context so
   --  the trivial step closes amid LMS_Verify_At's bloated --level=2 context.
   procedure Lemma_Result_Eq (R : Boolean; A1, A2, B1, B2 : Byte_Array)
     with Ghost,
          Pre  => R = (A1 = B1) and then A1 = A2 and then B1 = B2,
          Post => R = (A2 = B2)
   is
   begin
      null;
   end Lemma_Result_Eq;

   ---------------------------------------------------------------------------
   --  Functional model of the LM-OTS candidate public key (RFC 8554 §4.6):
   --  Verify recomputes Q' = H(I||u32(q)||u16(D_MESG)||C||message), then K =
   --  H(I||u32(q)||u16(D_PBLC)|| y-chains), each chain advancing the signed
   --  value y[i] from coef_i up to 2^w-1.  C and y[i] are read from the sig,
   --  so this is a pure function of (A, Ident, q, Sig, Off, message).
   ---------------------------------------------------------------------------

   --  The C randomizer slice within the LM-OTS signature at Off.
   function Sig_C (Sig : Byte_Array; Off : Natural) return Byte_Array is
     (Sig (Sig'First + Off + 4 .. Sig'First + Off + 4 + (N - 1)))
     with Ghost,
          Pre  => Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N <= Sig'Length,
          Post => Sig_C'Result'Length = N
                  and then Sig_C'Result'First = Sig'First + Off + 4
                  and then (for all K in 0 .. N - 1 =>
                              Sig_C'Result (Sig'First + Off + 4 + K)
                              = Sig (Sig'First + Off + 4 + K));

   --  The i-th chain value y[i] slice within the LM-OTS signature at Off.
   function Sig_Y (Sig : Byte_Array; Off : Natural; I : Natural) return Byte_Array
   is
     (Sig (Sig'First + Off + 4 + N + I * N ..
           Sig'First + Off + 4 + N + I * N + (N - 1)))
     with Ghost,
          Pre  => Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then I <= Max_P and then Off + 4 + N + I * N + N <= Sig'Length,
          Post => Sig_Y'Result'Length = N
                  and then Sig_Y'Result'First = Sig'First + Off + 4 + N + I * N
                  and then (for all K in 0 .. N - 1 =>
                              Sig_Y'Result (Sig'First + Off + 4 + N + I * N + K)
                              = Sig (Sig'First + Off + 4 + N + I * N + K));

   --  The D_MESG hash input I || u32(q) || u16(D_MESG) || C || message.
   function Msg_Buf
     (Ident : Byte_Array; Q : Unsigned_32; C : Byte_Array; Message : Byte_Array)
      return Byte_Array
   is
     ([for K in 1 .. 22 + N + Message'Length =>
         (if K <= 16 then Nth (Ident, K - 1)
          elsif K <= 20 then U32Str (Q) (K - 16)
          elsif K = 21 then Byte (Shift_Right (D_MESG, 8) and 16#FF#)
          elsif K = 22 then Byte (D_MESG and 16#FF#)
          elsif K <= 22 + N then Nth (C, K - 23)
          else Nth (Message, K - 23 - N))])
     with Ghost,
          Pre  => Ident'Length = 16 and then C'Length = N
                  and then Message'Length <= Max_Message,
          Post => Msg_Buf'Result'Length = 22 + N + Message'Length
                  and then Msg_Buf'Result'First = 1;
   --  Hidden: the big message aggregate's axiom otherwise bloats every VC's
   --  context across the (large, growing) LMS unit.  Unhidden only where unfolded.
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Msg_Buf);

   --  Q' first n bytes = H(Msg_Buf).
   function Msg_Hash
     (Ident : Byte_Array; Q : Unsigned_32; C : Byte_Array; Message : Byte_Array)
      return Byte_Array
   is (Hash (Msg_Buf (Ident, Q, C, Message)))
     with Ghost,
          Pre  => Ident'Length = 16 and then C'Length = N
                  and then Message'Length <= Max_Message,
          Post => Msg_Hash'Result'Length = N and then Msg_Hash'Result'First = 1;

   --  Q_full = Q' (n bytes) || Checksum(Q') (2 bytes); coef_i = Coef(Q_full,i,w).
   function Msg_Hash_Full
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      C : Byte_Array; Message : Byte_Array) return Byte_Array
   is
     ([for K in 1 .. N + 2 =>
         (if K <= N then Nth (Msg_Hash (Ident, Q, C, Message), K - 1)
          else Nth (Checksum (Msg_Hash (Ident, Q, C, Message), A), K - 1 - N))])
     with Ghost,
          Pre  => Ident'Length = 16 and then C'Length = N
                  and then Message'Length <= Max_Message,
          Post => Msg_Hash_Full'Result'Length = N + 2
                  and then Msg_Hash_Full'Result'First = 1;
   --  Hidden: a big Hash+Checksum aggregate; expanded in the candidate loop
   --  invariants it blows the --level=2 budget.  Exposed only in Lemma_Q_Full_Match.
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Msg_Hash_Full);

   --  The i-th candidate chain: advance the signed value y[i] from coef_i to 2^w-1.
   function Cand_Chain
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sig : Byte_Array; Off : Natural; Message : Byte_Array; I : Natural)
      return Byte_Array
   is
     (Chain_Spec
        (Ident, Q, I, Sig_Y (Sig, Off, I),
         Coef (Msg_Hash_Full (A, Ident, Q, Sig_C (Sig, Off), Message), I, W (A)),
         Max_Digit (A)))
     with Ghost,
          Pre  => Ident'Length = 16 and then Message'Length <= Max_Message
                  and then I < P (A)
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + I * N + N <= Sig'Length,
          Post => Cand_Chain'Result'Length = N;
   --  Hidden for the same budget reason; exposed only in Lemma_Cand_Step.
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Cand_Chain);

   --  The D_PBLC hash input I || u32(q) || u16(D_PBLC) || chain_0 .. chain_{p-1}.
   function Cand_Buf
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sig : Byte_Array; Off : Natural; Message : Byte_Array) return Byte_Array
   is
     ([for K in 1 .. 22 + P (A) * N =>
         (if K <= 16 then Nth (Ident, K - 1)
          elsif K <= 20 then U32Str (Q) (K - 16)
          elsif K = 21 then Byte (Shift_Right (D_PBLC, 8) and 16#FF#)
          elsif K = 22 then Byte (D_PBLC and 16#FF#)
          else Nth (Cand_Chain (A, Ident, Q, Sig, Off, Message, (K - 23) / N),
                    (K - 23) mod N))])
     with Ghost,
          Pre  => Ident'Length = 16 and then Message'Length <= Max_Message
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + P (A) * N <= Sig'Length,
          Post => Cand_Buf'Result'Length = 22 + P (A) * N
                  and then Cand_Buf'Result'First = 1;
   --  Hidden (context-bloat); unhidden only in Lemma_KBuf_Match.
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Cand_Buf);

   --  Candidate public key K = H(Cand_Buf).
   function Cand_Spec
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sig : Byte_Array; Off : Natural; Message : Byte_Array) return Byte_Array
   is (Hash (Cand_Buf (A, Ident, Q, Sig, Off, Message)))
     with Ghost,
          Pre  => Ident'Length = 16 and then Message'Length <= Max_Message
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + P (A) * N <= Sig'Length,
          Post => Cand_Spec'Result'Length = N;

   --  Every chain number i < p selects a Q_full byte i/(8/w) < n+2.  Cheap
   --  case-on-A proof (8 mod w = 0), robust under full-unit load.
   procedure Lemma_Coef_Index_Full (A : LMOTS_Algorithm; I : Natural)
     with Ghost, Pre => I < P (A), Post => I / (8 / W (A)) < N + 2
   is
   begin
      case A is
         when LMOTS_SHA256_N32_W1 => null;
         when LMOTS_SHA256_N32_W2 => null;
         when LMOTS_SHA256_N32_W4 => null;
         when LMOTS_SHA256_N32_W8 => null;
      end case;
   end Lemma_Coef_Index_Full;

   --  FOCUSED (small-context) lemma: the assembled message buffer MB hashes (with
   --  the checksum) to the message-hash model.  Confines the heavy MB = Msg_Buf
   --  buffer match + the Msg_Hash_Full unfold, keeping LMOTS_Candidate light.
   procedure Lemma_Q_Full_Match
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      C : Byte_Array; Message : Byte_Array; MB : Byte_Array; Q_Full : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then C'Length = N
                  and then Message'Length <= Max_Message
                  and then MB'First = 1
                  and then MB'Length = 22 + N + Message'Length
                  and then (for all J in 1 .. 16 => MB (J) = Nth (Ident, J - 1))
                  and then (for all J in 17 .. 20 => MB (J) = U32Str (Q) (J - 16))
                  and then MB (21) = Byte (Shift_Right (D_MESG, 8) and 16#FF#)
                  and then MB (22) = Byte (D_MESG and 16#FF#)
                  and then (for all J in 23 .. 22 + N => MB (J) = Nth (C, J - 23))
                  and then (for all J in 23 + N .. 22 + N + Message'Length =>
                              MB (J) = Nth (Message, J - 23 - N))
                  and then Q_Full'First = 1 and then Q_Full'Length = N + 2
                  and then Q_Full (1 .. N) = Hash (MB)
                  and then Q_Full (N + 1 .. N + 2) = Checksum (Q_Full (1 .. N), A),
          Post => Q_Full = Msg_Hash_Full (A, Ident, Q, C, Message)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Msg_Hash_Full);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Msg_Buf);
   begin
      pragma Assert (MB = Msg_Buf (Ident, Q, C, Message));
      Lemma_Hash_Cong (MB, Msg_Buf (Ident, Q, C, Message));
      pragma Assert (Q_Full (1 .. N) = Msg_Hash (Ident, Q, C, Message));
      Lemma_Checksum_Cong (Q_Full (1 .. N), Msg_Hash (Ident, Q, C, Message), A);
      pragma Assert
        (for all J in 1 .. N + 2 =>
           Q_Full (J) = Msg_Hash_Full (A, Ident, Q, C, Message) (J));
   end Lemma_Q_Full_Match;

   --  FOCUSED lemma: one Winternitz chain from the signed value y[i] equals the
   --  i-th candidate chain.  Confines the Cand_Chain unfold + Coef/Start
   --  congruences, keeping the candidate loop body light.
   procedure Lemma_Cand_Step
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sig : Byte_Array; Off : Natural; Message : Byte_Array; I : Natural;
      Q_Full, Tmp : Byte_Array; A_Val : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Message'Length <= Max_Message
                  and then I < P (A)
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + I * N + N <= Sig'Length
                  and then Q_Full'First = 1 and then Q_Full'Length = N + 2
                  and then Q_Full
                           = Msg_Hash_Full (A, Ident, Q, Sig_C (Sig, Off), Message)
                  and then Tmp'Length = N and then Tmp = Sig_Y (Sig, Off, I)
                  and then A_Val = Coef (Q_Full, I, W (A)),
          Post => Chain_Spec (Ident, Q, I, Tmp, A_Val, Max_Digit (A))
                  = Cand_Chain (A, Ident, Q, Sig, Off, Message, I)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cand_Chain);
   begin
      Lemma_Coef_Index_Full (A, I);
      Lemma_Coef_Cong
        (Q_Full, Msg_Hash_Full (A, Ident, Q, Sig_C (Sig, Off), Message),
         I, W (A));
      Lemma_Chain_Spec_Start_Cong
        (Ident, Q, I, Tmp, Sig_Y (Sig, Off, I), A_Val, Max_Digit (A));
   end Lemma_Cand_Step;

   --  Cand_Spec congruent in Ident (the verify-leaf side of the round-trip Ident
   --  bridge), built bottom-up like the PK side.
   procedure Lemma_MHF_Ident_Cong
     (A : LMOTS_Algorithm; I1, I2 : Byte_Array; Q : Unsigned_32;
      C : Byte_Array; Message : Byte_Array)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16 and then C'Length = N
                  and then Message'Length <= Max_Message and then I1 = I2,
          Post => Msg_Hash_Full (A, I1, Q, C, Message)
                  = Msg_Hash_Full (A, I2, Q, C, Message)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Msg_Hash_Full);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Msg_Buf);
   begin
      pragma Assert
        (for all K in 1 .. 22 + N + Message'Length =>
           Msg_Buf (I1, Q, C, Message) (K) = Msg_Buf (I2, Q, C, Message) (K));
      pragma Assert (Msg_Buf (I1, Q, C, Message) = Msg_Buf (I2, Q, C, Message));
      Lemma_Hash_Cong (Msg_Buf (I1, Q, C, Message), Msg_Buf (I2, Q, C, Message));
      pragma Assert (Msg_Hash (I1, Q, C, Message) = Msg_Hash (I2, Q, C, Message));
      Lemma_Checksum_Cong
        (Msg_Hash (I1, Q, C, Message), Msg_Hash (I2, Q, C, Message), A);
   end Lemma_MHF_Ident_Cong;

   --  Msg_Hash_Full congruent in its C (randomizer) argument -- needed for the
   --  Sub_Pub/reindex side, built like the Ident version (C sits at Msg_Buf
   --  positions 23 .. 22+N).
   procedure Lemma_MHF_C_Cong
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      C1, C2 : Byte_Array; Message : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then C1'Length = N and then C2'Length = N
                  and then Message'Length <= Max_Message and then C1 = C2,
          Post => Msg_Hash_Full (A, Ident, Q, C1, Message)
                  = Msg_Hash_Full (A, Ident, Q, C2, Message)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Msg_Hash_Full);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Msg_Buf);
   begin
      pragma Assert
        (for all K in 1 .. 22 + N + Message'Length =>
           Msg_Buf (Ident, Q, C1, Message) (K) = Msg_Buf (Ident, Q, C2, Message) (K));
      pragma Assert (Msg_Buf (Ident, Q, C1, Message) = Msg_Buf (Ident, Q, C2, Message));
      Lemma_Hash_Cong (Msg_Buf (Ident, Q, C1, Message), Msg_Buf (Ident, Q, C2, Message));
      pragma Assert (Msg_Hash (Ident, Q, C1, Message) = Msg_Hash (Ident, Q, C2, Message));
      Lemma_Checksum_Cong
        (Msg_Hash (Ident, Q, C1, Message), Msg_Hash (Ident, Q, C2, Message), A);
   end Lemma_MHF_C_Cong;

   procedure Lemma_Cand_Chain_Ident_Cong
     (A : LMOTS_Algorithm; I1, I2 : Byte_Array; Q : Unsigned_32;
      Sig : Byte_Array; Off : Natural; Message : Byte_Array; I : Natural)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16
                  and then Message'Length <= Max_Message and then I < P (A)
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + I * N + N <= Sig'Length and then I1 = I2,
          Post => Cand_Chain (A, I1, Q, Sig, Off, Message, I)
                  = Cand_Chain (A, I2, Q, Sig, Off, Message, I)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cand_Chain);
   begin
      Lemma_MHF_Ident_Cong (A, I1, I2, Q, Sig_C (Sig, Off), Message);
      Lemma_Coef_Index_Full (A, I);
      Lemma_Coef_Cong
        (Msg_Hash_Full (A, I1, Q, Sig_C (Sig, Off), Message),
         Msg_Hash_Full (A, I2, Q, Sig_C (Sig, Off), Message), I, W (A));
      Lemma_Chain_Spec_Ident_Cong
        (I1, I2, Q, I, Sig_Y (Sig, Off, I),
         Coef (Msg_Hash_Full (A, I1, Q, Sig_C (Sig, Off), Message), I, W (A)),
         Max_Digit (A));
   end Lemma_Cand_Chain_Ident_Cong;

   procedure Lemma_Cand_Spec_Ident_Cong
     (A : LMOTS_Algorithm; I1, I2 : Byte_Array; Q : Unsigned_32;
      Sig : Byte_Array; Off : Natural; Message : Byte_Array)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16
                  and then Message'Length <= Max_Message
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + P (A) * N <= Sig'Length and then I1 = I2,
          Post => Cand_Spec (A, I1, Q, Sig, Off, Message)
                  = Cand_Spec (A, I2, Q, Sig, Off, Message)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cand_Buf);
      Pp : constant Positive := P (A);
   begin
      for K in 0 .. Pp - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. K - 1 =>
              Cand_Chain (A, I1, Q, Sig, Off, Message, J)
              = Cand_Chain (A, I2, Q, Sig, Off, Message, J));
         Lemma_Cand_Chain_Ident_Cong (A, I1, I2, Q, Sig, Off, Message, K);
      end loop;
      pragma Assert
        (for all M in 1 .. 22 + Pp * N =>
           Cand_Buf (A, I1, Q, Sig, Off, Message) (M)
           = Cand_Buf (A, I2, Q, Sig, Off, Message) (M));
      Lemma_Hash_Cong (Cand_Buf (A, I1, Q, Sig, Off, Message),
                       Cand_Buf (A, I2, Q, Sig, Off, Message));
   end Lemma_Cand_Spec_Ident_Cong;

   --  Cand_Chain is congruent under REINDEXING: it reads Sig only through
   --  Sig_C (Sig, Off) and Sig_Y (Sig, Off, I), so two (Sig, Off) pairs with
   --  equal slice components give the same chain.  Lifts LMS_Sign's per-slice
   --  Cand_Spec to the offset where HSS embeds the bottom signature.
   procedure Lemma_Cand_Chain_Reindex
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      S1 : Byte_Array; O1 : Natural; S2 : Byte_Array; O2 : Natural;
      Message : Byte_Array; I : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Message'Length <= Max_Message
                  and then I < P (A)
                  and then S1'Length <= Max_Signature and then O1 <= S1'Length
                  and then O1 + 4 + N + I * N + N <= S1'Length
                  and then S2'Length <= Max_Signature and then O2 <= S2'Length
                  and then O2 + 4 + N + I * N + N <= S2'Length
                  and then Sig_C (S1, O1) = Sig_C (S2, O2)
                  and then Sig_Y (S1, O1, I) = Sig_Y (S2, O2, I),
          Post => Cand_Chain (A, Ident, Q, S1, O1, Message, I)
                  = Cand_Chain (A, Ident, Q, S2, O2, Message, I)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cand_Chain);
   begin
      Lemma_Coef_Index_Full (A, I);
      --  Msg_Hash_Full is congruent in its C argument (Sig_C (S1,O1) =
      --  Sig_C (S2,O2) from the Pre); the explicit lemma is needed because the
      --  congruence does not auto-fire through Hide_Info'd Msg_Hash_Full.
      Lemma_MHF_C_Cong (A, Ident, Q, Sig_C (S1, O1), Sig_C (S2, O2), Message);
      Lemma_Coef_Cong
        (Msg_Hash_Full (A, Ident, Q, Sig_C (S1, O1), Message),
         Msg_Hash_Full (A, Ident, Q, Sig_C (S2, O2), Message), I, W (A));
      Lemma_Chain_Spec_Start_Cong
        (Ident, Q, I, Sig_Y (S1, O1, I), Sig_Y (S2, O2, I),
         Coef (Msg_Hash_Full (A, Ident, Q, Sig_C (S1, O1), Message), I, W (A)),
         Max_Digit (A));
   end Lemma_Cand_Chain_Reindex;

   --  Cand_Spec congruent under reindexing (built over the chains, like the
   --  Ident version).
   procedure Lemma_Cand_Spec_Reindex
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      S1 : Byte_Array; O1 : Natural; S2 : Byte_Array; O2 : Natural;
      Message : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then Message'Length <= Max_Message
                  and then S1'Length <= Max_Signature and then O1 <= S1'Length
                  and then O1 + 4 + N + P (A) * N <= S1'Length
                  and then S2'Length <= Max_Signature and then O2 <= S2'Length
                  and then O2 + 4 + N + P (A) * N <= S2'Length
                  and then Sig_C (S1, O1) = Sig_C (S2, O2)
                  and then (for all I in 0 .. P (A) - 1 =>
                              Sig_Y (S1, O1, I) = Sig_Y (S2, O2, I)),
          Post => Cand_Spec (A, Ident, Q, S1, O1, Message)
                  = Cand_Spec (A, Ident, Q, S2, O2, Message)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cand_Buf);
      Pp : constant Positive := P (A);
   begin
      for K in 0 .. Pp - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. K - 1 =>
              Cand_Chain (A, Ident, Q, S1, O1, Message, J)
              = Cand_Chain (A, Ident, Q, S2, O2, Message, J));
         Lemma_Cand_Chain_Reindex (A, Ident, Q, S1, O1, S2, O2, Message, K);
      end loop;
      pragma Assert
        (for all M in 1 .. 22 + Pp * N =>
           Cand_Buf (A, Ident, Q, S1, O1, Message) (M)
           = Cand_Buf (A, Ident, Q, S2, O2, Message) (M));
      Lemma_Hash_Cong (Cand_Buf (A, Ident, Q, S1, O1, Message),
                       Cand_Buf (A, Ident, Q, S2, O2, Message));
   end Lemma_Cand_Spec_Reindex;

   --  FOCUSED lemma: the assembled K buffer equals the candidate-buffer model.
   procedure Lemma_KBuf_Match
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sig : Byte_Array; Off : Natural; Message : Byte_Array; KB : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then Message'Length <= Max_Message
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + P (A) * N <= Sig'Length
                  and then KB'First = 1 and then KB'Length = 22 + P (A) * N
                  and then (for all J in 1 .. 16 => KB (J) = Nth (Ident, J - 1))
                  and then (for all J in 17 .. 20 => KB (J) = U32Str (Q) (J - 16))
                  and then KB (21) = Byte (Shift_Right (D_PBLC, 8) and 16#FF#)
                  and then KB (22) = Byte (D_PBLC and 16#FF#)
                  and then (for all JJ in 0 .. P (A) - 1 =>
                              (for all M in 0 .. N - 1 =>
                                 KB (23 + JJ * N + M)
                                 = Nth (Cand_Chain
                                          (A, Ident, Q, Sig, Off, Message, JJ), M))),
          Post => KB = Cand_Buf (A, Ident, Q, Sig, Off, Message)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cand_Buf);
   begin
      pragma Assert
        (for all K in 1 .. 22 + P (A) * N =>
           KB (K) = Cand_Buf (A, Ident, Q, Sig, Off, Message) (K));
   end Lemma_KBuf_Match;

   ---------------------------------------------------------------------------
   --  LM-OTS candidate public key from a signature (RFC 8554 §4.6 / Alg 4b).
   --
   --  I_Id : 16-byte LMS identifier.  Q_Idx : leaf index q.  Sig at
   --  Sig(Sig'First + Off ..) holds: u32(otstype) || C(n) || y[0..p-1].
   --  Returns the candidate K in K_Out (n bytes); Ok False on malformed input.
   ---------------------------------------------------------------------------

   procedure LMOTS_Candidate
     (A       : LMOTS_Algorithm;
      I_Id    : Byte_Array;        --  16 bytes
      Q_Idx   : Unsigned_32;
      Sig     : Byte_Array;
      Off     : Natural;           --  offset of the LM-OTS signature within Sig
      Message : Byte_Array;
      K_Out   : out Byte_Array;    --  n bytes
      Ok      : out Boolean)
     with Pre => I_Id'Length = 16 and then K_Out'Length = N
                 and then Message'Length <= Max_Message
                 and then Off <= Sig'Length
                 and then Sig'Length <= Max_Signature,
          Post => Ok = (Off + 4 + N + P (A) * N <= Sig'Length
                        and then
                        Read_U32 (Sig, Off)
                        = Unsigned_32 (LMOTS_Algorithm'Pos (A) + 1))
                  and then (if Ok then
                              K_Out = Cand_Spec (A, I_Id, Q_Idx, Sig, Off, Message))
   is
      Width : constant Positive := W (A);
      Pp    : constant Positive := P (A);
      QStr  : constant Byte_Array := U32Str (Q_Idx);

      --  Q' = H(I || u32(q) || u16(D_MESG) || C || message)  (n bytes)
      Q_Full : Byte_Array (1 .. N + 2) := (others => 0);   --  Q || checksum

      --  Buffer for the message hash input: I(16)+q(4)+2+C(n)+message.
      MBuf : Byte_Array (1 .. 16 + 4 + 2 + N + Max_Message) := (others => 0);

      --  Buffer for the final K hash: I(16)+q(4)+2+ p*n.
      KBuf : Byte_Array (1 .. 16 + 4 + 2 + Max_P * N) := (others => 0);

      MLen : Natural;
   begin
      K_Out := (others => 0);
      Ok := False;

      --  Need otstype(4) + C(n) + y[0..p-1] within Sig.
      if Off > Sig'Length - (4 + N + Pp * N) then
         return;
      end if;
      if Read_U32 (Sig, Off) /= Unsigned_32 (LMOTS_Algorithm'Pos (A) + 1) then
         return;
      end if;

      --  Assemble the D_MESG hash input.
      MBuf (1 .. 16) := I_Id;
      MBuf (17 .. 20) := QStr;
      MBuf (21) := Byte (Shift_Right (D_MESG, 8) and 16#FF#);
      MBuf (22) := Byte (D_MESG and 16#FF#);
      MBuf (23 .. 22 + N) := Sig (Sig'First + Off + 4 .. Sig'First + Off + 4 + N - 1);  -- C
      for K in 0 .. Message'Length - 1 loop
         pragma Loop_Invariant (22 + N + K <= MBuf'Last);
         --  Maintained directly in the post-loop assert's Nth form, so that
         --  assert is immediate (no re-indexing search) under the --level=2
         --  budget once the unit's shared context grows.
         pragma Loop_Invariant
           (for all J in 23 + N .. 22 + N + K =>
              MBuf (J) = Nth (Message, J - 23 - N));
         pragma Loop_Invariant (MBuf (1 .. 22 + N) = MBuf'Loop_Entry (1 .. 22 + N));
         MBuf (23 + N + K) := Message (Message'First + K);
      end loop;
      MLen := 22 + N + Message'Length;
      Q_Full (1 .. N) := Hash (MBuf (1 .. MLen));
      Q_Full (N + 1 .. N + 2) := Checksum (Q_Full (1 .. N), A);

      --  Q_Full equals the reviewable message-hash model (Hash + Checksum
      --  determinism); confined to Lemma_Q_Full_Match to keep this body light.
      pragma Assert (for all J in 1 .. 16 => MBuf (J) = Nth (I_Id, J - 1));
      pragma Assert
        (for all J in 17 .. 20 => MBuf (J) = U32Str (Q_Idx) (J - 16));
      pragma Assert
        (for all J in 23 .. 22 + N => MBuf (J) = Nth (Sig_C (Sig, Off), J - 23));
      pragma Assert
        (for all J in 23 + N .. MLen => MBuf (J) = Nth (Message, J - 23 - N));
      Lemma_Q_Full_Match
        (A, I_Id, Q_Idx, Sig_C (Sig, Off), Message, MBuf (1 .. MLen), Q_Full);

      --  Chains: for each i, advance y[i] from coef up to (2^w - 1) using the
      --  verified Chain (= Chain_Spec) -- the same chain LMOTS_Sign and
      --  LMOTS_Public_Key use, enabling the round-trip composition.
      KBuf (1 .. 16) := I_Id;
      KBuf (17 .. 20) := QStr;
      KBuf (21) := Byte (Shift_Right (D_PBLC, 8) and 16#FF#);
      KBuf (22) := Byte (D_PBLC and 16#FF#);

      --  Capture the 22-byte header; the chain loop writes only KBuf(23..), so a
      --  single frame invariant against this constant is cheap to preserve and
      --  to read back after the loop (robust under full-unit load).
      declare
         Hdr : constant Byte_Array (1 .. 22) := KBuf (1 .. 22) with Ghost;
      begin
      for I in 0 .. Pp - 1 loop
         pragma Loop_Invariant (22 + I * N <= KBuf'Last - N);
         pragma Loop_Invariant (Off + 4 + N + I * N + N <= Sig'Length);
         pragma Loop_Invariant (KBuf (1 .. 22) = Hdr);
         pragma Loop_Invariant
           (Q_Full = Msg_Hash_Full (A, I_Id, Q_Idx, Sig_C (Sig, Off), Message));
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              (for all M in 0 .. N - 1 =>
                 KBuf (23 + J * N + M)
                 = Nth (Cand_Chain (A, I_Id, Q_Idx, Sig, Off, Message, J), M)));
         declare
            Y_Off : constant Natural := Off + 4 + N + I * N;
            Tmp   : constant Byte_Array (1 .. N) :=
              Sig (Sig'First + Y_Off .. Sig'First + Y_Off + (N - 1));
            A_Val : Natural;
         begin
            --  Cheap case-on-A index bound, so A_Val's Coef precondition holds.
            Lemma_Coef_Index_Full (A, I);
            A_Val := Coef (Q_Full, I, Width);
            pragma Assert (A_Val <= Max_Digit (A));
            pragma Assert (Tmp = Sig_Y (Sig, Off, I));
            KBuf (23 + I * N .. 22 + I * N + N) :=
              Chain (I_Id, Q_Idx, I, Tmp, A_Val, Max_Digit (A));
            --  chunk = Chain_Spec(.,Tmp,A_Val,Maxd) = Cand_Chain(I) (focused lemma).
            Lemma_Cand_Step
              (A, I_Id, Q_Idx, Sig, Off, Message, I, Q_Full, Tmp, A_Val);
            pragma Assert
              (for all M in 0 .. N - 1 =>
                 KBuf (23 + I * N + M)
                 = Nth (Cand_Chain (A, I_Id, Q_Idx, Sig, Off, Message, I), M));
         end;
      end loop;

      pragma Assert (KBuf (1 .. 22) = Hdr);
      pragma Assert (for all J in 1 .. 16 => KBuf (J) = Nth (I_Id, J - 1));
      pragma Assert
        (for all J in 17 .. 20 => KBuf (J) = U32Str (Q_Idx) (J - 16));
      Lemma_KBuf_Match
        (A, I_Id, Q_Idx, Sig, Off, Message, KBuf (1 .. 22 + Pp * N));
      Lemma_Hash_Cong
        (KBuf (1 .. 22 + Pp * N), Cand_Buf (A, I_Id, Q_Idx, Sig, Off, Message));
      K_Out := Hash (KBuf (1 .. 22 + Pp * N));
      Ok := True;
      end;
   end LMOTS_Candidate;

   ---------------------------------------------------------------------------
   --  Functional model of the Merkle tree nodes (RFC 8554 §5.3): the leaf and
   --  internal-node hash inputs and values.  Placed ahead of LMS_Verify_At so
   --  its auth-path ascent postcondition can refer to them.
   ---------------------------------------------------------------------------

   --  Leaf hash input: I || u32(2^h+q) || D_LEAF || K.
   function Leaf_Buf
     (Ident : Byte_Array; H_Full : Positive; Q : Unsigned_32; K : Byte_Array)
      return Byte_Array
   is
     ([for J in 1 .. 22 + N =>
         (if J <= 16 then Nth (Ident, J - 1)
          elsif J <= 20 then
             U32Str (Shift_Left (Unsigned_32 (1), H_Full) + Q) (J - 16)
          elsif J = 21 then Byte (Shift_Right (D_LEAF, 8) and 16#FF#)
          elsif J = 22 then Byte (D_LEAF and 16#FF#)
          else Nth (K, J - 23))])
     with Ghost,
          Pre  => Ident'Length = 16 and then K'Length = N and then H_Full <= 25,
          Post => Leaf_Buf'Result'Length = 22 + N
                  and then Leaf_Buf'Result'First = 1;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Leaf_Buf);

   --  Leaf node value T[2^h + q] = H(I || u32(2^h+q) || D_LEAF || K).
   function Leaf_Node
     (Ident : Byte_Array; H_Full : Positive; Q : Unsigned_32; K : Byte_Array)
      return Hash_Bytes
     with Pre  => Ident'Length = 16 and then K'Length = N and then H_Full <= 25,
          Post => Leaf_Node'Result = Hash (Leaf_Buf (Ident, H_Full, Q, K))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Leaf_Buf);
      Buf  : Byte_Array (1 .. 16 + 4 + 2 + N) := (others => 0);
      Node : constant Unsigned_32 := Shift_Left (Unsigned_32 (1), H_Full) + Q;
   begin
      Buf (1 .. 16) := Ident;
      Buf (17 .. 20) := U32Str (Node);
      Buf (21) := Byte (Shift_Right (D_LEAF, 8) and 16#FF#);
      Buf (22) := Byte (D_LEAF and 16#FF#);
      Buf (23 .. 22 + N) := K;
      pragma Assert
        (for all J in 1 .. 22 + N =>
           Buf (J) = Leaf_Buf (Ident, H_Full, Q, K) (J));
      Lemma_Hash_Cong (Buf, Leaf_Buf (Ident, H_Full, Q, K));
      return Hash (Buf);
   end Leaf_Node;

   --  Internal node hash input: I || u32(node) || D_INTR || left || right.
   function Intr_Buf
     (Ident : Byte_Array; Node : Unsigned_32; L, R : Byte_Array)
      return Byte_Array
   is
     ([for J in 1 .. 22 + 2 * N =>
         (if J <= 16 then Nth (Ident, J - 1)
          elsif J <= 20 then U32Str (Node) (J - 16)
          elsif J = 21 then Byte (Shift_Right (D_INTR, 8) and 16#FF#)
          elsif J = 22 then Byte (D_INTR and 16#FF#)
          elsif J <= 22 + N then Nth (L, J - 23)
          else Nth (R, J - 23 - N))])
     with Ghost,
          Pre  => Ident'Length = 16 and then L'Length = N and then R'Length = N,
          Post => Intr_Buf'Result'Length = 22 + 2 * N
                  and then Intr_Buf'Result'First = 1;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Intr_Buf);

   --  Internal node value T[node] = H(I || u32(node) || D_INTR || left || right).
   function Intr_Node
     (Ident : Byte_Array; Node : Unsigned_32; L, R : Byte_Array)
      return Byte_Array
   is (Hash (Intr_Buf (Ident, Node, L, R)))
     with Ghost,
          Pre  => Ident'Length = 16 and then L'Length = N and then R'Length = N,
          Post => Intr_Node'Result'Length = N;

   ---------------------------------------------------------------------------
   --  Verify-side Merkle auth-path ascent model (RFC 8554 §5.4.2 step 4): fold
   --  the leaf up through the authentication path to the reconstructed root.
   ---------------------------------------------------------------------------

   --  The i-th n-byte authentication-path node within the LMS signature.
   function Sig_Path (Sig : Byte_Array; Path_Off : Natural; I : Natural)
      return Byte_Array
   is (Sig (Sig'First + Path_Off + I * N .. Sig'First + Path_Off + I * N + (N - 1)))
     with Ghost,
          Pre  => Sig'Length <= Max_Signature
                  and then Path_Off <= Max_Signature and then I <= Max_Signature
                  and then Path_Off + I * N + N <= Sig'Length,
          Post => Sig_Path'Result'Length = N;

   --  One ascent step at tree node Node: the current node is the right child iff
   --  Node is odd; the parent is the internal node numbered Node >> 1.
   function Fold_One
     (Ident : Byte_Array; Cur, Sib : Byte_Array; Node : Unsigned_32)
      return Byte_Array
   is (if (Node and 1) = 1
       then Intr_Node (Ident, Shift_Right (Node, 1), Sib, Cur)
       else Intr_Node (Ident, Shift_Right (Node, 1), Cur, Sib))
     with Ghost,
          Pre  => Ident'Length = 16 and then Cur'Length = N and then Sib'Length = N,
          Post => Fold_One'Result'Length = N;

   --  Reconstructed value after folding Levels authentication nodes into Leaf,
   --  starting at tree node Node0 (the leaf's node number 2^h + q).
   function Ascent_Spec
     (Ident : Byte_Array; Node0 : Unsigned_32; Leaf : Byte_Array;
      Sig : Byte_Array; Path_Off : Natural; Levels : Natural) return Byte_Array
   is
     (if Levels = 0 then Leaf
      else Fold_One
             (Ident,
              Ascent_Spec (Ident, Node0, Leaf, Sig, Path_Off, Levels - 1),
              Sig_Path (Sig, Path_Off, Levels - 1),
              Shift_Right (Node0, Levels - 1)))
     with Ghost, Subprogram_Variant => (Decreases => Levels),
          Pre  => Ident'Length = 16 and then Leaf'Length = N
                  and then Sig'Length <= Max_Signature
                  and then Path_Off <= Max_Signature
                  and then Levels <= Max_Signature
                  and then Path_Off + Levels * N <= Sig'Length,
          Post => Ascent_Spec'Result'Length = N;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Ascent_Spec);

   --  Ascent_Spec unfold lemmas (it is Hide_Info'd).
   procedure Lemma_Ascent_Base
     (Ident : Byte_Array; Node0 : Unsigned_32; Leaf : Byte_Array;
      Sig : Byte_Array; Path_Off : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Leaf'Length = N
                  and then Sig'Length <= Max_Signature
                  and then Path_Off <= Max_Signature and then Path_Off <= Sig'Length,
          Post => Ascent_Spec (Ident, Node0, Leaf, Sig, Path_Off, 0) = Leaf
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Ascent_Spec);
   begin
      null;
   end Lemma_Ascent_Base;

   procedure Lemma_Ascent_Step
     (Ident : Byte_Array; Node0 : Unsigned_32; Leaf : Byte_Array;
      Sig : Byte_Array; Path_Off : Natural; Levels : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Leaf'Length = N
                  and then Sig'Length <= Max_Signature
                  and then Levels >= 1 and then Levels <= Max_Signature
                  and then Path_Off <= Max_Signature
                  and then Path_Off + Levels * N <= Sig'Length,
          Post => Ascent_Spec (Ident, Node0, Leaf, Sig, Path_Off, Levels)
                  = Fold_One
                      (Ident,
                       Ascent_Spec (Ident, Node0, Leaf, Sig, Path_Off, Levels - 1),
                       Sig_Path (Sig, Path_Off, Levels - 1),
                       Shift_Right (Node0, Levels - 1))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Ascent_Spec);
   begin
      null;
   end Lemma_Ascent_Step;

   --  Fold_One is congruent in its Cur / Sib value arguments (array-"=" wall).
   procedure Lemma_Fold_One_Cong
     (Ident : Byte_Array; C1, S1, C2, S2 : Byte_Array; Node : Unsigned_32)
     with Ghost,
          Pre  => Ident'Length = 16
                  and then C1'Length = N and then S1'Length = N
                  and then C2'Length = N and then S2'Length = N
                  and then C1 = C2 and then S1 = S2,
          Post => Fold_One (Ident, C1, S1, Node) = Fold_One (Ident, C2, S2, Node)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Intr_Buf);
      Pn : constant Unsigned_32 := Shift_Right (Node, 1);
   begin
      if (Node and 1) = 1 then
         pragma Assert
           (for all J in 1 .. 22 + 2 * N =>
              Intr_Buf (Ident, Pn, S1, C1) (J) = Intr_Buf (Ident, Pn, S2, C2) (J));
         Lemma_Hash_Cong (Intr_Buf (Ident, Pn, S1, C1),
                          Intr_Buf (Ident, Pn, S2, C2));
      else
         pragma Assert
           (for all J in 1 .. 22 + 2 * N =>
              Intr_Buf (Ident, Pn, C1, S1) (J) = Intr_Buf (Ident, Pn, C2, S2) (J));
         Lemma_Hash_Cong (Intr_Buf (Ident, Pn, C1, S1),
                          Intr_Buf (Ident, Pn, C2, S2));
      end if;
   end Lemma_Fold_One_Cong;

   --  Ascent_Spec is congruent in the leaf argument (needed to feed the candidate
   --  leaf = the subtree's base leaf into the reconstruction).
   procedure Lemma_Ascent_Leaf_Cong
     (Ident : Byte_Array; Node0 : Unsigned_32; L1, L2 : Byte_Array;
      Sig : Byte_Array; Path_Off : Natural; Levels : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Levels),
          Pre  => Ident'Length = 16 and then L1'Length = N and then L2'Length = N
                  and then Sig'Length <= Max_Signature
                  and then Path_Off <= Max_Signature
                  and then Levels <= Max_Signature
                  and then Path_Off + Levels * N <= Sig'Length
                  and then L1 = L2,
          Post => Ascent_Spec (Ident, Node0, L1, Sig, Path_Off, Levels)
                  = Ascent_Spec (Ident, Node0, L2, Sig, Path_Off, Levels)
   is
   begin
      if Levels > 0 then
         Lemma_Ascent_Leaf_Cong (Ident, Node0, L1, L2, Sig, Path_Off, Levels - 1);
         Lemma_Ascent_Step (Ident, Node0, L1, Sig, Path_Off, Levels);
         Lemma_Ascent_Step (Ident, Node0, L2, Sig, Path_Off, Levels);
         Lemma_Fold_One_Cong
           (Ident,
            Ascent_Spec (Ident, Node0, L1, Sig, Path_Off, Levels - 1),
            Sig_Path (Sig, Path_Off, Levels - 1),
            Ascent_Spec (Ident, Node0, L2, Sig, Path_Off, Levels - 1),
            Sig_Path (Sig, Path_Off, Levels - 1),
            Shift_Right (Node0, Levels - 1));
         pragma Assert
           (Ascent_Spec (Ident, Node0, L1, Sig, Path_Off, Levels)
            = Ascent_Spec (Ident, Node0, L2, Sig, Path_Off, Levels));
      else
         Lemma_Ascent_Base (Ident, Node0, L1, Sig, Path_Off);
         Lemma_Ascent_Base (Ident, Node0, L2, Sig, Path_Off);
      end if;
   end Lemma_Ascent_Leaf_Cong;

   --  Right-shift composition (x >> a) >> 1 = x >> (a+1): confined to a focused
   --  lemma so the ascent loop's Node = Node_Init >> (I+1) step stays robust as the
   --  unit's shared --level=2 context grows.
   procedure Lemma_SHR_Compose (X : Unsigned_32; A : Natural)
     with Ghost, Pre => A < 31,
          Post => Shift_Right (Shift_Right (X, A), 1) = Shift_Right (X, A + 1)
   is
   begin
      null;
   end Lemma_SHR_Compose;

   ---------------------------------------------------------------------------
   --  Functional model of LMS verification (RFC 8554 §5.4.2): decode helpers,
   --  a Valid_Parse guard (the parse checks LMS_Verify_At performs), and Recon
   --  (the Merkle root the verifier recomputes from the candidate leaf and the
   --  authentication path).  These let LMS_Verify_At carry a postcondition
   --  relating Result to "recomputed root = public-key root", which the
   --  round-trip composition then discharges against the signer's Subtree_Spec.
   ---------------------------------------------------------------------------

   --  The identifier I and root T1 slices parsed from the LMS public key.
   function V_Ident (Pub : Byte_Array; P_Off : Natural) return Byte_Array is
     (Pub (Pub'First + P_Off + 8 .. Pub'First + P_Off + 8 + 15))
     with Ghost, Pre  => P_Off <= Max_Public_Key and then P_Off + 24 <= Pub'Length,
                 Post => V_Ident'Result'Length = 16;

   function V_Root (Pub : Byte_Array; P_Off : Natural) return Byte_Array is
     (Pub (Pub'First + P_Off + 24 .. Pub'First + P_Off + 24 + (N - 1)))
     with Ghost, Pre  => P_Off <= Max_Public_Key
                         and then P_Off + 24 + N <= Pub'Length,
                 Post => V_Root'Result'Length = N;

   --  Decoded LMS / LM-OTS parameter sets from the public-key type codes.
   function V_Lms (Pub : Byte_Array; P_Off : Natural) return LMS_Algorithm is
     (LMS_Decode (Read_U32 (Pub, P_Off)))
     with Ghost, Pre => P_Off <= Max_Public_Key and then P_Off + 4 <= Pub'Length;

   function V_Ots (Pub : Byte_Array; P_Off : Natural) return LMOTS_Algorithm is
     (LMOTS_Decode (Read_U32 (Pub, P_Off + 4)))
     with Ghost, Pre => P_Off <= Max_Public_Key and then P_Off + 8 <= Pub'Length;

   --  Offset (within Sig) of the authentication path: past q, the LM-OTS
   --  signature, and the trailing lmstype word.
   function V_Path (Pub : Byte_Array; P_Off : Natural; S_Off : Natural)
      return Natural is
     (S_Off + 4 + (4 + N + P (V_Ots (Pub, P_Off)) * N) + 4)
     with Ghost, Pre => P_Off <= Max_Public_Key and then P_Off + 8 <= Pub'Length
                        and then S_Off <= Max_Signature;

   --  The seven checks LMS_Verify_At passes before accepting (RFC 8554 §5.4.2
   --  steps 1-2 + the LM-OTS otstype/length checks of Algorithm 4b).
   function Valid_Parse
     (Pub : Byte_Array; P_Off : Natural; Sig : Byte_Array; S_Off : Natural)
      return Boolean is
     (P_Off + (4 + 4 + 16 + N) <= Pub'Length
      and then Read_U32 (Pub, P_Off) in 5 .. 9
      and then Read_U32 (Pub, P_Off + 4) in 1 .. 4
      and then S_Off
               + (4 + (4 + N + P (V_Ots (Pub, P_Off)) * N) + 4
                  + Tree_Height (V_Lms (Pub, P_Off)) * N)
               <= Sig'Length
      and then Read_U32 (Sig, S_Off)
               < Shift_Left (Unsigned_32 (1), Tree_Height (V_Lms (Pub, P_Off)))
      and then Read_U32 (Sig, S_Off + 4)
               = Unsigned_32 (LMOTS_Algorithm'Pos (V_Ots (Pub, P_Off)) + 1)
      and then Read_U32
                 (Sig, S_Off + 4 + (4 + N + P (V_Ots (Pub, P_Off)) * N))
               = Unsigned_32 (LMS_Algorithm'Pos (V_Lms (Pub, P_Off)) + 5))
     with Ghost, Pre => P_Off <= Max_Public_Key and then S_Off <= Max_Signature;

   --  The root the verifier reconstructs: fold the h authentication nodes into
   --  the candidate leaf node (2^h + q), starting from the LM-OTS candidate K.
   function Recon
     (Pub : Byte_Array; P_Off : Natural; Sig : Byte_Array; S_Off : Natural;
      Message : Byte_Array) return Byte_Array is
     (Ascent_Spec
        (V_Ident (Pub, P_Off),
         Shift_Left (Unsigned_32 (1), Tree_Height (V_Lms (Pub, P_Off)))
         + Read_U32 (Sig, S_Off),
         Leaf_Node
           (V_Ident (Pub, P_Off), Tree_Height (V_Lms (Pub, P_Off)),
            Read_U32 (Sig, S_Off),
            Cand_Spec (V_Ots (Pub, P_Off), V_Ident (Pub, P_Off),
                       Read_U32 (Sig, S_Off), Sig, S_Off + 4, Message)),
         Sig, V_Path (Pub, P_Off, S_Off), Tree_Height (V_Lms (Pub, P_Off))))
     with Ghost,
          Pre  => P_Off <= Max_Public_Key and then S_Off <= Max_Signature
                  and then Valid_Parse (Pub, P_Off, Sig, S_Off)
                  and then Message'Length <= Max_Message
                  and then Pub'Length <= Max_Public_Key
                  and then Sig'Length <= Max_Signature,
          Post => Recon'Result'Length = N;

   --  Bridge (proved after the congruence lemmas): given the decode
   --  connections and the structural facts LMS_Verify_At establishes, the
   --  reconstructed ascent Tmp equals Recon.  Forward-declared here so
   --  LMS_Verify_At can call it.
   procedure Lemma_Verify_Bridge
     (Pub : Byte_Array; P_Off : Natural; Sig : Byte_Array; S_Off : Natural;
      Message : Byte_Array; I_Id : Byte_Array; Hh : Positive; Q : Unsigned_32;
      Ots_A : LMOTS_Algorithm; Kc : Byte_Array; Leaf_0 : Byte_Array;
      Node_Init : Unsigned_32; Path_Off : Natural; Tmp : Byte_Array)
     with Ghost,
          Pre  => P_Off <= Max_Public_Key and then S_Off <= Max_Signature
                  and then Message'Length <= Max_Message
                  and then Pub'Length <= Max_Public_Key
                  and then Sig'Length <= Max_Signature
                  and then I_Id'Length = 16 and then Kc'Length = N
                  and then Leaf_0'Length = N and then Tmp'Length = N
                  and then Hh <= 25
                  and then Valid_Parse (Pub, P_Off, Sig, S_Off)
                  and then I_Id = V_Ident (Pub, P_Off)
                  and then Hh = Tree_Height (V_Lms (Pub, P_Off))
                  and then Ots_A = V_Ots (Pub, P_Off)
                  and then Q = Read_U32 (Sig, S_Off)
                  and then Path_Off = V_Path (Pub, P_Off, S_Off)
                  and then Node_Init = Shift_Left (Unsigned_32 (1), Hh) + Q
                  and then Kc = Cand_Spec (Ots_A, I_Id, Q, Sig, S_Off + 4, Message)
                  and then Leaf_0 = Leaf_Node (I_Id, Hh, Q, Kc)
                  and then Tmp
                           = Ascent_Spec (I_Id, Node_Init, Leaf_0, Sig,
                                          Path_Off, Hh),
          Post => Tmp = Recon (Pub, P_Off, Sig, S_Off, Message);

   ---------------------------------------------------------------------------
   --  Verify an LMS signature starting at Sig(Sig'First + S_Off ..) against the
   --  LMS public key at Pub(Pub'First + P_Off ..).  Outputs the number of bytes
   --  the LMS signature occupies (for HSS cursor advance) and the result.
   ---------------------------------------------------------------------------

   procedure LMS_Verify_At
     (Pub     : Byte_Array; P_Off : Natural;
      Message : Byte_Array;
      Sig     : Byte_Array; S_Off : Natural;
      Consumed : out Natural;
      Result   : out Boolean)
     with Pre => Message'Length <= Max_Message
                 and then P_Off <= Pub'Length and then S_Off <= Sig'Length
                 and then Pub'Length <= Max_Public_Key
                 and then Sig'Length <= Max_Signature,
          Post => (Consumed <= Sig'Length - S_Off or else not Result)
                  and then
                  (if Valid_Parse (Pub, P_Off, Sig, S_Off)
                   then Result
                        = (Recon (Pub, P_Off, Sig, S_Off, Message)
                           = V_Root (Pub, P_Off)))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Leaf_Buf);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Intr_Buf);
      Lms_A   : LMS_Algorithm;
      Ots_A   : LMOTS_Algorithm;
      Hh      : Positive;
      Pp      : Positive;
      I_Id    : Byte_Array (1 .. 16);
      T1      : Byte_Array (1 .. N);
      Kc      : Byte_Array (1 .. N);
      Ok      : Boolean;
      Q       : Unsigned_32;
      Ots_Len : Natural;
      Node    : Unsigned_32;
      Tmp     : Byte_Array (1 .. N);
      Path_Off : Natural;
      NBuf    : Byte_Array (1 .. 16 + 4 + 2 + N + N) := (others => 0);  --  intr/leaf
      Node_Init : Unsigned_32 with Ghost;            --  leaf node number 2^h + q
      Leaf_0    : Byte_Array (1 .. N) with Ghost;    --  the leaf value
   begin
      Consumed := 0;
      Result := False;

      --  Parse the LMS public key: u32(lmstype)||u32(otstype)||I(16)||T1(n) = 56.
      if P_Off > Pub'Length - (4 + 4 + 16 + N) then
         return;
      end if;
      To_LMS (Read_U32 (Pub, P_Off), Lms_A, Ok);
      if not Ok then
         return;
      end if;
      To_LMOTS (Read_U32 (Pub, P_Off + 4), Ots_A, Ok);
      if not Ok then
         return;
      end if;
      I_Id := Pub (Pub'First + P_Off + 8 .. Pub'First + P_Off + 8 + 15);
      T1   := Pub (Pub'First + P_Off + 24 .. Pub'First + P_Off + 24 + (N - 1));
      Hh := Tree_Height (Lms_A);
      Pp := P (Ots_A);
      Ots_Len := 4 + N + Pp * N;

      --  LMS signature: u32(q) || lmots_sig || u32(lmstype) || path[0..h-1].
      declare
         Total : constant Natural := 4 + Ots_Len + 4 + Hh * N;
      begin
         if S_Off > Sig'Length - Total then
            pragma Assert (not Valid_Parse (Pub, P_Off, Sig, S_Off));
            return;
         end if;
         Consumed := Total;
      end;

      Q := Read_U32 (Sig, S_Off);
      if Q >= Shift_Left (Unsigned_32 (1), Hh) then       --  q must be < 2^h
         Consumed := 0;
         return;
      end if;
      --  lmots signature otstype must match, and the trailing lms type too.
      if Read_U32 (Sig, S_Off + 4 + Ots_Len) /= Unsigned_32 (LMS_Algorithm'Pos (Lms_A) + 5) then
         pragma Assert (not Valid_Parse (Pub, P_Off, Sig, S_Off));
         Consumed := 0;
         return;
      end if;

      LMOTS_Candidate (Ots_A, I_Id, Q, Sig, S_Off + 4, Message, Kc, Ok);
      if not Ok then
         pragma Assert (not Valid_Parse (Pub, P_Off, Sig, S_Off));
         Consumed := 0;
         return;
      end if;

      --  Leaf: node = 2^h + q; tmp = H(I || u32(node) || D_LEAF || Kc).
      Node := Shift_Left (Unsigned_32 (1), Hh) + Q;
      NBuf (1 .. 16) := I_Id;
      NBuf (17 .. 20) := U32Str (Node);
      NBuf (21) := Byte (Shift_Right (D_LEAF, 8) and 16#FF#);
      NBuf (22) := Byte (D_LEAF and 16#FF#);
      NBuf (23 .. 22 + N) := Kc;
      Tmp := Hash (NBuf (1 .. 22 + N));

      --  The leaf buffer matches Leaf_Buf, so Tmp = Leaf_Node (I_Id, Hh, Q, Kc).
      Node_Init := Node;
      pragma Assert
        (for all J in 1 .. 22 + N => NBuf (J) = Leaf_Buf (I_Id, Hh, Q, Kc) (J));
      Lemma_Hash_Cong (NBuf (1 .. 22 + N), Leaf_Buf (I_Id, Hh, Q, Kc));
      Leaf_0 := Tmp;

      Path_Off := S_Off + 4 + Ots_Len + 4;
      --  Ascent base: Ascent_Spec (.., 0) = Leaf_0 = Tmp.
      Lemma_Ascent_Base (I_Id, Node_Init, Leaf_0, Sig, Path_Off);
      for I in 0 .. Hh - 1 loop
         pragma Loop_Invariant (Path_Off + I * N <= Sig'Length - N);
         pragma Loop_Invariant (Node = Shift_Right (Node_Init, I));
         pragma Loop_Invariant
           (Tmp = Ascent_Spec (I_Id, Node_Init, Leaf_0, Sig, Path_Off, I));
         declare
            Sib_Off : constant Natural := Path_Off + I * N;
            Sib : constant Byte_Array (1 .. N) :=
              Sig (Sig'First + Sib_Off .. Sig'First + Sib_Off + (N - 1));
            Tmp_Old : constant Byte_Array (1 .. N) := Tmp with Ghost;
         begin
            NBuf (1 .. 16) := I_Id;
            NBuf (17 .. 20) := U32Str (Shift_Right (Node, 1));
            NBuf (21) := Byte (Shift_Right (D_INTR, 8) and 16#FF#);
            NBuf (22) := Byte (D_INTR and 16#FF#);
            if (Node and 1) = 1 then
               NBuf (23 .. 22 + N) := Sib;
               NBuf (23 + N .. 22 + 2 * N) := Tmp;
            else
               NBuf (23 .. 22 + N) := Tmp;
               NBuf (23 + N .. 22 + 2 * N) := Sib;
            end if;
            Tmp := Hash (NBuf (1 .. 22 + 2 * N));

            --  Tmp = Fold_One (I_Id, Tmp_Old, Sib, Node) = Ascent_Spec (.., I + 1).
            Lemma_Bytes_Eq (Sib, Sig_Path (Sig, Path_Off, I));
            pragma Assert
              (for all J in 1 .. 22 + 2 * N =>
                 NBuf (J)
                 = Intr_Buf
                     (I_Id, Shift_Right (Node, 1),
                      (if (Node and 1) = 1 then Sib else Tmp_Old),
                      (if (Node and 1) = 1 then Tmp_Old else Sib)) (J));
            Lemma_Hash_Cong
              (NBuf (1 .. 22 + 2 * N),
               Intr_Buf (I_Id, Shift_Right (Node, 1),
                         (if (Node and 1) = 1 then Sib else Tmp_Old),
                         (if (Node and 1) = 1 then Tmp_Old else Sib)));
            pragma Assert (Tmp = Fold_One (I_Id, Tmp_Old, Sib, Node));
            Lemma_Fold_One_Cong
              (I_Id, Tmp_Old, Sib,
               Ascent_Spec (I_Id, Node_Init, Leaf_0, Sig, Path_Off, I),
               Sig_Path (Sig, Path_Off, I), Node);
            Lemma_Ascent_Step (I_Id, Node_Init, Leaf_0, Sig, Path_Off, I + 1);
            pragma Assert
              (Tmp = Ascent_Spec (I_Id, Node_Init, Leaf_0, Sig, Path_Off, I + 1));
            Node := Shift_Right (Node, 1);
            Lemma_SHR_Compose (Node_Init, I);
            pragma Assert (Node = Shift_Right (Node_Init, I + 1));
         end;
      end loop;

      Result := Tmp = T1;

      --  Bridge the loop result to the functional postcondition.  After the
      --  loop Tmp is the full ascent (invariant at I = Hh).  Establish the
      --  decode connections + structural facts, then a focused lemma rewrites
      --  the ascent as Recon (keeping the congruence chain out of this body's
      --  --level=2 context).
      Lemma_Bytes_Eq (I_Id, V_Ident (Pub, P_Off));
      Lemma_Bytes_Eq (T1, V_Root (Pub, P_Off));
      pragma Assert (Hh = Tree_Height (V_Lms (Pub, P_Off)));
      pragma Assert (Ots_A = V_Ots (Pub, P_Off));
      pragma Assert (Q = Read_U32 (Sig, S_Off));
      pragma Assert (Path_Off = V_Path (Pub, P_Off, S_Off));
      pragma Assert (Node_Init = Shift_Left (Unsigned_32 (1), Hh) + Q);
      pragma Assert
        (Tmp = Ascent_Spec (I_Id, Node_Init, Leaf_0, Sig, Path_Off, Hh));
      pragma Assert (Leaf_0 = Leaf_Node (I_Id, Hh, Q, Kc));
      pragma Assert
        (Kc = Cand_Spec (Ots_A, I_Id, Q, Sig, S_Off + 4, Message));
      pragma Assert (Valid_Parse (Pub, P_Off, Sig, S_Off));
      Lemma_Verify_Bridge
        (Pub, P_Off, Sig, S_Off, Message, I_Id, Hh, Q, Ots_A, Kc, Leaf_0,
         Node_Init, Path_Off, Tmp);
      pragma Assert (Tmp = Recon (Pub, P_Off, Sig, S_Off, Message));
      Lemma_Result_Eq
        (Result, Tmp, Recon (Pub, P_Off, Sig, S_Off, Message),
         T1, V_Root (Pub, P_Off));
   end LMS_Verify_At;

   ---------------------------------------------------------------------------
   --  Public verification entry points
   ---------------------------------------------------------------------------

   function LMS_Verify
     (Public_Key : Byte_Array; Message : Byte_Array; Signature : Byte_Array)
      return Boolean
     with Refined_Post =>
            (if Valid_Parse (Public_Key, 0, Signature, 0)
             then LMS_Verify'Result
                  = (Recon (Public_Key, 0, Signature, 0, Message)
                     = V_Root (Public_Key, 0)))
   is
      Consumed : Natural;
      Result   : Boolean;
   begin
      LMS_Verify_At (Public_Key, 0, Message, Signature, 0, Consumed, Result);
      return Result;
   end LMS_Verify;

   --  Length (bytes) of the LMS signature starting at Sig(Sig'First + S_Off ..),
   --  parsed from its embedded type codes (independent of the message).
   procedure LMS_Sig_Length
     (Sig : Byte_Array; S_Off : Natural; Len : out Natural; Ok : out Boolean)
     with Pre  => S_Off <= Sig'Length and then Sig'Length <= Max_Signature,
          Post => (if Ok then Len <= Sig'Length - S_Off)
   is
      Ots_A   : LMOTS_Algorithm;
      Lms_A   : LMS_Algorithm;
      Pp      : Positive;
      Ots_Len : Positive;
      Total   : Positive;
      Got     : Boolean;
   begin
      Len := 0;
      Ok  := False;
      if S_Off > Sig'Length - 8 then           --  need q(4) + otstype(4)
         return;
      end if;
      To_LMOTS (Read_U32 (Sig, S_Off + 4), Ots_A, Got);
      if not Got then
         return;
      end if;
      Pp := P (Ots_A);
      Ots_Len := 4 + N + Pp * N;
      if S_Off > Sig'Length - (4 + Ots_Len + 4) then
         return;
      end if;
      To_LMS (Read_U32 (Sig, S_Off + 4 + Ots_Len), Lms_A, Got);
      if not Got then
         return;
      end if;
      Total := 4 + Ots_Len + 4 + Tree_Height (Lms_A) * N;
      if S_Off > Sig'Length - Total then
         return;
      end if;
      Len := Total;
      Ok  := True;
   end LMS_Sig_Length;

   --  Reindex a single-tree verification from the standalone 1-based LMS public
   --  key Cur (the bytes HSS_Verify copies out of Public_Key at offset 4) to
   --  Public_Key read at offset 4: Cur holds the same bytes, so the decoders
   --  V_Lms/V_Ots/V_Ident/V_Root agree (Read_U32 / Lemma_Bytes_Eq) and hence
   --  Valid_Parse, Recon and the root agree (the congruence chain of
   --  Lemma_RT_Recon, Ident-swapped).  Forward-declared so HSS_Verify can call
   --  it; body after the congruence lemmas.
   procedure Lemma_Verify_Reindex
     (PK : Byte_Array; Cur : Byte_Array; Sig : Byte_Array; Message : Byte_Array)
     with Ghost,
          Pre  => PK'Length = 4 + (4 + 4 + 16 + N)
                  and then Cur'First = 1
                  and then Cur'Length = 4 + 4 + 16 + N
                  and then Sig'Length <= Max_Signature
                  and then Message'Length <= Max_Message,
          Post => (if Cur = PK (PK'First + 4 ..
                                PK'First + 4 + (4 + 4 + 16 + N - 1))
                      and then Valid_Parse (PK, 4, Sig, 4)
                   then Valid_Parse (Cur, 0, Sig, 4)
                        and then V_Root (Cur, 0) = V_Root (PK, 4)
                        and then Recon (Cur, 0, Sig, 4, Message)
                                 = Recon (PK, 4, Sig, 4, Message));

   --  Conclude HSS_Verify's single-tree refined postcondition in an isolated
   --  VC: given LMS_Verify_At's result relation over the standalone key Cur
   --  (the Pre implication, always true after that call), reindex it to
   --  Public_Key offset 4.  Confined here so the conclusion does not re-run the
   --  reindex under HSS_Verify's full-unit context (the scaling wall).
   procedure Lemma_Verify_Concl
     (PK : Byte_Array; Cur : Byte_Array; Sig : Byte_Array; Message : Byte_Array;
      S_Off : Natural; Result : Boolean)
     with Ghost,
          Pre  => PK'Length = 4 + (4 + 4 + 16 + N)
                  and then Cur'First = 1
                  and then Cur'Length = 4 + 4 + 16 + N
                  and then Sig'Length <= Max_Signature
                  and then Message'Length <= Max_Message
                  and then S_Off <= Max_Signature
                  and then (if Valid_Parse (Cur, 0, Sig, S_Off)
                            then Result = (Recon (Cur, 0, Sig, S_Off, Message)
                                           = V_Root (Cur, 0))),
          Post => (if Cur = PK (PK'First + 4 ..
                                PK'First + 4 + (4 + 4 + 16 + N - 1))
                      and then S_Off = 4
                      and then Valid_Parse (PK, 4, Sig, 4)
                   then Result = (Recon (PK, 4, Sig, 4, Message)
                                  = V_Root (PK, 4)));

   function HSS_Verify
     (Public_Key : Byte_Array; Message : Byte_Array; Signature : Byte_Array)
      return Boolean
     with Refined_Post =>
       --  Single-tree (Levels = 1) case: HSS_Verify reduces to one LMS
       --  verification of the message under the embedded public key at offset 4,
       --  so its result is the verifier's root reconstruction = the pk root.
       --  This is the half the L=1 HSS round-trip composes with HSS_Sign.
       --  (Vacuous for Levels > 1, whose antecedent forces Levels = 1.)
       (if  Public_Key'Length = 4 + (4 + 4 + 16 + N)
        and then Signature'Length >= 4
        and then Read_U32 (Public_Key, 0) = 1
        and then Read_U32 (Signature, 0) = 0
        and then Valid_Parse (Public_Key, 4, Signature, 4)
        then HSS_Verify'Result =
               (Recon (Public_Key, 4, Signature, 4, Message)
                = V_Root (Public_Key, 4)))
   is
      Pk_Len   : constant Natural := 4 + 4 + 16 + N;   --  LMS public key = 56
      L        : Unsigned_32;
      Nspk     : Unsigned_32;
      S_Off    : Natural := 4;
      Consumed : Natural;
      Result   : Boolean := False;
      Cur      : Byte_Array (1 .. 4 + 4 + 16 + N);     --  current LMS public key
      Lvl      : Unsigned_32 := 0;
   begin
      --  HSS public key: u32(L) || lms_public_key (56 bytes).
      if Public_Key'Length /= 4 + Pk_Len then
         return False;
      end if;
      L := Read_U32 (Public_Key, 0);
      if L < 1 or else L > 8 then
         return False;
      end if;
      if Signature'Length < 4 then
         return False;
      end if;
      Nspk := Read_U32 (Signature, 0);
      if Nspk /= L - 1 then
         return False;
      end if;

      Cur := Public_Key (Public_Key'First + 4 .. Public_Key'First + 4 + (Pk_Len - 1));

      --  Verify each intermediate signature over the next level's public key.
      while Lvl < Nspk loop
         pragma Loop_Invariant (S_Off <= Signature'Length);
         pragma Loop_Invariant (Lvl <= Nspk);
         --  Until a level has been consumed, Cur is still the embedded pk at
         --  offset 4 and the cursor is at 4 -- so for Nspk = 0 (Levels = 1) the
         --  final verification runs on Public_Key offset 4 at S_Off = 4.
         pragma Loop_Invariant
           (Lvl > 0
            or else (Cur = Public_Key (Public_Key'First + 4 ..
                                       Public_Key'First + 4 + (Pk_Len - 1))
                     and then S_Off = 4));
         pragma Loop_Variant (Increases => Lvl);
         declare
            Sig_Len : Natural;
            Ok      : Boolean;
            Pub_Off : Natural;
         begin
            LMS_Sig_Length (Signature, S_Off, Sig_Len, Ok);
            if not Ok then
               return False;
            end if;
            Pub_Off := S_Off + Sig_Len;
            if Pub_Off > Signature'Length - Pk_Len then
               return False;
            end if;
            declare
               Pub_Next : constant Byte_Array :=
                 Signature (Signature'First + Pub_Off ..
                            Signature'First + Pub_Off + (Pk_Len - 1));
            begin
               LMS_Verify_At (Cur, 0, Pub_Next, Signature, S_Off, Consumed, Result);
               if not Result then
                  return False;
               end if;
               Cur := Pub_Next;
            end;
            S_Off := Pub_Off + Pk_Len;
         end;
         Lvl := Lvl + 1;
      end loop;

      --  Verify the final signature over the actual message.
      LMS_Verify_At (Cur, 0, Message, Signature, S_Off, Consumed, Result);

      --  Single-tree case: Cur is the embedded pk at offset 4 and S_Off = 4
      --  (the loop never ran), so reindex the result to Public_Key offsets.
      --  Lemma_Verify_Concl confines the reindex + conclusion to its own VC
      --  (the post is budget-marginal under the full-unit context); its effect
      --  is conditioned (in its Post) on Cur = pk@4, S_Off = 4 and a valid
      --  parse, so it is sound to call unconditionally.
      Lemma_Verify_Concl (Public_Key, Cur, Signature, Message, S_Off, Result);
      return Result;
   end HSS_Verify;

   ---------------------------------------------------------------------------
   --  Key generation / signing helpers (RFC 8554 §4.2, §5.3; App. A for the
   --  pseudorandom derivation of the OTS secrets and the randomizer C).
   ---------------------------------------------------------------------------

   --  x_q[i] = H(I || u32(q) || u16(i) || u8(0xff) || SEED).
   --  Secret-seed hash input: I || u32(q) || u16(i) || u8(0xff) || SEED.
   function Gen_X_Buf
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Sd : Byte_Array)
      return Byte_Array
   is
     ([for K in 1 .. 16 + 4 + 2 + 1 + N =>
         (if K <= 16 then Nth (Ident, K - 1)
          elsif K <= 20 then U32Str (Q) (K - 16)
          elsif K = 21 then Byte (Shift_Right (Unsigned_16 (Idx), 8) and 16#FF#)
          elsif K = 22 then Byte (Unsigned_16 (Idx) and 16#FF#)
          elsif K = 23 then Byte (16#FF#)
          else Nth (Sd, K - 24))])
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N and then Idx <= 65535,
          Post => Gen_X_Buf'Result'Length = 16 + 4 + 2 + 1 + N
                  and then Gen_X_Buf'Result'First = 1;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Gen_X_Buf);

   function Gen_X
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Sd : Byte_Array)
      return Hash_Bytes
     with Pre  => Ident'Length = 16 and then Sd'Length = N and then Idx <= 65535,
          Post => Gen_X'Result = Hash (Gen_X_Buf (Ident, Q, Idx, Sd))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Gen_X_Buf);
      Buf : Byte_Array (1 .. 16 + 4 + 2 + 1 + N) := (others => 0);
   begin
      Buf (1 .. 16) := Ident;
      Buf (17 .. 20) := U32Str (Q);
      Buf (21) := Byte (Shift_Right (Unsigned_16 (Idx), 8) and 16#FF#);
      Buf (22) := Byte (Unsigned_16 (Idx) and 16#FF#);
      Buf (23) := 16#FF#;
      Buf (24 .. 23 + N) := Sd;
      pragma Assert
        (for all K in 1 .. 16 + 4 + 2 + 1 + N =>
           Buf (K) = Gen_X_Buf (Ident, Q, Idx, Sd) (K));
      Lemma_Hash_Cong (Buf, Gen_X_Buf (Ident, Q, Idx, Sd));
      return Hash (Buf);
   end Gen_X;

   ---------------------------------------------------------------------------
   --  Functional model of the LM-OTS public key K (RFC 8554 §4.3): K = H(I ||
   --  u32(q) || u16(D_PBLC) || y[0] || .. || y[p-1]) with y[i] the full chain
   --  Chain_Spec(x_q[i], 0, 2^w-1) of the i-th secret x_q[i] = Gen_X(i).
   ---------------------------------------------------------------------------

   function PK_Chain
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; I : Natural) return Byte_Array
   is (Chain_Spec (Ident, Q, I, Gen_X (Ident, Q, I, Sd), 0, Max_Digit (Ots)))
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N and then I <= 65535,
          Post => PK_Chain'Result'Length = N;

   function PK_Buf_Spec
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32; Sd : Byte_Array)
      return Byte_Array
   is
     ([for K in 1 .. 22 + P (Ots) * N =>
         (if K <= 16 then Nth (Ident, K - 1)
          elsif K <= 20 then U32Str (Q) (K - 16)
          elsif K = 21 then Byte (Shift_Right (D_PBLC, 8) and 16#FF#)
          elsif K = 22 then Byte (D_PBLC and 16#FF#)
          else Nth (PK_Chain (Ots, Ident, Q, Sd, (K - 23) / N),
                    (K - 23) mod N))])
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N,
          Post => PK_Buf_Spec'Result'Length = 22 + P (Ots) * N
                  and then PK_Buf_Spec'Result'First = 1;

   function PK_Spec
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32; Sd : Byte_Array)
      return Byte_Array
   is (Hash (PK_Buf_Spec (Ots, Ident, Q, Sd)))
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N,
          Post => PK_Spec'Result'Length = N;

   --  Gen_X / PK_Chain / PK_Spec are congruent in Ident (the round-trip bridges
   --  the parsed identifier to the signer's).
   procedure Lemma_Gen_X_Ident_Cong
     (I1, I2 : Byte_Array; Q : Unsigned_32; Idx : Natural; Sd : Byte_Array)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16 and then Sd'Length = N
                  and then Idx <= 65535 and then I1 = I2,
          Post => Gen_X (I1, Q, Idx, Sd) = Gen_X (I2, Q, Idx, Sd)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Gen_X_Buf);
   begin
      pragma Assert
        (for all K in 1 .. 16 + 4 + 2 + 1 + N =>
           Gen_X_Buf (I1, Q, Idx, Sd) (K) = Gen_X_Buf (I2, Q, Idx, Sd) (K));
      Lemma_Hash_Cong (Gen_X_Buf (I1, Q, Idx, Sd), Gen_X_Buf (I2, Q, Idx, Sd));
   end Lemma_Gen_X_Ident_Cong;

   procedure Lemma_PK_Chain_Ident_Cong
     (Ots : LMOTS_Algorithm; I1, I2 : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; I : Natural)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16 and then Sd'Length = N
                  and then I <= 65535 and then I1 = I2,
          Post => PK_Chain (Ots, I1, Q, Sd, I) = PK_Chain (Ots, I2, Q, Sd, I)
   is
   begin
      Lemma_Gen_X_Ident_Cong (I1, I2, Q, I, Sd);
      Lemma_Chain_Spec_Ident_Cong
        (I1, I2, Q, I, Gen_X (I1, Q, I, Sd), 0, Max_Digit (Ots));
      Lemma_Chain_Spec_Start_Cong
        (I2, Q, I, Gen_X (I1, Q, I, Sd), Gen_X (I2, Q, I, Sd), 0, Max_Digit (Ots));
   end Lemma_PK_Chain_Ident_Cong;

   procedure Lemma_PK_Spec_Ident_Cong
     (Ots : LMOTS_Algorithm; I1, I2 : Byte_Array; Q : Unsigned_32; Sd : Byte_Array)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16 and then Sd'Length = N
                  and then I1 = I2,
          Post => PK_Spec (Ots, I1, Q, Sd) = PK_Spec (Ots, I2, Q, Sd)
   is
      Pp : constant Positive := P (Ots);
   begin
      for K in 0 .. Pp - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. K - 1 =>
              PK_Chain (Ots, I1, Q, Sd, J) = PK_Chain (Ots, I2, Q, Sd, J));
         Lemma_PK_Chain_Ident_Cong (Ots, I1, I2, Q, Sd, K);
      end loop;
      pragma Assert
        (for all M in 1 .. 22 + Pp * N =>
           PK_Buf_Spec (Ots, I1, Q, Sd) (M) = PK_Buf_Spec (Ots, I2, Q, Sd) (M));
      Lemma_Hash_Cong (PK_Buf_Spec (Ots, I1, Q, Sd), PK_Buf_Spec (Ots, I2, Q, Sd));
   end Lemma_PK_Spec_Ident_Cong;

   --  FOCUSED helper: the K-hash buffer matches PK_Buf_Spec given the per-chain
   --  facts -- in a small context, so it stays robust under the wider unit's
   --  --level=2 budget (Gen_X's exposed Post would otherwise tip the inline
   --  re-indexing in LMOTS_Public_Key).
   procedure Lemma_PK_KBuf_Match
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32; Sd : Byte_Array;
      KB : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then KB'First = 1 and then KB'Length = 22 + P (Ots) * N
                  and then (for all J in 1 .. 16 => KB (J) = Nth (Ident, J - 1))
                  and then (for all J in 17 .. 20 => KB (J) = U32Str (Q) (J - 16))
                  and then KB (21) = Byte (Shift_Right (D_PBLC, 8) and 16#FF#)
                  and then KB (22) = Byte (D_PBLC and 16#FF#)
                  and then (for all JJ in 0 .. P (Ots) - 1 =>
                              (for all M in 0 .. N - 1 =>
                                 KB (23 + JJ * N + M)
                                 = Nth (PK_Chain (Ots, Ident, Q, Sd, JJ), M))),
          Post => KB = PK_Buf_Spec (Ots, Ident, Q, Sd)
   is
   begin
      pragma Assert
        (for all K in 1 .. 22 + P (Ots) * N =>
           KB (K) = PK_Buf_Spec (Ots, Ident, Q, Sd) (K));
   end Lemma_PK_KBuf_Match;

   --  Full LM-OTS public key K (n bytes) for leaf Q, proved = PK_Spec.
   procedure LMOTS_Public_Key
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; K_Out : out Byte_Array)
     with Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then K_Out'Length = N,
          Post => K_Out = PK_Spec (Ots, Ident, Q, Sd)
   is
      Pp   : constant Positive := P (Ots);
      Maxd : constant Natural  := Max_Digit (Ots);
      KBuf : Byte_Array (1 .. 16 + 4 + 2 + Max_P * N) := (others => 0);
   begin
      KBuf (1 .. 16) := Ident;
      KBuf (17 .. 20) := U32Str (Q);
      KBuf (21) := Byte (Shift_Right (D_PBLC, 8) and 16#FF#);
      KBuf (22) := Byte (D_PBLC and 16#FF#);
      for I in 0 .. Pp - 1 loop
         pragma Loop_Invariant (22 + I * N <= KBuf'Last - N);
         pragma Loop_Invariant (KBuf (1 .. 16) = Ident);
         pragma Loop_Invariant (KBuf (17 .. 20) = U32Str (Q));
         pragma Loop_Invariant
           (KBuf (21) = Byte (Shift_Right (D_PBLC, 8) and 16#FF#)
            and then KBuf (22) = Byte (D_PBLC and 16#FF#));
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              (for all M in 0 .. N - 1 =>
                 KBuf (23 + J * N + M)
                 = Nth (PK_Chain (Ots, Ident, Q, Sd, J), M)));
         KBuf (23 + I * N .. 22 + I * N + N) :=
           Chain (Ident, Q, I, Gen_X (Ident, Q, I, Sd), 0, Maxd);
      end loop;
      Lemma_PK_KBuf_Match (Ots, Ident, Q, Sd, KBuf (1 .. 22 + Pp * N));
      Lemma_Hash_Cong (KBuf (1 .. 22 + Pp * N), PK_Buf_Spec (Ots, Ident, Q, Sd));
      K_Out := Hash (KBuf (1 .. 22 + Pp * N));
   end LMOTS_Public_Key;

   ---------------------------------------------------------------------------
   ---------------------------------------------------------------------------
   --  Recursive Merkle subtree-root model (RFC 8554 §5.3): leaf = D_LEAF hash
   --  of the LM-OTS public key; internal node = D_INTR hash of its two children.
   --  (Leaf_Node / Intr_Node themselves are defined ahead of LMS_Verify_At.)
   ---------------------------------------------------------------------------

   --  Recursive Merkle subtree root: the value TreeHash computes for the
   --  height-Sub_Height subtree whose first leaf is Start_Leaf.  Leaf = D_LEAF
   --  hash of the LM-OTS public key; internal node = D_INTR hash of its two
   --  children; subtree-root node number = (2^h + Start_Leaf) >> Sub_Height.
   function Subtree_Spec
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Start_Leaf : Unsigned_32; Sub_Height : Natural)
      return Byte_Array
   is
     (if Sub_Height = 0 then
         Leaf_Node (Ident, Tree_Height (Lms), Start_Leaf,
                    PK_Spec (Ots, Ident, Start_Leaf, Sd))
      else
         Intr_Node
           (Ident,
            Shift_Right (Shift_Left (Unsigned_32 (1), Tree_Height (Lms))
                         + Start_Leaf, Sub_Height),
            Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height - 1),
            Subtree_Spec (Lms, Ots, Ident, Sd,
                          Start_Leaf
                          + Shift_Left (Unsigned_32 (1), Sub_Height - 1),
                          Sub_Height - 1)))
     with Ghost, Subprogram_Variant => (Decreases => Sub_Height),
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Sub_Height <= Tree_Height (Lms),
          Post => Subtree_Spec'Result'Length = N;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Subtree_Spec);

   --  Leaf_Node / Intr_Node are deterministic in their value arguments (the
   --  array-"=" congruence the prover does not auto-fire), via Hash determinism.
   procedure Lemma_Leaf_Cong
     (Ident : Byte_Array; H_Full : Positive; Q : Unsigned_32; K1, K2 : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then K1'Length = N and then K2'Length = N
                  and then H_Full <= 25 and then K1 = K2,
          Post => Leaf_Node (Ident, H_Full, Q, K1)
                  = Leaf_Node (Ident, H_Full, Q, K2)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Leaf_Buf);
   begin
      pragma Assert
        (for all J in 1 .. 22 + N =>
           Leaf_Buf (Ident, H_Full, Q, K1) (J)
           = Leaf_Buf (Ident, H_Full, Q, K2) (J));
      Lemma_Hash_Cong (Leaf_Buf (Ident, H_Full, Q, K1),
                       Leaf_Buf (Ident, H_Full, Q, K2));
   end Lemma_Leaf_Cong;

   procedure Lemma_Intr_Cong
     (Ident : Byte_Array; Node : Unsigned_32; L1, R1, L2, R2 : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16
                  and then L1'Length = N and then R1'Length = N
                  and then L2'Length = N and then R2'Length = N
                  and then L1 = L2 and then R1 = R2,
          Post => Intr_Node (Ident, Node, L1, R1)
                  = Intr_Node (Ident, Node, L2, R2)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Intr_Buf);
   begin
      pragma Assert
        (for all J in 1 .. 22 + 2 * N =>
           Intr_Buf (Ident, Node, L1, R1) (J)
           = Intr_Buf (Ident, Node, L2, R2) (J));
      Lemma_Hash_Cong (Intr_Buf (Ident, Node, L1, R1),
                       Intr_Buf (Ident, Node, L2, R2));
   end Lemma_Intr_Cong;

   --  Leaf_Node / Intr_Node congruent in Ident (round-trip Ident bridge).
   procedure Lemma_Leaf_Ident_Cong
     (I1, I2 : Byte_Array; H_Full : Positive; Q : Unsigned_32; K : Byte_Array)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16 and then K'Length = N
                  and then H_Full <= 25 and then I1 = I2,
          Post => Leaf_Node (I1, H_Full, Q, K) = Leaf_Node (I2, H_Full, Q, K)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Leaf_Buf);
   begin
      pragma Assert
        (for all J in 1 .. 22 + N =>
           Leaf_Buf (I1, H_Full, Q, K) (J) = Leaf_Buf (I2, H_Full, Q, K) (J));
      Lemma_Hash_Cong (Leaf_Buf (I1, H_Full, Q, K), Leaf_Buf (I2, H_Full, Q, K));
   end Lemma_Leaf_Ident_Cong;

   procedure Lemma_Intr_Ident_Cong
     (I1, I2 : Byte_Array; Node : Unsigned_32; L, R : Byte_Array)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16
                  and then L'Length = N and then R'Length = N and then I1 = I2,
          Post => Intr_Node (I1, Node, L, R) = Intr_Node (I2, Node, L, R)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Intr_Buf);
   begin
      pragma Assert
        (for all J in 1 .. 22 + 2 * N =>
           Intr_Buf (I1, Node, L, R) (J) = Intr_Buf (I2, Node, L, R) (J));
      Lemma_Hash_Cong (Intr_Buf (I1, Node, L, R), Intr_Buf (I2, Node, L, R));
   end Lemma_Intr_Ident_Cong;

   --  Fold_One / Ascent_Spec congruent in Ident (to bridge the parsed identifier
   --  to the public-key identifier in the verify postcondition).
   procedure Lemma_Fold_One_Ident_Cong
     (I1, I2 : Byte_Array; Cur, Sib : Byte_Array; Node : Unsigned_32)
     with Ghost,
          Pre  => I1'Length = 16 and then I2'Length = 16
                  and then Cur'Length = N and then Sib'Length = N and then I1 = I2,
          Post => Fold_One (I1, Cur, Sib, Node) = Fold_One (I2, Cur, Sib, Node)
   is
   begin
      if (Node and 1) = 1 then
         Lemma_Intr_Ident_Cong (I1, I2, Shift_Right (Node, 1), Sib, Cur);
      else
         Lemma_Intr_Ident_Cong (I1, I2, Shift_Right (Node, 1), Cur, Sib);
      end if;
   end Lemma_Fold_One_Ident_Cong;

   procedure Lemma_Ascent_Ident_Cong
     (I1, I2 : Byte_Array; Node0 : Unsigned_32; Leaf : Byte_Array;
      Sig : Byte_Array; Path_Off : Natural; Levels : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Levels),
          Pre  => I1'Length = 16 and then I2'Length = 16 and then Leaf'Length = N
                  and then Sig'Length <= Max_Signature
                  and then Path_Off <= Max_Signature
                  and then Levels <= Max_Signature
                  and then Path_Off + Levels * N <= Sig'Length
                  and then I1 = I2,
          Post => Ascent_Spec (I1, Node0, Leaf, Sig, Path_Off, Levels)
                  = Ascent_Spec (I2, Node0, Leaf, Sig, Path_Off, Levels)
   is
   begin
      if Levels > 0 then
         Lemma_Ascent_Ident_Cong (I1, I2, Node0, Leaf, Sig, Path_Off, Levels - 1);
         Lemma_Ascent_Step (I1, Node0, Leaf, Sig, Path_Off, Levels);
         Lemma_Ascent_Step (I2, Node0, Leaf, Sig, Path_Off, Levels);
         Lemma_Fold_One_Cong
           (I1,
            Ascent_Spec (I1, Node0, Leaf, Sig, Path_Off, Levels - 1),
            Sig_Path (Sig, Path_Off, Levels - 1),
            Ascent_Spec (I2, Node0, Leaf, Sig, Path_Off, Levels - 1),
            Sig_Path (Sig, Path_Off, Levels - 1),
            Shift_Right (Node0, Levels - 1));
         Lemma_Fold_One_Ident_Cong
           (I1, I2,
            Ascent_Spec (I2, Node0, Leaf, Sig, Path_Off, Levels - 1),
            Sig_Path (Sig, Path_Off, Levels - 1),
            Shift_Right (Node0, Levels - 1));
         pragma Assert
           (Ascent_Spec (I1, Node0, Leaf, Sig, Path_Off, Levels)
            = Ascent_Spec (I2, Node0, Leaf, Sig, Path_Off, Levels));
      else
         Lemma_Ascent_Base (I1, Node0, Leaf, Sig, Path_Off);
         Lemma_Ascent_Base (I2, Node0, Leaf, Sig, Path_Off);
      end if;
   end Lemma_Ascent_Ident_Cong;

   --  Body of the verify bridge (forward-declared before LMS_Verify_At): given
   --  the decode connections + structural facts, the reconstructed ascent Tmp
   --  equals Recon.  Rewrites I_Id -> V_Ident inside the candidate, leaf, and
   --  ascent, then matches Recon's unfolding.
   procedure Lemma_Verify_Bridge
     (Pub : Byte_Array; P_Off : Natural; Sig : Byte_Array; S_Off : Natural;
      Message : Byte_Array; I_Id : Byte_Array; Hh : Positive; Q : Unsigned_32;
      Ots_A : LMOTS_Algorithm; Kc : Byte_Array; Leaf_0 : Byte_Array;
      Node_Init : Unsigned_32; Path_Off : Natural; Tmp : Byte_Array)
   is
      V_I  : constant Byte_Array := V_Ident (Pub, P_Off);
      Cand : constant Byte_Array :=
        Cand_Spec (Ots_A, V_I, Q, Sig, S_Off + 4, Message);
      LeafV : constant Byte_Array := Leaf_Node (V_I, Hh, Q, Cand);
   begin
      --  Kc = Cand_Spec(..,I_Id,..) -> Cand_Spec(..,V_Ident,..) = Cand.
      Lemma_Cand_Spec_Ident_Cong (Ots_A, I_Id, V_I, Q, Sig, S_Off + 4, Message);
      --  Rebuild the leaf with the candidate over V_Ident, then with V_Ident.
      Lemma_Leaf_Cong (I_Id, Hh, Q, Kc, Cand);
      Lemma_Leaf_Ident_Cong (I_Id, V_I, Hh, Q, Cand);
      pragma Assert (Leaf_0 = LeafV);
      --  Ascent: swap the leaf, then the identifier.
      Lemma_Ascent_Leaf_Cong (I_Id, Node_Init, Leaf_0, LeafV, Sig, Path_Off, Hh);
      Lemma_Ascent_Ident_Cong (I_Id, V_I, Node_Init, LeafV, Sig, Path_Off, Hh);
      pragma Assert
        (Tmp = Ascent_Spec (V_I, Node_Init, LeafV, Sig, Path_Off, Hh));
      pragma Assert (Tmp = Recon (Pub, P_Off, Sig, S_Off, Message));
   end Lemma_Verify_Bridge;

   procedure Lemma_Verify_Reindex
     (PK : Byte_Array; Cur : Byte_Array; Sig : Byte_Array; Message : Byte_Array)
   is
   begin
      --  Establish the reindex only when Cur is the embedded pk and the parse
      --  is valid (the lemma's Post antecedent); a ghost condition is fine here
      --  since the whole procedure is ghost.  Valid_Parse also bounds Sig'Length
      --  from below, so the reads below are in range.
      if Cur = PK (PK'First + 4 .. PK'First + 4 + (4 + 4 + 16 + N - 1))
        and then Valid_Parse (PK, 4, Sig, 4)
      then
         declare
            H    : constant Positive        := Tree_Height (V_Lms (PK, 4));
            Q    : constant Unsigned_32     := Read_U32 (Sig, 4);
            Node : constant Unsigned_32 := Shift_Left (Unsigned_32 (1), H) + Q;
            POff : constant Natural         := V_Path (PK, 4, 4);
            Op   : constant LMOTS_Algorithm := V_Ots (PK, 4);
            Ic   : constant Byte_Array := V_Ident (Cur, 0) with Ghost;
            Ip   : constant Byte_Array := V_Ident (PK, 4) with Ghost;
         begin
            --  Cur holds Public_Key's bytes at offset 4, so each decoder agrees.
            pragma Assert
              (for all K in 0 .. (4 + 4 + 16 + N) - 1 =>
                 Cur (Cur'First + K) = PK (PK'First + 4 + K));
            Lemma_Read_U32_Cong (Cur, 0, PK, 4);
            Lemma_Read_U32_Cong (Cur, 4, PK, 8);
            Lemma_Bytes_Eq (V_Ident (Cur, 0), V_Ident (PK, 4));
            Lemma_Bytes_Eq (V_Root (Cur, 0), V_Root (PK, 4));
            pragma Assert (V_Lms (Cur, 0) = V_Lms (PK, 4));
            pragma Assert (V_Ots (Cur, 0) = Op);
            pragma Assert (Tree_Height (V_Lms (Cur, 0)) = H);
            pragma Assert (V_Path (Cur, 0, 4) = POff);
            --  Valid_Parse is transparent over those reads.
            pragma Assert
              (Valid_Parse (Cur, 0, Sig, 4) = Valid_Parse (PK, 4, Sig, 4));

            --  With V_Ots (Cur, 0) = Op established, the candidate's length
            --  bound (from Valid_Parse) holds; name the candidate/leaf nodes.
            declare
               Cc : constant Byte_Array :=
                 Cand_Spec (V_Ots (Cur, 0), Ic, Q, Sig, 8, Message) with Ghost;
               Cp : constant Byte_Array :=
                 Cand_Spec (Op, Ip, Q, Sig, 8, Message) with Ghost;
               Lc : constant Byte_Array := Leaf_Node (Ic, H, Q, Cc) with Ghost;
               Lp : constant Byte_Array := Leaf_Node (Ip, H, Q, Cp) with Ghost;
            begin
               --  Candidate: V_Ots agrees (scalar); swap identifier Ic -> Ip.
               pragma Assert (Cc = Cand_Spec (Op, Ic, Q, Sig, 8, Message));
               Lemma_Cand_Spec_Ident_Cong (Op, Ic, Ip, Q, Sig, 8, Message);
               pragma Assert (Cc = Cp);

               --  Leaf node: same height; swap candidate then identifier.
               Lemma_Leaf_Cong (Ic, H, Q, Cc, Cp);
               Lemma_Leaf_Ident_Cong (Ic, Ip, H, Q, Cp);
               pragma Assert (Lc = Lp);

               --  Ascent: same node/path/height; swap leaf then identifier.
               Lemma_Ascent_Leaf_Cong (Ic, Node, Lc, Lp, Sig, POff, H);
               Lemma_Ascent_Ident_Cong (Ic, Ip, Node, Lp, Sig, POff, H);
               pragma Assert
                 (Recon (Cur, 0, Sig, 4, Message)
                  = Ascent_Spec (Ic, Node, Lc, Sig, POff, H));
               pragma Assert
                 (Recon (PK, 4, Sig, 4, Message)
                  = Ascent_Spec (Ip, Node, Lp, Sig, POff, H));
            end;
         end;
      end if;
   end Lemma_Verify_Reindex;

   procedure Lemma_Verify_Concl
     (PK : Byte_Array; Cur : Byte_Array; Sig : Byte_Array; Message : Byte_Array;
      S_Off : Natural; Result : Boolean)
   is
   begin
      if Cur = PK (PK'First + 4 .. PK'First + 4 + (4 + 4 + 16 + N - 1))
        and then S_Off = 4
        and then Valid_Parse (PK, 4, Sig, 4)
      then
         --  Reindex gives Valid_Parse (Cur,0) = Valid_Parse (PK,4) = True, so
         --  the Pre relation fires: Result = (Recon (Cur,0) = V_Root (Cur,0)),
         --  and Recon/V_Root over Cur equal those over PK at offset 4.
         Lemma_Verify_Reindex (PK, Cur, Sig, Message);
      end if;
   end Lemma_Verify_Concl;

   --  Subtree_Spec unfold lemmas (it is Hide_Info'd to keep the shared context
   --  small; revealed only here).
   procedure Lemma_Subtree_Spec_Base
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Start_Leaf : Unsigned_32)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N,
          Post => Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf, 0)
                  = Leaf_Node (Ident, Tree_Height (Lms), Start_Leaf,
                               PK_Spec (Ots, Ident, Start_Leaf, Sd))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Subtree_Spec);
   begin
      null;
   end Lemma_Subtree_Spec_Base;

   procedure Lemma_Subtree_Spec_Step
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Start_Leaf : Unsigned_32; Sub_Height : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Sub_Height in 1 .. Tree_Height (Lms),
          Post => Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height)
                  = Intr_Node
                      (Ident,
                       Shift_Right (Shift_Left (Unsigned_32 (1), Tree_Height (Lms))
                                    + Start_Leaf, Sub_Height),
                       Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf,
                                     Sub_Height - 1),
                       Subtree_Spec (Lms, Ots, Ident, Sd,
                                     Start_Leaf
                                     + Shift_Left (Unsigned_32 (1), Sub_Height - 1),
                                     Sub_Height - 1))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Subtree_Spec);
   begin
      null;
   end Lemma_Subtree_Spec_Step;

   --  Subtree_Spec congruent in Ident: the Verify reconstruction (parsed I_Id)
   --  and the KeyGen/Sign tree (signer's Ident) are the same tree modulo the
   --  identifier's array representation.
   procedure Lemma_Subtree_Spec_Ident_Cong
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; I1, I2 : Byte_Array;
      Sd : Byte_Array; Start_Leaf : Unsigned_32; Sub_Height : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Sub_Height),
          Pre  => I1'Length = 16 and then I2'Length = 16 and then Sd'Length = N
                  and then Sub_Height <= Tree_Height (Lms) and then I1 = I2,
          Post => Subtree_Spec (Lms, Ots, I1, Sd, Start_Leaf, Sub_Height)
                  = Subtree_Spec (Lms, Ots, I2, Sd, Start_Leaf, Sub_Height)
   is
   begin
      if Sub_Height = 0 then
         Lemma_Subtree_Spec_Base (Lms, Ots, I1, Sd, Start_Leaf);
         Lemma_Subtree_Spec_Base (Lms, Ots, I2, Sd, Start_Leaf);
         Lemma_PK_Spec_Ident_Cong (Ots, I1, I2, Start_Leaf, Sd);
         Lemma_Leaf_Ident_Cong
           (I1, I2, Tree_Height (Lms), Start_Leaf,
            PK_Spec (Ots, I1, Start_Leaf, Sd));
         Lemma_Leaf_Cong
           (I2, Tree_Height (Lms), Start_Leaf,
            PK_Spec (Ots, I1, Start_Leaf, Sd), PK_Spec (Ots, I2, Start_Leaf, Sd));
         pragma Assert
           (Subtree_Spec (Lms, Ots, I1, Sd, Start_Leaf, Sub_Height)
            = Subtree_Spec (Lms, Ots, I2, Sd, Start_Leaf, Sub_Height));
      else
         declare
            Node : constant Unsigned_32 :=
              Shift_Right (Shift_Left (Unsigned_32 (1), Tree_Height (Lms))
                           + Start_Leaf, Sub_Height);
            R_Start : constant Unsigned_32 :=
              Start_Leaf + Shift_Left (Unsigned_32 (1), Sub_Height - 1);
         begin
            Lemma_Subtree_Spec_Step (Lms, Ots, I1, Sd, Start_Leaf, Sub_Height);
            Lemma_Subtree_Spec_Step (Lms, Ots, I2, Sd, Start_Leaf, Sub_Height);
            Lemma_Subtree_Spec_Ident_Cong
              (Lms, Ots, I1, I2, Sd, Start_Leaf, Sub_Height - 1);
            Lemma_Subtree_Spec_Ident_Cong
              (Lms, Ots, I1, I2, Sd, R_Start, Sub_Height - 1);
            --  Intr_Node congruent in Ident, then in L/R (children equal by IH).
            Lemma_Intr_Ident_Cong
              (I1, I2, Node,
               Subtree_Spec (Lms, Ots, I1, Sd, Start_Leaf, Sub_Height - 1),
               Subtree_Spec (Lms, Ots, I1, Sd, R_Start, Sub_Height - 1));
            Lemma_Intr_Cong
              (I2, Node,
               Subtree_Spec (Lms, Ots, I1, Sd, Start_Leaf, Sub_Height - 1),
               Subtree_Spec (Lms, Ots, I1, Sd, R_Start, Sub_Height - 1),
               Subtree_Spec (Lms, Ots, I2, Sd, Start_Leaf, Sub_Height - 1),
               Subtree_Spec (Lms, Ots, I2, Sd, R_Start, Sub_Height - 1));
            pragma Assert
              (Subtree_Spec (Lms, Ots, I1, Sd, Start_Leaf, Sub_Height)
               = Subtree_Spec (Lms, Ots, I2, Sd, Start_Leaf, Sub_Height));
         end;
      end if;
   end Lemma_Subtree_Spec_Ident_Cong;

   --  -------- Subtree_Spec Sd-congruence (mirrors the Ident cascade) ---------
   --  Lets HSS_KeyGen bridge a Subtree_Spec stated over the loop-local derived
   --  seed Sd_I to one over the stored Keys(I).Sd field (equal arrays, but the
   --  Hide_Info'd Subtree_Spec needs the explicit swap).  Simpler than the Ident
   --  cascade -- the identifier stays fixed, so only the start value / children
   --  change at each level.

   procedure Lemma_Gen_X_Sd_Cong
     (Ident : Byte_Array; Q : Unsigned_32; Idx : Natural; Sd1, Sd2 : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd1'Length = N and then Sd2'Length = N
                  and then Idx <= 65535 and then Sd1 = Sd2,
          Post => Gen_X (Ident, Q, Idx, Sd1) = Gen_X (Ident, Q, Idx, Sd2)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Gen_X_Buf);
   begin
      pragma Assert
        (for all K in 1 .. 16 + 4 + 2 + 1 + N =>
           Gen_X_Buf (Ident, Q, Idx, Sd1) (K)
           = Gen_X_Buf (Ident, Q, Idx, Sd2) (K));
      Lemma_Hash_Cong
        (Gen_X_Buf (Ident, Q, Idx, Sd1), Gen_X_Buf (Ident, Q, Idx, Sd2));
   end Lemma_Gen_X_Sd_Cong;

   procedure Lemma_PK_Chain_Sd_Cong
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd1, Sd2 : Byte_Array; I : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd1'Length = N and then Sd2'Length = N
                  and then I <= 65535 and then Sd1 = Sd2,
          Post => PK_Chain (Ots, Ident, Q, Sd1, I)
                  = PK_Chain (Ots, Ident, Q, Sd2, I)
   is
   begin
      Lemma_Gen_X_Sd_Cong (Ident, Q, I, Sd1, Sd2);
      Lemma_Chain_Spec_Start_Cong
        (Ident, Q, I, Gen_X (Ident, Q, I, Sd1), Gen_X (Ident, Q, I, Sd2),
         0, Max_Digit (Ots));
   end Lemma_PK_Chain_Sd_Cong;

   procedure Lemma_PK_Spec_Sd_Cong
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd1, Sd2 : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd1'Length = N and then Sd2'Length = N
                  and then Sd1 = Sd2,
          Post => PK_Spec (Ots, Ident, Q, Sd1) = PK_Spec (Ots, Ident, Q, Sd2)
   is
      Pp : constant Positive := P (Ots);
   begin
      for K in 0 .. Pp - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. K - 1 =>
              PK_Chain (Ots, Ident, Q, Sd1, J)
              = PK_Chain (Ots, Ident, Q, Sd2, J));
         Lemma_PK_Chain_Sd_Cong (Ots, Ident, Q, Sd1, Sd2, K);
      end loop;
      pragma Assert
        (for all M in 1 .. 22 + Pp * N =>
           PK_Buf_Spec (Ots, Ident, Q, Sd1) (M)
           = PK_Buf_Spec (Ots, Ident, Q, Sd2) (M));
      Lemma_Hash_Cong
        (PK_Buf_Spec (Ots, Ident, Q, Sd1), PK_Buf_Spec (Ots, Ident, Q, Sd2));
   end Lemma_PK_Spec_Sd_Cong;

   procedure Lemma_Subtree_Spec_Sd_Cong
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd1, Sd2 : Byte_Array; Start_Leaf : Unsigned_32; Sub_Height : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Sub_Height),
          Pre  => Ident'Length = 16 and then Sd1'Length = N and then Sd2'Length = N
                  and then Sub_Height <= Tree_Height (Lms) and then Sd1 = Sd2,
          Post => Subtree_Spec (Lms, Ots, Ident, Sd1, Start_Leaf, Sub_Height)
                  = Subtree_Spec (Lms, Ots, Ident, Sd2, Start_Leaf, Sub_Height)
   is
   begin
      if Sub_Height = 0 then
         Lemma_Subtree_Spec_Base (Lms, Ots, Ident, Sd1, Start_Leaf);
         Lemma_Subtree_Spec_Base (Lms, Ots, Ident, Sd2, Start_Leaf);
         Lemma_PK_Spec_Sd_Cong (Ots, Ident, Start_Leaf, Sd1, Sd2);
         Lemma_Leaf_Cong
           (Ident, Tree_Height (Lms), Start_Leaf,
            PK_Spec (Ots, Ident, Start_Leaf, Sd1),
            PK_Spec (Ots, Ident, Start_Leaf, Sd2));
         pragma Assert
           (Subtree_Spec (Lms, Ots, Ident, Sd1, Start_Leaf, Sub_Height)
            = Subtree_Spec (Lms, Ots, Ident, Sd2, Start_Leaf, Sub_Height));
      else
         declare
            Node : constant Unsigned_32 :=
              Shift_Right (Shift_Left (Unsigned_32 (1), Tree_Height (Lms))
                           + Start_Leaf, Sub_Height);
            R_Start : constant Unsigned_32 :=
              Start_Leaf + Shift_Left (Unsigned_32 (1), Sub_Height - 1);
         begin
            Lemma_Subtree_Spec_Step (Lms, Ots, Ident, Sd1, Start_Leaf, Sub_Height);
            Lemma_Subtree_Spec_Step (Lms, Ots, Ident, Sd2, Start_Leaf, Sub_Height);
            Lemma_Subtree_Spec_Sd_Cong
              (Lms, Ots, Ident, Sd1, Sd2, Start_Leaf, Sub_Height - 1);
            Lemma_Subtree_Spec_Sd_Cong
              (Lms, Ots, Ident, Sd1, Sd2, R_Start, Sub_Height - 1);
            Lemma_Intr_Cong
              (Ident, Node,
               Subtree_Spec (Lms, Ots, Ident, Sd1, Start_Leaf, Sub_Height - 1),
               Subtree_Spec (Lms, Ots, Ident, Sd1, R_Start, Sub_Height - 1),
               Subtree_Spec (Lms, Ots, Ident, Sd2, Start_Leaf, Sub_Height - 1),
               Subtree_Spec (Lms, Ots, Ident, Sd2, R_Start, Sub_Height - 1));
            pragma Assert
              (Subtree_Spec (Lms, Ots, Ident, Sd1, Start_Leaf, Sub_Height)
               = Subtree_Spec (Lms, Ots, Ident, Sd2, Start_Leaf, Sub_Height));
         end;
      end if;
   end Lemma_Subtree_Spec_Sd_Cong;

   --  Path node at level i for leaf Q in a height-h tree: (2^h + Q) >> i.
   function P_Node (H_Full : Positive; Q : Unsigned_32; I : Natural)
      return Unsigned_32
   is (Shift_Right (Shift_Left (Unsigned_32 (1), H_Full) + Q, I))
     with Ghost, Pre => H_Full <= 25;

   --  First leaf of the subtree rooted at node number Nd of height Lvl.
   function P_Start (H_Full : Positive; Nd : Unsigned_32; Lvl : Natural)
      return Unsigned_32
   is (Shift_Left (Nd, Lvl) - Shift_Left (Unsigned_32 (1), H_Full))
     with Ghost, Pre => H_Full <= 25;

   --  One ascent level's node/start arithmetic (the Merkle split): the level-(Lvl-1)
   --  path node halves to the level-Lvl node, and the two height-(Lvl-1) child
   --  subtree starts are the parent start and parent start + 2^(Lvl-1), assigned to
   --  the path / sibling subtree by the parity bit.
   procedure Lemma_Fold_Arith
     (H_Full : Positive; Q : Unsigned_32; Lvl : Positive)
     with Ghost,
          Pre  => H_Full <= 25 and then Lvl <= H_Full,
          Post =>
            P_Node (H_Full, Q, Lvl) = Shift_Right (P_Node (H_Full, Q, Lvl - 1), 1)
            and then
            P_Start (H_Full, P_Node (H_Full, Q, Lvl - 1), Lvl - 1)
            = P_Start (H_Full, P_Node (H_Full, Q, Lvl), Lvl)
              + (if (P_Node (H_Full, Q, Lvl - 1) and 1) = 1
                 then Shift_Left (Unsigned_32 (1), Lvl - 1) else 0)
            and then
            P_Start (H_Full, P_Node (H_Full, Q, Lvl - 1) xor 1, Lvl - 1)
            = P_Start (H_Full, P_Node (H_Full, Q, Lvl), Lvl)
              + (if (P_Node (H_Full, Q, Lvl - 1) and 1) = 1
                 then 0 else Shift_Left (Unsigned_32 (1), Lvl - 1))
   is
      X  : constant Unsigned_32 := Shift_Left (Unsigned_32 (1), H_Full) + Q;
      N1 : constant Unsigned_32 := Shift_Right (X, Lvl - 1);
      Nn : constant Unsigned_32 := Shift_Right (X, Lvl);
      B  : constant Unsigned_32 := N1 and 1;
   begin
      Lemma_SHR_Compose (X, Lvl - 1);
      pragma Assert (Nn = Shift_Right (N1, 1));
      pragma Assert (N1 = 2 * Nn + B);
      pragma Assert ((N1 xor 1) = 2 * Nn + (1 - B));
      pragma Assert
        (Shift_Left (N1, Lvl - 1)
         = Shift_Left (Nn, Lvl) + Shift_Left (B, Lvl - 1));
      pragma Assert
        (Shift_Left (N1 xor 1, Lvl - 1)
         = Shift_Left (Nn, Lvl) + Shift_Left (1 - B, Lvl - 1));
      pragma Assert
        (Shift_Left (B, Lvl - 1)
         = (if B = 1 then Shift_Left (Unsigned_32 (1), Lvl - 1) else 0));
      pragma Assert
        (Shift_Left (1 - B, Lvl - 1)
         = (if B = 1 then 0 else Shift_Left (Unsigned_32 (1), Lvl - 1)));
   end Lemma_Fold_Arith;

   --  THE MERKLE AUTH-PATH CORRECTNESS (RFC 8554 §5.4.2): folding leaf Q up through
   --  an authentication path of sibling-subtree roots reconstructs the subtree root.
   --  Induction on subtree height; the top fold combines Q's height-(Sub_H-1) half
   --  (induction hypothesis) with the sibling half (the level Sub_H-1 auth node).
   procedure Lemma_Ascent_Eq_Subtree
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Q : Unsigned_32; Sig : Byte_Array; Path_Off : Natural;
      Sub_H : Natural)
     with Ghost, Subprogram_Variant => (Decreases => Sub_H),
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Sub_H <= Tree_Height (Lms)
                  and then Q < Shift_Left (Unsigned_32 (1), Tree_Height (Lms))
                  and then Sig'Length <= Max_Signature
                  and then Path_Off <= Max_Signature
                  and then Path_Off + Sub_H * N <= Sig'Length
                  and then (for all I in 0 .. Sub_H - 1 =>
                              Sig_Path (Sig, Path_Off, I)
                              = Subtree_Spec
                                  (Lms, Ots, Ident, Sd,
                                   P_Start (Tree_Height (Lms),
                                            P_Node (Tree_Height (Lms), Q, I) xor 1,
                                            I),
                                   I)),
          Post => Ascent_Spec
                    (Ident, Shift_Left (Unsigned_32 (1), Tree_Height (Lms)) + Q,
                     Subtree_Spec (Lms, Ots, Ident, Sd, Q, 0), Sig, Path_Off, Sub_H)
                  = Subtree_Spec
                      (Lms, Ots, Ident, Sd,
                       P_Start (Tree_Height (Lms),
                                P_Node (Tree_Height (Lms), Q, Sub_H), Sub_H),
                       Sub_H)
   is
      H     : constant Positive := Tree_Height (Lms);
      Node0 : constant Unsigned_32 := Shift_Left (Unsigned_32 (1), H) + Q;
   begin
      if Sub_H = 0 then
         Lemma_Ascent_Base
           (Ident, Node0, Subtree_Spec (Lms, Ots, Ident, Sd, Q, 0), Sig, Path_Off);
         --  P_Start (H, P_Node (H,Q,0), 0) = (2^h + Q) - 2^h = Q.
         pragma Assert (P_Start (H, P_Node (H, Q, 0), 0) = Q);
         pragma Assert
           (Ascent_Spec (Ident, Node0, Subtree_Spec (Lms, Ots, Ident, Sd, Q, 0),
                         Sig, Path_Off, Sub_H)
            = Subtree_Spec (Lms, Ots, Ident, Sd,
                            P_Start (H, P_Node (H, Q, Sub_H), Sub_H), Sub_H));
      else
         declare
            N1   : constant Unsigned_32 := P_Node (H, Q, Sub_H - 1);
            Nn   : constant Unsigned_32 := P_Node (H, Q, Sub_H);
            B    : constant Unsigned_32 := N1 and 1;
            Base : constant Unsigned_32 := P_Start (H, Nn, Sub_H);
            Cur  : constant Byte_Array (1 .. N) :=
              Subtree_Spec (Lms, Ots, Ident, Sd,
                            P_Start (H, N1, Sub_H - 1), Sub_H - 1) with Ghost;
            Sib  : constant Byte_Array (1 .. N) :=
              Subtree_Spec (Lms, Ots, Ident, Sd,
                            P_Start (H, N1 xor 1, Sub_H - 1), Sub_H - 1) with Ghost;
         begin
            Lemma_Ascent_Eq_Subtree (Lms, Ots, Ident, Sd, Q, Sig, Path_Off,
                                     Sub_H - 1);
            Lemma_Ascent_Step
              (Ident, Node0, Subtree_Spec (Lms, Ots, Ident, Sd, Q, 0),
               Sig, Path_Off, Sub_H);
            Lemma_Fold_Arith (H, Q, Sub_H);
            Lemma_Subtree_Spec_Step (Lms, Ots, Ident, Sd, Base, Sub_H);
            pragma Assert
              (Shift_Right (Shift_Left (Unsigned_32 (1), H) + Base, Sub_H) = Nn);
            --  IH gives the (Sub_H-1)-fold = Q's half; the Pre (instantiated at
            --  level Sub_H-1) gives the auth node = the sibling subtree.
            pragma Assert
              (Ascent_Spec (Ident, Node0, Subtree_Spec (Lms, Ots, Ident, Sd, Q, 0),
                            Sig, Path_Off, Sub_H - 1) = Cur);
            pragma Assert
              (Sig_Path (Sig, Path_Off, Sub_H - 1)
               = Subtree_Spec (Lms, Ots, Ident, Sd,
                               P_Start (H, P_Node (H, Q, Sub_H - 1) xor 1, Sub_H - 1),
                               Sub_H - 1));
            pragma Assert (Sig_Path (Sig, Path_Off, Sub_H - 1) = Sib);
            Lemma_Fold_One_Cong
              (Ident,
               Ascent_Spec (Ident, Node0, Subtree_Spec (Lms, Ots, Ident, Sd, Q, 0),
                            Sig, Path_Off, Sub_H - 1),
               Sig_Path (Sig, Path_Off, Sub_H - 1), Cur, Sib,
               Shift_Right (Node0, Sub_H - 1));
            pragma Assert
              (Ascent_Spec (Ident, Node0, Subtree_Spec (Lms, Ots, Ident, Sd, Q, 0),
                            Sig, Path_Off, Sub_H)
               = Fold_One (Ident, Cur, Sib, N1));
            --  Fold the path child (Cur) and sibling child (Sib) into the parent,
            --  ordered by the parity B = N1 mod 2 (Fold_Arith gives the child starts).
            if B = 0 then
               pragma Assert (P_Start (H, N1, Sub_H - 1) = Base);
               pragma Assert
                 (P_Start (H, N1 xor 1, Sub_H - 1)
                  = Base + Shift_Left (Unsigned_32 (1), Sub_H - 1));
               pragma Assert
                 (Fold_One (Ident, Cur, Sib, N1) = Intr_Node (Ident, Nn, Cur, Sib));
               pragma Assert
                 (Cur = Subtree_Spec (Lms, Ots, Ident, Sd, Base, Sub_H - 1));
               pragma Assert
                 (Sib = Subtree_Spec (Lms, Ots, Ident, Sd,
                                      Base + Shift_Left (Unsigned_32 (1), Sub_H - 1),
                                      Sub_H - 1));
               Lemma_Intr_Cong
                 (Ident, Nn, Cur, Sib,
                  Subtree_Spec (Lms, Ots, Ident, Sd, Base, Sub_H - 1),
                  Subtree_Spec (Lms, Ots, Ident, Sd,
                                Base + Shift_Left (Unsigned_32 (1), Sub_H - 1),
                                Sub_H - 1));
               pragma Assert
                 (Fold_One (Ident, Cur, Sib, N1)
                  = Subtree_Spec (Lms, Ots, Ident, Sd, Base, Sub_H));
            else
               pragma Assert ((N1 and 1) = 1);
               pragma Assert
                 (P_Start (H, N1, Sub_H - 1)
                  = Base + Shift_Left (Unsigned_32 (1), Sub_H - 1));
               pragma Assert (P_Start (H, N1 xor 1, Sub_H - 1) = Base);
               pragma Assert
                 (Fold_One (Ident, Cur, Sib, N1) = Intr_Node (Ident, Nn, Sib, Cur));
               pragma Assert
                 (Sib = Subtree_Spec (Lms, Ots, Ident, Sd, Base, Sub_H - 1));
               pragma Assert
                 (Cur = Subtree_Spec (Lms, Ots, Ident, Sd,
                                      Base + Shift_Left (Unsigned_32 (1), Sub_H - 1),
                                      Sub_H - 1));
               Lemma_Intr_Cong
                 (Ident, Nn, Sib, Cur,
                  Subtree_Spec (Lms, Ots, Ident, Sd, Base, Sub_H - 1),
                  Subtree_Spec (Lms, Ots, Ident, Sd,
                                Base + Shift_Left (Unsigned_32 (1), Sub_H - 1),
                                Sub_H - 1));
               pragma Assert
                 (Fold_One (Ident, Cur, Sib, N1)
                  = Subtree_Spec (Lms, Ots, Ident, Sd, Base, Sub_H));
            end if;
            --  Both parities: Fold_One = Intr_Node (Nn, left, right) = the step.
            pragma Assert
              (Fold_One (Ident, Cur, Sib, N1)
               = Subtree_Spec (Lms, Ots, Ident, Sd, Base, Sub_H));
            pragma Assert
              (Ascent_Spec (Ident, Node0, Subtree_Spec (Lms, Ots, Ident, Sd, Q, 0),
                            Sig, Path_Off, Sub_H)
               = Subtree_Spec (Lms, Ots, Ident, Sd,
                               P_Start (H, P_Node (H, Q, Sub_H), Sub_H), Sub_H));
         end;
      end if;
   end Lemma_Ascent_Eq_Subtree;

   --  Root of the subtree of height Sub_Height whose first leaf is Start_Leaf
   --  (RFC 8554 §5.3 tree hash): a height-0 node is the leaf hash of the
   --  corresponding LM-OTS public key (D_LEAF); an internal node hashes its two
   --  children left||right with D_INTR and node number (2^h + start) >> height.
   --  Written recursively so the round-trip proof is a structural induction;
   --  output is byte-identical to the streaming TreeHash (KAT-validated).
   procedure Subtree_Root
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Start_Leaf : Unsigned_32; Sub_Height : Natural;
      Root_Out : out Byte_Array)
     with Pre => Ident'Length = 16 and then Sd'Length = N
                 and then Root_Out'Length = N
                 and then Sub_Height <= Tree_Height (Lms),
          Post => Root_Out
                  = Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height),
          Subprogram_Variant => (Decreases => Sub_Height)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Intr_Buf);
      K : Byte_Array (1 .. N);
   begin
      if Sub_Height = 0 then
         LMOTS_Public_Key (Ots, Ident, Start_Leaf, Sd, K);
         --  K = PK_Spec, so the leaf = Subtree_Spec base case.  (Tree_Height is
         --  used verbatim, not via a local, so the terms match the spec.)
         Root_Out := Leaf_Node (Ident, Tree_Height (Lms), Start_Leaf, K);
         Lemma_Leaf_Cong (Ident, Tree_Height (Lms), Start_Leaf, K,
                          PK_Spec (Ots, Ident, Start_Leaf, Sd));
         Lemma_Subtree_Spec_Base (Lms, Ots, Ident, Sd, Start_Leaf);
         pragma Assert
           (Root_Out
            = Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height));
      else
         declare
            Node_Num : constant Unsigned_32 :=
              Shift_Right (Shift_Left (Unsigned_32 (1), Tree_Height (Lms))
                           + Start_Leaf, Sub_Height);
            L, R : Byte_Array (1 .. N);
            IBuf : Byte_Array (1 .. 16 + 4 + 2 + N + N) := (others => 0);
         begin
            --  Children: L = left half, R = right half (induction hypothesis).
            Subtree_Root (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height - 1, L);
            Subtree_Root
              (Lms, Ots, Ident, Sd,
               Start_Leaf + Shift_Left (Unsigned_32 (1), Sub_Height - 1),
               Sub_Height - 1, R);
            IBuf (1 .. 16) := Ident;
            IBuf (17 .. 20) := U32Str (Node_Num);
            IBuf (21) := Byte (Shift_Right (D_INTR, 8) and 16#FF#);
            IBuf (22) := Byte (D_INTR and 16#FF#);
            IBuf (23 .. 22 + N) := L;
            IBuf (23 + N .. 22 + 2 * N) := R;
            Root_Out := Hash (IBuf);
            --  Root_Out = Intr_Node (.., L, R) = Intr_Node (.., Spec, Spec)
            --           = Subtree_Spec (.., Sub_Height).
            pragma Assert
              (for all J in 1 .. 22 + 2 * N =>
                 IBuf (J) = Intr_Buf (Ident, Node_Num, L, R) (J));
            Lemma_Hash_Cong (IBuf, Intr_Buf (Ident, Node_Num, L, R));
            Lemma_Intr_Cong
              (Ident, Node_Num, L, R,
               Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height - 1),
               Subtree_Spec (Lms, Ots, Ident, Sd,
                             Start_Leaf
                             + Shift_Left (Unsigned_32 (1), Sub_Height - 1),
                             Sub_Height - 1));
            Lemma_Subtree_Spec_Step (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height);
            pragma Assert
              (Root_Out
               = Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height));
         end;
      end if;
   end Subtree_Root;

   ---------------------------------------------------------------------------
   --  Functional model of the LM-OTS signature (RFC 8554 §4.2): C is the
   --  deterministic randomizer, y[i] is the i-th secret chained forward to coef_i.
   ---------------------------------------------------------------------------

   --  C randomizer hash input: I || u32(q) || u16(0xFFFD) || SEED.
   function Rand_C_Buf (Ident : Byte_Array; Q : Unsigned_32; Sd : Byte_Array)
      return Byte_Array
   is
     ([for K in 1 .. 22 + N =>
         (if K <= 16 then Nth (Ident, K - 1)
          elsif K <= 20 then U32Str (Q) (K - 16)
          elsif K = 21 then Byte (16#FF#)
          elsif K = 22 then Byte (16#FD#)
          else Nth (Sd, K - 23))])
     with Ghost, Pre => Ident'Length = 16 and then Sd'Length = N,
          Post => Rand_C_Buf'Result'Length = 22 + N
                  and then Rand_C_Buf'Result'First = 1;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Rand_C_Buf);

   --  C = H(Rand_C_Buf).
   function Rand_C (Ident : Byte_Array; Q : Unsigned_32; Sd : Byte_Array)
      return Byte_Array
   is (Hash (Rand_C_Buf (Ident, Q, Sd)))
     with Ghost, Pre => Ident'Length = 16 and then Sd'Length = N,
          Post => Rand_C'Result'Length = N and then Rand_C'Result'First = 1;

   --  FOCUSED: CBuf hashes to the C randomizer model (Unhide Rand_C_Buf here only).
   procedure Lemma_C_Match
     (Ident : Byte_Array; Q : Unsigned_32; Sd : Byte_Array; CBuf, C : Byte_Array)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then CBuf'First = 1 and then CBuf'Length = 22 + N
                  and then (for all J in 1 .. 16 => CBuf (J) = Nth (Ident, J - 1))
                  and then (for all J in 17 .. 20 => CBuf (J) = U32Str (Q) (J - 16))
                  and then CBuf (21) = Byte (16#FF#)
                  and then CBuf (22) = Byte (16#FD#)
                  and then (for all J in 23 .. 22 + N => CBuf (J) = Nth (Sd, J - 23))
                  and then C'Length = N and then C = Hash (CBuf),
          Post => C = Rand_C (Ident, Q, Sd)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Rand_C_Buf);
   begin
      pragma Assert (CBuf = Rand_C_Buf (Ident, Q, Sd));
      Lemma_Hash_Cong (CBuf, Rand_C_Buf (Ident, Q, Sd));
   end Lemma_C_Match;

   --  FOCUSED helper: compute the randomizer C with its model (small context).
   procedure Compute_C
     (Ident : Byte_Array; Q : Unsigned_32; Sd : Byte_Array; C : out Byte_Array)
     with Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then C'Length = N and then C'First = 1,
          Post => C = Rand_C (Ident, Q, Sd)
   is
      CBuf : Byte_Array (1 .. 16 + 4 + 2 + N) := (others => 0);
   begin
      CBuf (1 .. 16) := Ident;
      CBuf (17 .. 20) := U32Str (Q);
      CBuf (21) := 16#FF#;
      CBuf (22) := 16#FD#;
      CBuf (23 .. 22 + N) := Sd;
      C := Hash (CBuf);
      pragma Assert (for all J in 1 .. 16 => CBuf (J) = Nth (Ident, J - 1));
      pragma Assert (for all J in 17 .. 20 => CBuf (J) = U32Str (Q) (J - 16));
      pragma Assert (for all J in 23 .. 22 + N => CBuf (J) = Nth (Sd, J - 23));
      Lemma_C_Match (Ident, Q, Sd, CBuf, C);
   end Compute_C;

   --  FOCUSED helper: compute Q_full = H(I||u32(q)||u16(D_MESG)||C||msg) || checksum
   --  with its model.  Same small context as the Candidate pre-loop (so the 64KB
   --  message-buffer match stays under the --level=2 budget).
   procedure Compute_Q_Full
     (A : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      C : Byte_Array; Message : Byte_Array; Q_Full : out Byte_Array)
     with Pre  => Ident'Length = 16 and then C'Length = N
                  and then Message'Length <= Max_Message
                  and then Q_Full'Length = N + 2 and then Q_Full'First = 1,
          Post => Q_Full = Msg_Hash_Full (A, Ident, Q, C, Message)
   is
      MBuf : Byte_Array (1 .. 16 + 4 + 2 + N + Max_Message) := (others => 0);
   begin
      Q_Full := (others => 0);
      MBuf (1 .. 16) := Ident;
      MBuf (17 .. 20) := U32Str (Q);
      MBuf (21) := Byte (Shift_Right (D_MESG, 8) and 16#FF#);
      MBuf (22) := Byte (D_MESG and 16#FF#);
      MBuf (23 .. 22 + N) := C;
      for K in 0 .. Message'Length - 1 loop
         pragma Loop_Invariant (22 + N + K <= MBuf'Last);
         pragma Loop_Invariant
           (for all J in 0 .. K - 1 =>
              MBuf (23 + N + J) = Message (Message'First + J));
         pragma Loop_Invariant (MBuf (1 .. 22 + N) = MBuf'Loop_Entry (1 .. 22 + N));
         MBuf (23 + N + K) := Message (Message'First + K);
      end loop;
      Q_Full (1 .. N) := Hash (MBuf (1 .. 22 + N + Message'Length));
      Q_Full (N + 1 .. N + 2) := Checksum (Q_Full (1 .. N), A);
      pragma Assert (for all J in 1 .. 16 => MBuf (J) = Nth (Ident, J - 1));
      pragma Assert (for all J in 17 .. 20 => MBuf (J) = U32Str (Q) (J - 16));
      pragma Assert (for all J in 23 .. 22 + N => MBuf (J) = Nth (C, J - 23));
      pragma Assert
        (for all J in 23 + N .. 22 + N + Message'Length =>
           MBuf (J) = Nth (Message, J - 23 - N));
      Lemma_Q_Full_Match
        (A, Ident, Q, C, Message, MBuf (1 .. 22 + N + Message'Length), Q_Full);
   end Compute_Q_Full;

   --  The i-th signed chain value y[i] = Chain_Spec(x_q[i], 0, coef_i).
   function Sign_Y
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; Message : Byte_Array; I : Natural) return Byte_Array
   is
     (Chain_Spec
        (Ident, Q, I, Gen_X (Ident, Q, I, Sd), 0,
         Coef (Msg_Hash_Full (Ots, Ident, Q, Rand_C (Ident, Q, Sd), Message),
               I, W (Ots))))
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Message'Length <= Max_Message and then I < P (Ots),
          Post => Sign_Y'Result'Length = N;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Sign_Y);

   --  (Lemma_MHF_C_Cong is now defined earlier, next to Lemma_MHF_Ident_Cong,
   --  so the Cand_Spec reindex cascade can use it.)

   --  FOCUSED: one signed chain Y = Chain_Spec(x_q[i],0,Coef(Q_Full,i,w)) equals
   --  the Sign_Y model (Coef via Q_Full = Msg_Hash_Full and C = Rand_C).
   procedure Lemma_Sign_Step
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; Message : Byte_Array; I : Natural;
      C, Q_Full, Y : Byte_Array; A_Val : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Message'Length <= Max_Message and then I < P (Ots)
                  and then C'Length = N and then C = Rand_C (Ident, Q, Sd)
                  and then Q_Full'First = 1 and then Q_Full'Length = N + 2
                  and then Q_Full = Msg_Hash_Full (Ots, Ident, Q, C, Message)
                  and then A_Val = Coef (Q_Full, I, W (Ots))
                  and then Y'Length = N
                  and then Y = Chain_Spec (Ident, Q, I, Gen_X (Ident, Q, I, Sd),
                                           0, A_Val),
          Post => Y = Sign_Y (Ots, Ident, Q, Sd, Message, I)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Sign_Y);
   begin
      Lemma_Coef_Index_Full (Ots, I);
      Lemma_Coef_Cong
        (Q_Full, Msg_Hash_Full (Ots, Ident, Q, C, Message), I, W (Ots));
      Lemma_MHF_C_Cong (Ots, Ident, Q, C, Rand_C (Ident, Q, Sd), Message);
      Lemma_Coef_Cong
        (Msg_Hash_Full (Ots, Ident, Q, C, Message),
         Msg_Hash_Full (Ots, Ident, Q, Rand_C (Ident, Q, Sd), Message),
         I, W (Ots));
   end Lemma_Sign_Step;

   --  FOCUSED helper: write the p y-chains into Out_Sig (otstype + C already in
   --  place).  In its own (small) context so the per-chain Post reconstruction is
   --  under the --level=2 budget, as in the analogous LMOTS_Public_Key loop.
   procedure Sign_Chains
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; Message : Byte_Array; C : Byte_Array; Q_Full : Byte_Array;
      Out_Sig : in out Byte_Array)
     with Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Message'Length <= Max_Message
                  and then C'Length = N and then C = Rand_C (Ident, Q, Sd)
                  and then Q_Full'First = 1 and then Q_Full'Length = N + 2
                  and then Q_Full = Msg_Hash_Full (Ots, Ident, Q, C, Message)
                  and then Out_Sig'Length = 4 + N + P (Ots) * N
                  and then Out_Sig (Out_Sig'First .. Out_Sig'First + 3)
                           = U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1))
                  and then (for all M in 0 .. N - 1 =>
                              Out_Sig (Out_Sig'First + 4 + M)
                              = Nth (Rand_C (Ident, Q, Sd), M)),
          Post => Out_Sig (Out_Sig'First .. Out_Sig'First + 3)
                    = U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1))
                  and then (for all M in 0 .. N - 1 =>
                              Out_Sig (Out_Sig'First + 4 + M)
                              = Nth (Rand_C (Ident, Q, Sd), M))
                  and then (for all I in 0 .. P (Ots) - 1 =>
                              (for all M in 0 .. N - 1 =>
                                 Out_Sig (Out_Sig'First + 4 + N + I * N + M)
                                 = Nth (Sign_Y (Ots, Ident, Q, Sd, Message, I), M)))
   is
      Pp    : constant Positive := P (Ots);
      Width : constant Positive := W (Ots);
      F     : constant Natural  := Out_Sig'First;
   begin
      for I in 0 .. Pp - 1 loop
         pragma Loop_Invariant
           (Out_Sig (F .. F + 3)
            = U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1)));
         pragma Loop_Invariant
           (for all M in 0 .. N - 1 =>
              Out_Sig (F + 4 + M) = Nth (Rand_C (Ident, Q, Sd), M));
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              (for all M in 0 .. N - 1 =>
                 Out_Sig (F + 4 + N + J * N + M)
                 = Nth (Sign_Y (Ots, Ident, Q, Sd, Message, J), M)));
         Lemma_Coef_Index_Full (Ots, I);
         declare
            A_Val : constant Natural := Coef (Q_Full, I, Width);
            Y_Off : constant Natural := F + 4 + N + I * N;
         begin
            pragma Assert (A_Val <= Max_Digit (Ots));
            Out_Sig (Y_Off .. Y_Off + (N - 1)) :=
              Chain (Ident, Q, I, Gen_X (Ident, Q, I, Sd), 0, A_Val);
            Lemma_Sign_Step
              (Ots, Ident, Q, Sd, Message, I, C, Q_Full,
               Out_Sig (Y_Off .. Y_Off + (N - 1)), A_Val);
            pragma Assert
              (for all M in 0 .. N - 1 =>
                 Out_Sig (F + 4 + N + I * N + M)
                 = Nth (Sign_Y (Ots, Ident, Q, Sd, Message, I), M));
         end;
      end loop;
   end Sign_Chains;

   --  Produce the LM-OTS signature for leaf Q over Message into Out_Sig
   --  (u32(otstype) || C || y[0..p-1]).
   procedure LMOTS_Sign
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; Message : Byte_Array; Out_Sig : out Byte_Array)
     with Pre => Ident'Length = 16 and then Sd'Length = N
                 and then Message'Length <= Max_Message
                 and then Out_Sig'Length = 4 + N + P (Ots) * N,
          Post => Out_Sig (Out_Sig'First .. Out_Sig'First + 3)
                    = U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1))
                  and then (for all M in 0 .. N - 1 =>
                              Out_Sig (Out_Sig'First + 4 + M)
                              = Nth (Rand_C (Ident, Q, Sd), M))
                  and then (for all I in 0 .. P (Ots) - 1 =>
                              (for all M in 0 .. N - 1 =>
                                 Out_Sig (Out_Sig'First + 4 + N + I * N + M)
                                 = Nth (Sign_Y (Ots, Ident, Q, Sd, Message, I), M)))
   is
      C      : Byte_Array (1 .. N);
      Q_Full : Byte_Array (1 .. N + 2);
      F      : constant Natural := Out_Sig'First;
   begin
      Out_Sig := (others => 0);
      Compute_C (Ident, Q, Sd, C);
      Compute_Q_Full (Ots, Ident, Q, C, Message, Q_Full);

      Out_Sig (F .. F + 3) := U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1));
      Out_Sig (F + 4 .. F + 4 + N - 1) := C;
      pragma Assert
        (for all M in 0 .. N - 1 =>
           Out_Sig (F + 4 + M) = Nth (Rand_C (Ident, Q, Sd), M));

      --  Write the y-chains (confined helper -> the Post follows from its Post).
      Sign_Chains (Ots, Ident, Q, Sd, Message, C, Q_Full, Out_Sig);
   end LMOTS_Sign;

   ---------------------------------------------------------------------------
   --  LM-OTS round-trip (RFC 8554): the candidate public key recovered by Verify
   --  from a signature produced by Sign equals the LM-OTS public key.  The crux
   --  is the Winternitz chain composition (Lemma_Chain_Compose): the Verify side
   --  chains the signed value y[i]=chain(x_i,0,coef_i) the remaining
   --  coef_i..2^w-1, recovering chain(x_i,0,2^w-1) = the public-key chain.
   ---------------------------------------------------------------------------

   --  FOCUSED (tiny context): the signature C/y[i] slices equal the Rand_C/Sign_Y
   --  models (from the byte facts + the Sig_C/Sig_Y Post).  Kept out of the heavier
   --  Lemma_OTS_Chain_RT context (where Cand_Chain/Sign_Y are unhidden).
   procedure Lemma_Sig_C_Eq
     (Ident : Byte_Array; Q : Unsigned_32; Sd : Byte_Array;
      Sig : Byte_Array; Off : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N <= Sig'Length
                  and then (for all M in 0 .. N - 1 =>
                              Sig (Sig'First + Off + 4 + M)
                              = Nth (Rand_C (Ident, Q, Sd), M)),
          Post => Sig_C (Sig, Off) = Rand_C (Ident, Q, Sd)
   is
   begin
      pragma Assert
        (for all K in 0 .. N - 1 =>
           Nth (Sig_C (Sig, Off), K) = Nth (Rand_C (Ident, Q, Sd), K));
      Lemma_Bytes_Eq (Sig_C (Sig, Off), Rand_C (Ident, Q, Sd));
   end Lemma_Sig_C_Eq;

   procedure Lemma_Sig_Y_Eq
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; Message : Byte_Array; Sig : Byte_Array; Off : Natural;
      I : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Message'Length <= Max_Message and then I < P (Ots)
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + I * N + N <= Sig'Length
                  and then (for all M in 0 .. N - 1 =>
                              Sig (Sig'First + Off + 4 + N + I * N + M)
                              = Nth (Sign_Y (Ots, Ident, Q, Sd, Message, I), M)),
          Post => Sig_Y (Sig, Off, I) = Sign_Y (Ots, Ident, Q, Sd, Message, I)
   is
   begin
      pragma Assert
        (for all K in 0 .. N - 1 =>
           Nth (Sig_Y (Sig, Off, I), K)
           = Nth (Sign_Y (Ots, Ident, Q, Sd, Message, I), K));
      Lemma_Bytes_Eq
        (Sig_Y (Sig, Off, I), Sign_Y (Ots, Ident, Q, Sd, Message, I));
   end Lemma_Sig_Y_Eq;

   --  Per chain i: Cand_Chain(Sign output, i) = PK_Chain(i).
   procedure Lemma_OTS_Chain_RT
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; Message : Byte_Array; Sig : Byte_Array; Off : Natural;
      I : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Message'Length <= Max_Message
                  and then I < P (Ots)
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + P (Ots) * N <= Sig'Length
                  and then (for all M in 0 .. N - 1 =>
                              Sig (Sig'First + Off + 4 + M)
                              = Nth (Rand_C (Ident, Q, Sd), M))
                  and then (for all M in 0 .. N - 1 =>
                              Sig (Sig'First + Off + 4 + N + I * N + M)
                              = Nth (Sign_Y (Ots, Ident, Q, Sd, Message, I), M)),
          Post => Cand_Chain (Ots, Ident, Q, Sig, Off, Message, I)
                  = PK_Chain (Ots, Ident, Q, Sd, I)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cand_Chain);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Sign_Y);
      Maxd : constant Natural := Max_Digit (Ots);
      CM   : constant Natural :=
        Coef (Msg_Hash_Full (Ots, Ident, Q, Rand_C (Ident, Q, Sd), Message),
              I, W (Ots)) with Ghost;
   begin
      --  Sig_C(Sig,Off)=Rand_C and Sig_Y(Sig,Off,I)=Sign_Y(I) (focused lemmas).
      Lemma_Sig_C_Eq (Ident, Q, Sd, Sig, Off);
      Lemma_Sig_Y_Eq (Ots, Ident, Q, Sd, Message, Sig, Off, I);

      --  coef recovered by Verify (uses Sig_C) equals the signed coef (uses Rand_C).
      Lemma_Coef_Index_Full (Ots, I);
      Lemma_MHF_C_Cong
        (Ots, Ident, Q, Sig_C (Sig, Off), Rand_C (Ident, Q, Sd), Message);
      Lemma_Coef_Cong
        (Msg_Hash_Full (Ots, Ident, Q, Sig_C (Sig, Off), Message),
         Msg_Hash_Full (Ots, Ident, Q, Rand_C (Ident, Q, Sd), Message), I, W (Ots));

      --  Rewrite Cand_Chain's start (Sig_Y -> Sign_Y) and compose the two runs.
      Lemma_Chain_Spec_Start_Cong
        (Ident, Q, I, Sig_Y (Sig, Off, I),
         Sign_Y (Ots, Ident, Q, Sd, Message, I), CM, Maxd);
      Lemma_Chain_Compose
        (Ident, Q, I, Gen_X (Ident, Q, I, Sd), 0, CM, Maxd);
   end Lemma_OTS_Chain_RT;

   --  THE LM-OTS ROUND-TRIP: the candidate key recovered from a Sign output
   --  (Pre = LMOTS_Sign's postcondition) equals the LM-OTS public key.
   procedure Lemma_OTS_Round_Trip
     (Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; Message : Byte_Array; Sig : Byte_Array; Off : Natural)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Message'Length <= Max_Message
                  and then Sig'Length <= Max_Signature and then Off <= Sig'Length
                  and then Off + 4 + N + P (Ots) * N <= Sig'Length
                  and then (for all M in 0 .. N - 1 =>
                              Sig (Sig'First + Off + 4 + M)
                              = Nth (Rand_C (Ident, Q, Sd), M))
                  and then (for all J in 0 .. P (Ots) - 1 =>
                              (for all M in 0 .. N - 1 =>
                                 Sig (Sig'First + Off + 4 + N + J * N + M)
                                 = Nth (Sign_Y (Ots, Ident, Q, Sd, Message, J), M))),
          Post => Cand_Spec (Ots, Ident, Q, Sig, Off, Message)
                  = PK_Spec (Ots, Ident, Q, Sd)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Cand_Buf);
      Pp : constant Positive := P (Ots);
   begin
      --  Each chain matches (Verify completes the Winternitz run Sign started).
      for I in 0 .. Pp - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              Cand_Chain (Ots, Ident, Q, Sig, Off, Message, J)
              = PK_Chain (Ots, Ident, Q, Sd, J));
         Lemma_OTS_Chain_RT (Ots, Ident, Q, Sd, Message, Sig, Off, I);
      end loop;
      --  Hence the K hash buffers match, hence the hashed keys match.
      pragma Assert
        (for all K in 1 .. 22 + Pp * N =>
           Cand_Buf (Ots, Ident, Q, Sig, Off, Message) (K)
           = PK_Buf_Spec (Ots, Ident, Q, Sd) (K));
      pragma Assert
        (Cand_Buf (Ots, Ident, Q, Sig, Off, Message)
         = PK_Buf_Spec (Ots, Ident, Q, Sd));
      Lemma_Hash_Cong
        (Cand_Buf (Ots, Ident, Q, Sig, Off, Message),
         PK_Buf_Spec (Ots, Ident, Q, Sd));
   end Lemma_OTS_Round_Trip;

   ---------------------------------------------------------------------------
   --  Public key generation and signing
   ---------------------------------------------------------------------------

   procedure LMS_KeyGen
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm;
      Ident : Byte_Array; Sd : Byte_Array;
      SK : out Private_Key; Public_Key : out Byte_Array)
     with Refined_Post =>
            SK.Lms = Lms and then SK.Ots = Ots and then SK.Q = 0
            and then SK.Ident = Ident and then SK.Sd = Sd
            and then Read_U32 (Public_Key, 0)
                     = Unsigned_32 (LMS_Algorithm'Pos (Lms) + 5)
            and then Read_U32 (Public_Key, 4)
                     = Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1)
            and then V_Ident (Public_Key, 0) = Ident
            and then V_Root (Public_Key, 0)
                     = Subtree_Spec (Lms, Ots, Ident, Sd, 0, Tree_Height (Lms))
   is
      Root : Byte_Array (1 .. N);
      F    : constant Natural := Public_Key'First;
   begin
      SK := (Lms => Lms, Ots => Ots,
             Ident => Ident, Sd => Sd, Q => 0);
      Subtree_Root (Lms, Ots, Ident, Sd, 0, Tree_Height (Lms), Root);
      Public_Key := (others => 0);
      Public_Key (F .. F + 3) := U32Str (Unsigned_32 (LMS_Algorithm'Pos (Lms) + 5));
      Public_Key (F + 4 .. F + 7) := U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1));
      Public_Key (F + 8 .. F + 23) := Ident;
      Public_Key (F + 24 .. F + 24 + (N - 1)) := Root;

      --  Decode round-trips back to the model: the type-code words read back,
      --  and the I / root slices equal the identifier / Subtree_Spec root.
      Lemma_Read_Write_U32
        (Unsigned_32 (LMS_Algorithm'Pos (Lms) + 5), Public_Key, 0);
      Lemma_Read_Write_U32
        (Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1), Public_Key, 4);
      Lemma_Bytes_Eq (V_Ident (Public_Key, 0), Ident);
      Lemma_Bytes_Eq (V_Root (Public_Key, 0), Root);
   end LMS_KeyGen;

   --  Functional wrapper around the recursive Subtree_Root procedure (mirrors
   --  KBuf's use of the FUNCTION Chain, vs a procedure with an out param).
   function Subtree_Root_F
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Start_Leaf : Unsigned_32; Sub_Height : Natural)
      return Hash_Bytes
     with Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Sub_Height <= Tree_Height (Lms),
          Post => Subtree_Root_F'Result
                           = Subtree_Spec (Lms, Ots, Ident, Sd, Start_Leaf,
                                           Sub_Height)
   is
      R : Byte_Array (1 .. N);
   begin
      Subtree_Root (Lms, Ots, Ident, Sd, Start_Leaf, Sub_Height, R);
      return R;
   end Subtree_Root_F;

   --  The K-th authentication node = the sibling subtree root (RFC 8554 §5.3),
   --  wrapped so loop invariants over it trigger on the simple Auth_Val(..,K)
   --  rather than the nested Subtree_Spec(P_Start(P_Node(..K..))) (which gnatprove
   --  fails to e-match in the heavy signer context).
   --  TOTAL (no variable K-bound precondition): a function with a symbolic-bound
   --  Pre (K < Tree_Height(Lms)) cannot be e-matched in a quantified loop-exit
   --  invariant (cf. PK_Chain, whose Pre bound I<=65535 is constant and DOES
   --  discharge).  Guard the body instead so Auth_Val is callable for any K.
   function Auth_Val
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Q : Unsigned_32; K : Natural) return Byte_Array
   is (if K < Tree_Height (Lms)
       then Subtree_Spec
              (Lms, Ots, Ident, Sd,
               P_Start (Tree_Height (Lms),
                        P_Node (Tree_Height (Lms), Q, K) xor 1, K),
               K)
       else (1 .. N => 0))
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N,
          Post => Auth_Val'Result'Length = N;
   pragma Annotate (GNATprove, Hide_Info, "Expression_Function_Body", Auth_Val);

   procedure Lemma_Auth_Val_Def
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Q : Unsigned_32; K : Natural)
     with Ghost, Pre  => Ident'Length = 16 and then Sd'Length = N
                         and then K < Tree_Height (Lms),
          Post => Auth_Val (Lms, Ots, Ident, Sd, Q, K)
                  = Subtree_Spec
                      (Lms, Ots, Ident, Sd,
                       P_Start (Tree_Height (Lms),
                                P_Node (Tree_Height (Lms), Q, K) xor 1, K), K)
   is
      pragma Annotate (GNATprove, Unhide_Info, "Expression_Function_Body", Auth_Val);
   begin
      null;
   end Lemma_Auth_Val_Def;

   --  Convert the byte-level auth invariant (each path slot's bytes = Auth_Val K)
   --  to the Sig_Path slice form the verifier uses.  The precondition is exactly
   --  the value invariant LMS_Sign's loop carries (in Auth_Val form, simple
   --  trigger), so it discharges directly at the call (the Lemma_KBuf_Match idiom).
   procedure Lemma_Auth_To_Sig_Path
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Q : Unsigned_32; Sig : Byte_Array;
      Path_Off : Natural; H : Positive)
     with Ghost,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then H = Tree_Height (Lms)
                  and then Sig'Length <= Max_Signature
                  and then Path_Off <= Max_Signature
                  and then Path_Off + H * N <= Sig'Length
                  and then
                    (for all K in 0 .. H - 1 =>
                       (for all M in 0 .. N - 1 =>
                          Sig (Sig'First + Path_Off + K * N + M)
                          = Nth (Auth_Val (Lms, Ots, Ident, Sd, Q, K), M))),
          Post =>
            (for all K in 0 .. H - 1 =>
               Sig_Path (Sig, Path_Off, K)
               = Subtree_Spec
                   (Lms, Ots, Ident, Sd,
                    P_Start (H, P_Node (H, Q, K) xor 1, K), K))
   is
   begin
      for K in 0 .. H - 1 loop
         pragma Loop_Invariant
           (for all KK in 0 .. K - 1 =>
              Sig_Path (Sig, Path_Off, KK)
              = Subtree_Spec
                  (Lms, Ots, Ident, Sd,
                   P_Start (H, P_Node (H, Q, KK) xor 1, KK), KK));
         Lemma_Auth_Val_Def (Lms, Ots, Ident, Sd, Q, K);
         pragma Assert
           (for all M in 0 .. N - 1 =>
              Nth (Sig_Path (Sig, Path_Off, K), M)
              = Sig (Sig'First + Path_Off + K * N + M));
         Lemma_Bytes_Eq
           (Sig_Path (Sig, Path_Off, K),
            Subtree_Spec (Lms, Ots, Ident, Sd,
                          P_Start (H, P_Node (H, Q, K) xor 1, K), K));
      end loop;
   end Lemma_Auth_To_Sig_Path;

   procedure LMS_Sign
     (SK : in out Private_Key; Message : Byte_Array;
      Signature : out Byte_Array; Ok : out Boolean)
     with Refined_Post =>
            SK.Lms = SK.Lms'Old and then SK.Ots = SK.Ots'Old
            and then SK.Ident = SK.Ident'Old and then SK.Sd = SK.Sd'Old
            and then Ok
                     = (SK.Q'Old
                        < Shift_Left (Unsigned_32 (1),
                                      Tree_Height (SK.Lms'Old)))
            and then
            (if Ok then
               SK.Q = SK.Q'Old + 1
               and then Read_U32 (Signature, 0) = SK.Q'Old
               and then Read_U32 (Signature, 4)
                        = Unsigned_32 (LMOTS_Algorithm'Pos (SK.Ots'Old) + 1)
               and then Read_U32
                          (Signature, 4 + (4 + N + P (SK.Ots'Old) * N))
                        = Unsigned_32 (LMS_Algorithm'Pos (SK.Lms'Old) + 5)
               and then Cand_Spec (SK.Ots'Old, SK.Ident'Old, SK.Q'Old,
                                   Signature, 4, Message)
                        = PK_Spec (SK.Ots'Old, SK.Ident'Old, SK.Q'Old,
                                   SK.Sd'Old)
               and then
                 (for all K in 0 .. Tree_Height (SK.Lms'Old) - 1 =>
                    Sig_Path (Signature,
                              4 + (4 + N + P (SK.Ots'Old) * N) + 4, K)
                    = Subtree_Spec
                        (SK.Lms'Old, SK.Ots'Old, SK.Ident'Old, SK.Sd'Old,
                         P_Start (Tree_Height (SK.Lms'Old),
                                  P_Node (Tree_Height (SK.Lms'Old),
                                          SK.Q'Old, K) xor 1, K),
                         K)))
   is
      --  Reason over NON-GHOST local constants (like KBuf's parameters) rather
      --  than the in-out SK record, and obtain each auth node from the FUNCTION
      --  Subtree_Root_F (not the recursive out-param procedure Subtree_Root
      --  directly): a recursive out-param procedure call in the loop body breaks
      --  gnatprove's post-loop universal materialization (the auth value
      --  invariant then can't be used at exit), whereas a function result -- like
      --  KBuf's Chain -- lets the exit universal discharge.  Same-bounds
      --  (1..16 / 1..N) means X_L = SK.X'Old bridges by ordinary congruence.
      Lms_L   : constant LMS_Algorithm   := SK.Lms;
      Ots_L   : constant LMOTS_Algorithm := SK.Ots;
      Id_L    : constant Byte_Array       := SK.Ident;
      Sd_L    : constant Byte_Array       := SK.Sd;
      Q_L     : constant Unsigned_32      := SK.Q;
      H_Full  : constant Positive := Tree_Height (Lms_L);
      Pp      : constant Positive := P (Ots_L);
      Ots_Len : constant Positive := 4 + N + Pp * N;
      F       : constant Natural  := Signature'First;
      Path_F  : constant Natural  := 4 + Ots_Len + 4;
      Node    : Unsigned_32;
      Hdr     : Byte_Array (F .. F + Path_F - 1) := (others => 0) with Ghost;
   begin
      Signature := (others => 0);
      Ok := False;
      if Q_L >= Shift_Left (Unsigned_32 (1), H_Full) then
         return;          --  key exhausted
      end if;

      Signature (F .. F + 3) := U32Str (Q_L);
      LMOTS_Sign (Ots_L, Id_L, Q_L, Sd_L, Message,
                  Signature (F + 4 .. F + 4 + Ots_Len - 1));
      pragma Assert
        (for all M in 0 .. N - 1 =>
           Signature (F + 8 + M) = Nth (Rand_C (Id_L, Q_L, Sd_L), M));
      pragma Assert
        (for all J in 0 .. Pp - 1 =>
           (for all M in 0 .. N - 1 =>
              Signature (F + 8 + N + J * N + M)
              = Nth (Sign_Y (Ots_L, Id_L, Q_L, Sd_L, Message, J), M)));
      Signature (F + 4 + Ots_Len .. F + 4 + Ots_Len + 3) :=
        U32Str (Unsigned_32 (LMS_Algorithm'Pos (Lms_L) + 5));

      --  Capture the fixed prefix (q || LM-OTS sig || trailing lmstype) and
      --  carry just ONE slice-frame invariant for it (the KBuf Hdr idiom -- a
      --  slice equality materialises at exit where several byte universals do
      --  not); the per-byte structure is recorded now and read back post-loop.
      Hdr := Signature (F .. F + Path_F - 1);
      pragma Assert
        (for all M in 0 .. 3 => Hdr (F + M) = Nth (U32Str (Q_L), M));
      pragma Assert
        (for all M in 0 .. 3 =>
           Hdr (F + 4 + M)
           = Nth (U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots_L) + 1)), M));
      pragma Assert
        (for all M in 0 .. N - 1 =>
           Hdr (F + 8 + M) = Nth (Rand_C (Id_L, Q_L, Sd_L), M));
      pragma Assert
        (for all J in 0 .. Pp - 1 =>
           (for all M in 0 .. N - 1 =>
              Hdr (F + 8 + N + J * N + M)
              = Nth (Sign_Y (Ots_L, Id_L, Q_L, Sd_L, Message, J), M)));
      pragma Assert
        (for all M in 0 .. 3 =>
           Hdr (F + 4 + Ots_Len + M)
           = Nth (U32Str (Unsigned_32 (LMS_Algorithm'Pos (Lms_L) + 5)), M));

      Node := Shift_Left (Unsigned_32 (1), H_Full) + Q_L;

      for I in 0 .. H_Full - 1 loop
         pragma Loop_Invariant (Path_F + I * N + N <= Signature'Length);
         pragma Loop_Invariant
           (Node = Shift_Right (Shift_Left (Unsigned_32 (1), H_Full) + Q_L, I));
         pragma Loop_Invariant (Signature (F .. F + Path_F - 1) = Hdr);
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              (for all M in 0 .. N - 1 =>
                 Signature (F + Path_F + K * N + M)
                 = Nth (Auth_Val (Lms_L, Ots_L, Id_L, Sd_L, Q_L, K), M)));
         declare
            Sibling   : constant Unsigned_32 := Node xor 1;
            Sib_Start : constant Unsigned_32 :=
              Shift_Left (Sibling, I) - Shift_Left (Unsigned_32 (1), H_Full);
            Auth      : constant Byte_Array (1 .. N) :=
              Subtree_Root_F (Lms_L, Ots_L, Id_L, Sd_L, Sib_Start, I);
         begin
            Signature (F + Path_F + I * N .. F + Path_F + I * N + (N - 1)) := Auth;
            --  Auth = Subtree_Spec of the sibling = Auth_Val I (byte form).
            pragma Assert (Node = P_Node (H_Full, Q_L, I));
            pragma Assert
              (Sib_Start = P_Start (H_Full, P_Node (H_Full, Q_L, I) xor 1, I));
            Lemma_Auth_Val_Def (Lms_L, Ots_L, Id_L, Sd_L, Q_L, I);
            --  Auth (the sibling subtree root just written) equals Auth_Val I as
            --  an array; the per-slot byte equality then follows from Nth of
            --  equal arrays -- giving this fact explicitly keeps the VC inside
            --  the --level=2 budget now that the helpers' redundant 'Length /
            --  'First postcondition conjuncts (which -gnatw.t flagged) are gone.
            pragma Assert (Auth = Auth_Val (Lms_L, Ots_L, Id_L, Sd_L, Q_L, I));
            pragma Assert
              (for all M in 0 .. N - 1 =>
                 Signature (F + Path_F + I * N + M)
                 = Nth (Auth_Val (Lms_L, Ots_L, Id_L, Sd_L, Q_L, I), M));
            --  Old slots (disjoint from this write) keep their values.
            pragma Assert
              (for all K in 0 .. I - 1 =>
                 (for all M in 0 .. N - 1 =>
                    Signature (F + Path_F + K * N + M)
                    = Nth (Auth_Val (Lms_L, Ots_L, Id_L, Sd_L, Q_L, K), M)));
            Lemma_SHR_Compose (Shift_Left (Unsigned_32 (1), H_Full) + Q_L, I);
            Node := Shift_Right (Node, 1);
         end;
      end loop;

      --  Convert the carried byte auth invariant to the Sig_Path form the
      --  postcondition uses (the value invariant is the lemma's precondition,
      --  used directly at loop exit -- the KBuf / Lemma_KBuf_Match idiom).
      --  Restate the loop-exit value invariant explicitly so the lemma's
      --  precondition discharges from this immediate fact rather than a
      --  re-derivation: the Muen constrained return subtypes grew this
      --  context and tipped the (already budget-marginal) VC over --level=2
      --  (it proves at --level=3 unchanged -- the logic is unaffected).
      pragma Assert
        (for all K in 0 .. H_Full - 1 =>
           (for all M in 0 .. N - 1 =>
              Signature (F + Path_F + K * N + M)
              = Nth (Auth_Val (Lms_L, Ots_L, Id_L, Sd_L, Q_L, K), M)));
      Lemma_Auth_To_Sig_Path
        (Lms_L, Ots_L, Id_L, Sd_L, Q_L, Signature, Path_F, H_Full);

      --  Prefix slices + decode round-trips + LM-OTS round-trip: the prefix
      --  frame holds at exit; read its bytes back through Hdr (KBuf idiom).
      pragma Assert (Signature (F .. F + Path_F - 1) = Hdr);
      pragma Assert
        (for all M in 0 .. 3 =>
           Signature (F + 4 + M)
           = Nth (U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots_L) + 1)), M));
      pragma Assert
        (for all M in 0 .. 3 =>
           Signature (F + 4 + Ots_Len + M)
           = Nth (U32Str (Unsigned_32 (LMS_Algorithm'Pos (Lms_L) + 5)), M));
      pragma Assert
        (for all M in 0 .. N - 1 =>
           Signature (F + 8 + M) = Nth (Rand_C (Id_L, Q_L, Sd_L), M));
      pragma Assert
        (for all J in 0 .. Pp - 1 =>
           (for all M in 0 .. N - 1 =>
              Signature (F + 8 + N + J * N + M)
              = Nth (Sign_Y (Ots_L, Id_L, Q_L, Sd_L, Message, J), M)));
      Lemma_Bytes_Eq (Signature (F .. F + 3), U32Str (Q_L));
      Lemma_Bytes_Eq
        (Signature (F + 4 .. F + 7),
         U32Str (Unsigned_32 (LMOTS_Algorithm'Pos (Ots_L) + 1)));
      Lemma_Bytes_Eq
        (Signature (F + 4 + Ots_Len .. F + 4 + Ots_Len + 3),
         U32Str (Unsigned_32 (LMS_Algorithm'Pos (Lms_L) + 5)));
      Lemma_Read_Write_U32 (Q_L, Signature, 0);
      Lemma_Read_Write_U32
        (Unsigned_32 (LMOTS_Algorithm'Pos (Ots_L) + 1), Signature, 4);
      Lemma_Read_Write_U32
        (Unsigned_32 (LMS_Algorithm'Pos (Lms_L) + 5), Signature,
         4 + (4 + N + Pp * N));
      Lemma_OTS_Round_Trip
        (Ots_L, Id_L, Q_L, Sd_L, Message, Signature, 4);

      SK.Q := SK.Q + 1;
      Ok := True;
   end LMS_Sign;

   ---------------------------------------------------------------------------
   --  Sign with the fresh private key (Lms, Ots, Ident, Sd, q = 0) and
   --  re-express LMS_Sign's Refined_Post (which is stated over SK.*'Old) in
   --  terms of the keygen inputs.  Confined to its own small SMT context so the
   --  per-level auth-path congruence and the OTS round-trip both discharge
   --  within the --level=2 budget (the scaling wall: stacking these on top of
   --  the keygen/verify facts in one body starves them).
   ---------------------------------------------------------------------------

   procedure Lemma_RT_Sign
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Message : Byte_Array;
      Sig : out Byte_Array; Ok : out Boolean)
     with Ghost,
          Pre  => Ident'First = 1 and then Ident'Length = 16
                  and then Sd'First = 1 and then Sd'Length = N
                  and then Message'Length <= Max_Message
                  and then Sig'First = 1
                  and then Sig'Length = LMS_Signature_Length (Lms, Ots),
          Post => Ok
                  and then Read_U32 (Sig, 0) = 0
                  and then Read_U32 (Sig, 4)
                           = Unsigned_32 (LMOTS_Algorithm'Pos (Ots)) + 1
                  and then Read_U32 (Sig, 4 + (4 + N + P (Ots) * N))
                           = Unsigned_32 (LMS_Algorithm'Pos (Lms)) + 5
                  and then Cand_Spec (Ots, Ident, 0, Sig, 4, Message)
                           = PK_Spec (Ots, Ident, 0, Sd)
                  and then
                    (for all K in 0 .. Tree_Height (Lms) - 1 =>
                       Sig_Path (Sig, 4 + (4 + N + P (Ots) * N) + 4, K)
                       = Subtree_Spec
                           (Lms, Ots, Ident, Sd,
                            P_Start (Tree_Height (Lms),
                                     P_Node (Tree_Height (Lms), 0, K) xor 1, K),
                            K))
   is
      SK   : Private_Key;
      H    : constant Positive := Tree_Height (Lms);
      POff : constant Natural  := 4 + (4 + N + P (Ots) * N) + 4;
   begin
      SK := (Lms => Lms, Ots => Ots, Ident => Ident, Sd => Sd, Q => 0);
      LMS_Sign (SK, Message, Sig, Ok);
      pragma Assert (Ok);  --  SK.Q'Old = 0 < 2^H

      --  Re-express the auth path one concrete level at a time: each fixed
      --  level discharges by ordinary congruence (SK.Ident'Old = Ident,
      --  SK.Sd'Old = Sd as Ada array equalities, both 1-based here), where the
      --  quantified form does not instantiate through Hide_Info'd Subtree_Spec.
      for K in 0 .. H - 1 loop
         pragma Assert
           (Sig_Path (Sig, POff, K)
            = Subtree_Spec (Lms, Ots, Ident, Sd,
                            P_Start (H, P_Node (H, 0, K) xor 1, K), K));
         pragma Loop_Invariant
           (for all J in 0 .. K =>
              Sig_Path (Sig, POff, J)
              = Subtree_Spec (Lms, Ots, Ident, Sd,
                              P_Start (H, P_Node (H, 0, J) xor 1, J), J));
      end loop;
      pragma Assert (SK.Lms = Lms);  --  reads SK after the in-out sign call
   end Lemma_RT_Sign;

   ---------------------------------------------------------------------------
   --  Bridge: given the structural facts that KeyGen and Sign establish for a
   --  q = 0 signature (PK decodes to (Lms, Ots, Ident); the OTS candidate folds
   --  to PK_Spec; the auth path holds the sibling subtree roots), the verifier's
   --  reconstructed root equals the public-key root.  Kept in its own lemma so
   --  the congruence chain proves in a small SMT context (the scaling wall).
   ---------------------------------------------------------------------------

   procedure Lemma_RT_Recon
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; PK : Byte_Array; Sig : Byte_Array; S_Off : Natural;
      Message : Byte_Array)
     with Ghost,
          Pre =>
            Ident'First = 1 and then Ident'Length = 16
            and then Sd'First = 1 and then Sd'Length = N
            and then Message'Length <= Max_Message
            and then PK'First = 1 and then PK'Length = LMS_Public_Key_Length
            and then Sig'First = 1
            and then S_Off <= Max_Signature
            and then Sig'Length <= Max_Signature
            and then S_Off + LMS_Signature_Length (Lms, Ots) <= Sig'Length
            and then V_Lms (PK, 0) = Lms
            and then V_Ots (PK, 0) = Ots
            and then V_Ident (PK, 0) = Ident
            and then Read_U32 (Sig, S_Off) = 0
            and then V_Root (PK, 0)
                     = Subtree_Spec (Lms, Ots, Ident, Sd, 0, Tree_Height (Lms))
            and then Cand_Spec (Ots, Ident, 0, Sig, S_Off + 4, Message)
                     = PK_Spec (Ots, Ident, 0, Sd)
            and then Valid_Parse (PK, 0, Sig, S_Off)
            and then
              (for all K in 0 .. Tree_Height (Lms) - 1 =>
                 Sig_Path (Sig, S_Off + 4 + (4 + N + P (Ots) * N) + 4, K)
                 = Subtree_Spec
                     (Lms, Ots, Ident, Sd,
                      P_Start (Tree_Height (Lms),
                               P_Node (Tree_Height (Lms), 0, K) xor 1, K), K)),
          Post => Recon (PK, 0, Sig, S_Off, Message) = V_Root (PK, 0)
   is
      H     : constant Positive := Tree_Height (Lms);
      POff  : constant Natural  := S_Off + 4 + (4 + N + P (Ots) * N) + 4;
      Node0 : constant Unsigned_32 := Shift_Left (Unsigned_32 (1), H) + 0;
      VI    : constant Byte_Array := V_Ident (PK, 0) with Ghost;
      PKc   : constant Byte_Array := PK_Spec (Ots, Ident, 0, Sd) with Ghost;
      Leaf0 : constant Byte_Array :=
        Subtree_Spec (Lms, Ots, Ident, Sd, 0, 0) with Ghost;
      CandV : constant Byte_Array :=
        Cand_Spec (Ots, VI, 0, Sig, S_Off + 4, Message) with Ghost;
      LeafV : constant Byte_Array := Leaf_Node (VI, H, 0, CandV) with Ghost;
   begin
      --  Leaf0 = Leaf_Node (Ident, H, 0, PKc).
      Lemma_Subtree_Spec_Base (Lms, Ots, Ident, Sd, 0);
      --  CandV = Cand_Spec (Ots, Ident, ..) = PKc.
      Lemma_Cand_Spec_Ident_Cong (Ots, VI, Ident, 0, Sig, S_Off + 4, Message);
      pragma Assert (CandV = PKc);
      --  LeafV = Leaf_Node (VI, H, 0, PKc) = Leaf_Node (Ident, H, 0, PKc) = Leaf0.
      Lemma_Leaf_Cong (VI, H, 0, CandV, PKc);
      Lemma_Leaf_Ident_Cong (VI, Ident, H, 0, PKc);
      pragma Assert (LeafV = Leaf0);
      --  Recon = Ascent_Spec (VI, Node0, LeafV, ..)
      --        = Ascent_Spec (VI, Node0, Leaf0, ..)    (leaf swap)
      --        = Ascent_Spec (Ident, Node0, Leaf0, ..) (ident swap)
      Lemma_Ascent_Leaf_Cong (VI, Node0, LeafV, Leaf0, Sig, POff, H);
      Lemma_Ascent_Ident_Cong (VI, Ident, Node0, Leaf0, Sig, POff, H);
      pragma Assert
        (Recon (PK, 0, Sig, S_Off, Message)
         = Ascent_Spec (Ident, Node0, Leaf0, Sig, POff, H));
      --  Ascent_Spec (Ident, 2^H+0, Subtree_Spec(0,0), ..) = Subtree_Spec(0,H).
      Lemma_Ascent_Eq_Subtree (Lms, Ots, Ident, Sd, 0, Sig, POff, H);
      pragma Assert (P_Node (H, 0, H) = 1);
      pragma Assert (P_Start (H, P_Node (H, 0, H), H) = 0);
      pragma Assert
        (Ascent_Spec (Ident, Node0, Leaf0, Sig, POff, H)
         = Subtree_Spec (Lms, Ots, Ident, Sd, 0, H));
      pragma Assert (Recon (PK, 0, Sig, S_Off, Message) = V_Root (PK, 0));
   end Lemma_RT_Recon;

   ---------------------------------------------------------------------------
   --  Functional round-trip: a freshly generated key, signing its first
   --  message (q = 0), produces a signature that LMS_Verify accepts.  This is
   --  the structural correctness theorem for the single-tree LMS scheme:
   --  Verify (KeyGen.PK, m, Sign (KeyGen.SK, m)) = True.  It chains the three
   --  Refined_Posts (KeyGen root = Subtree_Spec(0,H); Sign = q || OTS sig with
   --  Cand_Spec = PK_Spec, plus the auth path = sibling subtree roots; Verify
   --  = (Recon = V_Root)) through the OTS round-trip and the Merkle-path
   --  equality Lemma_Ascent_Eq_Subtree.
   ---------------------------------------------------------------------------

   procedure Lemma_LMS_Round_Trip
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm; Ident : Byte_Array;
      Sd : Byte_Array; Message : Byte_Array)
     with Ghost,
          Pre => Ident'First = 1 and then Ident'Length = 16
                 and then Sd'First = 1 and then Sd'Length = N
                 and then Message'Length <= Max_Message
   is
      SK    : Private_Key;
      PK    : Byte_Array (1 .. LMS_Public_Key_Length);
      Sig   : Byte_Array (1 .. LMS_Signature_Length (Lms, Ots));
      Ok    : Boolean;
      H     : constant Positive := Tree_Height (Lms);
   begin
      --  Fresh key: PK and the q = 0 signature both come from the same private
      --  key (Lms, Ots, Ident, Sd, 0) — KeyGen sets SK to exactly that value,
      --  and Lemma_RT_Sign signs under it.
      LMS_KeyGen (Lms, Ots, Ident, Sd, SK, PK);
      pragma Assert (SK.Q = 0);
      Lemma_RT_Sign (Lms, Ots, Ident, Sd, Message, Sig, Ok);

      --  KeyGen Refined_Post: PK decodes to (Lms, Ots, Ident); root subtree.
      pragma Assert (V_Ident (PK, 0) = Ident);
      pragma Assert (Read_U32 (PK, 0) = Unsigned_32 (LMS_Algorithm'Pos (Lms)) + 5);
      pragma Assert (Read_U32 (PK, 4) = Unsigned_32 (LMOTS_Algorithm'Pos (Ots)) + 1);
      pragma Assert (V_Lms (PK, 0) = Lms);
      pragma Assert (V_Ots (PK, 0) = Ots);
      pragma Assert (V_Root (PK, 0) = Subtree_Spec (Lms, Ots, Ident, Sd, 0, H));

      --  All seven parse checks pass for (PK, Sig) — Sig codes from Lemma_RT_Sign.
      pragma Assert (Valid_Parse (PK, 0, Sig, 0));

      --  Recon (PK, Sig, m) = V_Root (PK): the OTS round-trip + Merkle-path
      --  bridge, confined to its own small-context lemma.
      Lemma_RT_Recon (Lms, Ots, Ident, Sd, PK, Sig, 0, Message);
      pragma Assert (Recon (PK, 0, Sig, 0, Message) = V_Root (PK, 0));

      --  Verify Refined_Post: Result = (Recon = V_Root) = True.
      pragma Assert (LMS_Verify (PK, Message, Sig));
   end Lemma_LMS_Round_Trip;

   ---------------------------------------------------------------------------
   --  HSS (multi-level) key generation and signing (RFC 8554 §6.2 / §6.3),
   --  using a fixed level chain: each upper level signs the next level's public
   --  key once here; the bottom level signs messages.
   ---------------------------------------------------------------------------

   --  Per-level (identifier, seed) derived from the master seed.
   procedure Derive_Level
     (Master : Byte_Array; Level : Natural;
      I_Out : out Byte_Array; Sd_Out : out Byte_Array)
     with Pre => Master'Length = N and then I_Out'Length = 16 and then Sd_Out'Length = N
   is
      DBuf : Byte_Array (1 .. N + 4 + 1) := (others => 0);
   begin
      DBuf (1 .. N) := Master;
      DBuf (N + 1 .. N + 4) := U32Str (Unsigned_32 (Level));
      DBuf (N + 5) := 1;
      declare
         H1 : constant Byte_Array := Hash (DBuf);
      begin
         I_Out := H1 (H1'First .. H1'First + 15);
      end;
      DBuf (N + 5) := 2;
      Sd_Out := Hash (DBuf);
   end Derive_Level;

   --  Per-level identifier/seed snapshot vectors, used by HSS_KeyGen (capture)
   --  and Sign_Inter (carry the Sub_Pub root facts past the signing loop).
   subtype Ident_Bytes is Byte_Array (1 .. 16);
   subtype Sd_Bytes    is Byte_Array (1 .. N);
   type Id_Vec is array (1 .. Max_Levels - 1) of Ident_Bytes;
   type Sd_Vec is array (1 .. Max_Levels - 1) of Sd_Bytes;

   --  Ghost helper for HSS_KeyGen: a stored subtree public key Sub, being a
   --  full-array copy of the freshly-generated LMS public key PK, decodes back
   --  to the level's identifier Idn and Subtree_Spec root.  PK's decode is
   --  stated over the Derive_Level outputs (D_Idn/D_Sdv, = LMS_KeyGen's post);
   --  Idn/Sdv are the stored Keys(I).Ident/.Sd (equal to them).  Confining the
   --  array extensionality (Lemma_Bytes_Eq) and the Subtree_Spec congruence to
   --  this small context keeps HSS_KeyGen's loop VCs light at --level=2.
   procedure Prove_Level_Decode
     (Sub, PK      : Byte_Array;
      Idn, Sdv     : Byte_Array;
      D_Idn, D_Sdv : Byte_Array;
      Lms          : LMS_Algorithm;
      Ots          : LMOTS_Algorithm)
     with Ghost,
          Pre  => Sub'First = 1 and then Sub'Last = LMS_Public_Key_Length
                  and then PK'First = 1 and then PK'Last = LMS_Public_Key_Length
                  and then Sub = PK
                  and then Idn'First = 1 and then Idn'Last = 16
                  and then Sdv'First = 1 and then Sdv'Last = N
                  and then D_Idn'First = 1 and then D_Idn'Last = 16
                  and then D_Sdv'First = 1 and then D_Sdv'Last = N
                  and then Idn = D_Idn and then Sdv = D_Sdv
                  and then V_Ident (PK, 0) = D_Idn
                  and then V_Root (PK, 0)
                           = Subtree_Spec (Lms, Ots, D_Idn, D_Sdv, 0,
                                           Tree_Height (Lms)),
          Post => V_Ident (Sub, 0) = Idn
                  and then V_Root (Sub, 0)
                           = Subtree_Spec (Lms, Ots, Idn, Sdv, 0,
                                           Tree_Height (Lms))
   is
   begin
      pragma Assert (for all K in 0 .. 15 => Sub (1 + 8 + K) = PK (1 + 8 + K));
      Lemma_Bytes_Eq (V_Ident (Sub, 0), V_Ident (PK, 0));
      pragma Assert
        (for all K in 0 .. N - 1 => Sub (1 + 24 + K) = PK (1 + 24 + K));
      Lemma_Bytes_Eq (V_Root (Sub, 0), V_Root (PK, 0));
      Lemma_Subtree_Spec_Ident_Cong
        (Lms, Ots, D_Idn, Idn, D_Sdv, 0, Tree_Height (Lms));
      Lemma_Subtree_Spec_Sd_Cong
        (Lms, Ots, Idn, D_Sdv, Sdv, 0, Tree_Height (Lms));
   end Prove_Level_Decode;

   --  Ghost helper for HSS_KeyGen: bridge a Sub_Pub root anchored on the
   --  captured constants (C_Idn/C_Sdv) back to the live Keys(J).Ident/.Sd form
   --  the Refined_Post states, after loop 2 (which preserved them = the
   --  constants).  Confined for the same scaling reason as Prove_Level_Decode.
   procedure Reanchor_Level_Root
     (Sub          : Byte_Array;
      Idn, Sdv     : Byte_Array;
      C_Idn, C_Sdv : Byte_Array;
      Lms          : LMS_Algorithm;
      Ots          : LMOTS_Algorithm)
     with Ghost,
          Pre  => Sub'First = 1 and then Sub'Last = LMS_Public_Key_Length
                  and then Idn'First = 1 and then Idn'Last = 16
                  and then Sdv'First = 1 and then Sdv'Last = N
                  and then C_Idn'First = 1 and then C_Idn'Last = 16
                  and then C_Sdv'First = 1 and then C_Sdv'Last = N
                  and then Idn = C_Idn and then Sdv = C_Sdv
                  and then V_Root (Sub, 0)
                           = Subtree_Spec (Lms, Ots, C_Idn, C_Sdv, 0,
                                           Tree_Height (Lms)),
          Post => V_Root (Sub, 0)
                  = Subtree_Spec (Lms, Ots, Idn, Sdv, 0, Tree_Height (Lms))
   is
   begin
      Lemma_Subtree_Spec_Ident_Cong
        (Lms, Ots, C_Idn, Idn, C_Sdv, 0, Tree_Height (Lms));
      Lemma_Subtree_Spec_Sd_Cong
        (Lms, Ots, Idn, C_Sdv, Sdv, 0, Tree_Height (Lms));
   end Reanchor_Level_Root;

   --  The HSS signing loop: level I signs Sub_Pub(I) (the public key of level
   --  I+1) into Inter_Sig(I), for I in 0 .. Levels-2.  EXTRACTED from HSS_KeyGen
   --  so its proof runs in an ISOLATED --level=2 budget: the loop invariant must
   --  carry the quantified Subtree_Spec Sub_Pub-root facts past LMS_Sign's
   --  Keys(I) havoc, which overloads the prover when bundled with HSS_KeyGen's
   --  full context.  Pre = post-keygen decode facts anchored on the captured
   --  constants Id_All/Sd_All; Post = the same facts re-anchored (back-bridge)
   --  on the live Keys(J).Ident/.Sd, feeding HSS_KeyGen's Refined_Post.
   procedure Sign_Inter
     (SK     : in out HSS_Private_Key;
      Levels : Positive;
      Lms    : LMS_Algorithm;
      Ots    : LMOTS_Algorithm)
     with Pre  =>
            Levels in 1 .. Max_Levels
            and then SK.Levels = Levels
            and then (for all J in 0 .. Levels - 1 =>
                        SK.Keys (J).Lms = Lms and then SK.Keys (J).Ots = Ots
                        and then SK.Keys (J).Q = 0)
            and then (for all J in 1 .. Levels - 1 =>
                        V_Ident (SK.Sub_Pub (J - 1), 0) = SK.Keys (J).Ident
                        and then V_Root (SK.Sub_Pub (J - 1), 0)
                                 = Subtree_Spec (Lms, Ots, SK.Keys (J).Ident,
                                                 SK.Keys (J).Sd, 0,
                                                 Tree_Height (Lms))),
          Post =>
            SK.Levels = Levels
            and then (for all J in 0 .. Levels - 1 =>
                        SK.Keys (J).Lms = Lms and then SK.Keys (J).Ots = Ots)
            and then SK.Keys (Levels - 1).Q = 0
            and then SK.Keys (0).Ident = SK.Keys (0).Ident'Old
            and then SK.Keys (0).Sd = SK.Keys (0).Sd'Old
            and then (for all J in 1 .. Levels - 1 =>
                        V_Ident (SK.Sub_Pub (J - 1), 0) = SK.Keys (J).Ident
                        and then V_Root (SK.Sub_Pub (J - 1), 0)
                                 = Subtree_Spec (Lms, Ots, SK.Keys (J).Ident,
                                                 SK.Keys (J).Sd, 0,
                                                 Tree_Height (Lms)))
   is
      Ok     : Boolean;
      C0_Id  : constant Ident_Bytes := SK.Keys (0).Ident with Ghost;
      C0_Sd  : constant Sd_Bytes    := SK.Keys (0).Sd    with Ghost;
      Id_All : Id_Vec := (others => (others => 0)) with Ghost;
      Sd_All : Sd_Vec := (others => (others => 0)) with Ghost;
   begin
      --  Snapshot each level's identifier/seed and forward-anchor the Sub_Pub
      --  roots on those constants (which the signing havoc below cannot perturb).
      for J in 1 .. Levels - 1 loop
         pragma Loop_Invariant
           (for all K in 1 .. Levels - 1 =>
              V_Ident (SK.Sub_Pub (K - 1), 0) = SK.Keys (K).Ident
              and then V_Root (SK.Sub_Pub (K - 1), 0)
                       = Subtree_Spec (Lms, Ots, SK.Keys (K).Ident,
                                       SK.Keys (K).Sd, 0, Tree_Height (Lms)));
         pragma Loop_Invariant
           (for all K in 1 .. J - 1 =>
              Id_All (K) = SK.Keys (K).Ident and then Sd_All (K) = SK.Keys (K).Sd
              and then V_Root (SK.Sub_Pub (K - 1), 0)
                       = Subtree_Spec (Lms, Ots, Id_All (K), Sd_All (K),
                                       0, Tree_Height (Lms)));
         Id_All (J) := SK.Keys (J).Ident;
         Sd_All (J) := SK.Keys (J).Sd;
         Reanchor_Level_Root
           (SK.Sub_Pub (J - 1), Id_All (J), Sd_All (J),
            SK.Keys (J).Ident, SK.Keys (J).Sd, Lms, Ots);
      end loop;

      --  Sign each subtree public key into Inter_Sig(I); the Id_All-anchored
      --  root invariant is stable across LMS_Sign's Keys(I) havoc.
      for I in 0 .. Levels - 2 loop
         pragma Loop_Invariant (SK.Levels = Levels);
         pragma Loop_Invariant
           (for all J in 0 .. Levels - 1 =>
              SK.Keys (J).Lms = Lms and then SK.Keys (J).Ots = Ots);
         pragma Loop_Invariant (SK.Keys (Levels - 1).Q = 0);
         pragma Loop_Invariant
           (SK.Keys (0).Ident = C0_Id and then SK.Keys (0).Sd = C0_Sd);
         pragma Loop_Invariant
           (for all J in 1 .. Levels - 1 =>
              V_Ident (SK.Sub_Pub (J - 1), 0) = SK.Keys (J).Ident);
         pragma Loop_Invariant
           (for all J in 1 .. Levels - 1 =>
              SK.Keys (J).Ident = Id_All (J) and then SK.Keys (J).Sd = Sd_All (J)
              and then V_Root (SK.Sub_Pub (J - 1), 0)
                       = Subtree_Spec (Lms, Ots, Id_All (J), Sd_All (J),
                                       0, Tree_Height (Lms)));
         declare
            Len_C : constant Positive :=
              LMS_Signature_Length (SK.Keys (I).Lms, SK.Keys (I).Ots);
            ISig  : Byte_Array (1 .. Len_C);
         begin
            pragma Assert (Len_C <= Max_LMS_Sig);
            LMS_Sign (SK.Keys (I), SK.Sub_Pub (I), ISig, Ok);
            SK.Inter_Sig (I) (1 .. Len_C) := ISig;
            SK.Inter_Len (I) := Len_C;
         end;
      end loop;

      --  Re-anchor each Sub_Pub root from the captured constants back to the
      --  live Keys(J).Ident/.Sd (= the constants, preserved by the loop above)
      --  for the Post; per-J cong is confined to Reanchor_Level_Root.
      for J in 1 .. Levels - 1 loop
         pragma Loop_Invariant
           (SK.Keys (0).Ident = C0_Id and then SK.Keys (0).Sd = C0_Sd);
         pragma Loop_Invariant
           (for all K in 1 .. Levels - 1 =>
              V_Ident (SK.Sub_Pub (K - 1), 0) = SK.Keys (K).Ident);
         pragma Loop_Invariant
           (for all K in 1 .. Levels - 1 =>
              SK.Keys (K).Ident = Id_All (K) and then SK.Keys (K).Sd = Sd_All (K)
              and then V_Root (SK.Sub_Pub (K - 1), 0)
                       = Subtree_Spec (Lms, Ots, Id_All (K), Sd_All (K),
                                       0, Tree_Height (Lms)));
         pragma Loop_Invariant
           (for all K in 1 .. J - 1 =>
              V_Root (SK.Sub_Pub (K - 1), 0)
              = Subtree_Spec (Lms, Ots, SK.Keys (K).Ident, SK.Keys (K).Sd,
                              0, Tree_Height (Lms)));
         Reanchor_Level_Root
           (SK.Sub_Pub (J - 1), SK.Keys (J).Ident, SK.Keys (J).Sd,
            Id_All (J), Sd_All (J), Lms, Ots);
      end loop;
   end Sign_Inter;

   --  Range-extend the Sub_Pub root universal by its final element.  At
   --  HSS_KeyGen's keygen-loop exit the invariant carries 1..Levels-2 and the
   --  last iteration decoded level Levels-1; combining them into 1..Levels-1 is
   --  budget-marginal inside HSS_KeyGen's (grown) hypothesis set because each
   --  quantifier instantiation drags the heavy Subtree_Spec term -- so the
   --  combine is confined here, where its VC carries nothing else.
   procedure Lemma_Roots_Extend
     (SK : HSS_Private_Key; Levels : Positive;
      Lms : LMS_Algorithm; Ots : LMOTS_Algorithm)
     with Ghost,
          Pre  => Levels in 2 .. Max_Levels
                  and then (for all J in 1 .. Levels - 2 =>
                              V_Root (SK.Sub_Pub (J - 1), 0)
                              = Subtree_Spec (Lms, Ots, SK.Keys (J).Ident,
                                              SK.Keys (J).Sd, 0,
                                              Tree_Height (Lms)))
                  and then V_Root (SK.Sub_Pub (Levels - 2), 0)
                           = Subtree_Spec (Lms, Ots, SK.Keys (Levels - 1).Ident,
                                           SK.Keys (Levels - 1).Sd, 0,
                                           Tree_Height (Lms)),
          Post => (for all J in 1 .. Levels - 1 =>
                     V_Root (SK.Sub_Pub (J - 1), 0)
                     = Subtree_Spec (Lms, Ots, SK.Keys (J).Ident,
                                     SK.Keys (J).Sd, 0, Tree_Height (Lms)))
   is
   begin
      null;
   end Lemma_Roots_Extend;

   procedure HSS_KeyGen
     (Levels : Positive; Lms : LMS_Algorithm; Ots : LMOTS_Algorithm;
      Master_Seed : Byte_Array; SK : out HSS_Private_Key; Public_Key : out Byte_Array)
     with Refined_Post =>
            SK.Levels = Levels
            and then (for all I in 0 .. Levels - 1 =>
                        SK.Keys (I).Lms = Lms and then SK.Keys (I).Ots = Ots)
            and then SK.Keys (Levels - 1).Q = 0
            and then Read_U32 (Public_Key, 0) = Unsigned_32 (Levels)
            and then Read_U32 (Public_Key, 4)
                     = Unsigned_32 (LMS_Algorithm'Pos (Lms) + 5)
            and then Read_U32 (Public_Key, 8)
                     = Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1)
            and then V_Ident (Public_Key, 4) = SK.Keys (0).Ident
            and then V_Root (Public_Key, 4)
                     = Subtree_Spec (Lms, Ots, SK.Keys (0).Ident,
                                     SK.Keys (0).Sd, 0, Tree_Height (Lms))
            and then (for all I in 1 .. Levels - 1 =>
                        V_Ident (SK.Sub_Pub (I - 1), 0) = SK.Keys (I).Ident)
            and then (for all I in 1 .. Levels - 1 =>
                        V_Root (SK.Sub_Pub (I - 1), 0)
                        = Subtree_Spec (Lms, Ots, SK.Keys (I).Ident,
                                        SK.Keys (I).Sd, 0, Tree_Height (Lms)))
   is
      I_I   : Byte_Array (1 .. 16);
      Sd_I  : Byte_Array (1 .. N);
      PKi   : Byte_Array (1 .. LMS_Public_Key_Length);
      F     : constant Natural := Public_Key'First;
      Empty_Key : constant Private_Key :=
        (Lms => Lms, Ots => Ots, Ident => (others => 0), Sd => (others => 0), Q => 0);
      --  Constant snapshots of Keys(0).Ident/.Sd so the top-level pk(0) root
      --  fact survives Sign_Inter's Keys(0) havoc (Public_Key + Id0/Sd0 are
      --  untouched by the call, so V_Root(Public_Key,4)=Subtree_Spec(Id0,Sd0)
      --  is auto-framed; the per-level Sub_Pub snapshots live inside Sign_Inter).
      Id0   : Byte_Array (1 .. 16) with Ghost;
      Sd0   : Byte_Array (1 .. N)  with Ghost;
   begin
      SK := (Levels    => Levels,
             Keys      => (others => Empty_Key),
             Inter_Sig => (others => (others => 0)),
             Inter_Len => (others => 0),
             Sub_Pub   => (others => (others => 0)));
      Public_Key := (others => 0);

      --  Level 0, peeled out of the loop so the public-key decode invariants
      --  below are UNCONDITIONAL (no "if I >= 1" guard, which the prover would
      --  have to discharge against the Sub_Pub quantifier on every VC): the
      --  peel writes the HSS public key (u32(Levels) || PK0) and proves the
      --  top-level decode, then the loop handles levels 1 .. Levels-1.
      Derive_Level (Master_Seed, 0, I_I, Sd_I);
      LMS_KeyGen (Lms, Ots, I_I, Sd_I, SK.Keys (0), PKi);
      Public_Key (F .. F + 3) := U32Str (Unsigned_32 (Levels));
      Public_Key (F + 4 .. F + 4 + (LMS_Public_Key_Length - 1)) := PKi;
      --  PK = u32(Levels) || PK0; the embedded type-code words read back
      --  (PK0 sits at offset 4, so reindex its offset-0 / offset-4 reads).
      Lemma_Read_Write_U32 (Unsigned_32 (Levels), Public_Key, 0);
      pragma Assert (for all K in 0 .. 3 => Public_Key (F + 4 + K) = PKi (1 + K));
      Lemma_Read_U32_Cong (Public_Key, 4, PKi, 0);
      pragma Assert (for all K in 0 .. 3 => Public_Key (F + 8 + K) = PKi (5 + K));
      Lemma_Read_U32_Cong (Public_Key, 8, PKi, 4);
      --  The I / root slices (PK0 offset 0) equal the keygen identifier /
      --  Subtree_Spec root, reindexed to Public_Key offset 4.
      pragma Assert
        (for all K in 0 .. 15 => Public_Key (F + 12 + K) = PKi (9 + K));
      Lemma_Bytes_Eq (V_Ident (Public_Key, 4), V_Ident (PKi, 0));
      pragma Assert
        (for all K in 0 .. N - 1 => Public_Key (F + 28 + K) = PKi (25 + K));
      Lemma_Bytes_Eq (V_Root (Public_Key, 4), V_Root (PKi, 0));
      pragma Assert (SK.Keys (0).Ident = I_I);
      pragma Assert (SK.Keys (0).Sd = Sd_I);
      Lemma_Subtree_Spec_Ident_Cong
        (Lms, Ots, I_I, SK.Keys (0).Ident, Sd_I, 0, Tree_Height (Lms));
      Lemma_Subtree_Spec_Sd_Cong
        (Lms, Ots, SK.Keys (0).Ident, Sd_I, SK.Keys (0).Sd, 0,
         Tree_Height (Lms));

      for I in 1 .. Levels - 1 loop
         pragma Loop_Invariant (SK.Levels = Levels);
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              SK.Keys (J).Lms = Lms and then SK.Keys (J).Ots = Ots
              and then SK.Keys (J).Q = 0);
         pragma Loop_Invariant
           (Read_U32 (Public_Key, 0) = Unsigned_32 (Levels)
            and then Read_U32 (Public_Key, 4)
                     = Unsigned_32 (LMS_Algorithm'Pos (Lms) + 5)
            and then Read_U32 (Public_Key, 8)
                     = Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1));
         pragma Loop_Invariant
           (V_Ident (Public_Key, 4) = SK.Keys (0).Ident
            and then V_Root (Public_Key, 4)
                     = Subtree_Spec (Lms, Ots, SK.Keys (0).Ident,
                                     SK.Keys (0).Sd, 0, Tree_Height (Lms)));
         pragma Loop_Invariant
           (for all J in 1 .. I - 1 =>
              V_Ident (SK.Sub_Pub (J - 1), 0) = SK.Keys (J).Ident);
         pragma Loop_Invariant
           (for all J in 1 .. I - 1 =>
              V_Root (SK.Sub_Pub (J - 1), 0)
              = Subtree_Spec (Lms, Ots, SK.Keys (J).Ident, SK.Keys (J).Sd,
                              0, Tree_Height (Lms)));
         Derive_Level (Master_Seed, I, I_I, Sd_I);
         LMS_KeyGen (Lms, Ots, I_I, Sd_I, SK.Keys (I), PKi);
         SK.Sub_Pub (I - 1) := PKi;
         --  Sub_Pub(I-1) is a full-array copy of PKi; Prove_Level_Decode proves
         --  its identifier + root decode in Keys(I) form (its own small
         --  context), which the loop invariants and Sign_Inter's Pre carry.
         Prove_Level_Decode
           (SK.Sub_Pub (I - 1), PKi, SK.Keys (I).Ident, SK.Keys (I).Sd,
            I_I, Sd_I, Lms, Ots);
      end loop;

      pragma Assert
        (Read_U32 (Public_Key, 0) = Unsigned_32 (Levels)
         and then Read_U32 (Public_Key, 4)
                  = Unsigned_32 (LMS_Algorithm'Pos (Lms) + 5)
         and then Read_U32 (Public_Key, 8)
                  = Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1));
      pragma Assert
        (V_Ident (Public_Key, 4) = SK.Keys (0).Ident
         and then V_Root (Public_Key, 4)
                  = Subtree_Spec (Lms, Ots, SK.Keys (0).Ident,
                                  SK.Keys (0).Sd, 0, Tree_Height (Lms)));
      pragma Assert
        (for all J in 1 .. Levels - 1 =>
           V_Ident (SK.Sub_Pub (J - 1), 0) = SK.Keys (J).Ident);
      --  The V_Root universal: the loop invariant carries 1..Levels-2 (the
      --  last loop-checked I = Levels-1) and the last iteration decoded level
      --  Levels-1; the heavy Subtree_Spec combine is confined to the lemma.
      if Levels >= 2 then
         Lemma_Roots_Extend (SK, Levels, Lms, Ots);
      end if;
      pragma Assert
        (for all J in 1 .. Levels - 1 =>
           V_Root (SK.Sub_Pub (J - 1), 0)
           = Subtree_Spec (Lms, Ots, SK.Keys (J).Ident, SK.Keys (J).Sd,
                           0, Tree_Height (Lms)));

      --  Snapshot Keys(0).Ident/.Sd and anchor the top-level pk(0) root on them
      --  so it survives Sign_Inter's Keys(0) havoc (Public_Key + Id0/Sd0 are
      --  untouched by the call, so V_Root(Public_Key,4)=Subtree_Spec(Id0,Sd0)
      --  is auto-framed across it).
      Id0 := SK.Keys (0).Ident;
      Sd0 := SK.Keys (0).Sd;
      Lemma_Subtree_Spec_Ident_Cong
        (Lms, Ots, SK.Keys (0).Ident, Id0, SK.Keys (0).Sd, 0, Tree_Height (Lms));
      Lemma_Subtree_Spec_Sd_Cong
        (Lms, Ots, Id0, SK.Keys (0).Sd, Sd0, 0, Tree_Height (Lms));
      pragma Assert
        (V_Root (Public_Key, 4)
         = Subtree_Spec (Lms, Ots, Id0, Sd0, 0, Tree_Height (Lms)));

      pragma Assert (V_Ident (Public_Key, 4) = Id0);

      --  The signing loop (level I signs Sub_Pub(I)) runs in Sign_Inter so its
      --  proof gets an isolated --level=2 budget; its Post re-anchors the
      --  Sub_Pub roots on the live Keys(J).Ident/.Sd for the Refined_Post.
      Sign_Inter (SK, Levels, Lms, Ots);

      --  Public_Key is untouched by Sign_Inter, so V_Ident(Public_Key,4) (= Id0)
      --  and V_Root(Public_Key,4) (= Subtree_Spec(Id0,Sd0)) are auto-framed
      --  across the call; with Sign_Inter's Post (Keys(0).Ident=Id0) they give
      --  the top-level pk decode in Keys(0) form.
      pragma Assert (V_Ident (Public_Key, 4) = SK.Keys (0).Ident);

      --  Re-express the pk(0) root over the final Keys(0).Ident/.Sd (loop 2
      --  preserved them = Id0/Sd0) for the Refined_Post.
      Lemma_Subtree_Spec_Ident_Cong
        (Lms, Ots, Id0, SK.Keys (0).Ident, Sd0, 0, Tree_Height (Lms));
      Lemma_Subtree_Spec_Sd_Cong
        (Lms, Ots, SK.Keys (0).Ident, Sd0, SK.Keys (0).Sd, 0, Tree_Height (Lms));
   end HSS_KeyGen;

   --  The bottom (message-signing) tree of an HSS key -- the last level, which
   --  signs the actual message; the levels above sign each next public key.
   function HSS_Bottom (SK : HSS_Private_Key) return Private_Key is
     (SK.Keys (SK.Levels - 1))
     with Ghost, Pre => SK.Levels in 1 .. Max_Levels;

   ---------------------------------------------------------------------------
   --  Reindex the bottom LM-OTS candidate and Merkle auth path from LMS_Sign's
   --  slice view (offsets relative to the embedded LMS signature) to the full
   --  HSS signature at the absolute offset Off the bottom signature is written
   --  at.  The embedded slice S renames Sig_Full (Sig_Full'First+Off ..); its
   --  transparent Sig_C/Sig_Y/Sig_Path slices hold the same bytes as the full
   --  signature's at offset Off, so Lemma_Cand_Spec_Reindex carries Cand_Spec
   --  and per-node Lemma_Bytes_Eq carries the auth path.  Confined to its own
   --  small SMT context (the scaling wall): the two reindex loops plus the
   --  candidate congruence would otherwise stack on HSS_Sign's assembly loop.
   ---------------------------------------------------------------------------

   procedure Prove_Bottom_Sig
     (Sig_Full : Byte_Array; Off : Natural; Bottom : Positive;
      Ots : LMOTS_Algorithm; Ident : Byte_Array; Q : Unsigned_32;
      Sd : Byte_Array; Lms : LMS_Algorithm; Message : Byte_Array)
     with Ghost,
          Pre =>
            Sig_Full'Length <= Max_Signature
            and then Ident'First = 1 and then Ident'Length = 16
            and then Sd'First = 1 and then Sd'Length = N
            and then Message'Length <= Max_Message
            and then Bottom = LMS_Signature_Length (Lms, Ots)
            and then Off >= 4 and then Off <= Max_Signature
            and then Off + Bottom <= Sig_Full'Length
            and then Cand_Spec
                       (Ots, Ident, Q,
                        Sig_Full (Sig_Full'First + Off ..
                                  Sig_Full'First + Off + (Bottom - 1)),
                        4, Message)
                     = PK_Spec (Ots, Ident, Q, Sd)
            and then
              (for all K in 0 .. Tree_Height (Lms) - 1 =>
                 Sig_Path
                   (Sig_Full (Sig_Full'First + Off ..
                              Sig_Full'First + Off + (Bottom - 1)),
                    4 + (4 + N + P (Ots) * N) + 4, K)
                 = Subtree_Spec
                     (Lms, Ots, Ident, Sd,
                      P_Start (Tree_Height (Lms),
                               P_Node (Tree_Height (Lms), Q, K) xor 1, K), K)),
          Post =>
            Cand_Spec (Ots, Ident, Q, Sig_Full, Off + 4, Message)
                     = PK_Spec (Ots, Ident, Q, Sd)
            and then
              (for all K in 0 .. Tree_Height (Lms) - 1 =>
                 Sig_Path
                   (Sig_Full, Off + 4 + (4 + N + P (Ots) * N) + 4, K)
                 = Subtree_Spec
                     (Lms, Ots, Ident, Sd,
                      P_Start (Tree_Height (Lms),
                               P_Node (Tree_Height (Lms), Q, K) xor 1, K), K))
   is
      S    : Byte_Array renames
        Sig_Full (Sig_Full'First + Off .. Sig_Full'First + Off + (Bottom - 1));
      H    : constant Positive := Tree_Height (Lms);
      Pp   : constant Positive := P (Ots);
      POff : constant Natural  := 4 + (4 + N + Pp * N) + 4;
   begin
      --  Sig_C agrees: S renames the offset-Off sub-array, so the C randomizer
      --  slice has the same 'First and the same bytes either way.
      Lemma_Bytes_Eq (Sig_C (S, 4), Sig_C (Sig_Full, Off + 4));
      --  Sig_Y agrees chain by chain.
      for I in 0 .. Pp - 1 loop
         Lemma_Bytes_Eq (Sig_Y (S, 4, I), Sig_Y (Sig_Full, Off + 4, I));
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              Sig_Y (S, 4, J) = Sig_Y (Sig_Full, Off + 4, J));
      end loop;
      Lemma_Cand_Spec_Reindex (Ots, Ident, Q, S, 4, Sig_Full, Off + 4, Message);
      --  Pin the transitivity (reindex = slice candidate = PK_Spec) so the
      --  postcondition does not re-derive it under the full-unit budget.
      pragma Assert
        (Cand_Spec (Ots, Ident, Q, Sig_Full, Off + 4, Message)
         = Cand_Spec (Ots, Ident, Q, S, 4, Message));

      --  Auth path: each node's Sig_Path slice reindexes the same way.
      for K in 0 .. H - 1 loop
         Lemma_Bytes_Eq
           (Sig_Path (S, POff, K), Sig_Path (Sig_Full, Off + POff, K));
         pragma Loop_Invariant
           (for all J in 0 .. K =>
              Sig_Path (S, POff, J) = Sig_Path (Sig_Full, Off + POff, J));
      end loop;
      pragma Assert
        (for all K in 0 .. H - 1 =>
           Sig_Path (Sig_Full, Off + POff, K)
           = Subtree_Spec
               (Lms, Ots, Ident, Sd,
                P_Start (H, P_Node (H, Q, K) xor 1, K), K));
   end Prove_Bottom_Sig;

   procedure HSS_Sign
     (SK : in out HSS_Private_Key; Message : Byte_Array;
      Signature : out Byte_Array; Sig_Len : out Natural; Ok : out Boolean)
     with Refined_Post =>
            Sig_Len <= Max_Signature
            and then SK.Levels = SK'Old.Levels
            --  Signing succeeds iff the bottom tree still has an unused leaf
            --  (the intermediate levels are precomputed, never fail) -- so a
            --  fresh key (q = 0) always signs.
            and then Ok = (HSS_Bottom (SK'Old).Q
                           < Shift_Left (Unsigned_32 (1),
                                         Tree_Height (HSS_Bottom (SK'Old).Lms)))
            --  Single level: the bottom signature is the whole body, at offset 4
            --  (no intermediate levels) -- so the composition reads it at 4.
            and then (if Ok and then SK.Levels = 1 then
                        Sig_Len = 4 + LMS_Signature_Length
                                        (HSS_Bottom (SK'Old).Lms,
                                         HSS_Bottom (SK'Old).Ots))
            and then (if Ok then
                        Signature (Signature'First .. Signature'First + 3)
                        = U32Str (Unsigned_32 (SK.Levels - 1)))
            --  The bottom LMS signature sits at absolute offset
            --  Sig_Len - Bottom; its leading u32 holds the leaf index q the
            --  bottom tree signed under (= the pre-state q).  This is the
            --  per-level q the verifier reads at S_Off when it reaches the
            --  bottom tree -- the first of the bottom-signature facts the HSS
            --  round-trip composition feeds to Lemma_RT_Recon.
            and then
            (if Ok then
               Read_U32
                 (Signature,
                  Sig_Len - LMS_Signature_Length (HSS_Bottom (SK'Old).Lms,
                                                  HSS_Bottom (SK'Old).Ots))
               = HSS_Bottom (SK'Old).Q)
            --  The bottom signature's LM-OTS and LMS type-code words (so the
            --  verifier's Valid_Parse accepts: the sig otstype/lmstype match
            --  the public key's).
            and then
            (if Ok then
               Read_U32
                 (Signature,
                  (Sig_Len - LMS_Signature_Length (HSS_Bottom (SK'Old).Lms,
                                                   HSS_Bottom (SK'Old).Ots))
                  + 4)
               = Unsigned_32 (LMOTS_Algorithm'Pos (HSS_Bottom (SK'Old).Ots) + 1))
            and then
            (if Ok then
               Read_U32
                 (Signature,
                  (Sig_Len - LMS_Signature_Length (HSS_Bottom (SK'Old).Lms,
                                                   HSS_Bottom (SK'Old).Ots))
                  + 4 + (4 + N + P (HSS_Bottom (SK'Old).Ots) * N))
               = Unsigned_32 (LMS_Algorithm'Pos (HSS_Bottom (SK'Old).Lms) + 5))
            --  The OTS candidate the bottom signature reconstructs equals the
            --  bottom tree's leaf, and its auth path holds the sibling subtree
            --  roots: the two structural facts (with the q above) that, fed to
            --  Lemma_RT_Recon at S_Off = bottom offset, make HSS_Verify accept.
            and then
            (if Ok then
               Cand_Spec
                 (HSS_Bottom (SK'Old).Ots, HSS_Bottom (SK'Old).Ident,
                  HSS_Bottom (SK'Old).Q, Signature,
                  (Sig_Len - LMS_Signature_Length (HSS_Bottom (SK'Old).Lms,
                                                   HSS_Bottom (SK'Old).Ots))
                  + 4,
                  Message)
               = PK_Spec
                   (HSS_Bottom (SK'Old).Ots, HSS_Bottom (SK'Old).Ident,
                    HSS_Bottom (SK'Old).Q, HSS_Bottom (SK'Old).Sd))
            and then
            (if Ok then
               (for all K in 0 .. Tree_Height (HSS_Bottom (SK'Old).Lms) - 1 =>
                  Sig_Path
                    (Signature,
                     (Sig_Len
                      - LMS_Signature_Length (HSS_Bottom (SK'Old).Lms,
                                              HSS_Bottom (SK'Old).Ots))
                     + 4 + (4 + N + P (HSS_Bottom (SK'Old).Ots) * N) + 4,
                     K)
                  = Subtree_Spec
                      (HSS_Bottom (SK'Old).Lms, HSS_Bottom (SK'Old).Ots,
                       HSS_Bottom (SK'Old).Ident, HSS_Bottom (SK'Old).Sd,
                       P_Start
                         (Tree_Height (HSS_Bottom (SK'Old).Lms),
                          P_Node (Tree_Height (HSS_Bottom (SK'Old).Lms),
                                  HSS_Bottom (SK'Old).Q, K) xor 1, K),
                       K)))
   is
      L          : constant Positive := SK.Levels;
      F          : constant Natural  := Signature'First;
      Bottom     : constant Positive :=
        LMS_Signature_Length (SK.Keys (L - 1).Lms, SK.Keys (L - 1).Ots);
      Off        : Natural := 4;
      Sig_Ok     : Boolean;
      --  Bottom tree's pre-sign fields (captured at entry; the assembly loop
      --  never writes SK, and LMS_Sign preserves all but Q -- so these equal
      --  HSS_Bottom (SK'Old).*).
      B_Lms : constant LMS_Algorithm   := SK.Keys (L - 1).Lms   with Ghost;
      B_Ots : constant LMOTS_Algorithm := SK.Keys (L - 1).Ots   with Ghost;
      B_Id  : constant Byte_Array       := SK.Keys (L - 1).Ident with Ghost;
      B_Sd  : constant Byte_Array       := SK.Keys (L - 1).Sd    with Ghost;
      B_Q   : constant Unsigned_32      := SK.Keys (L - 1).Q     with Ghost;
      Off_B : Natural with Ghost;  --  bottom-sig absolute offset
   begin
      Signature := (others => 0);
      Sig_Len := 0;
      Ok := False;
      Signature (F .. F + 3) := U32Str (Unsigned_32 (L - 1));   --  Nspk = L-1

      for I in 0 .. L - 2 loop
         pragma Loop_Invariant (Off >= 4);
         pragma Loop_Invariant (Off <= 4 + I * (Max_LMS_Sig + LMS_Public_Key_Length));
         pragma Loop_Invariant
           (LMS_Signature_Length (SK.Keys (L - 1).Lms, SK.Keys (L - 1).Ots) = Bottom);
         --  The loop writes only at offsets >= 4, so the Nspk header survives.
         pragma Loop_Invariant
           (Signature (F .. F + 3) = U32Str (Unsigned_32 (L - 1)));
         declare
            Len_I : constant Inter_Len_Type := SK.Inter_Len (I);
         begin
            Signature (F + Off .. F + Off + Len_I - 1) := SK.Inter_Sig (I) (1 .. Len_I);
            Off := Off + Len_I;
            Signature (F + Off .. F + Off + (LMS_Public_Key_Length - 1)) := SK.Sub_Pub (I);
            Off := Off + LMS_Public_Key_Length;
         end;
      end loop;
      pragma Assert (Off <= 4 + (L - 1) * (Max_LMS_Sig + LMS_Public_Key_Length));
      pragma Assert (Bottom <= Max_LMS_Sig);
      pragma Assert (Off + Bottom <= Max_Signature);

      --  Snapshot the offset the bottom signature is written at (pre-increment)
      --  so the body can refer to it without 'Old (unavailable in statements).
      Off_B := Off;
      LMS_Sign (SK.Keys (L - 1), Message,
                Signature (F + Off .. F + Off + (Bottom - 1)), Sig_Ok);
      if not Sig_Ok then
         return;
      end if;
      --  LMS_Sign wrote only at offsets >= F+Off (Off >= 4), so the header
      --  survives the final signature too.
      pragma Assert (Signature (F .. F + 3) = U32Str (Unsigned_32 (L - 1)));
      Off := Off + Bottom;
      Sig_Len := Off;
      Ok := True;

      --  Reindex the bottom signature's leading q from LMS_Sign's slice view
      --  (offset 0 of Signature (F+Off_B ..)) to the full signature at the
      --  absolute offset Off_B: the four bytes coincide, so Read_U32 agrees.
      Lemma_Read_U32_Cong
        (Signature (F + Off_B .. F + Off_B + (Bottom - 1)), 0, Signature, Off_B);
      pragma Assert (Read_U32 (Signature, Off_B) = B_Q);

      --  Reindex the bottom signature's LM-OTS / LMS type-code words the same
      --  way (slice offsets 4 and 4 + ots-sig-length), so the verifier's
      --  Valid_Parse can match them against the public key's codes.
      Lemma_Read_U32_Cong
        (Signature (F + Off_B .. F + Off_B + (Bottom - 1)), 4,
         Signature, Off_B + 4);
      Lemma_Read_U32_Cong
        (Signature (F + Off_B .. F + Off_B + (Bottom - 1)),
         4 + (4 + N + P (B_Ots) * N),
         Signature, Off_B + 4 + (4 + N + P (B_Ots) * N));

      --  Reindex the bottom OTS candidate and Merkle auth path from the slice
      --  view to the full signature at absolute offset Off_B.  The captured
      --  B_* equal HSS_Bottom (SK'Old).* (loop never wrote SK; LMS_Sign keeps
      --  Lms/Ots/Ident/Sd), so the reindexed facts discharge the Refined_Post.
      Prove_Bottom_Sig
        (Signature, Off_B, Bottom, B_Ots, B_Id, B_Q, B_Sd, B_Lms, Message);
   end HSS_Sign;

   ---------------------------------------------------------------------------
   --  Functional round-trip for single-level HSS: a freshly generated HSS key
   --  (Levels = 1), signing its first message, produces a signature HSS_Verify
   --  accepts.  Verify (KeyGen.PK, m, Sign (KeyGen.SK, m)) = True.  Reuses the
   --  single-tree theorem Lemma_RT_Recon on a standalone copy Cur of the
   --  embedded LMS public key, then Lemma_Verify_Reindex bridges Cur's offset 0
   --  to Public_Key offset 4 (where HSS embeds it).
   ---------------------------------------------------------------------------

   --  Decode agreement between the standalone key Cur and Public_Key at offset
   --  4 (Cur holds the same bytes): the four V_* decoders coincide.
   procedure Lemma_Cur_Decode (PK : Byte_Array; Cur : Byte_Array)
     with Ghost,
          Pre  => PK'Length = 4 + LMS_Public_Key_Length
                  and then Cur'First = 1
                  and then Cur'Length = LMS_Public_Key_Length
                  and then Cur = PK (PK'First + 4 ..
                                     PK'First + 4 + (LMS_Public_Key_Length - 1)),
          Post => V_Lms (Cur, 0) = V_Lms (PK, 4)
                  and then V_Ots (Cur, 0) = V_Ots (PK, 4)
                  and then V_Ident (Cur, 0) = V_Ident (PK, 4)
                  and then V_Root (Cur, 0) = V_Root (PK, 4)
   is
   begin
      pragma Assert
        (for all K in 0 .. LMS_Public_Key_Length - 1 =>
           Cur (Cur'First + K) = PK (PK'First + 4 + K));
      Lemma_Read_U32_Cong (Cur, 0, PK, 4);
      Lemma_Read_U32_Cong (Cur, 4, PK, 8);
      Lemma_Bytes_Eq (V_Ident (Cur, 0), V_Ident (PK, 4));
      Lemma_Bytes_Eq (V_Root (Cur, 0), V_Root (PK, 4));
   end Lemma_Cur_Decode;

   procedure Lemma_HSS_Round_Trip
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm;
      Master_Seed : Byte_Array; Message : Byte_Array)
     with Ghost,
          Pre => Master_Seed'Length = N and then Message'Length <= Max_Message
   is
      SK      : HSS_Private_Key;
      PK      : Byte_Array (1 .. Max_Public_Key);
      Sig     : Byte_Array (1 .. Max_Signature);
      Sig_Len : Natural;
      Ok      : Boolean;
      H       : constant Positive := Tree_Height (Lms);
      Ots_Len : constant Natural  := 4 + N + P (Ots) * N;
   begin
      HSS_KeyGen (1, Lms, Ots, Master_Seed, SK, PK);
      pragma Assert (SK.Levels = 1);
      pragma Assert (SK.Keys (0).Q = 0);
      pragma Assert (SK.Keys (0).Lms = Lms and then SK.Keys (0).Ots = Ots);
      pragma Assert (V_Lms (PK, 4) = Lms);
      pragma Assert (V_Ots (PK, 4) = Ots);
      declare
         Ident0 : constant Byte_Array := SK.Keys (0).Ident;
         Sd0    : constant Byte_Array := SK.Keys (0).Sd;
         Cur    : Byte_Array (1 .. LMS_Public_Key_Length);
      begin
         pragma Assert (V_Ident (PK, 4) = Ident0);
         pragma Assert
           (V_Root (PK, 4) = Subtree_Spec (Lms, Ots, Ident0, Sd0, 0, H));

         HSS_Sign (SK, Message, Sig, Sig_Len, Ok);
         --  Fresh key (q = 0 < 2^h): signing succeeds, bottom sig at offset 4.
         pragma Assert (Ok);

         --  The bottom-signature structural facts (HSS_Sign post, at offset 4;
         --  HSS_Bottom (SK'Old) = (Lms, Ots, Ident0, Sd0, q=0)).
         pragma Assert (Read_U32 (Sig, 4) = 0);
         pragma Assert
           (Read_U32 (Sig, 8) = Unsigned_32 (LMOTS_Algorithm'Pos (Ots) + 1));
         pragma Assert
           (Read_U32 (Sig, 8 + Ots_Len)
            = Unsigned_32 (LMS_Algorithm'Pos (Lms) + 5));
         pragma Assert
           (Cand_Spec (Ots, Ident0, 0, Sig, 8, Message)
            = PK_Spec (Ots, Ident0, 0, Sd0));
         --  (The auth path Sig_Path = Subtree_Spec sibling roots is also in
         --  HSS_Sign's post; Lemma_RT_Recon consumes it directly below.)

         --  Build the standalone key Cur = Public_Key bytes at offset 4 and
         --  carry the pk decode onto it.
         Cur := PK (PK'First + 4 .. PK'First + 4 + (LMS_Public_Key_Length - 1));
         Lemma_Cur_Decode (PK, Cur);
         pragma Assert (V_Lms (Cur, 0) = Lms);
         pragma Assert (V_Ots (Cur, 0) = Ots);
         pragma Assert (V_Ident (Cur, 0) = Ident0);
         pragma Assert
           (V_Root (Cur, 0) = Subtree_Spec (Lms, Ots, Ident0, Sd0, 0, H));

         --  All seven parse checks hold (codes match the pk; q in range).
         pragma Assert (Valid_Parse (PK, 4, Sig, 4));

         --  Reindex Valid_Parse / Recon / root from Public_Key offset 4 to Cur.
         Lemma_Verify_Reindex (PK, Cur, Sig, Message);
         pragma Assert (Valid_Parse (Cur, 0, Sig, 4));

         --  Establish the auth-path equality (HSS_Sign post, reindexed) one
         --  node at a time: each fixed K discharges by ordinary congruence,
         --  where the quantified form is marginal under the full context.
         for K in 0 .. H - 1 loop
            pragma Assert
              (Sig_Path (Sig, 4 + 4 + (4 + N + P (Ots) * N) + 4, K)
               = Subtree_Spec (Lms, Ots, Ident0, Sd0,
                               P_Start (H, P_Node (H, 0, K) xor 1, K), K));
            pragma Loop_Invariant
              (for all J in 0 .. K =>
                 Sig_Path (Sig, 4 + 4 + (4 + N + P (Ots) * N) + 4, J)
                 = Subtree_Spec (Lms, Ots, Ident0, Sd0,
                                 P_Start (H, P_Node (H, 0, J) xor 1, J), J));
         end loop;

         --  Single-tree theorem on Cur: the verifier rebuilds the pk root.
         Lemma_RT_Recon (Lms, Ots, Ident0, Sd0, Cur, Sig, 4, Message);
         pragma Assert (Recon (Cur, 0, Sig, 4, Message) = V_Root (Cur, 0));
         --  Reindex (Lemma_Verify_Reindex Post) the root reconstruction to
         --  Public_Key offset 4.
         pragma Assert
           (Recon (PK, 4, Sig, 4, Message) = Recon (Cur, 0, Sig, 4, Message));
         pragma Assert (V_Root (PK, 4) = V_Root (Cur, 0));
         pragma Assert (Recon (PK, 4, Sig, 4, Message) = V_Root (PK, 4));

         --  HSS_Verify's single-tree postcondition then gives acceptance.
         --  Read_U32 (Sig, 0) = 0 = Nspk: the header word is U32Str (Levels-1).
         pragma Assert (SK.Levels = 1);
         pragma Assert
           (Sig (Sig'First .. Sig'First + 3)
            = U32Str (Unsigned_32 (SK.Levels - 1)));
         Lemma_Read_Write_U32 (Unsigned_32 (SK.Levels - 1), Sig, 0);
         pragma Assert (Read_U32 (Sig, 0) = 0);
         pragma Assert (Read_U32 (PK, 0) = 1);
         pragma Assert (HSS_Verify (PK, Message, Sig));
      end;
   end Lemma_HSS_Round_Trip;

end SPARK.Crypto.LMS;
