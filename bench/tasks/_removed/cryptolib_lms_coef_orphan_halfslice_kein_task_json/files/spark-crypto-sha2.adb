with Interfaces; use Interfaces;

package body SPARK.Crypto.SHA2
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_64;
   use type Byte_Array;          --  array equality for the block-match asserts

   subtype U32 is Interfaces.Unsigned_32;
   subtype U64 is Interfaces.Unsigned_64;

   --------------------------------------------------------------------------
   --  SHA-256 core (FIPS 180-4 §6.2): 32-bit words, 64 rounds.
   --------------------------------------------------------------------------

   type Hash256_T  is array (Natural range 0 .. 7)  of U32;
   type Sched256_T is array (Natural range 0 .. 63) of U32;

   K256 : constant Sched256_T :=
     (16#428a2f98#, 16#71374491#, 16#b5c0fbcf#, 16#e9b5dba5#,
      16#3956c25b#, 16#59f111f1#, 16#923f82a4#, 16#ab1c5ed5#,
      16#d807aa98#, 16#12835b01#, 16#243185be#, 16#550c7dc3#,
      16#72be5d74#, 16#80deb1fe#, 16#9bdc06a7#, 16#c19bf174#,
      16#e49b69c1#, 16#efbe4786#, 16#0fc19dc6#, 16#240ca1cc#,
      16#2de92c6f#, 16#4a7484aa#, 16#5cb0a9dc#, 16#76f988da#,
      16#983e5152#, 16#a831c66d#, 16#b00327c8#, 16#bf597fc7#,
      16#c6e00bf3#, 16#d5a79147#, 16#06ca6351#, 16#14292967#,
      16#27b70a85#, 16#2e1b2138#, 16#4d2c6dfc#, 16#53380d13#,
      16#650a7354#, 16#766a0abb#, 16#81c2c92e#, 16#92722c85#,
      16#a2bfe8a1#, 16#a81a664b#, 16#c24b8b70#, 16#c76c51a3#,
      16#d192e819#, 16#d6990624#, 16#f40e3585#, 16#106aa070#,
      16#19a4c116#, 16#1e376c08#, 16#2748774c#, 16#34b0bcb5#,
      16#391c0cb3#, 16#4ed8aa4a#, 16#5b9cca4f#, 16#682e6ff3#,
      16#748f82ee#, 16#78a5636f#, 16#84c87814#, 16#8cc70208#,
      16#90befffa#, 16#a4506ceb#, 16#bef9a3f7#, 16#c67178f2#);

   IV256 : constant Hash256_T :=
     (16#6a09e667#, 16#bb67ae85#, 16#3c6ef372#, 16#a54ff53a#,
      16#510e527f#, 16#9b05688c#, 16#1f83d9ab#, 16#5be0cd19#);

   IV224 : constant Hash256_T :=
     (16#c1059ed8#, 16#367cd507#, 16#3070dd17#, 16#f70e5939#,
      16#ffc00b31#, 16#68581511#, 16#64f98fa7#, 16#befa4fa4#);

   function Ch32  (X, Y, Z : U32) return U32 is ((X and Y) xor ((not X) and Z));
   function Maj32 (X, Y, Z : U32) return U32 is
     ((X and Y) xor (X and Z) xor (Y and Z));
   function BS0 (X : U32) return U32 is
     (Rotate_Right (X, 2) xor Rotate_Right (X, 13) xor Rotate_Right (X, 22));
   function BS1 (X : U32) return U32 is
     (Rotate_Right (X, 6) xor Rotate_Right (X, 11) xor Rotate_Right (X, 25));
   function SS0 (X : U32) return U32 is
     (Rotate_Right (X, 7) xor Rotate_Right (X, 18) xor Shift_Right (X, 3));
   function SS1 (X : U32) return U32 is
     (Rotate_Right (X, 17) xor Rotate_Right (X, 19) xor Shift_Right (X, 10));

   --------------------------------------------------------------------------
   --  Ghost functional model of the FIPS 180-4 §6.2 compression function.
   --  Reviewable against the standard: Word_Of is the big-endian block word,
   --  W_Of the message schedule recurrence, Round one round over the eight
   --  working variables (a..h), Rounds their 64-fold iteration, Compress_Spec
   --  the feed-forward.  Compress256 below is proved to compute Compress_Spec.
   --------------------------------------------------------------------------

   --  Big-endian 32-bit word I (0..15) of a 64-byte block (FIPS 180-4 §5.2.1).
   function Word_Of (Blk : Byte_Array; I : Natural) return U32 is
     (Shift_Left (U32 (Blk (Blk'First + I * 4)),     24)
      or Shift_Left (U32 (Blk (Blk'First + I * 4 + 1)), 16)
      or Shift_Left (U32 (Blk (Blk'First + I * 4 + 2)),  8)
      or            U32 (Blk (Blk'First + I * 4 + 3)))
     with Ghost, Pre => Blk'Length = 64 and then I < 16;

   --  Message schedule W_t (FIPS 180-4 §6.2.2 step 1).
   function W_Of (Blk : Byte_Array; T : Natural) return U32 is
     (if T < 16 then Word_Of (Blk, T)
      else SS1 (W_Of (Blk, T - 2)) + W_Of (Blk, T - 7)
           + SS0 (W_Of (Blk, T - 15)) + W_Of (Blk, T - 16))
     with Ghost, Pre => Blk'Length = 64 and then T <= 63,
          Subprogram_Variant => (Decreases => T);

   --  One round (FIPS 180-4 §6.2.2 step 3) over (a,b,c,d,e,f,g,h) = S(0..7).
   function Rnd_T1 (S : Hash256_T; Wt, Kt : U32) return U32 is
     (S (7) + BS1 (S (4)) + Ch32 (S (4), S (5), S (6)) + Kt + Wt) with Ghost;
   function Rnd_T2 (S : Hash256_T) return U32 is
     (BS0 (S (0)) + Maj32 (S (0), S (1), S (2))) with Ghost;
   function Round (S : Hash256_T; Wt, Kt : U32) return Hash256_T is
     (Rnd_T1 (S, Wt, Kt) + Rnd_T2 (S), S (0), S (1), S (2),
      S (3) + Rnd_T1 (S, Wt, Kt), S (4), S (5), S (6))
     with Ghost;

   --  Rounds 0 .. N-1 applied to the initial state S (W from the schedule).
   function Rounds (S : Hash256_T; Blk : Byte_Array; N : Natural)
     return Hash256_T is
     (if N = 0 then S
      else Round (Rounds (S, Blk, N - 1), W_Of (Blk, N - 1), K256 (N - 1)))
     with Ghost, Pre => Blk'Length = 64 and then N <= 64,
          Subprogram_Variant => (Decreases => N);
   pragma Annotate (GNATprove, Hide_Info, "Expression_Function_Body", Rounds);

   --  Compression: 64 rounds then the feed-forward add (FIPS 180-4 §6.2.2 step 4).
   function Compress_Spec (St : Hash256_T; Blk : Byte_Array) return Hash256_T is
     (St (0) + Rounds (St, Blk, 64) (0), St (1) + Rounds (St, Blk, 64) (1),
      St (2) + Rounds (St, Blk, 64) (2), St (3) + Rounds (St, Blk, 64) (3),
      St (4) + Rounds (St, Blk, 64) (4), St (5) + Rounds (St, Blk, 64) (5),
      St (6) + Rounds (St, Blk, 64) (6), St (7) + Rounds (St, Blk, 64) (7))
     with Ghost, Pre => Blk'Length = 64;

   --------------------------------------------------------------------------
   --  Ghost model of the full hash: FIPS 180-4 §5.1.1 padding, the §6.2 block
   --  iteration, and the §5.3 / big-endian digest.  Hash256_Run is proved to
   --  realise Hash_Fold + the digest below.
   --------------------------------------------------------------------------

   --  Padded length: message + the 0x80 byte + the 8-byte length, rounded up to
   --  a whole number of 64-byte blocks (FIPS 180-4 §5.1.1).
   function Pad_Len (L : Natural) return Natural is
     (((L + 9 + 63) / 64) * 64) with Ghost, Pre => L <= Max_Length;

   function N_Blocks (L : Natural) return Natural is
     (Pad_Len (L) / 64) with Ghost, Pre => L <= Max_Length;

   --  The i-th byte of the padded message (FIPS 180-4 §5.1.1): the message,
   --  then 0x80, then zeros, then the 64-bit big-endian bit length.
   function Padded_Byte (Input : Byte_Array; I : Natural) return Byte is
     (if I < Input'Length then Input (Input'First + I)
      elsif I = Input'Length then 16#80#
      elsif I < Pad_Len (Input'Length) - 8 then 0
      else Byte (Shift_Right (U64 (Input'Length) * 8,
                              (Pad_Len (Input'Length) - 1 - I) * 8) and 16#FF#))
     with Ghost, Pre => Input'Length <= Max_Length
                        and then I < Pad_Len (Input'Length);

   --  Block B (0-based) of the padded message, as a 64-byte array.
   function Padded_Block (Input : Byte_Array; B : Natural) return Byte_Array
     with Ghost,
          Pre  => Input'Length <= Max_Length
                  and then B < N_Blocks (Input'Length),
          Post => Padded_Block'Result'First = 1
                  and then Padded_Block'Result'Last = 64
                  and then (for all J in 0 .. 63 =>
                              Padded_Block'Result (1 + J)
                              = Padded_Byte (Input, B * 64 + J))
   is
      R : Byte_Array (1 .. 64) := (others => 0);
   begin
      for J in 0 .. 63 loop
         R (1 + J) := Padded_Byte (Input, B * 64 + J);
         pragma Loop_Invariant
           (for all K in 0 .. J => R (1 + K) = Padded_Byte (Input, B * 64 + K));
      end loop;
      return R;
   end Padded_Block;

   --  Fold the compression over the first N padded blocks, from the IV.
   function Hash_Fold (Init : Hash256_T; Input : Byte_Array; N : Natural)
     return Hash256_T is
     (if N = 0 then Init
      else Compress_Spec (Hash_Fold (Init, Input, N - 1),
                          Padded_Block (Input, N - 1)))
     with Ghost, Pre => Input'Length <= Max_Length
                        and then N <= N_Blocks (Input'Length),
          Subprogram_Variant => (Decreases => N);
   pragma Annotate (GNATprove, Hide_Info, "Expression_Function_Body", Hash_Fold);

   --  The i-th byte of the digest: big-endian encoding of the state words.
   function Digest_Byte (St : Hash256_T; I : Natural) return Byte is
     (Byte (Shift_Right (St (I / 4), (3 - I mod 4) * 8) and 16#FF#))
     with Ghost, Pre => I < 32;

   --  Completion of the spec-declared Sha256_Digest: the big-endian digest of
   --  the verified fold over the IV.  Expression function so its definition is
   --  available here (callers see only the spec, hence treat it opaquely).
   function Sha256_Digest (Input : Byte_Array) return Byte_Array is
     (1  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 0),
      2  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 1),
      3  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 2),
      4  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 3),
      5  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 4),
      6  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 5),
      7  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 6),
      8  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 7),
      9  => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 8),
      10 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 9),
      11 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 10),
      12 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 11),
      13 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 12),
      14 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 13),
      15 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 14),
      16 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 15),
      17 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 16),
      18 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 17),
      19 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 18),
      20 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 19),
      21 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 20),
      22 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 21),
      23 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 22),
      24 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 23),
      25 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 24),
      26 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 25),
      27 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 26),
      28 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 27),
      29 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 28),
      30 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 29),
      31 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 30),
      32 => Digest_Byte (Hash_Fold (IV256, Input, N_Blocks (Input'Length)), 31));

   --  SHA-224: SHA-256's fold over the SHA-224 IV, big-endian, first 28 bytes.
   function Sha224_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 28 =>
         Digest_Byte (Hash_Fold (IV224, Input, N_Blocks (Input'Length)), I - 1)]);

   --  Definitional unfold of Rounds at a fresh index (the recursive axiom does
   --  not fire on the arithmetic term N = I+1 in the caller; cf. X25519).
   procedure Lemma_Rounds_Step (S : Hash256_T; Blk : Byte_Array; N : Natural)
     with Ghost, Pre  => Blk'Length = 64 and then N in 1 .. 64,
          Post => Rounds (S, Blk, N)
                  = Round (Rounds (S, Blk, N - 1), W_Of (Blk, N - 1), K256 (N - 1))
   is
      pragma Annotate (GNATprove, Unhide_Info, "Expression_Function_Body", Rounds);
   begin
      null;
   end Lemma_Rounds_Step;

   --  Compression depends only on a block's byte values, not its bounds: the
   --  last block reaches Compress256 as the slice Tail(65..128) ('First = 65)
   --  while the model uses Padded_Block ('First = 1).  Equal values => equal
   --  schedule => equal rounds => equal Compress_Spec.
   procedure Lemma_Word_Cong (B1, B2 : Byte_Array; I : Natural)
     with Ghost,
          Pre => B1'Length = 64 and then B2'Length = 64 and then I < 16
                 and then (for all K in 0 .. 63 =>
                             B1 (B1'First + K) = B2 (B2'First + K)),
          Post => Word_Of (B1, I) = Word_Of (B2, I)
   is
   begin
      null;
   end Lemma_Word_Cong;

   procedure Lemma_W_Cong (B1, B2 : Byte_Array; T : Natural)
     with Ghost, Subprogram_Variant => (Decreases => T),
          Pre => B1'Length = 64 and then B2'Length = 64 and then T <= 63
                 and then (for all K in 0 .. 63 =>
                             B1 (B1'First + K) = B2 (B2'First + K)),
          Post => W_Of (B1, T) = W_Of (B2, T)
   is
   begin
      if T < 16 then
         Lemma_Word_Cong (B1, B2, T);
      else
         Lemma_W_Cong (B1, B2, T - 2);
         Lemma_W_Cong (B1, B2, T - 7);
         Lemma_W_Cong (B1, B2, T - 15);
         Lemma_W_Cong (B1, B2, T - 16);
      end if;
   end Lemma_W_Cong;

   procedure Lemma_Rounds_Cong (St : Hash256_T; B1, B2 : Byte_Array; N : Natural)
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre => B1'Length = 64 and then B2'Length = 64 and then N <= 64
                 and then (for all K in 0 .. 63 =>
                             B1 (B1'First + K) = B2 (B2'First + K)),
          Post => Rounds (St, B1, N) = Rounds (St, B2, N)
   is
      pragma Annotate (GNATprove, Unhide_Info, "Expression_Function_Body", Rounds);
   begin
      if N > 0 then
         Lemma_Rounds_Cong (St, B1, B2, N - 1);
         Lemma_W_Cong (B1, B2, N - 1);
         Lemma_Rounds_Step (St, B1, N);
         Lemma_Rounds_Step (St, B2, N);
      end if;
   end Lemma_Rounds_Cong;

   --  Rounds congruence on the STATE argument (gnatprove will not close it on
   --  the hidden Rounds via the equality alone; force it by induction grounding
   --  out at S1 = S2).
   procedure Lemma_Rounds_St_Cong
     (S1, S2 : Hash256_T; Blk : Byte_Array; N : Natural)
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre => S1 = S2 and then Blk'Length = 64 and then N <= 64,
          Post => Rounds (S1, Blk, N) = Rounds (S2, Blk, N)
   is
      pragma Annotate (GNATprove, Unhide_Info, "Expression_Function_Body", Rounds);
   begin
      if N > 0 then
         Lemma_Rounds_St_Cong (S1, S2, Blk, N - 1);
         Lemma_Rounds_Step (S1, Blk, N);
         Lemma_Rounds_Step (S2, Blk, N);
      end if;
   end Lemma_Rounds_St_Cong;

   procedure Lemma_Compress_Cong (St : Hash256_T; B1, B2 : Byte_Array)
     with Ghost,
          Pre => B1'Length = 64 and then B2'Length = 64
                 and then (for all K in 0 .. 63 =>
                             B1 (B1'First + K) = B2 (B2'First + K)),
          Post => Compress_Spec (St, B1) = Compress_Spec (St, B2)
   is
   begin
      Lemma_Rounds_Cong (St, B1, B2, 64);
   end Lemma_Compress_Cong;

   --  Definitional unfold of Hash_Fold at a fresh index N.
   procedure Lemma_Hash_Fold_Step
     (Init : Hash256_T; Input : Byte_Array; N : Natural)
     with Ghost, Pre => Input'Length <= Max_Length
                        and then N in 1 .. N_Blocks (Input'Length),
          Post => Hash_Fold (Init, Input, N)
                  = Compress_Spec (Hash_Fold (Init, Input, N - 1),
                                   Padded_Block (Input, N - 1))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Hash_Fold);
   begin
      null;
   end Lemma_Hash_Fold_Step;

   procedure Lemma_Hash_Fold_Zero (Init : Hash256_T; Input : Byte_Array)
     with Ghost, Pre => Input'Length <= Max_Length,
          Post => Hash_Fold (Init, Input, 0) = Init
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Hash_Fold);
   begin
      null;
   end Lemma_Hash_Fold_Zero;

   --  Padded_Byte depends only on the message length and content, so equal-
   --  length, equal-content inputs give equal padded bytes (it unfolds here).
   procedure Lemma_Padded_Byte_Cong (A, B : Byte_Array; I : Natural)
     with Ghost,
          Pre => A'Length <= Max_Length and then B'Length <= Max_Length
                 and then A'Length = B'Length
                 and then I < Pad_Len (A'Length)
                 and then (for all K in 0 .. A'Length - 1 =>
                             A (A'First + K) = B (B'First + K)),
          Post => Padded_Byte (A, I) = Padded_Byte (B, I)
   is
   begin
      null;
   end Lemma_Padded_Byte_Cong;

   --  Hence equal padded blocks (byte-wise) for every block index.
   procedure Lemma_Padded_Block_Cong (A, B : Byte_Array; Bk : Natural)
     with Ghost,
          Pre => A'Length <= Max_Length and then B'Length <= Max_Length
                 and then A'Length = B'Length
                 and then Bk < N_Blocks (A'Length)
                 and then (for all K in 0 .. A'Length - 1 =>
                             A (A'First + K) = B (B'First + K)),
          Post => (for all K in 0 .. 63 =>
                     Padded_Block (A, Bk) (1 + K) = Padded_Block (B, Bk) (1 + K))
   is
   begin
      for K in 0 .. 63 loop
         pragma Assert
           (Padded_Block (A, Bk) (1 + K) = Padded_Byte (A, Bk * 64 + K));
         pragma Assert
           (Padded_Block (B, Bk) (1 + K) = Padded_Byte (B, Bk * 64 + K));
         Lemma_Padded_Byte_Cong (A, B, Bk * 64 + K);
         pragma Loop_Invariant
           (for all J in 0 .. K =>
              Padded_Block (A, Bk) (1 + J) = Padded_Block (B, Bk) (1 + J));
      end loop;
   end Lemma_Padded_Block_Cong;

   --  Compress congruence on the STATE argument (mirrors Lemma_Rounds_St_Cong;
   --  Compress_Spec unfolds, so S1 = S2 closes the feed-forward).
   procedure Lemma_Compress_St_Cong (S1, S2 : Hash256_T; Blk : Byte_Array)
     with Ghost, Pre => S1 = S2 and then Blk'Length = 64,
          Post => Compress_Spec (S1, Blk) = Compress_Spec (S2, Blk)
   is
   begin
      Lemma_Rounds_St_Cong (S1, S2, Blk, 64);
   end Lemma_Compress_St_Cong;

   --  Hash_Fold congruence over the input bytes, by induction on the block
   --  count: equal blocks + equal carried state give equal folded state.
   procedure Lemma_Hash_Fold_Cong
     (Init : Hash256_T; A, B : Byte_Array; N : Natural)
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre => A'Length <= Max_Length and then B'Length <= Max_Length
                 and then A'Length = B'Length
                 and then N <= N_Blocks (A'Length)
                 and then (for all K in 0 .. A'Length - 1 =>
                             A (A'First + K) = B (B'First + K)),
          Post => Hash_Fold (Init, A, N) = Hash_Fold (Init, B, N)
   is
   begin
      if N = 0 then
         --  Base case: both folds are Init (unfold Hash_Fold at 0).
         Lemma_Hash_Fold_Zero (Init, A);
         Lemma_Hash_Fold_Zero (Init, B);
      else
         pragma Assert (N_Blocks (A'Length) = N_Blocks (B'Length));
         Lemma_Hash_Fold_Cong (Init, A, B, N - 1);
         Lemma_Padded_Block_Cong (A, B, N - 1);
         --  Compress over equal block, then over equal carried state:
         Lemma_Compress_Cong
           (Hash_Fold (Init, A, N - 1),
            Padded_Block (A, N - 1), Padded_Block (B, N - 1));
         Lemma_Compress_St_Cong
           (Hash_Fold (Init, A, N - 1), Hash_Fold (Init, B, N - 1),
            Padded_Block (B, N - 1));
         pragma Assert
           (Compress_Spec (Hash_Fold (Init, A, N - 1), Padded_Block (A, N - 1))
            = Compress_Spec (Hash_Fold (Init, B, N - 1),
                             Padded_Block (B, N - 1)));
         --  Unfold both folds at N and chain through the equal compressions.
         Lemma_Hash_Fold_Step (Init, A, N);
         Lemma_Hash_Fold_Step (Init, B, N);
         pragma Assert
           (Hash_Fold (Init, A, N)
            = Compress_Spec (Hash_Fold (Init, A, N - 1), Padded_Block (A, N - 1)));
         pragma Assert
           (Hash_Fold (Init, B, N)
            = Compress_Spec (Hash_Fold (Init, B, N - 1), Padded_Block (B, N - 1)));
         pragma Assert (Hash_Fold (Init, A, N) = Hash_Fold (Init, B, N));
      end if;
   end Lemma_Hash_Fold_Cong;

   procedure Sha256_Digest_Cong (A, B : Byte_Array) is
   begin
      pragma Assert (N_Blocks (A'Length) = N_Blocks (B'Length));
      Lemma_Hash_Fold_Cong (IV256, A, B, N_Blocks (A'Length));
      pragma Assert
        (Hash_Fold (IV256, A, N_Blocks (A'Length))
         = Hash_Fold (IV256, B, N_Blocks (B'Length)));
   end Sha256_Digest_Cong;

   procedure Compress256 (St : in out Hash256_T; Blk : Byte_Array)
     with Pre  => Blk'Length = 64,
          Post => St = Compress_Spec (St'Old, Blk)
   is
      pragma Annotate (GNATprove, Unhide_Info, "Expression_Function_Body", Rounds);
      W : Sched256_T := (others => 0);
      A, B, C, D, E, F, G, Hh : U32;
      T1, T2 : U32;
      P : Natural;
      Prev : Hash256_T with Ghost;   --  round-entry state (for the refinement)
      St0  : constant Hash256_T := St with Ghost;   --  = St'Old
   begin
      for I in 0 .. 15 loop
         P := Blk'First + I * 4;
         W (I) := Shift_Left (U32 (Blk (P)),     24)
              or  Shift_Left (U32 (Blk (P + 1)), 16)
              or  Shift_Left (U32 (Blk (P + 2)), 8)
              or             U32 (Blk (P + 3));
         pragma Loop_Invariant (for all J in 0 .. I => W (J) = W_Of (Blk, J));
      end loop;
      for I in 16 .. 63 loop
         W (I) := SS1 (W (I - 2)) + W (I - 7) + SS0 (W (I - 15)) + W (I - 16);
         --  Instantiate the carried schedule fact at the four feedback taps,
         --  then unfold W_Of once at I (separate asserts: avoids a GNAT
         --  front-end overflow on joined recursive ghost calls, cf. X25519).
         pragma Assert (W (I - 2)  = W_Of (Blk, I - 2));
         pragma Assert (W (I - 7)  = W_Of (Blk, I - 7));
         pragma Assert (W (I - 15) = W_Of (Blk, I - 15));
         pragma Assert (W (I - 16) = W_Of (Blk, I - 16));
         pragma Assert (W (I) = W_Of (Blk, I));
         pragma Loop_Invariant (for all J in 0 .. I => W (J) = W_Of (Blk, J));
      end loop;

      A := St (0); B := St (1); C := St (2); D := St (3);
      E := St (4); F := St (5); G := St (6); Hh := St (7);
      pragma Assert (Hash256_T'(A, B, C, D, E, F, G, Hh) = Rounds (St, Blk, 0));

      for I in 0 .. 63 loop
         Prev := Hash256_T'(A, B, C, D, E, F, G, Hh);   --  = Rounds(St,Blk,I)
         pragma Assert (Prev = Rounds (St, Blk, I));
         pragma Assert (W (I) = W_Of (Blk, I));   --  this round's schedule word
         T1 := Hh + BS1 (E) + Ch32 (E, F, G) + K256 (I) + W (I);
         T2 := BS0 (A) + Maj32 (A, B, C);
         Hh := G; G := F; F := E; E := D + T1;
         D := C; C := B; B := A; A := T1 + T2;
         --  T1, T2 are the model's round temporaries on the entry state Prev
         --  (their inputs were the pre-update a..h, which Prev captured).
         pragma Assert (T1 = Rnd_T1 (Prev, W (I), K256 (I)));
         pragma Assert (T2 = Rnd_T2 (Prev));
         --  Each new working variable matches the model round's output.
         pragma Assert (A = Rnd_T1 (Prev, W (I), K256 (I)) + Rnd_T2 (Prev));
         pragma Assert (B = Prev (0) and then C = Prev (1) and then D = Prev (2));
         pragma Assert (E = Prev (3) + Rnd_T1 (Prev, W (I), K256 (I)));
         pragma Assert (F = Prev (4) and then G = Prev (5) and then Hh = Prev (6));
         --  Hence (a..h) = Round(Prev,...) = Rounds at the next index.
         pragma Assert
           (Hash256_T'(A, B, C, D, E, F, G, Hh) = Round (Prev, W (I), K256 (I)));
         --  Unfold Rounds one step: Prev = Rounds(St,Blk,I), W(I) = W_Of(Blk,I).
         Lemma_Rounds_Step (St, Blk, I + 1);
         pragma Assert
           (Rounds (St, Blk, I + 1) = Round (Prev, W (I), K256 (I)));
         pragma Loop_Invariant
           (Hash256_T'(A, B, C, D, E, F, G, Hh) = Rounds (St, Blk, I + 1));
      end loop;
      --  (a..h) is the model's full 64-round iteration of the entry state St0.
      pragma Assert (Hash256_T'(A, B, C, D, E, F, G, Hh) = Rounds (St0, Blk, 64));

      St (0) := St (0) + A; St (1) := St (1) + B;
      St (2) := St (2) + C; St (3) := St (3) + D;
      St (4) := St (4) + E; St (5) := St (5) + F;
      St (6) := St (6) + G; St (7) := St (7) + Hh;
      --  Feed-forward, componentwise, against the model (FIPS §6.2.2 step 4).
      --  Each tap is light (no deep recursive term), so the array equality in
      --  the postcondition closes by extensionality without re-evaluating Rounds.
      pragma Assert (St (0) = St0 (0) + Rounds (St0, Blk, 64) (0));
      pragma Assert (St (1) = St0 (1) + Rounds (St0, Blk, 64) (1));
      pragma Assert (St (2) = St0 (2) + Rounds (St0, Blk, 64) (2));
      pragma Assert (St (3) = St0 (3) + Rounds (St0, Blk, 64) (3));
      pragma Assert (St (4) = St0 (4) + Rounds (St0, Blk, 64) (4));
      pragma Assert (St (5) = St0 (5) + Rounds (St0, Blk, 64) (5));
      pragma Assert (St (6) = St0 (6) + Rounds (St0, Blk, 64) (6));
      pragma Assert (St (7) = St0 (7) + Rounds (St0, Blk, 64) (7));
   end Compress256;

   --  Focused refinement lemmas: each proves one step of Hash256_Run in a tight
   --  context (the inline goals are unprovable in the full-unit axiom context,
   --  though they prove under --limit-subp).


   procedure Lemma_Digest256 (St : Hash256_T; Dig : Byte_Array)
     with Ghost,
          Pre => Dig'First = 1 and then Dig'Last = 32
                 and then (for all I in 0 .. 7 =>
                   Dig (1 + I * 4) = Byte (Shift_Right (St (I), 24) and 16#FF#)
                   and then Dig (2 + I * 4) =
                     Byte (Shift_Right (St (I), 16) and 16#FF#)
                   and then Dig (3 + I * 4) =
                     Byte (Shift_Right (St (I), 8) and 16#FF#)
                   and then Dig (4 + I * 4) = Byte (St (I) and 16#FF#)),
          Post => (for all K in 0 .. 31 => Dig (1 + K) = Digest_Byte (St, K))
   is
   begin
      null;
   end Lemma_Digest256;

   --  A full input block's padded bytes are just the input bytes.
   procedure Lemma_Full_Block_Match (Input : Byte_Array; Pos : Natural)
     with Ghost,
          Pre => Input'Length <= Max_Length and then Pos <= Max_Length
                 and then Pos mod 64 = 0 and then Pos + 64 <= Input'Length,
          Post => (for all J in 0 .. 63 =>
                     Padded_Byte (Input, Pos + J) = Input (Input'First + Pos + J))
   is
   begin
      null;
   end Lemma_Full_Block_Match;

   --  A 64-byte array whose bytes equal block B's padded bytes IS that block.
   procedure Lemma_Block_Eq (Input : Byte_Array; Blk : Byte_Array; B : Natural)
     with Ghost,
          Pre => Input'Length <= Max_Length and then B < N_Blocks (Input'Length)
                 and then Blk'First = 1 and then Blk'Last = 64
                 and then (for all J in 0 .. 63 =>
                             Blk (1 + J) = Padded_Byte (Input, B * 64 + J)),
          Post => Blk = Padded_Block (Input, B)
   is
      PB : constant Byte_Array := Padded_Block (Input, B);
   begin
      for J in 0 .. 63 loop
         pragma Assert (Blk (1 + J) = PB (1 + J));
         pragma Loop_Invariant
           (for all I in 1 .. 1 + J => Blk (I) = PB (I));
      end loop;
   end Lemma_Block_Eq;

   --  One absorb step: folding a known padded block advances Hash_Fold by one.
   procedure Lemma_Absorb_Step
     (Init, St : Hash256_T; Input : Byte_Array; B : Natural; Blk : Byte_Array)
     with Ghost,
          Pre => Input'Length <= Max_Length and then B < N_Blocks (Input'Length)
                 and then Blk'Length = 64
                 and then St = Hash_Fold (Init, Input, B)
                 and then Blk = Padded_Block (Input, B),
          Post => Compress_Spec (St, Blk) = Hash_Fold (Init, Input, B + 1)
   is
   begin
      Lemma_Hash_Fold_Step (Init, Input, B + 1);
      Lemma_Rounds_St_Cong (St, Hash_Fold (Init, Input, B), Blk, 64);
      Lemma_Rounds_Cong
        (Hash_Fold (Init, Input, B), Blk, Padded_Block (Input, B), 64);
      pragma Assert
        (Rounds (St, Blk, 64)
         = Rounds (Hash_Fold (Init, Input, B), Padded_Block (Input, B), 64));
      pragma Assert
        (Compress_Spec (St, Blk)
         = Compress_Spec (Hash_Fold (Init, Input, B), Padded_Block (Input, B)));
   end Lemma_Absorb_Step;

   --  The first final block (Tail 1..64) matches padded block FB.  The Pre
   --  records exactly what Hash256_Run constructs into Tail.
   procedure Lemma_Tail1_Match
     (Input, Tail : Byte_Array; Pos, Rem_Len : Natural; BitLen : U64;
      Two_Blocks : Boolean)
     with Ghost,
          Pre => Input'Length <= Max_Length
                 and then Tail'First = 1 and then Tail'Last = 128
                 and then Pos mod 64 = 0 and then Pos <= Input'Length
                 and then Rem_Len = Input'Length - Pos and then Rem_Len <= 63
                 and then BitLen = U64 (Input'Length) * 8
                 and then Two_Blocks = (Rem_Len >= 56)
                 and then (for all K in 0 .. Rem_Len - 1 =>
                             Tail (1 + K) = Input (Input'First + Pos + K))
                 and then Tail (Rem_Len + 1) = 16#80#
                 and then (if not Two_Blocks then
                             (for all K in Rem_Len + 1 .. 55 => Tail (1 + K) = 0))
                 and then (if not Two_Blocks then
                             (for all K in 0 .. 7 => Tail (57 + K)
                              = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#)))
                 and then (if Two_Blocks then
                             (for all K in Rem_Len + 1 .. 63 => Tail (1 + K) = 0)),
          Post => (for all J in 0 .. 63 =>
                     Tail (1 + J) = Padded_Byte (Input, Pos + J))
   is
      PL : Natural with Ghost;
   begin
      if not Two_Blocks then
         pragma Assert
           (Pos + 64 <= Input'Length + 72 and then Input'Length + 72 < Pos + 128);
         PL := Pos + 64;
      else
         pragma Assert
           (Pos + 128 <= Input'Length + 72 and then Input'Length + 72 < Pos + 192);
         PL := Pos + 128;
      end if;
      pragma Assert (Pad_Len (Input'Length) = PL);
      --  Prove the match one byte at a time (case on the position).
      for J in 0 .. 63 loop
         if J < Rem_Len then
            pragma Assert (Pos + J < Input'Length);                 --  input
         elsif J = Rem_Len then
            pragma Assert (Pos + J = Input'Length);                 --  0x80
         elsif Pos + J < PL - 8 then
            pragma Assert (Pos + J > Input'Length);                 --  zero
         else                                                       --  length
            pragma Assert (Pos + J >= PL - 8 and then Pos + J < PL);
            pragma Assert (not Two_Blocks and then J in 56 .. 63);
            pragma Assert
              (Padded_Byte (Input, Pos + J)
               = Byte (Shift_Right (BitLen, (7 - (J - 56)) * 8) and 16#FF#));
         end if;
         pragma Loop_Invariant
           (for all K in 0 .. J => Tail (1 + K) = Padded_Byte (Input, Pos + K));
      end loop;
   end Lemma_Tail1_Match;

   --  The second final block (Tail 65..128) matches padded block FB+1
   --  (two-block case: the length field straddles into this block).
   procedure Lemma_Tail2_Match
     (Input, Tail : Byte_Array; Pos, Rem_Len : Natural; BitLen : U64)
     with Ghost,
          Pre => Input'Length <= Max_Length
                 and then Tail'First = 1 and then Tail'Last = 128
                 and then Pos mod 64 = 0 and then Pos <= Input'Length
                 and then Rem_Len = Input'Length - Pos
                 and then Rem_Len in 56 .. 63
                 and then BitLen = U64 (Input'Length) * 8
                 and then (for all K in 0 .. 55 => Tail (65 + K) = 0)
                 and then (for all K in 0 .. 7 => Tail (121 + K)
                            = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#)),
          Post => (for all J in 0 .. 63 =>
                     Tail (65 + J) = Padded_Byte (Input, Pos + 64 + J))
   is
   begin
      pragma Assert
        (Pos + 128 <= Input'Length + 72 and then Input'Length + 72 < Pos + 192);
      pragma Assert (Pad_Len (Input'Length) = Pos + 128);
      for J in 0 .. 63 loop
         if J <= 55 then                                            --  zero
            pragma Assert
              (Pos + 64 + J > Input'Length and then Pos + 64 + J < Pos + 120);
         else                                                       --  length
            pragma Assert
              (Pos + 64 + J >= Pos + 120 and then Pos + 64 + J < Pos + 128);
            pragma Assert
              (Padded_Byte (Input, Pos + 64 + J)
               = Byte (Shift_Right (BitLen, (7 - (J - 56)) * 8) and 16#FF#));
         end if;
         pragma Loop_Invariant
           (for all K in 0 .. J =>
              Tail (65 + K) = Padded_Byte (Input, Pos + 64 + K));
      end loop;
   end Lemma_Tail2_Match;

   --  Isolated big-endian digest encoding (tight context, no Hash_Fold).
   procedure Encode_Digest (St : Hash256_T; Output : out Byte_Array)
     with Pre  => Output'Length = 28 or else Output'Length = 32,
          Post => (for all I in 0 .. Output'Length - 1 =>
                     Output (Output'First + I) = Digest_Byte (St, I))
   is
      Dig : Byte_Array (1 .. 32) := (others => 0);
   begin
      Output := (others => 0);   --  full init (flow analysis is index-insensitive)
      for I in 0 .. 7 loop
         Dig (1 + I * 4) := Byte (Shift_Right (St (I), 24) and 16#FF#);
         Dig (2 + I * 4) := Byte (Shift_Right (St (I), 16) and 16#FF#);
         Dig (3 + I * 4) := Byte (Shift_Right (St (I), 8)  and 16#FF#);
         Dig (4 + I * 4) := Byte (St (I) and 16#FF#);
         pragma Loop_Invariant
           (for all K in 0 .. I =>
              Dig (1 + K * 4) = Byte (Shift_Right (St (K), 24) and 16#FF#)
              and then Dig (2 + K * 4) = Byte (Shift_Right (St (K), 16) and 16#FF#)
              and then Dig (3 + K * 4) = Byte (Shift_Right (St (K), 8) and 16#FF#)
              and then Dig (4 + K * 4) = Byte (St (K) and 16#FF#));
      end loop;
      Lemma_Digest256 (St, Dig);
      for I in 0 .. Output'Length - 1 loop
         Output (Output'First + I) := Dig (1 + I);
         pragma Loop_Invariant
           (for all K in 0 .. I =>
              Output (Output'First + K) = Digest_Byte (St, K));
      end loop;
   end Encode_Digest;

   procedure Hash256_Run
     (Input : Byte_Array; Init : Hash256_T; Output : out Byte_Array)
     with Pre => Input'Length <= Max_Length
                 and then (Output'Length = 28 or else Output'Length = 32),
          Post => (for all I in 0 .. Output'Length - 1 =>
                     Output (Output'First + I)
                     = Digest_Byte
                         (Hash_Fold (Init, Input, N_Blocks (Input'Length)), I))
   is
      St   : Hash256_T := Init;
      Len  : constant Natural := Input'Length;
      Pos  : Natural := 0;
      Rem_Len : Natural;
      Blk  : Byte_Array (1 .. 64)  := (others => 0);
      Tail : Byte_Array (1 .. 128) := (others => 0);
      BitLen : U64;
      LP   : Natural;
      Two_Blocks : Boolean;
      FB   : Natural;                       --  number of full input blocks
   begin
      Lemma_Hash_Fold_Zero (Init, Input);   --  Hash_Fold(...,0) = Init = St
      --  Absorb full 64-byte blocks straight from the input.
      while Len - Pos >= 64 loop
         pragma Loop_Invariant (Pos mod 64 = 0 and then Pos <= Len);
         pragma Loop_Invariant (Pos / 64 < N_Blocks (Len));
         pragma Loop_Invariant (St = Hash_Fold (Init, Input, Pos / 64));
         pragma Loop_Variant (Decreases => Len - Pos);
         for J in 0 .. 63 loop
            Blk (1 + J) := Input (Input'First + Pos + J);
            pragma Loop_Invariant
              (for all K in 0 .. J =>
                 Blk (1 + K) = Input (Input'First + Pos + K));
         end loop;
         pragma Assert (Pos / 64 * 64 = Pos);
         Lemma_Full_Block_Match (Input, Pos);
         pragma Assert
           (for all J in 0 .. 63 => Blk (1 + J) = Padded_Byte (Input, Pos + J));
         Lemma_Block_Eq (Input, Blk, Pos / 64);
         Lemma_Absorb_Step (Init, St, Input, Pos / 64, Blk);
         Compress256 (St, Blk);
         Pos := Pos + 64;
      end loop;

      FB := Pos / 64;
      Rem_Len := Len - Pos;            --  0 .. 63
      pragma Assert (Pos = FB * 64 and then Rem_Len <= 63);
      pragma Assert (St = Hash_Fold (Init, Input, FB));

      --  Tail bytes (input remainder), then the 0x80 marker.
      for I in 0 .. Rem_Len - 1 loop
         Tail (1 + I) := Input (Input'First + Pos + I);
         pragma Loop_Invariant
           (for all K in 0 .. I => Tail (1 + K) = Input (Input'First + Pos + K));
         pragma Loop_Invariant (for all J in I + 2 .. 128 => Tail (J) = 0);
      end loop;
      pragma Assert
        (for all K in 0 .. Rem_Len - 1 => Tail (1 + K) = Input (Input'First + Pos + K));
      pragma Assert (for all J in Rem_Len + 1 .. 128 => Tail (J) = 0);
      Tail (Rem_Len + 1) := 16#80#;
      pragma Assert (for all J in Rem_Len + 2 .. 128 => Tail (J) = 0);

      BitLen := U64 (Len) * 8;
      if Rem_Len <= 55 then
         Two_Blocks := False; LP := 56;     --  length in bytes 57 .. 64
         pragma Assert ((FB + 1) * 64 <= Len + 72 and then Len + 72 < (FB + 2) * 64);
         pragma Assert (Pad_Len (Len) = (FB + 1) * 64);
         pragma Assert (N_Blocks (Len) = FB + 1);
      else
         Two_Blocks := True;  LP := 120;    --  length in bytes 121 .. 128
         pragma Assert ((FB + 2) * 64 <= Len + 72 and then Len + 72 < (FB + 3) * 64);
         pragma Assert (Pad_Len (Len) = (FB + 2) * 64);
         pragma Assert (N_Blocks (Len) = FB + 2);
      end if;

      --  64-bit big-endian length, framed against the surrounding zeros; then
      --  establish (about Tail only) the block-local facts the match lemmas
      --  need, before Tail0 leaves scope.
      declare
         Tail0 : constant Byte_Array (1 .. 128) := Tail with Ghost;
      begin
         --  Tail0 captures the input bytes, the 0x80 marker and the zero fill;
         --  the frame invariant carries these through the length-write loop.
         pragma Assert
           (for all K in 0 .. Rem_Len - 1 =>
              Tail0 (1 + K) = Input (Input'First + Pos + K));
         pragma Assert (Tail0 (Rem_Len + 1) = 16#80#);
         pragma Assert (for all J in Rem_Len + 2 .. 128 => Tail0 (J) = 0);
         for J in 0 .. 7 loop
            Tail (LP + 1 + J) :=
              Byte (Shift_Right (BitLen, (7 - J) * 8) and 16#FF#);
            pragma Loop_Invariant
              (for all K in 0 .. J =>
                 Tail (LP + 1 + K)
                 = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#));
            pragma Loop_Invariant
              (for all K in 1 .. 128 =>
                 (if K < LP + 1 or else K > LP + 1 + J then Tail (K) = Tail0 (K)));
         end loop;
         --  Below the length window everything is unchanged from Tail0.
         pragma Assert (for all K in 1 .. LP => Tail (K) = Tail0 (K));
         pragma Assert
           (for all K in 0 .. Rem_Len - 1 =>
              Tail (1 + K) = Input (Input'First + Pos + K));
         pragma Assert (Tail (Rem_Len + 1) = 16#80#);
         if not Two_Blocks then
            pragma Assert (for all K in Rem_Len + 1 .. 55 => Tail (1 + K) = 0);
            pragma Assert
              (for all K in 0 .. 7 =>
                 Tail (57 + K) = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#));
         else
            pragma Assert (for all K in Rem_Len + 1 .. 63 => Tail (1 + K) = 0);
            pragma Assert (for all K in 0 .. 55 => Tail0 (65 + K) = 0);
            pragma Assert (for all K in 0 .. 55 => Tail (65 + K) = 0);
            pragma Assert
              (for all K in 0 .. 7 =>
                 Tail (121 + K) = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#));
         end if;
      end;

      --  Block FB matches the first final padded block (matching done in the
      --  tight context of Lemma_Tail1_Match / Lemma_Block_Eq).
      Lemma_Tail1_Match (Input, Tail, Pos, Rem_Len, BitLen, Two_Blocks);
      Lemma_Block_Eq (Input, Tail (1 .. 64), FB);
      Lemma_Absorb_Step (Init, St, Input, FB, Tail (1 .. 64));
      Compress256 (St, Tail (1 .. 64));
      pragma Assert (St = Hash_Fold (Init, Input, FB + 1));

      if Two_Blocks then
         Lemma_Tail2_Match (Input, Tail, Pos, Rem_Len, BitLen);
         pragma Assert
           (for all K in 0 .. 63 =>
              Tail (65 .. 128) (Tail (65 .. 128)'First + K)
              = Padded_Block (Input, FB + 1) (Padded_Block (Input, FB + 1)'First + K));
         Lemma_Compress_Cong (St, Tail (65 .. 128), Padded_Block (Input, FB + 1));
         --  State-congruence for the second block: St = Hash_Fold(...,FB+1) here.
         Lemma_Absorb_Step (Init, St, Input, FB + 1, Padded_Block (Input, FB + 1));
         Compress256 (St, Tail (65 .. 128));
         pragma Assert (St = Hash_Fold (Init, Input, FB + 2));
      end if;
      pragma Assert (St = Hash_Fold (Init, Input, N_Blocks (Len)));

      --  Big-endian digest of the final state (isolated, tight context).
      Encode_Digest (St, Output);
      --  St = Hash_Fold(...,N_Blocks) (Len = Input'Length), so the digest bytes
      --  of St are exactly the model's digest of the folded state.
      pragma Assert
        (for all I in 0 .. 31 =>
           Digest_Byte (St, I)
           = Digest_Byte (Hash_Fold (Init, Input, N_Blocks (Input'Length)), I));
   end Hash256_Run;

   --------------------------------------------------------------------------
   --  SHA-512 core (FIPS 180-4 §6.4): 64-bit words, 80 rounds.
   --------------------------------------------------------------------------

   type Hash512_T  is array (Natural range 0 .. 7)  of U64;
   type Sched512_T is array (Natural range 0 .. 79) of U64;

   K512 : constant Sched512_T :=
     (16#428a2f98d728ae22#, 16#7137449123ef65cd#, 16#b5c0fbcfec4d3b2f#,
      16#e9b5dba58189dbbc#, 16#3956c25bf348b538#, 16#59f111f1b605d019#,
      16#923f82a4af194f9b#, 16#ab1c5ed5da6d8118#, 16#d807aa98a3030242#,
      16#12835b0145706fbe#, 16#243185be4ee4b28c#, 16#550c7dc3d5ffb4e2#,
      16#72be5d74f27b896f#, 16#80deb1fe3b1696b1#, 16#9bdc06a725c71235#,
      16#c19bf174cf692694#, 16#e49b69c19ef14ad2#, 16#efbe4786384f25e3#,
      16#0fc19dc68b8cd5b5#, 16#240ca1cc77ac9c65#, 16#2de92c6f592b0275#,
      16#4a7484aa6ea6e483#, 16#5cb0a9dcbd41fbd4#, 16#76f988da831153b5#,
      16#983e5152ee66dfab#, 16#a831c66d2db43210#, 16#b00327c898fb213f#,
      16#bf597fc7beef0ee4#, 16#c6e00bf33da88fc2#, 16#d5a79147930aa725#,
      16#06ca6351e003826f#, 16#142929670a0e6e70#, 16#27b70a8546d22ffc#,
      16#2e1b21385c26c926#, 16#4d2c6dfc5ac42aed#, 16#53380d139d95b3df#,
      16#650a73548baf63de#, 16#766a0abb3c77b2a8#, 16#81c2c92e47edaee6#,
      16#92722c851482353b#, 16#a2bfe8a14cf10364#, 16#a81a664bbc423001#,
      16#c24b8b70d0f89791#, 16#c76c51a30654be30#, 16#d192e819d6ef5218#,
      16#d69906245565a910#, 16#f40e35855771202a#, 16#106aa07032bbd1b8#,
      16#19a4c116b8d2d0c8#, 16#1e376c085141ab53#, 16#2748774cdf8eeb99#,
      16#34b0bcb5e19b48a8#, 16#391c0cb3c5c95a63#, 16#4ed8aa4ae3418acb#,
      16#5b9cca4f7763e373#, 16#682e6ff3d6b2b8a3#, 16#748f82ee5defb2fc#,
      16#78a5636f43172f60#, 16#84c87814a1f0ab72#, 16#8cc702081a6439ec#,
      16#90befffa23631e28#, 16#a4506cebde82bde9#, 16#bef9a3f7b2c67915#,
      16#c67178f2e372532b#, 16#ca273eceea26619c#, 16#d186b8c721c0c207#,
      16#eada7dd6cde0eb1e#, 16#f57d4f7fee6ed178#, 16#06f067aa72176fba#,
      16#0a637dc5a2c898a6#, 16#113f9804bef90dae#, 16#1b710b35131c471b#,
      16#28db77f523047d84#, 16#32caab7b40c72493#, 16#3c9ebe0a15c9bebc#,
      16#431d67c49c100d4c#, 16#4cc5d4becb3e42b6#, 16#597f299cfc657e2a#,
      16#5fcb6fab3ad6faec#, 16#6c44198c4a475817#);

   IV512 : constant Hash512_T :=
     (16#6a09e667f3bcc908#, 16#bb67ae8584caa73b#, 16#3c6ef372fe94f82b#,
      16#a54ff53a5f1d36f1#, 16#510e527fade682d1#, 16#9b05688c2b3e6c1f#,
      16#1f83d9abfb41bd6b#, 16#5be0cd19137e2179#);

   IV384 : constant Hash512_T :=
     (16#cbbb9d5dc1059ed8#, 16#629a292a367cd507#, 16#9159015a3070dd17#,
      16#152fecd8f70e5939#, 16#67332667ffc00b31#, 16#8eb44a8768581511#,
      16#db0c2e0d64f98fa7#, 16#47b5481dbefa4fa4#);

   IV512_224 : constant Hash512_T :=
     (16#8c3d37c819544da2#, 16#73e1996689dcd4d6#, 16#1dfab7ae32ff9c82#,
      16#679dd514582f9fcf#, 16#0f6d2b697bd44da8#, 16#77e36f7304c48942#,
      16#3f9d85a86a1d36c8#, 16#1112e6ad91d692a1#);

   IV512_256 : constant Hash512_T :=
     (16#22312194fc2bf72c#, 16#9f555fa3c84c64c2#, 16#2393b86b6f53b151#,
      16#963877195940eabd#, 16#96283ee2a88effe3#, 16#be5e1e2553863992#,
      16#2b0199fc2c85b8aa#, 16#0eb72ddc81c52ca2#);

   function Ch64  (X, Y, Z : U64) return U64 is ((X and Y) xor ((not X) and Z));
   function Maj64 (X, Y, Z : U64) return U64 is
     ((X and Y) xor (X and Z) xor (Y and Z));
   function CS0 (X : U64) return U64 is
     (Rotate_Right (X, 28) xor Rotate_Right (X, 34) xor Rotate_Right (X, 39));
   function CS1 (X : U64) return U64 is
     (Rotate_Right (X, 14) xor Rotate_Right (X, 18) xor Rotate_Right (X, 41));
   function LS0 (X : U64) return U64 is
     (Rotate_Right (X, 1) xor Rotate_Right (X, 8) xor Shift_Right (X, 7));
   function LS1 (X : U64) return U64 is
     (Rotate_Right (X, 19) xor Rotate_Right (X, 61) xor Shift_Right (X, 6));

   --------------------------------------------------------------------------
   --  Ghost functional model of the FIPS 180-4 §6.4 SHA-512 compression
   --  (the 64-bit, 80-round analogue of the §6.2 model above).
   --------------------------------------------------------------------------

   --  Big-endian 64-bit word I (0..15) of a 128-byte block (FIPS 180-4 §5.2.2).
   function Word_Of_64 (Blk : Byte_Array; I : Natural) return U64 is
     (Shift_Left (U64 (Blk (Blk'First + I * 8)),     56)
      or Shift_Left (U64 (Blk (Blk'First + I * 8 + 1)), 48)
      or Shift_Left (U64 (Blk (Blk'First + I * 8 + 2)), 40)
      or Shift_Left (U64 (Blk (Blk'First + I * 8 + 3)), 32)
      or Shift_Left (U64 (Blk (Blk'First + I * 8 + 4)), 24)
      or Shift_Left (U64 (Blk (Blk'First + I * 8 + 5)), 16)
      or Shift_Left (U64 (Blk (Blk'First + I * 8 + 6)),  8)
      or            U64 (Blk (Blk'First + I * 8 + 7)))
     with Ghost, Pre => Blk'Length = 128 and then I < 16;

   --  Message schedule W_t (FIPS 180-4 §6.4.2 step 1).
   function W_Of_64 (Blk : Byte_Array; T : Natural) return U64 is
     (if T < 16 then Word_Of_64 (Blk, T)
      else LS1 (W_Of_64 (Blk, T - 2)) + W_Of_64 (Blk, T - 7)
           + LS0 (W_Of_64 (Blk, T - 15)) + W_Of_64 (Blk, T - 16))
     with Ghost, Pre => Blk'Length = 128 and then T <= 79,
          Subprogram_Variant => (Decreases => T);

   --  One round (FIPS 180-4 §6.4.2 step 3) over (a,b,c,d,e,f,g,h) = S(0..7).
   function Rnd_T1_64 (S : Hash512_T; Wt, Kt : U64) return U64 is
     (S (7) + CS1 (S (4)) + Ch64 (S (4), S (5), S (6)) + Kt + Wt) with Ghost;
   function Rnd_T2_64 (S : Hash512_T) return U64 is
     (CS0 (S (0)) + Maj64 (S (0), S (1), S (2))) with Ghost;
   function Round512 (S : Hash512_T; Wt, Kt : U64) return Hash512_T is
     (Rnd_T1_64 (S, Wt, Kt) + Rnd_T2_64 (S), S (0), S (1), S (2),
      S (3) + Rnd_T1_64 (S, Wt, Kt), S (4), S (5), S (6))
     with Ghost;

   --  Rounds 0 .. N-1 applied to the initial state S (W from the schedule).
   function Rounds512 (S : Hash512_T; Blk : Byte_Array; N : Natural)
     return Hash512_T is
     (if N = 0 then S
      else Round512 (Rounds512 (S, Blk, N - 1), W_Of_64 (Blk, N - 1),
                     K512 (N - 1)))
     with Ghost, Pre => Blk'Length = 128 and then N <= 80,
          Subprogram_Variant => (Decreases => N);
   pragma Annotate (GNATprove, Hide_Info, "Expression_Function_Body", Rounds512);

   --  Compression: 80 rounds then the feed-forward (FIPS 180-4 §6.4.2 step 4).
   function Compress512_Spec (St : Hash512_T; Blk : Byte_Array) return Hash512_T is
     (St (0) + Rounds512 (St, Blk, 80) (0), St (1) + Rounds512 (St, Blk, 80) (1),
      St (2) + Rounds512 (St, Blk, 80) (2), St (3) + Rounds512 (St, Blk, 80) (3),
      St (4) + Rounds512 (St, Blk, 80) (4), St (5) + Rounds512 (St, Blk, 80) (5),
      St (6) + Rounds512 (St, Blk, 80) (6), St (7) + Rounds512 (St, Blk, 80) (7))
     with Ghost, Pre => Blk'Length = 128;

   procedure Lemma_Rounds512_Step (S : Hash512_T; Blk : Byte_Array; N : Natural)
     with Ghost, Pre  => Blk'Length = 128 and then N in 1 .. 80,
          Post => Rounds512 (S, Blk, N)
                  = Round512 (Rounds512 (S, Blk, N - 1), W_Of_64 (Blk, N - 1),
                              K512 (N - 1))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Rounds512);
   begin
      null;
   end Lemma_Rounds512_Step;

   procedure Lemma_Word512_Cong (B1, B2 : Byte_Array; I : Natural)
     with Ghost,
          Pre => B1'Length = 128 and then B2'Length = 128 and then I < 16
                 and then (for all K in 0 .. 127 =>
                             B1 (B1'First + K) = B2 (B2'First + K)),
          Post => Word_Of_64 (B1, I) = Word_Of_64 (B2, I)
   is
   begin
      null;
   end Lemma_Word512_Cong;

   procedure Lemma_W512_Cong (B1, B2 : Byte_Array; T : Natural)
     with Ghost, Subprogram_Variant => (Decreases => T),
          Pre => B1'Length = 128 and then B2'Length = 128 and then T <= 79
                 and then (for all K in 0 .. 127 =>
                             B1 (B1'First + K) = B2 (B2'First + K)),
          Post => W_Of_64 (B1, T) = W_Of_64 (B2, T)
   is
   begin
      if T < 16 then
         Lemma_Word512_Cong (B1, B2, T);
      else
         Lemma_W512_Cong (B1, B2, T - 2);
         Lemma_W512_Cong (B1, B2, T - 7);
         Lemma_W512_Cong (B1, B2, T - 15);
         Lemma_W512_Cong (B1, B2, T - 16);
      end if;
   end Lemma_W512_Cong;

   procedure Lemma_Rounds512_Cong
     (St : Hash512_T; B1, B2 : Byte_Array; N : Natural)
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre => B1'Length = 128 and then B2'Length = 128 and then N <= 80
                 and then (for all K in 0 .. 127 =>
                             B1 (B1'First + K) = B2 (B2'First + K)),
          Post => Rounds512 (St, B1, N) = Rounds512 (St, B2, N)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Rounds512);
   begin
      if N > 0 then
         Lemma_Rounds512_Cong (St, B1, B2, N - 1);
         Lemma_W512_Cong (B1, B2, N - 1);
         Lemma_Rounds512_Step (St, B1, N);
         Lemma_Rounds512_Step (St, B2, N);
      end if;
   end Lemma_Rounds512_Cong;

   procedure Lemma_Rounds512_St_Cong
     (S1, S2 : Hash512_T; Blk : Byte_Array; N : Natural)
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre => S1 = S2 and then Blk'Length = 128 and then N <= 80,
          Post => Rounds512 (S1, Blk, N) = Rounds512 (S2, Blk, N)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Rounds512);
   begin
      if N > 0 then
         Lemma_Rounds512_St_Cong (S1, S2, Blk, N - 1);
         Lemma_Rounds512_Step (S1, Blk, N);
         Lemma_Rounds512_Step (S2, Blk, N);
      end if;
   end Lemma_Rounds512_St_Cong;

   procedure Lemma_Compress512_Cong (St : Hash512_T; B1, B2 : Byte_Array)
     with Ghost,
          Pre => B1'Length = 128 and then B2'Length = 128
                 and then (for all K in 0 .. 127 =>
                             B1 (B1'First + K) = B2 (B2'First + K)),
          Post => Compress512_Spec (St, B1) = Compress512_Spec (St, B2)
   is
   begin
      Lemma_Rounds512_Cong (St, B1, B2, 80);
   end Lemma_Compress512_Cong;

   --  Round512 is congruent in its state argument (non-recursive aggregate).
   --  Isolating this substitution keeps the refinement bridge a cheap lookup
   --  instead of re-evaluating the heavy U64 round under external prover load.
   procedure Lemma_Round512_Arg_Cong (S1, S2 : Hash512_T; Wt, Kt : U64)
     with Ghost, Pre => S1 = S2,
          Post => Round512 (S1, Wt, Kt) = Round512 (S2, Wt, Kt)
   is
   begin
      pragma Assert (Rnd_T1_64 (S1, Wt, Kt) = Rnd_T1_64 (S2, Wt, Kt));
      pragma Assert (Rnd_T2_64 (S1) = Rnd_T2_64 (S2));
   end Lemma_Round512_Arg_Cong;

   --  One whole refinement step, confined to a small context (both the heavy U64
   --  array equality AND the Prev = Rounds512(St,Blk,I) substitution): a working
   --  state whose 8 components are the FIPS round outputs of Prev is Rounds512 at
   --  I+1.  Keeps Compress512's 80-round loop body light enough for --level=2.
   procedure Lemma_Round512_Refine
     (St, Prev : Hash512_T; Blk : Byte_Array; I : Natural; Res : Hash512_T)
     with Ghost,
          Pre  => Blk'Length = 128 and then I <= 79
                  and then Prev = Rounds512 (St, Blk, I)
                  and then Res (0) = Rnd_T1_64 (Prev, W_Of_64 (Blk, I), K512 (I))
                                     + Rnd_T2_64 (Prev)
                  and then Res (1) = Prev (0) and then Res (2) = Prev (1)
                  and then Res (3) = Prev (2)
                  and then Res (4) = Prev (3)
                                     + Rnd_T1_64 (Prev, W_Of_64 (Blk, I), K512 (I))
                  and then Res (5) = Prev (4) and then Res (6) = Prev (5)
                  and then Res (7) = Prev (6),
          Post => Res = Rounds512 (St, Blk, I + 1)
   is
      --  R named (and evaluated) once, with the schedule/constant terms VERBATIM
      --  as in Lemma_Rounds512_Step's RHS, so the final bridge needs only the
      --  single Prev = Rounds512(St,Blk,I) substitution.
      R : constant Hash512_T := Round512 (Prev, W_Of_64 (Blk, I), K512 (I));
   begin
      --  Split the heavy 8-U64 array equality into per-component facts (each one
      --  tap, light) before the extensional close -- keeps the VC well under the
      --  --level=2 budget so the proof is robust under external prover load.
      pragma Assert
        (R (0) = Rnd_T1_64 (Prev, W_Of_64 (Blk, I), K512 (I)) + Rnd_T2_64 (Prev));
      pragma Assert (R (1) = Prev (0) and then R (2) = Prev (1)
                     and then R (3) = Prev (2));
      pragma Assert
        (R (4) = Prev (3) + Rnd_T1_64 (Prev, W_Of_64 (Blk, I), K512 (I)));
      pragma Assert (R (5) = Prev (4) and then R (6) = Prev (5)
                     and then R (7) = Prev (6));
      pragma Assert (Res = R);
      Lemma_Rounds512_Step (St, Blk, I + 1);
      Lemma_Round512_Arg_Cong
        (Prev, Rounds512 (St, Blk, I), W_Of_64 (Blk, I), K512 (I));
      pragma Assert (R = Rounds512 (St, Blk, I + 1));
   end Lemma_Round512_Refine;

   procedure Compress512 (St : in out Hash512_T; Blk : Byte_Array)
     with Pre  => Blk'Length = 128,
          Post => St = Compress512_Spec (St'Old, Blk)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Rounds512);
      W : Sched512_T := (others => 0);
      A, B, C, D, E, F, G, Hh : U64;
      T1, T2 : U64;
      P : Natural;
      Prev : Hash512_T with Ghost;   --  round-entry state (for the refinement)
      St0  : constant Hash512_T := St with Ghost;   --  = St'Old
   begin
      for I in 0 .. 15 loop
         P := Blk'First + I * 8;
         W (I) := Shift_Left (U64 (Blk (P)),     56)
              or  Shift_Left (U64 (Blk (P + 1)), 48)
              or  Shift_Left (U64 (Blk (P + 2)), 40)
              or  Shift_Left (U64 (Blk (P + 3)), 32)
              or  Shift_Left (U64 (Blk (P + 4)), 24)
              or  Shift_Left (U64 (Blk (P + 5)), 16)
              or  Shift_Left (U64 (Blk (P + 6)), 8)
              or             U64 (Blk (P + 7));
         pragma Loop_Invariant (for all J in 0 .. I => W (J) = W_Of_64 (Blk, J));
      end loop;
      for I in 16 .. 79 loop
         W (I) := LS1 (W (I - 2)) + W (I - 7) + LS0 (W (I - 15)) + W (I - 16);
         pragma Assert (W (I - 2)  = W_Of_64 (Blk, I - 2));
         pragma Assert (W (I - 7)  = W_Of_64 (Blk, I - 7));
         pragma Assert (W (I - 15) = W_Of_64 (Blk, I - 15));
         pragma Assert (W (I - 16) = W_Of_64 (Blk, I - 16));
         pragma Assert (W (I) = W_Of_64 (Blk, I));
         pragma Loop_Invariant (for all J in 0 .. I => W (J) = W_Of_64 (Blk, J));
      end loop;

      A := St (0); B := St (1); C := St (2); D := St (3);
      E := St (4); F := St (5); G := St (6); Hh := St (7);
      pragma Assert (Hash512_T'(A, B, C, D, E, F, G, Hh) = Rounds512 (St, Blk, 0));

      for I in 0 .. 79 loop
         Prev := Hash512_T'(A, B, C, D, E, F, G, Hh);   --  = Rounds512(St,Blk,I)
         pragma Assert (Prev = Rounds512 (St, Blk, I));
         pragma Assert (W (I) = W_Of_64 (Blk, I));
         T1 := Hh + CS1 (E) + Ch64 (E, F, G) + K512 (I) + W (I);
         T2 := CS0 (A) + Maj64 (A, B, C);
         Hh := G; G := F; F := E; E := D + T1;
         D := C; C := B; B := A; A := T1 + T2;
         pragma Assert (T1 = Rnd_T1_64 (Prev, W (I), K512 (I)));
         pragma Assert (T2 = Rnd_T2_64 (Prev));
         --  Confine the whole heavy U64 refinement step to the lemma; the loop
         --  body and its invariant stay light enough for --level=2.
         Lemma_Round512_Refine
           (St, Prev, Blk, I, Hash512_T'(A, B, C, D, E, F, G, Hh));
         pragma Assert
           (Hash512_T'(A, B, C, D, E, F, G, Hh) = Rounds512 (St, Blk, I + 1));
         pragma Loop_Invariant
           (Hash512_T'(A, B, C, D, E, F, G, Hh) = Rounds512 (St, Blk, I + 1));
      end loop;
      pragma Assert
        (Hash512_T'(A, B, C, D, E, F, G, Hh) = Rounds512 (St0, Blk, 80));

      St (0) := St (0) + A; St (1) := St (1) + B;
      St (2) := St (2) + C; St (3) := St (3) + D;
      St (4) := St (4) + E; St (5) := St (5) + F;
      St (6) := St (6) + G; St (7) := St (7) + Hh;
      pragma Assert (St (0) = St0 (0) + Rounds512 (St0, Blk, 80) (0));
      pragma Assert (St (1) = St0 (1) + Rounds512 (St0, Blk, 80) (1));
      pragma Assert (St (2) = St0 (2) + Rounds512 (St0, Blk, 80) (2));
      pragma Assert (St (3) = St0 (3) + Rounds512 (St0, Blk, 80) (3));
      pragma Assert (St (4) = St0 (4) + Rounds512 (St0, Blk, 80) (4));
      pragma Assert (St (5) = St0 (5) + Rounds512 (St0, Blk, 80) (5));
      pragma Assert (St (6) = St0 (6) + Rounds512 (St0, Blk, 80) (6));
      pragma Assert (St (7) = St0 (7) + Rounds512 (St0, Blk, 80) (7));
      --  Per-component against the spec aggregate, then the whole-state Post.
      pragma Assert (St (0) = Compress512_Spec (St0, Blk) (0));
      pragma Assert (St (1) = Compress512_Spec (St0, Blk) (1));
      pragma Assert (St (2) = Compress512_Spec (St0, Blk) (2));
      pragma Assert (St (3) = Compress512_Spec (St0, Blk) (3));
      pragma Assert (St (4) = Compress512_Spec (St0, Blk) (4));
      pragma Assert (St (5) = Compress512_Spec (St0, Blk) (5));
      pragma Assert (St (6) = Compress512_Spec (St0, Blk) (6));
      pragma Assert (St (7) = Compress512_Spec (St0, Blk) (7));
   end Compress512;

   --------------------------------------------------------------------------
   --  SHA-512 padding + hash model (FIPS 180-4 §5.1.2 / §6.4) -- the direct
   --  128-byte-block analogue of the SHA-256 model above.  Padding appends the
   --  0x80 marker, zero fill, then a 128-bit big-endian length.  Since
   --  Input'Length <= Max_Length = 2**28, the bit length fits in the low 64
   --  bits, so the high 8 of the 16 length bytes are zero -- the Pad_Len_128 - 8
   --  length window then coincides with the SHA-256 formula.
   --------------------------------------------------------------------------

   function Pad_Len_128 (L : Natural) return Natural is
     (((L + 17 + 127) / 128) * 128) with Ghost, Pre => L <= Max_Length;

   function N_Blocks_128 (L : Natural) return Natural is
     (Pad_Len_128 (L) / 128) with Ghost, Pre => L <= Max_Length;

   function Padded_Byte_128 (Input : Byte_Array; I : Natural) return Byte is
     (if I < Input'Length then Input (Input'First + I)
      elsif I = Input'Length then 16#80#
      elsif I < Pad_Len_128 (Input'Length) - 8 then 0
      else Byte (Shift_Right (U64 (Input'Length) * 8,
                              (Pad_Len_128 (Input'Length) - 1 - I) * 8) and 16#FF#))
     with Ghost, Pre => Input'Length <= Max_Length
                        and then I < Pad_Len_128 (Input'Length);

   function Padded_Block_128 (Input : Byte_Array; B : Natural) return Byte_Array
     with Ghost, Pre  => Input'Length <= Max_Length
                         and then B < N_Blocks_128 (Input'Length),
          Post => Padded_Block_128'Result'First = 1
                  and then Padded_Block_128'Result'Last = 128
                  and then (for all J in 0 .. 127 =>
                              Padded_Block_128'Result (1 + J)
                              = Padded_Byte_128 (Input, B * 128 + J));

   function Padded_Block_128 (Input : Byte_Array; B : Natural) return Byte_Array
   is
      R : Byte_Array (1 .. 128) := (others => 0);
   begin
      for J in 0 .. 127 loop
         R (1 + J) := Padded_Byte_128 (Input, B * 128 + J);
         pragma Loop_Invariant
           (for all K in 0 .. J => R (1 + K) = Padded_Byte_128 (Input, B * 128 + K));
      end loop;
      return R;
   end Padded_Block_128;

   function Hash512_Fold (Init : Hash512_T; Input : Byte_Array; N : Natural)
     return Hash512_T is
     (if N = 0 then Init
      else Compress512_Spec (Hash512_Fold (Init, Input, N - 1),
                             Padded_Block_128 (Input, N - 1)))
     with Ghost, Pre => Input'Length <= Max_Length
                        and then N <= N_Blocks_128 (Input'Length),
          Subprogram_Variant => (Decreases => N);
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Hash512_Fold);

   --  The i-th byte of the digest: big-endian encoding of the 64-bit words.
   function Digest_Byte_64 (St : Hash512_T; I : Natural) return Byte is
     (Byte (Shift_Right (St (I / 8), (7 - I mod 8) * 8) and 16#FF#))
     with Ghost, Pre => I < 64;

   --  Definitional unfold of Hash512_Fold at a fresh index N.
   procedure Lemma_Hash512_Fold_Step
     (Init : Hash512_T; Input : Byte_Array; N : Natural)
     with Ghost, Pre => Input'Length <= Max_Length
                        and then N in 1 .. N_Blocks_128 (Input'Length),
          Post => Hash512_Fold (Init, Input, N)
                  = Compress512_Spec (Hash512_Fold (Init, Input, N - 1),
                                      Padded_Block_128 (Input, N - 1))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Hash512_Fold);
   begin
      null;
   end Lemma_Hash512_Fold_Step;

   procedure Lemma_Hash512_Fold_Zero (Init : Hash512_T; Input : Byte_Array)
     with Ghost, Pre => Input'Length <= Max_Length,
          Post => Hash512_Fold (Init, Input, 0) = Init
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Hash512_Fold);
   begin
      null;
   end Lemma_Hash512_Fold_Zero;

   --  A full input block's padded bytes are just the input bytes.
   procedure Lemma_Full_Block_Match_128 (Input : Byte_Array; Pos : Natural)
     with Ghost,
          Pre => Input'Length <= Max_Length and then Pos <= Max_Length
                 and then Pos mod 128 = 0 and then Pos + 128 <= Input'Length,
          Post => (for all J in 0 .. 127 =>
                     Padded_Byte_128 (Input, Pos + J)
                     = Input (Input'First + Pos + J))
   is
   begin
      null;
   end Lemma_Full_Block_Match_128;

   --  A 128-byte array whose bytes equal block B's padded bytes IS that block.
   procedure Lemma_Block_Eq_128
     (Input : Byte_Array; Blk : Byte_Array; B : Natural)
     with Ghost,
          Pre => Input'Length <= Max_Length
                 and then B < N_Blocks_128 (Input'Length)
                 and then Blk'First = 1 and then Blk'Last = 128
                 and then (for all J in 0 .. 127 =>
                             Blk (1 + J) = Padded_Byte_128 (Input, B * 128 + J)),
          Post => Blk = Padded_Block_128 (Input, B)
   is
      PB : constant Byte_Array := Padded_Block_128 (Input, B);
   begin
      for J in 0 .. 127 loop
         pragma Assert (Blk (1 + J) = PB (1 + J));
         pragma Loop_Invariant
           (for all I in 1 .. 1 + J => Blk (I) = PB (I));
      end loop;
   end Lemma_Block_Eq_128;

   --  One absorb step: folding a known padded block advances Hash512_Fold once.
   procedure Lemma_Absorb_512_Step
     (Init, St : Hash512_T; Input : Byte_Array; B : Natural; Blk : Byte_Array)
     with Ghost,
          Pre => Input'Length <= Max_Length
                 and then B < N_Blocks_128 (Input'Length)
                 and then Blk'Length = 128
                 and then St = Hash512_Fold (Init, Input, B)
                 and then Blk = Padded_Block_128 (Input, B),
          Post => Compress512_Spec (St, Blk) = Hash512_Fold (Init, Input, B + 1)
   is
   begin
      Lemma_Hash512_Fold_Step (Init, Input, B + 1);
      Lemma_Rounds512_St_Cong (St, Hash512_Fold (Init, Input, B), Blk, 80);
      Lemma_Rounds512_Cong
        (Hash512_Fold (Init, Input, B), Blk, Padded_Block_128 (Input, B), 80);
      pragma Assert
        (Rounds512 (St, Blk, 80)
         = Rounds512 (Hash512_Fold (Init, Input, B),
                      Padded_Block_128 (Input, B), 80));
      pragma Assert
        (Compress512_Spec (St, Blk)
         = Compress512_Spec (Hash512_Fold (Init, Input, B),
                             Padded_Block_128 (Input, B)));
   end Lemma_Absorb_512_Step;

   --  The first final block (Tail 1..128) matches padded block FB.  The Pre
   --  records exactly what Hash512_Run constructs into Tail.
   procedure Lemma_Tail1_Match_128
     (Input, Tail : Byte_Array; Pos, Rem_Len : Natural; BitLen : U64;
      Two_Blocks : Boolean)
     with Ghost,
          Pre => Input'Length <= Max_Length
                 and then Tail'First = 1 and then Tail'Last = 256
                 and then Pos mod 128 = 0 and then Pos <= Input'Length
                 and then Rem_Len = Input'Length - Pos and then Rem_Len <= 127
                 and then BitLen = U64 (Input'Length) * 8
                 and then Two_Blocks = (Rem_Len >= 112)
                 and then (for all K in 0 .. Rem_Len - 1 =>
                             Tail (1 + K) = Input (Input'First + Pos + K))
                 and then Tail (Rem_Len + 1) = 16#80#
                 and then (if not Two_Blocks then
                             (for all K in Rem_Len + 1 .. 119 => Tail (1 + K) = 0))
                 and then (if not Two_Blocks then
                             (for all K in 0 .. 7 => Tail (121 + K)
                              = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#)))
                 and then (if Two_Blocks then
                             (for all K in Rem_Len + 1 .. 127 => Tail (1 + K) = 0)),
          Post => (for all J in 0 .. 127 =>
                     Tail (1 + J) = Padded_Byte_128 (Input, Pos + J))
   is
      PL : Natural with Ghost;
   begin
      if not Two_Blocks then
         pragma Assert
           (Pos + 128 <= Input'Length + 144
            and then Input'Length + 144 < Pos + 256);
         PL := Pos + 128;
      else
         pragma Assert
           (Pos + 256 <= Input'Length + 144
            and then Input'Length + 144 < Pos + 384);
         PL := Pos + 256;
      end if;
      pragma Assert (Pad_Len_128 (Input'Length) = PL);
      for J in 0 .. 127 loop
         if J < Rem_Len then
            pragma Assert (Pos + J < Input'Length);                 --  input
         elsif J = Rem_Len then
            pragma Assert (Pos + J = Input'Length);                 --  0x80
         elsif Pos + J < PL - 8 then
            pragma Assert (Pos + J > Input'Length);                 --  zero
         else                                                       --  length
            pragma Assert (Pos + J >= PL - 8 and then Pos + J < PL);
            pragma Assert (not Two_Blocks and then J in 120 .. 127);
            pragma Assert
              (Padded_Byte_128 (Input, Pos + J)
               = Byte (Shift_Right (BitLen, (7 - (J - 120)) * 8) and 16#FF#));
         end if;
         pragma Loop_Invariant
           (for all K in 0 .. J =>
              Tail (1 + K) = Padded_Byte_128 (Input, Pos + K));
      end loop;
   end Lemma_Tail1_Match_128;

   --  The second final block (Tail 129..256) matches padded block FB+1
   --  (two-block case: the length field lands wholly in this block).
   procedure Lemma_Tail2_Match_128
     (Input, Tail : Byte_Array; Pos, Rem_Len : Natural; BitLen : U64)
     with Ghost,
          Pre => Input'Length <= Max_Length
                 and then Tail'First = 1 and then Tail'Last = 256
                 and then Pos mod 128 = 0 and then Pos <= Input'Length
                 and then Rem_Len = Input'Length - Pos
                 and then Rem_Len in 112 .. 127
                 and then BitLen = U64 (Input'Length) * 8
                 and then (for all K in 0 .. 119 => Tail (129 + K) = 0)
                 and then (for all K in 0 .. 7 => Tail (249 + K)
                            = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#)),
          Post => (for all J in 0 .. 127 =>
                     Tail (129 + J) = Padded_Byte_128 (Input, Pos + 128 + J))
   is
   begin
      pragma Assert
        (Pos + 256 <= Input'Length + 144
         and then Input'Length + 144 < Pos + 384);
      pragma Assert (Pad_Len_128 (Input'Length) = Pos + 256);
      for J in 0 .. 127 loop
         if J <= 119 then                                           --  zero
            pragma Assert
              (Pos + 128 + J > Input'Length
               and then Pos + 128 + J < Pos + 248);
         else                                                       --  length
            pragma Assert
              (Pos + 128 + J >= Pos + 248 and then Pos + 128 + J < Pos + 256);
            pragma Assert
              (Padded_Byte_128 (Input, Pos + 128 + J)
               = Byte (Shift_Right (BitLen, (7 - (J - 120)) * 8) and 16#FF#));
         end if;
         pragma Loop_Invariant
           (for all K in 0 .. J =>
              Tail (129 + K) = Padded_Byte_128 (Input, Pos + 128 + K));
      end loop;
   end Lemma_Tail2_Match_128;

   --  Equal-state, equal-bytes => equal byte at each digest position (null-body
   --  extensional lemma; mirrors Lemma_Digest256).
   procedure Lemma_Digest512 (St : Hash512_T; Dig : Byte_Array)
     with Ghost,
          Pre => Dig'First = 1 and then Dig'Last = 64
                 and then (for all I in 0 .. 7 =>
                   Dig (1 + I * 8) = Byte (Shift_Right (St (I), 56) and 16#FF#)
                   and then Dig (2 + I * 8) =
                     Byte (Shift_Right (St (I), 48) and 16#FF#)
                   and then Dig (3 + I * 8) =
                     Byte (Shift_Right (St (I), 40) and 16#FF#)
                   and then Dig (4 + I * 8) =
                     Byte (Shift_Right (St (I), 32) and 16#FF#)
                   and then Dig (5 + I * 8) =
                     Byte (Shift_Right (St (I), 24) and 16#FF#)
                   and then Dig (6 + I * 8) =
                     Byte (Shift_Right (St (I), 16) and 16#FF#)
                   and then Dig (7 + I * 8) =
                     Byte (Shift_Right (St (I), 8) and 16#FF#)
                   and then Dig (8 + I * 8) = Byte (St (I) and 16#FF#)),
          Post => (for all K in 0 .. 63 => Dig (1 + K) = Digest_Byte_64 (St, K))
   is
   begin
      null;
   end Lemma_Digest512;

   --  Isolated big-endian digest encoding (tight context, no Hash512_Fold).
   procedure Encode_Digest_512 (St : Hash512_T; Output : out Byte_Array)
     with Pre  => Output'Length in 28 | 32 | 48 | 64,
          Post => (for all I in 0 .. Output'Length - 1 =>
                     Output (Output'First + I) = Digest_Byte_64 (St, I))
   is
      Dig : Byte_Array (1 .. 64) := (others => 0);
   begin
      Output := (others => 0);   --  full init (flow analysis is index-insensitive)
      for I in 0 .. 7 loop
         Dig (1 + I * 8) := Byte (Shift_Right (St (I), 56) and 16#FF#);
         Dig (2 + I * 8) := Byte (Shift_Right (St (I), 48) and 16#FF#);
         Dig (3 + I * 8) := Byte (Shift_Right (St (I), 40) and 16#FF#);
         Dig (4 + I * 8) := Byte (Shift_Right (St (I), 32) and 16#FF#);
         Dig (5 + I * 8) := Byte (Shift_Right (St (I), 24) and 16#FF#);
         Dig (6 + I * 8) := Byte (Shift_Right (St (I), 16) and 16#FF#);
         Dig (7 + I * 8) := Byte (Shift_Right (St (I), 8)  and 16#FF#);
         Dig (8 + I * 8) := Byte (St (I) and 16#FF#);
         pragma Loop_Invariant
           (for all K in 0 .. I =>
              Dig (1 + K * 8) = Byte (Shift_Right (St (K), 56) and 16#FF#)
              and then Dig (2 + K * 8) = Byte (Shift_Right (St (K), 48) and 16#FF#)
              and then Dig (3 + K * 8) = Byte (Shift_Right (St (K), 40) and 16#FF#)
              and then Dig (4 + K * 8) = Byte (Shift_Right (St (K), 32) and 16#FF#)
              and then Dig (5 + K * 8) = Byte (Shift_Right (St (K), 24) and 16#FF#)
              and then Dig (6 + K * 8) = Byte (Shift_Right (St (K), 16) and 16#FF#)
              and then Dig (7 + K * 8) = Byte (Shift_Right (St (K), 8) and 16#FF#)
              and then Dig (8 + K * 8) = Byte (St (K) and 16#FF#));
      end loop;
      Lemma_Digest512 (St, Dig);
      for I in 0 .. Output'Length - 1 loop
         Output (Output'First + I) := Dig (1 + I);
         pragma Loop_Invariant
           (for all K in 0 .. I =>
              Output (Output'First + K) = Digest_Byte_64 (St, K));
      end loop;
   end Encode_Digest_512;

   procedure Hash512_Run
     (Input : Byte_Array; Init : Hash512_T; Output : out Byte_Array)
     with Pre => Input'Length <= Max_Length
                 and then Output'Length in 28 | 32 | 48 | 64,
          Post => (for all I in 0 .. Output'Length - 1 =>
                     Output (Output'First + I)
                     = Digest_Byte_64
                         (Hash512_Fold (Init, Input, N_Blocks_128 (Input'Length)),
                          I))
   is
      St   : Hash512_T := Init;
      Len  : constant Natural := Input'Length;
      Pos  : Natural := 0;
      Rem_Len : Natural;
      Blk  : Byte_Array (1 .. 128) := (others => 0);
      Tail : Byte_Array (1 .. 256) := (others => 0);
      BitLen : U64;
      LP   : Natural;
      Two_Blocks : Boolean;
      FB   : Natural;                       --  number of full input blocks
   begin
      Lemma_Hash512_Fold_Zero (Init, Input);   --  Hash512_Fold(...,0) = Init = St
      --  Absorb full 128-byte blocks straight from the input.
      while Len - Pos >= 128 loop
         pragma Loop_Invariant (Pos mod 128 = 0 and then Pos <= Len);
         pragma Loop_Invariant (Pos / 128 < N_Blocks_128 (Len));
         pragma Loop_Invariant (St = Hash512_Fold (Init, Input, Pos / 128));
         pragma Loop_Variant (Decreases => Len - Pos);
         for J in 0 .. 127 loop
            Blk (1 + J) := Input (Input'First + Pos + J);
            pragma Loop_Invariant
              (for all K in 0 .. J =>
                 Blk (1 + K) = Input (Input'First + Pos + K));
         end loop;
         pragma Assert (Pos / 128 * 128 = Pos);
         Lemma_Full_Block_Match_128 (Input, Pos);
         pragma Assert
           (for all J in 0 .. 127 =>
              Blk (1 + J) = Padded_Byte_128 (Input, Pos + J));
         Lemma_Block_Eq_128 (Input, Blk, Pos / 128);
         Lemma_Absorb_512_Step (Init, St, Input, Pos / 128, Blk);
         Compress512 (St, Blk);
         Pos := Pos + 128;
      end loop;

      FB := Pos / 128;
      Rem_Len := Len - Pos;            --  0 .. 127
      pragma Assert (Pos = FB * 128 and then Rem_Len <= 127);
      pragma Assert (St = Hash512_Fold (Init, Input, FB));

      --  Tail bytes (input remainder), then the 0x80 marker.
      for I in 0 .. Rem_Len - 1 loop
         Tail (1 + I) := Input (Input'First + Pos + I);
         pragma Loop_Invariant
           (for all K in 0 .. I => Tail (1 + K) = Input (Input'First + Pos + K));
         pragma Loop_Invariant (for all J in I + 2 .. 256 => Tail (J) = 0);
      end loop;
      pragma Assert
        (for all K in 0 .. Rem_Len - 1 =>
           Tail (1 + K) = Input (Input'First + Pos + K));
      pragma Assert (for all J in Rem_Len + 1 .. 256 => Tail (J) = 0);
      Tail (Rem_Len + 1) := 16#80#;
      pragma Assert (for all J in Rem_Len + 2 .. 256 => Tail (J) = 0);

      --  Bit length fits in the low 64 bits (Len <= 2**28); high 64 stay zero.
      BitLen := U64 (Len) * 8;
      if Rem_Len <= 111 then
         Two_Blocks := False; LP := 120;    --  length low half in bytes 121 .. 128
         pragma Assert
           ((FB + 1) * 128 <= Len + 144 and then Len + 144 < (FB + 2) * 128);
         pragma Assert (Pad_Len_128 (Len) = (FB + 1) * 128);
         pragma Assert (N_Blocks_128 (Len) = FB + 1);
      else
         Two_Blocks := True;  LP := 248;    --  length low half in bytes 249 .. 256
         pragma Assert
           ((FB + 2) * 128 <= Len + 144 and then Len + 144 < (FB + 3) * 128);
         pragma Assert (Pad_Len_128 (Len) = (FB + 2) * 128);
         pragma Assert (N_Blocks_128 (Len) = FB + 2);
      end if;

      --  64-bit big-endian length in the low 8 of the 16 length bytes, framed
      --  against the surrounding zeros; then establish (about Tail only) the
      --  block-local facts the match lemmas need, before Tail0 leaves scope.
      declare
         Tail0 : constant Byte_Array (1 .. 256) := Tail with Ghost;
      begin
         pragma Assert
           (for all K in 0 .. Rem_Len - 1 =>
              Tail0 (1 + K) = Input (Input'First + Pos + K));
         pragma Assert (Tail0 (Rem_Len + 1) = 16#80#);
         pragma Assert (for all J in Rem_Len + 2 .. 256 => Tail0 (J) = 0);
         for J in 0 .. 7 loop
            Tail (LP + 1 + J) :=
              Byte (Shift_Right (BitLen, (7 - J) * 8) and 16#FF#);
            pragma Loop_Invariant
              (for all K in 0 .. J =>
                 Tail (LP + 1 + K)
                 = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#));
            pragma Loop_Invariant
              (for all K in 1 .. 256 =>
                 (if K < LP + 1 or else K > LP + 1 + J then Tail (K) = Tail0 (K)));
         end loop;
         --  Below the length window everything is unchanged from Tail0.
         pragma Assert (for all K in 1 .. LP => Tail (K) = Tail0 (K));
         pragma Assert
           (for all K in 0 .. Rem_Len - 1 =>
              Tail (1 + K) = Input (Input'First + Pos + K));
         pragma Assert (Tail (Rem_Len + 1) = 16#80#);
         if not Two_Blocks then
            pragma Assert (for all K in Rem_Len + 1 .. 119 => Tail (1 + K) = 0);
            pragma Assert
              (for all K in 0 .. 7 =>
                 Tail (121 + K)
                 = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#));
         else
            pragma Assert (for all K in Rem_Len + 1 .. 127 => Tail (1 + K) = 0);
            pragma Assert (for all K in 0 .. 119 => Tail0 (129 + K) = 0);
            pragma Assert (for all K in 0 .. 119 => Tail (129 + K) = 0);
            pragma Assert
              (for all K in 0 .. 7 =>
                 Tail (249 + K)
                 = Byte (Shift_Right (BitLen, (7 - K) * 8) and 16#FF#));
         end if;
      end;

      --  Block FB matches the first final padded block.
      Lemma_Tail1_Match_128 (Input, Tail, Pos, Rem_Len, BitLen, Two_Blocks);
      Lemma_Block_Eq_128 (Input, Tail (1 .. 128), FB);
      Lemma_Absorb_512_Step (Init, St, Input, FB, Tail (1 .. 128));
      Compress512 (St, Tail (1 .. 128));
      pragma Assert (St = Hash512_Fold (Init, Input, FB + 1));

      if Two_Blocks then
         Lemma_Tail2_Match_128 (Input, Tail, Pos, Rem_Len, BitLen);
         pragma Assert
           (for all K in 0 .. 127 =>
              Tail (129 .. 256) (Tail (129 .. 256)'First + K)
              = Padded_Block_128 (Input, FB + 1)
                  (Padded_Block_128 (Input, FB + 1)'First + K));
         Lemma_Compress512_Cong
           (St, Tail (129 .. 256), Padded_Block_128 (Input, FB + 1));
         Lemma_Absorb_512_Step
           (Init, St, Input, FB + 1, Padded_Block_128 (Input, FB + 1));
         Compress512 (St, Tail (129 .. 256));
         pragma Assert (St = Hash512_Fold (Init, Input, FB + 2));
      end if;
      pragma Assert (St = Hash512_Fold (Init, Input, N_Blocks_128 (Len)));

      --  Big-endian digest of the final state (isolated, tight context).
      Encode_Digest_512 (St, Output);
      pragma Assert
        (for all I in 0 .. 63 =>
           Digest_Byte_64 (St, I)
           = Digest_Byte_64
               (Hash512_Fold (Init, Input, N_Blocks_128 (Input'Length)), I));
   end Hash512_Run;

   --  Completions of the spec-declared SHA-512-family digests: the big-endian
   --  digest of the folded state under each parameter set's IV, truncated.
   function Sha512_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 64 =>
         Digest_Byte_64
           (Hash512_Fold (IV512, Input, N_Blocks_128 (Input'Length)), I - 1)]);

   function Sha384_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 48 =>
         Digest_Byte_64
           (Hash512_Fold (IV384, Input, N_Blocks_128 (Input'Length)), I - 1)]);

   function Sha512_224_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 28 =>
         Digest_Byte_64
           (Hash512_Fold (IV512_224, Input, N_Blocks_128 (Input'Length)), I - 1)]);

   function Sha512_256_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 32 =>
         Digest_Byte_64
           (Hash512_Fold (IV512_256, Input, N_Blocks_128 (Input'Length)), I - 1)]);

   --------------------------------------------------------------------------
   --  Public entry points.
   --------------------------------------------------------------------------

   procedure SHA224 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Hash256_Run (Input, IV224, Output);
   end SHA224;

   procedure SHA256 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Hash256_Run (Input, IV256, Output);
   end SHA256;

   procedure SHA384 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Hash512_Run (Input, IV384, Output);
   end SHA384;

   procedure SHA512 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Hash512_Run (Input, IV512, Output);
   end SHA512;

   procedure SHA512_224 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Hash512_Run (Input, IV512_224, Output);
   end SHA512_224;

   procedure SHA512_256 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Hash512_Run (Input, IV512_256, Output);
   end SHA512_256;

end SPARK.Crypto.SHA2;
