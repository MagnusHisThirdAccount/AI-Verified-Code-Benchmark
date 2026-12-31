with Interfaces; use Interfaces;

package body SPARK.Crypto.SHA3
  with SPARK_Mode => On
is
   use type Interfaces.Unsigned_64;

   subtype U64 is Interfaces.Unsigned_64;
   subtype Coord is Natural range 0 .. 4;

   --  State: 5x5 lanes of 64 bits.  Lane (x,y) sits at byte offset 8*(x+5*y).
   type State is array (Coord, Coord) of U64;

   subtype Rate_Range is Positive range 1 .. 168;

   --  Keccak-f[1600] round constants (FIPS 202, Appendix).
   type RC_Table is array (0 .. 23) of U64;
   RC : constant RC_Table :=
     (16#0000000000000001#, 16#0000000000008082#, 16#800000000000808A#,
      16#8000000080008000#, 16#000000000000808B#, 16#0000000080000001#,
      16#8000000080008081#, 16#8000000000008009#, 16#000000000000008A#,
      16#0000000000000088#, 16#0000000080008009#, 16#000000008000000A#,
      16#000000008000808B#, 16#800000000000008B#, 16#8000000000008089#,
      16#8000000000008003#, 16#8000000000008002#, 16#8000000000000080#,
      16#000000000000800A#, 16#800000008000000A#, 16#8000000080008081#,
      16#8000000000008080#, 16#0000000080000001#, 16#8000000080008008#);

   --  Rotation offsets r[x][y] (rho step).
   type Offset_Table is array (Coord, Coord) of Natural;
   Offset : constant Offset_Table :=
     (0 => (0, 36, 3, 41, 18),
      1 => (1, 44, 10, 45, 2),
      2 => (62, 6, 43, 15, 61),
      3 => (28, 55, 25, 21, 56),
      4 => (27, 20, 39, 8, 14));

   --------------------------------------------------------------------------
   --  Functional FIPS 202 model of Keccak-p[1600,24] (for proving Permute).
   --  Each lane holds A[x,y,0..63] little-endian, so every U64 op below is the
   --  per-z bit operation of FIPS 202 §3.2 applied in parallel across z.
   --------------------------------------------------------------------------

   --  theta (FIPS 202 §3.2.1): column parities C[x], D[x] = C[x-1] xor rot(C[x+1],1)
   function Parity (A : State; X : Coord) return U64 is
     (A (X, 0) xor A (X, 1) xor A (X, 2) xor A (X, 3) xor A (X, 4)) with Ghost;
   function Theta_D (A : State; X : Coord) return U64 is
     (Parity (A, (X + 4) mod 5) xor Rotate_Left (Parity (A, (X + 1) mod 5), 1))
     with Ghost;
   function Theta_S (A : State) return State is
     ([for X in Coord => [for Y in Coord => A (X, Y) xor Theta_D (A, X)]])
     with Ghost;

   --  rho + pi (FIPS 202 §3.2.2 + §3.2.3): A'[x,y] = rot(A[(x+3y) mod 5, x],
   --  r[(x+3y) mod 5, x]) -- pi's lane map composed with rho's per-lane rotation.
   function RhoPi_S (A : State) return State is
     ([for X in Coord =>
         [for Y in Coord =>
            Rotate_Left (A ((X + 3 * Y) mod 5, X), Offset ((X + 3 * Y) mod 5, X))]])
     with Ghost;

   --  chi (FIPS 202 §3.2.4)
   function Chi_S (A : State) return State is
     ([for X in Coord =>
         [for Y in Coord =>
            A (X, Y) xor ((not A ((X + 1) mod 5, Y)) and A ((X + 2) mod 5, Y))]])
     with Ghost;

   --  iota (FIPS 202 §3.2.5): only lane (0,0) is xored with the round constant.
   function Iota_S (A : State; R : Natural) return State is
     ([for X in Coord =>
         [for Y in Coord =>
            (if X = 0 and then Y = 0 then A (0, 0) xor RC (R) else A (X, Y))]])
     with Ghost, Pre => R in RC'Range;

   --  One Keccak-p round, then the 0..N-1 fold.
   function Round_S (A : State; R : Natural) return State is
     (Iota_S (Chi_S (RhoPi_S (Theta_S (A))), R))
     with Ghost, Pre => R in RC'Range;

   function Permute_Fold (A : State; N : Natural) return State is
     (if N = 0 then A else Round_S (Permute_Fold (A, N - 1), N - 1))
     with Ghost, Pre => N <= 24, Subprogram_Variant => (Decreases => N);
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Permute_Fold);

   function Permute_Spec (A : State) return State is (Permute_Fold (A, 24))
     with Ghost;

   --  Definitional unfold of Permute_Fold at a fresh index N.
   procedure Lemma_Fold_Step (A : State; N : Natural)
     with Ghost, Pre => N in 1 .. 24,
          Post => Permute_Fold (A, N)
                  = Round_S (Permute_Fold (A, N - 1), N - 1)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Permute_Fold);
   begin
      null;
   end Lemma_Fold_Step;

   procedure Lemma_Fold_Zero (A : State)
     with Ghost, Post => Permute_Fold (A, 0) = A
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Permute_Fold);
   begin
      null;
   end Lemma_Fold_Zero;

   --------------------------------------------------------------------------
   --  The five step mappings, each proved to compute its FIPS 202 model.
   --------------------------------------------------------------------------

   procedure Theta (S : in out State)
     with Post => S = Theta_S (S'Old)
   is
      S0 : constant State := S with Ghost;
      --  Fully overwritten before use; zero-init so flow analysis (which is
      --  index-insensitive over the fill loops) sees complete initialization.
      C  : array (Coord) of U64 := (others => 0);
      D  : array (Coord) of U64 := (others => 0);
   begin
      for X in Coord loop
         C (X) := S (X, 0) xor S (X, 1) xor S (X, 2) xor S (X, 3) xor S (X, 4);
         pragma Loop_Invariant (for all K in 0 .. X => C (K) = Parity (S0, K));
      end loop;
      for X in Coord loop
         D (X) := C ((X + 4) mod 5) xor Rotate_Left (C ((X + 1) mod 5), 1);
         pragma Loop_Invariant (for all K in 0 .. X => D (K) = Theta_D (S0, K));
      end loop;
      for X in Coord loop
         for Y in Coord loop
            S (X, Y) := S (X, Y) xor D (X);
            pragma Loop_Invariant
              (for all XX in Coord =>
                 (for all YY in Coord =>
                    (if XX < X or else (XX = X and then YY <= Y)
                     then S (XX, YY) = (S0 (XX, YY) xor Theta_D (S0, XX))
                     else S (XX, YY) = S0 (XX, YY))));
         end loop;
         pragma Loop_Invariant
           (for all XX in Coord =>
              (for all YY in Coord =>
                 (if XX <= X
                  then S (XX, YY) = (S0 (XX, YY) xor Theta_D (S0, XX))
                  else S (XX, YY) = S0 (XX, YY))));
      end loop;
      pragma Assert
        (for all XX in Coord =>
           (for all YY in Coord =>
              S (XX, YY) = Theta_S (S0) (XX, YY)));
   end Theta;

   --  rho+pi computed target-first: write B(X,Y) by reading its unique source
   --  ((X+3Y) mod 5, X) -- the same permutation as the forward map
   --  (X,Y) -> (Y,(2X+3Y) mod 5), with each B lane assigned exactly once.  This
   --  lands every lane directly in RhoPi_S form (FIPS 202 pi), no inverse-map
   --  modular reasoning.
   procedure Rho_Pi (S : State; B : out State)
     with Post => B = RhoPi_S (S)
   is
   begin
      B := (others => (others => 0));
      for X in Coord loop
         for Y in Coord loop
            B (X, Y) :=
              Rotate_Left (S ((X + 3 * Y) mod 5, X), Offset ((X + 3 * Y) mod 5, X));
            pragma Loop_Invariant
              (for all XX in Coord =>
                 (for all YY in Coord =>
                    (if XX < X or else (XX = X and then YY <= Y) then
                       B (XX, YY) = RhoPi_S (S) (XX, YY))));
         end loop;
         pragma Loop_Invariant
           (for all XX in Coord =>
              (for all YY in Coord =>
                 (if XX <= X then B (XX, YY) = RhoPi_S (S) (XX, YY))));
      end loop;
   end Rho_Pi;

   procedure Chi (B : State; S : out State)
     with Post => S = Chi_S (B)
   is
   begin
      S := (others => (others => 0));
      for X in Coord loop
         for Y in Coord loop
            S (X, Y) :=
              B (X, Y) xor ((not B ((X + 1) mod 5, Y)) and B ((X + 2) mod 5, Y));
            pragma Loop_Invariant
              (for all XX in Coord =>
                 (for all YY in Coord =>
                    (if XX < X or else (XX = X and then YY <= Y) then
                       S (XX, YY) = Chi_S (B) (XX, YY))));
         end loop;
         pragma Loop_Invariant
           (for all XX in Coord =>
              (for all YY in Coord =>
                 (if XX <= X then S (XX, YY) = Chi_S (B) (XX, YY))));
      end loop;
   end Chi;

   procedure Iota (S : in out State; R : Natural)
     with Pre => R in RC'Range, Post => S = Iota_S (S'Old, R)
   is
   begin
      S (0, 0) := S (0, 0) xor RC (R);
   end Iota;

   --  Round_S is congruent in its state argument (non-recursive step composition).
   --  Isolating this substitution lets the round loop close without re-evaluating
   --  the whole round (array "=" does not auto-fire function congruence).
   procedure Lemma_Round_Arg_Cong (A1, A2 : State; R : Natural)
     with Ghost, Pre => A1 = A2 and then R in RC'Range,
          Post => Round_S (A1, R) = Round_S (A2, R)
   is
   begin
      pragma Assert (Theta_S (A1) = Theta_S (A2));
      pragma Assert (RhoPi_S (Theta_S (A1)) = RhoPi_S (Theta_S (A2)));
      pragma Assert
        (Chi_S (RhoPi_S (Theta_S (A1))) = Chi_S (RhoPi_S (Theta_S (A2))));
   end Lemma_Round_Arg_Cong;

   procedure Permute (S : in out State)
     with Post => S = Permute_Spec (S'Old)
   is
      S0      : constant State := S with Ghost;
      Entry_R : State with Ghost;   --  round-entry state (per iteration)
      B       : State;
   begin
      Lemma_Fold_Zero (S0);
      for Round in RC'Range loop
         Entry_R := S;
         pragma Assert (Entry_R = Permute_Fold (S0, Round));
         Theta (S);
         Rho_Pi (S, B);
         Chi (B, S);
         Iota (S, Round);
         pragma Assert (S = Round_S (Entry_R, Round));
         Lemma_Fold_Step (S0, Round + 1);
         Lemma_Round_Arg_Cong (Entry_R, Permute_Fold (S0, Round), Round);
         pragma Loop_Invariant (S = Permute_Fold (S0, Round + 1));
      end loop;
   end Permute;

   --  XOR byte V into byte position P of the state, as a pure state value: lane
   --  P/8 gets V shifted into its (P mod 8)-th byte.  XOR_Byte computes it.
   function XByte (S : State; P : Natural; V : Byte) return State is
     ([for X in Coord =>
         [for Y in Coord =>
            (if X + 5 * Y = P / 8
             then S (X, Y) xor Shift_Left (U64 (V), 8 * (P mod 8))
             else S (X, Y))]])
     with Ghost, Pre => P <= 199;

   --  Read byte at state byte position P (0 .. 199).
   function Get_Byte (S : State; P : Natural) return Byte is
     (Byte (Shift_Right (S (P / 8 mod 5, P / 8 / 5), 8 * (P mod 8)) and 16#FF#))
     with Pre => P <= 199;

   --  XOR one byte into the state at byte position P (0 .. 199).
   procedure XOR_Byte (S : in out State; P : Natural; V : Byte)
     with Pre  => P <= 199,
          Post => S = XByte (S'Old, P, V)
   is
      L : constant Natural := P / 8;
   begin
      S (L mod 5, L / 5) :=
        S (L mod 5, L / 5) xor Shift_Left (U64 (V), 8 * (P mod 8));
   end XOR_Byte;

   --------------------------------------------------------------------------
   --  Functional FIPS 202 sponge model (§4) + SHA-3/SHAKE domain padding (§5.1,
   --  §6): absorb each rate-block (xor into the low `rate` bytes, then permute)
   --  over the pad10*1-padded message, then squeeze `rate` bytes per permute.
   --------------------------------------------------------------------------

   Zero_State : constant State := (others => (others => 0));

   --  Number of rate-blocks after pad10*1 (always at least one pad block).
   function Blocks (In_Len : Natural; Rate : Rate_Range) return Natural is
     (In_Len / Rate + 1) with Ghost, Pre => In_Len <= Max_Length;

   --  Padded message byte P (FIPS 202 §5.1 pad10*1 + the domain suffix): the
   --  input bytes, then the suffix at position In_Len, zeros, and 0x80 at the
   --  final position (suffix and 0x80 coincide -> xored together when adjacent).
   function Padded
     (Input : Byte_Array; Rate : Rate_Range; Suffix : Byte; P : Natural)
     return Byte
   is
     (if P < Input'Length then Input (Input'First + P)
      elsif P = Input'Length
            and then P = Blocks (Input'Length, Rate) * Rate - 1
      then Suffix xor 16#80#
      elsif P = Input'Length then Suffix
      elsif P = Blocks (Input'Length, Rate) * Rate - 1 then 16#80#
      else 0)
     with Ghost,
          Pre => Input'Length <= Max_Length
                 and then P < Blocks (Input'Length, Rate) * Rate;

   --  State after xoring padded bytes [Off .. Off+K-1] into byte positions
   --  [0 .. K-1] (one XByte per byte, in order).
   function XOR_Pref
     (S : State; Input : Byte_Array; Rate : Rate_Range; Suffix : Byte;
      Off, K : Natural) return State
   is
     (if K = 0 then S
      else XByte (XOR_Pref (S, Input, Rate, Suffix, Off, K - 1), K - 1,
                  Padded (Input, Rate, Suffix, Off + K - 1)))
     with Ghost, Subprogram_Variant => (Decreases => K),
          Pre => Input'Length <= Max_Length and then K <= Rate
                 and then Off <= Max_Length
                 and then Off + Rate <= Blocks (Input'Length, Rate) * Rate;
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", XOR_Pref);

   --  Absorbed state after N rate-blocks (FIPS 202 §4: xor block, then permute).
   function Absorbed
     (Input : Byte_Array; Rate : Rate_Range; Suffix : Byte; N : Natural)
     return State
   is
     (if N = 0 then Zero_State
      else Permute_Spec
             (XOR_Pref (Absorbed (Input, Rate, Suffix, N - 1),
                        Input, Rate, Suffix, (N - 1) * Rate, Rate)))
     with Ghost, Subprogram_Variant => (Decreases => N),
          Pre => Input'Length <= Max_Length
                 and then N <= Blocks (Input'Length, Rate);
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Absorbed);

   --  I further permutations (squeeze does one permute per emitted rate-block).
   function Perm_Iter (S : State; I : Natural) return State is
     (if I = 0 then S else Permute_Spec (Perm_Iter (S, I - 1)))
     with Ghost, Subprogram_Variant => (Decreases => I);
   pragma Annotate
     (GNATprove, Hide_Info, "Expression_Function_Body", Perm_Iter);

   --  Definitional unfolds.
   procedure Lemma_XOR_Pref_Step
     (S : State; Input : Byte_Array; Rate : Rate_Range; Suffix : Byte;
      Off, K : Natural)
     with Ghost,
          Pre => Input'Length <= Max_Length and then K in 1 .. Rate
                 and then Off <= Max_Length
                 and then Off + Rate <= Blocks (Input'Length, Rate) * Rate,
          Post => XOR_Pref (S, Input, Rate, Suffix, Off, K)
                  = XByte (XOR_Pref (S, Input, Rate, Suffix, Off, K - 1), K - 1,
                           Padded (Input, Rate, Suffix, Off + K - 1))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", XOR_Pref);
   begin
      null;
   end Lemma_XOR_Pref_Step;

   procedure Lemma_Absorbed_Step
     (Input : Byte_Array; Rate : Rate_Range; Suffix : Byte; N : Natural)
     with Ghost,
          Pre => Input'Length <= Max_Length
                 and then N in 1 .. Blocks (Input'Length, Rate),
          Post => Absorbed (Input, Rate, Suffix, N)
                  = Permute_Spec
                      (XOR_Pref (Absorbed (Input, Rate, Suffix, N - 1),
                                 Input, Rate, Suffix, (N - 1) * Rate, Rate))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Absorbed);
   begin
      null;
   end Lemma_Absorbed_Step;

   procedure Lemma_Perm_Iter_Step (S : State; I : Natural)
     with Ghost, Pre => I >= 1,
          Post => Perm_Iter (S, I) = Permute_Spec (Perm_Iter (S, I - 1))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Perm_Iter);
   begin
      null;
   end Lemma_Perm_Iter_Step;

   --  Two xors into the same byte position compose (Shift_Left distributes).
   procedure Lemma_XByte_Compose (S : State; P : Natural; A, B : Byte)
     with Ghost, Pre => P <= 199,
          Post => XByte (XByte (S, P, A), P, B) = XByte (S, P, A xor B)
   is
   begin
      null;
   end Lemma_XByte_Compose;

   --  XByte is congruent in its state argument (array "=" does not auto-fire
   --  function congruence, so the absorb loops need this to substitute the
   --  XOR_Pref-valued running state).
   procedure Lemma_XByte_Cong (S1, S2 : State; P : Natural; V : Byte)
     with Ghost, Pre => S1 = S2 and then P <= 199,
          Post => XByte (S1, P, V) = XByte (S2, P, V)
   is
   begin
      null;
   end Lemma_XByte_Cong;

   --  Extending XOR_Pref over bytes that are all zero changes nothing (each
   --  XByte with V = 0 is the identity).
   procedure Lemma_XOR_Pref_Zeros
     (S : State; Input : Byte_Array; Rate : Rate_Range; Suffix : Byte;
      Off, K1, K2 : Natural)
     with Ghost, Subprogram_Variant => (Decreases => K2),
          Pre => Input'Length <= Max_Length and then K1 <= K2 and then K2 <= Rate
                 and then Off <= Max_Length
                 and then Off + Rate <= Blocks (Input'Length, Rate) * Rate
                 and then (for all J in K1 .. K2 - 1 =>
                             Padded (Input, Rate, Suffix, Off + J) = 0),
          Post => XOR_Pref (S, Input, Rate, Suffix, Off, K2)
                  = XOR_Pref (S, Input, Rate, Suffix, Off, K1)
   is
   begin
      if K2 > K1 then
         Lemma_XOR_Pref_Zeros (S, Input, Rate, Suffix, Off, K1, K2 - 1);
         Lemma_XOR_Pref_Step (S, Input, Rate, Suffix, Off, K2);
         --  XByte(., K2-1, 0) is the identity.
         pragma Assert
           (XByte (XOR_Pref (S, Input, Rate, Suffix, Off, K2 - 1), K2 - 1, 0)
            = XOR_Pref (S, Input, Rate, Suffix, Off, K2 - 1));
      end if;
   end Lemma_XOR_Pref_Zeros;

   procedure Lemma_XOR_Pref_Zero
     (S : State; Input : Byte_Array; Rate : Rate_Range; Suffix : Byte; Off : Natural)
     with Ghost,
          Pre => Input'Length <= Max_Length and then Off <= Max_Length
                 and then Off + Rate <= Blocks (Input'Length, Rate) * Rate,
          Post => XOR_Pref (S, Input, Rate, Suffix, Off, 0) = S
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", XOR_Pref);
   begin
      null;
   end Lemma_XOR_Pref_Zero;

   procedure Lemma_Absorbed_Zero
     (Input : Byte_Array; Rate : Rate_Range; Suffix : Byte)
     with Ghost, Pre => Input'Length <= Max_Length,
          Post => Absorbed (Input, Rate, Suffix, 0) = Zero_State
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Absorbed);
   begin
      null;
   end Lemma_Absorbed_Zero;

   procedure Lemma_Perm_Iter_Zero (S : State)
     with Ghost, Post => Perm_Iter (S, 0) = S
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Perm_Iter);
   begin
      null;
   end Lemma_Perm_Iter_Zero;

   --  Get_Byte is congruent in its state argument (the squeeze reads from a
   --  Perm_Iter-valued state held in a variable; array "=" won't auto-rewrite).
   procedure Lemma_Get_Byte_Cong (S1, S2 : State; P : Natural)
     with Ghost, Pre => S1 = S2 and then P <= 199,
          Post => Get_Byte (S1, P) = Get_Byte (S2, P)
   is
   begin
      null;
   end Lemma_Get_Byte_Cong;

   --  Permute_Spec is congruent in its state argument (needed to substitute the
   --  XOR_Pref-valued absorbed block, which array "=" won't auto-rewrite).
   procedure Lemma_Permute_Fold_Cong (S1, S2 : State; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre => S1 = S2 and then M <= 24,
          Post => Permute_Fold (S1, M) = Permute_Fold (S2, M)
   is
   begin
      if M > 0 then
         Lemma_Permute_Fold_Cong (S1, S2, M - 1);
         Lemma_Fold_Step (S1, M);
         Lemma_Fold_Step (S2, M);
         Lemma_Round_Arg_Cong
           (Permute_Fold (S1, M - 1), Permute_Fold (S2, M - 1), M - 1);
      else
         Lemma_Fold_Zero (S1);
         Lemma_Fold_Zero (S2);
      end if;
   end Lemma_Permute_Fold_Cong;

   procedure Lemma_Permute_Spec_Cong (S1, S2 : State)
     with Ghost, Pre => S1 = S2,
          Post => Permute_Spec (S1) = Permute_Spec (S2)
   is
   begin
      Lemma_Permute_Fold_Cong (S1, S2, 24);
   end Lemma_Permute_Spec_Cong;

   --  Block-aligned division facts for the squeeze (A a multiple of R).
   procedure Lemma_Div_Mod (A : Natural; R : Rate_Range; J : Natural)
     with Ghost, Pre => A <= Max_Length and then A mod R = 0 and then J < R,
          Post => (A + J) / R = A / R and then (A + J) mod R = J
   is
   begin
      null;
   end Lemma_Div_Mod;

   procedure Lemma_Div_Next (A : Natural; R : Rate_Range)
     with Ghost, Pre => A <= Max_Length and then A mod R = 0,
          Post => (A + R) / R = A / R + 1 and then (A + R) mod R = 0
   is
   begin
      null;
   end Lemma_Div_Next;

   procedure Sponge
     (Rate : Rate_Range; Suffix : Byte; Input : Byte_Array; Output : out Byte_Array)
     with Pre  => Input'Length <= Max_Length and then Output'Length <= Max_Length,
          Post => (for all K in 0 .. Output'Length - 1 =>
                     Output (Output'First + K)
                     = Get_Byte
                         (Perm_Iter
                            (Absorbed (Input, Rate, Suffix,
                                       Blocks (Input'Length, Rate)),
                             K / Rate),
                          K mod Rate))
   is
      S       : State := Zero_State;
      In_Len  : constant Natural := Input'Length;
      Pos     : Natural := 0;   --  input bytes absorbed so far
      Rem_Len : Natural;
      OPos    : Natural := 0;   --  output bytes produced so far
      N       : Natural;
      NB      : constant Natural := Blocks (In_Len, Rate) with Ghost;
      Sp      : State with Ghost;   --  pre-XByte snapshot (for arg congruence)
   begin
      Output := (others => 0);
      Lemma_Absorbed_Zero (Input, Rate, Suffix);

      --  ABSORB full rate-blocks (FIPS 202 §4: xor block, then permute).
      while In_Len - Pos >= Rate loop
         pragma Loop_Invariant (Pos mod Rate = 0 and then Pos <= In_Len);
         pragma Loop_Invariant (Pos / Rate < NB);
         pragma Loop_Invariant (S = Absorbed (Input, Rate, Suffix, Pos / Rate));
         pragma Loop_Variant (Decreases => In_Len - Pos);
         pragma Assert (Pos / Rate * Rate = Pos);
         Lemma_XOR_Pref_Zero
           (Absorbed (Input, Rate, Suffix, Pos / Rate), Input, Rate, Suffix, Pos);
         for J in 0 .. Rate - 1 loop
            pragma Assert
              (Padded (Input, Rate, Suffix, Pos + J)
               = Input (Input'First + Pos + J));
            Lemma_XOR_Pref_Step
              (Absorbed (Input, Rate, Suffix, Pos / Rate),
               Input, Rate, Suffix, Pos, J + 1);
            Sp := S;
            XOR_Byte (S, J, Input (Input'First + Pos + J));
            Lemma_XByte_Cong
              (Sp,
               XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                         Input, Rate, Suffix, Pos, J),
               J, Input (Input'First + Pos + J));
            pragma Loop_Invariant
              (S = XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                             Input, Rate, Suffix, Pos, J + 1));
         end loop;
         Sp := S;
         Permute (S);
         Lemma_Permute_Spec_Cong
           (Sp,
            XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                      Input, Rate, Suffix, Pos / Rate * Rate, Rate));
         Lemma_Absorbed_Step (Input, Rate, Suffix, Pos / Rate + 1);
         Pos := Pos + Rate;
      end loop;

      --  FINAL padded block: remaining input bytes + suffix + 0x80, then permute.
      Rem_Len := In_Len - Pos;   --  0 .. Rate-1
      pragma Assert (Pos / Rate * Rate = Pos and then Pos / Rate + 1 = NB);
      --  Base state Absorbed(..,Pos/Rate) is used INLINE (not via a captured
      --  variable) so it stays the same term as in Lemma_Absorbed_Step -- the
      --  only difference, Pos/Rate vs NB-1 and Pos vs (NB-1)*Rate, is scalar.
      Lemma_XOR_Pref_Zero
        (Absorbed (Input, Rate, Suffix, Pos / Rate), Input, Rate, Suffix, Pos);
      for J in 0 .. Rem_Len - 1 loop
         pragma Assert
           (Padded (Input, Rate, Suffix, Pos + J)
            = Input (Input'First + Pos + J));
         Lemma_XOR_Pref_Step
           (Absorbed (Input, Rate, Suffix, Pos / Rate),
            Input, Rate, Suffix, Pos, J + 1);
         Sp := S;
         XOR_Byte (S, J, Input (Input'First + Pos + J));
         Lemma_XByte_Cong
           (Sp,
            XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                      Input, Rate, Suffix, Pos, J),
            J, Input (Input'First + Pos + J));
         pragma Loop_Invariant
           (S = XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                          Input, Rate, Suffix, Pos, J + 1));
      end loop;
      pragma Assert
        (S = XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                       Input, Rate, Suffix, Pos, Rem_Len));

      if Rem_Len = Rate - 1 then
         --  Suffix and 0x80 land in the same byte (position Rate-1).
         Sp := S;
         XOR_Byte (S, Rem_Len, Suffix);
         Lemma_XByte_Cong
           (Sp,
            XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                      Input, Rate, Suffix, Pos, Rate - 1),
            Rate - 1, Suffix);
         Sp := S;
         XOR_Byte (S, Rate - 1, 16#80#);
         Lemma_XByte_Cong
           (Sp,
            XByte (XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                             Input, Rate, Suffix, Pos, Rate - 1),
                   Rate - 1, Suffix),
            Rate - 1, 16#80#);
         Lemma_XByte_Compose
           (XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                      Input, Rate, Suffix, Pos, Rate - 1),
            Rate - 1, Suffix, 16#80#);
         Lemma_XOR_Pref_Step
           (Absorbed (Input, Rate, Suffix, Pos / Rate),
            Input, Rate, Suffix, Pos, Rate);
         pragma Assert
           (Padded (Input, Rate, Suffix, Pos + Rate - 1) = (Suffix xor 16#80#));
      else
         --  Suffix at Rem_Len, zero fill, 0x80 at Rate-1 (distinct positions).
         Lemma_XOR_Pref_Step
           (Absorbed (Input, Rate, Suffix, Pos / Rate),
            Input, Rate, Suffix, Pos, Rem_Len + 1);
         Sp := S;
         XOR_Byte (S, Rem_Len, Suffix);
         Lemma_XByte_Cong
           (Sp,
            XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                      Input, Rate, Suffix, Pos, Rem_Len),
            Rem_Len, Suffix);
         pragma Assert
           (Padded (Input, Rate, Suffix, Pos + Rem_Len) = Suffix);
         pragma Assert
           (S = XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                          Input, Rate, Suffix, Pos, Rem_Len + 1));
         Lemma_XOR_Pref_Zeros
           (Absorbed (Input, Rate, Suffix, Pos / Rate),
            Input, Rate, Suffix, Pos, Rem_Len + 1, Rate - 1);
         Lemma_XOR_Pref_Step
           (Absorbed (Input, Rate, Suffix, Pos / Rate),
            Input, Rate, Suffix, Pos, Rate);
         Sp := S;
         XOR_Byte (S, Rate - 1, 16#80#);
         Lemma_XByte_Cong
           (Sp,
            XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                      Input, Rate, Suffix, Pos, Rate - 1),
            Rate - 1, 16#80#);
         pragma Assert
           (Padded (Input, Rate, Suffix, Pos + Rate - 1) = 16#80#);
      end if;
      pragma Assert
        (S = XOR_Pref (Absorbed (Input, Rate, Suffix, Pos / Rate),
                       Input, Rate, Suffix, Pos, Rate));
      Sp := S;
      Permute (S);
      Lemma_Permute_Spec_Cong
        (Sp,
         XOR_Pref (Absorbed (Input, Rate, Suffix, NB - 1),
                   Input, Rate, Suffix, (NB - 1) * Rate, Rate));
      Lemma_Absorbed_Step (Input, Rate, Suffix, NB);
      pragma Assert (S = Absorbed (Input, Rate, Suffix, NB));  --  fully absorbed
      pragma Assert (S = Absorbed (Input, Rate, Suffix, NB));

      --  SQUEEZE: emit `rate` bytes, permute between blocks (FIPS 202 §4).
      --  Exit BEFORE advancing OPos so OPos stays block-aligned at every top
      --  (the partial last block exits and never re-enters).
      Lemma_Perm_Iter_Zero (Absorbed (Input, Rate, Suffix, NB));
      loop
         pragma Loop_Invariant (OPos mod Rate = 0 and then OPos <= Output'Length);
         pragma Loop_Invariant (S = Perm_Iter (Absorbed (Input, Rate, Suffix, NB), OPos / Rate));
         pragma Loop_Invariant
           (for all K in 0 .. OPos - 1 =>
              Output (Output'First + K)
              = Get_Byte (Perm_Iter (Absorbed (Input, Rate, Suffix, NB), K / Rate), K mod Rate));
         pragma Loop_Variant (Decreases => Output'Length - OPos);
         N := Natural'Min (Rate, Output'Length - OPos);
         for J in 0 .. N - 1 loop
            Lemma_Div_Mod (OPos, Rate, J);
            Lemma_Get_Byte_Cong (S, Perm_Iter (Absorbed (Input, Rate, Suffix, NB), OPos / Rate), J);
            Output (Output'First + OPos + J) := Get_Byte (S, J);
            pragma Assert
              (Output (Output'First + OPos + J)
               = Get_Byte (Perm_Iter (Absorbed (Input, Rate, Suffix, NB), (OPos + J) / Rate),
                           (OPos + J) mod Rate));
            pragma Assert
              (for all K in 0 .. OPos + J - 1 =>
                 Output (Output'First + K)
                 = Get_Byte (Perm_Iter (Absorbed (Input, Rate, Suffix, NB), K / Rate), K mod Rate));
            pragma Loop_Invariant (OPos mod Rate = 0);
            pragma Loop_Invariant (S = Perm_Iter (Absorbed (Input, Rate, Suffix, NB), OPos / Rate));
            pragma Loop_Invariant
              (for all K in 0 .. OPos + J =>
                 Output (Output'First + K)
                 = Get_Byte (Perm_Iter (Absorbed (Input, Rate, Suffix, NB), K / Rate), K mod Rate));
         end loop;
         exit when OPos + N >= Output'Length;
         pragma Assert (N = Rate);
         Lemma_Div_Next (OPos, Rate);
         Sp := S;
         Permute (S);
         Lemma_Permute_Spec_Cong (Sp, Perm_Iter (Absorbed (Input, Rate, Suffix, NB), OPos / Rate));
         Lemma_Perm_Iter_Step (Absorbed (Input, Rate, Suffix, NB), OPos / Rate + 1);
         OPos := OPos + N;
      end loop;
      pragma Assert
        (for all K in 0 .. Output'Length - 1 =>
           Output (Output'First + K)
           = Get_Byte (Perm_Iter (Absorbed (Input, Rate, Suffix, NB), K / Rate), K mod Rate));
   end Sponge;

   --  Completions of the spec-declared FIPS 202 models (the sponge output for
   --  each parameter set: SHA-3 suffix 0x06, SHAKE suffix 0x1F).
   function SHA3_224_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 28 =>
         Get_Byte
           (Perm_Iter (Absorbed (Input, 144, 16#06#, Blocks (Input'Length, 144)),
                       (I - 1) / 144), (I - 1) mod 144)]);

   function SHA3_256_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 32 =>
         Get_Byte
           (Perm_Iter (Absorbed (Input, 136, 16#06#, Blocks (Input'Length, 136)),
                       (I - 1) / 136), (I - 1) mod 136)]);

   function SHA3_384_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 48 =>
         Get_Byte
           (Perm_Iter (Absorbed (Input, 104, 16#06#, Blocks (Input'Length, 104)),
                       (I - 1) / 104), (I - 1) mod 104)]);

   function SHA3_512_Digest (Input : Byte_Array) return Byte_Array is
     ([for I in 1 .. 64 =>
         Get_Byte
           (Perm_Iter (Absorbed (Input, 72, 16#06#, Blocks (Input'Length, 72)),
                       (I - 1) / 72), (I - 1) mod 72)]);

   function SHAKE128_Byte (Input : Byte_Array; K : Natural) return Byte is
     (Get_Byte
        (Perm_Iter (Absorbed (Input, 168, 16#1F#, Blocks (Input'Length, 168)),
                    K / 168), K mod 168));

   function SHAKE256_Byte (Input : Byte_Array; K : Natural) return Byte is
     (Get_Byte
        (Perm_Iter (Absorbed (Input, 136, 16#1F#, Blocks (Input'Length, 136)),
                    K / 136), K mod 136));

   procedure SHAKE128 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Sponge (168, 16#1F#, Input, Output);
   end SHAKE128;

   procedure SHAKE256 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Sponge (136, 16#1F#, Input, Output);
   end SHAKE256;

   procedure SHA3_224 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Sponge (144, 16#06#, Input, Output);
   end SHA3_224;

   procedure SHA3_256 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Sponge (136, 16#06#, Input, Output);
   end SHA3_256;

   procedure SHA3_384 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Sponge (104, 16#06#, Input, Output);
   end SHA3_384;

   procedure SHA3_512 (Input : Byte_Array; Output : out Byte_Array) is
   begin
      Sponge (72, 16#06#, Input, Output);
   end SHA3_512;

end SPARK.Crypto.SHA3;
