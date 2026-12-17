pragma Unevaluated_Use_Of_Old (Allow);
with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Crypto.Curve25519; use type SPARK.Crypto.Byte_Array;
with SPARK.Crypto.SHA2;
with Ada.Numerics.Big_Numbers.Big_Integers;

package body SPARK.Crypto.Ed25519
  with SPARK_Mode => On
is
   package C25 renames SPARK.Crypto.Curve25519;
   use type C25.GF;
   use type C25.I64;

   subtype GF  is C25.GF;
   subtype I64 is C25.I64;

   Brd : constant I64 := C25.Brd;

   --  Extended-coordinate point (X, Y, Z, T).
   type Point is array (0 .. 3) of GF;

   --  A point all of whose coordinates are reduced (the working invariant).
   function Point_OK (P : Point) return Boolean is
     (C25.In_Bound (P (0), Brd) and then C25.In_Bound (P (1), Brd)
      and then C25.In_Bound (P (2), Brd) and then C25.In_Bound (P (3), Brd))
     with Ghost;

   --  Curve constants (TweetNaCl gf literals; every limb < 2**16 < Brd).
   D2 : constant GF :=
     (16#f159#, 16#26b2#, 16#9b94#, 16#ebd6#, 16#b156#, 16#8283#, 16#149a#,
      16#00e0#, 16#d130#, 16#eef3#, 16#80f2#, 16#198e#, 16#fce7#, 16#56df#,
      16#d9dc#, 16#2406#);
   Dc : constant GF :=
     (16#78a3#, 16#1359#, 16#4dca#, 16#75eb#, 16#d8ab#, 16#4141#, 16#0a4d#,
      16#0070#, 16#e898#, 16#7779#, 16#4079#, 16#8cc7#, 16#fe73#, 16#2b6f#,
      16#6cee#, 16#5203#);
   Xc : constant GF :=
     (16#d51a#, 16#8f25#, 16#2d60#, 16#c956#, 16#a7b2#, 16#9525#, 16#c760#,
      16#692c#, 16#dc5c#, 16#fdd6#, 16#e231#, 16#c0a4#, 16#53fe#, 16#cd6e#,
      16#36d3#, 16#2169#);
   Yc : constant GF :=
     (16#6658#, 16#6666#, 16#6666#, 16#6666#, 16#6666#, 16#6666#, 16#6666#,
      16#6666#, 16#6666#, 16#6666#, 16#6666#, 16#6666#, 16#6666#, 16#6666#,
      16#6666#, 16#6666#);
   Ic : constant GF :=
     (16#a0b0#, 16#4a0e#, 16#1b27#, 16#c4ee#, 16#e478#, 16#ad2f#, 16#1806#,
      16#2f43#, 16#d7a7#, 16#3dfb#, 16#0099#, 16#2b4d#, 16#df0b#, 16#4fc1#,
      16#2480#, 16#2b83#);

   --  Group order L = 2**252 + 27742317777372353535851937790883648493.
   --  The scalar reduction below works with L (and its shifts) as byte tables.
   type Acc64 is array (0 .. 63) of I64;

   --------------------------------------------------------------------------
   --  Edwards point addition (extended coordinates).
   --------------------------------------------------------------------------

   function Pt_Add (P, Q : Point) return Point
     with Global => null, Pre => Point_OK (P) and then Point_OK (Q),
          Post => Point_OK (Pt_Add'Result)
   is
      A, B, Cc, Dd, E, F, G, H : GF;
   begin
      A := C25.Sub (P (1), P (0));
      A := C25.Mul (A, C25.Sub (Q (1), Q (0)));
      B := C25.Add (P (0), P (1));
      B := C25.Mul (B, C25.Add (Q (0), Q (1)));
      Cc := C25.Mul (P (3), Q (3));
      Cc := C25.Mul (Cc, D2);
      Dd := C25.Mul (P (2), Q (2));
      Dd := C25.Add (Dd, Dd);
      pragma Assert (C25.In_Bound (Dd, 2 * Brd));
      E := C25.Sub (B, A);
      F := C25.Sub (Dd, Cc);
      G := C25.Add (Dd, Cc);
      H := C25.Add (B, A);
      return (0 => C25.Mul (E, F),
              1 => C25.Mul (H, G),
              2 => C25.Mul (G, F),
              3 => C25.Mul (E, H));
   end Pt_Add;

   --------------------------------------------------------------------------
   --  Conditional swap of two points.
   --------------------------------------------------------------------------

   procedure Pt_Cswap (P, Q : in out Point; Swap : Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => Point_OK (P) and then Point_OK (Q),
          Post => Point_OK (P) and then Point_OK (Q)
   is
   begin
      for K in Point'Range loop
         pragma Loop_Invariant
           (for all J in Point'Range =>
              C25.In_Bound (P (J), Brd) and then C25.In_Bound (Q (J), Brd));
         C25.Sel (P (K), Q (K), Swap);
      end loop;
   end Pt_Cswap;

   --------------------------------------------------------------------------
   --  Scalar multiplication (256-bit ladder) and base-point multiplication.
   --------------------------------------------------------------------------

   function Scalarmult (Q : Point; S : Byte_Array) return Point
     with Global => null,
          Pre  => Point_OK (Q) and then S'Length = 32,
          Post => Point_OK (Scalarmult'Result)
   is
      P  : Point := (0 => C25.Zero, 1 => C25.One, 2 => C25.One, 3 => C25.Zero);
      Qv : Point := Q;
      Bit : Boolean;
   begin
      for I in reverse 0 .. 255 loop
         pragma Loop_Invariant (Point_OK (P) and then Point_OK (Qv));
         declare
            B8 : constant Interfaces.Unsigned_8 := S (S'First + I / 8);
         begin
            Bit := (Interfaces.Shift_Right (B8, I mod 8) and 1) = 1;
         end;
         Pt_Cswap (P, Qv, Bit);
         Qv := Pt_Add (Qv, P);
         P  := Pt_Add (P, P);
         Pt_Cswap (P, Qv, Bit);
      end loop;
      return P;
   end Scalarmult;

   function Scalarbase (S : Byte_Array) return Point
     with Global => null, Pre => S'Length = 32,
          Post => Point_OK (Scalarbase'Result)
   is
      Q : constant Point :=
        (0 => Xc, 1 => Yc, 2 => C25.One, 3 => C25.Mul (Xc, Yc));
   begin
      return Scalarmult (Q, S);
   end Scalarbase;

   --------------------------------------------------------------------------
   --  Encode a point to 32 bytes (compressed Edwards y with sign of x).
   --------------------------------------------------------------------------

   procedure Pack_Point (R : out Byte_Array; P : Point)
     with Global => null, Always_Terminates => True,
          Pre => R'Length = 32 and then Point_OK (P)
   is
      Zi : constant GF := C25.Inv (P (2));
      Tx : constant GF := C25.Mul (P (0), Zi);
      Ty : constant GF := C25.Mul (P (1), Zi);
   begin
      C25.Pack (R, Ty);
      R (R'First + 31) :=
        R (R'First + 31) xor Interfaces.Shift_Left (C25.Parity (Tx), 7);
   end Pack_Point;

   --------------------------------------------------------------------------
   --  Decode a public key to the negated point -A (returns Ok = False if the
   --  encoding is not a valid curve point).
   --------------------------------------------------------------------------

   procedure Unpackneg (P : out Point; PK : Byte_Array; Ok : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => PK'Length = 32,
          Post => (if Ok then Point_OK (P))
   is
      Num, Den, Den2, Den4, Den6, T, Chk : GF;
   begin
      P := (others => C25.Zero);
      P (2) := C25.One;
      P (1) := C25.Unpack (PK);
      Num := C25.Square (P (1));            --  y^2
      Den := C25.Mul (Num, Dc);             --  d*y^2
      Num := C25.Sub (Num, P (2));          --  y^2 - 1
      Den := C25.Add (P (2), Den);          --  1 + d*y^2
      Den2 := C25.Square (Den);
      Den4 := C25.Square (Den2);
      Den6 := C25.Mul (Den4, Den2);
      T := C25.Mul (Den6, Num);
      T := C25.Mul (T, Den);
      T := C25.Pow2523 (T);
      T := C25.Mul (T, Num);
      T := C25.Mul (T, Den);
      T := C25.Mul (T, Den);
      P (0) := C25.Mul (T, Den);
      Chk := C25.Square (P (0));
      Chk := C25.Mul (Chk, Den);
      if not C25.Equal_Canonical (Chk, Num) then
         P (0) := C25.Mul (P (0), Ic);
      end if;
      Chk := C25.Square (P (0));
      Chk := C25.Mul (Chk, Den);
      if not C25.Equal_Canonical (Chk, Num) then
         Ok := False;
         return;
      end if;
      if C25.Parity (P (0)) = Interfaces.Shift_Right (PK (PK'First + 31), 7) then
         P (0) := C25.Sub (C25.Zero, P (0));
         pragma Assert (C25.In_Bound (P (0), Brd));
      end if;
      P (3) := C25.Mul (P (0), P (1));
      Ok := True;
   end Unpackneg;

   --------------------------------------------------------------------------
   --  Scalar reduction modulo L by table fold + binary freeze.  Every working
   --  limb stays a byte (or a 1-bit borrow / small accumulator), so the whole
   --  reduction is free of run-time errors by range alone -- no value-level
   --  reasoning.  Correctness (result = value mod L) is validated byte-exact by
   --  the RFC 8032 KATs.  Identity used: value mod L = sum_k digit_k * Pow256(k).
   
   --  Pow256(K) = 2**(8*K) mod L, 32 little-endian byte limbs, K = 0 .. 63.
   type Row32 is array (0 .. 31) of I64;
   type Pow_Tab is array (0 .. 63) of Row32;
   Pow256 : constant Pow_Tab :=
     (
         0 => (16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         1 => (16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         2 => (16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         3 => (16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         4 => (16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         5 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         6 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         7 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         8 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
         9 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        10 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        11 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        12 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        13 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        14 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        15 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        16 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        17 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        18 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        19 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        20 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        21 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        22 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        23 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        24 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        25 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        26 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#),
        27 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#),
        28 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#),
        29 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#),
        30 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#),
        31 => (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#),
        32 => (16#1d#, 16#95#, 16#98#, 16#8d#, 16#74#, 16#31#, 16#ec#, 16#d6#, 16#70#, 16#cf#, 16#7d#, 16#73#, 16#f4#, 16#5b#, 16#ef#, 16#c6#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        33 => (16#ed#, 16#03#, 16#b7#, 16#ff#, 16#4a#, 16#bd#, 16#e0#, 16#31#, 16#55#, 16#37#, 16#2a#, 16#29#, 16#af#, 16#0f#, 16#41#, 16#25#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        34 => (16#ed#, 16#d3#, 16#25#, 16#1e#, 16#bd#, 16#93#, 16#6c#, 16#26#, 16#b0#, 16#1b#, 16#92#, 16#d5#, 16#64#, 16#ca#, 16#f4#, 16#76#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        35 => (16#ed#, 16#d3#, 16#f5#, 16#8c#, 16#db#, 16#05#, 16#43#, 16#b2#, 16#a4#, 16#76#, 16#76#, 16#3d#, 16#11#, 16#80#, 16#af#, 16#2a#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        36 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#4a#, 16#24#, 16#b5#, 16#88#, 16#30#, 16#6b#, 16#d1#, 16#21#, 16#79#, 16#2c#, 16#65#, 16#e5#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        37 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#93#, 16#d3#, 16#fa#, 16#06#, 16#f7#, 16#c5#, 16#7c#, 16#5d#, 16#94#, 16#11#, 16#9b#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        38 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#42#, 16#19#, 16#79#, 16#cd#, 16#51#, 16#71#, 16#b8#, 16#78#, 16#79#, 16#47#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        39 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#88#, 16#97#, 16#3f#, 16#28#, 16#fd#, 16#ac#, 16#d3#, 16#5d#, 16#af#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        40 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#06#, 16#5e#, 16#9a#, 16#d3#, 16#38#, 16#c8#, 16#b8#, 16#93#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        41 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#cc#, 16#b8#, 16#45#, 16#0f#, 16#54#, 16#ad#, 16#ee#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        42 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#9c#, 16#27#, 16#64#, 16#81#, 16#2a#, 16#39#, 16#e3#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        43 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#9c#, 16#f7#, 16#d2#, 16#9f#, 16#9c#, 16#0f#, 16#6f#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#ff#, 16#0f#),
        44 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#9c#, 16#f7#, 16#a2#, 16#0e#, 16#bb#, 16#81#, 16#45#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#ff#, 16#0f#),
        45 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#9c#, 16#f7#, 16#a2#, 16#de#, 16#29#, 16#a0#, 16#b7#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#ff#, 16#0f#),
        46 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#9c#, 16#f7#, 16#a2#, 16#de#, 16#f9#, 16#0e#, 16#d6#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#fe#, 16#0f#),
        47 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#9c#, 16#f7#, 16#a2#, 16#de#, 16#f9#, 16#de#, 16#44#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#b2#, 16#0e#),
        48 => (16#71#, 16#62#, 16#2a#, 16#a0#, 16#29#, 16#21#, 16#82#, 16#39#, 16#95#, 16#dd#, 16#4f#, 16#5e#, 16#43#, 16#7f#, 16#4a#, 16#b6#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#10#, 16#02#),
        49 => (16#73#, 16#1f#, 16#b2#, 16#2e#, 16#3a#, 16#63#, 16#c2#, 16#27#, 16#98#, 16#5d#, 16#f2#, 16#4d#, 16#ab#, 16#0d#, 16#c1#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#62#, 16#00#),
        50 => (16#72#, 16#7b#, 16#5c#, 16#84#, 16#90#, 16#e7#, 16#f4#, 16#b1#, 16#21#, 16#eb#, 16#8f#, 16#20#, 16#16#, 16#d0#, 16#d3#, 16#43#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#15#, 16#02#),
        51 => (16#73#, 16#20#, 16#cb#, 16#60#, 16#1e#, 16#ca#, 16#88#, 16#9a#, 16#10#, 16#ea#, 16#ff#, 16#8d#, 16#6d#, 16#e0#, 16#11#, 16#23#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#d0#, 16#05#),
        52 => (16#e7#, 16#75#, 16#d2#, 16#05#, 16#cd#, 16#1d#, 16#1c#, 16#8a#, 16#bc#, 16#16#, 16#f6#, 16#cb#, 16#ac#, 16#a7#, 16#df#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#86#, 16#00#),
        53 => (16#98#, 16#47#, 16#c7#, 16#ea#, 16#32#, 16#b4#, 16#8a#, 16#5b#, 16#d7#, 16#d5#, 16#59#, 16#de#, 16#d6#, 16#dd#, 16#af#, 16#38#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#32#, 16#06#),
        54 => (16#59#, 16#a3#, 16#36#, 16#d4#, 16#b8#, 16#df#, 16#97#, 16#7b#, 16#77#, 16#30#, 16#14#, 16#54#, 16#c5#, 16#35#, 16#a3#, 16#9d#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#9a#, 16#02#),
        55 => (16#0b#, 16#68#, 16#44#, 16#53#, 16#9b#, 16#d9#, 16#ed#, 16#7c#, 16#27#, 16#59#, 16#88#, 16#fa#, 16#ab#, 16#c0#, 16#7f#, 16#4b#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#7e#, 16#0a#),
        56 => (16#65#, 16#cb#, 16#0a#, 16#a0#, 16#20#, 16#f5#, 16#da#, 16#79#, 16#a9#, 16#d7#, 16#d1#, 16#38#, 16#be#, 16#ab#, 16#4b#, 16#e2#, 16#3d#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#d9#, 16#0e#),
        57 => (16#97#, 16#32#, 16#36#, 16#fb#, 16#37#, 16#61#, 16#ef#, 16#51#, 16#0a#, 16#77#, 16#9b#, 16#f2#, 16#1b#, 16#6b#, 16#3e#, 16#f9#, 16#ce#, 16#3d#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#ce#, 16#09#),
        58 => (16#94#, 16#72#, 16#65#, 16#90#, 16#ea#, 16#d3#, 16#2c#, 16#44#, 16#b4#, 16#77#, 16#93#, 16#4c#, 16#47#, 16#d8#, 16#8a#, 16#86#, 16#ec#, 16#ce#, 16#3d#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#5a#, 16#0e#),
        59 => (16#ff#, 16#00#, 16#8c#, 16#3d#, 16#fb#, 16#43#, 16#61#, 16#64#, 16#87#, 16#68#, 16#f8#, 16#cb#, 16#24#, 16#c3#, 16#62#, 16#df#, 16#73#, 16#ec#, 16#ce#, 16#3d#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#30#, 16#0a#),
        60 => (16#19#, 16#0f#, 16#7b#, 16#5b#, 16#74#, 16#e1#, 16#8e#, 16#4d#, 16#ea#, 16#aa#, 16#bf#, 16#34#, 16#0a#, 16#0c#, 16#ca#, 16#18#, 16#d2#, 16#73#, 16#ec#, 16#ce#, 16#3d#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#a2#, 16#00#),
        61 => (16#be#, 16#d1#, 16#74#, 16#d9#, 16#53#, 16#95#, 16#29#, 16#1e#, 16#ee#, 16#c9#, 16#fe#, 16#61#, 16#82#, 16#47#, 16#56#, 16#f9#, 16#17#, 16#d2#, 16#73#, 16#ec#, 16#ce#, 16#3d#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#c1#, 16#02#),
        62 => (16#44#, 16#51#, 16#91#, 16#7a#, 16#51#, 16#4b#, 16#6c#, 16#06#, 16#47#, 16#f9#, 16#3a#, 16#fc#, 16#1d#, 16#90#, 16#f4#, 16#bf#, 16#f5#, 16#17#, 16#d2#, 16#73#, 16#ec#, 16#ce#, 16#3d#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#31#, 16#01#),
        63 => (16#69#, 16#89#, 16#12#, 16#ab#, 16#85#, 16#f6#, 16#ed#, 16#e2#, 16#1d#, 16#a3#, 16#98#, 16#22#, 16#76#, 16#92#, 16#03#, 16#68#, 16#be#, 16#f5#, 16#17#, 16#d2#, 16#73#, 16#ec#, 16#ce#, 16#3d#, 16#9a#, 16#30#, 16#7c#, 16#1b#, 16#41#, 16#99#, 16#b3#, 16#01#));

   --  L * 2**J as 34 little-endian byte limbs (< 2**261), J = 0 .. 8.
   type Big is array (0 .. 33) of I64;
   type Lsh_Tab is array (0 .. 8) of Big;
   Lsh : constant Lsh_Tab :=
     (
         0 => (16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#9c#, 16#f7#, 16#a2#, 16#de#, 16#f9#, 16#de#, 16#14#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#, 16#00#, 16#00#),
         1 => (16#da#, 16#a7#, 16#eb#, 16#b9#, 16#34#, 16#c6#, 16#24#, 16#b0#, 16#ac#, 16#39#, 16#ef#, 16#45#, 16#bd#, 16#f3#, 16#bd#, 16#29#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#20#, 16#00#, 16#00#),
         2 => (16#b4#, 16#4f#, 16#d7#, 16#73#, 16#69#, 16#8c#, 16#49#, 16#60#, 16#59#, 16#73#, 16#de#, 16#8b#, 16#7a#, 16#e7#, 16#7b#, 16#53#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#40#, 16#00#, 16#00#),
         3 => (16#68#, 16#9f#, 16#ae#, 16#e7#, 16#d2#, 16#18#, 16#93#, 16#c0#, 16#b2#, 16#e6#, 16#bc#, 16#17#, 16#f5#, 16#ce#, 16#f7#, 16#a6#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#80#, 16#00#, 16#00#),
         4 => (16#d0#, 16#3e#, 16#5d#, 16#cf#, 16#a5#, 16#31#, 16#26#, 16#81#, 16#65#, 16#cd#, 16#79#, 16#2f#, 16#ea#, 16#9d#, 16#ef#, 16#4d#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#),
         5 => (16#a0#, 16#7d#, 16#ba#, 16#9e#, 16#4b#, 16#63#, 16#4c#, 16#02#, 16#cb#, 16#9a#, 16#f3#, 16#5e#, 16#d4#, 16#3b#, 16#df#, 16#9b#, 16#02#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#02#, 16#00#),
         6 => (16#40#, 16#fb#, 16#74#, 16#3d#, 16#97#, 16#c6#, 16#98#, 16#04#, 16#96#, 16#35#, 16#e7#, 16#bd#, 16#a8#, 16#77#, 16#be#, 16#37#, 16#05#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#),
         7 => (16#80#, 16#f6#, 16#e9#, 16#7a#, 16#2e#, 16#8d#, 16#31#, 16#09#, 16#2c#, 16#6b#, 16#ce#, 16#7b#, 16#51#, 16#ef#, 16#7c#, 16#6f#, 16#0a#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#08#, 16#00#),
         8 => (16#00#, 16#ed#, 16#d3#, 16#f5#, 16#5c#, 16#1a#, 16#63#, 16#12#, 16#58#, 16#d6#, 16#9c#, 16#f7#, 16#a2#, 16#de#, 16#f9#, 16#de#, 16#14#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#, 16#00#));

   --  Working digit array (holds < 2**320, ample for < 2**284 after fold 1).
   type Dig is array (0 .. 39) of I64;

   --  Big-integer value model (little-endian radix 256) used to prove the
   --  constant-time conditional subtract equals the mathematical operation.
   package BI renames Ada.Numerics.Big_Numbers.Big_Integers;
   use type BI.Big_Integer;
   package I64_BI is new BI.Signed_Conversions (Interfaces.Integer_64);

   function To_Bi (X : I64) return BI.Big_Integer is (I64_BI.To_Big_Integer (X))
     with Ghost;

   function Pw (K : Natural) return BI.Big_Integer is
     (if K = 0 then BI.To_Big_Integer (1) else 256 * Pw (K - 1))
     with Ghost, Subprogram_Variant => (Decreases => K), Post => Pw'Result > 0;

   --  Integer value of the low M byte-limbs of X.
   function Bval (X : Big; M : Natural) return BI.Big_Integer is
     (if M = 0 then BI.To_Big_Integer (0)
      else Bval (X, M - 1) + To_Bi (X (M - 1)) * Pw (M - 1))
     with Ghost, Pre => M <= 34, Subprogram_Variant => (Decreases => M);

   --  Frame: Bval of the low M limbs depends only on those limbs.
   procedure Lemma_Bval_Eq (X, Y : Big; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 34 and then (for all K in 0 .. M - 1 => X (K) = Y (K)),
          Post => Bval (X, M) = Bval (Y, M)
   is
   begin
      if M >= 1 then
         Lemma_Bval_Eq (X, Y, M - 1);
      end if;
   end Lemma_Bval_Eq;

   --  Lift an element-wise conditional select to the whole limb value: if every
   --  low limb of A is "if Borrow=0 then Diff else A_Old", so is value(A).  Done
   --  in a small-context lemma so it discharges fast and load-robustly.
   procedure Lemma_Bval_Cond (A, Diff, A_Old : Big; Borrow : I64; M : Natural)
     with Ghost, Subprogram_Variant => (Decreases => M),
          Pre  => M <= 34 and then Borrow in 0 .. 1
                  and then (for all K in 0 .. M - 1 =>
                              A (K) = (if Borrow = 0 then Diff (K) else A_Old (K))),
          Post => Bval (A, M) =
                    (if Borrow = 0 then Bval (Diff, M) else Bval (A_Old, M))
   is
   begin
      if M >= 1 then
         Lemma_Bval_Cond (A, Diff, A_Old, Borrow, M - 1);
      end if;
   end Lemma_Bval_Cond;

   --  The byte-mask select on one limb equals the conditional.  Isolated in a
   --  lemma so the bitvector reasoning runs in a minimal context (load-robust).
   procedure Lemma_Sel_I64 (Old_A, D : I64; Borrow : I64; Mask : Byte)
     with Ghost,
          Pre  => Old_A in 0 .. 255 and then D in 0 .. 255
                  and then Borrow in 0 .. 1
                  and then Mask = (if Borrow = 0 then 16#FF# else 16#00#),
          Post => I64 ((Byte (Old_A) and not Mask) or (Byte (D) and Mask))
                  = (if Borrow = 0 then D else Old_A)
   is
   begin
      --  Case-split on the mask so the bitvector step is concrete (Mask in
      --  {0x00, 0xFF}) and discharges without a full bit-blast under load.
      if Borrow = 0 then
         pragma Assert (Mask = 16#FF#);
         pragma Assert
           (((Byte (Old_A) and not Mask) or (Byte (D) and Mask)) = Byte (D));
      else
         pragma Assert (Mask = 16#00#);
         pragma Assert
           (((Byte (Old_A) and not Mask) or (Byte (D) and Mask)) = Byte (Old_A));
      end if;
   end Lemma_Sel_I64;

   --  Constant-time conditional subtract: A := A - L*2**J when A >= L*2**J,
   --  otherwise A is unchanged.  The difference and the final borrow are computed
   --  branch-free (the bias by 256 keeps each limb non-negative; bit 8 of T is
   --  the per-limb "no borrow" flag), then the result is chosen with a byte mask.
   --  No control flow or memory address depends on the secret reduced scalar,
   --  replacing the old early-return compare (Ge_Lsh) and sign-branch subtract.
   --  The postcondition proves it computes exactly the integer-valued conditional
   --  subtraction: value(A) becomes value(A) - value(L*2**J) when that is >= 0,
   --  else value(A) is unchanged -- i.e. equivalent to "if Ge_Lsh then Sub_Lsh".
   procedure Cond_Sub_Lsh (A : in out Big; J : Integer)
     with Global => null, Always_Terminates => True,
          Pre  => J in 0 .. 8 and then (for all K in Big'Range => A (K) in 0 .. 255),
          Post => (for all K in Big'Range => A (K) in 0 .. 255)
                  and then Bval (A, 34) =
                    (if Bval (A, 34)'Old >= Bval (Lsh (J), 34)
                     then Bval (A, 34)'Old - Bval (Lsh (J), 34)
                     else Bval (A, 34)'Old)
   is
      Borrow : I64 := 0;
      T      : I64;
      Diff   : Big := (others => 0);
      A_Old  : constant Big := A with Ghost;
      Snap   : Big with Ghost;    --  per-iteration snapshot for the frame lemma
      Br_In  : I64 with Ghost;    --  carry-in digit, ghost copy of Borrow
   begin
      for K in Big'Range loop
         Snap  := Diff;
         Br_In := Borrow;
         T := A (K) + 256 - Lsh (J) (K) - Borrow;     --  = Tr + 256, in 0 .. 511
         Diff (K) := T mod 256;
         Borrow := 1 - (T / 256);                     --  0 = no borrow, 1 = borrow
         --  The branch-free digit/borrow equal the original sign-branch subtract
         --  "if Tr < 0 then Tr+256, borrow:=1" (Tr = A(K) - Lsh(J)(K) - Br_In).
         pragma Assert (Diff (K) = A (K) - Lsh (J) (K) - Br_In + 256 * Borrow);
         --  Frame: writing Diff(K) leaves the value of the low K limbs unchanged,
         --  then one-level unfolds give the running borrow relation at K+1.
         Lemma_Bval_Eq (Snap, Diff, K);
         pragma Assert (Bval (Diff, K + 1) = Bval (Diff, K) + To_Bi (Diff (K)) * Pw (K));
         pragma Assert (Bval (A, K + 1) = Bval (A, K) + To_Bi (A (K)) * Pw (K));
         pragma Assert
           (Bval (Lsh (J), K + 1) = Bval (Lsh (J), K) + To_Bi (Lsh (J) (K)) * Pw (K));
         pragma Assert (Pw (K + 1) = 256 * Pw (K));
         --  Non-linear hints: bound Diff(K)*Pw(K) so Bval(Diff,K+1) < Pw(K+1).
         pragma Assert (Pw (K) > 0);
         pragma Assert (To_Bi (Diff (K)) * Pw (K) >= 0);
         pragma Assert (To_Bi (Diff (K)) * Pw (K) <= 255 * Pw (K));
         --  Multiply the per-limb digit equality by Pw(K) and fold 256*Pw(K) =
         --  Pw(K+1), so the running-borrow equality below is linear in the
         --  limb-value atoms (defeats the slow non-linear cancellation search).
         pragma Assert (To_Bi (Diff (K)) + To_Bi (Br_In)
            = To_Bi (A (K)) - To_Bi (Lsh (J) (K)) + 256 * To_Bi (Borrow));
         pragma Assert ((To_Bi (Diff (K)) + To_Bi (Br_In)) * Pw (K)
            = (To_Bi (A (K)) - To_Bi (Lsh (J) (K)) + 256 * To_Bi (Borrow)) * Pw (K));
         pragma Assert (256 * To_Bi (Borrow) * Pw (K) = To_Bi (Borrow) * Pw (K + 1));
         pragma Assert
           (To_Bi (Diff (K)) * Pw (K) + To_Bi (Br_In) * Pw (K)
            = To_Bi (A (K)) * Pw (K) - To_Bi (Lsh (J) (K)) * Pw (K)
              + To_Bi (Borrow) * Pw (K + 1));

         pragma Loop_Invariant (Borrow in 0 .. 1);
         pragma Loop_Invariant (for all M in Big'Range => A (M) = A_Old (M));
         pragma Loop_Invariant (for all M in Big'Range => Diff (M) in 0 .. 255);
         pragma Loop_Invariant
           (Bval (Diff, K + 1) >= 0 and then Bval (Diff, K + 1) < Pw (K + 1));
         --  Running borrow relation: the digits computed so far equal the true
         --  difference of the low limbs plus borrow*256**(k+1).
         pragma Loop_Invariant
           (Bval (Diff, K + 1)
            = Bval (A, K + 1) - Bval (Lsh (J), K + 1) + To_Bi (Borrow) * Pw (K + 1));
      end loop;

      pragma Assert
        (Bval (Diff, 34) = Bval (A, 34) - Bval (Lsh (J), 34) + To_Bi (Borrow) * Pw (34));
      --  So the final borrow is 0 exactly when value(A) >= value(L*2**J): the deep
      --  borrow-out <=> integer-comparison link.
      pragma Assert ((Borrow = 0) = (Bval (A, 34) >= Bval (Lsh (J), 34)));

      --  Borrow = 0 -> take the difference; else keep A.  Mask = 0xFF or 0.
      --  This loop only maintains the cheap, load-robust element-wise select
      --  (the byte-mask bitvector facts); the whole-value equality is lifted
      --  afterwards by Lemma_Bval_Cond, keeping every VC in here small.
      declare
         Mask : constant Byte := Byte (0) - Byte (1 - Borrow);
      begin
         --  Borrow is 0 or 1, so the byte mask is all-ones or all-zeros.
         pragma Assert (Mask = (if Borrow = 0 then 16#FF# else 16#00#));
         for K in Big'Range loop
            Lemma_Sel_I64 (A (K), Diff (K), Borrow, Mask);   --  A(K) here = A_Old(K)
            A (K) := I64 ((Byte (A (K)) and not Mask)
                          or (Byte (Diff (K)) and Mask));
            --  The masked select equals "if Borrow = 0 then Diff else A".
            pragma Assert (A (K) = (if Borrow = 0 then Diff (K) else A_Old (K)));
            pragma Loop_Invariant (for all M in Big'Range => A (M) in 0 .. 255);
            pragma Loop_Invariant
              (for all M in 0 .. K =>
                 A (M) = (if Borrow = 0 then Diff (M) else A_Old (M)));
            pragma Loop_Invariant
              (for all M in K + 1 .. Big'Last => A (M) = A_Old (M));
         end loop;
      end;

      --  Lift the element-wise select to the limb value (small-context lemma).
      Lemma_Bval_Cond (A, Diff, A_Old, Borrow, 34);
      pragma Assert
        (Bval (A, 34) = (if Borrow = 0 then Bval (Diff, 34) else Bval (A_Old, 34)));
   end Cond_Sub_Lsh;

   procedure ModL (R : out Byte_Array; X : Acc64)
     with Global => null, Always_Terminates => True,
          Pre  => R'Length = 32
                  and then (for all K in Acc64'Range => X (K) in 0 .. 2 ** 22)
   is
      W     : Dig := (others => 0);
      T     : Dig := (others => 0);
      V     : Big := (others => 0);
      S, Carry, B : I64;
   begin
      R := (others => 0);

      --  Fold pass 1 over the 64 input digits (each <= 2**22).
      for I in 0 .. 31 loop
         pragma Loop_Invariant
           (for all M in 0 .. I - 1 => W (M) >= 0 and then W (M) <= 2 ** 36);
         S := 0;
         for K in 0 .. 63 loop
            pragma Loop_Invariant (S >= 0 and then S <= I64 (K) * (2 ** 22 * 255));
            pragma Assert (X (K) * Pow256 (K) (I) <= 2 ** 22 * 255);
            S := S + X (K) * Pow256 (K) (I);
         end loop;
         W (I) := S;
      end loop;
      Carry := 0;
      for I in 0 .. 39 loop
         pragma Loop_Invariant (Carry >= 0 and then Carry <= 2 ** 36);
         pragma Loop_Invariant
           (for all M in Dig'Range => W (M) >= 0 and then W (M) <= 2 ** 36);
         pragma Loop_Invariant (for all M in 0 .. I - 1 => W (M) in 0 .. 255);
         S := W (I) + Carry;
         B := S mod 256;
         Carry := (S - B) / 256;
         W (I) := B;
      end loop;

      --  Fold passes 2 .. 9 collapse the (now byte-sized) high digits.
      for Pass in 2 .. 9 loop
         pragma Loop_Invariant (for all M in Dig'Range => W (M) in 0 .. 255);
         for I in 0 .. 31 loop
            pragma Loop_Invariant
              (for all M in 0 .. I - 1 => T (M) >= 0 and then T (M) <= 2 ** 22);
            S := 0;
            for K in 0 .. 39 loop
               pragma Loop_Invariant (S >= 0 and then S <= I64 (K) * (255 * 255));
               pragma Assert (W (K) * Pow256 (K) (I) <= 255 * 255);
               S := S + W (K) * Pow256 (K) (I);
            end loop;
            T (I) := S;
         end loop;
         for I in 32 .. 39 loop
            pragma Loop_Invariant
              (for all M in 0 .. I - 1 => T (M) >= 0 and then T (M) <= 2 ** 22);
            T (I) := 0;
         end loop;
         Carry := 0;
         for I in 0 .. 39 loop
            pragma Loop_Invariant (Carry >= 0 and then Carry <= 2 ** 22);
            pragma Loop_Invariant
              (for all M in Dig'Range => T (M) >= 0 and then T (M) <= 2 ** 22);
            pragma Loop_Invariant (for all M in 0 .. I - 1 => W (M) in 0 .. 255);
            S := T (I) + Carry;
            B := S mod 256;
            Carry := (S - B) / 256;
            W (I) := B;
         end loop;
      end loop;

      --  value < 2**261 now lives in W(0..33); freeze below L.
      for I in 0 .. 33 loop
         pragma Loop_Invariant (for all M in 0 .. I - 1 => V (M) in 0 .. 255);
         V (I) := W (I);
      end loop;
      for J in reverse 0 .. 8 loop
         pragma Loop_Invariant (for all M in Big'Range => V (M) in 0 .. 255);
         Cond_Sub_Lsh (V, J);
      end loop;
      for I in 0 .. 31 loop
         pragma Loop_Invariant (for all M in Big'Range => V (M) in 0 .. 255);
         R (R'First + I) := Byte (V (I));
      end loop;
   end ModL;

   procedure Reduce32 (R : out Byte_Array; H : Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => R'Length = 32 and then H'Length = 64
   is
      X : constant Acc64 :=
        (for K in Acc64'Range => I64 (H (H'First + K)));
   begin
      ModL (R, X);
   end Reduce32;


   --------------------------------------------------------------------------
   --  Public API.
   --------------------------------------------------------------------------

   procedure Keypair (Seed : Byte_Array; Public_Key : out Byte_Array) is
      D64 : Byte_Array (1 .. 64);
      Ah  : Byte_Array (1 .. 32);
   begin
      SPARK.Crypto.SHA2.SHA512 (Seed, D64);
      Ah := D64 (1 .. 32);
      Ah (1)  := Ah (1) and 248;
      Ah (32) := (Ah (32) and 127) or 64;
      Pack_Point (Public_Key, Scalarbase (Ah));
   end Keypair;

   procedure Sign
     (Seed      : Byte_Array;
      Message   : Byte_Array;
      Signature : out Byte_Array)
   is
      Len   : constant Natural := Message'Length;
      D64   : Byte_Array (1 .. 64);
      Ah    : Byte_Array (1 .. 32);
      Pub   : Byte_Array (1 .. 32);
      Rr    : Byte_Array (1 .. 32);
      Hr    : Byte_Array (1 .. 32);
      SS    : Byte_Array (1 .. 32);
      X64   : Acc64 := (others => 0);
   begin
      Signature := (others => 0);
      SPARK.Crypto.SHA2.SHA512 (Seed, D64);
      Ah := D64 (1 .. 32);
      Ah (1)  := Ah (1) and 248;
      Ah (32) := (Ah (32) and 127) or 64;
      Pack_Point (Pub, Scalarbase (Ah));

      --  r = H(prefix || M) reduced; R = [r] B.
      declare
         Buf : Byte_Array (1 .. 32 + Len) := (others => 0);
         RH  : Byte_Array (1 .. 64);
      begin
         Buf (1 .. 32) := D64 (33 .. 64);
         if Len > 0 then
            Buf (33 .. 32 + Len) := Message;
         end if;
         SPARK.Crypto.SHA2.SHA512 (Buf, RH);
         Reduce32 (Rr, RH);
      end;
      Pack_Point (SS, Scalarbase (Rr));
      Signature (Signature'First .. Signature'First + 31) := SS;

      --  h = H(R || A || M) reduced.
      declare
         Buf2 : Byte_Array (1 .. 64 + Len) := (others => 0);
         HH   : Byte_Array (1 .. 64);
      begin
         Buf2 (1 .. 32)  := SS;
         Buf2 (33 .. 64) := Pub;
         if Len > 0 then
            Buf2 (65 .. 64 + Len) := Message;
         end if;
         SPARK.Crypto.SHA2.SHA512 (Buf2, HH);
         Reduce32 (Hr, HH);
      end;

      --  S = (r + h * a) mod L.
      for I in 0 .. 31 loop
         pragma Loop_Invariant
           (for all K in Acc64'Range => X64 (K) >= 0 and then X64 (K) <= 255);
         X64 (I) := I64 (Rr (Rr'First + I));
      end loop;
      for I in 0 .. 31 loop
         for J in 0 .. 31 loop
            pragma Loop_Invariant
              (for all K in Acc64'Range =>
                 (if K >= I and then K <= I + J - 1
                  then X64 (K) >= 0 and then X64 (K) <= 255 + (I64 (I) + 1) * 65_025
                  else X64 (K) >= 0 and then X64 (K) <= 255 + I64 (I) * 65_025));
            pragma Assert
              (I64 (Hr (Hr'First + I)) * I64 (Ah (Ah'First + J)) <= 65_025);
            X64 (I + J) :=
              X64 (I + J) + I64 (Hr (Hr'First + I)) * I64 (Ah (Ah'First + J));
         end loop;
         pragma Loop_Invariant
           (for all K in Acc64'Range => X64 (K) >= 0
              and then X64 (K) <= 255 + (I64 (I) + 1) * 65_025);
      end loop;
      pragma Assert
        (for all K in Acc64'Range => X64 (K) in 0 .. 2 ** 22);
      ModL (SS, X64);
      Signature (Signature'First + 32 .. Signature'First + 63) := SS;
   end Sign;

   function Verify
     (Public_Key : Byte_Array;
      Message    : Byte_Array;
      Signature  : Byte_Array) return Boolean
   is
      Len  : constant Natural := Message'Length;
      Q    : Point;
      Ok   : Boolean;
      Hr   : Byte_Array (1 .. 32);
      T32  : Byte_Array (1 .. 32);
   begin
      Unpackneg (Q, Public_Key, Ok);
      if not Ok then
         return False;
      end if;

      declare
         Buf : Byte_Array (1 .. 64 + Len) := (others => 0);
         HH  : Byte_Array (1 .. 64);
      begin
         Buf (1 .. 32)  := Signature (Signature'First .. Signature'First + 31);
         Buf (33 .. 64) := Public_Key;
         if Len > 0 then
            Buf (65 .. 64 + Len) := Message;
         end if;
         SPARK.Crypto.SHA2.SHA512 (Buf, HH);
         Reduce32 (Hr, HH);
      end;

      declare
         P  : Point := Scalarmult (Q, Hr);
         Qb : constant Point :=
           Scalarbase (Signature (Signature'First + 32 .. Signature'First + 63));
      begin
         P := Pt_Add (P, Qb);
         Pack_Point (T32, P);
      end;

      return T32 = Signature (Signature'First .. Signature'First + 31);
   end Verify;

end SPARK.Crypto.Ed25519;
