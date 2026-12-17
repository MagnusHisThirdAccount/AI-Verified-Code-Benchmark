--  Ghost functional-correctness MODEL for X25519 (RFC 7748 §5).
--
--  This package has no runtime footprint (it is wholly Ghost): it exists to be
--  read side-by-side with RFC 7748 by a human reviewer, and to be the spec that
--  gnatprove discharges the implementation against.  Field elements are the
--  canonical residues in [0, p), p = 2**255 - 19, modelled as Big_Integer; the
--  prime and the limb->residue map To_Fp are reused from the proven
--  SPARK.Crypto.Curve25519 value model so there is a single source of truth.
--
--  Stage 2 scope (this file): the Montgomery ladder evaluated in GF(p) --- the
--  RFC §5 pseudocode lifted to field arithmetic (Fp_Step / Fp_Ladder), plus the
--  scalar clamp/decode and u-coordinate decode/encode (Decode_Scalar, Decode_U,
--  Encode_Fp).  Stage 3 (Curve_Model: this ladder == elliptic-curve scalar
--  multiplication) is a separate package.

with Interfaces;
with Ada.Numerics.Big_Numbers.Big_Integers;
with SPARK.Crypto.Curve25519;

--  Sibling (not child) of SPARK.Crypto.X25519 so the X25519 spec may "with" it
--  to state the functional postcondition (a parent unit cannot name its own
--  child in its context clause).
package SPARK.Crypto.X25519_Model
  with SPARK_Mode => On, Ghost
is
   use type Interfaces.Unsigned_8;
   package Big renames Ada.Numerics.Big_Numbers.Big_Integers;
   use type Big.Big_Integer;

   package C25 renames SPARK.Crypto.Curve25519;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  The field prime, p = 2**255 - 19 (RFC 7748 §4.1).  Same value as the
   --  Curve25519 limb model's P; named here so the model reads against the RFC.
   function P return Big.Big_Integer renames C25.P;

   --------------------------------------------------------------------------
   --  Field-state and one ladder step over GF(p)  (RFC 7748 §5 inner block).
   --------------------------------------------------------------------------

   --  Projective x-only working state (x2, z2, x3, z3), each a residue in [0,p).
   type Fp_State is record
      X2, Z2, X3, Z3 : Big.Big_Integer;
   end record;

   --  RFC 7748 §5 differential double-and-add, written over the post-swap
   --  operands (SA,SC) = (x2,z2) and (SB,SD) = (x3,z3).  Each expression
   --  function names exactly one RFC line so the block can be diffed by eye;
   --  the implementation's per-operation asserts use these same definitions.
   function Fp_Add (X, Y : Big.Big_Integer) return Big.Big_Integer is
     ((X + Y) mod P);
   function Fp_Sub (X, Y : Big.Big_Integer) return Big.Big_Integer is
     ((X - Y) mod P);
   function Fp_Mul (X, Y : Big.Big_Integer) return Big.Big_Integer is
     ((X * Y) mod P);
   function Fp_Sqr (X : Big.Big_Integer) return Big.Big_Integer is
     ((X * X) mod P);

   --  The eight intermediate field values of the double-add (the names mirror
   --  the implementation's E1,A1,C1,B1,D1,F1,... ghost constants).
   function DA_E1 (SA, SC : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Add (SA, SC));                                   --  A = x2+z2
   function DA_A1 (SA, SC : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Sub (SA, SC));                                   --  B = x2-z2
   function DA_C1 (SB, SD : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Add (SB, SD));                                   --  C = x3+z3
   function DA_B1 (SB, SD : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Sub (SB, SD));                                   --  D = x3-z3
   function DA_D1 (SA, SC : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Sqr (DA_E1 (SA, SC)));                           --  AA = A^2
   function DA_F1 (SA, SC : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Sqr (DA_A1 (SA, SC)));                           --  BB = B^2
   function DA_A2 (SA, SC, SB, SD : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Mul (DA_C1 (SB, SD), DA_A1 (SA, SC)));           --  CB = C*B
   function DA_C2 (SA, SC, SB, SD : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Mul (DA_B1 (SB, SD), DA_E1 (SA, SC)));           --  DA = D*A

   --  Resulting coordinates (before the swap-back), as RFC §5:
   --    x3 = (DA+CB)^2,  z3 = x1*(DA-CB)^2,  x2 = AA*BB,  z2 = E*(AA + a24*E)
   --  with E = AA-BB and a24 = 121665.
   function DA_X3 (SA, SC, SB, SD : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Sqr (Fp_Add (DA_A2 (SA, SC, SB, SD), DA_C2 (SA, SC, SB, SD))));
   function DA_Z3 (X1, SA, SC, SB, SD : Big.Big_Integer) return Big.Big_Integer
     is
     (Fp_Mul (Fp_Sqr (Fp_Sub (DA_A2 (SA, SC, SB, SD),
                              DA_C2 (SA, SC, SB, SD))), X1));
   function DA_X2 (SA, SC : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Mul (DA_D1 (SA, SC), DA_F1 (SA, SC)));           --  x2 = AA*BB
   function DA_Z2 (SA, SC : Big.Big_Integer) return Big.Big_Integer is
     (Fp_Mul (Fp_Sub (DA_D1 (SA, SC), DA_F1 (SA, SC)),    --  E=AA-BB
              Fp_Add (Fp_Mul (Fp_Sub (DA_D1 (SA, SC), DA_F1 (SA, SC)), 121665),
                      DA_D1 (SA, SC))));                   --  E*(a24*E + AA)

   --  One full ladder step (RFC §5 loop body): conditional swap by Bit, the
   --  double-and-add, then swap back.  Bit selects which of (x2,z2)/(x3,z3) is
   --  the "current" point; swapping back restores the (x2,z2) | (x3,z3) layout.
   function Fp_Step (X1 : Big.Big_Integer; S : Fp_State; Bit : Boolean)
     return Fp_State
   is
     (declare
        SA : constant Big.Big_Integer := (if Bit then S.X3 else S.X2);
        SC : constant Big.Big_Integer := (if Bit then S.Z3 else S.Z2);
        SB : constant Big.Big_Integer := (if Bit then S.X2 else S.X3);
        SD : constant Big.Big_Integer := (if Bit then S.Z2 else S.Z3);
        RX2 : constant Big.Big_Integer := DA_X2 (SA, SC);
        RZ2 : constant Big.Big_Integer := DA_Z2 (SA, SC);
        RX3 : constant Big.Big_Integer := DA_X3 (SA, SC, SB, SD);
        RZ3 : constant Big.Big_Integer := DA_Z3 (X1, SA, SC, SB, SD);
      begin
        (X2 => (if Bit then RX3 else RX2),
         Z2 => (if Bit then RZ3 else RZ2),
         X3 => (if Bit then RX2 else RX3),
         Z3 => (if Bit then RZ2 else RZ3)));

   --------------------------------------------------------------------------
   --  Decode / encode  (RFC 7748 §5).
   --------------------------------------------------------------------------

   --  i-th bit (0 = lsb) of the byte string B's little-endian integer value.
   function Bit_Of (B : Byte_Array; I : Natural) return Boolean is
     ((Interfaces.Shift_Right (B (B'First + I / 8),
                               I mod 8) and 1) = 1)
     with Pre => I / 8 < B'Length;

   --  Clamped scalar (RFC §5 decodeScalar25519): clear bits 0..2 of byte 0,
   --  clear bit 255, set bit 254.  Returned as the cleared/forced bit at index I
   --  (only bits 0 .. 254 are read by the ladder; bit 255 is the cleared one).
   function Scalar_Bit (Scalar : Byte_Array; I : Natural) return Boolean is
     (if I = 254 then True
      elsif I <= 2 then False
      else Bit_Of (Scalar, I))
     with Pre => Scalar'Length = 32 and then I <= 254;

   --  u-coordinate as a field element: mask bit 255, decode little-endian, mod p
   --  (RFC §5 decodeUCoordinate then a field reduction).  Bytes_Val mod 2**255
   --  is the bit-255 mask; the outer mod p is the field reduction.
   function Decode_U (U_Coord : Byte_Array) return Big.Big_Integer is
     ((C25.Bytes_Val (U_Coord, 32) mod C25.Pw2 (255)) mod P)
     with Pre => U_Coord'Length = 32,
          Post => Decode_U'Result >= 0 and then Decode_U'Result < P;

   --------------------------------------------------------------------------
   --  The ladder evaluated in GF(p)  (RFC 7748 §5 main loop, bits 254 .. 0).
   --------------------------------------------------------------------------

   --  State after processing scalar bits 254 down to Hi (inclusive).  Hi = 255
   --  is the initial state (x2,z2,x3,z3) = (1,0,u,1); each lower index applies
   --  one Fp_Step for that bit.  (Recurses upward toward the fixed base 255.)
   function Fp_Ladder (Scalar : Byte_Array; X1 : Big.Big_Integer; Hi : Natural)
     return Fp_State
   is
     (if Hi >= 255
      then (X2 => Big.To_Big_Integer (1), Z2 => Big.To_Big_Integer (0),
            X3 => X1 mod P,               Z3 => Big.To_Big_Integer (1))
      else Fp_Step (X1, Fp_Ladder (Scalar, X1, Hi + 1),
                    Scalar_Bit (Scalar, Hi)))
     with Pre => Scalar'Length = 32 and then Hi <= 255,
          Subprogram_Variant => (Decreases => 255 - Hi);

   --  The X25519 result as a field element (RFC 7748 §5 return value): the
   --  final ladder state's x2/z2 = x2 * z2^(p-2) in GF(p) (Fermat inverse).
   --  X1 is the decoded u-coordinate (Decode_U of the input bytes).
   function X25519_Fp (Scalar : Byte_Array; X1 : Big.Big_Integer)
     return Big.Big_Integer
   is
     (Fp_Mul (Fp_Ladder (Scalar, X1, 0).X2,
              C25.Fp_Pow (Fp_Ladder (Scalar, X1, 0).Z2, P - 2)))
     with Pre => Scalar'Length = 32;

end SPARK.Crypto.X25519_Model;
