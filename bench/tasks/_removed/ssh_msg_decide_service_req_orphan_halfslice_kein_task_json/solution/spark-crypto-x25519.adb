with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Crypto.Curve25519;
with SPARK.Crypto.X25519_Model;
with Ada.Numerics.Big_Numbers.Big_Integers;

package body SPARK.Crypto.X25519
  with SPARK_Mode => On
is
   package C25 renames SPARK.Crypto.Curve25519;
   use type C25.GF;

   subtype GF is C25.GF;

   --  Ghost field-arithmetic model (RFC 7748 §5 ladder over GF(p)).
   package Big renames Ada.Numerics.Big_Numbers.Big_Integers;
   use type Big.Big_Integer;
   package Mdl renames SPARK.Crypto.X25519_Model;
   use type Mdl.Fp_State;

   --  The Montgomery curve constant (a24 = 121665) as a field element.
   function A24 return GF
     with Post => C25.In_Bound (A24'Result, C25.Brd)
                  and then C25.To_Fp (A24'Result) = 121665
   is
      O : GF := (others => 0);
   begin
      O (0) := 16#DB41#;   --  121665 = 0x1DB41 = 0xDB41 + (1 << 16)
      O (1) := 1;
      pragma Assert (C25.Val (O) = 121665);
      return O;
   end A24;

   --  One RFC 7748 §5 Montgomery-ladder step, proved here (in a tight local
   --  context) to refine the field-level model step Fp_Step over GF(p): the
   --  conditional swap by Bit, the differential double-and-add against the
   --  difference point X, then the swap back.  Isolating the step keeps the
   --  heavy double-add proof out of the ladder loop's verification context.
   procedure Ladder_Step (A, B, C, D : in out GF; X : GF; Bit : Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => C25.In_Bound (A, C25.Brd) and then C25.In_Bound (B, C25.Brd)
                  and then C25.In_Bound (C, C25.Brd)
                  and then C25.In_Bound (D, C25.Brd)
                  and then C25.In_Bound (X, C25.Brd),
          Post => C25.In_Bound (A, C25.Brd) and then C25.In_Bound (B, C25.Brd)
                  and then C25.In_Bound (C, C25.Brd)
                  and then C25.In_Bound (D, C25.Brd)
                  and then C25.To_Fp (A) =
                    Mdl.Fp_Step (C25.To_Fp (X),
                      (X2 => C25.To_Fp (A'Old), Z2 => C25.To_Fp (C'Old),
                       X3 => C25.To_Fp (B'Old), Z3 => C25.To_Fp (D'Old)), Bit).X2
                  and then C25.To_Fp (C) =
                    Mdl.Fp_Step (C25.To_Fp (X),
                      (X2 => C25.To_Fp (A'Old), Z2 => C25.To_Fp (C'Old),
                       X3 => C25.To_Fp (B'Old), Z3 => C25.To_Fp (D'Old)), Bit).Z2
                  and then C25.To_Fp (B) =
                    Mdl.Fp_Step (C25.To_Fp (X),
                      (X2 => C25.To_Fp (A'Old), Z2 => C25.To_Fp (C'Old),
                       X3 => C25.To_Fp (B'Old), Z3 => C25.To_Fp (D'Old)), Bit).X3
                  and then C25.To_Fp (D) =
                    Mdl.Fp_Step (C25.To_Fp (X),
                      (X2 => C25.To_Fp (A'Old), Z2 => C25.To_Fp (C'Old),
                       X3 => C25.To_Fp (B'Old), Z3 => C25.To_Fp (D'Old)), Bit).Z3
   is
      E, F : GF;
      X1 : constant Big.Big_Integer := C25.To_Fp (X) with Ghost;
      --  Entry state (x2,z2,x3,z3) as field elements (plain aggregate).
      St : constant Mdl.Fp_State :=
        (X2 => C25.To_Fp (A), Z2 => C25.To_Fp (C),
         X3 => C25.To_Fp (B), Z3 => C25.To_Fp (D)) with Ghost;
      --  Bit-swapped operands.  Set by an if-statement, not a conditional-
      --  expression ghost constant (which crashes GNAT codegen under the
      --  assertions-ignored runtime profile).
      SA, SC, SB, SD : Big.Big_Integer with Ghost;
   begin
      if Bit then
         SA := St.X3; SC := St.Z3; SB := St.X2; SD := St.Z2;
      else
         SA := St.X2; SC := St.Z2; SB := St.X3; SD := St.Z3;
      end if;

      declare
         --  Field-level differential double-and-add (RFC 7748 §5).
         E1  : constant Big.Big_Integer := (SA + SC) mod C25.P with Ghost;
         A1  : constant Big.Big_Integer := (SA - SC) mod C25.P with Ghost;
         C1F : constant Big.Big_Integer := (SB + SD) mod C25.P with Ghost;
         B1F : constant Big.Big_Integer := (SB - SD) mod C25.P with Ghost;
         D1  : constant Big.Big_Integer := (E1 * E1) mod C25.P with Ghost;
         F1  : constant Big.Big_Integer := (A1 * A1) mod C25.P with Ghost;
         A2  : constant Big.Big_Integer := (C1F * A1) mod C25.P with Ghost;
         C2  : constant Big.Big_Integer := (B1F * E1) mod C25.P with Ghost;
         E2  : constant Big.Big_Integer := (A2 + C2) mod C25.P with Ghost;
         A3  : constant Big.Big_Integer := (A2 - C2) mod C25.P with Ghost;
         B2  : constant Big.Big_Integer := (A3 * A3) mod C25.P with Ghost;
         C3  : constant Big.Big_Integer := (D1 - F1) mod C25.P with Ghost;
         A4  : constant Big.Big_Integer := (C3 * 121665) mod C25.P with Ghost;
         A5  : constant Big.Big_Integer := (A4 + D1) mod C25.P with Ghost;
         C4  : constant Big.Big_Integer := (C3 * A5) mod C25.P with Ghost;
         A6  : constant Big.Big_Integer := (D1 * F1) mod C25.P with Ghost;
         D2  : constant Big.Big_Integer := (B2 * X1) mod C25.P with Ghost;
         B3  : constant Big.Big_Integer := (E2 * E2) mod C25.P with Ghost;
      begin
         C25.Sel (A, B, Bit);
         C25.Sel (C, D, Bit);
         pragma Assert (C25.To_Fp (A) = SA);
         pragma Assert (C25.To_Fp (C) = SC);
         pragma Assert (C25.To_Fp (B) = SB);
         pragma Assert (C25.To_Fp (D) = SD);
         E := C25.Add (A, C);    pragma Assert (C25.To_Fp (E) = E1);
         A := C25.Sub (A, C);    pragma Assert (C25.To_Fp (A) = A1);
         C := C25.Add (B, D);    pragma Assert (C25.To_Fp (C) = C1F);
         B := C25.Sub (B, D);    pragma Assert (C25.To_Fp (B) = B1F);
         D := C25.Square (E);    pragma Assert (C25.To_Fp (D) = D1);
         F := C25.Square (A);    pragma Assert (C25.To_Fp (F) = F1);
         A := C25.Mul (C, A);    pragma Assert (C25.To_Fp (A) = A2);
         C := C25.Mul (B, E);    pragma Assert (C25.To_Fp (C) = C2);
         E := C25.Add (A, C);    pragma Assert (C25.To_Fp (E) = E2);
         A := C25.Sub (A, C);    pragma Assert (C25.To_Fp (A) = A3);
         B := C25.Square (A);    pragma Assert (C25.To_Fp (B) = B2);
         C := C25.Sub (D, F);    pragma Assert (C25.To_Fp (C) = C3);
         A := C25.Mul (C, A24);  pragma Assert (C25.To_Fp (A) = A4);
         A := C25.Add (A, D);    pragma Assert (C25.To_Fp (A) = A5);
         C := C25.Mul (C, A);    pragma Assert (C25.To_Fp (C) = C4);
         A := C25.Mul (D, F);    pragma Assert (C25.To_Fp (A) = A6);
         D := C25.Mul (B, X);    pragma Assert (C25.To_Fp (D) = D2);
         B := C25.Square (E);    pragma Assert (C25.To_Fp (B) = B3);
         --  Swap back: the four coordinates are the field step's outputs.
         C25.Sel (A, B, Bit);
         C25.Sel (C, D, Bit);
         pragma Assert (C25.To_Fp (A) = (if Bit then B3 else A6));
         pragma Assert (C25.To_Fp (C) = (if Bit then D2 else C4));
         pragma Assert (C25.To_Fp (B) = (if Bit then A6 else B3));
         pragma Assert (C25.To_Fp (D) = (if Bit then C4 else D2));

         --  These four ghost values are exactly the model's DA_* expression
         --  functions (definitional unfold, one Fp_* layer at a time).
         pragma Assert (Mdl.DA_E1 (SA, SC) = E1);
         pragma Assert (Mdl.DA_A1 (SA, SC) = A1);
         pragma Assert (Mdl.DA_C1 (SB, SD) = C1F);
         pragma Assert (Mdl.DA_B1 (SB, SD) = B1F);
         pragma Assert (Mdl.DA_D1 (SA, SC) = D1);
         pragma Assert (Mdl.DA_F1 (SA, SC) = F1);
         pragma Assert (Mdl.DA_A2 (SA, SC, SB, SD) = A2);
         pragma Assert (Mdl.DA_C2 (SA, SC, SB, SD) = C2);
         pragma Assert (Mdl.Fp_Add (A2, C2) = E2);
         pragma Assert (Mdl.Fp_Sub (A2, C2) = A3);
         pragma Assert (Mdl.Fp_Sqr (A3) = B2);
         pragma Assert (Mdl.Fp_Sub (D1, F1) = C3);
         pragma Assert (Mdl.Fp_Mul (C3, 121665) = A4);
         pragma Assert (Mdl.Fp_Add (A4, D1) = A5);
         pragma Assert (A6 = Mdl.DA_X2 (SA, SC));
         pragma Assert (C4 = Mdl.DA_Z2 (SA, SC));
         pragma Assert (B3 = Mdl.DA_X3 (SA, SC, SB, SD));
         pragma Assert (D2 = Mdl.DA_Z3 (X1, SA, SC, SB, SD));
         --  The new (A,C,B,D) is exactly one field step from the entry state.
         pragma Assert (C25.To_Fp (A) = Mdl.Fp_Step (X1, St, Bit).X2);
         pragma Assert (C25.To_Fp (C) = Mdl.Fp_Step (X1, St, Bit).Z2);
         pragma Assert (C25.To_Fp (B) = Mdl.Fp_Step (X1, St, Bit).X3);
         pragma Assert (C25.To_Fp (D) = Mdl.Fp_Step (X1, St, Bit).Z3);
      end;
   end Ladder_Step;

   procedure X25519
     (Scalar  : Byte_Array;
      U_Coord : Byte_Array;
      Result  : out Byte_Array)
   is
      --  Initialised up-front: SPARK flow analysis is not index-sensitive, so a
      --  loop invariant that reads Z would otherwise flag partial initialisation.
      Z : Byte_Array (1 .. 32) := (others => 0);
      X : constant GF := C25.Unpack (U_Coord);
      A : GF := C25.One;
      B : GF := C25.Unpack (U_Coord);
      C : GF := C25.Zero;
      D : GF := C25.One;
      Bit : Boolean;
      --  Field element of the (bit-255-masked) input u-coordinate.  X never
      --  changes, so its residue X1 is the ladder's fixed difference point.
      X1 : constant Big.Big_Integer := C25.To_Fp (X) with Ghost;
   begin
      --  Clamp the scalar (RFC 7748 §5): clear bits 0..2 of byte 0, clear bit
      --  255 and set bit 254.
      for I in Z'Range loop
         Z (I) := Scalar (Scalar'First + (I - Z'First));
         pragma Loop_Invariant
           (for all M in Z'First .. I =>
              Z (M) = Scalar (Scalar'First + (M - Z'First)));
      end loop;
      Z (Z'First)      := Z (Z'First) and 248;
      Z (Z'First + 31) := (Z (Z'First + 31) and 127) or 64;

      --  Ladder base state (RFC 7748 §5 initialise): (x2,z2,x3,z3) = (1,0,u,1),
      --  which is exactly Fp_Ladder at the top index 255 (no bits processed yet).
      pragma Assert (X1 >= 0 and then X1 < C25.P);   --  To_Fp is a residue
      pragma Assert (C25.To_Fp (A) = 1);
      pragma Assert (C25.To_Fp (C) = 0);
      pragma Assert (C25.To_Fp (B) = X1);
      pragma Assert (C25.To_Fp (D) = 1);
      pragma Assert (Mdl.Fp_Ladder (Scalar, X1, 255).X2 = 1);
      pragma Assert (Mdl.Fp_Ladder (Scalar, X1, 255).Z2 = 0);
      pragma Assert (Mdl.Fp_Ladder (Scalar, X1, 255).X3 = X1);
      pragma Assert (Mdl.Fp_Ladder (Scalar, X1, 255).Z3 = 1);

      --  Montgomery ladder over bits 254 .. 0.
      for I in reverse 0 .. 254 loop
         declare
            J   : constant Natural := I / 8;            --  byte index 0 .. 31
            K   : constant Natural := I mod 8;           --  bit in byte 0 .. 7
            SB0 : constant Interfaces.Unsigned_8 :=
              Scalar (Scalar'First + J);                 --  raw scalar byte
            ZB  : constant Interfaces.Unsigned_8 :=
              Z (Z'First + J);                           --  clamped byte
         begin
            Bit := (Interfaces.Shift_Right (ZB, K) and 1) = 1;

            --  The clamped byte in terms of the raw scalar byte (RFC §5).
            pragma Assert
              (ZB = (if J = 0 then SB0 and 248
                     elsif J = 31 then (SB0 and 127) or 64
                     else SB0));

            --  Show Bit equals the model's Scalar_Bit, case-split on the byte.
            if J in 1 .. 30 then
               pragma Assert (I > 2 and then I /= 254);
               pragma Assert (Bit = Mdl.Bit_Of (Scalar, I));
            elsif J = 0 then
               pragma Assert (K = I and then I <= 7);
               if I <= 2 then
                  --  bits 0..2 are cleared by "and 248".
                  pragma Assert ((Interfaces.Shift_Right (ZB, K) and 1) = 0);
               else
                  --  bits 3..7 survive "and 248" unchanged.
                  pragma Assert
                    ((Interfaces.Shift_Right (ZB, K) and 1)
                     = (Interfaces.Shift_Right (SB0, K) and 1));
                  pragma Assert (Bit = Mdl.Bit_Of (Scalar, I));
               end if;
            else  --  J = 31
               pragma Assert (K = I - 248 and then I in 248 .. 254);
               if I = 254 then
                  --  bit 254 (bit 6 of byte 31) is forced to 1 by "or 64".
                  pragma Assert ((Interfaces.Shift_Right (ZB, 6) and 1) = 1);
               else
                  --  bits 0..5 survive "and 127 | or 64" unchanged.
                  pragma Assert
                    ((Interfaces.Shift_Right (ZB, K) and 1)
                     = (Interfaces.Shift_Right (SB0, K) and 1));
                  pragma Assert (Bit = Mdl.Bit_Of (Scalar, I));
               end if;
            end if;
            pragma Assert (Bit = Mdl.Scalar_Bit (Scalar, I));
         end;

         --  Entry state = Fp_Ladder(...,I+1) (inductive hypothesis of the
         --  loop-bottom invariant).  Stated as separate asserts: GNAT's frontend
         --  overflows compiling several recursive ghost calls joined by "and
         --  then" into one expression (runtime build, assertions ignored).
         pragma Assert (C25.To_Fp (A) = Mdl.Fp_Ladder (Scalar, X1, I + 1).X2);
         pragma Assert (C25.To_Fp (C) = Mdl.Fp_Ladder (Scalar, X1, I + 1).Z2);
         pragma Assert (C25.To_Fp (B) = Mdl.Fp_Ladder (Scalar, X1, I + 1).X3);
         pragma Assert (C25.To_Fp (D) = Mdl.Fp_Ladder (Scalar, X1, I + 1).Z3);

         --  One RFC 7748 §5 ladder step, proved to refine Fp_Step over GF(p).
         Ladder_Step (A, B, C, D, X, Bit);

         --  Compose: Fp_Step(X1, Fp_Ladder(...,I+1), Scalar_Bit) = Fp_Ladder
         --  (...,I).  Bit = Scalar_Bit (Scalar, I) holds from the clamp above.
         pragma Assert (C25.To_Fp (A) = Mdl.Fp_Ladder (Scalar, X1, I).X2);
         pragma Assert (C25.To_Fp (C) = Mdl.Fp_Ladder (Scalar, X1, I).Z2);
         pragma Assert (C25.To_Fp (B) = Mdl.Fp_Ladder (Scalar, X1, I).X3);
         pragma Assert (C25.To_Fp (D) = Mdl.Fp_Ladder (Scalar, X1, I).Z3);

         --  Post-body: the state has advanced one rung to Fp_Ladder at index I.
         --  Stated again at the loop bottom so that, after the loop completes at
         --  I = 0, the final ladder state is available to the inversion/encode.
         pragma Loop_Invariant (C25.In_Bound (A, C25.Brd));
         pragma Loop_Invariant (C25.In_Bound (B, C25.Brd));
         pragma Loop_Invariant (C25.In_Bound (C, C25.Brd));
         pragma Loop_Invariant (C25.In_Bound (D, C25.Brd));
         pragma Loop_Invariant (C25.In_Bound (X, C25.Brd));
         pragma Loop_Invariant
           (C25.To_Fp (A) = Mdl.Fp_Ladder (Scalar, X1, I).X2);
         pragma Loop_Invariant
           (C25.To_Fp (C) = Mdl.Fp_Ladder (Scalar, X1, I).Z2);
         pragma Loop_Invariant
           (C25.To_Fp (B) = Mdl.Fp_Ladder (Scalar, X1, I).X3);
         pragma Loop_Invariant
           (C25.To_Fp (D) = Mdl.Fp_Ladder (Scalar, X1, I).Z3);
      end loop;

      --  Final state (x2, z2) of the ladder (RFC 7748 §5: process bits 254..0).
      pragma Assert (C25.To_Fp (A) = Mdl.Fp_Ladder (Scalar, X1, 0).X2);
      pragma Assert (C25.To_Fp (C) = Mdl.Fp_Ladder (Scalar, X1, 0).Z2);

      --  Result = x2 / z2 = x2 * z2**(p-2)  (RFC §5: return x_2 * (z_2)^(p-2)).
      C := C25.Inv (C);
      pragma Assert
        (C25.To_Fp (C)
         = C25.Fp_Pow (Mdl.Fp_Ladder (Scalar, X1, 0).Z2, C25.P - 2));
      A := C25.Mul (A, C);
      pragma Assert (C25.To_Fp (A) = Mdl.X25519_Fp (Scalar, X1));
      C25.Pack (Result, A);
      pragma Assert (C25.Bytes_Val (Result, 32) = Mdl.X25519_Fp (Scalar, X1));
      --  X1 = To_Fp(Unpack(U)) is exactly the model's Decode_U(U) (both are
      --  (LE-decode mod 2**255) mod p), so the result equals the public spec.
      pragma Assert (X1 = Mdl.Decode_U (U_Coord));
   end X25519;

   function Base_Point return Key_Bytes is
      R : Byte_Array (1 .. Key_Length) := (others => 0);
   begin
      R (R'First) := 9;
      return R;
   end Base_Point;

   procedure Public_Key (Secret : Byte_Array; Public : out Byte_Array) is
   begin
      X25519 (Secret, Base_Point, Public);
   end Public_Key;

end SPARK.Crypto.X25519;
