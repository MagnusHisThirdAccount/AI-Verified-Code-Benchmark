with SPARK.Crypto.SHA3;
with SPARK.Crypto.Random;
with SPARK.Crypto.Digest;
with Interfaces;

package body SPARK.Crypto.ML_DSA.Scheme
  with SPARK_Mode => On
is
   package Imp renames SPARK.Crypto.ML_DSA.Internal;
   use type Interfaces.Integer_64;
   use type Interfaces.Unsigned_8;
   use type SPARK.Crypto.Byte_Array;   --  "=" on the shared byte type
   subtype I64 is Interfaces.Integer_64;

   --  Derived bit widths and constants (static within each instantiation).
   Eta_W : constant Imp.Width_Range := (if Eta = 2 then 3 else 4);
   G1_W  : constant Imp.Width_Range := (if Gamma1 = 131_072 then 18 else 20);
   W1_W  : constant Imp.Width_Range := (if Gamma2 = 95_232 then 6 else 4);
   HB_M  : constant Positive := (Q - 1) / (2 * Gamma2);
   Beta  : constant Positive := Tau * Eta;

   --  Per-polynomial serialized sizes.
   T1_Bytes  : constant Positive := 320;          --  32*10
   Eta_Bytes : constant Positive := 32 * Eta_W;
   T0_Bytes  : constant Positive := 416;          --  32*13
   Z_Bytes   : constant Positive := 32 * G1_W;

   --  Vectors and matrices, statically sized per instance.
   type Vec_L  is array (1 .. L) of Poly;
   type Vec_K  is array (1 .. K) of Poly;
   type IVec_L is array (1 .. L) of Imp.Int_Poly;
   type IVec_K is array (1 .. K) of Imp.Int_Poly;
   type Matrix is array (1 .. K, 1 .. L) of Poly;

   Zero_IPoly : constant Imp.Int_Poly := (others => 0);

   --  Named coefficient-range predicate.  Declared as an opaque ghost function
   --  (body hidden behind a Post) so gnatprove preserves vector loop invariants
   --  by congruence on the unchanged elements, instead of re-deriving the inner
   --  quantifier every iteration (which the SMT solvers cannot close here).
   function Eta_OK (P : Imp.Int_Poly) return Boolean
     with Ghost, Global => null,
          Post =>
            Eta_OK'Result =
              (for all J in Poly_Index => P (J) in -Eta .. Eta);

   function Eta_OK (P : Imp.Int_Poly) return Boolean is
   begin
      return (for all J in Poly_Index => P (J) in -Eta .. Eta);
   end Eta_OK;

   ------------------------------------------------------------------------
   --  Centered representative and infinity norms                         --
   ------------------------------------------------------------------------

   function Center (C : Coeff) return Integer is
     (if C > (Q - 1) / 2 then Integer (C) - Q else Integer (C))
     with Post => Center'Result in -((Q - 1) / 2) .. (Q - 1) / 2;

   function To_Poly (P : Imp.Int_Poly) return Poly is
      R : Poly := Zero_Poly;
   begin
      for J in Poly_Index loop
         R (J) := Imp.Mod_Q (I64 (P (J)));
      end loop;
      return R;
   end To_Poly;

   --  Max |Center(.)| over a canonical-coefficient polynomial.
   function Norm_Poly (P : Poly) return Natural
     with Post =>
       Norm_Poly'Result <= (Q - 1) / 2
       and then (for all J in Poly_Index => abs Center (P (J)) <= Norm_Poly'Result)
   is
      M : Natural := 0;
      A : Natural;
   begin
      for J in Poly_Index loop
         pragma Loop_Invariant (M <= (Q - 1) / 2);
         pragma Loop_Invariant
           (for all KK in 0 .. J - 1 => abs Center (P (KK)) <= M);
         A := abs Center (P (J));
         if A > M then
            M := A;
         end if;
      end loop;
      return M;
   end Norm_Poly;

   --  Max |coefficient| over a signed polynomial whose values are known small.
   function Norm_IPoly (P : Imp.Int_Poly) return Natural
     with Pre  =>
            (for all J in Poly_Index => P (J) in -((Q - 1) / 2) .. (Q - 1) / 2),
          Post =>
            Norm_IPoly'Result <= (Q - 1) / 2
            and then (for all J in Poly_Index => abs P (J) <= Norm_IPoly'Result)
   is
      M : Natural := 0;
      A : Natural;
   begin
      for J in Poly_Index loop
         pragma Loop_Invariant (M <= (Q - 1) / 2);
         pragma Loop_Invariant (for all KK in 0 .. J - 1 => abs P (KK) <= M);
         A := abs P (J);
         if A > M then
            M := A;
         end if;
      end loop;
      return M;
   end Norm_IPoly;

   --  Search predicate: are all coefficients of an l-vector within [Lo, Hi]?
   --  The postcondition hands the quantified bound to callers (used to
   --  discharge the BitPack precondition in sigEncode).
   function In_Bounds_L (V : IVec_L; Lo, Hi : Integer) return Boolean
     with Post =>
       (if In_Bounds_L'Result then
          (for all R in 1 .. L =>
             (for all J in Poly_Index => V (R) (J) in Lo .. Hi)))
   is
   begin
      for R in 1 .. L loop
         pragma Loop_Invariant
           (for all RR in 1 .. R - 1 =>
              (for all J in Poly_Index => V (RR) (J) in Lo .. Hi));
         for J in Poly_Index loop
            pragma Loop_Invariant
              (for all RR in 1 .. R - 1 =>
                 (for all JJ in Poly_Index => V (RR) (JJ) in Lo .. Hi));
            pragma Loop_Invariant
              (for all JJ in 0 .. J - 1 => V (R) (JJ) in Lo .. Hi);
            if V (R) (J) not in Lo .. Hi then
               return False;
            end if;
         end loop;
      end loop;
      return True;
   end In_Bounds_L;

   ------------------------------------------------------------------------
   --  Matrix-vector product in the NTT domain                            --
   ------------------------------------------------------------------------

   function Mat_Vec (A : Matrix; V : Vec_L) return Vec_K is
      R   : Vec_K := (others => Zero_Poly);
      Acc : Poly;
   begin
      for IR in 1 .. K loop
         Acc := Zero_Poly;
         for J in 1 .. L loop
            Acc := Imp.Add_Poly (Acc, Imp.Mul_NTT (A (IR, J), V (J)));
         end loop;
         R (IR) := Acc;
      end loop;
      return R;
   end Mat_Vec;

   ------------------------------------------------------------------------
   --  Expand functions                                                   --
   ------------------------------------------------------------------------

   function ExpandA (Rho : Byte_Array) return Matrix
     with Pre => Rho'Length = 32 and then Rho'First = 1
   is
      A    : Matrix := (others => (others => Zero_Poly));
      Seed : Byte_Array (1 .. 34) := (others => 0);
   begin
      Seed (1 .. 32) := Rho;
      for R in 1 .. K loop
         for S in 1 .. L loop
            Seed (33) := Byte (S - 1);
            Seed (34) := Byte (R - 1);
            A (R, S) := Imp.RejNTTPoly (Seed);
         end loop;
      end loop;
      return A;
   end ExpandA;

   procedure ExpandS (Rho : Byte_Array; S1 : out IVec_L; S2 : out IVec_K)
     with Pre  => Rho'Length = 64 and then Rho'First = 1,
          Post =>
            (for all R in 1 .. L => Eta_OK (S1 (R)))
            and then (for all R in 1 .. K => Eta_OK (S2 (R)))
   is
      Seed  : Byte_Array (1 .. 66) := (others => 0);
      Nonce : Natural;
   begin
      S1 := (others => Zero_IPoly);
      S2 := (others => Zero_IPoly);
      Seed (1 .. 64) := Rho;
      for R in 1 .. L loop
         Nonce := R - 1;
         Seed (65) := Byte (Nonce mod 256);
         Seed (66) := Byte (Nonce / 256);
         S1 (R) := Imp.RejBoundedPoly (Eta, Seed);
         pragma Loop_Invariant (for all RR in 1 .. R => Eta_OK (S1 (RR)));
      end loop;
      for R in 1 .. K loop
         Nonce := L + R - 1;
         Seed (65) := Byte (Nonce mod 256);
         Seed (66) := Byte (Nonce / 256);
         S2 (R) := Imp.RejBoundedPoly (Eta, Seed);
         pragma Loop_Invariant (for all RR in 1 .. R => Eta_OK (S2 (RR)));
      end loop;
   end ExpandS;

   --  Expand the masking vector y (FIPS Alg 34).
   function ExpandMask (Rho : Byte_Array; Kappa : Natural) return IVec_L
     with Pre  => Rho'Length = 64 and then Rho'First = 1
                  and then Kappa <= Natural'Last - L,
          Post => (for all R in 1 .. L =>
                     (for all J in Poly_Index =>
                        ExpandMask'Result (R) (J) in -Gamma1 + 1 .. Gamma1))
   is
      Y     : IVec_L := (others => Zero_IPoly);
      Seed  : Byte_Array (1 .. 66) := (others => 0);
      Nonce : Natural;
   begin
      Seed (1 .. 64) := Rho;
      for R in 1 .. L loop
         pragma Loop_Invariant
           (for all RR in 1 .. R - 1 =>
              (for all J in Poly_Index => Y (RR) (J) in -Gamma1 + 1 .. Gamma1));
         Nonce := Kappa + (R - 1);
         Seed (65) := Byte (Nonce mod 256);
         Seed (66) := Byte ((Nonce / 256) mod 256);
         Y (R) := Imp.ExpandMask_Poly (Gamma1, G1_W, Seed);
      end loop;
      return Y;
   end ExpandMask;

   ------------------------------------------------------------------------
   --  w1Encode (FIPS Alg 28)                                             --
   ------------------------------------------------------------------------

   procedure W1_Encode (W1 : Vec_K; Output : out Byte_Array)
     with Pre =>
            Output'Length = 32 * W1_W * K
            and then Output'First <= Positive'Last - Output'Length
            and then (for all R in 1 .. K =>
                        (for all J in Poly_Index => W1 (R) (J) < Imp.Pow2 (W1_W)))
   is
      Chunk : constant Positive := 32 * W1_W;
      Tmp   : Byte_Array (1 .. 32 * W1_W);
   begin
      Output := (others => 0);
      for R in 1 .. K loop
         pragma Loop_Invariant (Chunk = 32 * W1_W);
         Imp.SimpleBitPack (W1_W, W1 (R), Tmp);
         Output (Output'First + (R - 1) * Chunk
                 .. Output'First + R * Chunk - 1) := Tmp;
      end loop;
   end W1_Encode;

   ------------------------------------------------------------------------
   --  Hint packing (FIPS Alg 20/21)                                      --
   ------------------------------------------------------------------------

   procedure Hint_BitPack (H : Vec_K; Output : out Byte_Array)
     with Pre =>
            Output'First = 1 and then Output'Length = Omega + K
            and then (for all R in 1 .. K =>
                        (for all J in Poly_Index => H (R) (J) <= 1))
   is
      Index : Natural := 0;
   begin
      Output := (others => 0);
      for R in 1 .. K loop
         pragma Loop_Invariant (Index <= Omega);
         for J in Poly_Index loop
            pragma Loop_Invariant (Index <= Omega);
            if H (R) (J) /= 0 and then Index < Omega then
               Output (Index + 1) := Byte (J);
               Index := Index + 1;
            end if;
         end loop;
         Output (Omega + R) := Byte (Index);
      end loop;
   end Hint_BitPack;

   procedure Hint_BitUnpack
     (Input : Byte_Array; H : out Vec_K; Ok : out Boolean)
     with Pre  => Input'Length = Omega + K
                  and then Input'First <= Positive'Last - Input'Length,
          Post => (for all R in 1 .. K =>
                     (for all J in Poly_Index => H (R) (J) <= 1))
   is
      F     : constant Positive := Input'First;
      Index : Natural := 0;
      First : Natural;
      Val   : Natural;
   begin
      H  := (others => Zero_Poly);
      Ok := True;
      for R in 1 .. K loop
         pragma Loop_Invariant (Index <= Omega);
         pragma Loop_Invariant
           (for all RR in 1 .. K =>
              (for all J in Poly_Index => H (RR) (J) <= 1));
         Val := Natural (Input (F + Omega + R - 1));
         if Val < Index or else Val > Omega then
            Ok := False;
            return;
         end if;
         First := Index;
         while Index < Val loop
            pragma Loop_Variant (Increases => Index);
            pragma Loop_Invariant (Index in First .. Val);
            pragma Loop_Invariant (Val <= Omega);
            pragma Loop_Invariant
              (for all RR in 1 .. K =>
                 (for all J in Poly_Index => H (RR) (J) <= 1));
            if Index > First
              and then Natural (Input (F + Index - 1)) >= Natural (Input (F + Index))
            then
               Ok := False;
               return;
            end if;
            H (R) (Natural (Input (F + Index))) := 1;
            Index := Index + 1;
         end loop;
      end loop;
      for T in Index .. Omega - 1 loop
         if Input (F + T) /= 0 then
            Ok := False;
            return;
         end if;
      end loop;
   end Hint_BitUnpack;

   ------------------------------------------------------------------------
   --  pkEncode / pkDecode (FIPS Alg 22/23)                               --
   ------------------------------------------------------------------------

   procedure PK_Encode (Rho : Byte_Array; T1 : Vec_K; PK : out Byte_Array)
     with Pre =>
            Rho'Length = 32 and then Rho'First = 1
            and then PK'First = 1 and then PK'Length = Public_Key_Length
            and then (for all R in 1 .. K =>
                        (for all J in Poly_Index => T1 (R) (J) < 1024))
   is
      Tmp : Byte_Array (1 .. T1_Bytes);
   begin
      PK := (others => 0);
      PK (1 .. 32) := Rho;
      for R in 1 .. K loop
         Imp.SimpleBitPack (10, T1 (R), Tmp);
         PK (32 + (R - 1) * T1_Bytes + 1 .. 32 + R * T1_Bytes) := Tmp;
      end loop;
   end PK_Encode;

   procedure PK_Decode (PK : Byte_Array; Rho : out Byte_Array; T1 : out Vec_K)
     with Pre =>
            PK'First = 1 and then PK'Length = Public_Key_Length
            and then Rho'First = 1 and then Rho'Length = 32,
          Post => (for all R in 1 .. K =>
                     (for all J in Poly_Index => T1 (R) (J) < 1024))
   is
   begin
      Rho := PK (1 .. 32);
      T1  := (others => Zero_Poly);
      for R in 1 .. K loop
         pragma Loop_Invariant
           (for all RR in 1 .. R - 1 =>
              (for all J in Poly_Index => T1 (RR) (J) < 1024));
         Imp.SimpleBitUnpack
           (10, PK (32 + (R - 1) * T1_Bytes + 1 .. 32 + R * T1_Bytes), T1 (R));
      end loop;
   end PK_Decode;

   ------------------------------------------------------------------------
   --  skEncode / skDecode (FIPS Alg 24/25)                               --
   ------------------------------------------------------------------------

   --  Layout: rho(32) | K(32) | tr(64) | s1(L*Eta_Bytes) | s2(K*Eta_Bytes)
   --          | t0(K*T0_Bytes)
   S1_Off : constant Positive := 128;
   S2_Off : constant Positive := S1_Off + L * Eta_Bytes;
   T0_Off : constant Positive := S2_Off + K * Eta_Bytes;

   procedure SK_Encode
     (Rho, KK, Tr : Byte_Array;
      S1 : IVec_L; S2 : IVec_K; T0 : IVec_K;
      SK : out Byte_Array)
     with Pre =>
            Rho'First = 1 and then Rho'Length = 32
            and then KK'First = 1 and then KK'Length = 32
            and then Tr'First = 1 and then Tr'Length = 64
            and then SK'First = 1 and then SK'Length = Private_Key_Length
            and then (for all R in 1 .. L => Eta_OK (S1 (R)))
            and then (for all R in 1 .. K => Eta_OK (S2 (R)))
            and then (for all R in 1 .. K =>
                        (for all J in Poly_Index =>
                           T0 (R) (J) in -4095 .. 4096))
   is
      Tmp_E : Byte_Array (1 .. Eta_Bytes);
      Tmp_T : Byte_Array (1 .. T0_Bytes);
   begin
      SK := (others => 0);
      SK (1 .. 32)    := Rho;
      SK (33 .. 64)   := KK;
      SK (65 .. 128)  := Tr;
      for R in 1 .. L loop
         Imp.BitPack (Eta_W, Eta, S1 (R), Tmp_E);
         SK (S1_Off + (R - 1) * Eta_Bytes + 1 .. S1_Off + R * Eta_Bytes) := Tmp_E;
      end loop;
      for R in 1 .. K loop
         Imp.BitPack (Eta_W, Eta, S2 (R), Tmp_E);
         SK (S2_Off + (R - 1) * Eta_Bytes + 1 .. S2_Off + R * Eta_Bytes) := Tmp_E;
      end loop;
      for R in 1 .. K loop
         Imp.BitPack (13, 4096, T0 (R), Tmp_T);
         SK (T0_Off + (R - 1) * T0_Bytes + 1 .. T0_Off + R * T0_Bytes) := Tmp_T;
      end loop;
   end SK_Encode;

   procedure SK_Decode
     (SK : Byte_Array;
      Rho, KK, Tr : out Byte_Array;
      S1 : out IVec_L; S2 : out IVec_K; T0 : out IVec_K)
     with Pre =>
            SK'First = 1 and then SK'Length = Private_Key_Length
            and then Rho'First = 1 and then Rho'Length = 32
            and then KK'First = 1 and then KK'Length = 32
            and then Tr'First = 1 and then Tr'Length = 64
   is
      --  Note: the decoded s1/s2/t0 are only consumed by To_Poly (Mod_Q), so
      --  no coefficient-range postcondition is needed; BitUnpack does not
      --  guarantee values stay in [-eta, eta] for an arbitrary (untrusted) sk.
   begin
      Rho := SK (1 .. 32);
      KK  := SK (33 .. 64);
      Tr  := SK (65 .. 128);
      S1  := (others => Zero_IPoly);
      S2  := (others => Zero_IPoly);
      T0  := (others => Zero_IPoly);
      for R in 1 .. L loop
         Imp.BitUnpack
           (Eta_W, Eta,
            SK (S1_Off + (R - 1) * Eta_Bytes + 1 .. S1_Off + R * Eta_Bytes),
            S1 (R));
      end loop;
      for R in 1 .. K loop
         Imp.BitUnpack
           (Eta_W, Eta,
            SK (S2_Off + (R - 1) * Eta_Bytes + 1 .. S2_Off + R * Eta_Bytes),
            S2 (R));
      end loop;
      for R in 1 .. K loop
         Imp.BitUnpack
           (13, 4096,
            SK (T0_Off + (R - 1) * T0_Bytes + 1 .. T0_Off + R * T0_Bytes),
            T0 (R));
      end loop;
   end SK_Decode;

   ------------------------------------------------------------------------
   --  sigEncode / sigDecode (FIPS Alg 26/27)                             --
   ------------------------------------------------------------------------

   Z_Off    : constant Positive := C_Tilde_Len;
   Hint_Off : constant Positive := C_Tilde_Len + L * Z_Bytes;

   procedure Sig_Encode
     (C_Tilde : Byte_Array; Z : IVec_L; H : Vec_K; Sig : out Byte_Array)
     with Pre =>
            C_Tilde'First = 1 and then C_Tilde'Length = C_Tilde_Len
            and then Sig'First = 1 and then Sig'Length = Signature_Length
            and then (for all R in 1 .. L =>
                        (for all J in Poly_Index =>
                           Z (R) (J) in -Gamma1 + 1 .. Gamma1))
            and then (for all R in 1 .. K =>
                        (for all J in Poly_Index => H (R) (J) <= 1))
   is
      Tmp_Z : Byte_Array (1 .. Z_Bytes);
      Tmp_H : Byte_Array (1 .. Omega + K);
   begin
      Sig := (others => 0);
      Sig (1 .. C_Tilde_Len) := C_Tilde;
      for R in 1 .. L loop
         Imp.BitPack (G1_W, Gamma1, Z (R), Tmp_Z);
         Sig (Z_Off + (R - 1) * Z_Bytes + 1 .. Z_Off + R * Z_Bytes) := Tmp_Z;
      end loop;
      Hint_BitPack (H, Tmp_H);
      Sig (Hint_Off + 1 .. Hint_Off + Omega + K) := Tmp_H;
   end Sig_Encode;

   procedure Sig_Decode
     (Sig : Byte_Array;
      C_Tilde : out Byte_Array; Z : out IVec_L; H : out Vec_K;
      Ok : out Boolean)
     with Pre =>
            Sig'First = 1 and then Sig'Length = Signature_Length
            and then C_Tilde'First = 1 and then C_Tilde'Length = C_Tilde_Len,
          Post =>
            (for all R in 1 .. L =>
               (for all J in Poly_Index => Z (R) (J) in -Gamma1 + 1 .. Gamma1))
            and then (for all R in 1 .. K =>
               (for all J in Poly_Index => H (R) (J) <= 1))
   is
   begin
      C_Tilde := Sig (1 .. C_Tilde_Len);
      Z := (others => Zero_IPoly);
      for R in 1 .. L loop
         pragma Loop_Invariant
           (for all RR in 1 .. R - 1 =>
              (for all J in Poly_Index => Z (RR) (J) in -Gamma1 + 1 .. Gamma1));
         Imp.BitUnpack
           (G1_W, Gamma1,
            Sig (Z_Off + (R - 1) * Z_Bytes + 1 .. Z_Off + R * Z_Bytes), Z (R));
      end loop;
      Hint_BitUnpack (Sig (Hint_Off + 1 .. Hint_Off + Omega + K), H, Ok);
   end Sig_Decode;

   ------------------------------------------------------------------------
   --  Power2Round on the public-key vector t                             --
   ------------------------------------------------------------------------

   procedure Power2Round_Vec (T : Vec_K; T1 : out Vec_K; T0 : out IVec_K)
     with Post =>
            (for all R in 1 .. K =>
               (for all J in Poly_Index => T1 (R) (J) < 1024))
            and then (for all R in 1 .. K =>
               (for all J in Poly_Index => T0 (R) (J) in -4095 .. 4096))
   is
      R1 : Imp.T1_Range;
      R0 : Imp.T0_Range;
   begin
      T1 := (others => Zero_Poly);
      T0 := (others => Zero_IPoly);
      for R in 1 .. K loop
         pragma Loop_Invariant
           (for all RR in 1 .. R - 1 =>
              (for all J in Poly_Index => T1 (RR) (J) < 1024));
         pragma Loop_Invariant
           (for all RR in 1 .. R - 1 =>
              (for all J in Poly_Index => T0 (RR) (J) in -4095 .. 4096));
         for J in Poly_Index loop
            pragma Loop_Invariant
              (for all JJ in 0 .. J - 1 => T1 (R) (JJ) < 1024);
            pragma Loop_Invariant
              (for all JJ in 0 .. J - 1 => T0 (R) (JJ) in -4095 .. 4096);
            pragma Loop_Invariant
              (for all RR in 1 .. R - 1 =>
                 (for all JJ in Poly_Index => T1 (RR) (JJ) < 1024));
            pragma Loop_Invariant
              (for all RR in 1 .. R - 1 =>
                 (for all JJ in Poly_Index => T0 (RR) (JJ) in -4095 .. 4096));
            Imp.Power2Round (T (R) (J), R1, R0);
            T1 (R) (J) := R1;
            T0 (R) (J) := R0;
         end loop;
      end loop;
   end Power2Round_Vec;

   ------------------------------------------------------------------------
   --  Hashing helpers (H = SHAKE256)                                     --
   ------------------------------------------------------------------------

   procedure H_Mu (Tr : Byte_Array; M_Prime : Byte_Array; Mu : out Byte_Array)
     with Pre =>
            Tr'First = 1 and then Tr'Length = 64
            and then Mu'First = 1 and then Mu'Length = 64
            and then M_Prime'First = 1 and then M_Prime'Length <= 200_000
   is
      Buf : Byte_Array (1 .. 64 + M_Prime'Length) := (others => 0);
   begin
      Buf (1 .. 64) := Tr;
      if M_Prime'Length > 0 then
         Buf (65 .. 64 + M_Prime'Length) := M_Prime;
      end if;
      SPARK.Crypto.SHA3.SHAKE256 (Buf, Mu);
   end H_Mu;

   ------------------------------------------------------------------------
   --  KeyGen                                                             --
   ------------------------------------------------------------------------

   procedure KeyGen_Internal
     (Xi : Byte_Array; PK : out Byte_Array; SK : out Byte_Array)
   is
      Seed_In : Byte_Array (1 .. 34) := (others => 0);
      Out128  : Byte_Array (1 .. 128);
      Rho     : Byte_Array (1 .. 32);
      Rho_P   : Byte_Array (1 .. 64);
      KK      : Byte_Array (1 .. 32);
      Tr      : Byte_Array (1 .. 64);
      A_Hat   : Matrix;
      S1, S1H : IVec_L;
      S2      : IVec_K;
      S1_Hat  : Vec_L;
      T_Hat   : Vec_K;
      T_Vec   : Vec_K;
      T1      : Vec_K;
      T0      : IVec_K;
      pragma Unreferenced (S1H);
   begin
      Seed_In (1 .. 32) := Xi;
      Seed_In (33) := Byte (K);
      Seed_In (34) := Byte (L);
      SPARK.Crypto.SHA3.SHAKE256 (Seed_In, Out128);
      Rho   := Out128 (1 .. 32);
      Rho_P := Out128 (33 .. 96);
      KK    := Out128 (97 .. 128);

      A_Hat := ExpandA (Rho);
      ExpandS (Rho_P, S1, S2);

      for R in 1 .. L loop
         S1_Hat (R) := Imp.NTT (To_Poly (S1 (R)));
      end loop;
      T_Hat := Mat_Vec (A_Hat, S1_Hat);
      for R in 1 .. K loop
         T_Vec (R) := Imp.Add_Poly (Imp.Inv_NTT (T_Hat (R)), To_Poly (S2 (R)));
      end loop;

      Power2Round_Vec (T_Vec, T1, T0);
      PK_Encode (Rho, T1, PK);
      SPARK.Crypto.SHA3.SHAKE256 (PK, Tr);
      SK_Encode (Rho, KK, Tr, S1, S2, T0, SK);
   end KeyGen_Internal;

   procedure KeyGen (PK : out Byte_Array; SK : out Byte_Array) is
      Xi : Byte_Array (1 .. 32);
   begin
      SPARK.Crypto.Random.Random_Bytes (Xi);
      KeyGen_Internal (Xi, PK, SK);
   end KeyGen;

   ------------------------------------------------------------------------
   --  Signing (FIPS Alg 7)                                               --
   ------------------------------------------------------------------------

   Max_Attempts : constant := 1000;

   procedure Sign_Mu
     (SK  : Byte_Array;
      Mu  : Byte_Array;
      Rnd : Byte_Array;
      Sig : out Byte_Array;
      Ok  : out Boolean)
   is
      Rho   : Byte_Array (1 .. 32);
      KK    : Byte_Array (1 .. 32);
      Tr    : Byte_Array (1 .. 64);
      Rho_P : Byte_Array (1 .. 64);
      RhoPP_In : Byte_Array (1 .. 128) := (others => 0);

      S1 : IVec_L;
      S2 : IVec_K;
      T0 : IVec_K;
      S1_Hat : Vec_L;
      S2_Hat_K, T0_Hat : Vec_K;
      A_Hat : Matrix;
      C_Tilde : Byte_Array (1 .. C_Tilde_Len);
   begin
      Sig := (others => 0);
      Ok  := False;

      SK_Decode (SK, Rho, KK, Tr, S1, S2, T0);
      A_Hat := ExpandA (Rho);
      for R in 1 .. L loop
         S1_Hat (R) := Imp.NTT (To_Poly (S1 (R)));
      end loop;
      for R in 1 .. K loop
         S2_Hat_K (R) := Imp.NTT (To_Poly (S2 (R)));
         T0_Hat (R)   := Imp.NTT (To_Poly (T0 (R)));
      end loop;

      RhoPP_In (1 .. 32)   := KK;
      RhoPP_In (33 .. 64)  := Rnd;
      RhoPP_In (65 .. 128) := Mu;
      SPARK.Crypto.SHA3.SHAKE256 (RhoPP_In, Rho_P);

      Attempts :
      for Attempt in 1 .. Max_Attempts loop
         declare
            Kappa  : constant Natural := (Attempt - 1) * L;
            Y      : constant IVec_L := ExpandMask (Rho_P, Kappa);
            Y_Hat  : Vec_L;
            W      : Vec_K;
            W1     : Vec_K := (others => Zero_Poly);
            C_Hash_In : Byte_Array (1 .. 64 + 32 * W1_W * K) := (others => 0);
            C      : Poly;
            C_Hat  : Poly;
            Z      : IVec_L := (others => Zero_IPoly);
            Z_OK   : Boolean := True;
            R0_OK  : Boolean := True;
            CT0_OK : Boolean := True;
            Hint   : Vec_K := (others => Zero_Poly);
            Hint_Weight : Natural := 0;
         begin
            for R in 1 .. L loop
               Y_Hat (R) := Imp.NTT (To_Poly (Y (R)));
            end loop;
            declare
               AY : constant Vec_K := Mat_Vec (A_Hat, Y_Hat);
            begin
               for R in 1 .. K loop
                  W (R) := Imp.Inv_NTT (AY (R));
               end loop;
            end;
            --  w1 = HighBits(w)
            for R in 1 .. K loop
               pragma Loop_Invariant
                 (for all RR in 1 .. R - 1 =>
                    (for all JJ in Poly_Index => W1 (RR) (JJ) < Imp.Pow2 (W1_W)));
               for J in Poly_Index loop
                  pragma Loop_Invariant
                    (for all RR in 1 .. R - 1 =>
                       (for all JJ in Poly_Index => W1 (RR) (JJ) < Imp.Pow2 (W1_W)));
                  pragma Loop_Invariant
                    (for all JJ in 0 .. J - 1 => W1 (R) (JJ) < Imp.Pow2 (W1_W));
                  W1 (R) (J) := Imp.HighBits (Gamma2, W (R) (J));
                  pragma Assert (W1 (R) (J) < Imp.Pow2 (W1_W));
               end loop;
            end loop;
            --  c_tilde = H(mu || w1Encode(w1))
            C_Hash_In (1 .. 64) := Mu;
            W1_Encode (W1, C_Hash_In (65 .. 64 + 32 * W1_W * K));
            SPARK.Crypto.SHA3.SHAKE256 (C_Hash_In, C_Tilde);
            C := Imp.SampleInBall (Tau, C_Tilde);
            C_Hat := Imp.NTT (C);

            --  z = y + c*s1
            for R in 1 .. L loop
               declare
                  CS1 : constant Poly := Imp.Inv_NTT (Imp.Mul_NTT (C_Hat, S1_Hat (R)));
                  ZC  : constant Poly := Imp.Add_Poly (To_Poly (Y (R)), CS1);
               begin
                  for J in Poly_Index loop
                     pragma Loop_Invariant
                       (for all JJ in Poly_Index =>
                          Z (R) (JJ) in -((Q - 1) / 2) .. (Q - 1) / 2);
                     Z (R) (J) := Center (ZC (J));
                  end loop;
                  if Norm_IPoly (Z (R)) >= Gamma1 - Beta then
                     Z_OK := False;
                  end if;
               end;
            end loop;

            --  r0 = LowBits(w - c*s2); check norm
            for R in 1 .. K loop
               declare
                  CS2 : constant Poly := Imp.Inv_NTT (Imp.Mul_NTT (C_Hat, S2_Hat_K (R)));
                  WR0 : Imp.Int_Poly := Zero_IPoly;
               begin
                  for J in Poly_Index loop
                     pragma Loop_Invariant
                       (for all JJ in Poly_Index => WR0 (JJ) in -Gamma2 .. Gamma2);
                     WR0 (J) := Imp.LowBits (Gamma2, Imp.Sub_Q (W (R) (J), CS2 (J)));
                  end loop;
                  if Norm_IPoly (WR0) >= Gamma2 - Beta then
                     R0_OK := False;
                  end if;
               end;
            end loop;

            if Z_OK and then R0_OK then
               --  ct0 = c*t0; build hint
               for R in 1 .. K loop
                  pragma Loop_Invariant (Hint_Weight <= (R - 1) * 256);
                  pragma Loop_Invariant
                    (for all RR in 1 .. K =>
                       (for all JJ in Poly_Index => Hint (RR) (JJ) <= 1));
                  declare
                     CS2 : constant Poly := Imp.Inv_NTT (Imp.Mul_NTT (C_Hat, S2_Hat_K (R)));
                     CT0 : constant Poly := Imp.Inv_NTT (Imp.Mul_NTT (C_Hat, T0_Hat (R)));
                  begin
                     if Norm_Poly (CT0) >= Gamma2 then
                        CT0_OK := False;
                     end if;
                     for J in Poly_Index loop
                        pragma Loop_Invariant (Hint_Weight <= (R - 1) * 256 + J);
                        pragma Loop_Invariant
                          (for all RR in 1 .. K =>
                             (for all JJ in Poly_Index => Hint (RR) (JJ) <= 1));
                        --  MakeHint(-ct0, w - cs2 + ct0)
                        declare
                           R_Val : constant Coeff :=
                             Imp.Add_Q (Imp.Sub_Q (W (R) (J), CS2 (J)), CT0 (J));
                           Neg   : constant Coeff := Imp.Sub_Q (0, CT0 (J));
                        begin
                           if Imp.MakeHint (Gamma2, Neg, R_Val) then
                              Hint (R) (J) := 1;
                              Hint_Weight := Hint_Weight + 1;
                           end if;
                        end;
                     end loop;
                  end;
               end loop;

               if CT0_OK and then Hint_Weight <= Omega
                 and then In_Bounds_L (Z, -Gamma1 + 1, Gamma1)
               then
                  Sig_Encode (C_Tilde, Z, Hint, Sig);
                  Ok := True;
                  exit Attempts;
               end if;
            end if;
         end;
      end loop Attempts;

      if not Ok then
         Sig := (others => 0);
      end if;
   end Sign_Mu;

   procedure Sign_Internal
     (SK       : Byte_Array;
      M_Prime  : Byte_Array;
      Rnd      : Byte_Array;
      Sig      : out Byte_Array;
      Ok       : out Boolean)
   is
      Mu : Byte_Array (1 .. 64);
      Tr : Byte_Array (1 .. 64);
   begin
      Tr := SK (SK'First + 64 .. SK'First + 127);
      H_Mu (Tr, M_Prime, Mu);
      Sign_Mu (SK, Mu, Rnd, Sig, Ok);
   end Sign_Internal;

   ------------------------------------------------------------------------
   --  Verification (FIPS Alg 8)                                          --
   ------------------------------------------------------------------------

   function Verify_Mu
     (PK : Byte_Array; Mu : Byte_Array; Sig : Byte_Array) return Boolean
   is
      Rho     : Byte_Array (1 .. 32);
      T1      : Vec_K;
      C_Tilde : Byte_Array (1 .. C_Tilde_Len);
      Z       : IVec_L;
      Hint    : Vec_K;
      Hint_OK : Boolean;
      A_Hat   : Matrix;
      Z_Hat   : Vec_L;
      C       : Poly;
      C_Hat   : Poly;
      C_Tilde2 : Byte_Array (1 .. C_Tilde_Len);
      W1      : Vec_K := (others => Zero_Poly);
      Hint_Weight : Natural := 0;
   begin
      PK_Decode (PK, Rho, T1);
      Sig_Decode (Sig, C_Tilde, Z, Hint, Hint_OK);
      if not Hint_OK then
         return False;
      end if;

      --  Reject signatures whose z is out of bound.
      for R in 1 .. L loop
         if Norm_IPoly (Z (R)) >= Gamma1 - Beta then
            return False;
         end if;
      end loop;

      --  Hint weight bound.
      for R in 1 .. K loop
         pragma Loop_Invariant (Hint_Weight <= (R - 1) * 256);
         for J in Poly_Index loop
            pragma Loop_Invariant (Hint_Weight <= (R - 1) * 256 + J);
            if Hint (R) (J) /= 0 then
               Hint_Weight := Hint_Weight + 1;
            end if;
         end loop;
      end loop;
      if Hint_Weight > Omega then
         return False;
      end if;

      A_Hat := ExpandA (Rho);

      C := Imp.SampleInBall (Tau, C_Tilde);
      C_Hat := Imp.NTT (C);
      for R in 1 .. L loop
         Z_Hat (R) := Imp.NTT (To_Poly (Z (R)));
      end loop;

      --  w'approx = A z - c * t1 * 2^d
      declare
         AZ : constant Vec_K := Mat_Vec (A_Hat, Z_Hat);
         T1_Scaled_Hat : Vec_K;
      begin
         for R in 1 .. K loop
            declare
               Scaled : Poly := Zero_Poly;
            begin
               for J in Poly_Index loop
                  Scaled (J) := Imp.Mul_Q (T1 (R) (J), 8192);
               end loop;
               T1_Scaled_Hat (R) := Imp.NTT (Scaled);
            end;
         end loop;
         for R in 1 .. K loop
            pragma Loop_Invariant
              (for all RR in 1 .. R - 1 =>
                 (for all JJ in Poly_Index => W1 (RR) (JJ) < Imp.Pow2 (W1_W)));
            declare
               Ct1 : constant Poly := Imp.Mul_NTT (C_Hat, T1_Scaled_Hat (R));
               WA  : constant Poly := Imp.Inv_NTT (Imp.Sub_Poly (AZ (R), Ct1));
            begin
               for J in Poly_Index loop
                  pragma Loop_Invariant
                    (for all RR in 1 .. R - 1 =>
                       (for all JJ in Poly_Index => W1 (RR) (JJ) < Imp.Pow2 (W1_W)));
                  pragma Loop_Invariant
                    (for all JJ in 0 .. J - 1 => W1 (R) (JJ) < Imp.Pow2 (W1_W));
                  W1 (R) (J) := Imp.UseHint (Gamma2, Hint (R) (J) /= 0, WA (J));
                  pragma Assert (W1 (R) (J) < Imp.Pow2 (W1_W));
               end loop;
            end;
         end loop;
      end;

      declare
         C_Hash_In : Byte_Array (1 .. 64 + 32 * W1_W * K) := (others => 0);
      begin
         C_Hash_In (1 .. 64) := Mu;
         W1_Encode (W1, C_Hash_In (65 .. 64 + 32 * W1_W * K));
         SPARK.Crypto.SHA3.SHAKE256 (C_Hash_In, C_Tilde2);
      end;

      return C_Tilde = C_Tilde2;
   end Verify_Mu;

   function Verify_Internal
     (PK : Byte_Array; M_Prime : Byte_Array; Sig : Byte_Array) return Boolean
   is
      Tr : Byte_Array (1 .. 64);
      Mu : Byte_Array (1 .. 64);
   begin
      SPARK.Crypto.SHA3.SHAKE256 (PK, Tr);
      H_Mu (Tr, M_Prime, Mu);
      return Verify_Mu (PK, Mu, Sig);
   end Verify_Internal;

   ------------------------------------------------------------------------
   --  External (with-context) interface (FIPS Alg 2/3)                   --
   ------------------------------------------------------------------------

   procedure Sign
     (SK : Byte_Array; Message : Byte_Array; Context : Byte_Array;
      Rnd : Byte_Array; Sig : out Byte_Array; Ok : out Boolean)
   is
      M_Prime : Byte_Array (1 .. 2 + Context'Length + Message'Length) :=
        (others => 0);
   begin
      M_Prime (1) := 0;
      M_Prime (2) := Byte (Context'Length);
      if Context'Length > 0 then
         M_Prime (3 .. 2 + Context'Length) := Context;
      end if;
      if Message'Length > 0 then
         M_Prime (3 + Context'Length .. M_Prime'Last) := Message;
      end if;
      Sign_Internal (SK, M_Prime, Rnd, Sig, Ok);
   end Sign;

   function Verify
     (PK : Byte_Array; Message : Byte_Array; Sig : Byte_Array;
      Context : Byte_Array) return Boolean
   is
      M_Prime : Byte_Array (1 .. 2 + Context'Length + Message'Length) :=
        (others => 0);
   begin
      M_Prime (1) := 0;
      M_Prime (2) := Byte (Context'Length);
      if Context'Length > 0 then
         M_Prime (3 .. 2 + Context'Length) := Context;
      end if;
      if Message'Length > 0 then
         M_Prime (3 + Context'Length .. M_Prime'Last) := Message;
      end if;
      return Verify_Internal (PK, M_Prime, Sig);
   end Verify;

   ------------------------------------------------------------------------
   --  Pre-hash (HashML-DSA) interface (FIPS Alg 4/5)                     --
   ------------------------------------------------------------------------

   --  Length of PH(M) for each approved pre-hash function.
   function PH_Len (Alg : Pre_Hash_Alg) return Positive is
     (case Alg is
        when PH_SHA224 | PH_SHA512_224 | PH_SHA3_224           => 28,
        when PH_SHA256 | PH_SHA512_256 | PH_SHA3_256 | PH_SHAKE128 => 32,
        when PH_SHA384 | PH_SHA3_384                           => 48,
        when PH_SHA512 | PH_SHA3_512 | PH_SHAKE256             => 64);

   --  DER object identifier (11 bytes) of each pre-hash function.  Returned as a
   --  constrained subtype (not the unconstrained Byte_Array) so no secondary
   --  stack is needed for the result (No_Secondary_Stack / Muen).
   subtype OID_Bytes is Byte_Array (1 .. 11);
   function PH_OID (Alg : Pre_Hash_Alg) return OID_Bytes
   is
      Tail : constant Byte :=
        (case Alg is
           when PH_SHA256     => 16#01#, when PH_SHA384     => 16#02#,
           when PH_SHA512     => 16#03#, when PH_SHA224     => 16#04#,
           when PH_SHA512_224 => 16#05#, when PH_SHA512_256 => 16#06#,
           when PH_SHA3_224   => 16#07#, when PH_SHA3_256   => 16#08#,
           when PH_SHA3_384   => 16#09#, when PH_SHA3_512   => 16#0A#,
           when PH_SHAKE128   => 16#0B#, when PH_SHAKE256   => 16#0C#);
   begin
      return (16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#, 16#65#,
              16#03#, 16#04#, 16#02#, Tail);
   end PH_OID;

   --  PH(M) for the HashML-DSA pre-hash variant: dispatch the chosen algorithm to the native
   --  SHAKE (XOF) or a fixed-length digest (via the shared name-selected SPARK.Crypto.Digest).
   procedure Pre_Hash
     (Alg : Pre_Hash_Alg; Input : Byte_Array; Output : out Byte_Array)
     with Pre => Input'Length <= 100_000
                 and then Output'Length <= SPARK.Crypto.SHA3.Max_Length
   is
   begin
      case Alg is
         when PH_SHAKE128 =>
            SPARK.Crypto.SHA3.SHAKE128 (Input, Output);
         when PH_SHAKE256 =>
            SPARK.Crypto.SHA3.SHAKE256 (Input, Output);
         when others =>
            SPARK.Crypto.Digest.Digest
              ((case Alg is
                  when PH_SHA224     => "SHA224",
                  when PH_SHA256     => "SHA256",
                  when PH_SHA384     => "SHA384",
                  when PH_SHA512     => "SHA512",
                  when PH_SHA512_224 => "SHA512-224",
                  when PH_SHA512_256 => "SHA512-256",
                  when PH_SHA3_224   => "SHA3-224",
                  when PH_SHA3_256   => "SHA3-256",
                  when PH_SHA3_384   => "SHA3-384",
                  when PH_SHA3_512   => "SHA3-512",
                  when others        => "SHA256"),
               Input, Output);
      end case;
   end Pre_Hash;

   procedure Format_Prehash
     (Message : Byte_Array; Context : Byte_Array; Alg : Pre_Hash_Alg;
      M_Prime : out Byte_Array)
     with Pre =>
            Context'Length <= 255
            and then Message'Length <= 100_000
            and then M_Prime'First = 1
            and then M_Prime'Length = 2 + Context'Length + 11 + PH_Len (Alg)
   is
      OID : constant Byte_Array := PH_OID (Alg);
      PH  : Byte_Array (1 .. PH_Len (Alg));
      Off : Natural;
   begin
      M_Prime := (others => 0);
      Pre_Hash (Alg, Message, PH);
      M_Prime (1) := 1;
      M_Prime (2) := Byte (Context'Length);
      if Context'Length > 0 then
         M_Prime (3 .. 2 + Context'Length) := Context;
      end if;
      Off := 2 + Context'Length;
      M_Prime (Off + 1 .. Off + 11) := OID;
      M_Prime (Off + 12 .. Off + 11 + PH_Len (Alg)) := PH;
   end Format_Prehash;

   procedure Sign_Prehash
     (SK : Byte_Array; Message : Byte_Array; Context : Byte_Array;
      Alg : Pre_Hash_Alg; Rnd : Byte_Array;
      Sig : out Byte_Array; Ok : out Boolean)
   is
      M_Prime : Byte_Array (1 .. 2 + Context'Length + 11 + PH_Len (Alg));
   begin
      Format_Prehash (Message, Context, Alg, M_Prime);
      Sign_Internal (SK, M_Prime, Rnd, Sig, Ok);
   end Sign_Prehash;

   function Verify_Prehash
     (PK : Byte_Array; Message : Byte_Array; Sig : Byte_Array;
      Context : Byte_Array; Alg : Pre_Hash_Alg) return Boolean
   is
      M_Prime : Byte_Array (1 .. 2 + Context'Length + 11 + PH_Len (Alg));
   begin
      Format_Prehash (Message, Context, Alg, M_Prime);
      return Verify_Internal (PK, M_Prime, Sig);
   end Verify_Prehash;

end SPARK.Crypto.ML_DSA.Scheme;
