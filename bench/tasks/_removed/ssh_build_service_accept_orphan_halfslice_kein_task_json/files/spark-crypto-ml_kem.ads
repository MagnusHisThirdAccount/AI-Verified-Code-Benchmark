with Interfaces;
with SPARK.Crypto.Random;

package SPARK.Crypto.ML_KEM
  with SPARK_Mode => On
is
   subtype Byte is Interfaces.Unsigned_8;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   type Parameter_Set is (ML_KEM_512, ML_KEM_768, ML_KEM_1024);

   Shared_Secret_Length : constant Positive := 32;
   Seed_Length          : constant Positive := 32;

   --  FIPS 203 module rank.  Expressed as an expression function (not a body with
   --  a range post) so that gnatprove evaluates it *exactly* at every call site,
   --  across unit boundaries -- this is what lets a client discharge the Encaps /
   --  Decaps length preconditions (below) by ordinary proof, with no assumption.
   function K (Params : Parameter_Set) return Positive is
     (case Params is
         when ML_KEM_512  => 2,
         when ML_KEM_768  => 3,
         when ML_KEM_1024 => 4)
     with Global => null;
   --  Eta_1/Eta_2 are noise parameters used only inside sampling (same unit); they
   --  never appear in a cross-unit length precondition, so a contract-only view suffices.
   function Eta_1 (Params : Parameter_Set) return Positive
     with Global => null,
          Post => Eta_1'Result in 2 .. 3;
   function Eta_2 (Params : Parameter_Set) return Positive
     with Global => null,
          Post => Eta_2'Result = 2;
   function Du (Params : Parameter_Set) return Positive is
     (case Params is
         when ML_KEM_512  => 10,
         when ML_KEM_768  => 10,
         when ML_KEM_1024 => 11)
     with Global => null;
   function Dv (Params : Parameter_Set) return Positive is
     (case Params is
         when ML_KEM_512  => 4,
         when ML_KEM_768  => 4,
         when ML_KEM_1024 => 5)
     with Global => null;

   --  Byte lengths mandated by FIPS 203 Table 2.  Expression functions over the
   --  exact K/Du/Dv above, so a caller's "EK'Length = Encapsulation_Key_Length (P)"
   --  precondition reduces to a concrete integer equality the prover can settle.
   function Encapsulation_Key_Length (Params : Parameter_Set) return Positive is
     (384 * K (Params) + 32)
     with Global => null;
   function Decapsulation_Key_Length (Params : Parameter_Set) return Positive is
     (768 * K (Params) + 96)
     with Global => null;
   function Ciphertext_Length (Params : Parameter_Set) return Positive is
     (32 * (Du (Params) * K (Params) + Dv (Params)))
     with Global => null;

   subtype Seed is Byte_Array (1 .. Seed_Length);
   subtype Shared_Secret is Byte_Array (1 .. Shared_Secret_Length);

   procedure KeyGen_Internal
     (Params : Parameter_Set;
      D      : Seed;
      Z      : Seed;
      EK     : out Byte_Array;
      DK     : out Byte_Array)
     with
       Pre =>
         EK'Length = Encapsulation_Key_Length (Params)
         and then DK'Length = Decapsulation_Key_Length (Params)
         and then EK'First = 1
         and then DK'First = 1
         and then EK'First <= Positive'Last - Encapsulation_Key_Length (Params)
         and then DK'First <= Positive'Last - Decapsulation_Key_Length (Params),
       Global => null,
       Always_Terminates => True;

   procedure Encaps_Internal
     (Params : Parameter_Set;
      EK     : Byte_Array;
      M      : Seed;
      K_Out  : out Shared_Secret;
      CT     : out Byte_Array)
     with
       Pre =>
         EK'Length = Encapsulation_Key_Length (Params)
         and then CT'Length = Ciphertext_Length (Params)
         and then EK'First = 1
         and then CT'First = 1
         and then EK'First <= Positive'Last - Encapsulation_Key_Length (Params)
         and then CT'First <= Positive'Last - Ciphertext_Length (Params),
       Global => null,
       Always_Terminates => True;

   procedure Decaps_Internal
     (Params : Parameter_Set;
      DK     : Byte_Array;
      CT     : Byte_Array;
      K_Out  : out Shared_Secret)
     with
       Pre =>
         DK'Length = Decapsulation_Key_Length (Params)
         and then CT'Length = Ciphertext_Length (Params)
         and then DK'First = 1
         and then CT'First = 1
         and then DK'First <= Positive'Last - Decapsulation_Key_Length (Params)
         and then CT'First <= Positive'Last - Ciphertext_Length (Params),
       Global => null,
       Always_Terminates => True;

   procedure KeyGen
     (Params : Parameter_Set;
      EK     : out Byte_Array;
      DK     : out Byte_Array)
     with
       Pre =>
         EK'Length = Encapsulation_Key_Length (Params)
         and then DK'Length = Decapsulation_Key_Length (Params)
         and then EK'First = 1
         and then DK'First = 1
         and then EK'First <= Positive'Last - Encapsulation_Key_Length (Params)
         and then DK'First <= Positive'Last - Decapsulation_Key_Length (Params),
       Global => (Input => SPARK.Crypto.Random.Entropy),
       Always_Terminates => True;

   procedure Encaps
     (Params : Parameter_Set;
      EK     : Byte_Array;
      K_Out  : out Shared_Secret;
      CT     : out Byte_Array)
     with
       Pre =>
         EK'Length = Encapsulation_Key_Length (Params)
         and then CT'Length = Ciphertext_Length (Params)
         and then EK'First = 1
         and then CT'First = 1
         and then EK'First <= Positive'Last - Encapsulation_Key_Length (Params)
         and then CT'First <= Positive'Last - Ciphertext_Length (Params),
       Global => (Input => SPARK.Crypto.Random.Entropy),
       Always_Terminates => True;

   procedure Decaps
     (Params : Parameter_Set;
      DK     : Byte_Array;
      CT     : Byte_Array;
      K_Out  : out Shared_Secret)
     with
       Pre =>
         DK'Length = Decapsulation_Key_Length (Params)
         and then CT'Length = Ciphertext_Length (Params)
         and then DK'First = 1
         and then CT'First = 1
         and then DK'First <= Positive'Last - Decapsulation_Key_Length (Params)
         and then CT'First <= Positive'Last - Ciphertext_Length (Params),
       Global => null,
       Always_Terminates => True;

   function Encapsulation_Key_Valid
     (Params : Parameter_Set;
      EK     : Byte_Array) return Boolean
     with
       Pre => EK'First = 1 and then EK'Length <= 4_096,
       Global => null;
end SPARK.Crypto.ML_KEM;
