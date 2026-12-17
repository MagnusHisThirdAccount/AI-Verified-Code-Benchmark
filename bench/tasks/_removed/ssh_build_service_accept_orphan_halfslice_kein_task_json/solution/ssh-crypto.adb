with Ada.Streams;            use Ada.Streams;
with SPARK.Crypto.SHA2;
with SPARK.Crypto.Random;
with SPARK.Crypto.Ed25519;
with SPARK.Crypto.X25519;
with SPARK.Crypto.ML_KEM;
with SPARK.Crypto.AES_CTR;
with SPARK.Crypto.HMAC;

--  Thin, SPARK-analysed bridge from the SSH server's Stream_Element_Array world
--  to the formally-verified SPARK.Crypto library (which works in Byte_Array).
--  The element-wise Stream_Element <-> Byte copy is ordinary SPARK code, so this
--  wrapper is verified alongside the primitives it calls -- no foreign code, no
--  OpenSSL.  (SPARK.Crypto.Random is itself SPARK_Mode => On -- randomness has no
--  functional contract -- so calling it from here is a proper SPARK boundary.)
package body SSH.Crypto with SPARK_Mode => On is

   package Bk renames SPARK.Crypto;

   --  Stream_Element and SPARK.Crypto's Byte are both 8-bit modular types; the
   --  bridge is a plain element-wise copy.  Length is preserved, which is what
   --  lets the primitives' length preconditions discharge at each call site.
   --  The length bound is a UNIVERSAL literal (not Natural'Last), which is the key to
   --  proving it: comparing S'Length against Natural'Last forces a 32-bit check that
   --  gnatprove cannot discharge for a Stream_Element_Array (whose 64-bit index range
   --  admits unallocatable lengths); against a literal the check is in a wide type and
   --  proves.  2**24 covers every caller (keys <= 64 B, hashed data <= 2**24, EK = 1184 B).
   function To_Bytes (S : Stream_Element_Array) return Bk.Byte_Array
     with Pre  => S'Length <= 2 ** 24,
          Post => To_Bytes'Result'First = 1
                  and then To_Bytes'Result'Length = S'Length
   is
      R : Bk.Byte_Array (1 .. Natural (S'Length)) := (others => 0);
   begin
      for I in S'Range loop
         R (Natural (I - S'First) + 1) := Bk.Byte (S (I));
      end loop;
      return R;
   end To_Bytes;

   procedure From_Bytes (B : Bk.Byte_Array; S : out Stream_Element_Array)
     with Pre => B'Length = S'Length
   is
   begin
      S := (others => 0);   --  initialise S; the loop overwrites every element below
      for I in B'Range loop
         S (S'First + Stream_Element_Offset (I - B'First)) := Stream_Element (B (I));
      end loop;
   end From_Bytes;

   function SHA256 (Data : Stream_Element_Array) return Digest_32 is
      Out_B : Bk.Byte_Array (1 .. 32);
      Result : Digest_32;
   begin
      SPARK.Crypto.SHA2.SHA256 (To_Bytes (Data), Out_B);
      From_Bytes (Out_B, Result);
      return Result;
   end SHA256;

   procedure Random_Bytes (Data : out Stream_Element_Array) is
      Out_B : Bk.Byte_Array (1 .. Natural (Data'Length));
   begin
      SPARK.Crypto.Random.Random_Bytes (Out_B);
      From_Bytes (Out_B, Data);
   end Random_Bytes;

   procedure Ed25519_Public_Key (Priv_Key : Key_32; Pub_Key : out Key_32) is
      Out_B : Bk.Byte_Array (1 .. 32);
   begin
      SPARK.Crypto.Ed25519.Keypair (To_Bytes (Priv_Key), Out_B);
      From_Bytes (Out_B, Pub_Key);
   end Ed25519_Public_Key;

   procedure Sign
     (Priv_Key : Key_32;
      Data     : Stream_Element_Array;
      Sig      : out Signature_64)
   is
      Out_B : Bk.Byte_Array (1 .. 64);
   begin
      SPARK.Crypto.Ed25519.Sign (To_Bytes (Priv_Key), To_Bytes (Data), Out_B);
      From_Bytes (Out_B, Sig);
   end Sign;

   function Verify
     (Pub_Key : Key_32;
      Data    : Stream_Element_Array;
      Sig     : Signature_64) return Boolean
   is
   begin
      return SPARK.Crypto.Ed25519.Verify
               (To_Bytes (Pub_Key), To_Bytes (Data), To_Bytes (Sig));
   end Verify;

   procedure Generate_Ephemeral_Keypair
     (Pub_Key  : out Key_32;
      Priv_Key : out Key_32;
      Result   : out Interfaces.C.int)
   is
      Priv_B : Bk.Byte_Array (1 .. 32);
      Pub_B  : Bk.Byte_Array (1 .. 32);
   begin
      SPARK.Crypto.Random.Random_Bytes (Priv_B);
      SPARK.Crypto.X25519.Public_Key (Priv_B, Pub_B);
      From_Bytes (Priv_B, Priv_Key);
      From_Bytes (Pub_B, Pub_Key);
      Result := 1;
   end Generate_Ephemeral_Keypair;

   procedure Derive_Shared_Secret
     (Priv_Key     : Key_32;
      Peer_Pub_Key : Key_32;
      Secret       : out Key_32;
      Result       : out Interfaces.C.int)
   is
      Out_B : Bk.Byte_Array (1 .. 32);
   begin
      SPARK.Crypto.X25519.X25519
        (To_Bytes (Priv_Key), To_Bytes (Peer_Pub_Key), Out_B);
      From_Bytes (Out_B, Secret);
      Result := 1;
   end Derive_Shared_Secret;

   procedure ML_KEM_768_Encaps
     (EK     : Stream_Element_Array;
      CT     : out Stream_Element_Array;
      Secret : out Key_32)
   is
      --  ML-KEM has its own Byte_Array type; convert across (same element type).
      EK_B : constant SPARK.Crypto.ML_KEM.Byte_Array :=
               SPARK.Crypto.ML_KEM.Byte_Array (To_Bytes (EK));
      CT_B : SPARK.Crypto.ML_KEM.Byte_Array (1 .. ML_KEM_768_CT_Length);
      K_B  : SPARK.Crypto.ML_KEM.Shared_Secret;
   begin
      --  The ML-KEM-768 key/ciphertext sizes are fixed by FIPS 203 and equal the
      --  library's parametric lengths (384*3+32 = 1184; 32*(10*3+4) = 1088).  Those
      --  lengths are expression functions in SPARK.Crypto.ML_KEM, so gnatprove
      --  evaluates them right here and discharges Encaps's length preconditions by
      --  ordinary proof -- no pragma Assume, no hand-stated equality.
      SPARK.Crypto.ML_KEM.Encaps
        (SPARK.Crypto.ML_KEM.ML_KEM_768, EK_B, K_B, CT_B);
      From_Bytes (Bk.Byte_Array (CT_B), CT);
      From_Bytes (Bk.Byte_Array (K_B), Secret);
   end ML_KEM_768_Encaps;

   procedure Process_Cipher
     (Key     : Stream_Element_Array;
      Counter : in out Stream_Element_Array;
      Input   : Stream_Element_Array;
      Output  : out Stream_Element_Array)
   is
      Ctr_B : Bk.Byte_Array (1 .. 16) := To_Bytes (Counter);
      In_B  : constant Bk.Byte_Array  := To_Bytes (Input);
      Out_B : Bk.Byte_Array (1 .. In_B'Length);
   begin
      SPARK.Crypto.AES_CTR.Crypt (To_Bytes (Key), Ctr_B, In_B, Out_B);
      From_Bytes (Out_B, Output);
      From_Bytes (Ctr_B, Counter);
   end Process_Cipher;

   function Compute_MAC (Data : Stream_Element_Array;
                         Key  : Stream_Element_Array)
                        return Stream_Element_Array
   is
      Out_B  : Bk.Byte_Array (1 .. 32);
      Result : Stream_Element_Array (1 .. 32);
   begin
      SPARK.Crypto.HMAC.HMAC_SHA256 (To_Bytes (Key), To_Bytes (Data), Out_B);
      From_Bytes (Out_B, Result);
      return Result;
   end Compute_MAC;

end SSH.Crypto;
