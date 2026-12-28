--  AES-GCM authenticated encryption (NIST SP 800-38D) for AES-128 and AES-256,
--  the AEAD transport cipher of a PQC-ready SSH suite (aes256-gcm@openssh.com).
--
--  Native SPARK over the verified SPARK.Crypto.AES block cipher (CTR keystream +
--  a table-free bitwise GHASH), proved free of run-time errors.  The IV is fixed
--  at 96 bits (12 bytes), the SSH/TLS norm and the SP 800-38D recommended case,
--  so J0 = IV || 0^31 || 1.

with SPARK.Crypto.AES_GCM_Model;

package SPARK.Crypto.AES_GCM
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;
   use type Byte;

   --  Reviewable SP 800-38D functional model (GCTR_Byte, Tag_Spec, Make_J0_Spec).
   package Model renames SPARK.Crypto.AES_GCM_Model;

   IV_Length  : constant := 12;   --  96-bit nonce
   Tag_Length : constant := 16;

   --  Bound on the associated-data and message lengths so the 64-bit GHASH
   --  length encodings never overflow; far above any SSH record.
   Max_Length : constant := 2 ** 28;

   --  Authenticated encryption.  Key is 16 (AES-128) or 32 (AES-256) bytes.
   --  Ciphertext has the same length as Plaintext; Tag is 16 bytes.
   procedure Encrypt
     (Key        : Byte_Array;
      IV         : Byte_Array;
      AAD        : Byte_Array;
      Plaintext  : Byte_Array;
      Ciphertext : out Byte_Array;
      Tag        : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then IV'Length = IV_Length
                  and then AAD'Length <= Max_Length
                  and then Plaintext'Length <= Max_Length
                  and then Ciphertext'Length = Plaintext'Length
                  and then Tag'Length = Tag_Length,
          Post =>
            (for all I in Ciphertext'Range =>
               Ciphertext (I)
               = Model.GCTR_Byte (Key, Model.Make_J0_Spec (IV), Plaintext,
                                  I - Ciphertext'First))
            and then
            (for all I in Tag'Range =>
               Tag (I)
               = Model.Tag_Spec (Key, Model.Make_J0_Spec (IV), AAD, Ciphertext)
                   (I - Tag'First));

   --  Authenticated decryption.  On a tag mismatch, Valid is False and
   --  Plaintext is zeroed; otherwise Valid is True and Plaintext is recovered.
   procedure Decrypt
     (Key        : Byte_Array;
      IV         : Byte_Array;
      AAD        : Byte_Array;
      Ciphertext : Byte_Array;
      Tag        : Byte_Array;
      Plaintext  : out Byte_Array;
      Valid      : out Boolean)
     with Global => null, Always_Terminates => True,
          Pre  => (Key'Length = 16 or else Key'Length = 32)
                  and then IV'Length = IV_Length
                  and then AAD'Length <= Max_Length
                  and then Ciphertext'Length <= Max_Length
                  and then Tag'Length = Tag_Length
                  and then Plaintext'Length = Ciphertext'Length,
          Post =>
            --  Valid iff the supplied tag equals the GMAC of (AAD, Ciphertext).
            Valid =
              (for all J in 0 .. 15 =>
                 Tag (Tag'First + J)
                 = Model.Tag_Spec
                     (Key, Model.Make_J0_Spec (IV), AAD, Ciphertext) (J))
            --  On success the plaintext is recovered; on failure it is zeroed.
            and then
              (if Valid
               then (for all I in Plaintext'Range =>
                       Plaintext (I)
                       = Model.GCTR_Byte (Key, Model.Make_J0_Spec (IV),
                                          Ciphertext, I - Plaintext'First))
               else (for all I in Plaintext'Range => Plaintext (I) = 0));

end SPARK.Crypto.AES_GCM;
