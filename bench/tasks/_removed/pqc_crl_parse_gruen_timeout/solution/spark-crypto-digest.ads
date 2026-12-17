--  Fixed-length digest selected by name (SHA-2 / SHA-3 family), used by the
--  HashML-DSA pre-hash to turn an ACVP algorithm name into the matching digest.
--
--  The spec is SPARK_Mode => On with contracts; the body is SPARK_Mode => Off
--  because the output-length obligation is name-dependent (each branch requires
--  Output'Length to equal the size of the *named* digest, which no static
--  precondition over a String can express).  Every branch calls a verified
--  native SPARK.Crypto.SHA2 / SPARK.Crypto.SHA3 routine -- there is no foreign
--  code here.  The caller (ML-DSA pre-hash) supplies a matching Output buffer.
package SPARK.Crypto.Digest
  with SPARK_Mode => On
is
   procedure Digest (Name : String; Input : Byte_Array; Output : out Byte_Array)
     with Global => null, Always_Terminates => True;
end SPARK.Crypto.Digest;
