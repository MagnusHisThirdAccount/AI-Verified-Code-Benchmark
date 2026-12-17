with SPARK.Crypto.SHA2;
with SPARK.Crypto.SHA3;

package body SPARK.Crypto.Digest
  with SPARK_Mode => Off
is
   procedure Digest (Name : String; Input : Byte_Array; Output : out Byte_Array) is
   begin
      if    Name = "SHA224"     then SPARK.Crypto.SHA2.SHA224     (Input, Output);
      elsif Name = "SHA256"     then SPARK.Crypto.SHA2.SHA256     (Input, Output);
      elsif Name = "SHA384"     then SPARK.Crypto.SHA2.SHA384     (Input, Output);
      elsif Name = "SHA512"     then SPARK.Crypto.SHA2.SHA512     (Input, Output);
      elsif Name = "SHA512-224" then SPARK.Crypto.SHA2.SHA512_224 (Input, Output);
      elsif Name = "SHA512-256" then SPARK.Crypto.SHA2.SHA512_256 (Input, Output);
      elsif Name = "SHA3-224"   then SPARK.Crypto.SHA3.SHA3_224   (Input, Output);
      elsif Name = "SHA3-256"   then SPARK.Crypto.SHA3.SHA3_256   (Input, Output);
      elsif Name = "SHA3-384"   then SPARK.Crypto.SHA3.SHA3_384   (Input, Output);
      elsif Name = "SHA3-512"   then SPARK.Crypto.SHA3.SHA3_512   (Input, Output);
      else
         raise Program_Error with "unsupported digest: " & Name;
      end if;
   end Digest;
end SPARK.Crypto.Digest;
