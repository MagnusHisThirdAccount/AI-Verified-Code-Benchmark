package body FNV_1A_64
with SPARK_Mode
is

   -----------------------------------------------------------------------------

   function Hash (Bytes : Byte_Array) return Hash_Type
   is
      Result : Hash_Type := FNV64_Basis;
   begin
      return Result;  --  TODO: implementieren (FNV-1a-Schleife fehlt)
   end Hash;

   -----------------------------------------------------------------------------

end FNV_1A_64;
