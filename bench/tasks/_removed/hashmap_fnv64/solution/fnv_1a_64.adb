package body FNV_1A_64
with SPARK_Mode
is

   -----------------------------------------------------------------------------

   function Hash (Bytes : Byte_Array) return Hash_Type
   is
      Result : Hash_Type := FNV64_Basis;
   begin
      for I in Bytes'Range loop
         pragma Loop_Invariant
           (Result = FNV_1a (Bytes, I - 1));
         Result := FNV64_Prime * (Result xor Hash_Type (Bytes (I)));
      end loop;
      return Result;
   end Hash;

   -----------------------------------------------------------------------------

end FNV_1A_64;
