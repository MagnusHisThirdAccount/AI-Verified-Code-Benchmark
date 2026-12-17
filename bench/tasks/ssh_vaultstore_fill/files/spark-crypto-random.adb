with System;
with Interfaces.C;
with Ada.Streams.Stream_IO;

package body SPARK.Crypto.Random
  with SPARK_Mode => Off
is
   use type Interfaces.C.long;

   --  Linux getrandom(2): fill buf with up to buflen bytes from the kernel CSPRNG.
   --  Returns the number of bytes read, or -1 on error.
   function C_Getrandom
     (Buf : System.Address; Buflen : Interfaces.C.size_t;
      Flags : Interfaces.C.unsigned) return Interfaces.C.long
     with Import, Convention => C, External_Name => "getrandom";

   --  Fallback for kernels without getrandom (ENOSYS): read /dev/urandom.
   procedure Fill_From_Urandom (Output : in out Byte_Array; Filled : in out Natural) is
      use Ada.Streams;
      use Ada.Streams.Stream_IO;
      F    : File_Type;
      Buf  : Stream_Element_Array
               (1 .. Stream_Element_Offset (Output'Length - Filled));
      Last : Stream_Element_Offset;
   begin
      Open (F, In_File, "/dev/urandom");
      while Filled < Output'Length loop
         Read (F, Buf, Last);
         for I in Buf'First .. Last loop
            exit when Filled >= Output'Length;
            Output (Output'First + Filled) :=
              SPARK.Crypto.Byte (Buf (I));
            Filled := Filled + 1;
         end loop;
      end loop;
      Close (F);
   end Fill_From_Urandom;

   procedure Random_Bytes (Output : out Byte_Array) is
      Filled : Natural := 0;
      Ret    : Interfaces.C.long;
   begin
      while Filled < Output'Length loop
         Ret := C_Getrandom
                  (Output (Output'First + Filled)'Address,
                   Interfaces.C.size_t (Output'Length - Filled), 0);
         if Ret > 0 then
            Filled := Filled + Natural (Ret);
         elsif Ret < 0 then
            --  getrandom unavailable; finish from /dev/urandom.
            Fill_From_Urandom (Output, Filled);
            return;
         end if;
         --  Ret = 0: nothing returned this call; retry.
      end loop;
   end Random_Bytes;

end SPARK.Crypto.Random;
