with SPARK.Crypto.HMAC;

package body SPARK.Network.TLS.HKDF
  with SPARK_Mode => On
is
   --  HKDF-Extract is exactly one HMAC (RFC 5869 §2.2).
   procedure Extract
     (Salt : Byte_Buffer; IKM : Byte_Buffer; PRK : out Hash_Output)
   is
   begin
      SPARK.Crypto.HMAC.HMAC_SHA256 (Salt, IKM, PRK);
   end Extract;

   --  HKDF-Expand (RFC 5869 §2.3).  Streamed block by block: only the previous
   --  T(i-1) block and a bounded HMAC input scratch are kept, and each block's
   --  needed octets are copied straight into OKM.
   procedure Expand
     (PRK : Byte_Buffer; Info : Byte_Buffer; OKM : out Byte_Buffer)
   is
      In_Buf : Byte_Buffer (1 .. Hash_Len + Max_Info + 1) := (others => 0);
      Prev   : Hash_Output := (others => 0);   --  T(i-1); empty for i = 1
      Block  : Hash_Output;                    --  T(i), set by each HMAC
      Have_Prev : Boolean := False;
      Pos    : Natural := 0;                   --  octets already written to OKM
      Ctr    : Positive := 1;                  --  block counter i (1 .. 255)
   begin
      OKM := (others => 0);

      while Pos < OKM'Length loop
         pragma Loop_Invariant (Pos = (Ctr - 1) * Hash_Len);
         pragma Loop_Invariant (Pos < OKM'Length);
         pragma Loop_Invariant (Ctr in 1 .. 255);
         pragma Loop_Invariant (Have_Prev = (Ctr > 1));
         pragma Loop_Variant (Increases => Pos);

         --  Build the HMAC input  T(i-1) | info | i  into In_Buf (1 .. In_Len).
         declare
            Off    : Natural := 0;
            In_Len : Positive;
         begin
            if Have_Prev then
               In_Buf (1 .. Hash_Len) := Prev;
               Off := Hash_Len;
            end if;
            if Info'Length > 0 then
               In_Buf (Off + 1 .. Off + Info'Length) := Info;
               Off := Off + Info'Length;
            end if;
            In_Buf (Off + 1) := Octet (Ctr);   --  Ctr <= 255 by invariant
            In_Len := Off + 1;

            SPARK.Crypto.HMAC.HMAC_SHA256 (PRK, In_Buf (1 .. In_Len), Block);
         end;

         --  Copy min(HashLen, L - Pos) octets of this block into OKM.
         declare
            Copy : constant Positive :=
              Natural'Min (Hash_Len, OKM'Length - Pos);
         begin
            for J in 1 .. Copy loop
               OKM (OKM'First + Pos + (J - 1)) := Block (J);
               pragma Loop_Invariant (Pos + Copy <= OKM'Length);
            end loop;
            Pos := Pos + Copy;
         end;

         Prev := Block;
         Have_Prev := True;
         exit when Pos >= OKM'Length;
         --  Still more to write: a full block was consumed, so advance i.
         Ctr := Ctr + 1;
      end loop;
   end Expand;

end SPARK.Network.TLS.HKDF;
