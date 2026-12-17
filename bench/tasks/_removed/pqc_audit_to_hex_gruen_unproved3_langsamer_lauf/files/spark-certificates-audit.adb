with SPARK.Crypto.SHA2;

package body SPARK.Certificates.Audit
  with SPARK_Mode => On
is
   package SH renames SPARK.Crypto.SHA2;

   procedure Chain (Prev : Byte_Array; Data : Byte_Array; H : out Byte_Array) is
      Combined : Byte_Array (1 .. Hash_Len + Data'Length) := (others => 0);
   begin
      Combined (1 .. Hash_Len) := Prev;
      if Data'Length > 0 then
         Combined (Hash_Len + 1 .. Hash_Len + Data'Length) := Data;
      end if;
      SH.SHA512 (Combined, H);
   end Chain;

   procedure To_Hex (H : Byte_Array; S : out Hex_String) is

   begin
      null;
   end To_Hex;

   procedure Of_Hex (S : Hex_String; H : out Hash_Type; Ok : out Boolean) is
   begin
      H  := (others => 0);
      Ok := True;
      for K in 0 .. Hash_Len - 1 loop
         pragma Loop_Invariant (Ok);
         pragma Loop_Invariant
           (for all J in 0 .. K - 1 =>
              Natural (H (H'First + J)) =
                16 * Nib (S (S'First + 2 * J)) + Nib (S (S'First + 2 * J + 1)));
         declare
            Hi : constant Integer := Nib (S (S'First + 2 * K));
            Lo : constant Integer := Nib (S (S'First + 2 * K + 1));
         begin
            if Hi < 0 or else Lo < 0 then
               H  := (others => 0);
               Ok := False;
               return;
            end if;
            H (H'First + K) := Byte (16 * Hi + Lo);
         end;
      end loop;
   end Of_Hex;

   procedure Hex_Roundtrip (H : Hash_Type) is
      S  : Hex_String;
      H2 : Hash_Type;
      Ok : Boolean;
   begin
      To_Hex (H, S);
      Of_Hex (S, H2, Ok);
      pragma Assert (Ok);
      pragma Assert (Equal (H2, H));
   end Hex_Roundtrip;

end SPARK.Certificates.Audit;
