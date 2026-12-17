with Ada.Text_IO;
with Ada.Directories;
with Ada.Strings.Fixed;

package body SPARK.Certificates.Audit.Store
  with SPARK_Mode => Off
is
   function Path (Dir : String) return String is (Dir & "/audit.log");

   function To_Bytes (S : String) return Byte_Array is
      R : Byte_Array (1 .. S'Length) := (others => 0);
   begin
      for K in 0 .. S'Length - 1 loop
         R (R'First + K) := Byte (Character'Pos (S (S'First + K)));
      end loop;
      return R;
   end To_Bytes;

   --  Sanitize a field so it cannot contain the '|' separator or a newline.
   function Clean (S : String) return String is
      R : String := S;
   begin
      for K in R'Range loop
         if R (K) = '|' or else R (K) = ASCII.LF or else R (K) = ASCII.CR then
            R (K) := '_';
         end if;
      end loop;
      return R;
   end Clean;

   --  Recompute the chain, returning the tail hash and record count.  When a
   --  mismatch is found, Good is False and Bad_Line names it.
   procedure Walk
     (Dir      : String;
      Tail     : out Hash_Type;
      Good     : out Boolean;
      Bad_Line : out Natural;
      Count    : out Natural)
   is
      F    : Ada.Text_IO.File_Type;
      Prev : Hash_Type := Zero_Hash;
   begin
      Tail := Zero_Hash;
      Good := True;
      Bad_Line := 0;
      Count := 0;
      if not Ada.Directories.Exists (Path (Dir)) then
         return;
      end if;
      Ada.Text_IO.Open (F, Ada.Text_IO.In_File, Path (Dir));
      while not Ada.Text_IO.End_Of_File (F) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (F);
            P    : constant Natural :=
              Ada.Strings.Fixed.Index (Line, "|", Ada.Strings.Backward);
            H    : Hash_Type;
            Got  : Hash_Type;
            HOk  : Boolean;
         begin
            Count := Count + 1;
            if P = 0 or else Line'Last - P /= 2 * Hash_Len then
               Good := False; Bad_Line := Count;
               Ada.Text_IO.Close (F);
               return;
            end if;
            Chain (Prev, To_Bytes (Line (Line'First .. P - 1)), H);
            Of_Hex (Line (P + 1 .. Line'Last), Got, HOk);
            if not HOk or else not Equal (H, Got) then
               Good := False; Bad_Line := Count;
               Ada.Text_IO.Close (F);
               return;
            end if;
            Prev := H;
         end;
      end loop;
      Ada.Text_IO.Close (F);
      Tail := Prev;
   exception
      when others =>
         if Ada.Text_IO.Is_Open (F) then Ada.Text_IO.Close (F); end if;
         Good := False;
   end Walk;

   procedure Append
     (Dir     : String;
      Time    : String;
      Event   : String;
      Subject : String;
      Ok      : out Boolean)
   is
      Tail  : Hash_Type;
      Good  : Boolean;
      Bad   : Natural;
      Count : Natural;
      H     : Hash_Type;
      Hex   : Hex_String;
      F     : Ada.Text_IO.File_Type;
   begin
      Ok := False;
      Walk (Dir, Tail, Good, Bad, Count);
      if not Good then
         return;                       --  refuse to extend a broken chain
      end if;
      declare
         Seq : constant String :=
           Ada.Strings.Fixed.Trim (Natural'Image (Count + 1), Ada.Strings.Both);
         Rec : constant String :=
           Seq & "|" & Clean (Time) & "|" & Clean (Event) & "|" & Clean (Subject);
      begin
         Chain (Tail, To_Bytes (Rec), H);
         To_Hex (H, Hex);
         if not Ada.Directories.Exists (Path (Dir)) then
            Ada.Text_IO.Create (F, Ada.Text_IO.Out_File, Path (Dir));
         else
            Ada.Text_IO.Open (F, Ada.Text_IO.Append_File, Path (Dir));
         end if;
         Ada.Text_IO.Put_Line (F, Rec & "|" & Hex);
         Ada.Text_IO.Close (F);
         Ok := True;
      end;
   exception
      when others =>
         if Ada.Text_IO.Is_Open (F) then Ada.Text_IO.Close (F); end if;
         Ok := False;
   end Append;

   procedure Verify
     (Dir      : String;
      Good     : out Boolean;
      Bad_Line : out Natural;
      Count    : out Natural)
   is
      Tail : Hash_Type;
   begin
      Walk (Dir, Tail, Good, Bad_Line, Count);
   end Verify;

end SPARK.Certificates.Audit.Store;
