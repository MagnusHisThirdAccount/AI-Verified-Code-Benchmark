with SPARK.JSON.Escape;
with SPARK.JSON.Documents; use SPARK.JSON.Documents;

package body SPARK.JSON.Writer
  with SPARK_Mode => On
is
   procedure Put (Buf : in out String; P : in out Natural; S : String;
                  Ok : in out Boolean)
     with Pre  => Buf'First = 1 and then Buf'Last <= Max_Text
                  and then P <= Buf'Last,
          Post => P <= Buf'Last
   is
   begin
      if Ok and then P <= Buf'Last and then S'Length <= Buf'Last - P then
         for I in S'Range loop
            Buf (P + 1 + (I - S'First)) := S (I);
            pragma Loop_Invariant (P + 1 + (I - S'First) <= Buf'Last);
         end loop;
         P := P + S'Length;
      else
         Ok := False;
      end if;
   end Put;

   procedure Put_Ch (Buf : in out String; P : in out Natural; C : Character;
                     Ok : in out Boolean)
     with Pre  => Buf'First = 1 and then Buf'Last <= Max_Text
                  and then P <= Buf'Last,
          Post => P <= Buf'Last
   is
   begin
      if Ok and then P < Buf'Last then
         Buf (P + 1) := C;
         P := P + 1;
      else
         Ok := False;
      end if;
   end Put_Ch;

   procedure Write
     (D : Document; Buf : out String; Last : out Natural; Ok : out Boolean)
   is

   begin
      null;
   end Write;

end SPARK.JSON.Writer;
