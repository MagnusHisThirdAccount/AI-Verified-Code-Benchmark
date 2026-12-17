package body Basic
  with SPARK_Mode => On
is
   procedure Exchange (A, B : in out Integer)
   is
      Tmp : constant Integer := A;
   begin
      A := B;
      B := Tmp;
   end Exchange;
end Basic;
