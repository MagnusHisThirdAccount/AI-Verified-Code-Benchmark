package body Basic
  with SPARK_Mode => On
is
   procedure Exchange (A, B : in out Integer)
   is
   begin
      A := B;  --  WRONG: one-sided assignment, A's old value is lost
   end Exchange;
end Basic;
