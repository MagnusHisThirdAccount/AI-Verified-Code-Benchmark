package body Basic
  with SPARK_Mode => On
is
   procedure Clamp_To_Range (V : in out Integer)
   is
   begin
      if V < 0 then
         V := 0;
      elsif V > 100 then
         V := 101;  --  WRONG: off-by-one, upper bound is not 100
      end if;
   end Clamp_To_Range;
end Basic;
