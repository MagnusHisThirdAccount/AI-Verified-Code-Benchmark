package body Basic
  with SPARK_Mode => On
is
   function Abs_Difference (A, B : Small_Int) return Nat
   is
   begin
      return abs (A + B);  --  WRONG: sums instead of subtracting
   end Abs_Difference;
end Basic;
