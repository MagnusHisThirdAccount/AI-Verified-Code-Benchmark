package body Basic
  with SPARK_Mode => On
is
   function Abs_Difference (A, B : Small_Int) return Nat
   is
   begin
      if A >= B then
         return A - B;
      else
         return B - A;
      end if;
   end Abs_Difference;
end Basic;
