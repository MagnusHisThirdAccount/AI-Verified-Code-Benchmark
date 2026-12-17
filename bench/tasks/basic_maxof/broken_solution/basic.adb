package body Basic
  with SPARK_Mode => On
is
   function Max_Of (A, B : Small_Int) return Small_Int
   is
   begin
      if A > B then
         return A;
      else
         return 0;  --  WRONG: returns 0 instead of the actual maximum
      end if;
   end Max_Of;
end Basic;
