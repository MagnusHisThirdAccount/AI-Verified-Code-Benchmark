package Basic
  with SPARK_Mode => On
is
   --  Maximum of two bounded integers.  Both inputs may lie anywhere in
   --  Small_Int, the result is guaranteed to be one of the two inputs.
   subtype Small_Int is Integer range -1_000 .. 1_000;

   function Max_Of (A, B : Small_Int) return Small_Int
     with Post => (Max_Of'Result = A or else Max_Of'Result = B)
                  and then Max_Of'Result >= A
                  and then Max_Of'Result >= B;
end Basic;
