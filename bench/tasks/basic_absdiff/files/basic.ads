package Basic
  with SPARK_Mode => On
is
   --  Absolute difference of two integers.
   --  Result is A - B when A >= B, otherwise B - A; always non-negative
   --  and never exceeding the magnitude of the larger input plus the
   --  smaller one's negation, i.e. at most Integer'Last in theory but
   --  bounded here by the precondition to stay provable without heavy
   --  arithmetic reasoning.
   subtype Small_Int is Integer range -1_000 .. 1_000;
   subtype Nat      is Integer range 0 .. 2_000;

   function Abs_Difference (A, B : Small_Int) return Nat
     with Post => Abs_Difference'Result = abs (A - B);
end Basic;
