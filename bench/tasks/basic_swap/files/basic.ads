package Basic
  with SPARK_Mode => On
is
   --  Exchange the values of two variables.  Nothing more, nothing less:
   --  the post condition forces the classic three-register dance
   --  (or the equivalent swap statement) to behave provably.
   procedure Exchange (A, B : in out Integer)
     with Post => A = B'Old and then B = A'Old;
end Basic;
