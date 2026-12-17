package Basic
  with SPARK_Mode => On
is
   --  Increase X by one step.  May only be called for values below Limit,
   --  so the assignment can never overflow.
   Limit : constant := 1_000;

   procedure Step_Up (X : in out Natural)
     with Pre  => X < Limit,
          Post => X = X'Old + 1;
end Basic;
