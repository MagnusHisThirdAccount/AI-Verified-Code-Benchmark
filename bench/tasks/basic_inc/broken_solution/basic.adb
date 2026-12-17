package body Basic
  with SPARK_Mode => On
is
   procedure Step_Up (X : in out Natural)
   is
   begin
      X := X + 2;  --  WRONG: adds two instead of one, breaks the post-condition
   end Step_Up;
end Basic;
