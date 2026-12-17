package body Basic
  with SPARK_Mode => On
is
   procedure Step_Up (X : in out Natural)
   is
   begin
      X := X + 1;
   end Step_Up;
end Basic;
