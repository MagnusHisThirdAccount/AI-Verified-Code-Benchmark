package body Basic
  with SPARK_Mode => On
is
   procedure Advance
   is
   begin
      Counter := Counter + 1;  --  WRONG: forgets the ghost-variable update
   end Advance;
end Basic;
