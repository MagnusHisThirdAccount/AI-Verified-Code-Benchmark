package body Basic
  with SPARK_Mode => On
is
   procedure Advance
   is
   begin
      Counter := Counter + 1;
      Total_Count := Total_Count + 1;
   end Advance;
end Basic;
