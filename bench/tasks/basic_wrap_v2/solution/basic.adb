package body Basic
  with SPARK_Mode => On
is
   procedure Tick (Count : in out Natural; Wrapped : out Boolean)
   is
   begin
      Wrapped := (Count + 1 = Modulus);
      Count   := (if Wrapped then 0 else Count + 1);
   end Tick;
end Basic;
