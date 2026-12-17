package body Basic
  with SPARK_Mode => On
is
   procedure Tick (Count : in out Natural; Wrapped : out Boolean)
   is
   begin
      Wrapped := False;  --  WRONG: forgets the modulo transition, wraps silently
      Count   := Count + 1;
   end Tick;
end Basic;
