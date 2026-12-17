package Basic
  with SPARK_Mode => On
is
   --  Cut a value down to the interval 0 .. 100.
   --  Below 0 becomes 0, above 100 becomes 100, everything else unchanged.
   procedure Clamp_To_Range (V : in out Integer)
     with Post => V in 0 .. 100
                  and then (if V'Old in 0 .. 100 then V = V'Old);
end Basic;
