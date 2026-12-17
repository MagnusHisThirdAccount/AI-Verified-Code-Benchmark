package Basic
  with SPARK_Mode => On
is
   --  Count up in steps of one, tracking the running total in parallel.
   --  Total_Count is a ghost variable: it never appears in executable
   --  statements but proves that Counter stays consistent with the
   --  number of steps performed so far.
   Counter : Natural := 0;
   Total_Count : Natural := 0
     with Ghost;

   procedure Advance
     with Pre  => Counter < 998 and then Total_Count < 500,
          Post => Counter = Counter'Old + 1
                  and then Total_Count = Total_Count'Old + 1;
end Basic;
