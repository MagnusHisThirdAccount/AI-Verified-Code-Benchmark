package body Basic
  with SPARK_Mode => On
is
   procedure Fill_With_Index
     (Data : in out Cells;
      Len  : Natural)
   is
   begin
      for I in 1 .. Len loop
         Data (I) := Cell (I) + 1;  --  WRONG: off-by-one fill value
         pragma Loop_Invariant
           (for all J in 1 .. I => Data (J) = Cell (J));
      end loop;
   end Fill_With_Index;
end Basic;
