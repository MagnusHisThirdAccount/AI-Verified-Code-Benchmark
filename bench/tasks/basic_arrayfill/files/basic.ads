package Basic
  with SPARK_Mode => On
is
   --  Fill an array with a fixed pattern: every element becomes its own
   --  1-based index.  Slots behind the written window stay untouched.
   Max_Size : constant := 64;

   subtype Cell is Natural range 0 .. 255;
   type Cells is array (1 .. Max_Size) of Cell;

   procedure Fill_With_Index
     (Data : in out Cells;
      Len  : Natural)
     with Pre  => Len <= Max_Size,
          Post => (for all I in 1 .. Len => Data (I) = Cell (I));
end Basic;
