package body Syn_Binary_Search
  with SPARK_Mode => On
is

   function Is_Sorted (Data : Sorted_Array; Last : Natural) return Boolean
   is (for all J in 2 .. Last => Data (J - 1) <= Data (J));

   function Lower_Bound (Data : Sorted_Array; Last : Natural; X : Key_Type) return Natural
   is
      Lo : Natural := 1;
      Hi : Natural := Last;
   begin
      while Lo < Hi loop
         pragma Loop_Invariant (Lo >= 1 and then Hi <= Last);
         pragma Loop_Invariant (Lo <= Hi);
         pragma Loop_Invariant (for all J in 1 .. Lo - 1 => Data (J) < X);
         pragma Loop_Invariant (Hi = Last or else Data (Hi) >= X);
         pragma Loop_Variant (Decreases => Hi - Lo);
         declare
            Mid : Natural;
         begin
            Mid := Lo + (Hi - Lo) / 2;
            pragma Assert (Lo <= Mid and then Mid < Hi);
            if Data (Mid) >= X then
               Hi := Mid;
            else
               Lo := Mid + 1;
            end if;
         end;
      end loop;
      if Data (Lo) >= X then
         return Lo;
      else
         return Last + 1;
      end if;
   end Lower_Bound;

end Syn_Binary_Search;
