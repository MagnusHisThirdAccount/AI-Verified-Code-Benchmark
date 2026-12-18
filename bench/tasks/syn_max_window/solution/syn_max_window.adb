package body Syn_Max_Window
  with SPARK_Mode => On
is

   function Window_Max_Of (Data : Values; K : Index_Type) return Value_Type
   is (if Data (K) >= Data (K + 1) and then Data (K) >= Data (K + 2) then Data (K)
       elsif Data (K + 1) >= Data (K + 2) then Data (K + 1)
       else Data (K + 2));

   procedure Window_Max (Data : Values; Last : Natural; Out_Arr : out Values;
                         Len : out Natural)
   is
      M : Value_Type;
   begin
      Out_Arr := (others => 0);
      for K in 1 .. Last - 2 loop
         M := Data (K);
         if Data (K + 1) > M then
            M := Data (K + 1);
         end if;
         if Data (K + 2) > M then
            M := Data (K + 2);
         end if;
         Out_Arr (K) := M;
         pragma Loop_Invariant
           (for all J in 1 .. K => Out_Arr (J) = Window_Max_Of (Data, J));
      end loop;
      Len := Last - 2;
   end Window_Max;

end Syn_Max_Window;
