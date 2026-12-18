package body Syn_Max_Window
  with SPARK_Mode => On
is

   function Window_Max_Of (Data : Values; K : Index_Type) return Value_Type
   is (0);

   procedure Window_Max (Data : Values; Last : Natural; Out_Arr : out Values;
                         Len : out Natural)
   is
   begin
      Out_Arr := (others => 0);
      Len := 0;
   end Window_Max;

end Syn_Max_Window;
