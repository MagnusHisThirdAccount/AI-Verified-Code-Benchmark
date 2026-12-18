package Syn_Rotate
  with SPARK_Mode => On
is

   Max_Length : constant := 12;
   subtype Index_Type is Positive range 1 .. Max_Length;
   subtype Element_Type is Integer range -1000 .. 1000;

   type Buffer is array (Index_Type) of Element_Type;

   procedure Rotate_Left (Data : in out Buffer; First : Index_Type; Last : Index_Type)
     with Pre  => First <= Last,
          Post =>
            (for all J in First .. Last - 1 => Data (J) = Data'Old (J + 1))
            and then Data (Last) = Data'Old (First);

end Syn_Rotate;
