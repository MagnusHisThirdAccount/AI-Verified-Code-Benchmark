package body Syn_Rotate
  with SPARK_Mode => On
is

   procedure Rotate_Left (Data : in out Buffer; First : Index_Type; Last : Index_Type)
   is
      First_Value : constant Element_Type := Data (First);
      Prev        : Element_Type := Data (First);
   begin
      for I in First .. Last - 1 loop
         pragma Loop_Invariant (Prev = Data'Loop_Entry (I));
         pragma Loop_Invariant
           (for all J in First .. I => Data (J) = Data'Loop_Entry (J + 1));
         Prev := Data (I + 1);
         Data (I) := Prev;
      end loop;
      Data (Last) := Data (Last);
   end Rotate_Left;

end Syn_Rotate;
