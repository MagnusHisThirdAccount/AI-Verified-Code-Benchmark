package body Syn_Rotate
  with SPARK_Mode => On
is

   procedure Rotate_Left (Data : in out Buffer; First : Index_Type; Last : Index_Type)
   is
      Saved : constant Element_Type := Data (First);
   begin
      if First < Last then
         for I in First .. Last - 1 loop
            pragma Loop_Invariant
              (for all J in First .. I - 1 => Data (J) = Data'Loop_Entry (J + 1));
            pragma Loop_Invariant (Data (I) = Data'Loop_Entry (I));
            Data (I) := Data (I + 1);
         end loop;
      end if;
      Data (Last) := Saved;
   end Rotate_Left;

end Syn_Rotate;
