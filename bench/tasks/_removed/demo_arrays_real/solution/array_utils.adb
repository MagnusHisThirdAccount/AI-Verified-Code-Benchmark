package body Array_Utils with SPARK_Mode is

   function Find_First (Arr : Int_Array; Target : Integer) return Index_T is
   begin
      for I in Arr'Range loop
         pragma Loop_Invariant
           (for all J in Arr'First .. I - 1 => Arr (J) /= Target);
         if Arr (I) = Target then
            return Index_T (I);  --  I in 1..256, passt zu Index_T
         end if;
      end loop;
      return 0;
   end Find_First;

   procedure Rotate_Left (Arr : in out Int_Array) is
      First : constant Integer := Arr (Int_Array'First);
   begin
      for I in Int_Array'First .. Int_Array'Last - 1 loop
         pragma Loop_Invariant
           (for all J in Int_Array'First .. I - 1 =>
              Arr (J) = Arr'Loop_Entry (J + 1));
         Arr (I) := Arr (I + 1);
      end loop;
      Arr (Int_Array'Last) := First;
   end Rotate_Left;

   function Is_Sorted (Arr : Int_Array) return Boolean is
   begin
      for I in Int_Array'First .. Int_Array'Last - 1 loop
         pragma Loop_Invariant
           (for all J in Int_Array'First .. I - 1 =>
              Arr (J) <= Arr (J + 1));
         if Arr (I) > Arr (I + 1) then
            return False;
         end if;
      end loop;
      return True;
   end Is_Sorted;

end Array_Utils;
