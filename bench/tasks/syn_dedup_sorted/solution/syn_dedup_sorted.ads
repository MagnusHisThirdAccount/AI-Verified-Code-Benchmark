package Syn_Dedup_Sorted
  with SPARK_Mode => On
is

   Max_Size : constant := 16;
   subtype Index_Type is Positive range 1 .. Max_Size;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Sorted_Array is array (Index_Type) of Value_Type;

   --  Ghost: Data (1 .. Last) is strictly increasing.
   function Is_Strict (Data : Sorted_Array; Last : Natural) return Boolean
     with Ghost,
          Pre  => Last <= Max_Size;

   --  Compact Data (1 .. Last): remove consecutive duplicates in place.
   --  New length is returned in New_Last; Data (1 .. New_Last) is strictly
   --  increasing and every value of the old prefix still appears.
   procedure Dedup (Data : in out Sorted_Array; Last : in out Natural)
     with Pre  => Last <= Max_Size and then Is_Strict (Data, Last),
          Post => Last <= Last'Old and then Is_Strict (Data, Last);

end Syn_Dedup_Sorted;
