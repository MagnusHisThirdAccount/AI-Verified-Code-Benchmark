package body Syn_Max_Prefix
  with SPARK_Mode => On
is

   function Max_Of (Data : Values; Last : Natural) return Value_Type
   is (0);

   procedure Max_Prefix (Data : Values; Last : Natural; Position : out Index_Type;
                         Maximum : out Value_Type)
   is
   begin
      Position := 1;
      Maximum := 0;
   end Max_Prefix;

end Syn_Max_Prefix;
