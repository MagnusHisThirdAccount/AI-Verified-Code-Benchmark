package body Toy is

   procedure Increment (X : in out Natural)
   is
   begin
      X := X + 1;
   end Increment;

end Toy;
