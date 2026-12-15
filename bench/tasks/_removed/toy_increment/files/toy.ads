package Toy is

   --  Erhoehe X um 1 (Post-Contract) - nur fuer X < Natural'Last aufrufbar.
   procedure Increment (X : in out Natural)
     with Pre  => X < Natural'Last,
          Post => X = X'Old + 1;

end Toy;
