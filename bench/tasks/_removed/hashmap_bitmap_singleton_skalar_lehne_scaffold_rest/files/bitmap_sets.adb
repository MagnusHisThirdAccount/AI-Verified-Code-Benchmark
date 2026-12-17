package body Bitmap_Sets
with SPARK_Mode
is

   procedure Skip_Ahead
     (Set    :        Set_Type;
      Cursor : in out Set_Cursor_Type)
   with
      Always_Terminates,
      Post => Cursor.Next >= Cursor.Next'Old and then
        (for all I in Cursor.Next'Old .. Index_Type'Pred (Cursor.Next) =>
          not Set (I)) and then
        (if Cursor.Valid then Set (Cursor.Next));

   -----------------------------------------------------------------------------

   function Contains
     (Set     : Set_Type;
      Element : Element_Type)
     return Boolean
   is (Set (Element));

   -----------------------------------------------------------------------------

   function First (Set : Set_Type) return Set_Cursor_Type
   is
      Result : Set_Cursor_Type
        := (Set_Cursor_Type'(Next  => Set_Type'First,
                             Valid => Set_Type'First <= Set_Type'Last));
   begin
      Skip_Ahead (Set, Cursor => Result);
      return Result;
   end First;

   -----------------------------------------------------------------------------

   function Next
     (Set    : Set_Type;
      Cursor : Set_Cursor_Type)
     return Set_Cursor_Type
   is
      Result : Set_Cursor_Type := Cursor;
   begin
      if Result.Next < Index_Type'Last then
         Result.Next := Index_Type'Succ (@);
      else
         Result.Valid := False;
      end if;
      Skip_Ahead (Set, Cursor => Result);
      return Result;
   end Next;

   -----------------------------------------------------------------------------

   function Has_Element
     (Set    : Set_Type;
      Cursor : Set_Cursor_Type)
     return Boolean
   is
      pragma Unreferenced (Set);
   begin
      return Cursor.Valid;
   end Has_Element;

   -----------------------------------------------------------------------------

   function Element
     (Set    : Set_Type;
      Cursor : Set_Cursor_Type)
     return Element_Type
   is
      pragma Unreferenced (Set);
   begin
      return Cursor.Next;
   end Element;

   -----------------------------------------------------------------------------

   procedure Insert
     (Set         : in out Set_Type;
      New_Element :        Element_Type)
   is
   begin
      Set (New_Element) := True;
   end Insert;

   -----------------------------------------------------------------------------

   function Intersection (Left, Right : Set_Type) return Set_Type
   is (for I in Index_Type => Left (I) and Right (I));

   -----------------------------------------------------------------------------

   procedure Skip_Ahead
     (Set    : Set_Type;
      Cursor : in out Set_Cursor_Type)
   is
      Old_Next : constant Index_Type := Cursor.Next with Ghost;
   begin
      if Cursor.Valid then
         while Cursor.Next < Index_Type'Last and then not Set (Cursor.Next) loop
            pragma Loop_Variant (Increases => Cursor.Next);
            pragma Loop_Invariant (Cursor.Next >= Old_Next);
            pragma Loop_Invariant (for all I in Old_Next .. Cursor.Next =>
                                   not Set (I));
            Cursor.Next := Index_Type'Succ (@);
         end loop;
         if Cursor.Next = Index_Type'Last then
            Cursor.Valid := Set (Cursor.Next);
         end if;
      end if;

      pragma Assert (Cursor.Next >= Old_Next);
      pragma Assert (for all I in Old_Next .. Index_Type'Pred (Cursor.Next) =>
                     not Set (I));
      pragma Assert (if Cursor.Valid then Set (Cursor.Next));
   end Skip_Ahead;

   -----------------------------------------------------------------------------

   function Singleton (Element : Element_Type) return Set_Type
   is
      Result : Set_Type := Empty_Set;
   begin
      Result (Element) := True;
      return Result;
   end Singleton;

   -----------------------------------------------------------------------------

   function Union (Left, Right : Set_Type) return Set_Type
   is (for I in Index_Type => Left (I) or Right (I));

   -----------------------------------------------------------------------------

   procedure Model_Equiv (Set : Set_Type; Element : Element_Type)
   is
   begin
      for I in reverse Index_Type loop
         pragma Loop_Invariant
           (if I <= Element
            then Models.Contains (Model_Int (Set, I), Element) = Set (Element));
      end loop;
   end Model_Equiv;

   -----------------------------------------------------------------------------

end Bitmap_Sets;
