with SPARK.Containers.Functional.Sets;

generic
   type Element_Type is (<>);
package Bitmap_Sets
with
  SPARK_Mode,
  Initial_Condition => (Models.Is_Empty (Model (Empty_Set)))
is

   package Models is new SPARK.Containers.Functional.Sets
     (Element_Type => Element_Type);
   use all type Models.Set;

   type Set_Type is private
   with Iterable =>
     (First       => First,
      Next        => Next,
      Has_Element => Has_Element,
      Element     => Element),
    Default_Initial_Condition => Models.Is_Empty (Model (Set_Type));

   function Model (Set : Set_Type) return Models.Set
   with Ghost;

   Empty_Set : constant Set_Type;

   -- TODO add annotations for Cursor (how?)
   type Set_Cursor_Type is private;

   function First (Set : Set_Type) return Set_Cursor_Type;

   function Next
     (Set    : Set_Type;
      Cursor : Set_Cursor_Type)
     return Set_Cursor_Type;

   function Has_Element
     (Set    : Set_Type;
      Cursor : Set_Cursor_Type)
     return Boolean;

   function Element
     (Set    : Set_Type;
      Cursor : Set_Cursor_Type)
     return Element_Type;

   function Contains
     (Set     : Set_Type;
      Element : Element_Type)
     return Boolean
   with Post => Contains'Result = Models.Contains (Model (Set), Element);

   function Singleton (Element : Element_Type) return Set_Type
   with Post => Models.Is_Singleton (Model (Singleton'Result), New_Item => Element);

   procedure Insert
     (Set         : in out Set_Type;
      New_Element :        Element_Type)
   with
     Post => (if Models.Contains (Model (Set'Old), New_Element)
              then Model (Set) = Model (Set'Old)
              else Model (Set) = Models.Add (Model (Set'Old), New_Element));

   function Intersection (Left, Right : Set_Type) return Set_Type
   with
     Post => Model (Intersection'Result)
       = Models.Intersection (Model (Left), Model (Right));

   function Union (Left, Right : Set_Type) return Set_Type
   with
     Post => Model (Union'Result) = Models.Union (Model (Left), Model (Right));

private

   type Set_Type is array (Element_Type) of Boolean
   with Default_Component_Value => False;

   Empty_Set : constant Set_Type := (others => False);

   subtype Index_Type is Element_Type;

   type Set_Cursor_Type is record
      Valid : Boolean;
      Next  : Index_Type;
   end record;

   function Model_Int
     (Set  : Set_Type;
      From : Index_Type'Base := Index_Type'First)
     return Models.Set
   with
     Ghost,
     Subprogram_Variant => (Increases => From),
     Post => (for all E of Model_Int'Result => E in From .. Index_Type'Last);

   procedure Model_Equiv (Set : Set_Type; Element : Element_Type)
   with
     Ghost,
     Post => Models.Contains (Model_Int (Set), Element) = Set (Element),
     Annotate => (GNATprove, Automatic_Instantiation);

   function Model_Int
     (Set  : Set_Type;
      From : Index_Type'Base := Index_Type'First)
     return Models.Set
   is (if From in Index_Type then
       (declare
          Rest : constant Models.Set
            := (if From < Index_Type'Last
                then Model_Int (Set, Index_Type'Succ (From))
                else Models.Empty_Set);
        begin
          (if Set (From) then Models.Add (Rest, From) else Rest))
       else Models.Empty_Set);

   function Model (Set : Set_Type) return Models.Set
   is (Model_Int (Set));

end Bitmap_Sets;
