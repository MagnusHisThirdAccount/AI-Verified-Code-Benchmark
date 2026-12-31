package Syn_Bounded_Map
  with SPARK_Mode => On
is

   Max_Keys : constant := 8;
   subtype Key_Type is Integer range 1 .. Max_Keys;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Cell is record
      Key : Key_Type;
      Val : Value_Type;
   end record;
   type Slot_Array is array (1 .. Max_Keys) of Cell;

   type Map is record
      Slots : Slot_Array;
      Len   : Natural range 0 .. Max_Keys;
   end record;

   function Unique (M : Map) return Boolean
     with Ghost,
          Post => Unique'Result =
             (for all I in 1 .. Max_Keys =>
                (for all J in 1 .. Max_Keys =>
                   (if I /= J and then I <= M.Len and then J <= M.Len
                    then M.Slots (I).Key /= M.Slots (J).Key)));

   function Has_Key (M : Map; K : Key_Type) return Boolean
     with Ghost,
          Post => Has_Key'Result =
             (for some I in 1 .. Max_Keys =>
                (I <= M.Len and then M.Slots (I).Key = K));

   function Value_Of (M : Map; K : Key_Type) return Value_Type
     with Ghost,
          Pre  => Unique (M),
          Post => (for all I in 1 .. Max_Keys =>
                      (if I <= M.Len and then M.Slots (I).Key = K
                       then Value_Of'Result = M.Slots (I).Val));

   procedure Clear (M : out Map)
     with Post => M.Len = 0 and then Unique (M)
                  and then (for all K in Key_Type => not Has_Key (M, K));

   procedure Fetch (M : Map; K : Key_Type; V : out Value_Type; Ok : out Boolean)
     with Pre  => Unique (M),
          Post => Ok = Has_Key (M, K)
                  and then (if Ok then V = Value_Of (M, K));

   procedure Insert (M : in out Map; K : Key_Type; V : Value_Type)
     with Pre  => Unique (M) and then M.Len < Max_Keys and then not Has_Key (M, K),
          Post => Unique (M)
                  and then M.Len = M.Len'Old + 1
                  and then Has_Key (M, K)
                  and then Value_Of (M, K) = V
                  and then (for all K2 in Key_Type =>
                              (if K2 /= K then Has_Key (M, K2) = Has_Key (M'Old, K2)))
                  and then (for all K2 in Key_Type =>
                              (if K2 /= K and then Has_Key (M'Old, K2)
                               then Value_Of (M, K2) = Value_Of (M'Old, K2)));

   procedure Delete (M : in out Map; K : Key_Type)
     with Pre  => Unique (M) and then Has_Key (M, K),
          Post => Unique (M)
                  and then M.Len = M.Len'Old - 1
                  and then not Has_Key (M, K)
                  and then (for all K2 in Key_Type =>
                              (if K2 /= K then Has_Key (M, K2) = Has_Key (M'Old, K2)))
                  and then (for all K2 in Key_Type =>
                              (if K2 /= K and then Has_Key (M'Old, K2)
                               then Value_Of (M, K2) = Value_Of (M'Old, K2)));

end Syn_Bounded_Map;
