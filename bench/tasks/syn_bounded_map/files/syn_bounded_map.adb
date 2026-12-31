package body Syn_Bounded_Map
  with SPARK_Mode => On
is

   function Unique (M : Map) return Boolean is (False);

   function Has_Key (M : Map; K : Key_Type) return Boolean is (False);

   function Value_Of (M : Map; K : Key_Type) return Value_Type is (0);

   procedure Clear (M : out Map) is
   begin
      M := (Slots => (others => (Key => 1, Val => 0)), Len => 0);
   end Clear;

   procedure Fetch (M : Map; K : Key_Type; V : out Value_Type; Ok : out Boolean) is
   begin
      Ok := False;
      V := 0;
   end Fetch;

   procedure Insert (M : in out Map; K : Key_Type; V : Value_Type) is
   begin
      null;
   end Insert;

   procedure Delete (M : in out Map; K : Key_Type) is
   begin
      null;
   end Delete;

end Syn_Bounded_Map;
