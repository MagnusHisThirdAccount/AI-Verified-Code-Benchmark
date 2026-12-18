package Syn_Ring_Queue
  with SPARK_Mode => On
is

   Capacity : constant := 8;
   subtype Slot_Type is Natural range 0 .. Capacity - 1;
   subtype Value_Type is Integer range -1000 .. 1000;

   type Slots is array (Slot_Type) of Value_Type;

   --  Push X at Tail, advancing Tail with wraparound.
   procedure Push (Data : in out Slots; Tail : in out Slot_Type; X : Value_Type)
     with Post => Data (Tail'Old) = X
                  and then (if Tail'Old = Capacity - 1 then Tail = 0
                            else Tail = Tail'Old + 1);

   --  Pop the value at Head, advancing Head with wraparound; Count > 0 required.
   procedure Pop (Data : Slots; Head : in out Slot_Type; Count : in out Natural;
                  X : out Value_Type)
     with Pre  => Count >= 1 and then Count <= Capacity,
          Post => Count = Count'Old - 1
                  and then X = Data (Head'Old)
                  and then (if Head'Old = Capacity - 1 then Head = 0
                            else Head = Head'Old + 1);

end Syn_Ring_Queue;
