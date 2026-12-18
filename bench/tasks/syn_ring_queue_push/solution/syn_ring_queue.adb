package body Syn_Ring_Queue
  with SPARK_Mode => On
is

   procedure Push (Data : in out Slots; Tail : in out Slot_Type; X : Value_Type)
   is
   begin
      Data (Tail) := X;
      Tail := (if Tail = Capacity - 1 then 0 else Tail + 1);
   end Push;

   procedure Pop (Data : Slots; Head : in out Slot_Type; Count : in out Natural;
                  X : out Value_Type)
   is
   begin
      X := Data (Head);
      Head := (if Head = Capacity - 1 then 0 else Head + 1);
      Count := Count - 1;
   end Pop;

end Syn_Ring_Queue;
