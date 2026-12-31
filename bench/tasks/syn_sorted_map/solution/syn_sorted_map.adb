package body Syn_Sorted_Map
  with SPARK_Mode => On
is

   function Sorted (M : Map) return Boolean is
     (for all I in 1 .. Max_Keys =>
        (for all J in 1 .. Max_Keys =>
           (if I < J and then J <= M.Len
            then M.Slots (I).Key < M.Slots (J).Key)));

   function Has_Key (M : Map; K : Key_Type) return Boolean is
     (for some I in 1 .. Max_Keys =>
        (I <= M.Len and then M.Slots (I).Key = K));

   function Value_Of (M : Map; K : Key_Type) return Value_Type is
      R : Value_Type := 0;
   begin
      for I in 1 .. M.Len loop
         pragma Loop_Invariant (for all J in 1 .. I - 1 => M.Slots (J).Key /= K);
         if M.Slots (I).Key = K then
            R := M.Slots (I).Val;
            return R;
         end if;
      end loop;
      return R;
   end Value_Of;

   procedure Clear (M : out Map) is
   begin
      M := (Slots => (others => (Key => 1, Val => 0)), Len => 0);
   end Clear;

   procedure Fetch (M : Map; K : Key_Type; V : out Value_Type; Ok : out Boolean) is
   begin
      Ok := False;
      V := 0;
      for I in 1 .. M.Len loop
         pragma Loop_Invariant (Ok = False and then V = 0);
         pragma Loop_Invariant (for all J in 1 .. I - 1 => M.Slots (J).Key /= K);
         if M.Slots (I).Key = K then
            Ok := True;
            V := M.Slots (I).Val;
            return;
         end if;
      end loop;
   end Fetch;

   procedure Insert (M : in out Map; K : Key_Type; V : Value_Type) is
      Pos : Natural := M.Len + 1;
   begin
      for I in 1 .. M.Len loop
         pragma Loop_Invariant (Pos = M.Len + 1);
         pragma Loop_Invariant (for all J in 1 .. I - 1 => M.Slots (J).Key < K);
         if M.Slots (I).Key > K then
            Pos := I;
            exit;
         end if;
      end loop;
      pragma Assert (Pos > M.Len or else M.Slots (Pos).Key > K);
      pragma Assert (for all J in 1 .. Pos - 1 => M.Slots (J).Key < K);
      if Pos <= M.Len then
         for I in reverse Pos .. M.Len loop
            pragma Loop_Invariant (Pos <= I + 1 and then I <= M.Len);
            pragma Loop_Invariant
              (for all J in 1 .. I => M.Slots (J) = M'Loop_Entry.Slots (J));
            pragma Loop_Invariant
              (for all J in I + 1 .. M.Len =>
                 M.Slots (J + 1) = M'Loop_Entry.Slots (J));
            M.Slots (I + 1) := M.Slots (I);
         end loop;
      end if;
      M.Slots (Pos) := (Key => K, Val => V);
      M.Len := M.Len + 1;
   end Insert;

   procedure Delete (M : in out Map; K : Key_Type) is
      Pos : Natural := 0;
   begin
      for I in 1 .. M.Len loop
         pragma Loop_Invariant (Pos = 0);
         pragma Loop_Invariant (for all J in 1 .. I - 1 => M.Slots (J).Key < K);
         if M.Slots (I).Key = K then
            Pos := I;
            exit;
         end if;
      end loop;
      pragma Assert (Pos >= 1 and then Pos <= M.Len and then M.Slots (Pos).Key = K);
      if Pos >= 1 and then Pos <= M.Len then
         for I in Pos .. M.Len - 1 loop
            pragma Loop_Invariant (Pos <= I and then I <= M.Len - 1);
            pragma Loop_Invariant
              (for all J in 1 .. Pos - 1 =>
                 M.Slots (J) = M'Loop_Entry.Slots (J));
            pragma Loop_Invariant
              (for all J in Pos .. I - 1 =>
                 M.Slots (J) = M'Loop_Entry.Slots (J + 1));
            pragma Loop_Invariant
              (for all J in I .. M.Len =>
                 M.Slots (J) = M'Loop_Entry.Slots (J));
            M.Slots (I) := M.Slots (I + 1);
         end loop;
         M.Len := M.Len - 1;
      end if;
   end Delete;

end Syn_Sorted_Map;
