with SPARK.JSON.Escape;
with SPARK.JSON.Documents; use SPARK.JSON.Documents;

package body SPARK.JSON.Writer
  with SPARK_Mode => On
is
   procedure Put (Buf : in out String; P : in out Natural; S : String;
                  Ok : in out Boolean)
     with Pre  => Buf'First = 1 and then Buf'Last <= Max_Text
                  and then P <= Buf'Last,
          Post => P <= Buf'Last
   is
   begin
      if Ok and then P <= Buf'Last and then S'Length <= Buf'Last - P then
         for I in S'Range loop
            Buf (P + 1 + (I - S'First)) := S (I);
            pragma Loop_Invariant (P + 1 + (I - S'First) <= Buf'Last);
         end loop;
         P := P + S'Length;
      else
         Ok := False;
      end if;
   end Put;

   procedure Put_Ch (Buf : in out String; P : in out Natural; C : Character;
                     Ok : in out Boolean)
     with Pre  => Buf'First = 1 and then Buf'Last <= Max_Text
                  and then P <= Buf'Last,
          Post => P <= Buf'Last
   is
   begin
      if Ok and then P < Buf'Last then
         Buf (P + 1) := C;
         P := P + 1;
      else
         Ok := False;
      end if;
   end Put_Ch;

   procedure Write
     (D : Document; Buf : out String; Last : out Natural; Ok : out Boolean)
   is
      type Frame is record
         Child     : Node_Ref := 0;
         Is_Object : Boolean  := False;
         First     : Boolean  := True;
      end record;
      Stack : array (1 .. Max_Depth) of Frame;
      Depth : Natural := 0;
      P     : Natural := 0;
      Steps : Natural := 0;
      Esc   : String (1 .. Max_Pool) := (others => ' ');

      --  Emit a "-quoted, escaped string.
      procedure Emit_String (Raw : String)
        with Pre  => Buf'First = 1 and then Buf'Last <= Max_Text
                     and then P <= Buf'Last and then Raw'First >= 1
                     and then Raw'Last <= Max_Pool,
             Post => P <= Buf'Last
      is
         EL  : Natural;
         Eok : Boolean;
      begin
         SPARK.JSON.Escape.Escape (Raw, Esc, EL, Eok);
         if not Eok then
            Ok := False;
            return;
         end if;
         Put_Ch (Buf, P, '"', Ok);
         Put (Buf, P, Esc (1 .. EL), Ok);
         Put_Ch (Buf, P, '"', Ok);
      end Emit_String;

      --  Emit the value at R; Pushed = True if it is a container (caller pushes).
      procedure Emit_Head (R : Valid_Ref; Pushed : out Boolean)
        with Pre  => Buf'First = 1 and then Buf'Last <= Max_Text
                     and then P <= Buf'Last,
             Post => P <= Buf'Last
      is
      begin
         Pushed := False;
         case Get_Kind (D, R) is
            when J_Null   => Put (Buf, P, "null", Ok);
            when J_Bool   =>
               if Get_Bool (D, R) then
                  Put (Buf, P, "true", Ok);
               else
                  Put (Buf, P, "false", Ok);
               end if;
            when J_Number =>
               declare
                  Raw : String (1 .. Max_Pool); RLen : Natural;
               begin
                  Get_Value (D, R, Raw, RLen);
                  Put (Buf, P, Raw (1 .. RLen), Ok);
               end;
            when J_String =>
               declare
                  Raw : String (1 .. Max_Pool); RLen : Natural;
               begin
                  Get_Value (D, R, Raw, RLen);
                  Emit_String (Raw (1 .. RLen));
               end;
            when J_Array  => Put_Ch (Buf, P, '[', Ok); Pushed := True;
            when J_Object => Put_Ch (Buf, P, '{', Ok); Pushed := True;
         end case;
      end Emit_Head;

   begin
      Buf := (others => ' ');
      Ok  := True;
      Last := 0;

      if Root (D) not in Valid_Ref then
         Ok := False;
         return;
      end if;

      declare
         Rt     : constant Valid_Ref := Root (D);
         Pushed : Boolean;
      begin
         Emit_Head (Rt, Pushed);
         if Pushed then
            Depth := 1;
            Stack (1) := (Child     => First_Child (D, Rt),
                          Is_Object => Get_Kind (D, Rt) = J_Object,
                          First     => True);
         end if;
      end;

      while Depth > 0 and then Steps < 2 * Max_Nodes loop
         pragma Loop_Invariant (Depth <= Max_Depth);
         pragma Loop_Invariant (P <= Buf'Last);
         pragma Loop_Variant (Increases => Steps);
         Steps := Steps + 1;

         if Stack (Depth).Child in Valid_Ref then
            if not Stack (Depth).First then
               Put_Ch (Buf, P, ',', Ok);
            end if;
            if Stack (Depth).Is_Object then
               declare
                  Raw : String (1 .. Max_Pool); RLen : Natural;
               begin
                  Get_Key (D, Stack (Depth).Child, Raw, RLen);
                  Emit_String (Raw (1 .. RLen));
               end;
               Put_Ch (Buf, P, ':', Ok);
            end if;
            declare
               C      : constant Valid_Ref := Stack (Depth).Child;
               Pushed : Boolean;
            begin
               Stack (Depth).Child := Next_Sibling (D, C);
               Stack (Depth).First := False;
               Emit_Head (C, Pushed);
               if Pushed then
                  if Depth >= Max_Depth then
                     Ok := False;
                     exit;
                  end if;
                  Depth := Depth + 1;
                  Stack (Depth) := (Child     => First_Child (D, C),
                                    Is_Object => Get_Kind (D, C) = J_Object,
                                    First     => True);
               end if;
            end;
         else
            if Stack (Depth).Is_Object then
               Put_Ch (Buf, P, '}', Ok);
            else
               Put_Ch (Buf, P, ']', Ok);
            end if;
            Depth := Depth - 1;
         end if;
      end loop;

      if Steps >= 2 * Max_Nodes then
         Ok := False;   --  malformed/over-large document (should not occur)
      end if;
      Last := P;
   end Write;

end SPARK.JSON.Writer;
