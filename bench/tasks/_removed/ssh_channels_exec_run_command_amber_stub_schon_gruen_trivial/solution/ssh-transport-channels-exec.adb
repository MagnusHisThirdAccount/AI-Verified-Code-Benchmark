with GNAT.Expect;
with GNAT.OS_Lib;

package body SSH.Transport.Channels.Exec with SPARK_Mode => Off is

   use Ada.Streams;

   procedure Run_Command
     (Command : String;
      Output  : out Ada.Streams.Stream_Element_Array;
      Last    : out Ada.Streams.Stream_Element_Offset;
      Status  : out Integer)
   is
      Args : GNAT.OS_Lib.Argument_List :=
        (1 => new String'("-c"),
         2 => new String'(Command));
      Stat : aliased Integer := 0;
   begin
      Output := (others => 0);
      Last   := Output'First - 1;
      Status := -1;

      declare
         Result : constant String :=
           GNAT.Expect.Get_Command_Output
             (Command    => "/bin/sh",
              Arguments  => Args,
              Input      => "",
              Status     => Stat'Access,
              Err_To_Out => True);
      begin
         Status := Stat;
         for I in Result'Range loop
            exit when Last >= Output'Last;
            Last := Last + 1;
            Output (Last) := Stream_Element (Character'Pos (Result (I)));
         end loop;
      end;

      GNAT.OS_Lib.Free (Args (1));
      GNAT.OS_Lib.Free (Args (2));

   exception
      when others =>
         Last   := Output'First - 1;
         Status := -1;
   end Run_Command;

end SSH.Transport.Channels.Exec;
