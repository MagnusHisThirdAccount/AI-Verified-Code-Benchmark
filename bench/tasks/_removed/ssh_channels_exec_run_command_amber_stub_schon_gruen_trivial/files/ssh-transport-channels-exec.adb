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

   begin
      null;
   end Run_Command;

end SSH.Transport.Channels.Exec;
