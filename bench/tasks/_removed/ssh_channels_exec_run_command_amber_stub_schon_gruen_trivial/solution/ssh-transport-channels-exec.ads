with Ada.Streams;

--  Minimal command execution for SSH "exec" channel requests.
--  SPARK-visible spec with a contract; the body is SPARK_Mode => Off (it spawns
--  /bin/sh via GNAT.Expect, outside the SPARK subset).
package SSH.Transport.Channels.Exec with SPARK_Mode => On is

   use type Ada.Streams.Stream_Element_Offset;

   procedure Run_Command
     (Command : String;
      Output  : out Ada.Streams.Stream_Element_Array;
      Last    : out Ada.Streams.Stream_Element_Offset;
      Status  : out Integer)
   with
     Global => null,
     Pre    => Output'First = 1,
     Post   => Last in Output'First - 1 .. Output'Last;
   --  Runs "/bin/sh -c Command", capturing combined stdout+stderr into
   --  Output (truncated to Output'Length). Last is the index of the last
   --  byte written, or Output'First - 1 when no output. Status is the
   --  process exit code (negative on failure to spawn).

end SSH.Transport.Channels.Exec;
