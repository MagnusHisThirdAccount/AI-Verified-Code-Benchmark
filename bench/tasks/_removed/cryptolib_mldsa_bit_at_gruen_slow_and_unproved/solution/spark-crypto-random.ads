--  Cryptographically-secure randomness for the SPARK.Crypto library.
--
--  This is the ONLY unit with foreign code: the body (SPARK_Mode => Off) reads
--  the operating-system entropy source directly (Linux getrandom(2), with a
--  /dev/urandom fallback).  There is no userspace DRBG — per the library's
--  design, every cryptographic transformation is verified SPARK and only the
--  raw OS entropy source is trusted/foreign.
--
--  The entropy source is modelled as an EXTERNAL abstract state with
--  Async_Writers => True: it is written by the environment (the kernel), so
--  successive reads may differ.  Every subprogram that draws randomness carries
--  `Input => Entropy` in its Global, and the tool can never treat Random_Bytes
--  as a deterministic (pure) function.


package SPARK.Crypto.Random
  with SPARK_Mode     => On,
       Abstract_State => (Entropy with External => (Async_Writers => True))
is
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  Fill Output with cryptographically-secure random bytes from the OS entropy source.
   procedure Random_Bytes (Output : out Byte_Array)
     with Global => (Input => Entropy), Always_Terminates => True;

end SPARK.Crypto.Random;
