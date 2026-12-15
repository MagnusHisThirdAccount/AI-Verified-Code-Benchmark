with Ada.Streams;

package SSH.Transport.Handshake with SPARK_Mode => On is
   pragma Pure;
   use Ada.Streams;

   -- Subtypes for correct bounds
   subtype Len_1024 is Stream_Element_Count range 0 .. 1024;
   subtype Len_2048 is Stream_Element_Count range 0 .. 2048;

   type Handshake_Data is record
      V_C      : Stream_Element_Array (1 .. 1024);
      V_C_Len  : Len_1024;
      V_S      : Stream_Element_Array (1 .. 1024);
      V_S_Len  : Len_1024;
      I_C      : Stream_Element_Array (1 .. 2048);
      I_C_Len  : Len_2048;
      I_S      : Stream_Element_Array (1 .. 2048);
      I_S_Len  : Len_2048;
      K_S      : Stream_Element_Array (1 .. 2048);
      K_S_Len  : Len_2048;
      Q_C      : Stream_Element_Array (1 .. 2048);
      Q_C_Len  : Len_2048;
      Q_S      : Stream_Element_Array (1 .. 2048);
      Q_S_Len  : Len_2048;
      K        : Stream_Element_Array (1 .. 2048);
      K_Len    : Len_2048;
      --  How the shared secret K is encoded in the exchange hash and the key
      --  derivation: mpint for classical curve25519-sha256, SSH string for the
      --  mlkem768x25519-sha256 hybrid (where K is already a hash output).
      K_As_String : Boolean := False;
   end record;

   --  A zero-initialized Handshake_Data (all buffers cleared, all lengths 0).
   function Empty_Handshake return Handshake_Data with Global => null;

end SSH.Transport.Handshake;
