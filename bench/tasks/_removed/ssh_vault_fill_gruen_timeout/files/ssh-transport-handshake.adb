package body SSH.Transport.Handshake with SPARK_Mode => On is

   function Empty_Handshake return Handshake_Data is
   begin
      return
        (V_C => [others => 0], V_C_Len => 0,
         V_S => [others => 0], V_S_Len => 0,
         I_C => [others => 0], I_C_Len => 0,
         I_S => [others => 0], I_S_Len => 0,
         K_S => [others => 0], K_S_Len => 0,
         Q_C => [others => 0], Q_C_Len => 0,
         Q_S => [others => 0], Q_S_Len => 0,
         K   => [others => 0], K_Len => 0,
         K_As_String => False);
   end Empty_Handshake;

end SSH.Transport.Handshake;
