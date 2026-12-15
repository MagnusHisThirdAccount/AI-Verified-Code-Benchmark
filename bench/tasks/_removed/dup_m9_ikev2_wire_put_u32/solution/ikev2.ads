--  IKEv2 — a simple, formally-verified Internet Key Exchange v2 implementation.
--
--  Root package of the SPARK fragment.  All protocol logic (wire codec, payload
--  parsing, key schedule, certificate handling, and the handshake state machine)
--  is a child of this package and is analysed by GNATprove.  Only the sibling
--  main program ikev2_run.adb performs IO.
--
--  Reference: RFC 7296, "Internet Key Exchange Protocol Version 2 (IKEv2)".

package IKEv2
  with Pure, SPARK_Mode => On
is
end IKEv2;
