--  X25519 Diffie-Hellman function on Curve25519 (RFC 7748 §5).  The classical
--  half of a BSI TR-02102-4 hybrid SSH key exchange (e.g. mlkem768x25519): the
--  shared secret is combined with an ML-KEM secret at the protocol layer.
--
--  Native SPARK, proved free of run-time errors; field arithmetic lives in the
--  shared SPARK.Crypto.Curve25519 core.  The single primitive is the scalar
--  multiplication X25519(scalar, u-coordinate); key generation is X25519 against
--  the base point u = 9.

with SPARK.Crypto.Curve25519;
with SPARK.Crypto.X25519_Model;
with Ada.Numerics.Big_Numbers.Big_Integers;

package SPARK.Crypto.X25519
  with SPARK_Mode => On
is
   use type Ada.Numerics.Big_Numbers.Big_Integers.Big_Integer;

   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  All X25519 quantities are 32-byte little-endian strings.
   Key_Length : constant := 32;

   --  Constrained 32-byte result subtype.  Functions return this rather than the
   --  unconstrained Byte_Array so the result is built in the caller's frame
   --  (No_Secondary_Stack: Muen has no secondary stack for unconstrained returns).
   subtype Key_Bytes is Byte_Array (1 .. Key_Length);

   --  Compute Result = X25519(Scalar, U_Coord) per RFC 7748: clamp the scalar,
   --  run the Montgomery ladder, and encode the resulting u-coordinate.  Never
   --  raises; the result is deterministic in the two inputs.
   --
   --  Functional-correctness contract (the trust chain): the 32 output bytes are
   --  the canonical little-endian encoding of the ghost model's result, i.e. the
   --  RFC 7748 §5 Montgomery ladder evaluated in GF(p) over the clamped scalar
   --  and decoded u-coordinate, followed by the Fermat inverse x_2/z_2.  A human
   --  reviews SPARK.Crypto.X25519_Model against RFC 7748; gnatprove discharges
   --  this postcondition, so the implementation provably realises that model.
   procedure X25519
     (Scalar  : Byte_Array;
      U_Coord : Byte_Array;
      Result  : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Scalar'Length = Key_Length
                 and then U_Coord'Length = Key_Length
                 and then Result'Length = Key_Length,
          Post => SPARK.Crypto.Curve25519.Bytes_Val (Result, 32) =
                    SPARK.Crypto.X25519_Model.X25519_Fp
                      (Scalar,
                       SPARK.Crypto.X25519_Model.Decode_U (U_Coord));

   --  The base point u = 9 (RFC 7748 §4.1): 0x09 followed by 31 zero bytes.
   function Base_Point return Key_Bytes
     with Global => null;

   --  Derive the public key for a (clamped-internally) secret scalar:
   --  Public := X25519(Secret, 9).
   procedure Public_Key (Secret : Byte_Array; Public : out Byte_Array)
     with Global => null, Always_Terminates => True,
          Pre => Secret'Length = Key_Length
                 and then Public'Length = Key_Length;

end SPARK.Crypto.X25519;
