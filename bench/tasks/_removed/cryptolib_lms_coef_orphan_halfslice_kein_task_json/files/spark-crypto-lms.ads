--  LMS / HSS stateful hash-based signatures (RFC 8554), SHA-256 (n = 32)
--  parameter sets — the subset NIST SP 800-208 approves with SHA-256.  Built on
--  the verified SPARK.Crypto.SHA2.SHA256; proved free of run-time errors.
--
--  Statefulness (the advancing leaf index) is held in memory; the SP 800-208
--  hardware-state-maintenance recommendation is intentionally out of scope.
--
--  This package is being built bottom-up: this revision provides the parameter
--  registry, domain-separation constants and the byte-level helpers (the Coef
--  bit-extraction, the LM-OTS checksum, and big-endian integer encodings) used
--  by every layer above.

with Interfaces;

package SPARK.Crypto.LMS
  with SPARK_Mode => On
is
   subtype Byte       is SPARK.Crypto.Byte;
   subtype Byte_Array is SPARK.Crypto.Byte_Array;

   --  SHA-256 output length, fixed for the approved SHA-256 parameter sets.
   N : constant := 32;

   --  Registered LM-OTS types (RFC 8554 §4.1 / §8): codes 1 .. 4.
   type LMOTS_Algorithm is
     (LMOTS_SHA256_N32_W1, LMOTS_SHA256_N32_W2,
      LMOTS_SHA256_N32_W4, LMOTS_SHA256_N32_W8);

   --  Registered LMS types (RFC 8554 §5.1 / §8): codes 5 .. 9.
   type LMS_Algorithm is
     (LMS_SHA256_M32_H5,  LMS_SHA256_M32_H10, LMS_SHA256_M32_H15,
      LMS_SHA256_M32_H20, LMS_SHA256_M32_H25);

   --  Winternitz width w (bits).
   function W (A : LMOTS_Algorithm) return Positive is
     (case A is when LMOTS_SHA256_N32_W1 => 1, when LMOTS_SHA256_N32_W2 => 2,
                when LMOTS_SHA256_N32_W4 => 4, when LMOTS_SHA256_N32_W8 => 8);

   --  Number of n-byte chains p.
   function P (A : LMOTS_Algorithm) return Positive is
     (case A is when LMOTS_SHA256_N32_W1 => 265, when LMOTS_SHA256_N32_W2 => 133,
                when LMOTS_SHA256_N32_W4 => 67,  when LMOTS_SHA256_N32_W8 => 34);

   --  Left-shift ls applied to the checksum.
   function Ls (A : LMOTS_Algorithm) return Natural is
     (case A is when LMOTS_SHA256_N32_W1 => 7, when LMOTS_SHA256_N32_W2 => 6,
                when LMOTS_SHA256_N32_W4 => 4, when LMOTS_SHA256_N32_W8 => 0);

   --  Maximum chain value 2**w - 1.
   function Max_Digit (A : LMOTS_Algorithm) return Positive is
     (case A is when LMOTS_SHA256_N32_W1 => 1, when LMOTS_SHA256_N32_W2 => 3,
                when LMOTS_SHA256_N32_W4 => 15, when LMOTS_SHA256_N32_W8 => 255);

   --  Merkle tree height h.
   function Tree_Height (A : LMS_Algorithm) return Positive is
     (case A is when LMS_SHA256_M32_H5 => 5,  when LMS_SHA256_M32_H10 => 10,
                when LMS_SHA256_M32_H15 => 15, when LMS_SHA256_M32_H20 => 20,
                when LMS_SHA256_M32_H25 => 25);

   --  Largest p over all LM-OTS types (W1) — bounds fixed work buffers.
   Max_P : constant := 265;

   --  Bounds (bytes) for the self-describing blobs, so work buffers are static.
   Max_Message    : constant := 2 ** 16;
   Max_LMS_Sig    : constant := 4 + (4 + N + Max_P * N) + 4 + 25 * N;  --  9324
   Max_Signature  : constant := 4 + 8 * Max_LMS_Sig + 7 * (4 + 4 + 16 + N);
   Max_Public_Key : constant := 4 + 4 + 4 + 16 + N;                    --  HSS L + LMS pk

   LMS_Public_Key_Length : constant := 4 + 4 + 16 + N;   --  56

   --  In-memory stateful private key.  OTS secrets and the per-signature
   --  randomizer are derived pseudorandomly from Sd (RFC 8554 Appendix A), so
   --  the whole key is (algorithm choice, identifier, seed, next leaf index).
   type Private_Key is record
      Lms   : LMS_Algorithm;
      Ots   : LMOTS_Algorithm;
      Ident : Byte_Array (1 .. 16);
      Sd    : Byte_Array (1 .. N);
      Q     : Interfaces.Unsigned_32;   --  next unused leaf index
   end record;

   --  Byte length of an LMS signature for the given parameters.
   function LMS_Signature_Length
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm) return Positive
     is (4 + (4 + N + P (Ots) * N) + 4 + Tree_Height (Lms) * N);

   --  Deterministic LMS key generation from a 16-byte identifier and an n-byte
   --  seed (caller supplies entropy, e.g. via SPARK.Crypto.Random).  Builds the
   --  Merkle root; the private key starts at leaf index 0.
   procedure LMS_KeyGen
     (Lms : LMS_Algorithm; Ots : LMOTS_Algorithm;
      Ident : Byte_Array; Sd : Byte_Array;
      SK : out Private_Key; Public_Key : out Byte_Array)
     with Global => null,
          Pre  => Ident'Length = 16 and then Sd'Length = N
                  and then Public_Key'Length = LMS_Public_Key_Length,
          Post => SK.Lms = Lms and then SK.Ots = Ots;

   --  Sign Message with SK, advancing its leaf index.  Ok is False when the key
   --  is exhausted (q = 2**h); Signature must be sized LMS_Signature_Length.
   procedure LMS_Sign
     (SK : in out Private_Key; Message : Byte_Array;
      Signature : out Byte_Array; Ok : out Boolean)
     with Global => null,
          Pre => Message'Length <= Max_Message
                 and then Signature'Length = LMS_Signature_Length (SK.Lms, SK.Ots);

   Max_Levels : constant := 8;
   HSS_Public_Key_Length : constant := 4 + LMS_Public_Key_Length;   --  60

   --  In-memory HSS private key.  A fixed level chain (the upper levels each
   --  sign the next level's public key once, at keygen); the bottom level signs
   --  messages.  All levels share one LMS/LM-OTS parameter set here.
   type LMS_Key_Set   is array (0 .. Max_Levels - 1) of Private_Key;
   type Inter_Sig_Set is array (0 .. Max_Levels - 2) of Byte_Array (1 .. Max_LMS_Sig);
   subtype Inter_Len_Type is Natural range 0 .. Max_LMS_Sig;
   type Inter_Len_Set is array (0 .. Max_Levels - 2) of Inter_Len_Type;
   type Sub_Pub_Set   is array (0 .. Max_Levels - 2) of Byte_Array (1 .. LMS_Public_Key_Length);
   type HSS_Private_Key is record
      Levels    : Positive;
      Keys      : LMS_Key_Set;
      Inter_Sig : Inter_Sig_Set;
      Inter_Len : Inter_Len_Set;
      Sub_Pub   : Sub_Pub_Set;
   end record;

   --  Deterministic HSS key generation: per-level (identifier, seed) are derived
   --  from Master_Seed; all levels use the given LMS/LM-OTS parameter set.
   procedure HSS_KeyGen
     (Levels : Positive; Lms : LMS_Algorithm; Ots : LMOTS_Algorithm;
      Master_Seed : Byte_Array; SK : out HSS_Private_Key; Public_Key : out Byte_Array)
     with Global => null,
          Pre => Levels in 1 .. Max_Levels and then Master_Seed'Length = N
                 and then Public_Key'Length = HSS_Public_Key_Length;

   --  Sign Message with the HSS key, advancing the bottom level.  Ok is False
   --  when the bottom level is exhausted; Sig_Len gives the bytes written.
   procedure HSS_Sign
     (SK : in out HSS_Private_Key; Message : Byte_Array;
      Signature : out Byte_Array; Sig_Len : out Natural; Ok : out Boolean)
     with Global => null,
          Pre => Message'Length <= Max_Message
                 and then SK.Levels in 1 .. Max_Levels
                 and then Signature'Length = Max_Signature,
          Post => Sig_Len <= Max_Signature;

   --------------------------------------------------------------------------
   --  Verification (RFC 8554 §5.4.2 LMS, §6.3 HSS).  Self-describing inputs;
   --  malformed or non-matching data yields False (never an exception).
   --------------------------------------------------------------------------

   --  Verify a single-tree LMS signature against an LMS public key.
   function LMS_Verify
     (Public_Key : Byte_Array; Message : Byte_Array; Signature : Byte_Array)
      return Boolean
     with Global => null,
          Pre => Message'Length <= Max_Message
                 and then Public_Key'Length <= Max_Public_Key
                 and then Signature'Length <= Max_Signature;

   --  Verify an HSS signature against an HSS public key.
   function HSS_Verify
     (Public_Key : Byte_Array; Message : Byte_Array; Signature : Byte_Array)
      return Boolean
     with Global => null,
          Pre => Message'Length <= Max_Message
                 and then Public_Key'Length <= Max_Public_Key
                 and then Signature'Length <= Max_Signature;

   --------------------------------------------------------------------------
   --  Byte-level helpers (RFC 8554 §3.1, §4.4).  Exposed for unit testing.
   --------------------------------------------------------------------------

   --  Constrained 4-byte result subtype (u32str): a constrained return needs no
   --  secondary stack (No_Secondary_Stack / Muen), unlike unconstrained Byte_Array.
   subtype U32_Bytes is Byte_Array (1 .. 4);

   --  Big-endian 4-byte / 2-byte / 1-byte encodings (u32str / u16str / u8str).
   function U32Str (X : Interfaces.Unsigned_32) return U32_Bytes
     with Global => null;

   --  coef(S, i, w): the i-th w-bit coefficient of S (RFC 8554 §3.1.3).
   function Coef (S : Byte_Array; I : Natural; Width : Positive) return Natural
     with Global => null,
          Pre => (Width = 1 or else Width = 2 or else Width = 4 or else Width = 8)
                 and then S'Length >= 1
                 and then I / (8 / Width) < S'Length,
          Post => (case Width is
                     when 1      => Coef'Result <= 1,
                     when 2      => Coef'Result <= 3,
                     when 4      => Coef'Result <= 15,
                     when others => Coef'Result <= 255);

end SPARK.Crypto.LMS;
