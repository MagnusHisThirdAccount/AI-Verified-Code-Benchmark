with Interfaces; use type Interfaces.Unsigned_8;
with SPARK.Crypto.AES;
with SPARK.Crypto.AES_Model;
with SPARK.Crypto.AES_CTR_Model;
with Ada.Numerics.Big_Numbers.Big_Integers;
use type Ada.Numerics.Big_Numbers.Big_Integers.Big_Integer;
use type SPARK.Crypto.Byte_Array;

package body SPARK.Crypto.AES_CTR
  with SPARK_Mode => On
is

   --  Encrypt one 16-byte counter block under a 16- or 32-byte key.
   procedure Encrypt_Block
     (Key       : Byte_Array;
      Block     : Byte_Array;
      Out_Block : out Byte_Array)
     with Global => null,
          Pre => (Key'Length = 16 or else Key'Length = 32)
                 and then Block'Length = Block_Size
                 and then Out_Block'Length = Block_Size,
          Post => (for all I in 0 .. 15 =>
                     Out_Block (Out_Block'First + I)
                     = AES_Model.AES_Block (Key, Block) (1 + I))
   is
   begin
      if Key'Length = 16 then
         SPARK.Crypto.AES.AES128_ECB (Key, Block, Out_Block);
      else
         SPARK.Crypto.AES.AES256_ECB (Key, Block, Out_Block);
      end if;
   end Encrypt_Block;

   --  Increment a 128-bit big-endian counter in place (mod 2**128): the carry
   --  ripples from the least significant byte (Counter'Last) upward.  Proved to
   --  add exactly one to the counter's integer value -- SP 800-38A's "the
   --  counter blocks ... are the increments of an initial counter block".
   procedure Increment (Counter : in out Byte_Array)
     with Global => null,
          Pre  => Counter'Length = Block_Size,
          Post => Counter'Length = Block_Size
                  and then Model.Ctr_Val (Counter)
                           = (Model.Ctr_Val (Counter'Old) + 1) mod Model.Pw2 (128)
   is
      Old_C : constant Byte_Array := Counter with Ghost;
   begin
      for K in reverse Counter'Range loop
         pragma Loop_Invariant (Counter'Length = Block_Size);
         pragma Loop_Invariant
           (for all P in Counter'Range => (if P > K then Counter (P) = 0));
         pragma Loop_Invariant
           (for all P in Counter'First .. K => Counter (P) = Old_C (P));
         pragma Loop_Invariant
           (for all P in Counter'Range => (if P > K then Old_C (P) = 16#FF#));
         pragma Loop_Invariant
           (Model.Ctr_Val (Counter)
            = Model.Ctr_Val (Old_C) - (Model.Pw2 (8 * (Counter'Last - K)) - 1));

         declare
            I_Done : constant Natural := Counter'Last - K;   --  limbs done so far
            Top    : constant Byte_Array := Counter with Ghost;
         begin
            Counter (K) := Counter (K) + 1;

            --  Only the byte at index K (limb I_Done) changed, by +1.  These
            --  feed Lemma_Inc_Iter's precondition.
            pragma Assert
              (for all I in 0 .. 15 =>
                 (if I /= I_Done then
                    Counter (Counter'First + (15 - I))
                    = Top (Top'First + (15 - I))));
            pragma Assert (Counter'First + (15 - I_Done) = K);
            pragma Assert (Counter (K) = Top (K) + 1);
            pragma Assert
              (Model.Ctr_Val (Top)
               = Model.Ctr_Val (Old_C) - (Model.Pw2 (8 * I_Done) - 1));
            --  Heavy Big_Integer carry algebra, confined to one small-context
            --  lemma so its VCs prove fast (and don't starve the gate at -j0).
            Model.Lemma_Inc_Iter (Old_C, Top, Counter, I_Done);

            if Counter (K) /= 0 then
               --  Carry stops: the value rose by one and stays below 2**128.
               Model.Lemma_Ctr_Bound (Counter, 16);
               Model.Lemma_Mod_Small
                 (Model.Ctr_Val (Old_C) + 1, Model.Pw2 (128));
               pragma Assert
                 (Model.Ctr_Val (Counter)
                  = (Model.Ctr_Val (Old_C) + 1) mod Model.Pw2 (128));
               exit;
            else
               --  Byte K was 0xFF and wrapped to 0; the carry propagates.
               pragma Assert (Old_C (K) = 16#FF#);
               if K = Counter'First then
                  --  All 16 limbs wrapped: Old_C is all-0xFF = 2**128 - 1.
                  pragma Assert
                    (for all I in 0 .. 15 =>
                       Old_C (Old_C'First + (15 - I)) = 16#FF#);
                  Model.Lemma_All_FF (Old_C, 16);
                  Model.Lemma_Mod_Self (Model.Pw2 (128));
                  pragma Assert
                    (Model.Ctr_Val (Counter)
                     = (Model.Ctr_Val (Old_C) + 1) mod Model.Pw2 (128));
               end if;
            end if;
         end;
      end loop;

      pragma Assert
        (Model.Ctr_Val (Counter)
         = (Model.Ctr_Val (Old_C) + 1) mod Model.Pw2 (128));
   end Increment;

   procedure Crypt
     (Key     : Byte_Array;
      Counter : in out Byte_Array;
      Input   : Byte_Array;
      Output  : out Byte_Array)
   is
      Keystream : Byte_Array (1 .. Block_Size);
      Len       : constant Natural := Input'Length;
      C0        : constant Byte_Array := Counter with Ghost;
   begin
      --  Keystream for block 0; unconditionally initialized before the loop.
      Encrypt_Block (Key, Counter, Keystream);
      --  Zero-init so the functional loop invariant may read the written prefix.
      Output := (others => 0);

      --  Single loop over Output'Range so flow sees Output fully initialized.
      for I in Output'Range loop
         declare
            Rel : constant Natural := I - Output'First;
            B   : constant Natural := Rel / Block_Size with Ghost;
            V   : Byte;
         begin
            --  Before writing: Keystream and Counter are the block-B keystream
            --  and counter; congruence ties AES_Block(Counter) to the spec's
            --  AES_Block(Ctr_Seq(C0, B)).
            Model.Lemma_Block_Cong (Key, Counter, Model.Ctr_Seq (C0, B));
            --  Instantiate the keystream invariant at byte (Rel mod 16) and use
            --  congruence: keystream byte = AES_Block(Ctr_Seq(C0,B)) byte.
            pragma Assert
              (Keystream (Keystream'First + (Rel mod Block_Size))
               = AES_Model.AES_Block (Key, Model.Ctr_Seq (C0, B))
                   (1 + (Rel mod Block_Size)));

            V := Input (Input'First + Rel) xor Keystream ((Rel mod Block_Size) + 1);
            pragma Assert (V = Model.CTR_Byte (Key, C0, Input, Rel));
            Output (I) := V;

            if (Rel mod Block_Size) = Block_Size - 1 then
               --  Finished a full block: advance the counter (so it points at
               --  the next block for this call and the caller's next call), and
               --  prepare the next block's keystream unless we are done.
               Increment (Counter);
               --  Counter is now block B+1 = Ctr_Seq(C0, B+1).
               Model.Lemma_Inc_Bytes_Val (Model.Ctr_Seq (C0, B));
               pragma Assert
                 (Model.Ctr_Seq (C0, B + 1)
                  = Model.Inc_Bytes (Model.Ctr_Seq (C0, B)));
               pragma Assert
                 (Model.Ctr_Val (Counter)
                  = Model.Ctr_Val (Model.Ctr_Seq (C0, B + 1)));
               if Rel < Len - 1 then
                  Encrypt_Block (Key, Counter, Keystream);
               end if;
            end if;
         end;

         pragma Loop_Invariant (Counter'Length = Block_Size);
         pragma Loop_Invariant
           (Model.Ctr_Val (Counter)
            = Model.Ctr_Val
                (Model.Ctr_Seq (C0, ((I - Output'First) + 1) / Block_Size)));
         pragma Loop_Invariant
           (for all P in Output'First .. I =>
              Output (P) = Model.CTR_Byte (Key, C0, Input, P - Output'First));
         --  Keystream holds block (Rel+1)/16 = the block the next byte reads
         --  (same 0..15 index shape as Encrypt_Block's postcondition).
         pragma Loop_Invariant
           (if (I - Output'First) + 1 < Len then
              (for all M in 0 .. 15 =>
                 Keystream (Keystream'First + M)
                 = AES_Model.AES_Block (Key, Counter) (1 + M)));
      end loop;
   end Crypt;

   procedure Crypt_From_IV
     (Key    : Byte_Array;
      IV     : Byte_Array;
      Input  : Byte_Array;
      Output : out Byte_Array)
   is
      Counter : Byte_Array (1 .. Block_Size) := IV;
   begin
      --  The one-shot form intentionally discards the final counter value.
      pragma Warnings
        (Off, "* but not used after the call",
         Reason => "one-shot CTR discards the post-call counter");
      Crypt (Key, Counter, Input, Output);
      pragma Warnings (On, "* but not used after the call");
   end Crypt_From_IV;

end SPARK.Crypto.AES_CTR;
