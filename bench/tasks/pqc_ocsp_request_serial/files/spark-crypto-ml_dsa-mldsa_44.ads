pragma SPARK_Mode (On);
with SPARK.Crypto.ML_DSA.Scheme;

--  ML-DSA-44 (NIST security category 2).
package SPARK.Crypto.ML_DSA.MLDSA_44 is new SPARK.Crypto.ML_DSA.Scheme
  (K           => 4,
   L           => 4,
   Eta         => 2,
   Tau         => 39,
   Gamma1      => 131_072,
   Gamma2      => 95_232,
   Omega       => 80,
   C_Tilde_Len => 32);
