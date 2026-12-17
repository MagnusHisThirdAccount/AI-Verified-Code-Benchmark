pragma SPARK_Mode (On);
with SPARK.Crypto.ML_DSA.Scheme;

--  ML-DSA-87 (NIST security category 5).
package SPARK.Crypto.ML_DSA.MLDSA_87 is new SPARK.Crypto.ML_DSA.Scheme
  (K           => 8,
   L           => 7,
   Eta         => 2,
   Tau         => 60,
   Gamma1      => 524_288,
   Gamma2      => 261_888,
   Omega       => 75,
   C_Tilde_Len => 64);
