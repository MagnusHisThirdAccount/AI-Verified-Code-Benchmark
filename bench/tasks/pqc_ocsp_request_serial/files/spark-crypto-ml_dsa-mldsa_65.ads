pragma SPARK_Mode (On);
with SPARK.Crypto.ML_DSA.Scheme;

--  ML-DSA-65 (NIST security category 3).
package SPARK.Crypto.ML_DSA.MLDSA_65 is new SPARK.Crypto.ML_DSA.Scheme
  (K           => 6,
   L           => 5,
   Eta         => 4,
   Tau         => 49,
   Gamma1      => 524_288,
   Gamma2      => 261_888,
   Omega       => 55,
   C_Tilde_Len => 48);
