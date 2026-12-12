The certificate chain api.btcmedusa.com served on 2026-12-12 (TLS 1.2, ECDHE-ECDSA), captured with
`openssl s_client -showcerts`, used by EcdsaVerifyTest and the JVM chain test.

- leaf.der: CN=api.btcmedusa.com, P-256 key, signed by YE2 with ecdsa-with-SHA384, valid until 2027-02-07.
- ye2.der: Let's Encrypt YE2 intermediate, P-384, signed by ISRG Root YE.
- root-ye.der: ISRG Root YE, P-384, cross-signed by ISRG Root X2.
- x2-cross.der: ISRG Root X2, cross-signed by ISRG Root X1 (RSA).
