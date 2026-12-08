# Historical experiments - not supported entry points

These files preserve the original experiments and logs unchanged. The root build,
finite runner and example tests do not use them. They contain unsafe networking,
framing, timeout, error-reporting and cryptographic patterns that the active
examples replace.

**Do not run the old impairment scripts on a workstation or shared server.** Some
change host interfaces, apply total packet loss or lack bounded cleanup. The old
CBC example uses unauthenticated decryption and import-time execution. Old success
logs are unverified history, not evidence of matching keys or authenticated data.

Use [the migration guide](../docs/migration.md) and the
[active example catalog](../examples/README.md). Kyber512/Dilithium5 material is not
wire-compatible with the active ML-KEM-768/ML-DSA-65 profile.
