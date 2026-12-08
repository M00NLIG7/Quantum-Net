# Migrating the historical experiments

The old files are preserved unchanged under `legacy/`. They are excluded from the
default Docker build, runner and example tests. Original logs are unverified
history: a nonempty secret or a success message did not establish authenticated
agreement. Their presence is not a recommendation to run them.

| Historical material | Supported replacement | Important difference |
| --- | --- | --- |
| `oqs_test_kyber/` and `Archive/` | `examples/{python,rust,go}` with `kem` or `exchange` | ML-KEM-768, bounded framing, whole-exchange deadlines and authenticated key confirmation |
| `oqs_test_dilithium/` | `sign` and `verify` in each language | ML-DSA-65 with a separately trusted public key and explicit failure status |
| `standard_test/` | `--suite x25519` with the same runner | Matched HKDF/AES-GCM payload work, not traffic sent to an iperf receiver |
| `decrypt.py` | Authenticated `exchange` | No literal CBC key or import-time decryption; authentication precedes plaintext delivery |
| `test.sh`, `apply_network_constraints.sh`, Kyber `run_test.sh` | `python3 run.py --profile ...` | Finite, run-owned loopback impairment, isolated outputs and owned cleanup |
| Old Compose files | Root `compose.yaml` | Builds the indexed examples from the root checkout |
| Shared text logs | Per-run JSONL, CSV and request/cleanup records | Failures, timeouts and cancellations remain visible in denominators |

ML-KEM-768 is not a wire-compatible rename of Kyber512. ML-DSA-65 is not a
wire-compatible rename of Dilithium5. The parameter choices also differ; do not
reuse old keys, ciphertexts, signatures or benchmark labels as if they represented
the standardized examples. No cross-library private-key serialization is required.

## First experiment

1. Use a disposable Linux environment with Docker and Python 3.12 or later.
2. Run `docker compose build` from the repository root.
3. Run `python3 run.py` and inspect its new output directory.
4. Run a second language pairing, such as
   `python3 run.py --client rust --server go`.
5. Compare the matching X25519 workload using the same payload, count and profile.

The baseline profile is the default. A bounded `loss-100` experiment intentionally
fails; do not remove the failed attempts from a performance summary. Signature
verification needs a public key trusted through an independent channel.

See the [example catalog](../examples/README.md), [wire profile](protocol.md) and
[security boundaries](security.md) before extending these experiments.
