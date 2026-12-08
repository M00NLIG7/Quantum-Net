# Example catalog

All examples are research-only. Network KEM/encryption does **not** authenticate
peers. Signature verification trusts only the separate key supplied by the
caller. See [the wire profile](../docs/protocol.md).

Build the image with `docker compose build` from the repository root. Commands
below run inside that image, or in the matching pinned native environment.
Use `python3 run.py --client LANGUAGE --server LANGUAGE` for an isolated
client/server pair rather than manually guessing server readiness.

| Language | Purpose | Algorithm | Command | Boundary |
| --- | --- | --- | --- | --- |
| Python | Key confirmation | ML-KEM-768 | `python -m quantum_net kem` | No peer identity |
| Python | Encrypted exchange | ML-KEM/HKDF/AES-GCM | `python -m quantum_net exchange --payload payload.bin` | Public research data only |
| Python | Trusted-key verification | ML-DSA-65 | `python -m quantum_net verify --payload payload.bin --key trusted.pub --signature message.sig` | Trust key separately |
| Rust | Key confirmation | ML-KEM-768 | `qnet-rust kem` | No peer identity |
| Rust | Encrypted exchange | ML-KEM/HKDF/AES-GCM | `qnet-rust exchange --payload payload.bin` | Public research data only |
| Rust | Trusted-key verification | ML-DSA-65 | `qnet-rust verify --payload payload.bin --key trusted.pub --signature message.sig` | Trust key separately |
| Go | Key confirmation | ML-KEM-768 | `qnet-go kem` | No peer identity |
| Go | Encrypted exchange | ML-KEM/HKDF/AES-GCM | `qnet-go exchange --payload payload.bin` | Public research data only |
| Go | Trusted-key verification | ML-DSA-65 | `qnet-go verify --payload payload.bin --key trusted.pub --signature message.sig` | Trust key separately |

`serve` is the finite network peer for `kem` and `exchange`. `sign` creates a
fresh ephemeral signing key, writes only its public key and a detached signature,
and discards the private key. `--suite x25519` selects the comparable classical
network baseline; it does not alter signature commands.

## A complete local signature example

```sh
docker run --rm --network none --cap-drop ALL --read-only --tmpfs /tmp \
  -w /tmp quantum-net:local sh -ec '
    python -m quantum_net sign --payload /app/fixtures/payload.txt \
      --key trusted.pub --signature message.sig
    python -m quantum_net verify --payload /app/fixtures/payload.txt \
      --key trusted.pub --signature message.sig
  '
```

Replace `python -m quantum_net` with `qnet-rust` or `qnet-go` for either language.
The two commands emit one JSONL result each, with `outcome: "success"` and exit 0.
The example treats the locally generated public key as trusted because this
same isolated run generated it. Do not extend that assumption to a key received
from an untrusted sender.

This standalone negative example creates a signature, then verifies a changed
public message against it in the same disposable container:

```sh
docker run --rm --network none --cap-drop ALL --read-only --tmpfs /tmp \
  -w /tmp quantum-net:local sh -ec '
    qnet-go sign --payload /app/fixtures/payload.txt \
      --key trusted.pub --signature message.sig
    printf "changed public message\n" > changed.txt
    qnet-go verify --payload changed.txt --key trusted.pub --signature message.sig
  '
```

Signing succeeds; verification emits one `failure` record and the container exits 1. Changing the signature or supplying a
different trusted public key also fails. The test suite checks these negatives
across every language direction, including same-language runs.

## Network negatives and comparisons

```sh
python3 run.py --client rust --server python --profile loss-100 --timeout 2
python3 run.py --client go --server rust --suite x25519 --count 3
```

The first command must terminate with nonzero exit and retain failures/timeouts
in the result denominator. The second uses the same HKDF/AEAD payload exchange
as ML-KEM, not iperf or a signature operation. Use identical payload, counts,
profile and language pair for comparisons. No performance target is implied.
