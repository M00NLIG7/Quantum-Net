# Quantum-Net

A Linux-first, research-only collection of Python, Rust and Go examples for
**ML-KEM-768**, **ML-DSA-65**, and framed **HKDF-SHA-256 / AES-256-GCM** exchange.

**This is not a production secure channel.** The QNET research exchanges do not
authenticate peers and are vulnerable to active impersonation. Standalone
signature verification does not change that. No audit, production-security or
FIPS-validation claim is made. Use public test data only.

## Start with an isolated, finite experiment

Requirements: Linux with Docker Engine, Docker Compose v2 or newer, and Python
3.12 or newer for the host runner. Native Apple/Windows execution is not a
supported target. Linux ARM64 and AMD64 image definitions are provided.

```sh
docker compose build
python3 run.py
```

The default is one Python-to-Python ML-KEM exchange with a ten-second deadline,
using the public payload in `fixtures/payload.txt`. The runner creates a new
`results/<run-id>/` directory and one isolated container, then removes only that
container. It never changes a host interface or qdisc. Ordinary exchanges need
no packet capture or `NET_ADMIN`.

```sh
# Same protocol, independently implemented languages.
python3 run.py --client rust --server go
python3 run.py --client go --server python

# Matched classical workload, not an iperf comparison.
python3 run.py --client python --server python --suite x25519 --count 3

# Optional faults exist only inside this run's disposable network namespace.
python3 run.py --profile loss-5-delay-20 --timeout 10
python3 run.py --profile loss-100 --timeout 2
python3 run.py --capture
```

The 100% loss example is expected to fail and return nonzero. Inspect its raw
failure/timeout records rather than interpreting a completed runner as a
successful exchange. Capture requires only `NET_RAW`; non-baseline network
profiles require `NET_ADMIN` **inside the disposable container**, never on the
host. No arbitrary interface option exists.

## Private TLS regression pilot

The separate [bounded TLS pilot](docs/tls-pilot.md) exercises pinned OpenSSL and
Go TLS 1.3 across all four pairings, with disposable verified server identities,
explicit hybrid/classical policies and offline HTML/JSON/JUnit reports. It does
not change QNET's research protocol or scan production endpoints.

Its reference matrix deliberately preserves four policy failures when a server
removes hybrid support. The qualification command checks those intended failures
and restoration; it does not count every completed connection as hybrid success.
See the [TLS contracts](docs/tls-contracts.md) and
[reuse comparison](docs/tls-reuse.md) for coverage and limitations.

## Learn by language and purpose

See the [example catalog](examples/README.md), [wire profile](docs/protocol.md),
[security boundaries](docs/security.md), [results guide](docs/results.md),
[dependency pins](docs/dependencies.md), and [verification guide](docs/verification.md).

All three implementations provide the same commands:

| Command | Purpose |
| --- | --- |
| `serve` | Accept a finite number of one-connection exchanges |
| `kem` | Establish and confirm keys with an empty application payload |
| `exchange` | Confirm keys and authenticate a bounded application payload |
| `sign` | Create an ephemeral ML-DSA key and a detached framed signature |
| `verify` | Verify against a separately supplied trusted public key |

Defaults are `127.0.0.1:65432`, one trial, five connection attempts and a
10-second whole-exchange deadline. Options include `--host`, `--port`,
`--count`, `--attempts`, `--timeout`, `--payload` and `--output`.
Only numeric IPv4 addresses are supported; there is no hidden DNS timeout.
`--output`, signature and newly generated public-key files refuse overwrites.
Failures produce a nonzero exit. Interruptions stop work and record cancellation
for an active trial when the process can still write its result.

## Historical experiments

The original scripts, Compose files and logs are preserved unchanged under
[`legacy/`](legacy/README.md), excluded from the default build, runner and tests.
Old logs are **unverified history**, not evidence that keys matched or payloads
were authenticated. Follow the [migration table](docs/migration.md); standardized
ML-KEM/ML-DSA are not wire-compatible renamings of Kyber512/Dilithium5.

Original project code and documentation are licensed under [Apache-2.0](LICENSE).
Third-party dependencies and fixtures retain their own terms and provenance;
see [licensing and attribution scope](docs/licensing.md).
