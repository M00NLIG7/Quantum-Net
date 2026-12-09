# Verification

Use Linux with a local Docker daemon. The runner's bind-mount paths must belong
to that daemon's filesystem. No test requires production data or a public service.
Do not run the historical impairment scripts.

## Build and deterministic checks

```sh
docker compose build
docker run --rm --network none --cap-drop ALL --read-only \
  --tmpfs /tmp:rw,nosuid,nodev quantum-net:local python tools/gate.py
```

The image build pins the toolchains and dependencies and runs Rust formatting,
Clippy with warnings denied, Rust unit tests, Go formatting, vet and unit tests.
The Python gate runs Ruff, format verification, schema checks and unit/regression
checks. Its subprocess deadlines share a five-minute maximum; dependency fetching
and cold image construction are setup, not a latency benchmark for this gate.

A missing or incompatible native OQS installation is an explicit failure. The
Python wrapper must not silently fetch or compile a replacement during a command.
The independent fixture tests exercise released libraries against external
expected values, not values derived by the code under test.

## Cross-language journey

```sh
docker run --rm --network none --cap-drop ALL --read-only \
  --tmpfs /tmp:rw,nosuid,nodev quantum-net:local \
  python tests/journeys/test_interop.py -v
```

This exercises all nine Python/Rust/Go source-to-destination combinations for
ML-KEM establishment, authenticated payload exchange and standalone signatures.
The X25519 exchange uses the same framing/HKDF/AEAD workload. Negative journeys
include changed messages/signatures, incorrect trusted keys and correctly sized
corrupted KEM ciphertext whose confirmation must fail. Counts two through four
also exercise mixed successful/timed-out server trials and refused client trials
in every language, checking terminal IDs, outcomes and the published schema.
The journey prints actual terminal records for retained interoperability evidence.

Interoperability alone is not proof that two implementations follow the intended
standard: shared mistakes are possible. Keep independent vectors, protocol
regressions and adversarial socket checks alongside the pairing matrix.

## Isolated runner observations

Run the lifecycle journey on the same Linux filesystem as the Docker daemon:

```sh
QNET_RUNNER_OUTPUT=results python3 tests/journeys/test_runner.py -v
```

It checks matched PQ/classical workloads, total loss, capture, simultaneous runs,
ready-server cancellation, private output directories and host-interface refusal.
Its disposable-container connection checks retain nonempty workload sizes through
refusal, timeout and cancellation, and interrupt clients after kernel SYN_SENT
readiness. Polling a pending connection must not consume extra connection attempts.
It also verifies owned-container removal and unchanged host qdiscs after netem.
The output variable retains raw records for inspection; without it, the journey
uses a temporary directory and removes its outputs after the checks.

Individual experiments remain available:

```sh
python3 run.py --client rust --server go --count 3
python3 run.py --client rust --server go --suite x25519 --count 3
python3 run.py --profile loss-100 --timeout 2
```

The last command should fail. Inspect terminal outcomes, elapsed bounds,
`data/experiment.json` and `cleanup.json`, rather than counting nonzero exit alone as
proof that the intended failure occurred. Cancellation, simultaneous runs,
optional netem/capture and unchanged unrelated interfaces require actual Linux
container observations. A mocked Docker command or a source-text search does not
establish those properties.

The CI definition is [`.github/workflows/verify.yml`](../.github/workflows/verify.yml).
It builds the pinned image, runs the deterministic checks and interoperability
journey, exercises real isolated workloads and retains raw experiment outputs.
A workflow definition or locally passing command is not evidence that a hosted
run passed; inspect that run's actual results.

## Additive TLS pilot

Build the separately pinned runtime from a clean committed source version as
[the TLS guide](tls-pilot.md) describes. Its image build runs the native Go
format/vet/unit checks and compiles the OpenSSL adapter with warnings denied.
The existing Python gate also checks the TLS contracts, policy/accounting,
process and bundle rules, without replacing the QNET checks above.

Run the complete reference matrix, retain its bundle, and qualify it with
`python3 tools/verify_tls_pilot.py --bundle results/tls/RUN`. The matrix's exit 1
is expected only when the four deliberate downgrade cases fail for the exact
intended reason and all remaining required cases pass. Check the actual bundle;
a nonzero command or a qualified source definition is not execution evidence.

Also exercise offline reconstruction, hash/schema/path rejection, fresh-identity
active replay, concurrent runs, ready-server cancellation, setup/process loss and
owned cleanup. Capture must show split ClientHello packets with actual controls,
not merely multiple writes. Preserve both architecture results and distinguish
emulation from native hardware. Each new or changed test must reject its guarded
defect and pass the required restored rounds; development runs do not substitute
for the final clean-version qualification.

## Evidence and limitations

Record exact tool/library/image versions, commands, exit status, raw terminal
records and cleanup results. Preserve failed attempts. Do not replace missing
Linux evidence with successful native macOS compilation. A successful test run
establishes only its exercised inputs and environment, not an audit or proof of
cryptographic security.

Changes to framing, state ordering, nonce assignment or terminal accounting need
machine checks against the actual implementation. Record each bound or generated
case domain, deliberate defect that the check rejected and uncovered behavior.
The project does not label sampled or bounded checks as universal proofs.
