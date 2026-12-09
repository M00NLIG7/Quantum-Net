# Bounded TLS regression pilot

This additive CLI tests private OpenSSL/Go application exchanges, not arbitrary
production endpoints. Existing QNET research commands and contracts are unchanged.
The pilot uses hybrid key exchange with classical ECDSA server authentication;
it is not PQ authentication, a TLS audit, a production protocol or FIPS module
validation. See [reuse boundaries](tls-reuse.md), [contracts](tls-contracts.md),
[dependency pins](tls-dependencies.md) and [licensing scope](licensing.md).

## Prepare a clean version and its local image

Execution requires Linux, a local Unix Docker endpoint, Python 3.12, pidfd
support and a memory-backed `/dev/shm`. Docker bind paths must belong to the
same filesystem as the daemon. Offline rendering needs Python and the pinned
schema validator, but no Docker connection. Native non-Linux execution is not
claimed. Reserve suitable capacity before cold builds or journeys.

Fetch public inputs separately; runtime commands never download replacements:

```sh
python3 tls/inputs.py fetch --directory /tmp/quantum-net-tls-inputs
python3 tls/inputs.py verify --directory /tmp/quantum-net-tls-inputs
python3 -m venv /tmp/quantum-net-tls-env
/tmp/quantum-net-tls-env/bin/pip install --no-index \
  --find-links /tmp/quantum-net-tls-inputs/wheels fastjsonschema==2.22.3
```

Use a clean committed checkout. The image records its source, lock, compiler
settings, native binary hashes, shared-library hashes and runtime descriptions.
The controller rejects mismatched or dirty source rather than claiming qualified
results from an unidentified build.

```sh
SOURCE_REV=$(git rev-parse HEAD)
LOCK_SHA=$(sha256sum tls/dependencies.lock.json | cut -d' ' -f1)
docker build --network none -f tls/Dockerfile \
  --build-context inputs=/tmp/quantum-net-tls-inputs \
  --build-arg SOURCE_REV="$SOURCE_REV" --build-arg LOCK_SHA="$LOCK_SHA" \
  -t quantum-net-tls:local .
```

The base image and source/package inputs are immutable pins. Go toolchain
switching is disabled. The private OpenSSL library directory is explicit on
both target architectures. Build-only Go cache lives in temporary memory and
is not included in the resulting image.

## Run, inspect and qualify the reference matrix

```sh
/tmp/quantum-net-tls-env/bin/python tls_pilot.py run \
  --manifest scenarios/tls/pilot.json --output results/tls
```

The final JSON console line identifies the new bundle, exact counts and exit.
The reference matrix deliberately includes four verified classical regressions
that must fail `hybrid_required`. A correct reference run therefore returns 1,
not 0. Inspect `report.html`, `report.json`, `junit.xml` and indexed raw evidence;
do not treat a nonzero exit alone as proof of the intended failure.

```sh
/tmp/quantum-net-tls-env/bin/python tools/verify_tls_pilot.py --bundle results/tls/RUN
```

Qualification checks the full reference manifest, all mandatory outcomes, the
four exact regression reasons, matched trust/payload controls, restoration,
accounting and cleanup. It does not relabel deliberate failures as passes.
Diagnostic one-percent loss outcomes remain visible. Only the documented
transport/protocol/application timeout reasons are nonblocking; known policy,
trust, data and HRR violations still block qualification.

The six families cover four-pairing negotiation, fallback, bounded network
profiles and certificate rejection, plus the documented asymmetric HRR and
selected server-side malformed-share probes. The pinned TLSfuzzer runs exactly
one named conversation with sanity before and after. Its unchanged sanity
conversation advertises the upstream hybrid group list; the server permits only
X25519MLKEM768. No other group-specific probe is selected. These conversations do
not substitute for the native clients' certificate and exact-body verification.

## Reports and replay

```sh
/tmp/quantum-net-tls-env/bin/python tls_pilot.py render \
  --bundle results/tls/RUN --formats html,json,junit
/tmp/quantum-net-tls-env/bin/python tls_pilot.py replay \
  --bundle results/tls/RUN --output results/tls
```

Offline rendering verifies indexed hashes and reconstructs outcomes and counts
from endpoint/probe, network and cleanup evidence. Missing, changed, linked or
unindexed artifacts are errors. Reports contain one testcase per scheduled
case/trial, not one per peer or per upstream sanity connection. Missing evidence
is never fabricated success; null timings remain unmeasured. Required final
cleanup is attributed to the final scheduled slot, never an extra testcase.
Its observations remain intact, but a passing/failing/skipped slot becomes an
error when that cleanup fails. Existing errors and cancellation remain visible,
and cancellation still exits 130.

Active replay requires the original source version, dependency lock, image
architecture and resolved configuration. It regenerates private trust material.
A rebuild may have different image/binary identities; `replay.json` records those
differences instead of claiming bit-identical reproduction. Offline reconstruction
checks that record's shape, origin and source/manifest/architecture relationships,
and recomputes its image/binary change flags. Fingerprints,
handshakes and timings are not expected to be identical. Kernel scheduling is
not deterministic even with a saved netem seed. Do not pool profiles or compare
cipher-mismatched timings as performance evidence.

A bundle carries public certificates, the payload, resolved manifest/lock,
versioned results, native events, selected public handshake/capture evidence,
network readings and cleanup receipts. It contains no private keys, TLS traffic
secrets, environment dumps or dependency binaries. Its integrity index is not a
signed attestation of authorship.

## Isolation and lifecycle

Each trial uses two owned containers on an owned internal network, without
published ports, host networking or privileged mode. Default tests add no
capabilities. Only impairment endpoints receive NET_ADMIN; NET_RAW is used only
for bounded capture on the owned endpoint interface. The pinned tcpdump's live
privilege-drop path requires additional identity-changing capabilities, so live
capture uses a bounded Linux packet observer instead. Offline tcpdump can inspect
its standard PCAP output without capabilities. Capture is supported only for
native fragmented-profile cases expecting an established flow; other capture
combinations are rejected before resource creation. Offloads, effective MTU/MSS,
qdiscs and counters are recorded and reconciled across each attempt. Interface
and qdisc identities must remain consistent, with numeric nondecreasing counters.
Total loss requires observed client-side netem drops and no transmitted netem
packets; one-percent loss has no drop-rate or success threshold. Fragmentation
requires distinct TCP segments and a successful, complete capture receipt with
matching byte/packet counts and zero observer kernel drops.
Go explicitly disables MPTCP so its MSS control applies to a single TCP flow.

One fresh P-256 CA and leaf are kept in private memory storage for a run, so the
regression sequence changes server groups without changing trust. Native
processes receive read-only identity/fixture mounts. The leaf has the reserved
DNS SAN and serverAuth EKU, five-minute notBefore allowance and 24-hour expiry;
the CA expires after 48 hours. Serialized properties, signature/chain/name and
independent OpenSSL rejection checks run during setup. No system trust changes
are made. Private files are removed on ordinary success, failure and handled
cancellation.

Readiness is event-driven and bounded; it is not a fixed sleep. Trial deadlines
are finite, with no weaker retry or hidden retry. Cleanup checks ownership and
resource identity against the same pinned daemon. Ambiguous creation or failed
cleanup remains an error. Endpoint supervisors also have a finite lifetime,
not an indefinitely running background service. Cancellation retains completed
case outcomes and exits 130. Review the cleanup receipt after interrupted or
failed work rather than assuming every resource disappeared.

## Verification and release boundary

The existing deterministic gate, nine-language QNET journey and runner journey
remain required; see [verification](verification.md). Native image construction
checks Go formatting/vet/tests and C warnings. TLS qualification additionally
needs the real matrix, offline reconstruction, active replay, lifecycle failures,
concurrent-run separation, independent observations, deliberate defects and
restored repeated checks. ARM64 and AMD64 claims require actual coverage, with
emulation identified rather than presented as native-hardware evidence.

Development transcripts are not final acceptance. Changes require review of the
committed implementation and final live qualification at that version. No
prebuilt-image distribution, release, production testing or external participant
recruitment is implied by these commands.
