# TLS pilot contracts

The additive contracts in [`schemas/tls-v1.json`](../schemas/tls-v1.json) are
independent of the existing QNET result and wire versions. They identify
`quantum-net.tls-scenario/v1`, `quantum-net.tls-event/v1`,
`quantum-net.tls-result/v1` and `quantum-net.tls-evidence/v1`.
Unknown versions, unknown fields, duplicate JSON fields and non-finite numbers
are rejected, including finite-looking exponent text that overflows a parsed float.
Paths stay inside their bundle and cannot traverse symlinks.
There is no scenario field for shell commands, arbitrary hosts or host interfaces.

## Scenario and policy semantics

[`scenarios/tls/pilot.json`](../scenarios/tls/pilot.json) contains 78 cases:
eight negotiation, twenty fallback/regression, twenty network, sixteen
certificate, six HRR and eight selected malformed-share cases. HRR includes four
native cases and two upstream probes. The required pairing coverage is not
represented as a false Cartesian product of every family and every client.

The fixture bytes, fixture hash and dependency-lock hash are checked before use.
The scenario fixes the disposable certificate recipe, explicit endpoint offers,
TLS adapter identities, expected observations, per-trial limits and owned-network
controls. Defaults are one trial and ten seconds, except the two-second total-loss
control. Trials are limited to 100 and a trial deadline to 30 seconds.

Endpoint offers are separate from connection policies:

- `hybrid_required` requires observed X25519MLKEM768 (4588), a full TLS 1.3
  handshake, verified identity and matching application data.
- `classical_allowed` permits X25519MLKEM768 or X25519 (29), reporting which
  actually occurred while retaining identity and application checks.
- `classical_only` constrains both peers to X25519 and requires that matched
  baseline result.

Expected rejection and timeout controls use a null connection policy: passing
such a control means the exact rejection occurred before application delivery,
not that a hybrid-required connection passed. Both sent and received application
byte counts must explicitly be zero; an unknown count is incomplete evidence.
Their endpoint group configuration still identifies the hybrid or classical profile under test. The P-256 Go HRR
diagnostic and upstream conversations also have no native connection-policy
pass. P-256 is restricted to that explicitly labeled diagnostic.

The four `regression-after` cases deliberately keep `hybrid_required` while the
server offers only X25519. They must remain **failures** with reason
`required_hybrid_absent` even when verified classical TLS and the HTTP body
succeed. An outer acceptance journey checks those intentional failures and their
restoration; the product report does not turn them into policy passes. The
three-row before/regression/allowed-control example therefore has two passes,
one failure and exit 1, not three passes.

The one-percent seeded-loss cases are diagnostic, with no success-rate or latency
threshold. A transport timeout, TLS rejection or application timeout in that
profile remains a failed case with an explicit `diagnostic_...` reason and all
observations retained, but does not by itself fail the mandatory suite. It is
not counted as a successful handshake or data exchange. Known policy, trust or
payload mismatches still fail; setup, missing-evidence and cleanup errors still
return exit 2. Diagnostic failures are not silently omitted or marked skipped.

## Events and observations

Every endpoint event names its schema, run, case, trial, role, sequence, kind and
monotonic elapsed milliseconds. Readiness means a listener is bound. Transport,
handshake and application timings remain separate from controller setup.

Native observations record the actual TLS version, cipher, group identity, HRR,
resumption status, classical authentication profile, certificate fingerprint and
chain/name verdict. Missing applicable evidence and unrecognized group identities
are errors before any policy comparison; a recognized wrong group is a policy
failure only once the required evidence is complete. Peer and independent
cleartext-trace conflicts are errors, never inferred success. Application outcomes distinguish exact verified
data, mismatched data, no delivery and unknown evidence; application timeouts
are not relabeled as content mismatches for diagnostic accounting.

The Go adapter uses the pinned public group/HRR API. OpenSSL uses negotiated group
names, not NIDs interpreted as IANA values. Its bounded message callback identifies
the RFC HRR random. Native public transcripts retain only ClientHello and
ServerHello messages; encrypted records, session tickets and traffic secrets do
not belong in them. The OpenSSL server separates preference tuples so an offered
classical share cannot defeat its higher-priority hybrid group merely to avoid
an HRR. Go's public API does not offer that independent initial-share control.

A TLSfuzzer sanity exchange is not certificate verification or a native client's
exact-body verification. Upstream observations retain that distinction. Each
selected invocation includes `sanity` and exactly one named probe, preserving
both surrounding sanity runs without a random subset. Probe identities and
script version are part of the evidence.

## Accounting and report reconciliation

Each scheduled case/trial has one controller result or an explicit missing or
not-started entry. Endpoint observations do not create extra successful trials.
Duplicate, absent or unscheduled terminal identities are rejected.

```text
planned = not_started + attempted
attempted = terminal + missing
```

A missing attempt is an error, not a fabricated peer result. Unmeasured timings
and byte counts are null, not invented zero. A transport that never established
can explicitly report that no application operation occurred; it cannot report a
successful empty exchange instead.

Verdicts are pass, fail, error, unsupported or cancelled. Mandatory unsupported
coverage is recorded as error; optional unsupported coverage alone maps to a
JUnit skipped testcase. Cancellation remains exit 130, even when an error is
also present. Otherwise an error takes precedence over a product/policy failure.
Only the documented nonblocking loss diagnostics are exempt from the failure
exit, and their failed verdict/count remains visible.

JUnit has one testcase per scheduled case/trial. It preserves each original
verdict in properties. Since JUnit has no cancellation element, cancelled cases
are errors with a cancellation type, not skipped cases. Its projected counts are:

```text
tests = planned
failures = fail
errors = error + cancelled
skipped = optional unsupported
```

Human and JSON reporting retain the same case verdicts and the same projection,
including diagnostic failures and cancellations. Exit 0 means all mandatory
coverage completed successfully; it is not a claim that every diagnostic
connection succeeded. Successful and failed timings remain separate, and network
profiles or different actual ciphers are not pooled into comparative claims.

Subprocess execution requires Linux pidfd support. Exit observation does not reap
the leader before cleanup: its reserved PID keeps the owned group identity stable
while both termination signals are sent, including when the leader exits first.

## Evidence and trust boundary

A real result requires source, manifest, lock, image, binary and runtime
identities. The illustrative plan excerpt that omits them is not a valid result.
The evidence index names relative files, SHA-256, origin, byte count and public
redaction status. Offline rendering must validate these identities and recompute
case verdicts and counts before presenting them.

Replay regenerates ephemeral keys and certificates rather than retaining private
keys in a bundle. Public certificates, safe diagnostics and cleanup receipts may
be retained; private keys, key logs, traffic secrets, credentials and environment
dumps may not. Reproducible configuration and verdict testing does not promise
identical certificates, handshakes, packet schedules or latency.

These contracts do not prove that supplied observations are cryptographically
true. Native journeys, independent certificate/body/trace checks and actual
owned-resource cleanup provide that evidence. Pure policy and accounting checks
exercise their logical input states; they are not simulated TLS execution or a
security audit.
