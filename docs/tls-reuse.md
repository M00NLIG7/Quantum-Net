# TLS pilot: reuse comparison

## Decision

Reuse native OpenSSL and Go TLS implementations and selected independent
TLSfuzzer conversations. Add only the missing verified-connection adapters,
policy evaluation, finite orchestration and evidence/report translation. Do not
replace QNET, copy cryptographic implementations, or build another benchmark or
endpoint scanner.

The bounded comparison did not demonstrate a configuration-only solution to the
required four-pairing policy-regression and replay workflow. PQC-LEO would need a
Go client/server backend, per-trial verified identity/application observations,
policy verdicts independent of connection success, and evidence/replay/report
contracts. Those are substantive new interfaces rather than a configuration
change to its measured-output parser. They could be proposed upstream separately;
this comparison neither contacts an upstream project nor publishes a contribution.

## Executed representative regression

The experiment built the approved OpenSSL 3.5.10 source archive after verifying
SHA-256 `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
It ran on Linux ARM64 in a disposable, network-disabled container. Only its
private loopback listener was used. A fresh ECDSA P-256 CA and server certificate
with SAN `server.pilot.invalid` were generated in private temporary memory-backed
storage and removed with the container. No system trust store was changed.

The three server configurations were hybrid-only, X25519-only, then hybrid-only
again. A separate native `s_client` observation kept its dual-group offer,
certificate authority, expected DNS name and public HTTP payload unchanged.
All three connections returned TLS 1.3, `TLS_AES_256_GCM_SHA384`, verified server
identity and the same public body. The negotiated groups were respectively
X25519MLKEM768, X25519 and X25519MLKEM768.

The benchmark command was adapted from PQC-LEO's client script:

```sh
openssl s_time -connect 127.0.0.1:18443 -CAfile ca.pem \
  -time 1 -verify 1 -provider default
```

Native OpenSSL required no OQS provider for the selected group, so the optional
provider arguments were removed. This was a bounded execution of the existing
measurement primitive, **not** a full PQC-LEO installation or a claim about its
OpenSSL 4.0.3 compatibility. The command's own default group configuration was
not presented as the explicitly configured application client.

The unchanged `get_metrics` function from PQC-LEO's parser was executed on those
real `s_time` outputs. It returned these first-use rows:

| Server configuration | Connections | User seconds | Connections/user second | Connections (real-time row) | Real seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hybrid before | 2874 | 0.90 | 3193.33 | 2874 | 2 |
| Classical regression | 3355 | 1.03 | 3257.28 | 3355 | 2 |
| Hybrid restored | 3190 | 0.94 | 3393.62 | 3190 | 2 |

These are **not performance comparisons**: this single short observation was
not designed for matched measurements or statistical inference. The command also
emitted a session-reuse section and reported zero application bytes. Neither its
successful exit nor its parsed connection counts expressed a hybrid-required
policy failure. The verified `s_client` exchange supplied facts the benchmark
row did not contain; deriving a trustworthy pilot verdict still needs a separate
policy and evidence contract.

The parser function was loaded unchanged in isolation, not through the full
interactive parsing controller. Adaptation consisted of one temporary experiment
script, isolated certificate/server setup, removal of optional provider arguments
and a small caller for the existing parser. No upstream source was modified.

One setup attempt failed because `make install_sw` does not install the default
OpenSSL configuration. The experiment then explicitly used an empty
`OPENSSL_CONF`, with all relevant command settings supplied directly. A reporting
inspection initially assumed both group descriptions used the same English label;
the raw CLI uses different labels for hybrid and classical groups. This reinforces
why the pilot needs typed native observations instead of log-text success guesses.
Neither failure was hidden by a workload retry.

## Source and interface comparison

| Tool and inspected source | What to reuse | Gap relative to this pilot |
| --- | --- | --- |
| [PQC-LEO](https://github.com/crt26/PQC-LEO/tree/a08b7fbcaeb20235cac7f7bef6d6453524c2401a), client/server scripts and `tls_performance_data_parse.py` | Existing benchmark workflow when timing, transmission cost or energy is the question | The inspected parser returns aggregate metric rows, not verified application-client group/policy evidence. The documented backend uses OpenSSL/OQS; a Go backend and finite trial/evidence contracts are additional work. |
| [TLSfuzzer ML-KEM module](https://github.com/tlsfuzzer/tlsfuzzer/blob/51aad6e9ae42f5b045fa9b76129fe0746631784d/tlsfuzzer/_apps/test_tls13_mlkem.py) | Named HRR and malformed-share conversations with their upstream expectations and sanity checks | These selected server probes do not replace verified OpenSSL/Go client exchanges, four-pairing policy regression or replay/report accounting. Keep the GPLv2 implementation independent. |
| [OQS provider 0.12.0](https://github.com/open-quantum-safe/oqs-provider/tree/0.12.0) | Research algorithm/provider integration when needed by a research experiment | Native OpenSSL already supports the selected hybrid group. Adding a provider solely for it does not supply the application-client regression workflow. Public interop services were not contacted. |
| [testssl.sh 3.2](https://github.com/testssl/testssl.sh/tree/3.2), documentation | Endpoint capability/configuration assessment and machine-readable findings | Endpoint support is not evidence of what a particular Go/OpenSSL application client actually negotiated under a policy. No pinned scanner PQ-coverage claim or scanner execution is made here. |

The pinned TLSfuzzer module disables its surrounding sanity conversations when
an explicit selection omits `sanity`. To preserve the required before/after
checks, each invocation must select `sanity` **and** exactly one named probe,
with `--kems x25519mlkem768 --no-fuzz`. A single probe name alone is insufficient;
this corrects the initial assumption that sanity always runs automatically.
There is no random subset when the eligible non-sanity selection contains exactly
one conversation.

The scanner branch documentation is a source comparison, not an immutable runtime
dependency. The final negative-probe environment must lock its complete dependency
closure before execution. Absence from documentation is not proof that a tool
cannot be extended; the decision concerns the inspected interfaces and required
adaptation, not superiority over their intended workflows.

## Limits and remaining acceptance

This comparison establishes one actual OpenSSL configuration regression and the
measurement parser's resulting rows. It does not establish four-pairing native
adapter interoperability, the final certificate recipe, packet-level HRR/group
cross-checks, impairments, upstream negative-probe outcomes, the pilot result
contract or final cleanup accounting. Those remain implementation acceptance
requirements. The exploratory certificate setup is not substituted for the
pilot's clock and validity-window checks.

The pilot must retain the approved six-family coverage boundaries, independent
negative programs and separate QNET schemas. It must demonstrate a policy failure
for a verified classical connection, a passing allowed-fallback control and
restoration across all four pairings. It must also reconcile human/JSON/JUnit
reports from real evidence and prove owned-resource cleanup within its stated
bounds. No market demand or independent-team adoption was measured here.
