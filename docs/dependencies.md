# Dependency and build inputs

Version pins make the teaching profile inspectable; they do not establish that
an implementation is independently audited, vulnerability-free or FIPS validated.
The supported algorithms are ML-KEM-768 and pure ML-DSA-65 with an empty context.
Legacy Kyber/Dilithium examples remain outside this build.

## Authoritative pins

| Component | Selected input | Authoritative file |
| --- | --- | --- |
| Native Python PQ library | liboqs 0.16.0, minimal ML-KEM-768/ML-DSA-65 build | Root `Dockerfile`, including archive SHA-256 |
| Python wrapper | liboqs-python 0.16.0.2 | `examples/python/requirements.txt` |
| Python symmetric crypto | cryptography 51.0.1 | `examples/python/requirements.txt` |
| Rust toolchain | Rust 1.94.1 | Digest-pinned builder in `Dockerfile` |
| Rust PQ operations | ml-kem 0.3.4 and ml-dsa 0.1.2 | `examples/rust/Cargo.toml` and `Cargo.lock` |
| Rust HKDF/AEAD | hkdf 0.13.0 and aes-gcm 0.11.1 | `examples/rust/Cargo.toml` and `Cargo.lock` |
| Go toolchain | Go 1.27.5 | Digest-pinned builder in `Dockerfile` |
| Go KEM/baseline/AEAD | Selected Go standard library | `examples/go/go.mod` and builder version |
| Go signatures | Standard-library `crypto/mldsa` | `examples/go/go.mod` and builder version |
| OS packages | Ubuntu snapshot `20261201T000000Z` | Root `Dockerfile` |
| Python verification tools | Hash-pinned releases | `tests/requirements.txt` |

The Dockerfile also fixes the Ubuntu, Rust and Go image digests. Image tags alone
are not the pins. Rustfmt and Clippy are installed for the builder's selected
pinned toolchain before copying application source, so code edits can reuse them.
Python installs require hashes and binary wheels; Cargo builds use `--locked`;
Go uses readonly module resolution with automatic toolchain
switching disabled. The lockfiles contain transitive versions that this table
intentionally does not duplicate.

Python expects an already-installed matching liboqs. The loader checks its
availability and version before importing the wrapper and disables the wrapper's
runtime installation fallback. Missing or incompatible native code is an error,
not permission to download moving source during an example.

## Upstream boundaries and notices

The OQS project cautions against production use with sensitive data. The selected
RustCrypto PQ crates describe their audit limitations. Available zeroization
features are enabled where
selected; Python and operating-system copies still prevent a blanket erasure
claim. Read [the security boundaries](security.md).

liboqs and liboqs-python publish MIT notices. RustCrypto's selected algorithm
crates publish Apache-2.0/MIT licensing alternatives. cryptography publishes
Apache-2.0/BSD-3-Clause alternatives. Go publishes BSD-style notices.
These summaries do not replace each upstream package's license text. Transitive
crates, operating-system packages and tools retain their own notices, including
those under `/usr/share/doc` in the Linux image.

The independently sourced fixtures identify their upstream revision in
`fixtures/independent.json`; `fixtures/WYCHEPROOF-LICENSE` preserves the source
notice. Public deterministic fixture keys are not ordinary application keys.
Original project code and documentation use [Apache-2.0](../LICENSE).
The [licensing scope](licensing.md) preserves third-party terms and fixture
provenance; the project license does not relicense these dependencies.

## Optional build-time CA bundle

A network that presents certificates signed by an organization-specific authority
may require an explicitly trusted CA bundle. Do not disable certificate or
hostname verification to make a build pass. Establish the authority's provenance
and approve its scope before using it.

The Dockerfile accepts an optional standard BuildKit secret containing a PEM CA
bundle, including the ordinary public roots needed by other endpoints. It must
contain public certificates only, never private keys. APT's unprivileged download
worker receives read access to this temporary public bundle:

```sh
docker build --secret id=build_ca,src=/path/to/trusted-ca-bundle.pem \
  -t quantum-net:local .
```

Only dependency-fetch build steps receive that temporary input. It is not a build
argument, is not copied into the image and is not installed into the application
trust store. Do not commit the bundle or attach it to build artifacts. Without
the secret, the build uses ordinary public trust from its pinned inputs. A public
CA bundle from the pinned Rust builder bootstraps Ubuntu snapshot access before
Ubuntu's own certificate package is installed.

The daemon fetching image layers and remote `ADD` inputs has its own trust
configuration; a build secret does not change that daemon's trust. Configure only
an approved isolated daemon when such trust is needed. Compose users can supply
the same build secret through a local override rather than putting certificate
paths or contents in the project.

## Signature implementation and standards corrections

Go uses the public `crypto/mldsa` package introduced in Go 1.27, rather than
CIRCL 1.6.5. CIRCL's signing loop stops before attempt 576, below FIPS 204
Appendix C's minimum of 814. NIST's published potential correction raises that
minimum to 821. The selected Go implementation has no matching early cutoff.
The profile remains pure ML-DSA-65 with an empty context, verified against
independent expected signatures and the other implementations. This dependency
choice does not establish FIPS validation or comprehensive standards conformance.

Consult the [FIPS 203 publication and corrections](https://csrc.nist.gov/pubs/fips/203/final)
and [FIPS 204 publication and corrections](https://csrc.nist.gov/pubs/fips/204/final).
Their clarification of message-domain handling does not authorize replacing pure
ML-DSA with a pre-hash mode. The examples do not implement their own lattice
arithmetic or patch a cryptographic library's sampling loops.

## Updating dependencies

Before changing a pin, review the upstream release notes, security advisories,
raw encoding and signature-context semantics, minimum toolchain and license.
Consult the current NIST FIPS 203/204 publications and errata for the selected
profile. Record which versions and notices were checked; do not equate a missing
advisory search result with a security guarantee.

Rebuild from a clean checkout and rerun independent expected vectors, all nine
language directions, negative authentication cases and affected container
journeys. Retain failed attempts and update hashes, lockfiles and version reporting
together. Reproducibility here describes pinned source/build inputs, not a claim
that every generated image byte or benchmark timing is identical across hosts.
