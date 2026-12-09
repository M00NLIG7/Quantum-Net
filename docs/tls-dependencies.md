# TLS pilot build inputs

[`tls/dependencies.lock.json`](../tls/dependencies.lock.json) is the single
identity record for TLS build inputs. It is separate from the existing QNET
research dependency matrix. Input changes must update the lock, compatibility
checks and artifact inventory together.

## Selected inputs and support

| Input | Selection | Boundary |
| --- | --- | --- |
| OpenSSL | 3.5.10, verified source archive SHA-256 | The 3.5 LTS branch is supported through April 8, 2030. The selected release contains security fixes. Build a private static libssl/libcrypto, without adding an OQS provider for X25519MLKEM768. |
| Go | 1.27.5, immutable official Bookworm image index and per-architecture manifests | Current release metadata includes security fixes and crypto/tls fixes. Automatic toolchain switching is disabled. Explicit endpoint settings, not default group order, govern the pilot. |
| Compiler and system inputs | Immutable Go image plus Debian snapshot `20261201T000000Z` | Compiler package versions and the full additional ARM64/AMD64 package closures are locked. Each additional archive has a SHA-256 taken from a signed package index. |
| Traffic control | iproute2 7.3.0 source, private `tc` build | The base distribution's tc 6.1 rejects the required netem seed argument. Keep the newer binary in the pilot prefix, not on the host; preserve the full GPL-2.0 source and COPYING. |
| TLSfuzzer | `51aad6e9ae42f5b045fa9b76129fe0746631784d`, ML-KEM script version 6 | Separate GPLv2 program, selected conversations only. It is not a certificate-verifying application client. |
| tlslite-ng | `7e95ea1a86c0d42d8d931ff14134d31f01ce1d76`, source identifying itself as 0.9.0b2 | **Development snapshot, not a supported stable release.** Its security policy supports stable 0.8.x, warns about side channels and says it cannot verify certificates. Use only inside the isolated negative-probe process. |
| Probe Python dependencies | ecdsa 0.19.2, kyber-py 1.2.0 and six 1.17.0 | Exact pure-Python wheels are hash-locked with their notices retained. No optional native acceleration or unrelated algorithm dependency is selected. |
| Schema validation | fastjsonschema 2.22.3 | Reuses the existing research verification pin; its exact wheel hash is in the TLS lock. |

The stable tlslite-ng 0.8.2 wheel satisfies TLSfuzzer's declared minimum dependency
but does not import with this pinned probe revision: TLSfuzzer's helpers refer to
`SignatureScheme.mldsa87`, which that wheel lacks. The selected immutable source
supplies that API and passed an offline probe-import/CLI smoke check. That check
establishes import compatibility, **not** successful malformed-probe outcomes.
No upstream probe code or expected alert was changed to hide this mismatch.

The development dependency is not used by either native TLS adapter and cannot
supply the native certificate-verification evidence. Its limitations are one
reason not to promote the negative-test environment into a general TLS client or
production service.

Support and security sources include [OpenSSL release policy](https://openssl-library.org/policies/releasestrat/),
[OpenSSL advisories](https://openssl-library.org/news/vulnerabilities/),
[Go release history](https://go.dev/doc/devel/release), and
[the pinned tlslite-ng security policy](https://github.com/tlsfuzzer/tlslite-ng/blob/7e95ea1a86c0d42d8d931ff14134d31f01ce1d76/SECURITY.md).
A pin or an advisory review is not a claim of vulnerability freedom or validated
cryptographic modules.

## Fetch before building; never fetch at runtime

The input utility downloads only the locked files over ordinary verified HTTPS,
checks their SHA-256, and refuses changed existing files, unsafe filenames or
unexpected package archives. It does not read registry credentials or install a
new certificate authority. Build inputs are public and can be kept outside the
checkout:

```sh
python3 tls/inputs.py fetch --directory /tmp/quantum-net-tls-inputs
python3 tls/inputs.py verify --directory /tmp/quantum-net-tls-inputs
```

An architecture-specific fetch may use `--architecture arm64` or
`--architecture amd64`. The input utility does not itself reserve host capacity;
run cold downloads/builds under the capacity controls appropriate to the host.

The dependency stage consumes those verified files without network access:

```sh
docker build --network none --target deps -f tls/Dockerfile \
  --build-context inputs=/tmp/quantum-net-tls-inputs \
  -t quantum-net-tls-deps:local .
```

The final application image and pilot execution are separate from this dependency
stage; build and run them as the [TLS guide](tls-pilot.md) describes. A
dependency-stage build is not proof that the application matrix passes.

During initial resolution, container HTTPS could not validate the snapshot
issuer. No TLS verification was disabled and no trust store was changed. Normal
host HTTPS retrieved the immutable InRelease and Packages.xz files; APT then
verified the signatures offline against the pinned image's Debian archive
keyring. Each downloaded package matched its signed-index SHA-256 and size.
The lock retains the resulting exact package identities, so ordinary later builds
need neither a mutable package resolver nor a snapshot certificate workaround.
Expired snapshot metadata is intentionally read as historical metadata during
resolution; signature and content-hash verification still apply.

## Artifact and notice inventory

The repository distributes original source, the lock, build instructions and
schema/test material. It does not vendor the downloaded archives or publish a
prebuilt image. Public result bundles must not contain private keys, TLS traffic
secrets, environment dumps or dependency binaries.

The locally built dependency image contains:

- The digest-pinned Go/Bookworm base, including its compiler, system packages and
  their existing `/usr/share/doc` copyright material.
- The additional exact Debian package archives installed from the selected
  architecture's lock, with package notices retained.
- The complete unmodified OpenSSL source tree and license under
  `/opt/pilot/deps/openssl-3.5.10`, plus the private build installation.
- Complete unmodified iproute2 source and COPYING, plus a private `tc` binary;
  the host's network tools and configuration are unchanged.
- Complete unmodified TLSfuzzer and tlslite-ng source trees, including their
  license files and original notices, under `/opt/pilot/deps`; stable paths point
  to those independent trees.
- Complete selected Python wheel contents under `/opt/pilot/deps/python`, including
  their `.dist-info` license files. Probe modules remain separate from original
  adapter/orchestration code.

The application stage adds original Go/OpenSSL endpoint binaries, the disposable
certificate generator, source/schema/public-fixture files and a build inventory.
That inventory records compiler settings, binary hashes, actual shared-library
paths/hashes and native runtime descriptions. Go build cache is a temporary
memory mount, not a distributed runtime artifact. Live packet observation uses
only NET_RAW inside the owned endpoint; offline tcpdump remains available for an
independent reading without capture or identity-changing capabilities.

Keeping these sources and notices does not by itself clear distribution of the
whole image: its OS packages and other binary components have additional
GPL/LGPL and component-specific obligations. No prebuilt image distribution is
part of this pilot. Before any such distribution, inventory the actual final
image and provide every required corresponding source, notice and relinking
material or other compliant method. Preserve applicable upstream NOTICE content;
there is no invented project NOTICE. See [licensing scope](licensing.md).
