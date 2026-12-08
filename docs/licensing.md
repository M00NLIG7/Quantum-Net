# Licensing and third-party material

Quantum-Net's original code and accompanying documentation are licensed under
[Apache License 2.0](../LICENSE), except where a file or component identifies
separate terms. This includes the original research examples and independently
authored orchestration and adapters. The authoritative license text is reproduced
unchanged from <https://www.apache.org/licenses/LICENSE-2.0.txt>.

Copyright remains with the respective copyright holders. The repository history
records contributions beginning in 2023 by Christian Magana and PR1Z4R4K1, and
later contributions under M00NLIG7 and Infinitary. Commit authorship is provenance,
not evidence of a copyright assignment or a determination of legal ownership.
This scope statement does not assign third-party rights or assert sole ownership
of every file. Retain existing copyright and attribution notices.

Apache-2.0 permits commercial and proprietary reuse subject to its terms. Its
contributor patent grant is limited to the claims described in the license; it
is not clearance of every patent relevant to post-quantum cryptography. It grants
no trademark rights or security certification. The project's research-only
warnings describe security limitations, not additional field-of-use restrictions.

## Materials with their own terms

The root license does not relicense dependencies, copied third-party material,
or their outputs where those outputs contain protected upstream material.

| Material | Scope and retained terms |
| --- | --- |
| `fixtures/independent.json` | Wycheproof-derived public vectors retain their source URLs, revision and hashes in the file and [upstream Apache-2.0 text](../fixtures/WYCHEPROOF-LICENSE). Their upstream attribution is not replaced by the project's authorship statement. |
| Python dependencies | liboqs and liboqs-python carry MIT notices, with liboqs component-specific exceptions. cryptography offers Apache-2.0/BSD-3-Clause alternatives. Transitive packages retain their own terms. |
| Rust dependencies | `examples/rust/Cargo.lock` identifies exact packages. Retain their license texts, including BSD-3-Clause components and the additional Unicode-3.0 terms for unicode-ident; an MIT/Apache choice for another crate does not remove these obligations. |
| Go toolchain and standard library | Retain the Go distribution's BSD-style license and its third-party notices. |
| OpenSSL, if included | OpenSSL 3.5 uses Apache-2.0 and retains its own license, copyright and applicable attribution notices. |
| Operating-system packages and build tools | Container contents have component-specific terms, including GPL/LGPL obligations; the root license is not an image-wide license. |
| Historical material in `legacy/` | Original project material has the root license; any separately attributed material and fetched dependencies retain their own terms. Moving historical downloads have not received a complete artifact-level license audit. |

[Dependency pins](dependencies.md) identify the supported research inputs.
Dependency metadata is a starting point, not an audit of every file in a wheel,
crate, compiler distribution or container layer. Preserve notices in the actual
artifacts, including those under `/usr/share/doc` in Linux images.

No project `NOTICE` file is invented merely because Apache-2.0 was selected.
When a redistributed component supplies applicable NOTICE attribution, preserve
it as its license requires, together with required changed-file notices.

## Independent negative-test programs

The selected TLSfuzzer implementation at
`51aad6e9ae42f5b045fa9b76129fe0746631784d` declares GPL v2.0. Do not infer permission
to use a later GPL version from the generic license appendix. Independently
written orchestration may invoke it as a separate command with ordinary files
and arguments; do not copy or import its implementation into Apache-covered
adapters. A process boundary alone is not a legal safe harbor for a combined
or derived implementation.

If an artifact bundles TLSfuzzer, preserve its GPL notices and fulfill the
applicable source-distribution requirements. For executable/object distribution,
a generic link to upstream is not automatically a compliant corresponding-source
method. Preserve modified-file notices where applicable. Inspect the exact
locked tlslite-ng, ecdsa, kyber-py and transitive artifacts: tlslite-ng contains
LGPL-covered material and must not be described as uniformly permissive.

Source build instructions and distribution of a prebuilt image are different
artifacts with different compliance work. Before distributing an image or replay
bundle, inventory its actual contents, retain each applicable license/notice,
and supply required corresponding source and LGPL relinking materials or another
compliant method. Public certificates and factual results do not automatically
inherit a tool's license merely because that tool generated them; copied code
and other protected material still keep their applicable terms.

The license itself is not an audit, a release announcement or a claim that the
project is suitable for production. See [security boundaries](security.md).
