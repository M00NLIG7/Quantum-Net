# Research wire profile 1

This is a teaching protocol, not TLS, an audited channel, or a production
security design. In particular, neither ML-KEM nor the X25519 baseline
authenticates a peer. An active attacker can impersonate either endpoint.
The separate ML-DSA example does not authenticate these network exchanges.
Standardized algorithms do not imply FIPS validation. Do not use sensitive data.

## Envelope

All integers are unsigned, big endian. Each connection carries one exchange.
Each frame is a 12-byte header followed by exactly `length` body bytes:

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 4 | ASCII `QNET` |
| 4 | 1 | Version, exactly 1 |
| 5 | 1 | Message kind |
| 6 | 2 | Algorithm suite |
| 8 | 4 | Body length |

Suite 1 is ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM. Suite 2 substitutes
X25519 for ML-KEM, retaining the same application workload. Suite 3 is the
separate pure ML-DSA-65 signature format, with empty context and no prehash.
Legacy Kyber512 and Dilithium5 are neither wire-compatible aliases nor the
same parameter categories as these standardized algorithms.

Validate the header, expected suite, expected message kind and exact/ranged
length **before** allocating or reading its body or calling cryptography.
Reject unknown versions, suites, kinds, reordered frames and premature EOF.
TCP reads can split or coalesce frames at any byte offset.

| Kind | Direction | Suite 1 body | Suite 2 body |
| --- | --- | --- | --- |
| 1 HELLO | client to server | 1184-byte encapsulation key | 32-byte ephemeral public key |
| 2 RESPONSE | server to client | 1088-byte ciphertext | 32-byte ephemeral public key |
| 3 SERVER_CONFIRM | server to client | 16-byte AEAD tag | same |
| 4 CLIENT_CONFIRM | client to server | 16-byte AEAD tag | same |
| 5 DATA | client to server | 16 through 1048592 bytes | same |
| 6 RECEIPT | server to client | 48 bytes | same |

The only successful sequence is 1, 2, 3, 4, 5, 6. Any transport,
authentication or state error makes that exchange terminally unsuccessful.
No retry, resumption or rekey is permitted on an established connection.
A failed connection attempt can be retried only within the original deadline
and configured finite attempt budget. One trial defaults to a 10-second
whole-exchange deadline. Incremental traffic cannot reset it.

## Key schedule and message authentication

Every trial generates fresh keys using operating-system randomness. Ordinary
private keys are ephemeral and are never written into result records.

`T = SHA256(HELLO_frame || RESPONSE_frame)`, including both complete headers.
The application payload limit is 1048576 bytes, excluding the 16-byte GCM tag.

Derive independent 32-byte client-to-server and server-to-client keys with
HKDF-SHA-256. The input key material is the KEM shared secret or X25519 shared
secret; the salt is `T`; info is ASCII `Quantum-Net/v1/client` or
`Quantum-Net/v1/server`, respectively.

The 12-byte nonce is `uint32(direction) || uint64(counter)`, with direction 1
for client-to-server and direction 2 for server-to-client. Each direction
uses counter 0 for confirmation, then counter 1 for DATA or RECEIPT. Counters
cannot wrap or be reused under a key. No additional application records are
permitted in this profile.

For every encrypted frame, associated data is ASCII `Quantum-Net/v1/`
followed by `T` and that frame's complete header. The header body length
includes the tag. The body is ciphertext followed by the 16-byte GCM tag.

Confirmations encrypt an empty plaintext. DATA encrypts the application
payload. RECEIPT encrypts the 32-byte SHA-256 digest of the authenticated DATA
plaintext. KEM-only demonstrations use empty application payloads but still
perform the complete confirmation and receipt sequence. An authenticated
receipt must match the sent payload before the client reports success.

Decapsulation of correctly sized corrupted ML-KEM ciphertext can return a
different secret without raising an error. This is implicit rejection, not
successful key establishment. AEAD confirmation must fail in that case.
Do not publish plaintext before successful authentication. Never treat a
nonempty secret, a successful send, or the existence of ciphertext as proof
of a completed exchange.

## Detached signatures

Suite 3 uses MESSAGE (kind 8, 0 through 1048576 bytes) and SIGNATURE (kind 7,
exactly 3309 bytes) frames. The signature covers the **whole MESSAGE frame**,
not just its body. This binds the format version, suite, type and length.

Verification requires a separately supplied, already trusted raw 1952-byte
ML-DSA-65 public key. A public key supplied alongside an untrusted signature
is not a trust anchor. Example-generated keys are suitable for learning,
not an identity enrollment system. No private-key serialization is shared
between libraries. Public test fixtures are not secret material.

## Boundaries

* Only numeric IPv4 endpoints are accepted by the initial Python transport,
  avoiding an unbounded DNS lookup inside the exchange deadline.
* Timeouts bound network waits; fixed-size cryptographic operations are checked
  against the same deadline before and after execution. A runner also bounds
  child-process lifetime.
* Local disk failure can prevent a result from being persisted. It must produce
  a failing command, never a reported success.
* Python cannot guarantee complete erasure of secret copies from memory.
* Signature checks are separate from the unauthenticated network protocol.
