use crate::protocol::{MAX_PAYLOAD, Traffic, header, parse_header, valid_length};
use ml_dsa::{MlDsa65, Verifier};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768};
use sha2::Digest;

fn bytes(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn independent_expected_values() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/independent.json")).unwrap();
    for row in fixtures["mlkem"].as_array().unwrap() {
        let t = &row["test"];
        let seed = ml_kem::Seed::try_from(bytes(t["seed"].as_str().unwrap()).as_slice()).unwrap();
        let key = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
        assert_eq!(
            key.encapsulation_key().to_bytes().as_slice(),
            bytes(t["ek"].as_str().unwrap())
        );
        let ciphertext =
            ml_kem::Ciphertext::<MlKem768>::try_from(bytes(t["c"].as_str().unwrap()).as_slice())
                .unwrap();
        assert_eq!(
            key.decapsulate(&ciphertext).as_slice(),
            bytes(t["K"].as_str().unwrap())
        );
    }
    for row in fixtures["mldsa"].as_array().unwrap() {
        let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(
            bytes(row["publicKey"].as_str().unwrap()).as_slice(),
        )
        .unwrap();
        let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded);
        let t = &row["test"];
        let signature =
            ml_dsa::Signature::<MlDsa65>::try_from(bytes(t["sig"].as_str().unwrap()).as_slice());
        let valid =
            signature.is_ok_and(|sig| key.verify(&bytes(t["msg"].as_str().unwrap()), &sig).is_ok());
        assert_eq!(valid, t["result"] == "valid");
    }
}

#[test]
fn bounded_header_rejection() {
    for version in 0..=255 {
        let mut h = header(1, 1, 1184).unwrap();
        h[4] = version;
        if version == 1 {
            assert_eq!(parse_header(&h).unwrap(), (1, 1, 1184));
        } else {
            assert!(parse_header(&h).is_err());
        }
    }
    for suite in 0..=65535 {
        if ![1, 2, 3].contains(&suite) {
            assert!(!valid_length(suite, 1, 1184));
        }
    }
    for size in [0, 15, MAX_PAYLOAD + 17, usize::MAX] {
        assert!(header(1, 5, size).is_err());
    }
    for size in [16, MAX_PAYLOAD + 16] {
        assert!(header(1, 5, size).is_ok());
    }
}

#[test]
fn failed_confirmation_and_nonce_reuse() {
    let (_, key) = MlKem768::generate_keypair();
    let (response, secret) = key.encapsulate();
    let hello = key.to_bytes();
    let mut sender = Traffic::new(1, &hello, &response, &secret).unwrap();
    let mut receiver = Traffic::new(1, &hello, &response, &secret).unwrap();
    let mut body = sender.seal(2, 3, &[]).unwrap();
    body[0] ^= 1;
    assert!(receiver.open(2, 3, &body).is_err());
    assert!(receiver.open(2, 3, &body).is_err());
    assert!(sender.seal(2, 3, &[]).is_err());
}

#[test]
fn bounded_exchange_transitions() {
    // docs/protocol.md fixes these message owners independently of the implementation's predicate.
    let client_sends = [true, false, false, true, true, false];
    for client in [false, true] {
        for step in 0..=7 {
            for kind in 0..=255 {
                for sending in [false, true] {
                    for was_failed in [false, true] {
                        let allowed = !was_failed
                            && (1..=6).contains(&kind)
                            && step == kind
                            && sending == (client_sends[(kind - 1) as usize] == client);
                        let mut failed = was_failed;
                        let result = crate::protocol::check_transition(
                            client,
                            step,
                            &mut failed,
                            kind,
                            sending,
                        );
                        assert_eq!(result.is_ok(), allowed);
                        assert_eq!(failed, !allowed);
                    }
                }
            }
        }
    }
}

#[test]
fn bounded_encrypted_message_sequences() {
    let (_, key) = MlKem768::generate_keypair();
    let (response, secret) = key.encapsulate();
    let hello = key.to_bytes();
    let payload = include_bytes!("../../../fixtures/payload.txt");
    let receipt = sha2::Sha256::digest(payload);
    for (direction, sequence) in [(1, [4, 5]), (2, [3, 6])] {
        for prefix in 0..=2 {
            for candidate in 0..=255 {
                let mut traffic = Traffic::new(1, &hello, &response, &secret).unwrap();
                let body = |kind| match kind {
                    5 => payload.as_slice(),
                    6 => receipt.as_slice(),
                    _ => &[],
                };
                for kind in &sequence[..prefix] {
                    traffic.seal(direction, *kind, body(*kind)).unwrap();
                }
                let allowed = prefix < 2 && candidate == sequence[prefix];
                assert_eq!(
                    traffic.seal(direction, candidate, body(candidate)).is_ok(),
                    allowed
                );
            }
        }
    }
}
