use crate::protocol::{Traffic, Wire, frame, parse_header};
use crate::{Record, Result, error, remaining};
use ml_dsa::{Generate, Keypair, MlDsa65, SigningKey, Verifier};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768};
use sha2::{Digest, Sha256};
use std::time::Instant;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

fn add_time(record: &mut Record, label: &str, start: Instant) {
    *record.timings_ns.get_mut(label).unwrap() += start.elapsed().as_nanos() as u64;
}

fn x25519_secret(key: EphemeralSecret, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let bytes: [u8; 32] = peer
        .try_into()
        .map_err(|_| error("invalid X25519 public key length"))?;
    let secret = key.diffie_hellman(&PublicKey::from(bytes));
    if !secret.was_contributory() {
        return Err(error("non-contributory X25519 public key"));
    }
    Ok(Zeroizing::new(secret.as_bytes().to_vec()))
}

pub fn client(w: &mut Wire<'_>, payload: &[u8]) -> Result<()> {
    let (hello, response, secret) = if w.suite == 1 {
        let start = Instant::now();
        let (key, public) = MlKem768::generate_keypair();
        let hello = public.to_bytes().to_vec();
        add_time(w.record, "keygen", start);
        w.send(1, &hello)?;
        let response = w.receive(2)?;
        let ciphertext = ml_kem::Ciphertext::<MlKem768>::try_from(response.as_slice())
            .map_err(|_| error("invalid ML-KEM ciphertext length"))?;
        let start = Instant::now();
        let secret = Zeroizing::new(key.decapsulate(&ciphertext).to_vec());
        add_time(w.record, "decapsulation", start);
        (hello, response, secret)
    } else {
        let start = Instant::now();
        let key = EphemeralSecret::random();
        let hello = PublicKey::from(&key).as_bytes().to_vec();
        add_time(w.record, "keygen", start);
        w.send(1, &hello)?;
        let response = w.receive(2)?;
        let start = Instant::now();
        let secret = x25519_secret(key, &response)?;
        add_time(w.record, "decapsulation", start);
        (hello, response, secret)
    };
    let mut traffic = Traffic::new(w.suite, &hello, &response, &secret)?;
    traffic.open(2, 3, &w.receive(3)?)?;
    w.send(4, &traffic.seal(1, 4, &[])?)?;
    w.send(5, &traffic.seal(1, 5, payload)?)?;
    let receipt = traffic.open(2, 6, &w.receive(6)?)?;
    let digest = Sha256::digest(payload);
    if receipt.as_slice() != digest.as_slice() {
        return Err(error("receipt does not match payload"));
    }
    remaining(w.deadline)?;
    if w.failed || w.step != 7 {
        return Err(error("incomplete exchange"));
    }
    Ok(())
}

pub fn server(w: &mut Wire<'_>) -> Result<()> {
    let hello = w.receive(1)?;
    let (response, secret) = if w.suite == 1 {
        let start = Instant::now();
        let encoded = ml_kem::Key::<ml_kem::EncapsulationKey<MlKem768>>::try_from(hello.as_slice())
            .map_err(|_| error("invalid ML-KEM public key length"))?;
        let public = ml_kem::EncapsulationKey::<MlKem768>::new(&encoded)
            .map_err(|_| error("invalid ML-KEM public key encoding"))?;
        let (response, secret) = public.encapsulate();
        add_time(w.record, "encapsulation", start);
        (response.to_vec(), Zeroizing::new(secret.to_vec()))
    } else {
        let start = Instant::now();
        let key = EphemeralSecret::random();
        let response = PublicKey::from(&key).as_bytes().to_vec();
        add_time(w.record, "keygen", start);
        let start = Instant::now();
        let secret = x25519_secret(key, &hello)?;
        add_time(w.record, "encapsulation", start);
        (response, secret)
    };
    w.send(2, &response)?;
    let mut traffic = Traffic::new(w.suite, &hello, &response, &secret)?;
    w.send(3, &traffic.seal(2, 3, &[])?)?;
    traffic.open(1, 4, &w.receive(4)?)?;
    let payload = traffic.open(1, 5, &w.receive(5)?)?;
    w.record.payload_bytes = payload.len();
    let digest = Sha256::digest(&payload);
    w.send(6, &traffic.seal(2, 6, digest.as_slice())?)?;
    remaining(w.deadline)?;
    if w.failed || w.step != 7 {
        return Err(error("incomplete exchange"));
    }
    Ok(())
}

pub fn sign(message: &[u8], record: &mut Record) -> Result<(Vec<u8>, Vec<u8>)> {
    let encoded = frame(3, 8, message)?;
    let start = Instant::now();
    let key = SigningKey::<MlDsa65>::generate();
    add_time(record, "keygen", start);
    let start = Instant::now();
    let signature = key
        .expanded_key()
        .sign_randomized(&encoded, &[], &mut getrandom::SysRng)
        .map_err(|_| error("ML-DSA signing failed"))?;
    add_time(record, "sign", start);
    Ok((
        key.verifying_key().encode().to_vec(),
        frame(3, 7, &signature.encode())?,
    ))
}

pub fn verify(
    message: &[u8],
    signature_frame: &[u8],
    trusted: &[u8],
    record: &mut Record,
) -> Result<()> {
    if trusted.len() != 1952 || signature_frame.len() < 12 {
        return Err(error("invalid trusted key or signature length"));
    }
    let (suite, kind, size) = parse_header(&signature_frame[..12])?;
    if (suite, kind) != (3, 7) || signature_frame.len() != 12 + size {
        return Err(error("invalid detached signature frame"));
    }
    let encoded_key = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(trusted)
        .map_err(|_| error("invalid trusted public key"))?;
    let public = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded_key);
    let signature = ml_dsa::Signature::<MlDsa65>::try_from(&signature_frame[12..])
        .map_err(|_| error("invalid signature encoding"))?;
    let encoded_message = frame(3, 8, message)?;
    let start = Instant::now();
    let valid = public.verify(&encoded_message, &signature).is_ok();
    add_time(record, "verify", start);
    if !valid {
        return Err(error("signature verification failed"));
    }
    Ok(())
}
