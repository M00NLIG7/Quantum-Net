use crate::{Record, Result, error, remaining};
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;

pub const MAX_PAYLOAD: usize = 1 << 20;
pub const DOMAIN: &[u8] = b"Quantum-Net/v1/";

pub fn valid_length(suite: u16, kind: u8, size: usize) -> bool {
    match (suite, kind) {
        (1, 1) => size == 1184,
        (1, 2) => size == 1088,
        (2, 1 | 2) => size == 32,
        (1 | 2, 3 | 4) => size == 16,
        (1 | 2, 5) => (16..=MAX_PAYLOAD + 16).contains(&size),
        (1 | 2, 6) => size == 48,
        (3, 7) => size == 3309,
        (3, 8) => size <= MAX_PAYLOAD,
        _ => false,
    }
}

pub fn header(suite: u16, kind: u8, size: usize) -> Result<Vec<u8>> {
    if !valid_length(suite, kind, size) {
        return Err(error("invalid frame type, suite or size"));
    }
    let mut h = Vec::with_capacity(12);
    h.extend_from_slice(b"QNET");
    h.extend_from_slice(&[1, kind]);
    h.extend_from_slice(&suite.to_be_bytes());
    h.extend_from_slice(&(size as u32).to_be_bytes());
    Ok(h)
}

pub fn parse_header(raw: &[u8]) -> Result<(u16, u8, usize)> {
    if raw.len() != 12 || &raw[..4] != b"QNET" || raw[4] != 1 {
        return Err(error("unknown wire format or version"));
    }
    let suite = u16::from_be_bytes([raw[6], raw[7]]);
    let size = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    if !valid_length(suite, raw[5], size) {
        return Err(error("invalid algorithm, message type or length"));
    }
    Ok((suite, raw[5], size))
}

pub fn frame(suite: u16, kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut encoded = header(suite, kind, body.len())?;
    encoded.extend_from_slice(body);
    Ok(encoded)
}

pub struct Wire<'a> {
    pub stream: TcpStream,
    pub suite: u16,
    pub client: bool,
    pub step: u8,
    pub failed: bool,
    pub deadline: Instant,
    pub record: &'a mut Record,
}

pub(super) fn check_transition(
    client: bool,
    step: u8,
    failed: &mut bool,
    kind: u8,
    sending: bool,
) -> Result<()> {
    let client_sends = matches!(kind, 1 | 4 | 5);
    if *failed || step != kind || !(1..=6).contains(&kind) || sending != (client_sends == client) {
        *failed = true;
        return Err(error("illegal exchange transition"));
    }
    Ok(())
}

impl Wire<'_> {
    fn check(&mut self, kind: u8, sending: bool) -> Result<()> {
        check_transition(self.client, self.step, &mut self.failed, kind, sending)?;
        remaining(self.deadline)?;
        Ok(())
    }

    fn read_exact(&mut self, size: usize) -> Result<Vec<u8>> {
        let mut body = vec![0; size];
        let mut offset = 0;
        while offset < size {
            self.stream
                .set_read_timeout(Some(remaining(self.deadline)?))?;
            match self.stream.read(&mut body[offset..]) {
                Ok(0) => return Err(error("EOF before complete record")),
                Ok(n) => {
                    offset += n;
                    self.record.wire_bytes += n;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        remaining(self.deadline)?;
        Ok(body)
    }

    pub fn receive(&mut self, kind: u8) -> Result<Vec<u8>> {
        let start = Instant::now();
        let result = self.receive_inner(kind);
        *self.record.timings_ns.get_mut("transport").unwrap() += start.elapsed().as_nanos() as u64;
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn receive_inner(&mut self, kind: u8) -> Result<Vec<u8>> {
        self.check(kind, false)?;
        let h = self.read_exact(12)?;
        let (suite, actual, size) = parse_header(&h)?;
        if (suite, actual) != (self.suite, kind) {
            return Err(error("unexpected algorithm or message order"));
        }
        let body = self.read_exact(size)?;
        self.step += 1;
        Ok(body)
    }

    pub fn send(&mut self, kind: u8, body: &[u8]) -> Result<()> {
        let start = Instant::now();
        let result = self.send_inner(kind, body);
        *self.record.timings_ns.get_mut("transport").unwrap() += start.elapsed().as_nanos() as u64;
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn send_inner(&mut self, kind: u8, body: &[u8]) -> Result<()> {
        self.check(kind, true)?;
        let encoded = frame(self.suite, kind, body)?;
        let mut offset = 0;
        while offset < encoded.len() {
            self.stream
                .set_write_timeout(Some(remaining(self.deadline)?))?;
            match self.stream.write(&encoded[offset..]) {
                Ok(0) => return Err(error("zero-byte socket write")),
                Ok(n) => {
                    offset += n;
                    self.record.wire_bytes += n;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        remaining(self.deadline)?;
        self.step += 1;
        Ok(())
    }
}

pub struct Traffic {
    suite: u16,
    transcript: [u8; 32],
    keys: [Aes256Gcm; 2],
    counters: [u64; 2],
    failed: bool,
}

impl Traffic {
    pub fn new(suite: u16, hello: &[u8], response: &[u8], secret: &[u8]) -> Result<Self> {
        let mut transcript_bytes = frame(suite, 1, hello)?;
        transcript_bytes.extend_from_slice(&frame(suite, 2, response)?);
        let transcript: [u8; 32] = Sha256::digest(&transcript_bytes).into();
        let derive = |label: &[u8]| -> Result<Aes256Gcm> {
            let mut key = zeroize::Zeroizing::new([0u8; 32]);
            let mut info = DOMAIN.to_vec();
            info.extend_from_slice(label);
            Hkdf::<Sha256>::new(Some(&transcript), secret)
                .expand(&info, key.as_mut())
                .map_err(|_| error("HKDF expansion failed"))?;
            let cipher =
                Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| error("invalid AES key"))?;
            Ok(cipher)
        };
        Ok(Self {
            suite,
            transcript,
            keys: [derive(b"client")?, derive(b"server")?],
            counters: [0, 0],
            failed: false,
        })
    }

    fn parameters(
        &mut self,
        direction: usize,
        kind: u8,
        size: usize,
    ) -> Result<([u8; 12], Vec<u8>)> {
        if self.failed || !(1..=2).contains(&direction) {
            return Err(error("failed traffic or invalid direction"));
        }
        let i = direction - 1;
        let expected = [[4, 5], [3, 6]];
        let counter = self.counters[i];
        if counter >= 2 || expected[i][counter as usize] != kind {
            self.failed = true;
            return Err(error("nonce reuse or illegal encrypted message order"));
        }
        let h = header(self.suite, kind, size)?;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&(direction as u32).to_be_bytes());
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        let mut aad = DOMAIN.to_vec();
        aad.extend_from_slice(&self.transcript);
        aad.extend_from_slice(&h);
        self.counters[i] += 1;
        Ok((nonce, aad))
    }

    pub fn seal(&mut self, direction: usize, kind: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let (nonce, aad) = self.parameters(direction, kind, plaintext.len() + 16)?;
        self.keys[direction - 1]
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                self.failed = true;
                error("AEAD encryption failed")
            })
    }

    pub fn open(&mut self, direction: usize, kind: u8, body: &[u8]) -> Result<Vec<u8>> {
        let (nonce, aad) = self.parameters(direction, kind, body.len())?;
        self.keys[direction - 1]
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: body,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                self.failed = true;
                error("AEAD authentication failed")
            })
    }
}
