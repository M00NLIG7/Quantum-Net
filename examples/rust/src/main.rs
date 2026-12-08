mod crypto;
mod protocol;
#[cfg(test)]
mod tests;

use protocol::{MAX_PAYLOAD, Wire};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub fn error(message: &str) -> Box<dyn std::error::Error> {
    message.into()
}

pub fn remaining(deadline: Instant) -> Result<Duration> {
    if INTERRUPTED.load(Ordering::Relaxed) {
        return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "interrupted").into());
    }
    let left = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "whole-exchange deadline exceeded",
            )
        })?;
    // Bound cancellation latency while each socket wait retains the original deadline.
    Ok(left.min(Duration::from_millis(100)))
}

#[derive(Serialize)]
pub struct Record {
    schema_version: u32,
    run_id: String,
    trial_id: usize,
    language: String,
    versions: BTreeMap<String, String>,
    algorithm: String,
    operation: String,
    role: String,
    pub payload_bytes: usize,
    pub wire_bytes: usize,
    pub timings_ns: BTreeMap<String, u64>,
    elapsed_ns: u64,
    outcome: String,
    reason: String,
}

struct Options {
    command: String,
    suite: u16,
    address: SocketAddr,
    count: usize,
    attempts: usize,
    timeout: Duration,
    payload: Option<String>,
    key: Option<String>,
    signature: Option<String>,
    output: Option<String>,
}

fn arguments() -> Result<Options> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or_else(|| error("choose serve, kem, exchange, sign or verify; research only, network peers are NOT authenticated"))?;
    if !["serve", "kem", "exchange", "sign", "verify"].contains(&command.as_str()) {
        return Err(error("unknown command"));
    }
    let mut values = BTreeMap::new();
    while let Some(name) = args.next() {
        if ![
            "--suite",
            "--host",
            "--port",
            "--count",
            "--attempts",
            "--timeout",
            "--payload",
            "--key",
            "--signature",
            "--output",
        ]
        .contains(&name.as_str())
        {
            return Err(error("unknown option"));
        }
        let value = args
            .next()
            .ok_or_else(|| error("option requires a value"))?;
        if values.insert(name, value).is_some() {
            return Err(error("duplicate option"));
        }
    }
    let get = |name: &str, default: &str| {
        values
            .get(name)
            .cloned()
            .unwrap_or_else(|| default.to_string())
    };
    let suite = match get("--suite", "mlkem").as_str() {
        "mlkem" => 1,
        "x25519" => 2,
        _ => return Err(error("unknown suite")),
    };
    let ip: Ipv4Addr = get("--host", "127.0.0.1").parse()?;
    let port: u16 = get("--port", "65432").parse()?;
    let count: usize = get("--count", "1").parse()?;
    let attempts: usize = get("--attempts", "5").parse()?;
    let seconds: f64 = get("--timeout", "10").parse()?;
    if port == 0
        || !(1..=1000).contains(&count)
        || !(1..=100).contains(&attempts)
        || !seconds.is_finite()
        || seconds <= 0.0
        || seconds > 300.0
    {
        return Err(error("invalid endpoint, count, attempts or timeout"));
    }
    if ["sign", "verify"].contains(&command.as_str())
        && (!values.contains_key("--key") || !values.contains_key("--signature") || count != 1)
    {
        return Err(error("sign/verify require key, signature and count 1"));
    }
    if command == "kem" && values.contains_key("--payload") {
        return Err(error("kem uses an empty payload; use exchange for data"));
    }
    Ok(Options {
        command,
        suite,
        address: (ip, port).into(),
        count,
        attempts,
        timeout: Duration::from_secs_f64(seconds),
        payload: values.remove("--payload"),
        key: values.remove("--key"),
        signature: values.remove("--signature"),
        output: values.remove("--output"),
    })
}

fn read_file(path: Option<&str>, limit: usize) -> Result<Vec<u8>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let mut body = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut body)?;
    if body.len() > limit {
        return Err(error("file exceeds profile limit"));
    }
    Ok(body)
}

fn write_new(path: &str, body: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(body)?;
    file.flush()?;
    Ok(())
}

fn attempt(
    o: &Options,
    listener: Option<&TcpListener>,
    deadline: Instant,
    record: &mut Record,
) -> Result<()> {
    if ["sign", "verify"].contains(&o.command.as_str()) {
        let message = read_file(o.payload.as_deref(), MAX_PAYLOAD)?;
        record.payload_bytes = message.len();
        if o.command == "sign" {
            let (key, signature) = crypto::sign(&message, record)?;
            write_new(
                o.key.as_deref().ok_or_else(|| error("key path missing"))?,
                &key,
            )?;
            return write_new(
                o.signature
                    .as_deref()
                    .ok_or_else(|| error("signature path missing"))?,
                &signature,
            );
        }
        let signature = read_file(o.signature.as_deref(), 12 + 3309)?;
        let trusted = read_file(o.key.as_deref(), 1952)?;
        return crypto::verify(&message, &signature, &trusted, record);
    }
    let start = Instant::now();
    let stream_result: Result<TcpStream> = (|| {
        if let Some(listener) = listener {
            loop {
                socket2::SockRef::from(listener).set_read_timeout(Some(remaining(deadline)?))?;
                match listener.accept() {
                    Ok((stream, _)) => break Ok(stream),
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
                    Err(e) => break Err(e.into()),
                }
            }
        } else {
            let mut result = Err(error("connection attempts exhausted"));
            for _ in 0..o.attempts {
                remaining(deadline)?;
                let timeout = deadline.saturating_duration_since(Instant::now());
                result = TcpStream::connect_timeout(&o.address, timeout).map_err(Into::into);
                if result.is_ok() {
                    break;
                }
            }
            result
        }
    })();
    *record.timings_ns.get_mut("transport").unwrap() += start.elapsed().as_nanos() as u64;
    let stream = stream_result?;
    let mut wire = Wire {
        stream,
        suite: o.suite,
        client: listener.is_none(),
        step: 1,
        failed: false,
        deadline,
        record,
    };
    if listener.is_some() {
        return crypto::server(&mut wire);
    }
    let payload = read_file(o.payload.as_deref(), MAX_PAYLOAD)?;
    wire.record.payload_bytes = payload.len();
    crypto::client(&mut wire, &payload)
}

fn run(o: &Options, output: &mut dyn Write) -> Result<i32> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| error("OS randomness unavailable"))?;
    let run_id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let listener = if o.command == "serve" {
        Some(TcpListener::bind(o.address)?)
    } else {
        None
    };
    let mut exit = 0;
    for trial_id in 1..=o.count {
        let local = ["sign", "verify"].contains(&o.command.as_str());
        let mut record = Record {
            schema_version: 1,
            run_id: run_id.clone(),
            trial_id,
            language: "rust".into(),
            versions: [
                ("ml-kem", "0.3.4"),
                ("ml-dsa", "0.1.2"),
                ("aes-gcm", "0.11.1"),
                ("hkdf", "0.13.0"),
                ("x25519-dalek", "3.0.0"),
            ]
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect(),
            algorithm: if local {
                "ML-DSA-65"
            } else if o.suite == 1 {
                "ML-KEM-768"
            } else {
                "X25519"
            }
            .into(),
            operation: if listener.is_some() {
                "exchange".into()
            } else {
                o.command.clone()
            },
            role: if local {
                "local"
            } else if listener.is_some() {
                "server"
            } else {
                "client"
            }
            .into(),
            payload_bytes: 0,
            wire_bytes: 0,
            timings_ns: [
                "keygen",
                "encapsulation",
                "decapsulation",
                "sign",
                "verify",
                "transport",
            ]
            .into_iter()
            .map(|k| (k.into(), 0))
            .collect(),
            elapsed_ns: 0,
            outcome: "failure".into(),
            reason: String::new(),
        };
        let start = Instant::now();
        let deadline = start + o.timeout;
        if listener.is_some() && trial_id == 1 {
            eprintln!("{{\"event\":\"ready\",\"port\":{}}}", o.address.port());
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            attempt(o, listener.as_ref(), deadline, &mut record)
        }));
        record.elapsed_ns = start.elapsed().as_nanos() as u64;
        if INTERRUPTED.load(Ordering::Relaxed) {
            record.outcome = "cancelled".into();
            record.reason = "interrupted".into();
            exit = 130;
        } else if Instant::now() >= deadline {
            record.outcome = "timeout".into();
            record.reason = "whole-exchange deadline exceeded".into();
            exit = 1;
        } else {
            match result {
                Ok(Ok(())) => record.outcome = "success".into(),
                Ok(Err(e)) => {
                    record.reason = e.to_string();
                    exit = 1;
                }
                Err(_) => {
                    record.reason = "implementation panicked".into();
                    exit = 1;
                }
            }
        }
        serde_json::to_writer(&mut *output, &record)?;
        output.write_all(b"\n")?;
        output.flush()?;
        if exit == 130 {
            break;
        }
    }
    Ok(exit)
}

fn entry() -> Result<i32> {
    let options = arguments()?;
    ctrlc::set_handler(|| {
        INTERRUPTED.store(true, Ordering::Relaxed);
    })?;
    if let Some(path) = &options.output {
        let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
        run(&options, &mut file)
    } else {
        run(&options, &mut std::io::stdout().lock())
    }
}

fn main() {
    let exit = match entry() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    };
    std::process::exit(exit);
}
