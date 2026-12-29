//! One CoreADI call: a request in JSON in, an answer in JSON out. See main.rs for the program and ../ffi for the library
//! of the native app.

use std::collections::BTreeMap;

use adi_core::{Error, Host, Session};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The same value as LIBRARY_SHA256 in icestore/anisette/coreadi.py.
const LIBRARY: &str = "2eafc3c79c7f41a8afbfbeaaf23ee5dab5ad5bda55ec8e54dbc0ddf1d20ce630";
/// The account number ADI uses for "this computer, nobody signed in".
const DSID: i64 = -2;
const MIN_ENTROPY: usize = 1024;

pub struct Failure {
    kind: &'static str,
    code: Option<i32>,
    detail: String,
}

pub fn input(detail: impl Into<String>) -> Failure {
    Failure { kind: "input", code: None, detail: detail.into() }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        use adi_core::cpu::Stop;
        let kind = match &e {
            Error::Adi(_) => "adi",
            Error::MissingImport(_) | Error::Cpu(Stop::Unsupported { .. }) => "unsupported",
            Error::Library(_) | Error::Saved(_) => "input",
            _ => "fault",
        };
        Failure { kind, code: e.code(), detail: e.to_string() }
    }
}

#[derive(Deserialize)]
pub struct Request {
    op: String,
    now_us: u64,
    host_uuid: String,
    entropy: String,
    #[serde(default)]
    store: BTreeMap<String, String>,
    #[serde(default)]
    spim: String,
    #[serde(default)]
    session: u32,
    #[serde(default)]
    ptm: String,
    #[serde(default)]
    tk: String,
    #[serde(default)]
    routing: u64,
    #[serde(default)]
    sim: String,
    #[serde(default)]
    library: String,
    #[serde(default)]
    saved: String,
}

fn decode(name: &str, text: &str) -> Result<Vec<u8>, Failure> {
    STANDARD.decode(text).map_err(|_| input(format!("{name} is not base64")))
}

fn host(r: &Request) -> Result<Host, Failure> {
    let uuid = &r.host_uuid;
    if uuid.len() != 32 || !uuid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(input("host_uuid must be 32 hexadecimal digits"));
    }
    let host_uuid = u128::from_str_radix(uuid, 16).map_err(|_| input("host_uuid"))?.to_be_bytes();
    let entropy = decode("entropy", &r.entropy)?;
    if entropy.len() < MIN_ENTROPY {
        return Err(input("too little entropy"));
    }
    let mut files = BTreeMap::new();
    for (name, data) in &r.store {
        if name.is_empty() || name.contains(['/', '\\', '\0']) {
            return Err(input("bad file name in store"));
        }
        files.insert(name.clone(), decode(name, data)?);
    }
    Ok(Host { now_us: r.now_us, host_uuid, entropy, files })
}

/// The answer, and the session to keep when there is one.
pub fn answer(r: &Request, library: &[u8], saved: Option<Vec<u8>>) -> Result<(Value, Option<Vec<u8>>), Failure> {
    let host = host(r)?;
    if !matches!(r.op.as_str(), "status" | "begin" | "end" | "destroy" | "otp" | "sync") {
        return Err(input("unknown op"));
    }
    let hash = Sha256::digest(library).iter().map(|b| format!("{b:02x}")).collect::<String>();
    if hash != LIBRARY {
        return Err(input("this is not the CoreADI file Icestore knows"));
    }
    let mut s = if matches!(r.op.as_str(), "end" | "destroy") {
        Session::load(library, &saved.ok_or(input("no saved session"))?, r.now_us)?
    } else {
        Session::start(library, host)?
    };
    let mut keep = None;
    let mut out = match r.op.as_str() {
        "status" => json!({"ret": s.is_provisioned(DSID)?}),
        "begin" => {
            let b = s.begin(DSID, &decode("spim", &r.spim)?)?;
            keep = Some(s.save()?);
            json!({"cpim": STANDARD.encode(b.cpim), "session": b.session})
        }
        "end" => {
            s.end(r.session, &decode("ptm", &r.ptm)?, &decode("tk", &r.tk)?)?;
            s.set_routing(DSID, r.routing)?;
            json!({})
        }
        "destroy" => {
            s.destroy(r.session)?;
            json!({})
        }
        "otp" => {
            let o = s.otp(DSID)?;
            let routing = s.routing(DSID)?;
            json!({"mid": STANDARD.encode(o.mid), "otp": STANDARD.encode(o.otp), "routing": routing})
        }
        _ => {
            let y = s.sync(DSID, &decode("sim", &r.sim)?)?;
            json!({"mid": STANDARD.encode(y.mid), "srm": STANDARD.encode(y.srm)})
        }
    };
    out["ok"] = json!(true);
    out["instructions"] = json!(s.instructions());
    let store: Map<_, _> = s.files().into_iter().map(|(n, d)| (n, json!(STANDARD.encode(d)))).collect();
    out["store"] = Value::Object(store);
    Ok((out, keep))
}

pub fn parse(request: &[u8]) -> Result<Request, Failure> {
    // The message may quote the request, which holds secrets: name only the place.
    serde_json::from_slice(request)
        .map_err(|e| input(format!("bad request at line {} column {}", e.line(), e.column())))
}

pub fn failed(f: Failure) -> Value {
    json!({"ok": false, "error": {"kind": f.kind, "code": f.code, "detail": f.detail}})
}

/// Everything in one JSON object: `library` and `saved` are base64, and so is the answer's `saved`.
pub fn exchange(request: &[u8]) -> Value {
    let result = parse(request).and_then(|r| {
        let library = decode("library", &r.library)?;
        let saved = if r.saved.is_empty() { None } else { Some(decode("saved", &r.saved)?) };
        let (mut out, keep) = answer(&r, &library, saved)?;
        if let Some(k) = keep {
            out["saved"] = json!(STANDARD.encode(k));
        }
        Ok(out)
    });
    result.unwrap_or_else(failed)
}
