//! icestore-adi: one CoreADI call per run.
//!
//! In the current folder it reads `coreadi.bin`, `request.json` and, to go on with a begun
//! session, `session.bin`; it writes `response.json` and, for `begin`, `session.bin`.
//! With `--stdio` everything is in one JSON object on stdin and one on stdout.

use std::io::{Read, Write};

use icestore_adi::{Failure, answer, exchange, failed, input, parse};

const MAX_INPUT: u64 = 32 << 20;

/// Unlike `std::fs::read` this never asks for the file's size, which wasm3 0.5 cannot answer.
fn read(name: &str) -> Result<Vec<u8>, Failure> {
    let mut data = Vec::new();
    std::fs::File::open(name)
        .and_then(|f| f.take(MAX_INPUT).read_to_end(&mut data))
        .map_err(|e| input(format!("{name}: {e}")))?;
    Ok(data)
}

fn stdio() -> std::io::Result<()> {
    let mut request = Vec::new();
    std::io::stdin().take(MAX_INPUT).read_to_end(&mut request)?;
    let mut out = std::io::stdout();
    writeln!(out, "{}", exchange(&request))?;
    out.flush()
}

fn files() -> std::io::Result<()> {
    let result = (|| {
        let r = parse(&read("request.json")?)?;
        let (out, keep) = answer(&r, &read("coreadi.bin")?, read("session.bin").ok())?;
        if let Some(k) = keep {
            std::fs::write("session.bin", k).map_err(|e| input(format!("session.bin: {e}")))?;
        }
        Ok(out)
    })();
    std::fs::write("response.json", result.unwrap_or_else(failed).to_string())
}

fn main() {
    let done = if std::env::args().any(|a| a == "--stdio") { stdio() } else { files() };
    if let Err(e) = done {
        eprintln!("icestore-adi: {e}");
        std::process::exit(1);
    }
}
