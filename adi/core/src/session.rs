//! A running CoreADI: loading it, calling it, and keeping it in a file between two calls.

use std::collections::BTreeMap;

use crate::cpu::{Cpu, RBP, RDI, RSI, RSP, Stop};
use crate::macho::{self, Image, LoadError};
use crate::memory::{Fault, Memory, PAGE};
use crate::system::{Host, Open, RETURN, STACK, STACK_SIZE, STORE, System};

/// The library's one entry point, `_vdfut768ig`, in the version pinned by icestore/anisette/coreadi.py.
const DISPATCH: u64 = 0x979A0;
/// Far more than any call needs; stops a run that would never end.
const MAX_INSTRUCTIONS: u64 = 2_000_000_000;
const MAX_ANSWER: u32 = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Apple's own error number
    Adi(i32),
    Cpu(Stop),
    /// The library called a system function Icestore does not have.
    MissingImport(String),
    Entropy,
    OutOfMemory,
    StackCheck,
    Library(LoadError),
    Saved(&'static str),
}

impl Error {
    pub fn code(&self) -> Option<i32> {
        match self {
            Error::Adi(c) => Some(*c),
            _ => None,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Adi(c) => write!(f, "CoreADI answered {c}"),
            Error::Cpu(Stop::Fault(m)) => {
                let what = if m.write { "write" } else { "read" };
                write!(f, "CoreADI tried to {what} address {:#x}", m.address)
            }
            Error::Cpu(Stop::Unsupported { rip, bytes }) => {
                write!(f, "unknown instruction at {rip:#x}:")?;
                bytes.iter().try_for_each(|b| write!(f, " {b:02x}"))
            }
            Error::Cpu(Stop::DivideError { rip }) => write!(f, "division error at {rip:#x}"),
            Error::Cpu(Stop::Limit) => write!(f, "CoreADI did not finish"),
            Error::MissingImport(s) => write!(f, "CoreADI called {s}, which Icestore does not have"),
            Error::Entropy => write!(f, "not enough random bytes were given"),
            Error::OutOfMemory => write!(f, "CoreADI asked for too much memory"),
            Error::StackCheck => write!(f, "CoreADI found its stack damaged"),
            Error::Library(LoadError::Malformed(s)) => write!(f, "the CoreADI file is damaged: {s}"),
            Error::Library(LoadError::Memory(_)) => write!(f, "the CoreADI file does not fit"),
            Error::Saved(s) => write!(f, "the saved session cannot be used: {s}"),
        }
    }
}

impl From<Stop> for Error {
    fn from(s: Stop) -> Self {
        Error::Cpu(s)
    }
}

impl From<Fault> for Error {
    fn from(f: Fault) -> Self {
        Error::Cpu(Stop::Fault(f))
    }
}

impl From<LoadError> for Error {
    fn from(e: LoadError) -> Self {
        Error::Library(e)
    }
}

pub struct Session {
    cpu: Cpu,
    mem: Memory,
    system: System,
    library: Vec<u8>,
}

fn machine(library: &[u8], system: &mut System) -> Result<Memory, Error> {
    let image = Image::parse(library)?;
    let mut mem = Memory::new();
    System::map(&mut mem)?;
    macho::load(&image, library, &mut mem, &mut |s| system.resolve(s))?;
    system.fill_slots(&mut mem)?;
    Ok(mem)
}

impl Session {
    /// Loads the library without running any of it.
    pub(crate) fn new(library: &[u8], mut host: Host) -> Result<Session, Error> {
        let mut cpu = Cpu::new();
        // The library mixes the time stamp counter into its random numbers: start it anywhere.
        for b in host.entropy.split_off(host.entropy.len().saturating_sub(6)) {
            cpu.counter = cpu.counter << 8 | b as u64;
        }
        let mut system = System::new(host);
        let mem = machine(library, &mut system)?;
        Ok(Session { cpu, mem, system, library: library.to_vec() })
    }

    /// The files of the ADI store by name, as they are now.
    pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
        let inside = |p: &String| Some(p.strip_prefix(STORE)?.strip_prefix('/')?.to_string());
        self.system.files.iter().filter_map(|(p, d)| Some((inside(p)?, d.clone()))).collect()
    }

    pub fn instructions(&self) -> u64 {
        self.cpu.executed
    }

    pub(crate) fn scratch(&mut self, data: &[u8], size: usize) -> Result<u64, Error> {
        let at = self.system.scratch(size.max(data.len()) as u64)?;
        self.mem.write(at, data)?;
        Ok(at)
    }

    pub(crate) fn u32(&self, at: u64) -> Result<u32, Error> {
        Ok(self.mem.r32(at)?)
    }

    pub(crate) fn u64(&self, at: u64) -> Result<u64, Error> {
        Ok(self.mem.r64(at)?)
    }

    /// The bytes an answer's pointer and length cells describe.
    pub(crate) fn answer(&self, pointer: u64, length: u64) -> Result<Vec<u8>, Error> {
        let (at, len) = (self.mem.r64(pointer)?, self.mem.r32(length)?);
        if len > MAX_ANSWER {
            return Err(Error::OutOfMemory);
        }
        if at == 0 { Ok(Vec::new()) } else { Ok(self.mem.bytes(at, len as usize)?) }
    }

    /// Calls the library. The result is Apple's number: 0, or negative for an error.
    pub(crate) fn dispatch(&mut self, code: u32, message: &[u8]) -> Result<i32, Error> {
        let mut payload = vec![0, 0, 0, 1, 0, 0, 0, 1];
        payload.extend(message);
        let input = payload.len() as u32;
        let at = self.scratch(&payload, 0x800)?;
        let params = self.scratch(&[], 0x20)?;
        self.mem.w64(params, at)?;
        self.mem.w32(params + 8, input)?;
        self.mem.w32(params + 12, 4)?;
        self.cpu.gpr[RDI] = code as u64;
        self.cpu.gpr[RSI] = params;
        self.run(DISPATCH)?;
        let status = self.cpu.gpr[0] as i32;
        let result = i32::from_be_bytes(self.mem.r32(at)?.to_le_bytes());
        Ok(if result < 0 { result } else { status.min(0) })
    }

    fn run(&mut self, entry: u64) -> Result<(), Error> {
        let top = STACK + STACK_SIZE - 0x1000;
        self.mem.w64(top, RETURN)?;
        self.cpu.gpr[RSP] = top;
        self.cpu.gpr[RBP] = 0;
        self.cpu.rip = entry;
        let limit = self.cpu.executed.saturating_add(MAX_INSTRUCTIONS);
        while self.cpu.rip != RETURN {
            if self.cpu.executed >= limit {
                return Err(Stop::Limit.into());
            }
            if let Some(n) = self.system.function_at(self.cpu.rip) {
                self.system.call(n, &mut self.cpu, &mut self.mem)?;
            }
            #[cfg(feature = "trace")]
            trace(&self.cpu);
            self.cpu.step(&mut self.mem)?;
        }
        Ok(())
    }

    /// Everything needed to go on later. Holds secrets of the session.
    pub fn save(&self) -> Result<Vec<u8>, Error> {
        let clean = machine(&self.library, &mut System::new(Host::default()))?;
        let s = &self.system;
        let mut w = Writer(MAGIC.to_vec());
        w.bytes(&s.host_uuid);
        w.bytes(&s.entropy);
        for v in [s.next_fd as u64, s.heap, s.scratch, s.errno, self.cpu.executed, self.cpu.counter] {
            w.number(v);
        }
        w.number(s.files.len() as u64);
        for (p, d) in &s.files {
            w.bytes(p.as_bytes());
            w.bytes(d);
        }
        w.number(s.folders.len() as u64);
        s.folders.iter().for_each(|p| w.bytes(p.as_bytes()));
        w.number(s.open.len() as u64);
        for (fd, f) in &s.open {
            w.number(*fd as u64);
            w.bytes(f.path.as_bytes());
            w.number(f.at);
        }
        w.number(s.urls.len() as u64);
        s.urls.iter().for_each(|p| w.bytes(p.as_bytes()));
        let mut changed = Vec::new();
        for (at, data) in self.mem.touched() {
            if clean.bytes(at, PAGE as usize)? != data {
                changed.push((at, data));
            }
        }
        w.number(changed.len() as u64);
        for (at, data) in changed {
            w.number(at);
            w.bytes(data);
        }
        let sum = checksum(&w.0);
        w.number(sum);
        Ok(w.0)
    }

    pub fn load(library: &[u8], saved: &[u8], now_us: u64) -> Result<Session, Error> {
        const CUT: Error = Error::Saved("it is damaged");
        let (body, sum) = saved.split_at_checked(saved.len().wrapping_sub(8)).ok_or(CUT)?;
        if sum != checksum(body).to_le_bytes() {
            return Err(CUT);
        }
        let mut r = Reader(body.strip_prefix(MAGIC).ok_or(Error::Saved("another version made it"))?);
        let host_uuid = r.bytes()?.try_into().map_err(|_| CUT)?;
        let entropy = r.bytes()?.to_vec();
        let mut session = Session::new(library, Host { now_us, host_uuid, ..Host::default() })?;
        let s = &mut session.system;
        s.entropy = entropy;
        s.next_fd = r.number()? as u32;
        (s.heap, s.scratch, s.errno) = (r.number()?, r.number()?, r.number()?);
        session.cpu.executed = r.number()?;
        session.cpu.counter = r.number()?;
        for _ in 0..r.number()? {
            s.files.insert(r.text()?, r.bytes()?.to_vec());
        }
        for _ in 0..r.number()? {
            s.folders.insert(r.text()?);
        }
        for _ in 0..r.number()? {
            s.open.insert(r.number()? as u32, Open { path: r.text()?, at: r.number()? });
        }
        for _ in 0..r.number()? {
            s.urls.push(r.text()?);
        }
        for _ in 0..r.number()? {
            session.mem.write(r.number()?, r.bytes()?)?;
        }
        Ok(session)
    }
}

const MAGIC: &[u8] = b"icestore-adi-1\n";

/// Finds damage by accident; it is no protection against someone changing the file on purpose.
fn checksum(data: &[u8]) -> u64 {
    data.iter().fold(0xCBF2_9CE4_8422_2325, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01B3))
}

struct Writer(Vec<u8>);

impl Writer {
    fn number(&mut self, v: u64) {
        self.0.extend(v.to_le_bytes());
    }

    fn bytes(&mut self, b: &[u8]) {
        self.number(b.len() as u64);
        self.0.extend(b);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], Error> {
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        let (a, b) = self.0.split_at_checked(n).ok_or(Error::Saved("it is damaged"))?;
        self.0 = b;
        Ok(a)
    }

    fn number(&mut self) -> Result<u64, Error> {
        let b = self.take(8)?;
        Ok(b.iter().rev().fold(0, |v, b| v << 8 | *b as u64))
    }

    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = self.number()?;
        self.take(n)
    }

    fn text(&mut self) -> Result<String, Error> {
        Ok(String::from_utf8_lossy(self.bytes()?).into_owned())
    }
}

/// Prints a hash of the registers every 1000 instructions, and each register between the
/// instruction numbers in ICESTORE_TRACE ("from,to"). For tools/dev/trace_compare.py.
#[cfg(feature = "trace")]
fn trace(cpu: &Cpu) {
    use std::sync::OnceLock;
    static RANGE: OnceLock<(u64, u64)> = OnceLock::new();
    let (from, to) = *RANGE.get_or_init(|| {
        let v = std::env::var("ICESTORE_TRACE").unwrap_or_default();
        let mut n = v.split(',').filter_map(|x| x.parse().ok());
        (n.next().unwrap_or(u64::MAX), n.next().unwrap_or(0))
    });
    let n = cpu.executed;
    if (from..to).contains(&n) {
        println!("R {n} {:x} {:x?}", cpu.rip, cpu.gpr);
    } else if n % 1000 == 0 {
        let all = cpu.gpr.iter().chain([&cpu.rip]).flat_map(|v| v.to_le_bytes());
        println!("H {n} {:016x}", checksum(&all.collect::<Vec<_>>()));
    }
}
