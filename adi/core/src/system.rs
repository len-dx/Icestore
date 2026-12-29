//! The part of macOS that CoreADI calls: files, clock, memory and a few CoreFoundation functions.

use std::collections::{BTreeMap, BTreeSet};

use crate::cpu::{Cpu, RAX, RDI, RDX, RSI};
use crate::memory::Memory;
use crate::session::Error;

pub const STORE: &str = "/Users/Shared/adi";

// Where things live in the emulated machine, clear of the library at 0.
pub const RETURN: u64 = 0x4000_0000;
const HEAP: u64 = 0x4001_0000;
const HEAP_SIZE: u64 = 0x0100_0000;
pub const STACK: u64 = 0x5000_0000;
pub const STACK_SIZE: u64 = 0x0020_0000;
/// One slot per imported function; running into it calls the function.
const STUBS: u64 = 0x6000_0000;
/// One slot per imported variable, holding the address of an object.
const CELLS: u64 = 0x6002_0000;
const SCRATCH: u64 = 0x6004_0000;
const OBJECTS: u64 = 0x6008_0000;
const REGION: u64 = 0x0002_0000;
const SLOT: u64 = 0x10;
const PROCESS_INFO: u64 = OBJECTS + 0x8000;
const FILE_SECURITY: u64 = OBJECTS + 0x9000;
const URLS: u64 = OBJECTS + 0x1_0000;

const MAX_FILE: u64 = 1 << 20;
const FAILED: u64 = u64::MAX;

const ENOENT: u32 = 2;
const EBADF: u32 = 9;
const EEXIST: u32 = 17;
const EISDIR: u32 = 21;
const EFBIG: u32 = 27;

const O_CREAT: u64 = 0x200;
const O_TRUNC: u64 = 0x400;
const O_EXCL: u64 = 0x800;

/// What the emulated Mac knows about the world.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Host {
    pub now_us: u64,
    pub host_uuid: [u8; 16],
    /// Random bytes, used up from the front.
    pub entropy: Vec<u8>,
    /// The files of the ADI store by name.
    pub files: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Open {
    pub path: String,
    pub at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct System {
    pub now_us: u64,
    pub host_uuid: [u8; 16],
    pub entropy: Vec<u8>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub folders: BTreeSet<String>,
    pub open: BTreeMap<u32, Open>,
    pub next_fd: u32,
    pub urls: Vec<String>,
    pub heap: u64,
    pub scratch: u64,
    pub errno: u64,
    /// Every import; the position decides its slot. Not part of a saved session.
    pub symbols: Vec<String>,
}

fn is_variable(symbol: &str) -> bool {
    symbol.starts_with("_kCF") || symbol.starts_with("_kUT") || symbol == "___stack_chk_guard"
}

impl System {
    pub fn new(host: Host) -> Self {
        let folders = ["/", "/Users", "/Users/Shared", STORE].map(String::from).into();
        Self {
            now_us: host.now_us,
            host_uuid: host.host_uuid,
            entropy: host.entropy,
            files: host.files.into_iter().map(|(n, d)| (format!("{STORE}/{n}"), d)).collect(),
            folders,
            open: BTreeMap::new(),
            next_fd: 3,
            urls: Vec::new(),
            heap: HEAP,
            scratch: SCRATCH,
            errno: 0,
            symbols: Vec::new(),
        }
    }

    pub fn map(mem: &mut Memory) -> Result<(), Error> {
        for (at, size) in [
            (RETURN, 0x1000),
            (HEAP, HEAP_SIZE),
            (STACK, STACK_SIZE),
            (STUBS, REGION),
            (CELLS, REGION),
            (SCRATCH, 2 * REGION),
            (OBJECTS, 2 * REGION),
        ] {
            mem.map(at, size)?;
        }
        Ok(())
    }

    /// The address an import resolves to. Symbols get slots in the order they are first asked for.
    pub fn resolve(&mut self, symbol: &str) -> u64 {
        let i = self.symbols.iter().position(|s| s == symbol).unwrap_or_else(|| {
            self.symbols.push(symbol.to_string());
            self.symbols.len() - 1
        }) as u64;
        if is_variable(symbol) { CELLS + i * SLOT } else { STUBS + i * SLOT }
    }

    /// Fills the slots: functions return at once, variables point at an object of their own.
    pub fn fill_slots(&self, mem: &mut Memory) -> Result<(), Error> {
        if self.symbols.len() as u64 > REGION / SLOT {
            return Err(Error::Saved("too many imports"));
        }
        for (i, s) in self.symbols.iter().enumerate() {
            let i = i as u64;
            if is_variable(s) {
                mem.w64(CELLS + i * SLOT, OBJECTS + i * SLOT)?;
            } else {
                mem.w8(STUBS + i * SLOT, 0xC3)?;
            }
        }
        Ok(())
    }

    /// The function whose slot is at `rip`.
    pub fn function_at(&self, rip: u64) -> Option<usize> {
        let at = rip.wrapping_sub(STUBS);
        (at < REGION && at % SLOT == 0 && at / SLOT < self.symbols.len() as u64)
            .then_some((at / SLOT) as usize)
    }

    fn object_of(&self, symbol: &str) -> u64 {
        match self.symbols.iter().position(|s| s == symbol) {
            Some(i) => OBJECTS + i as u64 * SLOT,
            None => 0,
        }
    }

    /// Memory for messages to the library.
    pub fn scratch(&mut self, size: u64) -> Result<u64, Error> {
        let at = self.scratch;
        let end = size.checked_add(0xF).map(|s| s & !0xF).and_then(|s| at.checked_add(s));
        match end {
            Some(end) if end <= SCRATCH + 2 * REGION => self.scratch = end,
            _ => return Err(Error::OutOfMemory),
        }
        Ok(at)
    }

    /// Runs the function numbered `n` with the arguments in `cpu`; its result goes to rax.
    pub fn call(&mut self, n: usize, cpu: &mut Cpu, mem: &mut Memory) -> Result<(), Error> {
        let (a, b, c) = (cpu.gpr[RDI], cpu.gpr[RSI], cpu.gpr[RDX]);
        let name = self.symbols[n].clone();
        cpu.gpr[RAX] = match name.as_str() {
            "_open" => self.open(&text(mem, a)?, b, mem)?,
            "_close" => match self.open.remove(&(a as u32)) {
                Some(_) => 0,
                None => self.fail(mem, EBADF)?,
            },
            "_read" => self.read(a as u32, b, c, mem)?,
            "_write" => self.write(a as u32, b, c, mem)?,
            "_lstat$INODE64" => {
                let path = text(mem, a)?;
                self.stat(&path, b, mem)?
            }
            "_fstat$INODE64" => match self.open.get(&(a as u32)) {
                Some(f) => {
                    let path = f.path.clone();
                    self.stat(&path, b, mem)?
                }
                None => self.fail(mem, EBADF)?,
            },
            "_statfs$INODE64" => {
                mem.write(b, &[0; 2168])?;
                mem.w32(b, 0x100_0003)?;
                0
            }
            "_mkdir" => {
                let path = text(mem, a)?;
                if self.exists(&path) {
                    self.fail(mem, EEXIST)?
                } else {
                    self.folders.insert(path);
                    0
                }
            }
            "_unlink" => match self.files.remove(&text(mem, a)?) {
                Some(_) => 0,
                None => self.fail(mem, ENOENT)?,
            },
            "_chmod" => {
                if self.exists(&text(mem, a)?) { 0 } else { self.fail(mem, ENOENT)? }
            }
            "_ftruncate" => match self.open.get(&(a as u32)) {
                Some(_) if b > MAX_FILE => self.fail(mem, EFBIG)?,
                Some(f) => {
                    self.files.entry(f.path.clone()).or_default().resize(b as usize, 0);
                    0
                }
                None => self.fail(mem, EBADF)?,
            },
            "_fchmod" | "_fcntl" | "_lockf" | "_notify_post" | "_free" | "_CFRelease"
            | "_CFErrorGetCode" | "_CFErrorGetDomain" | "_CSBackupIsItemExcluded"
            | "_pthread_rwlock_init" | "_pthread_rwlock_destroy" | "_pthread_rwlock_rdlock"
            | "_pthread_rwlock_wrlock" | "_pthread_rwlock_unlock" => 0,
            "_CSBackupSetItemExcluded" | "_CFFileSecuritySetMode"
            | "_CFURLSetResourcePropertyForKey" => 1,
            "_umask" => 0o022,
            "_getuid" => 501,
            "_NSVersionOfRunTimeLibrary" => 0x1_0000_0000,
            "___error" => self.errno_cell()?,
            "_getenv" => {
                let value: &[u8] = match text(mem, a)?.as_str() {
                    "HOME" => b"/Users/user\0",
                    "USER" => b"user\0",
                    "TMPDIR" => b"/tmp/\0",
                    _ => b"",
                };
                if value.is_empty() {
                    0
                } else {
                    let at = self.scratch(value.len() as u64)?;
                    mem.write(at, value)?;
                    at
                }
            }
            "_gettimeofday" => {
                if a != 0 {
                    mem.w64(a, self.now_us / 1_000_000)?;
                    mem.w64(a + 8, self.now_us % 1_000_000)?;
                }
                0
            }
            "_gethostuuid" => {
                mem.write(a, &self.host_uuid)?;
                0
            }
            "_arc4random" => {
                let b = self.random(4)?;
                u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64
            }
            "_malloc" => {
                let size = a.max(0x20).checked_add(0xF).ok_or(Error::OutOfMemory)? & !0xF;
                let at = self.heap;
                if size > HEAP + HEAP_SIZE - at {
                    return Err(Error::OutOfMemory);
                }
                self.heap += size;
                at
            }
            "_CFURLCreateFromFileSystemRepresentation" => {
                if c > 4096 || self.urls.len() as u64 >= REGION / SLOT {
                    return Err(Error::OutOfMemory);
                }
                self.urls.push(String::from_utf8_lossy(&mem.bytes(b, c as usize)?).into_owned());
                URLS + (self.urls.len() as u64 - 1) * SLOT
            }
            "_CFURLCopyResourcePropertyForKey" => self.url_property(a, b, c, mem)?,
            "_objc_msgSend" => match text(mem, b)?.as_str() {
                "processInfo" => PROCESS_INFO,
                "operatingSystem" => 13,
                "isOperatingSystemAtLeastVersion:" => 1,
                other => return Err(Error::MissingImport(format!("objc_msgSend {other}"))),
            },
            "___stack_chk_fail" => return Err(Error::StackCheck),
            _ => return Err(Error::MissingImport(name)),
        };
        Ok(())
    }

    fn random(&mut self, n: usize) -> Result<Vec<u8>, Error> {
        if n > self.entropy.len() {
            return Err(Error::Entropy);
        }
        Ok(self.entropy.drain(..n).collect())
    }

    fn errno_cell(&mut self) -> Result<u64, Error> {
        if self.errno == 0 {
            self.errno = self.scratch(8)?;
        }
        Ok(self.errno)
    }

    fn fail(&mut self, mem: &mut Memory, errno: u32) -> Result<u64, Error> {
        let at = self.errno_cell()?;
        mem.w32(at, errno)?;
        Ok(FAILED)
    }

    fn exists(&self, path: &str) -> bool {
        self.files.contains_key(path) || self.folders.contains(path)
    }

    fn open(&mut self, path: &str, flags: u64, mem: &mut Memory) -> Result<u64, Error> {
        if self.folders.contains(path) {
            return self.fail(mem, EISDIR);
        }
        match self.files.get_mut(path) {
            Some(_) if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL => {
                return self.fail(mem, EEXIST);
            }
            Some(data) if flags & O_TRUNC != 0 => data.clear(),
            Some(_) => {}
            None if flags & O_CREAT != 0 => {
                self.files.insert(path.to_string(), Vec::new());
            }
            None => return self.fail(mem, ENOENT),
        }
        let fd = self.next_fd;
        self.next_fd += 1;
        self.open.insert(fd, Open { path: path.to_string(), at: 0 });
        Ok(fd as u64)
    }

    fn read(&mut self, fd: u32, to: u64, len: u64, mem: &mut Memory) -> Result<u64, Error> {
        let Some(f) = self.open.get_mut(&fd) else { return self.fail(mem, EBADF) };
        let data = self.files.get(&f.path).map_or(&[][..], |d| d);
        let from = (f.at as usize).min(data.len());
        let part = &data[from..from + (data.len() - from).min(len as usize)];
        mem.write(to, part)?;
        f.at += part.len() as u64;
        Ok(part.len() as u64)
    }

    fn write(&mut self, fd: u32, from: u64, len: u64, mem: &mut Memory) -> Result<u64, Error> {
        let Some(f) = self.open.get_mut(&fd) else { return self.fail(mem, EBADF) };
        let end = f.at.saturating_add(len);
        if end > MAX_FILE {
            return self.fail(mem, EFBIG);
        }
        let part = mem.bytes(from, len as usize)?;
        let data = self.files.entry(f.path.clone()).or_default();
        if data.len() < end as usize {
            data.resize(end as usize, 0);
        }
        data[f.at as usize..end as usize].copy_from_slice(&part);
        f.at = end;
        Ok(len)
    }

    /// Fills macOS's 144-byte `struct stat`.
    fn stat(&mut self, path: &str, to: u64, mem: &mut Memory) -> Result<u64, Error> {
        let folder = self.folders.contains(path);
        let size = match self.files.get(path) {
            Some(d) => d.len() as u64,
            None if folder => 0,
            None => return self.fail(mem, ENOENT),
        };
        let (mode, links) = if folder { (0o040755, 2) } else { (0o100755, 1) };
        mem.write(to, &[0; 144])?;
        mem.w32(to, 0x100_0003)?; // device
        mem.w16(to + 4, mode)?;
        mem.w16(to + 6, links)?;
        mem.w64(to + 8, inode(path))?;
        mem.w32(to + 16, 501)?; // owner
        mem.w32(to + 20, 20)?; // group
        mem.w64(to + 96, size)?;
        mem.w64(to + 104, size.div_ceil(512))?;
        mem.w32(to + 112, 4096)?;
        Ok(0)
    }

    fn url_property(&self, url: u64, key: u64, to: u64, mem: &mut Memory) -> Result<u64, Error> {
        let path = self.urls.get((url.wrapping_sub(URLS) / SLOT) as usize);
        let folder = path.is_some_and(|p| self.folders.contains(p));
        let truth = |b| self.object_of(if b { "_kCFBooleanTrue" } else { "_kCFBooleanFalse" });
        let value = if key == self.object_of("_kCFURLIsDirectoryKey") {
            truth(folder)
        } else if key == self.object_of("_kCFURLIsHiddenKey") {
            truth(false)
        } else if key == self.object_of("_kCFURLFileSecurityKey")
            || key == self.object_of("_kCFURLTypeIdentifierKey")
        {
            FILE_SECURITY
        } else {
            return Ok(0);
        };
        mem.w64(to, value)?;
        Ok(1)
    }
}

/// The library tells files apart by this number, so it must differ per path and never change.
fn inode(path: &str) -> u64 {
    let hash = path.bytes().fold(0x811C_9DC5u32, |h, b| (h ^ b as u32).wrapping_mul(0x0100_0193));
    0x1_0000 + (hash & 0xF_FFFF) as u64
}

fn text(mem: &Memory, at: u64) -> Result<String, Error> {
    let mut out = Vec::new();
    for i in 0..4096 {
        match mem.r8(at.wrapping_add(i))? {
            0 => return Ok(String::from_utf8_lossy(&out).into_owned()),
            b => out.push(b),
        }
    }
    Err(Error::Saved("text without an end"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rig {
        system: System,
        cpu: Cpu,
        mem: Memory,
    }

    impl Rig {
        fn new(host: Host) -> Self {
            let mut mem = Memory::new();
            System::map(&mut mem).unwrap();
            Self { system: System::new(host), cpu: Cpu::with_cache(1), mem }
        }

        fn call(&mut self, name: &str, args: [u64; 3]) -> Result<i64, Error> {
            self.system.resolve(name);
            let n = self.system.symbols.iter().position(|s| s == name).unwrap();
            [self.cpu.gpr[RDI], self.cpu.gpr[RSI], self.cpu.gpr[RDX]] = args;
            self.system.call(n, &mut self.cpu, &mut self.mem)?;
            Ok(self.cpu.gpr[RAX] as i64)
        }

        fn path(&mut self, p: &str) -> u64 {
            let at = self.system.scratch(p.len() as u64 + 1).unwrap();
            self.mem.write(at, p.as_bytes()).unwrap();
            at
        }
    }

    #[test]
    fn files_can_be_written_and_read_back() {
        let mut r = Rig::new(Host::default());
        let path = r.path("/Users/Shared/adi/x");
        assert_eq!(r.call("_open", [path, 0, 0]), Ok(-1));
        let errno = r.call("___error", [0; 3]).unwrap() as u64;
        assert_eq!(r.mem.r32(errno).unwrap(), ENOENT);
        let fd = r.call("_open", [path, O_CREAT | 2, 0]).unwrap() as u64;
        r.mem.write(HEAP, b"hello").unwrap();
        assert_eq!(r.call("_write", [fd, HEAP, 5]), Ok(5));
        assert_eq!(r.call("_ftruncate", [fd, 4, 0]), Ok(0));
        assert_eq!(r.call("_close", [fd, 0, 0]), Ok(0));
        assert_eq!(r.call("_read", [fd, HEAP, 5]), Ok(-1));
        assert_eq!(r.call("_open", [path, O_CREAT | O_EXCL, 0]), Ok(-1));
        let fd = r.call("_open", [path, 0, 0]).unwrap() as u64;
        assert_eq!(r.call("_read", [fd, HEAP + 64, 100]), Ok(4));
        assert_eq!(r.mem.bytes(HEAP + 64, 5).unwrap(), b"hell\0");
        assert_eq!(r.call("_read", [fd, HEAP + 64, 100]), Ok(0));
        assert_eq!(r.call("_lstat$INODE64", [path, HEAP, 0]), Ok(0));
        assert_eq!(r.mem.r64(HEAP + 96).unwrap(), 4);
        assert_eq!(r.call("_unlink", [path, 0, 0]), Ok(0));
        assert_eq!(r.call("_unlink", [path, 0, 0]), Ok(-1));
    }

    #[test]
    fn uses_the_given_clock() {
        let mut r = Rig::new(Host { now_us: 1_700_000_000_123_456, ..Host::default() });
        r.call("_gettimeofday", [HEAP, 0, 0]).unwrap();
        assert_eq!(r.mem.r64(HEAP).unwrap(), 1_700_000_000);
        assert_eq!(r.mem.r64(HEAP + 8).unwrap(), 123_456);
    }

    #[test]
    fn entropy_running_out_is_an_error() {
        let mut r = Rig::new(Host { entropy: vec![1, 2, 3, 4, 5], ..Host::default() });
        assert_eq!(r.call("_arc4random", [0; 3]), Ok(0x0403_0201));
        assert_eq!(r.call("_arc4random", [0; 3]), Err(Error::Entropy));
    }

    #[test]
    fn unknown_import_is_named() {
        let mut r = Rig::new(Host::default());
        assert_eq!(r.call("_system", [0; 3]), Err(Error::MissingImport("_system".into())));
    }

    #[test]
    fn huge_sizes_are_refused() {
        let mut r = Rig::new(Host::default());
        assert_eq!(r.call("_malloc", [u64::MAX, 0, 0]), Err(Error::OutOfMemory));
        assert_eq!(r.call("_malloc", [HEAP_SIZE + 1, 0, 0]), Err(Error::OutOfMemory));
        let path = r.path("/a");
        let fd = r.call("_open", [path, O_CREAT, 0]).unwrap() as u64;
        assert_eq!(r.call("_ftruncate", [fd, u64::MAX, 0]), Ok(-1));
        assert_eq!(r.call("_write", [fd, HEAP, u64::MAX]), Ok(-1));
    }
}
