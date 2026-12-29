//! Loads a thin x86-64 Mach-O library at its own addresses.

use crate::memory::{Fault, Memory};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub offset: u64,
    pub file_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub address: u64,
    pub symbol: String,
    pub addend: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Image {
    pub segments: Vec<Segment>,
    pub binds: Vec<Bind>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    Malformed(&'static str),
    Memory(Fault),
}

type Result<T> = std::result::Result<T, LoadError>;

const MAX_IMAGE: u64 = 64 << 20;
const MAX_BINDS: usize = 1 << 16;

fn u32_at(d: &[u8], at: usize) -> Result<u32> {
    let b = d.get(at..at.saturating_add(4)).ok_or(LoadError::Malformed("cut off"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(d: &[u8], at: usize) -> Result<u64> {
    Ok(u32_at(d, at)? as u64 | (u32_at(d, at.saturating_add(4))? as u64) << 32)
}

impl Image {
    pub fn parse(d: &[u8]) -> Result<Image> {
        if u32_at(d, 0)? != 0xFEED_FACF || u32_at(d, 4)? != 0x0100_0007 {
            return Err(LoadError::Malformed("not an x86-64 Mach-O"));
        }
        let count = u32_at(d, 16)?;
        let mut at = 32;
        let mut segments = Vec::new();
        let mut streams = Vec::new();
        for _ in 0..count {
            let (cmd, size) = (u32_at(d, at)?, u32_at(d, at + 4)? as usize);
            if size < 8 || at + size > d.len() {
                return Err(LoadError::Malformed("load command size"));
            }
            match cmd {
                0x19 => {
                    let name = d.get(at + 8..at + 24).ok_or(LoadError::Malformed("cut off"))?;
                    let name = String::from_utf8_lossy(name).trim_end_matches('\0').to_string();
                    let s = Segment {
                        name,
                        address: u64_at(d, at + 24)?,
                        size: u64_at(d, at + 32)?,
                        offset: u64_at(d, at + 40)?,
                        file_size: u64_at(d, at + 48)?,
                    };
                    let end = s.offset.checked_add(s.file_size);
                    if end.is_none_or(|e| e > d.len() as u64) {
                        return Err(LoadError::Malformed("segment past the end of the file"));
                    }
                    if s.file_size > s.size || s.size > MAX_IMAGE || s.address > MAX_IMAGE {
                        return Err(LoadError::Malformed("segment size"));
                    }
                    segments.push(s);
                }
                0x22 | 0x8000_0022 => {
                    // rebase, bind, weak bind, lazy bind, export: (offset, size) each
                    for (i, lazy) in [(1, false), (2, false), (3, true)] {
                        let from = u32_at(d, at + 8 + 8 * i)? as usize;
                        let len = u32_at(d, at + 12 + 8 * i)? as usize;
                        if len > 0 {
                            let s = d.get(from..from.saturating_add(len));
                            streams.push((s.ok_or(LoadError::Malformed("bind list past the end"))?, lazy));
                        }
                    }
                }
                _ => {}
            }
            at += size;
        }
        let mut binds = Vec::new();
        for (stream, lazy) in streams {
            read_binds(stream, lazy, &segments, &mut binds)?;
        }
        Ok(Image { segments, binds })
    }
}

struct Stream<'a>(&'a [u8], usize);

impl Stream<'_> {
    fn byte(&mut self) -> Result<u8> {
        let b = *self.0.get(self.1).ok_or(LoadError::Malformed("bind list without an end"))?;
        self.1 += 1;
        Ok(b)
    }

    fn uleb(&mut self) -> Result<u64> {
        let (mut v, mut shift) = (0u64, 0);
        loop {
            let b = self.byte()?;
            if shift < 64 {
                v |= ((b & 0x7F) as u64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
    }

    fn sleb(&mut self) -> Result<i64> {
        let (mut v, mut shift) = (0u64, 0);
        loop {
            let b = self.byte()?;
            if shift < 64 {
                v |= ((b & 0x7F) as u64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    v |= u64::MAX << shift;
                }
                return Ok(v as i64);
            }
        }
    }
}

fn read_binds(data: &[u8], lazy: bool, segments: &[Segment], out: &mut Vec<Bind>) -> Result<()> {
    let mut s = Stream(data, 0);
    let (mut symbol, mut addend, mut address) = (String::new(), 0i64, 0u64);
    let mut add = |address: u64, symbol: &str, addend: i64| {
        let inside = segments.iter().any(|g| {
            address >= g.address && address.checked_add(8).is_some_and(|e| e <= g.address + g.size)
        });
        if !inside || out.len() >= MAX_BINDS {
            return Err(LoadError::Malformed("bind address"));
        }
        out.push(Bind { address, symbol: symbol.to_string(), addend });
        Ok(())
    };
    loop {
        if lazy && s.1 >= data.len() {
            return Ok(());
        }
        let b = s.byte()?;
        let small = (b & 0x0F) as u64;
        match b & 0xF0 {
            0x00 if lazy => {}
            0x00 => return Ok(()),
            0x10 | 0x30 | 0x50 => {}
            0x20 => {
                s.uleb()?;
            }
            0x40 => {
                symbol.clear();
                loop {
                    match s.byte()? {
                        0 => break,
                        c => symbol.push(c as char),
                    }
                }
            }
            0x60 => addend = s.sleb()?,
            0x70 => {
                let g = segments.get(small as usize).ok_or(LoadError::Malformed("bind segment"))?;
                address = g.address.wrapping_add(s.uleb()?);
            }
            0x80 => address = address.wrapping_add(s.uleb()?),
            0x90 => {
                add(address, &symbol, addend)?;
                address = address.wrapping_add(8);
            }
            0xA0 => {
                add(address, &symbol, addend)?;
                address = address.wrapping_add(8).wrapping_add(s.uleb()?);
            }
            0xB0 => {
                add(address, &symbol, addend)?;
                address = address.wrapping_add(8 + 8 * small);
            }
            0xC0 => {
                let (times, skip) = (s.uleb()?, s.uleb()?);
                for _ in 0..times {
                    add(address, &symbol, addend)?;
                    address = address.wrapping_add(8).wrapping_add(skip);
                }
            }
            _ => return Err(LoadError::Malformed("bind instruction")),
        }
    }
}

/// Copies the segments to their addresses and fills every import with `resolve(symbol) + addend`.
pub fn load(
    image: &Image,
    bytes: &[u8],
    mem: &mut Memory,
    resolve: &mut dyn FnMut(&str) -> u64,
) -> Result<()> {
    for s in image.segments.iter().filter(|s| s.size > 0) {
        mem.map(s.address, s.size).map_err(LoadError::Memory)?;
        let data = bytes.get(s.offset as usize..(s.offset + s.file_size) as usize);
        let data = data.ok_or(LoadError::Malformed("segment past the end of the file"))?;
        mem.write(s.address, data).map_err(LoadError::Memory)?;
    }
    for b in &image.binds {
        let value = resolve(&b.symbol).wrapping_add(b.addend as u64);
        mem.w64(b.address, value).map_err(LoadError::Memory)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One __DATA segment at 0x1000 holding `binds` as its ordinary bind list.
    fn file(binds: &[u8], file_size: u64) -> Vec<u8> {
        let mut f = Vec::new();
        for v in [0xFEED_FACFu32, 0x0100_0007, 3, 6, 2, 72 + 48, 0, 0] {
            f.extend(v.to_le_bytes());
        }
        f.extend(0x19u32.to_le_bytes());
        f.extend(72u32.to_le_bytes());
        f.extend(b"__DATA\0\0\0\0\0\0\0\0\0\0");
        for v in [0x1000u64, 0x1000, 0, file_size] {
            f.extend(v.to_le_bytes());
        }
        f.extend([0; 16]);
        let at = (f.len() + 48) as u32;
        for v in [0x8000_0022u32, 48, 0, 0, at, binds.len() as u32, 0, 0, 0, 0, 0, 0] {
            f.extend(v.to_le_bytes());
        }
        f.extend(binds);
        f
    }

    #[test]
    fn bind_adds_addend_wrapping() {
        // symbol "_x", addend -16, segment 0 offset 0x18, bind, done
        let f = file(b"\x40_x\0\x60\x70\x70\x18\x90\x00", 32);
        let image = Image::parse(&f).unwrap();
        assert_eq!(image.binds, [Bind { address: 0x1018, symbol: "_x".into(), addend: -16 }]);
        let mut m = Memory::new();
        load(&image, &f, &mut m, &mut |s| if s == "_x" { 8 } else { panic!() }).unwrap();
        assert_eq!(m.r64(0x1018).unwrap(), 8u64.wrapping_sub(16));
        assert_eq!(m.r32(0x1000).unwrap(), 0xFEED_FACF);
    }

    #[test]
    fn rejects_segment_past_end_of_file() {
        let e = Image::parse(&file(b"\0", 4096)).unwrap_err();
        assert_eq!(e, LoadError::Malformed("segment past the end of the file"));
    }

    #[test]
    fn rejects_bind_opcode_stream_without_end() {
        assert!(Image::parse(&file(b"\x40_x", 32)).is_err());
        assert!(Image::parse(&file(b"\x60\x80", 32)).is_err());
        assert!(Image::parse(&file(b"\xF0\x00", 32)).is_err());
    }

    #[test]
    fn rejects_bind_outside_segments() {
        assert!(Image::parse(&file(b"\x40_x\0\x70\xF9\x1F\x90\x00", 32)).is_err());
        assert!(Image::parse(&file(b"\x40_x\0\x71\x00\x90\x00", 32)).is_err());
        // a huge repeat count stops at the segment's end
        assert!(Image::parse(&file(b"\x40_x\0\x70\x00\xC0\xFF\xFF\xFF\xFF\x0F\x00\x00", 32)).is_err());
    }

    #[test]
    fn cut_off_files_do_not_panic() {
        let f = file(b"\x40_x\0\x70\x18\x90\x00", 32);
        for n in 0..f.len() {
            assert!(Image::parse(&f[..n]).is_err());
        }
    }
}
